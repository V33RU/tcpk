#requires -Version 5.1
# Test-TcpkLoadedModuleSignatures lowered every UnknownError to INFO on the idea that it
# meant an MSIX catalog file. PowerShell maps most WinVerifyTrust errors to UnknownError,
# including a self-signed, revoked, or expired-untimestamped signer, so a loaded DLL signed
# with a throwaway cert read the same as one that could not be checked.
#
# Signatures are real Signature objects from PowerShell's internal constructor, so Status
# comes from PowerShell's own HRESULT mapping. Only WinVerifyTrust and the process are mocked.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:stubbedSigCmd = $false
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        function global:Get-AuthenticodeSignature { [CmdletBinding()] param([string]$FilePath, [string]$LiteralPath) }
        $script:stubbedSigCmd = $true
    }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-lmsig-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    $script:exe = Join-Path $script:work 'app.exe'
    $script:dll = Join-Path $script:work 'plugin.dll'
    Set-Content -LiteralPath $script:exe -Value 'x' -Encoding ASCII
    Set-Content -LiteralPath $script:dll -Value 'x' -Encoding ASCII

    $script:Hr = @{
        CERT_E_EXPIRED              = '800B0101'
        CERT_E_UNTRUSTEDROOT        = '800B0109'
        CERT_E_REVOKED              = '800B010C'
        CRYPT_E_REVOCATION_OFFLINE  = '80092013'
    }

    function script:New-TestCert {
        param([datetime]$NotBefore, [datetime]$NotAfter, [string]$Subject = 'CN=TCPK LoadedSig Test', $Issuer, [switch]$Ca)
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            $Subject, $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($Ca) {
            $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($true, $false, 0, $true)))
        }
        if ($Issuer) {
            return $req.Create($Issuer, [DateTimeOffset]$NotBefore, [DateTimeOffset]$NotAfter, [byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        }
        $req.CreateSelfSigned([DateTimeOffset]$NotBefore, [DateTimeOffset]$NotAfter)
    }

    function script:New-TestSignature {
        param([string]$Path, [string]$HResult, $Signer)
        $t  = [System.Management.Automation.Signature]
        $bf = [Reflection.BindingFlags]'NonPublic,Instance'
        $x  = [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $t.GetConstructor($bf, $null, [type[]]@([string], [uint32], $x), $null).Invoke(@($Path, [Convert]::ToUInt32($HResult, 16), $Signer))
    }

    $now = Get-Date
    $script:selfCert    = New-TestCert -NotBefore $now.AddDays(-1)   -NotAfter $now.AddYears(1)
    $script:expiredCert = New-TestCert -NotBefore $now.AddDays(-400) -NotAfter $now.AddDays(-30)
    $script:caCert      = New-TestCert -NotBefore $now.AddDays(-2)   -NotAfter $now.AddYears(2) -Subject 'CN=TCPK LoadedSig CA' -Ca
    $script:leafCert    = New-TestCert -NotBefore $now.AddDays(-1)   -NotAfter $now.AddYears(1) -Subject 'CN=TCPK LoadedSig Vendor' -Issuer $script:caCert

    $script:proc = [pscustomobject]@{
        Id         = 4242
        Modules    = @([pscustomobject]@{ FileName = $script:exe }, [pscustomobject]@{ FileName = $script:dll })
        MainModule = [pscustomobject]@{ FileName = $script:exe }
    }
}

AfterAll {
    if ($script:stubbedSigCmd) { Remove-Item -LiteralPath Function:\Get-AuthenticodeSignature -ErrorAction SilentlyContinue }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [IO.Directory]::Delete($script:work, $true) } catch { }
    }
}

Describe 'Loaded-module UnknownError signatures are classified, not all lowered to INFO' {
    BeforeEach {
        Mock -ModuleName TCPK Assert-TcpkWindows { $true }
        Mock -ModuleName TCPK Get-TcpkProcess { $script:proc }
        Mock -ModuleName TCPK Get-AuthenticodeSignature { $script:nextSig }
    }

    It 'a self-signed signer failing <name> is a confirmed MEDIUM finding' -ForEach @(
        @{ name = 'CERT_E_UNTRUSTEDROOT' }
        @{ name = 'CERT_E_REVOKED' }
    ) {
        $script:nextSig = New-TestSignature -Path $script:dll -HResult $script:Hr[$name] -Signer $script:selfCert
        "$($script:nextSig.Status)" | Should -Be 'UnknownError'
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessId 4242)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'loaded.untrusted-signature'
        $f[0].Severity   | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence   | Should -Match ('0x' + $script:Hr[$name])
        $f[0].Evidence   | Should -Match ([regex]::Escape($script:selfCert.Thumbprint))
    }

    It 'an expired signer with no timestamp is a confirmed MEDIUM finding' {
        $script:nextSig = New-TestSignature -Path $script:dll -HResult $script:Hr.CERT_E_EXPIRED -Signer $script:expiredCert
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessId 4242)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'loaded.untrusted-signature'
        $f[0].Severity   | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Title      | Should -Match 'expired'
    }

    It 'a CA-issued signer with an untrusted root is a lead, since an offline host fails it too' {
        $script:nextSig = New-TestSignature -Path $script:dll -HResult $script:Hr.CERT_E_UNTRUSTEDROOT -Signer $script:leafCert
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessId 4242)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'loaded.untrusted-signature'
        $f[0].Severity   | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
    }

    It 'a revocation server the scan host cannot reach stays INFO' {
        $script:nextSig = New-TestSignature -Path $script:dll -HResult $script:Hr.CRYPT_E_REVOCATION_OFFLINE -Signer $script:leafCert
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessId 4242)
        $f.Count | Should -Be 1
        $f[0].RuleId   | Should -Be 'loaded.unsigned'
        $f[0].Severity | Should -Be 'INFO'
    }

    It 'the main module is still left to the on-disk check' {
        $script:nextSig = New-TestSignature -Path $script:dll -HResult $script:Hr.CERT_E_UNTRUSTEDROOT -Signer $script:selfCert
        $null = @(Test-TcpkLoadedModuleSignatures -ProcessId 4242)
        Should -Invoke -ModuleName TCPK Get-AuthenticodeSignature -Times 1 -Exactly
    }
}

Describe 'Which files the loaded-module signature check opens' {
    BeforeAll {
        $script:pkg = Join-Path $script:work 'pkg [1]'
        $script:bare = Join-Path $script:work 'bare'
        foreach ($n in 'AppxMetadata', 'VFS') { New-Item -ItemType Directory -Path (Join-Path $script:work "pkg [1]/$n") -Force | Out-Null }
        New-Item -ItemType Directory -Path $script:bare -Force | Out-Null
        foreach ($n in 'pkg [1]/AppxMetadata/CodeIntegrity.cat', 'pkg [1]/VFS/in.dll', 'pkg [1]/in2.dll', 'bare/AppxManifest.xml', 'bare/out.dll') {
            [IO.File]::WriteAllText([IO.Path]::GetFullPath((Join-Path $script:work $n)), 'x')
        }
        function script:New-SigProcess([int]$Id, [string[]]$Files) {
            [pscustomobject]@{ Id = $Id; Name = 'app'; MainModule = [pscustomobject]@{ FileName = $script:exe }
                Modules = @(@($script:exe) + $Files | ForEach-Object { [pscustomobject]@{ FileName = [IO.Path]::GetFullPath($_) } }) }
        }
    }
    BeforeEach {
        Mock -ModuleName TCPK Assert-TcpkWindows { $true }
        Mock -ModuleName TCPK Get-TcpkProcess { $script:procs }
        Mock -ModuleName TCPK Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'NotSigned'; StatusMessage = ''; SignerCertificate = $null } }
    }
    It 'leaves out the files a package catalog covers, in a directory with brackets in its name too' {
        $script:procs = New-SigProcess 1 (Join-Path $script:pkg 'VFS/in.dll'), (Join-Path $script:pkg 'in2.dll')
        @(Test-TcpkLoadedModuleSignatures -ProcessId 1) | Should -BeNullOrEmpty
    }
    It 'checks the files of a package without a catalog' {
        $script:procs = New-SigProcess 1 (Join-Path $script:bare 'out.dll')
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessId 1)
        $f.Count | Should -Be 1
        $f[0].Title | Should -Be 'Loaded module out.dll signature=NotSigned'
    }
    It 'opens a DLL once for all processes of a program and reports it for each' {
        $script:procs = @((New-SigProcess 1 $script:dll), (New-SigProcess 2 $script:dll))
        $f = @(Test-TcpkLoadedModuleSignatures -ProcessName 'app')
        $f.Evidence | Should -Be @('PID=1 status=NotSigned', 'PID=2 status=NotSigned')
        Should -Invoke -ModuleName TCPK Get-AuthenticodeSignature -Times 1 -Exactly -ParameterFilter { $LiteralPath }
        Should -Invoke -ModuleName TCPK Get-AuthenticodeSignature -Times 1 -Exactly
    }
}
