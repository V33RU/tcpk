#requires -Version 5.1
# Test-TcpkSignature used to skip every result PowerShell reports as UnknownError. PowerShell
# maps any WinVerifyTrust error it has no name for to UnknownError, and that includes the usual
# broken-trust cases: self-signed or untrusted root, expired signer with no timestamp, revoked
# signer. So a binary signed with a throwaway cert produced no output and read as clean.
#
# Some of those errors come from the scan host, not the file: an unreachable revocation server,
# or a root or intermediate an offline host could not download. Those must not be reported as
# proven faults in the signature.
#
# The signatures here are real Signature objects built through PowerShell's own internal
# constructor, so their Status comes from PowerShell's real HRESULT mapping. Only the
# WinVerifyTrust call itself (Get-AuthenticodeSignature) is mocked, so this runs off Windows.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Pester can only mock a command it can resolve, and the cmdlet does not exist off Windows.
    # CmdletBinding so the mock takes -ErrorAction like the real cmdlet.
    $script:stubbedSigCmd = $false
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        function global:Get-AuthenticodeSignature { [CmdletBinding()] param([string]$FilePath, [string]$LiteralPath) }
        $script:stubbedSigCmd = $true
    }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-sigstatus-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    # A real PE. It is unsigned on disk; the mock supplies the verdict.
    $script:pe = Join-Path $script:work 'app.dll'
    Add-Type -TypeDefinition 'public class TcpkSigStatusFixtureA {}' -OutputAssembly $script:pe -OutputType Library

    # Not a PE, but under a PE extension: an ELF prebuild .node, as npm packages ship them.
    $script:notPe = Join-Path $script:work 'addon.node'
    $elf = New-Object byte[] 512
    $elf[0] = 0x7F; $elf[1] = 0x45; $elf[2] = 0x4C; $elf[3] = 0x46
    [IO.File]::WriteAllBytes($script:notPe, $elf)

    # HRESULTs as winerror.h spells them.
    $script:Hr = @{
        NO_ERROR                     = '00000000'
        TRUST_E_NOSIGNATURE          = '800B0100'
        TRUST_E_SUBJECT_FORM_UNKNOWN = '800B0003'
        CERT_E_EXPIRED               = '800B0101'
        CERT_E_UNTRUSTEDROOT         = '800B0109'
        CERT_E_CHAINING              = '800B010A'
        CERT_E_REVOKED               = '800B010C'
        CERT_E_REVOCATION_FAILURE    = '800B010E'
        CRYPT_E_NO_REVOCATION_CHECK  = '80092012'
        CRYPT_E_REVOCATION_OFFLINE   = '80092013'
        CRYPT_E_ASN1_BADTAG          = '8009310B'
        ERROR_SHARING_VIOLATION      = '80070020'
    }

    function New-TestCert {
        param([datetime]$NotBefore, [datetime]$NotAfter, [string]$Subject = 'CN=TCPK SigStatus Test', $Issuer, [switch]$Ca)
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $Subject, $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($Ca) {
            $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        }
        if ($Issuer) {
            return $req.Create($Issuer, [DateTimeOffset]$NotBefore, [DateTimeOffset]$NotAfter, [byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        }
        $req.CreateSelfSigned([DateTimeOffset]$NotBefore, [DateTimeOffset]$NotAfter)
    }

    # Same constructors Get-AuthenticodeSignature uses after WinVerifyTrust returns.
    function New-TestSignature {
        param([string]$Path, [string]$HResult, $Signer, $TimeStamper)
        $err  = [Convert]::ToUInt32($HResult, 16)
        $t    = [System.Management.Automation.Signature]
        $bf   = [Reflection.BindingFlags]'NonPublic,Instance'
        $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]
        if ($Signer -and $TimeStamper) {
            return $t.GetConstructor($bf, $null, [type[]]@([string], [uint32], $x509, $x509), $null).Invoke(@($Path, $err, $Signer, $TimeStamper))
        }
        if ($Signer) {
            return $t.GetConstructor($bf, $null, [type[]]@([string], [uint32], $x509), $null).Invoke(@($Path, $err, $Signer))
        }
        return $t.GetConstructor($bf, $null, [type[]]@([string], [uint32]), $null).Invoke(@($Path, $err))
    }

    $now = Get-Date
    # Self-signed: Subject and Issuer are the same name.
    $script:liveCert    = New-TestCert -NotBefore $now.AddDays(-1)   -NotAfter $now.AddYears(1)
    $script:expiredCert = New-TestCert -NotBefore $now.AddDays(-400) -NotAfter $now.AddDays(-30)
    # Issued by a CA, like a real vendor signer. Whether Windows trusts that CA depends on the host.
    $script:caCert   = New-TestCert -NotBefore $now.AddDays(-2) -NotAfter $now.AddYears(2) -Subject 'CN=TCPK SigStatus Test CA' -Ca
    $script:leafCert = New-TestCert -NotBefore $now.AddDays(-1) -NotAfter $now.AddYears(1) -Subject 'CN=TCPK SigStatus Vendor' -Issuer $script:caCert
    # Ephemeral signer: a 3-day validity window, as cloud code-signing services issue.
    $script:shortCert = New-TestCert -NotBefore $now.AddDays(-1) -NotAfter $now.AddDays(2) -Subject 'CN=TCPK SigStatus Ephemeral'
}

AfterAll {
    if ($script:stubbedSigCmd) { Remove-Item -LiteralPath Function:\Get-AuthenticodeSignature -ErrorAction SilentlyContinue }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch { }
    }
}

Describe 'S15#0 UnknownError signatures are reported, not skipped as clean' {
    BeforeEach {
        Mock -ModuleName TCPK Assert-TcpkWindows { $true }
        Mock -ModuleName TCPK Get-AuthenticodeSignature { $script:nextSig }
    }

    It 'PowerShell maps <name> to UnknownError (the premise)' -ForEach @(
        @{ name = 'CERT_E_UNTRUSTEDROOT' }
        @{ name = 'CERT_E_EXPIRED' }
        @{ name = 'CERT_E_REVOKED' }
        @{ name = 'CERT_E_CHAINING' }
        @{ name = 'CERT_E_REVOCATION_FAILURE' }
        @{ name = 'CRYPT_E_NO_REVOCATION_CHECK' }
        @{ name = 'CRYPT_E_REVOCATION_OFFLINE' }
    ) {
        $s = New-TestSignature -Path $script:pe -HResult $script:Hr[$name] -Signer $script:liveCert
        "$($s.Status)" | Should -Be 'UnknownError'
        $s.SignerCertificate | Should -Not -BeNullOrEmpty
    }

    It 'the test signers are what they claim to be' {
        $script:liveCert.Subject | Should -Be $script:liveCert.Issuer
        $script:leafCert.Subject | Should -Not -Be $script:leafCert.Issuer
        $script:leafCert.Issuer  | Should -Be $script:caCert.Subject
    }

    It 'a self-signed signer failing <name> is a confirmed finding' -ForEach @(
        @{ name = 'CERT_E_UNTRUSTEDROOT' }
        @{ name = 'CERT_E_REVOKED' }
        @{ name = 'CERT_E_CHAINING' }
    ) {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr[$name] -Signer $script:liveCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        Should -Invoke -ModuleName TCPK Get-AuthenticodeSignature -Times 1 -Exactly
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.untrusted-signature'
        $f[0].Severity   | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence   | Should -Match ([regex]::Escape($script:liveCert.Thumbprint))
        $f[0].Evidence   | Should -Match ('0x' + $script:Hr[$name])
    }

    It 'a CA-issued signer the CA revoked is a confirmed finding' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.CERT_E_REVOKED -Signer $script:leafCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.untrusted-signature'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Title      | Should -Match 'revoked'
    }

    # An offline lab VM fails these for a correctly signed vendor file: it cannot download a
    # root it lacks or a missing intermediate. So they are a lead, not proof.
    It 'a CA-issued signer failing <name> is a lead, not a confirmed finding' -ForEach @(
        @{ name = 'CERT_E_UNTRUSTEDROOT' }
        @{ name = 'CERT_E_CHAINING' }
    ) {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr[$name] -Signer $script:leafCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId      | Should -Be 'authenticode.untrusted-signature'
        $f[0].Severity    | Should -Be 'MEDIUM'
        $f[0].Confidence  | Should -Be 'Inferred'
        $f[0].Evidence    | Should -Match ('0x' + $script:Hr[$name])
        $f[0].Description | Should -Match 'scan host'
        $f[0].Description | Should -Not -Match 'Anyone can'
    }

    It 'a revocation check that could not run (<name>) is a coverage note, not a finding' -ForEach @(
        @{ name = 'CRYPT_E_REVOCATION_OFFLINE' }
        @{ name = 'CERT_E_REVOCATION_FAILURE' }
        @{ name = 'CRYPT_E_NO_REVOCATION_CHECK' }
    ) {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr[$name] -Signer $script:leafCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.unverified'
        $f[0].Severity   | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence   | Should -Match ('0x' + $script:Hr[$name])
    }

    It 'without a readable error code a CA-issued signer stays a lead' {
        # Not a Signature object, so there is no error code to read.
        $script:nextSig = [pscustomobject]@{
            Status                 = [System.Management.Automation.SignatureStatus]::UnknownError
            StatusMessage          = 'some failure'
            SignerCertificate      = $script:leafCert
            TimeStamperCertificate = $null
        }
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.untrusted-signature'
        $f[0].Confidence | Should -Be 'Inferred'
    }

    It 'an expired signer with no timestamp raises authenticode.signer-expired' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.CERT_E_EXPIRED -Signer $script:expiredCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId   | Should -Be 'authenticode.signer-expired'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Title    | Should -Match 'expired \(no timestamp\)'
    }

    It 'a real PE whose signature data cannot be read is reported as unverified, not passed' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.CRYPT_E_ASN1_BADTAG
        "$($script:nextSig.Status)" | Should -Be 'UnknownError'
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.unverified'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Severity   | Should -Be 'INFO'
        $f[0].Evidence   | Should -Match '0x8009310B'
    }

    It 'a PE that cannot be opened is reported as unverified, not dropped as a non-PE' {
        $locked = Join-Path $script:work 'locked.dll'
        Copy-Item -LiteralPath $script:pe -Destination $locked -Force
        # FileShare.None: a sharing violation on Windows, an exclusive lock in .NET elsewhere.
        $hold = [IO.File]::Open($locked, 'Open', 'ReadWrite', 'None')
        try {
            $script:nextSig = New-TestSignature -Path $locked -HResult $script:Hr.ERROR_SHARING_VIOLATION
            $f = @(Test-TcpkSignature -Path $locked)
        } finally {
            $hold.Dispose()
        }
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.unverified'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence   | Should -Match 'could not open'
    }

    It 'Get-AuthenticodeSignature throwing on a PE is reported as unverified' {
        Mock -ModuleName TCPK Get-AuthenticodeSignature { throw [System.IO.IOException]::new('file in use by another process') }
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId     | Should -Be 'authenticode.unverified'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence   | Should -Match 'file in use by another process'
    }

    It 'a non-PE under a PE extension stays silent' {
        $script:nextSig = New-TestSignature -Path $script:notPe -HResult $script:Hr.TRUST_E_SUBJECT_FORM_UNKNOWN
        "$($script:nextSig.Status)" | Should -Be 'UnknownError'
        @(Test-TcpkSignature -Path $script:notPe).Count | Should -Be 0
    }

    It 'a Valid signature still goes through the weakness checks only' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.NO_ERROR -Signer $script:liveCert
        "$($script:nextSig.Status)" | Should -Be 'Valid'
        $f = @(Test-TcpkSignature -Path $script:pe)
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('authenticode.no-timestamp')
    }

    It 'an expired but timestamped Valid signature stays INFO' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.NO_ERROR -Signer $script:expiredCert -TimeStamper $script:liveCert
        "$($script:nextSig.Status)" | Should -Be 'Valid'
        $f = @(Test-TcpkSignature -Path $script:pe)
        $f.Count | Should -Be 1
        $f[0].RuleId   | Should -Be 'authenticode.signer-expired'
        $f[0].Severity | Should -Be 'INFO'
    }

    It 'an unsigned PE is still authenticode.pe-not-signed' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.TRUST_E_NOSIGNATURE
        $f = @(Test-TcpkSignature -Path $script:pe)
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('authenticode.pe-not-signed')
    }

    It 'a short-lived (ephemeral) signer on a Valid timestamped signature raises short-lived-cert (INFO)' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.NO_ERROR -Signer $script:shortCert -TimeStamper $script:liveCert
        "$($script:nextSig.Status)" | Should -Be 'Valid'
        $f = @(Test-TcpkSignature -Path $script:pe)
        $slc = @($f | Where-Object { $_.RuleId -eq 'authenticode.short-lived-cert' })
        $slc.Count         | Should -Be 1
        $slc[0].Severity   | Should -Be 'INFO'
        $slc[0].Confidence | Should -Be 'Confirmed'
        $slc[0].Evidence   | Should -Match 'validityDays=3;'
        # timestamped and not expired, so no no-timestamp / signer-expired noise alongside it
        @($f | Where-Object { $_.RuleId -in @('authenticode.no-timestamp', 'authenticode.signer-expired') }).Count | Should -Be 0
    }

    It 'a long-lived signer does not raise short-lived-cert' {
        $script:nextSig = New-TestSignature -Path $script:pe -HResult $script:Hr.NO_ERROR -Signer $script:liveCert -TimeStamper $script:liveCert
        $f = @(Test-TcpkSignature -Path $script:pe)
        @($f | Where-Object { $_.RuleId -eq 'authenticode.short-lived-cert' }).Count | Should -Be 0
    }
}

Describe 'Test-TcpkCertEphemeral (validity-window classifier)' {
    It '<days>-day window -> ephemeral=<want>' -ForEach @(
        @{ days = 3;   want = $true  }
        @{ days = 10;  want = $true  }
        @{ days = 11;  want = $false }
        @{ days = 365; want = $false }
    ) {
        $nb = Get-Date
        $na = $nb.AddDays($days)
        $r = InModuleScope TCPK -Parameters @{ a = $nb; b = $na } { param($a, $b) Test-TcpkCertEphemeral -NotBefore $a -NotAfter $b }
        $r | Should -Be $want
    }
    It 'returns $false for a missing date or an inverted window' {
        InModuleScope TCPK {
            Test-TcpkCertEphemeral -NotBefore $null -NotAfter (Get-Date)            | Should -BeFalse
            Test-TcpkCertEphemeral -NotBefore (Get-Date) -NotAfter (Get-Date).AddDays(-5) | Should -BeFalse
        }
    }
}
