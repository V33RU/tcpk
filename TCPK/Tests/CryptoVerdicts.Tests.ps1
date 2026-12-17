#requires -Version 5.1
# IL-proven weak crypto: read the actual construction / constant fed to a crypto API
# (a source-string regex rarely survives compilation). Proves weak algorithm choice,
# ECB mode, and hardcoded key/IV as Confirmed (IL). Skips if Mono.Cecil is absent.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:cecil = $false
    try { $script:cecil = & (Get-Module TCPK) { Test-TcpkCecilAvailable } } catch { }
    # The fixtures use OBSOLETE crypto types (DESCryptoServiceProvider, etc.) which the .NET
    # Core / .NET 8 compiler rejects as errors (SYSLIB0021); Add-Type -OutputAssembly on them
    # only compiles under the .NET Framework (Windows PowerShell 5.1 = Desktop edition). The
    # detection code itself is runtime-agnostic; this is purely a fixture-compilation limit.
    $script:desktop = ($PSVersionTable.PSEdition -eq 'Desktop')

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cry-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    if ($script:cecil -and $script:desktop) {
        $cs = @'
using System; using System.Text; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public class CryptoBad {
  public void WeakCipher(){ var d = new DESCryptoServiceProvider(); d.GenerateKey(); }
  public void WeakHash(){ var h = MD5.Create(); h.ComputeHash(new byte[1]); }
  public void Ecb(){ var a = Aes.Create(); a.Mode = CipherMode.ECB; }
  public void HardKey(){ var a = Aes.Create(); a.Key = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }
  public void HardKeyStr(){ var a = Aes.Create(); a.Key = Encoding.UTF8.GetBytes("hardcodedkey1234"); }
  public void StaticIv(){ var a = Aes.Create(); a.IV = new byte[16]; }
  public void KeyContainer(){ var p = new CspParameters(); p.KeyContainerName = "CrestronSetup"; var r = new RSACryptoServiceProvider(p); }
  public byte[] DpapiUser(byte[] d){ return ProtectedData.Protect(d, null, DataProtectionScope.CurrentUser); }
  public byte[] DpapiMachine(byte[] d){ return ProtectedData.Protect(d, null, DataProtectionScope.LocalMachine); }
  public void CertExportable(byte[] raw){ var c = new X509Certificate2(raw, "pw", X509KeyStorageFlags.Exportable); }
  public void CertMachine(byte[] raw){ var c = new X509Certificate2(raw, "pw", X509KeyStorageFlags.MachineKeySet); }
  public void ExportPfxToDisk(X509Certificate2 cert, string path){ System.IO.File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx)); }
  public void ExportCertToDisk(X509Certificate2 cert, string path){ System.IO.File.WriteAllBytes(path, cert.Export(X509ContentType.Cert)); }
  public byte[] ExportPfxNoWrite(X509Certificate2 cert){ return cert.Export(X509ContentType.Pfx); }
  public void GoodKey(byte[] k){ var a = Aes.Create(); a.Key = k; a.Mode = CipherMode.CBC; }
}
'@
        $script:dll = Join-Path $script:work 'CryptoBad.dll'
        # ProtectedData / X509Certificate2 live in System.Security.dll + System.dll, not in Add-Type's defaults.
        Add-Type -TypeDefinition $cs -OutputAssembly $script:dll -OutputType Library -ReferencedAssemblies 'System.Security', 'System'
        $script:v = @(& (Get-Module TCPK) { param($d) Get-TcpkCryptoVerdicts -DllPath $d } $script:dll)
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch {}
    }
}

Describe 'Get-TcpkCryptoVerdicts (IL-proven weak crypto)' {
    BeforeEach {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil (ILSpy) not available' }
        elseif (-not $script:desktop) { Set-ItResult -Skipped -Because 'fixture uses obsolete crypto types the .NET Core compiler rejects (5.1/Desktop only)' }
    }

    It 'proves a weak cipher construction (DES -> newobj)' {
        $f = $script:v | Where-Object { $_.Method -eq 'WeakCipher' }
        $f.Kind | Should -Be 'weak-cipher'; $f.Severity | Should -Be 'MEDIUM'
    }
    It 'proves a weak hash factory (MD5.Create)' {
        $f = $script:v | Where-Object { $_.Method -eq 'WeakHash' }
        $f.Kind | Should -Be 'weak-hash'
    }
    It 'proves ECB mode from the constant (CipherMode.ECB = 2)' {
        $f = $script:v | Where-Object { $_.Method -eq 'Ecb' }
        $f.Kind | Should -Be 'ecb-mode'; $f.Severity | Should -Be 'MEDIUM'
    }
    It 'proves a hardcoded key from an inline byte[] literal' {
        $f = $script:v | Where-Object { $_.Method -eq 'HardKey' }
        $f.Kind | Should -Be 'hardcoded-key'; $f.Severity | Should -Be 'HIGH'
    }
    It 'proves a hardcoded key from Encoding.GetBytes("literal")' {
        $f = $script:v | Where-Object { $_.Method -eq 'HardKeyStr' }
        $f.Kind | Should -Be 'hardcoded-key'
    }
    It 'proves a static/zero IV from new byte[16]' {
        $f = $script:v | Where-Object { $_.Method -eq 'StaticIv' }
        $f.Kind | Should -Be 'hardcoded-IV'; $f.Severity | Should -Be 'MEDIUM'
    }
    It 'proves a hardcoded key container name (CspParameters.KeyContainerName = literal)' {
        $f = @($script:v | Where-Object { $_.Method -eq 'KeyContainer' -and $_.Kind -eq 'hardcoded-key-container' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Reason | Should -Match 'CrestronSetup'
    }
    It 'proves DPAPI CurrentUser scope (ldc.i4.0 before ProtectedData.Protect)' {
        $f = @($script:v | Where-Object { $_.Method -eq 'DpapiUser' -and $_.Kind -eq 'dpapi-currentuser-scope' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Reason | Should -Match 'CurrentUser'
    }
    It 'does NOT flag DPAPI LocalMachine scope (precision)' {
        ($script:v | Where-Object { $_.Method -eq 'DpapiMachine' -and $_.Kind -eq 'dpapi-currentuser-scope' }) | Should -BeNullOrEmpty
    }
    It 'proves an exportable certificate key (X509KeyStorageFlags.Exportable = ldc.i4.4)' {
        $f = @($script:v | Where-Object { $_.Method -eq 'CertExportable' -and $_.Kind -eq 'cert-exportable-key' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Reason | Should -Match 'Exportable'
    }
    It 'does NOT flag a MachineKeySet-only certificate (precision)' {
        ($script:v | Where-Object { $_.Method -eq 'CertMachine' -and $_.Kind -eq 'cert-exportable-key' }) | Should -BeNullOrEmpty
    }
    It 'proves a private key exported straight to disk (Export(Pfx) -> File.WriteAllBytes)' {
        $f = @($script:v | Where-Object { $_.Method -eq 'ExportPfxToDisk' -and $_.Kind -eq 'exported-private-key-to-disk' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Reason | Should -Match 'WriteAllBytes'
    }
    It 'does NOT flag a public cert (Cert content type) written to disk (precision)' {
        ($script:v | Where-Object { $_.Method -eq 'ExportCertToDisk' -and $_.Kind -eq 'exported-private-key-to-disk' }) | Should -BeNullOrEmpty
    }
    It 'does NOT flag a PFX export that is not written to disk (precision)' {
        ($script:v | Where-Object { $_.Method -eq 'ExportPfxNoWrite' -and $_.Kind -eq 'exported-private-key-to-disk' }) | Should -BeNullOrEmpty
    }
    It 'does NOT flag a variable key + CBC mode (precision)' {
        ($script:v | Where-Object { $_.Method -eq 'GoodKey' }) | Should -BeNullOrEmpty
    }
    It 'surfaces these end-to-end as Confirmed (IL) from Test-TcpkCryptoMisuse' {
        $f = @(Test-TcpkCryptoMisuse -Path $script:work | Where-Object { $_.Confidence -eq 'Confirmed (IL)' })
        $f.Count | Should -BeGreaterThan 4
        ($f | Where-Object { $_.RuleId -eq 'crypto.hardcoded-key' }) | Should -Not -BeNullOrEmpty
        ($f | Where-Object { $_.RuleId -eq 'crypto.hardcoded-key-container' }) | Should -Not -BeNullOrEmpty
        $dp = @($f | Where-Object { $_.RuleId -eq 'crypto.dpapi-currentuser-scope' })
        $dp | Should -Not -BeNullOrEmpty
        $dp[0].Cwe | Should -Contain 'CWE-522'
        $dp[0].Cwe | Should -Contain 'CWE-311'
        $ce = @($f | Where-Object { $_.RuleId -eq 'crypto.cert-exportable-key' })
        $ce | Should -Not -BeNullOrEmpty
        $ce[0].Cwe | Should -Contain 'CWE-320'
        $ek = @($f | Where-Object { $_.RuleId -eq 'crypto.exported-private-key-to-disk' })
        $ek | Should -Not -BeNullOrEmpty
        $ek[0].Cwe | Should -Contain 'CWE-312'
    }
}

Describe 'Test-TcpkCryptoMisuse key-container and local-key text rules' {
    BeforeAll {
        $script:tdir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cryt-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:tdir -Force | Out-Null
        function New-Pe([string]$Name, [string]$Body) {
            $p = Join-Path $script:tdir $Name
            [IO.File]::WriteAllText($p, $Body)
            return $p
        }
        function Find-Rule($Path, $Rule) {
            @(Test-TcpkCryptoMisuse -Path $Path | Where-Object { $_.RuleId -eq $Rule })
        }
        $script:kc = New-Pe 'AppKc.dll' 'var p = new CspParameters { KeyContainerName = "CrestronSetup" }; var r = new RSACryptoServiceProvider(p);'
        $script:kcMachine = New-Pe 'AppKcMachine.dll' 'var p = new CspParameters { KeyContainerName = "CrestronSetup", Flags = CspProviderFlags.UseMachineKeyStore };'
        $script:cred = New-Pe 'AppCred.dll' 'var rsa = new RSACryptoServiceProvider(); var password = GetPassword(); var blob = rsa.Encrypt(password, true);'
        $script:clean = New-Pe 'AppClean.dll' 'var rsa = new RSACryptoServiceProvider(); var blob = rsa.Encrypt(payload, true);'
        $script:dpapi = New-Pe 'AppDpapi.dll' 'var blob = ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);'
        $script:certExp = New-Pe 'AppCertExp.dll' 'var c = new X509Certificate2(raw, pw, X509KeyStorageFlags.Exportable);'
        $script:certMachine = New-Pe 'AppCertM.dll' 'var c = new X509Certificate2(raw, pw, X509KeyStorageFlags.MachineKeySet);'
        $script:expDisk = New-Pe 'AppExpDisk.dll' 'var k = cert.ExportPkcs8PrivateKey(); File.WriteAllBytes(path, k);'
        $script:expNoDisk = New-Pe 'AppExpNoDisk.dll' 'var k = cert.ExportPkcs8PrivateKey(); return Convert.ToBase64String(k);'
        $script:oauthSecret = New-Pe 'AppOauth.dll' 'var url = "https://login.example.com/oauth2/token"; var s = "9f8Ba3Kd0LmZ2qR7vX1cN4"; Post(url, s);'
        $script:oauthGuid = New-Pe 'AppOauthGuid.dll' 'var url = "https://id/connect/authorize"; var cid = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";'
    }
    AfterAll {
        if ($script:tdir -and (Test-Path -LiteralPath $script:tdir)) {
            try { [IO.Directory]::Delete($script:tdir, $true) } catch {}
        }
    }

    It 'flags a hardcoded key container name (HIGH, CWE-321) with the name in evidence' {
        $f = Find-Rule $script:kc 'crypto.hardcoded-key-container'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Cwe | Should -Contain 'CWE-321'
        $f[0].Evidence | Should -Match 'CrestronSetup'
    }
    It 'flags a user key container with no ACL and no machine store (MEDIUM, CWE-522)' {
        $f = Find-Rule $script:kc 'crypto.user-key-store-no-acl'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Cwe | Should -Contain 'CWE-522'
    }
    It 'does NOT flag user-key-store-no-acl when UseMachineKeyStore is set (precision)' {
        (Find-Rule $script:kcMachine 'crypto.user-key-store-no-acl').Count | Should -Be 0
        (Find-Rule $script:kcMachine 'crypto.hardcoded-key-container').Count | Should -Be 1
    }
    It 'flags RSA encrypt of credentials with a local key (HIGH, CWE-522 + CWE-693)' {
        $f = Find-Rule $script:cred 'crypto.local-key-credential-store'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Cwe | Should -Contain 'CWE-522'
        $f[0].Cwe | Should -Contain 'CWE-693'
    }
    It 'does NOT flag local-key-credential-store without a credential name (precision)' {
        (Find-Rule $script:clean 'crypto.local-key-credential-store').Count | Should -Be 0
    }
    It 'flags DPAPI CurrentUser scope from a text scan (MEDIUM, CWE-522 + CWE-311)' {
        $f = Find-Rule $script:dpapi 'crypto.dpapi-currentuser-scope'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Cwe | Should -Contain 'CWE-522'
        $f[0].Cwe | Should -Contain 'CWE-311'
    }
    It 'flags an exportable certificate key from a text scan (MEDIUM, CWE-522 + CWE-320)' {
        $f = Find-Rule $script:certExp 'crypto.cert-exportable-key'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Cwe | Should -Contain 'CWE-522'
        $f[0].Cwe | Should -Contain 'CWE-320'
    }
    It 'does NOT flag a MachineKeySet-only certificate from a text scan (precision)' {
        (Find-Rule $script:certMachine 'crypto.cert-exportable-key').Count | Should -Be 0
    }
    It 'flags an exported private key written to disk from a text scan (HIGH, CWE-312 + CWE-522)' {
        $f = Find-Rule $script:expDisk 'crypto.exported-private-key-to-disk'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Cwe | Should -Contain 'CWE-312'
        $f[0].Cwe | Should -Contain 'CWE-522'
    }
    It 'does NOT flag a private key export with no file-write sink (precision)' {
        (Find-Rule $script:expNoDisk 'crypto.exported-private-key-to-disk').Count | Should -Be 0
    }
    It 'flags a high-entropy literal near an OAuth endpoint (HIGH, CWE-798 + CWE-522)' {
        $f = Find-Rule $script:oauthSecret 'secrets.hardcoded-oauth-client-secret'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Cwe | Should -Contain 'CWE-798'
        $f[0].Cwe | Should -Contain 'CWE-522'
    }
    It 'does NOT flag a GUID (client/tenant id) near an OAuth endpoint (precision)' {
        (Find-Rule $script:oauthGuid 'secrets.hardcoded-oauth-client-secret').Count | Should -Be 0
    }
    It 'does NOT flag dpapi-currentuser-scope on a PE with no ProtectedData (precision)' {
        (Find-Rule $script:clean 'crypto.dpapi-currentuser-scope').Count | Should -Be 0
    }
}
