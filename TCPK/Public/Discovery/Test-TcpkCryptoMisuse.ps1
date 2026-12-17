function Test-TcpkCryptoMisuse {
<#
.SYNOPSIS
    A13. Crypto-misuse hunter -- hardcoded key material + weak KDF / padding.

.DESCRIPTION
    Distinct from Test-TcpkCallsites (which flags weak algorithm *choice*:
    MD5/SHA1, AES-ECB, DES/3DES/RC4, System.Random). This check finds:

      * crypto.hardcoded-key-material  -- a base64/hex literal assigned to a
        key/iv/salt/passphrase name in a shipped TEXT/config/source file.
        A hardcoded symmetric key defeats the encryption entirely.
      * crypto.weak-kdf                -- PasswordDeriveBytes (PBKDF1) used in a
        first-party assembly.
      * crypto.weak-padding            -- PaddingMode.None on a block cipher.
      * crypto.static-iv               -- a zeroed/constant IV constructor.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    # ---- 1) hardcoded key material in text/config/source ----
    $textExt = @('.json','.xml','.config','.ini','.env','.yml','.yaml','.properties',
                 '.cs','.vb','.js','.ts','.ps1','.psm1','.conf','.cfg','.settings','.toml')
    # Allows an optional closing quote after the name (JSON "Key": "...") before the : or = separator.
    $rxKeyLit = [regex]'(?i)\b(aes|des|rijndael|tripledes|hmac|crypto|encrypt\w*|secret|master)?[ _]?(key|iv|salt|passphrase|secretkey)\b["'']?\s{0,3}[:=>]{1,2}\s{0,3}["'']?([A-Za-z0-9+/]{16,}={0,2})["'']?'

    $files = if ((Get-Item -LiteralPath $Path).PSIsContainer) {
        Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue
    } else { Get-Item -LiteralPath $Path }

    $seen = @{}
    $cap = 40; $n = 0
    foreach ($f in $files) {
        if ($n -ge $cap) { break }
        if ($f.Extension.ToLowerInvariant() -notin $textExt) { continue }
        if (Test-TcpkIsFrameworkFile $f.Name) { continue }
        if ($f.Name -match '(?i)\.(deps|runtimeconfig|nuspec)\.json$') { continue }
        $v = Read-TcpkStringViews -Path $f.FullName
        if (-not $v) { continue }
        foreach ($m in $rxKeyLit.Matches($v.Utf8)) {
            $val = $m.Groups[3].Value
            if ($val.Length -lt 16) { continue }
            if ($val -match '^(.)\1{6,}') { continue }
            if ($val -match '^[A-Za-z]+$') { continue }   # pure-alpha = PascalCase identifier, not key material
            if ($val -notmatch '[0-9]') { continue }      # real key material carries digits/base64
            if ($val -match '(?i)(your|example|change|placeholder|xxxx|sample|dummy)') { continue }
            $ent = Get-TcpkShannonEntropy -Text $val
            if ($ent -lt 3.2) { continue }                 # structured/low-entropy -> probably not a key
            $key = "$($f.FullName)::$($val.Substring(0,[Math]::Min(12,$val.Length)))"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $red = $val.Substring(0,4) + '...' + $val.Substring($val.Length-4) + " (len=$($val.Length))"
            New-TcpkFinding -Module 'static' -RuleId 'crypto.hardcoded-key-material' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Hardcoded crypto key/IV material in $($f.Name)" `
                -File $f.FullName -Evidence "$($m.Groups[2].Value)=$red" -Cwe @('CWE-321','CWE-798') `
                -Description 'A key/IV/salt appears to be assigned a hardcoded literal. A shipped symmetric key means every install shares it -- an attacker who extracts it can decrypt all protected data.' `
                -Fix 'Derive keys per-user from a server secret or DPAPI; never ship a static key/IV. Rotate the exposed value.'
            $n++
            if ($n -ge $cap) { break }
        }
    }

    # ---- 2) weak KDF / padding / static IV in first-party assemblies ----
    $markers = @(
        @{ id='weak-kdf';     needle='PasswordDeriveBytes'; sev='MEDIUM'; cwe='CWE-327';
           title='PasswordDeriveBytes (PBKDF1) key derivation';
           desc='PasswordDeriveBytes implements the obsolete PBKDF1. Use Rfc2898DeriveBytes (PBKDF2) with >= 100k iterations and a random salt.' }
        @{ id='weak-padding'; needle='PaddingMode.None'; sev='MEDIUM'; cwe='CWE-310';
           title='Block cipher with PaddingMode.None';
           desc='PaddingMode.None on a block cipher commonly indicates manual/zero padding, which enables padding/length attacks. Use PKCS7 with an authenticated mode (GCM).' }
    )
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if ($pe.Extension -notin '.dll','.exe') { continue }
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        if (Test-TcpkIsNativeNoise $pe.Name)   { continue }
        $text = Read-TcpkAllText -Path $pe.FullName
        if (-not $text) { continue }
        foreach ($mk in $markers) {
            if ($text.IndexOf($mk.needle, [StringComparison]::Ordinal) -ge 0) {
                New-TcpkFinding -Module 'static' -RuleId "crypto.$($mk.id)" `
                    -Severity $mk.sev -Confidence 'Inferred' `
                    -Title "$($mk.title) in $($pe.Name)" `
                    -File $pe.FullName -Evidence $mk.needle -Cwe @($mk.cwe) `
                    -Description $mk.desc `
                    -Fix 'Decompile the method to confirm the construction, then migrate to a modern authenticated scheme (AES-GCM + PBKDF2/Argon2).'
            }
        }

            # ---- crypto.rsa-pkcs1v15-encrypt ------------------------------------------
        # RSA encryption with PKCS#1 v1.5 padding enables a Bleichenbacher / adaptive
        # chosen-ciphertext oracle against any endpoint whose decryption error leaks.
        # Modern .NET defaults to OAEP; PKCS#1v1.5 has to be explicitly asked for by:
        #   * RSA.Encrypt(data, RSAEncryptionPadding.Pkcs1)
        #   * RSACryptoServiceProvider.Encrypt(data, fOAEP:false)  (managed API)
        #   * RSACryptoServiceProvider::Encrypt with a false operand at the fOAEP slot
        #     visible in IL. String scan of the shipped assembly text.
        $pkcs1Rx = @(
            '(?i)RSAEncryptionPadding\.Pkcs1\b',
            '(?is)\.Encrypt\s*\([^)]*?,\s*RSAEncryptionPadding\.Pkcs1\s*\)',
            '(?is)\.Encrypt\s*\([^)]*?,\s*(?:false|0)\s*\)\s*;.*?RSACryptoServiceProvider',
            '(?is)RSACryptoServiceProvider[^;\r\n]{0,200}\.Encrypt\s*\([^)]*?,\s*(?:false|0)\s*\)'
        )
        foreach ($rx in $pkcs1Rx) {
            $m = [regex]::Match($text, $rx)
            if ($m.Success) {
                New-TcpkFinding -Module 'static' -RuleId 'crypto.rsa-pkcs1v15-encrypt' `
                    -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title "RSA encryption with PKCS#1 v1.5 padding in $($pe.Name)" `
                    -File $pe.FullName -Evidence ($m.Value -replace '\s+',' ').Trim() `
                    -Cwe @('CWE-780','CWE-327') `
                    -Description ('The .NET managed code asks for RSA encryption with PKCS#1 v1.5 padding ' +
                        '(RSAEncryptionPadding.Pkcs1 or the legacy fOAEP:false argument on ' +
                        'RSACryptoServiceProvider.Encrypt). PKCS#1 v1.5 encryption is Bleichenbacher-attackable ' +
                        'against any endpoint that leaks decryption-error status; every implementation is ' +
                        'expected to move to OAEP for confidentiality. Inferred because the string match ' +
                        'does not prove the call site is reached in a real flow; the IL prover in ' +
                        'Get-TcpkCryptoVerdicts is authoritative when the call graph reaches the sink.') `
                    -Fix 'Switch to RSAEncryptionPadding.OaepSHA256 (or the fOAEP:true overload on RSACryptoServiceProvider). PKCS#1 v1.5 signatures are still acceptable for signature (with a strong hash); PKCS#1 v1.5 ENCRYPTION is not.'
                break
            }
        }

        # ---- crypto.password-hash-cost-low ---------------------------------------
        # BCrypt.Net-Next / BCrypt.Net: WorkFactor / BCryptWorkFactor parameter <= 10 (2025 floor is
        # 12). Argon2 (Konscious.Security.Cryptography.Argon2) memoryCost / MemorySize <= 8192 KB.
        # Scrypt (scrypt.net) cost N <= 16384 or (r < 8 and p < 1).
        $weakCostShapes = @(
            @{ Rx='(?is)(?:BCrypt(?:Net)?[^;\r\n]{0,60}\.HashPassword\s*\([^)]*?,\s*|WorkFactor\s*=\s*|BCryptWorkFactor\s*=\s*|new\s+BCryptOpenBSD[^;\r\n]{0,60}\.HashPassword\s*\([^)]*?,\s*)(\d{1,2})\b';
               Lib='BCrypt';   MaxOk=11 }
            @{ Rx='(?is)Argon2[a-zA-Z]*[^;\r\n]{0,200}\.MemorySize\s*=\s*(\d{2,7})\b';
               Lib='Argon2';   MaxOk=15360 }   # >= 15 MB is roughly the current floor
            @{ Rx='(?is)(?:scrypt|Scrypt)\.HashPasswordAsync?[^;\r\n]{0,200}?,\s*(\d{1,7})\s*,';
               Lib='scrypt N'; MaxOk=32767 }
        )
        foreach ($shape in $weakCostShapes) {
            $m = [regex]::Match($text, $shape.Rx)
            if (-not $m.Success) { continue }
            $val = 0
            for ($gi = 1; $gi -lt $m.Groups.Count; $gi++) {
                if ($m.Groups[$gi].Success -and $m.Groups[$gi].Value -match '^\d+$') { $val = [int]$m.Groups[$gi].Value; break }
            }
            if ($val -le 0) { continue }
            if ($val -gt $shape.MaxOk) { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.password-hash-cost-low' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "Password hash cost below the 2025 floor ($($shape.Lib)=$val) in $($pe.Name)" `
                -File $pe.FullName -Evidence ($m.Value -replace '\s+',' ').Trim() `
                -Cwe @('CWE-916','CWE-327') `
                -Description ("A $($shape.Lib) call in the shipped code uses a cost parameter of $val, at or " +
                    "below the widely-cited 2025 floor. That makes an offline attack on a stolen hash " +
                    "database dramatically cheaper (bcrypt cost 10 is roughly 100 hashes/s per GPU core; " +
                    "cost 12 is 25 hashes/s per GPU core, 4x slower). Inferred because the string match " +
                    "does not prove this specific call site is reached at password-setting time.") `
                -Fix ("Raise the cost to a modern floor: BCrypt WorkFactor >= 12, Argon2 MemorySize >= " +
                    "65536 (64 MB) with Iterations >= 3, scrypt N >= 131072. Re-hash existing passwords on " +
                    'next successful login.')
            break
        }

    # ---- crypto.iv-equals-key: two flavours -------------------------------------
        # a) Same variable/identifier assigned to both Key and IV within the same 512-char
        #    window: '.Key = X ... .IV = X' or '.IV = X ... .Key = X'. Catches C#, VB,
        #    PowerShell, F# and any other .NET language whose property-set syntax leaves
        #    literals in the IL text. Under AES-GCM this is nonce reuse (catastrophic);
        #    under CBC it collapses to a deterministic-encryption oracle because the same
        #    plaintext always encrypts to the same first block.
        $sameIdRx = '(?is)\.\s*Key\s*=\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[;\r\n].{0,512}?\.\s*IV\s*=\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[;\r\n]|\.\s*IV\s*=\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[;\r\n].{0,512}?\.\s*Key\s*=\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[;\r\n]'
        foreach ($m in [regex]::Matches($text, $sameIdRx)) {
            # Two branch-shapes: (Key first, IV second) captures groups 1+2, (IV first, Key
            # second) captures groups 3+4. Extract the pair whichever branch fired.
            $a = if ($m.Groups[1].Success -and $m.Groups[1].Value) { $m.Groups[1].Value } else { $m.Groups[4].Value }
            $b = if ($m.Groups[2].Success -and $m.Groups[2].Value) { $m.Groups[2].Value } else { $m.Groups[3].Value }
            if (-not $a -or -not $b) { continue }
            if ($a -ne $b) { continue }
            # Skip a common false-positive shape: '.Key = new byte[16]' + '.IV = new byte[16]'
            # would not reach here (the captured identifier would be 'new' - not a valid
            # C# identifier for a property assignment - and 'new' equals 'new' would still
            # fire). Reject 'new' explicitly.
            if ($a -in 'new','null','default') { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.iv-equals-key' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "IV = Key: same identifier '$a' assigned to both Key and IV in $($pe.Name)" `
                -File $pe.FullName -Evidence "Key = $a ... IV = $a (within 512 chars)" `
                -Cwe @('CWE-323','CWE-329','CWE-1204') `
                -Description ('The same identifier is assigned to both the Key and IV properties of a ' +
                    "symmetric cipher within a 512-char window. Under GCM (or any AEAD) this is nonce " +
                    'reuse and the CATASTROPHIC failure mode: the authentication key is recoverable ' +
                    "from two ciphertexts encrypted under the same (Key, IV) pair. Under CBC it collapses " +
                    "to a deterministic-encryption oracle - identical plaintext blocks always encrypt to " +
                    "identical ciphertext blocks. Inferred from a source-text match; TCPK has no IL " +
                    "check for IV = Key, so confirm in a decompiler that both setters take the same value.") `
                -Fix 'Generate a fresh random IV per encryption via RandomNumberGenerator.GetBytes and store it prepended to the ciphertext. Never derive IV = Key.'
            break   # one finding per PE is enough scope info; a real .NET codebase does not repeat this
        }
        # b) Same byte-array LITERAL near both Key and IV setters. Catches the shape
        #    'aes.Key = new byte[]{1,2,...16}; aes.IV = new byte[]{1,2,...16}' with the
        #    same content on both sides.
        $litRx = '(?is)\.\s*Key\s*=\s*new\s+[Bb]yte\s*\[\s*\]\s*\{([^}]{16,200})\}.{0,512}?\.\s*IV\s*=\s*new\s+[Bb]yte\s*\[\s*\]\s*\{([^}]{16,200})\}|\.\s*IV\s*=\s*new\s+[Bb]yte\s*\[\s*\]\s*\{([^}]{16,200})\}.{0,512}?\.\s*Key\s*=\s*new\s+[Bb]yte\s*\[\s*\]\s*\{([^}]{16,200})\}'
        foreach ($m in [regex]::Matches($text, $litRx)) {
            $x = if ($m.Groups[1].Success -and $m.Groups[1].Value) { $m.Groups[1].Value } else { $m.Groups[4].Value }
            $y = if ($m.Groups[2].Success -and $m.Groups[2].Value) { $m.Groups[2].Value } else { $m.Groups[3].Value }
            if (-not $x -or -not $y) { continue }
            # Normalise whitespace before comparing.
            $xn = ($x -replace '\s+','')
            $yn = ($y -replace '\s+','')
            if ($xn -ne $yn) { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.iv-equals-key' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "IV = Key (literal): the same byte-array is assigned to both in $($pe.Name)" `
                -File $pe.FullName -Evidence ("bytes[0..40]=" + $xn.Substring(0, [Math]::Min(40, $xn.Length)) + '...') `
                -Cwe @('CWE-323','CWE-329','CWE-1204') `
                -Description ('The same byte-array literal is assigned to both the Key and IV of a ' +
                    'symmetric cipher within a 512-char window. Deterministic-encryption / nonce-reuse ' +
                    'primitive; see the identifier-shape rule above for the failure mode under GCM vs CBC.') `
                -Fix 'Generate a fresh random IV per encryption via RandomNumberGenerator.GetBytes and store it prepended to the ciphertext. Never derive IV from the Key.'
            break
        }

        # ---- crypto.hardcoded-key-container: a named CSP/CNG container with a static name ----
        $kcRx = [regex]'(?is)KeyContainerName\s*=\s*"([^"\r\n]{1,128})"'
        $kcFirst = $kcRx.Match($text)
        if ($kcFirst.Success) {
            $cname = $kcFirst.Groups[1].Value
            New-TcpkFinding -Module 'static' -RuleId 'crypto.hardcoded-key-container' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Hardcoded key container name in $($pe.Name)" `
                -File $pe.FullName -Evidence "KeyContainerName = ""$cname""" -Cwe @('CWE-321','CWE-522') `
                -Description ('The assembly names a CSP/CNG key container with a static string. A user-level key container is openable by any process running as the same user, so a credential protected with this key is recoverable by any local code in that session. Inferred from a string match; Get-TcpkCryptoVerdicts proves it from IL when the call graph reaches the construction.') `
                -Fix 'Do not protect credentials with a fixed-name user key container. Use DPAPI with app entropy or the OS credential store, and set a restrictive container ACL (CryptoKeySecurity) if a container is unavoidable.'
        }

        # ---- crypto.user-key-store-no-acl: KeyContainerName with no ACL and no machine store ----
        foreach ($km in $kcRx.Matches($text)) {
            $wStart = [Math]::Max(0, $km.Index - 256)
            $w = $text.Substring($wStart, [Math]::Min(512, $text.Length - $wStart))
            if ($w -notmatch '(?i)CspParameters') { continue }
            if ($w -match '(?i)CryptoKeySecurity' -or $w -match '(?i)UseMachineKeyStore') { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.user-key-store-no-acl' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "User-profile key container with no ACL or machine store in $($pe.Name)" `
                -File $pe.FullName -Evidence 'CspParameters.KeyContainerName set; no CryptoKeySecurity or UseMachineKeyStore within 512 chars' -Cwe @('CWE-522') `
                -Description ('A CspParameters container sets KeyContainerName but neither an ACL (CryptoKeySecurity) nor CspProviderFlags.UseMachineKeyStore within a 512-char window. The key lands in the user profile with default permissions, so any process in the user session can open it. Inferred from a string match.') `
                -Fix 'Set CryptoKeySecurity to restrict the container ACL, or use the machine store where appropriate, and prefer DPAPI or the OS credential vault for credential protection.'
            break
        }

        # ---- crypto.local-key-credential-store: RSA encrypt/decrypt of credentials with a local key ----
        foreach ($rm in [regex]::Matches($text, '(?i)RSACryptoServiceProvider|RSA\.Create')) {
            $wStart = [Math]::Max(0, $rm.Index - 500)
            $w = $text.Substring($wStart, [Math]::Min(1000, $text.Length - $wStart))
            if ($w -notmatch '(?i)\b(Encrypt|Decrypt)\b') { continue }
            if ($w -notmatch '(?i)credential|password|passwd|secret') { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.local-key-credential-store' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Credentials encrypted with a locally-recoverable RSA key in $($pe.Name)" `
                -File $pe.FullName -Evidence 'RSA with Encrypt/Decrypt near credential/password/secret within 1000 chars' -Cwe @('CWE-522','CWE-693') `
                -Description ('RSACryptoServiceProvider or RSA.Create is used for Encrypt/Decrypt next to credential, password or secret names. If the private key lives in a user key container or on disk inside the same trust boundary, the encryption is reversible by any local code that can open the key, so it adds no local protection. Inferred from co-located string matches within a 1000-char window.') `
                -Fix 'Protect credentials with DPAPI (CurrentUser scope plus app entropy) or the OS credential vault, not an app-held RSA key. If asymmetric crypto is required, keep the private key off the client.'
            break
        }

        # ---- crypto.dpapi-currentuser-scope: DPAPI protect/unprotect scoped to the user session ----
        if ($text.IndexOf('ProtectedData', [StringComparison]::Ordinal) -ge 0 -and
            $text.IndexOf('DataProtectionScope', [StringComparison]::Ordinal) -ge 0) {
            New-TcpkFinding -Module 'static' -RuleId 'crypto.dpapi-currentuser-scope' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "DPAPI data protection scoped to the user session in $($pe.Name)" `
                -File $pe.FullName -Evidence 'ProtectedData with DataProtectionScope referenced; the CurrentUser scope value is an enum constant, not provable from strings (Get-TcpkCryptoVerdicts confirms it from IL)' -Cwe @('CWE-522','CWE-311') `
                -Description ('The assembly calls ProtectedData.Protect or Unprotect with a DataProtectionScope. Under DataProtectionScope.CurrentUser any process running as the same user can call Unprotect and recover the data, so the encryption is cosmetic against local code in that session. Same weakness class as a named user key container: encryption is cosmetic when every local process shares the decryption capability. Inferred from a string match; the scope is an enum compiled to a constant, so the IL prover reads ldc.i4.0 to confirm CurrentUser.') `
                -Fix 'Use DataProtectionScope.LocalMachine with ACLs on the ciphertext file, or use a per-install random key stored in a machine-level key container with explicit CryptoKeySecurity.'
        }

        # ---- crypto.cert-exportable-key: certificate loaded with an exportable private key ----
        foreach ($cm in [regex]::Matches($text, '(?i)X509Certificate2')) {
            $wStart = [Math]::Max(0, $cm.Index - 500)
            $w = $text.Substring($wStart, [Math]::Min(1000, $text.Length - $wStart))
            if ($w -notmatch '(?i)X509KeyStorageFlags\s*\.\s*Exportable' -and $w -notmatch '(?i)X509KeyStorageFlags\s*\)\s*4\b') { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.cert-exportable-key' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "Certificate loaded with an exportable private key in $($pe.Name)" `
                -File $pe.FullName -Evidence 'X509KeyStorageFlags.Exportable near an X509Certificate2 constructor within 500 chars' -Cwe @('CWE-522','CWE-320') `
                -Description ('An X509Certificate2 is constructed with X509KeyStorageFlags.Exportable. The private key then leaves the key store marked exportable, so any local process in the same context can call PrivateKey.ExportParameters(true) or ExportPkcs8PrivateKey and extract the key material. Inferred from a string match; Get-TcpkCryptoVerdicts proves the flag from IL (the 0x04 bit on the ldc.i4 fed to the constructor).') `
                -Fix 'Load certificates with X509KeyStorageFlags.MachineKeySet and without Exportable unless export is a business requirement. Store in the Windows Certificate Store with restricted ACLs.'
            break
        }

        # ---- crypto.exported-private-key-to-disk: a private key export co-located with a file write ----
        $expRx = '(?i)\b(?:ExportPkcs8PrivateKey|ExportEncryptedPkcs8PrivateKey|ExportRSAPrivateKey|ExportECPrivateKey|ExportPkcs8PrivateKeyPem|ExportRSAPrivateKeyPem|ExportECPrivateKeyPem|ExportCspBlob)\b|\bExportParameters\s*\(\s*true\b|\.Export\s*\(\s*X509ContentType\s*\.\s*(?:Pfx|Pkcs12)'
        $sinkRx = '(?i)\b(?:WriteAllBytes|WriteAllText|WriteAllLines|AppendAllText|AppendAllLines|FileStream|StreamWriter|BinaryWriter)\b|File\s*\.\s*(?:Create|Open\w*)'
        foreach ($em in [regex]::Matches($text, $expRx)) {
            $wStart = [Math]::Max(0, $em.Index - 500)
            $w = $text.Substring($wStart, [Math]::Min(1000, $text.Length - $wStart))
            if ($w -notmatch $sinkRx) { continue }
            New-TcpkFinding -Module 'static' -RuleId 'crypto.exported-private-key-to-disk' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Exported private key written to disk in $($pe.Name)" `
                -File $pe.FullName -Evidence 'A private-key export API is co-located with a file-write sink within 500 chars' -Cwe @('CWE-312','CWE-522') `
                -Description ('The assembly exports private key material (ExportPkcs8PrivateKey / ExportRSAPrivateKey / ExportCspBlob / ExportParameters(true) / Export(Pfx)) within 500 chars of a file-write sink (File.WriteAllBytes/WriteAllText, FileStream, StreamWriter). A private key written to disk in the clear is recoverable by any local process that can read the file. Inferred from co-located string matches; Get-TcpkCryptoVerdicts proves the inline case from IL where the export result is passed straight to the write.') `
                -Fix 'Do not write exported private key material to disk. Keep the key non-exportable in the Windows Certificate Store or a key container; if a file is unavoidable, encrypt it with a machine-scoped key (DPAPI LocalMachine) and restrict the file ACL.'
            break
        }

        # ---- secrets.hardcoded-oauth-client-secret: high-entropy literal near an OAuth endpoint ----
        # The named client_secret="literal" shape is the secrets.json rule; this is the complementary
        # signal: a string-heap literal (which is what an ldstr constant decodes to) sitting next to an
        # OAuth endpoint, entropy-gated so endpoint URLs and resource strings do not match.
        $oauthRx = '(?i)(/token|/authorize|/oauth|oauth2|openid[-_]?connect|\.well-known)'
        if ([regex]::IsMatch($text, $oauthRx)) {
            $litRx = '["'']([A-Za-z0-9\-_.+/=]{20,200})["'']'
            $done = $false
            foreach ($om in [regex]::Matches($text, $oauthRx)) {
                if ($done) { break }
                $wStart = [Math]::Max(0, $om.Index - 500)
                $w = $text.Substring($wStart, [Math]::Min(1000, $text.Length - $wStart))
                foreach ($lm in [regex]::Matches($w, $litRx)) {
                    $val = $lm.Groups[1].Value
                    if ($val -match '(?i)^(https?|ftp|www\.)' -or $val -match '/') { continue }   # a URL/path, not a secret
                    if ($val -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { continue }   # GUID = client/tenant id
                    if ($val -match '(?i)(example|your[-_]|placeholder|sample|dummy|changeme|redacted|xxxx)') { continue }
                    # the named client_secret= shape belongs to the secrets.json rule; skip it here
                    $pStart = [Math]::Max(0, $lm.Index - 24)
                    if ($w.Substring($pStart, $lm.Index - $pStart) -match '(?i)client[_]?(secret|id)') { continue }
                    if ((Get-TcpkShannonEntropy -Text $val) -lt 3.6) { continue }
                    $red = $val.Substring(0, [Math]::Min(6, $val.Length)) + '...' + " (len=$($val.Length))"
                    New-TcpkFinding -Module 'static' -RuleId 'secrets.hardcoded-oauth-client-secret' `
                        -Severity 'HIGH' -Confidence 'Inferred' `
                        -Title "High-entropy literal near an OAuth endpoint in $($pe.Name)" `
                        -File $pe.FullName -Evidence "literal near an OAuth endpoint: $red" -Cwe @('CWE-798','CWE-522') `
                        -Description ('A high-entropy string literal sits within 500 chars of an OAuth endpoint marker (/token, /authorize, oauth, openid-connect). That is the shape of an OAuth client secret hardcoded in the binary. Inferred from co-location and entropy, not a proven live credential; URLs, GUIDs (client/tenant ids) and placeholders are excluded.') `
                        -Fix 'Move OAuth client secrets to a secure vault or environment variable. For public clients (desktop/mobile apps), use PKCE with no client secret instead of a confidential client flow.'
                    $done = $true; break
                }
            }
        }

        # ---- 3) IL-PROVEN weak crypto (Confirmed): read the actual construction / constant ----
        # A source-string regex rarely survives compilation (a hardcoded key becomes a
        # newarr + InitializeArray; ECB becomes ldc.i4.2 + set_Mode). Reading the IL proves
        # the construct deterministically, so these are Confirmed (IL), not Inferred.
        foreach ($v in (Get-TcpkCryptoVerdicts -DllPath $pe.FullName)) {
            $meta = switch -Regex ($v.Kind) {
                'dpapi-currentuser-scope' { @{ cwe = @('CWE-522','CWE-311'); fix = 'Use DataProtectionScope.LocalMachine with ACLs on the ciphertext file, or use a per-install random key stored in a machine-level key container with explicit CryptoKeySecurity.' } }
                'cert-exportable-key' { @{ cwe = @('CWE-522','CWE-320'); fix = 'Load certificates with X509KeyStorageFlags.MachineKeySet and without Exportable unless export is a business requirement. Store in the Windows Certificate Store with restricted ACLs.' } }
                'exported-private-key-to-disk' { @{ cwe = @('CWE-312','CWE-522'); fix = 'Do not write exported private key material to disk. Keep the key non-exportable in the Windows Certificate Store or a key container; if a file is unavoidable, encrypt it with a machine-scoped key (DPAPI LocalMachine) and restrict the file ACL.' } }
                'hardcoded-key-container' { @{ cwe = @('CWE-321','CWE-522'); fix = 'Do not protect credentials with a fixed-name user key container. Use DPAPI with app entropy or the OS credential store; ACL the container (CryptoKeySecurity) if one is required.' } }
                'hardcoded-key$' { @{ cwe = @('CWE-321','CWE-798'); fix = 'Derive keys per-user (DPAPI / a server secret); never bake a symmetric key into the binary. Rotate the exposed key.' } }
                'hardcoded-iv'  { @{ cwe = @('CWE-329','CWE-1204'); fix = 'Generate a fresh random IV per encryption and store it with the ciphertext; never a static / all-zero IV.' } }
                'ecb-mode'      { @{ cwe = @('CWE-327'); fix = 'Use an authenticated mode (AES-GCM), or CBC with a random IV plus an HMAC; never ECB.' } }
                'weak-hash'     { @{ cwe = @('CWE-327','CWE-328'); fix = 'Use SHA-256+ for integrity and a real password hash (PBKDF2 / Argon2 / bcrypt) for passwords; never MD5 / SHA-1.' } }
                default         { @{ cwe = @('CWE-327'); fix = 'Replace with AES-GCM (authenticated); do not use DES / 3DES / RC2 / RC4.' } }
            }
            $ev = New-Object 'System.Collections.Generic.List[string]'
            $ev.Add($v.Reason); $ev.Add('')
            $ev.Add('LOCATION (open THIS assembly in ILSpy/dnSpy):')
            $ev.Add("  Assembly : $($v.Assembly)")
            $ev.Add("  Namespace: $($v.Namespace)")
            $ev.Add("  Type     : $($v.Type)")
            $ev.Add("  Method   : $($v.Method)")
            $ev.Add("  MD token : $($v.Token)")
            $ev.Add(''); $ev.Add('IL PROOF:'); $ev.Add($v.Il)
            New-TcpkFinding -Module 'static' -RuleId ('crypto.' + $v.Kind) `
                -Severity $v.Severity -Confidence 'Confirmed (IL)' `
                -Title "Weak crypto proven from IL: $($v.Type)::$($v.Method) in $($pe.Name)" `
                -File $pe.FullName -Evidence ($ev -join "`n") -Cwe $meta.cwe `
                -Description ("$($v.Reason) This is proven from the method IL (the construct and its constant argument are in the Evidence), not a string match.") `
                -Fix $meta.fix
        }
    }
}
