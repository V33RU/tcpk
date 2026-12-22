function Get-TcpkCryptoInventory {
<#
.SYNOPSIS
    Cryptographic bill-of-materials: which crypto primitives each managed binary references.

.DESCRIPTION
    An inventory, not a finding. It reads the managed-metadata TypeRef table of every
    managed PE under the path (via the same Cecil reader the decompiler uses) and reports
    which cryptographic types each assembly references. Because it reads the real TypeRef
    table rather than scanning bytes, a match means the assembly genuinely references that
    type -- no substring false positives on names like "Aes" or "RSA".

    This complements Test-TcpkCryptoMisuse (which judges WEAK choices and proves misuse
    through IL). This one makes no judgment: it is the full crypto surface, so an auditor
    sees every algorithm in use, including the safe ones, in one table. The Note column
    marks legacy/broken primitives (MD5, SHA-1, DES/3DES, RC2/RC4, PBKDF1) descriptively;
    it is an attribute of the algorithm, not a vulnerability claim about this call site.

    Native (unmanaged) PEs are skipped (no managed metadata). TLS/transport is out of
    scope here -- it has its own checks (Test-TcpkTls*).

.PARAMETER Path
    File or directory.

.OUTPUTS
    [pscustomobject] per (DLL, crypto type). NOT a [TcpkFinding].
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    # Category by referenced type Name. First match wins; order is specific-before-general.
    $cat = @(
        @{ Category = 'Key derivation';            Rx = '^(Rfc2898DeriveBytes|PasswordDeriveBytes|HKDF|Argon2|Scrypt|BCrypt|DeriveBytes|KeyDerivation)' }
        @{ Category = 'Message auth (MAC)';        Rx = '^(HMAC|KeyedHashAlgorithm|Poly1305|CMAC|GMAC)' }
        @{ Category = 'Hash';                      Rx = '^(MD5|SHA1|SHA256|SHA384|SHA512|SHA3|RIPEMD|HashAlgorithm|Blake)' }
        @{ Category = 'Symmetric cipher';          Rx = '^(Aes|Rijndael|TripleDES|DES|RC2|RC4|ChaCha20|Salsa20|SymmetricAlgorithm|Camellia)' }
        @{ Category = 'Asymmetric / key agreement';Rx = '^(RSA|DSA|ECDsa|ECDiffieHellman|DiffieHellman|ElGamal|Ed25519|Ed448|X25519|X448|Curve25519|AsymmetricAlgorithm)' }
        @{ Category = 'Random';                    Rx = '^(RandomNumberGenerator|RNGCryptoServiceProvider)' }
        @{ Category = 'Certificate / key store';   Rx = '^(X509|Cng|ProtectedData|ProtectedMemory|DpapiDataProtector|RSAParameters|PublicKey|PrivateKey|PemEncoding|CertificateRequest)' }
    )
    # Legacy / broken primitives (descriptive). HMAC-SHA1 is NOT weak as a MAC, so the HMAC*
    # names are deliberately excluded by requiring the hash/cipher name to start the string.
    $legacyRx = '^(MD5|SHA1|DES|TripleDES|RC2|RC4|PasswordDeriveBytes|RIPEMD|MD4|MD2)'

    # Plumbing in the crypto namespaces that is not itself a primitive: exceptions, OID lookups,
    # collections/enumerators, and config/stream/transform infrastructure. Dropping these keeps
    # the inventory a bill of algorithms and key/cert material, not a type dump.
    $skipRx = '(Exception|Collection|Enumerator)$|^(Oid|CryptoConfig|CryptoStream|CryptoStreamMode|ICryptoTransform|AsnEncodedData|OpenFlags|StoreName|StoreLocation|CspParameters|CspProviderFlags|KeyNumber)$'

    # The managed metadata reader (Mono.Cecil) is loaded lazily; without it there is no TypeRef
    # table to read, so return nothing rather than report an empty crypto surface as fact.
    if (-not (Test-TcpkCecilAvailable)) { return }
    $rp = New-Object Mono.Cecil.ReaderParameters; $rp.InMemory = $true

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        $asm = $null
        try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($pe.FullName, $rp) } catch { $asm = $null }
        if (-not $asm) { continue }   # native PE or unreadable managed metadata

        $refs = $null
        try { $refs = $asm.MainModule.GetTypeReferences() } catch { $refs = $null }
        if (-not $refs) { try { $asm.Dispose() } catch { }; continue }

        $seen = @{}
        foreach ($tr in $refs) {
            $ns = "$($tr.Namespace)"
            $name = "$($tr.Name)"
            if (-not $name) { continue }
            # Accept only types in a cryptography namespace. This is what removes the ambiguity:
            # "DES" inside System.Security.Cryptography is the cipher; "DES" elsewhere is not here.
            $isCryptoNs = ($ns -like 'System.Security.Cryptography*') -or
                          ($ns -like 'Org.BouncyCastle*') -or
                          ($ns -like 'NSec.Cryptography*') -or
                          ($ns -like 'Sodium*') -or
                          ($ns -like 'Chaos.NaCl*') -or
                          ($ns -like 'Konscious.Security.Cryptography*')
            if (-not $isCryptoNs) { continue }
            if ($name -match $skipRx) { continue }

            $category = 'Other crypto'
            foreach ($c in $cat) { if ($name -match $c.Rx) { $category = $c.Category; break } }

            $note = if ($name -match $legacyRx) { 'legacy/broken primitive' } else { '' }
            $full = if ($ns) { "$ns.$name" } else { $name }
            if ($seen.ContainsKey($full)) { continue }
            $seen[$full] = $true

            [pscustomobject]@{
                DLL       = $pe.Name
                Category  = $category
                Algorithm = $name
                Type      = $full
                Note      = $note
                Path      = $pe.FullName
            }
        }
        try { $asm.Dispose() } catch { }
    }
}
