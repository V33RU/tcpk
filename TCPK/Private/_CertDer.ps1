# Certificate helpers for shipped cert files: split a PEM bundle, walk each certificate's DER
# and hash it. Plain PowerShell and BCL only, so it runs on Windows PowerShell 5.1 without
# openssl. .NET Framework has no ExportSubjectPublicKeyInfo, so the SPKI bytes are located by
# walking the structure (RFC 5280):
#
#   Certificate    ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
#   tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer,
#                                 validity, subject, subjectPublicKeyInfo,
#                                 [1] issuerUID OPTIONAL, [2] subjectUID OPTIONAL,
#                                 [3] extensions OPTIONAL }
#
# The cert hash is SHA-256 over the DER of the whole Certificate (what crt.sh, openssl and the
# Windows UI call the SHA-256 fingerprint). The SPKI hash is SHA-256 over the DER of the
# subjectPublicKeyInfo element, tag and length included (what Go, Chrome CRLSets and the
# Windows Disallowed CTL block on).

$script:TcpkDistrustedCa = $null

# One TLV at $Offset, bounded by $Limit. Throws on anything malformed so the caller can say
# which certificate could not be read instead of matching against half-parsed bytes.
function Read-TcpkDerTlv {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Bytes, [Parameter(Mandatory)][int]$Offset, [int]$Limit = -1)
    if ($Limit -lt 0 -or $Limit -gt $Bytes.Length) { $Limit = $Bytes.Length }
    if ($Offset + 2 -gt $Limit) { throw "DER: truncated header at offset $Offset" }
    $tag = [int]$Bytes[$Offset]
    if (($tag -band 0x1F) -eq 0x1F) { throw "DER: multi-byte tag at offset $Offset is not used by X.509" }
    $first = [int]$Bytes[$Offset + 1]
    $pos = $Offset + 2
    if ($first -lt 0x80) {
        $len = [long]$first
    } elseif ($first -eq 0x80) {
        throw "DER: indefinite length at offset $Offset is not DER"
    } else {
        $n = $first -band 0x7F
        if ($n -gt 4) { throw "DER: $n-byte length at offset $Offset is too large" }
        if ($pos + $n -gt $Limit) { throw "DER: truncated length at offset $Offset" }
        $len = [long]0
        for ($i = 0; $i -lt $n; $i++) { $len = ($len * 256) + [int]$Bytes[$pos + $i] }
        $pos += $n
    }
    $end = [long]$pos + $len
    if ($end -gt $Limit) { throw "DER: element at offset $Offset runs past its container ($end > $Limit)" }
    [pscustomobject]@{ Tag = $tag; Offset = $Offset; ValueOffset = $pos; Length = [int]$len; End = [int]$end }
}

# The TLVs directly inside a constructed element.
function Get-TcpkDerChildren {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Bytes, [Parameter(Mandatory)]$Tlv)
    $list = New-Object 'System.Collections.Generic.List[object]'
    $p = $Tlv.ValueOffset
    while ($p -lt $Tlv.End) {
        $c = Read-TcpkDerTlv -Bytes $Bytes -Offset $p -Limit $Tlv.End
        $list.Add($c)
        $p = $c.End
    }
    return ,$list
}

function Get-TcpkDerSlice {
    param([byte[]]$Bytes, [int]$Offset, [int]$Count)
    $out = New-Object byte[] $Count
    [Array]::Copy($Bytes, $Offset, $out, 0, $Count)
    return ,$out
}

function ConvertTo-TcpkHexString {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return '' }
    return ([BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Get-TcpkSha256Hex {
    param([byte[]]$Bytes, [int]$Offset, [int]$Count)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (ConvertTo-TcpkHexString -Bytes ($sha.ComputeHash($Bytes, $Offset, $Count))) }
    finally { $sha.Dispose() }
}

# Dotted OID text from an OBJECT IDENTIFIER value.
function ConvertFrom-TcpkDerOid {
    param([byte[]]$Bytes, $Tlv)
    if ($Tlv.Tag -ne 0x06 -or $Tlv.Length -lt 1) { throw "DER: expected an OBJECT IDENTIFIER at offset $($Tlv.Offset)" }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $v = [long]0
    $firstDone = $false
    for ($i = $Tlv.ValueOffset; $i -lt $Tlv.End; $i++) {
        $b = [int]$Bytes[$i]
        $v = ($v * 128) + ($b -band 0x7F)
        if (($b -band 0x80) -ne 0) { continue }
        if (-not $firstDone) {
            if ($v -lt 40) { $parts.Add('0'); $parts.Add("$v") }
            elseif ($v -lt 80) { $parts.Add('1'); $parts.Add("$($v - 40)") }
            else { $parts.Add('2'); $parts.Add("$($v - 80)") }
            $firstDone = $true
        } else {
            $parts.Add("$v")
        }
        $v = 0
    }
    return ($parts -join '.')
}

function ConvertTo-TcpkDnText {
    param([byte[]]$Bytes, $Tlv)
    $raw = Get-TcpkDerSlice -Bytes $Bytes -Offset $Tlv.Offset -Count ($Tlv.End - $Tlv.Offset)
    try {
        return ([System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($raw)).Name
    } catch {
        return "(name not decodable: $($_.Exception.Message))"
    }
}

function Test-TcpkDerRangeEqual {
    param([byte[]]$Bytes, $A, $B)
    $la = $A.End - $A.Offset
    if ($la -ne ($B.End - $B.Offset)) { return $false }
    for ($i = 0; $i -lt $la; $i++) {
        if ($Bytes[$A.Offset + $i] -ne $Bytes[$B.Offset + $i]) { return $false }
    }
    return $true
}

# basicConstraints (2.5.29.19) from the [3] extensions element. Returns $null when the
# certificate has no basicConstraints, otherwise the cA flag.
function Get-TcpkDerBasicConstraintsCa {
    param([byte[]]$Bytes, $ExtensionsTlv)
    $seq = Get-TcpkDerChildren -Bytes $Bytes -Tlv $ExtensionsTlv
    if ($seq.Count -ne 1 -or $seq[0].Tag -ne 0x30) { throw 'DER: [3] extensions does not hold one SEQUENCE' }
    foreach ($ext in (Get-TcpkDerChildren -Bytes $Bytes -Tlv $seq[0])) {
        $parts = Get-TcpkDerChildren -Bytes $Bytes -Tlv $ext
        if ($parts.Count -lt 2) { throw "DER: extension at offset $($ext.Offset) is too short" }
        if ((ConvertFrom-TcpkDerOid -Bytes $Bytes -Tlv $parts[0]) -ne '2.5.29.19') { continue }
        $octets = $parts[$parts.Count - 1]
        if ($octets.Tag -ne 0x04) { throw 'DER: basicConstraints value is not an OCTET STRING' }
        $bc = Read-TcpkDerTlv -Bytes $Bytes -Offset $octets.ValueOffset -Limit $octets.End
        $inner = Get-TcpkDerChildren -Bytes $Bytes -Tlv $bc
        if ($inner.Count -gt 0 -and $inner[0].Tag -eq 0x01 -and $inner[0].Length -eq 1) {
            return ($Bytes[$inner[0].ValueOffset] -ne 0)
        }
        return $false
    }
    return $null
}

# Extended key usage OIDs the OpenSSL trust settings are judged against.
$script:TcpkEkuOid = [ordered]@{
    serverAuth      = '1.3.6.1.5.5.7.3.1'
    clientAuth      = '1.3.6.1.5.5.7.3.2'
    codeSigning     = '1.3.6.1.5.5.7.3.3'
    emailProtection = '1.3.6.1.5.5.7.3.4'
}
$script:TcpkAnyEkuOid = '2.5.29.37.0'

function ConvertTo-TcpkEkuName {
    param([string]$Oid)
    if ($Oid -eq $script:TcpkAnyEkuOid) { return 'anyExtendedKeyUsage' }
    foreach ($k in $script:TcpkEkuOid.Keys) { if ($script:TcpkEkuOid[$k] -eq $Oid) { return $k } }
    return $Oid
}

<#
.SYNOPSIS
    The OpenSSL trust settings (X509_CERT_AUX) that follow the certificate in a TRUSTED
    CERTIFICATE block.

.DESCRIPTION
    SEQUENCE { trust SEQUENCE OF OID OPTIONAL, reject [0] SEQUENCE OF OID OPTIONAL,
               alias UTF8String OPTIONAL, keyid OCTET STRING OPTIONAL, other [1] OPTIONAL }
    Trust and Reject are $null when absent and an empty array when present but empty, since
    OpenSSL treats an empty trust list differently from none. OpenSSL refuses to load the
    whole file when these bytes do not decode, so anything malformed throws.
#>
function Read-TcpkCertAux {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Bytes, [Parameter(Mandatory)][int]$Offset)
    $aux = Read-TcpkDerTlv -Bytes $Bytes -Offset $Offset
    if ($aux.Tag -ne 0x30) { throw "DER: trust settings at offset $Offset are not a SEQUENCE" }
    $order = @(0x30, 0xA0, 0x0C, 0x04, 0xA1)
    $next = 0
    $trust = $null; $reject = $null; $alias = $null
    foreach ($el in (Get-TcpkDerChildren -Bytes $Bytes -Tlv $aux)) {
        $pos = [Array]::IndexOf([int[]]$order, [int]$el.Tag)
        if ($pos -lt $next) { throw ('DER: unexpected element (tag 0x{0:X2}) in trust settings at offset {1}' -f $el.Tag, $el.Offset) }
        $next = $pos + 1
        if ($el.Tag -eq 0x30 -or $el.Tag -eq 0xA0) {
            $oids = @(foreach ($o in (Get-TcpkDerChildren -Bytes $Bytes -Tlv $el)) { ConvertFrom-TcpkDerOid -Bytes $Bytes -Tlv $o })
            if ($el.Tag -eq 0x30) { $trust = $oids } else { $reject = $oids }
        } elseif ($el.Tag -eq 0x0C) {
            $alias = [Text.Encoding]::UTF8.GetString($Bytes, $el.ValueOffset, $el.Length)
        }
    }
    [pscustomobject]@{ Trust = $trust; Reject = $reject; Alias = $alias }
}

<#
.SYNOPSIS
    Walk one DER certificate and return its hashes and the fields the cert checks need.
    Throws when the bytes are not an X.509 certificate.

.DESCRIPTION
    -Trusted reads the OpenSSL trust settings after the certificate (TRUSTED CERTIFICATE
    armour). Without it, bytes after the certificate are ignored, as OpenSSL ignores them
    for the other armours and for DER.
#>
function Get-TcpkCertDerInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Der, [switch]$Trusted)
    $cert = Read-TcpkDerTlv -Bytes $Der -Offset 0
    if ($cert.Tag -ne 0x30) { throw 'DER: certificate is not a SEQUENCE' }
    $top = Get-TcpkDerChildren -Bytes $Der -Tlv $cert
    if ($top.Count -ne 3 -or $top[0].Tag -ne 0x30) { throw 'DER: not an X.509 certificate (want tbsCertificate, signatureAlgorithm, signatureValue)' }
    $tbs = Get-TcpkDerChildren -Bytes $Der -Tlv $top[0]
    $i = 0
    if ($tbs.Count -gt 0 -and $tbs[0].Tag -eq 0xA0) { $i = 1 }
    if ($tbs.Count -lt ($i + 6)) { throw 'DER: tbsCertificate has too few elements' }
    $serial = $tbs[$i]; $issuer = $tbs[$i + 2]; $subject = $tbs[$i + 4]; $spki = $tbs[$i + 5]
    if ($serial.Tag -ne 0x02) { throw 'DER: serialNumber is not an INTEGER' }
    foreach ($t in @($tbs[$i + 1], $issuer, $tbs[$i + 3], $subject, $spki)) {
        if ($t.Tag -ne 0x30) { throw "DER: tbsCertificate element at offset $($t.Offset) is not a SEQUENCE" }
    }

    $spkiParts = Get-TcpkDerChildren -Bytes $Der -Tlv $spki
    if ($spkiParts.Count -ne 2 -or $spkiParts[0].Tag -ne 0x30) { throw 'DER: subjectPublicKeyInfo is malformed' }
    $algParts = Get-TcpkDerChildren -Bytes $Der -Tlv $spkiParts[0]
    $keyOid = ConvertFrom-TcpkDerOid -Bytes $Der -Tlv $algParts[0]

    $basicCa = $null
    for ($k = $i + 6; $k -lt $tbs.Count; $k++) {
        if ($tbs[$k].Tag -eq 0xA3) { $basicCa = Get-TcpkDerBasicConstraintsCa -Bytes $Der -ExtensionsTlv $tbs[$k] }
    }
    $selfIssued = Test-TcpkDerRangeEqual -Bytes $Der -A $issuer -B $subject
    # A v1 root has no extensions; a self-issued certificate with no basicConstraints is
    # treated as a CA, which is how every TLS stack treats a v1 trust anchor.
    $isCa = if ($null -ne $basicCa) { [bool]$basicCa } else { $selfIssued }

    $serialBytes = Get-TcpkDerSlice -Bytes $Der -Offset $serial.ValueOffset -Count $serial.Length
    $serialHex = (ConvertTo-TcpkHexString $serialBytes).ToUpperInvariant()
    if ($serialHex.Length -gt 2 -and $serialHex.StartsWith('00')) { $serialHex = $serialHex.Substring(2) }

    # Plain assignments: an empty trust list must stay an empty array, and a $( ) or a
    # pipeline would turn it into $null (no list), which OpenSSL treats differently.
    $aux = $null; $auxTrust = $null; $auxReject = $null; $auxAlias = $null
    if ($Trusted -and $Der.Length -gt $cert.End) {
        try { $aux = Read-TcpkCertAux -Bytes $Der -Offset $cert.End }
        catch { throw "trust settings after the certificate do not decode, so OpenSSL would not load this file: $($_.Exception.Message)" }
        $auxTrust = $aux.Trust; $auxReject = $aux.Reject; $auxAlias = $aux.Alias
    }

    [pscustomobject]@{
        CertSha256    = Get-TcpkSha256Hex -Bytes $Der -Offset 0 -Count $cert.End
        SpkiSha256    = Get-TcpkSha256Hex -Bytes $Der -Offset $spki.Offset -Count ($spki.End - $spki.Offset)
        Serial        = $serialHex
        Subject       = ConvertTo-TcpkDnText -Bytes $Der -Tlv $subject
        Issuer        = ConvertTo-TcpkDnText -Bytes $Der -Tlv $issuer
        SelfIssued    = $selfIssued
        IsCa          = $isCa
        KeyAlgOid     = $keyOid
        CertLength    = $cert.End
        TrailingBytes = $Der.Length - $cert.End
        HasAux        = ($null -ne $aux)
        AuxTrust      = $auxTrust
        AuxReject     = $auxReject
        AuxAlias      = $auxAlias
    }
}

<#
.SYNOPSIS
    OpenSSL's trust decision for one purpose from a certificate's trust settings:
    'rejected', 'trusted', or 'default' when the settings say nothing (a plain certificate).

.DESCRIPTION
    Mirrors obj_trust in OpenSSL crypto/x509/x509_trust.c as called for the SSL client,
    SSL server, S/MIME and object signing trust ids: a reject entry for the purpose or for
    anyExtendedKeyUsage wins; a trust list that names neither is a reject too, also when it
    is empty. Checked with 'openssl verify -purpose sslserver' against -addtrust and
    -addreject variants of a lab root.
#>
function Get-TcpkCertTrustVerdict {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$PurposeOid)
    if (-not $Info.HasAux) { return 'default' }
    $any = $script:TcpkAnyEkuOid
    $rej = $Info.AuxReject
    if ($null -ne $rej -and (@($rej) -contains $PurposeOid -or @($rej) -contains $any)) { return 'rejected' }
    $tr = $Info.AuxTrust
    if ($null -ne $tr) {
        if (@($tr) -contains $PurposeOid -or @($tr) -contains $any) { return 'trusted' }
        return 'rejected'
    }
    return 'default'
}

# The purposes (serverAuth, clientAuth, codeSigning, emailProtection) OpenSSL refuses this
# certificate for. Empty for a plain certificate.
function Get-TcpkCertRejectedPurposes {
    param([Parameter(Mandatory)]$Info)
    @(foreach ($k in $script:TcpkEkuOid.Keys) {
        if ((Get-TcpkCertTrustVerdict -Info $Info -PurposeOid $script:TcpkEkuOid[$k]) -eq 'rejected') { $k }
    })
}

# True when the trust settings make OpenSSL refuse the certificate for every purpose: an
# explicit distrust entry. Such a certificate is not a trust anchor of the file.
function Test-TcpkCertDistrustEntry {
    param([Parameter(Mandatory)]$Info)
    if (-not $Info.HasAux) { return $false }
    return (@(Get-TcpkCertRejectedPurposes -Info $Info).Count -eq $script:TcpkEkuOid.Count)
}

# Evidence text for the trust settings, or '' for a plain certificate.
function Format-TcpkCertTrust {
    param([Parameter(Mandatory)]$Info)
    if (-not $Info.HasAux) { return '' }
    $t = if ($null -eq $Info.AuxTrust) { 'none' } else { '[' + (@($Info.AuxTrust | ForEach-Object { ConvertTo-TcpkEkuName $_ }) -join ', ') + ']' }
    $r = if ($null -eq $Info.AuxReject) { 'none' } else { '[' + (@($Info.AuxReject | ForEach-Object { ConvertTo-TcpkEkuName $_ }) -join ', ') + ']' }
    $s = "OpenSSL trust settings: trust=$t, reject=$r"
    if ($Info.AuxAlias) { $s += ", alias='$($Info.AuxAlias)'" }
    return $s
}

# Certificate DER as a single CERTIFICATE PEM block, for openssl on stdin.
function ConvertTo-TcpkCertPem {
    param([Parameter(Mandatory)][byte[]]$Der, [int]$Count = -1)
    if ($Count -lt 0 -or $Count -gt $Der.Length) { $Count = $Der.Length }
    $b64 = [Convert]::ToBase64String($Der, 0, $Count)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return ("-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----`n")
}

<#
.SYNOPSIS
    The certificates inside a PKCS#7 SignedData (a .p7b / .p7c certificate container), as
    DER byte arrays in order. Throws when the bytes are not one.

.DESCRIPTION
    ContentInfo ::= SEQUENCE { contentType OID (1.2.840.113549.1.7.2), [0] EXPLICIT SignedData }
    SignedData  ::= SEQUENCE { version, digestAlgorithms SET, encapContentInfo SEQUENCE,
                               [0] IMPLICIT certificates OPTIONAL, [1] crls OPTIONAL, signerInfos }
    Only plain X.509 certificates (a SEQUENCE in the certificates set) are returned.
#>
function Get-TcpkPkcs7CertDers {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Der)
    $ci = Read-TcpkDerTlv -Bytes $Der -Offset 0
    if ($ci.Tag -ne 0x30) { throw 'DER: PKCS#7 ContentInfo is not a SEQUENCE' }
    $parts = Get-TcpkDerChildren -Bytes $Der -Tlv $ci
    if ($parts.Count -lt 2 -or $parts[0].Tag -ne 0x06) { throw 'DER: not a PKCS#7 ContentInfo' }
    $type = ConvertFrom-TcpkDerOid -Bytes $Der -Tlv $parts[0]
    if ($type -ne '1.2.840.113549.1.7.2') { throw "DER: PKCS#7 content type $type is not signedData" }
    if ($parts[1].Tag -ne 0xA0) { throw 'DER: PKCS#7 signedData has no content' }
    $sdWrap = Get-TcpkDerChildren -Bytes $Der -Tlv $parts[1]
    if ($sdWrap.Count -ne 1 -or $sdWrap[0].Tag -ne 0x30) { throw 'DER: PKCS#7 SignedData is not a SEQUENCE' }
    $sd = Get-TcpkDerChildren -Bytes $Der -Tlv $sdWrap[0]
    if ($sd.Count -lt 4 -or $sd[0].Tag -ne 0x02 -or $sd[1].Tag -ne 0x31 -or $sd[2].Tag -ne 0x30) { throw 'DER: PKCS#7 SignedData is malformed' }
    $out = New-Object 'System.Collections.Generic.List[object]'
    if ($sd[3].Tag -eq 0xA0) {
        foreach ($c in (Get-TcpkDerChildren -Bytes $Der -Tlv $sd[3])) {
            if ($c.Tag -ne 0x30) { continue }
            $out.Add((Get-TcpkDerSlice -Bytes $Der -Offset $c.Offset -Count ($c.End - $c.Offset)))
        }
    }
    return ,$out
}

<#
.SYNOPSIS
    Every certificate block in a PEM text, in file order, decoded to DER. Index is 1-based.
    A block that does not decode carries Error and a null Der.

.DESCRIPTION
    Takes the three armours OpenSSL reads as a certificate: CERTIFICATE, TRUSTED CERTIFICATE
    (OpenSSL trusted-certificate format, used by ca-bundle.trust.crt style files; the DER is
    the certificate followed by trust settings) and the old X509 CERTIFICATE. Armour says which.
    A PKCS7 block (a certificate container) gives one entry per certificate inside it, with
    Armour 'PKCS7'.
#>
function Split-TcpkPemCertificates {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # The END line must repeat the armour of its BEGIN line.
    $rx = [regex]'(?s)-----BEGIN (?<a>(?:TRUSTED |X509 )?CERTIFICATE|PKCS7)-----(?<b>.*?)-----END \k<a>-----'
    $n = 0
    foreach ($m in $rx.Matches($Text)) {
        $armour = $m.Groups['a'].Value
        $der = $null; $err = $null
        try { $der = [Convert]::FromBase64String(($m.Groups['b'].Value -replace '\s', '')) }
        catch { $err = "base64 decode failed: $($_.Exception.Message)" }
        # An empty block decodes to zero bytes without an exception.
        if (-not $err -and ($null -eq $der -or $der.Length -eq 0)) { $der = $null; $err = "empty $armour block (no base64 body)" }
        if ($armour -eq 'PKCS7' -and -not $err) {
            $inner = $null
            try { $inner = Get-TcpkPkcs7CertDers -Der $der } catch { $err = "PKCS7 block does not decode: $($_.Exception.Message)" }
            if (-not $err) {
                foreach ($d in $inner) { $n++; [pscustomobject]@{ Index = $n; Armour = $armour; Pem = $null; Der = $d; Error = $null } }
                continue
            }
            $der = $null
        }
        $n++
        [pscustomobject]@{ Index = $n; Armour = $armour; Pem = $m.Value; Der = $der; Error = $err }
    }
}

<#
.SYNOPSIS
    Load TCPK\Data\distrusted-ca.json once and index it by cert SHA-256 and SPKI SHA-256.
    Throws when the file is missing or unreadable; the caller registers the gap.
#>
function Get-TcpkDistrustedCaList {
    [CmdletBinding()] param([switch]$Force)
    if ($script:TcpkDistrustedCa -and -not $Force) { return $script:TcpkDistrustedCa }
    $path = Join-Path (Join-Path $script:TcpkRoot 'Data') 'distrusted-ca.json'
    $doc = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $byCert = @{}; $bySpki = @{}
    $groups = @(
        @{ Kind = 'compromised-key'; Items = @($doc.compromisedKeys) }
        @{ Kind = 'removed-root';    Items = @($doc.removedRoots) }
    )
    foreach ($g in $groups) {
        foreach ($e in $g.Items) {
            $rec = [pscustomobject]@{ Kind = $g.Kind; Entry = $e }
            foreach ($on in @($e.matchOn)) {
                if ($on -eq 'certSha256' -and $e.certSha256) { $byCert["$($e.certSha256)".ToLowerInvariant()] = $rec }
                elseif ($on -eq 'spkiSha256' -and $e.spkiSha256) { $bySpki["$($e.spkiSha256)".ToLowerInvariant()] = $rec }
            }
        }
    }
    if ($byCert.Count -eq 0) { throw "distrusted-CA list has no certSha256 entries: $path" }
    $script:TcpkDistrustedCa = [pscustomobject]@{
        Path = $path; AsOf = "$($doc.asOf)"; Incident = $doc.incident; ByCert = $byCert; BySpki = $bySpki
    }
    return $script:TcpkDistrustedCa
}

<#
.SYNOPSIS
    What a certificate matches in the distrusted-CA list: one record per kind
    (compromised-key, removed-root), so a Sectigo cross-sign that matches its own cert hash
    and the original intermediate's SPKI hash is one hit, not two. Entry is the entry named
    in the finding: the cert-hash match when there is one, since that is the exact
    certificate. Matches lists every field that matched and the entry it matched.
#>
function Find-TcpkDistrustedCaMatch {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Info, [Parameter(Mandatory)]$List)
    $hits = [ordered]@{}
    $probes = @(
        @{ On = 'certSha256'; Hash = "$($Info.CertSha256)"; Map = $List.ByCert }
        @{ On = 'spkiSha256'; Hash = "$($Info.SpkiSha256)"; Map = $List.BySpki }
    )
    foreach ($p in $probes) {
        if (-not $p.Hash -or -not $p.Map.ContainsKey($p.Hash)) { continue }
        $rec = $p.Map[$p.Hash]
        if (-not $hits.Contains($rec.Kind)) {
            $hits[$rec.Kind] = [pscustomobject]@{ Kind = $rec.Kind; Entry = $rec.Entry; Matches = New-Object 'System.Collections.Generic.List[object]' }
        }
        $hits[$rec.Kind].Matches.Add([pscustomobject]@{ On = $p.On; Hash = $p.Hash; Entry = $rec.Entry })
    }
    foreach ($v in $hits.Values) { $v }
}

# Evidence text for one distrusted-CA hit: each matched field with its hash and the list
# entry it matched, including whether TCPK recomputed that entry and where it comes from.
function Format-TcpkDistrustMatches {
    param([Parameter(Mandatory)]$Hit)
    $parts = foreach ($m in $Hit.Matches) {
        $e = $m.Entry
        "$($m.On)=$($m.Hash) -> ListEntry='$($e.name)' (kind=$($e.kind), verified=$($e.verified), source=$($e.source), $($e.date))"
    }
    return (@($parts) -join '; ')
}

# ---- Shipped cert file helpers for Test-TcpkCertBundle ------------------------------------

# Files above this size are not read. The old 256 KB cap silently dropped certifi's
# cacert.pem (about 290 KB); real trust bundles stay far below this one, and a file that is
# skipped is recorded as a scan gap instead of vanishing.
$script:TcpkCertFileMaxBytes = 16MB

# Scan-gap kinds used here: 'Unreadable' when the file or folder could not be read (ACL,
# lock), 'ViewCapped' when a file was not read because it is above the size cap. The coverage
# report words ViewCapped as text that hit its ceiling, so the caller also names each such
# file in a cert.parse-skipped INFO finding as not read at all. Certificates that were read
# but could not be parsed are not a coverage gap; the caller lists them in a
# cert.parse-skipped INFO finding instead.
function Register-TcpkCertSkip {
    param([Parameter(Mandatory)][ValidateSet('Unreadable', 'ViewCapped')][string]$Kind, [Parameter(Mandatory)][string]$ItemPath)
    Write-Verbose "Test-TcpkCertBundle: not evaluated ($Kind): $ItemPath"
    try { Add-TcpkScanSkip -Kind $Kind -ItemPath $ItemPath }
    catch { Write-Warning "Test-TcpkCertBundle: could not record a scan gap for '$ItemPath': $($_.Exception.Message)" }
}

<#
.SYNOPSIS
    The certificates in one shipped file, each with its parsed DER info (Info) and its DER
    (Der) or the reason it could not be read (Error). PEM blocks first; a .cer/.crt/.der/
    .p7b/.p7c without PEM armour is tried as a DER certificate, then as a DER PKCS#7.

.DESCRIPTION
    A PEM certificate block that does not parse is returned with its Error, since the armour
    says it is a certificate. Raw DER carries no such label: .der/.cer/.crt files also hold
    public keys, PKCS#8 keys and CRLs. So a raw DER file that is neither a certificate nor a
    PKCS#7 is left out with a verbose note, not reported as a broken certificate. A .p7b or
    .p7c is a PKCS#7 by name, so one that does not decode is returned with its Error.
#>
function Get-TcpkCertFileEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.IO.FileInfo]$File, [AllowEmptyString()][string]$Text)
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($b in @(Split-TcpkPemCertificates -Text "$Text")) {
        $info = $null; $err = $b.Error
        if ($b.Der -and $b.Der.Length -gt 0) {
            try { $info = Get-TcpkCertDerInfo -Der $b.Der -Trusted:($b.Armour -eq 'TRUSTED CERTIFICATE') } catch { $err = "$($_.Exception.Message)" }
        } elseif (-not $err) {
            $err = 'no certificate data in the block'
        }
        $out.Add([pscustomobject]@{ Index = $b.Index; Armour = $b.Armour; Pem = $b.Pem; Der = $b.Der; Info = $info; Error = $err })
    }
    $ext = $File.Extension.ToLowerInvariant()
    if ($out.Count -gt 0 -or $ext -notin '.cer', '.crt', '.der', '.p7b', '.p7c') { return $out }

    $bytes = $null
    try { $bytes = [IO.File]::ReadAllBytes($File.FullName) }
    catch {
        $out.Add([pscustomobject]@{ Index = 1; Armour = $null; Pem = $null; Der = $null; Info = $null; Error = "read failed: $($_.Exception.Message)" })
        return $out
    }
    $isP7Name = $ext -in '.p7b', '.p7c'
    if ($bytes.Length -lt 2 -or $bytes[0] -ne 0x30) {
        if ($isP7Name) { $out.Add([pscustomobject]@{ Index = 1; Armour = 'PKCS7'; Pem = $null; Der = $null; Info = $null; Error = 'not a DER PKCS#7 and no PEM block' }) }
        return $out
    }
    $certErr = $null
    if (-not $isP7Name) {
        try {
            $info = Get-TcpkCertDerInfo -Der $bytes
            $out.Add([pscustomobject]@{ Index = 1; Armour = $null; Pem = $null; Der = $bytes; Info = $info; Error = $null })
            return $out
        } catch { $certErr = "$($_.Exception.Message)" }
    }
    $p7 = $null
    try { $p7 = Get-TcpkPkcs7CertDers -Der $bytes }
    catch {
        if ($isP7Name) {
            $out.Add([pscustomobject]@{ Index = 1; Armour = 'PKCS7'; Pem = $null; Der = $null; Info = $null; Error = "PKCS#7 does not decode: $($_.Exception.Message)" })
        } else {
            Write-Verbose "Test-TcpkCertBundle: $($File.FullName) is neither a DER certificate ($certErr) nor a DER PKCS#7 ($($_.Exception.Message)), left out"
        }
        return $out
    }
    $n = 0
    foreach ($d in $p7) {
        $n++
        $info = $null; $err = $null
        try { $info = Get-TcpkCertDerInfo -Der $d } catch { $err = "$($_.Exception.Message)" }
        $out.Add([pscustomobject]@{ Index = $n; Armour = 'PKCS7'; Pem = $null; Der = $d; Info = $info; Error = $err })
    }
    return $out
}

# The part of a path below the scan root, starting with a separator. Folders above the
# audited tree (say a 'trust' folder the auditor keeps targets in) say nothing about the app.
function Get-TcpkPathBelowRoot {
    param([Parameter(Mandatory)][string]$FullName, [string]$ScanRoot)
    $leaf = [string][IO.Path]::DirectorySeparatorChar + [IO.Path]::GetFileName($FullName)
    if (-not $ScanRoot) { return $leaf }
    $root = $ScanRoot.TrimEnd('\', '/')
    if ($FullName.Length -gt ($root.Length + 1) -and
        $FullName.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -and
        ('\', '/') -contains [string]$FullName[$root.Length]) {
        return $FullName.Substring($root.Length)
    }
    return $leaf
}

# The file as named in finding titles: its path below the scan root. The report aggregator
# labels each finding by the title text after ': ', so two cacert.pem copies (certifi and
# pip's vendored one) must not share a title, or one of them disappears from the report.
function Get-TcpkCertFileLabel {
    param([Parameter(Mandatory)][string]$FullName, [string]$ScanRoot)
    return (Get-TcpkPathBelowRoot -FullName $FullName -ScanRoot $ScanRoot).TrimStart('\', '/')
}

<#
.SYNOPSIS
    Why a file counts as a trust bundle (the app loads it as a set of anchors), or '' when
    nothing measured says so.

.DESCRIPTION
    A bundle needs at least two distinct CA certificates. One certificate on its own is never
    a bundle whatever the file is called: a name says nothing measured about how the app uses
    it. Past that, any of these makes it a bundle:
      - trust-store file naming (cacert.pem, ca-bundle.crt, roots.pem, truststore.pem ...)
      - a trust-store folder (certifi, roots, trusted, trust, anchors ...) INSIDE the scanned
        tree; ancestors of the scan root are not looked at
      - content: two or more self-issued roots, no end-entity certificate, and no certificate
        issued by another certificate of the file. An intermediate with its own root (or with
        both roots of a cross-sign), a set of intermediates, or a leaf with its chain is how
        chain and chain-completion files look, so that does not count.
    With trust-store naming or a trust folder, end-entity certificates in the file do not
    cancel it: OpenSSL loads every certificate of a CA file as trusted, and appending an
    internal server certificate to certifi's cacert.pem is common.
    Explicit distrust entries (OpenSSL trust settings that refuse every purpose) are not
    anchors and are left out of every count.
#>
function Get-TcpkTrustBundleReason {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$FullName, [string]$ScanRoot, [object[]]$Infos = @())
    $seen = @{}
    $distinct = @(foreach ($i in @($Infos)) {
        if (-not $i) { continue }
        if (Test-TcpkCertDistrustEntry -Info $i) { continue }
        $k = "$($i.CertSha256)"
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $i
    })
    $ca = @($distinct | Where-Object { $_.IsCa }).Count
    if ($ca -lt 2) { return '' }
    $leaves = $distinct.Count - $ca
    $what = "$ca CA certificates"
    if ($leaves -gt 0) { $what += " and $leaves end-entity certificate(s)" }

    $name = [IO.Path]::GetFileName($FullName)
    $nameRx = '^(?i)(tls-)?(ca[-_]?(certs?|certificates|bundle|roots?)|root[-_]?(cas?|certs?|certificates)|roots|trusted[-_]?(roots|cas?|certs|certificates)|trust[-_]?store|trust[-_]?anchors?)([-_.][a-z0-9]+)*\.(pem|crt|cer)$'
    if ($name -match $nameRx) { return "file name '$name', $what" }
    $below = Get-TcpkPathBelowRoot -FullName $FullName -ScanRoot $ScanRoot
    $dirRx = '(?i)[\\/](certifi|ca[-_]?bundle|ca[-_]?certs|roots|trusted|trust|trust[-_]?store|trust[-_]?anchors|anchors)[\\/]'
    if ($below -match $dirRx) { return "folder '$($matches[1])' inside the scanned tree, $what" }
    if ($leaves -gt 0) { return '' }
    $roots = @($distinct | Where-Object { $_.SelfIssued }).Count
    if ($roots -lt 2) { return '' }
    # A certificate whose issuer is another certificate of the file makes it a chain, also
    # when both roots of a cross-signed intermediate ride along.
    $subjects = @{}
    foreach ($i in $distinct) { if ($i.Subject -and "$($i.Subject)" -notlike '(name not decodable*') { $subjects["$($i.Subject)"] = $true } }
    foreach ($i in $distinct) {
        if (-not $i.SelfIssued -and $subjects.ContainsKey("$($i.Issuer)")) { return '' }
    }
    return "content ($roots self-issued roots among $ca CA certificates, no end-entity certificate, none issued by another)"
}

# openssl x509 text for one certificate, reduced to the fields the hygiene rules read. $null
# when openssl could not parse it. The certificate always goes in on stdin, never as a file:
# 'openssl x509 -in' on a file that holds only a legacy-encrypted key prompts for a pass
# phrase on the inherited stdin or the terminal and blocks the audit. -passin pass: is a
# second guard so openssl never asks.
function Get-TcpkOpensslCertFacts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Openssl, [Parameter(Mandatory)][string]$Pem, [int]$Index = 1, [string]$KeyAlgOid)
    $out = $null
    try {
        $out = $Pem | & $Openssl x509 -passin pass: -noout -subject -issuer -enddate -text 2>$null
    } catch {
        Write-Verbose "openssl x509 failed: $($_.Exception.Message)"
        $out = $null
    }
    if (-not $out) { return $null }
    $subject = ''; $issuer = ''; $sigAlg = ''; $keyAlg = ''; $keyBits = 0; $notAfter = ''
    foreach ($line in $out) {
        if ($line -match '^subject=\s*(.+)$')  { $subject = $matches[1].Trim() }
        elseif ($line -match '^issuer=\s*(.+)$')   { $issuer  = $matches[1].Trim() }
        elseif ($line -match '^notAfter=\s*(.+)$') { $notAfter = $matches[1].Trim() }
        elseif ($line -match 'Public Key Algorithm:\s*(\S+)') { if (-not $keyAlg) { $keyAlg = $matches[1].Trim() } }
        elseif ($line -match 'Signature Algorithm:\s*(\S+)') {
            if (-not $sigAlg) { $sigAlg = $matches[1].Trim() }
        }
        elseif ($line -match 'RSA Public-Key: \((\d+)\s*bit') { $keyBits = [int]$matches[1] }
        elseif ($line -match 'Public-Key: \((\d+)\s*bit')     { if (-not $keyBits) { $keyBits = [int]$matches[1] } }
    }
    if (-not $subject -and -not $issuer) { return $null }
    # 'Public-Key: (384 bit)' is printed for EC keys too, so the size alone says nothing
    # about RSA. Take the key type from openssl, or from the DER when openssl did not say.
    $isRsa = $false; $isDsa = $false
    if ($keyAlg) {
        $isRsa = $keyAlg -match '^(?i)(rsaEncryption|rsassaPss|RSASSA-PSS)$'
        $isDsa = $keyAlg -match '^(?i)(dsaEncryption|DSA)$'
    } elseif ($KeyAlgOid) {
        $isRsa = $KeyAlgOid -in @('1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10')
        $isDsa = $KeyAlgOid -eq '1.2.840.10040.4.1'
    }
    [pscustomobject]@{
        Index = $Index; Subject = $subject; Issuer = $issuer; NotAfter = $notAfter
        SigAlg = $sigAlg; KeyAlg = $keyAlg; KeyBits = $keyBits; IsRsa = [bool]$isRsa; IsDsa = [bool]$isDsa
    }
}

# The notAfter text openssl prints ('Jan 31 00:00:00 2020 GMT', a single-digit day padded
# with a space) as a local DateTime, or $null. On $null the caller lists the certificate in
# its cert.parse-skipped finding, so the skipped expiry check is visible.
function ConvertFrom-TcpkOpensslDate {
    param([string]$Text)
    if (-not $Text) { return $null }
    $d = $null
    try { $d = [DateTime]::Parse($Text) } catch { $d = $null }
    if ($d) { return $d }
    try {
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        return [DateTime]::ParseExact(("$Text" -replace '\s+', ' ').Trim(), "MMM d HH:mm:ss yyyy 'GMT'",
            [System.Globalization.CultureInfo]::InvariantCulture, $styles).ToLocalTime()
    } catch {
        Write-Verbose "Test-TcpkCertBundle: notAfter '$Text' not parsable: $($_.Exception.Message)"
        return $null
    }
}

# Title and evidence for a hygiene rule that hit one or more certificates of a file. A
# single-certificate file keeps the plain title and evidence; a bundle gets one finding per
# rule that lists the hits, so a 150-root cacert.pem cannot flood the report.
function Format-TcpkCertHits {
    param([Parameter(Mandatory)][object[]]$Hits, [Parameter(Mandatory)][int]$Total, [Parameter(Mandatory)][string]$Title)
    if ($Total -le 1) { return [pscustomobject]@{ Title = $Title; Evidence = "$($Hits[0].Evidence)" } }
    $shown = @($Hits | Select-Object -First 10 | ForEach-Object { "#$($_.Index) $($_.Evidence)" }) -join ' | '
    if ($Hits.Count -gt 10) { $shown += " | and $($Hits.Count - 10) more" }
    [pscustomobject]@{
        Title    = "$Title ($($Hits.Count) of $Total certificates)"
        Evidence = "certificate index is 1-based, in file order: $shown"
    }
}
