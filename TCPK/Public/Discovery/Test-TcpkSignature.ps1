function Test-TcpkSignature {
<#
.SYNOPSIS
    A01. Authenticode chain validation.

.DESCRIPTION
    For MSIX/AppX/MSIXBundle packages: validates the package-level signature.
    Individual PEs INSIDE an MSIX are NOT separately Authenticode-signed --
    they are covered by AppxMetadata\CodeIntegrity.cat. So per-PE checks are
    skipped for MSIX-context targets; the catalog status is reported by
    Test-TcpkCodeIntegrity instead.

    For non-MSIX targets (classic Win32 installs, single PEs, loose folders
    of PEs): validates Authenticode signature on every PE.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkSignature')) { return }

    # Full decoded certificate detail so the FINDING carries the whole cert (not just the
    # signer CN): Subject / Issuer / Serial / Thumbprint / Algorithm / KeySize / EKU / validity.
    $certDetail = {
        param([object]$cert)
        $certAlgo = ''; try { $certAlgo = "$($cert.SignatureAlgorithm.FriendlyName)" } catch { }
        $certKey  = ''; try { $certKey  = "$($cert.PublicKey.Key.KeySize)" } catch { }
        $certEku  = ''
        try {
            $ekuExt = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } | Select-Object -First 1
            if ($ekuExt) { $certEku = (($ekuExt.EnhancedKeyUsages | ForEach-Object { "$($_.FriendlyName)" }) -join ', ') }
        } catch { }
        "Subject=$($cert.Subject); Issuer=$($cert.Issuer); Serial=$($cert.SerialNumber); Thumbprint=$($cert.Thumbprint); Algorithm=$certAlgo; KeySize=$certKey; EKU=$certEku; Valid=$($cert.NotBefore.ToString('yyyy-MM-dd'))..$($cert.NotAfter.ToString('yyyy-MM-dd'))"
    }

    # A binary Windows could not verify and that gave no signer. Authenticode does not apply
    # to bytes that are not a PE (an ELF or Mach-O .node prebuild, a renamed file), so those
    # stay silent. Read-TcpkPe is not used to decide that: it returns $null when it cannot
    # open the file as well, so a locked or access-denied PE would pass as clean.
    $emitUnverified = {
        param([object]$pe, [string]$ev)
        $fs = $null; $openErr = ''; $isPe = $false
        try {
            # ReadWrite sharing, so a file another process holds open for writing still reads.
            $fs = [IO.File]::Open($pe.FullName, 'Open', 'Read', 'ReadWrite')
            $hdr = New-Object byte[] 64
            if ($fs.Read($hdr, 0, 64) -eq 64 -and $hdr[0] -eq 0x4D -and $hdr[1] -eq 0x5A) {
                $peOff = [BitConverter]::ToInt32($hdr, 0x3C)
                if ($peOff -gt 0 -and $peOff -le ($fs.Length - 4)) {
                    $fs.Position = $peOff
                    $peSig = New-Object byte[] 4
                    $isPe = ($fs.Read($peSig, 0, 4) -eq 4 -and [BitConverter]::ToUInt32($peSig, 0) -eq 0x00004550)
                }
            }
        } catch {
            $e = $_.Exception
            if ($e.InnerException) { $e = $e.InnerException }
            $openErr = "$($e.Message)"
        } finally {
            if ($fs) { $fs.Dispose() }
        }
        if (-not $openErr -and -not $isPe) { return }
        if ($openErr) { $ev = "$ev; could not open the file: $openErr" }
        New-TcpkFinding -Module 'static' -RuleId 'authenticode.unverified' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "$($pe.Name) signature could not be verified" `
            -File $pe.FullName -Evidence $ev `
            -Description 'Windows could not verify this binary and returned no signer certificate, so it is neither confirmed signed nor confirmed unsigned. The evidence carries the reason: the file could not be opened (locked by another process, or the scanning account may not read it), or Windows could not read its signature data.' `
            -Fix 'Re-run as an account that can read the file while nothing else holds it open, or check it by hand with signtool verify /pa /v.'
    }

    # A10. Weakness checks on an otherwise-Valid signature. Emitted findings
    # bubble up to this cmdlet's output stream when invoked with '&'.
    $emitWeak = {
        param([object]$sig, [string]$file, [string]$label)
        if (-not $sig -or $sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { return }
        $cert = $sig.SignerCertificate
        $certFull = & $certDetail $cert
        if (-not $sig.TimeStamperCertificate) {
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.no-timestamp' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "$label signature is not timestamped" `
                -File $file -Evidence "timestamped=no; $certFull" `
                -Cwe @('CWE-347') `
                -Description 'The Authenticode signature has no RFC3161 trusted timestamp. Once the signing certificate expires the signature stops validating, weakening long-term integrity and making re-signing/tampering easier to disguise.' `
                -Fix 'Counter-sign with a trusted timestamp authority (signtool /tr <ts-url> /td sha256).'
        }
        # An expired signer with no timestamp never gets here: WinVerifyTrust fails it with
        # CERT_E_EXPIRED, so it is not Valid. The per-PE UnknownError branch reports it.
        if ($cert.NotAfter -lt (Get-Date) -and $sig.TimeStamperCertificate) {
            # Timestamped: a trusted RFC3161 countersignature dated within the cert's
            # validity keeps the signature valid AFTER the cert expires (that is the
            # whole point of timestamping). So this is informational, NOT a real flaw
            # -- flagging it MEDIUM would be a false positive on properly-signed code.
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.signer-expired' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$label signing certificate expired, but signature is timestamped (still valid)" `
                -File $file -Evidence "certExpired=$($cert.NotAfter.ToString('u')); timestamped=yes; $certFull" `
                -Cwe @('CWE-347') `
                -Description 'The signing certificate is past its validity period, but the signature carries a trusted RFC3161 timestamp dated within that period, so it still establishes valid provenance. Informational only.' `
                -Fix 'No immediate action. Re-sign at the next release to keep the chain current.'
        }
        if (Test-TcpkCertEphemeral -NotBefore $cert.NotBefore -NotAfter $cert.NotAfter) {
            $life   = [math]::Round(($cert.NotAfter - $cert.NotBefore).TotalDays, 1)
            $tsNote = if ($sig.TimeStamperCertificate) { 'yes' } else { 'no' }
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.short-lived-cert' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$label signing certificate is valid for only $life days (ephemeral signing)" `
                -File $file -Evidence "validityDays=$life; timestamped=$tsNote; $certFull" `
                -Cwe @('CWE-347') `
                -Description ("The signing certificate is valid for only $life days. Cloud code-signing " +
                    'services issue such short-lived (ephemeral) certificates and rely on a trusted ' +
                    'RFC3161 timestamp to keep the signature valid after the certificate expires, which ' +
                    'is legitimate. It also weakens revocation-based trust: a certificate this short is ' +
                    'usually expired before a revocation takes effect, and rotating fresh short ' +
                    'certificates to stay ahead of revocation is a documented code-signing-abuse ' +
                    'pattern. Treat a valid signature from an ephemeral certificate as weaker provenance ' +
                    'than one from a long-lived certificate: confirm the publisher in the Issuer and ' +
                    'Subject rather than relying on the presence of a signature alone.') `
                -Fix ('No action if the ephemeral certificate comes from your own cloud signing ' +
                    'pipeline. Otherwise confirm the publisher identity independently and pin trust to ' +
                    'the specific publisher rather than to any signed binary.')
        }
        $algo = ''
        try { $algo = "$($cert.SignatureAlgorithm.FriendlyName)" } catch { }
        if ($algo -match '(?i)sha1|md5') {
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.weak-cert-hash' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "$label signing certificate uses a weak hash ($algo)" `
                -File $file -Evidence "SignatureAlgorithm=$algo; $certFull" `
                -Cwe @('CWE-327','CWE-347') `
                -Description 'The signing certificate chain uses SHA-1/MD5, which are collision-prone and deprecated for code signing.' `
                -Fix 'Obtain a SHA-256 (or stronger) code-signing certificate and re-sign.'
        }
    }

    $item = Get-Item -LiteralPath $Path -ErrorAction Stop

    # --- Case 1: MSIX/AppX file --- validate package signature, defer PE check to CodeIntegrity ---
    if (-not $item.PSIsContainer -and
        $item.Extension.ToLowerInvariant() -in '.msix','.appx','.msixbundle','.appxbundle') {
        $sig = Get-AuthenticodeSignature -FilePath $Path
        if ($sig.Status -ne 'Valid') {
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.msix-not-valid' `
                -Description 'The MSIX package signature does not validate. Without a valid signature the OS cannot confirm the package came from the stated publisher or that its contents are unmodified, so a tampered or repackaged build installs indistinguishably from the genuine one.' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "MSIX signature status = $($sig.Status)" `
                -File $Path -Evidence $sig.StatusMessage -Cwe @('CWE-347') `
                -Fix 'Sign with a trusted, non-revoked certificate; include a timestamp.'
        } else {
            & $emitWeak $sig $Path 'MSIX package'
        }
        return    # Catalog covers internal PEs; Test-TcpkCodeIntegrity reports on the catalog.
    }

    # --- Case 2: directory --- distinguish MSIX-extracted vs classic Win32 ---
    if ($item.PSIsContainer) {
        $isMsixDir = Test-Path -LiteralPath (Join-Path $item.FullName 'AppxManifest.xml')
        if ($isMsixDir) {
            # Already-extracted MSIX. Catalog covers PEs; only emit a status finding.
            $cat = Join-Path $item.FullName 'AppxMetadata\CodeIntegrity.cat'
            if (-not (Test-Path $cat)) {
                New-TcpkFinding -Module 'static' -RuleId 'authenticode.msix-no-catalog' `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title 'MSIX package has no CodeIntegrity.cat catalog' `
                    -File $item.FullName -Cwe @('CWE-347') `
                    -Description 'Without a CodeIntegrity catalog, package-level integrity enforcement is weakened.' `
                    -Fix 'Ensure AppxMetadata\CodeIntegrity.cat is present and Valid before release.'
            } else {
                $catSig = try { Get-AuthenticodeSignature -FilePath $cat } catch { $null }
                & $emitWeak $catSig $cat 'CodeIntegrity catalog'
            }
            return
        }
    }

    # --- Case 3: non-MSIX --- per-PE Authenticode validation ---
    $unsigned = 0
    # Authenticode verification builds the full certificate chain, and Windows may fetch a
    # CRL or OCSP response to do it. On a filtered or proxied network that blocks for tens of
    # seconds PER FILE while using almost no CPU -- so an install with dozens of signed
    # binaries looks like a dead scan rather than a slow one. This is check #1 in the audit,
    # so when it stalls the user sees ~0% and no explanation at all.
    #
    # The heartbeat names the file being verified, and the budget stops the loop rather than
    # letting it run for the length of however many CRL timeouts remain.
    $peAll = @(Get-TcpkPeFiles -Path $Path)
    $sigIdx = 0
    $sigSkipped = 0
    foreach ($pe in $peAll) {
        if (Test-TcpkCheckBudgetExpired) { $sigSkipped = $peAll.Count - $sigIdx; break }
        $sigIdx++
        Write-TcpkHeartbeat -Component 'Test-TcpkSignature' -Index $sigIdx -Total $peAll.Count -Current $pe.Name -CurrentBytes $pe.Length
        # A throw here used to leave $sig holding the previous file's result, or end the check.
        $sig = $null
        $sigErr = ''
        try { $sig = Get-AuthenticodeSignature -FilePath $pe.FullName -ErrorAction Stop } catch { $sigErr = "$($_.Exception.Message)" }
        if (-not $sig) {
            & $emitUnverified $pe "Get-AuthenticodeSignature failed: $sigErr"
            continue
        }
        switch ($sig.Status) {
            'Valid'       { & $emitWeak $sig $pe.FullName $pe.Name; continue }
            'NotSigned' {
                New-TcpkFinding -Module 'static' -RuleId 'authenticode.pe-not-signed' `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title "$($pe.Name) is not Authenticode-signed" `
                    -File $pe.FullName -Cwe @('CWE-347','CWE-494') `
                    -Fix 'Sign every shipped EXE/DLL with the company code-signing certificate.'
                $unsigned++
            }
            'HashMismatch' {
                New-TcpkFinding -Module 'static' -RuleId 'authenticode.tampered' `
                    -Description 'The PE Authenticode hash does not match its signature, so the file was modified after it was signed. The signature no longer vouches for these bytes and this binary cannot be trusted as the publisher''s.' `
                    -Severity 'HIGH' -Confidence 'Confirmed' `
                    -Title "$($pe.Name) HashMismatch -- file modified after signing" `
                    -File $pe.FullName -Evidence $sig.StatusMessage -Cwe @('CWE-347')
            }
            'UnknownError' {
                # PowerShell reports every WinVerifyTrust error it has no name for as
                # UnknownError. Some are faults in the signature: self-signed or untrusted root,
                # revoked signer, broken chain, expired signer with no timestamp. Some are faults
                # of the scan host: no revocation answer, or a root or intermediate an offline
                # host could not download. The error code and the signer tell them apart.
                $fault = Get-TcpkSignatureFault -Signature $sig
                $code = $fault.Code
                $codeText = if ($code) { $code } else { 'unreadable' }
                $cert = $sig.SignerCertificate
                if ($fault.Kind -eq 'no-signer') {
                    # No signer: not a PE at all, or verification failed before a signer was read.
                    & $emitUnverified $pe "Status=UnknownError; HRESULT=$codeText; no signer certificate; $($sig.StatusMessage)"
                    continue
                }
                $certFull = & $certDetail $cert
                $ev = "HRESULT=$codeText; $($sig.StatusMessage); $certFull"
                if ($fault.Kind -eq 'expired-no-timestamp') {
                    New-TcpkFinding -Module 'static' -RuleId 'authenticode.signer-expired' `
                        -Severity 'MEDIUM' -Confidence 'Confirmed' `
                        -Title "$($pe.Name) signing certificate is expired (no timestamp)" `
                        -File $pe.FullName -Evidence "expired=$($cert.NotAfter.ToString('u')); timestamped=no; $ev" `
                        -Cwe @('CWE-347','CWE-324') `
                        -Description 'The signing certificate has expired and the signature is NOT timestamped, so it no longer establishes valid provenance.' `
                        -Fix 'Re-sign with a current certificate and a trusted RFC3161 timestamp.'
                    continue
                }
                if ($fault.Kind -eq 'revocation-unknown') {
                    New-TcpkFinding -Module 'static' -RuleId 'authenticode.unverified' `
                        -Severity 'INFO' -Confidence 'Skipped' `
                        -Title "$($pe.Name) signer could not be checked for revocation on this host" `
                        -File $pe.FullName -Evidence $ev `
                        -Description 'Windows could not find out whether the signer certificate is revoked: the CRL or OCSP server was not reachable from the scan host, or the revocation check failed. That is a gap in this scan, not a fault in the file, so the signature is neither confirmed valid nor confirmed bad.' `
                        -Fix 'Re-run with network access to the CA''s CRL and OCSP endpoints, or check it by hand with signtool verify /pa /v on a connected host.'
                    continue
                }
                if ($fault.Kind -eq 'revoked') {
                    New-TcpkFinding -Module 'static' -RuleId 'authenticode.untrusted-signature' `
                        -Severity 'MEDIUM' -Confidence 'Confirmed' `
                        -Title "$($pe.Name) is signed with a revoked certificate" `
                        -File $pe.FullName -Evidence $ev `
                        -Cwe @('CWE-347') `
                        -Description 'The issuing CA has revoked the signer certificate, which it does when the certificate must no longer be trusted, for example after the key leaked. Windows rejects the signature, so it proves neither the publisher nor that the file is unmodified.' `
                        -Fix 'Re-sign with a new, non-revoked code-signing certificate and an RFC3161 timestamp, and find out why the old one was revoked.'
                    continue
                }
                if ($fault.Kind -eq 'self-signed') {
                    # Self-signed: no host trusts it unless someone added it there, and then
                    # WinVerifyTrust would have said Valid. Nothing about the scan host explains it.
                    New-TcpkFinding -Module 'static' -RuleId 'authenticode.untrusted-signature' `
                        -Severity 'MEDIUM' -Confidence 'Confirmed' `
                        -Title "$($pe.Name) is signed with a self-signed certificate Windows does not trust" `
                        -File $pe.FullName -Evidence $ev `
                        -Cwe @('CWE-347') `
                        -Description 'The binary carries an Authenticode signature from a self-signed certificate, and Windows rejects it. Anyone can create a certificate with any name and sign with it, so the signature proves neither the publisher nor that the file is unmodified, and a replaced binary signed the same way looks no different.' `
                        -Fix 'Sign with a code-signing certificate from a CA that Windows trusts, and add an RFC3161 timestamp.'
                    continue
                }
                # CA-issued signer with an untrusted root or a chain that would not build. That can
                # be the publisher (a private CA, a missing intermediate) or this host: one with no
                # network route cannot download a root it lacks or an intermediate, and fails a
                # correctly signed file. So it is a lead until checked on a connected host.
                New-TcpkFinding -Module 'static' -RuleId 'authenticode.untrusted-signature' `
                    -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title "$($pe.Name) is signed, but Windows on the scan host does not trust the signature" `
                    -File $pe.FullName -Evidence $ev `
                    -Cwe @('CWE-347') `
                    -Description 'Windows rejected the certificate chain of this Authenticode signature (the evidence carries the error code and reason), usually an untrusted root or a chain that could not be built. The signer is not self-signed, so the cause can be the publisher (a private or untrusted CA, an intermediate left out of the signature) or the scan host: a machine without network access cannot download a root it lacks (automatic root certificate update) or a missing intermediate, and then fails the chain of a correctly signed file.' `
                    -Fix 'Re-check with signtool verify /pa /v on an up to date host with network access. If it still fails, sign with a certificate that chains to a CA Windows trusts and include the intermediates in the signature.'
                continue
            }
            default {
                New-TcpkFinding -Module 'static' `
                    -RuleId ('authenticode.' + $sig.Status.ToString().ToLower()) `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title "$($pe.Name) signature status = $($sig.Status)" `
                    -File $pe.FullName -Evidence $sig.StatusMessage -Cwe @('CWE-347')
            }
        }
    }

    # --- G8: unsigned binaries DESPITE a code-signing pipeline reference in the bundle ---
    # If primary binaries are unsigned but the shipped tree references a signing /
    # notarization pipeline, the signing step likely failed or was bypassed -- users get
    # an unsigned, unverifiable binary while the project believes it ships signed.
    if ($unsigned -gt 0) {
        # WINDOWS Authenticode signing signals only. macOS-only terms (codesign, notarytool,
        # notariz, afterSign) are dropped: Electron apps reference macOS notarization in their
        # build config, which does NOT imply a skipped Windows signing step -> false positive.
        $rx = '(?i)(signtool|azuresigntool|certificateFile|certificateSubjectName|signingHashAlgorithms|release\.ya?ml|workflows[\\/][^''")]*sign)'
        $marker = $null
        $scan = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                  Where-Object { ($_.Extension.ToLowerInvariant() -in '.yml','.yaml','.json','.md','.markdown','.txt') -or ($_.Name -like '*.asar') } |
                  Select-Object -First 400)
        foreach ($f in $scan) {
            $b = ''; try { $b = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($f.FullName)) } catch { continue }
            $m = [regex]::Match($b, $rx)
            if ($m.Success) { $marker = $m.Value; break }
        }
        if ($marker) {
            New-TcpkFinding -Module 'static' -RuleId 'authenticode.unsigned-despite-pipeline' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title 'Binaries unsigned despite a code-signing pipeline reference' `
                -File $Path -Evidence "unsigned primary binaries + signing reference: '$marker'" -Cwe @('CWE-347','CWE-494') `
                -Description "Shipped binaries are not Authenticode-signed, yet the bundle references a code-signing / notarization pipeline ($marker). Either signing failed for this build or it was bypassed -- users receive an unsigned, unverifiable binary while the project believes it ships signed." `
                -Fix 'Verify the release pipeline signs EVERY shipped binary (and the installer); fail the build when signing is skipped.'
        }
    }
    if ($sigSkipped -gt 0) {
        New-TcpkSkippedFinding -RuleId 'authenticode.budget-exhausted' `
            -Title "Signature verification stopped early: $sigSkipped of $($peAll.Count) binaries not verified" `
            -Reason ("This check hit its wall-clock budget after $sigIdx binaries. Authenticode " +
                "verification can block on a CRL/OCSP fetch when the network is filtered, so the " +
                "usual cause is revocation lookups timing out rather than the files themselves. " +
                "The remaining $sigSkipped are UNVERIFIED, not unsigned. Re-run with network access " +
                "to the CA's CRL endpoints, or raise -CheckBudgetSec.")
    }

}
