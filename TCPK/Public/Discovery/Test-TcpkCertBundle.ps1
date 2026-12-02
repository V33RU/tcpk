function Test-TcpkCertBundle {
<#
.SYNOPSIS
    A65. Audit shipped certificate / key files (.crt / .pem / .cer / .p12 / .pfx /
    .key / .jks) for cryptographic weaknesses, accidentally-embedded private keys and
    certificates of distrusted CAs.

.DESCRIPTION
    Complements Test-TcpkTrustStore (which reads the RUNNING Windows trust store)
    and Test-TcpkKeyMaterial (which greps binaries for key literals). This cmdlet
    audits x.509 material shipped INSIDE the install tree - a very common surface
    for embedded companion / firmware bundles that carry vendor CAs, device certs
    and MQTT / mTLS material.

    Every certificate in a PEM bundle is evaluated, not only the first. The hygiene
    rules report once per file and rule, listing the certificates that hit. In a file
    with more than one certificate, CA certificates (roots, intermediates and
    cross-signs) are not reported as SHA-1 or expired certificates: a root's own
    signature is never verified, and an expired CA certificate in a bundle or chain
    file is stale content that path building skips, not a revivable key. They go into
    one cert.outdated-bundle-root INFO finding instead. Finding titles name the file by
    its path below the scan root, so two copies of one bundle stay two findings.

    Rules:
      cert.embedded-private-key       HIGH     Inferred   A file (any extension)
                                                            starts with a PEM
                                                            'BEGIN PRIVATE KEY' /
                                                            'BEGIN RSA PRIVATE KEY'
                                                            / 'BEGIN EC PRIVATE KEY'
                                                            block. Shipping a
                                                            private key with an app
                                                            binary means every
                                                            installer holder has it.
      cert.sha1-signature             MEDIUM   Confirmed  Certificate uses
                                                            SHA-1 signature. Public
                                                            CAs stopped issuing
                                                            SHA-1 certs in 2016;
                                                            still-shipped SHA-1
                                                            certs are old or
                                                            self-signed.
      cert.weak-rsa-key               MEDIUM   Confirmed  RSA public key modulus
                                                            below 2048 bits. RSA
                                                            keys only; an EC key's
                                                            size is not compared.
      cert.weak-dsa-key               MEDIUM   Confirmed  DSA public key below 2048
                                                            bits (these used to be
                                                            reported as weak RSA).
      cert.expired                    HIGH     Confirmed  notAfter is in the past.
                                                            A shipped app pinning
                                                            this cert stops working;
                                                            an attacker can revive
                                                            the private key with no
                                                            fear of the vendor
                                                            re-issuing.
      cert.expiring-soon              LOW      Confirmed  notAfter within 90 days.
      cert.self-signed-root-shipped   MEDIUM   Confirmed  Subject == Issuer AND is
                                                            under a "trust anchor"
                                                            shipped-path shape
                                                            (roots / trusted / ca /
                                                            certs / ssl / anchors).
                                                            Custom self-signed root
                                                            added to the app's own
                                                            trust bundle. In a file
                                                            with several certificates
                                                            only the first one is
                                                            looked at.
      cert.compromised-ca-key         HIGH     Confirmed  A certificate in a trust
                                      MEDIUM   Inferred   bundle has the cert or
                                                            SPKI SHA-256 of a CA
                                                            whose private key is
                                                            known to be compromised
                                                            (Data\distrusted-ca.json).
                                                            MEDIUM / Inferred when
                                                            the file is a single
                                                            certificate or a chain,
                                                            whose use is unknown.
                                                            A trust bundle holds two
                                                            or more distinct CA
                                                            certificates plus
                                                            trust-store naming, a
                                                            trust folder, or two
                                                            roots and no leaf (see
                                                            Get-TcpkTrustBundleReason).
      cert.removed-root-ca            MEDIUM   Inferred   A trust bundle carries a
                                      LOW      Inferred   root that root programs
                                                            removed after that
                                                            compromise. The root key
                                                            is not compromised and
                                                            distrust differs per
                                                            root program, so it is a
                                                            lead. LOW for a single
                                                            certificate file.
      cert.outdated-bundle-root       INFO     Confirmed  A file with several
                                                            certificates carries CA
                                                            certificates (roots,
                                                            intermediates or cross-
                                                            signs) that are expired,
                                                            expire within 90 days or
                                                            are SHA-1 signed.
      cert.distrust-entry             INFO     Confirmed  A certificate on the
                                                            distrusted-CA list sits in
                                                            the file as a TRUSTED
                                                            CERTIFICATE whose OpenSSL
                                                            trust settings refuse it
                                                            (for every purpose, or for
                                                            the compromised key's own
                                                            use). That is how a bundle
                                                            marks a CA as distrusted,
                                                            so the compromised-CA
                                                            rules do not fire for it.
      cert.parse-skipped              INFO     Skipped    openssl is missing, the
                                                            distrusted-CA list did not
                                                            load, certificate blocks
                                                            could not be parsed, or
                                                            files were not evaluated
                                                            (size cap, host OS store).

    Skips the host's own CA store on Linux, by absolute path only: /etc/ssl/certs/,
    /usr/share/ca-certificates/, /usr/local/share/ca-certificates/,
    /etc/ca-certificates/, /etc/pki/ca-trust/, /etc/pki/tls/certs/ and
    /var/lib/ca-certificates/. Real findings against them belong to the OS. The same
    folder names inside an audited tree (mingw64\etc\ssl\certs, a runtime's
    ca-certificates folder) ship with the application and are scanned. Each skipped
    file is listed in a cert.parse-skipped INFO finding.

    Files above 16 MB are not read; each one is recorded as a scan gap
    (ViewCapped) and listed in a cert.parse-skipped INFO finding. A file or folder
    that cannot be read is recorded as Unreadable.

    PEM blocks armoured as CERTIFICATE, TRUSTED CERTIFICATE (OpenSSL trusted-certificate
    format, whose trust settings are read) and X509 CERTIFICATE are all read, and so are
    the certificates inside PKCS#7 containers (PEM PKCS7 blocks, and DER .p7b / .p7c /
    .cer / .crt / .der files). .txt files whose name says cert or ca-bundle (httplib2's
    cacerts.txt) are read for PEM blocks. A raw .der / .cer / .crt file that is neither
    a certificate nor a PKCS#7 (a public key, PKCS#8, a CRL) is left out.

    The distrusted-CA rules hash the DER in-process and need no openssl. The other
    x509 rules require an openssl binary on PATH (Get-Command openssl). On a bare
    Windows host without openssl those rules are skipped and a cert.parse-skipped
    INFO finding says why. openssl only ever gets one certificate on stdin, never a
    file path, so a file that holds an encrypted key cannot make it prompt.

.PARAMETER Path
    Install directory or a single cert / key file.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }

    # The host's own CA store on Linux, by absolute path only. Matching these folder names
    # anywhere in the path skipped bundles the application ships (mingw64\etc\ssl\certs, a
    # runtime's ca-certificates folder) and every file of a tree kept below such a folder.
    # A Windows path never starts with '/', and Windows has no file-based OS bundle.
    $osBundleRx = '^/(etc/ssl/certs|usr/share/ca-certificates|usr/local/share/ca-certificates|etc/ca-certificates|etc/pki/ca-trust|etc/pki/tls/certs|var/lib/ca-certificates)/'
    $exts = @('.crt','.pem','.cer','.p12','.pfx','.key','.jks','.pkcs12','.der','.p7b','.p7c')
    # A .txt is read only when its name says it holds certificates (httplib2's cacerts.txt).
    $txtNameRx = '(?i)cert|ca[-_]?bundle'
    $maxBytes = [long]$script:TcpkCertFileMaxBytes
    # Files that were listed but not evaluated (size cap, host OS store), reported at the end.
    $fileGaps = New-Object 'System.Collections.Generic.List[string]'
    $emitFileGaps = {
        if ($fileGaps.Count -eq 0) { return }
        foreach ($g in $fileGaps) { Write-Verbose "Test-TcpkCertBundle: not evaluated: $g" }
        $shown = ($fileGaps | Select-Object -First 10) -join ' | '
        if ($fileGaps.Count -gt 10) { $shown += " | and $($fileGaps.Count - 10) more" }
        New-TcpkFinding -Module 'discovery' -RuleId 'cert.parse-skipped' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "$($fileGaps.Count) cert/key file(s) not evaluated - size cap or host OS trust store" `
            -File $Path -Evidence $shown `
            -Description ('These files were listed but not evaluated. A file above the size cap was not read at all ' +
                '(it is also counted as a scan gap). A file in the host''s own CA store (/etc/ssl/certs and the like, ' +
                'matched by absolute path on Linux) belongs to the OS, not to the audited application. Look at the ' +
                'listed files before treating them as clean.')
    }

    $listed = @()
    $item = Get-Item -LiteralPath $Path
    # Folder names only count below this root, never above the audited tree.
    $scanRoot = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
    if ($item.PSIsContainer) {
        # The shared walker records every folder it cannot list (and reparse points and the
        # depth cap) as a scan gap. Get-ChildItem -Recurse -ErrorAction SilentlyContinue
        # dropped an access-denied folder without a trace.
        try {
            $listed = @(Get-TcpkChildItemSafe -Path $Path -File |
                        Where-Object {
                            $e = $_.Extension.ToLowerInvariant()
                            ($exts -contains $e) -or ($e -eq '.txt' -and $_.Name -match $txtNameRx)
                        })
        } catch {
            Register-TcpkCertSkip -Kind 'Unreadable' -ItemPath "$Path (cert file listing failed: $($_.Exception.Message))"
            return
        }
    } else {
        # A file named on the command line is evaluated wherever it lives.
        $e = $item.Extension.ToLowerInvariant()
        if (($exts -contains $e) -or ($e -eq '.txt' -and $item.Name -match $txtNameRx)) { $listed = @($item) }
    }
    $files = @(foreach ($c in $listed) {
        if ($item.PSIsContainer -and "$($c.FullName)" -match $osBundleRx) {
            $fileGaps.Add("$($c.FullName) (host OS trust store, not part of the audited application)")
            continue
        }
        if ($c.Length -gt $maxBytes) {
            Register-TcpkCertSkip -Kind 'ViewCapped' -ItemPath "$($c.FullName) ($($c.Length) bytes, above the $maxBytes-byte cert file cap; not read)"
            $fileGaps.Add("$($c.FullName) ($($c.Length) bytes, above the $maxBytes-byte cert file cap; not read at all)")
            continue
        }
        $c
    })
    if ($files.Count -eq 0) { & $emitFileGaps; return }

    $distrust = $null
    try { $distrust = Get-TcpkDistrustedCaList }
    catch {
        $why = "$($_.Exception.Message)"
        Write-Warning "Test-TcpkCertBundle: the distrusted-CA list did not load, so the compromised-CA checks did not run: $why"
        New-TcpkFinding -Module 'discovery' -RuleId 'cert.parse-skipped' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'Distrusted-CA list not loaded - compromised-CA checks skipped' `
            -File $Path -Evidence "Data/distrusted-ca.json: $why" `
            -Description 'The cert.compromised-ca-key and cert.removed-root-ca checks need TCPK\Data\distrusted-ca.json. It could not be loaded, so shipped certificates were not compared with it. Restore the file from the TCPK release and re-run.'
    }

    $openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
    $opensslMissingReported = $false
    $factCache = @{}
    # Certificates that were read but not evaluated. Reported once at the end as an INFO
    # finding; they are not a coverage gap of the file walk.
    $parseGaps = New-Object 'System.Collections.Generic.List[string]'
    $budgetStop = $null

    $done = 0
    foreach ($f in $files) {
        # Cooperative budget, checked per file here and per certificate below.
        if (Test-TcpkCheckBudgetExpired) {
            $budgetStop = "after $done of $($files.Count) cert/key file(s)"
            break
        }
        $done++
        $label = Get-TcpkCertFileLabel -FullName $f.FullName -ScanRoot $scanRoot
        $head = $null
        try { $head = [IO.File]::ReadAllText($f.FullName) }
        catch {
            Register-TcpkCertSkip -Kind 'Unreadable' -ItemPath "$($f.FullName) (read failed: $($_.Exception.Message))"
            continue
        }

        # ---- cert.embedded-private-key (text-only, no openssl needed) --------------
        # A key is encrypted when it is a PKCS#8 'ENCRYPTED PRIVATE KEY' or a legacy OpenSSL
        # 'BEGIN RSA/EC/DSA PRIVATE KEY' block with a 'Proc-Type: 4,ENCRYPTED' header. The
        # file is HIGH when any key in it is in the clear.
        $keyBlocks = @()
        if ($head) { $keyBlocks = @([regex]::Matches($head, '(?s)-----BEGIN (?<t>RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----(?<b>.*?)(?:-----END|\z)')) }
        if ($keyBlocks.Count -gt 0) {
            $legacyEnc = @($keyBlocks | Where-Object { $_.Groups['t'].Value -ne 'ENCRYPTED ' -and $_.Groups['b'].Value -match 'Proc-Type:\s*4\s*,\s*ENCRYPTED' }).Count
            $plainKeys = @($keyBlocks | Where-Object { $_.Groups['t'].Value -ne 'ENCRYPTED ' -and $_.Groups['b'].Value -notmatch 'Proc-Type:\s*4\s*,\s*ENCRYPTED' }).Count
            $encrypted = ($plainKeys -eq 0)
            $sev = if ($encrypted) { 'MEDIUM' } else { 'HIGH' }
            $keyEv = "PEM header present$(if ($encrypted) { ' (password-encrypted, MEDIUM)' } else { ' (unencrypted, HIGH)' }); " +
                "$($keyBlocks.Count) key block(s), $plainKeys in the clear, $legacyEnc with a legacy 'Proc-Type: 4,ENCRYPTED' header"
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.embedded-private-key' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "Private key embedded in shipped file: $label" `
                -File $f.FullName -Evidence $keyEv `
                -Cwe @('CWE-321','CWE-798','CWE-522') `
                -Description ('The file ships a PEM-encoded private key. Every installer holder has it. ' +
                    'If the paired public certificate is deployed in a trust anchor or as a device identity, ' +
                    'the vendor cannot rotate without breaking every install. Encrypted PEMs are MEDIUM (the ' +
                    'passphrase is often also shipped or trivially recovered).') `
                -Fix 'Do not ship private keys with the application. If the key is a device identity, provision per-install at first run. If it is a client cert for an internal API, replace it with an OAuth device flow or a per-user cert issued by an authenticated backend.'
        }

        # Every certificate in the file, parsed in-process (PEM blocks, PKCS#7, or one DER cert).
        $certs = @(Get-TcpkCertFileEntries -File $f -Text $head)
        foreach ($c in $certs) {
            if ($c.Error) { $parseGaps.Add("$($f.FullName) certificate #$($c.Index): $($c.Error)") }
        }
        $parsed = @($certs | Where-Object { $_.Info })

        # ---- cert.compromised-ca-key / cert.removed-root-ca / cert.distrust-entry -------
        # Hash equality with a published value is a measured fact: the certificate is in
        # the file. What is inferred is how the app uses the file. A trust bundle is loaded
        # as a set of anchors, so a compromised key there is Confirmed; a lone certificate
        # may be a pin, a chain the app presents, or unused, so it stays a lead.
        if ($distrust -and $parsed.Count -gt 0) {
            $bundleWhy = Get-TcpkTrustBundleReason -FullName $f.FullName -ScanRoot $scanRoot -Infos @($parsed | ForEach-Object { $_.Info })
            $incident = "$($distrust.Incident.shortName)"
            # The same certificate twice in one file is one finding that names both places.
            $byHash = [ordered]@{}
            foreach ($c in $parsed) {
                $h = "$($c.Info.CertSha256)"
                if ($byHash.Contains($h)) { $byHash[$h].Also.Add([int]$c.Index); continue }
                $byHash[$h] = [pscustomobject]@{ Cert = $c; Also = New-Object 'System.Collections.Generic.List[int]' }
            }
            foreach ($u in $byHash.Values) {
                $c = $u.Cert
                $again = ''
                if ($u.Also.Count -gt 0) { $again = "; SameCertificateAlsoAt=#$($u.Also -join ', #')" }
                # OpenSSL trust settings of a TRUSTED CERTIFICATE block. A certificate they
                # refuse is how a bundle distrusts a CA: OpenSSL then refuses any chain through
                # it, also when the peer sends it.
                $trustTxt = Format-TcpkCertTrust -Info $c.Info
                $refused = @(Get-TcpkCertRejectedPurposes -Info $c.Info)
                $allRefused = Test-TcpkCertDistrustEntry -Info $c.Info
                foreach ($hit in @(Find-TcpkDistrustedCaMatch -Info $c.Info -List $distrust)) {
                    $e = $hit.Entry
                    $matchedOn = @($hit.Matches | ForEach-Object { "$($_.On) ('$($_.Entry.name)')" }) -join ' and '
                    $evidence = ("File=$($f.FullName); Certificate=#$($c.Index) of $($certs.Count) (1-based, file order)$again; " +
                        "Subject=$($c.Info.Subject); Issuer=$($c.Info.Issuer); Serial=$($c.Info.Serial); " +
                        "Matched: $(Format-TcpkDistrustMatches -Hit $hit); " +
                        "List=distrusted-ca.json asOf $($distrust.AsOf); " +
                        "Bundle=$(if ($bundleWhy) { "yes, by $bundleWhy" } else { 'no (single certificate or chain file)' })")
                    if ($trustTxt) {
                        $evidence += "; $trustTxt; OpenSSL refuses it for: $(if ($refused.Count) { $refused -join ', ' } else { 'nothing' })"
                    }
                    $ownUse = switch ("$($e.use)") { 'TLS' { 'serverAuth' } 'code signing' { 'codeSigning' } default { $null } }
                    if ($allRefused -or ($ownUse -and $refused -contains $ownUse)) {
                        $scope = if ($allRefused) { 'for every purpose' } else { "for $ownUse, the use of this CA key" }
                        New-TcpkFinding -Module 'discovery' -RuleId 'cert.distrust-entry' `
                            -Severity 'INFO' -Confidence 'Confirmed' `
                            -Title "Distrust entry for a listed CA in shipped file: $($e.name) in $label ($incident)" `
                            -File $f.FullName -Evidence $evidence `
                            -Cwe @('CWE-295') `
                            -Description ("Certificate #$($c.Index) in this file matches the distrusted-CA list on $matchedOn ($($distrust.Incident.name)), " +
                                "but it is stored as an OpenSSL TRUSTED CERTIFICATE whose trust settings refuse it $scope. " +
                                'That is how a bundle marks a CA as distrusted: OpenSSL, loading the file as its CA file, refuses any chain ' +
                                'through this certificate, also when the peer sends it. So it is not reported as a trusted compromised or ' +
                                'removed CA, and it is not counted as an anchor of the file. Whether every loader the application uses ' +
                                'honours OpenSSL trust settings is not known from the file.') `
                            -Fix 'Nothing to change while the file is loaded by OpenSSL as a CA file. Keep the entry when the bundle is refreshed.'
                        continue
                    }
                    if ($hit.Kind -eq 'compromised-key') {
                        if ($bundleWhy) {
                            $sev = 'HIGH'; $conf = 'Confirmed'
                            $title = "Compromised CA key in shipped trust bundle: $($e.name) in $label ($incident)"
                            $use = "The file is a trust bundle ($bundleWhy); a TLS client that loads it as its CA file trusts this certificate as an anchor."
                        } else {
                            $sev = 'MEDIUM'; $conf = 'Inferred'
                            $title = "Certificate with compromised CA key shipped: $($e.name) in $label ($incident)"
                            $use = 'The file is a single certificate or a chain, so how the application uses it (trust anchor, pin, or a chain it presents) is not known from the file.'
                        }
                        $impact = if ("$($e.use)" -eq 'code signing') {
                            'Anyone holding the leaked key can sign code that chains to it, so attacker-signed code validates as coming from a trusted publisher wherever signatures are checked against this file without revocation.'
                        } else {
                            'Anyone holding the leaked key can issue TLS server certificates that chain to it. A client that trusts it and does not check revocation, or fails open when revocation data is missing, accepts them, so an on-path attacker can intercept the application''s TLS traffic.'
                        }
                        New-TcpkFinding -Module 'discovery' -RuleId 'cert.compromised-ca-key' `
                            -Severity $sev -Confidence $conf -Title $title `
                            -File $f.FullName -Evidence $evidence `
                            -Cwe @('CWE-295','CWE-299') `
                            -Description ("Certificate #$($c.Index) in this file matches the distrusted-CA list on $matchedOn. " +
                                "Its $($e.use) CA key is one of those exposed in the $($distrust.Incident.name); the private keys became known on $($distrust.Incident.keysKnown). " +
                                "$use $impact " +
                                "eMudhra revoked the certificates on $($distrust.Incident.revokedByEmudhra) and Sectigo revoked its cross-signs on $($distrust.Incident.crossSignsRevokedBySectigo).") `
                            -Fix 'Remove this certificate from the shipped file and update the bundle: upgrade certifi or replace the vendored cacert.pem, or refresh the framework''s CA store to a release made after the distrust. Make sure the TLS client checks revocation and fails closed.'
                    } else {
                        $removed = "Microsoft removed it from the Windows trusted root list on $($e.removedFromWindows) and from the Edge root list on $($e.removedFromEdge)"
                        if ($e.removedFromChromeRootStore) { $removed += "; Google removed it from the Chrome Root Store on $($e.removedFromChromeRootStore)" }
                        # A lead either way: the root key is not compromised and distrust
                        # differs per root program. Only the severity follows the file type.
                        $conf = 'Inferred'
                        if ($bundleWhy) {
                            $sev = 'MEDIUM'
                            $title = "Removed root CA in shipped trust bundle: $($e.name) in $label ($incident)"
                        } else {
                            $sev = 'LOW'
                            $title = "Removed root CA shipped: $($e.name) in $label ($incident)"
                        }
                        New-TcpkFinding -Module 'discovery' -RuleId 'cert.removed-root-ca' `
                            -Severity $sev -Confidence $conf -Title $title `
                            -File $f.FullName -Evidence $evidence `
                            -Cwe @('CWE-295','CWE-299') `
                            -Description ("Certificate #$($c.Index) in this file is the root '$($e.name)' (matched on $matchedOn). $removed, after the $($distrust.Incident.name). " +
                                'The root key itself is not reported compromised, but compromised intermediates chained to this root, and removal differs per root program, so this is a lead. ' +
                                $(if ($bundleWhy) { "The file is a trust bundle ($bundleWhy); a TLS client that loads it as its CA file trusts this root. " } else { 'The file is a single certificate or a chain, so whether the application trusts it is not known from the file. ' }) +
                                'Whether that is exploitable depends on whether the application checks revocation: a client that does not, or that ' +
                                'fails open, still accepts certificates issued with the leaked intermediate keys through this root.') `
                            -Fix 'Remove the root from the shipped file and update the bundle: upgrade certifi or replace the vendored cacert.pem, or refresh the framework''s CA store. If the application must keep it, make sure revocation is checked and fails closed.'
                    }
                }
            }
        }

        # ---- x509 hygiene checks via openssl -----------------------------------------
        # An explicit distrust entry is not an anchor, so its age, hash or key size says
        # nothing about the application.
        $evalCerts = @($parsed | Where-Object { -not (Test-TcpkCertDistrustEntry -Info $_.Info) })
        if ($evalCerts.Count -eq 0) { continue }
        if (-not $openssl) {
            if (-not $opensslMissingReported) {
                New-TcpkFinding -Module 'discovery' -RuleId 'cert.parse-skipped' `
                    -Severity 'INFO' -Confidence 'Skipped' `
                    -Title 'openssl not on PATH - x509 checks skipped' `
                    -File $Path -Evidence 'Get-Command openssl returned nothing' `
                    -Description 'The cert-bundle x509 checks (SHA-1 signature, weak RSA or DSA key, expiry, self-signed root) require an openssl binary on PATH. Install OpenSSL (or run this cmdlet from a host that has it) to see those findings. The distrusted-CA checks ran without it.'
                $opensslMissingReported = $true
            }
            continue
        }

        # openssl x509 reads only the first certificate of its input, so each certificate is
        # fed to it on its own, re-armoured from the DER parsed above (trust settings left
        # off). Nothing else reaches openssl: never a file path, never a key.
        $facts = New-Object 'System.Collections.Generic.List[object]'
        foreach ($c in $evalCerts) {
            if (Test-TcpkCheckBudgetExpired) {
                $budgetStop = "in $($f.FullName) at certificate #$($c.Index) of $($certs.Count), with $($done - 1) of $($files.Count) cert/key file(s) finished"
                break
            }
            # The same bundle often ships twice (certifi and pip's vendored copy), so one
            # openssl run per distinct certificate is enough.
            $key = "$($c.Info.CertSha256)"
            if ($factCache.ContainsKey($key)) {
                $x = $factCache[$key]
            } else {
                $pem = ConvertTo-TcpkCertPem -Der $c.Der -Count $c.Info.CertLength
                $x = Get-TcpkOpensslCertFacts -Openssl $openssl -Pem $pem -Index $c.Index -KeyAlgOid "$($c.Info.KeyAlgOid)"
                $factCache[$key] = $x
            }
            if ($x) {
                $x = $x.PSObject.Copy(); $x.Index = $c.Index
                $facts.Add($x)
            } else {
                $parseGaps.Add("$($f.FullName) certificate #$($c.Index): openssl x509 could not parse it")
            }
        }
        if ($facts.Count -eq 0) { if ($budgetStop) { break }; continue }
        $total = [Math]::Max(1, $certs.Count)
        $sha1Rx = '^(?i)sha1WithRSAEncryption|ecdsa-with-SHA1|dsa-with-SHA1$'

        # In a file with several certificates, CA certificates are bundle or chain content.
        # A root's own signature is never verified, and an expired or SHA-1 intermediate or
        # cross-sign in a chain file is skipped by path building, not a key anyone can
        # revive. They leave the SHA-1 and expiry rules and are listed in
        # cert.outdated-bundle-root. End-entity certificates, and single-certificate files,
        # keep the old rules.
        $caInfo = @{}
        if ($evalCerts.Count -gt 1) {
            foreach ($c in $evalCerts) { if ($c.Info.IsCa) { $caInfo[[int]$c.Index] = $c.Info } }
        }
        $others  = @($facts | Where-Object { -not $caInfo.ContainsKey([int]$_.Index) })
        $caFacts = @($facts | Where-Object { $caInfo.ContainsKey([int]$_.Index) })

        # notAfter state per certificate index: 'expired', 'soon' or absent.
        $now = Get-Date
        $expiryState = @{}
        foreach ($x in $facts) {
            $expiry = ConvertFrom-TcpkOpensslDate -Text $x.NotAfter
            if (-not $expiry) {
                $parseGaps.Add("$($f.FullName) certificate #$($x.Index): notAfter '$($x.NotAfter)' not parsable, expiry not checked")
                continue
            }
            if ($expiry -lt $now) { $expiryState[[int]$x.Index] = 'expired' }
            elseif ($expiry -lt $now.AddDays(90)) { $expiryState[[int]$x.Index] = 'soon' }
        }

        # ---- cert.sha1-signature ---------------------------------------------------
        $hits = @($others | Where-Object { $_.SigAlg -match $sha1Rx })
        if ($hits.Count -gt 0) {
            $s = Format-TcpkCertHits -Total $total -Title "SHA-1 signature: $label" `
                -Hits @($hits | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "SigAlg=$($_.SigAlg); Subject=$($_.Subject)" } })
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.sha1-signature' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-327','CWE-328') `
                -Description ('The certificate is signed with SHA-1. Public CAs stopped issuing SHA-1 certs ' +
                    'in 2016; browsers reject them since Chrome 56 / Firefox 51. A still-shipped SHA-1 cert ' +
                    'is either self-signed (weak-hash forgery surface) or long-lived legacy that should have ' +
                    'been rotated.') `
                -Fix 'Re-issue the certificate with SHA-256 or better. If it is a self-signed root, replace with a modern one and rotate the trust bundle.'
        }

        # ---- cert.weak-rsa-key -----------------------------------------------------
        # RSA keys only. openssl prints 'Public-Key: (384 bit)' for an EC P-384 key too,
        # which used to be reported here as a weak RSA key.
        $hits = @($facts | Where-Object { $_.IsRsa -and $_.KeyBits -and $_.KeyBits -lt 2048 })
        if ($hits.Count -gt 0) {
            $keyBits = $hits[0].KeyBits
            $s = Format-TcpkCertHits -Total $total -Title "RSA key below 2048 bits: $label ($keyBits bit)" `
                -Hits @($hits | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "PublicKey=$($_.KeyBits) bit; Subject=$($_.Subject)" } })
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.weak-rsa-key' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-326','CWE-327') `
                -Description ('The certificate public key is RSA-' + $keyBits + '. NIST retired RSA-1024 in ' +
                    '2013; every modern platform expects >= 2048 (or an EC key of comparable strength).') `
                -Fix 'Re-issue with RSA-3072 (or ECDSA P-256). Rotate the paired private key at the same time.'
        }

        # ---- cert.weak-dsa-key -----------------------------------------------------
        # Before the RSA-only fix above, a DSA-1024 key was reported as weak RSA. It keeps
        # its own rule so it is not lost.
        $hits = @($facts | Where-Object { $_.IsDsa -and $_.KeyBits -and $_.KeyBits -lt 2048 })
        if ($hits.Count -gt 0) {
            $keyBits = $hits[0].KeyBits
            $s = Format-TcpkCertHits -Total $total -Title "DSA key below 2048 bits: $label ($keyBits bit)" `
                -Hits @($hits | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "PublicKey=DSA $($_.KeyBits) bit; Subject=$($_.Subject)" } })
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.weak-dsa-key' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-326','CWE-327') `
                -Description ('The certificate public key is DSA-' + $keyBits + '. NIST disallowed DSA keys below ' +
                    '2048 bits for new signatures after 2013, and TLS 1.3 does not support DSA at all.') `
                -Fix 'Re-issue with RSA-3072 or ECDSA P-256. Rotate the paired private key at the same time.'
        }

        # ---- cert.expired / cert.expiring-soon ------------------------------------
        $expired = @($others | Where-Object { $expiryState[[int]$_.Index] -eq 'expired' })
        $soon    = @($others | Where-Object { $expiryState[[int]$_.Index] -eq 'soon' })
        if ($expired.Count -gt 0) {
            $notAfter = $expired[0].NotAfter
            $s = Format-TcpkCertHits -Total $total -Title "Expired certificate shipped: $label" `
                -Hits @($expired | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "notAfter=$($_.NotAfter) (now=$($now.ToString('u'))); Subject=$($_.Subject)" } })
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.expired' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-298','CWE-295') `
                -Description ('The shipped certificate expired on ' + $notAfter + '. Any client-side ' +
                    'code that pins it fails validation until the app is updated. An attacker with the ' +
                    'private key can revive the cert (no CA re-issuance to worry about) and MITM any ' +
                    'traffic that ignores the expiry.') `
                -Fix 'Re-issue the cert. If clients pin, ship a new build with the new cert; if they pin a public key, transition via a two-cert pin window.'
        }
        if ($soon.Count -gt 0) {
            $s = Format-TcpkCertHits -Total $total -Title "Certificate expires soon: $label" `
                -Hits @($soon | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "notAfter=$($_.NotAfter) (in <90 days); Subject=$($_.Subject)" } })
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.expiring-soon' `
                -Severity 'LOW' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-298') `
                -Description ('The shipped certificate expires within 90 days. Plan the rotation; if ' +
                    'clients pin, ship the new cert first with a two-cert pin window.') `
                -Fix 'Rotate now; do not wait for the expiry outage.'
        }

        # ---- cert.outdated-bundle-root --------------------------------------------
        $outdated = @(foreach ($x in $caFacts) {
            $ci = $caInfo[[int]$x.Index]
            $why = New-Object 'System.Collections.Generic.List[string]'
            $st = $expiryState[[int]$x.Index]
            if ($st -eq 'expired') { $why.Add("expired, notAfter=$($x.NotAfter)") }
            elseif ($st -eq 'soon') { $why.Add("expires within 90 days, notAfter=$($x.NotAfter)") }
            if ("$($x.SigAlg)" -match $sha1Rx) {
                if ($ci.SelfIssued) { $why.Add("SHA-1 self-signature ($($x.SigAlg))") } else { $why.Add("SHA-1 signature ($($x.SigAlg))") }
            }
            if ($why.Count -gt 0) {
                $kind = if ($ci.SelfIssued) { '' } else { "; CA certificate issued by $($x.Issuer)" }
                [pscustomobject]@{ Index = $x.Index; Evidence = "$($why -join ', '); Subject=$($x.Subject)$kind" }
            }
        })
        if ($outdated.Count -gt 0) {
            $s = Format-TcpkCertHits -Total $total -Title "Outdated CA certificates in shipped bundle or chain: $label" -Hits $outdated
            New-TcpkFinding -Module 'discovery' -RuleId 'cert.outdated-bundle-root' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title $s.Title `
                -File $f.FullName -Evidence $s.Evidence `
                -Cwe @('CWE-1104') `
                -Description ('These CA certificates sit in a file with other certificates (a CA bundle or a chain). ' +
                    'A root''s own signature is never verified, so a SHA-1 self-signature is not a forgery surface, and ' +
                    'an expired public root is not a key an attacker holds. An expired intermediate or cross-sign in a ' +
                    'chain file is skipped by path building in current TLS clients (the old Let''s Encrypt chain with ' +
                    'its expired cross-sign is the common case), and a SHA-1 signed one is refused by current browsers. ' +
                    'What they show is that the file has not been refreshed, and an old bundle can still carry roots that ' +
                    'root programs have since removed (cert.compromised-ca-key and cert.removed-root-ca report the ones TCPK knows about).') `
                -Fix 'Update the bundle or chain file: upgrade certifi or replace the vendored cacert.pem, refresh the framework''s CA store, or drop expired cross-signs from the chain.'
        }

        # ---- cert.self-signed-root-shipped ----------------------------------------
        # Subject == Issuer AND path is inside a trust-anchor-shaped directory. This
        # catches vendor custom roots that the app adds to its own trust bundle to
        # allow a private CA hierarchy. Not a defect by itself, but always worth
        # calling out to the report reader.
        # In a file with several certificates only the first one is looked at, as before the
        # bundle split. A root further down is usually the public CA that completes a chain
        # (server-chain.pem under certs/), and the path shape cannot tell that from a vendor root.
        if ($f.FullName -match '(?i)[\\/](trusted|root|roots|anchors|ca[\\/]?bundle|certs|trust)[\\/]') {
            $hits = @($facts | Where-Object { $_.Subject -and $_.Issuer -and $_.Subject -eq $_.Issuer -and
                                              ($total -le 1 -or [int]$_.Index -eq 1) })
            if ($hits.Count -gt 0) {
                $s = Format-TcpkCertHits -Total $total -Title "Self-signed root shipped in trust-anchor path: $label" `
                    -Hits @($hits | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Evidence = "Subject == Issuer: $($_.Subject)" } })
                New-TcpkFinding -Module 'discovery' -RuleId 'cert.self-signed-root-shipped' `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title $s.Title `
                    -File $f.FullName -Evidence $s.Evidence `
                    -Cwe @('CWE-296','CWE-345') `
                    -Description ('A self-signed certificate sits under a trust-anchor-shaped path. This is how a ' +
                        'vendor adds a custom root to the app trust bundle. Not a defect by itself, but every ' +
                        'downstream endpoint chained to this root is trusted by the app on the strength of the ' +
                        'private key holder. If the key is co-shipped (see cert.embedded-private-key on the same ' +
                        'file) the primitive becomes MITM at any point along that chain.') `
                    -Fix 'Confirm the private key for this root is stored offline (HSM), not shipped anywhere in the release. Rotate the root if the private key has ever left the HSM.'
            }
        }
        if ($budgetStop) { break }
    }

    if ($budgetStop) {
        try { Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (Test-TcpkCertBundle, stopped $budgetStop)" }
        catch { Write-Warning "Test-TcpkCertBundle: stopped at the check budget $budgetStop; the gap could not be recorded: $($_.Exception.Message)" }
    }

    # ---- cert.parse-skipped: certificates read but not evaluated -------------------
    if ($parseGaps.Count -gt 0) {
        foreach ($g in $parseGaps) { Write-Verbose "Test-TcpkCertBundle: not evaluated: $g" }
        $shown = ($parseGaps | Select-Object -First 10) -join ' | '
        if ($parseGaps.Count -gt 10) { $shown += " | and $($parseGaps.Count - 10) more" }
        New-TcpkFinding -Module 'discovery' -RuleId 'cert.parse-skipped' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "$($parseGaps.Count) certificate(s) in shipped files could not be fully parsed - checks skipped for them" `
            -File $Path -Evidence $shown `
            -Description ('These certificate blocks were read but could not be decoded (bad base64, an empty block, DER ' +
                'that is not an X.509 certificate, OpenSSL trust settings or a PKCS#7 container that do not decode), ' +
                'openssl could not parse them, or their expiry date was unreadable. The checks that needed the missing ' +
                'part did not run on them. Test fixtures with deliberately broken PEMs are a common cause; look at the ' +
                'listed files before treating them as clean.')
    }
    & $emitFileGaps
}
