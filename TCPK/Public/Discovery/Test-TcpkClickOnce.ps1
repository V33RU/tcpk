function Test-TcpkClickOnce {
<#
.SYNOPSIS
    Detect ClickOnce deployment hijack surfaces.

.DESCRIPTION
    ClickOnce (.appref-ms / .application / .manifest) deployments download and
    execute code from a server or a share. If the deployment URL uses HTTP (not
    HTTPS), or the manifest requests FullTrust without code signing, the update
    channel is MITM-able for arbitrary code execution.

    The application is installed into a per-user cache and runs as the user who starts it.
    Nothing here is an elevation; what is at stake is code that somebody else supplies.

    Checks:
      1. .appref-ms shortcut files: where the deployment comes from
      2. .application / .manifest: every codebase (deployment provider and dependencies)
      3. FullTrust with missing or weak publisher identity
      4. Signed manifests that list a file without a hash

    Rules:
      clickonce.http-deployment     HIGH    shortcut to a plaintext HTTP deployment
      clickonce.manifest-http       HIGH    manifest with a plaintext HTTP codebase
      clickonce.unc-deployment      MEDIUM  shortcut or codebase on a share (UNC, WebDAV, mapped
                                            drive). A lead: the share is never contacted, so who
                                            can write to it is not measured.
      clickonce.full-trust          HIGH or MEDIUM
      clickonce.unhashed-file       LOW     a signed manifest lists a file without a hash. A lead.
      clickonce.deployment-present  INFO    shortcut to an HTTPS or local deployment
      clickonce.manifest-unread     INFO    Skipped: files that could not be read or parsed

    The side-by-side manifest of an ordinary Windows program has the same root element and
    extension. It is not a ClickOnce manifest and is left out.

.PARAMETER Path
    File or directory to scan. For a file, the directory it is in.

.EXAMPLE
    Test-TcpkClickOnce -Path 'C:\Deploy\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $dir = Get-TcpkLoadPointRoot $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $shares = @('unc', 'webdav', 'mapped-network')
    $shareText = 'Whoever can write to that share decides what every user who installs, starts or updates the ' +
        'application runs. The share was not contacted, so its permissions are not measured. The application runs as ' +
        'the user who starts it, so this is code from another user and not an elevation.'
    $shareFix = 'Publish over HTTPS and sign both manifests with a trusted certificate. If it has to be a share, let only the publishing account write to it.'

    foreach ($f in Get-TcpkChildItemSafe -Path $dir -File) {
        if (@('.appref-ms', '.application', '.manifest') -notcontains $f.Extension) { continue }
        if (Test-TcpkCheckBudgetExpired) {
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (Test-TcpkClickOnce, stopped at $($f.FullName))"
            break
        }
        $raw = ''
        try { $raw = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop } catch { $unread.Add("$($f.FullName) ($($_.Exception.Message))"); continue }
        if (-not $raw) { continue }

        # ---- .appref-ms shortcuts --------------------------------------------------------------
        if ($f.Extension -eq '.appref-ms') {
            $deployUrl = ($raw.Trim() -split '#')[0].Trim()
            $at = Get-TcpkPathLocality -Path $deployUrl
            if ($deployUrl -match '^http://') {
                New-TcpkFinding -Module 'static' -RuleId 'clickonce.http-deployment' `
                    -Severity 'HIGH' -Confidence 'Confirmed' `
                    -Title "ClickOnce deployment over plaintext HTTP: $($f.Name)" `
                    -File $f.FullName `
                    -Evidence "deployment URL: $deployUrl" `
                    -Cwe @('CWE-494','CWE-319') `
                    -Description ('This ClickOnce shortcut points to a deployment URL over plaintext HTTP. ' +
                        'An on-path attacker can serve a modified manifest and application binaries -- full ' +
                        'code execution with the user''s identity. ClickOnce apps can request FullTrust, ' +
                        'giving them unrestricted access to the machine.') `
                    -Fix 'Move the ClickOnce deployment to an HTTPS endpoint and re-publish.'
            } elseif ($shares -contains $at.Class) {
                New-TcpkFinding -Module 'static' -RuleId 'clickonce.unc-deployment' `
                    -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title "ClickOnce deployment from a network share: $($f.Name)" `
                    -File $f.FullName `
                    -Evidence "deployment=$(ConvertTo-TcpkEvidenceText $deployUrl); origin=$($at.Class); server=$($at.Server); share=$($at.Share); signature=not-in-this-file; share-acl=not-measured" `
                    -Cwe @('CWE-494') `
                    -Subject $f.FullName -Dimension 'clickonce-origin' -ObsValue $at.Class -Basis 'Inferred' `
                    -Description "This ClickOnce shortcut installs and updates the application from a network share. $shareText" `
                    -Fix $shareFix
            } elseif ($deployUrl -match '^https://' -or $at.Class -eq 'local') {
                New-TcpkFinding -Module 'static' -RuleId 'clickonce.deployment-present' `
                    -Severity 'INFO' -Confidence 'Confirmed' `
                    -Title "ClickOnce deployment shortcut: $($f.Name)" `
                    -File $f.FullName `
                    -Evidence "deployment URL: $deployUrl" `
                    -Cwe @('CWE-494') `
                    -Description ('A ClickOnce deployment shortcut is present. Verify the deployment ' +
                        'server''s certificate and that the application manifest is signed with a ' +
                        'trusted publisher certificate.') `
                    -Fix 'Ensure the deployment uses HTTPS with a valid certificate and the application manifest is code-signed.'
            } else { Write-Verbose "Test-TcpkClickOnce: '$($f.FullName)' names no deployment that ClickOnce can use" }
            continue
        }

        # ---- .application and .manifest files ---------------------------------------------------
        if ($raw -notmatch 'urn:schemas-microsoft-com:asm' -or $raw -notmatch 'deployment|entryPoint') { continue }
        $m = Read-TcpkClickOnceManifest -Path $f.FullName
        if (-not $m.Ok) { $unread.Add("$($f.FullName) ($($m.Error))"); continue }
        if (-not $m.Kind) { continue }

        $plain = @($m.CodeBases | Where-Object { $_ -match '^http://' })
        if ($plain.Count) {
            New-TcpkFinding -Module 'static' -RuleId 'clickonce.manifest-http' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "ClickOnce manifest references HTTP codeBase: $($f.Name)" `
                -File $f.FullName `
                -Evidence "codebase=$(@($plain | Select-Object -First 5 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ', '); count=$($plain.Count)" `
                -Cwe @('CWE-494','CWE-319') `
                -Description ('The ClickOnce manifest specifies a codeBase URL over plaintext ' +
                    'HTTP. What it names, and for a deployment provider all updates, transit in the clear -- an on-path ' +
                    'attacker can replace the manifest or binaries with malicious ones.') `
                -Fix 'Change the deployment codeBase to HTTPS.'
        }

        $remote = @(foreach ($c in $m.CodeBases) {
            $at = Get-TcpkPathLocality -Path $c
            if ($shares -contains $at.Class) { [pscustomobject]@{ Text = (ConvertTo-TcpkEvidenceText $c); At = $at } }
        })
        if ($remote.Count) {
            $signed = 'absent'
            $sigText = 'The manifest has no signature, so nothing ties the files to a publisher.'
            if ($m.Signed) { $signed = 'present'; $sigText = 'The manifest has a signature block, which was not checked. Another manifest needs another publisher, which Windows shows before it installs.' }
            New-TcpkFinding -Module 'static' -RuleId 'clickonce.unc-deployment' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "ClickOnce manifest loads from a network share: $($f.Name)" `
                -File $f.FullName `
                -Evidence ("codebase=$(@($remote | Select-Object -First 5 | ForEach-Object { $_.Text }) -join ', '); count=$($remote.Count); origin=$($remote[0].At.Class); " +
                    "server=$($remote[0].At.Server); share=$($remote[0].At.Share); manifest=$($m.Kind); signature=$signed; share-acl=not-measured") `
                -Cwe @('CWE-494') `
                -Subject $f.FullName -Dimension 'clickonce-origin' -ObsValue $remote[0].At.Class -Basis 'Inferred' `
                -Description "This ClickOnce manifest takes files from a network share. $shareText $sigText" `
                -Fix $shareFix
        }

        # Without a signature a missing hash adds nothing: who can change the file can change the manifest.
        if ($m.Signed -and $m.Unhashed.Count) {
            New-TcpkFinding -Module 'static' -RuleId 'clickonce.unhashed-file' `
                -Severity 'LOW' -Confidence 'Inferred' `
                -Title "Signed ClickOnce manifest lists a file without a hash: $($f.Name)" `
                -File $f.FullName `
                -Evidence "unhashed=$(@($m.Unhashed | Select-Object -First 5 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ', '); count=$($m.Unhashed.Count); manifest=$($m.Kind); signature=present" `
                -Cwe @('CWE-354','CWE-494') `
                -Subject $f.FullName -Dimension 'clickonce-unhashed' -ObsValue "$($m.Unhashed.Count)" -Basis 'Inferred' `
                -Description ('The signature covers the manifest, and the hashes in it cover the files. A file without a ' +
                    'hash is covered by neither, so whoever controls the deployment location can exchange it and leave the ' +
                    'signature intact. Read from the manifest. Not verified: that the ClickOnce runtime accepts a signed ' +
                    'manifest with such an entry. Its documentation says that a file without a hash is not checked, and ' +
                    'also that such a manifest is not meant to be signed.') `
                -Fix 'Publish again with a hash for every file (the Hash column under Application Files in Visual Studio, or mage -update).'
        }

        # Check trust level -- FullTrust is the dangerous one
        if ($raw -match 'permissionSet\s*=\s*"FullTrust"' -or $raw -match 'Unrestricted\s*=\s*"true"') {
            $hasSig = $m.Signed -or ($raw -match 'publisherIdentity') -or ($raw -match '<Signature' -and $raw -match 'dsig:')
            $sev = if ($hasSig) { 'MEDIUM' } else { 'HIGH' }
            $sigNote = if ($hasSig) {
                'A publisher identity / signature block IS present -- verify it uses a trusted CA.'
            } else {
                'No publisher identity or XML signature block was found -- the manifest may not be code-signed.'
            }
            New-TcpkFinding -Module 'static' -RuleId 'clickonce.full-trust' `
                -Severity $sev -Confidence 'Confirmed' `
                -Title "ClickOnce requests FullTrust permissions: $($f.Name)" `
                -File $f.FullName `
                -Evidence "permissionSet=FullTrust or Unrestricted=true; signed=$hasSig" `
                -Cwe @('CWE-250','CWE-494') `
                -Description ('This ClickOnce application requests FullTrust (unrestricted CAS permissions), ' +
                    'meaning it runs with the same privileges as a locally installed application. If the ' +
                    'deployment channel is compromised, the attacker gets full code execution. ' + $sigNote) `
                -Fix 'Request only the minimum CAS permission set the application needs. Ensure the manifest is signed with a trusted Authenticode certificate.'
        }
    }

    if ($unread.Count) {
        $u = @($unread)
        New-TcpkFinding -Module 'static' -RuleId 'clickonce.manifest-unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "ClickOnce files that could not be read: $($u.Count)" `
            -File $u[0] -Evidence "count=$($u.Count); $(@($u | Select-Object -First 5) -join '; ')" `
            -Subject $Path -Dimension 'clickonce-unread' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These shortcuts and manifests could not be read or are not well-formed XML, so where they load from was not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated, and open the named files by hand.'
    }
}
