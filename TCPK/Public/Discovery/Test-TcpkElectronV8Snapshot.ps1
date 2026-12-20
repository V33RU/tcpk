function Test-TcpkElectronV8Snapshot {
<#
.SYNOPSIS
    A43. Electron V8 heap-snapshot integrity (CVE-2025-55305 class).

.DESCRIPTION
    An Electron host maps and executes its V8 startup snapshot (v8_context_snapshot.bin,
    and browser_v8_context_snapshot.bin when the LoadBrowserProcessSpecificV8Snapshot fuse
    is on) during start, before any application JavaScript runs. The snapshot is not a PE
    and is not inside app.asar, so neither an Authenticode signature on the host nor the
    EnableEmbeddedAsarIntegrityValidation fuse covers it. A standard user who can write the
    snapshot overwrites a built-in (for example Array.isArray) and gains code execution in
    the main process and every renderer on the next launch, under the signed app identity,
    while an app.asar integrity check still reports clean (CVE-2025-55305, fixed in Electron
    35.7.5 / 36.8.1 / 37.3.1 / 38.0.0-beta.6).

    Writability is read from the file's DACL and is a Confirmed fact. The Electron version,
    read from the host exe, decides exploitability: below the fixed release the finding is a
    Confirmed weakness; at or above it the writable snapshot is a lead (the runtime rejects a
    changed snapshot); when no version string is found the finding is a lead. ACLs and
    signatures exist on Windows only, so the whole check is Windows-gated.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-TcpkDllResolveOnWindows)) { return }   # ACL + signature facts are Windows-only

    $dir = $Path
    try { if (-not (Get-Item -LiteralPath $Path -ErrorAction Stop).PSIsContainer) { $dir = Split-Path -Parent $Path } } catch { return }
    if (-not $dir) { return }
    if (Test-TcpkInExtractDir -Path $dir) { Write-Verbose "Test-TcpkElectronV8Snapshot: '$dir' is TCPK's own extraction; ACLs are not the product's, skipped"; return }

    $treeFiles = @(Get-TcpkChildItemSafe -Path $dir -File)
    if (-not $treeFiles.Count) { return }

    # gate: Electron family (same markers as Test-TcpkElectron)
    $markers = @('electron.exe','libcef.dll','nw.exe','ffmpeg.dll')
    $isElectron = (@($treeFiles | Where-Object { $markers -contains $_.Name } | Select-Object -First 1).Count -gt 0) -or
                  (@($treeFiles | Where-Object { $_.Extension -ieq '.asar' } | Select-Object -First 1).Count -gt 0)
    if (-not $isElectron) { return }

    $snapNames = @('v8_context_snapshot.bin','browser_v8_context_snapshot.bin','snapshot_blob.bin')
    $snaps = @($treeFiles | Where-Object { $snapNames -contains $_.Name.ToLowerInvariant() })
    if (-not $snaps.Count) { return }

    foreach ($snap in $snaps) {
        if (Test-TcpkCheckBudgetExpired) { Write-Verbose "Test-TcpkElectronV8Snapshot: check budget expired before '$($snap.FullName)'"; break }

        $g = Get-TcpkStandardUserWrites -Path $snap.FullName -Need 'Overwrite'
        if (-not $g.Ok) { Write-Verbose "Test-TcpkElectronV8Snapshot: ACL of '$($snap.FullName)' could not be read; skipped"; continue }
        $grants = @($g.Grants)
        if (-not $grants.Count) { continue }   # not writable by a standard user -> not exploitable

        # the host exe (for version + loader context) sits in the snapshot's own directory
        $snapDir  = $snap.DirectoryName
        $hosts    = @(Get-TcpkElectronHosts -AppDir $snapDir)
        $hostFile = if ($hosts.Count) { $hosts[0].File } else { $null }
        $ver      = if ($hostFile) { Get-TcpkElectronVersion -HostExe $hostFile.FullName } else { $null }
        $vuln     = Test-TcpkV8SnapshotCveAffected -Version $ver   # $true below fix, $false at/above, $null unknown

        $ldr = if ($hostFile) { Get-TcpkImporterLoaderContext -ImporterPath $hostFile.FullName -Root $dir } else { $null }
        $loaderOpen = ($ldr -and -not $ldr.Privileged -and -not (Test-TcpkLoaderLookupComplete -Loader $ldr))

        $how = "overwrite '$($snap.FullName)'"
        if ($g.CanReplace) { $how = "delete '$($snap.FullName)' and create another file under its name" }

        $conf = if ($vuln -eq $true) { 'Confirmed' } else { 'Inferred' }
        $sev  = 'MEDIUM'
        if ($vuln -eq $true -and $ldr -and ($ldr.Privileged -or $loaderOpen)) { $sev = 'HIGH' }
        if ($vuln -eq $false) { $sev = 'LOW' }

        $verText = if ($ver) { "The host reports Electron $ver" } else { 'The Electron version could not be read from the host exe' }
        $rangeState = switch ($vuln) { $true { 'in-range' } $false { 'fixed' } default { 'version-unknown' } }

        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("snapshot=$($snap.Name)")
        $ev.Add("item=$($g.Item)")
        $ev.Add("writable=$(@($grants | Select-Object -First 5) -join ', ')")
        if ($g.CanReplace) { $ev.Add('recreate=true') }
        $ev.Add("electron-version=$(if ($ver) { "$ver" } else { 'unread' })")
        $ev.Add("cve-2025-55305=$rangeState")
        if ($hostFile) { $ev.Add("host=$($hostFile.Name)") }
        if ($ldr) { $ev.Add("loader=$($ldr.Token)"); $ev.Add("loader-class=$($ldr.Class)") }
        if ($loaderOpen) { $ev.Add('loader-lookup=incomplete') }

        $cover = ("The snapshot is not a PE and not inside app.asar, so neither the host's Authenticode " +
                  'signature nor the EnableEmbeddedAsarIntegrityValidation fuse covers it: an app.asar ' +
                  'integrity check reports clean while the app is backdoorable. Overwriting a built-in ' +
                  'gives code execution in the main process and every renderer on the next launch, under ' +
                  'the signed app identity.')
        $fixed = '35.7.5 / 36.8.1 / 37.3.1 / 38.0.0-beta.6'

        if ($vuln -eq $true) {
            $title = "Electron V8 snapshot poisoning: a standard user can overwrite the mapped snapshot: $($snap.Name)"
            $desc  = "The host maps and executes '$($snap.Name)' at start, before any application JavaScript, and a standard user can $how. $cover $verText, below the fixed release (CVE-2025-55305, fixed $fixed)."
        } elseif ($vuln -eq $false) {
            $title = "Electron V8 snapshot a standard user can write, runtime carries the CVE-2025-55305 fix: $($snap.Name)"
            $desc  = "A standard user can $how. $verText, at or above the fixed release ($fixed), so the runtime validates the snapshot and rejects a changed one. Reported as a lead: confirm the running build, and restrict the file's permissions regardless."
        } else {
            $title = "Electron V8 snapshot a standard user can write: $($snap.Name)"
            $desc  = "The host maps and executes '$($snap.Name)' at start, and a standard user can $how. $cover $verText, so whether the shipping runtime carries the fix ($fixed) was not established (CVE-2025-55305); reported as a lead."
        }

        New-TcpkFinding -Module 'static' -RuleId 'electron.v8-snapshot-writable' `
            -Severity $sev -Confidence $conf `
            -Title $title -File $snap.FullName `
            -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-494','CWE-353','CWE-732') `
            -Description $desc `
            -Fix ("Restrict write access to the V8 snapshot files (v8_context_snapshot.bin, " +
                  "browser_v8_context_snapshot.bin) and their directory to administrators and SYSTEM, and " +
                  "ship Electron $fixed or later, which validates the snapshot.")
    }
}
