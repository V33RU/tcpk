#requires -Version 5.1
# Which files an Electron host runs its application code from, and whether a standard user can
# write them. Used by the electron.wdac-bypass finding in Test-TcpkElectron.
#
# LOADER FACTS
#   - The host looks for the application under resources\ in the order app.asar, app,
#     default_app.asar (Electron fuse documentation, onlyLoadAppFromAsar). Older releases looked
#     in app before app.asar (from memory, version not established). So overwriting app.asar, or
#     app\package.json when there is no app.asar, replaces the code that runs. So does deleting it
#     and creating another under its name, which Full control of its directory allows whatever the
#     file's own DACL says. Adding a file beside them does so only for some versions and apps: a
#     lead, not proof.
#   - Native modules (.node files, which are DLLs) are kept outside the archive in
#     app.asar.unpacked so the OS loader can open them. Which of them the app loads is not
#     measured (packages ship builds for other platforms too), so a writable one is a lead.
#   - With the EnableEmbeddedAsarIntegrityValidation fuse on, the host refuses a changed app.asar
#     (Electron documentation: Windows since Electron 30, ignored by earlier Windows builds).
#     app.asar.unpacked and app\ are not covered by that claim here.

# The marker in front of the fuse wire, the same one Test-TcpkElectronFuses looks for.
$script:TcpkElectronFuseSentinel = 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX'

# True when a path lies in TCPK's own extraction folder. The ACLs there are those of the tool
# folder, not of the product's install directory, so they say nothing about the target.
function Test-TcpkInExtractDir {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return $false }
    $ex = ''
    try { $ex = ConvertTo-TcpkLoaderKey (Get-TcpkWorkDir -Kind 'extract' -NoCreate) } catch { return $false }
    $p = ConvertTo-TcpkLoaderKey $Path
    if (-not $ex -or -not $p) { return $false }
    return ($p -eq $ex -or $p.StartsWith($ex + '\', [System.StringComparison]::Ordinal))
}

# Directories with the Electron layout: resources\app.asar or resources\app\package.json below
# them. CEF and NW.js applications, and a resources folder that holds only assets, do not match.
function Get-TcpkElectronAppDirs {
    [CmdletBinding()]
    param([AllowEmptyCollection()][AllowNull()][object[]]$Files = @())
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $Files) {
        if (-not $f) { continue }
        $res = $null
        if ($f.Name -ieq 'app.asar') { $res = $f.Directory }
        elseif ($f.Name -ieq 'package.json' -and $f.Directory -and $f.Directory.Name -ieq 'app') { $res = $f.Directory.Parent }
        if (-not $res -or $res.Name -ine 'resources' -or -not $res.Parent) { continue }
        if ($seen.Add($res.Parent.FullName)) { $res.Parent.FullName }
    }
}

# The host executables of an Electron directory, as { File; Identified }. An application may ship
# other programs beside the host, some of them larger, so the file size does not say which exe
# reads resources\. In this order:
#   1. every exe with the fuse marker. The framework is linked into the host on Windows and
#      carries it. A copy of the host under a second name has it too and is a host as well.
#   2. without one (an Electron from before fuses), the only exe that carries both the framework's
#      'Electron/<version>' text and ELECTRON_RUN_AS_NODE, the variable its entry point reads. The
#      version text alone may be a user agent in another program. Several exes with both are not
#      told apart. (That the host holds both as plain text is from memory of the Electron source;
#      if a version does not, the result is a lead.)
#   3. otherwise the largest exe, Identified = $false: a guess, good for a lead only.
function Get-TcpkElectronHosts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AppDir)
    $exes = @(Get-ChildItem -LiteralPath $AppDir -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -ieq '.exe' -and -not $_.Name.StartsWith('Uninstall', [System.StringComparison]::OrdinalIgnoreCase) } |
        Sort-Object Length -Descending)
    if (-not $exes.Count) { return }
    $fused = New-Object 'System.Collections.Generic.List[object]'
    $named = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in $exes) {
        $st = @{ Stop = $false; Fused = $false; Version = $false; RunAs = $false; Mark = $script:TcpkElectronFuseSentinel }
        Invoke-TcpkOnFileText -Path $e.FullName -State $st -Utf8Only -OnText {
            param($Text, $Src, $S)
            if (-not $Text) { return }
            if ($Text.IndexOf($S.Mark, [System.StringComparison]::Ordinal) -ge 0) { $S.Fused = $true; $S.Stop = $true; return }
            if (-not $S.Version -and [regex]::IsMatch($Text, 'Electron/\d+\.\d+\.\d+')) { $S.Version = $true }
            if (-not $S.RunAs -and $Text.IndexOf('ELECTRON_RUN_AS_NODE', [System.StringComparison]::Ordinal) -ge 0) { $S.RunAs = $true }
        }
        if ($st.Fused) { $fused.Add($e) } elseif ($st.Version -and $st.RunAs) { $named.Add($e) }
    }
    if ($fused.Count) { foreach ($e in $fused) { [pscustomobject]@{ File = $e; Identified = $true } }; return }
    if ($named.Count -eq 1) { return [pscustomobject]@{ File = $named[0]; Identified = $true } }
    Write-Verbose "Test-TcpkElectron: no single exe in '$AppDir' is marked as the Electron host; using the largest, '$($exes[0].Name)', for a lead"
    return [pscustomobject]@{ File = $exes[0]; Identified = $false }
}

# The 'Electron/<major>.<minor>.<patch>' version the framework carries as plain text in the host
# exe, as a [version], or $null when no such string is found (a build from before fuses, a packed
# exe, or an exe that is not the host). The framework is linked into the host on Windows, so the
# string sits in the same exe that holds the fuse wire.
function Get-TcpkElectronVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$HostExe)
    $st = @{ Ver = $null; Stop = $false }
    Invoke-TcpkOnFileText -Path $HostExe -State $st -Utf8Only -OnText {
        param($Text, $Src, $S)
        if ($S.Ver -or -not $Text) { return }
        $m = [regex]::Match($Text, 'Electron/(\d{1,4}\.\d{1,4}\.\d{1,4})')
        if ($m.Success) { $S.Ver = $m.Groups[1].Value; $S.Stop = $true }
    }
    if (-not $st.Ver) { return $null }
    $v = $null
    if ([version]::TryParse($st.Ver, [ref]$v)) { return $v }
    return $null
}

# CVE-2025-55305: the V8 startup snapshot (v8_context_snapshot.bin and the browser-process-specific
# one) is mapped and executed at start but is neither a PE nor inside app.asar, so the host's
# Authenticode signature and the EnableEmbeddedAsarIntegrityValidation fuse both miss it. Fixed in
# Electron 35.7.5 / 36.8.1 / 37.3.1 / 38.0.0-beta.6. Returns $true when a [version] is below the
# fixed release on its major line, $false at or above it, $null when the version is unknown.
function Test-TcpkV8SnapshotCveAffected {
    [CmdletBinding()]
    param([AllowNull()][version]$Version)
    if (-not $Version) { return $null }
    if ($Version.Major -le 34) { return $true }
    if ($Version.Major -eq 35) { return ($Version -lt [version]'35.7.5') }
    if ($Version.Major -eq 36) { return ($Version -lt [version]'36.8.1') }
    if ($Version.Major -eq 37) { return ($Version -lt [version]'37.3.1') }
    return $false   # 38.0.0 stable and later carry the fix
}

# State of the asar integrity fuse (fuse 4, EnableEmbeddedAsarIntegrityValidation) of one host:
#   on, off   read from this exe's fuse wire by Test-TcpkElectronFuses
#   absent    the exe has no fuse wire, or one from before this fuse existed: nothing is validated
#   unknown   the exe has a wire that was not read. Test-TcpkElectronFuses leaves out some file
#             names (anything that starts with 'un') and reports the wire of one exe per tree.
function Get-TcpkElectronAsarIntegrity {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$HostExe)
    $wire = $null
    try {
        $wire = @(Test-TcpkElectronFuses -Path $HostExe) |
            Where-Object { $_.RuleId -eq 'fuses.posture' -and "$($_.File)" -ieq $HostExe } | Select-Object -First 1
    } catch { Write-Verbose "Test-TcpkElectron: fuse wire of '$HostExe' could not be read: $($_.Exception.Message)" }
    if ($wire) {
        $m = [regex]::Match("$($wire.Evidence)", '\bfuses=([01r]+)')
        if (-not $m.Success) { return 'unknown' }
        $f = $m.Groups[1].Value
        if ($f.Length -lt 5) { return 'absent' }
        if ($f[4] -eq '1') { return 'on' }
        if ($f[4] -eq '0') { return 'off' }
        return 'unknown'
    }
    if (Test-TcpkFileContainsAny -Path $HostExe -Needles @($script:TcpkElectronFuseSentinel) -CaseSensitive) { return 'unknown' }
    return 'absent'
}

# True for a file that starts with the DOS header magic (a Windows .node, not a Linux or macOS one).
function Test-TcpkFileStartsMz {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        return ($fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A)
    } catch { return $false } finally { if ($fs) { $fs.Dispose() } }
}

# What a standard user can write among the code locations of one Electron directory, by SID and
# access mask. Returns one record per writable object, the proven ones first:
#   [pscustomobject]@{ Path; Item = 'file'|'dir'; Kind = 'asar'|'package'|'native'|'dir'; Grants; Recreate }
# asar and package are files the host runs at start; native and dir are leads (see the top). Item
# is the object that carries the grant: a start file that can only be replaced through its
# directory has Item = 'dir'. Recreate: the file cannot be written, but deleted and created again.
function Get-TcpkElectronCodeGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AppDir)
    $res = Join-Path $AppDir 'resources'
    $app = Join-Path $res 'app'
    $asar = Join-Path $res 'app.asar'
    $unpacked = Join-Path $res 'app.asar.unpacked'
    $pkg = Join-Path $app 'package.json'

    $want = New-Object 'System.Collections.Generic.List[object]'
    $hasAsar = Test-Path -LiteralPath $asar -PathType Leaf
    if ($hasAsar) { $want.Add(@{ Path = $asar; Kind = 'asar' }) }
    elseif (Test-Path -LiteralPath $pkg -PathType Leaf) { $want.Add(@{ Path = $pkg; Kind = 'package' }) }

    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $nativeRoot = $unpacked
    if (-not $hasAsar) { $nativeRoot = $app }
    $native = @()
    if (Test-Path -LiteralPath $nativeRoot -PathType Container) {
        $native = @(Get-TcpkChildItemSafe -Path $nativeRoot -File | Where-Object { $_.Extension -ieq '.node' -and (Test-TcpkFileStartsMz -Path $_.FullName) })
    }
    foreach ($n in $native) { $want.Add(@{ Path = $n.FullName; Kind = 'native' }) }
    foreach ($d in @(@($res, $app, $unpacked) + @($native | ForEach-Object { $_.DirectoryName }))) {
        if ($d -and -not $dirs.Contains($d) -and (Test-Path -LiteralPath $d -PathType Container)) { $dirs.Add($d) }
    }
    foreach ($d in $dirs) { $want.Add(@{ Path = $d; Kind = 'dir' }) }

    foreach ($w in $want) {
        $need = 'Overwrite'
        if ($w.Kind -eq 'dir') { $need = 'AddFile' }
        $g = Get-TcpkStandardUserWrites -Path $w.Path -Need $need
        if (-not $g.Ok) { Write-Verbose "Test-TcpkElectron: ACL of '$($w.Path)' could not be read; skipped" }
        elseif (@($g.Grants).Count) { [pscustomobject]@{ Path = $w.Path; Item = $g.Item; Kind = $w.Kind; Grants = @($g.Grants); Recreate = [bool]$g.CanReplace }; continue }
        if ($w.Kind -ne 'asar' -and $w.Kind -ne 'package') { continue }
        $up = Get-TcpkStandardUserWrites -Path (Split-Path -Parent $w.Path) -Need 'AddFile'
        if ($up.Ok -and $up.CanReplace) { [pscustomobject]@{ Path = $w.Path; Item = 'dir'; Kind = $w.Kind; Grants = @($up.Grants); Recreate = $true } }
    }
}

# The electron.wdac-bypass findings for one Electron directory: one per signed host, usually one.
#   Confirmed  the exe is identified as the host, its signature is valid, the code file it runs at
#              start can be replaced, and no integrity fuse protects it (off, or an Electron
#              without the fuse)
#   Inferred   only native modules or directories are writable, the integrity fuse is on or could
#              not be read, or no exe could be identified as the host
# Severity like every other writable load location (Get-TcpkDllPlantContext):
#   HIGH    the host is known to run privileged (service, privileged task, COM registration,
#           elevation manifest). boundary=true is added when the finding is also proven. HIGH too
#           when the services, tasks or COM registrations were not all read, because that nothing
#           runs the host privileged is then not established: loader-lookup=incomplete in the
#           evidence.
#   MEDIUM  no privileged loader was found. The grant is to a group of ordinary users, so whoever
#           starts the app runs what another user put there.
#   MEDIUM  only the archive is writable and the integrity fuse is on, whoever runs the host
# A per-user install is writable by its owner alone, which is not such a group, and gives no finding.
function Get-TcpkElectronWritableCodeFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AppDir, [Parameter(Mandatory)][string]$Root)

    if (Test-TcpkInExtractDir -Path $AppDir) {
        Write-Verbose "Test-TcpkElectron: '$AppDir' is TCPK's own extraction; its ACLs are not the product's, writable-code check skipped"
        return
    }
    # The ACLs first: they are cheap, and most installs stop here without an exe being read.
    $w = @(Get-TcpkElectronCodeGrants -AppDir $AppDir)
    if (-not $w.Count) { return }
    $hosts = @(Get-TcpkElectronHosts -AppDir $AppDir)
    if (-not $hosts.Count) { Write-Verbose "Test-TcpkElectron: no host executable in '$AppDir'; writable-code check skipped" }
    foreach ($h in $hosts) { New-TcpkElectronWritableCodeFinding -HostFile $h.File -Identified $h.Identified -Writable $w -Root $Root }
}

# The finding for one host and the writable objects (Get-TcpkElectronCodeGrants) it runs code from.
function New-TcpkElectronWritableCodeFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$HostFile,
        [Parameter(Mandatory)][bool]$Identified,
        [Parameter(Mandatory)][object[]]$Writable,
        [Parameter(Mandatory)][string]$Root
    )
    $exe = $HostFile
    $w = $Writable
    if (Test-TcpkIsFrameworkFile $exe.Name) { Write-Verbose "Test-TcpkElectron: '$($exe.Name)' is a framework file; writable-code check skipped"; return }
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $exe.FullName -ErrorAction Stop } catch { Write-Verbose "Test-TcpkElectron: signature of '$($exe.FullName)' could not be read: $($_.Exception.Message)" }
    if (-not $sig -or "$($sig.Status)" -ne 'Valid') { return }

    $start = @($w | Where-Object { $_.Kind -eq 'asar' -or $_.Kind -eq 'package' })
    $integrity = 'not-evaluated'
    if ($Identified -and @($w | Where-Object { $_.Kind -eq 'asar' }).Count) { $integrity = Get-TcpkElectronAsarIntegrity -HostExe $exe.FullName }
    # A loose package.json leaves the fuse not evaluated: it does not cover app\.
    $proven = ($Identified -and $start.Count -gt 0 -and @('on', 'unknown') -notcontains $integrity)
    $blockedOnly = ($integrity -eq 'on' -and $w.Count -eq 1)

    $ldr = Get-TcpkImporterLoaderContext -ImporterPath $exe.FullName -Root $Root
    $loaderOpen = (-not $ldr.Privileged -and -not (Test-TcpkLoaderLookupComplete -Loader $ldr))
    $sev = 'MEDIUM'
    if (-not $blockedOnly -and ($ldr.Privileged -or $loaderOpen)) { $sev = 'HIGH' }
    $wdacConf = 'Inferred'
    if ($proven) { $wdacConf = 'Confirmed' }

    $shown = @($w | Select-Object -First 5 | ForEach-Object { "$($_.Path) ($($_.Grants -join ', '))" })
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("item=$($w[0].Item)")
    $ev.Add("writable=$($shown -join ', ')")
    if ($w.Count -gt 5) { $ev.Add("writable-count=$($w.Count)") }
    $basis = 'framework-marker'
    if (-not $Identified) { $basis = 'largest-exe' }
    $ev.Add("host-basis=$basis")
    $ev.Add("asar-integrity=$integrity")
    $ev.Add("loader=$($ldr.Token)")
    $ev.Add("loader-class=$($ldr.Class)")
    $ev.Add("loader-host=$($ldr.HostToken)")
    if ($loaderOpen) { $ev.Add('loader-lookup=incomplete') }
    if ($proven -and $ldr.Privileged) { $ev.Add('boundary=true') }
    $subject = ''
    try { $subject = "$($sig.SignerCertificate.Subject)" -replace '[;|]', '_' } catch { $subject = '' }
    $ev.Add("signed=$subject")

    $trust = 'Application control that trusts the signer (a WDAC or AppLocker publisher rule) allows the host and does not check the JavaScript it runs, so replaced code runs under the signed identity.'
    if ($ldr.Privileged) {
        $runAs = switch ($ldr.Class) {
            'system'          { 'LocalSystem' }
            'service-account' { 'a separate service or user account' }
            default           { "an administrator's token when an administrator runs it" }
        }
        $ldrText = "Loader context: $($ldr.Token). The host runs as $runAs, not as the standard user who writes the file."
    } elseif ($loaderOpen) {
        $ldrText = "Loader context: none found, but the search was incomplete ($($ldr.HostToken)), so a service, scheduled task or COM registration that runs the host can have been missed (only an elevated audit sees every task). Without one, the code runs as whoever starts the application."
        if ($sev -eq 'HIGH') { $ldrText += ' Severity stays HIGH for that reason; it is MEDIUM when nothing runs the host privileged.' }
    } else {
        $ldrText = "Loader context: none found ($($ldr.HostToken)). No enabled service, privileged scheduled task, privileged COM registration or elevation manifest was found that runs the host, so the code runs as whoever starts the application; that is a boundary only when a different user starts it."
    }
    $how = "overwrite '$($w[0].Path)'"
    if ($w[0].Recreate) {
        $through = ''
        if ($w[0].Item -eq 'dir') { $through = ' through a grant on its directory' }
        $how = "delete '$($w[0].Path)'$through and create another file under its name"
    }
    if ($proven) {
        $title = "Signed Electron host runs application code a standard user can replace: $($exe.Name)"
        $desc = "The host executable has a valid signature and reads its application code from '$($start[0].Path)' at start, but a standard user can $how. $trust $ldrText"
    } elseif ($blockedOnly) {
        $title = "Signed Electron host: app.asar can be replaced, integrity fuse is on: $($exe.Name)"
        $desc = "A standard user can $how. The asar integrity fuse is on, so a host built on Electron 30 or later refuses a changed archive; earlier Windows builds ignore the fuse. Check the Electron version before reporting. $ldrText"
    } else {
        $lead = @($w | Where-Object { $_.Kind -ne 'asar' } | Select-Object -First 1) + @($w[0]) | Select-Object -First 1
        $open = 'Whether the host loads a file changed or added there depends on the Electron version and on what the application requires, which was not measured.'
        if ($lead.Kind -eq 'asar') { $open = 'The asar integrity fuse of this host could not be read. When it is on, a host built on Electron 30 or later refuses a changed archive.' }
        $title = "Signed Electron host: a standard user can write among its application code: $($exe.Name)"
        $desc = "The host executable has a valid signature, and a standard user can write '$($lead.Path)', one of the locations it loads application code and native modules (.node files, which are DLLs) from. $open $trust $ldrText"
        if (-not $Identified) {
            $title = "Electron application code a standard user can write, beside signed $($exe.Name)"
            $desc = "A standard user can write '$($w[0].Path)', one of the locations an Electron host loads application code from. No single exe beside it carries the marks of the Electron framework, so '$($exe.Name)', the largest one, was taken as the host and no fuse was read. It has a valid signature. Check which program runs this code before reporting. $trust $ldrText"
        }
    }
    New-TcpkFinding -Module 'static' -RuleId 'electron.wdac-bypass' `
        -Severity $sev -Confidence $wdacConf `
        -Title $title `
        -File $exe.FullName `
        -Evidence ($ev.ToArray() -join '; ') `
        -Cwe @('CWE-427','CWE-732') `
        -Description $desc `
        -Fix 'Restrict write access to the resources directory and everything in it to administrators and SYSTEM. Turn on the EnableEmbeddedAsarIntegrityValidation and OnlyLoadAppFromAsar fuses.'
}
