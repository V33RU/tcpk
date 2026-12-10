function Test-TcpkInstallerPlanting {
<#
.SYNOPSIS
    C27. Installer / setup binary DLL planting -- a setup executable that resolves DLLs
    from its own directory, where the user's browser already dropped it.

.DESCRIPTION
    Every other DLL check in TCPK looks at an INSTALLED application. This one looks at the
    installer, which is a different and historically productive target: a setup .exe runs
    from wherever the browser saved it, usually %USERPROFILE%\Downloads, and that directory
    is writable by any process running as that user. Windows resolves a DLL from the
    executable's own directory before System32, so a DLL the installer imports but does not
    ship next to itself is loaded from the download folder if one is sitting there.

    The attacker does not need to touch the installer. They need one earlier write into the
    Downloads directory -- a second download, an archive that extracts there, any prior
    code execution as that user -- and then they wait for the victim to run a setup binary
    they downloaded themselves. What the planted DLL gains depends on how the installer runs:
    with Administrator rights when its manifest requests elevation, otherwise as the user.

    This is a disclosed, paid bug class: an installer loading dwmapi.dll from the Downloads
    folder, and another loading shfolder.dll from its own directory. Both are exactly this
    shape, and neither is visible to a check that only inspects an installed tree.

    WHAT IS FLAGGED. A setup program that imports a DLL, or passes a name to LoadLibrary, that
    the shared DLL plantability resolver (Resolve-TcpkDllPlantability) does not bind through a
    protected path. Each such name is one an attacker can satisfy from the installer's own
    directory. In a directory, a program counts as a setup program by its name (setup, install,
    update, bootstrap, ...) or by the mark of its framework: the name NSIS or Inno Setup writes
    into the manifest, or the .wixburn section. An uninstaller has the same mark, but it belongs to
    an installation and is no download, so it is left out. A file given as -Path is always looked at.

      installer.plantable-import     the resolver returns phantom-lead: the name is shipped
                                     nowhere, not a KnownDLL and not side-by-side, so the
                                     loader walks the search order and finds nothing, and a
                                     planted file is loaded every time.
      installer.searchorder-import   the resolver returns app-dir-lead for a system name: the
                                     installer directory precedes System32, so a planted copy
                                     wins. This is the shape of the disclosed dwmapi.dll case.
      installer.dynamic-load-name    the same two cases for a name that stands in no import
                                     table: the code of the installer passes it to LoadLibrary
                                     (_NativeLoadSites.ps1 reads the call, its string and its
                                     flags). A call that keeps to System32, maps the file as
                                     data or wants a signature is left out.

    All are equally satisfiable by one file dropped beside the installer, so they take the
    same severity, decided by what the installer manifest declares:

      HIGH     the process manifest requests requireAdministrator or highestAvailable, so the
               installer runs elevated and the planted DLL runs with Administrator rights.
      MEDIUM   no elevation is requested (asInvoker, or no manifest / no declaration), so the
               planted DLL runs as the user. Windows can still prompt to elevate a 32-bit setup
               binary that declares no execution level (UAC installer detection). Evidence shows
               the policy of this host as uac-installer-detection=. It is a setting of the machine
               and Windows applies it only to what it takes for an installer, so it stays MEDIUM.
      LOW      every plantable name is a static import of an installer that sets
               DependentLoadFlags 0x800 (static imports resolved from System32 only);
               dependent-load-flags=0x800 is put in Evidence. A delay import is not governed
               by that flag and is not capped. Also LOW: installer.dynamic-load-name when the
               image names SetDefaultDllDirectories (setdefaultdlldirectories=present). That call
               can take the installer directory out of the search of later LoadLibrary calls;
               whether it comes first was not read.
      INFO     installer.protected-location: the program is in Program Files or the Windows
               directory and a standard user cannot add files beside it. It is an installed
               updater or uninstaller and not a download.

    Confidence is Inferred: the import tables and the manifest are read statically and the
    installer is never run. Confirm with Process Monitor that it loads the name from its own
    directory before any SetDefaultDllDirectories call.

      A name the resolver binds through a protected path emits nothing: an API set contract,
      a KnownDLL on the scan host, a side-by-side assembly dependency, a DLL shipped beside
      the installer (Class bundled-beside), or a full-path import.

    ATTRIBUTION. Reported against the installer, which is the vendor's artifact and the
    vendor's fix (full-path loads, SetDefaultDllDirectories, or shipping the dependency).
    The Downloads directory being writable is a property of Windows, not of the vendor, and
    is not itself reported here.

    LIMITS.
      KnownDLL names stay not-plantable and side-by-side-declared names stay host-resolved
      even when the installer directory is writable. A directory that accepts new files from
      a low-privileged user is already its own finding (install-dir and ACL checks), and once
      that holds the attacker can replace the installer's own files, so a per-import finding
      for kernel32 and the like would add noise and no information.

      Not seen: a DLL name put together at run time or taken from a table, LoadLibrary looked up
      with GetProcAddress, and what a running installer extracts to the TEMP directory and
      starts from there.

      installer.not-evaluated (INFO) names programs that could not be read and those left out by
      -MaxFiles or -MaxSeconds.

    Static and read-only. The installer is never executed.

.PARAMETER Path
    File or directory to scan. A directory is searched for setup programs.

.PARAMETER MaxFiles
    Cap on installer binaries inspected (default 40).

.PARAMETER MaxSeconds
    Time for the whole check (default 120).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(1, 500)][int]$MaxFiles = 40,
        [ValidateRange(1, 3600)][int]$MaxSeconds = 120
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkInstallerPlanting')) { return }

    # Directory listings, ACL results and manifest dependencies describe the target, so they
    # are not carried over from a previous cmdlet or scan.
    Clear-TcpkDllResolveCache

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }

    # A name heuristic, then the mark of the framework: a false positive here only means one more
    # PE gets its imports checked.
    $installerRx = '(?i)(^|[\\/_.\s-])(setup|install(er)?|update(r)?|bootstrap(per)?|websetup|vc_redist)([\\/_.\s-]|\d|$)'
    $open = New-Object 'System.Collections.Generic.List[string]'
    $clock = [System.Diagnostics.Stopwatch]::StartNew()

    $candidates = New-Object 'System.Collections.Generic.List[object]'
    if ($item.PSIsContainer) {
        $exes = @(Get-TcpkChildItemSafe -Path $item.FullName -File | Where-Object { $_.Extension -ieq '.exe' })
        $left = 0
        foreach ($x in @($exes | Where-Object { $_.Name -match $installerRx })) {
            if ($candidates.Count -ge $MaxFiles) { $left++; continue }
            $candidates.Add([pscustomobject]@{ File = $x; Info = $null; Marker = '' })
        }
        $unseen = 0
        # Not the uninstallers (unins000.exe, uninst.exe, 'Uninstall Acme.exe'). Half of the time is kept for
        # the programs found.
        foreach ($x in @($exes | Where-Object { $_.Name -notmatch $installerRx -and $_.Name -notmatch '(?i)(^unins\d|un[_-]?inst)' })) {
            if ($clock.Elapsed.TotalSeconds -gt ($MaxSeconds / 2) -or (Test-TcpkCheckBudgetExpired)) { $unseen++; continue }
            $info = Read-TcpkPe -Path $x.FullName
            if (-not $info) { Write-Verbose "Test-TcpkInstallerPlanting: not a readable program: $($x.FullName)"; continue }
            $mark = Get-TcpkInstallerMarker -Path $x.FullName -Info $info
            if (-not $mark) { continue }
            if ($candidates.Count -ge $MaxFiles) { $left++; continue }
            $candidates.Add([pscustomobject]@{ File = $x; Info = $info; Marker = $mark })
        }
        if ($left) { $open.Add("$left more setup program(s) than -MaxFiles $MaxFiles") }
        if ($unseen) { $open.Add("$unseen program(s) not looked at for the mark of an installer framework, the time ran out") }
    } elseif ($item.Extension -ieq '.exe') {
        # An explicitly named target is inspected whether or not the name looks like a setup
        # binary -- the analyst pointed at it deliberately.
        $candidates.Add([pscustomobject]@{ File = $item; Info = $null; Marker = '' })
    }

    $inspected = 0
    $flagged = 0
    $installed = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $candidates) {
        $exe = $c.File
        $dir = $exe.DirectoryName
        if (-not $dir) { continue }
        if ($clock.Elapsed.TotalSeconds -gt $MaxSeconds -or (Test-TcpkCheckBudgetExpired)) { $open.Add("$($exe.FullName) (the time ran out)"); continue }

        $pe = $c.Info
        if (-not $pe) { $pe = Read-TcpkPe -Path $exe.FullName }
        if (-not $pe) { $open.Add("$($exe.FullName) (not a readable program image)"); continue }
        $inspected++
        $marker = $c.Marker
        if (-not $marker) { $marker = Get-TcpkInstallerMarker -Path $exe.FullName -Info $pe }

        # Static and delay imports are resolved separately so the resolver gets the right
        # LoadKind: the loader resolves a delay import on first use through the same search
        # order, so it is just as plantable, but only a static import is governed by the
        # importer's DependentLoadFlags.
        $staticImports = @()
        $delayImports  = @()
        try { $staticImports = @($pe.Imports | Where-Object { $_ } | Select-Object -Unique) } catch { }
        try { $delayImports  = @($pe.DelayImports | Where-Object { $_ } | Select-Object -Unique) } catch { }

        # Names the code passes to LoadLibrary.
        $scan = Get-TcpkNativeLoadSites -Path $exe.FullName
        $run = [pscustomobject]@{ Missing = @(); System = @(); Calls = @(); Unsure = @() }
        if (-not $scan.Read) { $open.Add("LoadLibrary calls of $($exe.FullName) ($($scan.Why))") }
        else {
            if ($scan.ImportsLoader -and -not $scan.CodeRead) { $open.Add("LoadLibrary calls of $($exe.FullName) (code of a processor that is not read)") }
            try { $run = Get-TcpkInstallerRuntimeNames -Path $exe.FullName -Info $pe -Scan $scan }
            catch { $open.Add("LoadLibrary calls of $($exe.FullName) ($($_.Exception.Message))") }
        }

        # Names per kind. Within a kind, a name whose static import is pinned to System32 by
        # DependentLoadFlags 0x800 is kept apart, because only those are capped: the flag governs
        # an importer's static imports, not its delay imports.
        $plantable   = New-Object 'System.Collections.Generic.List[string]'   # phantom-lead
        $plantCap    = New-Object 'System.Collections.Generic.List[string]'   # phantom-lead, static under 0x800
        $searchOrder = New-Object 'System.Collections.Generic.List[string]'   # app-dir-lead (not bundled-beside)
        $searchCap   = New-Object 'System.Collections.Generic.List[string]'   # app-dir-lead, static under 0x800

        foreach ($pair in @(
            @{ Names = $staticImports; Kind = 'import' },
            @{ Names = $delayImports;  Kind = 'delay'  }
        )) {
            foreach ($imp in $pair.Names) {
                $name = "$imp"
                if (-not $name) { continue }
                $res = $null
                try {
                    $res = Resolve-TcpkDllPlantability -Name $name -LoadKind $pair.Kind `
                        -ImporterPath $exe.FullName -ImporterInfo $pe
                } catch { $res = $null }
                if ($null -eq $res) { continue }
                $verdict = "$($res.Verdict)"
                $isCapped = [bool]$res.DependentLoadSystem32
                if ($verdict -eq 'phantom-lead') {
                    if ($isCapped) { if (-not $plantCap.Contains($name)) { $plantCap.Add($name) } }
                    elseif (-not $plantable.Contains($name)) { $plantable.Add($name) }
                } elseif ($verdict -eq 'app-dir-lead' -and "$($res.Class)" -ne 'bundled-beside') {
                    if ($isCapped) { if (-not $searchCap.Contains($name)) { $searchCap.Add($name) } }
                    elseif (-not $searchOrder.Contains($name)) { $searchOrder.Add($name) }
                }
                # not-plantable, host-resolved, skip, and a bundled-beside app-dir-lead emit nothing.
            }
        }
        # A name imported both statically (capped) and by delay load (not capped) stays plantable.
        foreach ($n in @($plantable))   { [void]$plantCap.Remove($n) }
        foreach ($n in @($searchOrder)) { [void]$searchCap.Remove($n) }

        $hits = $plantable.Count + $plantCap.Count + $searchOrder.Count + $searchCap.Count + $run.Calls.Count
        if (-not ($hits + $run.Unsure.Count)) { continue }
        if (Test-TcpkInstallerInProtectedDir -Dir $dir) { if ($hits) { $installed.Add($exe.FullName) }; continue }
        if ($run.Unsure.Count) { $open.Add("LoadLibrary calls of $($exe.FullName) for $(Format-TcpkRuntimeLoadList $run.Unsure): the flags were not read, they may keep to System32") }
        if (-not $hits) { continue }

        # Severity follows what the installer runs as, read from its own manifest. A phantom name
        # and a System32 name the installer directory precedes are equally satisfied by one file
        # dropped beside the installer, so both kinds take the same severity.
        $level = Get-TcpkPeExecutionLevel -Path $exe.FullName
        $elevated = ($level -eq 'requireAdministrator' -or $level -eq 'highestAvailable')
        $levelTxt = 'none'
        if ($level) { $levelTxt = $level }
        if ($elevated) {
            $elevTxt = "The installer manifest requests $level, so it runs elevated after a UAC prompt and a planted DLL runs with Administrator rights."
        } elseif ($level -eq 'asInvoker') {
            $elevTxt = 'The installer manifest requests asInvoker, so a planted DLL runs as the user who launched it.'
        } else {
            $elevTxt = 'The installer declares no execution level, so a planted DLL runs as the user who launched it.'
        }
        $runsAs = "execution-level=$levelTxt"
        $detect = Get-TcpkInstallerDetectionNote -Info $pe -Level $level
        if ($detect) {
            $runsAs = "$runsAs; $($detect.Token)"
            $elevTxt = "$elevTxt $($detect.Text)"
        }
        if ($marker) { $runsAs = "$runsAs; installer-framework=$marker" }
        $verifyTxt = (' Inferred: the import tables and the manifest are read statically and the installer is ' +
            'never run. Confirm with Process Monitor that it loads the name from its own directory before ' +
            'any SetDefaultDllDirectories call.')

        # A dependency that resolves NOWHERE: the loader walks the search order and finds nothing,
        # so a planted file is loaded every time.
        if ($plantable.Count -or $plantCap.Count) {
            $flagged++
            $all = @(@($plantable) + @($plantCap))
            $sev = 'LOW'
            if ($plantable.Count) { if ($elevated) { $sev = 'HIGH' } else { $sev = 'MEDIUM' } }
            $sample = (@($all) | Select-Object -First 8) -join ', '
            $more = if ($all.Count -gt 8) { " (+$($all.Count - 8) more)" } else { '' }
            $ev = "dir=$dir; missing=$sample$more; $runsAs"
            if ($plantCap.Count) {
                $capNote = 'severity capped at LOW'
                if ($plantable.Count) { $capNote = 'these are capped; the others are not' }
                $ev += '; dependent-load-flags=0x800 (static imports resolved from System32 only) for ' +
                    ((@($plantCap) | Select-Object -First 8) -join ', ') + ": $capNote"
            }
            New-TcpkFinding -Module 'os' -RuleId 'installer.plantable-import' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "Installer $($exe.Name) imports $($all.Count) DLL(s) that resolve neither beside it nor in System32" `
                -File $exe.FullName `
                -Evidence $ev `
                -Cwe @('CWE-427','CWE-426') `
                -Description ('This setup binary imports DLLs that are not shipped alongside it and ' +
                    'that the shared DLL plantability resolver binds nowhere a protected path reaches, ' +
                    'so the loader will search and find nothing. Windows searches the executable''s OWN ' +
                    'directory first, and a setup binary runs from wherever the browser saved it, ' +
                    'typically the user Downloads folder, which any process running as that user can ' +
                    'write to. An attacker who can drop one file there before the victim runs the ' +
                    'installer gets code execution, and never modifies the installer itself, so its ' +
                    'signature stays valid. ' + $elevTxt + $verifyTxt) `
                -Fix ('Ship every dependency next to the installer, or load it with an absolute path. ' +
                    'Call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) as the first ' +
                    'instruction in the entry point so the current directory leaves the search order. ' +
                    'For a single-file bootstrapper, prefer a statically linked build.')
        }

        # System-resident, but the application directory precedes System32 in the default
        # search order, so a copy planted beside the installer wins.
        if ($searchOrder.Count -or $searchCap.Count) {
            $flagged++
            $all = @(@($searchOrder) + @($searchCap))
            $sev = 'LOW'
            if ($searchOrder.Count) { if ($elevated) { $sev = 'HIGH' } else { $sev = 'MEDIUM' } }
            $sample = (@($all) | Select-Object -First 8) -join ', '
            $more = if ($all.Count -gt 8) { " (+$($all.Count - 8) more)" } else { '' }
            $ev = "dir=$dir; system-resident=$sample$more; $runsAs"
            if ($searchCap.Count) {
                $capNote = 'severity capped at LOW'
                if ($searchOrder.Count) { $capNote = 'these are capped; the others are not' }
                $ev += '; dependent-load-flags=0x800 (static imports resolved from System32 only) for ' +
                    ((@($searchCap) | Select-Object -First 8) -join ', ') + ": $capNote"
            }
            New-TcpkFinding -Module 'os' -RuleId 'installer.searchorder-import' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "Installer $($exe.Name) resolves $($all.Count) system DLL(s) from its own directory first" `
                -File $exe.FullName `
                -Evidence $ev `
                -Cwe @('CWE-427') `
                -Description ('These DLLs exist in System32, but the executable directory precedes ' +
                    'System32 in the default search order, so a copy planted beside the installer ' +
                    'wins. Disclosed cases in this class used exactly such names (for example ' +
                    'dwmapi.dll and shfolder.dll) planted into a Downloads folder. ' + $elevTxt + $verifyTxt) `
                -Fix ('Call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) at entry, or load ' +
                    'these by absolute System32 path. Do not rely on SafeDllSearchMode, which does ' +
                    'not remove the application directory from the search order.')
        }

        # A name that stands in no import table, taken from the LoadLibrary call.
        if ($run.Calls.Count) {
            $flagged++
            $count = $run.Missing.Count + $run.System.Count
            $sev = 'MEDIUM'
            if ($elevated) { $sev = 'HIGH' }
            $ev = New-Object 'System.Collections.Generic.List[string]'
            $ev.Add("dir=$dir")
            if ($run.Missing.Count) { $ev.Add("missing=$(Format-TcpkRuntimeLoadList $run.Missing)") }
            if ($run.System.Count) { $ev.Add("system-resident=$(Format-TcpkRuntimeLoadList $run.System)") }
            $ev.Add(('call={0} at rva 0x{1:X}' -f $run.Calls[0].Function, $run.Calls[0].Rva))
            $ev.Add($runsAs)
            $limitTxt = ''
            if ($scan.NamesDefaultDirs) {
                $sev = 'LOW'
                $ev.Add('setdefaultdlldirectories=present')
                $limitTxt = ('The installer names SetDefaultDllDirectories, which can take its own directory out of the search for ' +
                    'later LoadLibrary calls. Whether it is called first, and with which argument, was not read. Severity is LOW for that reason. ')
            }
            New-TcpkFinding -Module 'os' -RuleId 'installer.dynamic-load-name' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "Installer $($exe.Name) loads $count DLL name(s) at run time that a file beside it satisfies" `
                -File $exe.FullName -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') `
                -Description ('The code of this setup program passes these names to LoadLibrary without a path. They stand in no import ' +
                    'table. Windows looks in the directory of the program before System32, and a setup program runs from wherever it was ' +
                    'saved, usually the Downloads folder of the user, so a DLL of that name already lying there is loaded. ' + $limitTxt + $elevTxt +
                    ' Inferred: the calls were read from the code and the installer is never run. That a call runs was not observed. Confirm with a load trace.') `
                -Fix ('Load system DLLs with LoadLibraryEx and LOAD_LIBRARY_SEARCH_SYSTEM32 or by full path, and call ' +
                    'SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) before the first load.') `
                -AttributionBasis 'established-code' -Subject $exe.FullName -Dimension 'installer-runtime-load' -ObsValue 'plantable' -Basis 'Inferred'
        }
    }

    if ($installed.Count) {
        New-TcpkFinding -Module 'os' -RuleId 'installer.protected-location' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "$($installed.Count) setup or update program(s) take DLLs from their own directory, which is protected" `
            -File $installed[0] -Evidence "programs=$(Format-TcpkRuntimeLoadList $installed.ToArray()); dir-writable=false" `
            -Description ('These programs load DLLs by a name that a file beside them satisfies. They are installed in Program Files or the ' +
                'Windows directory, and a standard user cannot add a file there, so nobody but an administrator can supply one. When the ' +
                'vendor also offers the same file as a download, scan the downloaded file: in a Downloads folder the result is different.') `
            -Subject $item.FullName -Dimension 'installer-location' -ObsValue 'protected'
    }

    # Coverage record: silence here must mean "looked and found nothing", not "never looked".
    $clean = $inspected - $installed.Count
    if ($clean -gt 0 -and $flagged -eq 0) {
        New-TcpkFinding -Module 'os' -RuleId 'installer.imports-resolved' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "$clean installer binary(ies) checked; every import resolves beside them or in System32" `
            -File $item.FullName `
            -Evidence "inspected=$clean" `
            -Description ('No plantable import was found in the setup binaries examined, and no LoadLibrary call with a ' +
                'plantable name in their x86 or x64 code. A name that is put together at run time, or a LoadLibrary looked ' +
                'up with GetProcAddress, is not seen. What installer.not-evaluated lists was not judged.')
    }

    $rest = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkInstallerPlanting'
    if ($rest) {
        New-TcpkFinding -Module 'os' -RuleId 'installer.not-evaluated' @rest `
            -Title 'Setup programs: not everything could be evaluated' -File $item.FullName `
            -Description 'These setup programs, or the LoadLibrary calls in them, were not looked at, so nothing is known about a DLL plant beside them. Give one as -Path to check it alone, or raise -MaxFiles or -MaxSeconds.' `
            -Subject $item.FullName -Dimension 'installer-coverage'
    }
}
