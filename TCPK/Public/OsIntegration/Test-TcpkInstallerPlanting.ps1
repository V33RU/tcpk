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

    WHAT IS FLAGGED. A file that looks like an installer (name or PE characteristics), which
    imports a DLL that the shared DLL plantability resolver (Resolve-TcpkDllPlantability)
    does not bind through a protected path. Each such import is a name an attacker can
    satisfy from the installer's own directory.

      installer.plantable-import     the resolver returns phantom-lead: the name is shipped
                                     nowhere, not a KnownDLL and not side-by-side, so the
                                     loader walks the search order and finds nothing, and a
                                     planted file is loaded every time.
      installer.searchorder-import   the resolver returns app-dir-lead for a system name: the
                                     installer directory precedes System32, so a planted copy
                                     wins. This is the shape of the disclosed dwmapi.dll case.

    Both are equally satisfiable by one file dropped beside the installer, so both take the
    same severity, decided by what the installer manifest declares:

      HIGH     the process manifest requests requireAdministrator or highestAvailable, so the
               installer runs elevated and the planted DLL runs with Administrator rights.
      MEDIUM   no elevation is requested (asInvoker, or no manifest / no declaration), so the
               planted DLL runs as the user. Windows can still prompt to elevate a 32-bit setup
               binary that declares no execution level (UAC installer detection, a policy
               setting); TCPK does not evaluate that policy, so it stays MEDIUM.
      LOW      every plantable name is a static import of an installer that sets
               DependentLoadFlags 0x800 (static imports resolved from System32 only);
               dependent-load-flags=0x800 is put in Evidence. A delay import is not governed
               by that flag and is not capped.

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

    Static and read-only. The installer is never executed.

.PARAMETER Path
    File or directory to scan. A directory is searched for installer-shaped executables.

.PARAMETER MaxFiles
    Cap on installer binaries inspected (default 40).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(1, 500)][int]$MaxFiles = 40
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkInstallerPlanting')) { return }

    # Directory listings, ACL results and manifest dependencies describe the target, so they
    # are not carried over from a previous cmdlet or scan.
    Clear-TcpkDllResolveCache

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }

    # Installer-shaped names. Deliberately a NAME heuristic plus a size floor rather than a
    # deep NSIS/Inno/MSI signature parse: the point is to notice that the artifact under
    # audit is a setup binary at all, and a false positive here only means one extra PE gets
    # its imports checked, which is harmless.
    $installerRx = '(?i)(^|[\\/_.-])(setup|install(er)?|update(r)?|bootstrap(per)?|websetup|vc_redist)([\\/_.-]|\d|$)'

    $candidates = @()
    if ($item.PSIsContainer) {
        $candidates = @(Get-TcpkChildItemSafe -Path $item.FullName -File |
            Where-Object { $_.Extension -ieq '.exe' -and $_.Name -match $installerRx } |
            Select-Object -First $MaxFiles)
    } elseif ($item.Extension -ieq '.exe') {
        # An explicitly named target is inspected whether or not the name looks like a setup
        # binary -- the analyst pointed at it deliberately.
        $candidates = @($item)
    }
    if (-not $candidates.Count) { return }

    $inspected = 0
    $flagged = 0
    foreach ($exe in $candidates) {
        $inspected++
        $dir = $exe.DirectoryName
        if (-not $dir) { continue }

        $pe = $null
        try { $pe = Read-TcpkPe -Path $exe.FullName } catch { }
        if (-not $pe) { continue }

        # Static and delay imports are resolved separately so the resolver gets the right
        # LoadKind: the loader resolves a delay import on first use through the same search
        # order, so it is just as plantable, but only a static import is governed by the
        # importer's DependentLoadFlags.
        $staticImports = @()
        $delayImports  = @()
        try { $staticImports = @($pe.Imports | Where-Object { $_ } | Select-Object -Unique) } catch { }
        try { $delayImports  = @($pe.DelayImports | Where-Object { $_ } | Select-Object -Unique) } catch { }
        if (-not ($staticImports.Count + $delayImports.Count)) { continue }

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

        if (-not ($plantable.Count + $plantCap.Count + $searchOrder.Count + $searchCap.Count)) { continue }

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
            $elevTxt = ('The installer declares no execution level, so a planted DLL runs as the user who launched it. ' +
                'Windows can still prompt to elevate a 32-bit setup binary that declares none (UAC installer ' +
                'detection, a policy setting); TCPK does not evaluate that policy.')
        }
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
            $ev = "dir=$dir; missing=$sample$more; execution-level=$levelTxt"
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
            $ev = "dir=$dir; system-resident=$sample$more; execution-level=$levelTxt"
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
    }

    # Coverage record: silence here must mean "looked and found nothing", not "never looked".
    if ($inspected -gt 0 -and $flagged -eq 0) {
        New-TcpkFinding -Module 'os' -RuleId 'installer.imports-resolved' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "$inspected installer binary(ies) checked; every import resolves beside them or in System32" `
            -File $item.FullName `
            -Evidence "inspected=$inspected" `
            -Description ('No plantable import was found in the setup binaries examined. This says ' +
                'nothing about DLLs loaded dynamically at run time via LoadLibrary, which a static ' +
                'import walk cannot see.')
    }
}
