function Test-TcpkPhantomDlls {
<#
.SYNOPSIS
    Detect DLL planting opportunities in PE import tables.

.DESCRIPTION
    Reads each first-party PE's import table and delay-import table and asks the shared
    DLL plantability resolver (Resolve-TcpkDllPlantability, TCPK/Private/_DllResolve.ps1)
    where the loader would take each imported name from. Only names the loader would take
    from a directory a plant can land in are reported. This is a STATIC check: it reads
    the PE and the file system without running the application, so it works on extracted
    packages and offline targets.

    BOTH import kinds are scanned:
      * dllsearch.phantom-dll       - normal import table (data directory 1).
                                      Resolved once, at process load.
      * dllsearch.delayload-phantom - delay-import table (data directory 13).
                                      Resolved at the FIRST CALL into the DLL,
                                      against the process state at that moment.
                                      Wider hijack window: the working directory
                                      may have changed, and resolution happens
                                      after any start-up integrity check.
    A name present in both tables is reported once, as the load-time case.

    WHAT IS REPORTED (resolver verdicts):
      * phantom-lead  - the name is not shipped beside the importer or in the
                        application directory, is not a KnownDLL, is not supplied by
                        a side-by-side manifest dependency and is not in the system
                        directory, so the search runs on to the current folder and
                        PATH. Title "Phantom DLL plantable".
      * app-dir-lead  - the name exists in System32 / SysWOW64 on the scan host but
                        is NOT a KnownDLL there. The application directory is searched
                        before System32, so a copy planted there wins. Being present
                        in System32 does not make such a name safe. Title "DLL
                        search-order plantable". An import by explicit path into a
                        writable directory is reported the same way.

    WHAT IS NOT REPORTED:
      * API set contract names (any name starting with api- or ext-).
      * KnownDLLs of the SCAN HOST (live \KnownDlls, else the registry key, else a
        static fallback list off Windows). This is the scan host's set, not
        necessarily the target's; Evidence records set-source.
      * Names an importer manifest supplies through a side-by-side dependency
        (VC80 / VC90 CRT, MFC, ATL, OpenMP, comctl32 v6, gdiplus), and names a private
        assembly shipped with the application supplies from its own folder
        (<app>\<assembly>\). A file such an assembly lists and does not ship IS reported,
        with the assembly folder as the load directory.
      * Names shipped in the importer's own directory or in the application
        directory (the scan root). The shipped copy is what loads; whether that
        directory accepts new files is the install-dir and ACL checks' finding.
        Shipped names elsewhere in the tree do not count.
      * delay import of node.exe from a .node addon (the addon's delay-load hook
        returns the host process module), and the import of python3XY.dll from a .pyd
        (the interpreter that loads it).
      * Every import of a kernel-mode image (Subsystem 1 importing ntoskrnl.exe,
        hal.dll or a .sys, without ntdll.dll) and every framework file.

    LIMIT. KnownDLL names stay unreported and side-by-side names stay unreported even
    when the importer directory is writable. A writable application directory lets an
    attacker drop a redirection manifest or an <exe>.local folder that overrides both,
    but that directory is already its own finding (install-dir and ACL checks), and
    once it holds the attacker can replace the application's own binaries.

    LOADER CONTEXT. Each finding names who runs the importer (Get-TcpkDllPlantContext,
    TCPK/Private/_DllLoader.ps1): an enabled service and its account, an enabled
    scheduled task running as SYSTEM, a service account or at the highest run level, or
    an exe manifest asking for requireAdministrator / highestAvailable, or a COM server that
    COM starts under another account or elevated. A DLL inherits the context of a privileged
    exe whose import closure reaches it through the exe directory. Evidence: loader=<tags or
    none-found>, loader-class=system / service-account / elevated / none-found,
    loader-host=services:<state>,tasks:<state>,service-dlls:<state>,com:<state>, with
    wrappers:, commands: or imports: added when that part of the search is incomplete.
    For a phantom name, machine PATH directories a standard user can write or create are
    listed as path-plant=. boundary=true marks a plant a standard user can place (writable
    load directory, or a path-plant directory) into a privileged importer; the attack
    graph raises only those.

    HOSTED DLLS. A DLL that svchost.exe (ServiceDll), dllhost.exe (DLL surrogate, COM+),
    WmiPrvSE.exe (WMI provider) or mmc.exe (snap-in) loads has the account of that process,
    shown as "in <host>" in loader=. Microsoft does not document whether these processes
    search the folder of the DLL for its static imports, so that folder is measured but
    stays a lead: Inferred, no boundary=true, load-dir-basis=hosted-dll-folder(unverified).
    A delay import of such a DLL is searched for along PATH, which is documented, so a
    path-plant directory gives boundary=true there. loader-unverified= names what is not
    established about the registration.

    ADDONS. For the static imports of a Node.js addon (.node) the folder of the addon is
    searched in the place of the application directory, and that folder is measured
    (Evidence addon-search=own-folder(node)). For a Python extension module (.pyd) of
    Python 3.8 and later the folder of the module and the application directory are
    searched, the current directory and PATH are not (python-load-flags=0x1100). The
    version comes from the python3XY.dll the module imports or the one shipped above it;
    older versions behave like .node. The flags are those of the published runtimes, so a
    score that rests on them is Inferred and carries no boundary=true.

    PACKAGES. A program of an MSIX package does not search the current directory or PATH,
    so no PATH directory is paired with it. A missing name is reported when a standard
    user can write a folder the package searches, and left out when nobody can. When the
    files are a copy and not the installed package, the names are listed in one INFO
    record, dllsearch.packaged-not-evaluated.

    NOT OPENED. A machine PATH entry on a share or a mapped drive is never opened, nor is a
    load directory there. Evidence names the entries: path-network=, path-drive-missing= and
    path-acl-not-read=. They raise nothing. When a share comes before the path-plant
    directory, the file may be on it, so the plant is Inferred without boundary=true.
    load-dir-not-read= says why a load directory was not measured: network, missing-drive, or
    copy for a target the audit unpacked.

    NAMED USERS. When no group can write the load directory and SYSTEM or a service account
    loads from it, a local user who can write it and is not an administrator counts as well
    (writable-by-user=): the case of a service that runs from a user's profile. An account
    whose groups are not known here is named in writable-by-account= and raises nothing.

    SEVERITY follows who runs the importer. HIGH when it runs privileged and the directory
    the loader would take the plant from is writable by a low-privileged principal
    (Everyone, Authenticated Users, Users, INTERACTIVE and the other low-privileged SIDs
    Get-TcpkPlantGrants knows; the scanning account and the owner are not counted), or a
    phantom name reaches a path-plant directory. MEDIUM when the directory is writable and
    no privileged loader was found: the plant runs as whichever user starts the
    application next. That needs a complete search. When a source in loader-host= was not
    read completely, a writable directory stays HIGH and Evidence carries
    loader-lookup=incomplete. That is always so for an audit that is not elevated: Windows
    then leaves out the tasks only administrators may read.
    LOW for an app-dir-lead whose name exists in System32 and whose load directory is not
    writable: the search stops at System32, so only a copy of the binary started from an
    attacker directory loads a plant, which crosses no boundary. MEDIUM otherwise: a
    phantom name whose load directory is not writable (the search goes on to the current
    directory and PATH), and "load-dir writable=not-evaluated" when writability could not
    be read (off Windows, or the ACL read failed).

    WHAT NARROWS THE SEARCH. Each of these lowers a finding and never removes one:
      * DependentLoadFlags (/DEPENDENTLOADFLAG), static imports only. Any of its flags takes
        the current folder and PATH out of the search. 0x800 or 0x400 without a flag for the
        application directory or the importer's own folder: LOW. With one (0x100, 0x200,
        0x1000): graded as above when that directory is writable, LOW when it is not, MEDIUM
        when it was not evaluated. Evidence: dependent-load-flags=<hex>.
      * SetDefaultDllDirectories imported by the importer, or by every exe known to load it,
        delay imports only. PATH directories are not paired. LOW, or graded as above when the
        load directory is writable, because the usual argument keeps the application directory.
        Evidence: default-dll-directories=imported(<module>). Imports of SetDllDirectory and
        AddDllDirectory are recorded the same way and change nothing.
      * An image-load policy set for every exe known to load the importer in Image File
        Execution Options on the scan host: MicrosoftSignedOnly, or PreferSystem32 for a
        System32 name. LOW. Evidence: image-load-policy=<names>(ifeo).
    plant-blocked=<reason> marks a plant that is not loaded from the directory listed.
    safe-dll-search=0 on a System32 name says that this host searches the current directory
    before System32. Test-TcpkCwdDllHijack reports who sets the current directory.
    Confidence is Inferred wherever one of these decides the severity.

    Off Windows the KnownDLL set is the static fallback, the System32 probe is skipped
    (Evidence 'system-probe=skipped') and Confidence is Inferred. Use -Verbose to see
    the counts of names the resolver did not report.

    Test-TcpkPeImports asks the same question with the same resolver inputs and emits
    pe-imports.phantom (Basis Inferred). Both findings share Subject
    "<importer>|<dll>", Dimension 'dll-load-resolution' and ObsValue (the verdict), so
    the redundancy pass keeps this check's Measured finding.

.PARAMETER Path
    File or directory to scan.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    Clear-TcpkDllResolveCache

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }

    $notReported = @{}
    $skippedImporters = 0
    $pkgOpen = New-Object 'System.Collections.Generic.List[string]'

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        if (Test-TcpkIsKernelImage -Info $info) { $skippedImporters++; continue }
        # The directory the loader searches for this importer's bare-name imports: the scan root,
        # or, for a DLL an exe reaches through its imports, that exe's directory. For a hosted DLL
        # (svchost.exe, dllhost.exe, ...) its own directory, which is a lead.
        $appDir = Get-TcpkImporterAppDir -ImporterPath $pe.FullName -Root $root

        # Normal imports first, then delay-load imports. A delay-load resolves at FIRST CALL
        # from the process search path rather than at load time, so it gets its own RuleId
        # and its own wording. A stem seen in the normal table is not evaluated again as a
        # delay import.
        $candidates = New-Object 'System.Collections.Generic.List[object]'
        foreach ($imp in @($info.Imports))      { $candidates.Add([pscustomobject]@{ Name = "$imp"; Delay = $false }) }
        foreach ($imp in @($info.DelayImports)) { $candidates.Add([pscustomobject]@{ Name = "$imp"; Delay = $true  }) }

        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($cand in $candidates) {
            if ([string]::IsNullOrWhiteSpace($cand.Name)) { continue }
            $kind = 'import'
            if ($cand.Delay) { $kind = 'delay' }

            $v = Resolve-TcpkDllPlantability -Name $cand.Name -LoadKind $kind -ImporterPath $pe.FullName `
                -ImporterInfo $info -AppDir $appDir
            if (-not $v.Stem) { continue }
            if (-not $seen.Add($v.Stem)) { continue }

            if ($v.Verdict -ne 'phantom-lead' -and $v.Verdict -ne 'app-dir-lead') {
                $notReported[$v.Reason] = 1 + [int]$notReported[$v.Reason]
                continue
            }
            # A shipped copy is what the loader takes. Its replaceability is a property of the
            # directory, which the install-dir and ACL checks report.
            if ($v.Class -eq 'bundled-beside') {
                $notReported[$v.Reason] = 1 + [int]$notReported[$v.Reason]
                continue
            }

            $dll = $v.Stem
            $w = $v.Writable
            $evaluated = ($null -ne $w -and $w.Evaluated)
            $writable  = ($evaluated -and $w.Writable)

            # Severity and the loader context (who runs this importer) come from the helper
            # the import-table DLL checks share, so they score a plant the same way.
            $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $pe.FullName -Root $root
            $sev = $pc.Severity
            # A packaged program does not search the current directory or PATH.
            if ($pc.Suppress) {
                $notReported[$pc.Suppress] = 1 + [int]$notReported[$pc.Suppress]
                if ($pc.Suppress -eq 'packaged-not-evaluated') { $pkgOpen.Add("$dll ($($pe.Name))") }
                continue
            }

            $rootTok = 'not-evaluated'
            if ($evaluated) { if ($writable) { $rootTok = 'true' } else { $rootTok = 'false' } }

            $evParts = New-Object 'System.Collections.Generic.List[string]'
            if ($cand.Delay) { $kindTxt = 'delay-load imports' } else { $kindTxt = 'imports' }
            $evParts.Add("$kindTxt $dll")
            $evParts.Add("verdict=$($v.Verdict)")
            $evParts.Add("reason=$($v.Reason)")
            if ($v.LoadDir) { $evParts.Add("load-dir=$($v.LoadDir)") }
            $evParts.Add("load-dir writable=$rootTok")
            if ($writable -and $w.By) { $evParts.Add("writable-by=$($w.By)") }
            if ($v.Class -eq 'system32-name') {
                $evParts.Add('system-resolved=true')
            } elseif ($v.Class -eq 'phantom') {
                if ("$($v.ReasonText)".Contains('system-probe=skipped')) { $evParts.Add('system-probe=skipped') } else { $evParts.Add('system-resolved=false') }
            }
            if ($v.SetSource) { $evParts.Add("set-source=$($v.SetSource)") }
            foreach ($t in $pc.Evidence) { $evParts.Add($t) }

            $dirTxt = "$($v.LoadDir)"
            if ($pc.NoPlantDir) {
                $writeNote = "The importer's DependentLoadFlags keep its static imports out of the application directory, so severity is capped at LOW: the lead holds only where that flag is not applied to this load."
            } elseif ($writable -and $pc.Blocked) {
                $writeNote = "The load directory $dirTxt is writable by $($w.By)."
            } elseif ($pc.HostedDir -and $writable) {
                $writeNote = "The folder of the importer, $dirTxt, is writable by $($w.By)."
            } elseif ($pc.HostedDir -and $evaluated) {
                $writeNote = "The folder of the importer, $dirTxt, is not writable by Everyone / Authenticated Users / Users / INTERACTIVE."
            } elseif ($writable) {
                $writeNote = "The load directory $dirTxt is writable by $($w.By), so a standard user can plant the DLL there directly."
            } elseif ($pc.NamedUser) {
                $writeNote = "The load directory $dirTxt is writable by the local user $($pc.NamedUser), so that user can plant the DLL there directly."
            } elseif ($evaluated -and ($pc.SearchClosed -or $pc.DefaultDirs -or $pc.Blocked)) {
                $writeNote = "The load directory $dirTxt is not writable by Everyone / Authenticated Users / Users / INTERACTIVE."
            } elseif ($evaluated -and $v.DependentLoadNoCwdPath) {
                $writeNote = "The directory measured, $dirTxt, is not writable by Everyone / Authenticated Users / Users / INTERACTIVE. No exe under the scanned path was found to load this importer, so its application directory is not known and may be another one."
            } elseif ($evaluated) {
                $writeNote = "The load directory $dirTxt is not writable by Everyone / Authenticated Users / Users / INTERACTIVE, so a standard user cannot plant there directly. It remains reportable: a writable directory later on the search path (the current directory or PATH) still resolves the import to attacker content."
            } elseif ($null -ne $w -and "$($w.Why)" -eq 'copy') {
                $writeNote = "Load-directory writability was not evaluated: $dirTxt is a copy unpacked for the scan, and its permissions say nothing about the installation."
            } elseif ($null -ne $w -and $w.Why) {
                $writeNote = "Load-directory writability was not evaluated: $dirTxt is on a share or on a drive that does not exist here, and was not opened."
            } else {
                $writeNote = 'Load-directory writability was not evaluated (it needs a live Windows host and a readable ACL).'
            }

            if ($v.Verdict -eq 'phantom-lead') { $titleLead = 'Phantom DLL plantable' } else { $titleLead = 'DLL search-order plantable' }
            $conf = $pc.Confidence

            if ($cand.Delay) {
                $ruleId  = 'dllsearch.delayload-phantom'
                $kindDsc = ('This PE DELAY-loads the DLL. A delay-load is resolved at the FIRST ' +
                    'CALL into the DLL, not at process start, so the search runs against the ' +
                    'process state at that moment. That is a wider hijack window than a normal ' +
                    'import: the working directory may have changed, and the resolution happens ' +
                    'long after any start-up integrity check has completed. ')
                $fixTxt  = 'Ship the DLL with the application. Where the delay-load is intentional, pin resolution with a delay-load helper hook that loads by full path, or call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) at start-up so the late resolution cannot reach a writable directory.'
            } else {
                $ruleId  = 'dllsearch.phantom-dll'
                $kindDsc = 'This PE imports the DLL in its normal import table, resolved at process load. '
                $fixTxt  = 'Ship the DLL with the application, use a full path in LoadLibrary, link with /DEPENDENTLOADFLAG:0x800 for a System32 dependency, or call SetDefaultDllDirectories/AddDllDirectory to restrict the search path.'
            }

            New-TcpkFinding -Module 'static' -RuleId $ruleId `
                -Severity $sev -Confidence $conf `
                -Title "${titleLead}: $dll ($kindTxt, in $($pe.Name))" `
                -File $pe.FullName `
                -Evidence ($evParts.ToArray() -join '; ') `
                -Cwe @('CWE-427','CWE-426') `
                -Description ($kindDsc + 'Resolver: ' + $v.ReasonText + '. ' +
                    'An attacker who can write to a directory the loader searches for this ' +
                    'name can plant a malicious DLL and execute code under the application ' +
                    'identity. ' + $writeNote + ' ' + $pc.Note) `
                -Fix $fixTxt `
                -AttributionBasis 'established-code' `
                -Subject "$($pe.FullName)|$dll" -Dimension 'dll-load-resolution' `
                -ObsValue $v.Verdict -Basis 'Measured'
        }
    }

    New-TcpkPackagedOpenFinding -Names $pkgOpen -Root $root -Caller 'Test-TcpkPhantomDlls' -Basis 'Measured'

    if ($notReported.Count -or $skippedImporters) {
        $parts = @($notReported.Keys | Sort-Object | ForEach-Object { "$_=$($notReported[$_])" })
        Write-Verbose ("Test-TcpkPhantomDlls: not reported by resolver reason: $($parts -join ', '); " +
            "kernel-mode importers skipped: $skippedImporters.")
    }
}
