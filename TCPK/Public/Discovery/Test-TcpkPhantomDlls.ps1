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
        (VC80 / VC90 CRT, MFC, ATL, OpenMP, comctl32 v6, gdiplus).
      * Names shipped in the importer's own directory or in the application
        directory (the scan root). The shipped copy is what loads; whether that
        directory accepts new files is the install-dir and ACL checks' finding.
        Shipped names elsewhere in the tree do not count.
      * delay import of node.exe from a .node addon (the addon's delay-load hook
        returns the host process module).
      * Every import of a kernel-mode image (Subsystem 1 importing ntoskrnl.exe,
        hal.dll or a .sys, without ntdll.dll) and every framework file.

    LIMIT. KnownDLL names stay unreported and side-by-side names stay unreported even
    when the importer directory is writable. A writable application directory lets an
    attacker drop a redirection manifest or an <exe>.local folder that overrides both,
    but that directory is already its own finding (install-dir and ACL checks), and
    once it holds the attacker can replace the application's own binaries.

    SEVERITY. HIGH when the directory the loader would take the plant from is writable
    by a low-privileged principal (Everyone, Authenticated Users, Users, INTERACTIVE and
    the other low-privileged SIDs Get-TcpkPlantGrants knows; the scanning account and the
    owner are not counted). MEDIUM when it is not, because a writable directory later on
    the search path or a launch from an attacker-controlled directory still reaches the
    plant. MEDIUM, with "load-dir writable=not-evaluated", when writability could not be
    read (off Windows, or the ACL read failed). Capped at LOW when the importer sets
    DependentLoadFlags 0x800 (static imports resolved from System32 only); Evidence then
    carries dependent-load-flags=0x800.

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

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        if (Test-TcpkIsKernelImage -Info $info) { $skippedImporters++; continue }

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
                -ImporterInfo $info -AppDir $root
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

            $sev = 'MEDIUM'
            if ($writable) { $sev = 'HIGH' }
            if ($v.DependentLoadSystem32) { $sev = 'LOW' }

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
            if ($v.DependentLoadSystem32) { $evParts.Add('dependent-load-flags=0x800') }

            $dirTxt = "$($v.LoadDir)"
            if ($v.DependentLoadSystem32) {
                $writeNote = 'The importer sets DependentLoadFlags 0x800 (static imports resolved from System32 only), so severity is capped at LOW: the lead holds only where that flag is not applied to this load.'
            } elseif ($writable) {
                $writeNote = "The load directory $dirTxt is writable by $($w.By), so a standard user can plant the DLL there directly."
            } elseif ($evaluated) {
                $writeNote = "The load directory $dirTxt is not writable by Everyone / Authenticated Users / Users / INTERACTIVE, so a standard user cannot plant there directly. It remains reportable: a writable directory later on the search path, or launching a copy of the binary from an attacker-controlled directory, still resolves the import to attacker content."
            } else {
                $writeNote = 'Load-directory writability was not evaluated (it needs a live Windows host and a readable ACL), so severity is held at MEDIUM.'
            }

            if ($v.Verdict -eq 'phantom-lead') { $titleLead = 'Phantom DLL plantable' } else { $titleLead = 'DLL search-order plantable' }
            $conf = "$($v.Confidence)"
            if (-not $conf) { $conf = 'Inferred' }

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
                    'identity. ' + $writeNote) `
                -Fix $fixTxt `
                -AttributionBasis 'established-code' `
                -Subject "$($pe.FullName)|$dll" -Dimension 'dll-load-resolution' `
                -ObsValue $v.Verdict -Basis 'Measured'
        }
    }

    if ($notReported.Count -or $skippedImporters) {
        $parts = @($notReported.Keys | Sort-Object | ForEach-Object { "$_=$($notReported[$_])" })
        Write-Verbose ("Test-TcpkPhantomDlls: not reported by resolver reason: $($parts -join ', '); " +
            "kernel-mode importers skipped: $skippedImporters.")
    }
}
