function Test-TcpkPInvokeSurface {
<#
.SYNOPSIS
    A17. P/Invoke surface: bare-name DllImport declarations that the DLL search order can
    satisfy from a planted file.

.DESCRIPTION
    Reads each first-party managed assembly's P/Invoke declarations from IL metadata
    (ImplMap/ModuleRef, Get-TcpkPInvokeImportVerdicts) and asks the shared DLL plantability
    resolver (Resolve-TcpkDllPlantability -Managed, _DllResolve.ps1) what each bare module name
    resolves to. The module name is normalised to its stem first, so [DllImport("kernel32")]
    and [DllImport("kernel32.dll")] are one module. The DefaultDllImportSearchPaths value of each
    declaration (method attribute, else assembly attribute) is passed to the resolver.

    One pinvoke.bare-name finding is emitted per module (not per assembly), and the Title ends
    with ': <module>' so audit aggregation keeps every module name.

      phantom-lead   MEDIUM  the name resolves nowhere the loader looks, so the search reaches
                             the current directory and PATH
      app-dir-lead   LOW     the copy the loader takes is in the assembly or application
                             directory (shipped beside it, a non-KnownDLL System32 name that the
                             assembly directory precedes, or a DefaultDllImportSearchPaths value
                             that searches the application directory only)
      SetDefaultDllDirectories imported by the assembly, or dependent-load-flags=0x800 on the
      importer, caps the finding at LOW.
      not-plantable, host-resolved and skip verdicts (KnownDLL, API set contract, SxS,
      DefaultDllImportSearchPaths System32 without AssemblyDirectory) emit nothing.

    LIMITS.
      A. The KnownDLL set is the scan host's set (live \KnownDlls, then the registry key, then a
         static fallback list off Windows), not the target's. A managed P/Invoke of a KnownDLL
         name is treated as not-plantable, like a native import.
      B. KnownDLL names stay not-plantable and SxS-declared names stay host-resolved even when
         the assembly directory is writable. A directory that accepts new files from a
         low-privileged user is already its own finding (install-dir.user-writable / acl.*
         checks), and once that holds the attacker can replace the assembly itself, so a
         per-import finding for kernel32 and the like would add noise and no information.
      Path-qualified module names are not bare-name imports and are not reported by this rule.
      Off Windows the system directory and directory ACLs cannot be read, so a lead carries
      system-probe=skipped / writable=not-evaluated in its Evidence.

    Also reports dllsearch.setdlldirectory-relative: SetDllDirectory called with a relative
    path literal (read from IL).

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    # Directory listings, ACL results and manifest dependencies describe the target, so they
    # are not carried over from a previous cmdlet or scan.
    Clear-TcpkDllResolveCache

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }

        # P/Invoke imports read from IL metadata (ImplMap/ModuleRef) via Cecil, NOT a PE-text
        # scan. A compiled [DllImport("x.dll")] stores "x.dll" as a bare ModuleRef string and never
        # emits the token "DllImport", so the former `DllImport...".dll"` text regex matched zero
        # real binaries (confirmed dead 2026-10-15). Native PEs return nothing here (Cecil cannot
        # read unmanaged binaries); native import tables are covered by the PE import checks.
        $piv = @(Get-TcpkPInvokeImportVerdicts -DllPath $pe.FullName)
        if ($piv.Count) {
            $sumRow = @($piv | Where-Object { $_ -and $_.Kind -eq 'summary' })[0]
            $hardenedSearch = [bool]($sumRow -and $sumRow.HardenedSearch)
            $importRows = @($piv | Where-Object { $_ -and $_.Kind -eq 'import' })

            foreach ($g in (Get-TcpkPInvokeModuleVerdicts -Rows $importRows -ImporterPath $pe.FullName)) {
                if ($g.IsPath) { continue }
                $res = $g.Result
                if ($null -eq $res) { continue }
                $verdict = "$($res.Verdict)"
                if ($verdict -ne 'phantom-lead' -and $verdict -ne 'app-dir-lead') { continue }

                $sev = 'LOW'
                if ($verdict -eq 'phantom-lead') { $sev = 'MEDIUM' }
                if ($hardenedSearch) { $sev = 'LOW' }
                # Gated on the field, never on the verdict or ReasonText wording.
                if ($res.DependentLoadSystem32) { $sev = 'LOW' }

                $stem = "$($g.Stem)"
                $ev = New-Object 'System.Collections.Generic.List[string]'
                $ev.Add("module $stem in $($pe.Name), declared as '$(@($g.Names) -join "', '")' (IL: ImplMap/ModuleRef)")
                $ent = @($g.Entries)
                $entTxt = (@($ent | Select-Object -First 8) -join ', ')
                if ($ent.Count -gt 8) { $entTxt += " ...(+$($ent.Count - 8) more)" }
                $ev.Add("$($g.Decls) declaration(s); entry points: $entTxt")
                $ev.Add("verdict=$verdict class=$($res.Class) reason=$($res.Reason)")
                $ev.Add("resolver: $($res.ReasonText)")
                $ev.Add("DefaultDllImportSearchPaths: $(@($g.SearchPaths) -join ', ')")
                foreach ($o in @($g.Others)) { $ev.Add("other declarations of this module: $o") }
                if ($hardenedSearch) {
                    $ev.Add('SetDefaultDllDirectories imported by the assembly: severity capped at LOW')
                } else {
                    $ev.Add('no SetDefaultDllDirectories import')
                }
                if ($res.DependentLoadSystem32) { $ev.Add('dependent-load-flags=0x800: severity capped at LOW') }

                $cls = "$($res.Class)"
                $desc = ''
                $fix = ''
                if ($verdict -eq 'phantom-lead') {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename. The DLL plantability resolver found no copy beside the assembly, the name is not a KnownDLL or a side-by-side assembly on the scan host, and (where the system directory could be probed) no copy is there either, so the runtime''s search runs on to the current directory and PATH. A DLL of this name planted in a writable directory on that path is loaded into the process at the first call. Off Windows the system directory is not probed (system-probe=skipped in Evidence): confirm the module is absent from System32 on the target.'
                    $fix = 'Ship the native module beside the assembly, load it from a full path (NativeLibrary.Load with an absolute path, or a DllImportResolver), or mark the declaration [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] when it is a system DLL, so the search never reaches the current directory or PATH.'
                } elseif ($cls -eq 'bundled-beside') {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename, and the module ships in the assembly or application directory, so the runtime takes that copy. It can be substituted only by someone who can write that directory; a directory writable by a low-privileged user is reported on its own by the install-dir and ACL checks, and in that case the managed assembly itself can be replaced too.'
                    $fix = 'Keep the install directory writable by administrators only. Loading the module by full path removes the dependence on search order.'
                } elseif ($cls -eq 'system32-name') {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename. The module exists in the system directory of the scan host but is not a KnownDLL there, and the runtime probes the assembly directory (and the OS search checks the application directory) before System32, so a copy planted in that directory is loaded instead of the system one.'
                    $fix = 'Mark the declaration [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] so the runtime loads it with LOAD_LIBRARY_SEARCH_SYSTEM32, and keep the install directory writable by administrators only.'
                } elseif ($cls -eq 'searchpath-appdir') {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename under a DefaultDllImportSearchPaths value that searches the application directory and not the current directory or PATH. The module is plantable only through the application directory.'
                    $fix = 'Use DllImportSearchPath.System32 for system DLLs, ship private modules beside the assembly, and keep the install directory writable by administrators only.'
                } else {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename and the DLL plantability resolver places the copy the loader takes in the assembly or application directory. See the resolver text in Evidence.'
                    $fix = 'Load the module by full path or restrict the search with DefaultDllImportSearchPaths, and keep the install directory writable by administrators only.'
                }

                New-TcpkFinding -Module 'static' -RuleId 'pinvoke.bare-name' `
                    -Severity $sev -Confidence 'Inferred' `
                    -Title "Bare-name P/Invoke import: $($pe.Name): $stem" `
                    -File $pe.FullName -Evidence ($ev -join ' | ') `
                    -Cwe @('CWE-427') `
                    -AttributionBasis 'established-code' -Subject $pe.FullName `
                    -Description $desc -Fix $fix
            }
        }

        # SetDllDirectory with a RELATIVE literal path widens the search order with a
        # current-directory-relative folder (read from IL; the empty-string hardening form and
        # rooted/absolute paths are not flagged).
        foreach ($v in (Get-TcpkDllSearchWidenVerdicts -DllPath $pe.FullName)) {
            $ev2 = New-Object 'System.Collections.Generic.List[string]'
            $ev2.Add("SetDllDirectory('$($v.PathArg)') adds a relative directory to the DLL search order.")
            $ev2.Add('')
            $ev2.Add('LOCATION (open THIS assembly in ILSpy/dnSpy):')
            $ev2.Add("  Assembly : $($v.Assembly)")
            $ev2.Add("  Namespace: $($v.Namespace)")
            $ev2.Add("  Type     : $($v.Type)")
            $ev2.Add("  Method   : $($v.Method)")
            $ev2.Add("  MD token : $($v.Token)")
            $ev2.Add('')
            $ev2.Add('IL PROOF (the path literal fed to SetDllDirectory):')
            $ev2.Add($v.Il)
            New-TcpkFinding -Module 'static' -RuleId 'dllsearch.setdlldirectory-relative' `
                -Severity 'MEDIUM' -Confidence 'Confirmed (IL)' `
                -Title "$($pe.Name) adds a relative directory to the DLL search path: '$($v.PathArg)'" `
                -File $pe.FullName -Evidence ($ev2 -join "`n") `
                -Cwe @('CWE-427','CWE-426') `
                -AttributionBasis 'established-code' -Subject $pe.FullName `
                -Description 'The binary calls SetDllDirectory with a relative path literal, inserting a current-directory-relative folder into the DLL search order for every subsequent load in the process. The current directory is often attacker-influenceable (a working directory, a download or share path), so a DLL planted there under the name of a later import loads into the process. The empty-string form SetDllDirectory("") is the safe call (it removes the current directory) and is not flagged; this is a non-empty relative path.' `
                -Fix 'Pass an absolute, admin-only path to SetDllDirectory, or call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR) and AddDllDirectory with a full path instead.'
        }
    }
}
