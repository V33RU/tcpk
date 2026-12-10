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

    WHO LOADS IT. The .NET programs of the target are followed through the assembly references in
    their metadata (_ManagedHost.ps1), so a finding names the program, its bitness, the directory
    its OS search starts in and the account behind it (service, scheduled task, elevation manifest,
    COM registration, or a service or task command 'dotnet app.dll').

      HIGH    a standard user can write a directory that is searched before the copy that loads,
              replace that copy, or write a machine PATH directory the search reaches, and a
              privileged process loads it. Confirmed with boundary=true when the references lead from
              that program to the assembly and its code calls into the module; else a lead
      HIGH    such a load directory or file, and the list of services, tasks or COM registrations
              was incomplete (loader-lookup=incomplete)
      MEDIUM  such a load directory or file, and no privileged process was found, or no code of the
              assembly calls into the module
      LOW     only a machine PATH directory is writable and no privileged process was found: a
              property of the host. Also the name of a library that only Unix systems have
      INFO    nothing of it is writable on this host. A module that ships with the target and cannot
              be replaced gives no finding
    When the permissions could not be read (not Windows, an unpacked copy), or the target is a library
    without any program, the score says only how far the search goes:
      phantom-lead   MEDIUM  the name resolves nowhere the loader looks, so the search reaches
                             the current directory and PATH
      app-dir-lead   LOW     the copy the loader takes is in the assembly or application
                             directory (shipped beside it, a non-KnownDLL System32 name that the
                             assembly directory precedes, or a DefaultDllImportSearchPaths value
                             that searches the application directory only)
      SetDefaultDllDirectories imported by the assembly, or dependent-load-flags=0x800 on the
      importer, caps these two at LOW. The call does not change the probe of the assembly directory,
      so a writable assembly directory is not capped.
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
      C. An assembly that is loaded by path (a plug-in) is tied to the programs in its folder or the
         nearest folder above. That is a lead and never carries boundary=true.
      D. A service wrapper that keeps the command 'dotnet app.dll' in settings of its own is not
         followed to the application.
      Path-qualified module names are not bare-name imports and are not reported by this rule.
      Off Windows the system directory and directory ACLs cannot be read, so a lead carries
      system-probe=skipped / writable=not-evaluated in its Evidence.

    Also reports dllsearch.setdlldirectory-relative: SetDllDirectory called with a relative
    path literal (read from IL), and pinvoke.not-evaluated: what could not be read.

.PARAMETER Path
    File or directory.

.PARAMETER BundleSource
    The directory of the single-file .NET programs that -Path was unpacked from, one folder per
    program. The assemblies are then judged as the program sees them, in the directory of the program.

.EXAMPLE
    Test-TcpkPInvokeSurface -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$BundleSource = '')

    # Directory listings, ACL results and manifest dependencies describe the target, so they
    # are not carried over from a previous cmdlet or scan.
    Clear-TcpkDllResolveCache

    $map = $null
    $relevant = $false
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        if ($null -eq $map) { $map = New-TcpkManagedTarget -Path $Path -BundleSource $BundleSource }
        if (Test-TcpkCheckBudgetExpired) {
            $relevant = $true
            Add-TcpkDotnetSkip -Run $map.Run -Text "time ran out before $($pe.Name) and the files after it were read"
            break
        }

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

            $unit = $null
            if ($importRows.Count) { $relevant = $true; $unit = Get-TcpkManagedUnit -Map $map -File $pe.FullName }
            if ($null -eq $unit) { $importRows = @() }

            foreach ($g in (Get-TcpkPInvokeModuleVerdicts -Rows $importRows -ImporterPath $(if ($unit) { $unit.As }) -AppDir $(if ($unit) { $unit.AppDir }) -Bitness $(if ($unit) { $unit.Bitness }))) {
                if ($g.IsPath -or $null -eq $g.Result) { continue }
                # With one program at most, the verdict of the group is the verdict.
                if ($unit.Hosts.Count -le 1 -and @('phantom-lead', 'app-dir-lead') -notcontains "$($g.Result.Verdict)") { continue }
                $loads = foreach ($mh in $unit.Judge) {
                    foreach ($sp in $g.SpValues) {
                        Resolve-TcpkManagedLoad -Name $g.Names[0] -AssemblyPath $unit.As -SearchPaths $sp -ManagedHost $mh.Item -Map $map `
                            -Bitness $unit.Bitness -Hardened $hardenedSearch -CodePath $pe.FullName
                    }
                }
                $load = Select-TcpkManagedLoad -Loads @($loads)
                if (-not (Test-TcpkManagedLoadReported -Load $load -Run $map.Run -What "$($pe.Name): $($g.Stem)")) { continue }
                $res = $load.Result
                $verdict = "$($res.Verdict)"
                $sev = $load.Severity
                $said = Format-TcpkManagedLoad -Load $load
                # The cap concerns the search by name; a measured plant is not one.
                $capped = ($null -eq $load.Plant)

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
                if ($hardenedSearch -and $capped) {
                    $ev.Add('SetDefaultDllDirectories imported by the assembly: severity capped at LOW')
                } elseif ($hardenedSearch) {
                    $ev.Add('SetDefaultDllDirectories imported by the assembly')
                } else {
                    $ev.Add('no SetDefaultDllDirectories import')
                }
                # Gated on the field, never on the verdict or ReasonText wording.
                if ($res.DependentLoadSystem32 -and $capped) { $ev.Add('dependent-load-flags=0x800: severity capped at LOW') }
                foreach ($t in $said.Tokens) { $ev.Add($t) }

                $cls = "$($res.Class)"
                $desc = ''
                $fix = ''
                if ($verdict -eq 'phantom-lead' -and -not $load.Search.CwdPath) {
                    $desc = 'The assembly declares a P/Invoke that names this native module by bare filename. The DLL plantability resolver found no copy, and the DefaultDllImportSearchPaths value of the declaration leaves the current directory and PATH out of the search. The module is plantable only through the directories in searched= in Evidence.'
                    $fix = 'Ship the native module beside the assembly, or use DllImportSearchPath.System32 alone when it is a system DLL, and keep the install directory writable by administrators only.'
                } elseif ($verdict -eq 'phantom-lead') {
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
                    -Severity $sev -Confidence $load.Confidence `
                    -Title "Bare-name P/Invoke import: $($pe.Name): $stem" `
                    -File $pe.FullName -Evidence ($ev -join ' | ') `
                    -Cwe @('CWE-427') `
                    -AttributionBasis 'established-code' -Subject $pe.FullName -Dimension "pinvoke-load:$stem" -ObsValue "$verdict/$($load.State)" `
                    -Description ("$desc $($said.Note)".Trim()) -Fix $fix
            }
        } else {
            $hd = Read-TcpkClrHeader -Path $pe.FullName
            if ($hd.Managed -or $hd.Error) {
                $relevant = $true
                Add-TcpkDotnetSkip -Run $map.Run -Text "the P/Invoke declarations of $($pe.Name) were not read"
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

    if ($relevant) { New-TcpkManagedSkipFinding -Map $map -What 'P/Invoke search' -Dimension 'pinvoke-not-evaluated' }
}
