function Test-TcpkPeImports {
<#
.SYNOPSIS
    A03 - Plantable DLL imports (DLL hijack candidates).

.DESCRIPTION
    For every PE under the path, reads its normal import table (data directory 1) and
    asks the shared DLL plantability resolver (Resolve-TcpkDllPlantability,
    TCPK/Private/_DllResolve.ps1) where the loader would take each name from. Delay
    imports are not read here; Test-TcpkPhantomDlls reports them.

    Reported as pe-imports.phantom:
      * phantom-lead - the name is not shipped beside the importer or in the
                       application directory (the scan root), is not a KnownDLL, is
                       not supplied by a side-by-side manifest dependency and is not in
                       the system directory, so the search reaches the current folder
                       and PATH.
      * app-dir-lead - the name exists in System32 / SysWOW64 on the scan host but is
                       NOT a KnownDLL there. The application directory is searched before
                       System32, so a copy planted there wins. Presence in System32 does
                       not make such a name safe. An import by explicit path into a
                       writable directory is reported the same way.

    Not reported: API set contract names (api- or ext- prefix); KnownDLLs of the SCAN
    HOST (live \KnownDlls, else the registry key, else a static fallback list off
    Windows; this is the scan host's set, not necessarily the target's); names an
    importer manifest supplies through a side-by-side dependency; names shipped in the
    importer's own directory or the application directory (the shipped copy is what
    loads); every import of a kernel-mode image; framework files.

    LIMIT. KnownDLL and side-by-side names stay unreported even when the importer
    directory is writable. That directory is already its own finding (install-dir and
    ACL checks), and once it holds the attacker can replace the application's own
    binaries.

    SEVERITY. Same model and loader context as Test-TcpkPhantomDlls (shared helper
    Get-TcpkDllPlantContext): HIGH when the importer runs privileged and the load
    directory is writable by a low-privileged principal or a phantom name reaches a
    machine PATH directory a standard user can write or create; HIGH also for a writable
    load directory when the search for a privileged loader was incomplete
    (loader-lookup=incomplete); MEDIUM for a writable load directory with no privileged
    loader found; LOW for a name that exists in System32 when the load directory is not
    writable; MEDIUM otherwise. DependentLoadFlags on the importer and an image-load
    policy of the exes that load it lower the severity as described there. So do the rules
    for a DLL that svchost.exe, dllhost.exe, WmiPrvSE.exe or mmc.exe loads, for .node and
    .pyd files and for the programs of an MSIX package (dllsearch.packaged-not-evaluated).

    Test-TcpkPhantomDlls emits dllsearch.phantom-dll for the same imports with the
    same resolver inputs. Both set Subject "<importer>|<dll>", Dimension
    'dll-load-resolution' and ObsValue (the verdict); this check sets Basis Inferred
    and PhantomDlls Basis Measured, so the redundancy pass keeps the PhantomDlls
    finding when both run. Standalone, this check still reports every import.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    Clear-TcpkDllResolveCache

    $item = Get-Item -LiteralPath $Path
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

        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($imp in @($info.Imports)) {
            if ([string]::IsNullOrWhiteSpace("$imp")) { continue }

            $v = Resolve-TcpkDllPlantability -Name "$imp" -LoadKind 'import' -ImporterPath $pe.FullName `
                -ImporterInfo $info -AppDir $appDir
            if (-not $v.Stem) { continue }
            if (-not $seen.Add($v.Stem)) { continue }

            if ($v.Verdict -ne 'phantom-lead' -and $v.Verdict -ne 'app-dir-lead') {
                $notReported[$v.Reason] = 1 + [int]$notReported[$v.Reason]
                continue
            }
            if ($v.Class -eq 'bundled-beside') {
                $notReported[$v.Reason] = 1 + [int]$notReported[$v.Reason]
                continue
            }

            $dll = $v.Stem
            $w = $v.Writable
            $evaluated = ($null -ne $w -and $w.Evaluated)
            $writable  = ($evaluated -and $w.Writable)

            # Same scoring and loader context as Test-TcpkPhantomDlls (Get-TcpkDllPlantContext).
            $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $pe.FullName -Root $root
            $sev = $pc.Severity
            if ($pc.Suppress) {
                $notReported[$pc.Suppress] = 1 + [int]$notReported[$pc.Suppress]
                if ($pc.Suppress -eq 'packaged-not-evaluated') { $pkgOpen.Add("$dll ($($pe.Name))") }
                continue
            }

            $rootTok = 'not-evaluated'
            if ($evaluated) { if ($writable) { $rootTok = 'true' } else { $rootTok = 'false' } }

            $evParts = New-Object 'System.Collections.Generic.List[string]'
            $evParts.Add("import=$dll")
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

            if ($v.Verdict -eq 'phantom-lead') { $titleLead = 'Phantom DLL import' } else { $titleLead = 'Search-order DLL import' }
            $conf = $pc.Confidence

            New-TcpkFinding -Module 'static' -RuleId 'pe-imports.phantom' `
                -Severity $sev -Confidence $conf `
                -Title "${titleLead}: $dll (imports, in $($pe.Name))" `
                -File $pe.FullName `
                -Evidence ($evParts.ToArray() -join '; ') `
                -Cwe @('CWE-427') `
                -Description ('Resolver: ' + $v.ReasonText + '. A file of this name planted in a ' +
                    'directory the loader searches for it is loaded into the process at start-up. ' + $pc.Note) `
                -Fix 'Ship the DLL alongside the executable, link with /DEPENDENTLOADFLAG:0x800 for a System32 dependency, or load it with LoadLibraryEx + LOAD_LIBRARY_SEARCH_SYSTEM32.' `
                -AttributionBasis 'established-code' `
                -Subject "$($pe.FullName)|$dll" -Dimension 'dll-load-resolution' `
                -ObsValue $v.Verdict -Basis 'Inferred'
        }
    }

    New-TcpkPackagedOpenFinding -Names $pkgOpen -Root $root -Caller 'Test-TcpkPeImports'

    if ($notReported.Count -or $skippedImporters) {
        $parts = @($notReported.Keys | Sort-Object | ForEach-Object { "$_=$($notReported[$_])" })
        Write-Verbose ("Test-TcpkPeImports: not reported by resolver reason: $($parts -join ', '); " +
            "kernel-mode importers skipped: $skippedImporters.")
    }
}
