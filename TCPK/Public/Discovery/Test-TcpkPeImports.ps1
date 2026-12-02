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

    SEVERITY. Same model as Test-TcpkPhantomDlls: HIGH when the load directory is
    writable by a low-privileged principal, MEDIUM when it is not or when writability
    was not evaluated, capped at LOW when the importer sets DependentLoadFlags 0x800.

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

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        if (Test-TcpkIsKernelImage -Info $info) { $skippedImporters++; continue }

        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($imp in @($info.Imports)) {
            if ([string]::IsNullOrWhiteSpace("$imp")) { continue }

            $v = Resolve-TcpkDllPlantability -Name "$imp" -LoadKind 'import' -ImporterPath $pe.FullName `
                -ImporterInfo $info -AppDir $root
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

            $sev = 'MEDIUM'
            if ($writable) { $sev = 'HIGH' }
            if ($v.DependentLoadSystem32) { $sev = 'LOW' }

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
            if ($v.DependentLoadSystem32) { $evParts.Add('dependent-load-flags=0x800') }

            if ($v.Verdict -eq 'phantom-lead') { $titleLead = 'Phantom DLL import' } else { $titleLead = 'Search-order DLL import' }
            $conf = "$($v.Confidence)"
            if (-not $conf) { $conf = 'Inferred' }

            New-TcpkFinding -Module 'static' -RuleId 'pe-imports.phantom' `
                -Severity $sev -Confidence $conf `
                -Title "${titleLead}: $dll (imports, in $($pe.Name))" `
                -File $pe.FullName `
                -Evidence ($evParts.ToArray() -join '; ') `
                -Cwe @('CWE-427') `
                -Description ('Resolver: ' + $v.ReasonText + '. A file of this name planted in a ' +
                    'directory the loader searches for it is loaded into the process at start-up.') `
                -Fix 'Ship the DLL alongside the executable, link with /DEPENDENTLOADFLAG:0x800 for a System32 dependency, or load it with LoadLibraryEx + LOAD_LIBRARY_SEARCH_SYSTEM32.' `
                -AttributionBasis 'established-code' `
                -Subject "$($pe.FullName)|$dll" -Dimension 'dll-load-resolution' `
                -ObsValue $v.Verdict -Basis 'Inferred'
        }
    }

    if ($notReported.Count -or $skippedImporters) {
        $parts = @($notReported.Keys | Sort-Object | ForEach-Object { "$_=$($notReported[$_])" })
        Write-Verbose ("Test-TcpkPeImports: not reported by resolver reason: $($parts -join ', '); " +
            "kernel-mode importers skipped: $skippedImporters.")
    }
}
