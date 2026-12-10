function Test-TcpkReflectionLoading {
<#
.SYNOPSIS
    Code a .NET assembly loads at run time: from where, for whom, and who can put a file there.

.DESCRIPTION
    Reads the IL of every first-party .NET assembly under -Path with Mono.Cecil and follows the path
    argument of each load call back to how it is built (Get-TcpkManagedLoadSites): string literals,
    Path.Combine and String.Concat, Environment.GetFolderPath, the base directory, the location of an
    assembly, environment variables, appSettings keys, the temp directory, and the files of a
    Directory.GetFiles or EnumerateFiles listing. The path is resolved for the program that runs the
    assembly, and the ACL of what it names is read by SID and access mask.

    Rules:
      reflection.dynamic-load          INFO list of the load calls of one assembly and where each one
                                       reads from. Not a weakness by itself.
      dllload.managed-path-plantable   Assembly.LoadFrom, LoadFile or UnsafeLoadFrom,
                                       AssemblyLoadContext.LoadFromAssemblyPath, CreateInstanceFrom or
                                       AppDomain.ExecuteAssembly loads a file outside the tree that a
                                       standard user can create or replace (item=file).
      dllload.plugin-dir-plantable     Every file of a directory outside the tree is loaded (a listing
                                       whose files reach a load call, or a MEF DirectoryCatalog), and a
                                       standard user can add a file there or create the directory
                                       (item=dir). The directory comes from constants or from an
                                       appSettings key of the configuration file of the program.
      dllload.temp-extract             A DLL is loaded from the temp directory (written there by the
                                       program first, or unpacked there by Costura), and the program
                                       runs as LocalSystem or who runs it was not fully read. Always
                                       Inferred: the SYSTEM temp directory depends on the Windows build
                                       and the .NET runtime.
      dllload.managed-load-unread      What could not be read. INFO, Skipped.

    Directories in the tree are left to install-dir.user-writable and acl.user-writable. Paths in a
    profile, relative paths, values from a parameter or computed at run time, random names and paths on
    a share are only listed; a share is never opened. Native DLLs loaded by full path outside the temp
    directory are only listed: the P/Invoke checks grade them. Assembly.Load takes bytes or a name and
    is only listed.

    SEVERITY follows who runs the program that loads the assembly (the programs in its directory whose
    assembly references reach it, Get-TcpkImporterLoaderContext): HIGH with a service, a privileged
    scheduled task or an elevation manifest; Confirmed (IL) with boundary=true when that and the path
    are established. Without one: HIGH Inferred with loader-lookup=incomplete when not everything that
    names a program could be read, MEDIUM when the lookup was complete, because the place is shared by
    every account. Permissions Windows sets in that place by default (ProgramData, Windows\Temp, the
    root of a drive) give no finding without a privileged program. A strong name protects nothing here;
    a signature or strong-name check in the loading method, or in one it calls, keeps a finding
    Inferred, as does a listing and a load in one method that the IL does not connect.

    Off Windows only reflection.dynamic-load is written.

.PARAMETER Path
    File or directory.

.EXAMPLE
    Test-TcpkReflectionLoading -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $onWin = [bool](Test-TcpkDllResolveOnWindows)
    $open = New-Object 'System.Collections.Generic.List[string]'
    $loaders = @{}
    $facts = @{}
    $best = @{}
    $order = New-Object 'System.Collections.Generic.List[string]'
    # Member names as the #Strings heap of the metadata holds them, used when the IL cannot be read.
    $needles = @('LoadFrom', 'LoadFile', 'UnsafeLoadFrom', 'LoadFromAssemblyPath', 'CreateInstanceFrom', 'ExecuteAssembly',
        'LoadUnmanagedDllFromPath', 'add_AssemblyResolve', 'add_Resolving')
    $rank = @{ 'HIGH' = 3; 'MEDIUM' = 2; 'LOW' = 1; 'INFO' = 0 }

    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        if (-not $pe -or (Test-TcpkIsFrameworkFile $pe.Name)) { continue }
        if (Test-TcpkCheckBudgetExpired) {
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (Test-TcpkReflectionLoading, stopped at $($pe.FullName))"
            $open.Add("assemblies from $($pe.FullName) on (time budget)")
            break
        }
        $r = Get-TcpkManagedLoadSitesCached -Path $pe.FullName
        if (-not $r.Ok) {
            if ($r.Managed) { $open.Add("IL of $($pe.FullName) ($($r.Error))") }
            elseif ($r.Error -ne 'Mono.Cecil is not available') { continue }
            else { $open.Add("IL of every assembly under $Path (Mono.Cecil is not available)") }
            $text = Read-TcpkAllText -Path $pe.FullName
            $seen = @(foreach ($n in $needles) { if ($text.Contains("`0$n`0")) { $n } })
            if (-not $seen.Count) { continue }
            New-TcpkFinding -Module 'static' -RuleId 'reflection.dynamic-load' -Severity 'INFO' -Confidence 'Inferred' `
                -Title "$($pe.Name) names run-time load APIs (IL not read)" -File $pe.FullName `
                -Evidence "source=metadata-names; names=$($seen -join ',')" -Cwe @('CWE-470') -AttributionBasis 'established-code' `
                -Subject $pe.FullName -Dimension 'reflection-load-inventory' -ObsValue "$($seen.Count)" -Basis 'Inferred' `
                -Description 'The metadata names these load APIs, but the IL was not read, so where they load from is not known. Nothing here is a weakness by itself.' `
                -Fix 'Load code only from the application directory or another directory that only administrators can write.'
            continue
        }
        if ($r.Capped) { $open.Add("load calls of $($pe.FullName) after the first 200") }
        $sites = New-Object 'System.Collections.Generic.List[object]'
        foreach ($s in @($r.Sites)) { if ($s.Kind -ne 'write') { $sites.Add($s) } }
        foreach ($c in @($r.Costura | Select-Object -First 32)) { $sites.Add((New-TcpkCosturaSite -Entry $c)) }
        if (-not $sites.Count) { continue }
        $writes = @($r.Sites | Where-Object { $_.Kind -eq 'write' })

        $runners = $null
        if ($onWin) { $runners = Get-TcpkManagedRunners -AsmPath $pe.FullName -Info $r -Root $root -Loaders $loaders }
        $lines = New-Object 'System.Collections.Generic.List[string]'
        foreach ($s in $sites) {
            $v = Get-TcpkManagedSiteVerdicts -Site $s -Runners $runners -AsmPath $pe.FullName -Root $root -Facts $facts -Open $open -OnWindows:($onWin -and $null -ne $runners)
            $lines.Add($v.Line)
            foreach ($h in @($v.Hits)) {
                $k = "$($h.Rule)|$(ConvertTo-TcpkLoaderKey $h.Path)"
                $h | Add-Member -NotePropertyName Site -NotePropertyValue $s
                $h | Add-Member -NotePropertyName Pe -NotePropertyValue $pe.FullName
                $h | Add-Member -NotePropertyName Write -NotePropertyValue @($writes | Where-Object { $_.Text -eq $s.Text } | Select-Object -First 1)
                if (-not $best.ContainsKey($k)) { $best[$k] = $h; $order.Add($k); continue }
                $o = $best[$k]
                $better = ($rank["$($h.Grade.Severity)"] -gt $rank["$($o.Grade.Severity)"]) -or
                    ($rank["$($h.Grade.Severity)"] -eq $rank["$($o.Grade.Severity)"] -and $h.Grade.Confidence -like 'Confirmed*' -and $o.Grade.Confidence -notlike 'Confirmed*')
                if ($better) { $best[$k] = $h }
            }
        }
        $shown = @($lines | Select-Object -Unique)
        $ev = @($shown | Select-Object -First 8 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ })
        if ($shown.Count -gt 8) { $ev += "(+$($shown.Count - 8) more)" }
        New-TcpkFinding -Module 'static' -RuleId 'reflection.dynamic-load' -Severity 'INFO' -Confidence 'Inferred' `
            -Title "$($pe.Name) loads code at run time ($($sites.Count) call(s))" -File $pe.FullName `
            -Evidence "source=il; calls=$($sites.Count); $($ev -join '; ')" -Cwe @('CWE-470') -AttributionBasis 'established-code' `
            -Subject $pe.FullName -Dimension 'reflection-load-inventory' -ObsValue "$($sites.Count)" -Basis 'Measured' `
            -Description ('These load calls were read from the IL, each with where its path comes from and, on Windows, what it resolves to ' +
                'for the programs that run the assembly. A path that a standard user can write outside the tree is reported by the ' +
                'dllload.* rules; this list is not a weakness by itself.') `
            -Fix 'Load code only from the application directory or another directory that only administrators can write.'
    }

    foreach ($k in $order) { Write-TcpkManagedLoadFinding -Hit $best[$k] }

    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkReflectionLoading'
    if ($o) {
        New-TcpkFinding @o -Module 'static' -RuleId 'dllload.managed-load-unread' `
            -Title 'Run-time loads of .NET assemblies: items that could not be read' -File $Path `
            -Subject $Path -Dimension 'managed-load-unread' -Basis 'Measured' -AttributionBasis 'established-code' `
            -Description 'These assemblies, configuration files or permissions could not be read with the rights of this scan, or a share was not opened, so where those load calls read from was not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated. Check paths on a share with the owner of the share.'
    }
}
