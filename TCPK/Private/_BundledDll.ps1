# DLLs the application ships and a privileged program of it loads, for Test-TcpkBundledDllReplace.
# The import tables and the loader contexts come from _DllResolve.ps1 and _DllLoader.ps1, the decision
# whether a file can be replaced from _AceMasks.ps1.

# The shipped DLLs that a privileged program under -Root imports, itself or through other shipped DLLs.
# Writes { Path; Uses = @({ Importer; Delay; Verdict }) } in path order. What was not read goes to -Open.
function Get-TcpkPrivilegedBundledDlls {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Open
    )
    $idx = Get-TcpkLoaderRootIndex -Root $Root
    $src = [ordered]@{
        Services = 'services'; Tasks = 'scheduled tasks'; Com = 'COM servers'; ServiceDlls = 'service DLLs'
        Wrappers = 'programs started by a service wrapper'; Commands = 'services and tasks that start rundll32, regsvr32 or a COM handler'
    }
    foreach ($n in $src.Keys) {
        $state = "$($idx.$n)"
        if ($state -and $state -ne 'evaluated') { $Open.Add("$($src[$n]) ($state)") }
    }
    if ($idx.Capped) { $Open.Add("imports beyond the first $($script:TcpkLoaderClosureCap) modules") }
    $files = @{}
    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        if (-not $pe) { continue }
        $key = ConvertTo-TcpkLoaderKey $pe.FullName
        if (-not $key -or -not $idx.Map.ContainsKey($key)) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        $appDir = Get-TcpkImporterAppDir -ImporterPath $pe.FullName -Root $Root
        $seen = New-TcpkDllNameSet
        foreach ($kind in 'import', 'delay') {
            $names = $info.Imports
            if ($kind -eq 'delay') { $names = $info.DelayImports }
            foreach ($name in @($names)) {
                if ([string]::IsNullOrWhiteSpace("$name")) { continue }
                $v = Resolve-TcpkDllPlantability -Name "$name" -LoadKind $kind -ImporterPath $pe.FullName -ImporterInfo $info -AppDir $appDir
                if (-not $v.Stem -or -not $v.LoadDir -or -not $seen.Add($v.Stem)) { continue }
                if ($v.Class -ne 'bundled-beside' -and $v.Class -ne 'sxs-private') { continue }
                $file = [System.IO.Path]::Combine($v.LoadDir, $v.Stem)
                $fk = ConvertTo-TcpkLoaderKey $file
                if (-not $files.ContainsKey($fk)) { $files[$fk] = [pscustomobject]@{ Path = $file; Uses = (New-Object 'System.Collections.Generic.List[object]') } }
                $files[$fk].Uses.Add([pscustomobject]@{ Importer = $pe.FullName; Delay = ($kind -eq 'delay'); Verdict = $v })
            }
        }
    }
    foreach ($fk in @($files.Keys | Sort-Object)) { $files[$fk] }
}

# Who can replace one shipped DLL, and the strongest process that loads it. Nothing when nobody can, or
# when no process of another account loads it.
# Returns { Path; Dir; How (overwrite, swap); Who; Plant (Get-TcpkDllPlantContext); Importers; Delay }.
function Resolve-TcpkBundledDllRisk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Entry,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Open
    )
    $link = Get-TcpkServiceDllRemoteLink -Path $Entry.Path
    if ($link) { $Open.Add("$($Entry.Path) (a link to a share, not opened)"); return }
    $g = Get-TcpkFileReplaceGrants -Path $Entry.Path
    $how = 'swap'
    $who = @($g.Swap)
    if (@($g.Overwrite).Count) { $how = 'overwrite'; $who = @($g.Overwrite) }
    if (-not $who.Count -and -not $g.Ok) { $Open.Add("permissions of $($Entry.Path)"); return }
    $w = [pscustomobject]@{ Writable = ($who.Count -gt 0); By = ($who -join '; '); Evaluated = $true; Why = '' }

    $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
    $best = $null
    $unknown = @{}
    foreach ($u in $Entry.Uses) {
        $v = $u.Verdict.PSObject.Copy()
        $v.Writable = $w
        $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $u.Importer -Root $Root -ReplaceFile $Entry.Path
        if (-not $pc.Loader.Privileged) { continue }
        if (-not $pc.Writable -and -not $pc.NamedUser) {
            # An account that can replace the file, and of which it is not known what it is a member of.
            foreach ($n in @($pc.NamedUnknown)) { if ($n) { $unknown["$n"] = $true } }
            continue
        }
        # A delay import of a hosted DLL is never searched for in the folder of that DLL. Nor does a
        # program of the target that loads the DLL too, as whoever starts it, make it privileged.
        if (($pc.HostedDir -and $u.Delay) -or $pc.NoDirLoader) { continue }
        $score = 10 * [int]$pc.Boundary + 5 * [int]($pc.Severity -eq 'HIGH') + [int]$rank["$($pc.Loader.Class)"]
        if ($null -eq $best -or $score -gt $best.Score) { $best = [pscustomobject]@{ Score = $score; Plant = $pc; Use = $u } }
    }
    if ($null -eq $best) {
        if ($unknown.Count) { $Open.Add("$($Entry.Path) (can be replaced by $(@($unknown.Keys | Sort-Object) -join ', '), which may be a standard user)") }
        return
    }
    $name = "$($best.Plant.NamedUser)"
    if ($name) { $who = @("local user $name"); $how = 'named-user' }
    [pscustomobject]@{
        Path = $Entry.Path; Dir = "$($g.Dir)"; How = $how; Who = ($who -join '; '); Plant = $best.Plant; Delay = $best.Use.Delay
        Importers = @($Entry.Uses | ForEach-Object { Get-TcpkWinPathLeaf $_.Importer } | Select-Object -Unique)
    }
}

# One finding for the DLLs of a directory that share their permissions and their loader.
function New-TcpkBundledDllFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Risks)
    $r = $Risks[0]
    $pc = $r.Plant
    $names = @($Risks | ForEach-Object { Get-TcpkWinPathLeaf $_.Path })
    $title = $names[0]
    $list = $names[0]
    if ($names.Count -gt 1) {
        $title = "$($names[0]) (+$($names.Count - 1) more)"
        $list = @($names | Select-Object -First 12) -join ', '
        if ($names.Count -gt 12) { $list = "$list (+$($names.Count - 12) more)"; Write-Verbose "Test-TcpkBundledDllReplace: $($r.Dir): $($names -join ', ')" }
    }
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add('item=file')
    $ev.Add("dll=$(ConvertTo-TcpkEvidenceText $list)")
    $ev.Add("files=$($names.Count)")
    $ev.Add("how=$($r.How)")
    if (-not $pc.NamedUser) { $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $r.Who)") }
    $imp = @($Risks | ForEach-Object { $_.Importers } | Select-Object -Unique)
    $ev.Add("imported-by=$(ConvertTo-TcpkEvidenceText (@($imp | Select-Object -First 8) -join ','))")
    if ($r.Delay) { $ev.Add('load=delay') } else { $ev.Add('load=static') }
    foreach ($t in $pc.Evidence) { $ev.Add($t) }
    $can = 'can overwrite it'
    if ($r.How -eq 'swap') { $can = 'can remove it and create another file of that name' }
    elseif ($r.How -eq 'named-user') { $can = 'can overwrite it, or remove it and create another file of that name' }
    $basis = 'Inferred'
    if ($pc.Confidence -eq 'Confirmed') { $basis = 'Measured' }
    New-TcpkFinding -Module 'static' -RuleId 'dllsearch.bundled-replaceable' -Severity $pc.Severity -Confidence $pc.Confidence `
        -Title "Shipped DLL of a privileged program can be replaced by a standard user: $title" `
        -File $r.Path -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-732', 'CWE-427') `
        -Description ("The application ships $list in $($r.Dir), and $(@($imp | Select-Object -First 3) -join ', ') loads the shipped copy by its import table. " +
            "The permissions were read on this host: $($r.Who) $can. $($pc.Note)") `
        -Fix 'Install the DLL in a directory only administrators can write (Program Files), and remove write, delete and permission-change access for standard users from the file and its directory.' `
        -AttributionBasis 'established-code' -Subject $r.Path -Dimension 'bundled-dll-replace' -ObsValue $r.How -Basis $basis
}
