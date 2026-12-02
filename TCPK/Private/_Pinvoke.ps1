# Module-internal P/Invoke helper shared by Test-TcpkPInvokeSurface and Test-TcpkPInvokeImportMap.
# It lives in Private/ so it is not exported (the module exports only the function named after each
# Public file) and it resolves at call time, so the load order of the two Public files does not
# matter.
#
# Groups Get-TcpkPInvokeImportVerdicts import rows by module and resolves each group through
# Resolve-TcpkDllPlantability -Managed. A bare name is keyed on its stem (kernel32 and
# kernel32.dll are one module); a path-qualified name is keyed on its full lower-case string and
# marked IsPath. Declarations of one module can carry different DefaultDllImportSearchPaths
# values (the method attribute wins over the assembly one), so the resolver runs once per
# distinct value and the most plantable verdict is the group's Result; the others are listed in
# Others. Rank: phantom-lead, then app-dir-lead, then not-plantable / host-resolved, then skip;
# ties keep the first declaration's verdict.
function Get-TcpkPInvokeModuleVerdicts {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(),
        [AllowNull()][AllowEmptyString()][string]$ImporterPath = ''
    )
    $rank = @{ 'phantom-lead' = 4; 'app-dir-lead' = 3; 'not-plantable' = 2; 'host-resolved' = 2; 'skip' = 1 }
    $groups = New-Object 'System.Collections.Specialized.OrderedDictionary'
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $kp = $r.PSObject.Properties['Kind']
        if ($kp -and "$($kp.Value)" -ne 'import') { continue }
        $raw = "$($r.Module)".Trim()
        if (-not $raw) { continue }
        $isPath = ($raw.IndexOf('\') -ge 0 -or $raw.IndexOf('/') -ge 0 -or ($raw.Length -ge 2 -and $raw[1] -eq ':'))
        $key = ''
        if ($isPath) { $key = $raw.ToLowerInvariant() } else { $key = ConvertTo-TcpkDllStem -Name $raw }
        if (-not $key) { continue }
        if (-not $groups.Contains($key)) {
            $groups[$key] = [pscustomobject]@{
                Key     = $key
                Raw     = $raw
                IsPath  = $isPath
                Names   = New-Object 'System.Collections.Generic.List[string]'
                Entries = New-Object 'System.Collections.Generic.List[string]'
                BySp    = New-Object 'System.Collections.Specialized.OrderedDictionary'
                Decls   = 0
            }
        }
        $g = $groups[$key]
        $g.Decls = $g.Decls + 1
        if (-not $g.Names.Contains($raw)) { $g.Names.Add($raw) }
        $entry = ''
        $ep = $r.PSObject.Properties['EntryPoint']
        if ($ep) { $entry = "$($ep.Value)" }
        if ($entry -and -not $g.Entries.Contains($entry)) { $g.Entries.Add($entry) }
        $sp = $null
        $spp = $r.PSObject.Properties['SearchPaths']
        if ($spp -and $null -ne $spp.Value) {
            try { $sp = [int]$spp.Value } catch { $sp = $null }
        }
        $spKey = 'none'
        if ($null -ne $sp) { $spKey = '0x{0:X}' -f $sp }
        if (-not $g.BySp.Contains($spKey)) { $g.BySp[$spKey] = $sp }
    }

    foreach ($key in @($groups.Keys)) {
        $g = $groups[$key]
        $best = $null
        $bestKey = ''
        $bestRank = -1
        $all = New-Object 'System.Collections.Generic.List[object]'
        foreach ($spKey in @($g.BySp.Keys)) {
            $sp = $g.BySp[$spKey]
            $res = $null
            try {
                $res = Resolve-TcpkDllPlantability -Name $g.Raw -LoadKind 'import' -ImporterPath $ImporterPath -SearchPaths $sp -Managed
            } catch {
                Write-Verbose "Get-TcpkPInvokeModuleVerdicts: resolver failed for '$($g.Raw)' ($($_.Exception.Message))"
                $res = $null
            }
            if ($null -eq $res) { continue }
            $all.Add([pscustomobject]@{ SpKey = $spKey; Result = $res })
            $rv = 0
            if ($rank.ContainsKey("$($res.Verdict)")) { $rv = $rank["$($res.Verdict)"] }
            if ($null -eq $best -or $rv -gt $bestRank) { $best = $res; $bestKey = $spKey; $bestRank = $rv }
        }
        $others = New-Object 'System.Collections.Generic.List[string]'
        foreach ($a in $all) {
            if ($a.SpKey -eq $bestKey) { continue }
            $others.Add("DefaultDllImportSearchPaths=$($a.SpKey) -> $($a.Result.Verdict) ($($a.Result.Reason))")
        }
        $stem = $key
        if ($null -ne $best -and "$($best.Stem)") { $stem = "$($best.Stem)" }
        [pscustomobject]@{
            Stem        = $stem
            Key         = $g.Key
            IsPath      = [bool]$g.IsPath
            Names       = [string[]]$g.Names.ToArray()
            Entries     = [string[]]$g.Entries.ToArray()
            Decls       = [int]$g.Decls
            SearchPaths = [string[]]@($g.BySp.Keys)
            Result      = $best
            Others      = [string[]]$others.ToArray()
        }
    }
}
