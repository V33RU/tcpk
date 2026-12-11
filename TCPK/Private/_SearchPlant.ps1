#requires -Version 5.1
# One place in a search that another program runs (a PowerShell module folder, a Lua search entry,
# a DLL path in configuration): can a standard user put a file there, and what is that worth.
# Shared by Test-TcpkPwshModulePath, Test-TcpkConfigDllPaths and Test-TcpkInterpreterNativePaths.
# No findings are created here. Writability comes from the shared evaluator only
# (Get-TcpkStartedFileRisk, Get-TcpkPlantGrants).
#
#   Get-TcpkSearchPlace       can a standard user decide what one file path holds
#   Get-TcpkSearchDirPlace    can a standard user add a file to one directory, created if missing
#   Get-TcpkSearchPlaceGrade  severity, confidence and Evidence tokens for a place and who reads it
#   Get-TcpkTargetLoaderUnion the loader contexts of every program of the target, merged
#   Test-TcpkUnderDir         text test: is a path at or below a directory
#   Add-TcpkSearchHit         keep the strongest record per place, every name and consumer merged

# Is -Path at or below -Dir? Text only: nothing is opened.
function Test-TcpkUnderDir {
    param([AllowEmptyString()][AllowNull()][string]$Path, [AllowEmptyString()][AllowNull()][string]$Dir)
    if (-not $Path -or -not $Dir) { return $false }
    $p = ConvertTo-TcpkLoaderKey $Path
    $d = (ConvertTo-TcpkLoaderKey $Dir).TrimEnd('\')
    if (-not $p -or -not $d) { return $false }
    return ($p -eq $d -or $p.StartsWith($d + '\', [System.StringComparison]::OrdinalIgnoreCase))
}

# Is a local path text one this scanner may open? A share, a mapped drive, a relative path or a
# link to a share is never opened (existence checks included). Returns '' when it may be opened,
# else the reason.
function Get-TcpkSearchPathBar {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return 'empty' }
    $loc = Get-TcpkPathLocality -Path $Path
    if ("$($loc.Class)" -ne 'local') { return "$($loc.Class)" }
    if (Get-TcpkServiceDllRemoteLink -Path $Path) { return 'link-to-share' }
    return ''
}

# Can a standard user decide what the file at -File holds?
# Returns [pscustomobject]@{ State; Item; Anchor; Grants; Unread; Bar; Stock }.
#   State   replaceable (the file exists and can be overwritten, or removed and created again),
#           missing (it does not exist and can be created, missing folders included), or ''.
#           A folder that only accepts new files beside an existing file is NOT a replacement.
#   Item    'file' for a replacement, 'dir' for a creation; Anchor the folder that carries it
#   Unread  the path whose permissions were not read ('' when all were): not a clean result
#   Bar     why the path was not opened at all (Get-TcpkSearchPathBar)
#   Stock   the sentence of Get-TcpkStockAclNote when the grant is the one Windows sets there
function Get-TcpkSearchPlace {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$File)
    $res = [pscustomobject]@{ State = ''; Item = ''; Anchor = ''; Grants = @(); Unread = ''; Bar = ''; Stock = '' }
    $res.Bar = Get-TcpkSearchPathBar -Path $File
    if ($res.Bar) { return $res }
    $r = Get-TcpkStartedFileRisk -Path $File
    $res.Anchor = "$($r.Dir)"
    $res.Unread = "$($r.Unread)"
    if ($r.State -eq 'replaceable') {
        $res.State = 'replaceable'; $res.Item = 'file'; $res.Grants = @($r.Grants)
    } elseif ($r.State -eq 'missing') {
        $res.State = 'missing'; $res.Item = 'dir'; $res.Grants = @($r.Grants)
        $need = 0x2
        $parent = [System.IO.Path]::GetDirectoryName($File)
        if ((ConvertTo-TcpkLoaderKey $res.Anchor) -ne (ConvertTo-TcpkLoaderKey $parent)) { $need = 0x4 }
        $res.Stock = "$(Get-TcpkStockAclNote -Dir $res.Anchor -Need $need)"
    }
    return $res
}

# Can a standard user add a file to -Dir (created first when it is missing)? The question a search
# that takes any file of a folder asks. Same record as Get-TcpkSearchPlace; State 'missing' when a
# new file can be put there.
function Get-TcpkSearchDirPlace {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $res = [pscustomobject]@{ State = ''; Item = 'dir'; Anchor = ''; Grants = @(); Unread = ''; Bar = ''; Stock = '' }
    $res.Bar = Get-TcpkSearchPathBar -Path $Dir
    if ($res.Bar) { return $res }
    $probe = [System.IO.Path]::Combine($Dir, 'tcpk-plant-probe.dll')
    $g = Get-TcpkPlantGrants -Path $probe
    $res.Anchor = "$($g.Anchor)"
    if (-not $g.Ok) { $res.Unread = $res.Anchor; return $res }
    $res.Grants = @($g.Grants | Where-Object { $_ })
    if ($res.Grants.Count) {
        $res.State = 'missing'
        $need = 0x2
        if ((ConvertTo-TcpkLoaderKey $res.Anchor) -ne (ConvertTo-TcpkLoaderKey $Dir)) { $need = 0x4 }
        $res.Stock = "$(Get-TcpkStockAclNote -Dir $res.Anchor -Need $need)"
    }
    return $res
}

# Severity, confidence and Evidence tokens of one plantable place.
#   -Loader  New-TcpkLoaderSummary of who runs the program that searches the place
#   -Need    the sources that can name that program (Test-TcpkLoaderLookupComplete -Need)
#   -Sure    every fact behind the claim was measured here and the search is documented behaviour
#   -Lead    which program reads the place is a guess: at most MEDIUM, never Confirmed
#   -Stock   the grant is the one Windows sets in that place
# Policy (the same as the other load-directory checks): a privileged loader gives HIGH, with
# boundary=true only when the claim is Sure. Without one, a lookup that was not complete gives HIGH
# as a lead (loader-lookup=incomplete), a stock grant gives INFO, anything else MEDIUM: the grant is
# to a group of ordinary users, so whoever runs the program loads what another user put there.
# A lead is MEDIUM with a privileged loader or an incomplete lookup, LOW without, INFO for a stock
# grant without a privileged loader.
function Get-TcpkSearchPlaceGrade {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Loader,
        [string[]]$Need = @('services', 'tasks', 'service-dlls', 'com'),
        [bool]$Sure,
        [switch]$Lead,
        [bool]$Stock
    )
    $priv = [bool]$Loader.Privileged
    $open = (-not $priv -and -not (Test-TcpkLoaderLookupComplete -Loader $Loader -Need $Need))
    $sev = 'MEDIUM'; $conf = 'Inferred'; $boundary = $false
    if ($Lead) {
        if (-not $priv -and -not $open) { $sev = 'LOW' }
        if (-not $priv -and $Stock) { $sev = 'INFO' }
    } elseif ($priv) {
        $sev = 'HIGH'
        if ($Sure) { $conf = 'Confirmed'; $boundary = $true }
    } elseif ($Stock) {
        $sev = 'INFO'
    } elseif ($open) {
        $sev = 'HIGH'
    } elseif ($Sure) {
        $conf = 'Confirmed'
    }
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("loader=$($Loader.Token)")
    $ev.Add("loader-class=$($Loader.Class)")
    $ev.Add("loader-host=$($Loader.HostToken)")
    if ($open) { $ev.Add('loader-lookup=incomplete') }
    if ($boundary) { $ev.Add('boundary=true') }
    $note = Format-TcpkLoaderText -Loader $Loader -Lead:(-not $boundary)
    if ($open -and $sev -eq 'HIGH') { $note += ' Severity stays HIGH for that reason, as a lead; it is MEDIUM when the lookup is complete and finds nothing privileged.' }
    [pscustomobject]@{ Severity = $sev; Confidence = $conf; Boundary = $boundary; Evidence = $ev.ToArray(); Note = $note }
}

# The loader contexts of every program of the target, merged: who may read a setting that no
# program was seen to read. Contexts that rest on something not established are left out, as
# Get-TcpkImporterLoaderContext does. Returns a New-TcpkLoaderSummary result. HostToken carries
# ,wrappers:<state> when the service wrapper lookup (NSSM, WinSW, srvany) was not finished, as
# Get-TcpkImporterLoaderContext gives it for a program; the commands and imports states it adds
# for a DLL do not apply to programs.
function Get-TcpkTargetLoaderUnion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $idx = $null
    try { $idx = Get-TcpkLoaderRootIndex -Root $Root } catch {
        Write-Verbose "Get-TcpkTargetLoaderUnion: loader index of '$Root' not built: $($_.Exception.Message)"
        $idx = $null
    }
    if (-not $idx) { return (New-TcpkLoaderSummary -Contexts @() -HostToken 'services:not-evaluated,tasks:not-evaluated,service-dlls:not-evaluated,com:not-evaluated') }
    $all = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($idx.Map.Keys)) {
        if (-not (Test-TcpkUnderDir -Path $k -Dir $Root)) { continue }
        if ($script:TcpkProcessImageExts -notcontains ('.' + "$k".Split('.')[-1])) { continue }
        foreach ($c in @($idx.Map[$k])) {
            if (-not $c -or $c.Unsure) { continue }
            if ($seen.Add("$($c.Tag)")) { $all.Add($c) }
        }
    }
    $sdl = 'not-evaluated'; $com = 'not-evaluated'
    if ($idx.PSObject.Properties['ServiceDlls'] -and "$($idx.ServiceDlls)") { $sdl = "$($idx.ServiceDlls)" }
    if ($idx.PSObject.Properties['Com'] -and "$($idx.Com)") { $com = "$($idx.Com)" }
    $more = ''
    if ($idx.PSObject.Properties['Wrappers'] -and "$($idx.Wrappers)" -and "$($idx.Wrappers)" -ne 'evaluated') { $more = ",wrappers:$($idx.Wrappers)" }
    New-TcpkLoaderSummary -Contexts $all.ToArray() -HostToken "services:$($idx.Services),tasks:$($idx.Tasks),service-dlls:$sdl,com:$com$more"
}

# Keep one record per key (rule, question, place): the strongest grade wins, the Names and
# Consumers of every record for that key are merged into it. -Hits an ordered dictionary.
function Add-TcpkSearchHit {
    param([Parameter(Mandatory)][System.Collections.Specialized.OrderedDictionary]$Hits, [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)]$Grade, [Parameter(Mandatory)]$Hit)
    $rank = @{ 'HIGH' = 4; 'MEDIUM' = 3; 'LOW' = 2; 'INFO' = 1 }
    $Hit | Add-Member -NotePropertyName Grade -NotePropertyValue $Grade -Force
    if (-not $Hits.Contains($Key)) { $Hits[$Key] = $Hit; return }
    $o = $Hits[$Key]
    $names = @(@($o.Names) + @($Hit.Names) | Where-Object { $_ } | Select-Object -Unique)
    $cons = @(@($o.Consumers) + @($Hit.Consumers) | Where-Object { $_ } | Select-Object -Unique)
    $a = $rank["$($Grade.Severity)"]; $b = $rank["$($o.Grade.Severity)"]
    $better = ($a -gt $b) -or ($a -eq $b -and $Grade.Confidence -eq 'Confirmed' -and $o.Grade.Confidence -ne 'Confirmed')
    if ($better) { $Hits[$Key] = $Hit; $o = $Hit }
    $o.Names = $names
    $o.Consumers = $cons
}
