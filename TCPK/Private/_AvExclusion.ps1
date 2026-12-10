#requires -Version 5.1
# Microsoft Defender exclusions and what a standard user can do in the places they cover, for
# Test-TcpkAvExclusions.
#
# DEFENDER FACTS (documented by Microsoft for its exclusion lists):
#   path       a file or folder that is excluded is not scanned, on access or by a scheduled scan. A folder
#              exclusion covers everything below it. '*' stands for one folder name or any part of a name,
#              '?' for one character; after the folders a pattern names, everything below is covered too.
#              Environment variables are expanded as the SYSTEM account sees them.
#   process    files the excluded process opens are not scanned, wherever they are. The program file
#              itself is still scanned unless a path exclusion covers it as well. A name without a folder
#              excludes every process of that name, from any folder.
#   extension  files with that extension are not scanned, wherever they are.
# An exclusion makes a file a standard user can place there run or load without being scanned. It is an
# amplifier: the place itself is reported by the permission checks (install-dir.user-writable,
# acl.programdata-user-writable, servicebin.user-writable), with the severity of whoever loads from it.
# These findings therefore stay at MEDIUM or below.
#
# Exclusions are machine settings. One is tied to the target only by a path: an excluded folder at or
# below the audited tree (in-tree), or one the tree lies in (covers-target, not established who added it),
# a process named by a file of the tree, an extension of files the tree ships. A name match alone ties
# nothing and stays INFO, as host state.

$script:TcpkAvDirCap = 500
$script:TcpkAvMatchCap = 200
$script:TcpkAvImageCap = 20
$script:TcpkAvItemCap = 500
# Extensions of files Windows runs or loads as code, directly or through a host it ships.
$script:TcpkAvCodeExts = @('dll', 'exe', 'sys', 'ocx', 'cpl', 'scr', 'com', 'drv', 'efi', 'msi', 'msp', 'msix', 'appx',
    'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'jar', 'py', 'pyw', 'lnk')

# The three exclusion lists. A function of its own so tests can supply them. Returns [pscustomobject]@{
#   State  read | not-admin (Defender gives a sentinel text to a session that is not elevated) |
#          no-cmdlet (Get-MpPreference does not exist) | error (it failed)
#   Paths; Processes; Extensions (string[]); Error }
function Read-TcpkDefenderExclusions {
    [CmdletBinding()]
    param()
    $res = [pscustomobject]@{ State = 'error'; Paths = @(); Processes = @(); Extensions = @(); Error = '' }
    if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { $res.State = 'no-cmdlet'; return $res }
    $mp = $null
    try { $mp = Get-MpPreference -ErrorAction Stop } catch { $res.Error = "$($_.Exception.Message)"; return $res }
    if (-not $mp) { $res.Error = 'Get-MpPreference returned nothing'; return $res }
    $all = @(@($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension) | Where-Object { $_ })
    if (@($all | Where-Object { "$_" -match '(?i)must be an administrator|^N/A:' }).Count) { $res.State = 'not-admin'; return $res }
    $res.State = 'read'
    $res.Paths = @(@($mp.ExclusionPath) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    $res.Processes = @(@($mp.ExclusionProcess) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    $res.Extensions = @(@($mp.ExclusionExtension) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    return $res
}

# One exclusion text as Defender places it: variables expanded for SYSTEM, '/' turned into '\', a
# trailing separator removed (a drive root keeps it). Returns [pscustomobject]@{ Raw; Value; Complete;
# Unresolved; Wildcard; Network }.
function Resolve-TcpkAvExclusionText {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Text)
    $x = Expand-TcpkLoaderEnvString -Value $Text -Identity 'system' -Bitness '64'
    $v = "$($x.Value)".Trim().Trim('"')
    # Defender takes '/' for '\' in a Windows path. Other text is left as it is.
    if ($v -match '^([A-Za-z]:|\\\\|//)') { $v = $v.Replace('/', '\') }
    if ($v.Length -gt 3) { $v = $v.TrimEnd('\') }
    $wild = ($v.IndexOfAny([char[]]@('*', '?')) -ge 0)
    $lit = $v
    if ($wild) { $lit = Get-TcpkWinPathDir ($v.Substring(0, $v.IndexOfAny([char[]]@('*', '?'))) + 'x') }
    $net = $false
    if ($lit) { $net = [bool](Get-TcpkPathLocality -Path $lit).IsNetwork }
    [pscustomobject]@{ Raw = "$Text"; Value = $v; Complete = [bool]$x.Complete; Unresolved = @($x.Unresolved); Wildcard = $wild; Network = $net }
}

# A pattern segment as an anchored regex: '*' any run of characters, '?' one character, all else literal.
# Brackets are literal: Defender knows no character classes.
#   -Bare  leave the anchors out, to join segments into one path pattern
function ConvertTo-TcpkAvSegmentRegex {
    param([Parameter(Mandatory)][string]$Segment, [switch]$Bare)
    $sb = New-Object System.Text.StringBuilder
    if (-not $Bare) { [void]$sb.Append('^') }
    foreach ($ch in $Segment.ToCharArray()) {
        if ($ch -eq '*') { [void]$sb.Append('[^\\]*') }
        elseif ($ch -eq '?') { [void]$sb.Append('[^\\]') }
        else { [void]$sb.Append([regex]::Escape([string]$ch)) }
    }
    if (-not $Bare) { [void]$sb.Append('$') }
    return $sb.ToString()
}

# Path comparison keys: the same text form for a path given by Defender and one read from the disk.
function Test-TcpkAvAtOrUnder {
    param([AllowEmptyString()][string]$Path, [AllowEmptyString()][string]$Root)
    if (-not $Path -or -not $Root) { return $false }
    $k = ConvertTo-TcpkLoaderKey $Path
    $r = ConvertTo-TcpkLoaderKey $Root
    if (-not $k -or -not $r) { return $false }
    return ($k -eq $r -or $k.StartsWith("$r\", [System.StringComparison]::Ordinal))
}

# A folder that holds the whole machine, every user or one user's whole profile: an exclusion of it
# covers every program there, so it ties none of them.
function Test-TcpkAvTooBroad {
    param([AllowEmptyString()][string]$Dir)
    if (Test-TcpkLoadPointRootTooBroad -Root $Dir) { return $true }
    $segs = @("$Dir".TrimEnd('\').Split([char]'\') | Where-Object { $_ })
    if ($segs.Count -ge 2 -and $segs.Count -le 3 -and $segs[1] -ieq 'Users') { return $true }
    return $false
}

# The places one path exclusion covers now. Writes [pscustomobject]@{ Path; Kind; Pattern }:
#   dir             an excluded folder, with everything below it
#   file            an excluded file
#   missing         the excluded path does not exist
#   pattern-parent  a folder in which a NEW file named like Pattern is excluded
#   pattern-base    the folder above a pattern folder: a standard user who can create a subfolder there
#                   creates folders the pattern covers
# A folder that could not be listed, and a cap, go to -Open.
function Get-TcpkAvExclusionPlaces {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Exclusion, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $v = $Exclusion.Value
    if (-not $Exclusion.Wildcard) {
        if (Test-TcpkDirPresent -Path $v) { return [pscustomobject]@{ Path = $v; Kind = 'dir'; Pattern = '' } }
        if (Test-TcpkImageFileExists -Path $v) { return [pscustomobject]@{ Path = $v; Kind = 'file'; Pattern = '' } }
        return [pscustomobject]@{ Path = $v; Kind = 'missing'; Pattern = '' }
    }
    $segs = @($v.Split([char]'\') | Where-Object { $_ })
    $first = -1
    for ($i = 0; $i -lt $segs.Count; $i++) { if ($segs[$i].IndexOfAny([char[]]@('*', '?')) -ge 0) { $first = $i; break } }
    if ($first -lt 1 -or $segs[0] -notmatch '^[A-Za-z]:$') {
        Write-Verbose "Defender exclusion '$v': a pattern in the drive part, not placed"
        $Open.Add("Defender exclusion $v (a pattern that does not start below a drive root)")
        return
    }
    $base = (@($segs[0..($first - 1)]) -join '\')
    if ($first -eq 1) { $base = "$base\" }
    if (-not (Test-TcpkDirPresent -Path $base)) { Write-Verbose "Defender exclusion '$v': '$base' does not exist"; return }
    $last = $segs.Count - 1
    if ($first -lt $last) { [pscustomobject]@{ Path = $base; Kind = 'pattern-base'; Pattern = $segs[$first] } }
    $cur = @($base)
    for ($j = $first; $j -le $last; $j++) {
        $seg = $segs[$j]
        $next = New-Object 'System.Collections.Generic.List[string]'
        foreach ($c in $cur) {
            $c0 = $c.TrimEnd('\')
            if ($seg.IndexOfAny([char[]]@('*', '?')) -ge 0) {
                if ($j -eq $last) { [pscustomobject]@{ Path = $c; Kind = 'pattern-parent'; Pattern = $seg } }
                $l = Get-TcpkDirChildNames -Dir $c -Directory -Cap 1000
                if (-not $l.Ok) { $Open.Add("subfolders of $c (Defender exclusion $v)"); continue }
                if ($l.Capped) { $Open.Add("subfolders of $c after the first 1000 (Defender exclusion $v)") }
                $rx = ConvertTo-TcpkAvSegmentRegex -Segment $seg
                foreach ($name in $l.Names) { if ($name -match $rx) { $next.Add("$c0\$name") } }
            } else {
                $p = "$c0\$seg"
                if (Test-TcpkDirPresent -Path $p) { $next.Add($p) }
                elseif ($j -eq $last -and (Test-TcpkImageFileExists -Path $p)) { [pscustomobject]@{ Path = $p; Kind = 'file'; Pattern = '' } }
            }
            if ($next.Count -gt $script:TcpkAvMatchCap) {
                $Open.Add("folders matched by Defender exclusion $v after the first $($script:TcpkAvMatchCap)")
                break
            }
        }
        $cur = @($next.ToArray() | Select-Object -First $script:TcpkAvMatchCap)
        if (-not $cur.Count) { break }
    }
    foreach ($d in $cur) { [pscustomobject]@{ Path = $d; Kind = 'dir'; Pattern = '' } }
}

# Which places of an exclusion belong to the audited tree. Returns [pscustomobject]@{ Tie; Places }:
#   in-tree        places at or below -Root
#   covers-target  -Root lies in an excluded folder that is not one of the machine-wide ones. Places is
#                  then -Root itself: the part of the folder that is the target's
#   none
function Resolve-TcpkAvExclusionTie {
    param([AllowEmptyCollection()][object[]]$Places = @(), [AllowEmptyString()][string]$Root, [AllowEmptyString()][string]$Value = '')
    $res = [pscustomobject]@{ Tie = 'none'; Places = @() }
    if (-not $Root) { return $res }
    $in = @($Places | Where-Object { Test-TcpkAvAtOrUnder -Path $_.Path -Root $Root })
    if ($in.Count) {
        # A pattern whose segment at the level of the tree's own folder is only wildcards ('C:\Program Files\*',
        # 'C:\Program Files\*\bin') names every folder there, not the target's. It is weighed as an exclusion of
        # the folder above the tree.
        $rs = @("$Root".Split([char]'\') | Where-Object { $_ })
        $vs = @("$Value".Split([char]'\') | Where-Object { $_ })
        if ($rs.Count -ge 2 -and $vs.Count -ge $rs.Count -and $vs[$rs.Count - 1] -match '^[*?]+$') {
            if (Test-TcpkAvTooBroad -Dir (Get-TcpkWinPathDir $Root)) { return $res }
            $res.Tie = 'covers-target'; $res.Places = @([pscustomobject]@{ Path = $Root; Kind = 'dir'; Pattern = '' })
            return $res
        }
        $res.Tie = 'in-tree'; $res.Places = $in; return $res
    }
    $over = @($Places | Where-Object { $_.Kind -eq 'dir' -and (Test-TcpkAvAtOrUnder -Path $Root -Root $_.Path) -and -not (Test-TcpkAvTooBroad -Dir $_.Path) })
    if ($over.Count) { $res.Tie = 'covers-target'; $res.Places = @([pscustomobject]@{ Path = $Root; Kind = 'dir'; Pattern = '' }) }
    return $res
}

# What a standard user can put into the places of one exclusion. A folder is measured with the folders
# below it (loop-safe walk, at most $script:TcpkAvDirCap). Returns [pscustomobject]@{ Writable =
# @({ Path; Grants; Anchor; Item }); Unread = string[]; Measured }. Item: dir (add a file), file (replace
# the excluded file, or create it), subdir (create a folder the pattern covers).
# Kind missing-file (a program a process exclusion names that does not exist): can it be created.
function Get-TcpkAvPlaceAccess {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Places = @(), [string]$Label = '', [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $res = [pscustomobject]@{ Writable = (New-Object 'System.Collections.Generic.List[object]'); Unread = (New-Object 'System.Collections.Generic.List[string]'); Measured = 0 }
    $add = { param($P, $G, $A, $I) $res.Writable.Add([pscustomobject]@{ Path = $P; Grants = @($G); Anchor = $A; Item = $I }) }
    $n = 0
    foreach ($pl in $Places) {
        if (Test-TcpkCheckBudgetExpired) { $Open.Add("$($pl.Path) ($Label, time budget)"); Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($pl.Path) (Defender exclusion)"; break }
        $far = Get-TcpkAclShareKind -Path $pl.Path
        if ($far) { $Open.Add("$($pl.Path) ($Label, on a share or a link to one, not opened)"); continue }
        # A copy unpacked for the scan, or a drive that does not exist: its permissions say nothing about the
        # installed app.
        $bar = Get-TcpkDllDirBar -Dir $pl.Path
        if ($bar) { $Open.Add("$($pl.Path) ($Label, $bar, not opened)"); continue }
        switch ($pl.Kind) {
            'file' {
                $w = Get-TcpkStandardUserWrites -Path $pl.Path -Need 'Overwrite'
                $res.Measured++
                if (-not $w.Ok) { $res.Unread.Add($pl.Path); continue }
                if (@($w.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $w.Grants '' 'file' }
            }
            'missing' {
                $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($pl.Path, 'tcpk-plant-probe.dll'))
                $res.Measured++
                if (-not $g.Ok) { $res.Unread.Add("$($g.Anchor)"); continue }
                if (@($g.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $g.Grants "$($g.Anchor)" 'dir' }
            }
            'missing-file' {
                $g = Get-TcpkPlantGrants -Path $pl.Path
                $res.Measured++
                if (-not $g.Ok) { $res.Unread.Add("$($g.Anchor)"); continue }
                if (@($g.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $g.Grants "$($g.Anchor)" 'file' }
            }
            'pattern-base' {
                $w = Get-TcpkStandardUserWrites -Path $pl.Path -Need 'AddSubdirectory'
                $res.Measured++
                if (-not $w.Ok) { $res.Unread.Add($pl.Path); continue }
                if (@($w.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $w.Grants $pl.Path 'subdir' }
            }
            'pattern-parent' {
                $w = Get-TcpkItemWriteGrants -Path $pl.Path -Directory
                $res.Measured++
                if (-not $w.Ok) { $res.Unread.Add($pl.Path); continue }
                if (@($w.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $w.Grants '' 'dir' }
            }
            default {
                $w = Get-TcpkItemWriteGrants -Path $pl.Path -Directory
                $res.Measured++
                if (-not $w.Ok) { $res.Unread.Add($pl.Path) }
                elseif (@($w.Grants | Where-Object { $_ }).Count) { & $add $pl.Path $w.Grants '' 'dir' }
                foreach ($d in @(Get-TcpkChildItemSafe -Path $pl.Path -Directory | Select-Object -First ($script:TcpkAvDirCap + 1))) {
                    if (-not $d) { continue }
                    $n++
                    if ($n -gt $script:TcpkAvDirCap -or (Test-TcpkCheckBudgetExpired)) {
                        $Open.Add("folders below $($pl.Path) after the first $($n - 1) ($Label)")
                        Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($pl.Path) (Defender exclusion, after $($n - 1) folders)"
                        break
                    }
                    if ((Resolve-TcpkAclLink -Item $d -Root $pl.Path -Open $Open).Skip) { continue }
                    $w = Get-TcpkItemWriteGrants -Path $d.FullName -Directory
                    $res.Measured++
                    if (-not $w.Ok) { $res.Unread.Add("$($d.FullName)"); continue }
                    if (@($w.Grants | Where-Object { $_ }).Count) { & $add "$($d.FullName)" $w.Grants '' 'dir' }
                }
            }
        }
    }
    return $res
}

# The files of the audited tree a process exclusion names. A name without a folder names every file of
# that name in the tree (Defender excludes the name from any folder); a path names itself, or with a
# pattern the tree files it matches. Returns [pscustomobject]@{ Scope = 'any-path'|'this-path'; Images =
# string[]; Missing = string[] }. Missing: a path in the tree that does not exist.
function Get-TcpkAvProcessImages {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Exclusion, [AllowEmptyString()][string]$Root, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $v = $Exclusion.Value
    $res = [pscustomobject]@{ Scope = 'this-path'; Images = @(); Missing = @() }
    $bare = ($v.IndexOf('\') -lt 0)
    if ($bare) { $res.Scope = 'any-path' }
    if (-not $Root) { return $res }
    if ($Exclusion.Wildcard) {
        # Only wildcards where the program's name stands ('*.exe'), or at the level of the tree's own folder
        # ('C:\Program Files\*\*.exe'), name every program there, not the target's: machine-wide, no tie.
        if ($bare -and $v -match '^[*?]+(\.[^\\]*)?$') { return $res }
        $rs = @("$Root".Split([char]'\') | Where-Object { $_ })
        $vs = @($v.Split([char]'\') | Where-Object { $_ })
        if (-not $bare -and $rs.Count -ge 2 -and $vs.Count -gt $rs.Count -and $vs[$rs.Count - 1] -match '^[*?]+$') { return $res }
    }
    if (-not $bare -and -not $Exclusion.Wildcard) {
        if (-not (Test-TcpkAvAtOrUnder -Path $v -Root $Root)) { return $res }
        if (Test-TcpkImageFileExists -Path $v) { $res.Images = @($v) } else { $res.Missing = @($v) }
        return $res
    }
    $idx = Get-TcpkTreeFileIndex -Root $Root
    $hits = New-Object 'System.Collections.Generic.List[string]'
    if ($bare -and -not $Exclusion.Wildcard) {
        if ($idx.ContainsKey($v)) { foreach ($e in $idx[$v]) { $hits.Add("$($e.Path)") } }
    } else {
        $rx = ''
        if ($bare) { $rx = ConvertTo-TcpkAvSegmentRegex -Segment $v }
        else { $rx = '^' + (@($v.Split([char]'\') | ForEach-Object { ConvertTo-TcpkAvSegmentRegex -Segment $_ -Bare }) -join '\\') + '$' }
        foreach ($name in @($idx.Keys)) {
            foreach ($e in $idx[$name]) {
                $p = "$($e.Path)".Replace('/', '\')
                $t = $p
                if ($bare) { $t = $name }
                if ($t -match $rx) { $hits.Add("$($e.Path)") }
            }
            if ($hits.Count -gt $script:TcpkAvImageCap) { break }
        }
    }
    if ($hits.Count -gt $script:TcpkAvImageCap) { $Open.Add("files of the tree named by Defender process exclusion $v after the first $($script:TcpkAvImageCap)") }
    $res.Images = @($hits.ToArray() | Select-Object -Unique -First $script:TcpkAvImageCap)
    return $res
}

# Files of the tree with one extension, at most -Cap names, for evidence and the tie of an extension
# exclusion.
function Get-TcpkAvTreeExtFiles {
    param([Parameter(Mandatory)][string]$Ext, [AllowEmptyString()][string]$Root, [int]$Cap = 5)
    if (-not $Root) { return @() }
    $idx = Get-TcpkTreeFileIndex -Root $Root
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in @($idx.Keys)) {
        if ("$name".EndsWith(".$Ext", [System.StringComparison]::OrdinalIgnoreCase)) { $out.Add("$name"); if ($out.Count -ge $Cap) { break } }
    }
    return @($out.ToArray())
}

# Common shape of every exclusion finding. -Tie in-tree | covers-target | tree-name | tree-ext | name-only
# | machine.
function New-TcpkAvExclusionFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleId, [Parameter(Mandatory)][string]$Severity, [Parameter(Mandatory)][string]$Confidence,
        [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Item, [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Tie, [string[]]$Tokens = @(), [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Description, [string]$Basis = 'established-footprint', [string]$ObsValue = ''
    )
    $ev = @("exclusion-$Kind=$(ConvertTo-TcpkEvidenceText $Item 200)")
    if ($Value -and $Value -ne $Item) { $ev += "expanded=$(ConvertTo-TcpkEvidenceText $Value 200)" }
    $ev += "tie=$Tie"
    $ev += @($Tokens | Where-Object { $_ })
    $subject = $Value
    if ($Kind -eq 'extension') { $subject = "defender-extension:$Value" }
    $mb = 'Measured'
    if ($Confidence -ne 'Confirmed') { $mb = 'Inferred' }
    New-TcpkFinding -Module 'os' -RuleId $RuleId -Severity $Severity -Confidence $Confidence `
        -Title $Title -File 'Get-MpPreference' -Evidence ($ev -join '; ') -Cwe @('CWE-693') `
        -Description $Description `
        -Fix 'Remove the exclusion. If scanning cost drove it, exclude only a folder that standard users cannot write, by full path, and never a process by name alone or an extension of code.' `
        -AttributionBasis $Basis -Subject $subject -Dimension "av-exclusion-$Kind" -ObsValue $ObsValue -Basis $mb
}

# An exclusion that only a name term ties to the target: host state.
function New-TcpkAvNameOnlyFinding {
    param([string]$Kind, [string]$Item, [string]$Value, [string]$Root)
    # No image path: the caller found none at or below -Root, and a bare name must not be resolved
    # against the current directory.
    $sa = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $Root -MatchDetail "Defender $Kind exclusion matched a target term" -ActionableSeverity 'LOW'
    New-TcpkAvExclusionFinding -RuleId "avexclusion.$Kind" -Severity $sa.Severity -Confidence 'Confirmed' -Kind $Kind -Item $Item -Value $Value `
        -Tie 'name-only' -Title "Defender $Kind exclusion whose name matches the app: $Item" `
        -Description "Defender does not scan what this $Kind exclusion covers. Only a name term matches it; no path ties it to the audited tree, so it is host state." `
        -Basis $sa.Basis -ObsValue 'name-only'
}

# One path exclusion.
function Test-TcpkAvPathExclusion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Item, [AllowEmptyString()][string]$Root, [AllowEmptyCollection()][string[]]$Terms = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $x = Resolve-TcpkAvExclusionText -Text $Item
    $named = ($Terms.Count -and ((Test-TcpkTermMatch -Text $Item -Terms $Terms) -or (Test-TcpkTermMatch -Text $x.Value -Terms $Terms)))
    if (-not $x.Complete -or $x.Network) {
        # Not placed: a variable SYSTEM has no value for, or a share (never opened). Only text decides.
        $why = 'a share, not opened'
        if (-not $x.Complete) { $why = "the value of $(@($x.Unresolved) -join ', ') for SYSTEM is not known" }
        if ($Root -and (Test-TcpkAvAtOrUnder -Path $x.Value -Root $Root)) { $Open.Add("Defender path exclusion $Item ($why)") }
        elseif ($named) { New-TcpkAvNameOnlyFinding -Kind 'path' -Item $Item -Value $x.Value -Root $Root }
        else { Write-Verbose "Defender path exclusion '$Item' not placed: $why" }
        return
    }
    $places = @(Get-TcpkAvExclusionPlaces -Exclusion $x -Open $Open)
    $tie = Resolve-TcpkAvExclusionTie -Places $places -Root $Root -Value $x.Value
    if ($tie.Tie -eq 'none') {
        if ($named) { New-TcpkAvNameOnlyFinding -Kind 'path' -Item $Item -Value $x.Value -Root $Root }
        return
    }
    $acc = Get-TcpkAvPlaceAccess -Places $tie.Places -Label "Defender path exclusion $Item" -Open $Open
    foreach ($u in @($acc.Unread | Select-Object -First 15)) { $Open.Add("permissions of $u (Defender path exclusion $Item)") }
    $conf = 'Confirmed'
    $lead = ''
    if ($tie.Tie -eq 'covers-target') {
        $conf = 'Inferred'
        $lead = ' The excluded folder lies above the audited tree; who added the exclusion is not established.'
    }
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $where = @($tie.Places | ForEach-Object { $_.Path } | Select-Object -Unique)
    $tok.Add("excluded=$(ConvertTo-TcpkEvidenceText (@($where | Select-Object -First 5) -join ',') 300)")
    $pat = @($tie.Places | Where-Object { $_.Pattern } | ForEach-Object { $_.Pattern } | Select-Object -Unique)
    if ($pat.Count) { $tok.Add("pattern=$(ConvertTo-TcpkEvidenceText ($pat -join ','))") }
    if ($acc.Writable.Count) {
        $w = @($acc.Writable.ToArray())
        # item=file: the excluded file itself (replace it, or create a missing one). item=dir: a file added to
        # a folder, or a folder created.
        $tok.Add("item=$(if ($w[0].Item -eq 'file') { 'file' } else { 'dir' })")
        $tok.Add("writable=$(ConvertTo-TcpkEvidenceText (@($w | Select-Object -First 5 | ForEach-Object { $_.Path }) -join ',') 300)")
        if ($w.Count -gt 5) { $tok.Add("writable-count=$($w.Count)") }
        $anchors = @($w | Where-Object { $_.Anchor } | ForEach-Object { $_.Anchor } | Select-Object -Unique)
        if ($anchors.Count) { $tok.Add("create-under=$(ConvertTo-TcpkEvidenceText ($anchors -join ','))") }
        foreach ($g in @($w[0].Grants)) { $tok.Add($g) }
        $how = switch ($w[0].Item) {
            'file'   { "replace the excluded file $($w[0].Path)" }
            'subdir' { "create a folder below $($w[0].Path) that the pattern covers" }
            default  { if ($w[0].Anchor) { "create the excluded folder $($w[0].Path) (below $($w[0].Anchor))" } else { "add files to $($w[0].Path)" } }
        }
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.writable-path' -Severity 'MEDIUM' -Confidence $conf -Kind 'path' -Item $Item -Value $x.Value `
            -Tie $tie.Tie -Tokens $tok.ToArray() `
            -Title "Defender path exclusion covers a place a standard user can write: $Item" `
            -Description "Defender does not scan files in $($x.Value). A standard user can $how$(if ($w.Count -gt 1) { " ($($w.Count) places in all)" }). A file put there runs or loads without being scanned. This is an amplifier: who loads what is put there is reported by the permission checks of the same folder.$lead" `
            -ObsValue "writable $($w.Count)"
        return
    }
    if ($acc.Unread.Count) {
        $tok.Add('writable=not-read')
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.path' -Severity 'MEDIUM' -Confidence 'Inferred' -Kind 'path' -Item $Item -Value $x.Value `
            -Tie $tie.Tie -Tokens $tok.ToArray() `
            -Title "Defender path exclusion covers the app; whether a standard user can write there was not read: $Item" `
            -Description "Defender does not scan files in $($x.Value). The permissions of $($acc.Unread.Count) of the covered places were not read, so whether a standard user can put files there is not known (see avexclusion.not-evaluated).$lead" `
            -ObsValue 'not-read'
        return
    }
    # Nothing was opened (a share, a copy, the time budget): no verdict. -Open names the places.
    if (-not $acc.Measured) { return }
    $tok.Add('writable=none')
    New-TcpkAvExclusionFinding -RuleId 'avexclusion.path' -Severity 'LOW' -Confidence $conf -Kind 'path' -Item $Item -Value $x.Value `
        -Tie $tie.Tie -Tokens $tok.ToArray() `
        -Title "Defender path exclusion covers the app: $Item" `
        -Description "Defender does not scan files in $($x.Value). A standard user cannot add or replace files in the $($acc.Measured) covered places that were measured, so only a process that can already write there (an administrator, a service, the app itself) places unscanned files, such as content the app downloads.$lead" `
        -ObsValue 'none'
}

# One process exclusion.
function Test-TcpkAvProcessExclusion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Item, [AllowEmptyString()][string]$Root, [AllowEmptyCollection()][string[]]$Terms = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $x = Resolve-TcpkAvExclusionText -Text $Item
    $named = ($Terms.Count -and ((Test-TcpkTermMatch -Text $Item -Terms $Terms) -or (Test-TcpkTermMatch -Text $x.Value -Terms $Terms)))
    if (-not $x.Complete -or $x.Network) {
        # A program on a share in the audited tree: named as not measured, as for a path exclusion.
        if ($Root -and $x.Network -and (Test-TcpkAvAtOrUnder -Path $x.Value -Root $Root)) { $Open.Add("Defender process exclusion $Item (a share, not opened)") }
        elseif ($named) { New-TcpkAvNameOnlyFinding -Kind 'process' -Item $Item -Value $x.Value -Root $Root }
        else { Write-Verbose "Defender process exclusion '$Item' not placed" }
        return
    }
    $img = Get-TcpkAvProcessImages -Exclusion $x -Root $Root -Open $Open
    $files = @(@($img.Images) + @($img.Missing) | Where-Object { $_ })
    if (-not $files.Count) {
        if ($named) { New-TcpkAvNameOnlyFinding -Kind 'process' -Item $Item -Value $x.Value -Root $Root }
        return
    }
    $tieName = 'in-tree'
    if ($img.Scope -eq 'any-path') { $tieName = 'tree-name' }
    # The folder each program loads its DLLs from first; for a missing program, whether a standard user
    # can create it.
    $places = New-Object 'System.Collections.Generic.List[object]'
    $dirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    # 'pattern-parent': the folder itself, a file added to it. Its subfolders are not where the program
    # looks first.
    foreach ($f in @($img.Images)) {
        $d = Get-TcpkWinPathDir $f
        if (-not $d) { $d = [System.IO.Path]::GetDirectoryName($f) }
        if ($d -and $dirs.Add($d)) { $places.Add([pscustomobject]@{ Path = $d; Kind = 'pattern-parent'; Pattern = '' }) }
    }
    foreach ($f in @($img.Missing)) { $places.Add([pscustomobject]@{ Path = $f; Kind = 'missing-file'; Pattern = '' }) }
    $acc = Get-TcpkAvPlaceAccess -Places $places.ToArray() -Label "Defender process exclusion $Item" -Open $Open
    foreach ($u in @($acc.Unread | Select-Object -First 15)) { $Open.Add("permissions of $u (Defender process exclusion $Item)") }
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $tok.Add("scope=$($img.Scope)")
    $shown = @($files | Select-Object -First 5)
    $tok.Add("image=$(ConvertTo-TcpkEvidenceText ($shown -join ',') 300)")
    if (@($img.Missing).Count) { $tok.Add('image-state=missing') }
    $anyPath = ''
    if ($img.Scope -eq 'any-path') { $anyPath = ' The exclusion names the program without a folder, so Defender also skips what any program of that name opens, from a folder a standard user owns.' }
    if ($acc.Writable.Count) {
        $w = @($acc.Writable.ToArray())
        # item=file: the excluded file itself (replace it, or create a missing one). item=dir: a file added to
        # a folder, or a folder created.
        $tok.Add("item=$(if ($w[0].Item -eq 'file') { 'file' } else { 'dir' })")
        $tok.Add("writable=$(ConvertTo-TcpkEvidenceText (@($w | Select-Object -First 5 | ForEach-Object { $_.Path }) -join ',') 300)")
        $anchors = @($w | Where-Object { $_.Anchor } | ForEach-Object { $_.Anchor } | Select-Object -Unique)
        if ($anchors.Count) { $tok.Add("create-under=$(ConvertTo-TcpkEvidenceText ($anchors -join ','))") }
        foreach ($g in @($w[0].Grants)) { $tok.Add($g) }
        $how = "add a file to $($w[0].Path), where the program looks for its DLLs first"
        if ($w[0].Anchor) { $how = "create $($w[0].Path) (below $($w[0].Anchor)) and run it" }
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.writable-process-dir' -Severity 'MEDIUM' -Confidence 'Confirmed' -Kind 'process' -Item $Item -Value $x.Value `
            -Tie $tieName -Tokens $tok.ToArray() `
            -Title "Defender process exclusion of a program whose folder a standard user can write: $Item" `
            -Description "Defender does not scan files that $(Get-TcpkWinPathLeaf $files[0]) opens, the DLLs it loads included. A standard user can $how, so what is put there loads without being scanned. This is an amplifier: the plant itself is reported by the permission checks of that folder.$anyPath" `
            -ObsValue "writable $($w.Count)"
        return
    }
    if ($acc.Unread.Count) {
        $tok.Add('writable=not-read')
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.process' -Severity 'MEDIUM' -Confidence 'Inferred' -Kind 'process' -Item $Item -Value $x.Value `
            -Tie $tieName -Tokens $tok.ToArray() `
            -Title "Defender process exclusion of the app; whether a standard user can write its folder was not read: $Item" `
            -Description "Defender does not scan files that $(Get-TcpkWinPathLeaf $files[0]) opens. The permissions of its folder were not read (see avexclusion.not-evaluated).$anyPath" `
            -ObsValue 'not-read'
        return
    }
    # Nothing was opened (a share, a copy, the time budget): no verdict. -Open names the places.
    if (-not $acc.Measured) { return }
    $tok.Add('writable=none')
    $sev = 'LOW'
    if ($img.Scope -eq 'any-path') { $sev = 'MEDIUM' }
    New-TcpkAvExclusionFinding -RuleId 'avexclusion.process' -Severity $sev -Confidence 'Confirmed' -Kind 'process' -Item $Item -Value $x.Value `
        -Tie $tieName -Tokens $tok.ToArray() `
        -Title "Defender process exclusion of the app: $Item" `
        -Description "Defender does not scan files that $(Get-TcpkWinPathLeaf $files[0]) opens. A standard user cannot add files to the folder of the program that was measured.$anyPath" `
        -ObsValue 'none'
}

# One extension exclusion.
function Test-TcpkAvExtensionExclusion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Item, [AllowEmptyString()][string]$Root, [AllowEmptyCollection()][string[]]$Terms = @())
    $ext = "$Item".Trim().TrimStart('*').TrimStart('.').ToLowerInvariant()
    if (-not $ext) { return }
    $named = ($Terms.Count -and (Test-TcpkTermMatch -Text $Item -Terms $Terms))
    if ($script:TcpkAvCodeExts -contains $ext) {
        # Machine-wide: no path ties it to the target.
        $basis = 'unproven'
        if ($named) { $basis = 'name-match-only' }
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.extension' -Severity 'INFO' -Confidence 'Confirmed' -Kind 'extension' -Item $Item -Value $ext `
            -Tie 'machine' -Tokens @('scope=machine', 'type=code') `
            -Title "Defender excludes every .$ext file on this host" `
            -Description "Defender does not scan any .$ext file, wherever it is. Every folder a standard user can add a file to is then a place for an unscanned .$ext file. This is a setting of the host; nothing ties it to the audited target." `
            -Basis $basis -ObsValue 'machine'
        return
    }
    $have = @(Get-TcpkAvTreeExtFiles -Ext $ext -Root $Root)
    if ($have.Count) {
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.extension' -Severity 'LOW' -Confidence 'Confirmed' -Kind 'extension' -Item $Item -Value $ext `
            -Tie 'tree-ext' -Tokens @("tree-files=$(ConvertTo-TcpkEvidenceText ($have -join ','))") `
            -Title "Defender excludes the .$ext files the app uses" `
            -Description "Defender does not scan any .$ext file, and the audited tree ships files of that type ($($have -join ', ')). A crafted file of that type reaches the app unscanned; Windows does not run the type as code by itself." `
            -ObsValue 'tree-ext'
        return
    }
    if ($named) {
        New-TcpkAvExclusionFinding -RuleId 'avexclusion.extension' -Severity 'INFO' -Confidence 'Confirmed' -Kind 'extension' -Item $Item -Value $ext `
            -Tie 'name-only' -Title "Defender extension exclusion whose name matches the app: $Item" `
            -Description 'Only a name term matches this extension; no file of the audited tree has it, so it is host state.' `
            -Basis 'name-match-only' -ObsValue 'name-only'
    }
}
