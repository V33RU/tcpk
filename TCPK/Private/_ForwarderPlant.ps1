# Helpers of Test-TcpkExportForwarders: which module an export forwarder sends the loader to, who
# binds the forwarded export, and who can supply that module.
#
# LOADER FACTS.
#   Documented (PE format specification): a forwarded export names another DLL and an export of
#   it, by name or by ordinal, and the loader takes the function from that DLL.
#   Not documented: which directories the loader searches for the DLL a forwarder names, and
#   whether the DependentLoadFlags of the forwarding DLL apply to that load. This file assumes the
#   search of a load by bare name in the process that binds the export (the application directory,
#   System32, the current directory, PATH), which is what Resolve-TcpkDllPlantability models for a
#   delay import. A delay import takes no DependentLoadFlags, so no cap is applied. Every finding
#   built on that assumption is Inferred and claims no boundary.
#   Observed: a forward resolves when the export is bound, at the load of a program that imports it
#   (or at the first call for a delay import), or when GetProcAddress asks for it.

$script:TcpkForwarderMaxGroups    = 64   # target modules judged per forwarding DLL
$script:TcpkForwarderMaxListed    = 8    # forwarders named in one finding
$script:TcpkForwarderMaxCandidates = 64  # images whose function imports are read per forwarding DLL
$script:TcpkForwarderMaxContexts  = 4    # consumers whose loader context is looked up per finding

# File name of an image as the loader knows it: a ClickOnce '.deploy' suffix removed.
function Get-TcpkForwarderLeaf {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Name)
    return ($Name -replace '(?i)\.deploy$', '')
}

# Why the forwarders of an image are not judged, '' when they are.
#   api-set-name  the file is named like an API set contract (api-ms-win-crt-*.dll of the UCRT
#                 redistributable): the loader takes that name from the API set schema, not from
#                 this file, on Windows 10 and later
#   framework     a .NET or SDK file (Test-TcpkIsFrameworkFile)
#   runtime       a C runtime, graphics or browser runtime, the .NET host (Test-TcpkIsNativeNoise)
function Get-TcpkForwarderSourceSkip {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Leaf)
    if (-not $Leaf) { return 'blank' }
    if (Test-TcpkIsApiSetName -Name $Leaf) { return 'api-set-name' }
    if (Test-TcpkIsFrameworkFile -Name $Leaf) { return 'framework' }
    if (Test-TcpkIsNativeNoise -Name $Leaf) { return 'runtime' }
    return ''
}

# Forwarder records of one image grouped by the file the loader is sent to.
# Writes [pscustomobject]@{ Module (text as stored, first seen); Stem; Key; Path; Items (forwarder
# records); Ambiguous }, in the order the keys first appear. Key is the stem for a bare name and the
# folder plus the stem, lower case, for a module named with a path (Path=$true): two folders are two
# files.
function Get-TcpkForwarderGroups {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Forwarders)
    $groups = [ordered]@{}
    foreach ($r in @($Forwarders)) {
        if (-not $r) { continue }
        $m = "$($r.Module)"
        $stem = ConvertTo-TcpkDllStem -Name $m
        if (-not $stem) { continue }
        $key = $stem
        $isPath = ($m.IndexOfAny([char[]]@('\', '/', ':')) -ge 0)
        if ($isPath) {
            $cut = [Math]::Max($m.LastIndexOf('\'), $m.LastIndexOf('/'))
            $dirPart = $m.Substring(0, [Math]::Min(2, $m.Length))
            if ($cut -ge 0) { $dirPart = $m.Substring(0, $cut) }
            $key = "$($dirPart.TrimEnd('\', '/'))\$stem".ToLowerInvariant()
        }
        if (-not $groups.Contains($key)) {
            $groups[$key] = [pscustomobject]@{
                Module = $m; Stem = $stem; Key = $key; Path = $isPath; Ambiguous = $false
                Items = (New-Object 'System.Collections.Generic.List[object]')
            }
        }
        $g = $groups[$key]
        $g.Items.Add($r)
        if ($r.Ambiguous) { $g.Ambiguous = $true }
    }
    foreach ($k in @($groups.Keys)) { $groups[$k] }
}

# Images of the tree by the DLL names their import tables carry.
# Returns [pscustomobject]@{ Map (stem -> List of { Path; Dir }); Complete }. Complete=$false: the
# time ran out before every image was read, so a consumer can be missing.
function Get-TcpkForwarderImportIndex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Files,
        [Parameter(Mandatory)]$Clock,
        [int]$MaxSeconds = 180
    )
    $map = @{}
    $complete = $true
    foreach ($f in @($Files)) {
        if (-not $f) { continue }
        if ($Clock.Elapsed.TotalSeconds -gt $MaxSeconds -or (Test-TcpkCheckBudgetExpired)) { $complete = $false; break }
        $info = $null
        try { $info = Read-TcpkPe -Path $f.FullName } catch { $info = $null }
        if (-not $info) { continue }
        $seen = New-TcpkDllNameSet
        foreach ($n in @(@($info.Imports) + @($info.DelayImports))) {
            if (-not $n) { continue }
            $stem = ConvertTo-TcpkDllStem -Name "$n"
            if (-not $stem -or -not $seen.Add($stem)) { continue }
            if (-not $map.ContainsKey($stem)) { $map[$stem] = New-Object 'System.Collections.Generic.List[object]' }
            $map[$stem].Add([pscustomobject]@{ Path = $f.FullName; Dir = (Get-TcpkDllParentDir -Path $f.FullName) })
        }
    }
    if (-not $complete) { Write-Verbose 'Test-TcpkExportForwarders: the import index stopped when the time ran out' }
    return [pscustomobject]@{ Map = $map; Complete = $complete }
}

# Images under -Root that bind one of the forwarded exports of a group: they import it by name
# from the forwarding DLL, and that import reaches this file (the image is in the same directory,
# or its application directory is the directory of the forwarding DLL). An import by ordinal is not
# read, so such a consumer is not found.
# Returns [pscustomobject]@{ Consumers = @({ Path; Kind ('import'|'delay-import'); Exports }); Read;
# Candidates; Capped; Unread }. Unread: images whose function imports could not be parsed, so whether
# they bind a forwarded export is not known.
function Find-TcpkForwarderConsumers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$SourceLeaf,
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)]$Index,
        [Parameter(Mandatory)][hashtable]$FnCache,
        [AllowEmptyString()][string]$Root = '',
        [int]$Max = $script:TcpkForwarderMaxCandidates
    )
    $found = New-Object 'System.Collections.Generic.List[object]'
    $stem = ConvertTo-TcpkDllStem -Name $SourceLeaf
    $srcDir = Get-TcpkDllParentDir -Path $SourcePath
    $srcKey = ConvertTo-TcpkLoaderKey $srcDir
    $srcPathKey = ConvertTo-TcpkLoaderKey $SourcePath
    $cands = @()
    if ($Index.Map.ContainsKey($stem)) { $cands = @($Index.Map[$stem].ToArray()) }
    $cands = @($cands | Where-Object { (ConvertTo-TcpkLoaderKey $_.Path) -ne $srcPathKey })
    $wanted = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($r in $Group.Items) { foreach ($n in @($r.Names)) { if ($n) { [void]$wanted.Add("$n") } } }
    $read = 0
    $capped = $false
    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $cands) {
        if (-not $wanted.Count) { break }
        if ($read -ge $Max) { $capped = $true; break }
        # The import of the name has to land on this file.
        $here = ((ConvertTo-TcpkLoaderKey $c.Dir) -eq $srcKey)
        if (-not $here -and $Root) { $here = ((ConvertTo-TcpkLoaderKey (Get-TcpkImporterAppDir -ImporterPath $c.Path -Root $Root)) -eq $srcKey) }
        if (-not $here) { continue }
        $read++
        if (-not $FnCache.ContainsKey($c.Path)) {
            $fi = $null
            try { $fi = Get-TcpkPeFunctionImports -Path $c.Path } catch { $fi = $null }
            $FnCache[$c.Path] = $fi
        }
        $fi = $FnCache[$c.Path]
        if (-not $fi) { $unread.Add($c.Path); continue }
        foreach ($pair in @(@('import', $fi.Imported), @('delay-import', $fi.DelayImported))) {
            $table = $pair[1]
            if (-not $table) { continue }
            $bound = New-Object 'System.Collections.Generic.List[string]'
            foreach ($k in @($table.Keys)) {
                if ((ConvertTo-TcpkDllStem -Name "$k") -ne $stem) { continue }
                foreach ($fn in @($table[$k])) { if ($wanted.Contains("$fn") -and -not $bound.Contains("$fn")) { $bound.Add("$fn") } }
            }
            if ($bound.Count) {
                $found.Add([pscustomobject]@{ Path = $c.Path; Kind = $pair[0]; Exports = $bound.ToArray() })
                break
            }
        }
    }
    return [pscustomobject]@{ Consumers = $found.ToArray(); Read = $read; Candidates = $cands.Count; Capped = $capped; Unread = $unread.ToArray() }
}

# Severity rank for picking the strongest of several loader contexts.
function Get-TcpkForwarderSeverityRank {
    param([AllowEmptyString()][string]$Severity)
    switch ("$Severity") { 'CRITICAL' { 4 } 'HIGH' { 3 } 'MEDIUM' { 2 } 'LOW' { 1 } default { 0 } }
}

# Decide one target module of one forwarding DLL.
#   -Source   { File; Leaf; Fwd } of the forwarding DLL
#   -Group    a record of Get-TcpkForwarderGroups
#   -Info     Read-TcpkPe of the forwarding DLL
# Returns [pscustomobject]@{ Action ('report'|'skip'|'open'); Reason; Open; Verdict; Context;
# Consumers; Search; Severity }.
#   skip   nothing to report (Reason says why, for -Verbose)
#   open   something that decides the answer was not read (Open names it)
#   report Verdict (Resolve-TcpkDllPlantability), Context (Get-TcpkDllPlantContext of the strongest
#          consumer, else of the forwarding DLL), Consumers, Search (Find-TcpkForwarderConsumers)
#          and the Severity of the finding. Facts (Get-TcpkStartedFileFacts) for a module named by
#          full path: then the question is that one file, replaced when it exists, created when not.
function Resolve-TcpkForwarderGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Source,
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)]$Info,
        [AllowEmptyString()][string]$AppDir = '',
        [AllowEmptyString()][string]$Root = '',
        [Parameter(Mandatory)]$Index,
        [Parameter(Mandatory)][hashtable]$FnCache
    )
    $out = [pscustomobject]@{ Action = 'skip'; Reason = ''; Open = ''; Verdict = $null; Context = $null; Consumers = @(); Search = $null; Severity = ''; Facts = $null; File = '' }
    $f = $Source.File
    $what = "$($f.FullName) forwards to $($Group.Key)"

    # The forwarding DLL imports the module in its own import table: it is loaded (or the DLL fails
    # to load) before any forward is resolved, and Test-TcpkPhantomDlls judges that import.
    if (-not $Group.Path) {
        foreach ($imp in @($Info.Imports)) {
            if ((ConvertTo-TcpkDllStem -Name "$imp") -eq $Group.Stem) { $out.Reason = 'imported-by-forwarding-dll'; return $out }
        }
    }

    $v = Resolve-TcpkDllPlantability -Name $Group.Module -LoadKind 'delay' -ImporterPath $f.FullName -ImporterInfo $Info -AppDir $AppDir
    $out.Verdict = $v
    $w = $v.Writable
    $evaluated = ($null -ne $w -and $w.Evaluated)
    $replace = ''
    if ($v.Class -eq 'absolute') {
        # A module named by full path is that one file. A directory that takes new files says nothing
        # when the file is there: then the question is who can replace it (adding a file beside it is
        # not replacing it). A path on a share or a missing drive is not opened, existence included.
        # The loader appends .dll to a name without an extension, as the stem does.
        $file = ''
        try { $file = [System.IO.Path]::Combine("$($v.LoadDir)", $Group.Stem) } catch { $file = "$($v.LoadDir)\$($Group.Stem)" }
        $out.File = $file
        $why = ''
        if (-not (Test-TcpkDllResolveOnWindows)) { $why = 'not a Windows host' }
        elseif ("$($v.LoadDir)".IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { $why = 'not a valid path' }
        elseif ($null -ne $w -and $w.PSObject.Properties['Why'] -and $w.Why) { $why = "not read: $($w.Why)" }
        if ($why) { $out.Action = 'open'; $out.Open = "$what by full path, $file ($why)"; return $out }
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $facts = Get-TcpkStartedFileFacts -Path $file -What "$($f.Name) forwards to it by full path" -Open $unread
        if (-not $facts) {
            if ($unread.Count) { $out.Action = 'open'; $out.Open = ($unread.ToArray() -join '; '); return $out }
            $out.Reason = 'full-path-protected'
            return $out
        }
        $v = $v.PSObject.Copy()
        $v.Verdict = 'app-dir-lead'
        $v.Writable = [pscustomobject]@{ Writable = $true; By = "$($facts.Who)"; Evaluated = $true; Why = '' }
        $out.Verdict = $v
        $out.Facts = $facts
        $w = $v.Writable
        $evaluated = $true
        if ($facts.State -eq 'replaceable') { $replace = $file }
    } elseif ($v.Verdict -ne 'phantom-lead' -and $v.Verdict -ne 'app-dir-lead') {
        $out.Reason = "$($v.Reason)"
        return $out
    }
    # The loader takes the copy the application ships. Who can replace it is the question of the
    # install-dir and shipped-DLL checks. A forward to the forwarding DLL itself lands here too: the
    # file is in its own directory.
    if ($v.Class -eq 'bundled-beside') { $out.Reason = 'bundled-beside'; return $out }
    if ($v.Class -eq 'phantom' -and "$($v.ReasonText)".Contains('system-probe=skipped')) {
        $out.Action = 'open'; $out.Open = "$what (the system directory was not looked into: not a Windows host)"
        return $out
    }
    # Off Windows the folder the module would be taken from is not measured, whatever the class (the
    # missing file of a private side-by-side assembly too), so no finding is written.
    if (-not (Test-TcpkDllResolveOnWindows)) {
        $out.Action = 'open'; $out.Open = "$what (not a Windows host: $($v.LoadDir) was not measured)"
        return $out
    }

    $search = Find-TcpkForwarderConsumers -SourcePath $f.FullName -SourceLeaf $Source.Leaf -Group $Group -Index $Index -FnCache $FnCache -Root $Root
    $out.Search = $search
    $out.Consumers = @($search.Consumers)

    # Severity follows the process that binds the export. Without a consumer the forwarding DLL
    # stands in, and its context only says who loads the file, not who resolves the forward.
    $pc = $null
    if ($out.Consumers.Count) {
        # Consumers a privileged process runs come first, so the cap on contexts never leaves one out.
        $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
        $ranked = @(foreach ($c in $out.Consumers) {
            $lc = Get-TcpkImporterLoaderContext -ImporterPath $c.Path -Root $Root -IncludeUnverified
            [pscustomobject]@{ C = $c; R = [int]$rank["$($lc.Class)"] }
        })
        $out.Consumers = @(foreach ($r in 3, 2, 1, 0) { foreach ($x in $ranked) { if ($x.R -eq $r) { $x.C } } })
        if ($out.Consumers.Count -gt $script:TcpkForwarderMaxContexts) { Write-Verbose "Test-TcpkExportForwarders: $what, $($out.Consumers.Count) consumers, the loader context of the first $($script:TcpkForwarderMaxContexts) by privilege was looked up" }
        foreach ($c in @($out.Consumers | Select-Object -First $script:TcpkForwarderMaxContexts)) {
            $one = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $c.Path -Root $Root -ReplaceFile $replace
            if ($null -eq $pc -or (Get-TcpkForwarderSeverityRank $one.Severity) -gt (Get-TcpkForwarderSeverityRank $pc.Severity)) { $pc = $one }
        }
    } else {
        $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $f.FullName -Root $Root -ReplaceFile $replace
    }
    $out.Context = $pc

    if ($pc.Suppress -eq 'packaged-not-evaluated') {
        $out.Action = 'open'; $out.Open = "$what (a copy of a package: the folders of the installed package were not measured)"
        return $out
    }
    if ($pc.Suppress) { $out.Reason = "$($pc.Suppress)"; return $out }

    $plantable = ([bool]$pc.Writable -or [bool]$pc.NamedUser)
    # A name System32 has is a lead only where the directory searched before it takes new files.
    if ($v.Class -eq 'system32-name' -and -not $plantable) {
        if (-not $evaluated) {
            $why = 'permissions not read'
            if ($null -ne $w -and $w.PSObject.Properties['Why'] -and $w.Why) { $why = "not read: $($w.Why)" }
            $out.Action = 'open'; $out.Open = "$what, which System32 has; the directory searched before it, $($v.LoadDir), was not measured ($why)"
            return $out
        }
        $out.Reason = 'system32-name-dir-protected'
        return $out
    }

    $sev = "$($pc.Severity)"
    if (-not $out.Consumers.Count) {
        # Nothing in the tree binds the export by name: only GetProcAddress, or an import by ordinal,
        # resolves the forward. LOW when a standard user can place the file, INFO otherwise.
        $cap = 'INFO'
        if ($plantable -or @($pc.PathPlant).Count) { $cap = 'LOW' }
        if ((Get-TcpkForwarderSeverityRank $sev) -gt (Get-TcpkForwarderSeverityRank $cap)) { $sev = $cap }
    }
    $out.Severity = $sev
    $out.Action = 'report'
    return $out
}

# The plant-context evidence without the tokens that claim a boundary: the search for a forwarder
# target is not documented, so no plant crosses a boundary on this check's word.
function Get-TcpkForwarderLeadTokens {
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Tokens = @())
    foreach ($t in @($Tokens)) {
        if (-not $t) { continue }
        if ($t -eq 'boundary=true' -or $t.StartsWith('plant-dir=')) { continue }
        $t
    }
}

# The Note of a plant context with the sentences that claim a boundary replaced.
function Get-TcpkForwarderLeadNote {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)
    $note = "$($Context.Note)"
    if ($Context.Loader) {
        $full = Format-TcpkLoaderText -Loader $Context.Loader
        $lead = Format-TcpkLoaderText -Loader $Context.Loader -Lead
        if ($full -and $full -ne $lead) { $note = $note.Replace($full, $lead) }
    }
    $note = $note.Replace('The importer runs privileged, so a standard user who plants the DLL there gets code execution in that process.',
        'The importer runs privileged. Whether the search for a forwarded module goes on to PATH is not documented, so no boundary is claimed.')
    return $note
}

# One finding for one target module of one forwarding DLL.
function New-TcpkForwarderFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)]$Group, [Parameter(Mandatory)]$Decision)
    $f = $Source.File
    $v = $Decision.Verdict
    $pc = $Decision.Context
    $stem = $Group.Stem
    $items = @($Group.Items.ToArray())

    $facts = $Decision.Facts
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("forwards-to=$(ConvertTo-TcpkEvidenceText $Group.Key)")
    $listed = @($items | Select-Object -First $script:TcpkForwarderMaxListed | ForEach-Object {
        (ConvertTo-TcpkEvidenceText -Text "$($_.Export)->$($_.Target)" -Max 120) -replace ',', '_'
    })
    $ev.Add("forwarder=$($listed -join ',')")
    if ($items.Count -gt $listed.Count) { $ev.Add("forwarder-count=$($items.Count)") }
    if ($Group.Ambiguous) { $ev.Add('forwarder-split=ambiguous') }
    $ev.Add("verdict=$($v.Verdict)")
    $ev.Add("reason=$($v.Reason)")
    $w = $v.Writable
    if ($facts) {
        # One file named by full path: what a standard user can do to it.
        $ev.Add("target=$(ConvertTo-TcpkEvidenceText $Decision.File)")
        foreach ($t in @($facts.Tokens)) { $ev.Add($t) }
    } else {
        if ($v.LoadDir) { $ev.Add("load-dir=$($v.LoadDir)") }
        $ev.Add('item=dir')
        $tok = 'not-evaluated'
        if ($pc.Evaluated) { $tok = "$([bool]$pc.Writable)".ToLowerInvariant() }
        $ev.Add("load-dir writable=$tok")
        if ($pc.Writable -and $w -and $w.By) { $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText "$($w.By)")") }
    }
    if ($v.Class -eq 'system32-name') { $ev.Add('system-resolved=true') }
    elseif ($v.Class -eq 'phantom') { $ev.Add('system-resolved=false') }
    if ($v.SetSource) { $ev.Add("set-source=$($v.SetSource)") }
    $cons = @($Decision.Consumers)
    if ($cons.Count) {
        $ct = @($cons | Select-Object -First 3 | ForEach-Object { "$(ConvertTo-TcpkEvidenceText $_.Path)($($_.Kind))" -replace ',', '_' })
        $ev.Add("consumer=$($ct -join ',')")
    } else {
        $ev.Add('consumer=none-found(getprocaddress-or-ordinal-import-only)')
    }
    $s = $Decision.Search
    if ($s -and $s.Capped) { $ev.Add("consumer-search=capped($($s.Read) of $($s.Candidates))") }
    $ev.Add('forwarder-search=unverified')
    foreach ($t in @(Get-TcpkForwarderLeadTokens -Tokens @($pc.Evidence))) { $ev.Add($t) }

    $named = @($items | Select-Object -First 5 | ForEach-Object { "$($_.Export) -> $($_.Target)" })
    $more = ''
    if ($items.Count -gt 5) { $more = " and $($items.Count - 5) more" }
    $lead = "$($f.Name) forwards $($items.Count) export(s) to $($Group.Module): $($named -join ', ')$more. A forwarded export is no code of this DLL: when a program binds it, the loader loads $stem and takes the function from there. "

    $dir = "$($v.LoadDir)"
    switch ("$($v.Class)") {
        'system32-name' {
            $title = "Export forwarder resolves from a writable directory before System32: $stem ($($f.Name))"
            $what = "$stem exists in the system directory and is not a KnownDLL, and $dir is searched before it. "
        }
        'absolute' {
            $title = "Export forwarder names by full path a DLL a standard user can create: $stem ($($f.Name))"
            if ($facts.State -eq 'replaceable') { $title = "Export forwarder names by full path a DLL a standard user can replace: $stem ($($f.Name))" }
            $what = "The forwarder names the module by its full path, $($Decision.File). $($facts.Text) "
            if ($facts.Stock) { $what = "$what$($facts.Stock) " }
        }
        'sxs-private-missing' {
            $title = "Export forwarder names a DLL that is not here: $stem ($($items.Count) export(s) of $($f.Name))"
            $what = "$stem is listed by a private side-by-side assembly of the application and is not in $dir, the one folder the side-by-side step takes it from. "
        }
        default {
            $title = "Export forwarder names a DLL that is not here: $stem ($($items.Count) export(s) of $($f.Name))"
            $what = "$stem is not shipped with the application and is not in the system directory, so the search goes on to the current directory and PATH. "
        }
    }
    if ($facts) { $dirTxt = '' }
    elseif ($pc.Writable) { $dirTxt = "The directory $dir takes new files from a standard user ($($w.By)). " }
    elseif ($pc.NamedUser) { $dirTxt = "The directory $dir takes new files from the local user $($pc.NamedUser). " }
    elseif ($pc.Evaluated) { $dirTxt = "The directory $dir does not take new files from a standard user. " }
    elseif ($null -ne $w -and $w.PSObject.Properties['Why'] -and $w.Why) { $dirTxt = "Whether $dir takes new files was not read ($($w.Why)). " }
    else { $dirTxt = "Whether $dir takes new files was not evaluated (it needs a live Windows host and a readable ACL). " }

    if ($cons.Count) {
        $c0 = $cons[0]
        $how = 'imports'
        if ($c0.Kind -eq 'delay-import') { $how = 'delay-imports' }
        $consTxt = "$(Get-TcpkWinPathLeaf -Path $c0.Path) $how $(@($c0.Exports | Select-Object -First 3) -join ', ') from $($f.Name), so the forward is resolved in that process. "
        if ($cons.Count -gt 1) { $consTxt = "$consTxt $($cons.Count - 1) other image(s) of the tree bind such an export as well. " }
    } else {
        $consTxt = 'No image of the tree imports a forwarded export by name, so the forward is resolved only through GetProcAddress or an import by ordinal, which this check does not see. Severity is LOW at most for that reason. '
    }
    $unv = 'Where Windows looks for the module an export forwarder names is not documented. This finding assumes the search of a load by name in the process that binds the export: the application directory, System32, the current directory and PATH. It is a lead and claims no privilege boundary: confirm the search with a trace of the DLL loads of that process. '
    if ($facts) { $unv = 'That the loader takes a path in an export forwarder as the file to load is not documented. This finding assumes it does, in the process that binds the export. It is a lead and claims no privilege boundary: confirm with a trace of the DLL loads of that process. ' }
    $amb = ''
    if ($Group.Ambiguous) { $amb = 'The module part of the forwarder text holds a dot, and where the loader splits such a text is not documented; the part before the last dot was taken. ' }

    $fix = "Ship $stem with the application, or rebuild $($f.Name) so its forwarders name a module that exists, or link the functions directly. Keep the directory of the application writable for administrators only."
    if ($v.Class -eq 'system32-name') { $fix = "Remove write access for standard users from $dir, or have the forwarder name the Windows module by a path in System32." }
    elseif ($v.Class -eq 'absolute') { $fix = "Have the forwarder name a module in a directory only administrators can write, and remove write access for standard users from $($Decision.File) and its directory." }

    New-TcpkFinding -Module 'static' -RuleId 'dllsearch.forwarder-phantom' -Severity $Decision.Severity -Confidence 'Inferred' `
        -Title $title -File $f.FullName -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-426') `
        -Description ($lead + $what + $dirTxt + $consTxt + $unv + $amb + 'Resolver: ' + $v.ReasonText + '. ' + (Get-TcpkForwarderLeadNote -Context $pc)) `
        -Fix $fix `
        -AttributionBasis 'established-code' -Subject "$($f.FullName)|$($Group.Key)" -Dimension 'dll-forwarder-resolution' `
        -ObsValue "$($v.Verdict)" -Basis 'Inferred'
}
