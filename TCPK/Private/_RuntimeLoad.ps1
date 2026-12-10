#requires -Version 5.1
# Judges the LoadLibrary calls _NativeLoadSites.ps1 reads out of native code, for
# Test-TcpkNativeLoadLibrary. Permissions, loaders and the search order come from the shared helpers:
# Resolve-TcpkDllPlantability, Get-TcpkDllPlantContext and Get-TcpkStartedFileFacts.
#
# LOADER FACTS (documented, unpackaged program). LoadLibrary with a bare name looks in the list of loaded
# modules, the KnownDLLs, the directory of the program, the system directories, the current directory and
# PATH. The directory of the DLL that makes the call is not among them. SetDefaultDllDirectories takes
# the current directory and PATH out for every later call, and with LOAD_LIBRARY_SEARCH_SYSTEM32 as its
# argument the directory of the program as well. A full path is looked for only there.

# Resolve-TcpkDllPlantability for a name a module passes to LoadLibrary.
# The search starts in the directory of the program, whatever module makes the call, and the side-by-side
# manifest that counts is the program's. The resolver counts a file beside the importer as found, so it
# is not asked for the module but for a place in the directory of the program:
#   the exe beside the module that loads it
#   the Windows process of a hosted DLL (svchost.exe): the folder of the DLL has no part in its search
#   no program known: the scan root stands in for its directory, as in the import checks. With an exe
#   beside the module that one may be the program, so the folder of the module counts as well
# 'delay' is the resolver's word for a LoadLibrary by name: the DependentLoadFlags of the image do not
# apply.
function Resolve-TcpkRuntimeLoad {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$ImporterPath, $Info = $null, [Parameter(Mandatory)][string]$Root)
    $own = Get-TcpkDllParentDir -Path $ImporterPath
    $dir = "$((Get-TcpkImporterAppDirInfo -ImporterPath $ImporterPath -Root $Root).Dir)"
    $for = $ImporterPath
    $images = @((Get-TcpkImporterProcessImages -ImporterPath $ImporterPath -Root $Root).Paths | Where-Object { $_ })
    if ($images.Count) {
        $ok = ConvertTo-TcpkLoaderKey $own
        $beside = @($images | Where-Object { (ConvertTo-TcpkLoaderKey (Get-TcpkDllParentDir -Path $_)) -eq $ok })
        if ($beside.Count) { $for = $beside[0] } else { $for = $images[0] }
        $dir = ''
    } elseif ($dir -and -not @((Get-TcpkDllDirNameSet -Dir $own) | Where-Object { $_.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase) }).Count) {
        $for = [System.IO.Path]::Combine($dir, [System.IO.Path]::GetFileName($ImporterPath))
    }
    return (Resolve-TcpkDllPlantability -Name $Name -LoadKind 'delay' -ImporterPath $for -ImporterInfo $Info -AppDir $dir)
}

# Adds a module to the list kept under a name.
function Add-TcpkRuntimeLoadName {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Name, [string]$Module)
    if (-not $Map.Contains($Name)) { $Map[$Name] = New-Object 'System.Collections.Generic.List[string]' }
    if (-not $Map[$Name].Contains($Module)) { $Map[$Name].Add($Module) }
}

# The stems an image gets without the call: its own name, what stands in its import tables, and the DLLs
# that are in every process before code of the program runs.
function Get-TcpkRuntimeLoadOwnNames {
    param([Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$FileName)
    $set = New-TcpkDllNameSet
    foreach ($n in $FileName, 'ntdll.dll', 'kernel32.dll', 'kernelbase.dll') { [void]$set.Add($n) }
    foreach ($n in @(@($Info.Imports) + @($Info.DelayImports))) { if ("$n") { [void]$set.Add((ConvertTo-TcpkDllStem -Name "$n")) } }
    return ,$set
}

# The places in which a standard user can supply a file the calls of one image load.
#   -File, -Scan    the image and its Get-TcpkNativeLoadSites record
#   -Shipped        names of all images of the target
#   -DefaultDirsIn  module that names SetDefaultDllDirectories for this process, '' for none: the current
#                   directory and PATH are then not taken as searched
#   -Loose          receives missing names nobody was found to be able to supply: name -> modules
#   -Open           receives what was not read, one line each
# Writes { Place; Kind; Names; System; Calls; Verdict; Context; Facts }.
#   Kind  dir   Place is the directory the name is searched for in first
#         path  a machine PATH directory; Place is 'PATH'
#         file  Place is the file the code names by path
function Get-TcpkRuntimeLoadPlaces {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$File, [Parameter(Mandatory)]$Scan, [Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Shipped, [AllowEmptyString()][string]$DefaultDirsIn = '',
        [Parameter(Mandatory)]$Loose, [Parameter(Mandatory)][AllowEmptyCollection()]$Open
    )
    $path = $File.FullName
    $own = Get-TcpkRuntimeLoadOwnNames -Info $Info -FileName $File.Name
    $bits = '64'
    if (-not $Info.IsPE32Plus) { $bits = '32' }
    $app = Get-TcpkImporterAppDirInfo -ImporterPath $path -Root $Root
    $bar = Get-TcpkDllDirBar -Dir $Root
    $places = [ordered]@{}
    $skip = { param($Line) if (-not $Open.Contains($Line)) { $Open.Add($Line) } }
    $keep = {
        param($Place, $Kind, $Call, $Verdict, $Context, $Facts)
        $k = "$Kind|$Place".ToLowerInvariant()
        if ($Context.Blocked) { $k = "$k|blocked" }
        if (-not $places.Contains($k)) {
            $places[$k] = [pscustomobject]@{
                Place = $Place; Kind = $Kind; Names = (New-Object 'System.Collections.Generic.List[string]'); System = (New-Object 'System.Collections.Generic.List[string]')
                Calls = (New-Object 'System.Collections.Generic.List[object]'); Verdict = $Verdict; Context = $Context; Facts = $Facts
            }
        }
        $h = $places[$k]
        $h.Calls.Add($Call)
        $name = "$($Verdict.Stem)"
        $list = $h.Names
        if ("$($Verdict.Class)" -eq 'system32-name') { $list = $h.System }
        if (-not $list.Contains($name)) { $list.Add($name) }
        # All names of one place share its permissions and its loaders. The strongest result speaks.
        if (($Context.Boundary -and -not $h.Context.Boundary) -or
            ($Context.Boundary -eq $h.Context.Boundary -and (Get-TcpkSeverityRank $Context.Severity) -gt (Get-TcpkSeverityRank $h.Context.Severity))) {
            $h.Context = $Context; $h.Verdict = $Verdict
        }
    }

    foreach ($c in @($Scan.Calls)) {
        if (@('no-code', 'signed-only') -contains $c.Reach -or $c.Kind -eq 'not-a-name') { continue }
        $leaf = ConvertTo-TcpkDllStem -Name $c.Name
        if (-not $leaf) { continue }
        if ($c.Kind -eq 'network') { & $skip "$($c.Name), which $($File.Name) loads: on a share, not opened"; continue }
        if ($c.Kind -eq 'other') {
            if (-not $Shipped.Contains($leaf)) { Add-TcpkRuntimeLoadName -Map $Loose -Name "$($c.Name)(current directory or drive)" -Module $File.Name }
            continue
        }
        if ($c.Kind -eq 'absolute' -or $c.Kind -eq 'relative') {
            if (-not (Test-TcpkDllResolveOnWindows)) {
                if (-not $Shipped.Contains($leaf)) { Add-TcpkRuntimeLoadName -Map $Loose -Name $c.Name -Module $File.Name }
                continue
            }
            if ($bar) { & $skip "$($c.Name), which $($File.Name) loads: the scanned files are not the installation ($bar)"; continue }
            $full = $c.Name
            if ($c.Kind -eq 'relative') {
                # Flags that leave out the directory of the program leave out the folders below it.
                if ($c.Reach -eq 'closed') { continue }
                if (-not $app.Known) {
                    if (-not $Shipped.Contains($leaf)) { Add-TcpkRuntimeLoadName -Map $Loose -Name "$($c.Name)(program not known)" -Module $File.Name }
                    continue
                }
                $full = [System.IO.Path]::Combine($app.Dir, $c.Name)
            }
            if (-not [System.IO.Path]::HasExtension($full) -and -not $full.EndsWith('.')) { $full = "$full.dll" }
            $n = $Open.Count
            $facts = Get-TcpkStartedFileFacts -Path $full -What "$($File.Name) loads $full" -Open $Open
            if (-not $facts) {
                # A new line in -Open: the path was not looked at, and is not touched here either.
                if ($Open.Count -eq $n -and $c.Kind -eq 'relative' -and -not $Shipped.Contains($leaf) -and -not (Test-TcpkLoadPointFile $full)) { Add-TcpkRuntimeLoadName -Map $Loose -Name $c.Name -Module $File.Name }
                continue
            }
            # A file the target ships and a user can replace is the question of the permission checks.
            if ($c.Kind -eq 'relative' -and $facts.State -ne 'missing') { continue }
            if ($c.Reach -eq 'unknown') { & $skip "$full, which $($File.Name) loads and a standard user can supply: the flags of the call were not read, it may map the file as data"; continue }
            $v = Resolve-TcpkDllPlantability -Name $full -LoadKind 'delay' -ImporterPath $path -ImporterInfo $Info
            # A full path is not searched for, so SetDefaultDllDirectories, which is asked about for a delay
            # load, takes nothing away.
            if ($c.Kind -eq 'absolute') { $v.LoadKind = 'path' }
            $v.Writable = [pscustomobject]@{ Writable = $true; By = $facts.Who; Evaluated = $true; Why = '' }
            $v.LoadDir = $facts.Dir
            $swap = ''
            if ($facts.State -eq 'replaceable') { $swap = $full }
            $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $path -Root $Root -ReplaceFile $swap
            & $keep $full 'file' $c $v $pc $facts
            continue
        }

        if ($c.Reach -eq 'closed' -or $own.Contains($leaf)) { continue }
        $v = Resolve-TcpkRuntimeLoad -Name $c.Name -ImporterPath $path -Info $Info -Root $Root
        if (@('phantom-lead', 'app-dir-lead') -notcontains $v.Verdict -or $v.Class -eq 'bundled-beside') { continue }
        $missing = ($v.Class -eq 'phantom')
        $ships = $Shipped.Contains($leaf)
        if ($c.Reach -eq 'unknown') {
            if ($missing -and -not $ships) {
                if ((Get-TcpkPathFirstHolder -Stem $leaf -Bitness $bits) -lt 0) { Add-TcpkRuntimeLoadName -Map $Loose -Name "$leaf(flags not read)" -Module $File.Name }
            } elseif ($v.Writable -and $v.Writable.Writable) {
                & $skip "$leaf, which $($File.Name) loads and a standard user can supply in $($v.LoadDir): the flags of the call were not read, it may keep to System32"
            }
            continue
        }
        # The PATH step counts for a plain phantom only. Here it does not when the flags or
        # SetDefaultDllDirectories leave it out, or when the file ships in another folder of the target:
        # the program then has a way to find it that comes first. A package has no such step.
        if ($missing -and -not $v.Package -and ($c.Reach -eq 'app-dir' -or $DefaultDirsIn -or $ships)) { $v.Class = 'phantom-app-dir' }
        $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $path -Root $Root
        # As for an import of the function: with an argument that was not read, the directory of the
        # program may be out of the search.
        if ($DefaultDirsIn -and $pc.Boundary) {
            $pc.Boundary = $false
            $pc.PlantDir = ''
            $pc.Evidence = @($pc.Evidence | Where-Object { $_ -ne 'boundary=true' -and -not $_.StartsWith('plant-dir=') })
            $pc.Note = $pc.Note.Replace((Format-TcpkLoaderText -Loader $pc.Loader), (Format-TcpkLoaderText -Loader $pc.Loader -Lead))
        }
        if (-not $pc.Evaluated -and (Test-TcpkDllResolveOnWindows)) {
            $why = 'permissions not readable'
            if ($v.Writable -and $v.Writable.Why) { $why = "$($v.Writable.Why)" }
            & $skip "permissions of $($v.LoadDir) ($why)"
        }
        $hit = ''
        if (-not $pc.Suppress) {
            if (($pc.Writable -or $pc.NamedUser) -and -not $pc.HostedDir) { $hit = 'dir' }
            # The stronger account decides when both places are open.
            if (@($pc.PathPlant).Count -and (($pc.Boundary -and -not $pc.PlantDir) -or (-not $hit -and $pc.Severity -eq 'HIGH'))) { $hit = 'path' }
        }
        if ($hit -eq 'dir') { & $keep "$($v.LoadDir)" 'dir' $c $v $pc $null; continue }
        if ($hit -eq 'path') { & $keep 'PATH' 'path' $c $v $pc $null; continue }
        # In a package the search ends in its own folders.
        if ($v.Package) { continue }
        if ($missing -and -not $ships -and (Get-TcpkPathFirstHolder -Stem $leaf -Bitness $bits) -lt 0) { Add-TcpkRuntimeLoadName -Map $Loose -Name $leaf -Module $File.Name }
    }
    # A name the image-load policy of the process refuses is LOW, and says nothing new beside one that loads.
    foreach ($k in @($places.Keys)) {
        if ($k.EndsWith('|blocked') -and $places.Contains($k.Substring(0, $k.Length - 8))) { continue }
        $places[$k]
    }
}

# DLL names in the data of an image that no call was found for. Only names that are missing everywhere:
# not shipped in the target, not a name Windows has, not on the machine PATH. -Named: name -> modules.
function Add-TcpkNamedOnlyDlls {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$File, [Parameter(Mandatory)]$Scan, [Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Shipped, [Parameter(Mandatory)]$Named)
    $own = Get-TcpkRuntimeLoadOwnNames -Info $Info -FileName $File.Name
    foreach ($c in @($Scan.Calls)) { $s = ConvertTo-TcpkDllStem -Name $c.Name; if ($s) { [void]$own.Add($s) } }
    $bits = '64'
    if (-not $Info.IsPE32Plus) { $bits = '32' }
    foreach ($n in @($Scan.Names)) {
        $stem = ConvertTo-TcpkDllStem -Name $n
        if (-not $stem -or $own.Contains($stem) -or $Shipped.Contains($stem) -or (Test-TcpkIsApiSetName -Name $stem)) { continue }
        # $null: there was no System32 to look in (not Windows), so missing cannot be said.
        if ((Test-TcpkDllInSystemDirs -Stem $stem -Bitness $bits) -ne $false) { continue }
        if ((Get-TcpkPathFirstHolder -Stem $stem -Bitness $bits) -ge 0) { continue }
        $v = Resolve-TcpkRuntimeLoad -Name $stem -ImporterPath $File.FullName -Info $Info -Root $Root
        if ($v.Verdict -ne 'phantom-lead') { continue }
        Add-TcpkRuntimeLoadName -Map $Named -Name $stem -Module $File.Name
    }
}

# A list for Evidence, '' for none.
function Format-TcpkRuntimeLoadList {
    param([AllowNull()][AllowEmptyCollection()][string[]]$Items, [int]$Max = 12)
    $all = @($Items | Where-Object { $_ })
    $t = @($all | Select-Object -First $Max | ForEach-Object { $_ -replace '[,;|=]', '_' }) -join ','
    if ($all.Count -gt $Max) { $t = "$t,(+$($all.Count - $Max) more)" }
    return $t
}

# name(module, module) for a name -> modules map, sorted by name.
function Format-TcpkRuntimeLoadMap {
    param([Parameter(Mandatory)]$Map, [int]$Max = 20)
    return (Format-TcpkRuntimeLoadList -Max $Max -Items @($Map.Keys | Sort-Object | ForEach-Object {
        $m = $Map[$_]
        $t = "$($m[0])"
        if ($m.Count -gt 1) { $t = "$t +$($m.Count - 1)" }
        "$_($t)"
    }))
}

# One place of one image as a finding.
function New-TcpkRuntimeLoadFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$File, [Parameter(Mandatory)]$Hit, [Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$DefaultDirsIn = '')
    $pc = $Hit.Context
    $v = $Hit.Verdict
    $all = @($Hit.Names.ToArray()) + @($Hit.System.ToArray())
    $call = $Hit.Calls[0]
    $ev = New-Object 'System.Collections.Generic.List[string]'
    if ($Hit.Names.Count -and $Hit.Kind -ne 'file') { $ev.Add("names=$(Format-TcpkRuntimeLoadList $Hit.Names.ToArray())") }
    if ($Hit.System.Count) { $ev.Add("system-names=$(Format-TcpkRuntimeLoadList $Hit.System.ToArray())") }
    $flags = ''
    if ($call.Function -like '*Ex*') { $flags = ' flags 0x{0:X}' -f $call.Flags }
    $ev.Add(('call={0} at rva 0x{1:X}{2}' -f $call.Function, $call.Rva, $flags))
    $w = $v.Writable
    switch ($Hit.Kind) {
        'file' {
            $ev.Add("target=$(ConvertTo-TcpkEvidenceText $Hit.Place)")
            foreach ($t in $Hit.Facts.Tokens) { $ev.Add($t) }
            $what = "The call gets the path $($Hit.Place). $($Hit.Facts.Text)"
            if ($Hit.Facts.Stock) { $what = "$what $($Hit.Facts.Stock)" }
            $title = "Native code loads a DLL from a path a standard user can write: $($all[0]) ($($File.Name))"
        }
        'dir' {
            $ev.Add("load-dir=$($v.LoadDir)")
            $ev.Add("load-dir writable=$("$($pc.Writable)".ToLowerInvariant())")
            if ($pc.Writable) { $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText "$($w.By)")") }
            if (-not (Get-TcpkImporterAppDirInfo -ImporterPath $File.FullName -Root $Root).Known) { $ev.Add('load-dir-basis=scan-root(no-program-known-to-load-this-image)') }
            $by = "$($w.By)"
            if (-not $pc.Writable) { $by = "the local user $($pc.NamedUser)" }
            $what = "The directory $($v.LoadDir) comes first in the search and takes new files from a standard user: $by."
            if ($Hit.System.Count) { $what = "$what It is searched before System32, so a name Windows ships is taken from there too." }
            $title = "Native code loads $($all.Count) DLL name(s) from a directory a standard user can write ($($File.Name))"
        }
        'path' {
            $ev.Add("load-dir=$($v.LoadDir)")
            $can = 'not-evaluated'
            if ($pc.Evaluated) { $can = "$($pc.Writable)".ToLowerInvariant() }
            $ev.Add("load-dir writable=$can")
            $what = 'No such file is in the directory of the program or in the system directories, so the search goes on to PATH.'
            $title = "Native code loads $($all.Count) missing DLL name(s) that a standard user can supply on PATH ($($File.Name))"
        }
    }
    foreach ($t in $pc.Evidence) { $ev.Add($t) }
    if ($DefaultDirsIn -and $call.Kind -ne 'absolute' -and -not "$($pc.Evidence)".Contains('default-dll-directories=')) { $ev.Add("default-dll-directories=named($($DefaultDirsIn -replace '[,;|=]', '_'))") }
    $ev.Add('unverified=the-call-runs')

    if ($DefaultDirsIn -and $Hit.Kind -eq 'dir' -and -not $pc.DefaultDirs) {
        $what = "$what $DefaultDirsIn names SetDefaultDllDirectories. Whether that call is made first, and whether it leaves this directory in the search, was not read, so no boundary is claimed."
    }
    $note = "$($pc.Note)"
    # Said of static imports. A full path needs no search.
    if ($Hit.Kind -eq 'file' -and $call.Kind -eq 'absolute') { $note = $note -replace '(?s) Whether .{1,200}? searches the folder of the DLL for its static imports .*?confirm it with a trace of the DLL search\.', '' }
    if ($note -match 'delay (import|load)') { $note = "A LoadLibrary call by name is searched for like a delay import, and is called one here. $note" }
    $said = "$(@($all | Select-Object -First 5) -join ', ')"
    if ($all.Count -gt 5) { $said = "$said and $($all.Count - 5) more" }
    New-TcpkFinding -Module 'static' -RuleId 'dllsearch.loadlibrary-plantable' -Severity $pc.Severity -Confidence 'Inferred' `
        -Title $title -File $File.FullName -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-426') `
        -Description ("$($File.Name) passes $said to LoadLibrary. These names stand in the code and not in the import tables. $what $note " +
            'The call was read from the code of the image. Not observed: that it runs, and what the process did to its search before (SetDllDirectory, a changed PATH, the same DLL already loaded). Confirm with a load trace.') `
        -Fix 'Load the DLL by its full path, or with LoadLibraryEx and LOAD_LIBRARY_SEARCH_SYSTEM32 when it belongs to Windows. Call SetDefaultDllDirectories at start-up, and keep the directory of the program writable for administrators only.' `
        -AttributionBasis 'established-code' -Subject "$($File.FullName)|$($Hit.Place)" -Dimension 'dll-runtime-load' -ObsValue "plantable-$($Hit.Kind)" -Basis 'Inferred'
}
