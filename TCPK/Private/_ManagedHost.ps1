#requires -Version 5.1
# Which .NET programs of the target load a managed assembly. The search for a P/Invoke module depends
# on that program and not on the assembly alone:
#   - the OS part of the search starts in the directory of the process image, which is the directory of
#     dotnet.exe when an application is started as 'dotnet app.dll'
#   - the process decides the bitness, so which system directory and KnownDLL list apply
#   - the account behind the process decides whether a planted file crosses a boundary
# The import tables do not tell: a managed assembly is loaded by name from the references in its
# metadata. So the references are followed from the entry assembly of every program.
#
# LINK. How sure it is that a program loads an assembly:
#   references   the references reach the file from the entry assembly
#   same-folder  no references reach it (a plug-in loaded by path, a reference that was not read). The
#                programs in its folder, else those of the nearest folder above, are taken. A lead.
# A file that neither way ties to a program has no host, and nothing is said about its process.

$script:TcpkManagedMaxReads = 3000     # assemblies whose references are read, per run
$script:TcpkManagedMaxHosts = 8        # programs judged per assembly, after equal ones are merged

# One program. Kind 'exe': Image is a program of the target, so the loader index knows who runs it.
# Kind 'dotnet': Image is the dotnet.exe that a service or task command starts, '' when it is not known,
# and Loader comes from that command.
#   Dir      directory of the process image, the application directory of the OS search. '' not known
#   Base     directory of the entry assembly
#   Carried  file names inside the bundle of a single-file program
function New-TcpkManagedHost {
    param(
        [ValidateSet('exe', 'dotnet')][string]$Kind = 'exe', [AllowEmptyString()][string]$Image = '', [AllowEmptyString()][string]$Entry = '',
        [AllowEmptyString()][string]$Runtime = '', [AllowEmptyString()][string]$Bitness = '', [AllowEmptyString()][string]$Tfm = '',
        [AllowNull()]$Bundle = $null, [AllowNull()]$Loader = $null, [AllowEmptyString()][string]$Doubt = ''
    )
    $dir = ''
    if ($Image) { $dir = Get-TcpkManagedDir $Image }
    $base = $dir
    if ($Entry) { $base = Get-TcpkManagedDir $Entry }
    $carried = $null
    if ($Bundle) {
        $carried = New-TcpkDllNameSet
        foreach ($e in @($Bundle.Entries)) { if ($e) { [void]$carried.Add((Get-TcpkWinPathLeaf "$($e.Rel)".Replace('/', '\'))) } }
    }
    [pscustomobject]@{
        Kind = $Kind; Image = $Image; Dir = $dir; Entry = $Entry; Base = $base; Runtime = $Runtime; Bitness = $Bitness; Tfm = $Tfm
        Bundle = $Bundle; Carried = $carried; Loader = $Loader; Doubt = $Doubt; Link = ''
    }
}

# Parent directory. A command names dotnet.exe with '\', also where this runs on another system.
function Get-TcpkManagedDir {
    param([AllowEmptyString()][string]$Path)
    if ($Path.Contains('\')) { return "$(Get-TcpkWinPathDir $Path)" }
    return "$(Get-TcpkDllParentDir -Path $Path)"
}

# The simple names an assembly references, read once per run. $null: not read, named in the run.
function Get-TcpkManagedReferences {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Path)
    $k = ConvertTo-TcpkLoaderKey $Path
    if ($Map.References.ContainsKey($k)) { return $Map.References[$k] }
    $names = $null
    $mod = $null
    try {
        $mod = [Mono.Cecil.ModuleDefinition]::ReadModule($Path)
        $names = [string[]]@($mod.AssemblyReferences | ForEach-Object { "$($_.Name)" } | Where-Object { $_ } | Select-Object -Unique)
    } catch {
        Add-TcpkDotnetSkip -Run $Map.Run -Text "the references of $Path were not read ($($_.Exception.Message))"
    } finally { if ($mod) { $mod.Dispose() } }
    $Map.References[$k] = $names
    return $names
}

# The file names in one directory of the search. A directory that is a link to a share is not opened.
function Get-TcpkManagedNames {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Dir)
    $k = ConvertTo-TcpkLoaderKey $Dir
    if (-not $Map.Names.ContainsKey($k)) {
        $far = $null
        if (Get-TcpkServiceDllLinkTarget -Path $Dir) { $far = Get-TcpkServiceDllRemoteLink -Path $Dir }
        if ($far) {
            Add-TcpkDotnetSkip -Run $Map.Run -Text "$Dir leads to a share ($($far.Path)), which is not opened"
            $Map.Names[$k] = New-TcpkDllNameSet
        } else { $Map.Names[$k] = Get-TcpkDllDirNameSet -Dir $Dir }
    }
    return ,$Map.Names[$k]
}

# Every file of the target that the references reach from -Entry, as loader keys, the entry included.
# .NET Framework probes <dir>\<name>.dll and <dir>\<name>\<name>.dll in the application directory and
# in the privatePath directories below it; .NET takes the assemblies beside the application. A file of
# the .NET platform is reached and its own references are not followed.
function Get-TcpkManagedClosure {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Entry, [AllowEmptyCollection()][string[]]$Dirs = @(), [switch]$NameFolders)
    $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $q = New-Object System.Collections.Queue
    [void]$keys.Add((ConvertTo-TcpkLoaderKey $Entry))
    $q.Enqueue($Entry)
    # The programs of one folder share most of their assemblies, so where the references of a file lead is
    # looked up once per list of directories and not once per program.
    $set = "$([bool]$NameFolders)|$($Dirs -join '|')"
    if (-not $Map.Edges.ContainsKey($set)) { $Map.Edges[$set] = @{} }
    $edges = $Map.Edges[$set]
    while ($q.Count -gt 0) {
        $from = $q.Dequeue()
        if ((-not $edges.ContainsKey($from) -and $Map.References.Count -ge $script:TcpkManagedMaxReads) -or (Test-TcpkCheckBudgetExpired)) {
            Add-TcpkDotnetSkip -Run $Map.Run -Text "the references below $Entry were not followed to the end (limit of files or time reached)"
            break
        }
        if (-not $edges.ContainsKey($from)) { $edges[$from] = @(Find-TcpkManagedReferenceFiles -Map $Map -Path $from -Dirs $Dirs -NameFolders:$NameFolders) }
        foreach ($e in $edges[$from]) { if ($keys.Add($e.Key) -and $e.Follow) { $q.Enqueue($e.Path) } }
    }
    return ,$keys
}

# The files of the target that the references of one assembly lead to: @{ Path; Key; Follow }.
function Find-TcpkManagedReferenceFiles {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Path, [AllowEmptyCollection()][string[]]$Dirs = @(), [switch]$NameFolders)
    foreach ($name in @(Get-TcpkManagedReferences -Map $Map -Path $Path)) {
        if (-not $name -or $name.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) { continue }
        $file = ''
        foreach ($ext in '.dll', '.exe') {
            foreach ($dir in $Dirs) {
                $in = @($dir)
                if ($NameFolders) { $in += [System.IO.Path]::Combine($dir, $name) }
                foreach ($i in $in) { if ((Get-TcpkManagedNames -Map $Map -Dir $i).Contains("$name$ext")) { $file = [System.IO.Path]::Combine($i, "$name$ext"); break } }
                if ($file) { break }
            }
            if ($file) { break }
        }
        if (-not $file) { continue }
        $platform = $false
        foreach ($x in $script:TcpkPlatformPrefixes) { if ("$name.".StartsWith($x, [System.StringComparison]::OrdinalIgnoreCase)) { $platform = $true; break } }
        [pscustomobject]@{ Path = $file; Key = (ConvertTo-TcpkLoaderKey $file); Follow = (-not $platform) }
    }
}

# The programs of the target and what each of them loads. -Path is what the check was given: a
# directory, or one file, of which only the file itself is looked at and not its neighbours.
# Returns @{ Root; OnWindows; Run (what could not be read is in Run.Skipped); Hosts; ByAssembly =
# loader key -> hosts; Exes; Whole (-Path is a directory); References, Names, Edges, Picks, Called and
# Copies, which hold what was read once }.
function New-TcpkManagedHostMap {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Root, [bool]$OnWindows)
    $run = New-TcpkDotnetRun -Root $Root
    $map = [pscustomobject]@{
        Root = $Root; OnWindows = $OnWindows; Run = $run; Hosts = (New-Object 'System.Collections.Generic.List[object]'); ByAssembly = @{}
        Exes = @(); Whole = [System.IO.Directory]::Exists($Path); References = @{}; Names = @{}; Edges = @{}; Picks = @{}; Called = @{}; Copies = $null
    }
    if (-not (Initialize-TcpkCecil)) {
        Add-TcpkDotnetSkip -Run $run -Text 'Mono.Cecil is not available, so no .NET assembly was read'
        return $map
    }
    try {
        if ([System.IO.Directory]::Exists($Path)) { $null = Initialize-TcpkDotnetRun -Run $run -OnWindows $OnWindows }
        else {
            $none = { ,(New-Object 'System.Collections.Generic.List[string]') }
            $run.Files = [pscustomobject]@{ Configs = (& $none); DevConfigs = (& $none); Deps = (& $none); Exes = (& $none); Scripts = (& $none) }
            if ($Path.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
                $run.Files.Exes.Add($Path)
                $null = Get-TcpkDotnetRunImage -Run $run -Path $Path
            }
        }
    } catch { Add-TcpkDotnetSkip -Run $run -Text "the programs of the target were not listed ($($_.Exception.Message))" }
    if ($run.Files) { $map.Exes = @($run.Files.Exes) }

    foreach ($img in @($run.Images.Values | Where-Object { $_ } | Sort-Object Path)) { Add-TcpkManagedProgram -Map $map -Image $img }
    $started = @{}
    foreach ($c in @($run.Commands)) {
        $app = Get-TcpkDotnetCommandApp -Run $run -Command $c
        if (-not $app -or $app.AppHost -or $app.Runtime -ne 'core') { continue }
        $started["$($app.Path)"] = $true
        $image = ''
        if ((Get-TcpkWinPathLeaf $c.Image) -ieq 'dotnet.exe' -and (Get-TcpkPathLocality -Path $c.Image).Class -eq 'local' -and -not (Get-TcpkServiceDllRemoteLink -Path $c.Image)) { $image = "$($c.Image)" }
        Add-TcpkManagedApp -Map $map -App $app -Image $image -Loader (New-TcpkDotnetLoader -Run $run -Contexts @($c.Contexts))
    }
    # An application without a program of its own that no service or task starts.
    if ($run.Files) {
        foreach ($cfg in @($run.Files.Configs)) {
            $base = $cfg.Substring(0, $cfg.Length - '.runtimeconfig.json'.Length)
            if ($started.ContainsKey("$base.dll") -or -not [System.IO.File]::Exists("$base.dll") -or [System.IO.File]::Exists("$base.exe")) { continue }
            $app = [pscustomobject]@{ Path = "$base.dll"; Config = $cfg; Bundle = $null; Bitness = ''; Doubt = '' }
            Add-TcpkManagedApp -Map $map -App $app -Image '' -Loader (New-TcpkDotnetLoader -Run $run -Contexts @())
        }
    }
    return $map
}

# A program of the target (Get-TcpkDotnetImage).
function Add-TcpkManagedProgram {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Image)
    $entry = ''
    $dirs = @()
    if ($Image.Runtime -eq 'framework') {
        $entry = $Image.Path
        $home1 = Get-TcpkManagedDir $entry
        $dirs = @($home1)
        $cfg = "$($Image.Path).config"
        if ([System.IO.File]::Exists($cfg)) {
            $x = Get-TcpkNetFxConfig -Path $cfg
            if (-not $x.Ok) { Add-TcpkDotnetSkip -Run $Map.Run -Text "$cfg was not read ($($x.Error))" }
            foreach ($e in @($x.PrivatePath)) {
                if ($e.IndexOfAny($script:TcpkNoPathChars) -ge 0 -or (Test-TcpkPrivatePathOutside $e)) { continue }
                $d = [System.IO.Path]::Combine($home1, $e.Replace('/', '\').Replace('\', [string][System.IO.Path]::DirectorySeparatorChar))
                $far = Get-TcpkServiceDllRemoteLink -Path $d
                if ($far) { Add-TcpkDotnetSkip -Run $Map.Run -Text "$d leads to a share ($($far.Path)), which is not opened" } else { $dirs += $d }
            }
        }
    } elseif (-not $Image.Bundle) {
        $entry = $Image.Path.Substring(0, $Image.Path.Length - 4) + '.dll'
        $dirs = @(Get-TcpkManagedDir $entry)
    }
    $tfm = ''
    if ($Image.Runtime -eq 'core') { $c = Get-TcpkDotnetAppConfig -Run $Map.Run -App $Image; if ($c) { $tfm = "$($c.Tfm)" } }
    $h = New-TcpkManagedHost -Image $Image.Path -Entry $entry -Runtime $Image.Runtime -Bitness $Image.Bitness -Tfm $tfm -Bundle $Image.Bundle
    Add-TcpkManagedHost -Map $Map -ManagedHost $h -Dirs $dirs
}

# An application that dotnet.exe runs.
function Add-TcpkManagedApp {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$App, [AllowEmptyString()][string]$Image, [AllowNull()]$Loader)
    $tfm = ''
    $c = Get-TcpkDotnetAppConfig -Run $Map.Run -App $App
    if ($c) { $tfm = "$($c.Tfm)" }
    $h = New-TcpkManagedHost -Kind 'dotnet' -Image $Image -Entry $App.Path -Runtime 'core' -Bitness "$($App.Bitness)" -Tfm $tfm -Loader $Loader -Doubt "$($App.Doubt)"
    Add-TcpkManagedHost -Map $Map -ManagedHost $h -Dirs @($h.Base)
}

function Add-TcpkManagedHost {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$ManagedHost, [AllowEmptyCollection()][string[]]$Dirs = @())
    $Map.Hosts.Add($ManagedHost)
    if (-not $ManagedHost.Entry) { return }
    $keys = Get-TcpkManagedClosure -Map $Map -Entry $ManagedHost.Entry -Dirs $Dirs -NameFolders:($ManagedHost.Runtime -eq 'framework')
    foreach ($k in $keys) {
        if (-not $Map.ByAssembly.ContainsKey($k)) { $Map.ByAssembly[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $Map.ByAssembly[$k].Add($ManagedHost)
    }
}

# Who runs a program. Asked once, and on Windows only: the lists of services and tasks of another
# machine say nothing about this copy.
function Get-TcpkManagedHostLoader {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$ManagedHost)
    if ($null -eq $ManagedHost.Loader -and $Map.OnWindows -and $ManagedHost.Image) {
        $ManagedHost.Loader = Get-TcpkImporterLoaderContext -ImporterPath $ManagedHost.Image -Root $Map.Root -IncludeUnverified
    }
    return $ManagedHost.Loader
}

# Programs that differ in nothing that decides the search stand for one another: the one with the
# strongest account is kept. Returns copies with Link set.
function Select-TcpkManagedHosts {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Hosts, [Parameter(Mandatory)][string]$Link, [string]$For = '')
    $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
    $best = [ordered]@{}
    foreach ($h in $Hosts) {
        $l = Get-TcpkManagedHostLoader -Map $Map -ManagedHost $h
        $n = 0
        if ($l) { $n = [int]$rank["$($l.Class)"] }
        $k = "$($h.Kind)|$(ConvertTo-TcpkLoaderKey $h.Dir)|$($h.Bitness)|$($h.Runtime)|$($h.Tfm)"
        if (-not $best.Contains($k) -or $n -gt $best[$k].Rank) { $best[$k] = [pscustomobject]@{ Rank = $n; Item = $h } }
    }
    $all = @($best.Values | Sort-Object { $_.Rank } -Descending)
    if ($all.Count -gt $script:TcpkManagedMaxHosts) {
        Add-TcpkDotnetSkip -Run $Map.Run -Text "$For is loaded by $($all.Count) different programs, of which $($script:TcpkManagedMaxHosts) were judged"
        $all = @($all | Select-Object -First $script:TcpkManagedMaxHosts)
    }
    foreach ($x in $all) {
        $c = $x.Item.PSObject.Copy()
        $c.Link = $Link
        $c
    }
}

# The programs that load one assembly, as records with Link set. Empty: none is known.
function Get-TcpkManagedHosts {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$AssemblyPath)
    $k = ConvertTo-TcpkLoaderKey $AssemblyPath
    if ($Map.ByAssembly.ContainsKey($k)) {
        if (-not $Map.Picks.ContainsKey($k)) { $Map.Picks[$k] = @(Select-TcpkManagedHosts -Map $Map -Hosts $Map.ByAssembly[$k].ToArray() -Link 'references' -For $AssemblyPath) }
        return $Map.Picks[$k]
    }
    $dir = Get-TcpkManagedDir $AssemblyPath
    $dk = "folder|$(ConvertTo-TcpkLoaderKey $dir)"
    if (-not $Map.Picks.ContainsKey($dk)) {
        $near = @(Get-TcpkManagedNearHosts -Map $Map -Dir $dir)
        $Map.Picks[$dk] = @(Select-TcpkManagedHosts -Map $Map -Hosts $near -Link 'same-folder' -For "a file in $dir")
    }
    return $Map.Picks[$dk]
}

# The .NET programs of the nearest folder from -Dir up to the root. Without any in the target, the
# native programs, which can start the runtime themselves.
function Get-TcpkManagedNearHosts {
    param([Parameter(Mandatory)]$Map, [AllowEmptyString()][string]$Dir)
    $top = ConvertTo-TcpkLoaderKey $Map.Root
    $up = New-Object 'System.Collections.Generic.List[string]'
    for ($d = $Dir; $d; $d = Get-TcpkManagedDir $d) {
        $k = ConvertTo-TcpkLoaderKey $d
        if ($k -ne $top -and -not $k.StartsWith("$($top.TrimEnd('\'))\", [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $up.Add($k)
        if ($k -eq $top) { break }
    }
    foreach ($k in $up) {
        $hit = @($Map.Hosts | Where-Object { (ConvertTo-TcpkLoaderKey $_.Base) -eq $k })
        if ($hit.Count) { return $hit }
    }
    foreach ($k in $up) {
        $hit = @($Map.Exes | Where-Object { (ConvertTo-TcpkLoaderKey (Get-TcpkManagedDir $_)) -eq $k } | Select-Object -First 50 | ForEach-Object {
            $h = Read-TcpkClrHeader -Path $_
            if ($h.Ok) {
                $bits = '64'
                if (-not $h.Plus) { $bits = '32' }
                New-TcpkManagedHost -Image $_ -Bitness $bits
            }
        })
        if ($hit.Count) { return $hit }
    }
}

# An assembly that was unpacked from a single-file program is judged as the program sees it: for the
# runtime its directory is that of the program. Expand-TcpkSingleFileForScan writes the files of
# <name>.exe to <CarveRoot>\<name>\.
# Returns @{ As (the path the assembly has for the runtime); Hosts; Skip (why nothing can be said) }.
function Get-TcpkCarvedUnit {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$CarveRoot)
    $res = [pscustomobject]@{ As = ''; Hosts = @(); Skip = '' }
    $rel = $File.Substring([Math]::Min($File.Length, $CarveRoot.TrimEnd('\', '/').Length)).TrimStart('\', '/')
    $name = $rel.Split([char[]]'\/')[0]
    $from = @($Map.Hosts | Where-Object { $_.Bundle -and [System.IO.Path]::GetFileNameWithoutExtension((Get-TcpkWinPathLeaf $_.Image)) -ieq $name })
    if ($from.Count -ne 1) {
        $res.Skip = "the files unpacked to $name belong to $($from.Count) single-file programs of that name"
        return $res
    }
    $k = "carve|$name"
    if (-not $Map.Picks.ContainsKey($k)) {
        $folder = [System.IO.Path]::Combine($CarveRoot, $name)
        $Map.Picks[$k] = Get-TcpkManagedClosure -Map $Map -Entry ([System.IO.Path]::Combine($folder, "$name.dll")) -Dirs @($folder)
        $null = Get-TcpkManagedHostLoader -Map $Map -ManagedHost $from[0]
    }
    $h = $from[0].PSObject.Copy()
    $h.Link = 'same-folder'
    if ($Map.Picks[$k].Contains((ConvertTo-TcpkLoaderKey $File))) { $h.Link = 'references' }
    $res.As = [System.IO.Path]::Combine($h.Dir, [System.IO.Path]::GetFileName($File))
    $res.Hosts = @($h)
    return $res
}

# The host map for a check: of -Path itself, or of the directory the files in -Path were unpacked from.
function New-TcpkManagedTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyString()][string]$BundleSource = '')
    $from = $Path
    if ($BundleSource) { $from = $BundleSource }
    $item = Get-Item -LiteralPath $from -Force
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    $map = New-TcpkManagedHostMap -Path $item.FullName -Root $root -OnWindows ([bool](Test-TcpkDllResolveOnWindows))
    $carve = ''
    if ($BundleSource) { $carve = (Get-Item -LiteralPath $Path -Force).FullName }
    $map | Add-Member -NotePropertyName CarveRoot -NotePropertyValue $carve
    return $map
}

# One assembly with the programs that load it.
# Returns @{ As; Hosts; Judge = @({ Item = host or $null }); AppDir; Bitness }, or $null when an unpacked
# file belongs to no program that is known (named in the run).
#   Judge    the hosts, or one entry with $null when none is known, so the search is judged once
#   Bitness  that of the first host, else the one the assembly asks for
function Get-TcpkManagedUnit {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$File)
    $as = $File
    if ($Map.CarveRoot) {
        $c = Get-TcpkCarvedUnit -Map $Map -File $File -CarveRoot $Map.CarveRoot
        if ($c.Skip) { Add-TcpkDotnetSkip -Run $Map.Run -Text $c.Skip; return $null }
        $as = $c.As
        $hosts = @($c.Hosts)
    } else { $hosts = @(Get-TcpkManagedHosts -Map $Map -AssemblyPath $File) }
    $bits = ''
    $app = ''
    if ($hosts.Count) { $bits = "$($hosts[0].Bitness)"; $app = "$($hosts[0].Dir)" }
    if (-not $bits) { $bits = Get-TcpkAssemblyBitness -Header (Read-TcpkClrHeader -Path $File) }
    $judge = @([pscustomobject]@{ Item = $null })
    if ($hosts.Count) { $judge = @($hosts | ForEach-Object { [pscustomobject]@{ Item = $_ } }) }
    [pscustomobject]@{ As = $as; Hosts = $hosts; Judge = $judge; AppDir = $app; Bitness = $bits }
}
