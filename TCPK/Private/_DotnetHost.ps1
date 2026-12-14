#requires -Version 5.1
# What the .NET host and runtime load before any application code runs, read from the target and
# from the services and tasks that start it. Nothing is loaded, written or started, and no finding
# is created here: _DotnetHostCheck.ps1 reports, Test-TcpkDotnetHostHijack is the check.
#
# LOADER FACTS
# Measured with a .NET 8.0.27 host on Linux (host trace and file access trace of an empty
# application). The host code is believed to be shared with Windows apart from its platform layer.
#   * runtimeconfig.json and, when it is there, runtimeconfig.dev.json are read. The probing paths
#     of the dev file come after those of the main file.
#   * An asset of deps.json is looked for in the application directory, then in the framework, then
#     in each probing path as <probe>\<library path>\<asset path>. A library without a path is
#     <Name>\<Version>. An asset found nowhere stops the application.
#   * '|arch|\|tfm|' in a probing path is replaced ('x64\net8.0'). A relative probing path starts
#     at the current directory of the process, not at the json file.
#   * DOTNET_STARTUP_HOOKS takes full paths and simple assembly names. A relative path, a name
#     ending in .dll and a missing file stop the application. So does a path with a space before
#     it. The configuration property System.StartupHookProvider.IsSupported=false switches hooks
#     off. A single-file program has its runtimeconfig.json inside, and the property counts there too.
#   * CORECLR_ENABLE_PROFILING switches the profiler on for 1, 01 and 2, not for 0 or x. Without
#     CORECLR_PROFILER nothing is loaded, nor when it is not a class ID in braces (from memory,
#     Windows takes text without braces for a ProgID). CORECLR_PROFILER_PATH_64 wins over
#     CORECLR_PROFILER_PATH.
#   * DOTNET_EnableDiagnostics=0, COMPlus_EnableDiagnostics=0 and DOTNET_EnableDiagnostics_Profiler=0
#     keep the profiler out, also when the variables above switch it on.
#   * DOTNET_ROOT_X64 wins over DOTNET_ROOT. The highest version directory below host\fxr is used.
#     A single-file program that brings its runtime (includedFrameworks in its configuration) does
#     not read the variable.
#   * DOTNET_BUNDLE_EXTRACT_BASE_DIR gives <base>\<application>\<bundle id>. A directory that is
#     already there is used, and files missing from it are written into it.
# Documented by the vendor, not measured:
#   * .NET Framework 4 and later take the profiler from COR_PROFILER_PATH, earlier versions only from
#     the COM registration. COR_ENABLE_PROFILING has to be 1 and COR_PROFILER has to be set.
#   * Without a path variable both runtimes look the class ID up in HKEY_CLASSES_ROOT, which is a
#     mix of the machine's classes and those of the account.
#   * DOTNET_EnableDiagnostics_Profiler exists from .NET 8 on. .NET 11 also reads the profiler
#     variables with the prefix DOTNET_.
#   * An apphost looks at DOTNET_ROOT_<ARCH>, then, as a 32-bit process on 64-bit Windows, at
#     DOTNET_ROOT(x86), then at DOTNET_ROOT.
# From memory, neither measured nor looked up: COR_PROFILER_PATH_32 and _64 of .NET Framework, the
# default extraction base <temp>\.net, and which temp directory the host gets for LocalSystem. A
# finding that rests on one of these is Inferred.

#   From   first major version that reads the variables
#   Doubt  why a finding from them is never Confirmed
$script:TcpkDotnetProfilerSets = @(
    @{ Runtime = 'core';      Enable = 'CORECLR_ENABLE_PROFILING'; Clsid = 'CORECLR_PROFILER'; Path = 'CORECLR_PROFILER_PATH'; Label = '.NET' }
    @{ Runtime = 'framework'; Enable = 'COR_ENABLE_PROFILING';     Clsid = 'COR_PROFILER';     Path = 'COR_PROFILER_PATH';     Label = '.NET Framework' }
    @{ Runtime = 'core';      Enable = 'DOTNET_ENABLE_PROFILING';  Clsid = 'DOTNET_PROFILER';  Path = 'DOTNET_PROFILER_PATH';  Label = '.NET 11 and later'; From = 11
        Doubt = 'how .NET 11 reads the DOTNET_ profiler variables' }
)
$script:TcpkDotnetRootVars = @('DOTNET_ROOT', 'DOTNET_ROOT_X64', 'DOTNET_ROOT_X86', 'DOTNET_ROOT_ARM64', 'DOTNET_ROOT(x86)')
$script:TcpkDotnetHostVars = @(
    foreach ($s in $script:TcpkDotnetProfilerSets) {
        $s.Enable; $s.Clsid; $s.Path; "$($s.Path)_32"; "$($s.Path)_64"; "$($s.Path)_ARM64"
    }
    'DOTNET_STARTUP_HOOKS'; 'DOTNET_ADDITIONAL_DEPS'; 'DOTNET_BUNDLE_EXTRACT_BASE_DIR'
    $script:TcpkDotnetRootVars
)


# =====================================================================================
# Files of the target.
# =====================================================================================

# $Rel below $Base with the separator $Base uses. '' for a part that would leave $Base.
function Join-TcpkDotnetPath {
    param([string]$Base, [AllowEmptyString()][string]$Rel)
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    if ($Base.Contains('\')) { $sep = '\' }
    $r = $Rel.Replace('/', $sep).Replace('\', $sep).Trim($sep[0])
    if (-not $r -or $r.Contains(':') -or @($r.Split($sep[0])) -contains '..') { return '' }
    if ($r.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return '' }
    return $Base.TrimEnd('\', '/') + $sep + $r
}

# Host configuration files, programs and launcher scripts below -Root, from one loop-safe walk.
function Get-TcpkDotnetTargetFiles {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $res = [pscustomobject]@{
        Configs = (New-Object 'System.Collections.Generic.List[string]'); DevConfigs = (New-Object 'System.Collections.Generic.List[string]')
        Deps = (New-Object 'System.Collections.Generic.List[string]'); Exes = (New-Object 'System.Collections.Generic.List[string]')
        Scripts = (New-Object 'System.Collections.Generic.List[string]')
    }
    foreach ($f in @(Get-TcpkChildItemSafe -Path $Root -File)) {
        $n = "$($f.Name)"
        if ($n.EndsWith('.runtimeconfig.json', 'OrdinalIgnoreCase')) { $res.Configs.Add($f.FullName) }
        elseif ($n.EndsWith('.runtimeconfig.dev.json', 'OrdinalIgnoreCase')) { $res.DevConfigs.Add($f.FullName) }
        elseif ($n.EndsWith('.deps.json', 'OrdinalIgnoreCase')) { $res.Deps.Add($f.FullName) }
        elseif ($n.EndsWith('.exe', 'OrdinalIgnoreCase')) { $res.Exes.Add($f.FullName) }
        elseif ($script:TcpkLauncherExts -contains "$($f.Extension)".ToLowerInvariant()) { $res.Scripts.Add($f.FullName) }
    }
    return $res
}

# One json file of the host. Returns [pscustomobject]@{ Ok; Data; Error }.
#   -Entry  the json is this file of the bundle -Path (Get-TcpkBundleInfo)
function Read-TcpkDotnetJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowNull()]$Entry)
    $res = [pscustomobject]@{ Ok = $false; Data = $null; Error = '' }
    try {
        if ($Entry) { $text = Read-TcpkDotnetBundleText -Path $Path -Entry $Entry }
        else { $text = [System.IO.File]::ReadAllText($Path) }
        $res.Data = $text | ConvertFrom-Json -ErrorAction Stop
        $res.Ok = ($null -ne $res.Data)
        if (-not $res.Ok) { $res.Error = 'empty' }
    } catch {
        $res.Error = $_.Exception.Message
        Write-Verbose "dotnet host: $Path : $($res.Error)"
    }
    return $res
}

# The text of one json file inside a bundle. Throws when the entry is not plain text in the file.
function Read-TcpkDotnetBundleText {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Entry)
    if ($Entry.CompressedSize -gt 0 -or $Entry.Size -le 0 -or $Entry.Size -gt 1MB) { throw "'$($Entry.Rel)' in the bundle is compressed, empty or over 1 MB" }
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $fs.Position = [int64]$Entry.Offset
        $b = (New-Object System.IO.BinaryReader($fs)).ReadBytes([int]$Entry.Size)
    } finally { $fs.Dispose() }
    # ConvertFrom-Json does not take a byte order mark.
    return [System.Text.Encoding]::UTF8.GetString($b).TrimStart([char]0xFEFF)
}

# The header fields that say which runtime a program needs. The CLI header (data directory 14) is
# what makes a PE managed: a 64-bit managed program has no import table, so a search for
# mscoree.dll in the imports misses it.
# Returns [pscustomobject]@{ Ok; Managed; Machine; Plus; CorFlags; Version; Error }. Ok=$false: not a
# PE, or not read when Error is set. Version is the one in the metadata, such as 'v4.0.30319'.
function Read-TcpkClrHeader {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; Managed = $false; Machine = 0; Plus = $false; CorFlags = [uint32]0; Version = ''; Error = '' }
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $br = New-Object System.IO.BinaryReader($fs)
        if ($fs.Length -lt 256 -or $br.ReadUInt16() -ne 0x5A4D) { return $res }
        $fs.Position = 0x3C
        $pe = [int64]$br.ReadUInt32()
        if (($pe + 264) -gt $fs.Length) { return $res }
        $fs.Position = $pe
        if ($br.ReadUInt32() -ne 0x00004550) { return $res }
        $res.Machine = [int]$br.ReadUInt16()
        $sections = [int]$br.ReadUInt16()
        $fs.Position = $pe + 20
        $optSize = [int]$br.ReadUInt16()
        $opt = $pe + 24
        $fs.Position = $opt
        $magic = $br.ReadUInt16()
        if ($magic -ne 0x10B -and $magic -ne 0x20B) { return $res }
        $res.Plus = ($magic -eq 0x20B)
        $res.Ok = $true
        $dir = 96
        if ($res.Plus) { $dir = 112 }
        if ($optSize -lt ($dir + 15 * 8)) { return $res }
        $fs.Position = $opt + $dir + 14 * 8
        $rva = [int64]$br.ReadUInt32()
        if ($rva -eq 0 -or $br.ReadUInt32() -eq 0) { return $res }
        $res.Managed = $true
        for ($i = 0; $i -lt [Math]::Min($sections, 96); $i++) {
            $fs.Position = $opt + $optSize + $i * 40 + 8
            $vsize = [int64]$br.ReadUInt32(); $va = [int64]$br.ReadUInt32()
            $rsize = [int64]$br.ReadUInt32(); $raw = [int64]$br.ReadUInt32()
            if ($rva -lt $va -or $rva -ge ($va + [Math]::Max($vsize, $rsize))) { continue }
            $fs.Position = $raw + ($rva - $va) + 8
            $meta = $raw + ([int64]$br.ReadUInt32() - $va)
            $null = $br.ReadUInt32()
            $res.CorFlags = $br.ReadUInt32()
            # The metadata is in the same section: signature 'BSJB', and at 12 a counted string.
            if ($meta -lt $raw -or ($meta + 32) -gt $fs.Length) { break }
            $fs.Position = $meta
            if ($br.ReadUInt32() -ne 0x424A5342) { break }
            $fs.Position = $meta + 12
            $len = [int][Math]::Min([uint32]255, $br.ReadUInt32())
            $res.Version = [System.Text.Encoding]::ASCII.GetString($br.ReadBytes($len)).Split([char]0)[0]
            break
        }
    } catch {
        $res.Error = $_.Exception.Message
        Write-Verbose "Read-TcpkClrHeader: $Path : $($res.Error)"
    } finally { if ($fs) { $fs.Dispose() } }
    return $res
}

# The parts of runtimeconfig.json that decide what is loaded.
# Returns [pscustomobject]@{ Ok; Error; Tfm; Probes = string[]; HooksOff; OwnRuntime }. OwnRuntime:
# the program was published with its runtime.
function Read-TcpkDotnetRuntimeConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowNull()]$Entry)
    $j = Read-TcpkDotnetJson -Path $Path -Entry $Entry
    $res = [pscustomobject]@{ Ok = [bool]$j.Ok; Error = "$($j.Error)"; Tfm = ''; Probes = @(); HooksOff = $false; OwnRuntime = $false }
    if (-not $j.Ok) { return $res }
    $o = $j.Data.runtimeOptions
    if (-not $o) { return $res }
    $res.Tfm = "$($o.tfm)"
    $res.OwnRuntime = (@($o.includedFrameworks | Where-Object { $_ }).Count -gt 0)
    $res.Probes = @(@($o.additionalProbingPaths) | Where-Object { "$_" } | ForEach-Object { "$_" })
    if ($o.configProperties) { $res.HooksOff = ("$($o.configProperties.'System.StartupHookProvider.IsSupported')" -ieq 'false') }
    return $res
}

# The assets of a deps.json that are not in the application directory: only these are looked for
# in the probing paths.
# Returns [pscustomobject]@{ Ok; Error; Absent = @({ Library; Probe; Rid }); Capped }. Probe is the
# path below a probing path. Rid is set for an asset that belongs to one platform: which of them
# the host picks is not worked out here. Language resources are left out.
function Get-TcpkDotnetAbsentAssets {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DepsPath, [string]$Arch = 'x64', [int]$Max = 200)
    $j = Read-TcpkDotnetJson -Path $DepsPath
    $res = [pscustomobject]@{ Ok = [bool]$j.Ok; Error = "$($j.Error)"; Absent = @(); Capped = $false }
    if (-not $j.Ok) { return $res }
    $dir = Get-TcpkWinPathDir $DepsPath
    $tname = "$($j.Data.runtimeTarget.name)"
    if (-not $tname) { $tname = "$($j.Data.runtimeTarget)" }
    $target = $null
    if ($tname -and $j.Data.targets) { $target = $j.Data.targets.$tname }
    if (-not $target) { return $res }
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($lib in @($target.PSObject.Properties)) {
        if ($out.Count -ge $Max -or (Test-TcpkCheckBudgetExpired)) { $res.Capped = $true; break }
        $path = ''
        if ($j.Data.libraries) { $path = "$($j.Data.libraries.($lib.Name).path)" }
        if (-not $path) { $path = $lib.Name }
        foreach ($group in 'runtime', 'native', 'runtimeTargets') {
            $set = $lib.Value.$group
            if (-not $set) { continue }
            foreach ($a in @($set.PSObject.Properties)) {
                if ($a.Name.EndsWith('_._')) { continue }       # a placeholder for "nothing"
                $rid = ''
                $local = Get-TcpkWinPathLeaf $a.Name
                if ($group -eq 'runtimeTargets') {
                    $rid = "$($a.Value.rid)"
                    $local = $a.Name
                    $m = [regex]::Match($rid, '^(?:any|win[0-9]*)(?:-(.+))?$')
                    if (-not $m.Success -or ($m.Groups[1].Value -and $m.Groups[1].Value -ne $Arch)) { continue }
                }
                $here = Join-TcpkDotnetPath -Base $dir -Rel $local
                if (-not $here -or (Test-TcpkLoadPointFile $here)) { continue }
                $out.Add([pscustomobject]@{ Library = $lib.Name; Probe = "$path/$($a.Name)"; Rid = $rid })
            }
        }
    }
    $res.Absent = $out.ToArray()
    return $res
}


# =====================================================================================
# Who starts the target.
# =====================================================================================

# The state one run of the check shares. Skipped collects what could not be read, so it is reported
# and does not pass as clean.
function New-TcpkDotnetRun {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    [pscustomobject]@{
        Root = $Root; Files = $null; Images = @{}; Runtimes = @(); Configs = @{}; Commands = @(); HostToken = 'services:not-evaluated,tasks:not-evaluated'
        Services = @{}; Skipped = (New-Object 'System.Collections.Generic.List[string]')
    }
}

function Add-TcpkDotnetSkip {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Text)
    $t = ConvertTo-TcpkEvidenceText -Text $Text -Max 220 -KeepEnd
    if (-not $Run.Skipped.Contains($t)) { $Run.Skipped.Add($t) }
    Write-Verbose "dotnet host: not evaluated: $t"
}

# Which runtime a program of the target starts, $null when it is not a .NET program.
# Returns [pscustomobject]@{ Path; Runtime = 'core'|'framework'; Arch = 'x64'|'x86'|'arm64';
# Bitness; Config (runtimeconfig.json or ''); AppHost; Bundle (Get-TcpkBundleInfo or $null); Clr4 }.
#   framework  a managed .exe: Windows starts it in the .NET Framework CLR
#              Clr4: built for version 4, so never run by an earlier one
#   core       a native apphost: <name>.dll and <name>.runtimeconfig.json beside it, or a bundle
function Get-TcpkDotnetImage {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Path)
    $h = Read-TcpkClrHeader -Path $Path
    if ($h.Error) { Add-TcpkDotnetSkip -Run $Run -Text "$Path could not be read ($($h.Error))" }
    if (-not $h.Ok) { return $null }
    $arch = 'x64'
    if ($h.Machine -eq 0x14C) { $arch = 'x86' } elseif ($h.Machine -eq 0xAA64) { $arch = 'arm64' }
    $img = [pscustomobject]@{ Path = $Path; Runtime = ''; Arch = $arch; Bitness = '64'; Config = ''; AppHost = $false; Bundle = $null; Clr4 = $false }
    if ($h.Managed) {
        $img.Runtime = 'framework'
        $img.Clr4 = "$($h.Version)".StartsWith('v4.')
        # PE32 without the 32-bit flag (AnyCPU) runs with the bitness of the OS.
        if (-not $h.Plus -and $h.Machine -eq 0x14C) {
            $img.Arch = 'x86'
            if (($h.CorFlags -band 2) -eq 0 -and (Test-TcpkDllResolveOs64)) { $img.Arch = 'x64' }
        }
    } else {
        $base = $Path.Substring(0, $Path.Length - 4)
        if ((Test-TcpkLoadPointFile "$base.runtimeconfig.json") -and (Test-TcpkLoadPointFile "$base.dll")) {
            $img.Config = "$base.runtimeconfig.json"
        } else {
            $b = Get-TcpkBundleInfo -Path $Path
            if (-not $b.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "the file list of the bundle $Path could not be read ($($b.Error))" }
            if (-not $b.IsBundle) { return $null }
            $img.Bundle = $b
        }
        $img.Runtime = 'core'
        $img.AppHost = $true
    }
    if ($img.Arch -eq 'x86') { $img.Bitness = '32' }
    return $img
}

# Get-TcpkDotnetImage once per program.
function Get-TcpkDotnetRunImage {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Path)
    $k = ConvertTo-TcpkLoaderKey $Path
    if (-not $Run.Images.ContainsKey($k)) { $Run.Images[$k] = Get-TcpkDotnetImage -Run $Run -Path $Path }
    return $Run.Images[$k]
}

function Get-TcpkDotnetRunConfig {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Path, [AllowNull()]$Entry)
    if (-not $Run.Configs.ContainsKey($Path)) {
        $c = Read-TcpkDotnetRuntimeConfig -Path $Path -Entry $Entry
        if (-not $c.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "$Path could not be parsed ($($c.Error))" }
        $Run.Configs[$Path] = $c
    }
    return $Run.Configs[$Path]
}

# The configuration of a program: the file beside it, or the one inside a bundle. $null without one.
function Get-TcpkDotnetAppConfig {
    param([Parameter(Mandatory)]$Run, [AllowNull()]$App)
    if (-not $App) { return $null }
    if ($App.Config) { return (Get-TcpkDotnetRunConfig -Run $Run -Path $App.Config) }
    if (-not $App.Bundle) { return $null }
    $e = @($App.Bundle.Entries | Where-Object { $_ -and $_.Type -eq 4 }) | Select-Object -First 1      # 4 = runtimeconfig.json
    if (-not $e) { return $null }
    return (Get-TcpkDotnetRunConfig -Run $Run -Path $App.Path -Entry $e)
}

# The account behind a service, from its registry key (Get-TcpkServiceDllContext). The loader index
# takes a per-user service for one that runs as LocalSystem, because Windows lists no account for it.
function Get-TcpkDotnetService {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Name)
    if (-not $Run.Services.ContainsKey($Name)) {
        $k = Read-TcpkRegKeyRaw -Key "HKLM\SYSTEM\CurrentControlSet\Services\$Name" -View '64'
        $s = Get-TcpkServiceDllContext -ServiceName $Name -KeyRead $k -HostInfo $null
        if ("$($s.Class)" -eq 'unknown') { Add-TcpkDotnetSkip -Run $Run -Text "account and type of service $Name were not read" }
        $Run.Services[$Name] = $s
    }
    return $Run.Services[$Name]
}

# What was read to find who runs a program. The lookup by program (Get-TcpkImporterLoaderContext)
# reads more sources than the list of service and task commands; where both read one, the state that
# says less wins.
function Join-TcpkDotnetHostToken {
    param([AllowEmptyString()][string]$Commands, [AllowEmptyString()][string]$Lookup)
    if (-not $Lookup) { return $Commands }
    $cmd = @{}
    foreach ($t in $Commands.Split([char]',')) { $kv = $t.Split([char]':'); if ($kv.Count -eq 2) { $cmd[$kv[0]] = $kv[1] } }
    $out = foreach ($t in $Lookup.Split([char]',')) {
        $n = $t.Split([char]':')[0]
        if ($cmd.ContainsKey($n) -and $cmd[$n] -ne 'evaluated') { "${n}:$($cmd[$n])" } else { $t }
    }
    return (@($out) -join ',')
}

# The loader (New-TcpkJavaLoader) behind some contexts, without per-user services, which run as the
# logged-on user. Known is $false when the registry key of a service was not read. -Lookup is the
# HostToken of the lookup by program. A launcher script has none: only a service or task command can
# start it, so those two lists are all that is needed.
function New-TcpkDotnetLoader {
    param([Parameter(Mandatory)]$Run, [object[]]$Contexts = @(), [AllowEmptyString()][string]$Lookup = '')
    $known = $true
    $keep = @(foreach ($c in @($Contexts | Where-Object { $_ })) {
        if ("$($c.Kind)" -eq 'service') {
            $s = Get-TcpkDotnetService -Run $Run -Name "$($c.Name)"
            if ($s.PerUser) { continue }
            if ("$($s.Class)" -eq 'unknown') { $known = $false }
        }
        $c
    })
    $l = New-TcpkJavaLoader -Contexts $keep -HostToken (Join-TcpkDotnetHostToken -Commands $Run.HostToken -Lookup $Lookup)
    $need = @('services', 'tasks')
    if ($Lookup) { $need += @('service-dlls', 'com') }
    $l | Add-Member -NotePropertyMembers @{ Known = $known; Need = $need }
    return $l
}

# Who runs the application <Base>: its apphost <Base>.exe, or a command that names <Base>.dll.
function Get-TcpkDotnetAppLoader {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Base)
    $ctx = Get-TcpkImporterLoaderContext -ImporterPath "$Base.exe" -Root $Run.Root
    $list = @($ctx.Contexts)
    $k = ConvertTo-TcpkLoaderKey "$Base.dll"
    foreach ($c in @($Run.Commands)) { if ($c.PathKeys.Contains($k)) { $list += @($c.Contexts) } }
    $seen = "$($ctx.HostToken)"
    if (-not $seen) { $seen = 'service-dlls:not-evaluated,com:not-evaluated' }
    New-TcpkDotnetLoader -Run $Run -Contexts $list -Lookup $seen
}

# The .NET program a service or task command starts: its image, or the application it hands to
# dotnet.exe. $null for anything else, such as a service wrapper that starts the real program.
# The bitness is that of the dotnet.exe the command starts; one that cmd.exe looks up is not known.
function Get-TcpkDotnetCommandApp {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$Command)
    $k = ConvertTo-TcpkLoaderKey $Command.Image
    $direct = ((Get-TcpkWinPathLeaf $Command.Image) -ieq 'dotnet.exe')
    $open = ''
    foreach ($e in @($Run.Files.Exes)) {
        if ((ConvertTo-TcpkLoaderKey $e) -ne $k) { continue }
        $img = Get-TcpkDotnetRunImage -Run $Run -Path $e
        if ($img -or -not $direct) { return $img }
        $open = 'whether the dotnet.exe that the target ships is the .NET host'
        break
    }
    if (-not [regex]::IsMatch("$($Command.Image) $($Command.CommandLine)", '(?i)(?:^|[\\/"\s])dotnet(?:\.exe)?(?=$|["\s])')) { return $null }
    foreach ($cfg in @($Run.Files.Configs)) {
        $base = $cfg.Substring(0, $cfg.Length - '.runtimeconfig.json'.Length)
        if (-not $Command.PathKeys.Contains((ConvertTo-TcpkLoaderKey "$base.dll"))) { continue }
        $app = [pscustomobject]@{ Path = "$base.dll"; Runtime = 'core'; Arch = ''; Bitness = ''; Config = $cfg; AppHost = $false; Bundle = $null; Clr4 = $false; Doubt = $open }
        if ($direct -and (Get-TcpkPathLocality -Path $Command.Image).Class -eq 'local') {
            $h = Read-TcpkClrHeader -Path $Command.Image
            if ($h.Ok) {
                $app.Arch = 'x64'; $app.Bitness = '64'
                if ($h.Machine -eq 0x14C) { $app.Arch = 'x86'; $app.Bitness = '32' } elseif ($h.Machine -eq 0xAA64) { $app.Arch = 'arm64' }
            }
        }
        return $app
    }
    return $null
}


# =====================================================================================
# What a host variable names, and whether a standard user decides its content.
# =====================================================================================

# The file behind a path record (Resolve-TcpkLoadPointDll).
# Returns [pscustomobject]@{ Path; State = 'present'|'absent'|''; How; Item; Grants; InRoot; Adds;
# Doubts = string[]; Skip }.
#   Skip    why nothing was decided (a share, an ACL that was not read): never a clean result
#   Adds    a standard user decides the content, and the install directory check does not say so
#           already: the file is outside the audited directory, or it does not exist
#   Doubts  what keeps a finding from being Confirmed
function Get-TcpkDotnetFileRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Target, [string]$Root = '', [string[]]$Doubts = @())
    $res = [pscustomobject]@{
        Path = "$($Target.Path)"; State = ''; How = ''; Item = ''; Grants = @(); Object = ''; InRoot = $false; Adds = $false
        Doubts = @($Doubts | Where-Object { $_ }); Skip = ''
    }
    if ("$($Target.Status)" -eq 'network') { $res.Skip = "$($res.Path) is on the network ($($Target.Detail))"; return $res }
    if ("$($Target.Status)" -ne 'resolved') { $res.Skip = "'$($Target.Raw)' names no file that can be worked out ($($Target.Detail))"; return $res }
    if ($Target.IsBare) { $res.Skip = "'$($Target.Raw)' has no directory"; return $res }
    # Existence tests and Get-Acl follow links, so a link to a share is looked for first.
    $far = Get-TcpkServiceDllRemoteLink -Path $res.Path
    if ($far) { $res.Skip = "$($res.Path) leads to the network ($($far.Path))"; return $res }
    if ((Get-TcpkServiceDllFileState -Path $res.Path) -eq 'unreadable') { $res.Skip = "$($res.Path) could not be read"; return $res }
    $g = Get-TcpkLoadTargetGrants -Target $Target
    $res.State = "$($g.State)"
    if ($res.State -eq 'not-a-file') { return $res }
    $res.How = "$($g.How)"; $res.Item = "$($g.Item)"; $res.Object = "$($g.Object)"; $res.Grants = @($g.Grants)
    if (-not $res.How -and -not $g.AclOk) { $res.Skip = "the permissions of $($res.Path) were not read"; return $res }
    $rk = ConvertTo-TcpkLoaderKey $Root
    $res.InRoot = ($rk -and (ConvertTo-TcpkLoaderKey $res.Path).StartsWith("$rk\", [System.StringComparison]::OrdinalIgnoreCase))
    $res.Adds = ($res.How -and (-not $res.InRoot -or $res.State -eq 'absent'))
    return $res
}

# One path text from a variable, as the process sees it.
#   -Var  a New-TcpkLoaderEnvVar record: its Value is used unless -Value is given
function Resolve-TcpkDotnetValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Var, [string]$Value, [AllowNull()]$LoaderEnv, [string]$Identity = 'system',
        [string]$Bitness = '64', [string]$Root = '', [AllowEmptyString()][string]$DefaultExtension = ''
    )
    $text = "$($Var.Value)"
    if ($PSBoundParameters.ContainsKey('Value')) { $text = $Value }
    $doubt = @()
    if ($text.Contains('"')) { $doubt += 'whether the path works with the quotes in the value' }
    if ($text.Contains('%')) {
        $x = Expand-TcpkLoaderEnvString -Value $text -Identity $Identity -Bitness $Bitness -LoaderEnv $LoaderEnv
        if ($x.Complete) { $text = "$($x.Value)" }
        $doubt += 'whether Windows expands the %VAR% in the value'
    }
    $t = Resolve-TcpkLoadPointDll -Value $text -Identity $Identity -Bitness $Bitness -DefaultExtension $DefaultExtension
    Get-TcpkDotnetFileRisk -Target $t -Root $Root -Doubts $doubt
}

# $true when the diagnostics of .NET are switched off, which keeps every profiler out.
#   -Major  .NET version of the program, 0 when it is not known
function Test-TcpkDotnetDiagnosticsOff {
    param([Parameter(Mandatory)]$LoaderEnv, [int]$Major)
    $names = @('DOTNET_EnableDiagnostics', 'COMPlus_EnableDiagnostics')
    if (-not $Major -or $Major -ge 8) { $names += 'DOTNET_EnableDiagnostics_Profiler' }
    foreach ($n in $names) {
        $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $n
        if ($v -and -not $v.Computed -and "$($v.Value)".Trim() -match '^(?:0x)?0+$') { return $true }
    }
    return $false
}

# Is the profiler of one runtime switched on? The variables that say so, class ID first, or nothing.
function Get-TcpkDotnetProfilerSwitch {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$LoaderEnv, [Parameter(Mandatory)][hashtable]$Set)
    $on = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $Set.Enable
    $id = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $Set.Clsid
    if (-not $on -or -not $id -or (-not "$($id.Value)".Trim() -and -not $id.Computed)) { return }
    $m = [regex]::Match("$($on.Value)".Trim(), '^(?:0x)?0*([0-9a-f]*)$', 'IgnoreCase')
    if (-not $on.Computed -and (-not $m.Success -or -not $m.Groups[1].Value)) { return }
    $id
    $on
}

# The DLL an active profiler loads, $null when the profiler is off. Otherwise [pscustomobject]@{
# Clsid; Vars (the records that decide it); DllVar; DllText; Via = 'variable'|'registration'|'none';
# Target; Doubts; Skip; Tied }.
#   Tied  at least one of the variables comes from the service or script, not from the machine
function Get-TcpkDotnetProfiler {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$LoaderEnv, [Parameter(Mandatory)][hashtable]$Set, [string]$Arch = 'x64')
    $sw = @(Get-TcpkDotnetProfilerSwitch -LoaderEnv $LoaderEnv -Set $Set)
    if (-not $sw.Count) { return $null }
    $res = [pscustomobject]@{
        Clsid = "$($sw[0].Value)".Trim(); Vars = $sw; DllVar = $null; DllText = ''; Via = 'none'; Target = $null; Doubts = @(); Skip = ''; Tied = $false
    }
    if ("$($sw[1].Value)".Trim() -ne '1') { $res.Doubts += "whether '$($sw[1].Value)' in $($Set.Enable) switches the profiler on" }
    $suffix = @{ 'x64' = '_64'; 'x86' = '_32'; 'arm64' = '_ARM64' }[$Arch]
    foreach ($n in @("$($Set.Path)$suffix", $Set.Path)) {
        $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $n
        if (-not $v -or (-not "$($v.Value)".Trim() -and -not $v.Computed)) { continue }
        $res.DllVar = $v; $res.DllText = "$($v.Value)"; $res.Via = 'variable'; $res.Vars += $v
        break
    }
    $res.Tied = (@($res.Vars | Where-Object { -not $_.Ambient }).Count -gt 0)
    if ($res.DllVar) {
        if (-not $sw[0].Computed -and "$($sw[0].Value)" -notmatch $script:TcpkComGuidRx) { $res.Doubts += "whether the runtime takes '$($sw[0].Value)' in $($Set.Clsid) for a class" }
        if ($Set.Runtime -eq 'framework' -and $res.DllVar.Name -ne $Set.Path) { $res.Doubts += "whether .NET Framework reads $($res.DllVar.Name)" }
        return $res
    }

    $res.Doubts += 'whether the account of the process has a COM registration of its own for the class'
    if ($res.Clsid -notmatch $script:TcpkComGuidRx) { $res.Skip = "$($Set.Clsid) is '$($res.Clsid)', which is not a class ID"; return $res }
    $view = @(Get-TcpkComViews)[0]
    if ($Arch -eq 'x86') { $view = @(Get-TcpkComViews)[-1] }
    $c = Read-TcpkComClass -Clsid $res.Clsid -View $view
    if (-not $c.Ok -or @($c.Unread).Count) { $res.Skip = "class $($res.Clsid) was not read"; return $res }
    $srv = @($c.Servers | Where-Object { $_.SubKey -eq 'InprocServer32' -and -not $_.Managed }) | Select-Object -First 1
    if (-not $srv) { return $res }
    $res.Via = 'registration'; $res.Target = $srv.Target; $res.DllText = "$($srv.Raw)"
    return $res
}

# The DLL of an active profiler (Get-TcpkDotnetFileRisk), $null when none is registered.
function Get-TcpkDotnetProfilerRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Found, [AllowNull()]$LoaderEnv, [string]$Identity = 'system', [string]$Bitness = '64', [string]$Root = '')
    if ($Found.Via -eq 'variable') {
        $r = Resolve-TcpkDotnetValue -Var $Found.DllVar -LoaderEnv $LoaderEnv -Identity $Identity -Bitness $Bitness -Root $Root -DefaultExtension '.dll'
    } elseif ($Found.Target) {
        $r = Get-TcpkDotnetFileRisk -Target $Found.Target -Root $Root
    } else { return $null }
    $r.Doubts = @($r.Doubts) + @($Found.Doubts)
    return $r
}

# The entries of DOTNET_STARTUP_HOOKS. Returns @{ Files = string[]; Names = string[]; Broken =
# string[] }. A broken entry (a relative path, a bare file name) stops the application.
function Split-TcpkDotnetHooks {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $res = @{ Files = @(); Names = @(); Broken = @() }
    foreach ($e in "$Value".Split(';')) {
        if (-not $e.Trim()) { continue }
        # A leading %VAR% stands for a directory; whether it resolves is decided later.
        if ([regex]::IsMatch($e.TrimStart('"'), '^(?:[A-Za-z]:[\\/]|[\\/]{2}|%[^%]+%)')) { $res.Files += $e.Trim() }
        elseif ([regex]::IsMatch($e, '[\\/ ,:]') -or $e.EndsWith('.dll', 'OrdinalIgnoreCase')) { $res.Broken += $e.Trim() }
        else { $res.Names += $e.Trim() }
    }
    return $res
}

# The variable that tells an apphost where the runtime is, $null when none is set.
function Get-TcpkDotnetRootVar {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$LoaderEnv, [string]$Arch = 'x64')
    $names = @('DOTNET_ROOT_' + $Arch.ToUpperInvariant())
    if ($Arch -eq 'x86' -and (Test-TcpkDllResolveOs64)) { $names += 'DOTNET_ROOT(x86)' }
    foreach ($n in @($names + 'DOTNET_ROOT')) {
        $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $n
        if ($v -and ("$($v.Value)".Trim() -or $v.Computed)) { return $v }
    }
    return $null
}

# Version directories below <root>\host\fxr, highest first. Ok=$false: the directory is there and
# was not listed.
function Get-TcpkDotnetFxrVersions {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $res = [pscustomobject]@{ Ok = $true; Names = @() }
    $list = @()
    try { $list = @(Get-ChildItem -LiteralPath $Dir -Directory -Force -ErrorAction Stop) }
    catch [System.Management.Automation.ItemNotFoundException] { return $res }
    catch { $res.Ok = $false; Write-Verbose "dotnet host: $Dir : $($_.Exception.Message)"; return $res }
    $seen = foreach ($d in $list) {
        $m = [regex]::Match($d.Name, '^([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9})(-.+)?$')      # longer numbers do not fit [version]
        if ($m.Success) { [pscustomobject]@{ Name = $d.Name; Version = [version]$m.Groups[1].Value; Release = (-not $m.Groups[2].Success) } }
    }
    $res.Names = @($seen | Sort-Object Version, Release -Descending | ForEach-Object { $_.Name })
    return $res
}

# The hostfxr.dll an apphost takes from a runtime directory. Two ways lead to another one: the file
# of the highest version can be replaced, or a directory with a higher version can be added.
function Get-TcpkDotnetRootRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Var, [AllowNull()]$LoaderEnv, [string]$Identity = 'system', [string]$Bitness = '64', [string]$Root = '')
    $common = @{ Var = $Var; LoaderEnv = $LoaderEnv; Identity = $Identity; Bitness = $Bitness; Root = $Root }
    $val = "$($Var.Value)".Trim().Trim('"').TrimEnd('\', '/')
    $new = Resolve-TcpkDotnetValue @common -Value "$val\host\fxr\999.0.0\hostfxr.dll"
    if ($new.Skip -and -not $new.State) { return $new }
    $fxr = Get-TcpkWinPathDir (Get-TcpkWinPathDir $new.Path)
    $have = Get-TcpkDotnetFxrVersions -Dir $fxr
    if (-not $have.Ok -and -not $new.How) { $new.Skip = "$fxr could not be listed" }
    foreach ($v in @($have.Names | Select-Object -First 1)) {
        $cur = Resolve-TcpkDotnetValue @common -Value "$val\host\fxr\$v\hostfxr.dll"
        if ($cur.Adds -or $cur.Skip) { return $cur }
    }
    # The version directory is made up, so it is always missing. Inside the audited directory the
    # question is only whether a standard user can write there, which the install directory check asks.
    if ($new.InRoot) { $new.Adds = $false }
    return $new
}

# The directory a single-file program unpacks to when -Context starts it.
# Returns [pscustomobject]@{ Dir; Source = 'service'|'machine'|'default'|'account-temp'; Text; Skip }.
# The temp directory of an account other than LocalSystem is in its profile and is not read.
function Get-TcpkDotnetExtractDir {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Image, [Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$LoaderEnv)
    $res = [pscustomobject]@{ Dir = ''; Source = 'default'; Text = ''; Skip = '' }
    $ident = 'service-account'
    if ("$($Context.Class)" -eq 'system') { $ident = 'system' }
    $expand = {
        param([string]$Text)
        $x = Expand-TcpkLoaderEnvString -Value $Text -Identity $ident -Bitness $Image.Bitness -LoaderEnv $LoaderEnv
        if (-not $x.Complete) { $res.Skip = "extraction directory '$Text' of $($Image.Path) has a variable that is not known" }
        return "$($x.Value)".Trim().Trim('"').TrimEnd('\', '/')
    }
    $app = Get-TcpkWinPathLeaf $Image.Path
    $tail = $app.Substring(0, $app.Length - 4) + '\' + $Image.Bundle.BundleId
    $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name 'DOTNET_BUNDLE_EXTRACT_BASE_DIR'
    if ($v -and "$($v.Value)".Trim()) {
        $res.Source = 'service'
        if ($v.Ambient) { $res.Source = 'machine' }
        $res.Text = "DOTNET_BUNDLE_EXTRACT_BASE_DIR=$($v.Value)"
        $res.Dir = Join-TcpkDotnetPath -Base (& $expand "$($v.Value)") -Rel $tail
    } elseif ($ident -ne 'system') {
        $res.Source = 'account-temp'
        $res.Text = 'temp directory of the account'
        return $res
    } else {
        $sr = Get-TcpkLoadPointSystemRoot
        $t = "$sr\SystemTemp"
        $res.Text = 'GetTempPath2W for LocalSystem'
        if (-not $Image.Bundle.NewTempApi -or -not (Test-Path -LiteralPath $t -PathType Container)) {
            $t = ''
            foreach ($n in 'TMP', 'TEMP') {
                $e = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $n
                if ($e -and "$($e.Value)".Trim()) { $t = & $expand "$($e.Value)"; $res.Text = "$n=$($e.Value)"; break }
            }
        }
        if ($t) { $res.Dir = Join-TcpkDotnetPath -Base $t -Rel ".net\$tail" }
    }
    if (-not $res.Dir -and -not $res.Skip) { $res.Skip = "the extraction directory of $($Image.Path) could not be worked out" }
    return $res
}
