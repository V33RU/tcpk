#requires -Version 5.1
# Where a JVM looks for a library that a class names in System.loadLibrary when the launch
# configuration does not set java.library.path, and who runs that JVM. Used by
# Test-TcpkJavaLoadLibraryNames. No findings live here.
#
#   Get-TcpkJavaTargetLaunch      the launch sources of the target (the helpers of _JavaLaunch.ps1, in
#                                 the order Test-TcpkJavaNativeLoad calls them)
#   Get-TcpkJavaManifestEdges     archive keys and manifest Class-Path edges, for the archive loaders
#   Get-TcpkJavaLoaderMaps        privileged JVMs per archive, split by whether java.library.path is set
#   Find-TcpkJavaLoaderHit        the entry of those maps for one archive or class file
#   Get-TcpkJvmWindowsDirs        the Windows part of the default library path, in order
#   Find-TcpkJavaPathPlant        the first machine PATH directory a standard user can plant a name in
#
# LOADER FACTS (JDK source knowledge: java.lang.ClassLoader.loadLibrary and
# os::init_system_properties_values in os_windows.cpp; not run here)
#   * For a class of the application (any class loader but the bootstrap one) the JVM asks the class
#     loader first (findLibrary; URLClassLoader and the application class loader answer nothing), then
#     each sun.boot.library.path entry (<java.home>\bin), then each java.library.path entry. In each
#     entry it tests whether <entry>\<name>.dll exists and loads the first one that does by its full
#     path, so the Windows DLL search order does not apply to that step.
#   * Without -Djava.library.path, java.library.path is: the directory of the program that started the
#     process, %SystemRoot%\Sun\Java\bin, the system directory (SysWOW64 for a 32-bit JVM),
#     %SystemRoot%, every entry of the PATH of the process, and '.'.
#   * A service gets the machine PATH, and what its own Environment value adds to it.
# What is done with them:
#   * A name the target ships anywhere in the audited tree is left out by the caller: the program
#     directory and java.home\bin of the target's launchers are not modelled, and a shipped name is
#     what they hold.
#   * %SystemRoot%\Sun\Java\bin, the system directory and %SystemRoot% are followed in order with
#     Find-TcpkSearchDirPlants: the walk stops at the first file of the name, and at the first place a
#     standard user can create it.
#   * Then the machine PATH, up to the first directory that already holds the name.
#   * '.' is not followed: the working directory of the JVM is not known here.
#   * The native libraries of the JDK itself are in <java.home>\bin of every JRE, which is searched
#     before java.library.path, so a call with one of these names never reaches PATH. The set below
#     was read from the lib directory of a JDK 22; the Windows-only names and those of JDK 8 are
#     from JDK source knowledge.
$script:TcpkJdkNativeNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($n in @(
        'attach', 'awt', 'dt_socket', 'extnet', 'fontmanager', 'instrument', 'j2gss', 'j2pcsc', 'j2pkcs11', 'jaas', 'java',
        'javajpeg', 'jawt', 'jdwp', 'jimage', 'jli', 'jsound', 'jsvml', 'lcms', 'le', 'management', 'management_agent',
        'management_ext', 'mlib_image', 'net', 'nio', 'prefs', 'rmi', 'saproc', 'splashscreen', 'syslookup', 'verify', 'zip',
        'dt_shmem', 'freetype', 'sunmscapi', 'w2k_lsa_auth', 'sspi_bridge',
        'jaas_nt', 'jpeg', 'unpack', 'npt', 'hprof', 'jsoundds', 't2k')) { [void]$script:TcpkJdkNativeNames.Add($n) }

# Launch sources of a target. Returns [pscustomobject]@{ Sources; Commands; HostToken; Problems;
# Unreadable; TooBig }. Off Windows only the configuration files are read.
function Get-TcpkJavaTargetLaunch {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyCollection()][object[]]$ConfigFiles = @(), [bool]$OnWindows = $false)
    $res = [pscustomobject]@{
        Sources = (New-Object 'System.Collections.Generic.List[object]'); Commands = @()
        HostToken = 'services:not-evaluated,tasks:not-evaluated'
        Problems = (New-Object 'System.Collections.Generic.List[string]'); Unreadable = 0; TooBig = 0
    }
    foreach ($cf in @($ConfigFiles | Where-Object { $_ })) {
        if ($cf.Length -gt 1048576) { $res.TooBig++; continue }      # a launcher over 1 MB is not a launcher
        $src = $null
        try { $src = Get-TcpkJavaConfigSource -File $cf } catch {
            $res.Unreadable++
            Write-Verbose "java launch: '$($cf.FullName)' not read: $($_.Exception.Message)"
            continue
        }
        if ($src -and $src.Options.Count) { $res.Sources.Add($src) }
    }
    if (-not $OnWindows) { return $res }
    $hc = Get-TcpkJavaHostCommands
    $res.HostToken = "services:$($hc.Services),tasks:$($hc.Tasks)"
    $res.Commands = @(Get-TcpkJavaTargetCommands -Root $Root -HostCommands $hc)
    $split = @(foreach ($s in $res.Sources) { Split-TcpkJavaSourceByStart -Source $s -Commands $res.Commands })
    $res.Sources.Clear()
    foreach ($s in $split) { if ($s) { $res.Sources.Add($s) } }
    foreach ($s in @(Get-TcpkJavaCommandSources -Root $Root -Commands $res.Commands -Problems $res.Problems)) {
        if ($s -and $s.Options.Count) { $res.Sources.Add($s) }
    }
    return $res
}

# Archive key -> directory key, and archive key -> keys its manifest Class-Path names, for
# Get-TcpkJavaArchiveLoaders. Returns [pscustomobject]@{ ArchiveKeys; Edges; Unread = string[] }.
function Get-TcpkJavaManifestEdges {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Archives = @())
    $keys = @{}
    $edges = @{}
    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($arc in @($Archives | Where-Object { $_ })) {
        $k = ConvertTo-TcpkLoaderKey $arc.FullName
        $keys[$k] = ConvertTo-TcpkLoaderKey $arc.DirectoryName
        $mf = Read-TcpkJarManifest -Path $arc.FullName
        if ($mf.State -eq 'unreadable' -or $mf.State -eq 'oversize') { $unread.Add("manifest of $($arc.FullName) ($($mf.State))"); continue }
        if (-not $mf.Text) { continue }
        $list = New-Object 'System.Collections.Generic.List[string]'
        foreach ($cpe in @(Get-TcpkJarClassPathEntries -ManifestText $mf.Text | Select-Object -First 60)) {
            $ce = Resolve-TcpkJarClassPathEntry -Entry $cpe -JarDir $arc.DirectoryName
            if ($ce) { $list.Add((ConvertTo-TcpkLoaderKey $ce.Full)) }
        }
        $edges[$k] = $list
    }
    [pscustomobject]@{ ArchiveKeys = $keys; Edges = $edges; Unread = $unread.ToArray() }
}

# Who loads each archive, in two maps: Default from the sources that do not set java.library.path (a
# JVM that searches the default path), Configured from those that do (a JVM whose library path is the
# configured one; Test-TcpkJavaNativeLoad judges those directories). AnyLibPath: some source of the
# target sets java.library.path, so a JVM whose source is not known may be one of them.
function Get-TcpkJavaLoaderMaps {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Launch, [Parameter(Mandatory)][string]$Root, [hashtable]$ArchiveKeys = @{}, [hashtable]$Edges = @{})
    $setsLib = { param($S) [bool](@($S.Options | Where-Object { $_ -and $_.Type -eq 'library-path' }).Count) }
    $all = @($Launch.Sources | Where-Object { $_ })
    $plain = @($all | Where-Object { -not (& $setsLib $_) })
    $withLib = @($all | Where-Object { & $setsLib $_ })
    $common = @{ Root = $Root; Commands = @($Launch.Commands); HostToken = $Launch.HostToken; ArchiveKeys = $ArchiveKeys; Edges = $Edges }
    $def = @{}
    $conf = @{}
    if ($plain.Count) { $def = Get-TcpkJavaArchiveLoaders -Sources $plain @common }
    if ($withLib.Count) { $conf = Get-TcpkJavaArchiveLoaders -Sources $withLib @common }
    [pscustomobject]@{ Default = $def; Configured = $conf; AnyLibPath = [bool]$withLib.Count }
}

# The map entry for an archive or a loose class file: the archive itself, else the nearest directory
# above a class file that a class path names. Returns [pscustomobject]@{ Where = 'default' |
# 'configured' | 'none'; Hit }.
function Find-TcpkJavaLoaderHit {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Maps, [Parameter(Mandatory)][string]$Path, [string]$Root = '', [switch]$ClassFile)
    $keys = New-Object 'System.Collections.Generic.List[string]'
    $keys.Add((ConvertTo-TcpkLoaderKey $Path))
    if ($ClassFile) {
        $rk = ConvertTo-TcpkLoaderKey $Root
        $d = [System.IO.Path]::GetDirectoryName($Path)
        for ($i = 0; $i -lt 40 -and $d; $i++) {
            $k = ConvertTo-TcpkLoaderKey $d
            $keys.Add($k)
            if (-not $rk -or $k -eq $rk -or -not $k.StartsWith($rk)) { break }
            $d = [System.IO.Path]::GetDirectoryName($d)
        }
    }
    foreach ($k in $keys) {
        if ($Maps.Default.ContainsKey($k)) { return [pscustomobject]@{ Where = 'default'; Hit = $Maps.Default[$k] } }
        if ($Maps.Configured.ContainsKey($k)) { return [pscustomobject]@{ Where = 'configured'; Hit = $Maps.Configured[$k] } }
    }
    return [pscustomobject]@{ Where = 'none'; Hit = $null }
}

# %SystemRoot%\Sun\Java\bin, the system directory of a JVM of this bitness and %SystemRoot%, as
# records for Find-TcpkSearchDirPlants. Nothing when the system root is not known.
function Get-TcpkJvmWindowsDirs {
    [CmdletBinding()]
    param([ValidateSet('64', '32')][string]$Bitness = '64')
    $sr = Get-TcpkLoadPointSystemRoot
    if (-not $sr) { return }
    $sys = Get-TcpkLoadPointSystemDir -Bitness $Bitness
    foreach ($d in @("$sr\Sun\Java\bin", $sys, $sr)) {
        if ($d) { [pscustomobject]@{ Raw = $d; Dir = $d; Status = 'local'; Machine = $false; Unsure = '' } }
    }
}

# The machine PATH step for one file name. Returns [pscustomobject]@{ Plant; Gaps; Held }:
#   Plant  the first directory a standard user can write or create (Get-TcpkMachinePathPlantDirs)
#          that comes before any directory holding the name, $null when there is none
#   Gaps   entries before it that were not looked into (on a share, a missing drive, an ACL that was
#          not read): one of them may hold the name and end the search
#   Held   a PATH directory holds the name
function Find-TcpkJavaPathPlant {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Stem, [ValidateSet('64', '32')][string]$Bitness = '64')
    $hold = Get-TcpkPathFirstHolder -Stem $Stem -Bitness $Bitness
    $index = { param($X) if ($null -ne $X.PSObject.Properties['Index']) { [int]$X.Index } else { 0 } }
    $plants = @(Get-TcpkMachinePathPlantDirs | Where-Object { $_ -and ($hold -lt 0 -or (& $index $_) -lt $hold) } | Sort-Object { & $index $_ })
    $first = $null
    if ($plants.Count) { $first = $plants[0] }
    $gaps = @(Get-TcpkMachinePathGaps | Where-Object {
        $_ -and ($hold -lt 0 -or (& $index $_) -lt $hold) -and (-not $first -or (& $index $_) -lt (& $index $first))
    })
    [pscustomobject]@{ Plant = $first; Gaps = $gaps; Held = ($hold -ge 0) }
}
