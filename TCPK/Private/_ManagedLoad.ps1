#requires -Version 5.1
# Where a .NET assembly loads code from at run time, for whom, and who can put a file there.
# Get-TcpkManagedLoadSites (_Decompile.ps1) reads the IL: every load call with the shape of its path
# argument. This file turns a shape into a path for the program that runs the assembly, finds that
# program and the account it runs as, and grades. Test-TcpkReflectionLoading reports.
#
# LOADER FACTS (documented .NET and Windows behaviour unless marked):
#   - AppDomain.CurrentDomain.BaseDirectory and AppContext.BaseDirectory are the directory of the
#     program, with a trailing backslash. Assembly.Location is the file the assembly was loaded from.
#   - ConfigurationManager.AppSettings reads the configuration file of the program: <program>.exe.config
#     for .NET Framework, <program>.dll.config for .NET.
#   - A relative path given to LoadFrom or Directory.GetFiles is taken relative to the current
#     directory (LoadFile refuses one). A relative DirectoryCatalog path is taken relative to the base
#     directory.
#   - Path.GetTempPath returns the TEMP of the account. For LocalSystem that is %SystemRoot%\Temp for
#     GetTempPath. GetTempPath2, on current Windows builds, gives SYSTEM %SystemRoot%\SystemTemp, which
#     standard users cannot write, and recent .NET runtimes call it where it exists (the runtime
#     versions were not checked). Which of the two a program gets is not computed here, so every
#     finding about a SYSTEM temp directory is Inferred.
#   - Costura (Fody) unpacks the native DLLs it embeds as costura32.* / costura64.* resources to
#     %TEMP%\Costura\<checksum of the build>\32|64\<name> and loads them from there. This comes from
#     its source code, not from Microsoft documentation.

$script:TcpkManagedSiteCache = @{}
$script:TcpkManagedRefCache = @{}
$script:TcpkManagedConfigCache = @{}

# Environment.SpecialFolder values that name one folder for every account.
$script:TcpkSpecialFolderMachine = @{
    20 = '%SystemRoot%\Fonts'; 22 = '%ProgramData%\Microsoft\Windows\Start Menu'
    23 = '%ProgramData%\Microsoft\Windows\Start Menu\Programs'; 24 = '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup'
    25 = '%PUBLIC%\Desktop'; 35 = '%ProgramData%'; 36 = '%SystemRoot%'; 37 = '%SystemRoot%\System32'; 38 = '%ProgramFiles%'
    41 = '%SystemRoot%\SysWOW64'; 42 = '%ProgramFiles(x86)%'; 43 = '%CommonProgramFiles%'; 44 = '%CommonProgramFiles(x86)%'
    45 = '%ProgramData%\Microsoft\Windows\Templates'; 46 = '%PUBLIC%\Documents'
    47 = '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Administrative Tools'
    53 = '%PUBLIC%\Music'; 54 = '%PUBLIC%\Pictures'; 55 = '%PUBLIC%\Videos'; 56 = '%SystemRoot%\resources'; 58 = '%ProgramData%\OEM Links'
}
# Values that name a folder in the profile of the account that runs the program.
$script:TcpkSpecialFolderUser = @(0, 2, 5, 6, 7, 8, 9, 11, 13, 14, 16, 19, 21, 26, 27, 28, 32, 33, 34, 39, 40, 48, 57, 59)
$script:TcpkManagedMark = '<?>'

# Load sites of one file, read once per audit (Clear-TcpkCecilCache empties the cache).
function Get-TcpkManagedLoadSitesCached {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $k = ConvertTo-TcpkLoaderKey $Path
    if ($k -and $script:TcpkManagedSiteCache.ContainsKey($k)) { return $script:TcpkManagedSiteCache[$k] }
    $r = Get-TcpkManagedLoadSites -DllPath $Path
    if ($k) { $script:TcpkManagedSiteCache[$k] = $r }
    return $r
}

# Name, assembly references and entry point of a managed file, read once per audit.
# Returns [pscustomobject]@{ Managed; Name; Refs; Entry }. Managed is $false for a native file and
# for one whose metadata could not be read.
function Get-TcpkManagedAsmInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $k = ConvertTo-TcpkLoaderKey $Path
    if ($k -and $script:TcpkManagedRefCache.ContainsKey($k)) { return $script:TcpkManagedRefCache[$k] }
    $r = [pscustomobject]@{ Managed = $false; Name = ''; Refs = @(); Entry = $false }
    if (Initialize-TcpkCecil) {
        $a = $null
        try {
            $rp = New-Object Mono.Cecil.ReaderParameters
            $rp.ReadingMode = [Mono.Cecil.ReadingMode]::Deferred
            $a = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($Path, $rp)
            $r.Managed = $true
            $r.Name = "$($a.Name.Name)"
            $r.Refs = @(foreach ($x in $a.MainModule.AssemblyReferences) { "$($x.Name)" })
            $r.Entry = ($null -ne $a.MainModule.EntryPoint)
        } catch {
            Write-Verbose "Get-TcpkManagedAsmInfo: $Path not read as an assembly ($($_.Exception.GetBaseException().Message))"
        } finally { if ($a) { $a.Dispose() } }
    }
    if ($k) { $script:TcpkManagedRefCache[$k] = $r }
    return $r
}

# The programs in the directory of an assembly that load it: the assembly itself when it is a program,
# the programs whose assembly references reach it (by name, through other assemblies of the same
# directory), and the start program of .NET (<name>.exe beside a <name>.dll that has an entry point).
# A program elsewhere that loads the assembly by path is not seen.
# Returns [pscustomobject]@{ Paths; Known; Why }. Known $false: none was found, or the directory had
# more files than the cap, so the list can be short.
function Get-TcpkManagedHostPrograms {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AsmPath, [string]$Name = '', [bool]$EntryPoint = $false, [int]$MaxFiles = 200)
    if ([System.IO.Path]::GetExtension($AsmPath) -ieq '.exe') { return [pscustomobject]@{ Paths = @($AsmPath); Known = $true; Why = '' } }
    $dir = [System.IO.Path]::GetDirectoryName($AsmPath)
    $none = [pscustomobject]@{ Paths = @(); Known = $false; Why = 'no program in its directory references it' }
    if (-not $dir) { return $none }
    $set = Get-TcpkDllDirNameSet -Dir $dir
    # Runtime and package DLLs reference no vendor assembly, so they are left out of the cap: a
    # self-contained .NET program has more than 200 of them beside it. Programs are always read.
    $names = @(foreach ($n in $set) { if ($n -match '\.exe$' -or ($n -match '\.dll$' -and -not (Test-TcpkIsFrameworkFile $n))) { $n } }) | Sort-Object
    $names = @($names)
    if ($names.Count -gt $MaxFiles) {
        Write-Verbose "Get-TcpkManagedHostPrograms: $dir has $($names.Count) DLLs and programs; only the first $MaxFiles are read"
        $none.Why = "the directory has more than $MaxFiles DLLs and programs"
        $names = @($names | Select-Object -First $MaxFiles)
    }
    $byName = @{}
    $parents = @{}
    foreach ($n in $names) {
        $p = [System.IO.Path]::Combine($dir, $n)
        $i = Get-TcpkManagedAsmInfo -Path $p
        if (-not $i.Managed) { continue }
        $byName[$i.Name.ToLowerInvariant()] = [pscustomobject]@{ Path = $p; Info = $i }
        foreach ($ref in $i.Refs) {
            $rk = "$ref".ToLowerInvariant()
            if (-not $parents.ContainsKey($rk)) { $parents[$rk] = New-Object 'System.Collections.Generic.List[string]' }
            $parents[$rk].Add($i.Name.ToLowerInvariant())
        }
    }
    $start = "$Name".ToLowerInvariant()
    if (-not $start) { $start = [System.IO.Path]::GetFileNameWithoutExtension($AsmPath).ToLowerInvariant() }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$seen.Add($start)
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($start)
    $hits = New-Object 'System.Collections.Generic.List[string]'
    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        $entry = $byName[$cur]
        $isEntry = ($cur -eq $start -and $EntryPoint)
        if ($entry -and $entry.Info.Entry) { $isEntry = $true }
        if ($entry -and [System.IO.Path]::GetExtension($entry.Path) -ieq '.exe') { $hits.Add($entry.Path) }
        elseif ($isEntry) {
            $file = $AsmPath
            if ($entry) { $file = $entry.Path }
            $exe = [System.IO.Path]::ChangeExtension($file, '.exe')
            if ([System.IO.File]::Exists($exe)) { $hits.Add($exe) }
        }
        if (-not $parents.ContainsKey($cur)) { continue }
        foreach ($up in $parents[$cur]) { if ($seen.Add($up)) { $queue.Enqueue($up) } }
    }
    $paths = @($hits | Select-Object -Unique)
    if (-not $paths.Count) { return $none }
    return [pscustomobject]@{ Paths = $paths; Known = ($none.Why -notlike '*more than*'); Why = '' }
}

# appSettings of the configuration file a program reads, key -> value (last add wins, remove and clear
# applied in order). $null when there is no such file; Ok $false when it could not be read.
function Get-TcpkManagedAppSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ConfigPath)
    $k = ConvertTo-TcpkLoaderKey $ConfigPath
    if ($k -and $script:TcpkManagedConfigCache.ContainsKey($k)) { return $script:TcpkManagedConfigCache[$k] }
    $res = $null
    if ([System.IO.File]::Exists($ConfigPath)) {
        $res = [pscustomobject]@{ Ok = $false; File = $ConfigPath; Values = @{}; Error = '' }
        $x = Read-TcpkXmlFile -Path $ConfigPath
        if (-not $x.Ok) { $res.Error = $x.Error }
        else {
            $res.Ok = $true
            foreach ($node in @($x.Doc.SelectNodes('/configuration/appSettings/*'))) {
                $key = "$($node.GetAttribute('key'))"
                switch ("$($node.LocalName)") {
                    'add'    { if ($key) { $res.Values[$key] = "$($node.GetAttribute('value'))" } }
                    'remove' { if ($key) { $res.Values.Remove($key) } }
                    'clear'  { $res.Values = @{} }
                }
            }
            # file= adds values that override these, configSource= replaces the section: the values
            # the program gets are not all in this file, so none of them counts as read.
            $as = $x.Doc.SelectSingleNode('/configuration/appSettings')
            if ($as -and ($as.GetAttribute('file') -or $as.GetAttribute('configSource'))) { $res.Ok = $false; $res.Error = 'appSettings takes values from another file, which was not read' }
        }
    }
    if ($k) { $script:TcpkManagedConfigCache[$k] = $res }
    return $res
}

# The configuration file a program reads: <program>.exe.config, or <name>.dll.config for the start
# program of .NET. '' when neither exists.
function Get-TcpkManagedConfigPath {
    param([Parameter(Mandatory)][string]$Program)
    $own = "$Program.config"
    if ([System.IO.File]::Exists($own)) { return $own }
    $dll = [System.IO.Path]::ChangeExtension($Program, '.dll') + '.config'
    if ([System.IO.File]::Exists($dll)) { return $dll }
    return ''
}

# True for text that Path.Combine treats as rooted: a drive, a leading separator, or a %VAR% that this
# file puts in for a folder.
function Test-TcpkManagedRooted {
    param([string]$Text)
    return ($Text -match '^([A-Za-z]:|[\\/]|%[^%]+%)')
}

# Text of a path shape for one program. Placeholders: %VAR% for a folder or variable, <?> for a part
# the IL does not give. Flags go to $Ctx: Unk, Rand, Pct (a % in a literal that is not expanded),
# Keys (appSettings keys used), Why (what was not rebuilt).
function Get-TcpkManagedShapeText {
    param($Shape, [Parameter(Mandatory)][hashtable]$Ctx, [bool]$Expand = $false, [int]$Depth = 0)
    $mark = $script:TcpkManagedMark
    if ($null -eq $Shape -or $Depth -gt 24) { $Ctx.Unk = $true; return $mark }
    $v = "$($Shape.V)"
    $kid = { param($I) Get-TcpkManagedShapeText -Shape @($Shape.C)[$I] -Ctx $Ctx -Expand $Expand -Depth ($Depth + 1) }
    switch ("$($Shape.K)") {
        'literal' { if ($v.Contains('%') -and -not $Expand) { $Ctx.Pct = $true }; return $v }
        'combine' {
            $out = ''
            for ($i = 0; $i -lt @($Shape.C).Count; $i++) {
                $t = & $kid $i
                if ($t -eq '') { continue }
                if (Test-TcpkManagedRooted $t) { $out = $t; continue }
                if ($out -and -not ($out.EndsWith('\') -or $out.EndsWith('/') -or $out.EndsWith(':'))) { $out += '\' }
                $out += $t
            }
            return $out
        }
        'concat' { return (@(for ($i = 0; $i -lt @($Shape.C).Count; $i++) { & $kid $i }) -join '') }
        'expand' { return (Get-TcpkManagedShapeText -Shape @($Shape.C)[0] -Ctx $Ctx -Expand $true -Depth ($Depth + 1)) }
        'dirinfo' { return (& $kid 0) }
        'parent' {
            $t = & $kid 0
            $i = $t.LastIndexOfAny([char[]]@('\', '/'))
            if ($i -lt 0) { if ($t.Contains($mark)) { return $mark }; return '' }
            $p = $t.Substring(0, $i)
            if ($p -match '^[A-Za-z]:$') { $p += '\' }
            return $p
        }
        'leaf' {
            $t = & $kid 0
            return $t.Substring($t.LastIndexOfAny([char[]]@('\', '/')) + 1)
        }
        'appbase' {
            if ($Ctx.AppDir) { return ("$($Ctx.AppDir)".TrimEnd('\', '/') + '\') }
            $Ctx.Unk = $true; $Ctx.Why.Add('the directory of the program is not known'); return $mark
        }
        'appexe' {
            if ($Ctx.AppExe) { return "$($Ctx.AppExe)" }
            $Ctx.Unk = $true; $Ctx.Why.Add('the program is not known'); return $mark
        }
        'asmfile' { return "$($Ctx.AsmFile)" }
        'cwd' { $Ctx.Why.Add('the current directory'); return '.' }
        'folder' {
            $n = -1
            [void][int]::TryParse($v, [ref]$n)
            if ($script:TcpkSpecialFolderMachine.ContainsKey($n)) { return $script:TcpkSpecialFolderMachine[$n] }
            if ($script:TcpkSpecialFolderUser -contains $n) { return '%USERPROFILE%' }
            $Ctx.Unk = $true; $Ctx.Why.Add("special folder $v"); return $mark
        }
        'env' { return "%$v%" }
        'temp' { return '%TEMP%\' }
        { $_ -eq 'tempfile' -or $_ -eq 'random' } { $Ctx.Rand = $true; return $mark }
        'config' {
            if ($null -eq $Ctx.Config) { $Ctx.Unk = $true; $Ctx.Why.Add("appSettings key '$v' (no configuration file found)"); return $mark }
            if (-not $Ctx.Config.Ok) {
                $Ctx.Unk = $true; $Ctx.Unread = "$($Ctx.Config.File) ($($Ctx.Config.Error))"
                $Ctx.Why.Add("appSettings key '$v' ($($Ctx.Config.File) not read: $($Ctx.Config.Error))"); return $mark
            }
            if (-not $Ctx.Config.Values.ContainsKey($v)) { $Ctx.Unk = $true; $Ctx.Why.Add("appSettings key '$v' is not set in $($Ctx.Config.File)"); return $mark }
            $val = "$($Ctx.Config.Values[$v])"
            $Ctx.Keys.Add("$v=$val")
            if ($val.Contains('%') -and -not $Expand) { $Ctx.Pct = $true }
            return $val
        }
        default { $Ctx.Unk = $true; $Ctx.Why.Add("$($Shape.K) $v".Trim()); return $mark }
    }
}

# '/' to '\', '.' and '..' segments resolved, doubled separators dropped. A drive root keeps its '\'.
function ConvertTo-TcpkManagedNormalPath {
    param([AllowEmptyString()][string]$Text)
    $t = $Text.Replace('/', '\')
    $unc = $t.StartsWith('\\')
    $keep = 1; if ($unc) { $keep = 4 }
    $out = New-Object 'System.Collections.Generic.List[string]'
    $segs = $t.Split('\')
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $s = $segs[$i]
        if ($s -eq '' -and -not ($i -eq 0 -or ($unc -and $i -eq 1))) { continue }
        if ($s -eq '.' -and $i -gt 0) { continue }
        if ($s -eq '..') { if ($out.Count -gt $keep) { $out.RemoveAt($out.Count - 1) }; continue }
        $out.Add($s)
    }
    $r = $out -join '\'
    if ($r -match '^[A-Za-z]:$') { $r += '\' }
    return $r
}

# A path shape resolved for one program.
#   -Ctx  AppDir, AppExe, AsmFile, Config (Get-TcpkManagedAppSettings), Root (the audited tree),
#         Bitness, TempRoot (the temp directory to assume, '' for the account's own), RelBase (the
#         directory a relative result is taken from, '' when the current directory decides)
# Returns [pscustomobject]@{ State; Path; Text; Prefix; Why; Keys; Temp; Ambient }:
#   State  path      a full local path
#          partial   a full local path whose part from Prefix on the IL does not give
#          in-tree   inside the audited tree
#          per-user  in the profile or the temp directory of the account that runs the program
#          random    a name made new on every run
#          relative  the current directory decides it
#          network   on a share or a URL: never opened
#          unknown   not rebuilt; Why says what is missing
#   Temp   the path is under the temp directory
#   Unread the configuration file a key was to come from, when it could not be read
function Resolve-TcpkManagedLoadPath {
    [CmdletBinding()]
    param($Shape, [Parameter(Mandatory)][hashtable]$Ctx)
    $c = @{ AppDir = $Ctx.AppDir; AppExe = $Ctx.AppExe; AsmFile = $Ctx.AsmFile; Config = $Ctx.Config; Unread = ''
        Unk = $false; Rand = $false; Pct = $false; Keys = (New-Object 'System.Collections.Generic.List[string]'); Why = (New-Object 'System.Collections.Generic.List[string]') }
    $text = Get-TcpkManagedShapeText -Shape $Shape -Ctx $c
    $res = [pscustomobject]@{ State = 'unknown'; Path = ''; Text = $text; Prefix = ''; Why = ''; Keys = $c.Keys.ToArray(); Temp = $false; Ambient = $false; Unread = "$($c.Unread)" }
    $res.Why = (@($c.Why | Select-Object -Unique) -join ', ')
    if ($c.Rand) { $res.State = 'random'; $res.Why = 'a name made new on every run'; return $res }
    if ($c.Pct) { $res.Why = 'a % in a path the program does not expand'; return $res }
    if ($c.Why -contains 'the current directory') { $res.State = 'relative'; return $res }
    # Nothing is known about where a path starts when its first part is the unknown one.
    if ($c.Unk -and -not (Test-TcpkManagedRooted $text)) { return $res }
    $res.Temp = ($text -match '%(TEMP|TMP)%')
    $over = @{}
    if ($res.Temp) {
        if (-not $Ctx.TempRoot) { $res.State = 'per-user'; $res.Why = 'the temp directory of the account that runs the program'; return $res }
        $over['TEMP'] = "$($Ctx.TempRoot)"; $over['TMP'] = "$($Ctx.TempRoot)"
    }
    $bits = '64'; if ("$($Ctx.Bitness)" -eq '32') { $bits = '32' }
    $x = Expand-TcpkLoaderEnvString -Value $text -Identity 'system' -Bitness $bits -Overrides $over
    if (-not $x.Complete) {
        $user = @($x.Unresolved | Where-Object { (Get-TcpkEnvVarClass -Name $_) -eq 'identity-dependent' })
        if ($user.Count) { $res.State = 'per-user'; $res.Why = "%$($user[0])% is the profile of the account that runs the program"; return $res }
        $res.Why = "%$(@($x.Unresolved)[0])% is not defined on this host"
        return $res
    }
    $res.Ambient = [bool]$x.UsedAmbient
    $p = $x.Value
    # A URL before the separators are turned round, which would make it look relative.
    if ($p -match '^[A-Za-z][A-Za-z0-9+.-]+://') { $res.Path = $p; $res.State = 'network'; $res.Why = 'a share or a URL'; return $res }
    if ($Ctx.RelBase -and -not (Test-TcpkManagedRooted $p)) { $p = "$($Ctx.RelBase)".TrimEnd('\', '/') + '\' + $p }
    $p = ConvertTo-TcpkManagedNormalPath $p
    $res.Path = $p
    $rk = ConvertTo-TcpkLoaderKey $Ctx.Root
    $pk = ConvertTo-TcpkLoaderKey ($p.Replace($script:TcpkManagedMark, 'x'))
    if ($rk -and $pk -and ($pk -eq $rk -or $pk.StartsWith("$rk\", [System.StringComparison]::Ordinal))) { $res.State = 'in-tree'; return $res }
    if ($p -match '^\\\\' -or $p -match '^[A-Za-z][A-Za-z0-9+.-]+://') { $res.State = 'network'; $res.Why = 'a share or a URL'; return $res }
    if ($p -notmatch '^[A-Za-z]:\\') { $res.State = 'relative'; $res.Why = 'no root: the current directory decides it'; return $res }
    if ($p.Contains($script:TcpkManagedMark)) {
        $segs = $p.Split('\')
        $n = 0
        while ($n -lt $segs.Count -and -not $segs[$n].Contains($script:TcpkManagedMark)) { $n++ }
        $res.Prefix = ConvertTo-TcpkManagedNormalPath (($segs | Select-Object -First $n) -join '\')
        $res.State = 'partial'
        if (-not $res.Why) { $res.Why = 'part of the path is computed' }
        return $res
    }
    $res.State = 'path'
    return $res
}

# Can a standard user decide what a load from this path gets?
#   -Kind file  the file the path names: replaced, or created when it does not exist
#   -Kind dir   a new file in the directory, created with the directory when that is missing
#   -Leaf       for dir: the name of the file to ask about (from the search pattern)
# Paths on a share, a missing drive or an unpacked copy are not opened; they go to -Open. Returns
# $null when a standard user can do nothing there, else { Item; State; Dir; Who; Tokens; Text; Stock }.
function Get-TcpkManagedPlantFacts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('file', 'dir')][string]$Kind = 'file', [string]$Leaf = 'tcpk-probe.dll',
        [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $dir = $Path
    if ($Kind -eq 'file') { $dir = Get-TcpkWinPathDir $Path }
    $bar = Get-TcpkDllDirBar -Dir $dir
    if ($bar) { $Open.Add("$Path ($bar, not opened)"); return $null }
    if ($Kind -eq 'file') {
        $f = Get-TcpkStartedFileFacts -Path $Path -What 'a file a .NET program loads' -Open $Open
        if (-not $f) { return $null }
        return [pscustomobject]@{ Item = 'file'; State = $f.State; Dir = $f.Dir; Who = $f.Who; Tokens = @($f.Tokens); Text = $f.Text; Stock = $f.Stock }
    }
    $probe = "$($Path.TrimEnd('\'))\$Leaf"
    $f = Get-TcpkStartedFileFacts -Path $probe -What 'a directory a .NET program loads every file of' -Open $Open
    if (-not $f) { return $null }
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $tok.Add('item=dir')
    $state = 'accepts-files'
    if (@($f.Tokens | Where-Object { $_ -like 'creatable-under=*' }).Count) { $state = 'creatable' }
    $tok.Add("dir=$state")
    foreach ($t in @($f.Tokens)) { if ($t -notlike 'item=*' -and $t -notlike 'file=*') { $tok.Add($t) } }
    $text = "A standard user can add a file to ${Path}: $($f.Who)."
    if ($state -eq 'creatable') { $text = "The directory does not exist, and a standard user can create it: $($f.Who)." }
    if ($f.State -eq 'replaceable') { $text = "A standard user can put a file named $Leaf in ${Path}: $($f.Who)." }
    return [pscustomobject]@{ Item = 'dir'; State = $state; Dir = $Path; Who = $f.Who; Tokens = $tok.ToArray(); Text = $text; Stock = $f.Stock }
}

# Who runs an assembly: the Get-TcpkDotLocalLoader records of its programs, merged. Extra is added to
# HostToken (programs:unknown when no program was found), which makes the lookup incomplete.
function Join-TcpkManagedLoaders {
    param([AllowEmptyCollection()][object[]]$Loaders, [string]$Extra = '')
    $all = @($Loaders | Where-Object { $_ })
    $ctx = @(foreach ($l in $all) { @($l.Contexts) | Where-Object { $_ } })
    $hostTok = "$(@($all | ForEach-Object { "$($_.HostToken)" } | Where-Object { $_ } | Select-Object -First 1))"
    $inc = @($all | Where-Object { -not (Test-TcpkLoaderLookupComplete -Loader $_) })
    if ($inc.Count) { $hostTok = "$($inc[0].HostToken)" }
    if (-not $hostTok) { $hostTok = 'services:not-evaluated,tasks:not-evaluated,service-dlls:not-evaluated,com:not-evaluated' }
    if ($Extra) { $hostTok = "$hostTok,$Extra" }
    $sum = New-TcpkLoaderSummary -Contexts $ctx -HostToken $hostTok
    $sure = (@($all | Where-Object { $_.Sure -and $_.Class -eq $sum.Class }).Count -gt 0)
    return ($sum | Add-Member -NotePropertyName Sure -NotePropertyValue $sure -PassThru)
}

# Severity, confidence and Evidence tokens for a load path a standard user can plant in.
#   -Sure   every fact behind the path is measured: the IL gives the value at the call, the program
#           that runs the assembly was found, and the path depends on nothing assumed
#   -Stock  the plant rests on permissions Windows sets in that place by default
# A privileged program gives HIGH (Confirmed (IL) with boundary=true when it and the path are sure).
# Without one: stock permissions give no finding; an incomplete lookup gives HIGH Inferred with
# loader-lookup=incomplete; a complete one gives MEDIUM, because the place is shared by every user and
# whoever starts the program runs what another user put there. Returns $null for no finding.
function Get-TcpkManagedLoadGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [bool]$Sure = $false, [bool]$Stock = $false)
    $ev = "loader=$($Loader.Token); loader-class=$($Loader.Class); loader-host=$($Loader.HostToken)"
    $note = Format-TcpkLoaderText -Loader $Loader
    $g = [pscustomobject]@{ Severity = 'HIGH'; Confidence = 'Inferred'; Evidence = $ev; Note = $note }
    if ($Loader.Privileged) {
        if ($Sure -and $Loader.Sure) { $g.Confidence = 'Confirmed (IL)'; $g.Evidence = "$ev; boundary=true" }
        else { $g.Note = Format-TcpkLoaderText -Loader $Loader -Lead }
        return $g
    }
    if ($Stock) { return $null }
    if (-not (Test-TcpkLoaderLookupComplete -Loader $Loader)) {
        $g.Evidence = "$ev; loader-lookup=incomplete"
        $g.Note = "$note Severity stays HIGH for that reason, as a lead."
        return $g
    }
    $g.Severity = 'MEDIUM'
    if ($Sure) { $g.Confidence = 'Confirmed (IL)' }
    $g.Note = "$note The place is shared by every account of the machine, so another user can put the file there."
    return $g
}

# Probe file name for a search pattern: '*.dll' -> 'tcpk-probe.dll', 'Acme.*.dll' -> 'Acme.tcpk-probe.dll'.
function Get-TcpkManagedProbeLeaf {
    param([AllowEmptyString()][string]$Pattern)
    $p = "$Pattern"
    if (-not $p -or $p.IndexOfAny([char[]]'{}<>|"\/:') -ge 0) { return 'tcpk-probe.dll' }
    $p = $p.Replace('*', 'tcpk-probe').Replace('?', 'x')
    if (-not $p.Contains('.')) { $p = "$p.dll" }
    return $p
}

# The programs that run an assembly, each with what a path of the assembly depends on.
# Returns [pscustomobject]@{ Known; Programs = @({ Exe; AppDir; Config; Loader }) }. Known $false:
# no program was found (the directory of the assembly is then assumed as the base directory and the
# lookup counts as incomplete), or the assembly is an unpacked copy whose program is elsewhere.
#   -Loaders  cache: program key -> loader, shared by the assemblies of one audit run
function Get-TcpkManagedRunners {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AsmPath, [Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][hashtable]$Loaders, [int]$MaxPrograms = 16)
    $who = {
        param([string]$P)
        $k = ConvertTo-TcpkLoaderKey $P
        if (-not $Loaders.ContainsKey($k)) { $Loaders[$k] = Get-TcpkDotLocalLoader -Path $P -Root $Root }
        return $Loaders[$k]
    }
    if (Test-TcpkInExtractDir $AsmPath) {
        $l = Join-TcpkManagedLoaders -Loaders @() -Extra 'programs:unknown'
        return [pscustomobject]@{ Known = $false; Programs = @([pscustomobject]@{ Exe = ''; AppDir = ''; Config = $null; Loader = $l }) }
    }
    $hp = Get-TcpkManagedHostPrograms -AsmPath $AsmPath -Name "$($Info.Name)" -EntryPoint ([bool]$Info.EntryPoint)
    if (-not @($hp.Paths).Count) {
        Write-Verbose "Get-TcpkManagedRunners: no program found for $AsmPath ($($hp.Why))"
        $l = Join-TcpkManagedLoaders -Loaders @(& $who $AsmPath) -Extra 'programs:unknown'
        return [pscustomobject]@{ Known = $false; Programs = @([pscustomobject]@{ Exe = ''; AppDir = [System.IO.Path]::GetDirectoryName($AsmPath); Config = $null; Loader = $l }) }
    }
    $paths = @($hp.Paths)
    if ($paths.Count -gt $MaxPrograms) {
        Write-Verbose "Get-TcpkManagedRunners: $($paths.Count) programs load $AsmPath; only the first $MaxPrograms are read"
        $paths = @($paths | Select-Object -First $MaxPrograms)
        $hp.Known = $false
    }
    $progs = @(foreach ($p in $paths) {
        $cfg = $null
        $cp = Get-TcpkManagedConfigPath -Program $p
        if ($cp) { $cfg = Get-TcpkManagedAppSettings -ConfigPath $cp }
        $l = & $who $p
        if (-not $hp.Known) { $l = Join-TcpkManagedLoaders -Loaders @($l) -Extra 'programs:capped' }
        [pscustomobject]@{ Exe = $p; AppDir = (Get-TcpkWinPathDir $p); Config = $cfg; Loader = $l }
    })
    return [pscustomobject]@{ Known = [bool]$hp.Known; Programs = $progs }
}

# Costura unpacks each costura32.* / costura64.* resource to %TEMP%\Costura\<checksum>\32|64\<name>
# and loads it from there. One site per resource, in the shape Get-TcpkManagedLoadSites gives.
function New-TcpkCosturaSite {
    param([Parameter(Mandatory)][string]$Entry, [string]$Asm = '')
    $bits = $Entry.Split('\')[0]
    $name = $Entry.Substring($bits.Length + 1)
    $shape = New-TcpkIlShape 'combine' '' @((New-TcpkIlShape 'temp'), (New-TcpkIlShape 'literal' 'Costura'), (New-TcpkIlShape 'dynamic' 'checksum of the build'),
        (New-TcpkIlShape 'literal' $bits), (New-TcpkIlShape 'literal' $name))
    [pscustomobject]@{ Kind = 'native'; Api = 'Costura'; Key = ''; Type = 'Costura.AssemblyLoader'; Method = 'resource'; MethodKey = ''; Token = ''
        Shape = $shape; Text = (Format-TcpkIlShape $shape); Pattern = ''; Via = 'costura'; Verify = '' }
}

# What one load call of an assembly means on this host, for each program that runs the assembly.
# Returns [pscustomobject]@{ Line; Hits }: Line one inventory line ('Api text -> what it resolves to'),
# Hits @({ Rule; Path; Item; Facts; Grade; Program; Res }) for the places a standard user can plant in.
#   -Writes  the write sites of the assembly (Get-TcpkManagedLoadSites Kind write)
#   -Facts   cache: path|kind|leaf -> Get-TcpkManagedPlantFacts result, or $false for none
function Get-TcpkManagedSiteVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Site, [AllowNull()]$Runners, [Parameter(Mandatory)][string]$AsmPath, [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][hashtable]$Facts, [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [switch]$OnWindows)
    $head = "$($Site.Api) $($Site.Text)".Trim()
    if ($Site.Kind -eq 'dir') { $head = "$head|$($Site.Pattern) (via=$($Site.Via))" }
    $out = [pscustomobject]@{ Line = $head; Hits = @() }
    switch ("$($Site.Kind)") {
        'handler'    { $out.Line = "$($Site.Api): a resolver is registered"; return $out }
        'bytes'      { $out.Line = "$($Site.Api): bytes or an assembly name, no path"; return $out }
        'native-dir' { $out.Line = "$head -> a directory added to the DLL search (graded by the DLL search checks)"; return $out }
    }
    if (-not $OnWindows -or -not $Runners) { return $out }
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $fixed = Get-TcpkMachineFixedEnv
    $sysTemp = ''
    if ($fixed.Ok -and $fixed.Values['SystemRoot']) { $sysTemp = "$($fixed.Values['SystemRoot'])".TrimEnd('\') + '\Temp' }
    foreach ($prog in @($Runners.Programs)) {
        $ldr = $prog.Loader
        $temp = ''
        if ($ldr.Class -eq 'system' -or (-not $ldr.Privileged -and -not (Test-TcpkLoaderLookupComplete -Loader $ldr))) { $temp = $sysTemp }
        $ctx = @{ AppDir = $prog.AppDir; AppExe = $prog.Exe; AsmFile = $AsmPath; Config = $prog.Config; Root = $Root; Bitness = '64'; TempRoot = $temp; RelBase = '' }
        if ($Site.Via -eq 'catalog') { $ctx.RelBase = $prog.AppDir }
        $res = Resolve-TcpkManagedLoadPath -Shape $Site.Shape -Ctx $ctx
        if ($res.Unread) { $Open.Add("appSettings of $($res.Unread)") }
        $rule = ''
        if ($res.Temp) { $rule = 'dllload.temp-extract' }
        elseif ($Site.Kind -eq 'file') { $rule = 'dllload.managed-path-plantable' }
        elseif ($Site.Kind -eq 'dir') { $rule = 'dllload.plugin-dir-plantable' }
        $ok = ($res.State -eq 'path' -or ($res.State -eq 'partial' -and $res.Temp))
        if (-not $rule -and $ok) { $notes.Add("$($res.Path) (a native DLL by full path: graded by the P/Invoke checks)"); continue }
        if (-not $ok) {
            if ($res.State -eq 'network') { $Open.Add("$($res.Path) (a share or a URL, not opened)") }
            $t = "$($res.State)"
            if ($res.Path -and $res.State -ne 'unknown') { $t = "$($res.Path) ($t)" }
            if ($res.Why) { $t = "${t}: $($res.Why)" }
            $notes.Add($t)
            continue
        }
        $kind = 'file'; $leaf = 'tcpk-probe.dll'; $at = $res.Path
        if ($Site.Kind -eq 'dir') { $kind = 'dir'; $leaf = Get-TcpkManagedProbeLeaf $Site.Pattern }
        if ($res.State -eq 'partial') { $kind = 'dir'; $at = $res.Prefix; $leaf = 'tcpk-probe\' + (Get-TcpkWinPathLeaf $res.Path).Replace($script:TcpkManagedMark, 'x') }
        $fk = "$(ConvertTo-TcpkLoaderKey $at)|$kind|$leaf"
        if (-not $Facts.ContainsKey($fk)) {
            $f = Get-TcpkManagedPlantFacts -Path $at -Kind $kind -Leaf $leaf -Open $Open
            if ($f) { $Facts[$fk] = $f } else { $Facts[$fk] = $false }
        }
        $f = $Facts[$fk]
        if (-not $f) { $notes.Add("$at (no standard-user write measured)"); continue }
        $sure = (@('direct', 'element', 'catalog') -contains "$($Site.Via)") -and -not $Site.Verify -and [bool]$Runners.Known -and
            -not $res.Ambient -and $res.State -eq 'path' -and -not $res.Temp
        $g = Get-TcpkManagedLoadGrade -Loader $ldr -Sure $sure -Stock ([bool]$f.Stock)
        if (-not $g) { $notes.Add("$at (permissions Windows sets there by default; no privileged program runs it)"); continue }
        $notes.Add("$at ($($f.Item) a standard user can write)")
        $hits.Add([pscustomobject]@{ Rule = $rule; Path = $at; Item = $f.Item; Facts = $f; Grade = $g; Program = $prog.Exe; Res = $res })
    }
    if ($notes.Count) { $out.Line = "$head -> $(@($notes | Select-Object -Unique) -join ', ')" }
    $out.Hits = $hits.ToArray()
    return $out
}

# One dllload.* finding from the strongest record of a path (Get-TcpkManagedSiteVerdicts Hits plus
# Site, Pe and Write).
function Write-TcpkManagedLoadFinding {
    param([Parameter(Mandatory)]$Hit)
    $s = $Hit.Site; $f = $Hit.Facts; $g = $Hit.Grade
    $asm = [System.IO.Path]::GetFileName($Hit.Pe)
    $at = "$($s.Type)::$($s.Method)"; if ($s.Token) { $at = "$at ($($s.Token))" }
    $tok = New-Object 'System.Collections.Generic.List[string]'
    foreach ($t in @($f.Tokens)) { $tok.Add($t) }
    $tok.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $f.Dir)")
    $tok.Add("api=$($s.Api)"); $tok.Add("site=$(ConvertTo-TcpkEvidenceText $at)"); $tok.Add("via=$($s.Via)")
    $tok.Add("path-shape=$(ConvertTo-TcpkEvidenceText $s.Text)")
    if ($s.Pattern) { $tok.Add("pattern=$(ConvertTo-TcpkEvidenceText $s.Pattern)") }
    foreach ($kv in @($Hit.Res.Keys)) { $tok.Add("config-key=$(ConvertTo-TcpkEvidenceText $kv)") }
    if ($Hit.Program) { $tok.Add("program=$(ConvertTo-TcpkEvidenceText $Hit.Program)") } else { $tok.Add('program=not-found') }
    if ($s.Verify) { $tok.Add("verify-call=$($s.Verify)") }
    $tok.Add($g.Evidence)
    $tail = ''
    if ($s.Verify) { $tail = " The loading method, or one it calls, uses $($s.Verify) on a file first; whether that check holds for this load was not measured, so the finding is a lead." }
    if (-not $Hit.Program) { $tail = "$tail No program in the directory of $asm references it, so the base directory of the program is assumed to be that directory." }
    if ($f.Stock) { $tail = "$tail$($f.Stock)" }
    switch ($Hit.Rule) {
        'dllload.managed-path-plantable' {
            $title = "Non-admin can plant $($Hit.Path), which $asm loads with $($s.Api)"
            $what = "$asm loads $($Hit.Path) with $($s.Api) in $at. $($f.Text) The file is loaded into the process as code."
            $fix = 'Load assemblies only from the application directory, or give the directory an ACL that lets only administrators and SYSTEM write.'
            $dim = 'managed-load-path-write'; $cwe = @('CWE-427', 'CWE-732')
        }
        'dllload.plugin-dir-plantable' {
            $how = 'lists the files of the directory and loads each one'
            if ($s.Via -eq 'catalog') { $how = 'reads the directory with a MEF DirectoryCatalog, which loads every matching file' }
            if ($s.Via -eq 'cooccur') { $how = 'lists the files of the directory and calls a load API in the same method; the IL does not show that the listed files reach the call, so this is a lead' }
            $title = "Non-admin can add code to $($Hit.Path), which $asm loads every $($s.Pattern) from"
            # The IL does not tie the listing to the load: the title says only what was read.
            if ($s.Via -eq 'cooccur') { $title = "Non-admin can add files to $($Hit.Path), which $asm lists in a method that also loads code" }
            $what = "$asm $how ($($s.Api) in $at, pattern $($s.Pattern)). $($f.Text)"
            $fix = 'Keep plugin directories under the application directory, or give the directory an ACL that lets only administrators and SYSTEM write. Check the signature of a plugin before it is loaded.'
            $dim = 'plugin-dir-plant'; $cwe = @('CWE-427', 'CWE-732')
        }
        default {
            $made = 'no write of that path was found in the IL'
            if ($Hit.Write.Count) { $made = "the program writes it there first ($($Hit.Write[0].Api) in $($Hit.Write[0].Type)::$($Hit.Write[0].Method))" }
            if ($s.Via -eq 'costura') { $made = 'Costura unpacks it there from a resource of the assembly' }
            $title = "Non-admin can plant the DLL $asm loads from the SYSTEM temp directory"
            $what = ("$asm loads $($s.Text) ($($s.Api)); $made. For a program that runs as LocalSystem the temp directory is " +
                "%SystemRoot%\Temp with GetTempPath, and %SystemRoot%\SystemTemp, which standard users cannot write, where the runtime " +
                "calls GetTempPath2; which one applies was not measured. $($f.Text) A file a standard user puts there first, or " +
                'replaces between the write and the load, is loaded instead.')
            $fix = 'Do not load code from a temp directory. Unpack native DLLs into the application directory at install time, or into a directory that only the account of the program can write.'
            $dim = 'temp-extract-plant'; $cwe = @('CWE-377', 'CWE-427')
        }
    }
    $basis = 'Inferred'
    if ($g.Confidence -like 'Confirmed*') { $basis = 'Measured' }
    New-TcpkFinding -Module 'static' -RuleId $Hit.Rule -Severity $g.Severity -Confidence $g.Confidence `
        -Title $title -File $Hit.Pe -Evidence ($tok -join '; ') -Cwe $cwe -AttributionBasis 'established-code' `
        -Subject $Hit.Path -Dimension $dim -ObsValue "$($f.State)" -Basis $basis `
        -Description "$what $($g.Note)$tail" -Fix $fix
}
