#requires -Version 5.1
# Where an embedded Lua runtime of the target looks for the modules a script requires. Used by
# Test-TcpkInterpreterNativePaths. No findings are created here; nothing is loaded or run.
#
#   Get-TcpkLuaBuild          the search templates and variable names compiled into one file
#   Get-TcpkLuaRequires       module names the shipped .lua files require
#   Get-TcpkLuaSearchEntries  the templates in search order, after the environment variables
#   Resolve-TcpkLuaEntry      one template for one module name and one program
#
# LOADER FACTS (Lua reference manual, package.path / package.cpath / package.searchers, and the
# loadlib.c / luaconf.h sources; not measured by running Lua):
#   - require(name) asks the searchers in order: preload, package.path for a Lua file, package.cpath
#     for a C library, then the all-in-one loader. Each template is tried in order with '?'
#     replaced by the name, its dots turned into '\'; the first file that can be opened is taken,
#     and a C library is loaded (its DllMain runs) before the entry function is looked for.
#   - The default templates are compiled in (luaconf.h LUA_PATH_DEFAULT, LUA_CPATH_DEFAULT) and are
#     read from the file here. On Windows '!' in a template is replaced by the folder of the
#     program (GetModuleFileName of the exe, not of the Lua DLL). '.\' is the current directory.
#   - LUA_PATH_5_x / LUA_CPATH_5_x (5.2 and later) or else LUA_PATH / LUA_CPATH replace the
#     compiled default; ';;' in them stands for the default. Lua 5.1 and LuaJIT read only the
#     plain names. 5.4 builds the versioned name at run time ('%s%s' with "_5_4"), so it is not a
#     string in the file: the version comes from the LUA_VERSION text ('Lua 5.4', 'LuaJIT 2.1').
#   - The program can set package.path or package.cpath itself; that is not seen here, so every
#     claim is a lead.
#   - The SCM starts a service in %SystemRoot%\System32; a task starts in its 'Start in' folder.
$script:TcpkLuaNames = @('lua*.dll', 'luajit*.dll')
$script:TcpkLuaScanCap = 300      # other programs and libraries read for a static Lua
$script:TcpkLuaStaticMin = 128KB  # smallest program read for a static Lua
$script:TcpkLuaLibCap = 32        # files that carry Lua whose programs are judged

# Is a text a Lua search template list? Every entry holds '?' (or is loadall.dll), and at least
# one is relative to the program ('!') or the current directory ('.').
function Test-TcpkLuaTemplate {
    param([string]$Text, [string]$Ext)
    $parts = @($Text.Split([char]';') | Where-Object { $_ })
    if (-not $parts.Count) { return $false }
    $has = $false
    foreach ($p in $parts) {
        if ($p.IndexOf('?') -lt 0 -and $p -notlike '*loadall.dll') { return $false }
        if ($p.EndsWith("?$Ext", [System.StringComparison]::OrdinalIgnoreCase)) { $has = $true }
    }
    if (-not $has) { return $false }
    return (@($parts | Where-Object { $_.StartsWith('!') -or $_.StartsWith('.') }).Count -gt 0)
}

# The search templates and variable names one file carries, from its narrow text (they are ASCII).
# Returns [pscustomobject]@{ Found; CPath; LPath; CEnv = string[]; LEnv = string[]; Version; Note }.
# CEnv and LEnv in the order Lua reads them (versioned name first).
function Get-TcpkLuaBuild {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $st = @{ Stop = $false; C = @(); L = @(); Env = @(); Ver = @() }
    Invoke-TcpkOnFileText -Path $Path -State $st -Utf8Only -OnText {
        param($Text, $Src, $S)
        if (-not $Text -or ($Text.IndexOf('?.dll', [System.StringComparison]::Ordinal) -lt 0 -and $Text.IndexOf('?.lua', [System.StringComparison]::Ordinal) -lt 0)) { return }
        foreach ($m in [regex]::Matches($Text, '[\x21-\x7e]*\?\.(?:dll|lua)[\x21-\x7e]*')) {
            $v = $m.Value
            if (Test-TcpkLuaTemplate -Text $v -Ext '.dll') { $S.C += $v }
            elseif (Test-TcpkLuaTemplate -Text $v -Ext '.lua') { $S.L += $v }
        }
        foreach ($m in [regex]::Matches($Text, '(?<![A-Za-z])Lua(JIT)? (\d\.\d+)')) { $S.Ver += ($m.Groups[1].Value + ' ' + $m.Groups[2].Value) }
    }
    $res = [pscustomobject]@{ Found = $false; CPath = ''; LPath = ''; CEnv = @(); LEnv = @(); Version = ''; Jit = $false; Note = '' }
    $c = @($st.C | Select-Object -Unique)
    $l = @($st.L | Select-Object -Unique)
    if (-not $c.Count -and -not $l.Count) { return $res }
    $res.Found = $true
    if ($c.Count) { $res.CPath = "$($c[0])" }
    if ($l.Count) { $res.LPath = "$($l[0])" }
    if ($c.Count -gt 1 -or $l.Count -gt 1) { $res.Note = 'more than one template text; the first one is used' }
    $res.CEnv = @('LUA_CPATH'); $res.LEnv = @('LUA_PATH')
    $ver = @($st.Ver | Select-Object -Unique)
    if ($ver.Count -ne 1) {
        $res.Note = (@($res.Note, 'Lua version not read from the file; only LUA_PATH and LUA_CPATH are taken as read') | Where-Object { $_ }) -join '; '
        return $res
    }
    $parts = "$($ver[0])".Split(' ')
    $res.Jit = ($parts[0] -eq 'JIT')
    $res.Version = $parts[1]
    if (-not $res.Jit -and $res.Version -match '^5\.([2-9])$') {
        $suffix = '_5_' + $Matches[1]
        $res.CEnv = @("LUA_CPATH$suffix", 'LUA_CPATH'); $res.LEnv = @("LUA_PATH$suffix", 'LUA_PATH')
    }
    return $res
}

# Module names the .lua files among -Files require with a literal name. At most -MaxFiles files of
# at most -MaxBytes each; a cap goes to -Open. Writes unique names.
function Get-TcpkLuaRequires {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Files = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [int]$MaxFiles = 400, [long]$MaxBytes = 1MB, [int]$MaxNames = 64)
    $names = New-Object 'System.Collections.Generic.List[string]'
    $n = 0
    foreach ($f in @($Files | Where-Object { $_ -and $_.Extension -ieq '.lua' })) {
        if (++$n -gt $MaxFiles) { $Open.Add("Lua scripts: more than $MaxFiles, the rest not read for require"); break }
        if ($f.Length -gt $MaxBytes) { Write-Verbose "Get-TcpkLuaRequires: '$($f.FullName)' is larger than $MaxBytes bytes; not read"; continue }
        $text = ''
        try { $text = [System.IO.File]::ReadAllText($f.FullName) } catch { $Open.Add("$($f.FullName) not read: $($_.Exception.Message)"); continue }
        foreach ($m in [regex]::Matches($text, '(?<![\w.:])require\s*\(?\s*(["''])([A-Za-z0-9_][A-Za-z0-9_.\-]{0,99})\1')) {
            $nm = $m.Groups[2].Value
            if (-not $names.Contains($nm)) { $names.Add($nm) }
            if ($names.Count -ge $MaxNames) { $Open.Add("Lua require names: more than $MaxNames, the rest not judged"); return $names.ToArray() }
        }
    }
    $names.ToArray()
}

# The templates in search order for one environment: package.path first (Lua files), then
# package.cpath (C libraries). -Env hashtable name -> value of the process environment.
# Writes { Template; Kind 'lua'|'c'; From 'compiled'|'<variable>' }.
function Get-TcpkLuaSearchEntries {
    param($Build, [hashtable]$Env = @{})
    foreach ($kind in 'lua', 'c') {
        $def = $Build.LPath; $names = @($Build.LEnv)
        if ($kind -eq 'c') { $def = $Build.CPath; $names = @($Build.CEnv) }
        $text = $def; $from = 'compiled'
        foreach ($n in $names) {
            if ($Env.ContainsKey($n) -and "$($Env[$n])") {
                $text = (";" + "$($Env[$n])" + ";").Replace(';;', ";$def;"); $from = $n
                break
            }
        }
        foreach ($t in @("$text".Split([char]';') | Where-Object { "$_".Trim() })) {
            [pscustomobject]@{ Template = "$t".Trim(); Kind = $kind; From = $from }
        }
    }
}

# One template for one module name and one program. '?' is the name with its dots turned into
# '\', '!' the folder of the program, a relative entry is taken from -Cwd. Returns
# [pscustomobject]@{ Path; Base; Problem }: Base is the folder part of the template before the
# name, '..' collapsed, for the finding. Problem when the entry cannot be placed (no -Cwd for a
# relative entry, a variable left in it).
function Resolve-TcpkLuaEntry {
    param([string]$Template, [string]$Name, [string]$ExeDir, [AllowEmptyString()][string]$Cwd = '')
    # Windows takes '/' and '\' alike. Off Windows (tests) the separator of the host is used.
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $t = $Template.Replace('/', '\')
    if ($sep -ne '\') { $t = $t.Replace('\', "$sep") }
    $t = $t.Replace('!', $ExeDir.TrimEnd('\', '/'))
    $q = $t.IndexOf('?')
    $base = $t
    if ($q -ge 0) { $base = $t.Substring(0, $q) } else { $base = [System.IO.Path]::GetDirectoryName($t) }
    $p = $t.Replace('?', $Name.Replace('.', "$sep"))
    if ($p.Contains('%')) { return [pscustomobject]@{ Path = ''; Base = ''; Problem = "'$Template' holds a variable" } }
    if (-not [System.IO.Path]::IsPathRooted($p) -or $p -match '^[A-Za-z]:[^\\/]') {
        if (-not $Cwd) { return [pscustomobject]@{ Path = ''; Base = ''; Problem = 'current directory not known' } }
        $p = [System.IO.Path]::Combine($Cwd, $p)
        $base = [System.IO.Path]::Combine($Cwd, $base)
    }
    return [pscustomobject]@{ Path = (ConvertTo-TcpkLuaPlainPath $p); Base = (ConvertTo-TcpkLuaPlainPath $base.TrimEnd('\', '/')); Problem = '' }
}

# '.' and '..' collapsed as text on Windows (nothing is opened, no 8.3 lookup); off Windows (tests)
# by the runtime.
function ConvertTo-TcpkLuaPlainPath {
    param([AllowEmptyString()][string]$Path)
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { return (ConvertTo-TcpkServiceDllPlainPath -Path $Path) }
    if (-not $Path) { return '' }
    if ($Path.StartsWith('//')) { return '/' + [System.IO.Path]::GetFullPath($Path.Substring(1)) }
    return [System.IO.Path]::GetFullPath($Path)
}
