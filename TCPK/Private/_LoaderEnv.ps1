#requires -Version 5.1
# The environment a loader process sees, read for the target and expanded for the loader's
# identity and bitness. No checks and no findings live here: the environment-driven load checks
# (PYTHONPATH/PYTHONHOME, JAVA_TOOL_OPTIONS and -agentpath, DOTNET_STARTUP_HOOKS, NODE_PATH,
# QT_PLUGIN_PATH, WebView2 and OpenSSL variables, REG_EXPAND_SZ load-point values) call these.
#
# SOURCES, strongest target tie first:
#   launcher  'set NAME=value' lines in a shipped .bat/.cmd and '$env:NAME = ...' in a shipped
#             .ps1. The vendor wrote them, so they are target configuration. %~dp0 and
#             $PSScriptRoot resolve to the script's own directory.
#   service   HKLM\SYSTEM\CurrentControlSet\Services\<name>\Environment (REG_MULTI_SZ,
#             'NAME=value' per string), applied by the service control manager to that service's
#             process (documentation knowledge, not measured on this host). Whether the SCM
#             expands %VAR% inside these strings is not verified, so every service variable
#             carries ExpansionUnverified=$true. The effect on a service that shares a svchost
#             process with others is not verified either.
#   machine   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment. Every process
#             on the host gets it, so it is host state with no tie to the target: Ambient=$true.
#   HKCU\Environment is NOT read: it reaches only that user's own processes, and the scanning
#   user's copy says nothing about the account that runs the target.
#
# EXPANSION (Expand-TcpkLoaderEnvString). Windows expands %VAR% in the loading process's own
# environment, so the scanner's [Environment]::ExpandEnvironmentVariables gives the wrong answer
# whenever the loader is a different account or bitness. Variables fall into four classes:
#   machine-fixed       same value for every process on this host (SystemRoot, windir,
#                       SystemDrive, ProgramData, ALLUSERSPROFILE, PUBLIC, COMPUTERNAME,
#                       ProgramFiles(x86), CommonProgramFiles(x86), ProgramW6432,
#                       CommonProgramW6432). Read from the registry values Windows builds them
#                       from, with the scanner's own environment as fallback.
#   bitness-dependent   ProgramFiles and CommonProgramFiles are the (x86) directories in a
#                       32-bit process on a 64-bit OS; PROCESSOR_ARCHITECTURE is x86 there.
#                       (WOW64 behaviour, documentation knowledge.)
#   identity-dependent  USERPROFILE, APPDATA, LOCALAPPDATA, TEMP, TMP, HOMEDRIVE, HOMEPATH,
#                       USERNAME, OneDrive and the like come from the loading account's profile
#                       and logon. For SYSTEM, a service account, an elevated administrator or
#                       an unknown user they are reported UNRESOLVABLE, never filled in from the
#                       scanning user. Only -Identity current-user resolves them, from the
#                       scanning process's own environment.
#   other               looked up in the target-tied sources, then the machine environment
#                       (marked ambient); undefined otherwise. An undefined %VAR% is left
#                       literal, which is what Windows does.
# %SystemRoot%\System32 expands to the same text for every bitness: file-system redirection to
# SysWOW64 is a separate step (Get-TcpkLoaderViewDir).

$script:TcpkEnvIdentityVars = @(
    'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'HOMEDRIVE', 'HOMEPATH', 'HOMESHARE',
    'USERNAME', 'USERDOMAIN', 'USERDOMAIN_ROAMINGPROFILE', 'USERDNSDOMAIN', 'LOGONSERVER',
    'OneDrive', 'OneDriveConsumer', 'OneDriveCommercial', 'SESSIONNAME', 'CLIENTNAME'
)
$script:TcpkEnvBitnessVars = @('ProgramFiles', 'CommonProgramFiles', 'PROCESSOR_ARCHITECTURE')
$script:TcpkEnvFixedVars = @(
    'SystemRoot', 'windir', 'SystemDrive', 'ProgramData', 'ALLUSERSPROFILE', 'PUBLIC', 'COMPUTERNAME',
    'ProgramFiles(x86)', 'CommonProgramFiles(x86)', 'ProgramW6432', 'CommonProgramW6432'
)
$script:TcpkMachineEnvKey = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$script:TcpkLoaderEnvTtlSec = 300
$script:TcpkLoaderEnvExpandDepth = 8
$script:TcpkLauncherExts = @('.bat', '.cmd', '.ps1')
$script:TcpkMachineEnvCache = $null
$script:TcpkMachineEnvTime  = [datetime]::MinValue
$script:TcpkFixedEnvCache   = $null
$script:TcpkFixedEnvTime    = [datetime]::MinValue

# Forget the cached machine environment and machine-fixed values.
function Clear-TcpkLoaderEnvCache {
    [CmdletBinding()]
    param()
    $script:TcpkMachineEnvCache = $null
    $script:TcpkMachineEnvTime  = [datetime]::MinValue
    $script:TcpkFixedEnvCache   = $null
    $script:TcpkFixedEnvTime    = [datetime]::MinValue
}

# Class of one variable name: 'identity-dependent', 'bitness-dependent', 'machine-fixed' or
# 'other'. Case-insensitive, as Windows variable names are.
function Get-TcpkEnvVarClass {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Name)
    $n = "$Name"
    if ($script:TcpkEnvIdentityVars -contains $n) { return 'identity-dependent' }
    if ($script:TcpkEnvBitnessVars -contains $n) { return 'bitness-dependent' }
    if ($script:TcpkEnvFixedVars -contains $n) { return 'machine-fixed' }
    return 'other'
}

# Variable names referenced as %NAME% in a value, in order of first use, without duplicates.
function Get-TcpkEnvVarReferences {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    if (-not $Value) { return }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($Value, '%([^%\r\n]+)%')) {
        $n = $m.Groups[1].Value
        if ($seen.Add($n)) { $n }
    }
}

# True when the value references a bitness-dependent variable, so a 64-bit and a 32-bit loader
# expand it to different paths.
function Test-TcpkEnvBitnessDependent {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    foreach ($n in @(Get-TcpkEnvVarReferences -Value $Value)) {
        if ((Get-TcpkEnvVarClass -Name $n) -eq 'bitness-dependent') { return $true }
    }
    return $false
}

# Machine-fixed values of this host, from the registry values Windows builds them from:
#   SystemRoot                 HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion  SystemRoot
#   ProgramData, PUBLIC        ...\Windows NT\CurrentVersion\ProfileList  ProgramData, Public
#   Program Files directories  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion (64-bit view)
#                              ProgramW6432Dir / ProgramFilesDir, ProgramFilesDir (x86),
#                              CommonW6432Dir / CommonFilesDir, CommonFilesDir (x86)
# The scanning process's environment is the fallback for each value, and Sources says which
# one was used. Returns [pscustomobject]@{ Ok; Os64; Values; Sources } where Values holds
# SystemRoot, windir, SystemDrive, ProgramData, ALLUSERSPROFILE, PUBLIC, COMPUTERNAME,
# ProgramFiles64, ProgramFiles86, CommonProgramFiles64, CommonProgramFiles86 (a 32-bit OS has
# only the 86 entries). Ok=$false off Windows. Cached for the loader-index lifetime.
function Get-TcpkMachineFixedEnv {
    [CmdletBinding()]
    param([switch]$Refresh)
    $now = [datetime]::UtcNow
    if (-not $Refresh -and $null -ne $script:TcpkFixedEnvCache -and
        ($now - $script:TcpkFixedEnvTime).TotalSeconds -lt $script:TcpkLoaderEnvTtlSec) {
        return $script:TcpkFixedEnvCache
    }
    $vals = @{}
    $srcs = @{}
    $res = [pscustomobject]@{ Ok = $false; Os64 = $true; Values = $vals; Sources = $srcs }
    if (-not (Test-TcpkIsWindows)) { return $res }

    $os64 = [bool](Test-TcpkDllResolveOs64)
    $res.Os64 = $os64
    $nt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cv = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'
    $pl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'

    $regRead = {
        param([string]$K, [string]$N)
        $r = Get-TcpkRegValueRaw -Key $K -Name $N -View '64'
        if ($r.Ok -and $r.Found -and $r.Value -is [string]) { return "$($r.Value)" }
        return ''
    }
    $envRead = {
        param([string]$N)
        try { return "$([Environment]::GetEnvironmentVariable($N, 'Process'))" } catch { return '' }
    }
    $put = {
        param([string]$Name, [string]$RegValue, [string]$EnvName)
        if ($RegValue) { $vals[$Name] = $RegValue; $srcs[$Name] = 'registry'; return }
        if ($EnvName) {
            $e = & $envRead $EnvName
            if ($e) { $vals[$Name] = $e; $srcs[$Name] = 'scanner-env' }
        }
    }

    & $put 'SystemRoot' (& $regRead $nt 'SystemRoot') 'SystemRoot'
    $sr = "$($vals['SystemRoot'])"
    if ($sr) { $vals['windir'] = $sr; $srcs['windir'] = $srcs['SystemRoot'] }
    $drive = ''
    if ($sr -match '^[A-Za-z]:') { $drive = $sr.Substring(0, 2) }
    if ($drive) { $vals['SystemDrive'] = $drive; $srcs['SystemDrive'] = $srcs['SystemRoot'] }
    else { & $put 'SystemDrive' '' 'SystemDrive' }

    # ProfileList stores these as REG_EXPAND_SZ over %SystemDrive%.
    $fixDrive = {
        param([string]$V)
        if (-not $V -or -not $drive) { return $V }
        return [regex]::Replace($V, '(?i)%SystemDrive%', $drive.Replace('$', '$$'))
    }
    & $put 'ProgramData' (& $fixDrive (& $regRead $pl 'ProgramData')) 'ProgramData'
    if ($vals.ContainsKey('ProgramData')) { $vals['ALLUSERSPROFILE'] = $vals['ProgramData']; $srcs['ALLUSERSPROFILE'] = $srcs['ProgramData'] }
    & $put 'PUBLIC' (& $fixDrive (& $regRead $pl 'Public')) 'PUBLIC'
    & $put 'COMPUTERNAME' '' 'COMPUTERNAME'

    if ($os64) {
        $is64Proc = $true
        try { $is64Proc = [Environment]::Is64BitProcess } catch { $is64Proc = $true }
        $pf64Env = 'ProgramW6432'; $cpf64Env = 'CommonProgramW6432'
        if ($is64Proc) { $pf64Env = 'ProgramFiles'; $cpf64Env = 'CommonProgramFiles' }
        $pf64 = & $regRead $cv 'ProgramW6432Dir'
        if (-not $pf64) { $pf64 = & $regRead $cv 'ProgramFilesDir' }
        $cpf64 = & $regRead $cv 'CommonW6432Dir'
        if (-not $cpf64) { $cpf64 = & $regRead $cv 'CommonFilesDir' }
        & $put 'ProgramFiles64' (& $fixDrive $pf64) $pf64Env
        & $put 'CommonProgramFiles64' (& $fixDrive $cpf64) $cpf64Env
        & $put 'ProgramFiles86' (& $fixDrive (& $regRead $cv 'ProgramFilesDir (x86)')) 'ProgramFiles(x86)'
        & $put 'CommonProgramFiles86' (& $fixDrive (& $regRead $cv 'CommonFilesDir (x86)')) 'CommonProgramFiles(x86)'
    } else {
        & $put 'ProgramFiles86' (& $fixDrive (& $regRead $cv 'ProgramFilesDir')) 'ProgramFiles'
        & $put 'CommonProgramFiles86' (& $fixDrive (& $regRead $cv 'CommonFilesDir')) 'CommonProgramFiles'
    }

    $res.Ok = [bool]$vals['SystemRoot']
    $script:TcpkFixedEnvCache = $res
    $script:TcpkFixedEnvTime  = $now
    return $res
}

# Value of a machine-fixed or bitness-dependent variable for a loader of the given bitness,
# '' when this host does not define it for that bitness (or PROCESSOR_ARCHITECTURE for a 64-bit
# loader, which comes from the machine environment instead).
function Get-TcpkFixedEnvValue {
    [CmdletBinding()]
    param([string]$Name, $Fixed, [string]$Bitness = '64')
    if (-not $Fixed -or -not $Fixed.Ok) { return '' }
    $v = $Fixed.Values
    $os64 = [bool]$Fixed.Os64
    $use64 = ($os64 -and $Bitness -ne '32')
    if ($Name -ieq 'ProgramFiles') { if ($use64) { return "$($v['ProgramFiles64'])" } else { return "$($v['ProgramFiles86'])" } }
    if ($Name -ieq 'CommonProgramFiles') { if ($use64) { return "$($v['CommonProgramFiles64'])" } else { return "$($v['CommonProgramFiles86'])" } }
    if ($Name -ieq 'ProgramFiles(x86)') { if ($os64) { return "$($v['ProgramFiles86'])" } else { return '' } }
    if ($Name -ieq 'CommonProgramFiles(x86)') { if ($os64) { return "$($v['CommonProgramFiles86'])" } else { return '' } }
    if ($Name -ieq 'ProgramW6432') { if ($os64) { return "$($v['ProgramFiles64'])" } else { return '' } }
    if ($Name -ieq 'CommonProgramW6432') { if ($os64) { return "$($v['CommonProgramFiles64'])" } else { return '' } }
    if ($Name -ieq 'PROCESSOR_ARCHITECTURE') { if ($os64 -and $Bitness -eq '32') { return 'x86' } else { return '' } }
    return "$($v[$Name])"
}

# One environment variable record, the same shape from every source.
function New-TcpkLoaderEnvVar {
    param(
        [string]$Name, [AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$RawValue,
        [string]$Source, [AllowEmptyString()][string]$Origin, [bool]$Ambient = $false,
        [bool]$Computed = $false, [bool]$ExpansionUnverified = $false
    )
    [pscustomobject]@{
        Name                = $Name
        Value               = $Value
        RawValue            = $RawValue
        Source              = $Source
        Origin              = $Origin
        Ambient             = $Ambient
        Effective           = $false
        Computed            = $Computed
        ExpansionUnverified = $ExpansionUnverified
    }
}

# 'NAME=value' split at the first '='. $null for text with no name ('=C:=C:\' style hidden
# per-drive entries and malformed strings).
function ConvertFrom-TcpkEnvAssignment {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not $Text) { return $null }
    $eq = $Text.IndexOf('=')
    if ($eq -le 0) { return $null }
    [pscustomobject]@{ Name = $Text.Substring(0, $eq); Value = $Text.Substring($eq + 1) }
}

# The machine environment block as stored (unexpanded, with kinds). Host state: every record
# is Ambient=$true. Returns [pscustomobject]@{ Ok; Key; Vars; Error }. Cached for the
# loader-index lifetime.
function Get-TcpkMachineEnvironment {
    [CmdletBinding()]
    param([switch]$Refresh)
    $now = [datetime]::UtcNow
    if (-not $Refresh -and $null -ne $script:TcpkMachineEnvCache -and
        ($now - $script:TcpkMachineEnvTime).TotalSeconds -lt $script:TcpkLoaderEnvTtlSec) {
        return $script:TcpkMachineEnvCache
    }
    $r = Read-TcpkRegKeyRaw -Key $script:TcpkMachineEnvKey -View '64'
    $vars = New-Object 'System.Collections.Generic.List[object]'
    foreach ($v in @($r.Values)) {
        if (-not "$($v.Name)") { continue }
        if ("$($v.Kind)" -ne 'String' -and "$($v.Kind)" -ne 'ExpandString') { continue }
        $vars.Add((New-TcpkLoaderEnvVar -Name "$($v.Name)" -Value "$($v.Value)" -RawValue "$($v.Value)" `
            -Source 'machine' -Origin $script:TcpkMachineEnvKey -Ambient $true))
    }
    $res = [pscustomobject]@{
        Ok    = ([bool]$r.Ok -and [bool]$r.Exists)
        Key   = $script:TcpkMachineEnvKey
        Vars  = $vars.ToArray()
        Error = "$($r.Error)"
    }
    if ($res.Ok) {
        $script:TcpkMachineEnvCache = $res
        $script:TcpkMachineEnvTime  = $now
    }
    return $res
}

# A service's own environment: the REG_MULTI_SZ value 'Environment' under its service key.
# Returns [pscustomobject]@{ Ok; Found; ServiceName; Key; Kind; Vars; Error; Note }.
#   Ok=$false       the registry could not be read (Error says why): not a clean result
#   Found=$false    measured: the service key or the value is absent
#   Kind other than MultiString: reported in Note and not parsed (the SCM is documented to use a
#                   REG_MULTI_SZ value; what it does with another kind is not verified)
# Duplicate names: only the last one is Effective (which one the SCM applies is not verified).
function Get-TcpkServiceEnvironment {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ServiceName)
    $res = [pscustomobject]@{ Ok = $false; Found = $false; ServiceName = "$ServiceName"; Key = ''; Kind = ''; Vars = @(); Error = ''; Note = '' }
    $sn = "$ServiceName".Trim()
    if (-not $sn -or $sn.IndexOfAny([char[]]@('\', '/')) -ge 0) { $res.Error = 'bad-name'; return $res }
    $key = "HKLM\SYSTEM\CurrentControlSet\Services\$sn"
    $res.Key = $key
    $r = Get-TcpkRegValueRaw -Key $key -Name 'Environment' -View '64'
    if (-not $r.Ok) { $res.Error = "$($r.Error)"; return $res }
    $res.Ok = $true
    if (-not $r.KeyExists) { $res.Note = 'service key not found'; return $res }
    if (-not $r.Found) { return $res }
    $res.Found = $true
    $res.Kind = "$($r.Kind)"
    if ($res.Kind -ne 'MultiString') {
        $res.Note = "Environment value is $($res.Kind), not REG_MULTI_SZ; not parsed"
        Write-Verbose "Get-TcpkServiceEnvironment: $($res.Note) for $sn"
        return $res
    }
    $origin = "$key\Environment"
    $vars = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in @($r.Value)) {
        $a = ConvertFrom-TcpkEnvAssignment -Text "$s"
        if (-not $a) { continue }
        $vars.Add((New-TcpkLoaderEnvVar -Name $a.Name -Value $a.Value -RawValue $a.Value -Source 'service' `
            -Origin $origin -ExpansionUnverified $true))
    }
    $last = @{}
    for ($i = 0; $i -lt $vars.Count; $i++) { $last[$vars[$i].Name] = $i }
    foreach ($i in @($last.Values)) { $vars[$i].Effective = $true }
    $res.Vars = $vars.ToArray()
    return $res
}


# =====================================================================================
# Launcher scripts.
# =====================================================================================

# Directory of a script for %~dp0 / $PSScriptRoot, '' when the path cannot be made absolute.
function Get-TcpkScriptDir {
    param([AllowEmptyString()][string]$ScriptPath)
    if (-not $ScriptPath) { return '' }
    try { return [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($ScriptPath)) } catch { return '' }
}

# %~<modifiers>0 for a batch file: f full path, d drive, p path with trailing separator,
# n name, x extension (s, short names, is ignored). No modifier means the full path.
function Get-TcpkBatchArg0 {
    param([string]$ScriptPath, [AllowEmptyString()][string]$Modifiers)
    $full = ''
    try { $full = [System.IO.Path]::GetFullPath($ScriptPath) } catch { return '' }
    $mods = "$Modifiers".ToLowerInvariant().Replace('s', '')
    if (-not $mods -or $mods.Contains('f')) { return $full }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    $dir = [System.IO.Path]::GetDirectoryName($full)
    $root = ''
    try { $root = "$([System.IO.Path]::GetPathRoot($full))" } catch { $root = '' }
    $drive = $root.TrimEnd('\', '/')
    $out = ''
    if ($mods.Contains('d')) { $out += $drive }
    if ($mods.Contains('p')) {
        $p = $dir
        if ($drive -and $p.StartsWith($drive, [System.StringComparison]::OrdinalIgnoreCase)) { $p = $p.Substring($drive.Length) }
        $out += $p.TrimEnd('\', '/') + $sep
    }
    if ($mods.Contains('n')) { $out += [System.IO.Path]::GetFileNameWithoutExtension($full) }
    if ($mods.Contains('x')) { $out += [System.IO.Path]::GetExtension($full) }
    return $out
}

# Substitute what a batch file itself defines into a value: %~dp0 and the other %~?0 forms,
# '%%' -> '%', and %NAME% for a NAME set earlier in the same script (-Known). Anything else
# stays literal as %NAME%, to be expanded later in the loader's environment. A reference to a
# script argument (%1, %~dp1, %*) cannot be resolved statically and sets UsesArgs. -Known is a
# case-insensitive Dictionary[string,string] of the script's earlier assignments.
function Resolve-TcpkBatchValue {
    param([AllowEmptyString()][string]$Value, [string]$ScriptPath, $Known)
    $sb = New-Object System.Text.StringBuilder
    $usesArgs = $false
    $v = "$Value"
    $i = 0
    while ($i -lt $v.Length) {
        $c = $v[$i]
        if ($c -ne '%') { [void]$sb.Append($c); $i++; continue }
        if (($i + 1) -lt $v.Length -and $v[$i + 1] -eq '%') { [void]$sb.Append('%'); $i += 2; continue }
        $tail = $v.Substring($i)
        $m = [regex]::Match($tail, '^%~([A-Za-z]*)([0-9])')
        if ($m.Success) {
            if ($m.Groups[2].Value -eq '0') { [void]$sb.Append((Get-TcpkBatchArg0 -ScriptPath $ScriptPath -Modifiers $m.Groups[1].Value)) }
            else { $usesArgs = $true; [void]$sb.Append($m.Value) }
            $i += $m.Length
            continue
        }
        $m = [regex]::Match($tail, '^%[0-9*]')
        if ($m.Success) { $usesArgs = $true; [void]$sb.Append($m.Value); $i += $m.Length; continue }
        $close = $v.IndexOf('%', $i + 1)
        if ($close -lt 0) { [void]$sb.Append($tail); break }
        $name = $v.Substring($i + 1, $close - $i - 1)
        if ($name -and $Known -and $Known.ContainsKey($name)) { [void]$sb.Append("$($Known[$name])") }
        else { [void]$sb.Append('%' + $name + '%') }
        $i = $close + 1
    }
    [pscustomobject]@{ Resolved = $sb.ToString(); UsesArgs = $usesArgs }
}

# One batch line split into statements at '&', '&&', '|', '||' outside double quotes. A caret
# outside quotes escapes the next character, which is kept and the caret dropped.
function Split-TcpkBatchStatements {
    param([AllowEmptyString()][string]$Line)
    $out = New-Object 'System.Collections.Generic.List[string]'
    $sb = New-Object System.Text.StringBuilder
    $inQ = $false
    $i = 0
    while ($i -lt $Line.Length) {
        $c = $Line[$i]
        if ($c -eq '"') { $inQ = -not $inQ; [void]$sb.Append($c); $i++; continue }
        if (-not $inQ -and $c -eq '^' -and ($i + 1) -lt $Line.Length) { [void]$sb.Append($Line[$i + 1]); $i += 2; continue }
        if (-not $inQ -and ($c -eq '&' -or $c -eq '|')) {
            $out.Add($sb.ToString())
            [void]$sb.Clear()
            $i++
            if ($i -lt $Line.Length -and $Line[$i] -eq $c) { $i++ }
            continue
        }
        [void]$sb.Append($c)
        $i++
    }
    $out.Add($sb.ToString())
    return $out.ToArray()
}

# Index of the first ')' outside double quotes, -1 when none.
function Get-TcpkBatchCloseParen {
    param([AllowEmptyString()][string]$Text)
    $inQ = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        if ($Text[$i] -eq '"') { $inQ = -not $inQ; continue }
        if (-not $inQ -and $Text[$i] -eq ')') { return $i }
    }
    return -1
}

$script:TcpkBatchIfRx  = '^(?i)if\s+(?:/i\s+)?(?:not\s+)?(?:defined\s+\S+|exist\s+(?:"[^"]*"|\S+)|errorlevel\s+\d+|cmdextversion\s+\d+|(?:"[^"]*"|[^\s=]+)\s*==\s*(?:"[^"]*"|\S+)|(?:"[^"]*"|\S+)\s+(?:equ|neq|lss|leq|gtr|geq)\s+(?:"[^"]*"|\S+))\s*'
$script:TcpkBatchForRx = '^(?i)for\s.+?\sdo\s+'

# The set / setx commands inside one batch statement, after the prefixes that can precede them
# on a line: '@', 'if [/i] [not] <condition>', 'for ... do', '(' and ') else ('. Writes
# [pscustomobject]@{ Verb 'set'|'setx'; Body }. Inside a parenthesised block the body ends at
# the first unquoted ')', and an 'else' branch after it is read as well.
function Get-TcpkBatchSetCommands {
    param([AllowEmptyString()][string]$Statement)
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($Statement)
    $guard = 0
    while ($queue.Count -gt 0 -and $guard -lt 16) {
        $guard++
        $t = $queue.Dequeue()
        $paren = 0
        for ($n = 0; $n -lt 32; $n++) {
            $t = $t.TrimStart()
            if ($t.StartsWith('@')) { $t = $t.Substring(1); continue }
            if ($t.StartsWith('(')) { $paren++; $t = $t.Substring(1); continue }
            if ($t.StartsWith(')')) { $t = $t.Substring(1); continue }
            $m = [regex]::Match($t, '^(?i)else\b')
            if ($m.Success) { $t = $t.Substring($m.Length); continue }
            $m = [regex]::Match($t, $script:TcpkBatchIfRx)
            if ($m.Success -and $m.Length -gt 0) { $t = $t.Substring($m.Length); continue }
            $m = [regex]::Match($t, $script:TcpkBatchForRx)
            if ($m.Success) { $t = $t.Substring($m.Length); continue }
            break
        }
        $m = [regex]::Match($t, '^(?i)setx\s+(.*)$')
        if ($m.Success) { [pscustomobject]@{ Verb = 'setx'; Body = $m.Groups[1].Value }; continue }
        $m = [regex]::Match($t, '^(?i)set(?:\s+|(?="))(.*)$')
        if (-not $m.Success) { continue }
        $body = $m.Groups[1].Value
        if ($paren -gt 0) {
            $cp = Get-TcpkBatchCloseParen -Text $body
            if ($cp -ge 0) {
                $rest = $body.Substring($cp + 1)
                $body = $body.Substring(0, $cp)
                if ($rest.Trim()) { $queue.Enqueue($rest) }
            }
        }
        [pscustomobject]@{ Verb = 'set'; Body = $body }
    }
}

# Environment assignments in the text of a .bat / .cmd file.
#   set NAME=value      value is the rest of the statement, exactly as cmd keeps it
#   set "NAME=value"    value ends at the last double quote of the statement
#   setx NAME value [/M] persistent (Scope 'user' or 'machine'); it does not change the
#                       environment of anything the script starts, so callers keep it apart
#   set /a and set /p are skipped (arithmetic and console input).
# Not modelled: delayed expansion (!NAME!), substring and replace syntax (%NAME:~0,3%),
# parse-time expansion inside a multi-line block, 'call set', and line continuation with '^'.
# Writes records from New-TcpkLauncherAssignment.
function ConvertFrom-TcpkBatchEnvText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$ScriptPath)
    if (-not $Text) { return }
    $known = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $lines = $Text -split "`r?`n"
    for ($ln = 0; $ln -lt $lines.Count; $ln++) {
        $line = $lines[$ln]
        $trim = $line.TrimStart().TrimStart('@').TrimStart()
        if (-not $trim) { continue }
        if ($trim.StartsWith('::') -or [regex]::IsMatch($trim, '^(?i)rem(\s|$)')) { continue }
        if ($trim.IndexOf('set', [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        foreach ($stmt in @(Split-TcpkBatchStatements -Line $line)) {
            foreach ($cmd in @(Get-TcpkBatchSetCommands -Statement $stmt)) {
                $name = ''
                $value = ''
                $scope = 'process'
                $kind = 'batch-set'
                $b = "$($cmd.Body)".TrimStart()
                if ($cmd.Verb -eq 'setx') {
                    $m = [regex]::Match($b, '^(?:"([^"]*)"|(\S+))\s+(?:"([^"]*)"|(\S+))(.*)$')
                    if (-not $m.Success) { continue }
                    $name = $m.Groups[1].Value + $m.Groups[2].Value
                    $value = $m.Groups[3].Value + $m.Groups[4].Value
                    if ($name.StartsWith('/')) { continue }
                    $kind = 'batch-setx'
                    $scope = 'user'
                    if ([regex]::IsMatch($m.Groups[5].Value, '(?i)(^|\s)/m(\s|$)')) { $scope = 'machine' }
                } else {
                    if ($b.StartsWith('/')) { continue }
                    $inner = $b
                    if ($b.StartsWith('"')) {
                        $last = $b.LastIndexOf('"')
                        if ($last -gt 0) { $inner = $b.Substring(1, $last - 1) } else { $inner = $b.Substring(1) }
                    }
                    $eq = $inner.IndexOf('=')
                    if ($eq -le 0) { continue }
                    $name = $inner.Substring(0, $eq)
                    $value = $inner.Substring($eq + 1)
                    if ($name.IndexOf('"') -ge 0) { continue }
                }
                $rv = Resolve-TcpkBatchValue -Value $value -ScriptPath $ScriptPath -Known $known
                if ($scope -eq 'process') { $known[$name] = $rv.Resolved }
                New-TcpkLauncherAssignment -Name $name -Value $value -Resolved $rv.Resolved -Computed $rv.UsesArgs `
                    -Scope $scope -Kind $kind -File $ScriptPath -Line ($ln + 1) -Statement $line
            }
        }
    }
}

# One launcher assignment record (the shape Get-TcpkLauncherEnvAssignments documents). The
# statement text is trimmed to 300 characters.
function New-TcpkLauncherAssignment {
    param(
        [string]$Name, [AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$Resolved,
        [bool]$Computed, [string]$Scope, [string]$Kind, [string]$File, [int]$Line,
        [AllowEmptyString()][string]$Statement, [bool]$Append = $false
    )
    $st = "$Statement".Trim()
    if ($st.Length -gt 300) { $st = $st.Substring(0, 300) }
    [pscustomobject]@{
        Name      = $Name
        Value     = $Value
        Resolved  = $Resolved
        Computed  = $Computed
        Append    = $Append
        Scope     = $Scope
        Kind      = $Kind
        File      = $File
        Line      = $Line
        Statement = $st
    }
}

# Static value of a PowerShell expression in a launcher: string literals, $PSScriptRoot, $env:NAME
# (a NAME the script set earlier, else left as %NAME% for the loader's environment), '+' of
# those, double-quoted strings over those, and Join-Path of two of those. Anything else is
# computed at run time: Ok=$false.
function Resolve-TcpkPsLauncherExpr {
    param($Ast, [string]$ScriptDir, $Known)
    $fail = [pscustomobject]@{ Ok = $false; Value = '' }
    $ok = { param([string]$V) [pscustomobject]@{ Ok = $true; Value = $V } }
    if ($null -eq $Ast) { return $fail }
    if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return (& $ok "$($Ast.Value)") }
    if ($Ast -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vp = $Ast.VariablePath
        if ($vp.UserPath -ieq 'PSScriptRoot') { if ($ScriptDir) { return (& $ok $ScriptDir) } else { return $fail } }
        if ("$($vp.DriveName)" -ieq 'env') {
            $n = $vp.UserPath.Substring($vp.UserPath.IndexOf(':') + 1)
            if ($Known -and $Known.ContainsKey($n)) { return (& $ok "$($Known[$n])") }
            return (& $ok ('%' + $n + '%'))
        }
        return $fail
    }
    if ($Ast -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        $s = "$($Ast.Value)"
        foreach ($ne in @($Ast.NestedExpressions)) {
            $r = Resolve-TcpkPsLauncherExpr -Ast $ne -ScriptDir $ScriptDir -Known $Known
            if (-not $r.Ok) { return $fail }
            $s = $s.Replace($ne.Extent.Text, $r.Value)
        }
        return (& $ok $s)
    }
    if ($Ast -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        if ("$($Ast.Operator)" -ne 'Plus') { return $fail }
        $l = Resolve-TcpkPsLauncherExpr -Ast $Ast.Left -ScriptDir $ScriptDir -Known $Known
        $r = Resolve-TcpkPsLauncherExpr -Ast $Ast.Right -ScriptDir $ScriptDir -Known $Known
        if ($l.Ok -and $r.Ok) { return (& $ok ($l.Value + $r.Value)) }
        return $fail
    }
    if ($Ast -is [System.Management.Automation.Language.ParenExpressionAst]) {
        return (Resolve-TcpkPsLauncherExpr -Ast $Ast.Pipeline -ScriptDir $ScriptDir -Known $Known)
    }
    if ($Ast -is [System.Management.Automation.Language.PipelineAst]) {
        if (@($Ast.PipelineElements).Count -ne 1) { return $fail }
        return (Resolve-TcpkPsLauncherExpr -Ast $Ast.PipelineElements[0] -ScriptDir $ScriptDir -Known $Known)
    }
    if ($Ast -is [System.Management.Automation.Language.CommandExpressionAst]) {
        return (Resolve-TcpkPsLauncherExpr -Ast $Ast.Expression -ScriptDir $ScriptDir -Known $Known)
    }
    if ($Ast -is [System.Management.Automation.Language.CommandAst]) {
        if ("$($Ast.GetCommandName())" -ine 'Join-Path') { return $fail }
        $pos = @()
        $named = @{}
        $els = @($Ast.CommandElements)
        for ($i = 1; $i -lt $els.Count; $i++) {
            $e = $els[$i]
            if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
                $arg = $e.Argument
                if (-not $arg -and ($i + 1) -lt $els.Count) { $i++; $arg = $els[$i] }
                $named[$e.ParameterName.ToLowerInvariant()] = $arg
                continue
            }
            $pos += $e
        }
        $a = $named['path']
        if (-not $a -and $pos.Count) { $a = $pos[0]; $pos = @($pos | Select-Object -Skip 1) }
        $b = $named['childpath']
        if (-not $b -and $pos.Count) { $b = $pos[0] }
        $ra = Resolve-TcpkPsLauncherExpr -Ast $a -ScriptDir $ScriptDir -Known $Known
        $rb = Resolve-TcpkPsLauncherExpr -Ast $b -ScriptDir $ScriptDir -Known $Known
        if (-not ($ra.Ok -and $rb.Ok)) { return $fail }
        $sep = [string][System.IO.Path]::DirectorySeparatorChar
        return (& $ok ($ra.Value.TrimEnd('\', '/') + $sep + $rb.Value.TrimStart('\', '/')))
    }
    return $fail
}

# The expression on the right of an assignment statement, unwrapped from its statement node.
function Get-TcpkPsRhsExpression {
    param($Statement)
    $s = $Statement
    if ($s -is [System.Management.Automation.Language.PipelineAst]) {
        if (@($s.PipelineElements).Count -ne 1) { return $s }
        $s = $s.PipelineElements[0]
    }
    if ($s -is [System.Management.Automation.Language.CommandExpressionAst]) { return $s.Expression }
    return $s
}

# Environment assignments in the text of a .ps1 launcher, read from the parse tree (nothing is
# run):
#   $env:NAME = <expr>   and  ${env:NAME} = <expr>      Kind 'ps-env'
#   $env:NAME += <expr>                                 Kind 'ps-env', Append; Resolved is
#                                                       the earlier value (or %NAME%) plus <expr>
#   [Environment]::SetEnvironmentVariable('NAME', <expr>[, scope])
#                                                       Kind 'ps-setenv'; Scope from the third
#                                                       argument (Machine / User persist)
#   Set-Item / New-Item env:NAME <expr>                 Kind 'ps-setitem'
# Computed=$true when the value is built at run time (Resolve-TcpkPsLauncherExpr fails).
function ConvertFrom-TcpkPsEnvText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$ScriptPath)
    if (-not $Text) { return }
    $tokens = $null
    $errs = $null
    $ast = $null
    # 'using module' / 'using assembly' blanked first: the parser would resolve them. Lines and
    # offsets stay those of $Text.
    $safe = ConvertTo-TcpkPwshParseSafeText -Text $Text
    try { $ast = [System.Management.Automation.Language.Parser]::ParseInput($safe.Text, [ref]$tokens, [ref]$errs) } catch {
        Write-Verbose "ConvertFrom-TcpkPsEnvText: $ScriptPath not parsed: $($_.Exception.Message)"
        return
    }
    $dir = Get-TcpkScriptDir -ScriptPath $ScriptPath
    $known = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $lines = $Text -split "`r?`n"
    $pred = {
        param($n)
        ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -or
        ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -or
        ($n -is [System.Management.Automation.Language.CommandAst])
    }
    $nodes = @($ast.FindAll($pred, $true) | Sort-Object { $_.Extent.StartOffset })
    foreach ($n in $nodes) {
        $name = ''
        $valAst = $null
        $scope = 'process'
        $kind = ''
        $append = $false
        if ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $left = $n.Left
            if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
            if (-not ($left -is [System.Management.Automation.Language.VariableExpressionAst])) { continue }
            if ("$($left.VariablePath.DriveName)" -ine 'env') { continue }
            $up = $left.VariablePath.UserPath
            $name = $up.Substring($up.IndexOf(':') + 1)
            $op = "$($n.Operator)"
            if ($op -eq 'PlusEquals') { $append = $true } elseif ($op -ne 'Equals') { continue }
            $valAst = Get-TcpkPsRhsExpression $n.Right
            $kind = 'ps-env'
        } elseif ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            if (-not $n.Static) { continue }
            if (-not ($n.Expression -is [System.Management.Automation.Language.TypeExpressionAst])) { continue }
            $tn = "$($n.Expression.TypeName.FullName)"
            if ($tn -ine 'Environment' -and $tn -ine 'System.Environment') { continue }
            if ("$($n.Member.Extent.Text)".Trim("'", '"') -ine 'SetEnvironmentVariable') { continue }
            $args2 = @($n.Arguments)
            if ($args2.Count -lt 2) { continue }
            if (-not ($args2[0] -is [System.Management.Automation.Language.StringConstantExpressionAst])) { continue }
            $name = "$($args2[0].Value)"
            $valAst = $args2[1]
            $kind = 'ps-setenv'
            if ($args2.Count -ge 3) {
                $st = "$($args2[2].Extent.Text)"
                if ($st -match '(?i)machine') { $scope = 'machine' } elseif ($st -match '(?i)user') { $scope = 'user' }
            }
        } else {
            $cn = "$($n.GetCommandName())"
            if (@('Set-Item', 'New-Item', 'si', 'ni') -notcontains $cn) { continue }
            $els = @($n.CommandElements)
            $named = @{}
            $pos = @()
            for ($i = 1; $i -lt $els.Count; $i++) {
                $e = $els[$i]
                if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
                    $arg = $e.Argument
                    if (-not $arg -and ($i + 1) -lt $els.Count -and -not ($els[$i + 1] -is [System.Management.Automation.Language.CommandParameterAst])) { $i++; $arg = $els[$i] }
                    $named[$e.ParameterName.ToLowerInvariant()] = $arg
                    continue
                }
                $pos += $e
            }
            $pathAst = $named['path']
            if (-not $pathAst) { $pathAst = $named['literalpath'] }
            if (-not $pathAst -and $pos.Count) { $pathAst = $pos[0]; $pos = @($pos | Select-Object -Skip 1) }
            if (-not ($pathAst -is [System.Management.Automation.Language.StringConstantExpressionAst])) { continue }
            $pv = "$($pathAst.Value)"
            if (-not $pv.StartsWith('env:', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $name = $pv.Substring(4).TrimStart('\', '/')
            if (-not $name -and $named['name'] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = "$($named['name'].Value)" }
            if (-not $name) { continue }
            $valAst = $named['value']
            if (-not $valAst -and $pos.Count) { $valAst = $pos[0] }
            if (-not $valAst) { continue }
            $kind = 'ps-setitem'
        }
        if (-not $name) { continue }
        $r = Resolve-TcpkPsLauncherExpr -Ast $valAst -ScriptDir $dir -Known $known
        $raw = ''
        # As written: the safe text has the same offsets, but a using statement in it is blanked.
        if ($valAst) { $raw = $Text.Substring($valAst.Extent.StartOffset, $valAst.Extent.EndOffset - $valAst.Extent.StartOffset) }
        $resolved = ''
        if ($r.Ok) {
            $resolved = $r.Value
            if ($append) {
                $prev = '%' + $name + '%'
                if ($known.ContainsKey($name)) { $prev = $known[$name] }
                $resolved = $prev + $r.Value
            }
            if ($scope -eq 'process') { $known[$name] = $resolved }
        } elseif ($scope -eq 'process' -and $known.ContainsKey($name)) {
            [void]$known.Remove($name)
        }
        $lnNo = [int]$n.Extent.StartLineNumber
        $stmt = ''
        if ($lnNo -ge 1 -and $lnNo -le $lines.Count) { $stmt = $lines[$lnNo - 1] }
        New-TcpkLauncherAssignment -Name $name -Value $raw -Resolved $resolved -Computed (-not $r.Ok) `
            -Scope $scope -Kind $kind -File $ScriptPath -Line $lnNo -Statement $stmt -Append $append
    }
}

# Environment assignments made by one launcher script (.bat, .cmd or .ps1), in file order.
#   -Names     keep only these variable names (case-insensitive)
#   -MaxBytes  larger files are skipped with a verbose note (default 1 MB)
# Each record: Name; Value (as written); Resolved (%~dp0 / $PSScriptRoot and the script's own
# earlier assignments substituted, other %NAME% left for Expand-TcpkLoaderEnvString); Computed;
# Append; Scope ('process', or 'user'/'machine' for a persistent write); Kind; File; Line;
# Statement (the source line, trimmed to 300 characters, NOT redacted: redact before Evidence).
function Get-TcpkLauncherEnvAssignments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Names,
        [long]$MaxBytes = 1048576
    )
    $fi = $null
    try { $fi = New-Object System.IO.FileInfo($Path) } catch { Write-Verbose "launcher env: bad path '$Path'"; return }
    if (-not $fi.Exists) { Write-Verbose "launcher env: '$Path' not found"; return }
    $ext = $fi.Extension.ToLowerInvariant()
    if ($script:TcpkLauncherExts -notcontains $ext) { Write-Verbose "launcher env: '$Path' is not a .bat/.cmd/.ps1 launcher"; return }
    if ($fi.Length -gt $MaxBytes) { Write-Verbose "launcher env: '$Path' skipped, $($fi.Length) bytes is over the $MaxBytes byte cap"; return }
    $text = ''
    try { $text = [System.IO.File]::ReadAllText($fi.FullName) } catch { Write-Verbose "launcher env: '$Path' unreadable: $($_.Exception.Message)"; return }
    $recs = @()
    if ($ext -eq '.ps1') { $recs = @(ConvertFrom-TcpkPsEnvText -Text $text -ScriptPath $fi.FullName) }
    else { $recs = @(ConvertFrom-TcpkBatchEnvText -Text $text -ScriptPath $fi.FullName) }
    foreach ($r in $recs) {
        if ($PSBoundParameters.ContainsKey('Names') -and @($Names) -notcontains $r.Name) { continue }
        $r
    }
}

# Launcher assignments across a tree: every .bat, .cmd and .ps1 under -Root (loop-safe walk),
# at most -MaxFiles scripts (default 200; a cap is reported with Write-Verbose).
function Get-TcpkTreeLauncherEnv {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [string[]]$Names, [int]$MaxFiles = 200)
    $files = @(Get-TcpkChildItemSafe -Path $Root -File | Where-Object { $script:TcpkLauncherExts -contains "$($_.Extension)".ToLowerInvariant() })
    if ($files.Count -gt $MaxFiles) {
        Write-Verbose "launcher env: $($files.Count) launcher scripts under '$Root', only the first $MaxFiles were read"
        $files = @($files | Select-Object -First $MaxFiles)
    }
    foreach ($f in $files) {
        if ($PSBoundParameters.ContainsKey('Names')) { Get-TcpkLauncherEnvAssignments -Path $f.FullName -Names $Names }
        else { Get-TcpkLauncherEnvAssignments -Path $f.FullName }
    }
}

# Script paths (.bat, .cmd, .ps1) named in a command line, such as a scheduled task action
# 'cmd.exe /c "C:\App\run.bat"' or 'powershell.exe -File C:\App\start.ps1', so a check can tie a
# launcher to the service or task that runs it. Text only: nothing is expanded or resolved.
function Get-TcpkLauncherScriptFromCommand {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $rx = '(?i)"([^"]+\.(?:bat|cmd|ps1))"|(?:^|(?<=[\s=:]))([^\s"]+\.(?:bat|cmd|ps1))(?=$|[\s"])'
    foreach ($m in [regex]::Matches($CommandLine, $rx)) {
        $p = $m.Groups[1].Value + $m.Groups[2].Value
        if ($p -and $seen.Add($p)) { $p }
    }
}


# =====================================================================================
# The loader environment: sources combined, and expansion.
# =====================================================================================

# The target-tied environment of one loader, with the machine environment optionally added.
#   -ServiceName     read Services\<name>\Environment
#   -LauncherPath    launcher scripts in the order they run (an outer launcher first); a later
#                    script's assignment overrides an earlier one
#   -IncludeMachine  add the machine environment (Ambient=$true)
# Returns [pscustomobject]@{ Ok; Vars; Sources; Persistent }.
#   Vars        records from New-TcpkLoaderEnvVar. Effective marks the one value per name the
#               loader ends up with: launcher over service over machine, the last one within a
#               source. A launcher value is the Resolved text; Computed launcher values carry
#               Value ''.
#   Sources     one record per source asked for: Source; Origin; Ok; Found; Error
#   Persistent  setx and SetEnvironmentVariable(Machine|User) records, kept apart because they
#               do not change the environment of what the launcher starts
#   Ok          $false when any source asked for could not be read
function Get-TcpkLoaderEnvironment {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ServiceName,
        [string[]]$LauncherPath,
        [switch]$IncludeMachine
    )
    $vars = New-Object 'System.Collections.Generic.List[object]'
    $sources = New-Object 'System.Collections.Generic.List[object]'
    $persist = New-Object 'System.Collections.Generic.List[object]'
    $ok = $true

    if ($ServiceName) {
        $s = Get-TcpkServiceEnvironment -ServiceName $ServiceName
        if (-not $s.Ok) { $ok = $false }
        $sources.Add([pscustomobject]@{ Source = 'service'; Origin = "$($s.Key)"; Ok = [bool]$s.Ok; Found = [bool]$s.Found; Error = "$($s.Error)" })
        foreach ($v in @($s.Vars)) {
            $vars.Add((New-TcpkLoaderEnvVar -Name $v.Name -Value $v.Value -RawValue $v.RawValue -Source 'service' `
                -Origin $v.Origin -ExpansionUnverified $true))
        }
    }
    foreach ($lp in @($LauncherPath | Where-Object { $_ })) {
        $exists = $false
        try { $exists = [System.IO.File]::Exists($lp) } catch { $exists = $false }
        $as = @()
        if ($exists) { $as = @(Get-TcpkLauncherEnvAssignments -Path $lp) } else { $ok = $false }
        $err = ''
        if (-not $exists) { $err = 'missing' }
        $sources.Add([pscustomobject]@{ Source = 'launcher'; Origin = "$lp"; Ok = $exists; Found = ($as.Count -gt 0); Error = $err })
        foreach ($a in $as) {
            if ($a.Scope -ne 'process') { $persist.Add($a); continue }
            $val = $a.Resolved
            if ($a.Computed) { $val = '' }
            $vars.Add((New-TcpkLoaderEnvVar -Name $a.Name -Value $val -RawValue $a.Value -Source 'launcher' `
                -Origin "$($a.File):$($a.Line)" -Computed ([bool]$a.Computed)))
        }
    }
    if ($IncludeMachine) {
        $m = Get-TcpkMachineEnvironment
        if (-not $m.Ok) { $ok = $false }
        $sources.Add([pscustomobject]@{ Source = 'machine'; Origin = "$($m.Key)"; Ok = [bool]$m.Ok; Found = (@($m.Vars).Count -gt 0); Error = "$($m.Error)" })
        foreach ($v in @($m.Vars)) {
            $vars.Add((New-TcpkLoaderEnvVar -Name $v.Name -Value $v.Value -RawValue $v.RawValue -Source 'machine' `
                -Origin $v.Origin -Ambient $true))
        }
    }

    $rank = @{ 'launcher' = 3; 'service' = 2; 'machine' = 1 }
    $best = @{}
    for ($i = 0; $i -lt $vars.Count; $i++) {
        $n = $vars[$i].Name
        if (-not $best.ContainsKey($n)) { $best[$n] = $i; continue }
        if ($rank[$vars[$i].Source] -ge $rank[$vars[$best[$n]].Source]) { $best[$n] = $i }
    }
    foreach ($i in @($best.Values)) { $vars[$i].Effective = $true }

    [pscustomobject]@{ Ok = $ok; Vars = $vars.ToArray(); Sources = $sources.ToArray(); Persistent = $persist.ToArray() }
}

# The Effective record for one name in a Get-TcpkLoaderEnvironment result, $null when unset.
function Get-TcpkLoaderEnvValue {
    [CmdletBinding()]
    param([AllowNull()]$LoaderEnv, [Parameter(Mandatory)][string]$Name)
    if (-not $LoaderEnv) { return $null }
    foreach ($v in @($LoaderEnv.Vars)) {
        if ($v.Effective -and "$($v.Name)" -ieq $Name) { return $v }
    }
    return $null
}

# One %NAME% reference resolved in the expansion context. Records itself in $Ctx.Refs.
function Resolve-TcpkLoaderEnvName {
    param([string]$Name, [hashtable]$Ctx, [int]$Depth)
    $rec = [pscustomobject]@{
        Name = $Name; Class = (Get-TcpkEnvVarClass -Name $Name); Source = ''; Value = ''
        Resolved = $false; Ambient = $false; Depth = $Depth; Note = ''
    }
    $Ctx.Refs.Add($rec)
    if ($Depth -ge $script:TcpkLoaderEnvExpandDepth) {
        $rec.Note = 'expansion depth cap reached'
        Write-Verbose "Expand-TcpkLoaderEnvString: depth cap at %$Name%"
        return $rec
    }
    # A variable defined in terms of itself ('PATH=%~dp0bin;%PATH%') means the value it had
    # before, so the inner reference skips the layer that defined it.
    $selfRef = (@($Ctx.Stack) -contains $Name)
    $raw = $null
    if (-not $selfRef -and $Ctx.Over.ContainsKey($Name)) {
        $raw = "$($Ctx.Over[$Name])"; $rec.Source = 'override'
    } elseif (-not $selfRef -and $Ctx.Target.ContainsKey($Name)) {
        $raw = "$($Ctx.Target[$Name].Value)"; $rec.Source = "$($Ctx.Target[$Name].Source)"
    } elseif ($rec.Class -eq 'machine-fixed' -or $rec.Class -eq 'bitness-dependent') {
        $fv = Get-TcpkFixedEnvValue -Name $Name -Fixed $Ctx.Fixed -Bitness $Ctx.Bitness
        if ($fv) { $raw = $fv; $rec.Source = 'machine-fixed' }
        elseif ($Ctx.Machine.ContainsKey($Name)) { $raw = "$($Ctx.Machine[$Name])"; $rec.Source = 'machine'; $rec.Ambient = $true }
        else { $rec.Note = 'not defined on this host for this bitness, or the host values could not be read' }
    } elseif ($rec.Class -eq 'identity-dependent') {
        if ($Ctx.Identity -eq 'current-user') {
            $e = ''
            try { $e = "$([Environment]::GetEnvironmentVariable($Name, 'Process'))" } catch { $e = '' }
            if ($e) { $raw = $e; $rec.Source = 'scanner-user' }
            else { $rec.Note = 'not set in the scanning process' }
        } else {
            $rec.Note = "per-user variable: its value comes from the loading account's profile and logon, which is not measured for loader identity '$($Ctx.Identity)'"
        }
    } elseif ($Ctx.Machine.ContainsKey($Name)) {
        $raw = "$($Ctx.Machine[$Name])"; $rec.Source = 'machine'; $rec.Ambient = $true
    } elseif ($Ctx.Identity -eq 'current-user') {
        $e = ''
        try { $e = "$([Environment]::GetEnvironmentVariable($Name, 'Process'))" } catch { $e = '' }
        if ($e) { $raw = $e; $rec.Source = 'scanner-user' } else { $rec.Class = 'undefined' }
    } else {
        $rec.Class = 'undefined'
    }
    if ($null -eq $raw) { return $rec }
    if ($rec.Source -eq 'service' -and $raw.Contains('%')) {
        $rec.Note = 'service Environment value expanded here; whether the service control manager expands it is not verified'
    }
    $Ctx.Stack.Add($Name)
    try { $rec.Value = Expand-TcpkLoaderEnvText -Text $raw -Ctx $Ctx -Depth ($Depth + 1) }
    finally { $Ctx.Stack.RemoveAt($Ctx.Stack.Count - 1) }
    $rec.Resolved = $true
    return $rec
}

# Replace each %NAME% in one string through Resolve-TcpkLoaderEnvName; an unresolved reference
# stays literal.
function Expand-TcpkLoaderEnvText {
    param([AllowEmptyString()][string]$Text, [hashtable]$Ctx, [int]$Depth)
    if (-not $Text) { return '' }
    $ms = [regex]::Matches($Text, '%([^%\r\n]+)%')
    if ($ms.Count -eq 0) { return $Text }
    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($m in $ms) {
        [void]$sb.Append($Text.Substring($pos, $m.Index - $pos))
        $r = Resolve-TcpkLoaderEnvName -Name $m.Groups[1].Value -Ctx $Ctx -Depth $Depth
        if ($r.Resolved) { [void]$sb.Append($r.Value) } else { [void]$sb.Append($m.Value) }
        $pos = $m.Index + $m.Length
    }
    [void]$sb.Append($Text.Substring($pos))
    return $sb.ToString()
}

# Expand %VAR% references the way the LOADER's process would, not the scanner's.
#   -Identity   'system' (default), 'service-account', 'elevated', 'none-found' (the loader
#               classes of Get-TcpkImporterLoaderContext) or 'current-user'. Per-user variables
#               resolve only for 'current-user'; for every other identity they stay literal and
#               are listed in Unresolved.
#   -Bitness    '64' (default) or '32': the loader's bitness. %ProgramFiles% and
#               %CommonProgramFiles% follow it.
#   -LoaderEnv  a Get-TcpkLoaderEnvironment result: its Effective target-tied (service,
#               launcher) values come first. Its machine records are not used; the machine
#               environment is always read through Get-TcpkMachineEnvironment.
#   -Overrides  name -> value pairs that win over everything else
# Lookup order per name: Overrides, target-tied, machine-fixed / bitness-dependent,
# identity-dependent (current-user only), machine environment (ambient), undefined. Values found
# are expanded again (nested references), up to 8 levels.
# Returns [pscustomobject]@{ Input; Value; Complete; Unresolved = string[]; References =
# @({ Name; Class; Source; Value; Resolved; Ambient; Depth; Note }); UsedAmbient; Identity;
# Bitness }. Complete is $true only when every reference resolved. UsedAmbient is $true when
# the result depends on the machine environment, which is host state.
function Expand-TcpkLoaderEnvString {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Value,
        [ValidateSet('system', 'service-account', 'elevated', 'none-found', 'current-user')][string]$Identity = 'system',
        [ValidateSet('64', '32')][string]$Bitness = '64',
        [AllowNull()]$LoaderEnv,
        [AllowNull()][System.Collections.IDictionary]$Overrides
    )
    $ci = [System.StringComparer]::OrdinalIgnoreCase
    $over = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($ci)
    if ($Overrides) { foreach ($k in @($Overrides.Keys)) { $over["$k"] = "$($Overrides[$k])" } }
    $target = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ci)
    if ($LoaderEnv) {
        foreach ($v in @($LoaderEnv.Vars)) {
            if (-not $v.Effective -or $v.Ambient -or $v.Computed) { continue }
            $target["$($v.Name)"] = [pscustomobject]@{ Value = "$($v.Value)"; Source = "$($v.Source)" }
        }
    }
    $machine = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($ci)
    $mEnv = $null
    if ("$Value".Contains('%')) { $mEnv = Get-TcpkMachineEnvironment }
    if ($mEnv) { foreach ($v in @($mEnv.Vars)) { $machine["$($v.Name)"] = "$($v.Value)" } }
    $fixed = $null
    if ("$Value".Contains('%')) { $fixed = Get-TcpkMachineFixedEnv }

    $ctx = @{
        Identity = $Identity
        Bitness  = $Bitness
        Fixed    = $fixed
        Machine  = $machine
        Target   = $target
        Over     = $over
        Refs     = (New-Object 'System.Collections.Generic.List[object]')
        Stack    = (New-Object 'System.Collections.Generic.List[string]')
    }
    $out = Expand-TcpkLoaderEnvText -Text "$Value" -Ctx $ctx -Depth 0
    $refs = $ctx.Refs.ToArray()
    $unres = New-Object 'System.Collections.Generic.List[string]'
    $seenU = New-Object 'System.Collections.Generic.HashSet[string]' ($ci)
    foreach ($r in $refs) { if (-not $r.Resolved -and $seenU.Add($r.Name)) { $unres.Add($r.Name) } }
    [pscustomobject]@{
        Input       = "$Value"
        Value       = $out
        Complete    = ($unres.Count -eq 0)
        Unresolved  = $unres.ToArray()
        References  = $refs
        UsedAmbient = (@($refs | Where-Object { $_.Resolved -and $_.Ambient }).Count -gt 0)
        Identity    = $Identity
        Bitness     = $Bitness
    }
}
