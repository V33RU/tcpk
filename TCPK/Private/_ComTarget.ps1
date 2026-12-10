#requires -Version 5.1
# COM classes the audited target registers, and who runs their servers. Shared by
# Test-TcpkComPrivilegeEscalation, Test-TcpkComRedirection and Test-TcpkTypeLibHijack. No
# findings are created here.
#
#   Get-TcpkComTargetClasses   the classes whose server file is in the audited tree
#   Find-TcpkComClasses        the classes whose registration mentions a text
#   Read-TcpkComClass          one class, one registry view: servers, AppID, TreatAs, TypeLib
#   Read-TcpkComClassAnyView   the same with the fallback COM has for out-of-process servers
#   Get-TcpkComAppIdentity     the account an AppID runs its server under
#   Get-TcpkComServerLoader    the process that loads one server file, as a loader context
#
# Everything is read from HKLM\SOFTWARE\Classes in both registry views. HKCR is not used: it lays
# the scanning user's HKCU\Software\Classes over HKLM, so the answer would depend on who scans.
#
# SCOPE. A class belongs to the target when a server value names a file below the audited
# directory. A name in the text ties nothing (_Attribution.ps1).

$script:TcpkComClassesKey  = 'HKLM\SOFTWARE\Classes'
$script:TcpkComGuidRx      = '^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
$script:TcpkComTargetCache = @{}

# Forget the classes found per audited directory. They are also dropped after
# $script:TcpkLoaderHostTtlSec seconds, like the service and task index.
function Clear-TcpkComTargetCache {
    [CmdletBinding()]
    param()
    $script:TcpkComTargetCache = @{}
}

# The registry views to read: both on a 64-bit OS, the only one there is on a 32-bit OS.
function Get-TcpkComViews {
    if (Test-TcpkDllResolveOs64) { return @('64', '32') }
    return @('Default')
}

# 'HKLM\...' plus the view, for evidence and for lists of keys that were not read.
function Format-TcpkRegKeyView {
    param([string]$Key, [string]$View)
    if ($View -eq '32') { return "$Key (32-bit view)" }
    return $Key
}

# Keys at or below -Key that hold a value whose DATA contains -Text.
# reg.exe walks all of CLSID in seconds, a walk in PowerShell takes minutes. Only the key lines of
# its output are used: the label of the default value is translated on a non-English Windows, and
# the data is printed without its kind. Callers read the values with Read-TcpkRegKeyRaw.
# reg.exe exits with 1 both for "no match" and for a failure. Without a match it still prints a
# summary line; a failure prints to stderr only.
# Returns [pscustomobject]@{ Ok; Keys = string[] ('HKLM\...'); Error }.
function Search-TcpkRegData {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Text, [string]$View = '64')
    $res = [pscustomobject]@{ Ok = $false; Keys = @(); Error = '' }
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }
    $argv = @('query', $Key, '/s', '/f', $Text, '/d')
    if ($View -ne 'Default') { $argv += "/reg:$View" }
    $out = @()
    $code = -1
    try {
        $out = @(& reg.exe @argv 2>$null)
        $code = $LASTEXITCODE
    } catch {
        $res.Error = "reg.exe: $($_.Exception.Message)"
        return $res
    }
    if (($code -ne 0 -and $code -ne 1) -or -not @($out | Where-Object { "$_".Trim() }).Count) {
        $res.Error = "reg.exe exit code $code"
        return $res
    }
    $res.Keys = @(foreach ($line in $out) {
        if (-not "$line".StartsWith('HKEY_', [System.StringComparison]::Ordinal)) { continue }
        $k = ConvertFrom-TcpkRegPath -Key "$line"
        if ($k) { $k.Display }
    })
    $res.Ok = $true
    return $res
}

# 8.3 name of one directory, '' when it has none or it cannot be read.
function Get-TcpkDirShortName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    if (-not (Test-TcpkIsWindows)) { return '' }
    $fso = $null
    try {
        $fso = New-Object -ComObject Scripting.FileSystemObject -ErrorAction Stop
        return "$($fso.GetFolder($Dir).ShortName)"
    } catch {
        Write-Verbose "8.3 name of $Dir not read: $($_.Exception.Message)"
        return ''
    } finally {
        if ($fso) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($fso) }
    }
}

# The segments of the audited directory, each with its 8.3 name: @({ Long; Short }). Installers
# built with older tool kits register a server under the short path.
function Get-TcpkRootNames {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Root)
    $p = ConvertTo-TcpkServiceDllPlainPath -Path ("$Root".Trim() -replace '/', '\')
    if (-not $p) { return }
    $drive = ($p -match '^[A-Za-z]:')
    $cur = ''
    foreach ($seg in $p.Split([char]'\')) {
        $short = ''
        if ($cur) { $cur = "$cur\$seg" } else { $cur = $seg }
        # Only a drive path: a share is not asked for names.
        if ($drive -and $cur.Length -gt 2) { $short = Get-TcpkDirShortName -Dir $cur }
        [pscustomobject]@{ Long = $seg; Short = $short }
    }
}

# A path below the audited directory in its long form, '' when it is not below it. Text only:
# nothing is opened, so a path on a share is safe here.
#   -Names  Get-TcpkRootNames of the directory
function ConvertTo-TcpkTreePath {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path, [AllowNull()][object[]]$Names)
    $n = @($Names | Where-Object { $_ })
    if (-not $Path -or -not $n.Count) { return '' }
    $seg = @((ConvertTo-TcpkServiceDllPlainPath -Path ($Path -replace '/', '\')).Split([char]'\'))
    if ($seg.Count -le $n.Count) { return '' }
    for ($i = 0; $i -lt $n.Count; $i++) {
        if ($seg[$i] -ieq $n[$i].Long) { continue }
        if (-not $n[$i].Short -or $seg[$i] -ine $n[$i].Short) { return '' }
        $seg[$i] = $n[$i].Long
    }
    return ($seg -join '\')
}

# The text to search the registry for: the one directory name that is most specific to the
# target, long and short. Every path below the audited directory holds it, also one that starts
# with %ProgramFiles% or uses '/' (a .NET CodeBase), which a search for the whole path would miss.
function Get-TcpkRootSearchTerms {
    [CmdletBinding()]
    param([AllowNull()][object[]]$Names)
    $common = @('program files', 'program files (x86)', 'programdata', 'common files', 'users', 'appdata', 'local',
        'locallow', 'roaming', 'programs', 'windows', 'system32', 'syswow64')
    $n = @($Names | Where-Object { $_ })
    $best = $null
    for ($i = 1; $i -lt $n.Count; $i++) {
        if (-not $n[$i].Long -or $common -contains $n[$i].Long) { continue }
        # The profile name: %USERPROFILE% and %LOCALAPPDATA% stand for it.
        if ($n[$i - 1].Long -ieq 'users') { continue }
        if (-not $best -or $n[$i].Long.Length -ge $best.Long.Length) { $best = $n[$i] }
    }
    if (-not $best) { return }
    @($best.Long, $best.Short) | Where-Object { $_ } | Select-Object -Unique
}

# One server file from a registry value, resolved the way the process that loads it resolves it.
#   -SubKey  InprocServer32, InprocHandler32 or LocalServer32
#   -Image   the value is one file name, not a command line (ServerExecutable)
# Returns [pscustomobject]@{ SubKey; Key; Raw; Kind; Target; InTree; Managed; Verified }. Target is
# a Resolve-TcpkLoadPointDll record, its Path in the long form when the file is in the tree.
# Verified is $false when the file COM ends up with rests on something not established here: text
# with %VAR% that is not REG_EXPAND_SZ, or a .NET CodeBase (the CLR looks in the GAC first).
function New-TcpkComServer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubKey, [Parameter(Mandatory)][string]$Key,
        [AllowEmptyString()][string]$Raw, [string]$Kind = 'String', [string]$Bitness = '64',
        [AllowNull()][object[]]$RootNames, [switch]$Managed, [switch]$Image
    )
    if ($SubKey -eq 'LocalServer32') {
        if ($Image) { $t = Resolve-TcpkLoadPointDll -Value $Raw -Kind $Kind -Identity 'none-found' -Bitness '64' -DefaultExtension '' }
        else { $t = Resolve-TcpkLoadPointCommand -Command $Raw -Kind $Kind }
    } else {
        $t = Resolve-TcpkLoadPointDll -Value $Raw -Kind $Kind -Identity 'none-found' -Bitness $Bitness
    }
    $long = ConvertTo-TcpkTreePath -Path $t.Path -Names $RootNames
    if ($long) { $t.Path = $long }
    [pscustomobject]@{
        SubKey = $SubKey; Key = $Key; Raw = $Raw; Kind = $Kind; Target = $t
        InTree = [bool]$long; Managed = [bool]$Managed; Verified = (-not $Managed -and -not $t.ExpansionUnverified)
    }
}

# One class in one registry view.
# Returns [pscustomobject]@{ Ok; Exists; Clsid; View; Bitness; Key; AppId; Servers; TreatAs;
# AutoTreatAs; LibId; Elevated; InTree; Unread }. Ok=$false: the class key was not read, which is
# not an absent class. Unread names the subkeys that were refused.
function Read-TcpkComClass {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Clsid, [string]$View = '64', [AllowNull()][object[]]$RootNames)
    $key = "$script:TcpkComClassesKey\CLSID\$Clsid"
    $bit = '64'
    if ($View -ne '64') { $bit = '32' }
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $res = [pscustomobject]@{
        Ok = $false; Exists = $false; Clsid = $Clsid; View = $View; Bitness = $bit; Key = $key; AppId = ''; Servers = @()
        TreatAs = ''; AutoTreatAs = ''; LibId = ''; Elevated = $false; InTree = $false; Unread = @()
    }
    $top = Read-TcpkRegKeyRaw -Key $key -View $View -IncludeSubKeyNames
    $res.Ok = [bool]$top.Ok
    $res.Exists = [bool]$top.Exists
    if (-not $top.Ok) { $res.Unread = @("$(Format-TcpkRegKeyView $key $View) ($($top.Error))"); return $res }
    if (-not $top.Exists) { return $res }

    $text = { param($Read, [string]$Name) $v = Get-TcpkServiceDllRegValue -Read $Read -Name $Name; if ($v) { "$($v.Value)".Trim() } else { '' } }
    $read = {
        param([string]$Name)
        $r = Read-TcpkRegKeyRaw -Key "$key\$Name" -View $View -IncludeSubKeyNames
        if ($r.Ok) { if ($r.Exists) { $r } } else { $unread.Add("$(Format-TcpkRegKeyView "$key\$Name" $View) ($($r.Error))") }
    }
    # Only the subkeys that exist are opened.
    $open = { param([string]$Name) if (@($top.SubKeyNames) -contains $Name) { & $read $Name } }
    $app = & $text $top 'AppID'
    if ($app -match $script:TcpkComGuidRx) { $res.AppId = $app }
    foreach ($x in @(@('TreatAs', 'TreatAs'), @('AutoTreatAs', 'AutoTreatAs'), @('TypeLib', 'LibId'))) {
        $r = & $open $x[0]
        if ($r) { $res.($x[1]) = & $text $r '' }
    }
    $r = & $open 'Elevation'
    if ($r) { $res.Elevated = ((& $text $r 'Enabled') -eq '1') }

    $servers = New-Object 'System.Collections.Generic.List[object]'
    foreach ($sk in @('InprocServer32', 'InprocHandler32', 'LocalServer32')) {
        $r = & $open $sk
        if (-not $r) { continue }
        $common = @{ SubKey = $sk; Key = "$key\$sk"; Bitness = $bit; RootNames = $RootNames }
        # Documented: when ServerExecutable is set, COM hands it to CreateProcess as the program,
        # and the default value is only the command line.
        $exe = $null
        if ($sk -eq 'LocalServer32') { $exe = Get-TcpkServiceDllRegValue -Read $r -Name 'ServerExecutable' }
        if ($exe -and "$($exe.Value)".Trim()) { $servers.Add((New-TcpkComServer @common -Raw "$($exe.Value)" -Kind $exe.Kind -Image)); continue }
        $v = Get-TcpkServiceDllRegValue -Read $r -Name ''
        if (-not $v -or -not "$($v.Value)".Trim()) { continue }
        $srv = New-TcpkComServer @common -Raw "$($v.Value)" -Kind $v.Kind
        $servers.Add($srv)
        # A .NET class registers mscoree.dll and names the assembly in CodeBase, on the key or on
        # a version subkey.
        if ($sk -ne 'InprocServer32' -or (Get-TcpkWinPathLeaf $srv.Target.Path) -ine 'mscoree.dll') { continue }
        $bases = @(& $text $r 'CodeBase') + @(foreach ($ver in @($r.SubKeyNames)) { & $text (& $read "$sk\$ver") 'CodeBase' })
        foreach ($cb in @($bases | Where-Object { $_ } | Select-Object -Unique)) {
            $u = $null
            if ([uri]::TryCreate($cb, [System.UriKind]::Absolute, [ref]$u) -and $u.IsFile) {
                $servers.Add((New-TcpkComServer @common -Raw $u.LocalPath -Managed))
            }
        }
    }
    $res.Servers = $servers.ToArray()
    $res.InTree = (@($res.Servers | Where-Object { $_.InTree }).Count -gt 0)
    $res.Unread = $unread.ToArray()
    return $res
}

# A class as COM finds it from a process of one bitness. In-process servers are taken from the
# view of the process only. For an out-of-process server COM goes on to the other view
# (documented for CLSCTX_LOCAL_SERVER), so a class that is there with a LocalServer32 is found.
# Returns [pscustomobject]@{ State; Class; Unread }. State:
#   present     Class is the registration COM uses
#   other-view  registered for the other bitness only, with in-process servers: not usable here
#   absent      in neither view of HKLM
#   unread      a view was not read, so absence is not established
function Read-TcpkComClassAnyView {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Clsid, [string]$View = '64', [AllowNull()][object[]]$RootNames)
    $res = [pscustomobject]@{ State = 'absent'; Class = $null; Unread = @() }
    foreach ($v in @(@($View) + @(Get-TcpkComViews | Where-Object { $_ -ne $View }))) {
        $c = Read-TcpkComClass -Clsid $Clsid -View $v -RootNames $RootNames
        $res.Unread += @($c.Unread)
        if (-not $c.Ok) { $res.State = 'unread'; return $res }
        if (-not $c.Exists) { continue }
        $res.Class = $c
        $res.State = 'present'
        if ($v -ne $View) {
            $c.Servers = @($c.Servers | Where-Object { $_.SubKey -eq 'LocalServer32' })
            if (-not $c.Servers.Count) { $res.State = 'other-view' }
        }
        return $res
    }
    return $res
}

# Every class in HKLM whose registration holds one of -Text in a value.
# Returns [pscustomobject]@{ Classes; Unread }: Read-TcpkComClass records, one per class and view,
# and the keys or searches that failed.
function Find-TcpkComClasses {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Text, [AllowNull()][object[]]$RootNames)
    $classes = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $base = "$script:TcpkComClassesKey\CLSID"
    foreach ($v in @(Get-TcpkComViews)) {
        $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($t in $Text) {
            $s = Search-TcpkRegData -Key $base -Text $t -View $v
            if (-not $s.Ok) { $unread.Add("search of $(Format-TcpkRegKeyView $base $v) ($($s.Error))"); continue }
            foreach ($k in @($s.Keys)) {
                if (-not "$k".StartsWith("$base\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                $id = "$k".Substring($base.Length + 1).Split([char]'\')[0]
                if ($id -match $script:TcpkComGuidRx) { [void]$ids.Add($id) }
            }
        }
        $n = 0
        foreach ($id in $ids) {
            if (Test-TcpkCheckBudgetExpired) { $unread.Add("$($ids.Count - $n) classes in $(Format-TcpkRegKeyView $base $v) (time budget of the check used up)"); break }
            $n++
            $c = Read-TcpkComClass -Clsid $id -View $v -RootNames $RootNames
            foreach ($u in @($c.Unread)) { $unread.Add($u) }
            if ($c.Ok -and $c.Exists) { $classes.Add($c) }
        }
    }
    [pscustomobject]@{ Classes = $classes.ToArray(); Unread = $unread.ToArray() }
}

# The classes whose server file is in the audited directory.
# Returns [pscustomobject]@{ Root; RootNames; SearchTerms; Classes; Unread }. An audited directory
# that holds the whole machine ties every class to the target, so it ties none: Classes is empty
# and Unread says so. A registration that reaches the directory only through a variable of the
# vendor's own (%ACME_HOME%\x.dll) is not found.
function Get-TcpkComTargetClasses {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Root)
    $ck = "$Root".TrimEnd('\', '/').ToLowerInvariant()
    $hit = $script:TcpkComTargetCache[$ck]
    if ($hit -and ((Get-Date) - $hit.Time).TotalSeconds -lt $script:TcpkLoaderHostTtlSec) { return $hit.Result }

    $res = [pscustomobject]@{ Root = "$Root"; RootNames = @(); SearchTerms = @(); Classes = @(); Unread = @() }
    $broad = (-not $ck -or (Test-TcpkLoadPointRootTooBroad -Root $Root))
    if (-not $broad) {
        $res.RootNames = @(Get-TcpkRootNames -Root $Root)
        $res.SearchTerms = @(Get-TcpkRootSearchTerms -Names $res.RootNames)
    }
    if (-not $res.SearchTerms.Count) {
        $res.Unread = @("COM registrations (the audited path '$Root' is a system-wide directory, so a server below it is not necessarily the target's)")
        return $res
    }
    $f = Find-TcpkComClasses -Text $res.SearchTerms -RootNames $res.RootNames
    $res.Classes = @($f.Classes | Where-Object { $_.InTree })
    $res.Unread = @($f.Unread)
    $script:TcpkComTargetCache[$ck] = @{ Time = (Get-Date); Result = $res }
    return $res
}


# =====================================================================================
# Who runs an out-of-process server. Loader facts, all documented for the AppID key:
#   LocalService   COM starts that Windows service. LocalServer32 and RunAs are not used.
#   RunAs          the account the server runs under: 'Interactive User' is whoever is logged on
#                  interactively, anything else is one account.
#   neither        the server runs as the user who activates the class.
#   DllSurrogate   the InprocServer32 DLL can be hosted out of process, in dllhost.exe when the
#                  value is empty, under the same identity rules.
# =====================================================================================

# The identity behind an AppID, plus its two permission values.
# Returns [pscustomobject]@{ AppId; View; Key; Exists; Kind; Grade; Account; Class; RunAs; Service;
# HasSurrogate; Surrogate; Launch; Access; ElevationFlag; Text; Unread }.
#   Kind   service | runas | launching-user | unknown
#   Class  loader class: system | service-account | none-found
#   Grade  what it means to a standard user who can reach the server:
#     privileged     LocalSystem, a service account or the account of a service
#     other-account  one named account. What that account may do is not measured.
#     interactive    whoever is logged on interactively
#     caller         the user who activates it: no boundary
#     inactive       the service is disabled or not installed, so activation fails
#     unknown        the key was not read
#   Launch, Access  byte[] of LaunchPermission and AccessPermission, $null when not set
function Get-TcpkComAppIdentity {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$AppId, [string]$View = '64')
    $res = [pscustomobject]@{
        AppId = "$AppId"; View = $View; Key = ''; Exists = $false; Kind = 'launching-user'; Grade = 'caller'; Account = ''; Class = 'none-found'
        RunAs = ''; Service = ''; HasSurrogate = $false; Surrogate = ''; Launch = $null; Access = $null; ElevationFlag = $false
        Text = 'The server runs as the user who activates the class.'; Unread = @()
    }
    if (-not $AppId) { return $res }
    $res.Key = "$script:TcpkComClassesKey\AppID\$AppId"
    $r = Read-TcpkRegKeyRaw -Key $res.Key -View $View -IncludeSubKeyNames
    if (-not $r.Ok) {
        $res.Kind = 'unknown'; $res.Grade = 'unknown'
        $res.Text = 'The AppID key could not be read, so the account the server runs under is not known.'
        $res.Unread = @("$(Format-TcpkRegKeyView $res.Key $View) ($($r.Error))")
        return $res
    }
    if (-not $r.Exists) { return $res }
    $res.Exists = $true
    $val = @{}
    foreach ($n in 'RunAs', 'LocalService', 'DllSurrogate', 'LaunchPermission', 'AccessPermission') {
        $v = Get-TcpkServiceDllRegValue -Read $r -Name $n
        if ($v) { $val[$n] = $v.Value }
    }
    $res.RunAs = "$($val['RunAs'])".Trim()
    $res.Service = "$($val['LocalService'])".Trim()
    $res.HasSurrogate = $val.ContainsKey('DllSurrogate')
    $res.Surrogate = "$($val['DllSurrogate'])".Trim()
    $res.Launch = $val['LaunchPermission']
    $res.Access = $val['AccessPermission']
    if (@($r.SubKeyNames) -contains 'Elevation') {
        $e = Get-TcpkRegValueRaw -Key "$($res.Key)\Elevation" -Name 'Enabled' -View $View
        $res.ElevationFlag = ($e.Found -and "$($e.Value)" -eq '1')
        if (-not $e.Ok) { $res.Unread += "$(Format-TcpkRegKeyView "$($res.Key)\Elevation" $View) ($($e.Error))" }
    }

    if ($res.Service) {
        $res.Kind = 'service'
        $sk = "HKLM\SYSTEM\CurrentControlSet\Services\$($res.Service)"
        $kr = Read-TcpkRegKeyRaw -Key $sk -View $View
        if ($kr.Ok -and -not $kr.Exists) {
            $res.Grade = 'inactive'
            $res.Text = "The AppID names the service '$($res.Service)', which is not installed, so activation fails."
            return $res
        }
        $ctx = Get-TcpkServiceDllContext -ServiceName $res.Service -KeyRead $kr -HostInfo $null
        $res.Account = "$($ctx.Account)"
        if (-not $kr.Ok) {
            $res.Grade = 'unknown'
            $res.Unread += "$sk ($($kr.Error))"
        } elseif ($ctx.Start -eq 'disabled') {
            $res.Grade = 'inactive'
        } elseif ($ctx.Privileged) {
            $res.Grade = 'privileged'
            $res.Class = "$($ctx.Class)"
        }
        $res.Text = "The server is the service '$($res.Service)'. $($ctx.WhoText)"
        if ($res.Grade -eq 'inactive') { $res.Text += ' It is disabled, so activation fails until an administrator enables it.' }
        return $res
    }
    if (-not $res.RunAs) { return $res }

    $res.Kind = 'runas'
    $res.Account = $res.RunAs
    if ($res.RunAs -ieq 'Interactive User') {
        $res.Grade = 'interactive'
        $res.Text = 'The server runs as the user who is logged on interactively, whoever activates it. That is a boundary only for a caller who is somebody else, in another session or over the network.'
        return $res
    }
    $ac = Get-TcpkLoaderAccountClass -Name $res.RunAs
    if ($ac.Class -eq 'system' -or $ac.Class -eq 'service-account') {
        $res.Grade = 'privileged'; $res.Class = "$($ac.Class)"; $res.Account = "$($ac.Account)"
        $res.Text = "The server runs as $($ac.Account), whoever activates it."
        return $res
    }
    $res.Grade = 'other-account'
    # The scanning user's own account is not another principal (the rule for task accounts).
    if (-not $ac.Sid -or $ac.Sid -ne (Get-TcpkCurrentUserSid)) { $res.Class = 'service-account' }
    $res.Text = "The server runs as the account '$($res.RunAs)', whoever activates it. What that account may do was not measured."
    return $res
}

# The process that loads one server of a class, as a loader context.
#   -Server    a New-TcpkComServer record of -Class
#   -Identity  Get-TcpkComAppIdentity of the AppID of -Class
# Returns [pscustomobject]@{ Used; OutOfProcess; Class; Token; Text }. Used is $false for a
# LocalServer32 COM never starts because the AppID names a service.
function Get-TcpkComServerLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Class, [Parameter(Mandatory)]$Server, [Parameter(Mandatory)]$Identity)
    $res = [pscustomobject]@{ Used = $true; OutOfProcess = $false; Class = 'none-found'; Token = 'none-found'; Text = 'The file is loaded into whichever process activates the class.' }
    $via = ''
    if ($Server.SubKey -eq 'LocalServer32') {
        if ($Identity.Kind -eq 'service') { $res.Used = $false; $res.Text = 'COM starts the service the AppID names, not this file.'; return $res }
    } elseif ($Server.SubKey -eq 'InprocServer32' -and $Identity.HasSurrogate) {
        $via = Get-TcpkWinPathLeaf $Identity.Surrogate
        if (-not $via) { $via = 'dllhost.exe' }
    } else {
        return $res
    }
    $res.OutOfProcess = $true
    $res.Text = "$($Identity.Text)"
    $res.Class = "$($Identity.Class)"
    if ($res.Class -ne 'none-found') {
        $res.Token = (New-TcpkLoaderContext -Kind 'com' -Name $Class.Clsid -Account $Identity.Account -Class $res.Class -Via $via).Tag
    }
    return $res
}
