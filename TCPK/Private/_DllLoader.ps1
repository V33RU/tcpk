#requires -Version 5.1
# Who runs a binary under the audited path.
#
# A DLL plant crosses a privilege boundary only when the process that loads the planted file
# runs as someone other than the user who wrote it. _DllResolve.ps1 answers "can a file of
# this name be planted where the loader looks". This file answers "and who loads it". Five
# sources, all read without running anything:
#
#   service   Win32_Service PathName gives the image, StartName the account. Disabled
#             services are skipped: they cannot start. Windows only.
#   task      Schedule.Service Exec actions give the image, the principal gives the account
#             and run level. Disabled tasks are skipped. A task whose principal is a group
#             runs as each logged-on member and is recorded only at the highest run level,
#             except Administrators, recorded at both. A task under one named account is
#             recorded like a service under that account, unless it is the scanning account.
#             A standard user only sees the tasks it may read. Windows only. The directory the
#             task starts the image in is kept as stored (StartIn); _CwdSearch.ps1 reads it.
#   manifest  requestedExecutionLevel requireAdministrator or highestAvailable in the exe's
#             own manifest. Read from the file, so it works on any host.
#   ServiceDll  the DLL svchost.exe loads for a shared service, with the account of the service.
#             Windows only.
#   COM       a program or DLL that COM, WMI, COM+ or MMC runs under an account of its own. Windows
#             only. This and the ServiceDll reader are in _HostedDll.ps1.
#
# A DLL under the root inherits the context of every privileged exe whose static or delay
# import closure reaches it through the exe directory, which is where the loader looks for a
# bare-name import. A DLL loaded at run time by full path is not seen here.
#
# A HOSTED DLL (HostImage is set) is loaded by a Windows process such as svchost.exe. The account is
# known, the folder that process searches first for the DLL's own imports is not: see the top of
# _HostedDll.ps1. The folder of such a DLL is therefore never reported as a known application
# directory, and a plant there is a lead without boundary=true.
#
# Only positive evidence is reported. No match means "none found on this host", never "runs
# as the invoking user": a copied install is not registered as a service on the scan host.

$script:TcpkLoaderHostIndex     = $null
$script:TcpkLoaderHostIndexTime = [datetime]::MinValue
$script:TcpkLoaderHostTtlSec    = 300
$script:TcpkLoaderRootIndex     = @{}
$script:TcpkLoaderClosureCap    = 5000

function Clear-TcpkLoaderContextCache {
    [CmdletBinding()]
    param([switch]$IncludeHost)
    $script:TcpkLoaderRootIndex = @{}
    # Image-load policy (_ImageLoadPolicy.ps1): host state, but cheap to read again and tied to the
    # exes of the target, so it goes with the target caches.
    $script:TcpkImageLoadPolicyCache    = @{}
    $script:TcpkImporterLoadPolicyCache = @{}
    $script:TcpkSearchControlCache = @{}      # _NativeSearchControls.ps1: rests on the root index too
    $script:TcpkCwdHostPolicyCache = $null    # _CwdSearch.ps1
    if ($IncludeHost) {
        $script:TcpkLoaderHostIndex     = $null
        $script:TcpkLoaderHostIndexTime = [datetime]::MinValue
        Clear-TcpkHostedDllCache    # _HostedDll.ps1
        $script:TcpkMachinePathPlantCache = $null
        $script:TcpkPathHolderCache = @{}
        $script:TcpkPathBarCache    = @{}
        $script:TcpkLocalUserCache  = $null    # _NamedUserAcl.ps1
    }
}

# Comparison key for a path: quotes and the \??\ prefix removed, made absolute when it is
# rooted on this host, separators unified, lower case. Only used to compare, never to open.
function ConvertTo-TcpkLoaderKey {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $p = $Path.Trim().Trim('"')
    if ($p.StartsWith('\??\')) { $p = $p.Substring(4) }
    if (-not $p -or $p.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return '' }
    try { if ([System.IO.Path]::IsPathRooted($p)) { $p = [System.IO.Path]::GetFullPath($p) } } catch { return '' }
    return ($p -replace '/', '\').TrimEnd('\').ToLowerInvariant()
}

# The image a service PathName starts, resolved the way CreateProcess resolves a command line
# with no application name (which is how the SCM starts a service):
#   quoted   the quoted token, with .exe appended when the file name has no extension
#   unquoted each space-delimited prefix in turn, with .exe appended when it has no extension;
#            the first one that exists as a FILE wins (a directory such as "Acme.com Agent" is
#            skipped, as CreateProcess skips it). When none exists on this host, the text up to
#            the first .exe/.com/.scr followed by a space or the end is used.
# Environment variables are expanded. '' when no image can be read. A command on a share is not looked
# up there: the text decides.
function Get-TcpkCommandImagePath {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    $withExe = {
        param([string]$p)
        $cut = [Math]::Max($p.LastIndexOf('\'), $p.LastIndexOf('/'))
        $leaf = $p.Substring($cut + 1)
        if ($leaf -and $leaf.IndexOf('.') -lt 0) { return "$p.exe" }
        return $p
    }
    $isFile = {
        param([string]$p)
        if (-not $p -or $p.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $false }
        try { return [System.IO.File]::Exists($p) } catch { return $false }
    }
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return (& $withExe $c.Substring(1, $end - 1)) }
        return ''
    }
    $parts = $c.Split(' ')
    # The first word holds the drive or the server, which is the same for every longer prefix.
    $net = [bool](Get-TcpkPathLocality -Path $parts[0]).IsNetwork
    for ($i = 1; $i -le $parts.Count -and -not $net; $i++) {
        $cand = ($parts[0..($i - 1)] -join ' ').TrimEnd()
        if (-not $cand) { continue }
        foreach ($x in @($cand, (& $withExe $cand)) | Select-Object -Unique) {
            if (& $isFile $x) { return $x }
        }
    }
    $m = [regex]::Match($c, '(?i)^(.*?\.(?:exe|com|scr))(?=\s|$)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}

# Account class of a principal name or SID string:
#   system           LocalSystem (S-1-5-18)
#   service-account  LocalService, NetworkService, NT SERVICE\* virtual accounts
#   group            a well-known group of ordinary users (Users, INTERACTIVE, ...)
#   user             anything else: one named account
# An empty service StartName means LocalSystem. Names are translated to a SID when they can
# be, so a localized "NT AUTHORITY" spelling still classifies.
function Get-TcpkLoaderAccountClass {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Name, [switch]$Service)
    $n = "$Name".Trim()
    if (-not $n) {
        if ($Service) { return [pscustomobject]@{ Account = 'LocalSystem'; Class = 'system'; Sid = 'S-1-5-18' } }
        return [pscustomobject]@{ Account = ''; Class = 'user'; Sid = '' }
    }
    $sid = ''
    if ($n -match '^S-1-[0-9-]+$') {
        $sid = $n
    } else {
        try { $sid = ([System.Security.Principal.NTAccount]$n).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = '' }
    }
    if ($sid -eq 'S-1-5-18' -or $n -ieq 'LocalSystem' -or $n -ieq 'SYSTEM' -or $n -ieq 'NT AUTHORITY\SYSTEM') {
        return [pscustomobject]@{ Account = 'LocalSystem'; Class = 'system'; Sid = 'S-1-5-18' }
    }
    if ($sid -eq 'S-1-5-19' -or $n -match '(?i)^(NT AUTHORITY\\)?LOCAL ?SERVICE$') {
        return [pscustomobject]@{ Account = 'LocalService'; Class = 'service-account'; Sid = 'S-1-5-19' }
    }
    if ($sid -eq 'S-1-5-20' -or $n -match '(?i)^(NT AUTHORITY\\)?NETWORK ?SERVICE$') {
        return [pscustomobject]@{ Account = 'NetworkService'; Class = 'service-account'; Sid = 'S-1-5-20' }
    }
    if ($sid.StartsWith('S-1-5-80-') -or $n -like 'NT SERVICE\*') {
        return [pscustomobject]@{ Account = $n; Class = 'service-account'; Sid = $sid }
    }
    # Well-known groups a standard user belongs to (Users, Authenticated Users, INTERACTIVE,
    # Everyone, Domain Users): a principal of this kind runs as whoever is logged on, not as
    # one account.
    if (($sid -and (Test-TcpkLowPrivSid $sid)) -or
        $n -match '(?i)^((BUILTIN|NT AUTHORITY)\\)?(Users|Authenticated Users|INTERACTIVE|Everyone)$') {
        return [pscustomobject]@{ Account = $n; Class = 'group'; Sid = $sid }
    }
    return [pscustomobject]@{ Account = $n; Class = 'user'; Sid = $sid }
}

# SID of the account running the scan, '' when it cannot be read (off Windows). A function of
# its own so tests can supply one.
function Get-TcpkCurrentUserSid {
    [CmdletBinding()]
    param()
    try { return "$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)" } catch { return '' }
}

# One loader context. Tag is the Evidence form: kind:name[:account][ under wrapper][ in host][ via module].
# Separators used by Evidence parsers (, ; | =) are replaced in the free-text parts. StartIn is for a
# task: the working directories its actions give this image, as stored, empty ones left out.
#   Via           the exe, or the hosted DLL, whose imports lead to this module; '' for the module the
#                 source names
#   HostImage     path of the process that loads a hosted DLL, '' when the process is the target's own
#   Unsure        what the account rests on that is not established, '' when all of it was read
#   UnloadOnStop  svchost.exe unloads the ServiceDll when the service stops (ServiceDllUnloadOnStop)
#   Wrapper       the service wrapper that starts the program (_ServicePayload.ps1), '' without one
function New-TcpkLoaderContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Kind,
        [AllowEmptyString()][string]$Name = '',
        [AllowEmptyString()][string]$Account = '',
        [Parameter(Mandatory)][string]$Class,
        [AllowEmptyString()][string]$Via = '',
        [AllowEmptyCollection()][AllowEmptyString()][string[]]$StartIn = @(),
        [AllowEmptyString()][string]$HostImage = '',
        [AllowEmptyString()][string]$Unsure = '',
        [AllowEmptyString()][string]$Wrapper = '',
        [switch]$UnloadOnStop
    )
    $clean = { param($s) ("$s" -replace '[,;|=]', '_').Trim() }
    $tag = "${Kind}:$(& $clean $Name)"
    if ($Account) { $tag = "${tag}:$(& $clean $Account)" }
    if ($Wrapper) { $tag = "$tag under $(& $clean $Wrapper)" }
    if ($HostImage) { $tag = "$tag in $(& $clean (Get-TcpkWinPathLeaf $HostImage))" }
    if ($Via) { $tag = "$tag via $(& $clean $Via)" }
    [pscustomobject]@{
        Kind = $Kind; Name = $Name; Account = $Account; Class = $Class; Via = $Via; Tag = $tag; StartIn = [string[]]@($StartIn | Where-Object { "$_".Trim() })
        HostImage = $HostImage; Unsure = $Unsure; UnloadOnStop = [bool]$UnloadOnStop; Wrapper = $Wrapper
    }
}

function Add-TcpkLoaderEntry {
    param([hashtable]$Map, [string]$Key, $Context)
    if (-not $Key) { return }
    if (-not $Map.ContainsKey($Key)) { $Map[$Key] = New-Object 'System.Collections.Generic.List[object]' }
    foreach ($c in $Map[$Key]) {
        if ($c.Tag -ne $Context.Tag) { continue }
        # Two actions of one task can start the same image in different directories.
        if (@($Context.StartIn).Count) { $c.StartIn = [string[]]@(@($c.StartIn) + @($Context.StartIn) | Select-Object -Unique) }
        return
    }
    $Map[$Key].Add($Context)
}

# The context a module gets from the one that imports it.
function Copy-TcpkLoaderContext {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Via)
    if ($Context.Via) { $Via = $Context.Via }
    New-TcpkLoaderContext -Kind $Context.Kind -Name $Context.Name -Account $Context.Account -Class $Context.Class -Via $Via `
        -HostImage $Context.HostImage -Unsure $Context.Unsure -Wrapper "$($Context.Wrapper)" -UnloadOnStop:$Context.UnloadOnStop
}

# A per-user service (SERVICE_USER_SERVICE, 0x40 in Type) runs as the logged-on user. Windows lists no
# account for it, as for a LocalSystem service without ObjectName, so the type decides. $null when it
# was not read.
function Test-TcpkPerUserService {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    $v = Get-TcpkRegValueRaw -Key "HKLM\SYSTEM\CurrentControlSet\Services\$Name" -Name 'Type' -View '64'
    if (-not $v.Ok -or -not $v.Found) { return $null }
    return (([int64]$v.Value -band 0x40) -ne 0)
}

# Services into the map. Returns 'evaluated', 'partial' (the type of a service was not read) or 'failed'.
#   -Shared  list that takes the services started in svchost.exe, for Add-TcpkLoaderServiceDlls
#   -Started  list that takes { Name; PathName; Image } of every service, for Read-TcpkServicePayloads
function Add-TcpkLoaderServices {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Map, [AllowNull()][AllowEmptyCollection()]$Shared = $null, [AllowNull()][AllowEmptyCollection()]$Started = $null)
    $svcs = $null
    try {
        $svcs = @(Get-TcpkCimSafe -ClassName Win32_Service -Property @('Name', 'PathName', 'StartName', 'StartMode') -Strict)
    } catch {
        Write-Verbose "loader context: service enumeration failed: $($_.Exception.Message)"
        return 'failed'
    }
    $state = 'evaluated'
    foreach ($s in $svcs) {
        if (-not $s) { continue }
        if ("$($s.StartMode)" -ieq 'Disabled') { continue }
        if ($null -ne $Shared -and "$($s.PathName)" -like '*svchost.exe*') { $Shared.Add($s) }
        $img = Get-TcpkCommandImagePath -CommandLine "$($s.PathName)"
        if ($null -ne $Started) { $Started.Add([pscustomobject]@{ Name = "$($s.Name)"; PathName = "$($s.PathName)"; Image = "$img" }) }
        $key = ConvertTo-TcpkLoaderKey $img
        if (-not $key) { continue }
        $unsure = ''
        if (-not "$($s.StartName)".Trim()) {
            $perUser = Test-TcpkPerUserService -Name "$($s.Name)"
            if ($perUser) { continue }
            if ($null -eq $perUser) {
                Write-Verbose "loader context: service $($s.Name) lists no account and its type was not read"
                $unsure = 'service-type-not-read'
                $state = 'partial'
            }
        }
        $ac = Get-TcpkLoaderAccountClass -Name "$($s.StartName)" -Service
        $cls = $ac.Class
        # Any service is started by the SCM under its own account, which is not the standard
        # user who would plant the file. A named user account is still a different principal.
        if ($cls -eq 'user' -or $cls -eq 'group') { $cls = 'service-account' }
        Add-TcpkLoaderEntry -Map $Map -Key $key -Context (New-TcpkLoaderContext -Kind 'service' -Name "$($s.Name)" -Account $ac.Account -Class $cls -Unsure $unsure)
    }
    return $state
}

# The Task Scheduler COM client. A function of its own so tests can supply a fake.
function New-TcpkTaskSchedulerClient {
    [CmdletBinding()]
    param()
    return (New-Object -ComObject 'Schedule.Service')
}

# Does this account see only a part of the scheduled tasks? Task Scheduler leaves out every task the
# caller may not read, without an error (documented for its task enumeration). A task an installer
# registers for SYSTEM is normally readable by administrators only, so a scan that is not elevated
# misses the tasks that matter here. Not known counts as a part.
function Test-TcpkTaskListFiltered {
    [CmdletBinding()]
    param()
    if (-not (Test-TcpkIsWindows)) { return $false }
    try { return (-not (Test-TcpkIsAdmin)) } catch { return $true }
}

# Scheduled tasks into the map. Returns 'evaluated', 'partial' (also for a scan that is not
# elevated) or 'failed'.
#   -DllCommands  list that takes the actions that load a DLL (_CommandDll.ps1)
function Add-TcpkLoaderTasks {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Map, [AllowNull()][AllowEmptyCollection()]$DllCommands = $null)
    $ts = $null
    try {
        $ts = New-TcpkTaskSchedulerClient
        $ts.Connect()
    } catch {
        Write-Verbose "loader context: task scheduler unavailable: $($_.Exception.Message)"
        return 'failed'
    }
    $state = 'evaluated'
    $stack = New-Object System.Collections.Stack
    try { $stack.Push($ts.GetFolder('\')) } catch { return 'failed' }
    $acctCache = @{}
    $curSid = $null
    $n = 0
    while ($stack.Count -gt 0) {
        $fo = $stack.Pop()
        $tasks = @()
        try { $tasks = @($fo.GetTasks(1)) } catch { $state = 'partial' }   # 1 = TASK_ENUM_HIDDEN
        foreach ($t in $tasks) {
            $n++
            if ($n -gt 20000) { $state = 'partial'; break }
            # PowerShell returns $null for a property whose getter fails, so $null is a failed read here.
            $enabled = $null
            try { $enabled = $t.Enabled } catch { $enabled = $null }
            if ($null -eq $enabled) { $state = 'partial' }
            elseif (-not $enabled) { continue }
            $def = $null
            try { $def = $t.Definition } catch { $def = $null }
            if (-not $def) { $state = 'partial'; continue }
            $uid = ''; $gid = ''; $rl = 0
            try {
                $pr = $def.Principal
                if ($null -eq $pr) { $state = 'partial' }
                $uid = "$($pr.UserId)"
                $gid = "$($pr.GroupId)"
                $rl = [int]$pr.RunLevel
            } catch { $state = 'partial' }
            # No principal read: the account it runs as is unknown, so claim nothing.
            if (-not $uid -and -not $gid) { continue }
            if (-not $acctCache.ContainsKey($uid)) { $acctCache[$uid] = Get-TcpkLoaderAccountClass -Name $uid }
            $ac = $acctCache[$uid]
            $cls = $ac.Class
            $acct = $ac.Account
            if (-not $uid -and $gid) {
                $acct = $gid
                $cls = 'group'
                if (-not $acctCache.ContainsKey("g|$gid")) { $acctCache["g|$gid"] = Get-TcpkLoaderAccountClass -Name $gid }
                $gac = $acctCache["g|$gid"]
                if ($gac.Sid -eq 'S-1-5-32-544' -or $gid -match '(?i)^(BUILTIN\\)?Administrators$') { $cls = 'admins' }
            }
            # A group principal runs as each logged-on member. For a group of ordinary users (or
            # one whose members are not known here) the limited run level may be the planter's
            # own token: no boundary claimed. At the highest run level an administrator who logs
            # on runs it elevated. The standard user who plants is never in Administrators, so
            # that group is a boundary at either level: elevated, or the administrator's session.
            if ($cls -eq 'admins') {
                $cls = 'elevated'
                if ($rl -eq 1) { $acct = "$acct (highest)" } else { $acct = "$acct (limited)" }
            } elseif ($cls -eq 'group') {
                if ($rl -ne 1) { continue }   # 1 = TASK_RUNLEVEL_HIGHEST
                $cls = 'elevated'
                $acct = "$acct (highest)"
            } elseif ($cls -eq 'user') {
                # A named account runs the task with that account's token whatever the logon
                # type (3 and 6 in that user's session, 1, 2 and 6 without one in the
                # background). It is the planter's own token only when it is the account running
                # this scan: then the group rule applies. Any other account is a different
                # principal from the standard user who plants the file, the same rule as a
                # service under a named account.
                if ($null -eq $curSid) { $curSid = Get-TcpkCurrentUserSid }
                $self = ($ac.Sid -and $curSid -and $ac.Sid -eq $curSid)
                if ($self) {
                    if ($rl -ne 1) { continue }
                    $cls = 'elevated'
                    $acct = "$acct (highest)"
                } else {
                    $cls = 'service-account'
                    if ($rl -eq 1) { $acct = "$acct (highest)" }
                }
            }
            $tn = ''
            try { $tn = "$($t.Path)" } catch { $tn = '' }
            $acts = $null
            try { $acts = $def.Actions } catch { $acts = $null }
            if ($null -eq $acts) { $state = 'partial' }
            $acts = @($acts | Where-Object { $null -ne $_ })
            foreach ($a in $acts) {
                $type = -1
                try { $type = [int]$a.Type } catch { }
                Add-TcpkTaskDllAction -List $DllCommands -Action $a -Type $type -Name $tn -Account $acct -Class $cls
                if ($type -ne 0) { continue }   # 0 = TASK_ACTION_EXEC
                $raw = $null
                try { $raw = $a.Path } catch { $raw = $null }
                if ($null -eq $raw) { $state = 'partial' }
                $img = [Environment]::ExpandEnvironmentVariables("$raw".Trim().Trim('"'))
                $key = ConvertTo-TcpkLoaderKey $img
                if (-not $key) { continue }
                $wd = ''
                try { $wd = "$($a.WorkingDirectory)" } catch { $state = 'partial' }
                Add-TcpkLoaderEntry -Map $Map -Key $key -Context (New-TcpkLoaderContext -Kind 'task' -Name $tn -Account $acct -Class $cls -StartIn @($wd))
            }
        }
        $subs = @()
        try { $subs = @($fo.GetFolders(0)) } catch { $state = 'partial' }
        foreach ($s in $subs) { $stack.Push($s) }
    }
    if ($state -eq 'evaluated' -and (Test-TcpkTaskListFiltered)) {
        Write-Verbose 'loader context: not elevated, so tasks only administrators may read are not listed'
        $state = 'partial'
    }
    return $state
}

# Host index: image key -> service and task contexts. Built once and reused for
# $script:TcpkLoaderHostTtlSec seconds, so the phantom and side-load checks in one audit share
# one enumeration. Hosted has the ServiceDll files in a map of their own: the consumers of Map ask
# for programs. DllCommands are the rundll32, regsvr32 and COM handler commands, Payloads what service
# wrappers start; the programs among them are in Map.
function New-TcpkLoaderHostIndex {
    [CmdletBinding()]
    param()
    $map = @{}
    $hosted = @{}
    $svc = 'not-evaluated'
    $tsk = 'not-evaluated'
    $sdl = 'not-evaluated'
    $payloads = @()
    $dllCmds = New-Object 'System.Collections.Generic.List[object]'
    if (Test-TcpkDllResolveOnWindows) {
        $shared = New-Object 'System.Collections.Generic.List[object]'
        $started = New-Object 'System.Collections.Generic.List[object]'
        $svc = Add-TcpkLoaderServices -Map $map -Shared $shared -Started $started
        $tsk = Add-TcpkLoaderTasks -Map $map -DllCommands $dllCmds
        $payloads = @(Read-TcpkServicePayloads -Services $started.ToArray() -Map $map -DllCommands $dllCmds)
        $sdl = $svc
        if ($svc -eq 'evaluated') { $sdl = Add-TcpkLoaderServiceDlls -Map $hosted -Services $shared.ToArray() }
    }
    [pscustomobject]@{ Map = $map; Services = $svc; Tasks = $tsk; Hosted = $hosted; ServiceDlls = $sdl; DllCommands = $dllCmds.ToArray(); Payloads = $payloads }
}

function Get-TcpkLoaderHostIndex {
    [CmdletBinding()]
    param()
    $now = [datetime]::UtcNow
    if ($null -ne $script:TcpkLoaderHostIndex -and
        ($now - $script:TcpkLoaderHostIndexTime).TotalSeconds -lt $script:TcpkLoaderHostTtlSec) {
        return $script:TcpkLoaderHostIndex
    }
    $idx = New-TcpkLoaderHostIndex
    $script:TcpkLoaderHostIndex = $idx
    $script:TcpkLoaderHostIndexTime = $now
    return $idx
}

# Root index: importer key -> contexts, for every process image under Root and every DLL its
# import closure reaches through the exe directory. Built on first use per root.
function Get-TcpkLoaderRootIndex {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $rk = ConvertTo-TcpkLoaderKey $Root
    if ($script:TcpkLoaderRootIndex.ContainsKey($rk)) { return $script:TcpkLoaderRootIndex[$rk] }

    $hostIdx = Get-TcpkLoaderHostIndex
    $map = @{}
    $seeds = New-Object 'System.Collections.Generic.List[object]'
    $hostedSeeds = New-Object 'System.Collections.Generic.List[object]'

    # What COM, WMI, COM+ and MMC run: programs of the target, and DLLs a Windows process loads.
    $com = Get-TcpkTargetComHosts -Root $Root
    $comMap = @{}
    foreach ($h in @($com.Hosts)) {
        if ($h.Status -ne 'resolved') { continue }
        Add-TcpkLoaderEntry -Map $comMap -Key (ConvertTo-TcpkLoaderKey $h.Path) `
            -Context (New-TcpkLoaderContext -Kind $h.Kind -Name $h.Name -Account $h.Account -Class $h.Class -HostImage $h.HostImage -Unsure $h.Unsure)
    }
    $cmdState = Add-TcpkLoaderCommandDlls -Map $comMap -Root $Root -HostIndex $hostIdx
    $sdlMap = @{}
    if ($hostIdx.PSObject.Properties['Hosted'] -and $hostIdx.Hosted) { $sdlMap = $hostIdx.Hosted }

    foreach ($pe in @(Get-TcpkPeFiles -Path $Root)) {
        if (-not $pe) { continue }
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($pe.FullName).ToLowerInvariant() } catch { continue }
        $isExe = ($script:TcpkProcessImageExts -contains $ext)
        if (-not $isExe -and -not $sdlMap.Count -and -not $comMap.Count) { continue }
        $k = ConvertTo-TcpkLoaderKey $pe.FullName
        if (-not $isExe) {
            $hc = @(@($sdlMap[$k], $comMap[$k]) | Where-Object { $_ } | ForEach-Object { $_ } | Where-Object { $_.HostImage })
            foreach ($c in $hc) { Add-TcpkLoaderEntry -Map $map -Key $k -Context $c }
            if ($hc.Count) { $hostedSeeds.Add([pscustomobject]@{ Path = $pe.FullName; Contexts = $hc }) }
            continue
        }
        $ctxs = New-Object 'System.Collections.Generic.List[object]'
        if ($hostIdx.Map.ContainsKey($k)) { foreach ($c in $hostIdx.Map[$k]) { $ctxs.Add($c) } }
        if ($comMap.ContainsKey($k)) { foreach ($c in $comMap[$k]) { if (-not $c.HostImage) { $ctxs.Add($c) } } }
        $lvl = Get-TcpkPeExecutionLevel -Path $pe.FullName
        if ($lvl -eq 'requireAdministrator' -or $lvl -eq 'highestAvailable') {
            $ctxs.Add((New-TcpkLoaderContext -Kind 'manifest' -Name $lvl -Class 'elevated'))
        }
        foreach ($c in $ctxs) { Add-TcpkLoaderEntry -Map $map -Key $k -Context $c }
        if ($ctxs.Count) { $seeds.Add([pscustomobject]@{ Path = $pe.FullName; Contexts = $ctxs.ToArray() }) }
    }

    # Import closure from each privileged exe. The loader looks for a bare-name import of any
    # module in the process in the exe directory, so only files there are followed. A KnownDLL
    # or API set name is satisfied before that directory and is not followed.
    # From a hosted DLL the files beside it are followed, with less: its static imports only (a delay
    # import is never searched for there), and no name the system directory has (that copy is taken
    # when the host does not ask for the folder of the DLL).
    $visits = 0
    $capped = $false
    foreach ($seed in @($seeds.ToArray()) + @($hostedSeeds.ToArray())) {
        $isHosted = [bool]$seed.Contexts[0].HostImage
        $exeDir = ''
        try { $exeDir = [System.IO.Path]::GetDirectoryName($seed.Path) } catch { $exeDir = '' }
        if (-not $exeDir) { continue }
        $files = @{}
        try {
            foreach ($f in [System.IO.Directory]::EnumerateFiles($exeDir)) {
                $files[[System.IO.Path]::GetFileName($f).ToLowerInvariant()] = $f
            }
        } catch { continue }
        $viaName = [System.IO.Path]::GetFileName($seed.Path)
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        [void]$seen.Add($seed.Path)
        $q = New-Object System.Collections.Queue
        $q.Enqueue($seed.Path)
        while ($q.Count -gt 0) {
            $visits++
            if ($visits -gt $script:TcpkLoaderClosureCap) { $capped = $true; break }
            $cur = $q.Dequeue()
            $info = $null
            try { $info = Read-TcpkPe -Path $cur } catch { $info = $null }
            if (-not $info) { continue }
            $bits = '64'
            $p64 = $info.PSObject.Properties['IsPE32Plus']
            if ($p64 -and -not $p64.Value) { $bits = '32' }
            $known = (Get-TcpkKnownDllSet -Bitness $bits).Set
            $imports = @($info.Imports)
            if (-not $isHosted) { $imports += @($info.DelayImports) }
            foreach ($imp in $imports) {
                if ([string]::IsNullOrWhiteSpace("$imp")) { continue }
                if (Test-TcpkIsApiSetName -Name "$imp") { continue }
                $stem = ConvertTo-TcpkDllStem -Name "$imp"
                if (-not $stem -or $known.Contains($stem)) { continue }
                if (-not $files.ContainsKey($stem)) { continue }
                if ($isHosted -and (Test-TcpkDllInSystemDirs -Stem $stem -Bitness $bits) -ne $false) { continue }
                $file = $files[$stem]
                if (-not $seen.Add($file)) { continue }
                $fk = ConvertTo-TcpkLoaderKey $file
                foreach ($c in $seed.Contexts) { Add-TcpkLoaderEntry -Map $map -Key $fk -Context (Copy-TcpkLoaderContext -Context $c -Via $viaName) }
                $q.Enqueue($file)
            }
        }
        if ($capped) { break }
    }
    if ($capped) { Write-Verbose "loader context: import closure stopped at $($script:TcpkLoaderClosureCap) modules under $Root" }

    # Application directory, independent of privilege: the loader searches the exe directory
    # for a bare-name import of any module in the process, so a DLL reached through the
    # imports of ANY exe in its own directory has that directory as its application
    # directory. One walk per directory; a DLL no exe reaches keeps an unknown app dir.
    # Every import edge the walk passes is kept (module key -> keys of the modules that import
    # it), so Get-TcpkImporterProcessImages can go back from a DLL to the exes that load it.
    $reached = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $parents = @{}
    $exePaths = @{}
    $byDir = @{}
    foreach ($pe in @(Get-TcpkPeFiles -Path $Root)) {
        if (-not $pe) { continue }
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($pe.FullName).ToLowerInvariant() } catch { continue }
        if ($script:TcpkProcessImageExts -notcontains $ext) { continue }
        $d = ''
        try { $d = [System.IO.Path]::GetDirectoryName($pe.FullName) } catch { $d = '' }
        if (-not $d) { continue }
        if (-not $byDir.ContainsKey($d)) { $byDir[$d] = New-Object 'System.Collections.Generic.List[string]' }
        $byDir[$d].Add($pe.FullName)
        $exePaths[(ConvertTo-TcpkLoaderKey $pe.FullName)] = $pe.FullName
    }
    $aVisits = 0
    $aCapped = $false
    foreach ($d in @($byDir.Keys)) {
        $files = @{}
        try {
            foreach ($f in [System.IO.Directory]::EnumerateFiles($d)) {
                $files[[System.IO.Path]::GetFileName($f).ToLowerInvariant()] = $f
            }
        } catch { continue }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $q = New-Object System.Collections.Queue
        foreach ($e in $byDir[$d]) { if ($seen.Add($e)) { $q.Enqueue($e) } }
        while ($q.Count -gt 0) {
            $aVisits++
            if ($aVisits -gt $script:TcpkLoaderClosureCap) { $aCapped = $true; break }
            $cur = $q.Dequeue()
            $curKey = ConvertTo-TcpkLoaderKey $cur
            $info = $null
            try { $info = Read-TcpkPe -Path $cur } catch { $info = $null }
            if (-not $info) { continue }
            $bits = '64'
            $p64 = $info.PSObject.Properties['IsPE32Plus']
            if ($p64 -and -not $p64.Value) { $bits = '32' }
            $known = (Get-TcpkKnownDllSet -Bitness $bits).Set
            foreach ($imp in (@($info.Imports) + @($info.DelayImports))) {
                if ([string]::IsNullOrWhiteSpace("$imp")) { continue }
                if (Test-TcpkIsApiSetName -Name "$imp") { continue }
                $stem = ConvertTo-TcpkDllStem -Name "$imp"
                if (-not $stem -or $known.Contains($stem)) { continue }
                if (-not $files.ContainsKey($stem)) { continue }
                $file = $files[$stem]
                $fk = ConvertTo-TcpkLoaderKey $file
                if (-not $parents.ContainsKey($fk)) { $parents[$fk] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase) }
                [void]$parents[$fk].Add($curKey)
                if (-not $seen.Add($file)) { continue }
                [void]$reached.Add($fk)
                $q.Enqueue($file)
            }
        }
        if ($aCapped) { break }
    }
    if ($aCapped) { Write-Verbose "loader context: app-dir closure stopped at $($script:TcpkLoaderClosureCap) modules under $Root" }

    $idx = [pscustomobject]@{
        Map = $map; Services = $hostIdx.Services; Tasks = $hostIdx.Tasks; Capped = $capped; Reached = $reached
        Parents = $parents; ExePaths = $exePaths; AppCapped = $aCapped
        ServiceDlls = 'not-evaluated'; Com = $com.State; Commands = $cmdState; Wrappers = 'evaluated'
    }
    if ($hostIdx.PSObject.Properties['ServiceDlls']) { $idx.ServiceDlls = "$($hostIdx.ServiceDlls)" }
    if ($hostIdx.PSObject.Properties['Payloads']) { $idx.Wrappers = Get-TcpkServicePayloadState -Payloads $hostIdx.Payloads -Programs @($exePaths.Values) }
    $script:TcpkLoaderRootIndex[$rk] = $idx
    return $idx
}

# The application directory the loader searches for an importer's bare-name imports.
#   Dir    for a process image, its own directory (a helper exe in tools\ is searched in
#          tools\, never in the scan root); for a DLL reached through the imports of an exe
#          in its own directory, that directory (the exe directory); for a hosted DLL its own
#          directory, which the host may or may not search; otherwise the scan root, the
#          approximation the checks used before. For a Python extension module (.pyd) the directory of
#          the programs that import the python3XY.dll shipped above it, when they share one.
#   Known  $true for a process image and for a reached DLL; $false for a hosted DLL no exe reaches
#          and when Dir is the scan-root approximation, so callers do not lower a score on a
#          directory that may be wrong.
#   Hosted $true when Dir is the directory of a hosted DLL and nothing else establishes it.
function Get-TcpkImporterAppDirInfo {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root
    )
    $unknown = [pscustomobject]@{ Dir = "$Root"; Known = $false; Hosted = $false }
    if (-not $ImporterPath -or -not $Root) { return $unknown }
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension($ImporterPath).ToLowerInvariant() } catch { return $unknown }
    if ($script:TcpkProcessImageExts -contains $ext) {
        $ed = Get-TcpkDllParentDir -Path $ImporterPath
        if (-not $ed) { return $unknown }
        return [pscustomobject]@{ Dir = $ed; Known = $true; Hosted = $false }
    }
    $idx = $null
    try { $idx = Get-TcpkLoaderRootIndex -Root $Root } catch { $idx = $null }
    if (-not $idx) { return $unknown }
    $k = ConvertTo-TcpkLoaderKey $ImporterPath
    $hit = $false
    if ($k -and $idx.PSObject.Properties['Reached'] -and $idx.Reached -and $idx.Reached.Contains($k)) { $hit = $true }
    $ctxs = @()
    if ($k -and $idx.Map.ContainsKey($k)) { $ctxs = @($idx.Map[$k] | Where-Object { $_ }) }
    if (@($ctxs | Where-Object { $_.Via -and -not $_.HostImage }).Count) { $hit = $true }
    $hosted = (-not $hit -and @($ctxs | Where-Object { $_.HostImage }).Count -gt 0)
    if (-not $hit -and -not $hosted) {
        if ($ext -ne '.pyd') { return $unknown }
        $info = $null
        try { $info = Read-TcpkPe -Path $ImporterPath } catch { $info = $null }
        $py = Get-TcpkPythonRuntime -ImporterPath $ImporterPath -Info $info -Top $Root
        if (-not $py.Dll) { return $unknown }
        $dirs = @((Get-TcpkImporterProcessImages -ImporterPath $py.Dll -Root $Root).Paths | ForEach-Object { Get-TcpkDllParentDir -Path $_ } | Select-Object -Unique)
        if ($dirs.Count -ne 1 -or -not $dirs[0]) { return $unknown }
        return [pscustomobject]@{ Dir = $dirs[0]; Known = $true; Hosted = $false }
    }
    $d = Get-TcpkDllParentDir -Path $ImporterPath
    if (-not $d) { return $unknown }
    return [pscustomobject]@{ Dir = $d; Known = $hit; Hosted = $hosted }
}

function Get-TcpkImporterAppDir {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root
    )
    return (Get-TcpkImporterAppDirInfo -ImporterPath $ImporterPath -Root $Root).Dir
}

# The process images known to load a module: a process image is its own; a DLL has every exe in
# its directory whose static or delay import closure reaches it, and the Windows program that loads
# it, or a DLL that imports it, as a hosted DLL.
#   Paths  full paths, empty when no exe was found
#   Known  $false when no exe was found, or when the import walk stopped at its cap: then an exe
#          that loads the module may be missing from the list, and the list is returned empty so a
#          setting common to "all" of them is not read from a part
# A process that loads the DLL by path at run time is not seen.
function Get-TcpkImporterProcessImages {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root
    )
    $unknown = [pscustomobject]@{ Paths = [string[]]@(); Known = $false }
    if (-not $ImporterPath) { return $unknown }
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension($ImporterPath).ToLowerInvariant() } catch { return $unknown }
    if ($script:TcpkProcessImageExts -contains $ext) { return [pscustomobject]@{ Paths = [string[]]@($ImporterPath); Known = $true } }
    if (-not $Root) { return $unknown }
    $idx = $null
    try { $idx = Get-TcpkLoaderRootIndex -Root $Root } catch { $idx = $null }
    if (-not $idx -or -not $idx.PSObject.Properties['Parents'] -or $idx.AppCapped) { return $unknown }
    $hits = New-Object 'System.Collections.Generic.List[string]'
    $hostExes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $q = New-Object System.Collections.Queue
    $start = ConvertTo-TcpkLoaderKey $ImporterPath
    [void]$seen.Add($start)
    $q.Enqueue($start)
    while ($q.Count -gt 0) {
        $cur = $q.Dequeue()
        if ($idx.ExePaths.ContainsKey($cur)) { $hits.Add($idx.ExePaths[$cur]) }
        if ($idx.Map.ContainsKey($cur)) { foreach ($c in $idx.Map[$cur]) { if ($c.HostImage -and $hostExes.Add($c.HostImage)) { $hits.Add($c.HostImage) } } }
        if (-not $idx.Parents.ContainsKey($cur)) { continue }
        foreach ($up in $idx.Parents[$cur]) { if ($seen.Add($up)) { $q.Enqueue($up) } }
    }
    if (-not $hits.Count) { return $unknown }
    $hits.Sort([System.StringComparer]::OrdinalIgnoreCase)
    return [pscustomobject]@{ Paths = $hits.ToArray(); Known = $true }
}

# Loader context of one importer.
#   Contexts   privileged contexts found (service, task, manifest, COM), each with Tag and Class. Those
#              that rest on something not established (Unsure) only with -IncludeUnverified: a caller
#              that claims a boundary from any context must not see them.
#   Class      strongest class found: system > service-account > elevated > none-found
#   Privileged Class is not none-found
#   Token      Evidence value: comma-joined tags, or none-found
#   HostToken  services:<state>,tasks:<state>,service-dlls:<state>,com:<state>: the sources that name a
#              loader. Added only when it applies: ,wrappers:partial (a service wrapper whose program is
#              not known), and for a DLL ,commands:partial (a rundll32, regsvr32 or task handler command
#              whose DLL was not looked at) and ,imports:capped (the import walk stopped at its limit
#              before every privileged exe was followed). Test-TcpkLoaderLookupComplete reads it.
function Get-TcpkImporterLoaderContext {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root,
        [switch]$IncludeUnverified
    )
    $ctxs = @()
    $svc = 'not-evaluated'
    $tsk = 'not-evaluated'
    $sdl = 'not-evaluated'
    $com = 'not-evaluated'
    $more = ''
    if ($ImporterPath -and $Root) {
        $idx = $null
        try { $idx = Get-TcpkLoaderRootIndex -Root $Root } catch { $idx = $null }
        if ($idx) {
            $svc = "$($idx.Services)"
            $tsk = "$($idx.Tasks)"
            if ("$($idx.ServiceDlls)") { $sdl = "$($idx.ServiceDlls)" }
            if ("$($idx.Com)") { $com = "$($idx.Com)" }
            $k = ConvertTo-TcpkLoaderKey $ImporterPath
            if ($k -and $idx.Map.ContainsKey($k)) { $ctxs = @($idx.Map[$k] | Where-Object { $IncludeUnverified -or -not $_.Unsure }) }
            if ($idx.PSObject.Properties['Wrappers'] -and $idx.Wrappers -ne 'evaluated') { $more = ",wrappers:$($idx.Wrappers)" }
            # A process image is looked up directly and does not depend on the walk, and no such
            # command loads it.
            if ($script:TcpkProcessImageExts -notcontains ('.' + $k.Split('.')[-1])) {
                if ($idx.PSObject.Properties['Commands'] -and $idx.Commands -ne 'evaluated') { $more = "$more,commands:$($idx.Commands)" }
                if ($idx.Capped) { $more = "$more,imports:capped" }
            }
        }
    }
    New-TcpkLoaderSummary -Contexts $ctxs -HostToken "services:$svc,tasks:$tsk,service-dlls:$sdl,com:$com$more"
}

# The result object of Get-TcpkImporterLoaderContext for a set of contexts.
function New-TcpkLoaderSummary {
    param([AllowEmptyCollection()][object[]]$Contexts = @(), [string]$HostToken = '')
    $sum = Get-TcpkLoaderContextSummary -Contexts $Contexts
    [pscustomobject]@{
        Contexts   = $Contexts
        Class      = $sum.Class
        Privileged = ($sum.Class -ne 'none-found')
        Token      = $sum.Token
        HostToken  = $HostToken
    }
}

# Was everything read that could name a privileged loader? When not, loader-class=none-found is
# not a result, and a caller must not lower a severity on it. Every source in HostToken has to be
# complete, whichever it is: 'evaluated' covers a host that has nothing of the kind.
function Test-TcpkLoaderLookupComplete {
    [CmdletBinding()]
    # -Need: the sources that can name who runs this file. A script is started by a command only.
    param([Parameter(Mandatory)]$Loader, [string[]]$Need = @('services', 'tasks', 'service-dlls', 'com'))
    $state = @{}
    foreach ($t in "$($Loader.HostToken)".Split([char]',')) {
        $kv = $t.Split([char]':')
        if ($kv.Count -ne 2 -or $kv[1] -ne 'evaluated') { return $false }
        $state[$kv[0]] = $true
    }
    foreach ($n in $Need) { if (-not $state.ContainsKey($n)) { return $false } }
    return $true
}

# One sentence for a finding Description. -Lead: the contexts name the account, but not a process
# that is known to search the directory of the plant, so the sentence claims no boundary.
function Format-TcpkLoaderText {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [switch]$Lead)
    if ($Loader.Privileged) {
        $who = switch ($Loader.Class) {
            'system'          { 'LocalSystem' }
            'service-account' { 'a separate service or user account' }
            default           { "an administrator's token when an administrator runs it (elevated for an elevation manifest, the COM elevation moniker or a highest-run-level task)" }
        }
        if ($Lead) { return "Loader context: $($Loader.Token). That process runs as $who, which is not the standard user who would plant a file." }
        return "Loader context: $($Loader.Token). The importing process runs as $who, which is not the standard user who would plant the file, so a plant crosses a privilege boundary."
    }
    if (-not (Test-TcpkLoaderLookupComplete -Loader $Loader)) {
        return "Loader context: none found, but the search was incomplete ($($Loader.HostToken)), so a service, scheduled task or COM registration that runs this importer can have been missed (only an elevated audit sees every task). Without one, a planted DLL runs as whoever starts the application."
    }
    return "Loader context: none found ($($Loader.HostToken)). No enabled service, privileged scheduled task, privileged COM registration or elevation manifest was found that runs this importer, so a planted DLL runs as whoever starts the application; that is a boundary only when a different user starts it."
}

# Machine PATH directories a standard user can plant in or create. A phantom import that
# resolves nowhere is searched for along PATH; the machine PATH is part of every process's
# PATH, services included. A missing entry counts when its nearest existing ancestor lets a
# standard user add a subdirectory. Windows only; cached with the host index lifetime.
# Get-TcpkMachinePathPlantDirs writes one object per directory: Dir, Exists, Anchor, By, Index.
# Get-TcpkMachinePathGaps writes the entries nothing is known about: Dir, Index, Why:
#   network        on a share, a mapped drive or behind a link to a share. Never opened
#   missing-drive  the drive letter does not exist in this session
#   acl            the permissions could not be read
# Both take them from Get-TcpkMachinePathState, which reads each directory once.

# PATH as stored for one scope (Machine or User), '' when unavailable. A function rather than
# an inline [Environment] call so the PATH checks can be tested without changing the host.
function Get-TcpkPathVariable {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Machine', 'User')][string]$Target)
    try { return "$([Environment]::GetEnvironmentVariable('PATH', $Target))" } catch { return '' }
}

$script:TcpkMachinePathPlantCache = $null
$script:TcpkMachinePathPlantTime  = [datetime]::MinValue
$script:TcpkPathHolderCache = @{}

# Machine PATH directories in search order: expanded, quotes and trailing separators removed,
# a drive root kept as 'C:\', duplicates and anything not fully qualified (C:\... or
# \\server\...) dropped. A relative or drive-relative entry ('bin', 'C:bin') resolves against
# the current directory, which is a different question from a machine-wide plant location.
function Get-TcpkMachinePathDirs {
    [CmdletBinding()]
    param()
    $raw = Get-TcpkPathVariable -Target 'Machine'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($e in "$raw".Split(';')) {
        $d = [Environment]::ExpandEnvironmentVariables($e.Trim().Trim('"')).TrimEnd('\')
        # 'C:\' trimmed to 'C:' means the current directory on C:, not the root.
        if ($d.Length -eq 2 -and $d[1] -eq ':') { $d = $d + '\' }
        if (-not $d -or -not $seen.Add($d)) { continue }
        if ($d.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { continue }
        if (-not [regex]::IsMatch($d, '^(?:[A-Za-z]:\\|\\\\)')) { continue }
        $d
    }
}

# A PATH directory as a process of this bitness sees it. WOW64 redirects %SystemRoot%\System32
# (and what is below it) to SysWOW64 for a 32-bit process; a 32-bit scanner reaches the 64-bit
# directory through Sysnative. Other directories are returned unchanged.
function Get-TcpkLoaderViewDir {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir, [AllowEmptyString()][AllowNull()][string]$Bitness)
    $root = "$env:SystemRoot"
    if (-not $Dir -or -not $root) { return "$Dir" }
    if (-not (Test-TcpkDllResolveOs64)) { return $Dir }
    $s32 = $root.TrimEnd('\') + '\System32'
    $tail = $null
    if ($Dir.Equals($s32, [System.StringComparison]::OrdinalIgnoreCase)) { $tail = '' }
    elseif ($Dir.StartsWith($s32 + '\', [System.StringComparison]::OrdinalIgnoreCase)) { $tail = $Dir.Substring($s32.Length) }
    if ($null -eq $tail) { return $Dir }
    $is64 = [Environment]::Is64BitProcess
    if ($Bitness -eq '32' -and $is64) { return $root.TrimEnd('\') + '\SysWOW64' + $tail }
    if ($Bitness -ne '32' -and -not $is64) { return $root.TrimEnd('\') + '\Sysnative' + $tail }
    return $Dir
}

# Why a machine PATH entry is not opened: network, missing-drive or ''. The links on the way to a
# local directory are read one by one, because opening a directory follows a link to a share.
$script:TcpkPathBarCache = @{}
function Get-TcpkPathEntryBar {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) { return '' }
    $k = $Dir.ToLowerInvariant()
    if ($script:TcpkPathBarCache.ContainsKey($k)) { return $script:TcpkPathBarCache[$k] }
    $why = ''
    $loc = Get-TcpkPathLocality -Path $Dir
    if ($loc.IsNetwork) { $why = 'network' }
    elseif ($loc.Class -eq 'missing-drive') { $why = 'missing-drive' }
    elseif ($loc.Class -eq 'local' -and $loc.Letter -and (Get-TcpkServiceDllRemoteLink -Path $Dir)) { $why = 'network' }
    $script:TcpkPathBarCache[$k] = $why
    return $why
}

# Position in Get-TcpkMachinePathDirs of the first directory that already holds a file of this
# name, or -1. The PATH step stops there, so a plantable directory after it is never reached.
# An entry on a share is not looked into; Get-TcpkMachinePathGaps lists it.
# Probed as the importer sees PATH: a 32-bit importer finds %SystemRoot%\System32 redirected.
function Get-TcpkPathFirstHolder {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Stem, [AllowEmptyString()][AllowNull()][string]$Bitness = '64')
    if (-not $Stem) { return -1 }
    if (-not (Test-TcpkDllResolveOnWindows)) { return -1 }
    if ($Bitness -ne '32') { $Bitness = '64' }
    $k = "$Bitness|$($Stem.ToLowerInvariant())"
    if ($script:TcpkPathHolderCache.ContainsKey($k)) { return $script:TcpkPathHolderCache[$k] }
    $i = 0
    $hit = -1
    foreach ($d in @(Get-TcpkMachinePathDirs)) {
        if (Get-TcpkPathEntryBar -Dir $d) { $i++; continue }
        $ex = $false
        $vd = Get-TcpkLoaderViewDir -Dir $d -Bitness $Bitness
        try { $ex = [System.IO.File]::Exists([System.IO.Path]::Combine($vd, $Stem)) } catch { $ex = $false }
        if ($ex) { $hit = $i; break }
        $i++
    }
    $script:TcpkPathHolderCache[$k] = $hit
    return $hit
}

function Get-TcpkMachinePathState {
    [CmdletBinding()]
    param()
    $now = [datetime]::UtcNow
    if ($null -ne $script:TcpkMachinePathPlantCache -and
        ($now - $script:TcpkMachinePathPlantTime).TotalSeconds -lt $script:TcpkLoaderHostTtlSec) {
        return $script:TcpkMachinePathPlantCache
    }
    $plant = New-Object 'System.Collections.Generic.List[object]'
    $gaps = New-Object 'System.Collections.Generic.List[object]'
    $script:TcpkPathBarCache = @{}
    if (Test-TcpkDllResolveOnWindows) {
        $i = -1
        foreach ($d in @(Get-TcpkMachinePathDirs)) {
            $i++
            $why = Get-TcpkPathEntryBar -Dir $d
            if ($why) { $gaps.Add([pscustomobject]@{ Dir = $d; Index = $i; Why = $why }); continue }
            $g = $null
            try { $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($d, 'tcpk-plant-probe.dll')) } catch { $g = $null }
            if (-not $g -or -not $g.Ok) { $gaps.Add([pscustomobject]@{ Dir = $d; Index = $i; Why = 'acl' }); continue }
            $grants = @($g.Grants | Where-Object { $_ })
            if (-not $grants.Count) { continue }
            $exists = $false
            try { $exists = [System.IO.Directory]::Exists($d) } catch { $exists = $false }
            $plant.Add([pscustomobject]@{ Dir = $d; Exists = $exists; Anchor = "$($g.Anchor)"; By = ($grants -join '; '); Index = $i })
        }
    }
    $res = [pscustomobject]@{ Plant = $plant.ToArray(); Gaps = $gaps.ToArray() }
    $script:TcpkMachinePathPlantCache = $res
    $script:TcpkMachinePathPlantTime  = $now
    return $res
}

# One object per directory (not a wrapped array), so callers can @() or pipe it.
function Get-TcpkMachinePathPlantDirs {
    [CmdletBinding()]
    param()
    foreach ($x in (Get-TcpkMachinePathState).Plant) { $x }
}

function Get-TcpkMachinePathGaps {
    [CmdletBinding()]
    param()
    foreach ($x in (Get-TcpkMachinePathState).Gaps) { $x }
}

# Severity, Confidence, Evidence tokens and Description text shared by the import-table DLL checks
# (dllsearch.phantom-dll, dllsearch.delayload-phantom, pe-imports.phantom and, per importer,
# dllsearch.sideload-candidate), from a resolver verdict plus the loader context.
#
#   LOW     the plant is blocked: DependentLoadFlags keep the static imports out of the
#           application and importer directories (0x800, 0x400), or an image-load policy of the
#           process refuses the file (_ImageLoadPolicy.ps1)
#   HIGH    the importer runs privileged, and the load directory is writable by a standard
#           user or a machine PATH directory a standard user can write or create is searched
#           for a phantom name. The folder of a hosted DLL counts as the load directory of its
#           static imports, not of its delay imports (_HostedDll.ps1)
#   HIGH    the load directory is writable and the search for a privileged loader was
#           incomplete (Test-TcpkLoaderLookupComplete): that none runs the importer is not
#           established. Evidence loader-lookup=incomplete.
#   MEDIUM  the load directory is writable and no privileged loader was found: the plant runs
#           as whichever user starts the application next (the same level as
#           Get-TcpkJavaPlantGrade)
#   LOW     the search is closed: it ends before the current directory and PATH (the name exists
#           in System32 and safe DLL search mode is on, DependentLoadFlags restrict it, or a
#           side-by-side manifest fixes the folder) and the directory it does reach is not
#           writable. Only a copy of the binary started from an attacker directory loads a plant,
#           and that crosses no boundary
#   LOW     a delay import in a process that imports SetDefaultDllDirectories
#           (_NativeSearchControls.ps1) with a load directory that is not known to be writable. A
#           writable one is graded like any other: the usual argument,
#           LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, leaves the application directory in the search
#   MEDIUM  otherwise
#
# Boundary is true when a standard user can place the plant (writable load directory, or a
# plantable machine PATH directory for a phantom) and the importer runs privileged. It is not
# claimed for a blocked plant, nor where it rests on something not measured: the argument of
# SetDefaultDllDirectories, DependentLoadFlags 0x100 making the loader search the folder of an
# importer that is not in the application directory, or a loader whose registration was not
# established (Unsure), which still counts as privileged for the severity. Confidence is Inferred in the same cases and
# for a search closed only by DependentLoadFlags: that the flags of an EXE govern its own static
# imports is an assumption, and Windows before 10 version 1607 ignores them.
#
# A hosted DLL (svchost.exe, dllhost.exe, WmiPrvSE.exe or mmc.exe loads it) gives no boundary from its
# own folder, nor from PATH for a static import: both depend on flags of the host that are not
# documented. A delay import is a LoadLibrary by name, whose search along PATH is documented, so it
# does, when the import tables of the host were read and do not name SetDefaultDllDirectories. The
# loader tokens of a boundary name only the contexts it rests on.
#
# Several programs can load one DLL. Severity and boundary rest on what holds in the process that runs
# privileged: one that refuses the plant, or never searches the writable directory, raises nothing
# because another program of the target does (loader-limited=).
#
# The folder of a Node.js addon or Python extension module (_AddonSearch.ps1) and the folders of an MSIX
# package (_PackageContext.ps1) are searched because of the runtime or the package, so a score that
# rests on them is Inferred and gives no boundary. In a package the current directory and PATH are not
# searched: a name nobody can plant is left out of the report (Suppress).
#
# A machine PATH entry on a share is not opened. When it comes before a directory a standard user can
# write, it may hold the file, so the PATH plant is Inferred and gives no boundary.
#
# A load directory no group can write may be writable for one named user (_NamedUserAcl.ps1). With a
# loader of another account that is the same boundary.
#
# -ReplaceFile: the question is not a new file in the load directory but the content of this one, which
# the application ships and the loader takes. Verdict.Writable then says who can replace that file.
function Get-TcpkDllPlantContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Verdict,
        [AllowEmptyString()][AllowNull()][string]$ImporterPath = '',
        [AllowEmptyString()][AllowNull()][string]$Root = '',
        [AllowEmptyString()][string]$ReplaceFile = ''
    )
    $w = $Verdict.Writable
    $evaluated = ($null -ne $w -and $w.Evaluated)
    $writable  = ($evaluated -and $w.Writable)
    $ldr = Get-TcpkImporterLoaderContext -ImporterPath $ImporterPath -Root $Root -IncludeUnverified
    $app = Get-TcpkImporterAppDirInfo -ImporterPath $ImporterPath -Root $Root
    $delay = ("$($Verdict.LoadKind)" -eq 'delay')
    $hosted = @($ldr.Contexts | Where-Object { $_.HostImage })
    # The directory measured is the folder of a hosted DLL and no program of the target is known to
    # search it.
    $hostDir = ([bool]$app.Hosted -and $Verdict.Class -ne 'sxs-private-missing' -and $Verdict.Class -ne 'absolute' -and
        "$($Verdict.LoadDir)" -and (ConvertTo-TcpkLoaderKey "$($Verdict.LoadDir)") -eq (ConvertTo-TcpkLoaderKey "$($app.Dir)"))

    $dl = Get-TcpkDependentLoadInfo -Flags ([int]$Verdict.DependentLoadFlags)
    $addon = $null
    $pkg = $null
    if ($Verdict.PSObject.Properties['Addon']) { $addon = $Verdict.Addon }
    if ($Verdict.PSObject.Properties['Package']) { $pkg = $Verdict.Package }
    if ($Verdict.Class -eq 'absolute' -or $Verdict.Class -eq 'sxs-private-missing') { $addon = $null; $pkg = $null }
    if ($addon -and $addon.Flags) { $dl = Get-TcpkDependentLoadInfo -Flags $addon.Flags -Runtime $addon.Runtime }
    $ctl = $null
    # A folder fixed by a side-by-side manifest is not searched for, so the control is not asked.
    if ($delay -and $Verdict.Class -ne 'sxs-private-missing') { $ctl = Get-TcpkDelaySearchControl -ImporterPath $ImporterPath -Root $Root }
    $defaultDirs = ($null -ne $ctl -and "$($ctl.DefaultDirs)" -ne '')
    $pol = Get-TcpkImporterImageLoadPolicy -ImporterPath $ImporterPath -Root $Root
    $polBlocks = ($pol.MicrosoftSignedOnly -or ($pol.PreferSystem32 -and $Verdict.Class -eq 'system32-name'))
    $blocked = ($dl.NoPlantDir -or $polBlocks)

    # $defaultDirs and $polBlocks hold when every program that loads the importer has the setting. One
    # privileged program can have it while another program does not, so each context is asked as well.
    #   $dirAny, $pathAny  its process may take a plant from the load directory, or from PATH
    #   $dirSure           it does: the search and the registration are established
    #   $dirCtx, $pathCtx  it carries a boundary
    $fixedDir = (@('absolute', 'sxs-private', 'sxs-private-missing') -contains "$($Verdict.Class)")
    $dirAny = @(); $dirSure = @(); $dirCtx = @(); $pathAny = @(); $pathCtx = @(); $limited = @()
    foreach ($c in @($ldr.Contexts | Where-Object { $_ })) {
        $image = $ImporterPath
        if ($c.HostImage) { $image = "$($c.HostImage)" } elseif ($c.Via) { $image = [System.IO.Path]::Combine((Get-TcpkDllParentDir -Path $ImporterPath), "$($c.Via)") }
        $one = Get-TcpkImageLoadPolicy -ImagePath $image
        if ($one -and ($one.MicrosoftSignedOnly -or ($one.PreferSystem32 -and $Verdict.Class -eq 'system32-name'))) {
            $limited += "$(Get-TcpkWinPathLeaf $image)(image-load-policy)"
            continue
        }
        $nsc = $null
        if ($null -ne $ctl) { $nsc = Get-TcpkNativeSearchControls -Path $image }
        $ownSearch = ($null -ne $nsc -and $nsc.DefaultDirs)
        if ($ownSearch) { $limited += "$(Get-TcpkWinPathLeaf $image)(default-dll-directories)" } else { $pathAny += $c }
        # A host never searches the folder of its DLL for a delay import.
        if (-not $c.HostImage -or $fixedDir -or -not $delay) { $dirAny += $c }
        if ($c.Unsure -or $ownSearch) { continue }
        if (-not $c.HostImage -or $fixedDir) { $dirSure += $c }
        if (-not $c.HostImage) { $dirCtx += $c; $pathCtx += $c }
        elseif ($delay -and $null -ne $nsc -and $nsc.Read) { $pathCtx += $c }
    }
    $limited = @($limited | Select-Object -Unique)

    $pathPlant = @()
    $pathGaps = @()
    if ($Verdict.Class -eq 'phantom' -and -not $dl.Restricted -and -not $defaultDirs -and -not $pkg) {
        $pathPlant = @(Get-TcpkMachinePathPlantDirs)
        $pathGaps = @(Get-TcpkMachinePathGaps)
        if ($pathPlant.Count -or $pathGaps.Count) {
            # The PATH step stops at the first directory that holds the name; a plantable
            # directory after it is never searched.
            $vb = '64'
            if ($Verdict.PSObject.Properties['Bitness'] -and "$($Verdict.Bitness)" -eq '32') { $vb = '32' }
            $hold = Get-TcpkPathFirstHolder -Stem "$($Verdict.Stem)" -Bitness $vb
            if ($hold -ge 0) {
                $pathPlant = @($pathPlant | Where-Object { $null -eq $_.PSObject.Properties['Index'] -or [int]$_.Index -lt $hold })
                $pathGaps = @($pathGaps | Where-Object { [int]$_.Index -lt $hold })
            }
        }
    }
    # The PATH directories that are reached whatever an entry on a share holds.
    $netGaps = @($pathGaps | Where-Object { $_.Why -eq 'network' })
    $pathSure = $pathPlant
    if ($netGaps.Count) { $pathSure = @($pathPlant | Where-Object { $_.PSObject.Properties['Index'] -and [int]$_.Index -lt [int]$netGaps[0].Index }) }
    # The load directory is not searched as the application directory of a program, but because of flag
    # 0x100, the runtime that loads an addon, or the package.
    $isAppDir = ((ConvertTo-TcpkLoaderKey "$($Verdict.LoadDir)") -eq (ConvertTo-TcpkLoaderKey "$($app.Dir)"))
    $viaOwnDir = ("$($Verdict.LoadDir)" -and (($dl.ImporterDir -and -not $isAppDir) -or $addon -or ($pkg -and -not ($isAppDir -and $app.Known))))
    # Permissions for one named user, asked only where no group can write and another account loads.
    $named = $null
    if ($evaluated -and -not $writable -and $dirCtx.Count -and "$($Verdict.LoadDir)" -and -not $hostDir -and -not $blocked -and -not $defaultDirs -and -not $viaOwnDir) {
        $named = Get-TcpkNamedUserWrite -Dir "$($Verdict.LoadDir)" -File $ReplaceFile -Contexts $dirCtx
        if ($named.User) { $dirCtx = @($named.Contexts) }
    }
    $byUser = ($null -ne $named -and $named.User -ne '')
    $dirPlant = (($writable -or $byUser) -and -not ($hostDir -and $delay))
    $dirBoundary = ($dirPlant -and $dirCtx.Count -gt 0 -and -not $hostDir -and -not $defaultDirs -and -not $viaOwnDir -and -not $blocked)
    $pathRaise = ($pathPlant.Count -gt 0 -and $pathAny.Count -gt 0 -and -not $blocked)
    $pathBoundary = ($pathRaise -and $pathCtx.Count -gt 0 -and $pathSure.Count -gt 0)
    $boundary = ($dirBoundary -or $pathBoundary)
    # loader= and plant-dir= of a boundary describe one plant: the one that reaches the stronger account.
    $plantDir = ''
    if ($boundary) {
        $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
        $byDir = New-TcpkLoaderSummary -Contexts $(if ($dirBoundary) { $dirCtx } else { @() }) -HostToken $ldr.HostToken
        $byPath = New-TcpkLoaderSummary -Contexts $(if ($pathBoundary) { $pathCtx } else { @() }) -HostToken $ldr.HostToken
        if ([int]$rank[$byDir.Class] -ge [int]$rank[$byPath.Class]) { $ldr = $byDir; $plantDir = "$($Verdict.LoadDir)" } else { $ldr = $byPath }
    }

    # LOW only when the directory measured is the one the loader searches: for a DLL no exe
    # reaches, the scan root is an approximation and a clean root proves nothing. A folder named
    # by a side-by-side manifest, the importer's own folder under flag 0x100 alone, and that of an
    # addon whose search leaves the application directory out, is exact. All folders of an installed
    # package have the same permissions.
    $dirExact = ($app.Known -or $Verdict.Class -eq 'sxs-private-missing' -or ($dl.ImporterDir -and -not $dl.AppDir) -or
        ($addon -and -not $addon.SearchesApp) -or ($pkg -and $pkg.Installed))
    $shut = ($evaluated -and -not $writable -and -not $byUser -and $dirExact)
    $s32Closed = ($shut -and $Verdict.Class -eq 'system32-name')
    $flagClosed = ($shut -and $Verdict.Class -eq 'phantom' -and ($dl.Restricted -or $pkg))
    $sxsClosed = ($shut -and $Verdict.Class -eq 'sxs-private-missing')
    $closed = ($s32Closed -or $flagClosed -or $sxsClosed)

    $loaderOpen = ($dirPlant -and -not $dirAny.Count -and -not $boundary -and -not $blocked -and -not (Test-TcpkLoaderLookupComplete -Loader $ldr))
    $dirHigh = ($loaderOpen -or ($dirPlant -and $dirAny.Count -gt 0))

    $sev = 'MEDIUM'
    if ($blocked) { $sev = 'LOW' }
    elseif ($dirHigh -or $pathRaise) { $sev = 'HIGH' }
    elseif (-not $dirPlant -and ($closed -or $defaultDirs)) { $sev = 'LOW' }

    $conf = "$($Verdict.Confidence)"
    # An addon whose own folder is not writable keeps the confidence of the phantom itself: the rest of
    # the search is the usual one.
    $viaOwn = ($viaOwnDir -and ($dl.ImporterDir -or $pkg -or $addon.SearchesApp -or $writable -or $closed -or $Verdict.Class -eq 'system32-name'))
    if ($conf -ne 'Confirmed' -or $blocked -or $defaultDirs -or $flagClosed -or $viaOwn) { $conf = 'Inferred' }
    # HIGH only through the folder of a hosted DLL, through PATH in a process whose search is not
    # established, or for a loader whose registration is not (Unsure). A name that System32 has is a lead
    # at all only if the load directory is searched first and somebody can write it, so not for a hosted
    # DLL, and not when the permissions of that directory were not read.
    if ($sev -eq 'HIGH' -and -not $pathBoundary -and ($hostDir -or -not $dirHigh -or (-not $loaderOpen -and -not $dirSure.Count))) { $conf = 'Inferred' }
    if ($Verdict.Class -eq 'system32-name' -and ($hostDir -or -not $evaluated)) { $conf = 'Inferred' }
    # A name of a package that nobody can plant, or whose plant directories were not measured.
    $suppress = ''
    if ($pkg -and $Verdict.Class -eq 'phantom' -and $flagClosed) { $suppress = 'packaged-closed' }
    elseif ($pkg -and -not $evaluated -and @('phantom', 'system32-name') -contains "$($Verdict.Class)") { $suppress = 'packaged-not-evaluated' }

    $ev = [System.Collections.Generic.List[string]]::new()
    $search = [System.Collections.Generic.List[string]]::new()
    $lead = [System.Collections.Generic.List[string]]::new()
    $pathTok = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $dl.Tokens) { $search.Add($t) }
    if ($addon -and -not $addon.Flags) { $search.Add($addon.Token) }
    if ($pkg) { $search.Add("packaged=$(ConvertTo-TcpkEvidenceText $pkg.Name)") }
    if ($null -ne $ctl) {
        foreach ($c in @(@('default-dll-directories', $ctl.DefaultDirs), @('set-dll-directory', $ctl.SetDllDirectory), @('add-dll-directory', $ctl.AddDllDirectory))) {
            if ("$($c[1])") { $search.Add("$($c[0])=imported($("$($c[1])" -replace '[,;|=]', '_'))") }
        }
    }
    if ($pol.Token) { $search.Add("image-load-policy=$($pol.Token)") }
    # Safe DLL search mode off moves the current directory in front of System32 (_CwdSearch.ps1).
    $safeOff = ($Verdict.Class -eq 'system32-name' -and -not $dl.Restricted -and -not $defaultDirs -and -not $blocked -and
        (Get-TcpkCwdSearchPolicy).SafeModeOff)
    if ($safeOff) { $search.Add('safe-dll-search=0') }
    foreach ($t in $search) { $ev.Add($t) }
    if ($blocked) {
        # The plant is not loaded from the directory listed, writable or not. For the attack graph.
        $by = @()
        if ($dl.NoPlantDir) { $by += 'dependent-load-flags' }
        if ($polBlocks) { $by += 'image-load-policy' }
        $ev.Add("plant-blocked=$($by -join ',')")
    }
    $ev.Add("loader=$($ldr.Token)")
    $ev.Add("loader-class=$($ldr.Class)")
    $ev.Add("loader-host=$($ldr.HostToken)")
    if ($loaderOpen) { $ev.Add('loader-lookup=incomplete') }
    $open = @($ldr.Contexts | Where-Object { $_.Unsure } | ForEach-Object { "$($_.Unsure)".Split([char]',') } | Select-Object -Unique)
    if ($open.Count) { $lead.Add("loader-unverified=$($open -join ',')") }
    if ($hostDir -and $delay) { $lead.Add('load-dir-basis=hosted-dll-folder(not-searched-for-a-delay-import)') }
    elseif ($hostDir) { $lead.Add('load-dir-basis=hosted-dll-folder(unverified)') }
    $again = @($ldr.Contexts | Where-Object { $_.UnloadOnStop } | ForEach-Object { "$($_.Name)" -replace '[,;|=]', '_' } | Select-Object -Unique)
    if ($again.Count) { $lead.Add("unload-on-service-stop=$($again -join ',')") }
    $limitedTok = ''
    if ($limited.Count -and -not $boundary -and -not $blocked -and -not $defaultDirs) {
        $limitedTok = $limited -join ','
        $lead.Add("loader-limited=$(ConvertTo-TcpkEvidenceText $limitedTok)")
    }
    $logon = $null
    if ($dirPlant -and -not $ldr.Privileged -and -not $blocked) { $logon = Get-TcpkLogonStartNote -ImporterPath $ImporterPath -Root $Root }
    if ($logon) { $lead.Add($logon.Token) }
    if (-not $evaluated -and $null -ne $w -and $w.PSObject.Properties['Why'] -and $w.Why) { $lead.Add("load-dir-not-read=$($w.Why)") }
    if ($byUser) { $lead.Add("writable-by-user=$(ConvertTo-TcpkEvidenceText $named.User)") }
    if ($named -and $named.Unknown.Count) { $lead.Add("writable-by-account=$(ConvertTo-TcpkEvidenceText ($named.Unknown -join ','))(standard-user-not-established)") }
    foreach ($t in $lead) { $ev.Add($t) }
    foreach ($x in @(@('network', 'path-network'), @('missing-drive', 'path-drive-missing'), @('acl', 'path-acl-not-read'))) {
        $these = @($pathGaps | Where-Object { $_.Why -eq $x[0] } | Select-Object -First 3 | ForEach-Object { ConvertTo-TcpkEvidenceText $_.Dir })
        if ($these.Count) { $pathTok.Add("$($x[1])=$($these -join ',')") }
    }
    foreach ($t in $pathTok) { $ev.Add($t) }
    if ($pathPlant.Count) {
        $pp = @($pathPlant | Select-Object -First 3 | ForEach-Object {
            if ($_.Exists) { "$($_.Dir)" } else { "$($_.Dir)(missing)" }
        })
        $ev.Add("path-plant=$($pp -join ',')")
    }
    if ($boundary) {
        # Where the standard user places the plant, for the attack graph: the load directory
        # when that is the writable part, otherwise the PATH directories already listed.
        if ($plantDir) { $ev.Add("plant-dir=$plantDir") }
        $ev.Add('boundary=true')
    }

    $notes = [System.Collections.Generic.List[string]]::new()
    $notes.Add((Format-TcpkLoaderText -Loader $ldr -Lead:($ldr.Privileged -and -not $boundary -and -not $dirCtx.Count)))
    if ($limitedTok) { $notes.Add("No boundary is claimed through $limitedTok. The program has a setting of its own that another program which loads this importer does not have: an image-load policy refuses the plant, or it imports SetDefaultDllDirectories and which directories its delay loads search was not established.") }
    if ($loaderOpen -and $ldr.Privileged) { $notes.Add("The search for other loaders was incomplete ($($ldr.HostToken)).") }
    if ($loaderOpen) { $notes.Add('Severity stays HIGH for that reason; it is MEDIUM when no privileged process loads from this directory.') }
    if ($logon) { $notes.Add($logon.Text) }
    if ($hosted.Count) {
        $hostNames = (@($hosted | ForEach-Object { Get-TcpkWinPathLeaf $_.HostImage } | Select-Object -Unique) -join ', ')
        $txt = "This importer is a DLL that $hostNames loads, itself or through an import."
        if ($delay) { $txt = "$txt A delay import is searched for from the folder of $hostNames, then in the system directories, the current directory and PATH. The folder of the importer is not in that search." }
        else { $txt = "$txt Whether $hostNames searches the folder of the DLL for its static imports depends on a flag (LOAD_WITH_ALTERED_SEARCH_PATH) that Microsoft does not document for it, so a plant in that folder is a lead: confirm it with a trace of the DLL search." }
        if ($again.Count) { $txt = "$txt The DLL is unloaded when the service stops (ServiceDllUnloadOnStop), so a service restart is enough to load a plant." }
        $notes.Add($txt)
    }
    if ($pathPlant.Count) {
        $pd = @($pathPlant | Select-Object -First 3 | ForEach-Object {
            if ($_.Exists) { "$($_.Dir) (writable by $($_.By))" }
            else { "$($_.Dir) (missing; creatable under $($_.Anchor) by $($_.By))" }
        })
        $txt = "The search for this name reaches the machine PATH, which is in every process's environment including services, and a standard user can place a file in: $($pd -join ', ')."
        if ($pathRaise -and $pathCtx.Count -and -not $pathBoundary) {
            $txt = "$txt The importer runs privileged. $($netGaps[0].Dir) comes earlier on PATH, is on a share and was not looked into: a file of this name there would end the search, so this is a lead. The writable PATH directory is a property of this host."
        } elseif ($pathRaise -and -not $pathBoundary) {
            $txt = "$txt That the process above searches PATH for this import was not established, so this is a lead. The writable PATH directory is a property of this host."
        } elseif ($pathBoundary) {
            $txt = "$txt The importer runs privileged, so a standard user who plants the DLL there gets code execution in that process. The writable PATH directory is a property of this host; the vendor defect is the import of a DLL that is not shipped."
        } elseif ($polBlocks) {
            $txt = "$txt That is a property of this host, not a vendor defect, and the image-load policy below keeps the file from loading."
        } else {
            $txt = "$txt That is a property of this host, not a vendor defect, so it does not raise severity unless the importer runs privileged."
        }
        $notes.Add($txt)
    }
    if ($pathGaps.Count) {
        $gd = @($pathGaps | Select-Object -First 3 | ForEach-Object {
            $txt = 'permissions not readable'
            if ($_.Why -eq 'network') { $txt = 'on a share, not opened' }
            elseif ($_.Why -eq 'missing-drive') { $txt = 'the drive does not exist in this session' }
            "$($_.Dir) ($txt)"
        })
        $notes.Add("The search also passes machine PATH entries nothing was measured about: $($gd -join ', '). Whoever controls such a place can supply the file. That is a property of this host and does not change the severity.")
    }
    $what = 'write the load directory'
    if ($ReplaceFile) { $what = 'replace the file' }
    if ($byUser) {
        $notes.Add("No group of standard users can $what, but the local user $($named.User) can. That account is not an administrator and not the one the process runs as, so a standard user decides what the process loads.")
    } elseif ($named -and $named.Unknown.Count) {
        $notes.Add("No group of standard users can $what. $($named.Unknown -join ', ') can, and whether that is a standard user was not established, so it does not change the severity.")
    }
    if ($addon -and $addon.Kind -eq 'node') {
        $notes.Add('Node.js loads an addon so that the folder of the addon, and not that of the program, is searched first for its imports (LOAD_WITH_ALTERED_SEARCH_PATH). That comes from the source of the runtime and was not traced here.')
    } elseif ($addon -and -not $addon.Flags) {
        $txt = "$($addon.Runtime) loads an extension module so that the folder of the module, and not that of the program, is searched first for its imports (LOAD_WITH_ALTERED_SEARCH_PATH)."
        if ($addon.SearchesApp) { $txt = 'The version of Python that loads this module is not known. From 3.8 on, the current directory and PATH are not searched for its imports.' }
        $notes.Add($txt)
    }
    if ($polBlocks) {
        $what = 'takes a name that exists in System32 from there before the application directory (PreferSystem32)'
        if ($pol.MicrosoftSignedOnly) { $what = 'loads only images signed by Microsoft (MicrosoftSignedOnly), so a planted DLL without such a signature is refused' }
        $notes.Add("An Image File Execution Options entry on this host starts every exe known to load this importer with a policy that $what. Severity is capped at LOW for that reason. The entry is matched by exe file name and exists on this host only: check that the installer sets it on the target, and that it is not meant for another program of the same name.")
    } elseif ("$($pol.Token)".StartsWith('not-read')) {
        $notes.Add('An Image File Execution Options entry for an exe that loads this importer could not be decoded (image-load-policy=not-read), so an image-load policy that would refuse a plant is not taken into account.')
    }
    if ($defaultDirs) {
        $txt = "$($ctl.DefaultDirs) imports SetDefaultDllDirectories. After that call a delay load is not searched for in the current directory or PATH. The import does not show when the call is made or with which argument, so the lead is kept."
        if ($writable) { $txt = "$txt The load directory is writable and stays in the search unless the argument is LOAD_LIBRARY_SEARCH_SYSTEM32, so severity is not lowered." }
        elseif (-not $evaluated) { $txt = "$txt Whether a standard user can write the application directory, which most arguments leave in the search, was not evaluated." }
        $notes.Add($txt)
    }
    if ($s32Closed -and $safeOff) {
        $notes.Add('The name exists in the system directory and the load directory is not writable by a standard user. SafeDllSearchMode is 0 on this host, so the current directory is searched before the system directory. That is a setting of this host and not of the application, so severity stays LOW. Test-TcpkCwdDllHijack reports who decides the current directory of the process.')
    } elseif ($s32Closed) {
        $notes.Add('The name exists in the system directory, so the search stops there before the current directory and PATH, and the load directory is not writable by a standard user. A plant only loads if the binary is copied into a directory the attacker controls and started from there, which runs it as whoever starts that copy and crosses no boundary. Severity is LOW for that reason.')
    } elseif ($flagClosed -and -not $blocked -and $dl.Restricted) {
        $txt = 'Windows before 10 version 1607 ignores the flags and searches the current directory and PATH too.'
        if ($dl.Runtime) { $txt = 'Directories the program adds with os.add_dll_directory are not known here.' }
        $notes.Add("$($dl.Limit) $($dl.Places), which leaves out the current directory and PATH, and the load directory is not writable by a standard user. Severity is LOW for that reason. $txt")
    } elseif ($sxsClosed) {
        $notes.Add('The side-by-side manifest fixes the folder this name is loaded from, and that folder is not writable by a standard user. Severity is LOW for that reason.')
    }

    [pscustomobject]@{
        Severity     = $sev
        Confidence   = $conf
        Loader       = $ldr
        LoadDir      = "$($Verdict.LoadDir)"
        Writable     = $writable
        Evaluated    = $evaluated
        PathPlant    = $pathPlant
        PathBoundary = $pathBoundary
        Boundary     = $boundary
        PlantDir     = $plantDir
        HostedDir    = $hostDir
        S32Closed    = $s32Closed
        LoaderOpen   = $loaderOpen
        # Privileged processes were found, and none of them takes a plant from the load directory.
        NoDirLoader  = ($ldr.Privileged -and -not $dirAny.Count -and -not $blocked)
        SearchClosed = $closed
        NoPlantDir   = $dl.NoPlantDir
        DefaultDirs  = $defaultDirs
        Blocked      = $blocked
        Suppress     = $suppress
        NamedUser    = $(if ($byUser) { $named.User } else { '' })
        NamedUnknown = $(if ($named) { @($named.Unknown) } else { @() })
        SearchTokens = $search.ToArray()
        LeadTokens   = $lead.ToArray()
        PathTokens   = $pathTok.ToArray()
        Evidence     = $ev.ToArray()
        Note         = ($notes.ToArray() -join ' ')
    }
}
