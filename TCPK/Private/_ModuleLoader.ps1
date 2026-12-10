#requires -Version 5.1
# What the checks of loaded modules share: where the file of a module is, which account loads it,
# and what a write grant on it is worth to somebody else. No checks live here.
#
#   Get-TcpkSystemModuleRoots      the directories of Windows that modules normally come from
#   Test-TcpkPathUnderRoots        is a path below one of them
#   Resolve-TcpkModuleLocation     local disk, a share, or a place this scan must not open
#   Get-TcpkProcessLoaderContext   the account and integrity level of a live process, as a loader
#   Get-TcpkUserProfiles           SID and directory of every user profile on this host
#   Find-TcpkPathProfile           the profile a path is in, short names included
#   Get-TcpkAccountAdminState      is ONE account an administrator of this host
#   Get-TcpkAccountReplace         can ONE named account replace a file, or add one beside it
#   Get-TcpkLoadedModuleGrade      severity, confidence and boundary of a write grant
#   New-TcpkModuleListFinding      the record for a module list that was not read completely
#
# LOADER FACTS
#   * A drive letter of a mapped or substituted drive exists in one logon session (documented), so
#     'Z:\x.dll' in another process cannot be judged by this session's drive table. The device name
#     of the mapped file can (GetMappedFileName, documented).
#   * Session 0 has held no interactive logon since Vista (documented): a process in it is a
#     service, its child, a task that runs without a logged-on user, or came in over the network.
#   * Windows looks in the directory of the program first for a DLL that is loaded by name and is
#     neither a KnownDLL nor already loaded (documented). The directory another module came from is
#     searched only when the program asks for it (LOAD_WITH_ALTERED_SEARCH_PATH, SetDllDirectory,
#     AddDllDirectory, documented).

# Default: directories only administrators and Windows write to, so a module below them needs no ACL
# read. -Os: the files Windows brings along, for the question who signed them. That leaves out
# packaged applications and the assembly cache, where products install their own files, and adds the
# precompiled images ngen writes on this host, which are never signed.
function Get-TcpkSystemModuleRoots {
    [CmdletBinding()]
    param([switch]$Os)
    $v = (Get-TcpkMachineFixedEnv).Values
    $win = "$($v['SystemRoot'])"
    if (-not $win) { $win = "$env:SystemRoot" }
    if ($win) {
        $subs = @('System32', 'SysWOW64', 'SysArm32', 'WinSxS')
        if ($Os) {
            $subs += @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64', 'Microsoft.NET\FrameworkArm64')
            foreach ($clr in 'v4.0.30319', 'v2.0.50727') { $subs += @("assembly\NativeImages_${clr}_32", "assembly\NativeImages_${clr}_64") }
        } else { $subs += 'Microsoft.NET' }
        foreach ($s in $subs) { "$($win.TrimEnd('\'))\$s" }
    }
    if ($Os) { return }
    $pf = "$($v['ProgramFiles64'])"
    if (-not $pf) { $pf = "$($v['ProgramFiles86'])" }
    if ($pf) { "$($pf.TrimEnd('\'))\WindowsApps" }
}

# By prefix: 'C:\Users\x\AppData\Local\Temp\System32\a.dll' is not below a system directory.
function Test-TcpkPathUnderRoots {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path, [AllowNull()][AllowEmptyCollection()][string[]]$Roots)
    foreach ($r in @($Roots)) {
        if ($r -and "$Path".StartsWith("$($r.TrimEnd('\'))\", [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Where the file of a loaded module is, without opening it.
#   -Path      as the process lists it
#   -Device    the kernel's name of the mapped file, '' when it was not read
#   -DriveMap  Get-TcpkDosDeviceMap
# Returns [pscustomobject]@{ State; File; OnDisk; Remote; Class; Server; Share; Detail; Why }
#   State   local       File can be opened and its ACL is one of this host
#           network     the module came from a share: Remote, Class, Server, Share and Detail say
#                       which. Established by the device name, a UNC path, or a link on this host.
#           not-opened  nothing established, and opening File could reach the network: Why
#   OnDisk  File as the drive table of this session names the mapped file, '' when it cannot. Differs
#           from File when the file system redirected a 32-bit process from System32 to SysWOW64.
function Resolve-TcpkModuleLocation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyString()][AllowNull()][string]$Device, [AllowNull()]$DriveMap)
    $loc = Get-TcpkPathLocality -Path $Path -DriveMap $DriveMap
    $res = [pscustomobject]@{ State = 'not-opened'; File = $Path; OnDisk = ''; Remote = ''; Class = ''; Server = ''; Share = ''; Detail = ''; Why = '' }
    if ($loc.Letter -and $loc.Class -ne 'relative') { $res.File = ConvertTo-TcpkServiceDllPlainPath -Path $loc.Normalized }
    $remote = {
        param($From, [string]$Where)
        $res.State = 'network'; $res.Remote = $Where; $res.Class = "$($From.Class)"
        $res.Server = "$($From.Server)"; $res.Share = "$($From.Share)"; $res.Detail = "$($From.Detail)"
    }

    $onDisk = $false
    if ($Device) {
        $d = Get-TcpkPathLocality -Path $Device -DriveMap $DriveMap
        if ($d.IsNetwork) { & $remote $d $d.Normalized; return $res }
        $onDisk = ($Device -match '(?i)^\\Device\\(?:HarddiskVolume|Harddisk\d|CdRom|Ramdisk|Floppy)')
        if ($onDisk -and $DriveMap -and $DriveMap.Ok) {
            foreach ($k in @($DriveMap.Drives.Keys)) {
                $t = "$($DriveMap.Drives[$k])"
                if ($t -and $Device.StartsWith("$t\", [System.StringComparison]::OrdinalIgnoreCase)) {
                    $res.OnDisk = "$("$k".TrimEnd(':')):$($Device.Substring($t.Length))"
                    break
                }
            }
        }
    }
    if ($loc.Class -eq 'unc' -or $loc.Class -eq 'webdav') { & $remote $loc $loc.Normalized; return $res }
    # A drive letter this session lacks, maps to a share or substitutes, and a local volume behind it.
    if ($res.OnDisk -and ($loc.SessionScoped -or -not $loc.Letter)) { $res.State = 'local'; $res.File = $res.OnDisk; return $res }
    if ($loc.Class -eq 'mapped-network') { $res.Why = "drive $($loc.Letter): is a network drive in the scan session"; return $res }
    if ($loc.Class -eq 'missing-drive') { $res.Why = "drive $($loc.Letter): does not exist in the scan session"; return $res }
    if (-not (Test-TcpkLocalRootedPath -Path $res.File)) { $res.Why = 'no local path'; return $res }
    if (-not $onDisk -and $loc.Letter -and (Test-TcpkIsWindows)) {
        # The system drive is local whatever the drive table or the device name says.
        if ("$((Get-TcpkMachineFixedEnv).Values['SystemDrive'])" -ne "$($loc.Letter):") {
            if ($Device -and -not ($loc.DeviceTarget -and $Device.StartsWith("$($loc.DeviceTarget)\", [System.StringComparison]::OrdinalIgnoreCase))) {
                $res.Why = "drive $($loc.Letter): of the process is another device than that of the scan session"
                return $res
            }
            if (-not $loc.Certain) { $res.Why = "drive $($loc.Letter): could not be identified as a local one"; return $res }
        }
        $link = Get-TcpkServiceDllRemoteLink -Path $res.File
        if ($link) { & $remote (Get-TcpkPathLocality -Path $link.Path -DriveMap $DriveMap) $link.Path; return $res }
    }
    $res.State = 'local'
    return $res
}

# SID of the account a process runs as, '' when it was not read. The token of a service can refuse
# an administrator, and WMI then still knows the owner.
function Get-TcpkProcessOwnerSid {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId)
    if (-not (Initialize-TcpkModulePathType)) { return '' }
    $sid = ''
    try { $sid = "$([Tcpk.ModulePathReader]::TokenUser($ProcessId))" } catch {
        Write-Verbose "process owner: PID ${ProcessId}: $($_.Exception.Message)"
    }
    if ($sid) { return $sid }
    try {
        $wp = @(Get-TcpkCimSafe -ClassName Win32_Process -Filter "ProcessId=$ProcessId")[0]
        if ($wp) {
            $o = Invoke-CimMethod -InputObject $wp -MethodName GetOwnerSid -OperationTimeoutSec 30 -ErrorAction Stop
            if ($o -and [int]$o.ReturnValue -eq 0) { $sid = "$($o.Sid)" }
        }
    } catch { Write-Verbose "process owner: PID ${ProcessId}: $($_.Exception.Message)" }
    return $sid
}

# What makes a program run elevated whoever starts it: its manifest, or a service or task of this
# host that starts it. Returns [pscustomobject]@{ By; Complete }: By is a loader tag, '' when there
# is none, and Complete says whether the services and tasks were all read.
#   -Sid  the account the process runs as
function Get-TcpkImageElevation {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Image, [AllowEmptyString()][AllowNull()][string]$Sid)
    $res = [pscustomobject]@{ By = ''; Complete = $false }
    if (-not $Image) { return $res }
    $lvl = Get-TcpkPeExecutionLevel -Path $Image
    if ($lvl -eq 'requireAdministrator' -or $lvl -eq 'highestAvailable') { $res.By = "manifest:$lvl"; $res.Complete = $true; return $res }
    $idx = Get-TcpkLoaderHostIndex
    $res.Complete = ("$($idx.Services)" -eq 'evaluated' -and "$($idx.Tasks)" -eq 'evaluated')
    $k = ConvertTo-TcpkLoaderKey $Image
    if ($k -and $idx.Map.ContainsKey($k)) { $res.By = "$(@($idx.Map[$k] | Where-Object { Test-TcpkContextElevates -Context $_ -Sid $Sid } | ForEach-Object { $_.Tag })[0])" }
    return $res
}

# Is this service or task a reason for the account -Sid to hold an administrator token in the program
# it starts? One that runs it as LocalSystem, NetworkService or any other account is another instance
# than that of the user, and a task with the limited run level elevates nothing.
#   -Context  an entry of Get-TcpkLoaderHostIndex
function Test-TcpkContextElevates {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [AllowEmptyString()][AllowNull()][string]$Sid)
    $account = "$($Context.Account)"
    if ($Context.Class -eq 'elevated') { return ($account -notlike '* (limited)') }
    if ($Context.Class -ne 'service-account' -or -not $Sid) { return $false }
    if ($Context.Kind -ne 'service' -and $account -notlike '* (highest)') { return $false }
    $name = $account -replace ' \(highest\)$', '' -replace '^\.\\', "$env:COMPUTERNAME\"
    return ((Get-TcpkLoaderAccountClass -Name $name).Sid -eq $Sid)
}

# Who loads the modules of a live process, from its token. Classes as in _DllLoader.ps1, where they
# come from registrations:
#   system           LocalSystem
#   service-account  LocalService, NetworkService, a service SID, an application pool, or a named
#                    account other than the scanning one in session 0
#   elevated         a user's token at High integrity or above
#   none-found       a user's token below that
#   unknown          the account or the integrity level was not read
#   -Image  the program of the process, '' when it must not be opened
# Returns [pscustomobject]@{ Class; Sid; Integrity; ElevatedBy; Sure; Privileged; Tag; Title; Text }
#   ElevatedBy  what makes the program run elevated (Get-TcpkImageElevation). '' for one that asks
#               for nothing: then whoever started THIS instance chose to elevate it, a scan that
#               launched the target included, and that says nothing about the program.
#   Sure        $false when the class, or why the process is elevated, was not established
#   Privileged  the program runs with more rights than a standard user whoever starts it
function Get-TcpkProcessLoaderContext {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Process, [AllowEmptyString()][AllowNull()][string]$Image)
    $procId = 0
    try { $procId = [int]$Process.Id } catch { $procId = 0 }
    $sid = ''
    $rid = -1
    if ($procId) {
        $sid = "$(Get-TcpkProcessOwnerSid -ProcessId $procId)"
        try { $rid = [int](Get-TcpkProcessIntegrityRid -ProcessId $procId) } catch { $rid = -1 }
    }
    $class = 'unknown'
    $by = ''
    $sure = $true
    if ($sid) {
        $class = (Get-TcpkLoaderAccountClass -Name $sid).Class
        $person = ($sid -like 'S-1-5-21-*' -or $sid -like 'S-1-12-1-*')       # local or domain, Entra ID
        if (@('system', 'service-account') -notcontains $class) {
            $session = -1
            try { if ($null -ne $Process.SessionId) { $session = [int]$Process.SessionId } } catch { $session = -1 }
            $me = Get-TcpkCurrentUserSid
            if (-not $person -or ($session -eq 0 -and $me -and $sid -ne $me)) { $class = 'service-account' }
            elseif ($rid -ge 0x3000) {
                $class = 'elevated'
                $e = Get-TcpkImageElevation -Image $Image -Sid $sid
                $by = $e.By
                $sure = ([bool]$by -or $e.Complete)
            }
            elseif ($rid -lt 0) { $class = 'unknown' }
            else { $class = 'none-found' }
        }
    }
    if ($class -eq 'unknown') { $sure = $false }
    $name = ''
    if ($sid) { $name = Get-TcpkSidDisplayName $sid }
    $title = ''
    $text = 'It runs with the rights of the user who starts it, so this matters when that is somebody else than the user who writes the file.'
    switch ($class) {
        'system'          { $title = ' as LocalSystem'; $text = 'It runs as LocalSystem.' }
        'service-account' { $title = ' as a service account'; $text = "It runs as $name, not as the user who writes the file." }
        'elevated' {
            $title = ' (elevated)'
            if ($by -eq 'manifest:highestAvailable') { $text = "It runs with an administrator token whenever an administrator starts it ($by)." }
            elseif ($by -like 'manifest:*') { $text = "It runs with an administrator token whenever it runs ($by)." }
            elseif ($by) { $text = "This host starts it with an administrator token ($by)." }
            elseif ($sure) { $text = 'This instance runs elevated because it was started that way. No manifest, service or task was found that asks for it.' }
            else { $text = 'This instance runs elevated. What asks for that was not established, because the program or the list of services and tasks could not be read.' }
        }
        'unknown'         { $title = ' (account not read)'; $text = 'The account or the integrity level of the process could not be read, so what the write is worth was not established.' }
    }
    [pscustomobject]@{
        Class = $class; Sid = $sid; ElevatedBy = $by; Sure = $sure
        Integrity  = $(if ($rid -ge 0) { Get-TcpkIntegrityLabel -Rid $rid } else { 'not-read' })
        Privileged = ($class -eq 'system' -or $class -eq 'service-account' -or ($class -eq 'elevated' -and [bool]$by))
        Tag        = (New-TcpkLoaderContext -Kind 'process' -Name "$($Process.Name)" -Account $name -Class $class).Tag
        Title      = $title; Text = $text
    }
}

# The user profiles of this host: Profiles = @({ Sid; Dir }). Ok=$false when the list, or a part of
# it, was not read.
function Get-TcpkUserProfiles {
    [CmdletBinding()]
    param()
    $key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $list = Read-TcpkRegKeyRaw -Key $key -View '64' -ValueName @('ProfilesDirectory') -IncludeSubKeyNames
    $res = [pscustomobject]@{ Ok = [bool]$list.Ok; Profiles = @() }
    if (-not $list.Ok) { return $res }
    $drive = "$((Get-TcpkMachineFixedEnv).Values['SystemDrive'])"
    # Accounts of people only. The profiles of SYSTEM and the service accounts are in %SystemRoot%.
    $res.Profiles = @(foreach ($sid in @($list.SubKeyNames)) {
        if ("$sid" -notmatch '^S-1-(?:5-21|12-1)-[\d-]+$') { continue }
        if (Test-TcpkCheckBudgetExpired) { $res.Ok = $false; Write-Verbose 'Get-TcpkUserProfiles: time budget used up'; break }
        $r = Get-TcpkRegValueRaw -Key "$key\$sid" -Name 'ProfileImagePath' -View '64'
        if (-not $r.Ok) { $res.Ok = $false; continue }
        $dir = "$($r.Value)".Trim().TrimEnd('\')
        if ($drive) { $dir = [regex]::Replace($dir, '(?i)^%SystemDrive%', $drive) }
        if ($dir -match '^[A-Za-z]:\\.') { [pscustomobject]@{ Sid = "$sid"; Dir = $dir } }
    })
    return $res
}

# The profile of -Profiles that a path is in, nothing when it is in none. %TEMP% holds the 8.3 name of
# the profile directory when the user name is long or has a space, so a module a program unpacked there
# is listed as 'C:\Users\LONGNA~1\AppData\Local\Temp\x.dll'.
#   -Names  a hashtable of the caller: the names of the profile directories, read once each
function Find-TcpkPathProfile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowNull()][AllowEmptyCollection()][object[]]$Profiles, [hashtable]$Names = @{})
    $all = @($Profiles | Where-Object { $_ })
    foreach ($x in $all) { if (Test-TcpkPathUnderRoots -Path $Path -Roots @($x.Dir)) { return $x } }
    if ($Path.IndexOf('~') -lt 0) { return }
    foreach ($x in $all) {
        if (-not $Names.ContainsKey($x.Dir)) { $Names[$x.Dir] = @(Get-TcpkRootNames -Root $x.Dir) }
        if (ConvertTo-TcpkTreePath -Path $Path -Names $Names[$x.Dir]) { return $x }
    }
}

# Is the account -Sid an administrator of this host? 'yes', 'no', or 'not-read' when that was not
# established. An account of this host can be in no domain group, so for it the direct members of
# Administrators decide. A domain or Entra ID account can be one through a group, and the members of
# groups are not read.
function Get-TcpkAccountAdminState {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)
    if ($Sid -eq (Get-TcpkCurrentUserSid) -and (Test-TcpkIsAdmin)) { return 'yes' }
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.SID)" })
        if ($members -contains $Sid) { return 'yes' }
        if (@(Get-LocalUser -SID $Sid -ErrorAction Stop).Count) { return 'no' }
    } catch { Write-Verbose "administrators: ${Sid}: $($_.Exception.Message)" }
    return 'not-read'
}

# Can the account -Sid replace the file at -Path, or add a file beside it, without administrator
# rights? The account is in every group a standard user is in, so it is put in the place of the
# Users group and the question goes to the evaluator all other checks use (Resolve-TcpkFileReplace).
# Returns [pscustomobject]@{ Ok; How = 'overwrite' | 'swap' | 'add' | '' }. Ok=$false: an ACL that
# decides it was not read.
function Get-TcpkAccountReplace {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Sid)
    $users = 'S-1-5-32-545'
    $as = {
        param($List)
        foreach ($a in @($List.Aces)) {
            if (-not $a) { continue }
            $s = "$($a.Sid)"
            if ($s -eq $Sid) { $s = $users }
            [pscustomobject]@{ Type = $a.Type; Sid = $s; Mask = $a.Mask; InheritOnly = $a.InheritOnly; ObjectInherit = $a.ObjectInherit }
        }
    }
    $f = Get-TcpkFileAceList -Path $Path
    $d = Get-TcpkFileAceList -Path (Get-TcpkWinPathDir $Path)
    $res = [pscustomobject]@{ Ok = ([bool]$f.Ok -and [bool]$d.Ok); How = '' }
    $r = @(Resolve-TcpkFileReplace -FileAces @(& $as $f) -DirAces @(& $as $d) | Where-Object { $_.Sid -eq $users })[0]
    if (-not $r) { return $res }
    if ($r.Overwrite) { $res.How = 'overwrite' }
    elseif ($r.ViaDir -or $r.ViaDelete) { $res.How = 'swap' }
    elseif (($r.Dir -band 0x2) -ne 0) { $res.How = 'add' }
    return $res
}

# What a write grant on a loaded module is worth.
#   -Strength  replace  the module itself can be overwritten, or removed and created again
#              program  it cannot, but files can be added to the directory of the program, which
#                       Windows searches first for a DLL loaded by name
#              tree     the same for a directory below that of the program
#              folder   the same for any other directory a module came from. Every folder below
#                       ProgramData lets users add files, so this is a record, not a weakness
#   -OwnUser   the only account that can write is the one the process runs as: the same person with
#              and without the administrator token
#   -WriterUnsure  the only account that can write is an administrator, or may be one
#                                              replace   program   tree   folder
#   LocalSystem, service account, a program
#   that always runs elevated                  HIGH      MEDIUM    LOW    INFO
#   account or reason of elevation not read    HIGH      MEDIUM    LOW    INFO    never Confirmed
#   the user who starts it                     MEDIUM    LOW       INFO   INFO
#   -OwnUser                                   LOW
# Confirmed for replace only. For the others no DLL name was measured that the process would load
# from there. The boundary is claimed where the replacement runs with rights its writer lacks. Neither
# with -WriterUnsure: an administrator has those rights already.
function Get-TcpkLoadedModuleGrade {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][ValidateSet('replace', 'program', 'tree', 'folder')][string]$Strength,
        [switch]$OwnUser,
        [switch]$WriterUnsure
    )
    $rank = 2
    if ($Context.Privileged -or -not $Context.Sure) { $rank = 3 }
    if ($OwnUser) { $rank = 1 }
    $rank -= [array]::IndexOf(@('replace', 'program', 'tree', 'folder'), $Strength.ToLowerInvariant())
    $conf = 'Inferred'
    if ($Strength -eq 'replace' -and $Context.Sure -and -not $WriterUnsure) { $conf = 'Confirmed' }
    [pscustomobject]@{
        Severity   = @('INFO', 'LOW', 'MEDIUM', 'HIGH')[[Math]::Max(0, $rank)]
        Confidence = $conf
        Boundary   = ($Strength -eq 'replace' -and $Context.Privileged -and $Context.Sure -and -not $OwnUser -and -not $WriterUnsure)
    }
}

# Both checks of loaded modules write this record with the same text, so one process gives one.
function New-TcpkModuleListFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)]$List)
    $why = @("$($List.Reason)")
    if ($List.NoPath) { $why += "The file name of $($List.NoPath) module(s) could not be read." }
    New-TcpkFinding -Module 'runtime' -RuleId 'loaded.module-list-incomplete' `
        -Severity 'INFO' -Confidence 'Skipped' `
        -Title "$($Process.Name): the loaded modules could not all be read" `
        -File "$($Process.Name) (PID $($Process.Id))" `
        -Evidence "modules-read=$(@($List.Modules).Count); $(@($why | Where-Object { $_ }) -join ' ')" `
        -Description 'Where the modules of this process were loaded from, who can replace them and how they are signed was checked for the modules that were read only. The others were not checked, which is not a clean result.' `
        -Fix 'Run the scan elevated from 64-bit PowerShell while the program is running.'
}
