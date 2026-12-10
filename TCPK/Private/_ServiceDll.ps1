#requires -Version 5.1
# Facts behind the ServiceDll check (Test-TcpkServiceDll). No findings are raised here.
#
#   Get-TcpkServiceDllScopeRoot     directory of -Path, '' when it does not exist
#   Get-TcpkServiceDllHost          is ImagePath the Windows svchost.exe, and of which bitness
#   Get-TcpkServiceDllValue         the stored ServiceDll value, its kind and where it was read
#   Resolve-TcpkServiceDllPath      that value as the service expands it, or why it has no local path
#   Get-TcpkServiceDllRemoteLink    the share behind a local path that goes through a link
#   Get-TcpkServiceDllFileState     file | missing | directory | unreadable
#   Get-TcpkServiceDllContext       account, start type and what could not be verified
#   Get-TcpkServiceDllGrade         severity and boundary for a primitive in that context
#   Resolve-TcpkServiceDllFileGrants, Resolve-TcpkServiceDllDirGrants   who can swap the DLL, from
#                                   the records of Resolve-TcpkFileReplace (_AceMasks.ps1)
#   Get-TcpkServiceDllDefaultAclNote  sentence for a grant that is the Windows default
#
# LOADER FACTS
#   * svchost.exe loads the DLL named by Services\<name>\Parameters\ServiceDll, stored as
#     REG_EXPAND_SZ, when the service starts (documented). The value is expanded in svchost's own
#     environment, not the scanner's.
#   * ObjectName is the account; an absent or empty ObjectName means LocalSystem (documented for
#     CreateService). Start 2 = automatic, 3 = on demand, 4 = disabled (documented).
#   * Type bit 0x40 marks a per-user service: it runs in each logged-on user's session with that
#     user's token. Bit 0x80 marks the per-logon instance key Windows derives from it (winnt.h).
#   * NOT VERIFIED here: a ServiceDll value on the service key itself instead of Parameters, a
#     value of another type than REG_EXPAND_SZ, a value stored with quotes, and any host other
#     than the Windows svchost.exe. Findings that depend on one of these are leads, not Confirmed.
#
# Paths are split on '\' by hand rather than with [IO.Path], so the logic runs the same on any
# host under test.

# Directory of -Path (a file means its own directory) without a trailing separator, '' when the
# path does not exist.
function Get-TcpkServiceDllScopeRoot {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return '' }
    $root = "$($item.FullName)"
    if (-not $item.PSIsContainer) { $root = "$($item.DirectoryName)" }
    return $root.TrimEnd('\', '/')
}

# Value record of a Read-TcpkRegKeyRaw result by name, $null when absent.
function Get-TcpkServiceDllRegValue {
    param([AllowNull()]$Read, [string]$Name)
    if (-not $Read) { return $null }
    foreach ($v in @($Read.Values)) { if ($v -and "$($v.Name)" -ieq $Name) { return $v } }
    return $null
}

# Is this ImagePath the Windows service host? Text comparison only: ImagePath can name a share,
# and nothing here may touch the network.
# Returns [pscustomobject]@{ IsSvchost; Bitness = '64'|'32'; Text (shortened ImagePath) }.
function Get-TcpkServiceDllHost {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ImagePath)
    $text = "$ImagePath".Trim()
    if ($text.Length -gt 160) { $text = $text.Substring(0, 160) + '...' }
    if (-not $text) { $text = '(no ImagePath read)' }
    $bits = '64'
    if (-not (Test-TcpkDllResolveOs64)) { $bits = '32' }
    $res = [pscustomobject]@{ IsSvchost = $false; Bitness = $bits; Text = $text }

    $c = "$ImagePath".Trim()
    if (-not $c) { return $res }
    if ($c.Contains('%')) { $c = "$((Expand-TcpkLoaderEnvString -Value $c -Identity 'system' -Bitness $bits).Value)" }
    $c = $c.TrimStart('"')
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    $root = ''
    $fixed = Get-TcpkMachineFixedEnv
    if ($fixed -and $fixed.Ok) { $root = "$($fixed.Values['SystemRoot'])" }
    if (-not $root) { $root = "$env:SystemRoot" }
    if (-not $root) { return $res }
    foreach ($d in @('System32', 'SysWOW64')) {
        $p = $root.TrimEnd('\') + '\' + $d + '\svchost.exe'
        if (-not $c.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($c.Length -gt $p.Length -and @(' ', '"', "`t") -notcontains [string]$c[$p.Length]) { continue }
        $res.IsSvchost = $true
        if ($d -eq 'SysWOW64') { $res.Bitness = '32' }
        break
    }
    return $res
}

# The stored ServiceDll value. Parameters is the documented place; a few services carry the
# value on the service key itself, which is read second and flagged.
# Returns $null when there is no value, else [pscustomobject]@{ Raw; Kind; Source; OnServiceKey }.
function Get-TcpkServiceDllValue {
    [CmdletBinding()]
    param([AllowNull()]$ParametersRead, [AllowNull()]$KeyRead)
    foreach ($src in @('params', 'key')) {
        $read = $ParametersRead
        if ($src -eq 'key') { $read = $KeyRead }
        $v = Get-TcpkServiceDllRegValue -Read $read -Name 'ServiceDll'
        if (-not $v) { continue }
        $raw = $v.Value
        if ($raw -is [array]) { $raw = $raw | Select-Object -First 1 }
        if (-not "$raw".Trim()) { continue }
        $where = 'Parameters\ServiceDll'
        if ($src -eq 'key') { $where = 'ServiceDll (service key)' }
        return [pscustomobject]@{ Raw = "$raw".Trim(); Kind = "$($v.Kind)"; Source = $where; OnServiceKey = ($src -eq 'key') }
    }
    return $null
}

# Parent directory of a Windows path, '' when it has none. A drive root keeps its separator.
function Get-TcpkServiceDllParent {
    param([AllowEmptyString()][string]$Path)
    $cut = "$Path".LastIndexOf('\')
    if ($cut -le 0) { return '' }
    $d = $Path.Substring(0, $cut)
    if ($d.Length -eq 2 -and $d[1] -eq ':') { return $d + '\' }
    return $d
}

# A drive-letter or UNC path with '.', '..' and empty segments collapsed as text, so it can be
# compared with the audited tree without opening it. [IO.Path]::GetFullPath is not used for these:
# in Windows PowerShell 5.1 it asks the volume for the long form of an 8.3 name.
function ConvertTo-TcpkServiceDllPlainPath {
    param([AllowEmptyString()][string]$Path)
    $lead = ''
    $fixed = 1                                          # 'C:'
    if ("$Path".StartsWith('\\')) { $lead = '\\'; $fixed = 2 }   # server and share
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in "$Path".Split([char]'\')) {
        if (-not $s -or $s -eq '.') { continue }
        if ($s -ne '..') { $out.Add($s); continue }
        if ($out.Count -gt $fixed) { $out.RemoveAt($out.Count - 1) }
    }
    return $lead + ($out.ToArray() -join '\')
}

# The ServiceDll value as the service sees it. No network I/O and no file access.
#   -Raw, -Kind   the stored value and its registry kind (Get-TcpkServiceDllValue)
#   -Bitness      bitness of the svchost.exe that loads it
# Returns [pscustomobject]@{ Status; Path; Dir; Locality; Server; Share; Unverified = string[] }.
# Status:
#   local                a path on a local volume every session sees; Path and Dir are set
#   network              \\server\share or WebDAV; Path is the share path, never opened
#   mapped-drive         a letter mapped to a share in the scanning session; a service does not
#                        see that mapping. Path is set for the in-tree test, never opened
#   unresolved-variable  a %VAR% that is per-user or not defined for the service's account. The
#                        scanner's own value is not used: it names a different profile
#   unrooted             a bare name, drive-relative or root-relative path
#   other-drive          a missing drive letter, a subst drive, a device path, or a volume that
#                        could not be classified as local. Path is set as for mapped-drive
function Resolve-TcpkServiceDllPath {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Raw,
        [AllowEmptyString()][AllowNull()][string]$Kind = 'ExpandString',
        [ValidateSet('64', '32')][string]$Bitness = '64'
    )
    $why = New-Object 'System.Collections.Generic.List[string]'
    $res = [pscustomobject]@{ Status = 'unrooted'; Path = ''; Dir = ''; Locality = ''; Server = ''; Share = ''; Unverified = @() }
    $t = "$Raw".Trim()
    if ($t.Contains('"')) { $why.Add('quoted-value'); $t = $t.Trim('"').Trim() }
    if ("$Kind" -ne 'ExpandString') { $why.Add('servicedll-not-expand-sz') }
    if ($t.Contains('%')) {
        $x = Expand-TcpkLoaderEnvString -Value $t -Identity 'system' -Bitness $Bitness
        if (-not $x.Complete) {
            $res.Status = 'unresolved-variable'
            $res.Path = $t
            return $res
        }
        $t = "$($x.Value)"
    }
    $res.Unverified = $why.ToArray()
    $res.Path = $t

    $loc = Get-TcpkPathLocality -Path $t
    $res.Locality = "$($loc.Class)"
    $res.Server = "$($loc.Server)"
    $res.Share = "$($loc.Share)"
    if (@('relative', 'invalid') -contains $loc.Class) { return $res }
    if (@('unc', 'webdav') -contains $loc.Class) {
        $res.Status = 'network'
        $res.Path = ConvertTo-TcpkServiceDllPlainPath "$($loc.Normalized)"
        $res.Dir = Get-TcpkServiceDllParent $res.Path
        return $res
    }
    if ($loc.Letter) { $res.Path = ConvertTo-TcpkServiceDllPlainPath "$($loc.Normalized)" }
    if ($loc.Class -eq 'mapped-network') { $res.Status = 'mapped-drive'; return $res }
    $res.Status = 'other-drive'
    if ($loc.Class -ne 'local' -or -not $loc.Letter) { return $res }
    if (@("$($loc.Detail)".Split(',')) -contains 'subst') { return $res }
    # The drive table was not read or the device is not a known local one: only the Windows
    # drive is certain to be local, anything else could be a share whose ACL must not be read.
    if (-not $loc.Certain) {
        $sys = "$((Get-TcpkMachineFixedEnv).Values['SystemDrive'])"
        if (-not $sys) { $sys = "$env:SystemDrive" }
        if (-not $sys -or -not $sys.StartsWith("$($loc.Letter)", [System.StringComparison]::OrdinalIgnoreCase)) { return $res }
    }

    $p = "$($loc.Normalized)"
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') {
        try { $p = [System.IO.Path]::GetFullPath($p) } catch {
            Write-Verbose "Resolve-TcpkServiceDllPath: '$p' is not a usable path: $($_.Exception.Message)"
            $res.Status = 'unrooted'
            return $res
        }
    }
    $dir = Get-TcpkServiceDllParent $p
    $leaf = $p.Substring($p.LastIndexOf('\') + 1)
    if (-not $dir -or -not $leaf) { $res.Status = 'unrooted'; return $res }
    # A 32-bit svchost asking for System32 gets SysWOW64.
    $dir = Get-TcpkLoaderViewDir -Dir $dir -Bitness $Bitness
    $res.Status = 'local'
    $res.Dir = $dir
    $res.Path = $dir.TrimEnd('\') + '\' + $leaf
    return $res
}

# Target of one path when it is a symbolic link, junction or mount point, read without following
# it. $null: the path does not exist. '': not a link, or its attributes could not be read.
function Get-TcpkServiceDllLinkTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $a = [System.IO.File]::GetAttributes($Path)
        if (($a -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { return '' }
        return "$(Get-TcpkLinkTarget (Get-Item -LiteralPath $Path -Force -ErrorAction Stop))"
    } catch [System.IO.FileNotFoundException] {
        return $null
    } catch [System.IO.DirectoryNotFoundException] {
        return $null
    } catch {
        Write-Verbose "Get-TcpkServiceDllLinkTarget: $Path : $($_.Exception.Message)"
        return ''
    }
}

# The share a local path leads to through a symbolic link, $null when it stays on local volumes.
# Existence tests and Get-Acl follow links, so this runs before either. Each component is looked
# at on its own, from the drive root down, and the walk stops at the first one that is remote:
# nothing on the share is opened.
# Returns [pscustomobject]@{ Path (on the share); Locality; Server; Share }.
function Get-TcpkServiceDllRemoteLink {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $cur = $Path
    for ($hop = 0; $hop -lt 16; $hop++) {
        $next = ''
        $cut = 2                                        # the separator after 'C:'
        while ($cut -ge 0 -and $cut -lt $cur.Length - 1 -and -not $next) {
            $end = $cur.IndexOf('\', $cut + 1)
            if ($end -lt 0) { $end = $cur.Length }
            $prefix = $cur.Substring(0, $end)
            $cut = $end
            $t = Get-TcpkServiceDllLinkTarget -Path $prefix
            if ($null -eq $t) { return $null }          # nothing exists below a missing component
            if (-not $t) { continue }
            $loc = Get-TcpkPathLocality -Path $t
            if ($loc.Class -eq 'relative') {
                $from = (Get-TcpkServiceDllParent $prefix).TrimEnd('\') + '\'
                if ($t.StartsWith('\')) { $from = $prefix.Substring(0, 2) }
                $t = $from + $t
                if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { try { $t = [System.IO.Path]::GetFullPath($t) } catch { return $null } }
                $loc = Get-TcpkPathLocality -Path $t
            }
            $full = "$($loc.Normalized)".TrimEnd('\') + $cur.Substring($end)
            if ($loc.IsNetwork) {
                return [pscustomobject]@{ Path = $full; Locality = "$($loc.Class)"; Server = "$($loc.Server)"; Share = "$($loc.Share)" }
            }
            if ($loc.Class -ne 'local' -or -not $loc.Letter) { return $null }
            $next = $full
        }
        if (-not $next) { return $null }
        $cur = $next
    }
    Write-Verbose "Get-TcpkServiceDllRemoteLink: $Path : more than 16 links, not followed further"
    return $null
}

# Is there a file at this path? 'missing' only when Windows says so: a directory the scanner may
# not read reports 'unreadable', where Test-Path would answer "not there".
function Get-TcpkServiceDllFileState {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $a = [System.IO.File]::GetAttributes($Path)
        if (($a -band [System.IO.FileAttributes]::Directory) -ne 0) { return 'directory' }
        return 'file'
    } catch [System.IO.FileNotFoundException] {
        return 'missing'
    } catch [System.IO.DirectoryNotFoundException] {
        return 'missing'
    } catch {
        Write-Verbose "Get-TcpkServiceDllFileState: $Path : $($_.Exception.Message)"
        return 'unreadable'
    }
}

# Who runs the service and when, from its own registry key.
#   -KeyRead  Read-TcpkRegKeyRaw of the service key (ObjectName, Start, Type)
#   -HostInfo Get-TcpkServiceDllHost
# Returns [pscustomobject]@{ Account; Class; Privileged; PerUser; Instance; Start; StartNeeds;
# StartText; WhoText; Loader (evidence tag); Unverified = string[] }.
# Class is system, service-account, none-found (a per-user service: the logged-on user's own
# token) or unknown (the key was not read). Any named account counts as service-account: the
# SCM starts the service under it, so it is not the standard user who swaps the file.
function Get-TcpkServiceDllContext {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ServiceName, [AllowNull()]$KeyRead, [AllowNull()]$HostInfo)
    $why = New-Object 'System.Collections.Generic.List[string]'
    $acct = '(not read)'
    $class = 'unknown'
    $start = 'unknown'
    $perUser = $false
    $instance = $false
    if (-not $KeyRead -or -not $KeyRead.Ok) {
        $why.Add('service-key-not-read')
    } else {
        $tv = Get-TcpkServiceDllRegValue -Read $KeyRead -Name 'Type'
        $type = 0
        if ($tv -and $tv.Value -is [ValueType]) { $type = [int]$tv.Value }
        if (($type -band 0x30) -eq 0) { $why.Add('not-a-win32-service-type') }
        $perUser = (($type -band 0x40) -ne 0)
        $instance = (($type -band 0x80) -ne 0)

        $sv = Get-TcpkServiceDllRegValue -Read $KeyRead -Name 'Start'
        $names = @{ 0 = 'boot'; 1 = 'system'; 2 = 'auto'; 3 = 'demand'; 4 = 'disabled' }
        if ($sv -and $sv.Value -is [ValueType] -and $names.ContainsKey([int]$sv.Value)) { $start = $names[[int]$sv.Value] }
        if (@('auto', 'demand', 'disabled') -notcontains $start) { $why.Add('start-type') }

        if ($perUser) {
            $acct = 'logged-on user'
            $class = 'none-found'
        } else {
            $ov = Get-TcpkServiceDllRegValue -Read $KeyRead -Name 'ObjectName'
            $on = ''
            if ($ov) { $on = "$($ov.Value)" }
            $ac = Get-TcpkLoaderAccountClass -Name $on -Service
            $acct = "$($ac.Account)"
            $class = "$($ac.Class)"
            if ($class -eq 'user' -or $class -eq 'group') { $class = 'service-account' }
        }
    }
    if (-not $HostInfo -or -not $HostInfo.IsSvchost) { $why.Add('host-not-svchost') }

    $needs = 'unknown'
    $startText = 'The start type was not read, so when the service next loads the DLL is not known.'
    switch ($start) {
        'auto'     { $needs = 'reboot-or-service-restart'
                     $startText = 'It starts at boot (Start=2): the DLL is loaded at the next reboot or service restart. Restarting the service directly needs an SCM right a standard user usually does not hold.' }
        'demand'   { $needs = 'trigger-or-start-right'
                     $startText = 'It is demand-start (Start=3): the DLL is loaded when a trigger, another component or an account with the SCM start right starts the service. Whether a standard user can cause that start was not measured.' }
        'disabled' { $needs = 'administrator-enables-service'
                     $startText = 'The service is disabled (Start=4) and cannot start until an administrator enables it, so the severity is one step lower.' }
    }
    $whoText = "The service account could not be read."
    if ($class -eq 'system') { $whoText = 'The service runs as LocalSystem.' }
    elseif ($class -eq 'service-account') { $whoText = "The service runs as $acct, a different principal from the standard user." }
    elseif ($class -eq 'none-found') { $whoText = "This is a per-user service: it runs in each logged-on user's session with that user's own token, not as SYSTEM. A swap reaches another account only when a different user logs on." }

    $tag = (New-TcpkLoaderContext -Kind 'service' -Name $ServiceName -Account $acct -Class $class).Tag
    [pscustomobject]@{
        Account    = $acct
        Class      = $class
        Privileged = ($class -eq 'system' -or $class -eq 'service-account')
        PerUser    = $perUser
        Instance   = $instance
        Start      = $start
        StartNeeds = $needs
        StartText  = $startText
        WhoText    = $whoText
        Loader     = $tag
        Unverified = $why.ToArray()
    }
}

# Severity of one primitive in a service context.
#   replace  a standard user decides the code the service loads (swap, create or repoint the DLL)
#   plant    a standard user can only add a file beside an existing DLL
#                     replace  plant
#   service account   HIGH     MEDIUM   (also when the account is unknown: a lead by confidence)
#   disabled service  MEDIUM   LOW
#   per-user service  LOW      INFO
# Boundary is claimed only for a replace on a service that can start under a known account other
# than the standard user's.
function Get-TcpkServiceDllGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][ValidateSet('replace', 'plant')][string]$Strength)
    $row = @('HIGH', 'MEDIUM')
    if ($Context.Start -eq 'disabled') { $row = @('MEDIUM', 'LOW') }
    if ($Context.Class -eq 'none-found') { $row = @('LOW', 'INFO') }
    $sev = $row[0]
    if ($Strength -eq 'plant') { $sev = $row[1] }
    $boundary = ($Strength -eq 'replace' -and $Context.Privileged -and @('auto', 'demand') -contains $Context.Start)
    [pscustomobject]@{ Severity = $sev; Boundary = $boundary }
}

# Who can replace an EXISTING DLL through the file's own DACL.
#   WRITE_DATA, WRITE_DAC or WRITE_OWNER  stand alone.
#   DELETE                                only removes the file. It is a replacement only when
#                                         the same user can also add a file to the directory.
#   -Records  from Resolve-TcpkFileReplace for the DLL and its directory
# Writes records { Sid; Account; Rights = string[]; How = 'overwrite'|'delete-and-recreate' }.
function Resolve-TcpkServiceDllFileGrants {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Records)
    foreach ($r in @($Records | Where-Object { $_ })) {
        $own = (($r.File -band 0x10000) -ne 0)
        $how = ''
        $rights = @(Get-TcpkMaskNames -Mask $r.File -Bits $script:TcpkServiceDllFileRights)
        if ($r.Overwrite) { $how = 'overwrite' }
        # One of the groups every standard user is in is reported when DELETE is its own: the one
        # that only adds the file is the same user again.
        elseif ($r.ViaDelete -and ($own -or -not (Test-TcpkStandardUserSid $r.Sid))) {
            $how = 'delete-and-recreate'
            if (-not $own) { $rights = @($rights) + @("DELETE $($script:TcpkServiceDllOtherGroup)") }
            $rights = @($rights) + @('ADD_FILE on the directory')
        }
        if (-not $how) { continue }
        [pscustomobject]@{ Sid = $r.Sid; Account = (Get-TcpkSidDisplayName $r.Sid); Rights = $rights; How = $how }
    }
}
$script:TcpkServiceDllOtherGroup = '(through another group every standard user is in)'

# Who can swap or add a DLL through the directory's DACL.
#   WRITE_DAC, WRITE_OWNER            replace: the holder grants itself the rest
#   DELETE_CHILD together with ADD_FILE  replace: delete the DLL, create another
#   ADD_FILE alone                    plant: the existing DLL cannot be overwritten
#   DELETE_CHILD alone                nothing is loaded from it (the DLL can only be removed)
# Writes records { Sid; Account; Rights = string[]; Dir = mask; Strength = 'replace'|'plant' }.
function Resolve-TcpkServiceDllDirGrants {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Records)
    foreach ($r in @($Records | Where-Object { $_ })) {
        $rights = @(Get-TcpkMaskNames -Mask $r.Dir -Bits $script:TcpkServiceDllDirRights)
        $strength = ''
        if ($r.ViaDir) {
            $strength = 'replace'
            if (($r.Dir -band 0x000C0000) -eq 0) {
                foreach ($n in 'ADD_FILE', 'DELETE_CHILD') { if ($rights -notcontains $n) { $rights = @($rights) + @("$n $($script:TcpkServiceDllOtherGroup)") } }
            }
        } elseif (($r.Dir -band 0x2) -ne 0) { $strength = 'plant' }
        if (-not $strength) { continue }
        [pscustomobject]@{ Sid = $r.Sid; Account = (Get-TcpkSidDisplayName $r.Sid); Rights = $rights; Dir = $r.Dir; Strength = $strength }
    }
}

# Sentence saying that a grant is what Windows sets in that place, '' when it is not. The place
# alone does not decide it: an installer can grant Everyone full control below ProgramData.
# Defaults on a clean installation (documentation knowledge, not read from this host):
#   %ProgramData%, passed on to subfolders       Users: read and execute, create files and folders,
#                                                write attributes (0x1201BF)
#   %SystemRoot%\Temp, passed on to subfolders   Users: create files and folders (inside 0x1201BF)
#   root of the Windows volume                   Authenticated Users or Users: read and execute,
#                                                create folders (0x1200AD)
#   root of another volume                       the same groups: Modify (0x1301BF)
# None of them carries DELETE_CHILD, WRITE_DAC or WRITE_OWNER.
#   -Records  { Sid; Dir }, Dir the rights on the directory (Resolve-TcpkFileReplace)
#   -Need   the right the finding rests on: ADD_FILE 0x2 or ADD_SUBDIRECTORY 0x4. Only SIDs that
#           hold it, WRITE_DAC or WRITE_OWNER count, and every one of them has to be the default.
function Get-TcpkServiceDllDefaultAclNote {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Dir,
        [AllowNull()][AllowEmptyCollection()][object[]]$Records,
        [int]$Need = 0x2
    )
    if (-not $Dir -or -not $Records) { return '' }
    $values = (Get-TcpkMachineFixedEnv).Values
    $at = $Dir.TrimEnd('\')
    $sids = @('S-1-5-32-545')
    $most = 0
    $note = ''
    if ($at.Length -eq 2 -and $at[1] -eq ':') {
        $sids = @('S-1-5-32-545', 'S-1-5-11')
        $most = 0x1200AD
        $sys = "$($values['SystemDrive'])"
        if ($sys -and -not $at.Equals($sys, [System.StringComparison]::OrdinalIgnoreCase)) { $most = 0x1301BF }
        $note = ' NOTE: the grant is on a volume root and matches what Windows sets there by default: standard users may create folders and, on volumes other than the Windows one, files. It is normally not something the vendor configured; the fix is to keep the DLL under Program Files.'
    } else {
        $roots = @()
        if ($values['ProgramData']) { $roots += "$($values['ProgramData'])".TrimEnd('\') }
        if ($values['SystemRoot']) { $roots += "$($values['SystemRoot'])".TrimEnd('\') + '\Temp' }
        foreach ($r in $roots) {
            if (-not ($at + '\').StartsWith($r + '\', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $most = 0x1201BF
            $note = " NOTE: this directory is in $r and the grant matches what Windows sets there by default and passes on to subfolders: Users may create files and folders. It is normally not something the vendor configured; the fix is to relocate the DLL under Program Files or set an explicit ACL on the vendor subfolder."
            break
        }
    }
    if (-not $note) { return '' }
    $seen = 0
    foreach ($r in $Records) {
        $m = [int]$r.Dir
        if (($m -band ($Need -bor 0x40000 -bor 0x80000)) -eq 0) { continue }
        if ($sids -notcontains $r.Sid -or ($m -band (-bnot $most)) -ne 0) { return '' }
        $seen++
    }
    if (-not $seen) { return '' }
    return $note
}
