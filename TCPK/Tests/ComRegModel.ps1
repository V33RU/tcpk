#requires -Version 5.1
# Host model for the COM registration tests (ComAppIdPerms, ComRedirection, TypeLibHijack).
# Dot-source it in BeforeAll. Nothing reads the real registry or file system: the checks run on
# the keys, files and permissions a test passes in, so the same tests run on any host.

$script:Cls  = 'HKLM\SOFTWARE\Classes'
$script:App  = 'C:\Program Files\Acme Suite'
$script:SidUsers = 'S-1-5-32-545'

function New-Ace([int]$Mask, [string]$Sid = 'S-1-5-32-545', [string]$Type = 'allow', [switch]$InheritOnly) {
    [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly; ObjectInherit = $false }
}

# Runs -Call inside the module on a modelled host.
#   -Reg      key -> values. '32|key' or '64|key' is in that view only, others are in both. A value
#             is a string (REG_SZ), an int (REG_DWORD), byte[] (REG_BINARY) or @(kind, data).
#   -Files    files that exist. Their directories exist too.
#   -Acl      file or directory -> ACE records, or 'unread'. A path without an entry has the ACL a
#             stock Windows gives it (TtStock below), judged by the real evaluator.
#   -KeyAcl   key -> ACE records. A key without an entry has the stock ACL of HKLM\SOFTWARE.
#   -Unread   keys whose values are refused; -AclUnread keys whose permissions are refused
#   -Short    directory -> 8.3 name
#   -Com      byte[] of LaunchPermission / AccessPermission: 1 open to Everyone, 2 administrators
#             only, anything else does not parse (no argument: fixed rule)
#   -Data     for -Call, as $script:TT.Data. Fixed: system directories that differ from the usual
#             ones. Activations, Activator: ProgIDs the code asks for and the class of the program.
# The paths that were opened are left in $script:Opened.
function Invoke-ComModel {
    param(
        [hashtable]$Reg = @{}, [string[]]$Files = @(), [hashtable]$Acl = @{}, [hashtable]$KeyAcl = @{},
        [string[]]$Unread = @(), [string[]]$AclUnread = @(), [hashtable]$Short = @{}, [switch]$SearchFails, [switch]$Os32,
        [hashtable]$Data = @{}, [Parameter(Mandatory)][scriptblock]$Call
    )
    $model = @{
        Reg = $Reg; Files = @($Files + 'C:\Windows\System32\ole32.dll' + 'C:\Windows\Temp\x.log' + 'C:\ProgramData\Other\x.ini' + 'C:\Program Files\Common Files\x.dll'); Acl = $Acl; KeyAcl = $KeyAcl; Unread = $Unread; AclUnread = $AclUnread; Short = $Short
        SearchFails = [bool]$SearchFails; Os64 = (-not $Os32); Data = $Data; App = $script:App; Searches = 0
        Opened = (New-Object 'System.Collections.Generic.List[string]')
        Fixed = [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
            SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
            ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
            CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files' } }
    }
    foreach ($k in @(if ($Data.Fixed) { $Data.Fixed.Keys })) { $model.Fixed.Values[$k] = $Data.Fixed[$k] }
    $saved = @($env:SystemRoot, $env:WINDIR)
    try {
        InModuleScope TCPK -Parameters @{ m = $model; c = "$Call" } {
            param($m, $c)
            $script:TT = $m
            $env:SystemRoot = 'C:\Windows'
            $env:WINDIR = 'C:\Windows'
            Clear-TcpkComTargetCache
            # Values of a key in a view, $null when the key is not there.
            function script:TtKey([string]$Key, [string]$View) {
                $v = $View; if ($v -eq 'Default') { $v = '32' }
                foreach ($n in $script:TT.Reg.Keys) { if ($n -ieq $Key -or $n -ieq "$v|$Key") { return $script:TT.Reg[$n] } }
                return $null
            }
            function script:TtSubs([string]$Key, [string]$View) {
                $v = $View; if ($v -eq 'Default') { $v = '32' }
                @(foreach ($n in $script:TT.Reg.Keys) {
                    $k = $n
                    if ($k -match '^(32|64)\|') { if ($matches[1] -ne $v) { continue }; $k = $k.Substring(3) }
                    if ($k.StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) { $k.Substring($Key.Length + 1).Split('\')[0] }
                }) | Select-Object -Unique
            }
            function script:TtVal($x) {
                if ($x -is [byte[]]) { return [pscustomobject]@{ Kind = 'Binary'; Value = $x } }
                if ($x -is [array]) { return [pscustomobject]@{ Kind = $x[0]; Value = $x[1] } }
                if ($x -is [int]) { return [pscustomobject]@{ Kind = 'DWord'; Value = $x } }
                return [pscustomobject]@{ Kind = 'String'; Value = "$x" }
            }
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $script:TT.Os64 }
            Mock Get-TcpkMachineFixedEnv { $script:TT.Fixed }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
            Mock Get-TcpkDirShortName { "$($script:TT.Short["$Dir"])" }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Get-TcpkProgIdActivations { @($script:TT.Data.Activations | Where-Object { $_ }) }
            Mock Get-TcpkImporterLoaderContext {
                $cls = 'none-found'; if ($script:TT.Data.Activator) { $cls = $script:TT.Data.Activator }
                [pscustomobject]@{ Contexts = @(); Class = $cls; Privileged = ($cls -ne 'none-found'); Token = "$cls-tag"; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }
            }
            Mock Read-TcpkRegKeyRaw {
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                if ($script:TT.Unread -contains $Key) { $r.Ok = $false; $r.Exists = $true; $r.Error = 'access-denied'; return $r }
                $vals = TtKey $Key $View
                $subs = @(TtSubs $Key $View)
                if ($null -eq $vals -and -not $subs.Count) { return $r }
                $r.Exists = $true
                if ($IncludeSubKeyNames) { $r.SubKeyNames = $subs }
                if ($null -ne $vals) {
                    $r.Values = @(foreach ($n in @($vals.Keys)) {
                        if ($PesterBoundParameters.ContainsKey('ValueName') -and @($ValueName) -notcontains $n) { continue }
                        $x = TtVal $vals[$n]
                        [pscustomobject]@{ Name = $n; Kind = $x.Kind; Value = $x.Value }
                    })
                }
                $r
            }
            # What reg.exe /f <text> /d finds: the data as stored, the subtree of the key.
            Mock Search-TcpkRegData {
                $script:TT.Searches++
                if ($script:TT.SearchFails) { return [pscustomobject]@{ Ok = $false; Keys = @(); Error = 'reg.exe exit code 1' } }
                $v = $View; if ($v -eq 'Default') { $v = '32' }
                $hits = @(foreach ($n in $script:TT.Reg.Keys) {
                    $k = $n
                    if ($k -match '^(32|64)\|') { if ($matches[1] -ne $v) { continue }; $k = $k.Substring(3) }
                    if (-not "$k\".StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    foreach ($x in @($script:TT.Reg[$n].Values)) {
                        $d = (TtVal $x).Value
                        if ($d -is [string] -and $d.IndexOf($Text, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $k; break }
                    }
                })
                [pscustomobject]@{ Ok = $true; Keys = $hits; Error = '' }
            }
            Mock Read-TcpkRegKeySddl {
                if ($script:TT.AclUnread -contains $Key) { return [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; View = $View; Sddl = ''; Error = 'access-denied' } }
                [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = $View; Sddl = "TT|$Key"; Error = '' }
            }
            Mock Get-TcpkKeyAceList {
                $k = "$Sddl".Substring(3)
                $aces = @(
                    [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-544'; Mask = 0xF003F; InheritOnly = $false; ObjectInherit = $false }
                    [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-545'; Mask = 0x20019; InheritOnly = $false; ObjectInherit = $false })
                if ($script:TT.KeyAcl.ContainsKey($k)) { $aces = @($script:TT.KeyAcl[$k]) }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = $aces }
            }
            Mock Get-TcpkComSdLowPrivAces {
                if ($Binary[0] -eq 1) { return [pscustomobject]@{ Ok = $true; Sddl = 'D:(A;;0xb;;;WD)'; BadAces = @('A;;0xb;;;WD') } }
                if ($Binary[0] -eq 2) { return [pscustomobject]@{ Ok = $true; Sddl = 'D:(A;;0xb;;;BA)'; BadAces = @() } }
                [pscustomobject]@{ Ok = $false; Sddl = ''; BadAces = @() }
            }
            Mock Get-Item { $null }
            Mock Test-Path {
                $script:TT.Opened.Add("$LiteralPath")
                $isDir = (@($script:TT.Files | Where-Object { "$_".StartsWith("$LiteralPath".TrimEnd('\') + '\') }).Count -gt 0)
                $isFile = ($script:TT.Files -contains "$LiteralPath")
                if ("$PathType" -eq 'Container') { return $isDir }
                if ("$PathType" -eq 'Leaf') { return $isFile }
                return ($isFile -or $isDir)
            }
            function script:TtAce([int]$Mask, [string]$Sid, [bool]$InheritOnly) { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $InheritOnly; ObjectInherit = $InheritOnly } }
            # What Windows gives a path by default. Users and Authenticated Users only: the entries
            # of SYSTEM and administrators change no answer here.
            function script:TtStock([string]$Path, [bool]$IsFile) {
                $users = 'S-1-5-32-545'; $auth = 'S-1-5-11'
                $read = TtAce 0x1200A9 $users $false
                if ($Path.TrimEnd('\') -ieq 'C:') { return @($read, (TtAce 0x4 $auth $false), (TtAce 0x1301BF $auth $true)) }
                if ($Path -ilike 'C:\Windows\Temp*') { if ($IsFile) { return @() }; return @(TtAce 0x100026 $users $false) }
                if ($Path -ilike 'C:\Windows*' -or $Path -ilike 'C:\Program Files*') { return @($read) }
                if ($Path -ilike 'C:\ProgramData*') { if ($IsFile) { return @($read) }; return @($read, (TtAce 0x100116 $users $false)) }
                if ($Path -ilike 'C:\Users\*') { return @(TtAce 0x1F01FF 'S-1-5-21-1-2-3-1001' $false) }
                return @($read, (TtAce 0x1301BF $auth $false))   # inherited from C:\
            }
            Mock Get-TcpkFileAceList {
                $script:TT.Opened.Add("$Path")
                $isFile = ($script:TT.Files -contains "$Path")
                $x = $script:TT.Acl["$Path"]
                if ("$x" -eq 'unread') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                if ($null -eq $x) { $x = TtStock "$Path" $isFile }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($x) }
            }
            # The walk of the real function splits paths with [IO.Path], which knows no backslash
            # off Windows. The rights and the evaluator are the real ones.
            Mock Get-TcpkPlantGrants {
                $script:TT.Opened.Add("$Path")
                $leaf = Get-TcpkWinPathDir $Path
                $at = $leaf
                while ($at -and $at.Length -gt 3 -and -not @($script:TT.Files | Where-Object { "$_".StartsWith("$at\", [System.StringComparison]::OrdinalIgnoreCase) }).Count) { $at = Get-TcpkWinPathDir $at }
                $need = 'WriteData/AddFile'; if ($at -ine $leaf) { $need = 'AppendData/AddSubdirectory' }
                $list = Get-TcpkFileAceList -Path $at
                $g = @(); if ($list.Ok) { $g = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$need])) }
                [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $at; Needed = $need; Grants = $g }
            }
            & ([scriptblock]::Create($c))
        }
    } finally {
        $env:SystemRoot = $saved[0]
        $env:WINDIR = $saved[1]
        $script:Opened = $model.Opened.ToArray()
        $script:Searches = $model.Searches
    }
}

function Only($Findings, [string]$RuleId) { return @($Findings | Where-Object { $_.RuleId -eq $RuleId }) }
# Findings that claim a weakness.
function Claims($Findings) { return @($Findings | Where-Object { $_.Severity -ne 'INFO' }) }

# One class with one server.
function New-ComClass {
    param([string]$Clsid, [string]$Server, [string]$SubKey = 'LocalServer32', [string]$AppId = '', [string]$View = '', [hashtable]$More = @{})
    $p = ''; if ($View) { $p = "$View|" }
    $top = @{ '' = 'Acme class' }
    if ($AppId) { $top['AppID'] = $AppId }
    $r = @{ "$p$($script:Cls)\CLSID\$Clsid" = $top }
    if ($Server) { $r["$p$($script:Cls)\CLSID\$Clsid\$SubKey"] = @{ '' = $Server } }
    foreach ($k in $More.Keys) { $r["$p$($script:Cls)\CLSID\$Clsid\$k"] = $More[$k] }
    return $r
}
# Several key tables as one.
function Join-Reg { $o = @{}; foreach ($t in $args) { foreach ($k in $t.Keys) { $o[$k] = $t[$k] } }; return $o }
