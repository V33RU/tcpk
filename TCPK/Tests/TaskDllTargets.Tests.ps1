#requires -Version 5.1
# DLLs a scheduled task loads through rundll32, regsvr32 or a COM handler: the parser and the index
# (_CommandDll.ps1), the loader context of such a DLL (_DllLoader.ps1) and Test-TcpkTaskDllTargets.
#
# Invoke-LaunchHost models a Windows host as text: files, permissions, registry, services and tasks.
# Nothing of the machine the tests run on is read. ServicePayload, LogonLaunchers and AppPathsPathValue
# take it from here by AST. The evaluator that judges the permissions is the real one.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Runs -Block in the module on a host described by -H:
    #   Files     files that exist. A directory exists when a file is below it
    #   Acl       path -> 'full' (Users: full control), 'add' (Users: create files), 'read', 'null' (no
    #             DACL), 'unread'. Any other path has the permissions Windows gives it
    #   Reg       key -> @{ value = data }; '32|key' or '64|key' is in that view only. A string is REG_SZ, an
    #             int REG_DWORD, a string[] REG_MULTI_SZ, @{ Kind; Value } anything. '!denied' refuses
    #   KeyAcl    key -> SDDL; any other key: administrators write, Users read. 'unread' refuses
    #   Services  @(@{ Name; PathName; StartName; StartMode; Type; Start }), or 'fail'. The service key
    #             follows from the row
    #   Tasks     @(@{ Name; Uid; Gid; Rl; On; Acts = @(@{ Type; Path; Arguments; WorkingDirectory;
    #             ClassId }) }), or 'fail'
    #   Links     path -> link target
    #   MachPath  machine PATH
    #   Names     program -> @(@{ Name; Delay; NoCwd; NoPath }): its imports that are found nowhere early
    #   Level     program -> execution level in its manifest
    #   Sys       DLL names in the system directories
    #   Lnk       file -> @{ TargetPath; Arguments; WorkingDirectory; RunAs }, or '!denied'
    #   Off       not Windows
    # $script:Opened has every path whose existence or permissions were asked for.
    function Invoke-LaunchHost {
        param([hashtable]$H = @{}, [object[]]$Arg = @(), [Parameter(Mandatory)][scriptblock]$Block)
        $m = @{ Opened = (New-Object 'System.Collections.Generic.List[string]'); Asked = (New-Object 'System.Collections.Generic.List[string]') }
        foreach ($n in 'Acl', 'Reg', 'KeyAcl', 'Links', 'Names', 'Level', 'Lnk') { $m[$n] = @{}; if ($H[$n]) { $m[$n] = $H[$n] } }
        foreach ($n in 'Files', 'Services', 'Tasks', 'Sys') { $m[$n] = @(); if ($H[$n]) { $m[$n] = @($H[$n]) } }
        $m.On = (-not $H['Off'])
        $m.MachPath = 'C:\Windows\System32;C:\Windows'
        if ($H['MachPath']) { $m.MachPath = $H['MachPath'] }
        $m.Files = @($m.Files + @($m.Lnk.Keys) + @('C:\Windows\x.ini', 'C:\Windows\System32\kernel32.dll', 'C:\Program Files\x.ini', 'C:\ProgramData\x.ini', 'C:\Windows\Temp\x.log'))
        $reg = @{}
        foreach ($k in $m.Reg.Keys) { $reg[$k] = $m.Reg[$k] }
        foreach ($s in $m.Services) {
            if ($s -isnot [hashtable]) { continue }
            $k = "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)"
            if ("$($reg[$k])" -eq '!denied') { continue }
            $v = @{ Type = 0x10; Start = 2; ObjectName = 'LocalSystem' }
            if ($s['Type']) { $v.Type = $s['Type'] }
            if ($s['Start']) { $v.Start = $s['Start'] }
            if ($s['StartName']) { $v.ObjectName = $s['StartName'] }
            if ($reg[$k]) { foreach ($x in $reg[$k].Keys) { $v[$x] = $reg[$k][$x] } }
            $reg[$k] = $v
        }
        $m.Reg = $reg
        $saved = $env:SystemRoot
        try {
            InModuleScope TCPK -Parameters @{ m = $m; a = $Arg; b = "$Block" } {
                param($m, $a, $b)
                $script:TT = $m
                $env:SystemRoot = 'C:\Windows'
                function script:TtAce([int]$Mask, [string]$Sid) { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $false; ObjectInherit = $false } }
                function script:TtIsDir([string]$P) { $q = $P.TrimEnd('\') + '\'; @($script:TT.Files | Where-Object { "$_".StartsWith($q, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
                Mock Assert-TcpkWindows { $script:TT.On }
                Mock Test-TcpkIsWindows { $script:TT.On }
                Mock Test-TcpkDllResolveOnWindows { $script:TT.On }
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkLoaderViewDir { if ($Bitness -eq '32') { $Dir.Replace('System32', 'SysWOW64') } else { $Dir } }
                Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                    SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'; CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files' } } }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Error = ''; Vars = @() } }
                Mock Get-TcpkPathVariable { if ($Target -eq 'Machine') { $script:TT.MachPath } else { '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; D = '\Device\HarddiskVolume4'; S = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
                Mock Get-TcpkDirShortName { if ("$Dir" -ieq 'C:\Program Files\Acme Suite') { 'ACMESU~1' } elseif ("$Dir" -ieq 'C:\Program Files') { 'PROGRA~1' } else { '' } }
                Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
                Mock Get-TcpkServiceDllLinkTarget { if ($script:TT.Links.ContainsKey("$Path")) { $script:TT.Links["$Path"] } else { '' } }
                Mock Test-TcpkDllInSystemDirs { @($script:TT.Sys) -contains $Stem }
                Mock Get-Item {
                    if (@($script:TT.Files) -contains "$LiteralPath") { return [pscustomobject]@{ FullName = "$LiteralPath"; PSIsContainer = $false; DirectoryName = (Get-TcpkWinPathDir "$LiteralPath") } }
                    if (TtIsDir "$LiteralPath") { [pscustomobject]@{ FullName = "$LiteralPath"; PSIsContainer = $true; DirectoryName = '' } }
                }
                Mock Test-TcpkPathUnderTarget { "$Value".Trim('"').StartsWith("$InstallDir\", [System.StringComparison]::OrdinalIgnoreCase) }
                Mock Test-TcpkLoadPointFile { $script:TT.Opened.Add("$Path"); @($script:TT.Files) -contains "$Path" }
                Mock Test-Path { $script:TT.Opened.Add("$LiteralPath"); if ("$PathType" -eq 'Container') { TtIsDir "$LiteralPath" } else { @($script:TT.Files) -contains "$LiteralPath" } }
                Mock Get-TcpkFileAceList {
                    $script:TT.Opened.Add("$Path")
                    $isFile = (@($script:TT.Files) -contains "$Path")
                    $u = 'S-1-5-32-545'
                    $x = @(TtAce 0x1200A9 $u)
                    switch ("$($script:TT.Acl["$Path"])") {
                        'full'   { $x = @(TtAce 0x1F01FF $u) }
                        'add'    { $x += TtAce 0x2 $u }
                        'read'   { }
                        'null'   { return [pscustomobject]@{ Ok = $true; NullDacl = $true; Aces = @(TtAce 0x1F01FF 'S-1-1-0') } }
                        'unread' { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                        default  {
                            if ("$Path" -ilike 'C:\ProgramData*' -and -not $isFile) { $x += TtAce 0x100116 $u }
                            if ("$Path" -ilike 'C:\Windows\Temp*') { $x = @(); if (-not $isFile) { $x = @(TtAce 0x100026 $u) } }
                            if ("$Path" -ilike 'C:\Users\*') { $x = @(TtAce 0x1F01FF 'S-1-5-21-1-2-3-1001') }
                            if ("$Path".TrimEnd('\') -ieq 'C:') { $x += TtAce 0x4 'S-1-5-11' }
                        }
                    }
                    [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($x) }
                }
                # The walk of the real function splits paths with [IO.Path].
                Mock Get-TcpkPlantGrants {
                    $leaf = Get-TcpkWinPathDir $Path
                    $at = $leaf
                    while ($at -and $at.Length -gt 3 -and -not (TtIsDir $at)) { $at = Get-TcpkWinPathDir $at }
                    $need = 'WriteData/AddFile'; if ($at -ine $leaf) { $need = 'AppendData/AddSubdirectory' }
                    $list = Get-TcpkFileAceList -Path $at
                    $g = @(); if ($list.Ok) { $g = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$need])) }
                    [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $at; Needed = $need; Grants = $g }
                }
                Mock Read-TcpkRegKeyRaw {
                    $script:TT.Asked.Add("$Key")
                    $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                    $subs = @()
                    foreach ($n in @($script:TT.Reg.Keys)) {
                        $k = $n
                        if ($n -match '^(32|64)\|') { if ($matches[1] -ne "$View") { continue }; $k = $n.Substring(3) }
                        if ($k -ieq $Key) {
                            $r.Exists = $true
                            $v = $script:TT.Reg[$n]
                            if ("$v" -eq '!denied') { $r.Ok = $false; $r.Error = 'access-denied'; $r.Values = @(); return $r }
                            $r.Values = @(foreach ($w in @($v.Keys)) {
                                if ($PesterBoundParameters.ContainsKey('ValueName') -and @($ValueName) -notcontains $w) { continue }
                                $y = $v[$w]
                                $kind = 'String'
                                if ($y -is [hashtable]) { $kind = $y.Kind; $y = $y.Value } elseif ($y -is [int]) { $kind = 'DWord' } elseif ($y -is [array]) { $kind = 'MultiString' }
                                [pscustomobject]@{ Name = $w; Kind = $kind; Value = $y }
                            })
                        } elseif ($k.StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) { $r.Exists = $true; $subs += $k.Substring($Key.Length + 1).Split('\')[0] }
                    }
                    if ($IncludeSubKeyNames) { $r.SubKeyNames = @($subs | Select-Object -Unique) }
                    $r
                }
                Mock Read-TcpkRegKeySddl {
                    $x = 'D:(A;;KA;;;BA)(A;;KR;;;BU)'
                    if ($script:TT.KeyAcl.ContainsKey("$Key")) { $x = $script:TT.KeyAcl["$Key"] }
                    if ($x -eq 'unread') { return [pscustomobject]@{ Ok = $false; Exists = $true; Sddl = ''; Error = 'access-denied' } }
                    [pscustomobject]@{ Ok = $true; Exists = $true; Sddl = $x; Error = '' }
                }
                # .NET parses SDDL on Windows only. Allow entries with KA, KR or a number.
                Mock Get-TcpkKeyAceList {
                    $sids = @{ BA = 'S-1-5-32-544'; BU = 'S-1-5-32-545'; SY = 'S-1-5-18'; WD = 'S-1-1-0'; AU = 'S-1-5-11' }
                    $null0 = ("$Sddl" -eq 'D:NO_ACCESS_CONTROL')
                    $x = @(TtAce 0xF003F 'S-1-1-0')
                    if (-not $null0) {
                        $x = @(foreach ($e in [regex]::Matches("$Sddl", '\(A;;(\w+);;;(\w\w)\)')) {
                            $mask = @{ KA = 0xF003F; KR = 0x20019 }[$e.Groups[1].Value]
                            if ($null -eq $mask) { $mask = [Convert]::ToInt32($e.Groups[1].Value, 16) }
                            TtAce $mask $sids[$e.Groups[2].Value]
                        })
                    }
                    [pscustomobject]@{ Ok = $true; NullDacl = $null0; Aces = @($x) }
                }
                Mock Search-TcpkRegData {
                    $script:TT.Asked.Add("search $Key")
                    [pscustomobject]@{ Ok = $true; Error = ''; Keys = @(foreach ($n in @($script:TT.Reg.Keys)) {
                        $k = $n
                        if ($n -match '^(32|64)\|') { if ($matches[1] -ne "$View") { continue }; $k = $n.Substring(3) }
                        if (-not $k.StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase) -or "$($script:TT.Reg[$n])" -eq '!denied') { continue }
                        if (@($script:TT.Reg[$n].Values | Where-Object { $y = $_; if ($y -is [hashtable]) { $y = $y.Value }; "$y".IndexOf($Text, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count) { $k }
                    }) }
                }
                Mock Get-TcpkCimSafe {
                    if ($ClassName -ne 'Win32_Service') { return }
                    if ("$($script:TT.Services)" -eq 'fail') { throw 'no service list' }
                    foreach ($s in @($script:TT.Services)) {
                        $mode = 'Auto'; if ($s['StartMode']) { $mode = $s['StartMode'] }
                        [pscustomobject]@{ Name = $s.Name; PathName = $s.PathName; StartName = $(if ($s['StartName']) { $s['StartName'] } else { 'LocalSystem' }); StartMode = $mode }
                    }
                }
                Mock Test-TcpkTaskListFiltered { $false }
                Mock New-TcpkTaskSchedulerClient {
                    if ("$($script:TT.Tasks)" -eq 'fail') { throw 'no scheduler' }
                    $list = @(foreach ($t in @($script:TT.Tasks)) {
                        $uid = 'S-1-5-18'; if ($t.ContainsKey('Uid')) { $uid = $t['Uid'] }
                        $on = $true; if ($t.ContainsKey('On')) { $on = $t['On'] }
                        [pscustomobject]@{ Path = $t.Name; Enabled = $on; Definition = [pscustomobject]@{
                            Principal = [pscustomobject]@{ UserId = $uid; GroupId = "$($t['Gid'])"; RunLevel = [int]$t['Rl'] }
                            Actions = @(foreach ($x in @($t.Acts)) { [pscustomobject]@{ Type = [int]$x['Type']; Path = "$($x['Path'])"; Arguments = "$($x['Arguments'])"; WorkingDirectory = "$($x['WorkingDirectory'])"; ClassId = "$($x['ClassId'])" } }) } }
                    })
                    $f = [pscustomobject]@{ T = $list }
                    $f | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
                    $f | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($x) $this }
                    $f | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($x) $this.T }
                    $f | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($x) @() }
                    $f
                }
                Mock Get-TcpkProgramSearchNames {
                    $script:TT.Asked.Add('names')
                    $o = @{}
                    foreach ($p in @($Programs)) { $o[(ConvertTo-TcpkLoaderKey $p)] = @(foreach ($n in @($script:TT.Names["$p"])) { if ($n) { [pscustomobject]@{ Name = $n.Name; Delay = [bool]$n['Delay']; InSystem32 = [bool]$n['InSystem32']; NoCwd = [bool]$n['NoCwd']; NoPath = [bool]$n['NoPath']; Module = (Get-TcpkWinPathLeaf $p) } } }) }
                    $o
                }
                Mock Get-TcpkChildItemSafe { foreach ($n in @($script:TT.Lnk.Keys | Sort-Object)) { if ("$n".StartsWith("$Path\", [System.StringComparison]::OrdinalIgnoreCase)) { [pscustomobject]@{ FullName = "$n" } } } }
                Mock Read-TcpkShortcuts {
                    foreach ($f in @($Files)) {
                        $l = $script:TT.Lnk[$f]
                        $o = [pscustomobject]@{ Path = $f; TargetPath = ''; Arguments = ''; WorkingDirectory = ''; RunAs = $false; Error = '' }
                        if ("$l" -eq '!denied') { $o.Error = 'access-denied' }
                        else { $o.TargetPath = "$($l['TargetPath'])"; $o.Arguments = "$($l['Arguments'])"; $o.WorkingDirectory = "$($l['WorkingDirectory'])"; $o.RunAs = [bool]$l['RunAs'] }
                        $o
                    }
                }
                Mock Read-TcpkPe { }
                Mock Get-TcpkPeFiles { }
                Mock Get-TcpkPeExecutionLevel { "$($script:TT.Level["$Path"])" }
                Mock Read-TcpkIfeoMitigation { $script:TT.Policy }
                $clear = { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost }
                & $clear
                try { & ([scriptblock]::Create($b)) @a } finally { & $clear }
            }
        } finally { $env:SystemRoot = $saved; $script:Opened = $m.Opened.ToArray(); $script:Asked = $m.Asked.ToArray() }
    }

    $script:App = 'C:\Program Files\Acme Suite'
    $script:Dll = "$($script:App)\acme.dll"
    $script:Id = '{11111111-2222-3333-4444-555555555555}'
    $script:Cls = 'HKLM\SOFTWARE\Classes\CLSID'
    function Run([string]$Arguments, [string]$Exe = 'rundll32.exe', [string]$StartIn = '') { @{ Type = 0; Path = $Exe; Arguments = $Arguments; WorkingDirectory = $StartIn } }
    function Task([hashtable]$Act, [hashtable]$More = @{}) { $t = @{ Name = '\Acme\Run'; Acts = @($Act) }; foreach ($k in $More.Keys) { $t[$k] = $More[$k] }; return $t }
    function Invoke-Chk([hashtable]$H, [string]$Path = $script:App) {
        if (-not $H['Files']) { $H['Files'] = @($script:Dll) }
        @(Invoke-LaunchHost -H $H -Arg @($Path) -Block { param($x) Test-TcpkTaskDllTargets -Path $x })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    $script:Hit = 'scheduled-task.dll-target-plantable:HIGH:Confirmed'
    $script:Lead = 'scheduled-task.dll-target-plantable:HIGH:Inferred'
    $script:Skip = 'scheduled-task.dll-not-evaluated:INFO:Skipped'
    $script:Full = @{ $script:Dll = 'full' }
}

Describe 'The DLL of a rundll32 or regsvr32 command' {
    It '<Exe> <A> [<S>]: <Status> <Want>' -ForEach @(
        @{ A = '"C:\Program Files\Acme Suite\acme.dll",Run /x'; Want = 'C:\Program Files\Acme Suite\acme.dll' }
        @{ A = 'C:\Acme\acme.dll,Run'; Want = 'C:\Acme\acme.dll' }
        @{ A = 'C:\Acme\acme.dll Run'; Want = 'C:\Acme\acme.dll' }
        @{ A = 'C:/Acme/acme.dll,#1'; Want = 'C:\Acme\acme.dll' }
        @{ A = '%ProgramFiles%\Acme\acme.dll,Run'; Status = 'unparsed'; Want = '' }
        @{ A = '"%ProgramFiles%\Acme\acme.dll",Run'; Want = 'C:\Program Files\Acme\acme.dll' }
        @{ A = '"%LOCALAPPDATA%\Acme\acme.dll",Run'; Status = 'unresolved-variable'; Want = '' }
        @{ A = 'C:\Acme\acme.dll,Run %LOCALAPPDATA%'; Want = 'C:\Acme\acme.dll' }
        @{ A = 'C:\Acme\acme,Run'; Status = 'unparsed'; Want = '' }
        @{ A = 'C:\Program Files\Acme\acme.dll,Run'; Status = 'unparsed'; Want = '' }
        @{ A = ''; Status = 'unparsed'; Want = '' }
        @{ Exe = 'regsvr32'; A = '/s /i:install "C:\Program Files\Acme\acme.ocx"'; Want = 'C:\Program Files\Acme\acme.ocx' }
        @{ Exe = '%SystemRoot%\System32\regsvr32.exe'; A = '/s C:\Acme\acme.dll'; Want = 'C:\Acme\acme.dll' }
        @{ Exe = '"C:\Windows\System32\rundll32.exe"'; A = 'C:\Acme\acme.dll,Run'; Want = 'C:\Acme\acme.dll' }
        @{ Exe = 'C:\Windows\SysWOW64\rundll32.exe'; A = 'C:\Acme\acme.dll,Run'; Want = 'C:\Acme\acme.dll'; At = 'C:\Windows\SysWOW64\rundll32.exe' }
        @{ Exe = 'C:\Acme\rundll32.exe'; A = 'C:\Acme\acme.dll,Run'; Status = 'not-windows-host'; Want = '' }
        @{ A = '\\srv\share\acme.dll,Run'; Status = 'network'; Want = '\\srv\share\acme.dll' }
        @{ A = 'S:\acme.dll,Run'; Status = 'mapped-drive'; Want = 'S:\acme.dll' }
        @{ A = 'acme.dll,Run'; Status = 'search'; Want = '' }
        @{ A = 'acme.dll,Run'; S = 'C:\Acme'; Want = 'C:\Acme\acme.dll'; Unsure = 'dll-taken-from-the-start-directory' }
        @{ A = 'bin\acme.dll,Run'; S = '"C:\Acme Inc\"'; Want = 'C:\Acme Inc\bin\acme.dll'; Unsure = 'dll-taken-from-the-start-directory' }
        @{ A = 'shell32.dll,Run'; S = 'C:\Acme'; Status = 'search'; Want = '' }
        @{ A = 'acme.dll,Run'; S = '\\srv\share'; Status = 'network'; Want = '' }
        @{ A = 'C:acme.dll,Run'; S = 'C:\Acme'; Status = 'unrooted'; Want = '' }
    ) {
        if (-not $Exe) { $Exe = 'rundll32.exe' }
        if (-not $Status) { $Status = 'local' }
        $r = Invoke-LaunchHost -H @{ Sys = @('shell32.dll') } -Arg @($Exe, $A, "$S") -Block { param($e, $x, $s) Resolve-TcpkCommandDll -Image $e -Arguments $x -StartIn $s }
        $r.Status | Should -Be $Status
        $r.Path | Should -Be $Want
        $r.Unsure | Should -Be "$Unsure"
        if ($At) { $r.HostImage | Should -Be $At }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'any other program is none of its business' {
        Invoke-LaunchHost -Block { Resolve-TcpkCommandDll -Image 'C:\Acme\rundll32x.exe' -Arguments 'C:\Acme\acme.dll,Run' } | Should -BeNullOrEmpty
    }
}

Describe 'Test-TcpkTaskDllTargets' {
    It 'reports a DLL of a SYSTEM task that a standard user can overwrite' {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }
        Get-Rules $f | Should -Be $script:Hit
        $f[0].File | Should -Be $script:Dll
        $f[0].Subject | Should -Be $script:Dll
        $f[0].AttributionBasis | Should -Match '^established'
        $f[0].Evidence | Should -BeLike "item=file; file=replaceable; writable-by=*; loaded-by=rundll32; commands=1; loader=task:\Acme\Run:LocalSystem in rundll32.exe; loader-class=system; loader-host=tasks:evaluated; plant-dir=$($script:App); boundary=true"
        $f[0].Description | Should -Match "loads C:\\Program Files\\Acme Suite\\acme\.dll with rundll32\.exe\..*runs as LocalSystem"
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'regsvr32'; A = '/s "C:\Program Files\Acme Suite\acme.dll"'; Exe = 'regsvr32.exe'; Want = 'Hit' }
        @{ Case = 'the 8.3 name of the directory'; A = 'C:\PROGRA~1\ACMESU~1\acme.dll,Run'; Want = 'Hit' }
        @{ Case = 'a DLL of another product'; A = 'C:\Other\acme.dll,Run'; Want = '' }
        @{ Case = 'a directory whose name starts the same'; A = '"C:\Program Files\Acme Suite 2\acme.dll",Run'; Want = '' }
        @{ Case = 'the working directory decides where the DLL is'; A = 'acme.dll,Run'; S = 'C:\Program Files\Acme Suite'; Want = 'Lead' }
        @{ Case = 'an unquoted path with spaces'; A = 'C:\Program Files\Acme Suite\acme.dll,Run'; Want = 'Skip' }
        @{ Case = 'no file extension'; A = '"C:\Program Files\Acme Suite\acme",Run'; Want = 'Skip' }
        @{ Case = 'a program of the product started through shell32'; A = 'shell32.dll,ShellExec_RunDLL "C:\Program Files\Acme Suite\acme.exe"'; Want = 'Skip' }
        @{ Case = 'a copy of rundll32 in the product'; A = '"C:\Program Files\Acme Suite\acme.dll",Run'; Exe = 'C:\Program Files\Acme Suite\rundll32.exe'; Want = 'Skip' }
    ) {
        if (-not $Exe) { $Exe = 'rundll32.exe' }
        $f = Invoke-Chk @{ Acl = @{ $script:Dll = 'full'; 'C:\Other\acme.dll' = 'full'; 'C:\Program Files\Acme Suite 2\acme.dll' = 'full' }; Files = @($script:Dll, 'C:\Other\acme.dll', 'C:\Program Files\Acme Suite 2\acme.dll'); Tasks = @(Task (Run $A $Exe "$S")); Sys = @('shell32.dll') }
        $w = ''
        if ($Want) { $w = (Get-Variable -Scope Script -Name $Want).Value }
        Get-Rules $f | Should -Be $w
        if ($Want -eq 'Lead') { $f[0].Evidence | Should -Match 'unverified=dll-taken-from-the-start-directory$'; $f[0].Evidence | Should -Not -Match 'boundary=true' }
    }
    It 'principal <Case>: <Class>' -ForEach @(
        @{ Case = 'another named account'; M = @{ Uid = 'S-1-5-21-1-2-3-1002' }; Class = 'service-account' }
        @{ Case = 'Users at the highest run level'; M = @{ Uid = ''; Gid = 'S-1-5-32-545'; Rl = 1 }; Class = 'elevated' }
        @{ Case = 'Users, limited'; M = @{ Uid = ''; Gid = 'S-1-5-32-545' }; Class = '' }
        @{ Case = 'the scanning account, limited'; M = @{ Uid = 'S-1-5-21-1-2-3-1001' }; Class = '' }
        @{ Case = 'SYSTEM, disabled task'; M = @{ On = $false }; Class = '' }
    ) {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @(Task (Run "`"$($script:Dll)`",Run") $M) }
        if (-not $Class) { $f.Count | Should -Be 0; return }
        Get-Rules $f | Should -Be $script:Hit
        $f[0].Evidence | Should -Match "loader-class=$Class;"
    }
    It 'a DLL with the permissions Windows gives it: <File>' -ForEach @(
        @{ File = 'C:\Program Files\Acme Suite\acme.dll' }, @{ File = 'C:\ProgramData\Acme\acme.dll' }, @{ File = 'C:\Windows\Temp\Acme\acme.dll' }, @{ File = 'C:\Acme\acme.dll' }, @{ File = 'C:\Users\me\Acme\acme.dll' }
    ) {
        $dir = $File.Substring(0, $File.LastIndexOf('\'))
        (Invoke-Chk @{ Files = @($File); Tasks = @(Task (Run "`"$File`",Run")) } $dir).Count | Should -Be 0
    }
    It 'adding a file beside a protected DLL is not replacing it' {
        (Invoke-Chk @{ Acl = @{ $script:App = 'add' }; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }).Count | Should -Be 0
    }
    It 'a missing DLL is reported when it can be created: <Dir>' -ForEach @(
        @{ Dir = 'C:\ProgramData\Acme'; Want = 'Hit'; Stock = $true }
        @{ Dir = 'C:\Program Files\Acme Suite'; Want = '' }
        @{ Dir = 'C:\Program Files\Acme Suite'; Acl = 'add'; Want = 'Hit'; Stock = $false }
    ) {
        $h = @{ Files = @("$Dir\readme.txt"); Tasks = @(Task (Run "`"$Dir\acme.dll`",Run")) }
        if ($Acl) { $h.Acl = @{ $Dir = $Acl } }
        $f = Invoke-Chk $h $Dir
        if (-not $Want) { $f.Count | Should -Be 0; return }
        Get-Rules $f | Should -Be $script:Hit
        $f[0].Title | Should -Match 'missing DLL a standard user can create'
        ($f[0].Evidence -match 'acl=windows-default') | Should -Be $Stock
    }
    It 'a file without a DACL is open to everyone' {
        Get-Rules (Invoke-Chk @{ Acl = @{ $script:Dll = 'null' }; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }) | Should -Be $script:Hit
    }
    It 'says what it could not read: <Case>' -ForEach @(
        @{ Case = 'the permissions of the DLL'; H = @{ Acl = @{ 'C:\Program Files\Acme Suite\acme.dll' = 'unread' } }; Text = 'permissions of C:\\Program Files\\Acme Suite\\acme\.dll' }
        @{ Case = 'the task list'; H = @{ Tasks = 'fail' }; Text = 'scheduled tasks: list failed' }
        @{ Case = 'a link to a share'; H = @{ Links = @{ 'C:\Program Files\Acme Suite\acme.dll' = '\\srv\share\acme.dll' } }; Text = 'a link to a share, not opened' }
    ) {
        if (-not $H['Tasks']) { $H.Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }
        $f = Invoke-Chk $H
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match $Text
    }
    It 'a DLL on a share is named and not opened' {
        $f = Invoke-Chk @{ Files = @('\\srv\share\Acme\x.txt'); Tasks = @(Task (Run '\\srv\share\Acme\acme.dll,Run')) } '\\srv\share\Acme'
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'acme\.dll \(network, not opened\)'
        @($script:Opened | Where-Object { $_ -like '\\srv*' }).Count | Should -Be 0
    }
    It 'a directory that holds the whole machine ties nothing to a target' {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) } 'C:\Program Files'
        Get-Rules $f | Should -Be $script:Skip
    }
    It 'gives one finding per file, from the strongest task with every fact read' {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @(
            (Task (Run 'acme.dll,Run' 'rundll32.exe' $script:App) @{ Name = '\A' })
            (Task (Run "`"$($script:Dll)`",Run") @{ Name = '\B'; Uid = 'S-1-5-19' })
            (Task (Run "`"$($script:Dll)`",Run") @{ Name = '\C' })) }
        Get-Rules $f | Should -Be $script:Hit
        $f[0].Evidence | Should -Match 'commands=2; loader=task:\\C:LocalSystem'
        $f[0].Evidence | Should -Not -Match 'unverified'
    }
    It 'takes one DLL as -Path' {
        $two = "$($script:App)\two.dll"
        $h = @{ Files = @($script:Dll, $two); Acl = @{ $script:Dll = 'full'; $two = 'full' }; Tasks = @((Task (Run "`"$($script:Dll)`",Run")), (Task (Run "`"$two`",Run"))) }
        (Invoke-Chk $h).Count | Should -Be 2
        $f = Invoke-Chk $h $two
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $two
    }
    It 'is silent off Windows and reads the host again after the caches were cleared' {
        (Invoke-Chk @{ Off = $true; Acl = $script:Full; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }).Count | Should -Be 0
        $n = Invoke-LaunchHost -H @{ Files = @($script:Dll); Acl = $script:Full; Tasks = @(Task (Run "`"$($script:Dll)`",Run")) } -Arg @($script:App) -Block {
            param($x)
            @(Test-TcpkTaskDllTargets -Path $x).Count
            $script:TT.Tasks = @()
            Clear-TcpkLoaderContextCache -IncludeHost
            @(Test-TcpkTaskDllTargets -Path $x).Count
        }
        $n | Should -Be @(1, 0)
    }
}

Describe 'COM handler of a task' {
    BeforeAll {
        $script:Com = Task @{ Type = 5; ClassId = $script:Id }
        function Class([hashtable]$More = @{}, [string]$View = '64', [string]$File = $script:Dll) {
            $r = @{ "$View|$($script:Cls)\$($script:Id)" = @{ '' = 'Acme' }; "$View|$($script:Cls)\$($script:Id)\InprocServer32" = @{ '' = $File } }
            foreach ($k in $More.Keys) { $r["$View|$($script:Cls)\$($script:Id)\$k"] = $More[$k] }
            return $r
        }
    }
    It 'a class of the target in the 64-bit view' {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @($script:Com); Reg = (Class) }
        Get-Rules $f | Should -Be $script:Hit
        $f[0].Evidence | Should -Match ('loaded-by=com-handler; clsid=' + [regex]::Escape($script:Id) + '; .*loader=task:\\Acme\\Run:LocalSystem in taskhostw\.exe; .*boundary=true$')
        $f[0].Description | Should -Match 'as COM handler \{1111'
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'registered for 32-bit programs only'; View = '32'; Want = '' }
        @{ Case = 'the server is another product'; File = 'C:\Other\x.dll'; Want = '' }
        @{ Case = 'redirected by TreatAs'; More = @{ TreatAs = @{ '' = '{99999999-2222-3333-4444-555555555555}' } }; Want = 'Lead'; Why = 'class-redirected-by-treatas' }
        @{ Case = 'a variable in a text value'; File = '%ProgramFiles%\Acme Suite\acme.dll'; Want = 'Lead'; Why = 'server-file-not-verified' }
        @{ Case = 'a program beside the DLL'; More = @{ LocalServer32 = @{ '' = 'C:\Other\x.exe' } }; Want = 'Lead'; Why = 'class-also-has-a-program' }
    ) {
        $a = @{}
        if ($View) { $a.View = $View }
        if ($File) { $a.File = $File }
        if ($More) { $a.More = $More }
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @($script:Com); Reg = (Class @a) }
        $w = ''
        if ($Want) { $w = (Get-Variable -Scope Script -Name $Want).Value }
        Get-Rules $f | Should -Be $w
        if ($Why) { $f[0].Evidence | Should -Match "unverified=$Why$" }
    }
    It 'a class that is only a program is named as not evaluated' {
        $f = Invoke-Chk @{ Acl = $script:Full; Tasks = @($script:Com); Reg = @{ "64|$($script:Cls)\$($script:Id)\LocalServer32" = @{ '' = "`"$($script:App)\acme.exe`"" } } }
        Get-Rules $f | Should -Be $script:Skip
    }
    It 'asks for classes only when a task has a handler' {
        $null = Invoke-Chk @{ Tasks = @(Task (Run "`"$($script:Dll)`",Run")) }
        @($script:Asked | Where-Object { $_ -like 'search*' }).Count | Should -Be 0
    }
}

Describe 'Loader context of such a DLL' {
    BeforeAll {
        $src = Join-Path (Split-Path $PSCommandPath -Parent) 'DllPlantNative.Tests.ps1'
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$tok, [ref]$err)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TestPe' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-taskdll-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
        $script:File = Join-Path $script:FixDir 'acme.dll'
        $null = New-TestPe -Path $script:File -Imports @(@{ Dll = 'tcpkghost.dll'; Names = @('F') })
    }
    AfterAll {
        if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It '<How>: the account is known, the folder is no application directory' -ForEach @(
        @{ How = 'rundll32'; Unsure = ''; HostUnsure = ''; Open = '' }
        @{ How = 'com-handler'; Unsure = ''; HostUnsure = 'process-of-the-task-handler'; Open = 'process-of-the-task-handler' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ f = $script:File; d = $script:FixDir; i = [pscustomobject]@{ Source = 'task'; Name = '\Acme'; Account = 'LocalSystem'; Class = 'system'; How = $How; HostImage = 'C:\Windows\System32\x.exe'; Path = $script:File; Clsid = ''; Wrapper = ''; Unsure = $Unsure; HostUnsure = $HostUnsure } } {
            param($f, $d, $i)
            $script:TT = $i
            Mock Get-TcpkLoaderHostIndex { [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Hosted = @{}; ServiceDlls = 'evaluated'; DllCommands = @(); Payloads = @() } }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Get-TcpkTargetCommandDlls { [pscustomobject]@{ State = 'evaluated'; Items = @($script:TT); Unread = @() } }
            Clear-TcpkLoaderContextCache
            try { [pscustomobject]@{ L = (Get-TcpkImporterLoaderContext -ImporterPath $f -Root $d -IncludeUnverified); A = (Get-TcpkImporterAppDirInfo -ImporterPath $f -Root $d) } } finally { Clear-TcpkLoaderContextCache }
        }
        $r.L.Class | Should -Be 'system'
        $r.L.Token | Should -Be 'task:\Acme:LocalSystem in x.exe'
        $r.L.Contexts[0].Unsure | Should -Be $Open
        $r.A.Known | Should -BeFalse
        $r.A.Hosted | Should -BeTrue
    }
    It 'a command whose DLL was not looked at leaves the search for a loader open, for a DLL only: <Unread> unread' -ForEach @(@{ Unread = 1 }, @{ Unread = 0 }) {
        $exe = Join-Path $script:FixDir 'acme.exe'
        $null = New-TestPe -Path $exe -Imports @(@{ Dll = 'tcpkghost.dll'; Names = @('F') })
        $r = InModuleScope TCPK -Parameters @{ f = @($script:File, $exe); d = $script:FixDir; u = @('rundll32 command of task \Acme' | Select-Object -First $Unread) } {
            param($f, $d, $u)
            $script:TT = @($u)
            Mock Get-TcpkLoaderHostIndex { [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Hosted = @{}; ServiceDlls = 'evaluated'; DllCommands = @(); Payloads = @() } }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Get-TcpkTargetCommandDlls { [pscustomobject]@{ State = 'evaluated'; Items = @(); Unread = @($script:TT) } }
            Clear-TcpkLoaderContextCache
            try { foreach ($x in $f) { $l = Get-TcpkImporterLoaderContext -ImporterPath $x -Root $d; [pscustomobject]@{ Token = $l.HostToken; Complete = (Test-TcpkLoaderLookupComplete -Loader $l) } } } finally { Clear-TcpkLoaderContextCache }
        }
        $full = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
        $more = ''; if ($Unread) { $more = ',commands:partial' }
        $r[0].Token | Should -Be "$full$more"
        $r[0].Complete | Should -Be (-not $Unread)
        $r[1].Token | Should -Be $full
        $r[1].Complete | Should -BeTrue -Because 'such a command loads no program'
    }
}
