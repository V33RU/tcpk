#requires -Version 5.1
# DLLs and programs that Windows runs for a registration of the target (_HostedDll.ps1), what that
# means for the import findings (_DllLoader.ps1), and Test-TcpkComHostContext.
#
# The point of most cases: the account of svchost.exe, dllhost.exe, WmiPrvSE.exe or mmc.exe is known,
# the folder it searches for the imports of the DLL is not. So the folder of such a DLL must raise a
# lead and never a boundary, and a clean folder must not close a lead.
#
# Nothing reads the registry, WMI or COM+ of the machine the tests run on.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # The byte-level PE builder of DllPlantNative.Tests.ps1.
    $src = Join-Path (Split-Path $PSCommandPath -Parent) 'DllPlantNative.Tests.ps1'
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TestPe' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    function Imp([string]$Dll) { return @{ Dll = $Dll; Names = @('F') } }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-hosteddll-' + [guid]::NewGuid().ToString('N'))
    function New-FixDir([string]$Name) {
        $x = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $x -Force | Out-Null
        return $x
    }

    $script:App = 'C:\Program Files\Acme Suite'
    $script:Dll = "$($script:App)\acme.dll"
    $script:Id  = '{11111111-2222-3333-4444-555555555555}'
    $script:Aid = '{AAAAAAAA-2222-3333-4444-555555555555}'
    $script:Own = 'S-1-5-21-1-2-3-1001'      # the scanning account
    $script:Oth = 'S-1-5-21-1-2-3-1002'      # any other account
    $script:Cls = 'HKLM\SOFTWARE\Classes'
    $script:Svc = 'HKLM\SYSTEM\CurrentControlSet\Services'

    # A COM+ catalog object: named properties behind Value(), rows behind foreach.
    function New-PlusRow([string]$Key, [hashtable]$Values) {
        $o = [pscustomobject]@{ Key = $Key; V = $Values }
        $o | Add-Member -MemberType ScriptMethod -Name Value -Value { param($n) if (-not $this.V.ContainsKey($n)) { throw "no property $n" }; $this.V[$n] }
        return $o
    }

    # Runs -Block in the module on a modelled Windows host. Paths are text, nothing is opened.
    #   -Reg        key -> values. '32|key' or '64|key' is in that view only. A value is a string
    #               (REG_SZ), an int (REG_DWORD) or @(kind, data)
    #   -Unread     keys that are refused
    #   -Services   Win32_Service rows: @{ Name; PathName; StartName; StartMode }; 'fail' makes the list fail
    #   -Wmi        namespace -> @{ Providers = @(@{ Name; CLSID; HostingModel }); Sub = @(names) }, or 'denied'
    #   -Plus       @(@{ Values = @{}; Components = @(@{ Clsid; Values = @{} }) }), or 'fail'
    #   -MmcLevel   execution level in the manifest of mmc.exe
    # $script:Asked holds what was asked for: 'wmi', 'com+', 'search', and every path opened.
    function Invoke-Model {
        param(
            [Parameter(Mandatory)][scriptblock]$Block, [hashtable]$Reg = @{}, [string[]]$Unread = @(), $Services = @(), [hashtable]$Wmi = @{}, $Plus = @(),
            [string]$MmcLevel = 'highestAvailable', [switch]$Off, [string]$Root = $script:App, [switch]$SearchFails, [hashtable]$Links = @{}
        )
        $rows = @()
        if ("$Plus" -ne 'fail') {
            $rows = @(foreach ($a in @($Plus | Where-Object { $_ })) {
                $v = @{ Name = 'Acme App'; Activation = 1; IsEnabled = $true; ApplicationProxy = $false; Identity = $script:Oth; ServiceName = '' }
                foreach ($k in @(if ($a['Values']) { $a['Values'].Keys })) { $v[$k] = $a['Values'][$k] }
                $r = New-PlusRow '{app}' $v
                $r | Add-Member -NotePropertyName Comps -NotePropertyValue @(foreach ($c in @($a.Components)) {
                    $cv = @{ IsEnabled = $true; Bitness = 2 }
                    foreach ($k in @(if ($c['Values']) { $c['Values'].Keys })) { $cv[$k] = $c['Values'][$k] }
                    New-PlusRow $c.Clsid $cv
                })
                $r
            })
        }
        $m = @{ Reg = $Reg; Unread = $Unread; Services = $Services; Wmi = $Wmi; Plus = $rows; PlusFails = ("$Plus" -eq 'fail'); Mmc = $MmcLevel; On = (-not $Off); Root = $Root
            SearchFails = [bool]$SearchFails; Links = $Links; Own = $script:Own; Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $saved = $env:SystemRoot
        try {
            InModuleScope TCPK -Parameters @{ m = $m; b = "$Block" } {
                param($m, $b)
                $script:TT = $m
                $env:SystemRoot = 'C:\Windows'
                function script:TtIn([string]$Name, [string]$View) {
                    if ($Name -notmatch '^(32|64)\|') { return $Name }
                    if ($matches[1] -eq $View) { return $Name.Substring(3) }
                    return ''
                }
                function script:TtVal($x) {
                    if ($x -is [array]) { return [pscustomobject]@{ Kind = $x[0]; Value = $x[1] } }
                    if ($x -is [int]) { return [pscustomobject]@{ Kind = 'DWord'; Value = $x } }
                    return [pscustomobject]@{ Kind = 'String'; Value = "$x" }
                }
                Mock Test-TcpkDllResolveOnWindows { $script:TT.On }
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkLoaderViewDir { if ($Bitness -eq '32') { $Dir.Replace('System32', 'SysWOW64') } else { $Dir } }
                Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                    SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'; CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files' } } }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
                Mock Get-TcpkDirShortName { '' }
                Mock Get-TcpkCurrentUserSid { $script:TT.Own }
                Mock Get-TcpkServiceDllLinkTarget { $script:TT.Asked.Add("$Path"); if ($script:TT.Links.ContainsKey("$Path")) { $script:TT.Links["$Path"] } else { '' } }
                Mock Read-TcpkRegKeyRaw {
                    $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                    if ($script:TT.Unread -contains $Key) { $r.Ok = $false; $r.Error = 'access-denied'; return $r }
                    $subs = @()
                    foreach ($n in @($script:TT.Reg.Keys)) {
                        $k = TtIn $n $View
                        if (-not $k) { continue }
                        if ($k -ieq $Key) {
                            $r.Exists = $true
                            $r.Values = @(foreach ($v in @($script:TT.Reg[$n].Keys)) {
                                if ($PesterBoundParameters.ContainsKey('ValueName') -and @($ValueName) -notcontains $v) { continue }
                                $x = TtVal $script:TT.Reg[$n][$v]
                                [pscustomobject]@{ Name = $v; Kind = $x.Kind; Value = $x.Value }
                            })
                        } elseif ($k.StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) {
                            $r.Exists = $true
                            $subs += $k.Substring($Key.Length + 1).Split('\')[0]
                        }
                    }
                    if ($IncludeSubKeyNames) { $r.SubKeyNames = @($subs | Select-Object -Unique) }
                    $r
                }
                Mock Search-TcpkRegData {
                    $script:TT.Asked.Add('search')
                    if ($script:TT.SearchFails) { return [pscustomobject]@{ Ok = $false; Keys = @(); Error = 'reg.exe exit code 5' } }
                    [pscustomobject]@{ Ok = $true; Error = ''; Keys = @(foreach ($n in @($script:TT.Reg.Keys)) {
                        $k = TtIn $n $View
                        if (-not $k -or -not $k.StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                        if (@($script:TT.Reg[$n].Values | Where-Object { "$((TtVal $_).Value)".IndexOf($Text, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count) { $k }
                    }) }
                }
                Mock Get-TcpkCimSafe {
                    if ($ClassName -eq 'Win32_Service') {
                        if ("$($script:TT.Services)" -eq 'fail') { throw 'no service list' }
                        foreach ($s in @($script:TT.Services)) { if ($s) { [pscustomobject]$s } }
                        return
                    }
                    $script:TT.Asked.Add('wmi')
                    $ns = $script:TT.Wmi["$Namespace"]
                    if ("$ns" -eq 'denied') { throw 'Access denied' }
                    if (-not $ns) { return }
                    if ($ClassName -eq '__NAMESPACE') { foreach ($n in @($ns.Sub)) { if ($n) { [pscustomobject]@{ Name = $n } } } }
                    else { foreach ($x in @($ns.Providers)) { if ($x) { [pscustomobject]@{ Name = $x.Name; CLSID = $x.CLSID; HostingModel = $x.HostingModel } } } }
                }
                Mock Add-TcpkLoaderTasks { 'evaluated' }
                Mock New-TcpkComPlusCatalog {
                    $script:TT.Asked.Add('com+')
                    if ($script:TT.PlusFails) { throw 'class not registered' }
                    # A collection that foreach walks and that still has methods.
                    $mk = {
                        param($Rows)
                        $l = New-Object System.Collections.ArrayList
                        foreach ($r in @($Rows)) { if ($r) { [void]$l.Add($r) } }
                        Add-Member -InputObject $l -MemberType ScriptMethod -Name Populate -Value { }
                        Add-Member -InputObject $l -MemberType ScriptMethod -Name GetCollection -Value { param($n, $k) , (& $script:TT.Mk $this[0].Comps) }
                        , $l
                    }
                    $script:TT.Mk = $mk
                    $c = [pscustomobject]@{}
                    $c | Add-Member -MemberType ScriptMethod -Name GetCollection -Value { param($n) , (& $script:TT.Mk $script:TT.Plus) }
                    $c
                }
                Mock Get-TcpkPeExecutionLevel { $script:TT.Mmc }
                Clear-TcpkLoaderContextCache -IncludeHost
                try { & ([scriptblock]::Create($b)) } finally { Clear-TcpkLoaderContextCache -IncludeHost }
            }
        } finally {
            $env:SystemRoot = $saved
            $script:Asked = $m.Asked.ToArray()
        }
    }

    # Registry tables. Inproc and Program are one class with one server of the target.
    function Join-Reg { $o = @{}; foreach ($t in $args) { foreach ($k in $t.Keys) { $o[$k] = $t[$k] } }; return $o }
    function New-Class([string]$SubKey, $Value, [string]$View = '', [hashtable]$Top = @{}, [hashtable]$App = $null, [hashtable]$More = @{}) {
        $pre = ''; if ($View) { $pre = "$View|" }
        $r = @{ "$pre$($script:Cls)\CLSID\$($script:Id)" = (Join-Reg @{ '' = 'Acme' } $Top); "$pre$($script:Cls)\CLSID\$($script:Id)\$SubKey" = @{ '' = $Value } }
        foreach ($k in $More.Keys) { $r["$pre$($script:Cls)\CLSID\$($script:Id)\$k"] = $More[$k] }
        if ($null -ne $App) {
            $r["$pre$($script:Cls)\CLSID\$($script:Id)"]['AppID'] = $script:Aid
            $r["$pre$($script:Cls)\AppID\$($script:Aid)"] = $App
        }
        return $r
    }
    $script:ReadHosts = { Get-TcpkTargetComHosts -Root $script:TT.Root }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'The ServiceDll of a shared service as a loader context' {
    BeforeAll {
        # One service: -Row changes the Win32_Service row, -Key the service key, -Par its Parameters.
        function Get-SvcIndex([hashtable]$Row = @{}, [hashtable]$Key = @{}, $Par = $null, [string[]]$Unread = @(), [switch]$ListFails) {
            $r = Join-Reg @{ Name = 'AcmeSvc'; PathName = 'C:\Windows\System32\svchost.exe -k Acme'; StartName = 'LocalSystem'; StartMode = 'Auto' } $Row
            if ($null -eq $Par) { $Par = @{ ServiceDll = @('ExpandString', '%ProgramFiles%\Acme Suite\acme.dll') } }
            $k = Join-Reg @{ Type = 0x20; Start = 2; ObjectName = $r.StartName } $Key
            $rows = @($r)
            if ($ListFails) { $rows = 'fail' }
            Invoke-Model -Services $rows -Unread $Unread -Reg @{ "$($script:Svc)\AcmeSvc" = $k; "$($script:Svc)\AcmeSvc\Parameters" = $Par } -Block { New-TcpkLoaderHostIndex }
        }
        $script:DllKey = $script:Dll.ToLowerInvariant()
    }
    It 'has the account of the service and the svchost.exe that loads it' {
        $i = Get-SvcIndex
        $i.ServiceDlls | Should -Be 'evaluated'
        @($i.Hosted.Keys) | Should -Be @($script:DllKey)
        $c = $i.Hosted[$script:DllKey][0]
        $c.Class | Should -Be 'system'
        $c.HostImage | Should -Be 'C:\Windows\System32\svchost.exe'
        $c.Via | Should -Be ''
        $c.Tag | Should -Be 'service:AcmeSvc:LocalSystem in svchost.exe'
        $c.UnloadOnStop | Should -BeFalse
    }
    It 'stays out of the map of programs, which other checks read' {
        (Get-SvcIndex).Map.ContainsKey($script:DllKey) | Should -BeFalse
    }
    It 'takes the account and the bitness from the service' {
        $c = (Get-SvcIndex -Row @{ StartName = 'NT AUTHORITY\NetworkService'; PathName = 'C:\Windows\SysWOW64\svchost.exe -k Acme' }).Hosted[$script:DllKey.Replace('program files', 'program files (x86)')][0]
        $c.Class | Should -Be 'service-account'
        $c.HostImage | Should -Be 'C:\Windows\SysWOW64\svchost.exe'
    }
    It 'notes a DLL that is unloaded when the service stops' {
        $c = (Get-SvcIndex -Par @{ ServiceDll = @('ExpandString', $script:Dll); ServiceDllUnloadOnStop = 1 }).Hosted[$script:DllKey][0]
        $c.UnloadOnStop | Should -BeTrue
    }
    It 'gives no context for <Case>' -ForEach @(
        @{ Case = 'a disabled service'; A = @{ Row = @{ StartMode = 'Disabled' } } }
        @{ Case = 'a service key that says disabled'; A = @{ Key = @{ Start = 4 } } }
        @{ Case = 'a per-user service'; A = @{ Key = @{ Type = 0x60 } } }
        @{ Case = 'a driver type'; A = @{ Key = @{ Type = 1 } } }
        @{ Case = 'another svchost.exe'; A = @{ Row = @{ PathName = 'C:\Acme\svchost.exe -k Acme' } } }
        @{ Case = 'a %VAR% that is not REG_EXPAND_SZ'; A = @{ Par = @{ ServiceDll = '%ProgramFiles%\Acme Suite\acme.dll' } } }
        @{ Case = 'a share'; A = @{ Par = @{ ServiceDll = @('ExpandString', '\\srv\share\acme.dll') } } }
        @{ Case = 'a mapped drive'; A = @{ Par = @{ ServiceDll = @('ExpandString', 'S:\acme.dll') } } }
        @{ Case = 'a per-user variable'; A = @{ Par = @{ ServiceDll = @('ExpandString', '%LOCALAPPDATA%\acme.dll') } } }
        @{ Case = 'a bare name'; A = @{ Par = @{ ServiceDll = @('ExpandString', 'acme.dll') } } }
        @{ Case = 'no ServiceDll'; A = @{ Par = @{ Other = 'x' } } }
        @{ Case = 'the value on the service key only'; A = @{ Par = @{ Other = 'x' }; Key = @{ ServiceDll = @('ExpandString', 'C:\Program Files\Acme Suite\acme.dll') } } }
    ) {
        $i = Get-SvcIndex @A
        @($i.Hosted.Keys).Count | Should -Be 0
        $i.ServiceDlls | Should -Be 'evaluated'
    }
    It 'says partial when <_> was refused' -ForEach @('', '\Parameters') {
        $i = Get-SvcIndex -Unread @("$($script:Svc)\AcmeSvc$_")
        $i.ServiceDlls | Should -Be 'partial'
        @($i.Hosted.Keys).Count | Should -Be 0
    }
    It 'says failed when the service list failed' {
        (Get-SvcIndex -ListFails).ServiceDlls | Should -Be 'failed'
    }
}

Describe 'COM servers with an identity of their own' {
    BeforeAll { $script:Exe = "`"$($script:App)\acme server.exe`" -Embedding" }

    It 'a program with RunAs <Run>: <Want>' -ForEach @(
        @{ Run = 'S-1-5-21-1-2-3-1002'; Want = 'service-account' }
        @{ Run = 'NT AUTHORITY\LocalService'; Want = 'service-account' }
        @{ Run = 'nt authority\system'; Want = 'system (com-does-not-start-runas-system)' }
        @{ Run = 'Interactive User'; Want = '' }
        @{ Run = 'S-1-5-21-1-2-3-1001'; Want = '' }
        @{ Run = ''; Want = '' }
    ) {
        $r = Invoke-Model -Reg (New-Class 'LocalServer32' $script:Exe -App @{ RunAs = $Run }) -Block $script:ReadHosts
        $r.State | Should -Be 'evaluated'
        if (-not $Want) { @($r.Hosts).Count | Should -Be 0; return }
        @($r.Hosts).Count | Should -Be 2     # both registry views
        $h = $r.Hosts[0]
        $u = ''; if ($h.Unsure) { $u = " ($($h.Unsure))" }
        "$($h.Class)$u" | Should -Be $Want
        $h.Path | Should -Be "$($script:App)\acme server.exe"
        $h.HostImage | Should -Be ''
        $h.Kind | Should -Be 'com'
    }
    It 'leaves an AppID that names a service to the service list' {
        $reg = Join-Reg (New-Class 'LocalServer32' $script:Exe -App @{ LocalService = 'AcmeSvc'; RunAs = $script:Oth }) @{ "$($script:Svc)\AcmeSvc" = @{ Type = 0x10; Start = 3; ObjectName = 'LocalSystem' } }
        @((Invoke-Model -Reg $reg -Block $script:ReadHosts).Hosts).Count | Should -Be 0
    }
    It 'the elevation moniker with <Case>: <Want>' -ForEach @(
        @{ Case = 'a display name'; Top = @{ LocalizedString = '@acme.dll,-1' }; E = 1; App = $null; Want = 'elevated' }
        @{ Case = 'no display name'; Top = @{}; E = 1; App = $null; Want = '' }
        @{ Case = 'Enabled=0'; Top = @{ LocalizedString = '@acme.dll,-1' }; E = 0; App = $null; Want = '' }
        @{ Case = 'RunAs Interactive User'; Top = @{ LocalizedString = '@acme.dll,-1' }; E = 1; App = @{ RunAs = 'Interactive User' }; Want = '' }
        @{ Case = 'an AppID that names a service'; Top = @{ LocalizedString = '@acme.dll,-1' }; E = 1; App = @{ LocalService = 'AcmeSvc' }; Want = '' }
    ) {
        $r = Invoke-Model -Reg (New-Class 'LocalServer32' $script:Exe -Top $Top -App $App -More @{ Elevation = @{ Enabled = $E } }) -Block $script:ReadHosts
        "$(@($r.Hosts | ForEach-Object { $_.Class } | Select-Object -Unique))" | Should -Be $Want
    }

    Context 'A DLL surrogate' {
        It 'is dllhost.exe of the bitness of the class, under the RunAs account' -ForEach @(
            @{ View = '64'; HostExe = 'C:\Windows\System32\dllhost.exe' }
            @{ View = '32'; HostExe = 'C:\Windows\SysWOW64\dllhost.exe' }
        ) {
            $r = Invoke-Model -Reg (New-Class 'InprocServer32' $script:Dll -View $View -App @{ RunAs = $script:Oth; DllSurrogate = '' }) -Block $script:ReadHosts
            $h = @($r.Hosts | Where-Object { $_.Kind -eq 'com' })
            $h.Count | Should -Be 1
            $h[0].HostImage | Should -Be $HostExe
            $h[0].Class | Should -Be 'service-account'
            $h[0].Path | Should -Be $script:Dll
            $h[0].Unsure | Should -Be ''
        }
        It 'gives nothing with <Case>' -ForEach @(
            @{ Case = 'no DllSurrogate value'; App = @{ RunAs = 'S-1-5-21-1-2-3-1002' }; More = @{} }
            @{ Case = 'no RunAs'; App = @{ DllSurrogate = '' }; More = @{} }
            @{ Case = 'a LocalServer32 elsewhere, which COM starts instead'; App = @{ RunAs = 'S-1-5-21-1-2-3-1002'; DllSurrogate = '' }; More = @{ LocalServer32 = @{ '' = 'C:\Other\x.exe' } } }
        ) {
            $r = Invoke-Model -Reg (New-Class 'InprocServer32' $script:Dll -App $App -More $More) -Block $script:ReadHosts
            @($r.Hosts | Where-Object { $_.Kind -eq 'com' }).Count | Should -Be 0
        }
        It 'of the vendor is the host, and a program COM starts' {
            $r = Invoke-Model -Reg (New-Class 'InprocServer32' $script:Dll -View '64' -App @{ RunAs = $script:Oth; DllSurrogate = "$($script:App)\sur.exe" }) -Block $script:ReadHosts
            @($r.Hosts | Where-Object { $_.Path -like '*.dll' })[0].HostImage | Should -Be "$($script:App)\sur.exe"
            @($r.Hosts | Where-Object { $_.Path -like '*\sur.exe' })[0].HostImage | Should -Be ''
        }
        It 'on a share is named and gives no host that would be opened: <Sur>' -ForEach @(
            @{ Sur = '\\srv\share\sur.exe'; Links = @{} }
            @{ Sur = 'S:\sur.exe'; Links = @{} }
            @{ Sur = 'C:\Link\sur.exe'; Links = @{ 'C:\Link' = '\\srv\share' } }
        ) {
            $r = Invoke-Model -Links $Links -Reg (New-Class 'InprocServer32' $script:Dll -View '64' -App @{ RunAs = $script:Oth; DllSurrogate = $Sur }) -Block $script:ReadHosts
            @($r.Hosts).Count | Should -Be 0
            $r.State | Should -Be 'partial'
            "$($r.Unread)" | Should -BeLike "*$Sur*"
        }
    }

    It 'marks <Case> as not established' -ForEach @(
        @{ Case = 'a path with %VAR% that is REG_SZ'; Value = '%ProgramFiles%\Acme Suite\acme.exe'; More = @{}; Want = 'server-file-not-verified' }
        @{ Case = 'a class with TreatAs'; Value = 'C:\Program Files\Acme Suite\acme.exe'; More = @{ TreatAs = @{ '' = '{99999999-2222-3333-4444-555555555555}' } }; Want = 'class-redirected-by-treatas' }
    ) {
        $r = Invoke-Model -Reg (New-Class 'LocalServer32' $Value -App @{ RunAs = $script:Oth } -More $More) -Block $script:ReadHosts
        @($r.Hosts).Count | Should -Be 2
        $r.Hosts[0].Unsure | Should -Be $Want
    }
    It 'leaves out a server outside the audited directory' {
        $r = Invoke-Model -Reg (New-Class 'LocalServer32' 'C:\Program Files\Acme Suite 2\acme.exe' -App @{ RunAs = $script:Oth }) -Block $script:ReadHosts
        @($r.Hosts).Count | Should -Be 0
    }
    It 'names an AppID that was refused' {
        $r = Invoke-Model -Reg (New-Class 'LocalServer32' $script:Exe -App @{ RunAs = $script:Oth }) -Unread @("$($script:Cls)\AppID\$($script:Aid)") -Block $script:ReadHosts
        $r.State | Should -Be 'partial'
        "$($r.Unread)" | Should -BeLike "*AppID\$($script:Aid)*"
    }
    It 'names a search that failed' {
        $r = Invoke-Model -SearchFails -Block $script:ReadHosts
        $r.State | Should -Be 'partial'
        "$($r.Unread)" | Should -BeLike '*reg.exe exit code 5*'
    }
    It 'ties nothing to an audited directory that holds the machine' {
        $r = Invoke-Model -Root 'C:\' -Reg (New-Class 'LocalServer32' $script:Exe -App @{ RunAs = $script:Oth }) -Block $script:ReadHosts
        $r.State | Should -Be 'not-evaluated'
        @($r.Hosts).Count | Should -Be 0
        @($r.Unread).Count | Should -Be 1
    }
    It 'reads nothing off Windows' {
        $r = Invoke-Model -Off -Reg (New-Class 'LocalServer32' $script:Exe -App @{ RunAs = $script:Oth }) -Block $script:ReadHosts
        $r.State | Should -Be 'not-evaluated'
        $script:Asked.Count | Should -Be 0
    }
    It 'asks WMI and COM+ only for a target with an in-process class' {
        $null = Invoke-Model -Reg (New-Class 'LocalServer32' $script:Exe -App @{ RunAs = $script:Oth }) -Block $script:ReadHosts
        $script:Asked | Should -Not -Contain 'wmi'
        $script:Asked | Should -Not -Contain 'com+'
        $null = Invoke-Model -Reg (New-Class 'InprocServer32' $script:Dll) -Block $script:ReadHosts
        $script:Asked | Should -Contain 'wmi'
        $script:Asked | Should -Contain 'com+'
    }
}

Describe 'WMI providers, COM+ components and MMC snap-ins' {
    BeforeAll {
        $script:Inproc = New-Class 'InprocServer32' $script:Dll -View '64'
        function Get-Kind($Result, [string]$Kind) { return @($Result.Hosts | Where-Object { $_.Kind -eq $Kind }) }
    }
    It 'hosting model "<Model>" runs as "<Want>"' -ForEach @(
        @{ Model = 'LocalSystemHost'; Want = 'system LocalSystem' }
        @{ Model = 'LocalSystemHost:AcmeGroup'; Want = 'system LocalSystem' }
        @{ Model = 'LocalSystemHostOrSelfHost'; Want = 'system LocalSystem' }
        @{ Model = 'NetworkServiceHost'; Want = 'service-account NetworkService' }
        @{ Model = 'LocalServiceHost'; Want = 'service-account LocalService' }
        @{ Model = ''; Want = 'service-account NetworkService' }
        @{ Model = 'SelfHost'; Want = '' }
        @{ Model = 'Decoupled:Com'; Want = '' }
        @{ Model = 'Something'; Want = '' }
    ) {
        $w = @{ root = @{ Sub = @('cimv2') }; 'root\cimv2' = @{ Sub = @('acme') }; 'root\cimv2\acme' = @{ Providers = @(@{ Name = 'AcmeProv'; CLSID = $script:Id.ToLowerInvariant(); HostingModel = $Model }) } }
        $r = Invoke-Model -Reg $script:Inproc -Wmi $w -Block $script:ReadHosts
        $r.State | Should -Be 'evaluated'
        $h = Get-Kind $r 'wmi'
        "$(@($h | ForEach-Object { "$($_.Class) $($_.Account)" }))" | Should -Be $Want
        if ($Want) {
            $h[0].HostImage | Should -Be 'C:\Windows\System32\wbem\WmiPrvSE.exe'
            $h[0].Name | Should -Be 'root\cimv2\acme:AcmeProv'
            $h[0].Unsure | Should -Be ''
        }
    }
    It 'does not choose between the shared host and a program of the class' {
        $w = @{ root = @{ Providers = @(@{ Name = 'AcmeProv'; CLSID = $script:Id; HostingModel = 'NetworkServiceHostOrSelfHost' }) } }
        $reg = New-Class 'InprocServer32' $script:Dll -View '64' -More @{ LocalServer32 = @{ '' = 'C:\Program Files\Acme Suite\p.exe' } }
        @(Get-Kind (Invoke-Model -Reg $reg -Wmi $w -Block $script:ReadHosts) 'wmi').Count | Should -Be 0
    }
    It 'leaves out a provider of another class, and localized namespaces' {
        $w = @{ root = @{ Sub = @('ms_409'); Providers = @(@{ Name = 'X'; CLSID = '{99999999-2222-3333-4444-555555555555}'; HostingModel = 'LocalSystemHost' }) }
            'root\ms_409' = @{ Providers = @(@{ Name = 'AcmeProv'; CLSID = $script:Id; HostingModel = 'LocalSystemHost' }) } }
        @(Get-Kind (Invoke-Model -Reg $script:Inproc -Wmi $w -Block $script:ReadHosts) 'wmi').Count | Should -Be 0
    }
    It 'names a namespace that was refused and goes on' {
        $w = @{ root = @{ Sub = @('closed', 'acme') }; 'root\closed' = 'denied'; 'root\acme' = @{ Providers = @(@{ Name = 'AcmeProv'; CLSID = $script:Id; HostingModel = 'LocalSystemHost' }) } }
        $r = Invoke-Model -Reg $script:Inproc -Wmi $w -Block $script:ReadHosts
        $r.State | Should -Be 'partial'
        "$($r.Unread)" | Should -BeLike '*root\closed (Access denied)*'
        @(Get-Kind $r 'wmi').Count | Should -Be 1
    }
    It 'a refused <Ns> counts as a failure of WMI: <Want>' -ForEach @(@{ Ns = 'root\closed'; Want = 0; State = 'partial' }, @{ Ns = 'root'; Want = 1; State = 'failed' }) {
        # The coverage record tells the reader to take the service checks as untested when WMI fails.
        $r = InModuleScope TCPK -Parameters @{ ns = $Ns } {
            param($ns)
            $script:TT = $ns
            # A function of the module is found before the cmdlet, and there is no cmdlet to mock on Linux.
            function script:Get-CimInstance {
                param($ClassName, $Namespace, $Filter, $Property, $OperationTimeoutSec, $ErrorAction)
                if ($Namespace -eq $script:TT) { throw 'Access denied' }
                if ($Namespace -eq 'root' -and $ClassName -eq '__NAMESPACE') { [pscustomobject]@{ Name = 'closed' } }
            }
            Clear-TcpkLoaderContextCache -IncludeHost
            $before = (Get-TcpkScanStats).WmiFailedCount
            try { $w = Get-TcpkWmiProviders; [pscustomobject]@{ State = $w.State; Unread = "$($w.Unread)"; Added = ((Get-TcpkScanStats).WmiFailedCount - $before) } }
            finally { Remove-Item -Path 'function:script:Get-CimInstance'; Clear-TcpkLoaderContextCache -IncludeHost }
        }
        $r.Added | Should -Be $Want
        $r.State | Should -Be $State
        $r.Unread | Should -BeLike "*$Ns (Access denied)*"
    }

    It 'COM+ <Case>: "<Want>"' -ForEach @(
        @{ Case = 'server application'; V = @{}; C = @{}; Want = 'service-account' }
        @{ Case = 'as LocalSystem through a service'; V = @{ ServiceName = 'AcmeSvc' }; C = @{}; Want = 'system' }
        @{ Case = 'through a disabled service'; V = @{ ServiceName = 'OffSvc' }; C = @{}; Want = '' }
        @{ Case = 'library application'; V = @{ Activation = 0 }; C = @{}; Want = '' }
        @{ Case = 'application proxy'; V = @{ ApplicationProxy = $true }; C = @{}; Want = '' }
        @{ Case = 'disabled application'; V = @{ IsEnabled = $false }; C = @{}; Want = '' }
        @{ Case = 'disabled component'; V = @{}; C = @{ IsEnabled = $false }; Want = '' }
        @{ Case = 'as the interactive user'; V = @{ Identity = 'Interactive User' }; C = @{}; Want = '' }
        @{ Case = 'as the scanning account'; V = @{ Identity = 'S-1-5-21-1-2-3-1001' }; C = @{}; Want = '' }
        @{ Case = 'component of the other bitness'; V = @{}; C = @{ Bitness = 1 }; Want = '' }
    ) {
        $reg = Join-Reg $script:Inproc @{ "$($script:Svc)\AcmeSvc" = @{ Type = 0x10; Start = 3; ObjectName = 'LocalSystem' }; "$($script:Svc)\OffSvc" = @{ Type = 0x10; Start = 4; ObjectName = 'LocalSystem' } }
        $r = Invoke-Model -Reg $reg -Plus @(@{ Values = $V; Components = @(@{ Clsid = $script:Id; Values = $C }) }) -Block $script:ReadHosts
        $r.Unread | Should -BeNullOrEmpty
        $h = Get-Kind $r 'com+'
        "$(@($h | ForEach-Object { $_.Class }))" | Should -Be $Want
        if ($Want) { $h[0].HostImage | Should -Be 'C:\Windows\System32\dllhost.exe'; $h[0].Name | Should -Be 'Acme App' }
    }
    It 'names a COM+ catalog that was not read' {
        $r = Invoke-Model -Reg $script:Inproc -Plus 'fail' -Block $script:ReadHosts
        $r.State | Should -Be 'partial'
        "$($r.Unread)" | Should -BeLike '*COM+ catalog (*class not registered*'
    }
    It 'names a COM+ application whose service was refused' {
        $r = Invoke-Model -Reg $script:Inproc -Unread @("$($script:Svc)\AcmeSvc") -Plus @(@{ Values = @{ ServiceName = 'AcmeSvc' }; Components = @(@{ Clsid = $script:Id }) }) -Block $script:ReadHosts
        @(Get-Kind $r 'com+').Count | Should -Be 0
        "$($r.Unread)" | Should -BeLike "*COM+ application 'Acme App'*AcmeSvc*"
    }

    It 'a snap-in is elevated and never established' {
        $r = Invoke-Model -Reg (Join-Reg $script:Inproc @{ "64|HKLM\SOFTWARE\Microsoft\MMC\SnapIns\$($script:Id)" = @{ NameString = 'Acme' } }) -Block $script:ReadHosts
        $h = Get-Kind $r 'mmc'
        $h.Count | Should -Be 1
        $h[0].Class | Should -Be 'elevated'
        $h[0].Unsure | Should -Be 'console-not-seen'
        $h[0].HostImage | Should -Be 'C:\Windows\System32\mmc.exe'
    }
    It 'a managed snap-in names its assembly on the key' {
        $fx = "64|HKLM\SOFTWARE\Microsoft\MMC\SnapIns\FX:$($script:Id)"
        $h = Get-Kind (Invoke-Model -Reg @{ $fx = @{ ApplicationBase = $script:App; ModuleName = 'snap.dll' } } -Block $script:ReadHosts) 'mmc'
        $h.Count | Should -Be 1
        $h[0].Path | Should -Be "$($script:App)\snap.dll"
        $h[0].Unsure | Should -Be 'console-not-seen,server-file-not-verified'
        @(Get-Kind (Invoke-Model -Reg @{ $fx = @{ ApplicationBase = 'C:\Other'; ModuleName = 'snap.dll' } } -Block $script:ReadHosts) 'mmc').Count | Should -Be 0
    }
    It 'mmc.exe with level "<Level>" is no privileged host' -ForEach @(@{ Level = 'asInvoker'; Unread = $false }, @{ Level = ''; Unread = $true }) {
        $r = Invoke-Model -MmcLevel $Level -Reg (Join-Reg $script:Inproc @{ "HKLM\SOFTWARE\Microsoft\MMC\SnapIns\$($script:Id)" = @{} }) -Block $script:ReadHosts
        @(Get-Kind $r 'mmc').Count | Should -Be 0
        ("$($r.Unread)" -like '*manifest of mmc.exe was not read*') | Should -Be $Unread
    }
}

Describe 'Registrations are read once per audit' {
    It 'keeps them until the host caches are cleared' {
        $n = Invoke-Model -Reg (New-Class 'InprocServer32' $script:Dll) -Block {
            $count = { @($script:TT.Asked | Where-Object { $_ -eq 'search' -or $_ -eq 'com+' }).Count }
            $null = Get-TcpkTargetComHosts -Root $script:TT.Root; $a = & $count
            Clear-TcpkLoaderContextCache
            $null = Get-TcpkTargetComHosts -Root $script:TT.Root; $b = & $count
            Clear-TcpkLoaderContextCache -IncludeHost
            $null = Get-TcpkTargetComHosts -Root $script:TT.Root; $c = & $count
            "$a $b $c"
        }
        $n | Should -Be '3 3 6'      # two registry views and the COM+ catalog
    }
    It 'are dropped when an audit starts, before the first check' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1'))
        $clear = $src.IndexOf('    Clear-TcpkLoaderContextCache -IncludeHost')
        $clear | Should -BeGreaterThan 0
        $clear | Should -BeLessThan $src.IndexOf("    _RunCheck '")
    }
}

Describe 'Import findings of a hosted DLL' {
    BeforeAll {
        # Runs one check, or -Block, over a fixture tree.
        #   -Hosted    contexts of DLLs loaded by a Windows process: @{ Path; Name; Account; Class; HostImage; Unsure; Unload }
        #   -Services  programs started as a service: @{ Path; Name; Account; Class }
        #   -Com       records of Get-TcpkTargetComHosts
        #   -Writable  directories a standard user can add files to
        #   -PathPlant a machine PATH directory a standard user can write
        #   -Sys       names in the system directory
        function Invoke-Tree {
            param([Parameter(Mandatory)][string]$Path, [string]$Check = 'Test-TcpkPhantomDlls', [object[]]$Hosted = @(), [object[]]$Services = @(), [object[]]$Com = @(),
                [string[]]$Writable = @(), [string]$PathPlant = '', [string[]]$Sys = @(), [scriptblock]$Block = $null)
            InModuleScope TCPK -Parameters @{ o = @{ Path = $Path; Check = $Check; Hosted = $Hosted; Svc = $Services; Com = $Com; W = $Writable; PP = $PathPlant; Sys = $Sys; Block = "$Block" } } {
                param($o)
                $script:TT = $o
                $script:TT_WD = @($o.W | ForEach-Object { "$_".TrimEnd('\', '/').ToLowerInvariant() })
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @($script:TT.Com); Unread = @() } }
                Mock Get-TcpkPlantGrants {
                    $x = "$([IO.Path]::GetDirectoryName($Path))".TrimEnd('\', '/').ToLowerInvariant()
                    $g = @()
                    if ($script:TT_WD -contains $x) { $g = @('BUILTIN\Users -> WriteData/AddFile') }
                    [pscustomobject]@{ Ok = $true; Anchor = $x; Needed = 'WriteData/AddFile'; Grants = $g }
                }
                Mock Test-TcpkDllInSystemDirs { ($script:TT.Sys -contains $Stem) }
                Mock Get-TcpkKnownDllObjectNames { ,[string[]]@() }
                Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
                Mock Get-TcpkPathFirstHolder { -1 }
                Mock Get-TcpkMachinePathGaps { }
                Mock Get-TcpkMachinePathPlantDirs { if ($script:TT.PP) { [pscustomobject]@{ Dir = $script:TT.PP; Exists = $true; Anchor = $script:TT.PP; By = 'BUILTIN\Users -> WriteData/AddFile' } } }
                Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' } }
                $map = @{}
                foreach ($s in $o.Svc) { Add-TcpkLoaderEntry -Map $map -Key (ConvertTo-TcpkLoaderKey $s.Path) -Context (New-TcpkLoaderContext -Kind 'service' -Name $s.Name -Account $s.Account -Class $s.Class) }
                $dlls = @{}
                foreach ($s in $o.Hosted) { Add-TcpkLoaderEntry -Map $dlls -Key (ConvertTo-TcpkLoaderKey $s.Path) -Context (New-TcpkLoaderContext -Kind 'service' -Name $s.Name -Account $s.Account -Class $s.Class -HostImage $s.HostImage -Unsure "$($s.Unsure)" -UnloadOnStop:([bool]$s.Unload)) }
                $script:TT_Host = [pscustomobject]@{ Map = $map; Services = 'evaluated'; Tasks = 'evaluated'; Hosted = $dlls; ServiceDlls = 'evaluated' }
                Mock Get-TcpkLoaderHostIndex { $script:TT_Host }
                Clear-TcpkDllResolveCache -IncludeHostConstant
                try {
                    if ($o.Block) { & ([scriptblock]::Create($o.Block)) } else { & $o.Check -Path $o.Path }
                } finally {
                    Clear-TcpkDllResolveCache -IncludeHostConstant
                    Clear-TcpkLoaderContextCache -IncludeHost
                }
            }
        }
        function Find-Name($Findings, [string]$Name) { return @($Findings | Where-Object { "$($_.Subject)" -like "*|$Name" }) }

        # sys\svchost.exe      the host; ctl\svchost.exe the same with SetDefaultDllDirectories
        # app\acme.dll         static tcpkgone.dll, version.dll, helper.dll, sysname.dll; delay tcpklazy.dll, lazyhelp.dll
        # app\helper.dll       reached through acme.dll; lazyhelp.dll and sysname.dll are beside it
        $script:Sysd = New-FixDir 'sys'
        $script:SvcHost = Join-Path $script:Sysd 'svchost.exe'
        $null = New-TestPe -Path $script:SvcHost -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('ExitProcess') })
        $script:CtlHost = Join-Path (New-FixDir 'ctl') 'svchost.exe'
        $null = New-TestPe -Path $script:CtlHost -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('SetDefaultDllDirectories') })
        $script:Tree = New-FixDir 'root'
        $script:AppDir = New-FixDir 'root/app'
        $script:Acme = Join-Path $script:AppDir 'acme.dll'
        $null = New-TestPe -Path $script:Acme -Imports @((Imp 'tcpkgone.dll'), (Imp 'version.dll'), (Imp 'helper.dll'), (Imp 'sysname.dll')) -DelayImports @((Imp 'tcpklazy.dll'), (Imp 'lazyhelp.dll'))
        foreach ($x in @(@('helper', 'tcpkdeep'), @('lazyhelp', 'tcpklh'), @('sysname', 'tcpksn'))) { $null = New-TestPe -Path (Join-Path $script:AppDir "$($x[0]).dll") -Imports @((Imp "$($x[1]).dll")) }
        $script:Sn = @('version.dll', 'sysname.dll')
        $script:Hst = @{ Path = $script:Acme; Name = 'AcmeSvc'; Account = 'LocalSystem'; Class = 'system'; HostImage = $script:SvcHost }
        function Get-Hst([hashtable]$Change = @{}) { $h = $script:Hst.Clone(); foreach ($k in $Change.Keys) { $h[$k] = $Change[$k] }; return $h }
    }

    It 'a static import with a writable folder is a HIGH lead without a boundary' {
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Writable @($script:AppDir) -Sys $script:Sn)
        foreach ($n in 'tcpkgone.dll', 'version.dll') {
            $f = (Find-Name $r $n)[0]
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:AppDir) + ';')
            $f.Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem in svchost\.exe; loader-class=system;'
            $f.Evidence | Should -Match 'loader-host=services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
            $f.Evidence | Should -Match 'load-dir-basis=hosted-dll-folder\(unverified\)'
            $f.Evidence | Should -Not -Match 'boundary=true|plant-dir='
            $f.Description | Should -Match 'LOAD_WITH_ALTERED_SEARCH_PATH'
            $f.Description | Should -Match 'The folder of the importer, .* is writable by BUILTIN'
            $f.Description | Should -Not -Match 'crosses a privilege boundary|plant the DLL there directly'
        }
    }
    It 'a clean folder does not close the lead on a System32 name' {
        $f = (Find-Name (Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Sys $script:Sn) 'version.dll')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
    }
    It 'a writable folder does not raise a delay import, which is not searched for there' {
        $f = (Find-Name (Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Writable @($script:AppDir) -Sys $script:Sn) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Match 'load-dir-basis=hosted-dll-folder\(not-searched-for-a-delay-import\)'
        $f.Description | Should -Match 'The folder of the importer is not in that search'
    }
    It 'a writable PATH directory: the delay import is a boundary, the static import a lead' {
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -PathPlant 'C:\Tools' -Sys $script:Sn)
        $f = (Find-Name $r 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
        $f = (Find-Name $r 'tcpkgone.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'path-plant=C:\\Tools'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'PATH gives no boundary for a delay import when the host <Case>' -ForEach @(
        @{ Case = 'was not read'; Key = 'none'; Sev = 'HIGH' }
        @{ Case = 'imports SetDefaultDllDirectories'; Key = 'ctl'; Sev = 'LOW' }
    ) {
        $h = $script:CtlHost; if ($Key -eq 'none') { $h = Join-Path $script:Sysd 'absent.exe' }
        $f = (Find-Name (Invoke-Tree -Path $script:Tree -Hosted @((Get-Hst @{ HostImage = $h })) -PathPlant 'C:\Tools' -Sys $script:Sn) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be $Sev
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'PATH gives no boundary for a delay import when the account of the host is not established' {
        $f = (Find-Name (Invoke-Tree -Path $script:Tree -Hosted @((Get-Hst @{ Unsure = 'console-not-seen' })) -PathPlant 'C:\Tools' -Sys $script:Sn) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'loader-unverified=console-not-seen'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'a directory that is fixed otherwise is not taken for the folder of the DLL: <Cls>' -ForEach @(@{ Cls = 'absolute' }, @{ Cls = 'sxs-private-missing' }) {
        $r = Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Sys $script:Sn -Block ([scriptblock]::Create("
            `$v = [pscustomobject]@{ Class = '$Cls'; LoadDir = (Join-Path `$script:TT.Path 'app'); LoadKind = 'import'; Stem = 'x.dll'; Confidence = 'Confirmed'; DependentLoadFlags = 0; Writable = [pscustomobject]@{ Evaluated = `$true; Writable = `$true; By = 'x' } }
            Get-TcpkDllPlantContext -Verdict `$v -ImporterPath (Join-Path `$v.LoadDir 'acme.dll') -Root `$script:TT.Path"))
        $r.HostedDir | Should -BeFalse
        $r.Confidence | Should -Be 'Confirmed'
    }
    It 'says when the DLL is unloaded with the service' {
        $f = (Find-Name (Invoke-Tree -Path $script:Tree -Hosted @((Get-Hst @{ Unload = $true })) -Sys $script:Sn) 'tcpkgone.dll')[0]
        $f.Evidence | Should -Match 'unload-on-service-stop=AcmeSvc'
        $f.Severity | Should -Be 'MEDIUM'
    }
    It 'the account goes on to static imports beside the DLL only' {
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Writable @($script:AppDir) -Sys $script:Sn)
        $f = (Find-Name $r 'tcpkdeep.dll')[0]
        $f.Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem in svchost\.exe via acme\.dll'
        $f.Evidence | Should -Not -Match 'boundary=true'
        $f.Confidence | Should -Be 'Inferred'
        # lazyhelp.dll is a delay import, sysname.dll exists in System32.
        (Find-Name $r 'tcpklh.dll')[0].Evidence | Should -Match 'loader=none-found'
        (Find-Name $r 'tcpksn.dll')[0].Evidence | Should -Match 'loader=none-found'
    }
    It 'never reports the folder of a hosted DLL as a known application directory' {
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Sys $script:Sn -Block {
            foreach ($n in 'acme.dll', 'helper.dll', 'lazyhelp.dll') { Get-TcpkImporterAppDirInfo -ImporterPath (Join-Path (Join-Path $script:TT.Path 'app') $n) -Root $script:TT.Path }
        })
        "$(@($r | ForEach-Object { "$($_.Known)/$($_.Hosted)" }))" | Should -Be 'False/True False/True False/False'
        $r[0].Dir | Should -Be $script:AppDir
        $r[2].Dir | Should -Be $script:Tree
    }
    It 'every check hides nothing and claims no boundary: <_>' -ForEach @('Test-TcpkPeImports', 'Test-TcpkDllSideload') {
        $r = @(Invoke-Tree -Path $script:Tree -Check $_ -Hosted @($script:Hst) -Writable @($script:AppDir) -Sys $script:Sn)
        $f = @($r | Where-Object { $_.Title -match 'version\.dll' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'load-dir-basis=hosted-dll-folder\(unverified\)'
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Not -Match 'boundary=true|plant-dir='
        $f[0].Description | Should -Not -Match 'exploitation is straightforward|crosses a privilege boundary'
    }
    It 'the attack graph raises the delay import through PATH and not the folder' {
        $goal = { param($F) @(InModuleScope TCPK -Parameters @{ fs = $F } { param($fs) @($fs | Get-TcpkAttackGraph) } | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' }).Count }
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -Writable @($script:AppDir) -Sys $script:Sn)
        & $goal $r | Should -Be 0
        $r = @(Invoke-Tree -Path $script:Tree -Hosted @($script:Hst) -PathPlant 'C:\Tools' -Sys $script:Sn)
        & $goal $r | Should -Be 1
    }

    Context 'A DLL that a program of the target loads too' {
        BeforeAll {
            $script:Mix = New-FixDir 'mix'
            $script:MixDll = Join-Path $script:Mix 'acme.dll'
            $script:MixExe = Join-Path $script:Mix 'tool.exe'
            $null = New-TestPe -Path $script:MixDll -Imports @((Imp 'tcpkgone.dll')) -DelayImports @((Imp 'tcpklazy.dll'))
            $null = New-TestPe -Path $script:MixExe -Imports @((Imp 'acme.dll'))
            $script:MixArg = @{ Path = $script:Mix; Hosted = @((Get-Hst @{ Path = $script:MixDll })); Services = @(@{ Path = $script:MixExe; Name = 'Tool'; Account = 'LocalService'; Class = 'service-account' }) }
        }
        It 'the boundary names the program, not the stronger host' {
            $f = (Find-Name (Invoke-Tree @script:MixArg -Writable @($script:Mix)) 'tcpkgone.dll')[0]
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'loader=service:Tool:LocalService via tool\.exe; loader-class=service-account;'
            $f.Evidence | Should -Match ('plant-dir=' + [regex]::Escape($script:Mix) + '; boundary=true')
            $f.Evidence | Should -Not -Match 'LocalSystem'
        }
        It 'with PATH writable too, a delay import names the stronger account and its plant' {
            $f = (Find-Name (Invoke-Tree @script:MixArg -Writable @($script:Mix) -PathPlant 'C:\Tools') 'tcpklazy.dll')[0]
            $f.Evidence | Should -Match 'loader-class=system'
            $f.Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
            $f.Evidence | Should -Not -Match 'plant-dir='
        }
        It 'its directory is known, so a clean one closes the search' {
            $r = Invoke-Tree @script:MixArg -Block { Get-TcpkImporterAppDirInfo -ImporterPath (Join-Path $script:TT.Path 'acme.dll') -Root $script:TT.Path }
            $r.Known | Should -BeTrue
            $r.Hosted | Should -BeFalse
        }
        It 'without a service, the program gives no account to its directory' {
            $f = (Find-Name (Invoke-Tree -Path $script:Mix -Hosted $script:MixArg.Hosted -Writable @($script:Mix)) 'tcpkgone.dll')[0]
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Not -Match 'boundary=true'
        }
    }

    Context 'A program that COM starts' {
        BeforeAll {
            $script:ComTree = New-FixDir 'com'
            $script:ComExe = Join-Path $script:ComTree 'srv.exe'
            $null = New-TestPe -Path $script:ComExe -Imports @((Imp 'tcpkgone.dll'), (Imp 'side.dll'))
            $null = New-TestPe -Path (Join-Path $script:ComTree 'side.dll') -Imports @((Imp 'tcpkdeep.dll'))
            function New-ComHost([string]$Class = 'service-account', [string]$Unsure = '', [string]$Status = 'resolved') {
                [pscustomobject]@{ Path = $script:ComExe; Status = $Status; Kind = 'com'; Name = $script:Id; Account = 'acme-run'; Class = $Class; HostImage = ''; Clsid = $script:Id; Detail = ''; Unsure = $Unsure }
            }
        }
        It 'is a privileged importer like a service, and so is what it imports' {
            $r = @(Invoke-Tree -Path $script:ComTree -Com @((New-ComHost)) -Writable @($script:ComTree))
            foreach ($n in 'tcpkgone.dll', 'tcpkdeep.dll') {
                $f = (Find-Name $r $n)[0]
                $f.Severity | Should -Be 'HIGH'
                $f.Evidence | Should -Match 'loader=com:\{11111111-2222-3333-4444-555555555555\}:acme-run'
                $f.Evidence | Should -Match 'boundary=true'
            }
        }
        It 'gives no boundary when its account is not established' {
            $r = @(Invoke-Tree -Path $script:ComTree -Com @((New-ComHost 'system' 'com-does-not-start-runas-system')) -Writable @($script:ComTree) -PathPlant 'C:\Tools')
            $f = (Find-Name $r 'tcpkgone.dll')[0]
            $f.Evidence | Should -Match 'loader-unverified=com-does-not-start-runas-system'
            $f.Evidence | Should -Not -Match 'boundary=true'
            $f.Description | Should -Not -Match 'crosses a privilege boundary'
        }
        It 'shows such an account only to a caller that asks for it' {
            $r = Invoke-Tree -Path $script:ComTree -Com @((New-ComHost 'system' 'x')) -Block {
                $exe = Join-Path $script:TT.Path 'srv.exe'
                "$((Get-TcpkImporterLoaderContext -ImporterPath $exe -Root $script:TT.Path).Class) $((Get-TcpkImporterLoaderContext -ImporterPath $exe -Root $script:TT.Path -IncludeUnverified).Class)"
            }
            $r | Should -Be 'none-found system'
        }
        It 'is no context when the registered path is on a share' {
            $f = (Find-Name (Invoke-Tree -Path $script:ComTree -Com @((New-ComHost -Status 'network'))) 'tcpkgone.dll')[0]
            $f.Evidence | Should -Match 'loader=none-found'
        }
    }
}

Describe 'Test-TcpkComHostContext' {
    BeforeAll {
        $script:Full = 0x1F01FF
        function New-Ace([int]$Mask, [string]$Sid = 'S-1-5-32-545') { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $false; ObjectInherit = $false } }
        function New-Rec([hashtable]$Change = @{}) {
            $h = @{ Path = $script:Dll; Status = 'resolved'; Kind = 'wmi'; Name = 'root\acme:AcmeProv'; Account = 'LocalSystem'; Class = 'system'; HostImage = 'C:\Windows\System32\wbem\WmiPrvSE.exe'; Clsid = $script:Id; Detail = 'hosting-model=LocalSystemHost'; Unsure = '' }
            foreach ($k in $Change.Keys) { $h[$k] = $Change[$k] }
            return [pscustomobject]$h
        }
        # Runs the check. A path without an entry in -Acl has the ACL Windows gives it, judged by the
        # real evaluator. 'unread' refuses the read.
        function Invoke-Chk([object[]]$Hosts = @(), [string[]]$Unread = @(), [string[]]$Files = @(), [hashtable]$Acl = @{}, [string]$Path = $script:App, [hashtable]$Links = @{}, [switch]$Off) {
            $m = @{ Hosts = $Hosts; Unread = $Unread; Files = @($Files + "$($script:App)\readme.txt" + 'C:\ProgramData\Acme\x.ini' + 'C:\Windows\Temp\x.log' + 'C:\Users\me\x.ini'); Acl = $Acl; Path = $Path; Links = $Links; On = (-not $Off); Opened = (New-Object 'System.Collections.Generic.List[string]') }
            InModuleScope TCPK -Parameters @{ m = $m } {
                param($m)
                $script:TT = $m
                function script:TtAce([int]$Mask, [string]$Sid) { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $false; ObjectInherit = $false } }
                Mock Assert-TcpkWindows { $script:TT.On }
                Mock Get-Item {
                    $isFile = ($script:TT.Files -contains "$LiteralPath")
                    [pscustomobject]@{ FullName = "$LiteralPath"; PSIsContainer = (-not $isFile); DirectoryName = (Get-TcpkWinPathDir "$LiteralPath") }
                }
                Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @($script:TT.Hosts); Unread = @($script:TT.Unread) } }
                Mock Get-TcpkServiceDllLinkTarget { if ($script:TT.Links.ContainsKey("$Path")) { $script:TT.Links["$Path"] } else { '' } }
                Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData' } } }
                Mock Test-TcpkPathUnderTarget { "$Value".StartsWith("$InstallDir\", [System.StringComparison]::OrdinalIgnoreCase) }
                Mock Test-Path { $script:TT.Opened.Add("$LiteralPath"); $script:TT.Files -contains "$LiteralPath" }
                Mock Get-TcpkFileAceList {
                    $script:TT.Opened.Add("$Path")
                    $x = $script:TT.Acl["$Path"]
                    if ("$x" -eq 'unread') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                    if ($null -eq $x) {
                        $isFile = ($script:TT.Files -contains "$Path")
                        $x = @(TtAce 0x1200A9 'S-1-5-32-545')
                        if ("$Path" -ilike 'C:\ProgramData*' -and -not $isFile) { $x += TtAce 0x100116 'S-1-5-32-545' }
                        if ("$Path" -ilike 'C:\Windows\Temp*') { $x = @(); if (-not $isFile) { $x = @(TtAce 0x100026 'S-1-5-32-545') } }
                        if ("$Path" -ilike 'C:\Users\*') { $x = @(TtAce 0x1F01FF 'S-1-5-21-1-2-3-1001') }
                        if ("$Path".TrimEnd('\') -ieq 'C:') { $x += TtAce 0x4 'S-1-5-11' }
                    }
                    [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($x) }
                }
                # The walk of the real function splits paths with [IO.Path]. The evaluator is the real one.
                Mock Get-TcpkPlantGrants {
                    $leaf = Get-TcpkWinPathDir $Path
                    $at = $leaf
                    while ($at -and $at.Length -gt 3 -and -not @($script:TT.Files | Where-Object { "$_".StartsWith("$at\", [System.StringComparison]::OrdinalIgnoreCase) }).Count) { $at = Get-TcpkWinPathDir $at }
                    $need = 'WriteData/AddFile'; if ($at -ine $leaf) { $need = 'AppendData/AddSubdirectory' }
                    $list = Get-TcpkFileAceList -Path $at
                    $g = @(); if ($list.Ok) { $g = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$need])) }
                    [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $at; Needed = $need; Grants = $g }
                }
                Test-TcpkComHostContext -Path $script:TT.Path
            }
            $script:Opened = $m.Opened.ToArray()
        }
    }

    It 'reports a provider DLL a standard user can overwrite' {
        $r = @(Invoke-Chk -Hosts @((New-Rec)) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'comhost.wmi-provider-plantable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].File | Should -Be $script:Dll
        $r[0].Evidence | Should -Match '^item=file; file=replaceable; writable-by='
        $r[0].Evidence | Should -Match 'hosting-model=LocalSystemHost'
        $r[0].Evidence | Should -Match 'loader=wmi:root\\acme:AcmeProv:LocalSystem in WmiPrvSE\.exe; loader-class=system'
        $r[0].Evidence | Should -Match ('plant-dir=' + [regex]::Escape($script:App) + '; boundary=true')
        $r[0].AttributionBasis | Should -Match '^established'
    }
    It 'reports a COM+ component that is missing and can be created' {
        $f = 'C:\ProgramData\Acme\comp.dll'
        $r = @(Invoke-Chk -Path 'C:\ProgramData\Acme' -Hosts @((New-Rec @{ Path = $f; Kind = 'com+'; Name = 'Acme App'; Account = 'acme-run'; Class = 'service-account'; HostImage = 'C:\Windows\System32\dllhost.exe'; Detail = 'server-application' })))
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'comhost.complus-plantable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'file=missing'
        $r[0].Evidence | Should -Match 'boundary=true'
        $r[0].Title | Should -Match 'is missing and a standard user can create it'
        $r[0].Evidence | Should -Match 'acl=windows-default'
        $r[0].Description | Should -Match 'what Windows sets there by default'
    }
    It 'does not call a wider permission a default, and names the directory that has to be created' {
        $rec = New-Rec @{ Path = 'C:\ProgramData\Acme\sub\comp.dll' }
        $r = @(Invoke-Chk -Path 'C:\ProgramData\Acme' -Hosts @($rec) -Acl @{ 'C:\ProgramData\Acme' = @(New-Ace $script:Full 'S-1-1-0') })
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'creatable-under=C:\\ProgramData\\Acme;'
        $r[0].Evidence | Should -Not -Match 'windows-default'
    }
    It 'a snap-in is MEDIUM and a lead' {
        $r = @(Invoke-Chk -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) } -Hosts @((New-Rec @{ Kind = 'mmc'; Name = $script:Id; Account = 'administrator who opens the console'; Class = 'elevated'; HostImage = 'C:\Windows\System32\mmc.exe'; Detail = 'snap-in'; Unsure = 'console-not-seen' })))
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'comhost.snapin-plantable'
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match 'unverified=console-not-seen'
        $r[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'claims no boundary for a registration with an open fact' {
        $r = @(Invoke-Chk -Hosts @((New-Rec @{ Unsure = 'server-file-not-verified' })) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match 'unverified=server-file-not-verified'
        $r[0].Evidence | Should -Not -Match 'boundary=true|plant-dir='
    }
    It 'gives one finding per file, from the registrations that are established' {
        $hosts = @((New-Rec @{ Name = 'root\acme:A'; Unsure = 'class-redirected-by-treatas' }), (New-Rec @{ Name = 'root\acme:B'; Account = 'NetworkService'; Class = 'service-account' }), (New-Rec @{ Name = 'root\acme:C'; Account = 'LocalService'; Class = 'service-account' }))
        $r = @(Invoke-Chk -Hosts $hosts -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].Evidence | Should -Match 'registrations=2; .*loader-class=service-account'
        $r[0].Evidence | Should -Not -Match 'LocalSystem in|unverified='
        $r = @(Invoke-Chk -Hosts @($hosts[1], (New-Rec @{ Name = 'root\acme:Z' })) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        $r[0].Evidence | Should -Match 'loader-class=system'
        $r[0].Description | Should -Match "'root\\acme:Z'.* runs as LocalSystem"
    }
    It 'keeps two kinds of host for one file apart' {
        $r = @(Invoke-Chk -Hosts @((New-Rec), (New-Rec @{ Kind = 'mmc'; Class = 'elevated'; Unsure = 'console-not-seen' })) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        @($r | ForEach-Object { $_.RuleId } | Sort-Object) | Should -Be @('comhost.snapin-plantable', 'comhost.wmi-provider-plantable')
        @($r | ForEach-Object { "$($_.Subject)|$($_.Dimension)" } | Select-Object -Unique).Count | Should -Be 2
    }
    It 'is silent for permissions Windows sets itself: <_>' -ForEach @(
        'C:\Program Files\Acme Suite\acme.dll', 'C:\ProgramData\Acme\acme.dll', 'C:\Windows\Temp\acme\acme.dll', 'C:\Windows\System32\acme.dll', 'C:\Users\me\acme\acme.dll'
    ) {
        $dir = $_.Substring(0, $_.LastIndexOf('\'))
        @(Invoke-Chk -Path $dir -Hosts @((New-Rec @{ Path = $_ })) -Files @($_)).Count | Should -Be 0
    }
    It 'is silent for a missing file under Program Files' {
        @(Invoke-Chk -Hosts @((New-Rec))).Count | Should -Be 0
    }
    It 'is silent for a protected DLL in a directory that accepts new files' {
        @(Invoke-Chk -Hosts @((New-Rec)) -Files @($script:Dll) -Acl @{ $script:App = @(New-Ace 0x1201BF) ; $script:Dll = @(New-Ace 0x1200A9) }).Count | Should -Be 0
    }
    It 'leaves servers with an AppID identity to the other check' {
        @(Invoke-Chk -Hosts @((New-Rec @{ Kind = 'com' })) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) }).Count | Should -Be 0
    }
    It 'looks at one file when -Path is a file' {
        $two = "$($script:App)\two.dll"
        $acl = @{ $script:Dll = @(New-Ace $script:Full); $two = @(New-Ace $script:Full) }
        $r = @(Invoke-Chk -Path $two -Hosts @((New-Rec), (New-Rec @{ Path = $two })) -Files @($script:Dll, $two) -Acl $acl)
        "$(@($r | ForEach-Object { $_.File }))" | Should -Be $two
    }
    It 'names permissions that were refused' {
        $r = @(Invoke-Chk -Hosts @((New-Rec)) -Files @($script:Dll) -Acl @{ $script:Dll = 'unread' })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'comhost.not-evaluated'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Confidence | Should -Be 'Skipped'
        $r[0].Evidence | Should -BeLike "*permissions of $($script:Dll)*"
    }
    It 'names registrations that were refused, and the number when there are many' {
        $r = @(Invoke-Chk -Unread @(1..25 | ForEach-Object { "WMI namespace root\n$_ (Access denied)" }))
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match '^not evaluated \(25\): WMI namespace root\\n1 .*\(\+5 more\)$'
    }
    It 'never opens a share: <Case>' -ForEach @(
        @{ Case = 'the registered path is one'; Status = 'network'; Links = @{} }
        @{ Case = 'the directory is a link to one'; Status = 'resolved'; Links = @{ 'C:\Program Files\Acme Suite' = '\\srv\share' } }
    ) {
        $r = @(Invoke-Chk -Links $Links -Hosts @((New-Rec @{ Status = $Status })) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) })
        "$(@($r | ForEach-Object { $_.RuleId }))" | Should -Be 'comhost.not-evaluated'
        $r[0].Evidence | Should -BeLike "*$($script:Dll) (*not opened)*"
        $script:Opened.Count | Should -Be 0
    }
    It 'says nothing for a target without such registrations, and off Windows' {
        @(Invoke-Chk).Count | Should -Be 0
        @(Invoke-Chk -Off -Hosts @((New-Rec)) -Files @($script:Dll) -Acl @{ $script:Dll = @(New-Ace $script:Full) }).Count | Should -Be 0
    }
}
