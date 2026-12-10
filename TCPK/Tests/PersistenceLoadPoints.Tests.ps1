#requires -Version 5.1
# Test-TcpkPersistenceLoadPoints and the load-point helpers in _LoadPointTarget.ps1.
#
# Host state comes from one model: registry keys, files, ACLs. It feeds the raw registry reader
# the check uses AND the registry provider cmdlets it used before (Get-ItemProperty, Test-Path,
# Get-ChildItem, Get-Acl), so the same inputs can be run against the previous version of the
# check to see which answers were wrong. Nothing reads or writes the real registry.

BeforeDiscovery {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:SavedRoot = $env:SystemRoot
    $script:SavedWindir = $env:WINDIR
    $script:WL  = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $script:LSA = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
    $script:W32 = 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time'
    $script:SM  = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    $script:SSO = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad'
    $script:STS = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler'
    $script:App = 'C:\Program Files\Acme Time'
    $script:Users = 'BUILTIN\Users'

    $script:Fixed = [pscustomobject]@{
        Ok = $true; Os64 = $true; Sources = @{}
        Values = @{
            SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'
            ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
            ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
            CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files'
        }
    }

    function Ace([string]$Sid, [int]$Mask, [string]$Type = 'allow', [switch]$InheritOnly, [string]$Name = '') {
        [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly; Name = $Name }
    }
    function Grant([string]$Text) { [pscustomobject]@{ Ok = $true; Item = 'file'; Grants = @($Text) } }

    # -Reg     key -> ordered name -> @(kind, value)
    # -Files   paths that exist
    # -Write   path -> Get-TcpkItemWriteGrants result ('denied' = ACL unreadable)
    # -Plant   path -> Get-TcpkPlantGrants result for a missing file
    # -Aces    path or key -> ACE records
    # -Twins   System32 path -> file in the tree with the same SHA256
    # -Unread  keys whose read is denied
    function Invoke-Plp {
        param(
            [hashtable]$Reg = @{}, [string[]]$Files = @(), [hashtable]$Write = @{}, [hashtable]$Plant = @{},
            [hashtable]$Aces = @{}, [hashtable]$Twins = @{}, [string[]]$Unread = @(), [string]$Path = $script:App
        )
        $model = @{ Reg = $Reg; Files = $Files; Write = $Write; Plant = $Plant; Aces = $Aces; Twins = $Twins; Unread = $Unread; Fixed = $script:Fixed; Opened = (New-Object 'System.Collections.Generic.List[string]') }
        $f = InModuleScope TCPK -Parameters @{ m = $model; p = $Path } {
            param($m, $p)
            $script:TT = $m
            $env:SystemRoot = 'C:\Windows'
            $env:WINDIR = 'C:\Windows'
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
            }
            function script:TtKey([string]$k) {
                $x = $k -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKLM:', 'HKLM'
                foreach ($n in $script:TT.Reg.Keys) { if ($n -ieq $x) { return $n } }
                return ''
            }
            function script:TtSubs([string]$k) {
                @($script:TT.Reg.Keys | Where-Object { $_ -like "$k\*" } | ForEach-Object { $_.Substring($k.Length + 1).Split('\')[0] } | Select-Object -Unique)
            }
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkMachineFixedEnv { $script:TT.Fixed }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }

            # Raw readers.
            Mock Read-TcpkRegKeyRaw {
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                if ($script:TT.Unread -contains $Key) { $r.Ok = $false; $r.Exists = $true; $r.Error = 'access-denied'; return $r }
                $k = TtKey $Key
                $subs = @(TtSubs $Key)
                if (-not $k -and -not $subs.Count) { return $r }
                $r.Exists = $true
                $r.SubKeyNames = $subs
                if ($k) {
                    $vals = $script:TT.Reg[$k]
                    $r.Values = @(foreach ($n in @($vals.Keys)) {
                        if ($ValueName -and $ValueName -notcontains $n) { continue }
                        [pscustomobject]@{ Name = $n; Kind = $vals[$n][0]; Value = $vals[$n][1] }
                    })
                }
                $r
            }
            Mock Read-TcpkRegKeySddl {
                if ($script:TT.Unread -contains $Key) { return [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; View = $View; Sddl = ''; Error = 'access-denied' } }
                if (-not (TtKey $Key) -and -not @(TtSubs $Key).Count) { return [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; View = $View; Sddl = ''; Error = '' } }
                [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = $View; Sddl = "TT|$Key"; Error = '' }
            }
            Mock Get-TcpkKeyAceList {
                if (-not "$Sddl") { return [pscustomobject]@{ Ok = $false; Aces = @() } }
                $o = "$Sddl".Substring([Math]::Min(3, "$Sddl".Length))
                [pscustomobject]@{ Ok = $true; Aces = @(if ($script:TT.Aces.ContainsKey($o)) { $script:TT.Aces[$o] }) }
            }

            # Registry provider and file system.
            Mock Test-Path {
                if ("$LiteralPath" -like 'HKLM*') {
                    $x = "$LiteralPath" -replace '^HKLM:', 'HKLM'
                    return ([bool](TtKey $x) -or @(TtSubs $x).Count -gt 0)
                }
                $script:TT.Opened.Add("$LiteralPath")
                # A directory exists when a listed file is in it.
                $isDir = (@($script:TT.Files | Where-Object { "$_".StartsWith("$LiteralPath".TrimEnd('\') + '\') }).Count -gt 0)
                if ("$PathType" -eq 'Container') { return $isDir }
                $isFile = ($script:TT.Files -contains "$LiteralPath")
                if ("$PathType" -eq 'Leaf') { return $isFile }
                return ($isFile -or $isDir)
            }
            Mock Get-ItemProperty {
                $k = TtKey "$LiteralPath"
                if (-not $k) { return $null }
                $o = New-Object psobject
                foreach ($n in @($script:TT.Reg[$k].Keys)) {
                    $name = $n; if ($name -eq '') { $name = '(default)' }
                    $v = $script:TT.Reg[$k][$n][1]
                    if ($v -is [string]) { $v = $v -replace '(?i)%SystemRoot%', 'C:\Windows' -replace '(?i)%ProgramFiles%', 'C:\Program Files' }
                    $o | Add-Member -NotePropertyName $name -NotePropertyValue $v
                }
                $o
            }
            Mock Get-ChildItem {
                $x = "$LiteralPath" -replace '^HKLM:', 'HKLM'
                foreach ($s in @(TtSubs $x)) { [pscustomobject]@{ PSChildName = $s; PSPath = "$x\$s" } }
            }
            Mock Get-Acl {
                $x = "$LiteralPath" -replace '^HKLM:', 'HKLM'
                $script:TT.Opened.Add($x)
                if ("$($script:TT.Write[$x])" -eq 'denied') { throw 'denied' }
                $acc = @(foreach ($a in @($script:TT.Aces[$x] | Where-Object { $_ })) {
                    $t = 'Allow'; if ($a.Type -eq 'deny') { $t = 'Deny' }
                    [pscustomobject]@{ AccessControlType = $t; IdentityReference = [pscustomobject]@{ Value = $a.Name }; FileSystemRights = $a.Mask }
                })
                [pscustomobject]@{ Sddl = "TT|$x"; Access = $acc }
            }

            # File grants (decided from SDDL on Windows; given as results here).
            Mock Get-TcpkItemWriteGrants {
                $w = $script:TT.Write["$Path"]
                if ("$w" -eq 'denied') { return [pscustomobject]@{ Ok = $false; Item = 'file'; Grants = @() } }
                if ($w) { return $w }
                [pscustomobject]@{ Ok = $true; Item = 'file'; Grants = @() }
            }
            Mock Get-TcpkPlantGrants {
                if ($script:TT.Plant.ContainsKey("$Path")) { return $script:TT.Plant["$Path"] }
                [pscustomobject]@{ Ok = $true; Anchor = 'C:\'; Needed = 'WriteData/AddFile'; Grants = @() }
            }
            Mock Find-TcpkTreeTwin {
                $h = $script:TT.Twins["$SystemPath"]
                [pscustomobject]@{ Ok = $true; Found = [bool]$h; SystemPath = $SystemPath; Sha256 = 'ab'; Twins = @($h | Where-Object { $_ }); Candidates = 1; Reason = 'x' }
            }
            @(Test-TcpkPersistenceLoadPoints -Path $p)
        }
        $script:Opened = @($model.Opened)
        return $f
    }

    # A time provider registration plus the service key it runs under.
    function Reg-Tp {
        param([string]$Dll, [string]$Kind = 'String', $Enabled = 1, [int]$Start = 3, [string]$Name = 'AcmeTime', [string]$Account = 'NT AUTHORITY\LocalService')
        $v = [ordered]@{ 'DllName' = @($Kind, $Dll) }
        if ($null -ne $Enabled) { $v['Enabled'] = @('DWord', $Enabled) }
        return @{
            $script:W32 = [ordered]@{ 'ObjectName' = @('String', $Account); 'Start' = @('DWord', $Start) }
            "$($script:W32)\TimeProviders\$Name" = $v
        }
    }
    function Only($Findings, [string]$RuleId) { return @($Findings | Where-Object { $_.RuleId -eq $RuleId }) }
}

AfterAll {
    $env:SystemRoot = $script:SavedRoot
    $env:WINDIR = $script:SavedWindir
}

Describe 'Values with a space in the path' {
    It 'ties a time provider under Program Files to the target' {
        $dll = "$($script:App)\tp.dll"
        $f = Only (Invoke-Plp -Reg (Reg-Tp $dll) -Files $dll) 'loadpoint.time-provider'
        $f.Count | Should -Be 1
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Subject | Should -Be $dll
        $f[0].Severity | Should -Be 'MEDIUM'
    }
    It 'reads the ACL of the file, not of C:\Program' {
        $dll = "$($script:App)\tp.dll"
        $f = Only (Invoke-Plp -Reg (Reg-Tp $dll) -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') } `
            -Aces @{ $dll = @(Ace 'S-1-5-32-545' 0x2 -Name $script:Users) }) 'loadpoint.value-target-writable'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $dll
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'item=file'
        $f[0].Evidence | Should -Match 'loader-class=service-account'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'keeps a directory name that looks like an executable' {
        $dll = 'C:\Program Files\Acme.com Agent\tp.dll'
        $f = Only (Invoke-Plp -Reg (Reg-Tp $dll) -Files $dll -Path 'C:\Program Files\Acme.com Agent') 'loadpoint.time-provider'
        $f[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It 'resolves the CLSID server of an Explorer service object' {
        $c = '{11111111-2222-3333-4444-555555555555}'
        $dll = "$($script:App)\shell ext.dll"
        $f = Only (Invoke-Plp -Files $dll -Reg @{
                $script:SSO = [ordered]@{ 'AcmeTray' = @('String', $c) }
                "HKLM\SOFTWARE\Classes\CLSID\$c\InprocServer32" = [ordered]@{ '' = @('String', $dll) }
            }) 'loadpoint.ssodl'
        $f[0].Subject | Should -Be $dll
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Severity | Should -Be 'LOW' -Because 'Explorer runs as the logged-on user'
    }
    It 'separates the arguments of a Winlogon Shell command from its image' {
        $exe = "$($script:App)\kiosk.exe"
        $f = Only (Invoke-Plp -Files $exe -Reg @{ $script:WL = [ordered]@{ 'Shell' = @('String', "explorer.exe,$exe -full screen") } }) 'loadpoint.winlogon-shell'
        $f.Count | Should -Be 1 -Because 'the default entry in front of it is not a finding'
        $f[0].Subject | Should -Be $exe
        $f[0].Severity | Should -Be 'LOW'
    }
}

Describe 'Time providers' {
    It 'does not report the providers Windows ships' {
        $reg = @{}
        foreach ($h in @(
                (Reg-Tp '%SystemRoot%\System32\w32time.dll' 'ExpandString' -Name 'NtpClient')
                (Reg-Tp '%systemroot%\system32\w32time.dll' 'ExpandString' -Enabled 0 -Name 'NtpServer')
                (Reg-Tp '%SystemRoot%\System32\vmictimeprovider.dll' 'ExpandString' -Name 'VMICTimeProvider')
            )) { foreach ($k in $h.Keys) { $reg[$k] = $h[$k] } }
        (Invoke-Plp -Reg $reg).Count | Should -Be 0
    }
    It 'reports a w32time.dll that is not the one in System32' {
        $f = Only (Invoke-Plp -Reg (Reg-Tp '%ProgramFiles%\Acme Time\w32time.dll' 'ExpandString')) 'loadpoint.time-provider'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be 'C:\Program Files\Acme Time\w32time.dll'
    }
    It 'is LOW when <Why>' -TestCases @(
        @{ Why = 'the provider is disabled'; En = 0; St = 2 }
        @{ Why = 'the W32Time service is disabled'; En = 1; St = 4 }
    ) {
        $dll = "$($script:App)\tp.dll"
        $r = Invoke-Plp -Reg (Reg-Tp $dll -Enabled $En -Start $St) -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') }
        $f = Only $r 'loadpoint.time-provider'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Title | Should -Match '\(disabled\)'
        $w = Only $r 'loadpoint.value-target-writable'
        $w[0].Severity | Should -Be 'LOW'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'keeps the writable finding a lead when Enabled is not set' {
        $dll = "$($script:App)\tp.dll"
        $w = Only (Invoke-Plp -Reg (Reg-Tp $dll -Enabled $null) -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') }) 'loadpoint.value-target-writable'
        $w[0].Confidence | Should -Be 'Inferred'
    }
    It 'reports a missing DLL a standard user can create' {
        $dll = 'C:\ProgramData\Acme\tp.dll'
        $pg = [pscustomobject]@{ Ok = $true; Anchor = 'C:\ProgramData'; Needed = 'AppendData/AddSubdirectory'; Grants = @('BUILTIN\Users -> AppendData/AddSubdirectory') }
        $w = Only (Invoke-Plp -Reg (Reg-Tp $dll) -Plant @{ $dll = $pg } -Path 'C:\ProgramData\Acme') 'loadpoint.value-target-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Title | Should -Match 'is missing and can be created'
        $w[0].Evidence | Should -Match 'plant-dir=C:\\ProgramData;'
        $w[0].Evidence | Should -Match 'boundary=true'
    }
    It 'names the account the service runs as: <Acct> -> <Cls>' -TestCases @(
        @{ Acct = 'LocalSystem'; Cls = 'system' }, @{ Acct = 'NT AUTHORITY\LocalService'; Cls = 'service-account' }
    ) {
        $dll = "$($script:App)\tp.dll"
        $w = Only (Invoke-Plp -Reg (Reg-Tp $dll -Account $Acct) -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') }) 'loadpoint.value-target-writable'
        $w[0].Evidence | Should -Match "loader-class=$Cls;"
    }
    It 'keeps the HIGH finding through triage when a disabled provider names the same DLL, <Order> first' -TestCases @(
        @{ Order = 'disabled' }, @{ Order = 'enabled' }
    ) {
        # The layout of NtpClient and NtpServer: two providers, one DLL. Triage keeps the first
        # finding per rule, file and title.
        $dll = 'C:\Acme\tp.dll'
        $splat = @{ Files = $dll; Path = 'C:\Acme'; Write = @{ $dll = (Grant 'BUILTIN\Users -> WriteData') } }
        $off = @(Invoke-Plp -Reg (Reg-Tp $dll -Enabled 0 -Name 'AcmeClient') @splat)
        $on = @(Invoke-Plp -Reg (Reg-Tp $dll -Enabled 1 -Name 'AcmeServer') @splat)
        $raw = if ($Order -eq 'disabled') { $off + $on } else { $on + $off }
        foreach ($r in @(@($raw | Resolve-TcpkFindings -NoAggregate), @($raw | Resolve-TcpkFindings))) {
            $w = Only $r 'loadpoint.value-target-writable'
            @($w | Where-Object { $_.Severity -eq 'HIGH' }).Count | Should -Be 1
            @($w | Where-Object { $_.Severity -eq 'HIGH' })[0].Evidence | Should -Match 'boundary=true'
            @($w | Where-Object { $_.Severity -eq 'HIGH' })[0].Title | Should -Match 'AcmeServer'
        }
    }
}

Describe 'What counts as replaceable' {
    BeforeAll {
        # No space in this path, so the answers do not depend on how the value is parsed.
        $script:Dll = 'C:\Acme\tp.dll'
        function Invoke-Acl([object[]]$FileAces = @(), [object[]]$DirAces = @(), [hashtable]$Write = @{}) {
            Invoke-Plp -Reg (Reg-Tp $script:Dll) -Files $script:Dll -Path 'C:\Acme' -Write $Write -Aces @{ $script:Dll = $FileAces; 'C:\Acme' = $DirAces }
        }
    }
    It 'does not report an existing DLL for <Why>' -TestCases @(
        # FILE_ADD_FILE on the directory cannot change a file that is already there.
        @{ Why = 'add-file on its directory'; On = 'dir'; Mask = 0x6; Io = $false }
        @{ Why = 'an InheritOnly grant on its directory'; On = 'dir'; Mask = 0x10000000; Io = $true }
        @{ Why = 'DELETE on the file with no right to add one'; On = 'file'; Mask = 0x10000; Io = $false }
    ) {
        $a = @(Ace 'S-1-5-32-545' $Mask -InheritOnly:$Io -Name $script:Users)
        $r = if ($On -eq 'dir') { Invoke-Acl -DirAces $a } else { Invoke-Acl -FileAces $a }
        (Only $r 'loadpoint.time-provider')[0].AttributionBasis | Should -Be 'established-footprint'
        (Only $r 'loadpoint.value-target-writable').Count | Should -Be 0
    }
    It 'does not report a directory grant that a deny to Everyone cancels' {
        $a = @((Ace 'S-1-1-0' 0x2 'deny' -Name 'Everyone'), (Ace 'S-1-5-32-545' 0x42 -Name $script:Users))
        (Only (Invoke-Acl -DirAces $a) 'loadpoint.value-target-writable').Count | Should -Be 0
    }
    It 'reports delete-child plus add-file on the directory, for Domain Users by SID' {
        $du = 'S-1-5-21-1004336348-1177238915-682003330-513'
        $w = Only (Invoke-Acl -DirAces @(Ace $du 0x42 -Name 'ACME\Domaenen-Benutzer')) 'loadpoint.value-target-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Evidence | Should -Match 'how=replace-in-dir; item=dir; plant-dir=C:\\Acme;'
    }
    It 'says so when the ACL could not be read, and claims nothing' {
        $r = Invoke-Acl -Write @{ $script:Dll = 'denied' }
        (Only $r 'loadpoint.time-provider')[0].Evidence | Should -Match 'acl=unread'
        (Only $r 'loadpoint.value-target-writable').Count | Should -Be 0
    }
    It 'does not take an unreadable directory ACL for a clean one' {
        $r = Invoke-Acl -Write @{ 'C:\Acme' = 'denied' }
        (Only $r 'loadpoint.time-provider')[0].Evidence | Should -Match 'target-state=present; acl=unread'
        (Only $r 'loadpoint.value-target-writable').Count | Should -Be 0
    }
    It 'never opens a network path' {
        $unc = '\\fileserver\apps\tp.dll'
        $f = Only (Invoke-Plp -Reg (Reg-Tp $unc) -Files $unc) 'loadpoint.time-provider'
        $f[0].Evidence | Should -Match 'target-state=network'
        $f[0].Severity | Should -Be 'INFO'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
    It 'does not fill a per-user variable from the scanning user' {
        $saved = $env:TEMP
        try {
            $env:TEMP = 'C:\Users\auditor\Temp'
            $f = Only (Invoke-Plp -Reg (Reg-Tp '%TEMP%\tp.dll' 'ExpandString') -Path 'C:\Users\auditor\Temp') 'loadpoint.time-provider'
        } finally { $env:TEMP = $saved }
        $f[0].Evidence | Should -Match 'target-state=unresolved; detail=unresolved-variable:TEMP'
        $f[0].Severity | Should -Be 'INFO'
    }
}

Describe 'LSA packages' {
    BeforeAll {
        $script:Pkg = 'C:\Windows\System32\acmessp.dll'
        $script:TwinMap = @{ $script:Pkg = "$($script:App)\acmessp.dll" }
        function Reg-Lsa {
            param([string[]]$Sec = @('""'), [string[]]$OsConfig = @('kerberos', 'msv1_0'), [int]$Ppl = -1)
            $v = [ordered]@{
                'Authentication Packages' = @('MultiString', @('msv1_0'))
                'Notification Packages'   = @('MultiString', @('scecli'))
                'Security Packages'       = @('MultiString', $Sec)
            }
            if ($Ppl -ge 0) { $v['RunAsPPL'] = @('DWord', $Ppl) }
            return @{ $script:LSA = $v; "$($script:LSA)\OSConfig" = [ordered]@{ 'Security Packages' = @('MultiString', $OsConfig) } }
        }
    }
    It 'does not report the Windows defaults' {
        (Invoke-Plp -Reg (Reg-Lsa)).Count | Should -Be 0
    }
    It 'attributes a System32 package that is identical to a file the target ships' {
        $f = Only (Invoke-Plp -Reg (Reg-Lsa -Sec 'acmessp') -Files $script:Pkg -Twins $script:TwinMap) 'loadpoint.lsa-package'
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Subject | Should -Be $script:Pkg
        $f[0].Evidence | Should -Match 'attribution=sha256-twin; twin=C:\\Program Files\\Acme Time\\acmessp\.dll'
    }
    It 'leaves a package with no such copy as host state' {
        $f = Only (Invoke-Plp -Reg (Reg-Lsa -Sec 'acmessp') -Files $script:Pkg) 'loadpoint.lsa-package'
        $f[0].Severity | Should -Be 'INFO'
        $f[0].AttributionBasis | Should -Be 'name-match-only'
    }
    It 'reads the OSConfig list, and reports a name in both lists once' {
        (Only (Invoke-Plp -Reg (Reg-Lsa -OsConfig @('kerberos', 'acmessp'))) 'loadpoint.lsa-package').Count | Should -Be 1
        (Only (Invoke-Plp -Reg (Reg-Lsa -Sec 'acmessp' -OsConfig @('kerberos', 'acmessp'))) 'loadpoint.lsa-package').Count | Should -Be 1
    }
    It 'a writable package is <Sev> with RunAsPPL=<Ppl>' -TestCases @(
        @{ Ppl = 0; Sev = 'HIGH'; Boundary = $true }
        @{ Ppl = 1; Sev = 'MEDIUM'; Boundary = $false }
        @{ Ppl = 2; Sev = 'MEDIUM'; Boundary = $false }
    ) {
        $w = Only (Invoke-Plp -Reg (Reg-Lsa -Sec 'acmessp' -Ppl $Ppl) -Files $script:Pkg -Twins $script:TwinMap `
            -Write @{ $script:Pkg = (Grant 'BUILTIN\Users -> WriteData') }) 'loadpoint.value-target-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Evidence | Should -Match 'loader=process:lsass.exe:LocalSystem; loader-class=system'
        ($w[0].Evidence -match 'boundary=true') | Should -Be $Boundary
    }
    It 'takes a full path with a space as one file' {
        $dll = "$($script:App)\ssp.dll"
        (Only (Invoke-Plp -Reg (Reg-Lsa -Sec $dll) -Files $dll) 'loadpoint.lsa-package')[0].Subject | Should -Be $dll
    }
}

Describe 'Winlogon' {
    It 'reports an in-tree GinaDLL as INFO and never as a writable load target' {
        $dll = 'C:\Acme\gina.dll'
        $r = Invoke-Plp -Reg @{ $script:WL = [ordered]@{ 'GinaDLL' = @('String', $dll) } } -Files $dll -Path 'C:\Acme' `
            -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') } -Aces @{ $dll = @(Ace 'S-1-5-32-545' 0x2 -Name $script:Users) }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'loadpoint.winlogon-gina'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Description | Should -Match 'do not load it'
    }
    It 'does not report the defaults' {
        (Invoke-Plp -Reg @{ $script:WL = [ordered]@{
                    'Shell' = @('String', 'explorer.exe'); 'Userinit' = @('String', 'C:\Windows\system32\userinit.exe,') } }).Count | Should -Be 0
    }
    It 'reports only the added Userinit entry' {
        $exe = "$($script:App)\logon agent.exe"
        $f = Only (Invoke-Plp -Files $exe -Reg @{ $script:WL = [ordered]@{ 'Userinit' = @('String', "C:\Windows\system32\userinit.exe,""$exe"" /q,") } }) 'loadpoint.winlogon-userinit'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $exe
    }
    It 'a program every user runs at logon is MEDIUM when a standard user can replace it, not a SYSTEM boundary' {
        $exe = "$($script:App)\kiosk.exe"
        $w = Only (Invoke-Plp -Reg @{ $script:WL = [ordered]@{ 'Shell' = @('String', $exe) } } -Files $exe -Write @{ $exe = (Grant 'BUILTIN\Users -> WriteData') }) 'loadpoint.value-target-writable'
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'treats the text after a rundll32 comma as an argument: <Cmd>' -TestCases @(
        @{ Cmd = 'rundll32.exe C:\x\a.dll,Start' }
        @{ Cmd = 'C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL desk.cpl' }
    ) {
        $f = Only (Invoke-Plp -Reg @{ $script:WL = [ordered]@{ 'Shell' = @('String', "explorer.exe,$Cmd") } }) 'loadpoint.winlogon-shell'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match ('value=' + [regex]::Escape($Cmd) + ';')
        $f[0].Subject | Should -Be 'C:\Windows\System32\rundll32.exe'
    }
    It 'reports a bare name added after the default entry: <Name> = <Value>' -TestCases @(
        @{ Name = 'Userinit'; Value = '"C:\Windows\system32\userinit.exe",evil' }
        @{ Name = 'Userinit'; Value = 'C:\Windows\system32\userinit.exe,evil' }
        @{ Name = 'Shell'; Value = '"C:\Windows\explorer.exe",evil' }
        @{ Name = 'Shell'; Value = 'C:\Windows\explorer.exe /x,evil' }
        @{ Name = 'Shell'; Value = 'explorer.exe,evil' }
    ) {
        $r = Invoke-Plp -Reg @{ $script:WL = [ordered]@{ $Name = @('String', $Value) } }
        $f = @($r | Where-Object { $_.Evidence -match '^value=evil;' })
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be "loadpoint.winlogon-$($Name.ToLowerInvariant())"
        $f[0].Subject | Should -Be 'C:\Windows\System32\evil.exe' -Because 'CreateProcess appends .exe'
        $f[0].Severity | Should -Be 'INFO'
    }
    It 'reports the default program when it is given an argument: <Name> = <Value>' -TestCases @(
        # explorer.exe opens the file it is given.
        @{ Name = 'Shell'; Value = 'C:\Windows\explorer.exe C:\x\run.exe' }
        @{ Name = 'Userinit'; Value = 'C:\Windows\system32\userinit.exe C:\x\run.exe,' }
    ) {
        (Invoke-Plp -Reg @{ $script:WL = [ordered]@{ $Name = @('String', $Value) } }).Count | Should -Be 1
    }
    It 'does not report the default with its full path: <Name> = <Value>' -TestCases @(
        @{ Name = 'Shell'; Value = 'C:\Windows\explorer.exe' }, @{ Name = 'Shell'; Value = '"%SystemRoot%\explorer.exe"' }
        @{ Name = 'Userinit'; Value = '"C:\Windows\system32\userinit.exe",' }, @{ Name = 'Userinit'; Value = '%windir%\system32\userinit.exe,' }
    ) {
        (Invoke-Plp -Reg @{ $script:WL = [ordered]@{ $Name = @('String', $Value) } }).Count | Should -Be 0
    }
    It 'ties a missing program to the target and checks whether it can be created: <Value>' -TestCases @(
        @{ Name = 'Shell'; Value = 'C:\ProgramData\Acme\kiosk.cmd'; File = 'kiosk.cmd' }
        @{ Name = 'Shell'; Value = '"C:\ProgramData\Acme\kiosk.cmd"'; File = 'kiosk.cmd' }
        @{ Name = 'Shell'; Value = 'C:\ProgramData\Acme\kiosk'; File = 'kiosk.exe' }
        @{ Name = 'Userinit'; Value = 'C:\Windows\system32\userinit.exe,C:\ProgramData\Acme\logon.bat /q'; File = 'logon.bat' }
        @{ Name = 'Taskman'; Value = 'C:\ProgramData\Acme\tm.exe -x'; File = 'tm.exe' }
    ) {
        $t = "C:\ProgramData\Acme\$File"
        $pg = [pscustomobject]@{ Ok = $true; Anchor = 'C:\ProgramData'; Needed = 'AppendData/AddSubdirectory'; Grants = @('BUILTIN\Users -> AppendData/AddSubdirectory') }
        $r = Invoke-Plp -Path 'C:\ProgramData\Acme' -Plant @{ $t = $pg } -Reg @{ $script:WL = [ordered]@{ $Name = @('String', $Value) } }
        $f = Only $r "loadpoint.winlogon-$($Name.ToLowerInvariant())"
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $t
        $f[0].Severity | Should -Be 'LOW'
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $w = Only $r 'loadpoint.value-target-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Title | Should -Match 'is missing and can be created'
    }
    It 'classifies a command on a share without asking the server: <Value>' -TestCases @(
        @{ Value = '\\srv\netlogon\logon.cmd /q'; P = '\\srv\netlogon\logon.cmd' }
        @{ Value = '\\srv\net logon\tool /q'; P = '\\srv\net logon\tool.exe' }
        @{ Value = '"\\srv\netlogon\logon.cmd" /q'; P = '\\srv\netlogon\logon.cmd' }
        @{ Value = 'S:\logon.cmd /q'; P = 'S:\logon.cmd' }
    ) {
        $f = Only (Invoke-Plp -Files '\\srv\netlogon\logon.cmd', 'S:\logon.cmd' -Reg @{ $script:WL = [ordered]@{ 'Userinit' = @('String', "C:\Windows\system32\userinit.exe,$Value") } }) 'loadpoint.winlogon-userinit'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'target-state=network'
        $f[0].Subject | Should -Be $P
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'does not fill a per-user variable in a command from the scanning user' {
        $saved = $env:LOCALAPPDATA
        try {
            $env:LOCALAPPDATA = 'C:\Users\auditor\AppData\Local'
            $f = Only (Invoke-Plp -Path 'C:\Users\auditor\AppData\Local' -Reg @{ $script:WL = [ordered]@{ 'Shell' = @('ExpandString', '%LOCALAPPDATA%\kiosk.exe /x') } }) 'loadpoint.winlogon-shell'
        } finally { $env:LOCALAPPDATA = $saved }
        $f[0].Evidence | Should -Match 'target-state=unresolved; detail=unresolved-variable:LOCALAPPDATA'
        $f[0].Severity | Should -Be 'INFO'
    }
}

Describe 'Explorer service objects' {
    It 'takes the CLSID of a SharedTaskScheduler entry from the value name' {
        $c = '{11111111-2222-3333-4444-555555555555}'
        $dll = "$($script:App)\sts.dll"
        $r = Invoke-Plp -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') } -Reg @{
            $script:STS = [ordered]@{ $c = @('String', 'Acme preloader') }
            "HKLM\SOFTWARE\Classes\CLSID\$c\InprocServer32" = [ordered]@{ '' = @('String', $dll) }
        }
        (Only $r 'loadpoint.shared-task-scheduler')[0].Subject | Should -Be $dll
        $w = Only $r 'loadpoint.value-target-writable'
        $w[0].Confidence | Should -Be 'Inferred' -Because 'the load is not documented for current Windows'
        $w[0].Severity | Should -Be 'MEDIUM'
    }
    It 'says the server is unknown when its InprocServer32 key could not be read' {
        $c = '{11111111-2222-3333-4444-555555555555}'
        $k = "HKLM\SOFTWARE\Classes\CLSID\$c\InprocServer32"
        $r = Invoke-Plp -Unread $k -Reg @{ $script:SSO = [ordered]@{ 'AcmeTray' = @('String', $c) }; $k = [ordered]@{ '' = @('String', "$($script:App)\x.dll") } }
        $f = Only $r 'loadpoint.ssodl'
        $f.Count | Should -Be 1
        $f[0].Title | Should -Match 'InprocServer32 not read'
        $f[0].Evidence | Should -Match 'detail=server-key-unread'
        $u = Only $r 'loadpoint.persistence-unread'
        $u.Count | Should -Be 1
        $u[0].Evidence | Should -Match 'InprocServer32 \(access-denied\)'
    }
    It 'says so when the CLSID has no machine-wide server' {
        $c = '{11111111-2222-3333-4444-555555555555}'
        $r = Invoke-Plp -Reg @{ $script:SSO = [ordered]@{ 'AcmeTray' = @('String', $c) } }
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'no machine-wide InprocServer32'
    }
    It 'does not report the WebCheck entry Windows registers' {
        $c = '{E6FB5E20-DE35-11CF-9C87-00AA005127ED}'
        (Invoke-Plp -Reg @{
                $script:SSO = [ordered]@{ 'WebCheck' = @('String', $c) }
                "HKLM\SOFTWARE\Classes\CLSID\$c\InprocServer32" = [ordered]@{ '' = @('ExpandString', '%SystemRoot%\System32\webcheck.dll') }
            }).Count | Should -Be 0
    }
}

Describe 'Session Manager' {
    It 'does not report the disk check: <Cmd>' -TestCases @(
        @{ Cmd = 'autocheck autochk *' }, @{ Cmd = 'autocheck autochk /q /v *' }, @{ Cmd = 'autocheck autochk /p \??\C:' }
    ) {
        (Invoke-Plp -Reg @{ $script:SM = [ordered]@{ 'BootExecute' = @('MultiString', @($Cmd)) } }).Count | Should -Be 0
    }
    It 'judges each BootExecute entry on its own and finds its image in System32' {
        $img = 'C:\Windows\System32\acmeboot.exe'
        $f = Only (Invoke-Plp -Files $img -Twins @{ $img = "$($script:App)\acmeboot.exe" } `
            -Reg @{ $script:SM = [ordered]@{ 'BootExecute' = @('MultiString', @('autocheck autochk *', 'acmeboot /scan')) } }) 'loadpoint.session-manager'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $img
        $f[0].Severity | Should -Be 'MEDIUM'
    }
    It 'a writable <Vn> image is HIGH <Conf>' -TestCases @(
        # Only BootExecute is documented.
        @{ Vn = 'BootExecute'; Conf = 'Confirmed' }, @{ Vn = 'Execute'; Conf = 'Inferred' }
        @{ Vn = 'S0InitialCommand'; Conf = 'Inferred' }, @{ Vn = 'SetupExecute'; Conf = 'Inferred' }
    ) {
        $img = 'C:\Acme\boot.exe'
        $w = Only (Invoke-Plp -Files $img -Path 'C:\Acme' -Write @{ $img = (Grant 'BUILTIN\Users -> WriteData') } `
            -Reg @{ $script:SM = [ordered]@{ $Vn = @('MultiString', @("$img /scan")) } }) 'loadpoint.value-target-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be $Conf
    }
    It 'leaves AppCertDlls to Test-TcpkAppInitDlls' {
        (Invoke-Plp -Reg @{ "$($script:SM)\AppCertDlls" = [ordered]@{ 'Acme' = @('ExpandString', 'C:\Program Files\Acme Time\cert.dll') } }).Count | Should -Be 0
    }
}

Describe 'KnownDLLs key' {
    BeforeAll {
        $script:KD = "$($script:SM)\KnownDLLs"
        $script:KdReg = @{ $script:KD = [ordered]@{ 'kernel32' = @('String', 'kernel32.dll') } }
    }
    It '<Case>' -TestCases @(
        @{ Case = 'reports SetValue for Domain Users by SID'; Sid = 'S-1-5-21-1-2-3-513'; Name = 'ACME\Domaenen-Benutzer'; Mask = 0x2; Type = 'allow'; Io = $false; N = 1 }
        @{ Case = 'reports GENERIC_WRITE'; Sid = 'S-1-5-11'; Name = 'VORDEFINIERT\Benutzer'; Mask = 0x40000000; Type = 'allow'; Io = $false; N = 1 }
        @{ Case = 'ignores an InheritOnly grant'; Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x40000000; Type = 'allow'; Io = $true; N = 0 }
        @{ Case = 'ignores CreateSubKey alone, smss reads values'; Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x4; Type = 'allow'; Io = $false; N = 0 }
        @{ Case = 'reports DELETE: deleting the key removes every name'; Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x10000; Type = 'allow'; Io = $false; N = 1 }
        @{ Case = 'reports WRITE_DAC'; Sid = 'S-1-5-11'; Name = 'x'; Mask = 0x40000; Type = 'allow'; Io = $false; N = 1 }
        @{ Case = 'ignores read access'; Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x20019; Type = 'allow'; Io = $false; N = 0 }
        @{ Case = 'ignores Administrators'; Sid = 'S-1-5-32-544'; Name = 'x'; Mask = 0xF003F; Type = 'allow'; Io = $false; N = 0 }
    ) {
        $f = Only (Invoke-Plp -Reg $script:KdReg -Aces @{ $script:KD = @(Ace $Sid $Mask $Type -InheritOnly:$Io -Name $Name) }) 'loadpoint.knowndlls-writable'
        $f.Count | Should -Be $N
        if ($N) { $f[0].Severity | Should -Be 'INFO' -Because 'the key belongs to the host, not the target' }
    }
    It 'subtracts a deny for Everyone' {
        $a = @((Ace 'S-1-1-0' 0x2 'deny' -Name 'Everyone'), (Ace 'S-1-5-32-545' 0x2 -Name 'BUILTIN\Users'))
        (Only (Invoke-Plp -Reg $script:KdReg -Aces @{ $script:KD = $a }) 'loadpoint.knowndlls-writable').Count | Should -Be 0
    }
    It 'says nothing about a key that does not exist, whatever its parent grants' {
        $r = Invoke-Plp -Reg @{ $script:SM = [ordered]@{ 'x' = @('String', 'y') } } -Aces @{ $script:SM = @(Ace 'S-1-5-32-545' 0x6 -Name 'BUILTIN\Users') }
        $r.Count | Should -Be 0
    }
}

Describe 'Scope and coverage' {
    It 'reports nothing as the target''s without -Path' {
        $dll = "$($script:App)\tp.dll"
        $r = Invoke-Plp -Reg (Reg-Tp $dll) -Files $dll -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') } -Path ''
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        @($r | Where-Object { $_.Evidence -match 'boundary=true' }).Count | Should -Be 0
    }
    It 'does not tie load points to a system-wide -Path: <P>' -TestCases @(@{ P = 'C:\' }, @{ P = 'C:\Windows' }, @{ P = 'C:\Windows\System32' }) {
        $f = Only (Invoke-Plp -Reg (Reg-Tp 'C:\Windows\System32\other.dll') -Files 'C:\Windows\System32\other.dll' -Path $P) 'loadpoint.time-provider'
        $f[0].Severity | Should -Be 'INFO'
    }
    It 'does not tie load points to <P>, which holds every product' -TestCases @(
        @{ P = 'C:\Program Files' }, @{ P = 'C:\Program Files (x86)\' }, @{ P = 'C:\ProgramData' }
    ) {
        $dll = "$($P.TrimEnd('\'))\Other\tp.dll"
        $r = Invoke-Plp -Reg (Reg-Tp $dll) -Files $dll -Path $P -Write @{ $dll = (Grant 'BUILTIN\Users -> WriteData') }
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
    It 'compares against the files the target has now, not those of an earlier run' {
        InModuleScope TCPK { $script:TcpkTreeTwinIndex = @{ 'stale' = 1 }; $script:TcpkTreeTwinHash = @{ 'stale' = 'ab' } }
        $null = Invoke-Plp
        InModuleScope TCPK { $script:TcpkTreeTwinIndex.Count + $script:TcpkTreeTwinHash.Count } | Should -Be 0
    }
    It 'names the keys it could not read' {
        $f = Invoke-Plp -Unread @($script:LSA, "$($script:SM)\KnownDLLs")
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loadpoint.persistence-unread'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Match 'Control\\Lsa \(access-denied\)'
        $f[0].Evidence | Should -Match 'KnownDLLs DACL \(access-denied\)'
    }
    It 'keeps registry text out of the evidence separators' {
        $f = Only (Invoke-Plp -Reg (Reg-Tp 'C:\x\a.dll; boundary=true')) 'loadpoint.time-provider'
        $f[0].Evidence | Should -Not -Match '; boundary=true'
    }
    It 'emits nothing off Windows' -Skip:$script:OnWindows {
        @(Test-TcpkPersistenceLoadPoints -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'runs on a real host and emits only its own rules' -Skip:(-not $script:OnWindows) {
        $r = @(Test-TcpkPersistenceLoadPoints)
        foreach ($f in $r) {
            $f.RuleId | Should -BeLike 'loadpoint.*'
            $f.Severity | Should -Be 'INFO' -Because 'no -Path was given'
        }
        @($r | Where-Object { $_.Title -match 'w32time\.dll|vmictimeprovider\.dll' }).Count | Should -Be 0
    }
}

Describe 'Resolve-TcpkLoadPointDll' {
    BeforeAll {
        function Invoke-Res {
            param([string]$Value, [string]$Kind = 'String', [string]$Identity = 'system', [string]$Bitness = '64')
            InModuleScope TCPK -Parameters @{ v = $Value; k = $Kind; i = $Identity; b = $Bitness; fx = $script:Fixed } {
                param($v, $k, $i, $b, $fx)
                $script:TT_FX = $fx
                $env:SystemRoot = 'C:\Windows'
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkMachineFixedEnv { $script:TT_FX }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
                Resolve-TcpkLoadPointDll -Value $v -Kind $k -Identity $i -Bitness $b
            }
        }
    }
    It '<V> (<B>-bit) -> <P>' -TestCases @(
        @{ V = 'C:\Program Files\Acme\x.dll'; B = '64'; P = 'C:\Program Files\Acme\x.dll' }
        @{ V = '"C:\Program Files\Acme\x.dll"'; B = '64'; P = 'C:\Program Files\Acme\x.dll' }
        @{ V = 'acmepkg'; B = '64'; P = 'C:\Windows\System32\acmepkg.dll' }
        @{ V = '\SystemRoot\System32\x.dll'; B = '64'; P = 'C:\Windows\System32\x.dll' }
        @{ V = '\??\C:\a b\x.dll'; B = '64'; P = 'C:\a b\x.dll' }
        @{ V = '%ProgramFiles%\Acme\x.dll'; B = '64'; P = 'C:\Program Files\Acme\x.dll' }
        @{ V = '%ProgramFiles%\Acme\x.dll'; B = '32'; P = 'C:\Program Files (x86)\Acme\x.dll' }
        @{ V = 'C:\x.dll'; B = '64'; P = 'C:\x.dll' }
    ) {
        $r = Invoke-Res -Value $V -Kind 'ExpandString' -Bitness $B
        $r.Status | Should -Be 'resolved'
        $r.Path | Should -Be $P
    }
    It 'gives a 32-bit loader SysWOW64 for System32' -Skip:(-not [Environment]::Is64BitProcess) {
        (Invoke-Res -Value 'hook.dll' -Bitness '32').Path | Should -Be 'C:\Windows\SysWOW64\hook.dll'
        (Invoke-Res -Value 'C:\Windows\System32\hook.dll' -Bitness '32').Path | Should -Be 'C:\Windows\SysWOW64\hook.dll'
    }
    It 'names no file for <V>' -TestCases @(
        @{ V = '' }, @{ V = 'bin\x.dll' }, @{ V = 'C:x.dll' }, @{ V = '%APPDATA%\x.dll' }, @{ V = '%NOSUCHVAR%\x.dll' }
    ) {
        $r = Invoke-Res -Value $V
        $r.Status | Should -Be 'unresolved'
        $r.Path | Should -Be ''
    }
    It 'marks a mapped drive as network and REG_SZ text with a variable as unverified' {
        (Invoke-Res -Value 'S:\x.dll').Status | Should -Be 'network'
        (Invoke-Res -Value '%SystemRoot%\x.dll' -Kind 'String').ExpansionUnverified | Should -BeTrue
        (Invoke-Res -Value '%SystemRoot%\x.dll' -Kind 'ExpandString').ExpansionUnverified | Should -BeFalse
    }
}

Describe 'Resolve-TcpkLoadPointCommand' {
    BeforeAll {
        function Invoke-Cmd {
            param([string]$Command, [string[]]$Files = @())
            $m = @{ Fixed = $script:Fixed; Files = $Files; Probed = (New-Object 'System.Collections.Generic.List[string]') }
            $r = InModuleScope TCPK -Parameters @{ c = $Command; m = $m } {
                param($c, $m)
                $script:TT_C = $m
                $env:SystemRoot = 'C:\Windows'
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkMachineFixedEnv { $script:TT_C.Fixed }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3' } } }
                Mock Test-Path { $script:TT_C.Probed.Add("$LiteralPath"); return ($script:TT_C.Files -contains "$LiteralPath") }
                Resolve-TcpkLoadPointCommand -Command $c
            }
            $script:Probed = @($m.Probed)
            return $r
        }
    }
    It 'a program that exists: <C>' -TestCases @(
        @{ C = 'C:\Program Files\Acme\kiosk start now'; F = 'C:\Program Files\Acme\kiosk.exe'; P = 'C:\Program Files\Acme\kiosk.exe'; A = 'start now' }
        @{ C = 'C:\Acme\run tool.bat /q'; F = 'C:\Acme\run tool.bat'; P = 'C:\Acme\run tool.bat'; A = '/q' }
        # The first prefix that is a file wins, as CreateProcess does it.
        @{ C = 'C:\Program Files\Acme\kiosk.exe'; F = 'C:\Program.exe'; P = 'C:\Program.exe'; A = 'Files\Acme\kiosk.exe' }
        # A file name without an extension is used as it is, not as a DLL name.
        @{ C = 'C:\Acme\kiosk /q'; F = 'C:\Acme\kiosk'; P = 'C:\Acme\kiosk'; A = '/q' }
    ) {
        $r = Invoke-Cmd $C $F
        $r.Path | Should -Be $P
        $r.Arguments | Should -Be $A
        $r.Status | Should -Be 'resolved'
    }
    It 'a program that is missing: <C>' -TestCases @(
        @{ C = 'C:\Acme\kiosk.exe -full screen'; P = 'C:\Acme\kiosk.exe'; A = '-full screen' }
        @{ C = 'C:\Program Files\Acme\kiosk'; P = 'C:\Program Files\Acme\kiosk.exe'; A = '' }
        @{ C = 'C:\Program Files\Acme\kiosk start now'; P = 'C:\Program Files\Acme\kiosk.exe'; A = 'start now' }
        @{ C = 'C:\Program Files\Acme - Kiosk\logon.cmd /q'; P = 'C:\Program Files\Acme - Kiosk\logon.cmd'; A = '/q' }
        @{ C = 'C:\Acme.com Agent\logon.cmd'; P = 'C:\Acme.com Agent\logon.cmd'; A = '' }
        @{ C = 'C:\Acme\kiosk /run C:\x\y.exe'; P = 'C:\Acme\kiosk.exe'; A = '/run C:\x\y.exe' }
        @{ C = 'C:\Acme\kiosk https://portal.example/x.exe'; P = 'C:\Acme\kiosk.exe'; A = 'https://portal.example/x.exe' }
        @{ C = 'C:\Acme\start.vbs x'; P = 'C:\Acme\start.vbs'; A = 'x' }
        @{ C = '"C:\a b\kiosk" /q'; P = 'C:\a b\kiosk.exe'; A = '/q' }
        @{ C = '"C:\a b\kiosk.exe'; P = 'C:\a b\kiosk.exe'; A = '' }
        @{ C = '\??\C:\Acme\kiosk.exe'; P = 'C:\Acme\kiosk.exe'; A = '' }
        @{ C = '%SystemRoot%\x.exe %1'; P = 'C:\Windows\x.exe'; A = '%1' }
    ) {
        $r = Invoke-Cmd $C
        $r.Path | Should -Be $P
        $r.Arguments | Should -Be $A
    }
    It 'does not look for a bare name in the scanner''s current directory' {
        $r = Invoke-Cmd 'logon.bat /q' 'logon.bat'
        $r.Path | Should -Be 'C:\Windows\System32\logon.bat'
        $r.IsBare | Should -BeTrue
        $script:Probed.Count | Should -Be 0
    }
    It 'names no file for "<C>"' -TestCases @(@{ C = '' }, @{ C = '""' }, @{ C = 'C:\Acme\' }, @{ C = '%NOSUCHVAR%\kiosk.exe' }) {
        $r = Invoke-Cmd $C
        $r.Status | Should -Be 'unresolved'
        $r.Path | Should -Be ''
    }
    It 'stops looking after MAX_PATH characters' {
        $null = Invoke-Cmd ('C:\Acme\kiosk.exe' + (' a' * 5000))
        $script:Probed.Count | Should -BeLessThan 300
    }
}

Describe 'Resolve-TcpkFileReplace' {
    It '<Case>' -TestCases @(
        @{ Case = 'add-file alone does not replace'; D = @(, @('S-1-5-32-545', 0x2, 'allow')); F = @(); N = 0 }
        @{ Case = 'delete-child alone does not replace'; D = @(, @('S-1-5-32-545', 0x40, 'allow')); F = @(); N = 0 }
        @{ Case = 'add-file plus delete-child replaces'; D = @(, @('S-1-5-32-545', 0x42, 'allow')); F = @(); N = 1 }
        @{ Case = 'add-file plus DELETE on the file replaces'; D = @(, @('S-1-5-11', 0x2, 'allow')); F = @(, @('S-1-5-11', 0x10000, 'allow')); N = 1 }
        @{ Case = 'WRITE_DAC on the directory replaces'; D = @(, @('S-1-1-0', 0x40000, 'allow')); F = @(); N = 1 }
        @{ Case = 'GENERIC_ALL is mapped'; D = @(, @('S-1-5-21-1-2-3-513', 0x10000000, 'allow')); F = @(); N = 1 }
        @{ Case = 'GENERIC_WRITE carries no delete-child'; D = @(, @('S-1-5-32-545', 0x40000000, 'allow')); F = @(); N = 0 }
        @{ Case = 'a deny of add-file to Everyone cancels it'; D = @(@('S-1-5-32-545', 0x42, 'allow'), @('S-1-1-0', 0x2, 'deny')); F = @(); N = 0 }
        @{ Case = 'a deny to Domain Users leaves a grant to Users'; D = @(@('S-1-5-32-545', 0x42, 'allow'), @('S-1-5-21-1-2-3-513', 0x2, 'deny')); F = @(); N = 1 }
        @{ Case = 'Administrators do not count'; D = @(, @('S-1-5-32-544', 0x1F01FF, 'allow')); F = @(); N = 0 }
    ) {
        $mk = { param($x) @(foreach ($a in @($x)) { Ace $a[0] $a[1] $a[2] }) }
        $g = @(InModuleScope TCPK -Parameters @{ d = @(& $mk $D); f = @(& $mk $F) } { param($d, $f) Resolve-TcpkFileReplace -DirAces $d -FileAces $f | Where-Object { $_.ViaDir -or $_.ViaDelete } })
        $g.Count | Should -Be $N
    }
}

Describe 'Resolve-TcpkLowPrivAccess' {
    It 'maps GENERIC_WRITE to the rights of a <Object>' -TestCases @(@{ Object = 'file'; Mask = 0x120116 }, @{ Object = 'key'; Mask = 0x20006 }) {
        $r = InModuleScope TCPK -Parameters @{ a = @(Ace 'S-1-5-32-545' 0x40000000); o = $Object } { param($a, $o) Resolve-TcpkLowPrivAccess -Aces $a -ObjectType $o }
        $r.Count | Should -Be 1
        $r['S-1-5-32-545'].Own | Should -Be $Mask
    }
}

Describe 'Get-TcpkLoadTargetGrants from security descriptors' {
    BeforeAll {
        $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-plp-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Tmp -Force | Out-Null
        $script:Real = Join-Path $script:Tmp 'tp.dll'
        Set-Content -LiteralPath $script:Real -Value 'x'
        $script:CanSddl = $true
        try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
        # Stand-in for RawSecurityDescriptor where .NET does not have it, so the module's own
        # ACL code runs on any host. Reads '(type;flags;rights;;;sid)' ACEs.
        $script:FakeSd = {
            param([string]$Sddl)
            $sids = @{ BU = 'S-1-5-32-545'; WD = 'S-1-1-0'; BA = 'S-1-5-32-544' }
            $named = @{ FA = 0x1F01FF; GA = 0x10000000 }
            $aces = @(foreach ($m in [regex]::Matches($Sddl, '\(([AD]);([A-Z]*);([^;]*);;;([^)]+)\)')) {
                $type = 'AccessAllowed'; if ($m.Groups[1].Value -eq 'D') { $type = 'AccessDenied' }
                $mask = 0; if ($named.ContainsKey($m.Groups[3].Value)) { $mask = $named[$m.Groups[3].Value] } else { $mask = [Convert]::ToInt32($m.Groups[3].Value, 16) }
                $sid = $m.Groups[4].Value; if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
                $fl = 0; if (@([regex]::Matches($m.Groups[2].Value, '..') | ForEach-Object { $_.Value }) -contains 'IO') { $fl = 8 }
                [pscustomobject]@{ AceType = $type; AceFlags = $fl; AccessMask = $mask; SecurityIdentifier = [pscustomobject]@{ Value = $sid } }
            })
            [pscustomobject]@{ DiscretionaryAcl = $aces }
        }
        function Invoke-Ltg {
            param([string]$FileSddl, [string]$DirSddl, [string]$Target)
            InModuleScope TCPK -Parameters @{ f = $FileSddl; d = $DirSddl; t = $Target; real = $script:Real; can = $script:CanSddl; fake = $script:FakeSd } {
                param($f, $d, $t, $real, $can, $fake)
                $script:TT_F = $f; $script:TT_D = $d; $script:TT_R = $real; $script:TT_FAKE = $fake
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
                Mock Get-Acl { if ("$LiteralPath" -eq $script:TT_R) { [pscustomobject]@{ Sddl = $script:TT_F } } else { [pscustomobject]@{ Sddl = $script:TT_D } } }
                if (-not $can) {
                    # The cmdlet object, because the mock also answers to the cmdlet's full name.
                    $script:TT_NEW = Get-Command -Name New-Object -CommandType Cmdlet
                    Mock New-Object {
                        if ("$TypeName" -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return (& $script:TT_FAKE "$(@($ArgumentList)[0])") }
                        $o = & $script:TT_NEW @PesterBoundParameters
                        Write-Output -InputObject $o -NoEnumerate
                    }
                }
                Get-TcpkLoadTargetGrants -Target ([pscustomobject]@{ Status = 'resolved'; Path = $t })
            }
        }
        $script:RxFile = 'O:BAG:SYD:(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
    }
    AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

    It 'sees a file Domain Users can overwrite' {
        $r = Invoke-Ltg -FileSddl 'O:BAG:SYD:(A;;0x1301bf;;;S-1-5-21-1-2-3-513)' -DirSddl $script:RxFile -Target $script:Real
        $r.How | Should -Be 'overwrite'
        $r.Item | Should -Be 'file'
    }
    It 'sees a file Users can replace through the directory' {
        $r = Invoke-Ltg -FileSddl $script:RxFile -DirSddl 'O:BAG:SYD:(A;OICI;FA;;;BU)' -Target $script:Real
        $r.How | Should -Be 'replace-in-dir'
        $r.Object | Should -Be $script:Tmp
    }
    It 'ignores <Why>' -TestCases @(
        @{ Why = 'read-only ACLs'; F = '(A;;FA;;;BA)(A;;0x1200a9;;;BU)'; D = '(A;;FA;;;BA)(A;;0x1200a9;;;BU)' }
        @{ Why = 'the InheritOnly half of a split generic grant on the directory'; F = '(A;;0x1200a9;;;BU)'; D = '(A;OICIIO;GA;;;BU)(A;;0x1200a9;;;BU)' }
        @{ Why = 'add-file on the directory of a file that exists'; F = '(A;;0x1200a9;;;BU)'; D = '(A;;0x2;;;BU)' }
        @{ Why = 'DELETE on the file alone'; F = '(A;;0x1300a9;;;BU)'; D = '(A;;0x1200a9;;;BU)' }
        @{ Why = 'a write grant on the file that a deny cancels'; F = '(D;;0x2;;;WD)(A;;0x120116;;;BU)'; D = '(A;;0x1200a9;;;BU)' }
    ) {
        $r = Invoke-Ltg -FileSddl "O:BAG:SYD:$F" -DirSddl "O:BAG:SYD:$D" -Target $script:Real
        $r.State | Should -Be 'present'
        $r.AclOk | Should -BeTrue
        $r.How | Should -Be ''
    }
    It 'a missing file needs add-file on its directory: rights <M> -> "<How>"' -TestCases @(
        @{ M = '0x2'; How = 'create' }, @{ M = '0x4'; How = '' }
    ) {
        $r = Invoke-Ltg -FileSddl '' -DirSddl "O:BAG:SYD:(A;CI;$M;;;BU)" -Target (Join-Path $script:Tmp 'gone.dll')
        $r.State | Should -Be 'absent'
        $r.How | Should -Be $How
    }
    It 'finds a missing directory a standard user can create' {
        $r = Invoke-Ltg -FileSddl '' -DirSddl 'O:BAG:SYD:(A;CI;0x4;;;BU)' -Target (Join-Path (Join-Path $script:Tmp 'vendor') 'tp.dll')
        $r.State | Should -Be 'absent'
        $r.How | Should -Be 'create'
        $r.Object | Should -Be $script:Tmp
    }
}

Describe 'Rule IDs of Test-TcpkPersistenceLoadPoints' {
    It 'maps <Id> in every lookup table' -TestCases @(
        foreach ($x in 'winlogon-shell', 'winlogon-userinit', 'winlogon-taskman', 'winlogon-gina', 'lsa-package', 'time-provider', 'ssodl',
            'shared-task-scheduler', 'session-manager', 'value-target-writable', 'knowndlls-writable', 'persistence-unread') { @{ Id = "loadpoint.$x" } }
    ) {
        InModuleScope TCPK -Parameters @{ id = $Id } {
            param($id)
            @(Get-TcpkAttackTechnique -RuleId $id).Count | Should -BeGreaterThan 0
            Get-TcpkOwaspDa -RuleId $id | Should -Not -BeNullOrEmpty
            @(Get-TcpkCategoryList -RuleId $id).Count | Should -BeGreaterThan 0
            @($script:TcpkCvssRuleArchetype | Where-Object { $id -match $_.Rx }).Count | Should -BeGreaterThan 0
        }
    }
}
