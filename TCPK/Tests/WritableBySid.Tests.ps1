#requires -Version 5.1
# Test-TcpkWritablePath and Test-TcpkLoadedModulePaths decide writability by SID and access
# mask, not by account name.
#
# The old name regex (Everyone|Authenticated Users|Users|INTERACTIVE) missed every non-English
# install, and matching 'Write' in the FileSystemRights string counted WriteAttributes as a
# write. The PATH check also skipped entries that do not exist, which hid the classic leftover
# PATH entry a standard user can create. Host state is mocked so this runs on any host.

BeforeDiscovery {
    # RawSecurityDescriptor is Windows-only in .NET; the SDDL cases need it to mean anything.
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
    # Drive-letter paths only split as paths where '\' is the separator.
    $script:IsWinPath = ([IO.Path]::DirectorySeparatorChar -eq '\')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-wsid-' + [guid]::NewGuid().ToString('N'))
    $script:App = Join-Path $script:Root 'app'
    $script:Tools = Join-Path $script:App 'tools'
    New-Item -ItemType Directory -Path $script:Tools -Force | Out-Null
    $script:Missing = Join-Path $script:App 'bin'
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) {
        Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Test-TcpkWritablePath' {
    BeforeAll {
        function Invoke-Wp {
            param([string]$MachinePath, [hashtable]$GrantsByDir, [string]$Target = $script:App)
            InModuleScope TCPK -Parameters @{ mp = $MachinePath; gb = $GrantsByDir; t = $Target } {
                param($mp, $gb, $t)
                $script:TT_MP = $mp; $script:TT_GB = $gb
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkPathVariable { if ($Target -eq 'Machine') { $script:TT_MP } else { '' } }
                Mock Get-TcpkPlantGrants {
                    $dir = [IO.Path]::GetDirectoryName($Path)
                    if ($script:TT_GB.ContainsKey($dir)) { return $script:TT_GB[$dir] }
                    [pscustomobject]@{ Ok = $true; Anchor = $dir; Needed = 'WriteData/AddFile'; Grants = @() }
                }
                @(Test-TcpkWritablePath -Path $t)
            }
        }
    }

    It 'reports a missing machine PATH entry a standard user can create' {
        $gb = @{ $script:Missing = [pscustomobject]@{ Ok = $true; Anchor = $script:App; Needed = 'AppendData/AddSubdirectory'; Grants = @('S-1-5-32-545 -> AppendData/AddSubdirectory') } }
        $r = Invoke-Wp -MachinePath "$($script:Missing);$($script:Tools)" -GrantsByDir $gb
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'Creatable system PATH directory \(missing\)'
        $r[0].Evidence | Should -Match 'missing; creatable under'
        $r[0].Severity | Should -Be 'HIGH'
    }

    It 'reports an existing entry from a SID grant whatever the account is called' {
        $gb = @{ $script:Tools = [pscustomobject]@{ Ok = $true; Anchor = $script:Tools; Needed = 'WriteData/AddFile'; Grants = @('VORDEFINIERT\Benutzer -> WriteData/AddFile') } }
        $r = Invoke-Wp -MachinePath $script:Tools -GrantsByDir $gb
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'Writable system PATH directory'
        $r[0].Evidence | Should -Match 'Benutzer'
    }

    It 'reports nothing when no low-privileged SID can add a file' {
        (Invoke-Wp -MachinePath "$($script:Missing);$($script:Tools)" -GrantsByDir @{}).Count | Should -Be 0
    }

    It 'names an entry whose ACL cannot be read instead of calling it clean or writable' {
        # Grants present but Ok=$false: only the Ok check keeps this out of the results.
        $gb = @{ $script:Tools = [pscustomobject]@{ Ok = $false; Anchor = $script:Tools; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') } }
        $r = @(Invoke-Wp -MachinePath $script:Tools -GrantsByDir $gb)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'path.not-evaluated'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Confidence | Should -Be 'Skipped'
        $r[0].Evidence.Contains("$($script:Tools) (system PATH)") | Should -BeTrue
    }

    It 'probes a drive-root PATH entry at the root, not the drive current directory' -Skip:(-not $script:IsWinPath) {
        $drive = $script:App.Substring(0, 3)
        $gb = @{ $drive = [pscustomobject]@{ Ok = $true; Anchor = $drive; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') } }
        $r = @(Invoke-Wp -MachinePath $drive -GrantsByDir $gb)
        $r.Count | Should -Be 1
        $r[0].File | Should -Be $drive
    }
}

Describe 'PATH entries that are not a directory of this machine' {
    BeforeAll {
        # -Mp, -Up: machine and user PATH. -Under: entries that are in the audited directory.
        function Invoke-Net {
            param([string]$Mp = '', [string]$Up = '', [string[]]$Under = @(), [string[]]$Link = @())
            InModuleScope TCPK -Parameters @{ mp = $Mp; up = $Up; un = $Under; lk = $Link; t = $script:App } {
                param($mp, $up, $un, $lk, $t)
                $script:TT = @{ MP = $mp; UP = $up; Un = $un; Lk = $lk; Opened = (New-Object 'System.Collections.Generic.List[string]') }
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkPathVariable { if ($Target -eq 'Machine') { $script:TT.MP } else { $script:TT.UP } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; Z = '\Device\LanmanRedirector\;Z:0000000000012345\filesrv\tools' } } }
                Mock Get-TcpkServiceDllRemoteLink { if ($script:TT.Lk -contains $Path) { [pscustomobject]@{ Path = '\\filesrv\x'; Locality = 'unc'; Server = 'filesrv'; Share = 'x' } } }
                Mock Test-TcpkPathUnderTarget { $script:TT.Un -contains $Value }
                Mock Get-TcpkPlantGrants { $script:TT.Opened.Add($Path); [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = ''; Grants = @() } }
                $script:TT.Tp = Get-Command Test-Path -CommandType Cmdlet
                Mock Test-Path { $script:TT.Opened.Add("$LiteralPath"); & $script:TT.Tp @PesterBoundParameters }
                Clear-TcpkLoaderContextCache -IncludeHost
                $r = @(Test-TcpkWritablePath -Path $t)
                Clear-TcpkLoaderContextCache -IncludeHost
                [pscustomobject]@{ F = $r; Opened = $script:TT.Opened.ToArray() }
            }
        }
    }

    It 'names an entry <Case> as ambient state and opens nothing' -ForEach @(
        @{ Case = 'on a share'; Dir = '\\filesrv\bin'; Class = 'unc' }
        @{ Case = 'on a WebDAV server'; Dir = '\\filesrv@SSL\DavWWWRoot\bin'; Class = 'webdav' }
        @{ Case = 'on a mapped drive'; Dir = 'Z:\bin'; Class = 'mapped-network' }
        @{ Case = 'that is a link to a share'; Dir = 'C:\LinkDir'; Class = 'local'; Link = $true }
    ) {
        $lk = @()
        if ($_.Link) { $lk = @($Dir) }
        $r = Invoke-Net -Mp $Dir -Link $lk
        $r.F.Count | Should -Be 1
        $r.F[0].RuleId | Should -Be 'path.network-entry'
        $r.F[0].Severity | Should -Be 'INFO'
        $r.F[0].Confidence | Should -Be 'Inferred'
        $r.F[0].Evidence.Contains("system PATH; locality=$Class; server=filesrv") | Should -BeTrue
        @($r.Opened | Where-Object { $_ -like "$Dir*" }).Count | Should -Be 0
    }
    It 'rates one in the audited directory MEDIUM and keeps it a lead' {
        $r = Invoke-Net -Up '\\filesrv\app\bin' -Under '\\filesrv\app\bin'
        $r.F[0].Severity | Should -Be 'MEDIUM'
        $r.F[0].Confidence | Should -Be 'Inferred'
        $r.F[0].Evidence | Should -Match '^user PATH;'
    }
    It 'names a system PATH entry on a missing drive, and none of the user PATH' {
        $r = Invoke-Net -Mp 'Q:\old\bin' -Up 'R:\mine'
        $r.F.Count | Should -Be 1
        $r.F[0].RuleId | Should -Be 'path.drive-missing'
        $r.F[0].Severity | Should -Be 'INFO'
        $r.F[0].Confidence | Should -Be 'Inferred'
        $r.F[0].Evidence | Should -Match 'drive=Q; drive-missing=true'
    }
    It 'does not give these rows the name the attack graph reads as a writable directory' {
        $r = Invoke-Net -Mp '\\filesrv\bin;Q:\old\bin'
        @($r.F | Where-Object { $_.RuleId -like 'path.writable*' }).Count | Should -Be 0
    }
    It 'leaves the Windows directory out, and only that one' {
        $saved = $env:SystemRoot
        try {
            $env:SystemRoot = 'C:\Windows'
            $r = Invoke-Net -Mp 'C:\Windows;C:\Windows\System32;C:\WINDOWS\System32\Wbem;C:\WindowsTools' -Link 'C:\Windows\System32', 'C:\WindowsTools'
        } finally { $env:SystemRoot = $saved }
        @($r.F | ForEach-Object { $_.File }) | Should -Be @('C:\WindowsTools')
    }
}

Describe 'The WindowsApps directory of the user' {
    It 'is ambient state, and the attack graph can still join it' {
        $base = Join-Path $script:Root 'local'
        $sink = Join-Path $base 'Microsoft\WindowsApps'
        New-Item -ItemType Directory -Path $sink -Force | Out-Null
        $saved = $env:LOCALAPPDATA
        try {
            $env:LOCALAPPDATA = $base
            $r = @(InModuleScope TCPK -Parameters @{ s = $sink; t = $script:App } {
                param($s, $t)
                $script:TT_S = $s
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkPathVariable { if ($Target -eq 'User') { $script:TT_S } else { '' } }
                Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = ''; Grants = @() } }
                Test-TcpkWritablePath -Path $t
            })
        } finally { $env:LOCALAPPDATA = $saved }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'path.writable-entry'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].AttributionBasis | Should -Not -BeLike 'established*'
        $r[0].Evidence | Should -Match 'sink=user-profile'
        $r[0].File | Should -Be $sink
        $r[0].File = 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps'
        $g = @(InModuleScope TCPK -Parameters @{ w = $r[0] } {
            param($w)
            $probe = New-TcpkFinding -Module 'x' -RuleId 'dll-search.name-not-found' -Severity 'HIGH' -Title 'x' -File 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps\foo.dll' -Evidence 'PID=42 status=0xC0000034'
            $sys = New-TcpkFinding -Module 'x' -RuleId 'process.running-as-system' -Severity 'INFO' -Title 'x' -File 'svc.exe (PID 42)' -Evidence 'image=C:\App\svc.exe'
            @($probe, $w, $sys) | Get-TcpkAttackGraph
        })
        @($g | Where-Object { $_.RuleId -like 'attackgraph.dll-plant*' }).Count | Should -Be 1
    }
}

Describe 'The PATH of this machine and an unpacked target' {
    It 'have nothing to do with each other' {
        $gb = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = ''; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
        $r = foreach ($bar in '', 'copy') {
            $n = InModuleScope TCPK -Parameters @{ b = $bar; g = $gb; t = $script:App; d = $script:Root } {
                param($b, $g, $t, $d)
                $script:TT = @{ B = $b; G = $g; D = $d }
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkDllDirBar { $script:TT.B }
                Mock Get-TcpkPathVariable { if ($Target -eq 'Machine') { $script:TT.D } else { '' } }
                Mock Get-TcpkPlantGrants { $script:TT.G }
                @(Test-TcpkWritablePath -Path $t).Count
            }
            $n
        }
        $r | Should -Be @(1, 0)
    }
}

Describe 'Get-TcpkItemWriteGrants' {
    BeforeAll {
        function Invoke-Iwg {
            param([string]$Sddl, [switch]$Throw)
            InModuleScope TCPK -Parameters @{ sd = $Sddl; th = [bool]$Throw } {
                param($sd, $th)
                $script:TT_SD = $sd; $script:TT_TH = $th
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                    function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
                }
                Mock Get-Acl { if ($script:TT_TH) { throw 'denied' }; [pscustomobject]@{ Sddl = $script:TT_SD } }
                Get-TcpkItemWriteGrants -Path 'C:\Acme\app.dll'
            }
        }
    }

    It 'asks the plant check for a child path of a directory' {
        $r = InModuleScope TCPK {
            $script:TT_P = ''
            Mock Get-TcpkPlantGrants { $script:TT_P = $Path; [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @('S-1-5-11 -> WriteData/AddFile') } }
            $g = Get-TcpkItemWriteGrants -Path 'C:\Acme\data' -Directory
            [pscustomobject]@{ G = $g; P = $script:TT_P }
        }
        $r.G.Item | Should -Be 'dir'
        $r.G.Grants | Should -Be @('S-1-5-11 -> WriteData/AddFile')
        $r.P | Should -BeLike 'C:\Acme\data*tcpk-plant-probe.dll'
    }

    It 'reports a file Users can overwrite' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Iwg -Sddl 'O:BAG:SYD:(A;;0x120116;;;BU)'
        $r.Ok | Should -BeTrue
        $r.Item | Should -Be 'file'
        $r.Grants[0] | Should -Match 'WriteData'
    }

    It 'reports a WriteDAC-only grant, which the old string match missed' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Iwg -Sddl 'O:BAG:SYD:(A;;0x40000;;;BU)'
        $r.Grants[0] | Should -Match 'WriteDAC'
    }

    It 'does not count WriteAttributes' -Skip:(-not $script:CanSddl) {
        (Invoke-Iwg -Sddl 'O:BAG:SYD:(A;;0x1201a9;;;BU)').Grants.Count | Should -Be 0
    }

    It 'drops a right denied to Everyone' -Skip:(-not $script:CanSddl) {
        (Invoke-Iwg -Sddl 'O:BAG:SYD:(D;;0x2;;;WD)(A;;0x120116;;;BU)').Grants.Count | Should -Be 0
    }

    It 'returns Ok=$false when the ACL cannot be read' {
        $r = Invoke-Iwg -Throw
        $r.Ok | Should -BeFalse
        $r.Grants.Count | Should -Be 0
    }
}

Describe 'Install-dir, folder and ProgramData ACL checks' {
    BeforeAll {
        $script:Inst = Join-Path $script:Root 'inst'
        New-Item -ItemType Directory -Path (Join-Path $script:Inst 'plugins') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Inst 'app.dll') -Value 'x'
        $script:Pd = Join-Path $script:Root 'pd'
        New-Item -ItemType Directory -Path (Join-Path $script:Pd 'AcmeVendor') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $script:Pd 'Other') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $script:Pd 'ZetaData') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Pd 'ZetaData\settings.dat') -Value 'x'

        # -Map: leaf name -> Get-TcpkItemWriteGrants result
        function Invoke-Acl {
            param([string]$Check, [hashtable]$Map, [hashtable]$Arguments, [hashtable]$FileMap = @{})
            InModuleScope TCPK -Parameters @{ c = $Check; m = $Map; a = $Arguments; fm = $FileMap } {
                param($c, $m, $a, $fm)
                $script:TT_M = $m; $script:TT_FM = $fm
                Mock Assert-TcpkWindows { $true }
                # Who runs the files, and the directories above the fixture: InstallTreeAcl.Tests.ps1.
                Mock Get-TcpkAclFileUse { [pscustomobject]@{ Path = $Path; Role = $Role; Sure = @(); Lead = @(); Refused = @(); HostToken = 'services:evaluated'; Complete = $true } }
                Mock Find-TcpkSwappableDir { }
                Mock Get-TcpkInheritedFileWriteGrants {
                    $leaf = Split-Path $Path -Leaf
                    if ($script:TT_FM.ContainsKey($leaf)) { return $script:TT_FM[$leaf] }
                    [pscustomobject]@{ Ok = $true; Grants = @() }
                }
                Mock Get-TcpkItemWriteGrants {
                    $leaf = Split-Path $Path -Leaf
                    if ($script:TT_M.ContainsKey($leaf)) { return $script:TT_M[$leaf] }
                    $item = if ($Directory) { 'dir' } else { 'file' }
                    [pscustomobject]@{ Ok = $true; Item = $item; Grants = @() }
                }
                @(& $c @a)
            }
        }
        $script:DirW  = [pscustomobject]@{ Ok = $true; Item = 'dir'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
        $script:FileW = [pscustomobject]@{ Ok = $true; Item = 'file'; Grants = @('BUILTIN\Users -> WriteData') }
        $script:Fail  = [pscustomobject]@{ Ok = $false; Item = 'dir'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    }

    It '<Check> marks a writable directory item=dir and a writable file item=file' -ForEach @(
        @{ Check = 'Test-TcpkInstallDirAcl'; Rule = 'install-dir.user-writable' }
        @{ Check = 'Test-TcpkFolderAcls'; Rule = 'acl.user-writable' }
    ) {
        $r = Invoke-Acl -Check $Check -Map @{ 'plugins' = $script:DirW; 'app.dll' = $script:FileW } -Arguments @{ Path = $script:Inst }
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.RuleId -eq $Rule }).Count | Should -Be 2
        (@($r | Where-Object { $_.File -like '*plugins' }))[0].Evidence | Should -Be 'item=dir; BUILTIN\Users -> WriteData/AddFile'
        (@($r | Where-Object { $_.File -like '*app.dll' }))[0].Evidence | Should -Match '^item=file; '
    }

    It '<Check> measures the walk root itself' -ForEach @(
        @{ Check = 'Test-TcpkInstallDirAcl'; Rule = 'install-dir.user-writable' }
        @{ Check = 'Test-TcpkFolderAcls'; Rule = 'acl.user-writable' }
    ) {
        $r = @(Invoke-Acl -Check $Check -Map @{ 'inst' = $script:DirW } -Arguments @{ Path = $script:Inst })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be $Rule
        $r[0].File | Should -Be (Get-Item -LiteralPath $script:Inst).FullName
        $r[0].Evidence | Should -Match '^item=dir; '
    }

    It '<Check> measures a single-file target and its directory, nothing else' -ForEach @(
        @{ Check = 'Test-TcpkInstallDirAcl'; Rule = 'install-dir.user-writable' }
        @{ Check = 'Test-TcpkFolderAcls'; Rule = 'acl.user-writable' }
    ) {
        $file = Join-Path $script:Inst 'app.dll'
        $r = @(Invoke-Acl -Check $Check -Map @{ 'inst' = $script:DirW; 'app.dll' = $script:FileW; 'plugins' = $script:DirW } -Arguments @{ Path = $file })
        $r.Count | Should -Be 2 -Because 'plugins is beside the target, not part of it'
        (@($r | Where-Object { $_.Evidence -like 'item=dir;*' }))[0].File | Should -Be (Get-Item -LiteralPath $script:Inst).FullName
        (@($r | Where-Object { $_.Evidence -like 'item=file;*' }))[0].File | Should -Be (Get-Item -LiteralPath $file).FullName
    }

    It '<Check> reports nothing without a low-privilege grant and names an unreadable ACL' -ForEach @(
        @{ Check = 'Test-TcpkInstallDirAcl' }
        @{ Check = 'Test-TcpkFolderAcls' }
    ) {
        (Invoke-Acl -Check $Check -Map @{} -Arguments @{ Path = $script:Inst }).Count | Should -Be 0
        $r = @(Invoke-Acl -Check $Check -Map @{ 'plugins' = $script:Fail } -Arguments @{ Path = $script:Inst })
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $($r[0].Severity) $($r[0].Confidence)" | Should -Be 'acl.not-evaluated INFO Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of *plugins'
    }

    It 'Test-TcpkProgramDataAcls reports a matching vendor directory a standard user can add a file to' {
        $saved = $env:ProgramData; $savedDrv = $env:SystemDrive
        try {
            $env:ProgramData = $script:Pd
            $env:SystemDrive = $script:Pd   # no Users\Public under it
            $r = Invoke-Acl -Check 'Test-TcpkProgramDataAcls' -Map @{ 'AcmeVendor' = $script:DirW; 'Other' = $script:DirW } -Arguments @{ NameLike = @('AcmeVendor') }
        } finally { $env:ProgramData = $saved; $env:SystemDrive = $savedDrv }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'acl.programdata-user-writable'
        $r[0].Evidence | Should -Match '^item=dir; '
    }

    It 'Test-TcpkProgramDataAcls reports item=files HIGH when a file there is measured writable' {
        $saved = $env:ProgramData; $savedDrv = $env:SystemDrive
        try {
            $env:ProgramData = $script:Pd
            $env:SystemDrive = $script:Pd
            $fm = @{ 'ZetaData' = [pscustomobject]@{ Ok = $true; Grants = @('BUILTIN\Users -> WriteData (inherited by files)') } }
            $r = Invoke-Acl -Check 'Test-TcpkProgramDataAcls' -Map @{ 'settings.dat' = $script:FileW } -FileMap $fm -Arguments @{ NameLike = @('ZetaData') }
        } finally { $env:ProgramData = $saved; $env:SystemDrive = $savedDrv }
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match '^item=files; '
        $r[0].Evidence | Should -BeLike '*writable-files=*settings.dat'
        $r[0].Title | Should -Match '^Files in app data dir are user-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
    }

    It 'Test-TcpkProgramDataAcls reports item=files as a MEDIUM lead when no file there is writable' {
        $saved = $env:ProgramData; $savedDrv = $env:SystemDrive
        try {
            $env:ProgramData = $script:Pd
            $env:SystemDrive = $script:Pd
            $fm = @{ 'ZetaData' = [pscustomobject]@{ Ok = $true; Grants = @('BUILTIN\Users -> WriteData (inherited by files)') } }
            # settings.dat has its own descriptor: no grant.
            $r = Invoke-Acl -Check 'Test-TcpkProgramDataAcls' -Map @{} -FileMap $fm -Arguments @{ NameLike = @('ZetaData') }
            $fmE = @{ 'AcmeVendor' = $fm['ZetaData'] }
            $rE = Invoke-Acl -Check 'Test-TcpkProgramDataAcls' -Map @{} -FileMap $fmE -Arguments @{ NameLike = @('AcmeVendor') }
        } finally { $env:ProgramData = $saved; $env:SystemDrive = $savedDrv }
        foreach ($x in @($r[0], $rE[0])) {
            $x.Evidence | Should -BeLike 'item=files; *writable-files=none-found'
            $x.Severity | Should -Be 'MEDIUM'
            $x.Confidence | Should -Be 'Inferred'
            $x.Title | Should -Match '^Files created in app data dir inherit user write'
        }
    }

    It 'Test-TcpkProgramDataAcls names an unreadable ACL' {
        $saved = $env:ProgramData; $savedDrv = $env:SystemDrive
        try {
            $env:ProgramData = $script:Pd
            $env:SystemDrive = $script:Pd   # no Users\Public under it
            $r = @(Invoke-Acl -Check 'Test-TcpkProgramDataAcls' -Map @{ 'AcmeVendor' = $script:Fail } -Arguments @{ NameLike = @('AcmeVendor') })
        } finally { $env:ProgramData = $saved; $env:SystemDrive = $savedDrv }
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $($r[0].Severity) $($r[0].Confidence)" | Should -Be 'acl.programdata-not-evaluated INFO Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of *AcmeVendor'
    }
}

Describe 'Test-TcpkLoadedModulePaths' {
    BeforeAll {
        function Invoke-Lm {
            param([string]$FileSddl, $DirGrants)
            InModuleScope TCPK -Parameters @{ sd = $FileSddl; dg = $DirGrants } {
                param($sd, $dg)
                $script:TT_SD = $sd; $script:TT_DG = $dg
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkProcess {
                    [pscustomobject]@{
                        Name = 'acme'; Id = 4242
                        MainModule = [pscustomobject]@{ FileName = 'C:\Acme\acme.exe' }
                        Modules = @([pscustomobject]@{ FileName = 'C:\Acme\lib\core.dll' })
                    }
                }
                # Get-Acl is Windows-only; give Pester something to mock elsewhere.
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                    function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
                }
                Mock Get-Acl { [pscustomobject]@{ Sddl = $script:TT_SD } }
                Mock Get-TcpkPlantGrants { $script:TT_DG }
                @(Test-TcpkLoadedModulePaths -ProcessName 'acme' | Where-Object { $_.RuleId -eq 'loaded.non-system-path' })
            }
        }
        $script:NoDir = [pscustomobject]@{ Ok = $true; Anchor = 'C:\Acme\lib'; Needed = 'WriteData/AddFile'; Grants = @() }
    }

    It 'reports a module a low-privileged SID can overwrite' -Skip:(-not $script:CanSddl) {
        # BUILTIN\Users (BU) with FILE_GENERIC_WRITE, which carries WriteData
        $r = Invoke-Lm -FileSddl 'O:BAG:SYD:(A;;0x120116;;;BU)' -DirGrants $script:NoDir
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'file-writable=True'
        $r[0].Evidence | Should -Match 'file-writable-by='
    }

    It 'does not count WriteAttributes as a write' -Skip:(-not $script:CanSddl) {
        # read + execute + FILE_WRITE_ATTRIBUTES (0x100) for Users: the old 'Write' regex matched this
        $r = Invoke-Lm -FileSddl 'O:BAG:SYD:(A;;0x1201a9;;;BU)' -DirGrants $script:NoDir
        $r.Count | Should -Be 0
    }

    It 'ignores a grant to an administrator SID' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Lm -FileSddl 'O:BAG:SYD:(A;;FA;;;BA)(A;;FA;;;SY)' -DirGrants $script:NoDir
        $r.Count | Should -Be 0
    }

    It 'reports a plantable directory from the SID-based directory check' {
        $dg = [pscustomobject]@{ Ok = $true; Anchor = 'C:\Acme\lib'; Needed = 'WriteData/AddFile'; Grants = @('S-1-5-11 -> WriteData/AddFile') }
        $r = Invoke-Lm -FileSddl 'O:BAG:SYD:(A;;FA;;;BA)' -DirGrants $dg
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'dir-writable=True'
        $r[0].Evidence | Should -Match 'dir-writable-by=S-1-5-11'
    }
}

Describe 'Low-privilege SID predicates' {
    It 'treats <Sid> as low-privilege=<Low> and standard-user=<Std>' -ForEach @(
        @{ Sid = 'S-1-5-32-545'; Low = $true; Std = $true }
        # A deny to Domain Users does not reach a local account or a user of another domain.
        @{ Sid = 'S-1-5-21-111-222-333-513'; Low = $true; Std = $false }
        @{ Sid = 'S-1-5-21-111-222-333-512'; Low = $false; Std = $false }
        @{ Sid = 'S-1-5-32-546'; Low = $true; Std = $false }
        @{ Sid = 'S-1-5-32-544'; Low = $false; Std = $false }
    ) {
        $r = InModuleScope TCPK -Parameters @{ s = $Sid } { param($s) @((Test-TcpkLowPrivSid $s), (Test-TcpkStandardUserSid $s)) }
        $r[0] | Should -Be $Low
        $r[1] | Should -Be $Std
    }
}

Describe 'Get-TcpkInheritedFileWriteGrants' {
    BeforeAll {
        # ACEs as Get-Acl returns them; IdentityReference translates to the SID given.
        # InheritanceFlags: ContainerInherit = 1, ObjectInherit = 2.
        function Invoke-Ifw {
            param([object[]]$Aces)
            InModuleScope TCPK -Parameters @{ aces = $Aces } {
                param($aces)
                $script:TT_Aces = @(foreach ($x in $aces) {
                    $idr = [pscustomobject]@{ Value = $x.Name; S = $x.Sid }
                    $idr | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) [pscustomobject]@{ Value = $this.S } }
                    [pscustomobject]@{ AccessControlType = $x.Type; IdentityReference = $idr; FileSystemRights = $x.Mask; InheritanceFlags = $x.Inh; PropagationFlags = $x.Prop }
                })
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                    function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
                }
                Mock Get-Acl { [pscustomobject]@{ Access = $script:TT_Aces } }
                Get-TcpkInheritedFileWriteGrants -Path 'C:\ProgramData\Acme'
            }
        }
        $script:UsersRx = @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1200a9; Inh = 3; Prop = 0 }
    }

    It 'reports an object-inherit write grant to Users that is InheritOnly on the directory' {
        $r = Invoke-Ifw @($script:UsersRx, @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1301bf; Inh = 2; Prop = 2 })
        $r.Ok | Should -BeTrue
        $r.Grants.Count | Should -Be 1
        $r.Grants[0] | Should -Match 'WriteData'
    }

    It 'ignores a container-only grant, which files do not inherit' {
        (Invoke-Ifw @($script:UsersRx, @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x116; Inh = 1; Prop = 0 })).Grants.Count | Should -Be 0
    }

    It 'drops the right when an object-inherit deny to Everyone covers it' {
        $r = Invoke-Ifw @(
            @{ Type = 'Deny'; Name = 'Everyone'; Sid = 'S-1-1-0'; Mask = 0x2; Inh = 2; Prop = 2 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x2; Inh = 2; Prop = 2 }
        )
        $r.Grants.Count | Should -Be 0
    }

    # A file inherits GENERIC_WRITE as FILE_GENERIC_WRITE (0x120116); a Deny Write (0x116)
    # before it leaves no write bit. Compared raw, the generic bit was never denied.
    It 'maps a generic allow before applying a specific deny' {
        $r = Invoke-Ifw @(
            @{ Type = 'Deny'; Name = 'Everyone'; Sid = 'S-1-1-0'; Mask = 0x116; Inh = 3; Prop = 0 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x40000000; Inh = 3; Prop = 2 }
        )
        $r.Grants.Count | Should -Be 0
    }

    It 'maps a generic deny before testing a specific allow' {
        $r = Invoke-Ifw @(
            @{ Type = 'Deny'; Name = 'Everyone'; Sid = 'S-1-1-0'; Mask = 0x40000000; Inh = 2; Prop = 2 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1301bf; Inh = 2; Prop = 2 }
        )
        $r.Grants.Count | Should -Be 0
    }

    It 'reports a generic grant as the specific rights it carries' {
        $r = Invoke-Ifw @(@{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x10000000; Inh = 3; Prop = 2 })
        $r.Grants.Count | Should -Be 1
        $r.Grants[0] | Should -Be 'BUILTIN\Users -> WriteData,WriteDAC,WriteOwner (inherited by files)'
    }

    It 'ignores a write grant to an administrator SID' {
        (Invoke-Ifw @(@{ Type = 'Allow'; Name = 'BUILTIN\Administrators'; Sid = 'S-1-5-32-544'; Mask = 0x1f01ff; Inh = 3; Prop = 0 })).Grants.Count | Should -Be 0
    }
}

Describe 'ConvertTo-TcpkFileSpecificMask' {
    It 'maps <In> to <Out>' -ForEach @(
        @{ In = 0x10000000; Out = 0x001F01FF }
        @{ In = 0x40000000; Out = 0x00120116 }
        @{ In = 0x001301BF; Out = 0x001301BF }
        @{ In = [int]0x80000000; Out = 0 }
    ) {
        (InModuleScope TCPK -Parameters @{ m = $In } { param($m) ConvertTo-TcpkFileSpecificMask $m }) | Should -Be $Out
    }
}

Describe 'Get-TcpkPlantGrants deny and takeover rules' {
    BeforeAll {
        $script:PgDir = Join-Path $script:Root 'pg'
        New-Item -ItemType Directory -Path $script:PgDir -Force | Out-Null
        function Invoke-Pg {
            param([string]$Sddl, [object[]]$Aces)
            InModuleScope TCPK -Parameters @{ sd = $Sddl; aces = $Aces; d = $script:PgDir } {
                param($sd, $aces, $d)
                $script:TT_SD = $sd
                $script:TT_Aces = @(foreach ($x in $aces) {
                    $idr = [pscustomobject]@{ Value = $x.Name; S = $x.Sid }
                    $idr | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) [pscustomobject]@{ Value = $this.S } }
                    [pscustomobject]@{ AccessControlType = $x.Type; IdentityReference = $idr; FileSystemRights = $x.Mask; InheritanceFlags = 3; PropagationFlags = $x.Prop }
                })
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                    function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
                }
                Mock Get-Acl { [pscustomobject]@{ Sddl = $script:TT_SD; Access = $script:TT_Aces } }
                Get-TcpkPlantGrants -Path (Join-Path $d 'tcpk-plant-probe.dll')
            }
        }
        $script:UsersModify = @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1301bf; Prop = 0 }
    }

    It 'applies a deny to Everyone to a grant that names Users' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Pg 'O:BAG:SYD:(D;;0x2;;;WD)(A;OICI;0x1301bf;;;BU)' @(
            @{ Type = 'Deny'; Name = 'Everyone'; Sid = 'S-1-1-0'; Mask = 0x2; Prop = 0 }, $script:UsersModify)
        $r.Grants.Count | Should -Be 0
    }

    It 'ignores an InheritOnly deny, which does not apply to the directory itself' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Pg 'O:BAG:SYD:(D;OIIO;0x2;;;BU)(A;OICI;0x1301bf;;;BU)' @(
            @{ Type = 'Deny'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x2; Prop = 2 }, $script:UsersModify)
        $r.Grants.Count | Should -Be 1
    }

    It 'counts a WriteDAC-only grant as plantable' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Pg 'O:BAG:SYD:(A;;0x1200a9;;;BU)(A;;0x40000;;;BU)' @(
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1200a9; Prop = 0 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x40000; Prop = 0 })
        $r.Grants.Count | Should -Be 1
        $r.Grants[0] | Should -Match 'WriteDAC'
    }

    # Windows splits an inheritable GR|GW|GX grant into a mapped effective ACE and an
    # InheritOnly ACE keeping the generic bits. The InheritOnly half does not apply to the
    # folder, so it must not survive the deny that blocks the effective half.
    It 'judges InheritOnly per ACE, not per SID' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Pg 'O:BAG:SYD:(D;;0x116;;;WD)(A;;0x1201bf;;;BU)(A;OICIIO;GXGWGR;;;BU)' @(
            @{ Type = 'Deny'; Name = 'Everyone'; Sid = 'S-1-1-0'; Mask = 0x116; Prop = 0 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0x1201bf; Prop = 0 },
            @{ Type = 'Allow'; Name = 'BUILTIN\Users'; Sid = 'S-1-5-32-545'; Mask = 0xE0000000; Prop = 2 })
        $r.Grants.Count | Should -Be 0
        $r2 = Invoke-Pg 'O:BAG:SYD:(D;;0x116;;;WD)(A;;0x1301bf;;;BU)(A;OICIIO;FA;;;BU)' @()
        $r2.Grants.Count | Should -Be 0
    }

    It 'does not apply a deny to Domain Users to a grant to Users' -Skip:(-not $script:CanSddl) {
        $r = Invoke-Pg 'O:BAG:SYD:(D;;0x116;;;S-1-5-21-111-222-333-513)(A;OICI;0x1301bf;;;BU)' @()
        $r.Grants.Count | Should -Be 1
    }

    It 'counts a write grant to Domain Users' -Skip:(-not $script:CanSddl) {
        $du = 'S-1-5-21-111-222-333-513'
        $r = Invoke-Pg "O:BAG:SYD:(A;OICI;0x1301bf;;;$du)" @(
            @{ Type = 'Allow'; Name = 'CONTOSO\Domain Users'; Sid = $du; Mask = 0x1301bf; Prop = 0 })
        $r.Grants.Count | Should -Be 1
    }
}
