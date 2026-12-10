#requires -Version 5.1
# _RegLoadPoint.ps1: raw registry values, both registry views, registry key write grants by
# SID and KEY access mask, and System32 tree twins by SHA256. Registry reads go through
# Read-TcpkRegKeyRaw / Read-TcpkRegKeySddl, which are mocked so the logic runs on any host.
# ACE-level grant logic is tested on plain ACE records; only real SDDL parsing is Windows-only.

BeforeDiscovery {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
    # RawSecurityDescriptor parses SDDL only on Windows.
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-rlp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) {
        Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'ConvertFrom-TcpkRegPath' {
    It 'parses <K>' -TestCases @(
        @{ K = 'HKLM\SOFTWARE\Classes\CLSID\{X}'; H = 'LocalMachine'; S = 'SOFTWARE\Classes\CLSID\{X}' }
        @{ K = 'HKLM:\SOFTWARE\Vendor'; H = 'LocalMachine'; S = 'SOFTWARE\Vendor' }
        @{ K = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet'; H = 'LocalMachine'; S = 'SYSTEM\CurrentControlSet' }
        @{ K = 'Microsoft.PowerShell.Core\Registry::HKEY_CURRENT_USER\Software\X'; H = 'CurrentUser'; S = 'Software\X' }
        @{ K = 'HKCR\MIME\Database\Content Type\text/html'; H = 'ClassesRoot'; S = 'MIME\Database\Content Type\text/html' }
        @{ K = 'HKLM'; H = 'LocalMachine'; S = '' }
    ) {
        $p = InModuleScope TCPK -Parameters @{ k = $K } { param($k) ConvertFrom-TcpkRegPath -Key $k }
        $p.Hive | Should -Be $H
        $p.SubKey | Should -Be $S
    }
    It 'rejects an unknown hive' {
        InModuleScope TCPK { ConvertFrom-TcpkRegPath -Key 'HKXX\Foo' } | Should -BeNullOrEmpty
    }
}

Describe 'Get-TcpkRegValueRaw' {
    It 'returns a REG_EXPAND_SZ value unexpanded with its kind' {
        $r = InModuleScope TCPK {
            Mock Read-TcpkRegKeyRaw {
                [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; Display = 'HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32'; View = $View
                    Values = @([pscustomobject]@{ Name = ''; Kind = 'ExpandString'; Value = '%ProgramFiles%\Vendor\x.dll' }); SubKeyNames = @(); Error = '' }
            }
            Get-TcpkRegValueRaw -Key 'HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32' -Name '(default)' -View '32'
        }
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeTrue
        $r.Kind | Should -Be 'ExpandString'
        $r.Value | Should -Be '%ProgramFiles%\Vendor\x.dll'
        $r.View | Should -Be '32'
    }
    It 'a missing value is a measured absence, not a failure' {
        $r = InModuleScope TCPK {
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; Display = 'HKLM\X'; View = '64'; Values = @(); SubKeyNames = @(); Error = '' } }
            Get-TcpkRegValueRaw -Key 'HKLM\X' -Name 'ServiceDll'
        }
        $r.Ok | Should -BeTrue
        $r.KeyExists | Should -BeTrue
        $r.Found | Should -BeFalse
    }
    It 'an unreadable key is Ok=$false' {
        $r = InModuleScope TCPK {
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; Display = 'HKLM\X'; View = '64'; Values = @(); SubKeyNames = @(); Error = 'access-denied' } }
            Get-TcpkRegValueRaw -Key 'HKLM\X' -Name 'ServiceDll'
        }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'access-denied'
    }
    It 'reads nothing off Windows' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Read-TcpkRegKeyRaw -Key 'HKLM\SOFTWARE' -View '64'
        }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'not-windows'
        $s = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Read-TcpkRegKeySddl -Key 'HKLM\SOFTWARE' -View '64'
        }
        $s.Ok | Should -BeFalse
    }
}

Describe 'Get-TcpkRegKeyBothViews' {
    BeforeAll {
        function Invoke-Both {
            param([hashtable]$ByView, [bool]$Os64 = $true)
            InModuleScope TCPK -Parameters @{ bv = $ByView; o = $Os64 } {
                param($bv, $o)
                $script:TT_BV = $bv
                $script:TT_O = $o
                Mock Test-TcpkDllResolveOs64 { $script:TT_O }
                Mock Read-TcpkRegKeyRaw {
                    $d = $script:TT_BV[$View]
                    [pscustomobject]@{ Ok = $d.Ok; Exists = $d.Exists; Key = $Key; Display = 'HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32'; View = $View
                        Values = @($d.Values); SubKeyNames = @(); Error = '' }
                }
                @(Get-TcpkRegKeyBothViews -Key 'HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32')
            }
        }
        $script:V = { param($val, $kind) [pscustomobject]@{ Name = ''; Kind = $kind; Value = $val } }
    }
    It 'merges identical views without bitness-dependent variables into one record' {
        $v = & $script:V 'C:\Vendor\x.dll' 'String'
        $r = Invoke-Both @{ '64' = @{ Ok = $true; Exists = $true; Values = @($v) }; '32' = @{ Ok = $true; Exists = $true; Values = @($v) } }
        $r.Count | Should -Be 1
        $r[0].View | Should -Be 'both'
        @($r[0].Bitnesses) | Should -Be @('64', '32')
    }
    It 'keeps identical raw text apart when it references %ProgramFiles%' {
        $v = & $script:V '%ProgramFiles%\Vendor\x.dll' 'ExpandString'
        $r = Invoke-Both @{ '64' = @{ Ok = $true; Exists = $true; Values = @($v) }; '32' = @{ Ok = $true; Exists = $true; Values = @($v) } }
        $r.Count | Should -Be 2
        ($r | ForEach-Object { $_.View }) | Should -Be @('64', '32')
        $r[0].BitnessDependent | Should -BeTrue
    }
    It 'returns both records when the views differ' {
        $r = Invoke-Both @{
            '64' = @{ Ok = $true; Exists = $true; Values = @((& $script:V 'C:\Vendor\x64.dll' 'String')) }
            '32' = @{ Ok = $true; Exists = $true; Values = @((& $script:V 'C:\Vendor\x86.dll' 'String')) }
        }
        $r.Count | Should -Be 2
        $r[1].Values[0].Value | Should -Be 'C:\Vendor\x86.dll'
        @($r[1].Bitnesses) | Should -Be @('32')
    }
    It 'a key present only in the 32-bit view is not merged away' {
        $r = Invoke-Both @{
            '64' = @{ Ok = $true; Exists = $false; Values = @() }
            '32' = @{ Ok = $true; Exists = $true; Values = @((& $script:V 'C:\Vendor\x86.dll' 'String')) }
        }
        $r.Count | Should -Be 2
        $r[0].Exists | Should -BeFalse
        $r[1].Exists | Should -BeTrue
    }
    It 'an unreadable view stays visible as Ok=$false' {
        $v = & $script:V 'C:\Vendor\x.dll' 'String'
        $r = Invoke-Both @{ '64' = @{ Ok = $true; Exists = $true; Values = @($v) }; '32' = @{ Ok = $false; Exists = $true; Values = @() } }
        $r.Count | Should -Be 2
        $r[1].Ok | Should -BeFalse
    }
    It 'reads one view on a 32-bit OS' {
        $v = & $script:V 'C:\Vendor\x.dll' 'String'
        $r = Invoke-Both @{ 'Default' = @{ Ok = $true; Exists = $true; Values = @($v) } } $false
        $r.Count | Should -Be 1
        $r[0].View | Should -Be 'single'
        @($r[0].Bitnesses) | Should -Be @('32')
    }
}

Describe 'Registry key write grants' {
    BeforeAll {
        $script:A = { param($t, $sid, $mask, $io) [pscustomobject]@{ Type = $t; Sid = $sid; Mask = $mask; InheritOnly = [bool]$io } }
        function Get-Grants {
            param([object[]]$Aces, [string]$Need = 'SetValue')
            InModuleScope TCPK -Parameters @{ a = $Aces; n = $Need } { param($a, $n) @(Resolve-TcpkKeyWriteGrants -Aces $a -Need $n) }
        }
    }
    It 'maps generic rights with the KEY mapping, not the file mapping' {
        InModuleScope TCPK { ConvertTo-TcpkKeySpecificMask 0x40000000 } | Should -Be 0x20006
        InModuleScope TCPK { ConvertTo-TcpkKeySpecificMask 0x10000000 } | Should -Be 0xF003F
        # FILE_GENERIC_WRITE would add FILE_WRITE_ATTRIBUTES (0x100); a key mapping must not.
        ((InModuleScope TCPK { ConvertTo-TcpkKeySpecificMask 0x40000000 }) -band 0x100) | Should -Be 0
    }
    It 'reports KEY_SET_VALUE granted to Users' {
        $g = Get-Grants @((& $script:A 'allow' 'S-1-5-32-545' 0x2 $false))
        $g.Count | Should -Be 1
        $g[0].Sid | Should -Be 'S-1-5-32-545'
        @($g[0].Rights) | Should -Contain 'SetValue'
    }
    It 'reports GENERIC_WRITE to Authenticated Users as SetValue and CreateSubKey' {
        $g = Get-Grants @((& $script:A 'allow' 'S-1-5-11' 0x40000000 $false)) 'Any'
        @($g[0].Rights) | Should -Be @('SetValue', 'CreateSubKey')
    }
    It 'counts Domain Users as low-privilege' {
        (Get-Grants @((& $script:A 'allow' 'S-1-5-21-1-2-3-513' 0x2 $false))).Count | Should -Be 1
    }
    It 'ignores a grant to Administrators or SYSTEM' {
        (Get-Grants @((& $script:A 'allow' 'S-1-5-32-544' 0xF003F $false), (& $script:A 'allow' 'S-1-5-18' 0xF003F $false))).Count | Should -Be 0
    }
    It 'ignores a read-only grant' {
        (Get-Grants @((& $script:A 'allow' 'S-1-5-32-545' 0x20019 $false)) 'Any').Count | Should -Be 0
    }
    It 'ignores an InheritOnly grant, which does not apply to the key itself' {
        (Get-Grants @((& $script:A 'allow' 'S-1-5-32-545' 0x40000000 $true)) 'Any').Count | Should -Be 0
    }
    It 'a deny to Everyone removes the right after mapping' {
        $aces = @((& $script:A 'allow' 'S-1-5-32-545' 0x40000000 $false), (& $script:A 'deny' 'S-1-1-0' 0x2 $false))
        (Get-Grants $aces 'SetValue').Count | Should -Be 0
        $any = Get-Grants $aces 'Any'
        @($any[0].Rights) | Should -Be @('CreateSubKey')
    }
    It 'a generic deny cancels a specific allow' {
        $aces = @((& $script:A 'allow' 'S-1-5-32-545' 0x6 $false), (& $script:A 'deny' 'S-1-5-32-545' 0x10000000 $false))
        (Get-Grants $aces 'Any').Count | Should -Be 0
    }
    It 'a deny to Domain Users does not cancel a grant to Users' {
        $aces = @((& $script:A 'allow' 'S-1-5-32-545' 0x2 $false), (& $script:A 'deny' 'S-1-5-21-1-2-3-513' 0x2 $false))
        (Get-Grants $aces).Count | Should -Be 1
    }
    It 'an InheritOnly deny does not cancel a grant on the key' {
        $aces = @((& $script:A 'allow' 'S-1-5-32-545' 0x2 $false), (& $script:A 'deny' 'S-1-1-0' 0x2 $true))
        (Get-Grants $aces).Count | Should -Be 1
    }
    It 'WRITE_DAC alone counts for any need' {
        $g = Get-Grants @((& $script:A 'allow' 'S-1-5-4' 0x40000 $false)) 'CreateSubKey'
        @($g[0].Rights) | Should -Be @('WriteDAC')
    }
    It 'NULL DACL means everyone has full access' {
        $l = InModuleScope TCPK { Get-TcpkKeyAceList -Sddl 'O:BAG:SYD:NO_ACCESS_CONTROL' }
        $l.Ok | Should -BeTrue
        (Get-Grants @($l.Aces) 'Any').Count | Should -Be 1
    }
    It 'an empty or section-less descriptor is not parsed as clean' {
        (InModuleScope TCPK { Get-TcpkKeyAceList -Sddl '' }).Ok | Should -BeFalse
        (InModuleScope TCPK { Get-TcpkKeyAceList -Sddl 'O:BAG:SY' }).Ok | Should -BeFalse
    }
}

Describe 'Get-TcpkKeyWriteGrants' {
    BeforeAll {
        function Invoke-Kwg {
            param([string]$Key, [hashtable]$Existing, [string]$Need = 'SetValue', [switch]$FailRead)
            InModuleScope TCPK -Parameters @{ k = $Key; ex = $Existing; n = $Need; f = [bool]$FailRead } {
                param($k, $ex, $n, $f)
                $script:TT_EX = $ex
                $script:TT_F = $f
                Mock Read-TcpkRegKeySddl {
                    if ($script:TT_F) { return [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; View = '64'; Sddl = ''; Error = 'access-denied' } }
                    if ($script:TT_EX.ContainsKey($Key)) { return [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = '64'; Sddl = $script:TT_EX[$Key]; Error = '' } }
                    [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; View = '64'; Sddl = ''; Error = '' }
                }
                # The SDDL text names a fixture; the parser is replaced so this runs off Windows.
                Mock Get-TcpkKeyAceList {
                    $aces = @()
                    if ($Sddl -eq 'users-create') { $aces = @([pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-545'; Mask = 0x4; InheritOnly = $false }) }
                    if ($Sddl -eq 'users-set') { $aces = @([pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-545'; Mask = 0x2; InheritOnly = $false }) }
                    if ($Sddl -eq 'bad') { return [pscustomobject]@{ Ok = $false; Aces = @() } }
                    [pscustomobject]@{ Ok = $true; Aces = $aces }
                }
                Get-TcpkKeyWriteGrants -Key $k -Need $n
            }
        }
    }
    It 'reads the key itself when it exists' {
        $r = Invoke-Kwg 'HKLM\SOFTWARE\Vendor\Plugin' @{ 'HKLM\SOFTWARE\Vendor\Plugin' = 'users-set' }
        $r.Ok | Should -BeTrue
        $r.AnchorIsKey | Should -BeTrue
        $r.Needed | Should -Be 'SetValue'
        $r.Grants[0] | Should -Match 'SetValue'
        $r.GrantRecords[0].Sid | Should -Be 'S-1-5-32-545'
    }
    It 'walks up to the nearest existing key and needs CreateSubKey there' {
        $r = Invoke-Kwg 'HKLM\SOFTWARE\Vendor\Missing\InprocServer32' @{ 'HKLM\SOFTWARE\Vendor' = 'users-create' }
        $r.Ok | Should -BeTrue
        $r.Anchor | Should -Be 'HKLM\SOFTWARE\Vendor'
        $r.AnchorIsKey | Should -BeFalse
        $r.Needed | Should -Be 'CreateSubKey'
        $r.Grants.Count | Should -Be 1
    }
    It 'SetValue on the parent does not make a missing key creatable' {
        $r = Invoke-Kwg 'HKLM\SOFTWARE\Vendor\Missing' @{ 'HKLM\SOFTWARE\Vendor' = 'users-set' }
        $r.Ok | Should -BeTrue
        $r.Grants.Count | Should -Be 0
    }
    It 'an unreadable descriptor is Ok=$false, never clean' {
        $r = Invoke-Kwg 'HKLM\SOFTWARE\Vendor' @{} -FailRead
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'access-denied'
    }
    It 'an unparsed descriptor is Ok=$false' {
        $r = Invoke-Kwg 'HKLM\SOFTWARE\Vendor' @{ 'HKLM\SOFTWARE\Vendor' = 'bad' }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'sddl-unparsed'
    }
    It 'parses real SDDL: explicit grant counts, inherit-only grant does not' -Skip:(-not $script:CanSddl) {
        $g = InModuleScope TCPK { Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Vendor' -Sddl 'O:BAG:SYD:(A;;KA;;;SY)(A;;KR;;;BU)(A;;0x2;;;BU)' }
        $g.Ok | Should -BeTrue
        $g.GrantRecords.Count | Should -Be 1
        @($g.GrantRecords[0].Rights) | Should -Contain 'SetValue'
        $n = InModuleScope TCPK { Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Vendor' -Sddl 'O:BAG:SYD:(A;;KA;;;SY)(A;;KR;;;BU)(A;CIIO;GA;;;BU)' }
        $n.Ok | Should -BeTrue
        $n.GrantRecords.Count | Should -Be 0
    }
    It 'parses real SDDL: a deny to Everyone cancels a Users grant' -Skip:(-not $script:CanSddl) {
        $g = InModuleScope TCPK { Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Vendor' -Sddl 'O:BAG:SYD:(D;;0x2;;;WD)(A;;0x2;;;BU)' }
        $g.Ok | Should -BeTrue
        $g.GrantRecords.Count | Should -Be 0
    }
}

Describe 'Find-TcpkTreeTwin' {
    BeforeAll {
        $script:Sys = Join-Path $script:Root 'sys'
        $script:Tree = Join-Path $script:Root 'tree'
        New-Item -ItemType Directory -Path $script:Sys, (Join-Path $script:Tree 'bin\sub') -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $script:Sys 'vendorlsa.dll'), [byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        [IO.File]::WriteAllBytes((Join-Path $script:Tree 'bin\sub\vendorlsa.dll'), [byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        [IO.File]::WriteAllBytes((Join-Path $script:Sys 'samesize.dll'), [byte[]](1, 2, 3, 4))
        [IO.File]::WriteAllBytes((Join-Path $script:Tree 'samesize.dll'), [byte[]](9, 9, 9, 9))
        [IO.File]::WriteAllBytes((Join-Path $script:Sys 'othersize.dll'), [byte[]](1, 2, 3, 4))
        [IO.File]::WriteAllBytes((Join-Path $script:Tree 'othersize.dll'), [byte[]](1, 2, 3))
        function Find-Twin {
            param([string]$Name, [string]$Root = $script:Tree)
            InModuleScope TCPK -Parameters @{ s = (Join-Path $script:Sys $Name); r = $Root } {
                param($s, $r)
                Clear-TcpkTreeTwinCache
                Find-TcpkTreeTwin -SystemPath $s -Root $r
            }
        }
    }
    It 'finds a byte-identical copy in the tree' {
        $r = Find-Twin 'vendorlsa.dll'
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeTrue
        $r.Reason | Should -Be 'sha256-match'
        $r.Twins.Count | Should -Be 1
        $r.Twins[0] | Should -BeLike '*vendorlsa.dll'
        $r.Sha256.Length | Should -Be 64
    }
    It 'a same-name same-size file with other content is not a twin' {
        $r = Find-Twin 'samesize.dll'
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeFalse
        $r.Reason | Should -Be 'no-hash-match'
    }
    It 'a same-name file of another size is not hashed' {
        $r = Find-Twin 'othersize.dll'
        $r.Found | Should -BeFalse
        $r.Reason | Should -Be 'no-same-name-same-size'
    }
    It 'a missing System32 file is a measured absence' {
        $r = Find-Twin 'absent.dll'
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeFalse
        $r.Reason | Should -Be 'system-file-missing'
    }
    It 'a missing root is Ok=$false' {
        $r = Find-Twin 'vendorlsa.dll' (Join-Path $script:Root 'nope')
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Be 'root-missing'
    }
}

Describe 'Live registry reads on Windows' {
    It 'reads windir from the machine environment unexpanded, as REG_EXPAND_SZ' -Skip:(-not $script:OnWindows) {
        $r = InModuleScope TCPK { Get-TcpkRegValueRaw -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'windir' }
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeTrue
        $r.Kind | Should -Be 'ExpandString'
        $r.Value | Should -Be '%SystemRoot%'
    }
    It 'sees a SYSTEM-hive key identically in both views' -Skip:(-not $script:OnWindows) {
        $r = @(InModuleScope TCPK { Get-TcpkRegKeyBothViews -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ValueName 'windir' })
        $r.Count | Should -Be 1
        $r[0].View | Should -BeIn @('both', 'single')
    }
    It 'reads a key descriptor and finds no standard-user write on CurrentVersion' -Skip:(-not $script:OnWindows) {
        $s = InModuleScope TCPK { Read-TcpkRegKeySddl -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
        $s.Ok | Should -BeTrue
        $s.Sddl | Should -Match 'D:'
        $g = InModuleScope TCPK { Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Need 'Any' }
        $g.Ok | Should -BeTrue
        $g.AnchorIsKey | Should -BeTrue
        $g.Grants.Count | Should -Be 0
    }
}
