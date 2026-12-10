#requires -Version 5.1
# Test-TcpkTypeLibHijack and _TypeLibReg.ps1 on a modelled host. See ComRegModel.ps1.

BeforeAll {
    Import-Module (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1') -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) 'ComRegModel.ps1')

    $script:Lib  = '{33333333-0000-0000-0000-000000000001}'
    $script:Own  = '{11111111-0000-0000-0000-000000000001}'
    $script:AppG = '{AAAAAAAA-0000-0000-0000-000000000001}'
    $script:Tlb  = "$($script:App)\acme.tlb"
    $script:Slot = "$($script:Cls)\TypeLib\$($script:Lib)\1.0\0\win64"
    $script:Open = 'C:\Acme Suite'              # below C:\, open to Authenticated Users

    function Invoke-Tl {
        param([hashtable]$Reg, [string[]]$Files = @(), [string]$Path = $script:App, [hashtable]$More = @{})
        Invoke-ComModel -Reg $Reg -Files $Files -Data @{ Path = $Path } @More -Call { @(Test-TcpkTypeLibHijack -Path $script:TT.Data.Path) }
    }
    function New-Lib($Value = $script:Tlb, [string]$Slot = '1.0\0\win64', [string]$Classes = $script:Cls) { @{ "$Classes\TypeLib\$($script:Lib)\$Slot" = @{ '' = $Value } } }
    # A class of the target that names the library, its server under -AppId.
    function New-User([hashtable]$AppId) {
        $r = New-ComClass -Clsid $script:Own -Server "`"$($script:App)\acmesrv.exe`"" -AppId $script:AppG -View '64' -More @{ TypeLib = @{ '' = $script:Lib } }
        if ($AppId) { $r["$($script:Cls)\AppID\$($script:AppG)"] = $AppId }
        return $r
    }
    function Census($Findings) { "$(@(Only $Findings 'comhijack.typelib-census')[0].Evidence)" }
}

Describe 'Registered value' {

    It 'reports a key a standard user can change' {
        $f = Invoke-Tl (New-Lib) -Files $script:Tlb -More @{ KeyAcl = @{ $script:Slot = (New-Ace 0x2) } }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-key-writable'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $script:Slot
        $f[0].Evidence | Should -Match 'slot=1\.0\\0\\win64; .*attribution=path; grants=.*loader-class=none-found'
    }

    It 'says nothing with the stock permissions of HKLM, or when only a subkey can be added' {
        Invoke-Tl (New-Lib) -Files $script:Tlb | Should -BeNullOrEmpty
        Invoke-Tl (New-Lib) -Files $script:Tlb -More @{ KeyAcl = @{ $script:Slot = (New-Ace 0x4) } } | Should -BeNullOrEmpty
    }

    It 'names the account of a server that uses the library and does not raise the severity for it' {
        $f = Invoke-Tl (Join-Reg (New-Lib) (New-User @{ RunAs = 'NT AUTHORITY\SYSTEM' })) -Files $script:Tlb -More @{ KeyAcl = @{ $script:Slot = (New-Ace 0x2) } }
        $h = (Only $f 'comhijack.typelib-key-writable')[0]
        $h.Severity | Should -Be 'MEDIUM'
        $h.Evidence | Should -Match 'attribution=class:\{11111111.*loader-class=system'
        $h.Evidence | Should -Not -Match 'boundary=true'
        $h.Description | Should -Match 'was not observed'
    }

    It 'reports a moniker of a library the target uses as a lead: <Value>' -ForEach @(
        @{ Value = 'script:C:\x\a.sct' }, @{ Value = 'https://example.test/a.sct' }, @{ Value = '"script:\\srv\share\a.sct"' }
    ) {
        $f = Invoke-Tl (Join-Reg (New-Lib $Value) (New-User @{}))
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-moniker'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        @($script:Opened | Where-Object { $_ -match 'sct' }) | Should -BeNullOrEmpty
    }

    It 'keeps a writable key and a moniker in it apart' {
        $f = Invoke-Tl (Join-Reg (New-Lib 'script:C:\x\a.sct') (New-User @{})) -More @{ KeyAcl = @{ $script:Slot = (New-Ace 0x2) } }
        @($f.RuleId | Sort-Object) -join ',' | Should -Be 'comhijack.typelib-key-writable,comhijack.typelib-moniker'
        @($f.Subject | Select-Object -Unique).Count | Should -Be 2
    }

    It 'ignores a moniker of a library nobody in the target names' {
        Invoke-Tl (New-Lib 'script:C:\Acme Suite\a.sct') | Should -BeNullOrEmpty
    }
}

Describe 'Library file' {

    It 'reports a file in the tree that a standard user can replace, as a lead' {
        $f = Invoke-Tl (New-Lib "$($script:Open)\acme.tlb") -Files "$($script:Open)\acme.tlb" -Path $script:Open
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-file-plantable'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'target-state=present; how=overwrite'
    }

    It 'reports a missing file a standard user can create, also when a DLL held the library: <Leaf>' -ForEach @(@{ Leaf = 'acme.tlb' }, @{ Leaf = 'acme.dll' }, @{ Leaf = 'acme.dll\2' }) {
        $dir = 'C:\ProgramData\Acme Suite'
        $f = Invoke-Tl (New-Lib "$dir\$Leaf") -Path $dir
        $f.Count | Should -Be 1
        $f[0].File | Should -Be "$dir\$($Leaf.Split('\')[0])"
        $f[0].Evidence | Should -Match 'target-state=absent; how=create; item=dir; plant-dir=C:\\ProgramData;'
    }

    It 'says nothing under the stock ACL of <Dir>' -ForEach @(
        @{ Dir = 'C:\Program Files\Acme Suite' }, @{ Dir = 'C:\ProgramData\Acme Suite' }, @{ Dir = 'C:\Windows\Temp\Acme Suite' }, @{ Dir = 'C:\Users\bob\Acme Suite' }, @{ Dir = 'C:\Windows\Acme Suite' }
    ) {
        Invoke-Tl (New-Lib "$Dir\acme.tlb") -Files "$Dir\acme.tlb" -Path $Dir | Should -BeNullOrEmpty
    }

    It 'leaves these out and counts them: <Name>' -ForEach @(
        @{ Name = 'library inside a program file'; Value = 'C:\Acme Suite\acme.dll\1'; Why = 'library inside a program file' }
        @{ Name = 'file outside the tree';         Value = 'C:\Tools\other.tlb';       Why = 'outside the audited tree' }
        @{ Name = 'share';                         Value = '\\srv\share\a.tlb';        Why = 'network path, not opened' }
        @{ Name = 'mapped drive';                  Value = 'S:\a.tlb';                 Why = 'network path, not opened' }
        @{ Name = 'per-user path';                 Value = '%LOCALAPPDATA%\a.tlb';     Why = 'can be resolved' }
    ) {
        $user = New-ComClass -Clsid $script:Own -Server "`"$($script:Open)\acmesrv.exe`"" -View '64' -More @{ TypeLib = @{ '' = $script:Lib } }
        $f = Invoke-Tl (Join-Reg (New-Lib $Value) $user) -Files 'C:\Acme Suite\acme.dll', 'C:\Tools\other.tlb' -Path $script:Open
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match $Why
        @($script:Opened | Where-Object { $_ -like '\\srv*' -or $_ -like 'S:*' }) | Should -BeNullOrEmpty
    }

    It 'ignores a library that only mentions the name of the target' {
        Invoke-Tl (New-Lib 'C:\Tools\Acme Suite\other.tlb') -Files 'C:\Tools\Acme Suite\other.tlb' -More @{ KeyAcl = @{ $script:Slot = (New-Ace 0x2) } } | Should -BeNullOrEmpty
    }
}

Describe 'Override in the hive of the scanning user' {

    It 'is a LOW lead when the value differs' {
        $f = Invoke-Tl (Join-Reg (New-Lib) (New-Lib 'C:\Users\bob\x.tlb' -Classes 'HKCU\Software\Classes')) -Files $script:Tlb
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-per-user'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'hive-user=S-1-5-21-1-2-3-1001'
    }

    It 'is not reported for <Name>' -ForEach @(
        @{ Name = 'another file of the target';  Machine = 'C:\Program Files\Acme Suite\acme.tlb'; User = 'C:\Program Files\Acme Suite\x64\acme.tlb' }
        @{ Name = 'the value HKLM has';          Machine = 'C:\Program Files\Common Files\acme.tlb'; User = 'c:\program files\common files\ACME.tlb' }
    ) {
        Invoke-Tl (Join-Reg (New-Lib $Machine) (New-User @{}) (New-Lib $User -Classes 'HKCU\Software\Classes')) -Files $script:Tlb, 'C:\Program Files\Common Files\acme.tlb' | Should -BeNullOrEmpty
    }
}

Describe 'Scope and host' {

    It 'does nothing off Windows' {
        $f = InModuleScope TCPK { Mock Assert-TcpkWindows { $false }; Mock Search-TcpkRegData { throw 'not reached' }; @(Test-TcpkTypeLibHijack -Path 'C:\x') }
        $f | Should -BeNullOrEmpty
    }

    It 'names what was refused: <Name>' -ForEach @(
        @{ Name = 'library key';     More = @{ Unread = 'HKLM\SOFTWARE\Classes\TypeLib\{33333333-0000-0000-0000-000000000001}\1.0' }; Want = '33333333' }
        @{ Name = 'value';           More = @{ Unread = 'HKLM\SOFTWARE\Classes\TypeLib\{33333333-0000-0000-0000-000000000001}\1.0\0\win64' }; Want = 'win64' }
        @{ Name = 'key permissions'; More = @{ AclUnread = 'HKLM\SOFTWARE\Classes\TypeLib\{33333333-0000-0000-0000-000000000001}\1.0\0\win64' }; Want = 'ACL of HKLM' }
        @{ Name = 'file ACL';        More = @{ Acl = @{ 'C:\Program Files\Acme Suite\acme.tlb' = 'unread' } }; Want = 'ACL of C:' }
        @{ Name = 'search';          More = @{ SearchFails = $true }; Want = 'search of HKLM\\SOFTWARE\\Classes\\TypeLib' }
    ) {
        $f = Invoke-Tl (Join-Reg (New-Lib) (New-User @{})) -Files $script:Tlb -More $More
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-unread'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Match $Want
    }

    It 'ties nothing to a system-wide directory' {
        $f = Invoke-Tl (New-Lib "$($script:Open)\acme.tlb") -Files "$($script:Open)\acme.tlb" -Path 'C:\'
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.typelib-unread'
    }

    It 'never reports HIGH or CRITICAL' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/OsIntegration/Test-TcpkTypeLibHijack.ps1'))
        $src | Should -Not -Match "-Severity '(HIGH|CRITICAL)'"
        $src | Should -Not -Match 'boundary=true'
    }
}

Describe 'Resolve-TcpkTypeLibValue' {

    It '<Raw> is <Form> <Path> index <Index>' -ForEach @(
        @{ Raw = 'C:\x\a.tlb';               Form = 'file';       Path = 'C:\x\a.tlb';        Index = '' }
        @{ Raw = '"C:\x y\a.tlb"';           Form = 'file';       Path = 'C:\x y\a.tlb';      Index = '' }
        @{ Raw = 'C:\x\a.dll\3';             Form = 'file';       Path = 'C:\x\a.dll';        Index = '3' }
        @{ Raw = 'C:\x\3';                   Form = 'file';       Path = 'C:\x\3';            Index = '' }
        @{ Raw = '%SystemRoot%\a.tlb';       Form = 'file';       Path = 'C:\Windows\a.tlb';  Index = ''; Kind = 'ExpandString' }
        @{ Raw = 'script:http://h/a.sct';    Form = 'moniker';    Path = '';                  Index = '' }
        @{ Raw = '\\srv\share\a.tlb';        Form = 'network';    Path = $null;               Index = '' }
        @{ Raw = '';                         Form = 'unresolved'; Path = $null;               Index = '' }
    ) {
        if (-not $Kind) { $Kind = 'String' }
        $r = Invoke-ComModel -Data @{ Raw = $Raw; Kind = $Kind } -Call { Resolve-TcpkTypeLibValue -Raw $script:TT.Data.Raw -Kind $script:TT.Data.Kind }
        $r.Form | Should -Be $Form
        $r.Index | Should -Be $Index
        if ($null -ne $Path) { "$($r.Target.Path)" | Should -Be $Path }
    }
}
