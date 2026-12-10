#requires -Version 5.1
# Test-TcpkOfficeAddins and the value parsers in _OfficeAddin.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')

    $script:App = 'C:\Program Files\Acme'
    $script:Dll = 'C:\Program Files\Acme\addin.dll'
    $script:Clsid = '{11111111-2222-3333-4444-555555555555}'
    $script:Exe = 'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE'
    $script:Xl = 'C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE'
    $script:AppPaths = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
    $script:Wr = @(Ace $script:Users 0x2)

    # An installed Office plus the keys of the case.
    function Invoke-Oa {
        param([hashtable]$Reg, [string[]]$Files = @($script:Dll), [hashtable]$Acl = @{}, [string[]]$Unread = @(), [string]$Office = '64', [string]$Path = $script:App, [bool]$Os64 = $true)
        $r = @{} + $Reg
        $fl = @($Files)
        $pe = @{}
        if ($Office) {
            $r["$($script:AppPaths)\outlook.exe"] = [ordered]@{ '' = @('String', $script:Exe) }
            $r["$($script:AppPaths)\excel.exe"] = [ordered]@{ '' = @('String', $script:Xl) }
            $fl += @($script:Exe, $script:Xl)
            $pe = @{ $script:Exe = $Office; $script:Xl = $Office }
        }
        @(Invoke-OnHost @{ Reg = $r; Files = $fl; Acl = $Acl; Unread = $Unread; Pe = $pe; Data = $Path; Os64 = $Os64 } { Test-TcpkOfficeAddins -Path $script:TT.Data })
    }
    # A COM add-in. -V '' is the 64-bit view, '|32' the 32-bit one.
    function ComReg {
        param([string]$Server = $script:Dll, $Load = 3, [string]$Hive = 'HKLM', [string]$V = '', [string]$ClassHive = $Hive, [hashtable]$More = @{}, [string]$Kind = 'String')
        $a = [ordered]@{ 'FriendlyName' = @('String', 'Acme') }
        if ($null -ne $Load) { $a['LoadBehavior'] = @('DWord', $Load) }
        $s = [ordered]@{ '' = @($Kind, $Server) }
        foreach ($k in $More.Keys) { $s[$k] = $More[$k] }
        return @{
            "$Hive\SOFTWARE\Microsoft\Office\Outlook\Addins\Acme.Connect$V" = $a
            "$ClassHive\SOFTWARE\Classes\Acme.Connect\CLSID$V" = [ordered]@{ '' = @('String', $script:Clsid) }
            "$ClassHive\SOFTWARE\Classes\CLSID\$($script:Clsid)\InprocServer32$V" = $s
        }
    }
    function VstoReg([string]$Manifest, [string]$Hive = 'HKLM') {
        return @{ "$Hive\SOFTWARE\Microsoft\Office\Outlook\Addins\Acme.Vsto" = [ordered]@{ 'LoadBehavior' = @('DWord', 3); 'Manifest' = @('String', $Manifest) } }
    }
    function OpenReg([string]$Value) { return @{ 'HKCU\SOFTWARE\Microsoft\Office\16.0\Excel\Options' = [ordered]@{ 'OPEN' = @('String', $Value); 'OpenDir' = @('String', 'x') } } }
}

Describe 'Values' {
    It 'Manifest <V> -> <P>' -ForEach @(
        @{ V = 'file:///C:/Program Files/Acme/a.vsto|vstolocal'; P = 'C:\Program Files\Acme\a.vsto'; L = $true }
        @{ V = 'file:///C:/Program%20Files/Acme/a.vsto|vstolocal'; P = 'C:\Program Files\Acme\a.vsto'; L = $true }
        @{ V = 'C:\Program Files\Acme\a.vsto'; P = 'C:\Program Files\Acme\a.vsto'; L = $false }
        @{ V = 'file://srv/share/a.vsto'; P = '\\srv\share\a.vsto'; L = $false }
        @{ V = 'https://acme.example/a.vsto'; P = 'https://acme.example/a.vsto'; L = $false }
        @{ V = ''; P = ''; L = $false }
    ) {
        $r = InModuleScope TCPK -Parameters @{ v = $V } { param($v) ConvertFrom-TcpkVstoManifestValue $v }
        $r.Path | Should -Be $P
        $r.Local | Should -Be $L
    }
    It 'OPEN <V> -> <K> <T>' -ForEach @(
        @{ V = '/R "C:\Program Files\Acme\a.xll"'; K = 'xll'; T = 'C:\Program Files\Acme\a.xll' }
        @{ V = '"C:\Program Files\Acme\a.XLL" '; K = 'xll'; T = 'C:\Program Files\Acme\a.XLL' }
        @{ V = 'C:\Program Files\Acme\a.xll'; K = 'xll'; T = 'C:\Program Files\Acme\a.xll' }
        @{ V = '/F /R "C:\a b.xll"'; K = 'xll'; T = 'C:\a b.xll' }
        @{ V = '/A "Acme.Functions"'; K = 'automation'; T = 'Acme.Functions' }
        @{ V = '/R "C:\Acme\a.xlam"'; K = 'other'; T = 'C:\Acme\a.xlam' }
        @{ V = 'a.xll'; K = 'xll'; T = 'a.xll' }
        @{ V = '/R'; K = 'none'; T = '' }
        @{ V = ''; K = 'none'; T = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ v = $V } { param($v) ConvertFrom-TcpkExcelOpenValue $v }
        $r.Kind | Should -Be $K
        $r.Text | Should -Be $T
    }
    It 'LoadBehavior <V> -> <M>' -ForEach @(
        @{ V = 0; M = 'off' }, @{ V = 1; M = 'off' }, @{ V = 2; M = 'off' }, @{ V = 3; M = 'startup' }, @{ V = 8; M = 'off' }
        @{ V = 9; M = 'demand' }, @{ V = 16; M = 'demand' }, @{ V = $null; M = 'unset' }, @{ V = 'x'; M = 'unset' }
    ) {
        InModuleScope TCPK -Parameters @{ v = $V } { param($v) Get-TcpkOfficeLoadMode $v } | Should -Be $M
    }
}

Describe 'COM add-ins' {
    It 'a machine-wide one is LOW, and no more under the stock Program Files ACL' {
        $f = Invoke-Oa (ComReg)
        $r = Only $f 'loadpoint.office-addin'
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'LOW'
        $r[0].Subject | Should -Be $script:Dll
        $r[0].AttributionBasis | Should -Be 'established-footprint'
        (Only $f 'loadpoint.office-addin-writable').Count | Should -Be 0
        (Only $f 'loadpoint.office-unread').Count | Should -Be 0
    }
    It 'writable: registered in <Hive> with the class in <Cls> -> <Sev>, never a boundary' -ForEach @(
        @{ Hive = 'HKLM'; Cls = 'HKLM'; Sev = 'MEDIUM' }, @{ Hive = 'HKCU'; Cls = 'HKCU'; Sev = 'LOW' }
        @{ Hive = 'HKCU'; Cls = 'HKLM'; Sev = 'LOW' }, @{ Hive = 'HKLM'; Cls = 'HKCU'; Sev = 'LOW' }
    ) {
        $w = Only (Invoke-Oa (ComReg -Hive $Hive -ClassHive $Cls) -Acl @{ $script:Dll = $script:Wr }) 'loadpoint.office-addin-writable'
        $w.Count | Should -Be 1 -Because 'HKCU\Software is one key, read once per bitness'
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is not loaded when <Why>: INFO, writable LOW' -ForEach @(
        @{ Why = 'LoadBehavior is 0'; Load = 0; Office = '64' }
        @{ Why = 'LoadBehavior is 2, which Office writes after a failed load'; Load = 2; Office = '64' }
        @{ Why = 'LoadBehavior is 8, the same for one loaded on demand'; Load = 8; Office = '64' }
        @{ Why = 'Office is not installed'; Load = 3; Office = '' }
        @{ Why = 'the installed Office is 32-bit'; Load = 3; Office = '32' }
    ) {
        $f = Invoke-Oa (ComReg -Load $Load) -Office $Office -Acl @{ $script:Dll = $script:Wr }
        (Only $f 'loadpoint.office-addin')[0].Severity | Should -Be 'INFO'
        (Only $f 'loadpoint.office-addin')[0].Evidence | Should -Match 'loaded=no'
        $w = (Only $f 'loadpoint.office-addin-writable')[0]
        $w.Severity | Should -Be 'LOW'
        $w.Description | Should -Match $(if ($Office) { 'LoadBehavior|32-bit' } else { 'App Paths names no installed Outlook' })
    }
    It 'stays a lead when <Why>' -ForEach @(@{ Why = 'it has no LoadBehavior'; Load = $null; Un = @() }, @{ Why = 'App Paths was refused'; Load = 3; Un = @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\outlook.exe') }) {
        $w = (Only (Invoke-Oa (ComReg -Load $Load) -Unread $Un -Acl @{ $script:Dll = $script:Wr }) 'loadpoint.office-addin-writable')[0]
        $w.Confidence | Should -Be 'Inferred'
        $w.Evidence | Should -Match 'loaded=unknown'
    }
    It 'reads the 32-bit view for a 32-bit Office' {
        $f = Only (Invoke-Oa (ComReg -V '|32') -Office '32') 'loadpoint.office-addin'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match 'bitness=32'
    }
    It 'reads the only view of a 32-bit Windows' {
        $f = Only (Invoke-Oa (ComReg) -Office '32' -Os64 $false) 'loadpoint.office-addin'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
    }
    It 'follows CodeBase of a managed class, <Where>' -ForEach @(@{ Where = 'on the key'; Sub = '' }, @{ Where = 'in a version subkey'; Sub = '\1.0.0.0' }) {
        $cb = @{ 'CodeBase' = @('String', 'file:///C:/Program Files/Acme/addin.dll') }
        $reg = ComReg -Server 'mscoree.dll'
        $k = "HKLM\SOFTWARE\Classes\CLSID\$($script:Clsid)\InprocServer32"
        if ($Sub) { $reg["$k$Sub"] = [ordered]@{} + $cb } else { $reg = ComReg -Server 'mscoree.dll' -More $cb }
        $f = Only (Invoke-Oa $reg) 'loadpoint.office-addin'
        $f[0].Subject | Should -Be $script:Dll
        $f[0].Evidence | Should -Match 'type=managed-com'
    }
    It 'does not take mscoree.dll for the add-in when there is no CodeBase' {
        $f = Invoke-Oa (ComReg -Server 'mscoree.dll')
        (Only $f 'loadpoint.office-addin').Count | Should -Be 0
        (Only $f 'loadpoint.office-census')[0].Evidence | Should -Match 'without-a-file=1'
    }
    It 'does not fill a per-user variable of a machine-wide class from the scanning user' {
        $p = 'C:\Users\me\AppData\Roaming\Acme\addin.dll'
        $f = Invoke-Oa (ComReg -Server '%APPDATA%\Acme\addin.dll' -Kind 'ExpandString') -Files $p -Path 'C:\Users\me\AppData\Roaming\Acme'
        (Only $f 'loadpoint.office-addin').Count | Should -Be 0
    }
    It 'keeps a REG_SZ server with a variable in it a lead' {
        $w = (Only (Invoke-Oa (ComReg -Server '%ProgramFiles%\Acme\addin.dll') -Acl @{ $script:Dll = $script:Wr }) 'loadpoint.office-addin-writable')[0]
        $w.Confidence | Should -Be 'Inferred'
    }
    It 'reports a missing add-in DLL whose directory accepts files' {
        $w = Only (Invoke-Oa (ComReg) -Files @("$($script:App)\other.dll") -Acl @{ $script:App = $script:Wr }) 'loadpoint.office-addin-writable'
        $w[0].Title | Should -Match 'is missing and can be created'
        $w[0].Evidence | Should -Match 'how=create; item=dir; plant-dir='
    }
    It 'does not take a right to add files beside the DLL for one to replace it' {
        (Only (Invoke-Oa (ComReg) -Acl @{ $script:App = $script:Wr }) 'loadpoint.office-addin-writable').Count | Should -Be 0
    }
    It 'keeps an add-in from the Click-to-Run hive a lead' {
        $c = 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software'
        $reg = @{
            "$c\Microsoft\Office\Outlook\Addins\Acme.Connect" = [ordered]@{ 'LoadBehavior' = @('DWord', 3) }
            "$c\Classes\Acme.Connect\CLSID" = [ordered]@{ '' = @('String', $script:Clsid) }
            "$c\Classes\CLSID\$($script:Clsid)\InprocServer32" = [ordered]@{ '' = @('String', $script:Dll) }
        }
        $w = Only (Invoke-Oa $reg -Acl @{ $script:Dll = $script:Wr }) 'loadpoint.office-addin-writable'
        $w.Count | Should -Be 1
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'scope=package'
    }
    It 'reads Visio from its own key' {
        $reg = ComReg
        $reg['HKLM\SOFTWARE\Microsoft\Visio\Addins\Acme.Connect'] = [ordered]@{ 'LoadBehavior' = @('DWord', 3) }
        @(Only (Invoke-Oa $reg) 'loadpoint.office-addin' | Where-Object { $_.Title -like 'Visio*' }).Count | Should -Be 1
    }
}

Describe 'VSTO manifests and XLLs' {
    It 'a replaceable manifest is MEDIUM and a lead: the runtime checks it' {
        $m = "$($script:App)\a.vsto"
        $f = Invoke-Oa (VstoReg 'file:///C:/Program Files/Acme/a.vsto|vstolocal') -Files $m -Acl @{ $m = $script:Wr }
        (Only $f 'loadpoint.office-addin')[0].Evidence | Should -Match 'type=vsto'
        $w = (Only $f 'loadpoint.office-addin-writable')[0]
        $w.File | Should -Be $m
        $w.Severity | Should -Be 'MEDIUM'
        $w.Confidence | Should -Be 'Inferred'
        $w.Description | Should -Match 'was not evaluated'
    }
    It 'never opens <V>' -ForEach @(@{ V = 'file://srv/share/a.vsto' }, @{ V = 'https://acme.example/a.vsto' }, @{ V = 'S:\a.vsto' }) {
        $f = Invoke-Oa (VstoReg $V)
        (Only $f 'loadpoint.office-addin').Count | Should -Be 0
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' -or $_ -like '*acme.example*' }).Count | Should -Be 0
    }
    It 'reports an XLL of the target once, for the installed Excel, LOW' {
        $x = "$($script:App)\a.xll"
        $f = Invoke-Oa (OpenReg "/R `"$x`"") -Files $x -Office '32' -Acl @{ $x = $script:Wr }
        $r = Only $f 'loadpoint.office-addin'
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'type=xll; scope=user; bitness=32; load-mode=startup; loaded=yes'
        (Only $f 'loadpoint.office-addin-writable')[0].Severity | Should -Be 'LOW'
    }
    It 'follows an automation add-in to its class' {
        $reg = (OpenReg '/A "Acme.Connect"') + (ComReg)
        $reg.Remove('HKLM\SOFTWARE\Microsoft\Office\Outlook\Addins\Acme.Connect')
        $f = Only (Invoke-Oa $reg) 'loadpoint.office-addin'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $script:Dll
    }
    It 'names no file for a bare XLL name, not even one in System32' {
        $s = 'C:\Windows\System32\a.xll'
        $f = Invoke-Oa (OpenReg 'a.xll') -Files @($s)
        @($script:Opened) | Should -Not -Contain $s
        (Only $f 'loadpoint.office-census')[0].Evidence | Should -Match 'without-a-file=2'
    }
}

Describe 'What is not the target''s, and what was not read' {
    It 'only counts an add-in of another product, writable or not' {
        $o = 'C:\Other\x.dll'
        $f = Invoke-Oa (ComReg -Server $o) -Files $o -Acl @{ $o = $script:Wr }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('loadpoint.office-census')
        $f[0].Evidence | Should -Match 'target=0; others=1; .*Outlook:x\.dll'
        $f[0].AttributionBasis | Should -Be 'unproven'
    }
    It 'ties nothing to a system-wide -Path' {
        (Only (Invoke-Oa (ComReg) -Path 'C:\Program Files') 'loadpoint.office-addin').Count | Should -Be 0
    }
    It 'names <Key> when it is refused' -ForEach @(
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Office' }
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Office\Outlook\Addins' }
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Office\Outlook\Addins\Acme.Connect' }
        @{ Key = 'HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32' }
    ) {
        $f = Invoke-Oa (ComReg) -Unread $Key
        $u = Only $f 'loadpoint.office-unread'
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -Match ([regex]::Escape($Key))
        (Only $f 'loadpoint.office-addin').Count | Should -Be 0
    }
    It 'names a DLL whose ACL was refused and claims nothing about it' {
        $f = Invoke-Oa (ComReg) -Acl @{ $script:Dll = 'denied' }
        (Only $f 'loadpoint.office-addin-writable').Count | Should -Be 0
        (Only $f 'loadpoint.office-unread')[0].Evidence | Should -Match 'ACL of '
    }
    It 'emits nothing off Windows' -Skip:($env:OS -eq 'Windows_NT') {
        @(Test-TcpkOfficeAddins -Path $TestDrive -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'runs on a real host' -Skip:($env:OS -ne 'Windows_NT') {
        (Only @(Test-TcpkOfficeAddins -Path $TestDrive) 'loadpoint.office-census').Count | Should -Be 1
    }
}
