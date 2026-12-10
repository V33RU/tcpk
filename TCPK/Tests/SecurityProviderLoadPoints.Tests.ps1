#requires -Version 5.1
# Test-TcpkSecurityProviderLoadPoints and the security families of _ProviderLoadPoint.ps1. Host state
# comes from the made-up host of _LoadPointHost.ps1: nothing reads the real registry or disk.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')

    $script:App = 'C:\Program Files\Acme'
    $script:Dll = 'C:\Program Files\Acme\prov.dll'
    $script:Clsid = '{11111111-2222-3333-4444-555555555555}'
    $script:Wr = @(Ace $script:Users 0x2)

    function V([string]$Key, [string]$View) { if ($View -eq '32') { return "$Key|32" } return $Key }
    function AmsiReg([string]$Dll, [string]$View = '64', [string]$Kind = 'String', $FeatureBits = $null) {
        $r = @{}
        $r[(V "HKLM\SOFTWARE\Microsoft\AMSI\Providers\$($script:Clsid)" $View)] = [ordered]@{ '' = @('String', 'Acme scanner') }
        $r[(V "HKLM\SOFTWARE\Classes\CLSID\$($script:Clsid)\InprocServer32" $View)] = [ordered]@{ '' = @($Kind, $Dll); 'ThreadingModel' = @('String', 'Both') }
        if ($null -ne $FeatureBits) { $r[(V 'HKLM\SOFTWARE\Microsoft\AMSI' $View)] = [ordered]@{ 'FeatureBits' = @('DWord', $FeatureBits) } }
        return $r
    }
    function SipReg([string]$Dll, [string]$Fn = 'CryptSIPDllGetSignedDataMsg', [string]$Guid = '{AAAAAAAA-0000-0000-0000-000000000001}', [string]$View = '64') {
        return @{ (V "HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\$Fn\$Guid" $View) = [ordered]@{ 'Dll' = @('String', $Dll); 'FuncName' = @('String', 'AcmeSipGet') } }
    }
    function TrustReg([string]$Dll, [string]$Action, [string]$Step = 'FinalPolicy', [string]$View = '64') {
        return @{ (V "HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust\$Step\$Action" $View) = [ordered]@{ '$DLL' = @('String', $Dll); '$Function' = @('String', 'AcmePolicy') } }
    }
    function CardReg([string]$Md, [string]$Csp = '', [string]$View = '64') {
        $v = [ordered]@{ 'ATR' = @('Binary', [byte[]](0x3B, 0x7F)) }
        if ($Md) { $v['80000001'] = @('String', $Md) }
        if ($Csp) { $v['Crypto Provider'] = @('String', $Csp) }
        return @{ (V 'HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Acme Card' $View) = $v }
    }
    function CspReg([string]$Name, [string]$Img, [string]$View = '64') {
        return @{ (V "HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider\$Name" $View) = [ordered]@{ 'Image Path' = @('String', $Img); 'Type' = @('DWord', 1) } }
    }
    function CngReg([string]$Name, [string]$Img) {
        return @{ "HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\$Name\UM" = [ordered]@{ 'Image' = @('String', $Img) } }
    }
    function Invoke-Spl([hashtable]$Model, [string]$Path = $script:App) {
        $Model.Data = $Path
        @(Invoke-OnHost $Model { Test-TcpkSecurityProviderLoadPoints -Path $script:TT.Data })
    }
    function Ctx([string]$Class, [string]$Name = '\Acme\Scan', [string]$Unsure = '') {
        [pscustomobject]@{ Kind = 'task'; Name = $Name; Account = 'SYSTEM'; Class = $Class; Via = ''; Tag = "task:$($Name):SYSTEM"; StartIn = @(); HostImage = ''; Unsure = $Unsure; UnloadOnStop = $false; Wrapper = '' }
    }
}

Describe 'AMSI providers' {
    It 'a healthy provider in Program Files gives nothing above INFO' {
        $f = Invoke-Spl @{ Reg = (AmsiReg '%ProgramFiles%\Acme\prov.dll' -Kind 'ExpandString'); Files = @($script:Dll) }
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        $r = Only $f 'loadpoint.amsi-provider'
        $r.Count | Should -Be 1
        $r[0].Subject | Should -Be $script:Dll
        $r[0].AttributionBasis | Should -Be 'established-footprint'
        (Only $f 'loadpoint.security-provider-unread').Count | Should -Be 0
    }
    It 'a writable provider is HIGH and Confirmed for every user, without a boundary when no service runs a script host' {
        $w = Only (Invoke-Spl @{ Reg = (AmsiReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.amsi-provider-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Evidence | Should -Match 'how=overwrite; item=file;'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
        $w[0].Evidence | Should -Match 'loader-lookup=complete'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a LocalSystem load with boundary=true when a SYSTEM task runs <Exe>' -ForEach @(
        @{ Exe = 'powershell.exe' }, @{ Exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }, @{ Exe = 'C:\Program Files\PowerShell\7\pwsh.exe' }
    ) {
        $w = Only (Invoke-Spl @{ Reg = (AmsiReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Images = @{ $Exe = @(Ctx 'system') } }) 'loadpoint.amsi-provider-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Evidence | Should -Match 'loader-class=system'
        $w[0].Evidence | Should -Match ([regex]::Escape('loader=task:\Acme\Scan:SYSTEM'))
        $w[0].Evidence | Should -Match 'boundary=true'
    }
    It 'does not take <Why> for a LocalSystem load' -ForEach @(
        @{ Why = 'a context that is not established'; Img = 'powershell.exe'; Unsure = 'wrapper config unread' }
        @{ Why = 'a 32-bit script host for the 64-bit view'; Img = 'C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe'; Unsure = '' }
        @{ Why = 'a program that is no script host'; Img = 'C:\Windows\System32\notepad.exe'; Unsure = '' }
    ) {
        $w = Only (Invoke-Spl @{ Reg = (AmsiReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Images = @{ $Img = @(Ctx 'system' -Unsure $Unsure) } }) 'loadpoint.amsi-provider-writable'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'the 32-bit view is MEDIUM after a complete search and an Inferred HIGH after an incomplete one' {
        $x = 'C:\Program Files (x86)\Acme\prov.dll'
        $m = @{ Reg = (AmsiReg '%ProgramFiles%\Acme\prov.dll' '32' 'ExpandString'); Files = @($x); Acl = @{ $x = $script:Wr } }
        $w = Only (Invoke-Spl $m -Path 'C:\Program Files (x86)\Acme') 'loadpoint.amsi-provider-writable'
        $w[0].File | Should -Be $x
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Confidence | Should -Be 'Confirmed'
        $m.Tasks = 'partial'
        $w = Only (Invoke-Spl $m -Path 'C:\Program Files (x86)\Acme') 'loadpoint.amsi-provider-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'loader-lookup=incomplete'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'writes the Authenticode check of AMSI as evidence and lowers nothing: FeatureBits <Fb>' -ForEach @(@{ Fb = 2; Want = 'on\(featurebits=2\)' }, @{ Fb = 1; Want = 'off\(featurebits=1\)' }) {
        $w = Only (Invoke-Spl @{ Reg = (AmsiReg $script:Dll -FeatureBits $Fb); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.amsi-provider-writable'
        $w[0].Evidence | Should -Match "amsi-signing-check=$Want"
        $w[0].Severity | Should -Be 'HIGH'
    }
    It 'names a provider class without a server among what has no file' {
        $reg = @{ "HKLM\SOFTWARE\Microsoft\AMSI\Providers\$($script:Clsid)" = [ordered]@{ '' = @('String', 'x') } }
        $u = (Only (Invoke-Spl @{ Reg = $reg }) 'loadpoint.security-provider-unread')[0].Evidence
        $u | Should -Match 'no-inproc-server'
    }
}

Describe 'Signature and trust providers' {
    It 'a writable SIP is an Inferred HIGH lead that names LocalSystem but claims no boundary' {
        $f = Invoke-Spl @{ Reg = (SipReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }
        $w = Only $f 'loadpoint.sip-provider-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'loader-class=system'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
        (Only $f 'loadpoint.sip-provider')[0].Severity | Should -Be 'INFO'
    }
    It 'one SIP DLL registered for several functions and both views is one finding' {
        $reg = (SipReg $script:Dll) + (SipReg $script:Dll 'CryptSIPDllIsMyFileType2') + (SipReg $script:Dll 'CryptSIPDllVerifyIndirectData' -View '32')
        $f = Invoke-Spl @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }
        $w = Only $f 'loadpoint.sip-provider-writable'
        $w.Count | Should -Be 1
        $w[0].Evidence | Should -Match 'registrations=3'
        $w[0].Severity | Should -Be 'HIGH' -Because 'the native view speaks for the DLL'
    }
    It 'a 32-bit SIP is MEDIUM' {
        $x = 'C:\Program Files (x86)\Acme\prov.dll'
        $w = Only (Invoke-Spl @{ Reg = (SipReg $x -View '32'); Files = @($x); Acl = @{ $x = $script:Wr } } -Path 'C:\Program Files (x86)\Acme') 'loadpoint.sip-provider-writable'
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
    }
    It 'a trust step for <Action> is <Sev>' -ForEach @(
        @{ Action = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'; Sev = 'HIGH'; Class = 'system' }
        @{ Action = '{F750E6C3-38EE-11D1-85E5-00C04FC295EE}'; Sev = 'HIGH'; Class = 'system' }
        @{ Action = '{BBBBBBBB-0000-0000-0000-000000000002}'; Sev = 'MEDIUM'; Class = 'none-found' }
    ) {
        $w = Only (Invoke-Spl @{ Reg = (TrustReg $script:Dll $Action); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.trust-provider-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match "loader-class=$Class"
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
}

Describe 'Cryptographic providers and smart card minidrivers' {
    It 'a missing minidriver in a directory a standard user can create is an Inferred HIGH lead' {
        $w = Only (Invoke-Spl @{ Reg = (CardReg 'C:\Acme\bin\acmemd.dll') } -Path 'C:\Acme') 'loadpoint.scard-minidriver-writable'
        $w.Count | Should -Be 1
        $w[0].Title | Should -Match 'is missing and can be created'
        $w[0].Evidence | Should -Match ([regex]::Escape('plant-dir=C:\; '))
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
    }
    It 'a CSP is <Sev> when <Why>' -ForEach @(
        @{ Why = 'a smart card type names it'; Card = 'Acme CSP'; Sev = 'HIGH'; Class = 'system' }
        @{ Why = 'only programs that open it load it'; Card = 'Other CSP'; Sev = 'MEDIUM'; Class = 'none-found' }
    ) {
        $reg = (CspReg 'Acme CSP' $script:Dll) + (CardReg '' $Card)
        $w = Only (Invoke-Spl @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.crypto-provider-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Evidence | Should -Match "loader-class=$Class"
        $w[0].Evidence | Should -Match 'provider-kind=csp'
    }
    It 'ties a CNG provider in System32 that is identical to a file the target ships' {
        $s = 'C:\Windows\System32\acmeksp.dll'
        $t = "$($script:App)\acmeksp.dll"
        $f = Only (Invoke-Spl @{ Reg = (CngReg 'Acme KSP' 'acmeksp.dll'); Files = @($s, $t); Hash = @{ $s = 'ab'; $t = 'ab' } }) 'loadpoint.crypto-provider'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'attribution=sha256-twin'
        $f[0].Evidence | Should -Match 'provider-kind=cng'
        $f[0].Subject | Should -Be $s
    }
}

Describe 'What is not the target''s, stock ACLs, and what was not read' {
    It 'counts providers of Windows and of other products and reports none' {
        $o = 'C:\Other\prov.dll'
        $reg = (SipReg 'C:\Windows\System32\WINTRUST.DLL') + (TrustReg 'WINTRUST.DLL' '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}') + (CspReg 'Other CSP' $o)
        $f = Invoke-Spl @{ Reg = $reg; Files = @('C:\Windows\System32\wintrust.dll', $o); Acl = @{ $o = $script:Wr } }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('loadpoint.security-provider-census')
        $f[0].Severity | Should -Be 'INFO'
        $f[0].AttributionBasis | Should -Be 'unproven'
        $f[0].Evidence | Should -Match 'amsi=0; sip=1; trust=1; crypto=1; scard=0; target-dlls=0; other-dlls=3'
    }
    It 'says nothing about <Why>' -ForEach @(
        @{ Why = 'a DLL in Program Files under its stock ACL'; Dll = 'C:\Program Files\Acme\prov.dll'; Grant = '' }
        @{ Why = 'a missing DLL in Program Files'; Dll = 'C:\Program Files\Acme\gone.dll'; Grant = '' }
        @{ Why = 'a right to add files beside the DLL'; Dll = 'C:\Program Files\Acme\prov.dll'; Grant = 'add' }
        @{ Why = 'a DLL in a ProgramData folder that Users may add files to'; Dll = 'C:\ProgramData\Acme\prov.dll'; Grant = 'programdata' }
        @{ Why = 'a DLL in a folder below Windows\Temp'; Dll = 'C:\Windows\Temp\Acme\prov.dll'; Grant = 'temp' }
        @{ Why = 'a DLL in a folder below C:\ that the installer locked'; Dll = 'C:\Acme\prov.dll'; Grant = 'root' }
        @{ Why = 'a DLL in the profile of the user who owns it'; Dll = 'C:\Users\bob\AppData\Local\Acme\prov.dll'; Grant = 'profile' }
        @{ Why = 'a System32 twin under the stock System32 ACL'; Dll = 'C:\Windows\System32\acmeprov.dll'; Grant = '' }
    ) {
        $acl = @{}
        $root = $script:App
        if ($Grant -eq 'add') { $acl['C:\Program Files\Acme'] = @(Ace 'S-1-5-32-545' 0x6) }
        # The stock ACL of a folder below ProgramData or Windows\Temp: Users read and add, CREATOR OWNER
        # owns what it adds. Nothing there lets a user change a file another account put there.
        if ($Grant -eq 'programdata') { $acl['C:\ProgramData\Acme'] = @((Ace 'S-1-5-32-545' 0x1200AF), (Ace 'S-1-3-0' 0x1F01FF -InheritOnly)); $root = 'C:\ProgramData\Acme' }
        if ($Grant -eq 'temp') { $acl['C:\Windows\Temp\Acme'] = @((Ace 'S-1-5-32-545' 0x100026), (Ace 'S-1-3-0' 0x1F01FF -InheritOnly)); $root = 'C:\Windows\Temp\Acme' }
        if ($Grant -eq 'root') { $acl['C:\Acme'] = @(Ace 'S-1-5-32-545' 0x1200A9); $root = 'C:\Acme' }
        if ($Grant -eq 'profile') {
            $bob = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
            $acl['C:\Users\bob\AppData\Local\Acme'] = @(Ace $bob 0x1F01FF)
            $acl[$Dll] = @(Ace $bob 0x1F01FF)
            $root = 'C:\Users\bob\AppData\Local\Acme'
        }
        $t = "$($script:App)\acmeprov.dll"
        $m = @{ Reg = (SipReg $Dll); Files = @($Dll, 'C:\Program Files\Acme\prov.dll', $t); Acl = $acl
            Dirs = @('C:\ProgramData\Acme', 'C:\Windows\Temp\Acme', 'C:\Acme', 'C:\Users\bob\AppData\Local\Acme')
            Hash = @{ 'C:\Windows\System32\acmeprov.dll' = 'cd'; $t = 'cd' } }
        if ($Dll -like '*gone.dll') { $m.Files = @('C:\Program Files\Acme\prov.dll') }
        $f = Invoke-Spl $m -Path $root
        (Only $f 'loadpoint.sip-provider').Count | Should -Be 1
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
    It 'ties nothing to a system-wide -Path' {
        $f = Invoke-Spl @{ Reg = (SipReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } } -Path 'C:\Program Files'
        (Only $f 'loadpoint.sip-provider').Count | Should -Be 0
        (Only $f 'loadpoint.security-provider-census')[0].Evidence | Should -Match 'attribution-enabled=False'
    }
    It 'never opens a DLL on a share' {
        $f = Invoke-Spl @{ Reg = (SipReg '\\srv\share\sip.dll') + (CspReg 'X' 'S:\csp.dll') + (AmsiReg '\\srv\share\amsi.dll') }
        (Only $f 'loadpoint.security-provider-census')[0].Evidence | Should -Match 'amsi=1; sip=1; trust=0; crypto=1'
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'takes the AMSI provider from HKLM only, not from a class of the scanning user' {
        $reg = AmsiReg $script:Dll
        $reg.Remove("HKLM\SOFTWARE\Classes\CLSID\$($script:Clsid)\InprocServer32")
        $reg["HKCU\SOFTWARE\Classes\CLSID\$($script:Clsid)\InprocServer32"] = [ordered]@{ '' = @('String', $script:Dll) }
        $f = Invoke-Spl @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }
        (Only $f 'loadpoint.amsi-provider-writable').Count | Should -Be 0
        (Only $f 'loadpoint.security-provider-unread')[0].Evidence | Should -Match 'no-inproc-server'
    }
    It 'names <Why> in a Skipped record' -ForEach @(
        @{ Why = 'a refused provider list'; Unread = 'HKLM\SOFTWARE\Microsoft\AMSI\Providers'; Want = 'AMSI\\Providers \(access-denied\)' }
        @{ Why = 'a refused class key'; Unread = 'HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32'; Want = 'InprocServer32 \(access-denied\)' }
    ) {
        $f = Invoke-Spl @{ Reg = (AmsiReg $script:Dll); Files = @($script:Dll); Unread = @($Unread) }
        $u = Only $f 'loadpoint.security-provider-unread'
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -Match $Want
        (Only $f 'loadpoint.amsi-provider').Count | Should -Be 0
    }
    It 'names a DLL whose ACL was refused and claims nothing about it' {
        $f = Invoke-Spl @{ Reg = (SipReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = 'denied' } }
        (Only $f 'loadpoint.sip-provider-writable').Count | Should -Be 0
        (Only $f 'loadpoint.sip-provider')[0].Evidence | Should -Match 'acl=unread'
        (Only $f 'loadpoint.security-provider-unread')[0].Evidence | Should -Match 'ACL of C:\\Program Files\\Acme\\prov\.dll'
    }
    It 'names a path with a per-user variable among what has no file' {
        $u = (Only (Invoke-Spl @{ Reg = (SipReg '%APPDATA%\sip.dll') }) 'loadpoint.security-provider-unread')[0].Evidence
        $u | Should -Match 'APPDATA'
    }
    It 'stops at -MaxKeys and says so' {
        $reg = (SipReg $script:Dll) + (TrustReg $script:Dll '{BBBBBBBB-0000-0000-0000-000000000002}')
        $f = Invoke-OnHost @{ Reg = $reg; Files = @($script:Dll); Data = $script:App } { Test-TcpkSecurityProviderLoadPoints -Path $script:TT.Data -MaxKeys 3 }
        (Only $f 'loadpoint.security-provider-unread')[0].Evidence | Should -Match 'the cap of 3 registry keys \(-MaxKeys\) was reached'
        (Only $f 'loadpoint.security-provider-census')[0].Evidence | Should -Match 'capped=the cap of 3'
    }
    It 'emits nothing off Windows' -Skip:($env:OS -eq 'Windows_NT') {
        @(Test-TcpkSecurityProviderLoadPoints -Path $TestDrive -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'reads the providers of a real host and ties none of them to an empty directory' -Skip:($env:OS -ne 'Windows_NT') {
        $f = @(Test-TcpkSecurityProviderLoadPoints -Path $TestDrive)
        (Only $f 'loadpoint.security-provider-census').Count | Should -Be 1
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
}

Describe 'Registration' {
    It 'is exported and run by Invoke-TcpkAudit' {
        Get-Command Test-TcpkSecurityProviderLoadPoints -Module TCPK -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        $runner = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public\Invoke-TcpkAudit.ps1'
        (Get-Content -LiteralPath $runner -Raw) | Should -Match ([regex]::Escape("_RunCheck 'Test-TcpkSecurityProviderLoadPoints'"))
    }
}
