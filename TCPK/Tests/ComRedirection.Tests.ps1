#requires -Version 5.1
# Test-TcpkComRedirection and its helpers (_ComTarget.ps1, _ComProgId.ps1) on a modelled host.
# See ComRegModel.ps1. The IL tests compile small assemblies into the test drive and read them.

BeforeDiscovery {
    # The IL tests need a compiler that writes a file and the bundled reader.
    $script:CanIl = $false
    try { $script:CanIl = [bool](Get-Command Add-Type -ErrorAction Stop) } catch { $script:CanIl = $false }
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
}

AfterAll {
    # Release cached assemblies before Pester deletes TestDrive.
    InModuleScope TCPK { Clear-TcpkCecilCache }
}

BeforeAll {
    Import-Module (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1') -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) 'ComRegModel.ps1')

    $script:Own  = '{11111111-0000-0000-0000-000000000001}'
    $script:Emu  = '{22222222-0000-0000-0000-000000000001}'
    $script:Emu2 = '{22222222-0000-0000-0000-000000000002}'
    $script:AppG = '{AAAAAAAA-0000-0000-0000-000000000001}'
    $script:Dll  = "$($script:App)\acme.dll"
    $script:Bad  = 'C:\Tools\emu.dll'           # a directory below C:\ is open to Authenticated Users
    $script:Good = 'C:\Program Files\Other\emu.dll'

    function Invoke-Cr {
        param([hashtable]$Reg, [string[]]$Files = @(), [string]$Path = $script:App, [object[]]$Activations = @(), [string]$Activator = '', [hashtable]$More = @{})
        Invoke-ComModel -Reg $Reg -Files @($Files + $script:Dll) -Data @{ Path = $Path; Activations = $Activations; Activator = $Activator } @More -Call { @(Test-TcpkComRedirection -Path $script:TT.Data.Path) }
    }
    # The target's class in the 64-bit view, redirected to -To.
    function New-Redirected([string]$To, [string]$View = '64', [hashtable]$More = @{}) {
        New-ComClass -Clsid $script:Own -Server $script:Dll -SubKey 'InprocServer32' -View $View -More (Join-Reg @{ TreatAs = @{ '' = $To } } $More)
    }
    function New-Emu([string]$Server, [string]$SubKey = 'InprocServer32', [string]$View = '64', [string]$AppId = '', [hashtable]$More = @{}, [string]$Clsid = $script:Emu) {
        New-ComClass -Clsid $Clsid -Server $Server -SubKey $SubKey -View $View -AppId $AppId -More $More
    }
    function New-Act([string]$ProgId = 'Other.Tool', [string]$Bitness = '64', [string]$Source = 'il') {
        [pscustomobject]@{ ProgId = $ProgId; File = "$($script:App)\acme.exe"; Site = 'Acme.Main::Run'; Bitness = $Bitness; Source = $Source }
    }
    function New-ProgId([string]$Name = 'Other.Tool', [string]$Clsid = $script:Emu) { @{ "$($script:Cls)\$Name\CLSID" = @{ '' = $Clsid } } }
    function Census($Findings) { "$(@(Only $Findings 'comhijack.redirect-census')[0].Evidence)" }
}

Describe 'TreatAs' {

    It 'reports a redirection to a server file a standard user can replace' {
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Bad)) -Files $script:Bad
        $h = Only $f 'comhijack.treatas-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Severity | Should -Be 'MEDIUM'
        $h[0].Confidence | Should -Be 'Confirmed'
        $h[0].File | Should -Be $script:Bad
        $h[0].Evidence | Should -Match 'hops=0; .*how=overwrite; .*loader-class=none-found'
        $h[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'reports one that is missing and can be created' {
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu 'C:\ProgramData\Gone\emu.dll'))
        $h = Only $f 'comhijack.treatas-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Evidence | Should -Match 'target-state=absent; how=create; item=dir; plant-dir=C:\\ProgramData;'
    }

    It 'is HIGH across a boundary when COM starts the server under a service account' {
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu "`"$($script:Bad)`" -x" -SubKey 'LocalServer32' -AppId $script:AppG) @{ "$($script:Cls)\AppID\$($script:AppG)" = @{ RunAs = 'NT AUTHORITY\LocalService' } }
        $h = Only (Invoke-Cr $reg -Files $script:Bad) 'comhijack.treatas-server-plantable'
        $h[0].Severity | Should -Be 'HIGH'
        $h[0].Confidence | Should -Be 'Confirmed'
        $h[0].Evidence | Should -Match 'loader-class=service-account; boundary=true'
    }

    It 'claims no boundary for RunAs SYSTEM, because COM does not start such a server' {
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu "`"$($script:Bad)`" -x" -SubKey 'LocalServer32' -AppId $script:AppG) @{ "$($script:Cls)\AppID\$($script:AppG)" = @{ RunAs = 'NT AUTHORITY\SYSTEM' } }
        $h = Only (Invoke-Cr $reg -Files $script:Bad) 'comhijack.treatas-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Severity | Should -Be 'MEDIUM'
        $h[0].Confidence | Should -Be 'Inferred'
        $h[0].Evidence | Should -Not -Match 'boundary=true'
        $h[0].Description | Should -Match 'COM does not start a server under that account'
    }

    It 'says nothing about a file under the stock ACL of <File>' -ForEach @(
        @{ File = 'C:\Program Files\Other\emu.dll' }, @{ File = 'C:\ProgramData\Other\emu.dll' }, @{ File = 'C:\Windows\System32\emu.dll' }
        @{ File = 'C:\Windows\Temp\emu.dll' }, @{ File = 'C:\Users\bob\emu.dll' }
    ) {
        Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $File)) -Files $File | Should -BeNullOrEmpty
    }

    It 'says nothing about a missing file nobody but an administrator can create: <File>' -ForEach @(
        @{ File = 'C:\emu.dll' }, @{ File = 'C:\Program Files\Gone\emu.dll' }, @{ File = 'C:\Windows\System32\gone.dll' }
    ) {
        Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $File)) | Should -BeNullOrEmpty
    }

    It 'reports a class HKLM does not have as LOW' {
        $f = Invoke-Cr (New-Redirected $script:Emu)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.treatas-orphaned'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Confirmed'
    }

    It 'does not call a class absent whose key was refused' {
        $f = Invoke-Cr (New-Redirected $script:Emu) -More @{ Unread = "$($script:Cls)\CLSID\$($script:Emu)" }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.redirect-unread'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Match '22222222'
    }

    It 'takes only an out-of-process server from the other registry view' {
        # An in-process server of the other bitness cannot load here.
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Bad -View '32')) -Files $script:Bad
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match 'other bitness only'
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu "`"$($script:Bad)`"" -SubKey 'LocalServer32' -View '32')) -Files $script:Bad
        (Only $f 'comhijack.treatas-server-plantable').Count | Should -Be 1
    }

    It 'makes a lead of a second hop' {
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Good -More @{ TreatAs = @{ '' = $script:Emu2 } }) (New-Emu $script:Bad -Clsid $script:Emu2)
        $h = Only (Invoke-Cr $reg -Files $script:Good, $script:Bad) 'comhijack.treatas-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Confidence | Should -Be 'Inferred'
        $h[0].Evidence | Should -Match 'hops=1'
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Good -More @{ TreatAs = @{ '' = $script:Emu2 } })
        $o = (Only (Invoke-Cr $reg -Files $script:Good) 'comhijack.treatas-orphaned')[0]
        $o.Confidence | Should -Be 'Inferred'
        # The missing class is the one of the second entry. The first is registered.
        $o.Title | Should -Match ([regex]::Escape("not registered: $($script:Emu2)"))
        $o.Evidence | Should -Match ([regex]::Escape("missing=$($script:Emu2) is absent"))
        $o.Description | Should -Match ([regex]::Escape("HKLM does not have $($script:Emu2)"))
    }

    It 'makes a lead of a .NET CodeBase' {
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu 'mscoree.dll')
        $reg["64|$($script:Cls)\CLSID\$($script:Emu)\InprocServer32"] = @{ '' = 'mscoree.dll' }
        $reg["64|$($script:Cls)\CLSID\$($script:Emu)\InprocServer32\1.0.0.0"] = @{ CodeBase = 'file:///C:/Tools/emu.dll' }
        $h = Only (Invoke-Cr $reg -Files $script:Bad, 'C:\Windows\System32\mscoree.dll') 'comhijack.treatas-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Confidence | Should -Be 'Inferred'
    }

    It 'makes a lead of REG_SZ text with a variable' {
        $h = Only (Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu '%SystemDrive%\Tools\emu.dll')) -Files $script:Bad) 'comhijack.treatas-server-plantable'
        $h[0].Confidence | Should -Be 'Inferred'
    }

    It 'leaves these out and counts them: <Name>' -ForEach @(
        @{ Name = 'share';           Server = '\\srv\share\emu.dll'; Why = 'network path, not opened' }
        @{ Name = 'mapped drive';    Server = 'S:\emu.dll';          Why = 'network path, not opened' }
        @{ Name = 'per-user path';   Server = '%LOCALAPPDATA%\emu.dll'; Why = 'can be resolved' }
        @{ Name = 'bare name';       Server = 'emu.dll';             Why = 'bare name that is not in System32' }
        @{ Name = 'own class';       Server = 'C:\Program Files\Acme Suite\other.dll'; Why = 'judged by Test-TcpkComHijack' }
    ) {
        $open = @{ 'C:\Windows\System32' = (New-Ace 0x1301BF); 'C:\Program Files\Acme Suite' = (New-Ace 0x1301BF) }
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $Server)) -More @{ Acl = $open }
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match $Why
        @($script:Opened | Where-Object { $_ -like '\\srv*' -or $_ -like 'S:*' }) | Should -BeNullOrEmpty
    }

    It 'leaves out a LocalServer32 COM never starts because the AppID names a service' {
        $reg = Join-Reg (New-Redirected $script:Emu) (New-Emu "`"$($script:Bad)`"" -SubKey 'LocalServer32' -AppId $script:AppG) @{
            "$($script:Cls)\AppID\$($script:AppG)" = @{ LocalService = 'OtherSvc' }
            'HKLM\SYSTEM\CurrentControlSet\Services\OtherSvc' = @{ ObjectName = 'LocalSystem'; Start = 2; Type = 16 } }
        $f = Invoke-Cr $reg -Files $script:Bad
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match 'COM never starts'
    }

    It 'counts AutoTreatAs and values that are no CLSID, and follows neither' {
        $reg = Join-Reg (New-ComClass -Clsid $script:Own -Server $script:Dll -SubKey 'InprocServer32' -View '64' -More @{ AutoTreatAs = @{ '' = $script:Emu } }) (New-Emu $script:Bad)
        $f = Invoke-Cr $reg -Files $script:Bad
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match 'AutoTreatAs'
        $f = Invoke-Cr (New-Redirected 'Other.Class')
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match 'not a CLSID'
    }

    It 'ignores a class that is redirected to itself' {
        Invoke-Cr (New-Redirected $script:Own) | Should -BeNullOrEmpty
    }

    It 'names an ACL that was refused' {
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Good)) -Files $script:Good -More @{ Acl = @{ $script:Good = 'unread' } }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.redirect-unread'
        $f[0].Evidence | Should -Match 'emu\.dll'
    }

    It 'ignores the redirection of a class that is not the target''s' {
        $reg = Join-Reg (New-ComClass -Clsid $script:Own -Server 'C:\Program Files\Other\Acme Suite\x.dll' -SubKey 'InprocServer32' -View '64' -More @{ TreatAs = @{ '' = $script:Emu } }) (New-Emu $script:Bad)
        Invoke-Cr $reg -Files $script:Bad | Should -BeNullOrEmpty
    }
}

Describe 'TreatAs of the scanning user' {

    BeforeAll {
        $script:UserKey = "HKCU\Software\Classes\CLSID\$($script:Own)\TreatAs"
        $script:Plain = New-ComClass -Clsid $script:Own -Server $script:Dll -SubKey 'InprocServer32' -View '64'
    }

    It 'is LOW and names the user' {
        $f = Invoke-Cr (Join-Reg $script:Plain @{ $script:UserKey = @{ '' = $script:Emu } })
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.treatas-per-user'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match 'hive-user=S-1-5-21-1-2-3-1001; loader-class=none-found'
    }

    It 'is not reported when it says the same as HKLM' {
        $f = Invoke-Cr (Join-Reg (New-Redirected $script:Emu) (New-Emu $script:Good) @{ $script:UserKey = @{ '' = $script:Emu } }) -Files $script:Good
        $f | Should -BeNullOrEmpty
    }

    It 'is named when it was refused' {
        $f = Invoke-Cr $script:Plain -More @{ Unread = $script:UserKey }
        (Only $f 'comhijack.redirect-unread')[0].Evidence | Should -Match 'HKCU'
    }
}

Describe 'ProgIDs the code activates' {

    It 'reports a class whose file a standard user can replace' {
        $f = Invoke-Cr (Join-Reg (New-ProgId) (New-Emu $script:Bad)) -Files $script:Bad -Activations (New-Act)
        $h = Only $f 'comhijack.progid-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Severity | Should -Be 'MEDIUM'
        $h[0].Confidence | Should -Be 'Confirmed'
        $h[0].AttributionBasis | Should -Be 'established-code'
        $h[0].Evidence | Should -Match 'progid=Other\.Tool; activated-in=Acme\.Main::Run; source=il; view=64; via=clsid'
        $h[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'is HIGH across a boundary when a service or an elevated program activates it: <Class>' -ForEach @(@{ Class = 'system' }, @{ Class = 'service-account' }, @{ Class = 'elevated' }) {
        $h = Only (Invoke-Cr (Join-Reg (New-ProgId) (New-Emu $script:Bad)) -Files $script:Bad -Activations (New-Act) -Activator $Class) 'comhijack.progid-server-plantable'
        $h[0].Severity | Should -Be 'HIGH'
        $h[0].Evidence | Should -Match "loader-class=$Class; boundary=true"
    }

    It 'does not lend the rights of the activator to an out-of-process server' {
        $h = Only (Invoke-Cr (Join-Reg (New-ProgId) (New-Emu "`"$($script:Bad)`"" -SubKey 'LocalServer32')) -Files $script:Bad -Activations (New-Act) -Activator 'system') 'comhijack.progid-server-plantable'
        $h[0].Severity | Should -Be 'MEDIUM'
        $h[0].Evidence | Should -Match 'loader-class=none-found'
    }

    It 'reads the view of the activating process only' {
        $reg = Join-Reg (New-ProgId) (New-Emu $script:Bad -View '32') (New-Emu $script:Good -View '64')
        Invoke-Cr $reg -Files $script:Bad, $script:Good -Activations (New-Act -Bitness '64') | Should -BeNullOrEmpty
        (Only (Invoke-Cr $reg -Files $script:Bad, $script:Good -Activations (New-Act -Bitness '32')) 'comhijack.progid-server-plantable')[0].Confidence | Should -Be 'Confirmed'
    }

    It 'is a lead when the bitness is open and only one view is affected, a fact when both are' {
        $reg = Join-Reg (New-ProgId) (New-Emu $script:Bad -View '32') (New-Emu $script:Good -View '64')
        (Only (Invoke-Cr $reg -Files $script:Bad, $script:Good -Activations (New-Act -Bitness 'any')) 'comhijack.progid-server-plantable')[0].Confidence | Should -Be 'Inferred'
        $both = Only (Invoke-Cr (Join-Reg (New-ProgId) (New-Emu $script:Bad -View '')) -Files $script:Bad -Activations (New-Act -Bitness 'any')) 'comhijack.progid-server-plantable'
        $both.Count | Should -Be 1
        $both[0].Confidence | Should -Be 'Confirmed'
    }

    It 'is a lead when the bitness is open and the class is registered for one bitness only' {
        $reg = Join-Reg (New-ProgId) (New-Emu $script:Bad -View '32')
        $h = Only (Invoke-Cr $reg -Files $script:Bad -Activations (New-Act -Bitness 'any')) 'comhijack.progid-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Confidence | Should -Be 'Inferred'
        # An out-of-process server of one view is found from both.
        $reg = Join-Reg (New-ProgId) (New-Emu "`"$($script:Bad)`"" -SubKey 'LocalServer32' -View '32')
        (Only (Invoke-Cr $reg -Files $script:Bad -Activations (New-Act -Bitness 'any')) 'comhijack.progid-server-plantable')[0].Confidence | Should -Be 'Confirmed'
    }

    It 'is a lead when the call is in a script' {
        (Only (Invoke-Cr (Join-Reg (New-ProgId) (New-Emu $script:Bad)) -Files $script:Bad -Activations (New-Act -Source 'script')) 'comhijack.progid-server-plantable')[0].Confidence | Should -Be 'Inferred'
    }

    It 'is a lead when the code only looks the ProgID up, and does not say that it activates it' {
        $h = (Only (Invoke-Cr (Join-Reg (New-ProgId) (New-Emu $script:Bad)) -Files $script:Bad -Activations (New-Act -Source 'il-lookup')) 'comhijack.progid-server-plantable')[0]
        $h.Confidence | Should -Be 'Inferred'
        $h.Title | Should -Match 'looked up by acme\.exe'
        $h.Description | Should -Match 'looks up the ProgID'
        $o = (Only (Invoke-Cr (New-ProgId) -Activations (New-Act -Source 'il-lookup')) 'comhijack.progid-orphaned')[0]
        $o.Title | Should -Match '^The target looks up ProgID'
    }

    It 'names the class that is missing behind a TreatAs entry, not the one that is there' {
        $reg = Join-Reg (New-ProgId) (New-Emu $script:Good -More @{ TreatAs = @{ '' = $script:Emu2 } })
        $o = (Only (Invoke-Cr $reg -Files $script:Good -Activations (New-Act)) 'comhijack.progid-orphaned')[0]
        $o.Confidence | Should -Be 'Inferred'
        $o.Evidence | Should -Match ([regex]::Escape("missing=the class $($script:Emu2), which TreatAs of its class $($script:Emu) names, is absent"))
    }

    It 'says so when the time budget ran out while the files were read' {
        $f = Invoke-ComModel -Reg @{} -Data @{ Path = $script:App } -Call {
            Mock Get-TcpkProgIdActivations { $script:TcpkCheckDeadline = (Get-Date).AddSeconds(-1) }
            try { @(Test-TcpkComRedirection -Path $script:TT.Data.Path) } finally { Clear-TcpkCheckBudget }
        }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.redirect-unread'
        $f[0].Evidence | Should -Match 'time budget'
    }

    It 'is a lead for a .NET CodeBase, and a fact for another server of the same class' {
        $key = "64|$($script:Cls)\CLSID\$($script:Emu)"
        $reg = Join-Reg (New-ProgId) @{
            $key = @{ '' = 'x' }
            "$key\InprocServer32" = @{ '' = 'mscoree.dll'; CodeBase = 'file:///C:/Tools/emu.dll' }
            "$key\LocalServer32" = @{ '' = 'C:\Tools\emu.exe' } }
        $h = Only (Invoke-Cr $reg -Files $script:Bad, 'C:\Tools\emu.exe', 'C:\Windows\System32\mscoree.dll' -Activations (New-Act)) 'comhijack.progid-server-plantable'
        $h.Count | Should -Be 2
        @($h | Where-Object { $_.File -like '*.dll' })[0].Confidence | Should -Be 'Inferred'
        @($h | Where-Object { $_.File -like '*.exe' })[0].Confidence | Should -Be 'Confirmed'
    }

    It 'follows CurVer only without a CLSID subkey, and then as a lead' {
        $cur = Join-Reg @{ "$($script:Cls)\Other.Tool\CurVer" = @{ '' = 'Other.Tool.2' } } (New-ProgId 'Other.Tool.2') (New-Emu $script:Bad)
        $h = Only (Invoke-Cr $cur -Files $script:Bad -Activations (New-Act)) 'comhijack.progid-server-plantable'
        $h.Count | Should -Be 1
        $h[0].Confidence | Should -Be 'Inferred'
        $h[0].Evidence | Should -Match 'via=curver; curver=Other\.Tool\.2'
        $direct = Join-Reg $cur (New-ProgId 'Other.Tool' $script:Emu2) (New-Emu $script:Good -Clsid $script:Emu2)
        Invoke-Cr $direct -Files $script:Bad, $script:Good -Activations (New-Act) | Should -BeNullOrEmpty
    }

    It 'reports a ProgID that leads to a missing class as LOW: <Name>' -ForEach @(
        @{ Name = 'class absent';   Sub = 'CLSID';  Value = '{22222222-0000-0000-0000-000000000001}'; Conf = 'Confirmed' }
        @{ Name = 'CurVer broken';  Sub = 'CurVer'; Value = 'Other.Tool.9'; Conf = 'Inferred' }
    ) {
        $f = Invoke-Cr @{ "$($script:Cls)\Other.Tool\$Sub" = @{ '' = $Value } } -Activations (New-Act)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.progid-orphaned'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be $Conf
    }

    It 'does not report a ProgID this host does not have' {
        $f = Invoke-Cr @{} -Activations (New-Act 'Excel.Application')
        Claims $f | Should -BeNullOrEmpty
        Census $f | Should -Match 'ProgID is not registered on this host'
    }

    It 'names a ProgID key that was refused: <Sub>' -ForEach @(@{ Sub = '' }, @{ Sub = '\CLSID' }, @{ Sub = '\CurVer' }) {
        $reg = New-ProgId
        if ($Sub -eq '\CurVer') { $reg = @{ "$($script:Cls)\Other.Tool\CurVer" = @{ '' = 'Other.Tool.2' } } }
        $f = Invoke-Cr $reg -Activations (New-Act) -More @{ Unread = "$($script:Cls)\Other.Tool$Sub" }
        Claims $f | Should -BeNullOrEmpty
        (Only $f 'comhijack.redirect-unread')[0].Evidence | Should -Match 'Other\.Tool'
    }
}

Describe 'Scope and host' {

    It 'does nothing off Windows' {
        $f = InModuleScope TCPK { Mock Assert-TcpkWindows { $false }; Mock Search-TcpkRegData { throw 'not reached' }; @(Test-TcpkComRedirection -Path 'C:\x') }
        $f | Should -BeNullOrEmpty
    }

    It 'names a failed search and a system-wide root' {
        $f = Invoke-Cr (New-Redirected $script:Emu) -More @{ SearchFails = $true }
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Skipped'
        $f = Invoke-Cr (New-Redirected $script:Emu) -Path 'C:\Program Files'
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.redirect-unread'
    }

    It 'knows Program Files where this Windows has it' {
        $reg = New-ComClass -Clsid $script:Own -Server 'D:\Installed\Acme\a.dll' -SubKey 'InprocServer32' -View '64' -More @{ TreatAs = @{ '' = $script:Emu } }
        $run = { @(Test-TcpkComRedirection -Path 'D:\Installed') }
        (Only (Invoke-ComModel -Reg $reg -Call $run) 'comhijack.treatas-orphaned').Count | Should -Be 1
        $f = Invoke-ComModel -Reg $reg -Data @{ Fixed = @{ ProgramFiles64 = 'D:\Installed' } } -Call $run
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'system-wide directory'
    }

    It 'reads the single view of a 32-bit Windows' {
        $f = Invoke-Cr (New-Redirected $script:Emu -View '32') -More @{ Os32 = $true }
        (Only $f 'comhijack.treatas-orphaned').Count | Should -Be 1
    }

    It 'searches once per audited directory, and again after the cache is cleared' {
        $n = Invoke-ComModel -Reg (New-Redirected $script:Emu) -Files $script:Dll -Call {
            $null = Get-TcpkComTargetClasses -Root 'C:\Program Files\Acme Suite'; $script:TT.Searches
            $null = Get-TcpkComTargetClasses -Root 'c:\program files\acme suite\'; $script:TT.Searches
            Clear-TcpkComTargetCache
            $null = Get-TcpkComTargetClasses -Root 'C:\Program Files\Acme Suite'; $script:TT.Searches
        }
        $n[0] | Should -BeGreaterThan 0
        $n[1] | Should -Be $n[0]
        $n[2] | Should -Be (2 * $n[0])
    }

    It 'is cleared at the start of an audit' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1'))
        $src | Should -Match 'Clear-TcpkComTargetCache'
        foreach ($c in 'Test-TcpkComRedirection', 'Test-TcpkTypeLibHijack') { $src | Should -Match ([regex]::Escape("_RunCheck '$c'")) }
    }
}

Describe 'Helpers' {

    It 'takes the most specific directory name as the search text: <Root>' -ForEach @(
        @{ Root = 'C:\Program Files\Acme Suite';              Want = 'Acme Suite|ACMESU~1' }
        @{ Root = 'C:\Program Files\Acme\bin';                Want = 'Acme' }
        @{ Root = 'C:\Users\longprofilename\AppData\Local\Programs\Acme'; Want = 'Acme' }
        @{ Root = 'C:\Program Files';                         Want = '' }
    ) {
        $got = InModuleScope TCPK -Parameters @{ r = $Root } {
            param($r)
            Mock Get-TcpkDirShortName { if ($Dir -eq 'C:\Program Files\Acme Suite') { 'ACMESU~1' } else { '' } }
            @(Get-TcpkRootSearchTerms -Names (Get-TcpkRootNames -Root $r)) -join '|'
        }
        $got | Should -Be $Want
    }

    It 'places <Path> below the directory: <Want>' -ForEach @(
        @{ Path = 'c:\PROGRAM files\acme suite\x\a.dll';  Want = 'C:\Program Files\Acme Suite\x\a.dll' }
        @{ Path = 'C:/Program Files/Acme Suite/a.dll';    Want = 'C:\Program Files\Acme Suite\a.dll' }
        @{ Path = 'C:\PROGRA~1\ACMESU~1\a.dll';           Want = 'C:\Program Files\Acme Suite\a.dll' }
        @{ Path = 'C:\PROGRA~1\ACMESU~2\a.dll';           Want = '' }
        @{ Path = 'C:\Program Files\Acme Suite 2\a.dll';  Want = '' }
        @{ Path = 'C:\Program Files\Acme Suite';          Want = '' }
        @{ Path = 'D:\Program Files\Acme Suite\a.dll';    Want = '' }
        @{ Path = '';                                     Want = '' }
    ) {
        $got = InModuleScope TCPK -Parameters @{ x = $Path } {
            param($x)
            $n = @([pscustomobject]@{ Long = 'C:'; Short = '' }, [pscustomobject]@{ Long = 'Program Files'; Short = 'PROGRA~1' }, [pscustomobject]@{ Long = 'Acme Suite'; Short = 'ACMESU~1' })
            ConvertTo-TcpkTreePath -Path $x -Names $n
        }
        $got | Should -Be $Want
    }

    It 'asks a share for no 8.3 names' {
        InModuleScope TCPK {
            Mock Get-TcpkDirShortName { 'X~1' }
            @(Get-TcpkRootNames -Root '\\srv\share\Acme').Long | Should -Contain 'Acme'
            Should -Invoke Get-TcpkDirShortName -Times 0 -Exactly
        }
    }
}

# reg.exe is replaced by a function that prints what reg.exe prints.
Describe 'Search-TcpkRegData' {

    BeforeAll {
        function Invoke-Srd([string[]]$Out, [int]$Code, [string]$View = '64') {
            InModuleScope TCPK -Parameters @{ o = $Out; x = $Code; v = $View } {
                param($o, $x, $v)
                $script:TtReg = @{ Out = $o; Code = $x; Argv = @() }
                Mock Test-TcpkIsWindows { $true }
                function script:reg.exe { $script:TtReg.Argv = @($args); $script:TtReg.Out; $global:LASTEXITCODE = $script:TtReg.Code }
                try {
                    $r = Search-TcpkRegData -Key 'HKLM\SOFTWARE\Classes\CLSID' -Text 'Acme Suite' -View $v
                    [pscustomobject]@{ Ok = $r.Ok; Keys = @($r.Keys); Error = $r.Error; Argv = ($script:TtReg.Argv -join '|') }
                } finally { Remove-Item -LiteralPath 'function:reg.exe' }
            }
        }
        $script:Hit = @('', 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{11111111-0000-0000-0000-000000000001}\InprocServer32',
            '    (Standard)    REG_SZ    C:\Program Files\Acme Suite\x.dll', '    HKLM\a value with the name of a key    REG_SZ    Acme Suite', '', 'Ende der Suche: 1 Treffer gefunden.')
    }

    It 'reads the key lines, whatever the language of the rest' {
        $r = Invoke-Srd $script:Hit 0
        $r.Ok | Should -BeTrue
        $r.Keys | Should -Be 'HKLM\SOFTWARE\Classes\CLSID\{11111111-0000-0000-0000-000000000001}\InprocServer32'
        $r.Argv | Should -Be 'query|HKLM\SOFTWARE\Classes\CLSID|/s|/f|Acme Suite|/d|/reg:64'
        (Invoke-Srd $script:Hit 0 '32').Argv | Should -Match '\|/reg:32$'
        (Invoke-Srd $script:Hit 0 'Default').Argv | Should -Match '\|/d$'
    }

    It 'tells no match (exit code 1 and a summary line) from a failure (exit code 1 and nothing)' {
        $r = Invoke-Srd @('', 'End of search: 0 match(es) found.') 1
        $r.Ok | Should -BeTrue
        $r.Keys.Count | Should -Be 0
        $r = Invoke-Srd @() 1
        $r.Ok | Should -BeFalse
        $r.Error | Should -Match 'exit code 1'
    }
}

# The same two functions on a real Windows. Read only.
Describe 'Registry search and 8.3 names on this Windows' -Skip:(-not $script:OnWindows) {

    It 'finds a class of Windows, finds nothing for text that is nowhere, and reports a key that is not there' {
        InModuleScope TCPK {
            $base = 'HKLM\SOFTWARE\Classes\CLSID'
            foreach ($v in @(Get-TcpkComViews)) {
                $hit = Search-TcpkRegData -Key $base -Text 'shell32.dll' -View $v
                $hit.Ok | Should -BeTrue
                @($hit.Keys).Count | Should -BeGreaterThan 0
                @($hit.Keys | Where-Object { -not "$_".StartsWith("$base\", [System.StringComparison]::OrdinalIgnoreCase) }).Count | Should -Be 0
                $none = Search-TcpkRegData -Key @($hit.Keys)[0] -Text ([guid]::NewGuid().ToString('N')) -View $v
                $none.Error | Should -BeNullOrEmpty
                $none.Ok | Should -BeTrue
                @($none.Keys).Count | Should -Be 0
            }
            (Search-TcpkRegData -Key "$base\{$([guid]::NewGuid())}" -Text 'x').Ok | Should -BeFalse
        }
    }

    It 'gives a directory a name without a separator' {
        InModuleScope TCPK {
            $n = Get-TcpkDirShortName -Dir $env:ProgramFiles
            $n | Should -Not -BeNullOrEmpty
            $n | Should -Not -Match '[\\/]'
            Get-TcpkDirShortName -Dir "$env:ProgramFiles\$([guid]::NewGuid())" | Should -Be ''
        }
    }
}

Describe 'ProgIDs in scripts' {

    It 'takes literal calls in .vbs, .wsf and .hta and nothing else' {
        $dir = Join-Path $TestDrive 'scripts'
        [void][IO.Directory]::CreateDirectory($dir)
        $call = 'CreateObject("{0}")'
        [IO.File]::WriteAllText((Join-Path $dir 'a.vbs'), "Set x = $($call -f 'Acme.One')`r`nSet y = CreateObject(name)`r`nSet z = $($call -f 'Acme\Bad')")
        [IO.File]::WriteAllText((Join-Path $dir 'b.hta'), "var x = new ActiveXObject('Acme.Two');")
        [IO.File]::WriteAllText((Join-Path $dir 'c.txt'), ($call -f 'Acme.Text'))
        $got = InModuleScope TCPK -Parameters @{ d1 = $dir } { param($d1) @(Get-TcpkProgIdActivations -Path $d1) }
        @($got.ProgId | Sort-Object) -join ',' | Should -Be 'Acme.One,Acme.Two'
        @($got | Where-Object { $_.Source -ne 'script' -or $_.Bitness -ne 'any' }) | Should -BeNullOrEmpty
    }
}

Describe 'ProgIDs in IL' -Skip:(-not $script:CanIl) {

    BeforeAll {
        $script:IlDir = Join-Path $TestDrive 'il'
        [void][IO.Directory]::CreateDirectory($script:IlDir)
        # Never run: the assembly is only read. C# 5.
        Add-Type -OutputAssembly (Join-Path $script:IlDir 'AcmeClient.dll') -OutputType Library -TypeDefinition @'
using System;
public class AcmeClient {
    public static Type Plain() { return Type.GetTypeFromProgID("Acme.Plain"); }
    public static Type Throwing() { return Type.GetTypeFromProgID("Acme.Throwing", true); }
    public static Type LocalServer() { return Type.GetTypeFromProgID("Acme.Null", null, false); }
    public static Type Remote() { return Type.GetTypeFromProgID("Acme.Remote", "otherhost", false); }
    public static Type Variable(string name) { return Type.GetTypeFromProgID(name); }
    public static string Text() { return "Acme.JustText"; }
    public static Type Again() { return Type.GetTypeFromProgID("Acme.Plain"); }
}
'@
        $script:IlDir2 = Join-Path $TestDrive 'il2'
        [void][IO.Directory]::CreateDirectory($script:IlDir2)
        # PowerShell 7 references the Visual Basic library by itself.
        $vb = @{}
        if ($PSVersionTable.PSEdition -ne 'Core') { $vb.ReferencedAssemblies = 'Microsoft.VisualBasic' }
        Add-Type @vb -OutputAssembly (Join-Path $script:IlDir2 'AcmeMaker.dll') -OutputType Library -TypeDefinition @'
using System;
public class AcmeMaker {
    public static bool Installed() { return Type.GetTypeFromProgID("Acme.Probe") != null; }
    public static bool HasLater() { return Type.GetTypeFromProgID("Acme.Later") != null; }
    public static object Later() { return Activator.CreateInstance(Type.GetTypeFromProgID("Acme.Later")); }
    public static object Vb() { return Microsoft.VisualBasic.Interaction.CreateObject("Acme.Vb", ""); }
    public static object Other() { return Activator.CreateInstance(typeof(AcmeMaker)); }
}
'@
        $script:Il = @(InModuleScope TCPK -Parameters @{ d1 = $script:IlDir } { param($d1) Mock Test-TcpkDllResolveOs64 { $true }; @(Get-TcpkProgIdActivations -Path $d1) })
    }

    It 'takes the literal first argument of each overload, once per file' {
        @($script:Il.ProgId | Sort-Object) -join ',' | Should -Be 'Acme.Null,Acme.Plain,Acme.Throwing'
    }

    It 'names the method and leaves the bitness of an AnyCPU library open' {
        $x = @($script:Il | Where-Object { $_.ProgId -eq 'Acme.Throwing' })[0]
        $x.Site | Should -Be 'AcmeClient::Throwing'
        $x.Source | Should -Be 'il-lookup'
        $x.Bitness | Should -Be 'any'
    }

    It 'tells code that creates the object from code that looks the name up' {
        $got = @(InModuleScope TCPK -Parameters @{ d1 = $script:IlDir2 } { param($d1) @(Get-TcpkProgIdActivations -Path $d1) })
        @($got | Sort-Object ProgId | ForEach-Object { "$($_.ProgId)=$($_.Source)@$($_.Site)" }) -join ',' |
            Should -Be 'Acme.Later=il@AcmeMaker::Later,Acme.Probe=il-lookup@AcmeMaker::Installed,Acme.Vb=il@AcmeMaker::Vb'
    }
}

Describe 'Bitness of a managed module' {

    It '<Arch> <Kind> flags <Flags> on a <Os>-bit Windows is <Want>' -ForEach @(
        @{ Arch = 'AMD64'; Kind = 'Dll';     Flags = 1; Os = 64; Want = '64' }
        @{ Arch = 'I386';  Kind = 'Dll';     Flags = 3; Os = 64; Want = '32' }
        @{ Arch = 'I386';  Kind = 'Dll';     Flags = 1; Os = 64; Want = 'any' }
        @{ Arch = 'I386';  Kind = 'Console'; Flags = 1; Os = 64; Want = '64' }
        @{ Arch = 'I386';  Kind = 'Windows'; Flags = 1; Os = 32; Want = '32' }
    ) {
        InModuleScope TCPK -Parameters @{ a = $Arch; k = $Kind; f = $Flags; o = $Os } {
            param($a, $k, $f, $o)
            # Loads the reader, which defines the attribute type.
            $null = Get-TcpkCecilAssembly -DllPath ([object].Assembly.Location)
            $script:TtOs = ($o -eq 64)
            Mock Test-TcpkDllResolveOs64 { $script:TtOs }
            Get-TcpkManagedBitness -Module ([pscustomobject]@{ Architecture = $a; Kind = $k; Attributes = $f })
        } | Should -Be $Want
    }
}
