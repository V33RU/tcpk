#requires -Version 5.1
# Test-TcpkSystemProviderLoadPoints and the system families of _ProviderLoadPoint.ps1. Host state comes
# from the made-up host of _LoadPointHost.ps1: nothing reads the real registry or disk.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')

    $script:App = 'C:\Program Files\Acme'
    $script:Dll = 'C:\Program Files\Acme\prov.dll'
    $script:Svc = 'HKLM\SYSTEM\CurrentControlSet\Services'
    $script:Order = 'HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
    $script:GpExt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
    $script:Cse = '{CCCCCCCC-0000-0000-0000-000000000003}'
    $script:Wr = @(Ace $script:Users 0x2)

    function NetReg([string]$Dll, [string]$Name = 'AcmeNP', $Class = 2, [string]$Order = 'RDPNP,LanmanWorkstation,AcmeNP') {
        $v = [ordered]@{ 'ProviderPath' = @('ExpandString', $Dll); 'Name' = @('String', 'Acme Network') }
        if ($null -ne $Class) { $v['Class'] = @('DWord', $Class) }
        $r = @{ "$($script:Svc)\$Name\NetworkProvider" = $v }
        if ($null -ne $Order) { $r[$script:Order] = [ordered]@{ 'ProviderOrder' = @('String', $Order) } }
        return $r
    }
    function PerfReg([string]$Lib, [string]$Name = 'AcmeSvc', $Off = $null, [bool]$Collect = $true, [string]$Image = '"C:\Program Files\Acme\svc.exe" -k run', $Start = 2) {
        $v = [ordered]@{ 'Library' = @('String', $Lib); 'Open' = @('String', 'OpenAcme') }
        if ($Collect) { $v['Collect'] = @('String', 'CollectAcme') }
        if ($null -ne $Off) { $v['Disable Performance Counters'] = @('DWord', $Off) }
        $s = [ordered]@{ 'ImagePath' = @('ExpandString', $Image) }
        if ($null -ne $Start) { $s['Start'] = @('DWord', $Start) }
        return @{ "$($script:Svc)\$Name\Performance" = $v; "$($script:Svc)\$Name" = $s }
    }
    function CseReg([string]$Dll, $NoMachine = $null, $NoUser = $null, [switch]$Ran) {
        $v = [ordered]@{ '' = @('String', 'Acme policy'); 'DllName' = @('ExpandString', $Dll) }
        if ($null -ne $NoMachine) { $v['NoMachinePolicy'] = @('DWord', $NoMachine) }
        if ($null -ne $NoUser) { $v['NoUserPolicy'] = @('DWord', $NoUser) }
        $r = @{ "$($script:GpExt)\$($script:Cse)" = $v }
        if ($Ran) { $r["HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Extension-List\$($script:Cse)"] = [ordered]@{ 'Status' = @('DWord', 0) } }
        return $r
    }
    function OdbcReg([string]$Driver, [string]$Setup = '', [string]$View = '64', [string]$Dsn = '') {
        $sfx = ''
        if ($View -eq '32') { $sfx = '|32' }
        $v = [ordered]@{ 'Driver' = @('String', $Driver) }
        if ($Setup) { $v['Setup'] = @('String', $Setup) }
        $r = @{ "HKLM\SOFTWARE\ODBC\ODBCINST.INI\Acme ODBC$sfx" = $v; "HKLM\SOFTWARE\ODBC\ODBCINST.INI\ODBC Drivers$sfx" = [ordered]@{ 'Acme ODBC' = @('String', 'Installed') } }
        if ($Dsn) { $r["HKLM\SOFTWARE\ODBC\ODBC.INI\$Dsn$sfx"] = [ordered]@{ 'Driver' = @('String', $Driver) } }
        return $r
    }
    function Ctx([string]$Class, [string]$Unsure = '') {
        [pscustomobject]@{ Kind = 'service'; Name = 'AcmeSvc'; Account = 'LocalSystem'; Class = $Class; Via = ''; Tag = 'service:AcmeSvc:LocalSystem'; StartIn = @(); HostImage = ''; Unsure = $Unsure; UnloadOnStop = $false; Wrapper = '' }
    }
    function Invoke-Sys([hashtable]$Model, [string]$Path = $script:App) {
        $Model.Data = $Path
        @(Invoke-OnHost $Model {
            # PE facts of programs: lower-case path -> @{ Is64; Imports }.
            Mock Read-TcpkPe {
                $script:TT.Opened.Add("$Path")
                $i = $null
                if ($script:TT.ContainsKey('PeInfo')) { $i = $script:TT.PeInfo["$Path".ToLowerInvariant()] }
                if ($i) { [pscustomobject]@{ IsPE32Plus = [bool]$i.Is64; Imports = @($i.Imports); DelayImports = @() } }
            }
            Test-TcpkSystemProviderLoadPoints -Path $script:TT.Data
        })
    }
}

Describe 'Network providers' {
    It 'a credential manager in ProviderOrder that a standard user can replace is HIGH, Confirmed, boundary=true' {
        $w = Only (Invoke-Sys @{ Reg = (NetReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.network-provider-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Evidence | Should -Match 'loader-class=system'
        $w[0].Evidence | Should -Match 'boundary=true'
        $w[0].Evidence | Should -Match 'receives=logon-password'
        $w[0].Evidence | Should -Match 'provider-order=3/3'
    }
    It 'a healthy provider in Program Files gives nothing above INFO' {
        $f = Invoke-Sys @{ Reg = (NetReg '%ProgramFiles%\Acme\prov.dll'); Files = @($script:Dll) }
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        (Only $f 'loadpoint.network-provider')[0].Subject | Should -Be $script:Dll
    }
    It '<Why>: <Sev> <Conf>, boundary <Bound>' -ForEach @(
        @{ Why = 'in ProviderOrder without the credential class'; Class = 1; Order = 'AcmeNP'; Sev = 'HIGH'; Conf = 'Inferred'; Bound = $false }
        @{ Why = 'in ProviderOrder with Class not set'; Class = $null; Order = 'acmenp'; Sev = 'HIGH'; Conf = 'Inferred'; Bound = $false }
        @{ Why = 'not in ProviderOrder'; Class = 2; Order = 'RDPNP,LanmanWorkstation'; Sev = 'LOW'; Conf = 'Confirmed'; Bound = $false }
        @{ Why = 'no ProviderOrder at all'; Class = 2; Order = $null; Sev = 'LOW'; Conf = 'Confirmed'; Bound = $false }
    ) {
        $w = Only (Invoke-Sys @{ Reg = (NetReg $script:Dll -Class $Class -Order $Order); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.network-provider-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be $Conf
        ($w[0].Evidence -match 'boundary=true') | Should -Be $Bound
    }
    It 'a variable in a REG_SZ path makes the credential manager a lead without a boundary' {
        $reg = NetReg '%ProgramFiles%\Acme\prov.dll'
        $reg["$($script:Svc)\AcmeNP\NetworkProvider"]['ProviderPath'] = @('String', '%ProgramFiles%\Acme\prov.dll')
        $w = Only (Invoke-Sys @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.network-provider-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'a refused ProviderOrder is a lead and is named' {
        $f = Invoke-Sys @{ Reg = (NetReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Unread = @($script:Order) }
        $w = Only $f 'loadpoint.network-provider-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
        (Only $f 'loadpoint.system-provider-unread')[0].Evidence | Should -Match 'NetworkProvider\\Order \(access-denied\)'
    }
}

Describe 'Performance counter libraries' {
    It 'an active library a standard user can replace is HIGH, Confirmed, boundary=true' {
        $w = Only (Invoke-Sys @{ Reg = (PerfReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.perf-library-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Evidence | Should -Match 'boundary=true'
        $w[0].Evidence | Should -Match 'loader=process:WmiPrvSE.exe'
    }
    It '<Why>: <Sev> <Conf>, no boundary' -ForEach @(
        @{ Why = 'counters disabled'; Off = 1; Collect = $true; Start = 2; Sev = 'LOW'; Conf = 'Confirmed'; State = 'counters-disabled' }
        @{ Why = 'an unknown disable value'; Off = 4; Collect = $true; Start = 2; Sev = 'HIGH'; Conf = 'Inferred'; State = 'counters-flag' }
        @{ Why = 'no Collect function'; Off = $null; Collect = $false; Start = 2; Sev = 'HIGH'; Conf = 'Inferred'; State = 'no-collect' }
        @{ Why = 'a disabled service'; Off = 0; Collect = $true; Start = 4; Sev = 'HIGH'; Conf = 'Inferred'; State = 'service-disabled' }
    ) {
        $w = Only (Invoke-Sys @{ Reg = (PerfReg $script:Dll -Off $Off -Collect $Collect -Start $Start); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.perf-library-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be $Conf
        $w[0].Evidence | Should -Match "state=$State;"
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'a library whose service key was not read is a lead without a boundary' {
        $f = Invoke-Sys @{ Reg = (PerfReg $script:Dll -Start 4); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Unread = @("$($script:Svc)\AcmeSvc") }
        $w = Only $f 'loadpoint.perf-library-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'state=service-unread;'
        $w[0].Evidence | Should -Match 'service-start=not-read'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
        (Only $f 'loadpoint.system-provider-unread')[0].Evidence | Should -Match 'Services\\AcmeSvc \(access-denied\)'
    }
    It 'ties a library outside the tree through the image of the service, <Why>' -ForEach @(
        @{ Why = 'quoted with arguments'; Image = '"C:\Program Files\Acme\svc.exe" -k run' }
        @{ Why = 'unquoted with a space and arguments'; Image = 'C:\Program Files\Acme\svc.exe -k run' }
        @{ Why = 'with %ProgramFiles%'; Image = '%ProgramFiles%\Acme\svc.exe' }
        @{ Why = 'without the extension'; Image = '"C:\Program Files\Acme\svc"' }
    ) {
        $lib = 'C:\AcmeData\perf\acmeperf.dll'
        $f = Invoke-Sys @{ Reg = (PerfReg $lib -Image $Image); Files = @('C:\Program Files\Acme\svc.exe') }
        $r = Only $f 'loadpoint.perf-library'
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'attribution=service-image'
        $w = Only $f 'loadpoint.perf-library-writable'
        $w[0].Title | Should -Match 'is missing and can be created'
        $w[0].Evidence | Should -Match ([regex]::Escape('plant-dir=C:\; '))
    }
    It 'does not tie a library to a service whose image is <Why>' -ForEach @(
        @{ Why = 'outside the tree'; Image = '"C:\Other\svc.exe"' }
        @{ Why = 'a bare name'; Image = 'svc.exe' }
        @{ Why = 'on a share'; Image = '\\srv\share\Acme\svc.exe' }
        @{ Why = 'a relative path'; Image = 'Acme\svc.exe -k run' }
    ) {
        $lib = 'C:\AcmeData\perf\acmeperf.dll'
        $f = Invoke-Sys @{ Reg = (PerfReg $lib -Image $Image); Files = @('C:\Program Files\Acme\svc.exe', 'C:\Other\svc.exe') }
        (Only $f 'loadpoint.perf-library').Count | Should -Be 0
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        (Only $f 'loadpoint.system-provider-census')[0].Evidence | Should -Match 'perf=1;.*other-dlls=1'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
    It 'lets the active service speak for a library two services name, the disabled one first' {
        $reg = (PerfReg $script:Dll 'AAA' -Off 1) + (PerfReg $script:Dll 'BBB')
        $w = Only (Invoke-Sys @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.perf-library-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Evidence | Should -Match 'service=BBB;'
        $w[0].Evidence | Should -Match 'registrations=2'
    }
    It 'says a bare library name is not in System32 and claims nothing about where the search goes on' {
        $f = Invoke-Sys @{ Reg = (PerfReg 'acmeperf.dll'); Files = @('C:\Program Files\Acme\svc.exe') }
        $r = Only $f 'loadpoint.perf-library'
        $r.Count | Should -Be 1
        $r[0].Subject | Should -Be 'C:\Windows\System32\acmeperf.dll'
        $r[0].Evidence | Should -Match 'bare-name-not-in-system32=true'
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        $f = Invoke-Sys @{ Reg = (PerfReg 'acmeperf.dll'); Files = @('C:\Program Files\Acme\svc.exe', 'C:\Windows\System32\acmeperf.dll') }
        (Only $f 'loadpoint.perf-library')[0].Evidence | Should -Not -Match 'bare-name-not-in-system32'
    }
    It 'counts the libraries of Windows and reports none' {
        $f = Invoke-Sys @{ Reg = (PerfReg '%SystemRoot%\system32\perfos.dll' 'PerfOS' -Image '') + (PerfReg 'netfxperf.dll' '.NETFramework' -Image ''); Files = @('C:\Windows\System32\perfos.dll', 'C:\Windows\System32\netfxperf.dll') }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('loadpoint.system-provider-census')
        $f[0].Evidence | Should -Match 'network=0; perf=2; gp-cse=0; odbc=0; target-dlls=0; other-dlls=2'
    }
}

Describe 'Group Policy client-side extensions' {
    It '<Why>: <Sev> <Conf>, boundary <Bound>' -ForEach @(
        @{ Why = 'the Group Policy records show it ran'; Ran = $true; NoM = $null; NoU = $null; Sev = 'HIGH'; Conf = 'Confirmed'; Bound = $true }
        @{ Why = 'no record names it'; Ran = $false; NoM = $null; NoU = $null; Sev = 'HIGH'; Conf = 'Inferred'; Bound = $false }
        @{ Why = 'it is for user policy only'; Ran = $false; NoM = 1; NoU = 0; Sev = 'HIGH'; Conf = 'Inferred'; Bound = $false }
        @{ Why = 'it is off for machine and user policy'; Ran = $true; NoM = 1; NoU = 1; Sev = 'LOW'; Conf = 'Confirmed'; Bound = $false }
    ) {
        $w = Only (Invoke-Sys @{ Reg = (CseReg $script:Dll $NoM $NoU -Ran:$Ran); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.gp-cse-writable'
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be $Conf
        ($w[0].Evidence -match 'boundary=true') | Should -Be $Bound
    }
    It 'a refused processing record leaves it a lead and is named' {
        $k = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History'
        $f = Invoke-Sys @{ Reg = (CseReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Unread = @($k) }
        $w = Only $f 'loadpoint.gp-cse-writable'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'processing-record=unread'
        (Only $f 'loadpoint.system-provider-unread')[0].Evidence | Should -Match 'Group Policy\\History \(access-denied\)'
    }
}

Describe 'ODBC drivers' {
    It 'a driver a SYSTEM service of the target may load is an Inferred HIGH lead without a boundary' {
        $svc = "$($script:App)\svc.exe"
        $f = Invoke-Sys @{ Reg = (OdbcReg $script:Dll -Dsn 'AcmeDb'); Files = @($script:Dll, $svc); Acl = @{ $script:Dll = $script:Wr }
            Images = @{ $svc = @(Ctx 'system') }; PeInfo = @{ $svc.ToLowerInvariant() = @{ Is64 = $true; Imports = @('kernel32.dll', 'odbc32.dll') } } }
        $w = Only $f 'loadpoint.odbc-driver-writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'loader-class=system'
        $w[0].Evidence | Should -Match 'system-dsn=AcmeDb'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'does not take <Why> for a privileged consumer' -ForEach @(
        @{ Why = 'a program that does not import odbc32.dll'; Imports = @('kernel32.dll'); Unsure = ''; Is64 = $true }
        @{ Why = 'a context that is not established'; Imports = @('odbc32.dll'); Unsure = 'wrapper config unread'; Is64 = $true }
        @{ Why = 'a 32-bit program for a 64-bit driver'; Imports = @('odbc32.dll'); Unsure = ''; Is64 = $false }
    ) {
        $svc = "$($script:App)\svc.exe"
        $w = Only (Invoke-Sys @{ Reg = (OdbcReg $script:Dll); Files = @($script:Dll, $svc); Acl = @{ $script:Dll = $script:Wr }
            Images = @{ $svc = @(Ctx 'system' $Unsure) }; PeInfo = @{ $svc.ToLowerInvariant() = @{ Is64 = $Is64; Imports = $Imports } } }) 'loadpoint.odbc-driver-writable'
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Evidence | Should -Match 'loader-class=none-found'
        $w[0].Evidence | Should -Match 'loader-lookup=complete'
    }
    It 'a privileged program of the target that could not be read leaves the search incomplete' {
        $svc = "$($script:App)\svc.exe"
        $f = Invoke-Sys @{ Reg = (OdbcReg $script:Dll); Files = @($script:Dll, $svc); Acl = @{ $script:Dll = $script:Wr }; Images = @{ $svc = @(Ctx 'system') } }
        $w = Only $f 'loadpoint.odbc-driver-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'loader-lookup=incomplete'
        $w[0].Evidence | Should -Not -Match 'boundary=true'
        (Only $f 'loadpoint.system-provider-unread')[0].Evidence | Should -Match 'svc\.exe \(not read as a program'
    }
    It 'a <Why> of such a service leaves the search complete' -ForEach @(
        @{ Why = 'missing program'; Img = 'C:\Program Files\Acme\gone.exe'; There = $false }
        @{ Why = 'batch file'; Img = 'C:\Program Files\Acme\run.cmd'; There = $true }
    ) {
        $files = @($script:Dll)
        if ($There) { $files += $Img }
        $w = Only (Invoke-Sys @{ Reg = (OdbcReg $script:Dll); Files = $files; Acl = @{ $script:Dll = $script:Wr }; Images = @{ $Img = @(Ctx 'system') } }) 'loadpoint.odbc-driver-writable'
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Evidence | Should -Match 'loader-lookup=complete'
    }
    It 'an incomplete search keeps a writable driver HIGH, as a lead' {
        $w = Only (Invoke-Sys @{ Reg = (OdbcReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Tasks = 'partial' }) 'loadpoint.odbc-driver-writable'
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Inferred'
        $w[0].Evidence | Should -Match 'loader-lookup=incomplete'
    }
    It 'grades a Setup DLL LOW, and a DLL that is both by its Driver role' {
        $s = "$($script:App)\setup.dll"
        $f = Invoke-Sys @{ Reg = (OdbcReg $script:Dll $s); Files = @($script:Dll, $s); Acl = @{ $script:Dll = $script:Wr; $s = $script:Wr } }
        $w = Only $f 'loadpoint.odbc-driver-writable'
        $w.Count | Should -Be 2
        ($w | Where-Object { $_.File -eq $s }).Severity | Should -Be 'LOW'
        ($w | Where-Object { $_.File -eq $script:Dll }).Severity | Should -Be 'MEDIUM'
        $f = Invoke-Sys @{ Reg = (OdbcReg $script:Dll $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }
        $w = Only $f 'loadpoint.odbc-driver-writable'
        $w.Count | Should -Be 1
        $w[0].Evidence | Should -Match 'state=driver;'
        $w[0].Evidence | Should -Match 'registrations=2'
    }
    It 'resolves the 32-bit driver list for 32-bit programs' {
        $x = 'C:\Program Files (x86)\Acme\prov.dll'
        $f = Only (Invoke-Sys @{ Reg = (OdbcReg '%ProgramFiles%\Acme\prov.dll' -View '32'); Files = @($x) } -Path 'C:\Program Files (x86)\Acme') 'loadpoint.odbc-driver'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $x
    }
}

Describe 'What was not read, and other hosts' {
    It 'names a refused service list in a Skipped record and claims nothing' {
        $f = Invoke-Sys @{ Reg = (PerfReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }; Unread = @($script:Svc) }
        (Only $f 'loadpoint.perf-library').Count | Should -Be 0
        $u = Only $f 'loadpoint.system-provider-unread'
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -Match 'Services \(access-denied\)'
    }
    It 'ties nothing to a system-wide -Path' {
        $f = Invoke-Sys @{ Reg = (NetReg $script:Dll) + (PerfReg $script:Dll 'Other'); Files = @($script:Dll, 'C:\Program Files\Acme\svc.exe'); Acl = @{ $script:Dll = $script:Wr } } -Path 'C:\Program Files'
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        (Only $f 'loadpoint.system-provider-census')[0].Evidence | Should -Match 'attribution-enabled=False'
    }
    It 'never opens a DLL or a program on a share' {
        $f = Invoke-Sys @{ Reg = (NetReg '\\srv\share\np.dll') + (CseReg 'S:\cse.dll') + (OdbcReg '\\srv\share\odbc.dll') }
        (Only $f 'loadpoint.system-provider-census')[0].Evidence | Should -Match 'network=1; perf=0; gp-cse=1; odbc=1'
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'does not open a program on a share to learn whether it uses ODBC' {
        $svc = '\\srv\share\Acme\svc.exe'
        $f = Invoke-Sys @{ Reg = (OdbcReg '\\srv\share\Acme\prov.dll'); Images = @{ $svc = @(Ctx 'system') }
            PeInfo = @{ $svc.ToLowerInvariant() = @{ Is64 = $true; Imports = @('odbc32.dll') } } } -Path '\\srv\share\Acme'
        $r = Only $f 'loadpoint.odbc-driver'
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'loader-class=none-found'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
    It 'stops at -MaxKeys and says so' {
        $f = Invoke-OnHost @{ Reg = (PerfReg $script:Dll) + (PerfReg $script:Dll 'Second'); Files = @($script:Dll); Data = $script:App } { Test-TcpkSystemProviderLoadPoints -Path $script:TT.Data -MaxKeys 4 }
        (Only $f 'loadpoint.system-provider-unread')[0].Evidence | Should -Match 'the cap of 4 registry keys \(-MaxKeys\) was reached'
    }
    It 'emits nothing off Windows' -Skip:($env:OS -eq 'Windows_NT') {
        @(Test-TcpkSystemProviderLoadPoints -Path $TestDrive -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'reads the providers of a real host and ties none of them to an empty directory' -Skip:($env:OS -ne 'Windows_NT') {
        $f = @(Test-TcpkSystemProviderLoadPoints -Path $TestDrive)
        (Only $f 'loadpoint.system-provider-census').Count | Should -Be 1
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
}

Describe 'Registration' {
    It 'is exported and run by Invoke-TcpkAudit' {
        Get-Command Test-TcpkSystemProviderLoadPoints -Module TCPK -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        $runner = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public\Invoke-TcpkAudit.ps1'
        (Get-Content -LiteralPath $runner -Raw) | Should -Match ([regex]::Escape("_RunCheck 'Test-TcpkSystemProviderLoadPoints'"))
    }
}
