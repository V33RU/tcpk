#requires -Version 5.1
# What a service runs behind its own image (_ServicePayload.ps1, _PlantFacts.ps1) and
# Test-TcpkServicePayload: wrapper children, wrapper configuration, DLL arguments, PATH and start
# directory. The host is the model of TaskDllTargets.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    foreach ($x in @(@('TaskDllTargets.Tests.ps1', 'Invoke-LaunchHost'), @('DllPlantNative.Tests.ps1', 'New-TestPe'))) {
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) $x[0]), [ref]$tok, [ref]$err)
        $fnName = $x[1]
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    $script:App = 'C:\Program Files\Acme Suite'
    $script:Exe = "$($script:App)\node.exe"
    $script:Nssm = "$($script:App)\nssm.exe"
    $script:Svc = 'HKLM\SYSTEM\CurrentControlSet\Services'
    $script:Par = "$($script:Svc)\Acme\Parameters"
    $script:Lib = 'C:\AcmeLib'
    $script:Ghost = @{ $script:Exe = @(@{ Name = 'tcpkghost.dll' }) }
    # A service that nssm.exe runs.
    function Nssm([hashtable]$Values = @{}, [hashtable]$More = @{}) {
        $v = @{ Application = $script:Exe }
        foreach ($k in $Values.Keys) { $v[$k] = $Values[$k] }
        $h = @{ Files = @($script:Nssm, $script:Exe, "$($script:Lib)\x.txt"); Services = @(@{ Name = 'Acme'; PathName = "`"$($script:Nssm)`"" }); Reg = @{ $script:Par = $v } }
        foreach ($k in $More.Keys) { $h[$k] = $More[$k] }
        return $h
    }
    # A service with a program of its own and a PATH in its Environment value.
    function Own([string]$PathText, [hashtable]$More = @{}) {
        $h = @{ Files = @($script:Exe, "$($script:Lib)\x.txt"); Services = @(@{ Name = 'Acme'; PathName = "`"$($script:Exe)`"" }); Names = $script:Ghost
            Reg = @{ "$($script:Svc)\Acme" = @{ Environment = [string[]]@('A=1', "PATH=$PathText") } } }
        foreach ($k in $More.Keys) { $h[$k] = $More[$k] }
        return $h
    }
    function Invoke-Chk([hashtable]$H, [string]$Path = $script:App) { @(Invoke-LaunchHost -H $H -Arg @($Path) -Block { param($x) Test-TcpkServicePayload -Path $x }) }
    function Get-Index([hashtable]$H) { Invoke-LaunchHost -H $H -Block { Get-TcpkLoaderHostIndex } }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('service.', '') + ":$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    $script:Skip = 'payload-not-evaluated:INFO:Skipped'
}

Describe 'The program behind a wrapper gets the context of the service' {
    It '<Case>' -ForEach @(
        @{ Case = 'nssm.exe'; Img = 'nssm.exe'; W = 'nssm' }
        @{ Case = 'nssm64.exe'; Img = 'nssm64.exe'; W = 'nssm' }
        @{ Case = 'srvany.exe'; Img = 'srvany.exe'; W = 'srvany' }
        @{ Case = 'srvany-ng.exe'; Img = 'srvany-ng.exe'; W = 'srvany' }
        @{ Case = 'a renamed nssm, by its version resource'; Img = 'AcmeSvc.exe'; Ver = 'NSSM 64-bit | The non-sucking service manager | nssm.exe | nssm'; W = 'nssm' }
        @{ Case = 'another program with a value of that name'; Img = 'AcmeSvc.exe'; Ver = 'Acme | Acme service | AcmeSvc.exe | '; W = '' }
        @{ Case = 'a name that only starts like it'; Img = 'nssmonitor.exe'; Ver = ''; W = '' }
    ) {
        $image = "$($script:App)\$Img"
        $r = Invoke-LaunchHost -H @{ Files = @($image, $script:Exe); Services = @(@{ Name = 'Acme'; PathName = "`"$image`""; StartName = 'NT SERVICE\Acme' }); Reg = @{ $script:Par = @{ Application = $script:Exe } } } -Arg @("$Ver") -Block {
            param($v)
            $script:TT.Ver = $v
            Mock Get-TcpkImageVersionText { $script:TT.Ver }
            Get-TcpkLoaderHostIndex
        }
        $k = $script:Exe.ToLowerInvariant()
        $r.Map.ContainsKey($image.ToLowerInvariant()) | Should -BeTrue -Because 'the image of the service stays in the index'
        if (-not $W) {
            $r.Map.ContainsKey($k) | Should -BeFalse
            $r.Payloads[0].Unsure | Should -Be 'image-not-recognised-as-a-wrapper'
            return
        }
        $r.Map[$k][0].Tag | Should -Be "service:Acme:NT SERVICE\Acme under $W"
        $r.Map[$k][0].Class | Should -Be 'service-account'
        $r.Payloads[0].Wrapper | Should -Be $W
    }
    It 'Application <Raw>: <Status> <Want>' -ForEach @(
        @{ Raw = '"C:\Acme\node.exe"'; Want = 'C:\Acme\node.exe' }
        @{ Raw = 'C:\Acme Inc\node'; Want = 'C:\Acme Inc\node.exe' }
        @{ Raw = '%ProgramFiles%\Acme\node.exe'; Want = 'C:\Program Files\Acme\node.exe' }
        @{ Raw = '%LOCALAPPDATA%\node.exe'; Status = 'unresolved-variable'; Want = '%LOCALAPPDATA%\node.exe' }
        @{ Raw = 'node.exe'; Want = 'C:\Program Files\Acme Suite\node.exe' }
        @{ Raw = 'java'; Status = 'unrooted'; Want = 'java.exe' }
        @{ Raw = '\\srv\share\node.exe'; Status = 'network'; Want = '\\srv\share\node.exe' }
        @{ Raw = 'S:\node.exe'; Status = 'mapped-drive'; Want = 'S:\node.exe' }
    ) {
        if (-not $Status) { $Status = 'local' }
        $r = Get-Index (Nssm @{ Application = $Raw })
        $r.Payloads[0].Status | Should -Be $Status
        $r.Payloads[0].Program | Should -Be $Want
        $r.Map.ContainsKey($Want.ToLowerInvariant()) | Should -Be ($Status -eq 'local')
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'no context for <Case>' -ForEach @(
        @{ Case = 'a disabled service'; M = @{ StartMode = 'Disabled'; Start = 4 } }
        @{ Case = 'a service the registry calls disabled'; M = @{ Start = 4 } }
        @{ Case = 'a per-user service'; M = @{ Type = 0x50 } }
    ) {
        $s = @{ Name = 'Acme'; PathName = "`"$($script:Nssm)`"" }
        foreach ($k in $M.Keys) { $s[$k] = $M[$k] }
        $h = Nssm @{} @{ Services = @($s); KeyAcl = @{ $script:Par = 'D:(A;;KA;;;BU)' } }
        (Get-Index $h).Map.ContainsKey($script:Exe.ToLowerInvariant()) | Should -BeFalse
        (Invoke-Chk $h).Count | Should -Be 0
    }
    It 'reads nothing for a service in svchost.exe' {
        $null = Get-Index @{ Services = @(@{ Name = 'Shared'; PathName = 'C:\Windows\System32\svchost.exe -k netsvcs' }) }
        @($script:Asked | Where-Object { $_ -like '*\Shared\Parameters' }).Count | Should -Be 1 -Because 'only the ServiceDll value is read'
    }
    It 'the import checks see it: class and tag of the program in the tree' {
        $r = Invoke-LaunchHost -H (Nssm) -Block { Get-TcpkLoaderContextSummary -Contexts @((Get-TcpkLoaderHostIndex).Map.Values | ForEach-Object { $_ } | Where-Object { $_.Wrapper } | ForEach-Object { Copy-TcpkLoaderContext -Context $_ -Via 'node.exe' }) }
        $r.Token | Should -Be 'service:Acme:LocalSystem under nssm via node.exe'
    }
}

Describe 'A wrapper whose program is not known leaves the search for a loader open' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'no wrapper on this host'; P = $null; Want = 'evaluated' }
        @{ Case = 'the program was read'; P = @{ Program = 'C:\Acme\node.exe'; Status = 'local' }; Want = 'evaluated' }
        @{ Case = 'the configuration was refused'; P = @{ Error = 'Parameters (access-denied)' }; Want = 'partial' }
        @{ Case = 'a file that names no wrapper was refused'; P = @{ Error = 'x (access-denied)'; Wrapper = ''; Config = '' }; Want = 'evaluated' }
        @{ Case = 'a variable hides the directory of a program with a name of the target'; P = @{ Program = '%ACME%\node.exe'; Status = 'unresolved-variable' }; Want = 'partial' }
        @{ Case = 'the same without a directory or extension'; P = @{ Program = 'node'; Status = 'unrooted' }; Want = 'partial' }
        @{ Case = 'a program the target does not have'; P = @{ Program = 'python.exe'; Status = 'unrooted' }; Want = 'evaluated' }
        @{ Case = 'the configuration of another service'; P = @{ Program = 'node.exe'; Status = 'unrooted'; Unsure = 'configuration-names-another-service' }; Want = 'evaluated' }
    ) {
        $list = @()
        if ($P) {
            $o = @{ Service = 'Acme'; Wrapper = 'nssm'; Config = 'HKLM\x'; Program = ''; Status = ''; Unsure = ''; Error = '' }
            foreach ($k in $P.Keys) { $o[$k] = $P[$k] }
            $list = @([pscustomobject]$o)
        }
        InModuleScope TCPK -Parameters @{ l = $list } { param($l) Get-TcpkServicePayloadState -Payloads $l -Programs @('C:\Acme\node.exe', 'C:\Acme\agent.exe') } | Should -Be $Want
    }
    It 'the host index has what that needs: Parameters key <Case>' -ForEach @(
        @{ Case = 'read'; Deny = $false; Want = 'evaluated' }, @{ Case = 'refused'; Deny = $true; Want = 'partial' }
    ) {
        $h = Nssm
        if ($Deny) { $h.Reg = @{ $script:Par = '!denied' } }
        $i = Get-Index $h
        InModuleScope TCPK -Parameters @{ l = @($i.Payloads) } { param($l) Get-TcpkServicePayloadState -Payloads $l -Programs @('C:\Program Files\Acme Suite\node.exe') } | Should -Be $Want
    }
    It 'the importer context says so: <Want>' -ForEach @(@{ Err = 'x (access-denied)'; Want = ',wrappers:partial' }, @{ Err = ''; Want = '' }) {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $dir
        $exe = Join-Path $dir 'node.exe'
        $null = New-TestPe -Path $exe -Imports @(@{ Dll = 'tcpkghost.dll'; Names = @('F') })
        $r = InModuleScope TCPK -Parameters @{ f = $exe; d = $dir; e = $Err } {
            param($f, $d, $e)
            $script:TT = [pscustomobject]@{ Service = 'Acme'; Wrapper = 'nssm'; Config = 'HKLM\x'; Program = ''; Status = ''; Unsure = ''; Error = $e }
            Mock Get-TcpkLoaderHostIndex { [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Hosted = @{}; ServiceDlls = 'evaluated'; DllCommands = @(); Payloads = @($script:TT) } }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Get-TcpkTargetCommandDlls { [pscustomobject]@{ State = 'evaluated'; Items = @(); Unread = @() } }
            Clear-TcpkLoaderContextCache
            try { $l = Get-TcpkImporterLoaderContext -ImporterPath $f -Root $d; [pscustomobject]@{ Token = $l.HostToken; Complete = (Test-TcpkLoaderLookupComplete -Loader $l) } } finally { Clear-TcpkLoaderContextCache }
        }
        $r.Token | Should -Be "services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated$Want"
        $r.Complete | Should -Be (-not $Want)
    }
}

Describe 'WinSW configuration' {
    BeforeAll {
        $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-winsw-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
        $script:Xml = "$($script:App)\AcmeSvc.xml"
        $script:Img = "$($script:App)\AcmeSvc.exe"
        function Save-Xml([string]$Text) { $f = Join-Path $script:FixDir ([guid]::NewGuid().ToString('N') + '.xml'); [IO.File]::WriteAllText($f, $Text); return $f }
        $script:Good = '<service><id>Acme</id><name>Acme</name><executable>%BASE%\node.exe</executable><arguments>a.js</arguments><workingdirectory>C:\AcmeLib</workingdirectory><env name="PATH" value="%BASE%\lib;C:\AcmeLib;%PATH%"/></service>'
        function Winsw([string]$Text = $script:Good, [hashtable]$More = @{}, [string]$Line = "`"$($script:App)\AcmeSvc.exe`"", [string]$At = $script:Xml) {
            $h = @{ Files = @($script:Img, $script:Exe, $At, "$($script:Lib)\x.txt"); Services = @(@{ Name = 'Acme'; PathName = $Line }); XmlFile = (Save-Xml $Text) }
            foreach ($k in $More.Keys) { $h[$k] = $More[$k] }
            return $h
        }
        # The file the check names is a text path; its content is in the fixture.
        function Invoke-Winsw([hashtable]$H, [scriptblock]$Block = { param($f, $x) Test-TcpkServicePayload -Path $x }) {
            @(Invoke-LaunchHost -H $H -Arg @($H.XmlFile, $script:App, "$Block") -Block {
                param($f, $x, $b)
                $script:TT.XmlFile = $f
                $script:TT.Real = ${function:Read-TcpkWinswConfig}
                Mock Read-TcpkWinswConfig { & $script:TT.Real -Path $script:TT.XmlFile }
                & ([scriptblock]::Create($b)) $f $x
            })
        }
    }
    AfterAll {
        if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'names program, start directory and environment' {
        $r = Invoke-Winsw (Winsw) { Get-TcpkLoaderHostIndex }
        $r[0].Map[$script:Exe.ToLowerInvariant()][0].Tag | Should -Be 'service:Acme:LocalSystem under winsw'
        $r[0].Payloads[0].Config | Should -Be $script:Xml
        $r[0].Payloads[0].StartIn | Should -Be 'C:\AcmeLib'
        $r[0].Payloads[0].Env[0].Name | Should -Be 'PATH'
    }
    It 'is also found through the .xml on the command line' {
        $x = 'C:\Program Files\Acme Suite\conf\a.xml'
        $r = Invoke-Winsw (Winsw -At $x -Line "`"$($script:Img)`" `"$x`"") { Get-TcpkLoaderHostIndex }
        $r[0].Payloads[0].Config | Should -Be $x
    }
    It '<Case>' -ForEach @(
        @{ Case = 'another root element'; T = '<config><executable>C:\x.exe</executable></config>'; N = 0 }
        @{ Case = 'no program'; T = '<service><id>Acme</id></service>'; N = 0 }
        @{ Case = 'the id of another service is a lead'; T = '<service><id>Other</id><executable>%BASE%\node.exe</executable></service>'; N = 1; Unsure = 'configuration-names-another-service' }
        @{ Case = 'broken XML is not read'; T = '<service><id>'; N = 1; Err = $true }
        @{ Case = 'an external entity is not fetched'; T = '<!DOCTYPE service [<!ENTITY e SYSTEM "file:///etc/hostname">]><service><id>Acme</id><executable>&e;</executable></service>'; N = 1; Err = $true }
    ) {
        $r = Invoke-Winsw (Winsw $T) { Get-TcpkLoaderHostIndex }
        @($r[0].Payloads).Count | Should -Be $N
        $r[0].Map.ContainsKey($script:Exe.ToLowerInvariant()) | Should -BeFalse
        if ($Unsure) { $r[0].Payloads[0].Unsure | Should -Be $Unsure }
        if ($Err) {
            $r[0].Payloads[0].Error | Should -Match 'AcmeSvc\.xml'
            Get-Rules (Invoke-Winsw (Winsw $T)) | Should -Be $script:Skip
        }
    }
    It 'a file that is too large is not read' {
        $r = InModuleScope TCPK -Parameters @{ f = (Save-Xml $script:Good) } { param($f) $old = $script:TcpkWrapperXmlMax; $script:TcpkWrapperXmlMax = 10; try { Read-TcpkWinswConfig -Path $f } catch { "$_" } finally { $script:TcpkWrapperXmlMax = $old } }
        $r | Should -Match 'larger than 10 bytes'
    }
    It 'a configuration behind a link to a share is not opened' {
        $r = Invoke-Winsw (Winsw -More @{ Links = @{ $script:App = '\\srv\share' } }) { Get-TcpkLoaderHostIndex }
        @($r[0].Payloads).Count | Should -Be 0
        $script:Opened | Should -Not -Contain $script:Xml
    }
    It 'a configuration that is itself a link to a share is not looked for' {
        $r = Invoke-Winsw (Winsw -More @{ Links = @{ $script:Xml = '\\srv\share\a.xml' } }) { Get-TcpkLoaderHostIndex }
        @($r[0].Payloads).Count | Should -Be 0
        $script:Opened | Should -Not -Contain $script:Xml
    }
    It 'a configuration a standard user can write: HIGH, Confirmed, with a boundary' {
        $f = Invoke-Winsw (Winsw -More @{ Acl = @{ $script:Xml = 'full' } })
        Get-Rules $f | Should -Be 'wrapper-config-writable:HIGH:Confirmed'
        $f[0].File | Should -Be $script:Xml
        $f[0].Evidence | Should -Match 'item=file; file=replaceable; .*starts=C:\\Program Files\\Acme Suite\\node\.exe; loader=service:Acme:LocalSystem under winsw; loader-class=system; .*boundary=true$'
    }
    It 'with the permissions Windows gives it: nothing' {
        (Invoke-Winsw (Winsw)).Count | Should -Be 0
    }
    It 'a PATH of the wrapper, with %BASE% and %PATH%' {
        $f = Invoke-Winsw (Winsw -More @{ Names = $script:Ghost; Acl = @{ $script:Lib = 'add' } })
        Get-Rules $f | Should -Be 'env-path-plant:HIGH:Confirmed startdir-plant:HIGH:Inferred'
        $e = @($f | Where-Object { $_.RuleId -like '*env-path*' })[0]
        $e.Evidence | Should -BeLike "names=tcpkghost.dll; imported-by=node.exe; search-dir=C:\AcmeLib; writable-by=*; directory-from=winsw-environment; loader=service:Acme:LocalSystem under winsw; loader-class=system; loader-host=services:evaluated; plant-dir=C:\AcmeLib; boundary=true"
    }
}

Describe 'Registry configuration of NSSM and srvany' {
    It 'a key a standard user can write: HIGH, Confirmed, with a boundary' {
        $f = Invoke-Chk (Nssm @{} @{ KeyAcl = @{ $script:Par = 'D:(A;;KA;;;BA)(A;;0x2;;;BU)' } })
        Get-Rules $f | Should -Be 'wrapper-config-writable:HIGH:Confirmed'
        $f[0].File | Should -Be $script:Par
        $f[0].Evidence | Should -Match '^item=key; writable-by=.*boundary=true$'
        $f[0].AttributionBasis | Should -Match '^established'
    }
    It 'an image that is not known as a wrapper is a lead without a boundary' {
        $w = "$($script:App)\AcmeSvc.exe"
        $f = Invoke-Chk (Nssm @{} @{ Files = @($w, $script:Exe); Services = @(@{ Name = 'Acme'; PathName = "`"$w`"" }); KeyAcl = @{ $script:Par = 'D:(A;;KA;;;BU)' } })
        Get-Rules $f | Should -Be 'wrapper-config-writable:HIGH:Inferred'
        $f[0].Evidence | Should -Match 'unverified=image-not-recognised-as-a-wrapper$'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'the permissions Windows gives the key'; S = 'D:(A;;KA;;;BA)(A;;KR;;;BU)'; Want = '' }
        @{ Case = 'a key without a DACL'; S = 'D:NO_ACCESS_CONTROL'; Want = 'wrapper-config-writable:HIGH:Confirmed' }
        @{ Case = 'permissions that are refused'; S = 'unread'; Want = 'payload-not-evaluated:INFO:Skipped' }
    ) {
        Get-Rules (Invoke-Chk (Nssm @{} @{ KeyAcl = @{ $script:Par = $S } })) | Should -Be $Want
    }
    It 'a wrapper and a program of another product are not reported' {
        $h = Nssm @{ Application = 'C:\Other\node.exe' } @{ Files = @("$($script:App)\a.txt", 'C:\Other\nssm.exe'); Services = @(@{ Name = 'Acme Suite'; PathName = 'C:\Other\nssm.exe' }); KeyAcl = @{ "$($script:Svc)\Acme Suite\Parameters" = 'D:(A;;KA;;;BU)' } }
        $h.Reg = @{ "$($script:Svc)\Acme Suite\Parameters" = @{ Application = 'C:\Other\node.exe' } }
        (Invoke-Chk $h).Count | Should -Be 0
    }
    It 'the wrapper elsewhere, its program in the tree' {
        $h = Nssm @{} @{ Files = @($script:Exe, 'C:\Tools\nssm.exe'); Services = @(@{ Name = 'Acme'; PathName = 'C:\Tools\nssm.exe' }); KeyAcl = @{ $script:Par = 'D:(A;;KA;;;BU)' } }
        Get-Rules (Invoke-Chk $h) | Should -Be 'wrapper-config-writable:HIGH:Confirmed'
    }
    It 'names a Parameters key and a service key that were refused' {
        $h = Nssm
        $h.Reg = @{ $script:Par = '!denied' }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'Parameters \(access-denied\)'
        $h = Nssm
        $h.Reg["$($script:Svc)\Acme"] = '!denied'
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'Services\\Acme \(access-denied\)'
    }
    It 'names a program that was not looked at' {
        $f = Invoke-Chk (Nssm @{ Application = '\\srv\share\node.exe' })
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'node\.exe.*\(network, not opened\)'
    }
}

Describe 'A bare program name beside a wrapper that is behind a link to a share' {
    It 'is not looked for there' {
        $r = Get-Index (Nssm @{ Application = 'node.exe' } @{ Links = @{ $script:App = '\\srv\share\app' } })
        $r.Payloads[0].Status | Should -Be 'unrooted'
        $script:Opened | Should -Not -Contain $script:Exe
    }
}

Describe 'DLL argument of a service' {
    BeforeAll {
        $script:Dll = "$($script:App)\acme.dll"
        function Dll([string]$Line, [hashtable]$More = @{}) {
            $s = @{ Name = 'Acme'; PathName = $Line }
            foreach ($k in $More.Keys) { $s[$k] = $More[$k] }
            return @{ Files = @($script:Dll); Acl = @{ $script:Dll = 'full' }; Services = @($s) }
        }
    }
    It '<Line>' -ForEach @(
        @{ Line = 'C:\Windows\System32\rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Main' }
        @{ Line = '"%SystemRoot%\System32\rundll32.exe" "C:\Program Files\Acme Suite\acme.dll",Main' }
        @{ Line = 'rundll32 "C:\Program Files\Acme Suite\acme.dll",Main' }
        @{ Line = 'C:\Windows\System32\regsvr32.exe /s "C:\Program Files\Acme Suite\acme.dll"' }
    ) {
        $f = Invoke-Chk (Dll $Line)
        Get-Rules $f | Should -Be 'dllarg-plantable:HIGH:Confirmed'
        $f[0].Evidence | Should -Match 'loader=service:Acme:LocalSystem in (rundll32|regsvr32)\.exe; loader-class=system; loader-host=services:evaluated; plant-dir=.*boundary=true$'
    }
    It 'no finding for <Case>' -ForEach @(
        @{ Case = 'a disabled service'; M = @{ StartMode = 'Disabled' } }
        @{ Case = 'a per-user service'; M = @{ Type = 0x50 } }
    ) {
        (Invoke-Chk (Dll 'rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Main' $M)).Count | Should -Be 0
    }
    It 'through a wrapper' {
        $h = Nssm @{ Application = 'C:\Windows\System32\rundll32.exe'; AppParameters = 'acme.dll,Main'; AppDirectory = $script:App } @{ Acl = @{ $script:Dll = 'full' } }
        $h.Files += $script:Dll
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'dllarg-plantable:HIGH:Inferred'
        $f[0].Evidence | Should -Match 'loader=service:Acme:LocalSystem under nssm in rundll32\.exe'
    }
}

Describe 'The start directory of a wrapper is searched before its PATH' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'it has the DLL, protected'; In = 'C:\Program Files\Acme Work'; F = 'C:\Program Files\Acme Work\tcpkghost.dll'; Want = '' }
        @{ Case = 'it does not have the DLL'; In = 'C:\Program Files\Acme Work'; F = 'C:\Program Files\Acme Work\other.dll'; Want = 'env-path-plant:HIGH:Confirmed'; B = $true }
        @{ Case = 'it was not opened'; In = '\\srv\share\work'; F = 'C:\AcmeLib\y.txt'; Want = 'env-path-plant:HIGH:Inferred payload-not-evaluated:INFO:Skipped'; B = $false }
        @{ Case = 'it is on the PATH too and the DLL in it can be replaced'; In = 'C:\AcmeLib'; F = 'C:\AcmeLib\tcpkghost.dll'; Want = 'env-path-plant:HIGH:Confirmed startdir-plant:HIGH:Inferred'; B = $true }
        @{ Case = 'the current directory is out of the search on this host'; In = 'C:\Program Files\Acme Work'; F = 'C:\Program Files\Acme Work\tcpkghost.dll'; Off = $true; Want = 'env-path-plant:HIGH:Confirmed'; B = $true }
    ) {
        $h = Nssm @{ AppDirectory = $In; AppEnvironmentExtra = [string[]]@('PATH=C:\AcmeLib;%PATH%') } @{ Names = $script:Ghost; Acl = @{ $script:Lib = 'add'; "$($script:Lib)\tcpkghost.dll" = 'full' } }
        $h.Files += $F
        $f = @(Invoke-LaunchHost -H $h -Arg @($script:App, [bool]$Off) -Block {
            param($x, $out)
            if ($out) { Mock Get-TcpkCwdSearchPolicy { [pscustomobject]@{ Cwd = 'removed'; SafeModeOff = $false; Tokens = @(); NotRead = @() } } }
            Test-TcpkServicePayload -Path $x
        })
        Get-Rules $f | Should -Be $Want
        if ($Want) { (@($f | Where-Object { $_.RuleId -like '*env-path*' })[0].Evidence -match 'boundary=true$') | Should -Be $B }
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
}

Describe 'PATH text of a service' {
    It '<Case>: "<Want>"' -ForEach @(
        @{ Case = 'a wildcard is no directory'; P = 'C:\Gone\lib\*'; Want = '' }
        @{ Case = 'a stray quote is no directory'; P = 'C:\Gone"lib'; Want = '' }
        @{ Case = 'the directories after it count'; P = 'C:\Gone\lib\*;C:\AcmeLib'; Want = 'env-path-plant:HIGH:Confirmed' }
        @{ Case = 'a missing directory'; P = 'C:\Gone\lib'; Want = 'env-path-plant:HIGH:Confirmed' }
    ) {
        $f = Invoke-Chk (Nssm @{ AppEnvironmentExtra = [string[]]@("PATH=$P") } @{ Names = $script:Ghost; Acl = @{ $script:Lib = 'add' } })
        Get-Rules $f | Should -Be $Want
        if ($Want) { $f[0].Evidence | Should -Match 'boundary=true$' }
    }
    It 'the program is shown as it is spelled on disk' {
        $f = @(Invoke-LaunchHost -H (Own $script:Lib @{ Acl = @{ $script:Lib = 'add' } }) -Arg @($script:App, $script:Exe) -Block {
            param($x, $e)
            $script:TT.Disk = $e
            Mock Resolve-TcpkPathCase { if ($Path -ieq $script:TT.Disk) { $script:TT.Disk } else { $Path } }
            Test-TcpkServicePayload -Path $x
        })
        $f[0].File | Should -BeExactly $script:Exe
        $f[0].Subject | Should -BeExactly "$($script:Exe)|$($script:Lib)|Acme"
    }
}

Describe 'PATH and start directory of a service program' {
    It 'a PATH in the Environment value: HIGH, a lead with a boundary' {
        $f = Invoke-Chk (Own "$($script:Lib);C:\Windows" @{ Acl = @{ $script:Lib = 'add' } })
        Get-Rules $f | Should -Be 'env-path-plant:HIGH:Inferred'
        $f[0].File | Should -Be $script:Exe
        $f[0].Subject | Should -Be "$($script:Exe)|$($script:Lib)|Acme"
        $f[0].Evidence | Should -BeLike 'names=tcpkghost.dll; imported-by=node.exe; search-dir=C:\AcmeLib; *directory-from=service-environment; loader=service:Acme:LocalSystem; *unverified=service-environment-replaces-the-machine-path; plant-dir=C:\AcmeLib; boundary=true'
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a directory with the permissions of Program Files'; P = 'C:\Program Files\Acme Lib'; Want = '' }
        @{ Case = 'System32 and Windows'; P = 'C:\Windows\System32;C:\Windows'; Want = '' }
        @{ Case = 'the directory of the program is the question of the import checks'; P = 'C:\Program Files\Acme Suite'; A = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = '' }
        @{ Case = 'below ProgramData'; P = 'C:\ProgramData\Acme'; Want = 'env-path-plant:HIGH:Inferred'; Ev = 'acl=windows-default' }
        @{ Case = 'a missing directory that can be created'; P = 'C:\Gone\lib'; Want = 'env-path-plant:HIGH:Inferred'; Ev = 'creatable-under=C:\\; ' }
        @{ Case = 'an earlier directory has the file, protected'; P = 'C:\Program Files\Acme Lib;C:\AcmeLib'; F = 'C:\Program Files\Acme Lib\tcpkghost.dll'; Want = '' }
        @{ Case = 'a later directory has the file'; P = 'C:\AcmeLib;C:\Program Files\Acme Lib'; F = 'C:\Program Files\Acme Lib\tcpkghost.dll'; Want = 'env-path-plant:HIGH:Inferred'; Ev = '^names=tcpkghost' }
        @{ Case = 'the directory has the file and it can be replaced'; P = 'C:\AcmeLib'; F = 'C:\AcmeLib\tcpkghost.dll'; A = @{ 'C:\AcmeLib\tcpkghost.dll' = 'full' }; Want = 'env-path-plant:HIGH:Inferred'; Ev = '^replaceable=tcpkghost' }
        @{ Case = 'the directory has the file and it is protected'; P = 'C:\AcmeLib'; F = 'C:\AcmeLib\tcpkghost.dll'; Want = '' }
        @{ Case = 'the machine PATH comes first and has the file'; P = '%PATH%;C:\AcmeLib'; F = 'C:\Tools\tcpkghost.dll'; Want = '' }
        @{ Case = 'the machine PATH comes later'; P = 'C:\AcmeLib;%PATH%'; F = 'C:\Tools\tcpkghost.dll'; Want = 'env-path-plant:HIGH:Inferred' }
        @{ Case = 'a writable directory of the machine PATH is not the service''s'; P = '%PATH%'; A = @{ 'C:\Tools' = 'full' }; F = 'C:\Tools\x.txt'; Want = '' }
    ) {
        $acl = @{ $script:Lib = 'add' }
        foreach ($k in @(if ($A) { $A.Keys })) { $acl[$k] = $A[$k] }
        $files = @($script:Exe, "$($script:Lib)\x.txt", 'C:\Program Files\Acme Lib\x.txt', 'C:\ProgramData\Acme\x.txt')
        if ($F) { $files += $F }
        $f = Invoke-Chk (Own $P @{ Acl = $acl; Files = $files; MachPath = 'C:\Windows\System32;C:\Tools' })
        Get-Rules $f | Should -Be $Want
        if ($Ev) { $f[0].Evidence | Should -Match $Ev }
    }
    It 'no name that gets to PATH, no finding' {
        (Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'full' }; Names = @{} })).Count | Should -Be 0
    }
    It 'a name that System32 has does not get to PATH' {
        (Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'full' }; Names = @{ $script:Exe = @(@{ Name = 'version.dll'; InSystem32 = $true }) } })).Count | Should -Be 0
    }
    It 'LOW without a boundary when <Case>' -ForEach @(
        @{ Case = 'every name may be taken out of the search'; N = @(@{ Name = 'a.dll'; Delay = $true; NoPath = $true }); Pol = $false }
        @{ Case = 'the program loads only images signed by Microsoft'; N = @(@{ Name = 'a.dll' }); Pol = $true }
    ) {
        $h = Own $script:Lib @{ Acl = @{ $script:Lib = 'add' }; Names = @{ $script:Exe = $N } }
        $f = @(Invoke-LaunchHost -H $h -Arg @($script:App, $Pol) -Block {
            param($x, $pol)
            $script:TT.Signed = $pol
            Mock Get-TcpkImageLoadPolicy { if ($script:TT.Signed) { [pscustomobject]@{ Read = $true; MicrosoftSignedOnly = $true; PreferSystem32 = $false; NoRemoteImages = $false } } }
            Test-TcpkServicePayload -Path $x
        })
        Get-Rules $f | Should -Be 'env-path-plant:LOW:Inferred'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'a free name is used alone when others may be taken out' {
        $f = Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'add' }; Names = @{ $script:Exe = @(@{ Name = 'a.dll'; NoPath = $true }, @{ Name = 'b.dll' }) } })
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match '^names=b\.dll;'
    }
    It 'names what was not opened: <P>' -ForEach @(
        @{ P = '\\srv\share\lib;C:\AcmeLib'; T = 'srv\\share\\lib.* \(network, not opened\)' }
        @{ P = 'S:\lib;C:\AcmeLib'; T = 'mapped-drive' }
        @{ P = '%LOCALAPPDATA%\lib;C:\AcmeLib'; T = 'unresolved-variable' }
        @{ P = 'lib;C:\AcmeLib'; T = 'unrooted' }
    ) {
        $f = Invoke-Chk (Own $P @{ Acl = @{ $script:Lib = 'add' } })
        Get-Rules $f | Should -Be "env-path-plant:HIGH:Inferred $($script:Skip)"
        $e = @($f | Where-Object { $_.RuleId -like '*env-path*' })[0]
        $e.Evidence | Should -Match 'an-earlier-directory-was-not-looked-at'
        $e.Evidence | Should -Not -Match 'boundary=true'
        @($f | Where-Object { $_.RuleId -like '*not-eval*' })[0].Evidence | Should -Match $T
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'a PATH in AppEnvironment of srvany is named as not evaluated' {
        $h = Nssm @{ AppEnvironment = [string[]]@('PATH=C:\AcmeLib') } @{ Names = $script:Ghost; Acl = @{ $script:Lib = 'add' } }
        $h.Files += "$($script:App)\srvany.exe"
        $h.Services = @(@{ Name = 'Acme'; PathName = "`"$($script:App)\srvany.exe`"" })
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'PATH of service Acme \(AppEnvironment of srvany'
    }
    It 'opens no DLL that is a link to a share' {
        $h = Own $script:Lib @{ Acl = @{ $script:Lib = 'add'; "$($script:Lib)\tcpkghost.dll" = 'full' }; Links = @{ "$($script:Lib)\tcpkghost.dll" = '\\srv\share\x.dll' } }
        $h.Files += "$($script:Lib)\tcpkghost.dll"
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'tcpkghost.dll \(a link to a share, not opened\)'
        @($script:Opened) | Should -Not -Contain "$($script:Lib)\tcpkghost.dll"
    }
    It 'a variable the service control manager may not expand' {
        $f = Invoke-Chk (Own '%SystemDrive%\AcmeLib' @{ Acl = @{ $script:Lib = 'add' } })
        $f[0].Evidence | Should -Match 'variable-in-the-directory-is-expanded'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'names permissions and an environment that were refused' {
        $f = Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'unread' } })
        Get-Rules $f | Should -Be $script:Skip
        $h = Own $script:Lib
        $f = @(Invoke-LaunchHost -H $h -Arg @($script:App) -Block {
            param($x)
            Mock Get-TcpkServiceEnvironment { [pscustomobject]@{ Ok = $false; Found = $false; Vars = @(); Error = 'access-denied'; Note = '' } }
            Test-TcpkServicePayload -Path $x
        })
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'environment of service Acme \(access-denied\)'
    }
    It 'PATH of the wrapper: <Case>' -ForEach @(
        @{ Case = 'AppEnvironmentExtra wins'; V = @{ AppEnvironmentExtra = [string[]]@('PATH=C:\AcmeLib;%PATH%') }; Dir = 'C:\\AcmeLib'; From = 'nssm-environment'; Conf = 'Confirmed' }
        @{ Case = 'without one, the Environment value is inherited'; V = @{ AppEnvironmentExtra = [string[]]@('X=1') }; Dir = 'C:\\Other'; From = 'service-environment'; Conf = 'Inferred' }
        @{ Case = 'AppEnvironment without PATH replaces it'; V = @{ AppEnvironment = [string[]]@('X=1') }; Dir = '' }
        @{ Case = 'the last PATH counts'; V = @{ AppEnvironment = [string[]]@('PATH=C:\Other'); AppEnvironmentExtra = [string[]]@('Path=C:\AcmeLib') }; Dir = 'C:\\AcmeLib'; From = 'nssm-environment'; Conf = 'Confirmed' }
    ) {
        $h = Nssm $V @{ Names = $script:Ghost; Acl = @{ $script:Lib = 'add'; 'C:\Other' = 'full' } }
        $h.Reg["$($script:Svc)\Acme"] = @{ Environment = [string[]]@('PATH=C:\Other') }
        $h.Files += 'C:\Other\x.txt'
        $f = Invoke-Chk $h
        if (-not $Dir) { $f.Count | Should -Be 0; return }
        Get-Rules $f | Should -Be "env-path-plant:HIGH:$Conf"
        $f[0].Evidence | Should -Match "search-dir=$Dir; .*directory-from=$From"
    }
    It 'AppDirectory <Case>: <Want>' -ForEach @(
        @{ Case = 'a standard user can write'; V = 'C:\AcmeLib'; Want = 'startdir-plant:HIGH:Inferred' }
        @{ Case = 'of the program itself'; V = 'C:\Program Files\Acme Suite'; Want = '' }
        @{ Case = 'on a share'; V = '\\srv\share'; Want = 'payload-not-evaluated:INFO:Skipped' }
        @{ Case = 'with CWDIllegalInDllSearch 0xFFFFFFFF'; V = 'C:\AcmeLib'; Ill = -1; Want = 'startdir-plant:LOW:Inferred' }
        @{ Case = 'and a name SetDllDirectory may take out'; V = 'C:\AcmeLib'; N = @(@{ Name = 'a.dll'; NoCwd = $true }); Want = 'startdir-plant:LOW:Inferred' }
    ) {
        if (-not $N) { $N = @(@{ Name = 'tcpkghost.dll' }) }
        $h = Nssm @{ AppDirectory = $V } @{ Names = @{ $script:Exe = $N }; Acl = @{ $script:Lib = 'add'; $script:App = 'add' } }
        if ($Ill) { $h.Reg['HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'] = @{ CWDIllegalInDllSearch = $Ill } }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $Want
        if ($Want -like 'startdir-plant:HIGH*') { $f[0].Evidence | Should -Match 'directory-from=start-directory; .*unverified=current-directory-step-for-this-import; plant-dir=C:\\AcmeLib; boundary=true$' }
        if ($Want -like '*LOW*') { $f[0].Evidence | Should -Not -Match 'boundary=true' }
    }
}

Describe 'Test-TcpkServicePayload as a whole' {
    It 'is silent off Windows' {
        (Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'add' }; Off = $true })).Count | Should -Be 0
    }
    It 'says when the service list failed and when the directory holds the whole machine' {
        $f = Invoke-Chk @{ Files = @($script:Exe); Services = 'fail' }
        Get-Rules $f | Should -Be $script:Skip
        $f[0].Evidence | Should -Match 'services: list failed'
        Get-Rules (Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'add' } }) 'C:\Program Files') | Should -Be $script:Skip
    }
    It 'two services with one program are two findings with two subjects' {
        $h = Own $script:Lib @{ Acl = @{ $script:Lib = 'add' } }
        $h.Services += @{ Name = 'Acme2'; PathName = "`"$($script:Exe)`"" }
        $h.Reg["$($script:Svc)\Acme2"] = @{ Environment = [string[]]@("PATH=\\srv\x;$($script:Lib)") }
        $f = @(Invoke-Chk $h | Where-Object { $_.RuleId -like '*env-path*' })
        $f.Count | Should -Be 2
        @($f | ForEach-Object { "$($_.Subject)|$($_.Dimension)" } | Select-Object -Unique).Count | Should -Be 2
    }
    It 'takes one program as -Path' {
        (Invoke-Chk (Own $script:Lib @{ Acl = @{ $script:Lib = 'add' } }) $script:Exe).Count | Should -Be 1
        $h = Own $script:Lib @{ Acl = @{ $script:Lib = 'add' } }
        $h.Files += "$($script:App)\other.exe"
        (Invoke-Chk $h "$($script:App)\other.exe").Count | Should -Be 0
    }
}

Describe 'Get-TcpkProgramSearchNames' {
    BeforeAll {
        $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-names-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
        function Imp([string]$Dll, [string]$Fn = 'F') { @{ Dll = $Dll; Names = @($Fn) } }
        function New-App([string]$Name, [hashtable[]]$Pe) {
            $dir = Join-Path $script:FixDir $Name
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            foreach ($x in $Pe) { $y = $x.Clone(); $y.Path = Join-Path $dir $x.Path; $null = New-TestPe @y }
            return $dir
        }
        function Get-Names([string]$Dir, [string]$Exe = 'app.exe') {
            $r = InModuleScope TCPK -Parameters @{ d = $Dir; e = (Join-Path $Dir $Exe) } {
                param($d, $e)
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Test-TcpkDllInSystemDirs { $Stem -eq 'kernel32.dll' }
                Mock Get-TcpkKnownDllObjectNames { ,[string[]]@() }
                Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
                Mock Get-TcpkLoaderHostIndex { [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Hosted = @{}; ServiceDlls = 'evaluated'; DllCommands = @(); Payloads = @() } }
                Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
                Clear-TcpkDllResolveCache -IncludeHostConstant
                try {
                    $open = New-Object 'System.Collections.Generic.List[string]'
                    $o = Get-TcpkProgramSearchNames -Root $d -Programs @($e) -Open $open
                    $o[(ConvertTo-TcpkLoaderKey $e)]
                } finally { Clear-TcpkDllResolveCache -IncludeHostConstant }
            }
            return (@($r | Where-Object { $_ } | ForEach-Object { "$($_.Name)<$($_.Module)" + $(if ($_.NoCwd) { ' nocwd' }) + $(if ($_.NoPath) { ' nopath' }) }) -join ', ')
        }
    }
    AfterAll {
        if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'imports of the program and of a DLL it brings'; N = 'a'; Pe = @(@{ Path = 'app.exe'; Imports = @(@{ Dll = 'ghost1.dll'; Names = @('F') }, @{ Dll = 'own.dll'; Names = @('F') }, @{ Dll = 'kernel32.dll'; Names = @('F') }) }, @{ Path = 'own.dll'; Imports = @(@{ Dll = 'ghost2.dll'; Names = @('F') }) }, @{ Path = 'loose.dll'; Imports = @(@{ Dll = 'ghost3.dll'; Names = @('F') }) }); Want = 'ghost1.dll<app.exe, ghost2.dll<own.dll' }
        @{ Case = 'DependentLoadFlags keep a static import out'; N = 'b'; Pe = @(@{ Path = 'app.exe'; Imports = @(@{ Dll = 'ghost1.dll'; Names = @('F') }); LoadConfigSize = 0x100; DependentLoadFlags = 0x800 }); Want = '' }
        @{ Case = 'SetDllDirectory closes the current directory only'; N = 'c'; Pe = @(@{ Path = 'app.exe'; Imports = @(@{ Dll = 'kernel32.dll'; Names = @('SetDllDirectoryW') }); DelayImports = @(@{ Dll = 'ghost1.dll'; Names = @('F') }) }); Want = 'ghost1.dll<app.exe nocwd' }
        @{ Case = 'SetDefaultDllDirectories closes both'; N = 'd'; Pe = @(@{ Path = 'app.exe'; Imports = @(@{ Dll = 'kernel32.dll'; Names = @('SetDefaultDllDirectories') }); DelayImports = @(@{ Dll = 'ghost1.dll'; Names = @('F') }) }); Want = 'ghost1.dll<app.exe nocwd nopath' }
    ) {
        Get-Names (New-App $N $Pe) | Should -Be $Want
    }
    It 'a call in the program itself counts when another program loads the same DLL without it (<Fn>)' -ForEach @(
        @{ Fn = 'SetDllDirectoryW'; N = 'e'; Want = 'ghost1.dll<own.dll nocwd' }
        @{ Fn = 'SetDefaultDllDirectories'; N = 'f'; Want = 'ghost1.dll<own.dll nocwd nopath' }
    ) {
        $x = New-App $N @(
            @{ Path = 'app.exe'; Imports = @((Imp 'kernel32.dll' $Fn), (Imp 'own.dll')) }
            @{ Path = 'other.exe'; Imports = @((Imp 'own.dll')) }
            @{ Path = 'own.dll'; DelayImports = @((Imp 'ghost1.dll')) })
        Get-Names $x | Should -Be $Want
        Get-Names $x 'other.exe' | Should -Be 'ghost1.dll<own.dll'
    }
    It 'a packaged program has neither step' {
        $x = 'WindowsApps/Acme.App_1.0.0.0_x64__abcdefgh12345'
        Get-Names (New-App $x @(@{ Path = 'app.exe'; Imports = @(@{ Dll = 'ghost1.dll'; Names = @('F') }) })) | Should -Be ''
    }
}
