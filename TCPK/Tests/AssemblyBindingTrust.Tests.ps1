#requires -Version 5.1
# Test-TcpkAssemblyBindingTrust: what a .config file says about where assemblies come from.
# The registry, the drive table, the ACLs and the environments are stand-ins, so everything runs on
# any host. No server name in here is ever contacted; the check classifies the text.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:No = 0
    function New-Config {
        param([string]$Runtime, [string]$Name = 'Acme.exe.config', [string]$Text)
        $script:No++
        $dir = Join-Path $TestDrive "cfg$($script:No)"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        if (-not $Text) { $Text = "<?xml version=`"1.0`"?><configuration><runtime>$Runtime</runtime></configuration>" }
        [IO.File]::WriteAllText((Join-Path $dir $Name), $Text)
        return $dir
    }
    function Get-CodeBase {
        param([string]$Href, [string]$Token = 'publicKeyToken="0011223344556677"')
        "<assemblyBinding xmlns=`"urn:schemas-microsoft-com:asm.v1`"><dependentAssembly><assemblyIdentity name=`"Acme.Core`" $Token culture=`"neutral`"/><codeBase version=`"1.0.0.0`" href=`"$Href`"/></dependentAssembly></assemblyBinding>"
    }

    # Runs the check as on Windows. -Skip: subkeys of StrongName\Verification -> names of their values,
    # the same in both registry views. -SkipError: the key could not be read.
    function Invoke-Trust {
        param([string]$Path, [hashtable]$Skip = @{}, [string]$SkipError = '', [switch]$OffWindows, [hashtable]$Fx = @{})
        $Fx = $Fx.Clone()
        $Fx.Skip = $Skip; $Fx.SkipError = $SkipError; $Fx.Win = (-not $OffWindows)
        InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $Fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Test-TcpkIsWindows { $script:TT.Win }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; Z = '\Device\LanmanRedirector\;Z:0000000000012345\files\apps' } } }
            Mock Get-TcpkLoadPointSystemRoot { "$($script:TT.SystemRoot)" }
            Mock Read-TcpkRegKeyRaw {
                $o = [pscustomobject]@{ Ok = (-not $script:TT.SkipError); Exists = $true; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = $script:TT.SkipError }
                if ($Key -like '*\Verification') { $o.SubKeyNames = @($script:TT.Skip.Keys) }
                else { $o.Values = @($script:TT.Skip["$Key".Substring("$Key".LastIndexOf('\') + 1)] | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Name = $_; Kind = 'String'; Value = 'x' } }) }
                $o
            }
            Test-TcpkAssemblyBindingTrust -Path $tPath
        }
    }
    function Get-Line { param($Findings) @($Findings | ForEach-Object { "$($_.RuleId) $($_.Severity) $($_.Confidence)" }) }
}

Describe 'codeBase outside the machine' {
    It 'classifies <Href> as <Origin>' -ForEach @(
        @{ Href = 'http://files.example.com/Acme.Core.dll'; Origin = 'http' }
        @{ Href = 'ftp://files.example.com/Acme.Core.dll'; Origin = 'ftp' }
        @{ Href = '\\files\apps\Acme.Core.dll'; Origin = 'unc' }
        @{ Href = 'file://files/apps/Acme.Core.dll'; Origin = 'unc' }
        @{ Href = 'FILE://files/apps/Acme.Core.dll'; Origin = 'unc' }
        @{ Href = 'file://files@SSL/apps/Acme.Core.dll'; Origin = 'webdav' }
        @{ Href = 'file:///Z:/Acme.Core.dll'; Origin = 'mapped-network' }
    ) {
        $r = @(Invoke-Trust (New-Config (Get-CodeBase $Href)))
        Get-Line $r | Should -Be @('dotnet.codebase-remote MEDIUM Inferred')
        $r[0].Evidence | Should -BeLike "assembly=Acme.Core; version=1.0.0.0; public-key-token=0011223344556677; token-from=config; *origin=$Origin; strongname-skip=none; skip-read-on=scan-host; loadFromRemoteSources=false"
    }
    It 'reports nothing for <Case>' -ForEach @(
        @{ Case = 'a relative place'; Href = 'bin\Acme.Core.dll' }
        @{ Case = 'a local place'; Href = 'file:///C:/Program Files/Acme/Acme.Core.dll' }
        @{ Case = 'a local place with two slashes'; Href = 'file://C:/Program Files/Acme/Acme.Core.dll' }
        @{ Case = 'an HTTPS origin'; Href = 'https://files.example.com/Acme.Core.dll' }
    ) {
        @(Invoke-Trust (New-Config (Get-CodeBase $Href))).Count | Should -Be 0
    }
    It 'never opens the share' {
        $dir = New-Config (Get-CodeBase '\\files\apps\Acme.Core.dll')
        InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Get-TcpkAssemblyIdentity { throw 'opened' }
            Mock Get-TcpkPlantGrants { throw 'opened' }
            @(Test-TcpkAssemblyBindingTrust -Path $d).Count | Should -Be 1
        }
    }
    It 'is INFO without a strong name (<Token>), because the runtime ignores it' -ForEach @(@{ Token = '' }, @{ Token = 'publicKeyToken="null"' }) {
        $r = @(Invoke-Trust (New-Config (Get-CodeBase '\\files\apps\Acme.Core.dll' -Token $Token)) -Skip @{ '*,*' = @() })
        Get-Line $r | Should -Be @('dotnet.codebase-remote INFO Inferred')
        $r[0].Evidence | Should -BeLike '*token-from=none;*strongname-skip=not-needed;*'
    }
    It 'takes the key of a copy that ships beside the config when the config names none' {
        $dir = New-Config (Get-CodeBase '\\files\apps\Acme.Core.dll' -Token '')
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Core.dll'), 'x')
        $r = @(InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Get-TcpkAssemblyIdentity { [pscustomobject]@{ Managed = $true; Name = 'Acme.Core'; Version = '1.0.0.0'; Token = 'aabbccddeeff0011'; Error = '' } }
            Test-TcpkAssemblyBindingTrust -Path $d
        })
        Get-Line $r | Should -Be @('dotnet.codebase-remote MEDIUM Inferred')
        $r[0].Evidence | Should -BeLike '*public-key-token=aabbccddeeff0011; token-from=local-copy;*'
    }
    It 'does not look for a copy under a name that is no file name' {
        # [IO.Path]::Combine of .NET Framework throws on such a name, which would end the whole check.
        $dir = New-Config ((Get-CodeBase '\\files\apps\x.dll' -Token '').Replace('name="Acme.Core"', 'name="Acme|Core"'))
        try { [IO.File]::WriteAllText((Join-Path $dir 'Acme|Core.dll'), 'x') } catch { }   # not possible on Windows
        $r = @(InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Get-TcpkAssemblyIdentity { throw 'opened' }
            Test-TcpkAssemblyBindingTrust -Path $d
        })
        Get-Line $r | Should -Be @('dotnet.codebase-remote INFO Inferred')
    }
    It 'is <Sev> when the host lists <Entry> <Case>' -ForEach @(
        @{ Entry = '*,0011223344556677'; Values = @(); Case = ''; Sev = 'HIGH' }
        @{ Entry = 'Acme.Core,0011223344556677'; Values = @(); Case = ''; Sev = 'HIGH' }
        @{ Entry = '*,*'; Values = @(); Case = ''; Sev = 'HIGH' }
        @{ Entry = 'Acme.Core,0011223344556677'; Values = @('UserList'); Case = 'for some users'; Sev = 'HIGH' }
        @{ Entry = 'Acme.Core,0011223344556677'; Values = @('TestPublicKey'); Case = 'with a test key'; Sev = 'MEDIUM' }
        @{ Entry = 'Other,0011223344556677'; Values = @(); Case = ''; Sev = 'MEDIUM' }
        @{ Entry = '*,ffffffffffffffff'; Values = @(); Case = ''; Sev = 'MEDIUM' }
    ) {
        $r = @(Invoke-Trust (New-Config (Get-CodeBase 'http://files.example.com/Acme.Core.dll')) -Skip @{ $Entry = $Values })
        Get-Line $r | Should -Be @("dotnet.codebase-remote $Sev Inferred")
        $r[0].Evidence.Contains("strongname-skip=HKLM\SOFTWARE\Microsoft\StrongName\Verification\$Entry (view both") | Should -Be ($Sev -eq 'HIGH')
        ($r[0].Evidence -like '*some users only*') | Should -Be ($Values -contains 'UserList')
    }
    It 'says so when the list of skipped assemblies was not read or not evaluated' {
        $dir = New-Config (Get-CodeBase 'http://files.example.com/Acme.Core.dll')
        (Invoke-Trust $dir -SkipError 'access-denied').Evidence | Should -BeLike '*strongname-skip=not-read (access-denied);*'
        (Invoke-Trust $dir -OffWindows).Evidence | Should -BeLike '*strongname-skip=not-evaluated;*'
    }
    It 'records loadFromRemoteSources of the same file' {
        $r = @(Invoke-Trust (New-Config ('<loadFromRemoteSources enabled="true"/>' + (Get-CodeBase '\\files\apps\Acme.Core.dll'))))
        @($r | Where-Object { $_.RuleId -eq 'dotnet.codebase-remote' }).Evidence | Should -BeLike '*loadFromRemoteSources=true'
        @($r | Where-Object { $_.RuleId -eq 'dotnet.load-from-remote-sources' }).Severity | Should -Be 'HIGH'
    }
    It 'lists two places as two findings with different subjects' {
        $r = @(Invoke-Trust (New-Config ((Get-CodeBase '\\files\apps\Acme.Core.dll') + (Get-CodeBase '\\files\old\Acme.Core.dll') + (Get-CodeBase '\\files\apps\Acme.Core.dll'))))
        $r.Count | Should -Be 2
        @($r.Subject | Select-Object -Unique).Count | Should -Be 2
    }
}

Describe 'Settings that are not in force' {
    It 'ignores everything inside a comment' {
        $c = '<loadFromRemoteSources enabled="true"/><NetFx40_LegacySecurityPolicy enabled="true"/><probing privatePath="..\x"/><publisherPolicy apply="no"/>' + (Get-CodeBase '\\files\apps\Acme.Core.dll')
        @(Invoke-Trust (New-Config "<!-- $c -->")).Count | Should -Be 0
    }
    It 'still reports the three switches outside a comment' {
        $r = @(Invoke-Trust (New-Config '<loadFromRemoteSources enabled="true"/><NetFx40_LegacySecurityPolicy enabled="true"/><publisherPolicy apply="no"/>'))
        Get-Line $r | Should -Be @('dotnet.load-from-remote-sources HIGH Confirmed', 'dotnet.legacy-security-policy MEDIUM Confirmed', 'dotnet.publisher-policy-disabled LOW Confirmed')
    }
    It 'privatePath <Value>: <Want>' -ForEach @(
        @{ Value = 'bin;lib\x64'; Want = '' }
        @{ Value = 'bin\..\lib'; Want = '' }
        @{ Value = '..\shared'; Want = '..\shared' }
        @{ Value = 'bin;bin\..\..\shared'; Want = 'bin\..\..\shared' }
        @{ Value = 'C:\Acme\lib'; Want = 'C:\Acme\lib' }
        @{ Value = '\\files\apps'; Want = '\\files\apps' }
    ) {
        $r = @(Invoke-Trust (New-Config "<assemblyBinding xmlns=`"urn:schemas-microsoft-com:asm.v1`"><probing privatePath=`"$Value`"/></assemblyBinding>"))
        if (-not $Want) { $r.Count | Should -Be 0; return }
        Get-Line $r | Should -Be @('dotnet.probing-path-escape INFO Inferred')
        $r[0].Evidence | Should -Be "privatePath=$Want"
    }
}

Describe 'Files that cannot be judged' {
    It 'names a file that is not well-formed and gives a place' {
        $r = @(Invoke-Trust (New-Config -Text '<configuration><runtime><codeBase href="\\files\apps\x.dll"></configuration>'))
        Get-Line $r | Should -Be @('dotnet.config-unread INFO Skipped')
        $r[0].Evidence | Should -BeLike '*Acme.exe.config (not well-formed XML)'
    }
    It 'stays silent for a .config file that is no XML and gives no place' {
        @(Invoke-Trust (New-Config -Name 'nginx.config' -Text 'server { listen 80; }')).Count | Should -Be 0
    }
    It 'reads a UTF-16 file' {
        $dir = New-Config 'x'
        $t = '<?xml version="1.0" encoding="utf-16"?><configuration><runtime>' + (Get-CodeBase '\\files\apps\Acme.Core.dll') + '</runtime></configuration>'
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.exe.config'), $t, [Text.Encoding]::Unicode)
        Get-Line @(Invoke-Trust $dir) | Should -Be @('dotnet.codebase-remote MEDIUM Inferred')
    }
    It 'records the place where the time budget ran out' {
        $dir = New-Config (Get-CodeBase '\\files\apps\Acme.Core.dll')
        InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Test-TcpkCheckBudgetExpired { $true }
            Mock Add-TcpkScanSkip { }
            @(Test-TcpkAssemblyBindingTrust -Path $d).Count | Should -Be 0
            Should -Invoke Add-TcpkScanSkip -Times 1 -Exactly -ParameterFilter { $Kind -eq 'BudgetStopped' }
        }
    }
}

Describe 'DEVPATH' {
    BeforeAll {
        # A Windows directory whose machine.config turns the search on, or not.
        function New-Windows {
            param([string]$Runtime = '<developmentMode developerInstallation="true"/>')
            $script:No++
            $win = Join-Path $TestDrive "win$($script:No)"
            $c = $win
            foreach ($n in 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'Config') { $c = Join-Path $c $n }
            New-Item -ItemType Directory -Path $c -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $c 'machine.config'), "<configuration><runtime>$Runtime</runtime></configuration>")
            return $win
        }
        # -Machine, -Service: DEVPATH in that environment. -Mask: rights of Users on every directory,
        # -1 for an ACL that is not readable. -NoProgram: the target has no .NET Framework program.
        function Invoke-DevPath {
            param([string]$Win, [string]$Machine = '', [string]$Service = '', [int]$Mask = 0x1200a9, [switch]$NoProgram)
            $dir = New-Config '<gcServer enabled="true"/>'
            $fx = @{ Win = $true; SystemRoot = $Win; M = $Machine; S = $Service; Mask = $Mask; No = [bool]$NoProgram }
            InModuleScope TCPK -Parameters @{ tPath = $dir; tFx = $fx } {
                param($tPath, $tFx)
                $script:TT = $tFx
                Mock Test-TcpkIsWindows { $true }
                Mock Get-TcpkLoadPointSystemRoot { $script:TT.SystemRoot }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3' } } }
                Mock Test-TcpkPathUnderTarget { "$Value".Trim('"').StartsWith("$InstallDir") }
                Mock Get-TcpkNetFxPrograms {
                    if ($script:TT.No) { return }
                    [pscustomobject]@{ Exe = "$Path/Acme.exe"; Services = @('AcmeSvc'); Loader = [pscustomobject]@{ Token = 'service:AcmeSvc:LocalSystem'; Class = 'system' } }
                }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Machine\Environment'; Error = ''; Vars = @(if ($script:TT.M) { [pscustomobject]@{ Name = 'DevPath'; Value = $script:TT.M } }) } }
                Mock Get-TcpkServiceEnvironment { [pscustomobject]@{ Ok = $true; Key = "HKLM\Services\$ServiceName"; Error = ''; Vars = @(if ($script:TT.S) { [pscustomobject]@{ Name = 'DEVPATH'; Value = $script:TT.S } }) } }
                Mock Get-TcpkPlantGrants {
                    if ("$Path" -notlike 'C:*') { throw "opened $Path" }
                    [pscustomobject]@{ Ok = ($script:TT.Mask -ne -1); Anchor = 'C:\'; Needed = 'WriteData/AddFile'; Grants = @(if ($script:TT.Mask -gt 0 -and ($script:TT.Mask -band 2)) { 'Users -> WriteData/AddFile' }) }
                }
                Test-TcpkAssemblyBindingTrust -Path $tPath
            }
        }
    }
    It 'looks nothing up on a host whose machine.config is as installed: <Runtime>' -ForEach @(@{ Runtime = '' }, @{ Runtime = '<developmentMode developerInstallation="false"/>' }) {
        @(Invoke-DevPath -Win (New-Windows -Runtime $Runtime) -Machine 'C:\build' -Service 'C:\build' -Mask 0x1301bf).Count | Should -Be 0
    }
    It 'is INFO and a state of the host for the machine environment, although Users can write there' {
        $r = @(Invoke-DevPath -Win (New-Windows) -Machine 'C:\build' -Mask 0x1301bf)
        Get-Line $r | Should -Be @('dotnet.devpath-probing INFO Confirmed')
        $r[0].Evidence | Should -BeLike 'scope=machine; devpath=C:\build; writable=C:\build (Users*read-on=scan-host'
        $r[0].AttributionBasis | Should -Not -BeLike 'established*'
    }
    It 'is a HIGH lead when a service of the target names a directory Users can write' {
        $r = @(Invoke-DevPath -Win (New-Windows) -Service 'C:\closed;\\files\apps;C:\build' -Mask 0x1301bf | Where-Object { $_.Evidence -like 'scope=service*' })
        Get-Line $r | Should -Be @('dotnet.devpath-probing HIGH Inferred')
        $r[0].Evidence | Should -BeLike 'scope=service:AcmeSvc; devpath=C:\closed, \\files\apps, C:\build; writable=C:\*loader=service:AcmeSvc:LocalSystem; loader-class=system'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'skips an entry that is no path and goes on with the next one' {
        # [IO.Path]::Combine of .NET Framework throws on it, which would end the whole check.
        $r = @(Invoke-DevPath -Win (New-Windows) -Service 'C:\a|b;C:\build' -Mask 0x1301bf | Where-Object { $_.Evidence -like 'scope=service*' })
        Get-Line $r | Should -Be @('dotnet.devpath-probing HIGH Inferred')
        $r[0].Evidence | Should -BeLike '*; writable=C:\build (Users*'
    }
    It 'is INFO when the directory of the service is closed' {
        $r = @(Invoke-DevPath -Win (New-Windows) -Service 'C:\build' | Where-Object { $_.Evidence -like 'scope=service*' })
        Get-Line $r | Should -Be @('dotnet.devpath-probing INFO Confirmed')
    }
    It 'names a directory whose ACL was not read' {
        $r = @(Invoke-DevPath -Win (New-Windows) -Service 'C:\build' -Mask -1)
        @($r | Where-Object { $_.RuleId -eq 'dotnet.config-unread' }).Evidence | Should -BeLike '*C:\build (ACL)'
    }
    It 'says nothing for a target without a .NET Framework program' {
        @(Invoke-DevPath -Win (New-Windows) -Machine 'C:\build' -NoProgram).Count | Should -Be 0
    }
}
