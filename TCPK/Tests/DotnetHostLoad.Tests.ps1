#requires -Version 5.1
# Test-TcpkDotnetHostHijack on a made-up Windows host (_LoadPointHost.ps1): services, registry, ACLs
# and the files of the target are a model, the decisions are the module's own. Nothing is started,
# loaded or planted.

BeforeAll {
    Import-Module "$PSScriptRoot\..\TCPK.psd1" -Force
    . "$PSScriptRoot\_LoadPointHost.ps1"

    $script:Root = 'C:\Program Files\Acme'
    $script:App = "$script:Root\App"
    $script:SvcKey = 'HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc'
    $script:Clsid = '{CF0D821E-299B-5307-A3D8-B283C03916DB}'
    $script:Write = 0x2          # WriteData / AddFile
    $script:Json = @{
        Config = '{ "runtimeOptions": { "tfm": "net8.0", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
        Deps = '{ "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0" }, "targets": { ".NETCoreApp,Version=v8.0": { "App/1.0.0": { "runtime": { "App.dll": {} } } } }, "libraries": { "App/1.0.0": { "type": "project" } } }'
    }

    # A service of the target. Env: NAME=value strings for its Environment value.
    function Svc([string[]]$Env = @(), [string]$Image = "$script:App.exe", [string]$Command = '', [string]$Account = 'LocalSystem', [int]$Type = 0x10, [string]$Name = 'AcmeSvc') {
        if (-not $Command) { $Command = '"' + $Image + '"' }
        $class = 'service-account'
        if ($Account -eq 'LocalSystem') { $class = 'system' }
        $vals = [ordered]@{ Type = @('DWord', $Type); Start = @('DWord', 2); ObjectName = @('String', $Account) }
        if ($Env.Count) { $vals['Environment'] = @('MultiString', $Env) }
        @{ Kind = 'service'; Name = $Name; Image = $Image; CommandLine = $Command; Account = $Account; Class = $class; Reg = $vals }
    }
    function Task([string]$Image = "$script:App.exe", [string]$Command = '', [string]$Class = 'system', [string]$WorkDir = '') {
        if (-not $Command) { $Command = '"' + $Image + '"' }
        @{ Kind = 'task'; Name = '\AcmeTask'; Image = $Image; CommandLine = $Command; Account = 'LocalSystem'; Class = $Class; Reg = $null; WorkDir = $WorkDir }
    }

    # An ordinary framework-dependent application in Program Files, changed by -With.
    #   Start  services and tasks; Json  path -> text; Clr  path -> kind of program; Bundle  path -> Get-TcpkBundleInfo
    #   Machine, User  NAME -> value of the machine and the user environment
    #   Links  directory -> link target; Unreadable  files whose state is refused
    #   Checks  how many times the time budget still answers 'go on'; Max  cap variable -> value
    function Find-DotnetHost([object[]]$Start = @(), [hashtable]$With = @{}) {
        $m = @{
            Root = $script:Root; Start = $Start; Machine = @{ TEMP = '%SystemRoot%\TEMP'; TMP = '%SystemRoot%\TEMP' }; User = @{}; Bundle = @{}; Scripts = @(); Fxr = @()
            Files = @("$script:App.exe", "$script:App.dll", "$script:App.runtimeconfig.json", "$script:App.deps.json")
            Json = @{ "$script:App.runtimeconfig.json" = $script:Json.Config; "$script:App.deps.json" = $script:Json.Deps }
            Clr = @{ "$script:App.exe" = 'x64' }
            Reg = @{}; Dirs = @('C:\Windows\Temp', 'C:\Users'); Acl = @{}; Links = @{}; Unreadable = @(); Checks = -1; Max = @{}
        }
        foreach ($k in @($With.Keys)) {
            if ($m[$k] -is [hashtable]) { foreach ($x in @($With[$k].Keys)) { $m[$k][$x] = $With[$k][$x] } }
            elseif (@('Files', 'Dirs') -contains $k) { $m[$k] = @($m[$k]) + @($With[$k]) }
            else { $m[$k] = $With[$k] }
        }
        foreach ($s in $Start) { if ($s.Reg) { $m.Reg["HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)"] = $s.Reg } }
        # Stock ACL of the machine temp directory: users can add files and folders, not list or delete.
        foreach ($x in @{ 'C:\Windows\Temp' = @((Ace 'S-1-5-32-545' 0x100026)); 'C:\Users' = @((Ace 'S-1-5-32-545' 0x1200A9)) }.GetEnumerator()) {
            if (-not $m.Acl.ContainsKey($x.Key)) { $m.Acl[$x.Key] = $x.Value }
        }
        Invoke-OnHost -Model $m -Run {
            $script:TcpkJavaHostCommandCache = $null
            Mock Test-TcpkIsWindows { $true }
            Mock Get-Item { [pscustomobject]@{ FullName = $script:TT.Root; PSIsContainer = $true; DirectoryName = '' } }
            Mock Get-TcpkDotnetTargetFiles {
                $in = @($script:TT.Files | Where-Object { $_.StartsWith($script:TT.Root, 'OrdinalIgnoreCase') })
                [pscustomobject]@{
                    Configs = @($in | Where-Object { $_ -like '*.runtimeconfig.json' }); DevConfigs = @($in | Where-Object { $_ -like '*.runtimeconfig.dev.json' })
                    Deps = @($in | Where-Object { $_ -like '*.deps.json' }); Exes = @($in | Where-Object { $_ -like '*.exe' }); Scripts = @($script:TT.Scripts)
                }
            }
            Mock Get-TcpkPeFiles { }
            Mock Get-TcpkServiceDllLinkTarget {
                if ($script:TT.Links.ContainsKey($Path)) { return $script:TT.Links[$Path] }
                if ((TtIsDir $Path) -or $script:TT.Files -contains $Path) { return '' }
                return $null
            }
            Mock Get-TcpkServiceDllFileState {
                if ($script:TT.Unreadable -contains $Path) { return 'unreadable' }
                if ($script:TT.Files -contains $Path) { return 'file' }
                if (TtIsDir $Path) { return 'directory' }
                return 'missing'
            }
            Mock Test-TcpkCheckBudgetExpired {
                if ($script:TT.Checks -lt 0) { return $false }
                if ($script:TT.Checks -eq 0) { return $true }
                $script:TT.Checks--
                return $false
            }
            Mock Read-TcpkDotnetJson {
                try { [pscustomobject]@{ Ok = $true; Data = ($script:TT.Json[$Path] | ConvertFrom-Json -ErrorAction Stop); Error = '' } }
                catch { [pscustomobject]@{ Ok = $false; Data = $null; Error = 'bad json' } }
            }
            Mock Read-TcpkClrHeader {
                $script:TT.Opened.Add($Path)
                $k = "$($script:TT.Clr[$Path])"
                [pscustomobject]@{
                    Ok = ($k -and $k -ne 'denied'); Managed = ($k -like 'managed*'); Plus = ($k -like '*x64'); CorFlags = [uint32]$(if ($k -like '*32bit') { 3 } else { 1 })
                    Machine = $(if ($k -like '*arm64') { 0xAA64 } elseif ($k -like '*x64') { 0x8664 } else { 0x14C }); Version = $(if ($k -like 'managed2*') { 'v2.0.50727' } else { 'v4.0.30319' }); Error = $(if ($k -eq 'denied') { 'denied' } else { '' })
                }
            }
            Mock Get-TcpkBundleInfo {
                if ($script:TT.Bundle.ContainsKey($Path)) { $script:TT.Bundle[$Path] } else { [pscustomobject]@{ Ok = $true; IsBundle = $false } }
            }
            Mock Get-TcpkDotnetFxrVersions { [pscustomobject]@{ Ok = ($script:TT.Fxr -notcontains 'denied'); Names = @($script:TT.Fxr) } }
            Mock Get-TcpkMachineEnvironment {
                $v = @(foreach ($n in @($script:TT.Machine.Keys)) { New-TcpkLoaderEnvVar -Name $n -Value $script:TT.Machine[$n] -RawValue $script:TT.Machine[$n] -Source 'machine' -Origin 'HKLM\machine' -Ambient $true })
                [pscustomobject]@{ Ok = (-not $script:TT.MachineUnread); Key = 'HKLM\machine'; Vars = $v; Error = '' }
            }
            $u = [ordered]@{}
            foreach ($n in @($script:TT.User.Keys)) { $u[$n] = @('String', $script:TT.User[$n]) }
            if ($u.Count) { $script:TT.Reg['HKCU\Environment'] = $u }
            function script:TtCtx($s) { New-TcpkLoaderContext -Kind $s.Kind -Name $s.Name -Account $s.Account -Class $s.Class }
            Mock Get-TcpkJavaHostCommands {
                [pscustomobject]@{
                    Services = $script:TT.Services; Tasks = $script:TT.Tasks
                    Commands = @(foreach ($s in @($script:TT.Start)) { [pscustomobject]@{ Kind = $s.Kind; Name = $s.Name; Image = $s.Image; CommandLine = $s.CommandLine; WorkDir = "$($s.WorkDir)"; Contexts = @(TtCtx $s) } })
                }
            }
            Mock Get-TcpkImporterLoaderContext {
                [pscustomobject]@{ Contexts = @(foreach ($s in @($script:TT.Start)) { if ($s.Image -ieq $ImporterPath) { TtCtx $s } })
                    HostToken = "services:$($script:TT.Services),tasks:$($script:TT.Tasks),service-dlls:evaluated,com:$(if ($script:TT.Com) { $script:TT.Com } else { 'evaluated' })" }
            }
            $old = @{}
            try {
                foreach ($n in @($script:TT.Max.Keys)) { $old[$n] = Get-Variable -Name $n -Scope Script -ValueOnly; Set-Variable -Name $n -Scope Script -Value $script:TT.Max[$n] }
                Test-TcpkDotnetHostHijack -Path $script:TT.Root
            } finally { foreach ($n in @($old.Keys)) { Set-Variable -Name $n -Scope Script -Value $old[$n] } }
        }
    }
    function Above($Findings) { @($Findings | Where-Object { $_ -and $_.Severity -ne 'INFO' }) }
    # One finding of the rule and nothing else above INFO.
    function One($Findings, [string]$RuleId) {
        $r = @(Only $Findings $RuleId)
        $r.Count | Should -Be 1 -Because "got: $(@($Findings | ForEach-Object { "$($_.RuleId)/$($_.Severity)" }) -join ', ')"
        @(Above $Findings | Where-Object { $_.RuleId -ne $RuleId }).Count | Should -Be 0
        return $r[0]
    }
    function Prof([string]$Dll, [string]$Enable = '1') { @("CORECLR_ENABLE_PROFILING=$Enable", "CORECLR_PROFILER=$script:Clsid", "CORECLR_PROFILER_PATH=$Dll") }
}

Describe 'A healthy installation' {
    It 'prints nothing for a service, a task and a program that users start' {
        @(Find-DotnetHost).Count | Should -Be 0
        @(Find-DotnetHost -Start @((Svc), (Task))).Count | Should -Be 0
    }
    It 'prints nothing above INFO with a monitoring agent on the machine' {
        $f = @(Find-DotnetHost -Start (Svc) -With @{ Machine = @{ CORECLR_ENABLE_PROFILING = '1'; CORECLR_PROFILER = $script:Clsid; CORECLR_PROFILER_PATH = 'C:\Program Files\Apm\agent.dll'; DOTNET_ROOT = 'C:\Program Files\dotnet' } })
        @(Above $f).Count | Should -Be 0
        @(Only $f 'dotnethost.runtime-root-configured').Count | Should -Be 0
    }
    It 'says nothing about a native program, whatever the machine environment holds' {
        $f = @(Find-DotnetHost -With @{ Files = @('C:\Program Files\Native\n.exe'); Root = 'C:\Program Files\Native'; Clr = @{ 'C:\Program Files\Native\n.exe' = 'x64' }
            Machine = @{ CORECLR_ENABLE_PROFILING = '1'; CORECLR_PROFILER = $script:Clsid; DOTNET_STARTUP_HOOKS = 'C:\x\h.dll' } })
        $f.Count | Should -Be 0
    }
    It 'records a program that was not read, because it can be a .NET program' {
        $f = @(Find-DotnetHost -With @{ Files = @('C:\Program Files\Native\n.exe'); Root = 'C:\Program Files\Native'; Clr = @{ 'C:\Program Files\Native\n.exe' = 'denied' } })
        (One $f 'dotnethost.not-evaluated').Evidence | Should -Match 'n\.exe could not be read'
    }
    It 'gives nothing above INFO for an agent with stock permissions in <Dir>' -ForEach @(
        @{ Dir = 'C:\ProgramData\Apm'; Mask = 0x100116 }, @{ Dir = 'C:\Windows\Temp'; Mask = 0x100026 }, @{ Dir = 'C:\Windows\System32'; Mask = 0x1200A9 }, @{ Dir = 'C:\Users\bob'; Mask = 0 }, @{ Dir = 'C:'; Mask = 0x4 }
    ) {
        $dll = "$Dir\p.dll"
        $acl = @{ $dll = @(Ace $script:Users 0x1200A9); $Dir = @(Ace $script:Users $Mask) }
        $f = @(Find-DotnetHost -Start (Svc ((Prof $dll) + "DOTNET_STARTUP_HOOKS=$dll")) -With @{ Files = $dll; Acl = $acl })
        @(Above $f).Count | Should -Be 0
        @(Only $f 'dotnethost.not-evaluated').Count | Should -Be 0
        @(Only $f 'dotnethost.profiler-configured').Count | Should -Be 1
    }
    It 'does not tie the services of a whole Program Files to the target' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Root = 'C:\Program Files' })
        @(Above $f).Count | Should -Be 0
        (One $f 'dotnethost.not-evaluated').Evidence | Should -Match 'more than one product'
    }
}

Describe 'CLR profiler in the environment of a service' {
    It 'reports a missing DLL that a standard user can create below C:\' {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll'))) 'dotnethost.profiler-plantable'
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Subject | Should -Be 'C:\agent\p.dll'
        $f.Evidence | Should -Match 'source=service:AcmeSvc; .*CORECLR_PROFILER_PATH=C:\\agent\\p\.dll.*state=absent; .*item=dir; .*loader-class=system; .*plant-dir=C:\\agent; boundary=true'
    }
    It 'reports a DLL that users can overwrite, for <Account>' -ForEach @(@{ Account = 'LocalSystem' }, @{ Account = 'NT AUTHORITY\NetworkService' }, @{ Account = 'CORP\svc' }) {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll') -Account $Account) -With @{ Files = 'C:\agent\p.dll'; Acl = @{ 'C:\agent\p.dll' = @(Ace $script:Users $script:Write) } }) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Confirmed'
        $f.Evidence | Should -Match 'state=present; .*item=file; .*boundary=true'
    }
    It 'lists an agent in Program Files as INFO' {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\Program Files\Apm\p.dll')) -With @{ Files = 'C:\Program Files\Apm\p.dll' }) 'dotnethost.profiler-configured'
        "$($f.Severity)/$($f.AttributionBasis)" | Should -Be 'INFO/established-footprint'
    }
    It 'says nothing when the profiler is off: <Env>' -ForEach @(
        @{ Env = 'CORECLR_ENABLE_PROFILING=0' }, @{ Env = 'CORECLR_ENABLE_PROFILING=00' }, @{ Env = 'CORECLR_ENABLE_PROFILING=x' }, @{ Env = 'CORECLR_ENABLE_PROFILING=' }, @{ Env = 'OTHER=1' }
    ) {
        $f = @(Find-DotnetHost -Start (Svc @($Env, "CORECLR_PROFILER=$script:Clsid", 'CORECLR_PROFILER_PATH=C:\agent\p.dll')))
        $f.Count | Should -Be 0
    }
    It 'says nothing without a class ID' {
        @(Find-DotnetHost -Start (Svc @('CORECLR_ENABLE_PROFILING=1', 'CORECLR_PROFILER_PATH=C:\agent\p.dll'))).Count | Should -Be 0
    }
    It 'is a lead when the enable value is <Value>' -ForEach @(@{ Value = '2' }, @{ Value = '01' }) {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll' $Value))) 'dotnethost.profiler-plantable'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a lead when the class is not a class ID in braces: <Id>' -ForEach @(
        @{ Id = 'CF0D821E-299B-5307-A3D8-B283C03916DB' }, @{ Id = '{junk}' }, @{ Id = 'Acme.Profiler' }, @{ Id = ' {CF0D821E-299B-5307-A3D8-B283C03916DB}' }
    ) {
        $f = One (Find-DotnetHost -Start (Svc @('CORECLR_ENABLE_PROFILING=1', "CORECLR_PROFILER=$Id", 'CORECLR_PROFILER_PATH=C:\agent\p.dll'))) 'dotnethost.profiler-plantable'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'takes the path for the bitness of the program before the general one' {
        $protected = @{ Files = 'C:\Program Files\Apm\p.dll' }
        $env64 = (Prof 'C:\agent\p.dll') + 'CORECLR_PROFILER_PATH_64=C:\Program Files\Apm\p.dll'
        @(Above (Find-DotnetHost -Start (Svc $env64) -With $protected)).Count | Should -Be 0
        $env32 = (Prof 'C:\agent\p.dll') + 'CORECLR_PROFILER_PATH_32=C:\Program Files\Apm\p.dll'
        (One (Find-DotnetHost -Start (Svc $env32) -With $protected) 'dotnethost.profiler-plantable').Subject | Should -Be 'C:\agent\p.dll'
        @(Above (Find-DotnetHost -Start (Svc $env32) -With ($protected + @{ Clr = @{ "$script:App.exe" = 'x86' } }))).Count | Should -Be 0
    }
    It 'uses COR_ variables for a .NET Framework program and CORECLR_ variables for .NET' {
        $cor = (Prof 'C:\agent\p.dll') -replace '^CORECLR_', 'COR_'
        $exe = "$script:Root\Old.exe"
        $with = @{ Files = $exe; Clr = @{ $exe = 'managed-x64' } }
        (One (Find-DotnetHost -Start (Svc $cor -Image $exe) -With $with) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Confirmed'
        @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll') -Image $exe) -With $with).Count | Should -Be 0
        @(Find-DotnetHost -Start (Svc $cor)).Count | Should -Be 0
    }
    It 'is a lead for .NET Framework when the program is built for version 2, or only a path for one bitness is set' {
        $cor = (Prof 'C:\agent\p.dll') -replace '^CORECLR_', 'COR_'
        $exe = "$script:Root\Old.exe"
        $f = One (Find-DotnetHost -Start (Svc $cor -Image $exe) -With @{ Files = $exe; Clr = @{ $exe = 'managed2-x64' } }) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Inferred'
        $cor = $cor -replace '_PATH=', '_PATH_64='
        (One (Find-DotnetHost -Start (Svc $cor -Image $exe) -With @{ Files = $exe; Clr = @{ $exe = 'managed-x64' } }) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'says nothing when the diagnostics of .NET are off: <Off>' -ForEach @(
        @{ Off = 'DOTNET_EnableDiagnostics=0' }, @{ Off = 'COMPlus_EnableDiagnostics=00' }, @{ Off = 'DOTNET_EnableDiagnostics_Profiler=0' }
    ) {
        @(Find-DotnetHost -Start (Svc ((Prof 'C:\agent\p.dll') + $Off))).Count | Should -Be 0
    }
    It 'still reports with diagnostics on, and for a version that does not know the switch' {
        foreach ($on in 'DOTNET_EnableDiagnostics=1', 'DOTNET_EnableDiagnostics=x', 'DOTNET_EnableDiagnostics_IPC=0') {
            (One (Find-DotnetHost -Start (Svc ((Prof 'C:\agent\p.dll') + $on))) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Confirmed'
        }
        $net6 = @{ Json = @{ "$script:App.runtimeconfig.json" = $script:Json.Config.Replace('net8.0', 'net6.0') } }
        (One (Find-DotnetHost -Start (Svc ((Prof 'C:\agent\p.dll') + 'DOTNET_EnableDiagnostics_Profiler=0')) -With $net6) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Confirmed'
        $exe = "$script:Root\Old.exe"
        $cor = @((Prof 'C:\agent\p.dll') -replace '^CORECLR_', 'COR_') + 'DOTNET_EnableDiagnostics=0'
        (One (Find-DotnetHost -Start (Svc $cor -Image $exe) -With @{ Files = $exe; Clr = @{ $exe = 'managed-x64' } }) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Confirmed'
    }
    It 'reads the DOTNET_ names for .NET 11 only, as a lead' {
        $new = (Prof 'C:\agent\p.dll') -replace '^CORECLR_', 'DOTNET_'
        @(Find-DotnetHost -Start (Svc $new)).Count | Should -Be 0
        $net11 = @{ Json = @{ "$script:App.runtimeconfig.json" = $script:Json.Config.Replace('net8.0', 'net11.0') } }
        $f = One (Find-DotnetHost -Start (Svc $new) -With $net11) 'dotnethost.profiler-plantable'
        "$($f.Subject)/$($f.Severity)/$($f.Confidence)" | Should -Be 'C:\agent\p.dll/HIGH/Inferred'
        (One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With $net11) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Confirmed'
    }
    It 'gives an AnyCPU program the bitness of Windows and a 32-bit one 32' {
        $exe = "$script:Root\Old.exe"
        $cor = @('COR_ENABLE_PROFILING=1', "COR_PROFILER=$script:Clsid", 'COR_PROFILER_PATH_64=C:\a64\p.dll', 'COR_PROFILER_PATH_32=C:\a32\p.dll')
        foreach ($x in @(@('managed', 'C:\a64\p.dll'), @('managed-32bit', 'C:\a32\p.dll'))) {
            (One (Find-DotnetHost -Start (Svc $cor -Image $exe) -With @{ Files = $exe; Clr = @{ $exe = $x[0] } }) 'dotnethost.profiler-plantable').Subject | Should -Be $x[1]
        }
    }
    It 'reads a path with spaces, quotes and no extension' {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\Acme Agent\my prof'))) 'dotnethost.profiler-plantable'
        "$($f.Subject)/$($f.Confidence)" | Should -Be 'C:\Acme Agent\my prof.dll/Confirmed'
        $f = One (Find-DotnetHost -Start (Svc (Prof '"C:\Acme Agent\p.dll"'))) 'dotnethost.profiler-plantable'
        "$($f.Subject)/$($f.Confidence)" | Should -Be 'C:\Acme Agent\p.dll/Inferred'
    }
    It 'is a lead when the value holds %VAR%' {
        $f = One (Find-DotnetHost -Start (Svc (Prof '%SystemDrive%\agent\p.dll'))) 'dotnethost.profiler-plantable'
        "$($f.Subject)/$($f.Severity)/$($f.Confidence)" | Should -Be 'C:\agent\p.dll/HIGH/Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'records what it cannot work out: <Dll>' -ForEach @(
        @{ Dll = '%APPDATA%\p.dll'; Why = 'APPDATA' }, @{ Dll = 'p.dll'; Why = 'no directory' }, @{ Dll = 'lib\p.dll'; Why = 'no file' }
        @{ Dll = '\\srv\share\p.dll'; Why = 'network' }, @{ Dll = 'S:\p.dll'; Why = 'network' }
    ) {
        $f = @(Find-DotnetHost -Start (Svc (Prof $Dll)))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match $Why
        (Only $f 'dotnethost.not-evaluated')[0].Confidence | Should -Be 'Skipped'
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'records a DLL whose permissions were not read' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Files = 'C:\agent\p.dll'; Acl = @{ 'C:\agent\p.dll' = 'denied'; 'C:\agent' = 'denied' } })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'permissions of C:\\agent\\p\.dll were not read'
    }
    It 'does not open a path that leads to a share through a link' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Files = 'C:\agent\p.dll'; Links = @{ 'C:\agent' = '\\srv\share' }; Acl = @{ 'C:\agent\p.dll' = @(Ace $script:Users $script:Write) } })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'C:\\agent\\p\.dll leads to the network'
        @($script:Opened | Where-Object { $_ -like 'C:\agent*' }).Count | Should -Be 0
    }
    It 'records a DLL whose state could not be read' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Unreadable = @('C:\agent\p.dll') })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'C:\\agent\\p\.dll could not be read'
    }
    It 'follows the COM registration when no path is set, as a lead' {
        $in = "HKLM\SOFTWARE\Classes\CLSID\$script:Clsid\InprocServer32"
        $env1 = @('CORECLR_ENABLE_PROFILING=1', "CORECLR_PROFILER=$script:Clsid")
        $reg = @{ Reg = @{ $in = [ordered]@{ '' = @('String', 'C:\agent\p.dll') }; "$in|32" = [ordered]@{ '' = @('String', 'C:\agent32\p.dll') } } }
        $f = One (Find-DotnetHost -Start (Svc $env1) -With $reg) 'dotnethost.profiler-plantable'
        "$($f.Subject)/$($f.Severity)/$($f.Confidence)" | Should -Be 'C:\agent\p.dll/HIGH/Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
        (One (Find-DotnetHost -Start (Svc $env1) -With ($reg + @{ Clr = @{ "$script:App.exe" = 'x86' } })) 'dotnethost.profiler-plantable').Subject | Should -Be 'C:\agent32\p.dll'
        # Not registered at all: nothing is loaded.
        (One (Find-DotnetHost -Start (Svc $env1)) 'dotnethost.profiler-configured').Evidence | Should -Match 'effect=no-dll-registered'
        $f = @(Find-DotnetHost -Start (Svc $env1) -With ($reg + @{ Unread = @("HKLM\SOFTWARE\Classes\CLSID\$script:Clsid") }))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'was not read'
        # Not read is not "no file".
        $i = (Only $f 'dotnethost.profiler-configured')[0]
        $i.Evidence | Should -Match '\(not-evaluated\)'
        $i.Description | Should -Match 'was not established'
    }
    It 'takes only an in-process server from the registration' {
        $cls = "HKLM\SOFTWARE\Classes\CLSID\$script:Clsid"
        $env1 = @('CORECLR_ENABLE_PROFILING=1', "CORECLR_PROFILER=$script:Clsid")
        (One (Find-DotnetHost -Start (Svc $env1) -With @{ Reg = @{ "$cls\LocalServer32" = [ordered]@{ '' = @('String', 'C:\agent\p.exe') } } }) 'dotnethost.profiler-configured').Evidence | Should -Match 'effect=no-dll-registered'
    }
    It 'records a profiler named by something other than a class ID' {
        $f = @(Find-DotnetHost -Start (Svc @('CORECLR_ENABLE_PROFILING=1', 'CORECLR_PROFILER=Acme.Profiler')))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match "CORECLR_PROFILER is 'Acme\.Profiler', which is not a class ID"
    }
    It 'says nothing about a path that is a directory' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Dirs = 'C:\agent\p.dll'; Acl = @{ 'C:\agent\p.dll' = 'denied' } })
        One $f 'dotnethost.profiler-configured' | Out-Null
        $f.Count | Should -Be 1
    }
    It 'reports a missing DLL inside the install directory when a standard user can create it' {
        $f = One (Find-DotnetHost -Start (Svc (Prof "$script:Root\agent\p.dll")) -With @{ Dirs = "$script:Root\agent"; Acl = @{ "$script:Root\agent" = @(Ace $script:Users $script:Write) } }) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Confirmed'
    }
    It 'claims no boundary for a per-user service' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll') -Type 0x50))
        @(Above $f).Count | Should -Be 0
        @(Only $f 'dotnethost.profiler-configured').Count | Should -Be 1
    }
    It 'records a service whose Environment value was not read' {
        $f = @(Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Unread = @($script:SvcKey) })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'service environment of service AcmeSvc was not read'
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'account and type of service AcmeSvc were not read'
    }
    It 'records a list of services that was not read' {
        (One (Find-DotnetHost -With @{ Services = 'failed' }) 'dotnethost.not-evaluated').Evidence | Should -Match 'list of services was not read'
    }
    It 'leaves a replaceable DLL inside the install directory to the install directory check' {
        $dll = "$script:Root\p.dll"
        $f = @(Find-DotnetHost -Start (Svc (Prof $dll)) -With @{ Files = $dll; Acl = @{ $dll = @(Ace $script:Users $script:Write) } })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.profiler-configured')[0].Evidence | Should -Match 'standard-user-can-overwrite'
    }
    It 'is a lead for a service wrapper that starts the program' {
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll') -Image "$script:Root\nssm.exe") -With @{ Files = "$script:Root\nssm.exe"; Clr = @{ "$script:Root\nssm.exe" = 'x64' } }) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a lead on ARM64' {
        (One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll')) -With @{ Clr = @{ "$script:App.exe" = 'arm64' } }) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'is a lead for a program outside the install directory that is handed the apphost' {
        $s = Svc (Prof 'C:\agent\p.dll') -Image 'C:\Tools\wrap.exe' -Command ('"C:\Tools\wrap.exe" "' + "$script:App.exe" + '"')
        $f = One (Find-DotnetHost -Start $s -With @{ Clr = @{ 'C:\Tools\wrap.exe' = 'x64' } }) 'dotnethost.profiler-plantable'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'open=which \.NET program gets this environment'
    }
    It 'is a lead when the bitness of dotnet.exe is not known, and never opens one on a share' {
        $s = Svc (Prof 'C:\agent\p.dll') -Image 'C:\Program Files\dotnet\dotnet.exe' -Command ('"C:\Program Files\dotnet\dotnet.exe" "' + "$script:App.dll" + '"')
        (One (Find-DotnetHost -Start $s) 'dotnethost.profiler-plantable').Evidence | Should -Match 'open=whether the program runs as 64-bit or 32-bit'
        $s = Svc (Prof 'C:\agent\p.dll') -Image '\\srv\net\dotnet.exe' -Command ('"\\srv\net\dotnet.exe" "' + "$script:App.dll" + '"')
        (One (Find-DotnetHost -Start $s -With @{ Clr = @{ '\\srv\net\dotnet.exe' = 'x64' } }) 'dotnethost.profiler-plantable').Confidence | Should -Be 'Inferred'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
    It 'is a lead for another program that is handed the application, and for a dotnet.exe that cmd.exe looks up' {
        $s = Svc (Prof 'C:\agent\p.dll') -Image 'C:\Tools\wrap.exe' -Command ('"C:\Tools\wrap.exe" "' + "$script:App.dll" + '"')
        (One (Find-DotnetHost -Start $s -With @{ Clr = @{ 'C:\Tools\wrap.exe' = 'x64' } }) 'dotnethost.profiler-plantable').Evidence | Should -Match 'open=which \.NET program gets this environment'
        $c = 'C:\Windows\System32\cmd.exe'
        $s = Svc (Prof 'C:\agent\p.dll') -Image $c -Command ($c + ' /c dotnet "' + "$script:App.dll" + '"')
        (One (Find-DotnetHost -Start $s -With @{ Clr = @{ $c = 'x64' } }) 'dotnethost.profiler-plantable').Evidence | Should -Match 'open=whether the program runs as 64-bit or 32-bit'
    }
    It 'follows a dotnet.exe that the target ships, as a lead' {
        $own = "$script:Root\dotnet\dotnet.exe"
        $w = @{ Files = $own; Clr = @{ $own = 'x64' } }
        $cmd = '"' + $own + '" "' + "$script:App.dll" + '"'
        $f = One (Find-DotnetHost -Start (Svc (Prof 'C:\agent\p.dll') -Image $own -Command $cmd) -With $w) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Inferred'
        $f.Evidence | Should -Match 'open=whether the dotnet\.exe that the target ships is the \.NET host'
        # It does not read DOTNET_ROOT, and the configuration of the application counts.
        @(Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\dotnet' -Image $own -Command $cmd) -With $w).Count | Should -Be 0
        $off = '{ "runtimeOptions": { "tfm": "net8.0", "configProperties": { "System.StartupHookProvider.IsSupported": false } } }'
        @(Above (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll' -Image $own -Command $cmd) -With ($w + @{ Json = @{ "$script:App.runtimeconfig.json" = $off } }))).Count | Should -Be 0
    }
    It 'follows dotnet.exe to the application it is given' {
        $s = Svc (Prof 'C:\agent\p.dll') -Image 'C:\Program Files\dotnet\dotnet.exe' -Command ('"C:\Program Files\dotnet\dotnet.exe" "' + "$script:App.dll" + '" --run')
        $f = One (Find-DotnetHost -Start $s -With @{ Clr = @{ 'C:\Program Files\dotnet\dotnet.exe' = 'x64' } }) 'dotnethost.profiler-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Confirmed'
    }
    It 'gives one finding for a DLL that two services load, graded by the stronger' {
        $a = Svc (Prof '%SystemDrive%\agent\p.dll')
        $b = Svc (Prof 'C:\agent\p.dll') -Name 'AcmeTwo'
        foreach ($order in @(@($a, $b), @($b, $a))) {
            $f = One (Find-DotnetHost -Start $order) 'dotnethost.profiler-plantable'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'source=service:AcmeTwo; .*also=service:AcmeSvc'
        }
    }
}

Describe 'DOTNET_STARTUP_HOOKS in the environment of a service' {
    It 'reports each file a standard user can supply' {
        $f = One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\Program Files\Apm\h.dll;C:\hooks\h.dll') -With @{ Files = 'C:\Program Files\Apm\h.dll' }) 'dotnethost.startup-hook-plantable'
        "$($f.Subject)/$($f.Severity)/$($f.Confidence)" | Should -Be 'C:\hooks\h.dll/HIGH/Confirmed'
        $f.Evidence | Should -Match 'boundary=true'
    }
    It 'takes a path with a space before it for an entry that stops the program' {
        $f = @(Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\Program Files\Apm\h.dll; C:\hooks\h.dll') -With @{ Files = 'C:\Program Files\Apm\h.dll' })
        @(Above $f).Count | Should -Be 0
        (One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll; C:\hooks\g.dll')) 'dotnethost.startup-hook-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'does not take an assembly name for a file' {
        $f = @(Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=Acme.Hook'))
        (One $f 'dotnethost.startup-hook-configured').Evidence | Should -Match 'file=none'
        @(Only $f 'dotnethost.not-evaluated').Count | Should -Be 0
    }
    It 'is a lead when another entry stops the program' {
        (One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=hook.dll;C:\hooks\h.dll')) 'dotnethost.startup-hook-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'is INFO when runtimeconfig.json switches hooks off' {
        $cfg = '{ "runtimeOptions": { "tfm": "net8.0", "configProperties": { "System.StartupHookProvider.IsSupported": false } } }'
        (One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }) 'dotnethost.startup-hook-configured').Evidence | Should -Match 'effect=switched-off'
    }
    It 'says that hooks which are switched off have no effect' {
        $cfg = '{ "runtimeOptions": { "tfm": "net8.0", "configProperties": { "System.StartupHookProvider.IsSupported": false } } }'
        (One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }) 'dotnethost.startup-hook-configured').Description | Should -Match 'no effect'
    }
    It 'reads the configuration inside a single-file program' {
        $one = "$script:Root\One.exe"
        $b = [pscustomobject]@{ Ok = $true; IsBundle = $true; Error = ''; BundleId = 'id'; Extracted = @(); NewTempApi = $false; Entries = @([pscustomobject]@{ Type = 1; Rel = 'One.dll' }, [pscustomobject]@{ Type = 4; Rel = 'One.runtimeconfig.json' }) }
        $w = @{ Files = $one; Clr = @{ $one = 'x64' }; Bundle = @{ $one = $b } }
        $s = Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll' -Image $one
        $off = '{ "runtimeOptions": { "tfm": "net8.0", "configProperties": { "System.StartupHookProvider.IsSupported": false } } }'
        (One (Find-DotnetHost -Start $s -With ($w + @{ Json = @{ $one = $off } })) 'dotnethost.startup-hook-configured').Evidence | Should -Match 'effect=switched-off'
        (One (Find-DotnetHost -Start $s -With ($w + @{ Json = @{ $one = $script:Json.Config } })) 'dotnethost.startup-hook-plantable').Confidence | Should -Be 'Confirmed'
        # A bundle without the file, as a damaged one has.
        $b.Entries = @()
        (One (Find-DotnetHost -Start $s -With $w) 'dotnethost.startup-hook-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'is a lead when the configuration was not read, and for a version before startup hooks' {
        foreach ($cfg in '{ x', '{ "runtimeOptions": { "tfm": "netcoreapp2.1" } }') {
            $f = Only (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }) 'dotnethost.startup-hook-plantable'
            "$($f[0].Severity)/$($f[0].Confidence)" | Should -Be 'HIGH/Inferred'
        }
        $cfg = '{ "runtimeOptions": { "tfm": "netcoreapp3.1" } }'
        (One (Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }) 'dotnethost.startup-hook-plantable').Confidence | Should -Be 'Confirmed'
    }
    It 'survives a framework version that is no number' {
        $cfg = '{ "runtimeOptions": { "tfm": "net99999999999.0" } }'
        @(Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }).Count | Should -Be 1
    }
    It 'says nothing for a .NET Framework program' {
        $exe = "$script:Root\Old.exe"
        @(Find-DotnetHost -Start (Svc 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll' -Image $exe) -With @{ Files = $exe; Clr = @{ $exe = 'managed-x64' } }).Count | Should -Be 0
    }
}

Describe 'DOTNET_ROOT in the environment of a service' {
    It 'reports a runtime directory that a standard user can create' {
        $f = One (Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\dotnet\')) 'dotnethost.runtime-root-plantable'
        "$($f.Severity)/$($f.Confidence)/$($f.Subject)" | Should -Be 'HIGH/Confirmed/C:\dotnet'
        $f.Evidence | Should -Match 'DOTNET_ROOT=C:\\dotnet.*boundary=true'
    }
    It 'reports an existing hostfxr.dll that can be replaced' {
        $x = 'C:\dotnet\host\fxr\8.0.1\hostfxr.dll'
        $with = @{ Files = $x; Fxr = @('8.0.1'); Acl = @{ $x = @(Ace $script:Users $script:Write) } }
        (One (Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\dotnet') -With $with) 'dotnethost.runtime-root-plantable').Evidence | Should -Match 'file=C:\\dotnet\\host\\fxr\\8\.0\.1\\hostfxr\.dll; state=present'
    }
    It 'records a runtime directory it could not list' {
        $f = @(Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\Program Files\dotnet') -With @{ Fxr = @('denied') })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'could not be listed'
    }
    It 'is INFO when only administrators can write there' {
        (One (Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\Program Files\dotnet')) 'dotnethost.runtime-root-configured').Severity | Should -Be 'INFO'
    }
    It 'takes the variable for the architecture first' {
        $f = @(Find-DotnetHost -Start (Svc @('DOTNET_ROOT=C:\dotnet', 'DOTNET_ROOT_X64=C:\Program Files\dotnet')))
        @(Above $f).Count | Should -Be 0
        $f = One (Find-DotnetHost -Start (Svc @('DOTNET_ROOT=C:\Program Files\dotnet', 'DOTNET_ROOT(x86)=C:\dotnet')) -With @{ Clr = @{ "$script:App.exe" = 'x86' } }) 'dotnethost.runtime-root-plantable'
        $f.Evidence | Should -Match 'DOTNET_ROOT\(x86\)=C:\\dotnet'
    }
    It 'is a lead for <Tfm>' -ForEach @(@{ Tfm = 'net9.0' }, @{ Tfm = 'net10.0' }, @{ Tfm = 'net5.0' }, @{ Tfm = '' }) {
        $cfg = $script:Json.Config.Replace('net8.0', $Tfm)
        (One (Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\dotnet') -With @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg } }) 'dotnethost.runtime-root-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'ignores DOTNET_ROOT(x86) for a 64-bit program' {
        @(Find-DotnetHost -Start (Svc 'DOTNET_ROOT(x86)=C:\dotnet')).Count | Should -Be 0
    }
    It 'leaves a runtime directory inside the install directory to the install directory check' {
        $fxr = "$script:Root\dotnet\host\fxr"
        $f = @(Find-DotnetHost -Start (Svc "DOTNET_ROOT=$script:Root\dotnet") -With @{ Dirs = $fxr; Acl = @{ $fxr = @(Ace $script:Users 0x6) } })
        (One $f 'dotnethost.runtime-root-configured').Evidence | Should -Match 'standard-user-can-'
    }
    It 'has no effect on a single-file program that brings its runtime' {
        $one = "$script:Root\One.exe"
        $b = [pscustomobject]@{ Ok = $true; IsBundle = $true; Error = ''; BundleId = 'id'; Extracted = @(); NewTempApi = $false; Entries = @([pscustomobject]@{ Type = 4; Rel = 'One.runtimeconfig.json' }) }
        $w = @{ Files = $one; Clr = @{ $one = 'x64' }; Bundle = @{ $one = $b } }
        $s = Svc 'DOTNET_ROOT=C:\dotnet' -Image $one
        $own = '{ "runtimeOptions": { "tfm": "net8.0", "includedFrameworks": [ { "name": "Microsoft.NETCore.App", "version": "8.0.21" } ] } }'
        $f = One (Find-DotnetHost -Start $s -With ($w + @{ Json = @{ $one = $own } })) 'dotnethost.runtime-root-configured'
        $f.Evidence | Should -Match 'effect=self-contained'
        $f.Description | Should -Match 'no effect'
        (One (Find-DotnetHost -Start $s -With ($w + @{ Json = @{ $one = $script:Json.Config } })) 'dotnethost.runtime-root-plantable').Confidence | Should -Be 'Inferred'
    }
    It 'has no effect on a program that brings its runtime, nor on dotnet.exe' {
        (One (Find-DotnetHost -Start (Svc 'DOTNET_ROOT=C:\dotnet') -With @{ Files = "$script:Root\hostfxr.dll" }) 'dotnethost.runtime-root-configured').Evidence | Should -Match 'effect=self-contained'
        $s = Svc 'DOTNET_ROOT=C:\dotnet' -Image 'C:\Program Files\dotnet\dotnet.exe' -Command ('"C:\Program Files\dotnet\dotnet.exe" "' + "$script:App.dll" + '"')
        @(Find-DotnetHost -Start $s -With @{ Clr = @{ 'C:\Program Files\dotnet\dotnet.exe' = 'x64' } }).Count | Should -Be 0
    }
}

Describe 'The environment of the host' {
    BeforeAll {
        $script:Agent = @{ CORECLR_ENABLE_PROFILING = '1'; CORECLR_PROFILER = $script:Clsid; CORECLR_PROFILER_PATH = 'C:\agent\p.dll'; DOTNET_STARTUP_HOOKS = 'C:\hooks\h.dll' }
    }
    It 'is INFO with no tie to the target, and names the services it reaches' {
        $f = @(Find-DotnetHost -Start (Svc) -With @{ Machine = $script:Agent })
        @(Above $f).Count | Should -Be 0
        foreach ($r in 'dotnethost.profiler-configured', 'dotnethost.startup-hook-configured') {
            $x = @(Only $f $r)
            $x.Count | Should -Be 1
            "$($x[0].Severity)/$($x[0].AttributionBasis)" | Should -Be 'INFO/unproven'
            $x[0].Evidence | Should -Match 'scope=machine; .*target-services=AcmeSvc$'
        }
    }
    It 'does not reach a service that switches the profiler off for itself' {
        $f = @(Find-DotnetHost -Start (Svc 'CORECLR_ENABLE_PROFILING=0') -With @{ Machine = $script:Agent })
        (Only $f 'dotnethost.profiler-configured')[0].Evidence | Should -Match 'target-services=none-found$'
    }
    It 'is INFO for the scanning user' {
        $f = @(Find-DotnetHost -Start (Svc) -With @{ User = $script:Agent })
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.profiler-configured')[0].Evidence | Should -Match 'scope=user; '
    }
    It 'says nothing about a profiler that is off, or for a runtime the target does not use' {
        @(Find-DotnetHost -With @{ Machine = @{ CORECLR_ENABLE_PROFILING = '0'; CORECLR_PROFILER = $script:Clsid } }).Count | Should -Be 0
        @(Find-DotnetHost -With @{ Machine = @{ COR_ENABLE_PROFILING = '1'; COR_PROFILER = $script:Clsid } }).Count | Should -Be 0
    }
    It 'counts as the service''s own when the service switches it on' {
        $f = @(Find-DotnetHost -Start (Svc @('CORECLR_ENABLE_PROFILING=1', "CORECLR_PROFILER=$script:Clsid")) -With @{ Machine = @{ CORECLR_PROFILER_PATH = 'C:\agent\p.dll' } })
        (One $f 'dotnethost.profiler-plantable').Severity | Should -Be 'HIGH'
    }
    It 'records an environment that was not read' {
        (One (Find-DotnetHost -With @{ MachineUnread = $true }) 'dotnethost.not-evaluated').Evidence | Should -Match 'machine environment was not read'
        (One (Find-DotnetHost -With @{ Unread = @('HKCU\Environment') }) 'dotnethost.not-evaluated').Evidence | Should -Match 'scanning user'
    }
}

Describe 'runtimeconfig.json and deps.json' {
    It 'grades <Rule> by who runs the program' -ForEach @(
        @{ Rule = 'dotnethost.runtimeconfig-writable'; Ext = 'runtimeconfig.json' }, @{ Rule = 'dotnethost.deps-writable'; Ext = 'deps.json' }
    ) {
        $acl = @{ Acl = @{ "$script:App.$Ext" = @(Ace $script:Users $script:Write) } }
        $f = One (Find-DotnetHost -With $acl) $Rule
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'MEDIUM/Confirmed'
        $f.Evidence | Should -Not -Match 'boundary=true'
        $f = One (Find-DotnetHost -Start (Svc) -With $acl) $Rule
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Confirmed'
        $f.Evidence | Should -Match 'item=file; .*loader-class=system; .*boundary=true'
        $f = One (Find-DotnetHost -With ($acl + @{ Tasks = 'partial' })) $Rule
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader-lookup=incomplete'
        # The lookup by program reads COM registrations too. The list of commands does not.
        $f = One (Find-DotnetHost -With ($acl + @{ Com = 'partial' })) $Rule
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader-host=services:evaluated,tasks:evaluated,service-dlls:evaluated,com:partial;.*loader-lookup=incomplete'
    }
    It 'knows the task that starts the program with <Command>' -ForEach @(
        @{ Command = 'cmd.exe /c dotnet "C:\Program Files\Acme\App.dll" -x' }, @{ Command = 'dotnet exec "%ProgramFiles%\Acme\App.dll"' }
    ) {
        $f = One (Find-DotnetHost -Start (Task -Image $Command.Split(' ')[0] -Command $Command) -With @{ Acl = @{ "$script:App.deps.json" = @(Ace $script:Users $script:Write) } }) 'dotnethost.deps-writable'
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader=task:.*boundary=true'
    }
    It 'resolves a relative name against the directory the task starts in' {
        # A path in the form of this host: the shared helper joins it with Join-Path.
        $sep = [IO.Path]::DirectorySeparatorChar
        $r = [IO.Path]::GetFullPath("${sep}acme")
        $with = @{ Root = $r; Files = @('dll', 'runtimeconfig.json', 'deps.json' | ForEach-Object { "$r${sep}App.$_" }); Json = @{ "$r${sep}App.runtimeconfig.json" = $script:Json.Config; "$r${sep}App.deps.json" = $script:Json.Deps }
            Acl = @{ "$r${sep}App.deps.json" = @(Ace $script:Users $script:Write) } }
        (One (Find-DotnetHost -Start (Task -Image 'dotnet' -Command 'dotnet App.dll --run' -WorkDir $r) -With $with) 'dotnethost.deps-writable').Severity | Should -Be 'HIGH'
        (One (Find-DotnetHost -Start (Task -Image 'dotnet' -Command 'dotnet App.dll --run') -With $with) 'dotnethost.deps-writable').Severity | Should -Be 'MEDIUM'
    }
    It 'does not take a task for another program in the directory for one that starts it' {
        $t = Task -Image "$script:Root\Other.exe" -Command ('"' + "$script:Root\Other.exe" + '" App')
        (One (Find-DotnetHost -Start $t -With @{ Acl = @{ "$script:App.deps.json" = @(Ace $script:Users $script:Write) } }) 'dotnethost.deps-writable').Severity | Should -Be 'MEDIUM'
    }
    It 'takes neither a per-user service nor one whose key was not read for a measured boundary' {
        $acl = @{ Acl = @{ "$script:App.deps.json" = @(Ace $script:Users $script:Write) } }
        (One (Find-DotnetHost -Start (Svc -Type 0x50) -With $acl) 'dotnethost.deps-writable').Severity | Should -Be 'MEDIUM'
        $f = One (Find-DotnetHost -Start (Svc) -With ($acl + @{ Unread = @($script:SvcKey) })) 'dotnethost.deps-writable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'sees a file that can be deleted and created again through its directory' {
        $f = @(Find-DotnetHost -With @{ Acl = @{ $script:Root = @(Ace $script:Users 0x42) } })
        (Only $f 'dotnethost.deps-writable')[0].Evidence | Should -Match 'how=replace-in-dir; .*item=dir'
    }
    It 'does not take a right to add files for a right to change them' {
        @(Above (Find-DotnetHost -With @{ Acl = @{ $script:Root = @(Ace $script:Users 0x6) } })).Count | Should -Be 0
    }
    It 'is LOW for the deps.json of a library' {
        $lib = "$script:Root\Lib.deps.json"
        $f = One (Find-DotnetHost -With @{ Files = $lib; Json = @{ $lib = '{}' }; Acl = @{ $lib = @(Ace $script:Users $script:Write) } }) 'dotnethost.deps-writable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'LOW/Inferred'
    }
    It 'records permissions that were not read' {
        (One (Find-DotnetHost -With @{ Acl = @{ "$script:App.deps.json" = 'denied' } }) 'dotnethost.not-evaluated').Evidence | Should -Match 'App\.deps\.json'
    }
    It 'reads no permissions of a target on a share' {
        $r = '\\srv\apps\Acme'
        $f = @(Find-DotnetHost -With @{ Root = $r; Files = @("$r\App.runtimeconfig.json"); Json = @{ "$r\App.runtimeconfig.json" = $script:Json.Config } })
        (One $f 'dotnethost.not-evaluated').Evidence | Should -Match 'on the network'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
}

Describe 'Probing paths' {
    BeforeAll {
        $script:LibDeps = '{ "runtimeTarget": { "name": "t" }, "targets": { "t": { "App/1.0.0": { "runtime": { "App.dll": {} } }, "Acme.Lib/2.0.0": { "runtime": { "lib/net8.0/Acme.Lib.dll": {}, "lib/net8.0/_._": {} } } } },
            "libraries": { "Acme.Lib/2.0.0": { "type": "package", "path": "acme.lib/2.0.0" } } }'
        $script:InProbe = 'acme.lib\2.0.0\lib\net8.0\Acme.Lib.dll'
        function Probe([string[]]$Main = @(), [string[]]$Dev = @(), [string]$Deps = $script:LibDeps, [hashtable]$More = @{}) {
            $cfg = @{ runtimeOptions = @{ tfm = 'net8.0'; additionalProbingPaths = $Main } } | ConvertTo-Json -Depth 5
            $w = @{ Json = @{ "$script:App.runtimeconfig.json" = $cfg; "$script:App.deps.json" = $Deps } }
            if ($Dev.Count) {
                $w.Files = @("$script:App.runtimeconfig.dev.json")
                $w.Json["$script:App.runtimeconfig.dev.json"] = @{ runtimeOptions = @{ additionalProbingPaths = $Dev } } | ConvertTo-Json -Depth 5
            }
            foreach ($k in @($More.Keys)) { if ($k -eq 'Files') { $w.Files = @($w.Files | Where-Object { $_ }) + @($More.Files) } else { $w[$k] = $More[$k] } }
            return $w
        }
    }
    It 'reports an assembly the host takes from there and a standard user can replace' {
        $dll = "C:\packages\$script:InProbe"
        $w = Probe 'C:\packages' -More @{ Files = @($dll); Acl = @{ $dll = @(Ace $script:Users $script:Write) } }
        $f = One (Find-DotnetHost -With $w) 'dotnethost.probing-path-writable'
        "$($f.Severity)/$($f.Confidence)/$($f.Subject)" | Should -Be 'MEDIUM/Confirmed/C:\packages'
        $f = One (Find-DotnetHost -Start (Svc) -With $w) 'dotnethost.probing-path-writable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Confirmed'
        $f.Evidence | Should -Match 'boundary=true'
    }
    It 'reports an earlier path where the file can be created, and nothing after the one that holds it' {
        $dll = "C:\Program Files\Packages\$script:InProbe"
        $f = One (Find-DotnetHost -Start (Svc) -With (Probe 'C:\early', 'C:\Program Files\Packages', 'C:\late' -More @{ Files = @($dll) })) 'dotnethost.probing-path-writable'
        "$($f.Subject)/$($f.Confidence)" | Should -Be 'C:\early/Confirmed'
    }
    It 'is a lead when no path holds the file' {
        $f = One (Find-DotnetHost -Start (Svc) -With (Probe 'C:\packages')) 'dotnethost.probing-path-writable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'HIGH/Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is INFO when the application directory has every assembly' {
        $f = @(Find-DotnetHost -Start (Svc) -With (Probe 'C:\packages' -More @{ Files = @("$script:Root\Acme.Lib.dll"); Acl = @{ 'C:\packages' = @(Ace $script:Users 0x1301BF) }; Dirs = 'C:\packages' }))
        (One $f 'dotnethost.probing-path-configured').Evidence | Should -Match 'absent-assets=0'
    }
    It 'reads runtimeconfig.dev.json after the main file' {
        $f = @(Find-DotnetHost -With (Probe -Dev 'C:\Users\builder\.nuget\packages'))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.runtimeconfig-dev-shipped')[0].Evidence | Should -Match 'builder'
        $f = One (Find-DotnetHost -With (Probe -Dev 'C:\nuget')) 'dotnethost.probing-path-writable'
        $f.File | Should -Be "$script:App.runtimeconfig.dev.json"
        $dll = "C:\Program Files\Packages\$script:InProbe"
        @(Above (Find-DotnetHost -With (Probe 'C:\Program Files\Packages' -Dev 'C:\nuget' -More @{ Files = @($dll) }))).Count | Should -Be 0
    }
    It 'puts the architecture and framework of the program into the path' {
        $f = One (Find-DotnetHost -With (Probe 'C:\store\|arch|\|tfm|')) 'dotnethost.probing-path-writable'
        $f.Subject | Should -Be 'C:\store\x64\net8.0'
    }
    It 'does not resolve a relative path, and doubts the ones after it' {
        $f = @(Find-DotnetHost -Start (Svc) -With (Probe 'packages'))
        @(Above $f).Count | Should -Be 0
        $dll = "C:\packages\$script:InProbe"
        $f = One (Find-DotnetHost -Start (Svc) -With (Probe 'packages', 'C:\packages' -More @{ Files = @($dll); Acl = @{ $dll = @(Ace $script:Users $script:Write) } })) 'dotnethost.probing-path-writable'
        $f.Confidence | Should -Be 'Inferred'
    }
    It 'never opens a probing path on a share' {
        $f = @(Find-DotnetHost -Start (Svc) -With (Probe '\\build\packages', 'S:\packages'))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'build'
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'doubts the paths after one that could not be looked into' {
        $dll = "C:\packages\$script:InProbe"
        $w = Probe 'C:\Program Files\first', 'C:\packages' -More @{ Files = @($dll); Acl = @{ $dll = @(Ace $script:Users $script:Write) } }
        (One (Find-DotnetHost -Start (Svc) -With $w) 'dotnethost.probing-path-writable').Confidence | Should -Be 'Confirmed'
        $w.Unreadable = @("C:\Program Files\first\$script:InProbe")
        $f = @(Find-DotnetHost -Start (Svc) -With $w)
        "$((Only $f 'dotnethost.probing-path-writable')[0].Confidence)/$((Only $f 'dotnethost.not-evaluated').Count)" | Should -Be 'Inferred/1'
    }
    It 'records a placeholder it cannot fill: <Path>' -ForEach @(@{ Path = 'C:\store\|tfm|'; Drop = 'tfm' }, @{ Path = 'C:\store\|arch|'; Drop = 'arch' }) {
        $w = Probe $Path
        if ($Drop -eq 'tfm') { $w.Json["$script:App.runtimeconfig.json"] = @{ runtimeOptions = @{ additionalProbingPaths = @($Path) } } | ConvertTo-Json -Depth 5 }
        else { $w.Clr = @{ "$script:App.exe" = '' } }
        $f = @(Find-DotnetHost -With $w)
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match "_${Drop}_' of .*\(unknown\)"
    }
    It 'records a deps.json it cannot read and one with more missing assemblies than it follows' {
        (Only (Find-DotnetHost -With (Probe 'C:\packages' -Deps '{ broken')) 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'App\.deps\.json could not be parsed'
        $libs = @(1..202 | ForEach-Object { '"L' + $_ + '/1.0.0": { "runtime": { "lib/L' + $_ + '.dll": {} } }' }) -join ', '
        $f = @(Find-DotnetHost -With (Probe 'C:\Program Files\Packages' -Deps ('{ "runtimeTarget": { "name": "t" }, "targets": { "t": { ' + $libs + ' } } }')))
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'only the first 200 missing assemblies'
    }
    It 'stays below the probing path' {
        $bad = $script:LibDeps.Replace('"acme.lib/2.0.0"', '"../../agent"')
        $f = @(Find-DotnetHost -With (Probe 'C:\Program Files\Packages' -Deps $bad))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'agent.*is not a path below a directory'
    }
    It 'follows files of this platform as a lead and skips those of others' {
        $rid = { param($R) '{ "runtimeTarget": { "name": "t" }, "targets": { "t": { "N/1.0.0": { "runtimeTargets": { "runtimes/x/native/n.dll": { "rid": "' + $R + '", "assetType": "native" } } } } } }' }
        $dll = 'C:\packages\N\1.0.0\runtimes\x\native\n.dll'
        $more = @{ Files = @($dll); Acl = @{ $dll = @(Ace $script:Users $script:Write) } }
        foreach ($r in 'win-x64', 'win') { (One (Find-DotnetHost -With (Probe 'C:\packages' -Deps (& $rid $r) -More $more)) 'dotnethost.probing-path-writable').Confidence | Should -Be 'Inferred' }
        foreach ($r in 'linux-x64', 'win-arm64') { @(Above (Find-DotnetHost -With (Probe 'C:\packages' -Deps (& $rid $r) -More $more))).Count | Should -Be 0 }
    }
    It 'records json it cannot read' {
        (Only (Find-DotnetHost -With @{ Json = @{ "$script:App.runtimeconfig.json" = '{ broken' } }) 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'could not be parsed'
    }
    It 'gives one finding for a directory two programs use, graded by the stronger' {
        $two = "$script:Root\Two"
        $dll = "C:\packages\$script:InProbe"
        $w = Probe 'C:\packages' -More @{ Files = @($dll, "$two.exe", "$two.dll", "$two.runtimeconfig.json", "$two.deps.json"); Acl = @{ $dll = @(Ace $script:Users $script:Write) }; Clr = @{ "$two.exe" = 'x64' } }
        $w.Json["$two.runtimeconfig.json"] = $w.Json["$script:App.runtimeconfig.json"]
        $w.Json["$two.deps.json"] = $script:LibDeps
        foreach ($i in "$script:App.exe", "$two.exe") { (One (Find-DotnetHost -Start (Svc -Image $i) -With $w) 'dotnethost.probing-path-writable').Severity | Should -Be 'HIGH' }
    }
}

Describe 'Single-file programs' {
    BeforeAll {
        $script:One1 = "$script:Root\One.exe"
        function Bundle([object[]]$Files = @(, @(2, 'native.dll')), [bool]$NewTemp = $false, [hashtable]$More = @{}) {
            $e = @(foreach ($x in $Files) { [pscustomobject]@{ Type = $x[0]; Rel = $x[1] } })
            $w = @{ Files = @($script:One1); Clr = @{ $script:One1 = 'x64' }; Bundle = @{ $script:One1 = [pscustomobject]@{ Ok = $true; IsBundle = $true; Error = ''; BundleId = 'abc123='; Extracted = $e; NewTempApi = $NewTemp } } }
            foreach ($k in @($More.Keys)) { if ($k -eq 'Files') { $w.Files += @($More.Files) } else { $w[$k] = $More[$k] } }
            return $w
        }
        $script:Dir1 = 'C:\Windows\TEMP\.net\One\abc123='
    }
    It 'is a lead when LocalSystem unpacks to the machine temp directory' {
        foreach ($s in (Svc -Image $script:One1), (Task -Image $script:One1)) {
            $f = One (Find-DotnetHost -Start $s -With (Bundle)) 'dotnethost.bundle-extract-plantable'
            "$($f.Severity)/$($f.Confidence)/$($f.Subject)" | Should -Be "HIGH/Inferred/$script:Dir1"
            $f.Evidence | Should -Not -Match 'boundary=true'
        }
    }
    It 'uses SystemTemp only for a host that asks for it on a Windows that has it' {
        $st = @{ Dirs = 'C:\Windows\SystemTemp' }
        (One (Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -NewTemp $true -More $st)) 'dotnethost.bundle-extract-base').Evidence | Should -Match 'extract-dir=C:\\Windows\\SystemTemp\\\.net\\One\\abc123=; extract-state=closed'
        (One (Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -NewTemp $true)) 'dotnethost.bundle-extract-plantable').Subject | Should -Be $script:Dir1
        (One (Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -More $st)) 'dotnethost.bundle-extract-plantable').Subject | Should -Be $script:Dir1
    }
    It 'is LOW when the files are there and others can only be added' {
        $w = Bundle -More @{ Files = @("$script:Dir1\native.dll"); Acl = @{ $script:Dir1 = @(Ace $script:Users 0x100026) } }
        $f = One (Find-DotnetHost -Start (Svc -Image $script:One1) -With $w) 'dotnethost.bundle-extract-plantable'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'LOW/Inferred'
        $f.Evidence | Should -Match 'extract-state=add-only'
    }
    It 'follows the directory the service sets, without a .net part' {
        $f = One (Find-DotnetHost -Start (Svc 'DOTNET_BUNDLE_EXTRACT_BASE_DIR=C:\unpack' -Image $script:One1) -With (Bundle)) 'dotnethost.bundle-extract-plantable'
        $f.Subject | Should -Be 'C:\unpack\One\abc123='
        (One (Find-DotnetHost -Start (Svc 'DOTNET_BUNDLE_EXTRACT_BASE_DIR=C:\Program Files\unpack' -Image $script:One1) -With (Bundle)) 'dotnethost.bundle-extract-base').Severity | Should -Be 'INFO'
    }
    It 'takes the temp directory of the service over that of the machine' {
        (One (Find-DotnetHost -Start (Svc 'TMP=C:\Program Files\t' -Image $script:One1) -With (Bundle)) 'dotnethost.bundle-extract-base').Evidence | Should -Match 'C:\\Program Files\\t\\\.net'
    }
    It 'is INFO when the directory is set for the whole machine' {
        (One (Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -More @{ Machine = @{ DOTNET_BUNDLE_EXTRACT_BASE_DIR = 'C:\unpack' } })) 'dotnethost.bundle-extract-base').Evidence | Should -Match 'base-source=machine'
    }
    It 'does not guess the temp directory of another account' {
        (One (Find-DotnetHost -Start (Svc -Image $script:One1 -Account 'NT AUTHORITY\LocalService') -With (Bundle)) 'dotnethost.bundle-extract-base').Evidence | Should -Match 'base-source=account-temp; .*extract-state=not-evaluated'
    }
    It 'says nothing when users start it, for a per-user service, or when nothing is unpacked' {
        @(Find-DotnetHost -With (Bundle)).Count | Should -Be 0
        @(Find-DotnetHost -Start (Svc -Image $script:One1 -Type 0x50) -With (Bundle)).Count | Should -Be 0
        @(Find-DotnetHost -Start (Task -Image $script:One1 -Class 'elevated') -With (Bundle)).Count | Should -Be 0
        @(Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -Files @())).Count | Should -Be 0
        @(Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -Files @(, @(5, 'app.pdb')))).Count | Should -Be 0
    }
    It 'records tasks it could not list, a damaged bundle and files it did not check' {
        (One (Find-DotnetHost -With (Bundle -More @{ Tasks = 'partial' })) 'dotnethost.not-evaluated').Evidence | Should -Match 'scheduled tasks'
        $w = Bundle
        $w.Bundle[$script:One1].Ok = $false
        (Only (Find-DotnetHost -With $w) 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'file list of the bundle'
        $many = @(1..45 | ForEach-Object { , @(2, "n$_.dll") })
        (Only (Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -Files $many)) 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'first 40 of 45'
    }
    It 'records an environment it could not read and a variable it does not know' {
        $f = @(Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -More @{ MachineUnread = $true }))
        @($f | Where-Object { $_.RuleId -like '*bundle*' }).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'environment of service:AcmeSvc.* was not read'
        $f = @(Find-DotnetHost -Start (Svc 'DOTNET_BUNDLE_EXTRACT_BASE_DIR=%ACME%\x' -Image $script:One1) -With (Bundle))
        @($f | Where-Object { $_.RuleId -like '*bundle*' }).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'has a variable that is not known'
    }
    It 'stays below the extraction directory' {
        $f = @(Find-DotnetHost -Start (Svc -Image $script:One1) -With (Bundle -Files @(, @(2, '../../n.dll'))))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'n\.dll.*is not a path below a directory'
    }
    It 'never opens an extraction directory on a share' {
        $f = @(Find-DotnetHost -Start (Svc 'DOTNET_BUNDLE_EXTRACT_BASE_DIR=\\srv\unpack' -Image $script:One1) -With (Bundle))
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'network'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
}

Describe 'Launcher scripts' {
    BeforeAll {
        # The scripts are real files, so the module's own parser reads them.
        $script:tmp = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dnl-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $script:tmp -Force | Out-Null
        function Script1([string]$Text, [object[]]$Start = @(), [hashtable]$With = @{}, [string]$Name = 'run.cmd') {
            $p = Join-Path $script:tmp $Name
            [IO.File]::WriteAllText($p, $Text)
            $f = @(Find-DotnetHost -Start $Start -With (@{ Scripts = @($p) } + $With))
            [IO.File]::Delete($p)
            return $f
        }
        $script:Cmd = "@echo off`r`nset CORECLR_ENABLE_PROFILING=1`r`nset `"CORECLR_PROFILER=$script:Clsid`"`r`nset CORECLR_PROFILER_PATH=C:\agent\p.dll`r`nApp.exe`r`n"
    }
    AfterAll { if ($script:tmp) { Remove-Item -LiteralPath $script:tmp -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'is a lead when a standard user can supply the file' {
        $f = One (Script1 $script:Cmd) 'dotnethost.launcher-sets-host-var'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'LOW/Inferred'
        $f = One (Script1 $script:Cmd -With @{ Files = 'C:\agent\p.dll'; Acl = @{ 'C:\agent\p.dll' = @(Ace $script:Users $script:Write) } }) 'dotnethost.launcher-sets-host-var'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'MEDIUM/Inferred'
    }
    It 'is a HIGH lead when a task of LocalSystem runs the script' {
        $p = Join-Path $script:tmp 'run.cmd'
        $t = Task -Image 'C:\Windows\System32\cmd.exe' -Command ('"C:\Windows\System32\cmd.exe" /c "' + $p + '"')
        # The commands are tied to the directory the script is in.
        $p2 = [IO.File]::WriteAllText($p, $script:Cmd)
        $f = @(Find-DotnetHost -Start $t -With @{ Scripts = @($p); Root = $script:tmp; Files = @("$script:tmp\App.deps.json"); Json = @{ "$script:tmp\App.deps.json" = '{}' } })
        $x = One $f 'dotnethost.launcher-sets-host-var'
        "$($x.Severity)/$($x.Confidence)" | Should -Be 'HIGH/Inferred'
        $x.Evidence | Should -Match 'loader-class=system'
        $x.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is INFO for a file only administrators can write' {
        $f = One (Script1 $script:Cmd.Replace('C:\agent', 'C:\Program Files\Apm')) 'dotnethost.launcher-sets-host-var'
        "$($f.Severity)/$($f.Confidence)" | Should -Be 'INFO/Confirmed'
    }
    It 'says nothing about a profiler the script switches off' {
        @(Script1 $script:Cmd.Replace('PROFILING=1', 'PROFILING=0')).Count | Should -Be 0
        @(Script1 'set CORECLR_ENABLE_PROFILING=0').Count | Should -Be 0
    }
    It 'reads startup hooks, the runtime directory and the extraction directory' {
        (One (Script1 '$env:DOTNET_STARTUP_HOOKS = "C:\hooks\h.dll"' -Name 'run.ps1') 'dotnethost.launcher-sets-host-var').Evidence | Should -Match 'file=C:\\hooks\\h\.dll'
        (One (Script1 'set DOTNET_ROOT=C:\dotnet') 'dotnethost.launcher-sets-host-var').Confidence | Should -Be 'Inferred'
        (One (Script1 'set DOTNET_ADDITIONAL_DEPS=C:\deps') 'dotnethost.launcher-sets-host-var').Severity | Should -Be 'INFO'
        $one = "$script:Root\One.exe"
        $w = @{ Files = $one; Clr = @{ $one = 'x64' }; Bundle = @{ $one = [pscustomobject]@{ Ok = $true; IsBundle = $true; Error = ''; BundleId = 'id'; Extracted = @([pscustomobject]@{ Type = 2; Rel = 'n.dll' }); NewTempApi = $false } } }
        (One (Script1 'set DOTNET_BUNDLE_EXTRACT_BASE_DIR=C:\unpack' -With $w) 'dotnethost.launcher-sets-host-var').Evidence | Should -Match 'file=C:\\unpack\\One\\id\\n\.dll'
    }
    It 'lists a variable written for later sessions as INFO' {
        $f = One (Script1 'setx DOTNET_STARTUP_HOOKS C:\hooks\h.dll') 'dotnethost.launcher-sets-host-var'
        "$($f.Severity)" | Should -Be 'INFO'
        $f.Evidence | Should -Match 'effect=written-for-the-user'
    }
    It 'records a script it did not read' {
        $p = Join-Path $script:tmp 'big.cmd'
        [IO.File]::WriteAllText($p, "set DOTNET_STARTUP_HOOKS=C:\hooks\h.dll`r`n" + ('rem' * 400000))
        (One (Find-DotnetHost -With @{ Scripts = @($p) }) 'dotnethost.not-evaluated').Evidence | Should -Match 'big\.cmd was not read \(over 1 MB\)'
        [IO.File]::WriteAllText($p, 'set DOTNET_STARTUP_HOOKS=C:\hooks\h.dll')
        $hold = [IO.File]::Open($p, 'Open', 'ReadWrite', 'None')
        try { (One (Find-DotnetHost -With @{ Scripts = @($p) }) 'dotnethost.not-evaluated').Evidence | Should -Match 'big\.cmd was not read' } finally { $hold.Dispose() }
    }
    It 'never opens a share a script names' {
        $f = @(Script1 'set DOTNET_STARTUP_HOOKS=\\srv\hooks\h.dll')
        @(Above $f).Count | Should -Be 0
        (Only $f 'dotnethost.not-evaluated')[0].Evidence | Should -Match 'network'
        @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
}

Describe 'Limits' {
    BeforeAll {
        $script:Second = @{ Files = "$script:Root\B.exe"; Clr = @{ "$script:Root\B.exe" = 'managed-x64' } }
        function Skips($Findings) { "$((Only $Findings 'dotnethost.not-evaluated')[0].Evidence)" }
    }
    It 'names the programs it did not look at' {
        Skips (Find-DotnetHost -With ($script:Second + @{ Max = @{ TcpkDotnetMaxPrograms = 1 } })) | Should -Match '1 of 2 programs were not looked at'
        @(Find-DotnetHost -With ($script:Second + @{ Max = @{ TcpkDotnetMaxPrograms = 2 } })).Count | Should -Be 0
    }
    It 'names the launcher scripts it did not read' {
        Skips (Find-DotnetHost -With @{ Scripts = @('C:\Program Files\Acme\a.cmd', 'C:\Program Files\Acme\b.cmd'); Max = @{ TcpkDotnetMaxScripts = 1 } }) | Should -Match '1 of 2 launcher scripts were not read'
    }
    It 'says where time ran out, whatever step it was in' {
        $svc = Svc ((Prof 'C:\agent\p.dll') + 'DOTNET_STARTUP_HOOKS=C:\hooks\h.dll')
        $w = @{ Scripts = @('C:\Program Files\Acme\a.cmd') }
        $full = @(Above (Find-DotnetHost -Start $svc -With $w)).Count
        $full | Should -Be 2
        $seen = @(foreach ($n in 0..12) {
            $f = @(Find-DotnetHost -Start $svc -With ($w + @{ Checks = $n }))
            $t = "$((Only $f 'dotnethost.not-evaluated' | Select-Object -First 1).Evidence)"
            # Fewer findings than a full run never come without a record.
            if (@(Above $f).Count -lt $full) { $t | Should -Match 'time ran out|not looked at|not read' }
            $t
        }) -join ' '
        foreach ($x in 'programs were not looked at', 'every runtimeconfig\.json was checked', 'every deps\.json was checked', 'every runtimeconfig\.json was read', 'every service was checked', 'launcher scripts were not read') { $seen | Should -Match $x }
    }
}
