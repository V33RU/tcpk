#requires -Version 5.1
# _LoaderEnv.ps1: the environment a loader process sees (service Environment value, launcher
# script assignments, machine environment as ambient) and %VAR% expansion for the loader's
# identity and bitness instead of the scanner's. Registry and host values are mocked, so this
# runs on any host.

BeforeDiscovery {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-lenv-' + [guid]::NewGuid().ToString('N'))
    $script:App = Join-Path $script:Root 'app'
    New-Item -ItemType Directory -Path (Join-Path $script:App 'more') -Force | Out-Null
    $script:Sep = [string][IO.Path]::DirectorySeparatorChar
    $script:AppDir = (Get-Item -LiteralPath $script:App).FullName

    $bat = @(
        '@echo off'
        'rem set NOPE=1'
        ':: set NOPE2=1'
        'echo please set NOTME=1'
        'setlocal'
        'set "APP=%~dp0"'
        'set PYTHONHOME=%APP%python'
        'set PYTHONPATH=%~dp0lib;%PYTHONPATH%'
        'if not defined JAVA_HOME set JAVA_HOME=%ProgramFiles%\Java'
        'if exist "%~dp0x" (set A1=one) else (set A2=two)'
        'set /a N=1+2'
        'set /p U=Name:'
        'setx GLOBALX C:\x /M'
        'set X=a^&b & set Y=c'
        'set ARGV=%~dp1tool'
        'set PCT=50%%'
    ) -join "`r`n"
    $script:Bat = Join-Path $script:App 'run.bat'
    [IO.File]::WriteAllText($script:Bat, $bat)

    $ps = @(
        '$env:DOTNET_STARTUP_HOOKS = "$PSScriptRoot\hook.dll"'
        '${env:QT_PLUGIN_PATH} = ''C:\Qt\plugins'''
        '$env:PATH += '';C:\tools'''
        '[Environment]::SetEnvironmentVariable(''NODE_PATH'', (Join-Path $PSScriptRoot ''node_modules''))'
        '[System.Environment]::SetEnvironmentVariable(''PERSIST'', ''v'', ''Machine'')'
        'Set-Item -Path env:OPENSSL_CONF -Value ''C:\ssl\openssl.cnf'''
        '$env:COMPUTED = Get-Something'
        '$notenv = ''x'''
        '# $env:COMMENTED = ''no'''
        '$env:JAVA_TOOL_OPTIONS = "-agentpath:$env:QT_PLUGIN_PATH\a.dll"'
    ) -join "`n"
    $script:Ps1 = Join-Path $script:App 'start.ps1'
    [IO.File]::WriteAllText($script:Ps1, $ps)
    [IO.File]::WriteAllText((Join-Path $script:App 'more\second.cmd'), "set SECOND=1`r`n")

    # Host values every expansion test uses. ProgramFiles differs by bitness; TEMP is in the
    # machine block but is a per-user variable; JAVA_HOME nests a bitness-dependent variable.
    $script:Fixed = [pscustomobject]@{
        Ok = $true; Os64 = $true; Sources = @{}
        Values = @{
            SystemRoot = 'C:\WINDOWS'; windir = 'C:\WINDOWS'; SystemDrive = 'C:'
            ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
            ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
            CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files'
        }
    }
    $script:MachineVars = @(
        @{ N = 'TEMP'; V = '%SystemRoot%\TEMP' }
        @{ N = 'PATH'; V = '%SystemRoot%\system32;C:\Tools' }
        @{ N = 'JAVA_HOME'; V = '%ProgramFiles%\Java\jdk' }
        @{ N = 'PROCESSOR_ARCHITECTURE'; V = 'AMD64' }
    )

    function Invoke-Expand {
        param([string]$Value, [string]$Identity = 'system', [string]$Bitness = '64', $LoaderEnv = $null, $Overrides = $null)
        InModuleScope TCPK -Parameters @{ v = $Value; i = $Identity; b = $Bitness; le = $LoaderEnv; o = $Overrides; fx = $script:Fixed; mv = $script:MachineVars } {
            param($v, $i, $b, $le, $o, $fx, $mv)
            $script:TT_FX = $fx
            $script:TT_MV = $mv
            Mock Get-TcpkMachineFixedEnv { $script:TT_FX }
            Mock Get-TcpkMachineEnvironment {
                $vars = @($script:TT_MV | ForEach-Object {
                    New-TcpkLoaderEnvVar -Name $_.N -Value $_.V -RawValue $_.V -Source 'machine' -Origin 'HKLM\machine' -Ambient $true
                })
                [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = $vars; Error = '' }
            }
            Expand-TcpkLoaderEnvString -Value $v -Identity $i -Bitness $b -LoaderEnv $le -Overrides $o
        }
    }
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) {
        Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Variable classes' {
    It 'classifies <N> as <C>' -TestCases @(
        @{ N = 'ProgramFiles'; C = 'bitness-dependent' }
        @{ N = 'programfiles'; C = 'bitness-dependent' }
        @{ N = 'ProgramFiles(x86)'; C = 'machine-fixed' }
        @{ N = 'SystemRoot'; C = 'machine-fixed' }
        @{ N = 'TEMP'; C = 'identity-dependent' }
        @{ N = 'LOCALAPPDATA'; C = 'identity-dependent' }
        @{ N = 'VENDOR_HOME'; C = 'other' }
    ) {
        InModuleScope TCPK -Parameters @{ n = $N } { param($n) Get-TcpkEnvVarClass -Name $n } | Should -Be $C
    }
    It 'flags bitness-dependent values' {
        InModuleScope TCPK { Test-TcpkEnvBitnessDependent -Value '%ProgramFiles%\V\x.dll' } | Should -BeTrue
        InModuleScope TCPK { Test-TcpkEnvBitnessDependent -Value '%SystemRoot%\System32\x.dll' } | Should -BeFalse
    }
}

Describe 'Expand-TcpkLoaderEnvString' {
    It 'expands %ProgramFiles% to the (x86) directory for a 32-bit loader' {
        $r = Invoke-Expand '%ProgramFiles%\Vendor\x.dll' -Bitness '32'
        $r.Value | Should -Be 'C:\Program Files (x86)\Vendor\x.dll'
        $r.Complete | Should -BeTrue
        $r.UsedAmbient | Should -BeFalse
    }
    It 'expands %ProgramFiles% to the 64-bit directory for a 64-bit loader' {
        (Invoke-Expand '%ProgramFiles%\Vendor\x.dll' -Bitness '64').Value | Should -Be 'C:\Program Files\Vendor\x.dll'
    }
    It 'leaves a per-user variable unresolved for SYSTEM even though the machine block defines it' {
        $r = Invoke-Expand '%TEMP%\x.dll' -Identity 'system'
        $r.Value | Should -Be '%TEMP%\x.dll'
        $r.Complete | Should -BeFalse
        @($r.Unresolved) | Should -Be @('TEMP')
        $r.References[0].Note | Should -Match 'per-user'
    }
    It 'leaves per-user variables unresolved for <I>' -TestCases @(
        @{ I = 'service-account' }, @{ I = 'elevated' }, @{ I = 'none-found' }
    ) {
        (Invoke-Expand '%LOCALAPPDATA%\x.dll' -Identity $I).Complete | Should -BeFalse
    }
    It 'resolves a per-user variable for current-user from the scanning process' {
        $old = [Environment]::GetEnvironmentVariable('LOCALAPPDATA', 'Process')
        try {
            [Environment]::SetEnvironmentVariable('LOCALAPPDATA', 'C:\Users\me\AppData\Local', 'Process')
            $r = Invoke-Expand '%LOCALAPPDATA%\x.dll' -Identity 'current-user'
            $r.Value | Should -Be 'C:\Users\me\AppData\Local\x.dll'
            $r.References[0].Source | Should -Be 'scanner-user'
        } finally {
            [Environment]::SetEnvironmentVariable('LOCALAPPDATA', $old, 'Process')
        }
    }
    It 'marks a machine-environment value as ambient and expands its nested references per bitness' {
        $r = Invoke-Expand '%JAVA_HOME%\bin\server\jvm.dll' -Bitness '32'
        $r.Value | Should -Be 'C:\Program Files (x86)\Java\jdk\bin\server\jvm.dll'
        $r.UsedAmbient | Should -BeTrue
        ($r.References | Where-Object { $_.Name -eq 'JAVA_HOME' }).Source | Should -Be 'machine'
    }
    It 'PROCESSOR_ARCHITECTURE is x86 for a 32-bit loader and the machine value otherwise' {
        (Invoke-Expand '%PROCESSOR_ARCHITECTURE%' -Bitness '32').Value | Should -Be 'x86'
        (Invoke-Expand '%PROCESSOR_ARCHITECTURE%' -Bitness '64').Value | Should -Be 'AMD64'
    }
    It 'leaves an undefined variable literal, as Windows does' {
        $r = Invoke-Expand '%NOT_DEFINED_ANYWHERE%\x.dll'
        $r.Value | Should -Be '%NOT_DEFINED_ANYWHERE%\x.dll'
        $r.References[0].Class | Should -Be 'undefined'
    }
    It 'returns a value with no references unchanged without reading the host' {
        $r = InModuleScope TCPK {
            Mock Get-TcpkMachineEnvironment { throw 'not expected' }
            Mock Get-TcpkMachineFixedEnv { throw 'not expected' }
            Expand-TcpkLoaderEnvString -Value 'C:\Vendor\x.dll'
        }
        $r.Value | Should -Be 'C:\Vendor\x.dll'
        $r.Complete | Should -BeTrue
    }
    It 'target-tied values win over the machine block, and overrides win over both' {
        $le = [pscustomobject]@{ Vars = @(
            [pscustomobject]@{ Name = 'JAVA_HOME'; Value = 'D:\svcjava'; Source = 'service'; Ambient = $false; Effective = $true; Computed = $false }
        ) }
        $r = Invoke-Expand '%JAVA_HOME%\x.dll' -LoaderEnv $le
        $r.Value | Should -Be 'D:\svcjava\x.dll'
        $r.UsedAmbient | Should -BeFalse
        (Invoke-Expand '%JAVA_HOME%\x.dll' -LoaderEnv $le -Overrides @{ JAVA_HOME = 'E:\o' }).Value | Should -Be 'E:\o\x.dll'
    }
    It 'notes that a service value with references relies on unverified SCM expansion' {
        $le = [pscustomobject]@{ Vars = @(
            [pscustomobject]@{ Name = 'PYTHONPATH'; Value = '%ProgramData%\Vendor\py'; Source = 'service'; Ambient = $false; Effective = $true; Computed = $false }
        ) }
        $r = Invoke-Expand '%PYTHONPATH%' -LoaderEnv $le
        $r.Value | Should -Be 'C:\ProgramData\Vendor\py'
        $r.References[0].Note | Should -Match 'not verified'
    }
    It 'a self-referencing launcher PATH falls through to the inherited machine value' {
        $le = [pscustomobject]@{ Vars = @(
            [pscustomobject]@{ Name = 'PATH'; Value = 'C:\App\bin;%PATH%'; Source = 'launcher'; Ambient = $false; Effective = $true; Computed = $false }
        ) }
        $r = Invoke-Expand '%PATH%' -LoaderEnv $le
        $r.Value | Should -Be 'C:\App\bin;C:\WINDOWS\system32;C:\Tools'
    }
    It 'resolves nothing machine-fixed off Windows' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Clear-TcpkLoaderEnvCache
            Expand-TcpkLoaderEnvString -Value '%SystemRoot%\System32\x.dll'
        }
        $r.Complete | Should -BeFalse
        $r.Value | Should -Be '%SystemRoot%\System32\x.dll'
    }
}

Describe 'Host value readers (registry mocked)' {
    It 'builds the machine-fixed values from the registry, expanding %SystemDrive%' {
        $f = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkRegValueRaw {
                $t = @{
                    'SystemRoot'            = 'C:\WINDOWS'
                    'ProgramData'           = '%SystemDrive%\ProgramData'
                    'Public'                = '%SystemDrive%\Users\Public'
                    'ProgramW6432Dir'       = 'C:\Program Files'
                    'CommonW6432Dir'        = 'C:\Program Files\Common Files'
                    'ProgramFilesDir (x86)' = 'C:\Program Files (x86)'
                    'CommonFilesDir (x86)'  = 'C:\Program Files (x86)\Common Files'
                }
                $found = $t.ContainsKey($Name)
                [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $found; Key = $Key; Name = $Name; View = '64'; Kind = 'String'; Value = $t[$Name]; Error = '' }
            }
            Clear-TcpkLoaderEnvCache
            $r = Get-TcpkMachineFixedEnv
            Clear-TcpkLoaderEnvCache
            $r
        }
        $f.Ok | Should -BeTrue
        $f.Values['SystemDrive'] | Should -Be 'C:'
        $f.Values['ProgramData'] | Should -Be 'C:\ProgramData'
        $f.Values['ALLUSERSPROFILE'] | Should -Be 'C:\ProgramData'
        $f.Values['PUBLIC'] | Should -Be 'C:\Users\Public'
        $f.Values['ProgramFiles64'] | Should -Be 'C:\Program Files'
        $f.Values['ProgramFiles86'] | Should -Be 'C:\Program Files (x86)'
        $f.Sources['ProgramFiles86'] | Should -Be 'registry'
    }
    It 'falls back to the scanning process for a value the registry does not give' {
        $old = [Environment]::GetEnvironmentVariable('PUBLIC', 'Process')
        try {
            [Environment]::SetEnvironmentVariable('PUBLIC', 'C:\Users\Public', 'Process')
            $f = InModuleScope TCPK {
                Mock Test-TcpkIsWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $false }
                Mock Get-TcpkRegValueRaw {
                    $t = @{ 'SystemRoot' = 'C:\WINDOWS'; 'ProgramFilesDir' = 'C:\Program Files' }
                    [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $t.ContainsKey($Name); Key = $Key; Name = $Name; View = '64'; Kind = 'String'; Value = $t[$Name]; Error = '' }
                }
                Clear-TcpkLoaderEnvCache
                $r = Get-TcpkMachineFixedEnv
                Clear-TcpkLoaderEnvCache
                $r
            }
        } finally {
            [Environment]::SetEnvironmentVariable('PUBLIC', $old, 'Process')
        }
        $f.Values['PUBLIC'] | Should -Be 'C:\Users\Public'
        $f.Sources['PUBLIC'] | Should -Be 'scanner-env'
        # 32-bit OS: one Program Files directory, no (x86) or W6432 values.
        $f.Values['ProgramFiles86'] | Should -Be 'C:\Program Files'
        $f.Values.ContainsKey('ProgramFiles64') | Should -BeFalse
    }
    It 'reads the machine block as ambient string values only' {
        $m = InModuleScope TCPK {
            Mock Read-TcpkRegKeyRaw {
                [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; Display = 'HKLM\x'; View = '64'; SubKeyNames = @(); Error = ''
                    Values = @(
                        [pscustomobject]@{ Name = 'Path'; Kind = 'ExpandString'; Value = '%SystemRoot%\system32' },
                        [pscustomobject]@{ Name = 'NUMBER_OF_PROCESSORS'; Kind = 'String'; Value = '8' },
                        [pscustomobject]@{ Name = 'Odd'; Kind = 'Binary'; Value = [byte[]](1, 2) }
                    ) }
            }
            Clear-TcpkLoaderEnvCache
            $r = Get-TcpkMachineEnvironment
            Clear-TcpkLoaderEnvCache
            $r
        }
        $m.Ok | Should -BeTrue
        @($m.Vars).Count | Should -Be 2
        $m.Vars[0].Value | Should -Be '%SystemRoot%\system32'
        $m.Vars[0].Ambient | Should -BeTrue
        $m.Vars[0].Source | Should -Be 'machine'
    }
}

Describe 'Get-TcpkServiceEnvironment' {
    BeforeAll {
        function Invoke-Svc {
            param($Raw, [string]$Name = 'VendorSvc')
            InModuleScope TCPK -Parameters @{ raw = $Raw; n = $Name } {
                param($raw, $n)
                $script:TT_RAW = $raw
                Mock Get-TcpkRegValueRaw { $script:TT_RAW }
                Get-TcpkServiceEnvironment -ServiceName $n
            }
        }
        $script:RV = { param($kind, $val) [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $true; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\VendorSvc'; Name = 'Environment'; View = '64'; Kind = $kind; Value = $val; Error = '' } }
    }
    It 'parses REG_MULTI_SZ NAME=value strings and marks the last duplicate effective' {
        $r = Invoke-Svc (& $script:RV 'MultiString' ([string[]]@('PYTHONPATH=C:\ProgramData\Vendor\py', 'JAVA_TOOL_OPTIONS=-agentpath:C:\a.dll=x', '=C:=C:\', 'PYTHONPATH=C:\second')))
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeTrue
        $r.Vars.Count | Should -Be 3
        ($r.Vars | Where-Object { $_.Name -eq 'JAVA_TOOL_OPTIONS' }).Value | Should -Be '-agentpath:C:\a.dll=x'
        $eff = @($r.Vars | Where-Object { $_.Name -eq 'PYTHONPATH' -and $_.Effective })
        $eff.Count | Should -Be 1
        $eff[0].Value | Should -Be 'C:\second'
        $r.Vars[0].Source | Should -Be 'service'
        $r.Vars[0].Ambient | Should -BeFalse
        $r.Vars[0].ExpansionUnverified | Should -BeTrue
    }
    It 'does not parse a value that is not REG_MULTI_SZ' {
        $r = Invoke-Svc (& $script:RV 'String' 'PYTHONPATH=C:\x')
        $r.Found | Should -BeTrue
        $r.Vars.Count | Should -Be 0
        $r.Note | Should -Match 'not REG_MULTI_SZ'
    }
    It 'an absent value is a measured absence' {
        $r = Invoke-Svc ([pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $false; Key = 'k'; Name = 'Environment'; View = '64'; Kind = ''; Value = $null; Error = '' })
        $r.Ok | Should -BeTrue
        $r.Found | Should -BeFalse
    }
    It 'an unreadable registry is Ok=$false' {
        $r = Invoke-Svc ([pscustomobject]@{ Ok = $false; KeyExists = $false; Found = $false; Key = 'k'; Name = 'Environment'; View = '64'; Kind = ''; Value = $null; Error = 'not-windows' })
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'not-windows'
    }
    It 'refuses a service name with a path separator' {
        (Invoke-Svc $null 'a\b').Error | Should -Be 'bad-name'
    }
}

Describe 'Launcher assignments: batch' {
    BeforeAll {
        $script:B = @(InModuleScope TCPK -Parameters @{ p = $script:Bat } { param($p) Get-TcpkLauncherEnvAssignments -Path $p })
        function Get-B([string]$Name) { @($script:B | Where-Object { $_.Name -ceq $Name }) }
    }
    It 'ignores comments, echo text, set /a and set /p' {
        foreach ($n in 'NOPE', 'NOPE2', 'NOTME', 'N', 'U') { (Get-B $n).Count | Should -Be 0 -Because $n }
    }
    It 'resolves %~dp0 and earlier assignments of the same script' {
        (Get-B 'APP')[0].Resolved | Should -Be ($script:AppDir + $script:Sep)
        (Get-B 'PYTHONHOME')[0].Resolved | Should -Be ($script:AppDir + $script:Sep + 'python')
        (Get-B 'PYTHONHOME')[0].Value | Should -Be '%APP%python'
        (Get-B 'PYTHONHOME')[0].Line | Should -Be 7
    }
    It 'keeps an inherited reference literal for later expansion' {
        (Get-B 'PYTHONPATH')[0].Resolved | Should -Be ($script:AppDir + $script:Sep + 'lib;%PYTHONPATH%')
        (Get-B 'JAVA_HOME')[0].Resolved | Should -Be '%ProgramFiles%\Java'
    }
    It 'reads both branches of a one-line if / else' {
        (Get-B 'A1')[0].Value | Should -Be 'one'
        (Get-B 'A2')[0].Value | Should -Be 'two'
    }
    It 'splits statements at & and honours the caret escape' {
        (Get-B 'X')[0].Value | Should -Be 'a&b '
        (Get-B 'Y')[0].Value | Should -Be 'c'
    }
    It 'keeps setx apart as a persistent machine write' {
        $g = (Get-B 'GLOBALX')[0]
        $g.Scope | Should -Be 'machine'
        $g.Kind | Should -Be 'batch-setx'
    }
    It 'marks a value built from a script argument as computed' {
        (Get-B 'ARGV')[0].Computed | Should -BeTrue
    }
    It 'turns %% into %' {
        (Get-B 'PCT')[0].Resolved | Should -Be '50%'
    }
    It 'filters by name, case-insensitively' {
        $r = @(InModuleScope TCPK -Parameters @{ p = $script:Bat } { param($p) Get-TcpkLauncherEnvAssignments -Path $p -Names 'pythonhome' })
        $r.Count | Should -Be 1
    }
}

Describe 'Launcher assignments: PowerShell' {
    BeforeAll {
        $script:P = @(InModuleScope TCPK -Parameters @{ p = $script:Ps1 } { param($p) Get-TcpkLauncherEnvAssignments -Path $p })
        function Get-P([string]$Name) { @($script:P | Where-Object { $_.Name -ceq $Name }) }
    }
    It 'resolves $PSScriptRoot in an expandable string' {
        (Get-P 'DOTNET_STARTUP_HOOKS')[0].Resolved | Should -Be ($script:AppDir + '\hook.dll')
        (Get-P 'DOTNET_STARTUP_HOOKS')[0].Kind | Should -Be 'ps-env'
    }
    It 'reads the braced form and a literal' {
        (Get-P 'QT_PLUGIN_PATH')[0].Resolved | Should -Be 'C:\Qt\plugins'
    }
    It 'records += as an append to the inherited value' {
        $a = (Get-P 'PATH')[0]
        $a.Append | Should -BeTrue
        $a.Resolved | Should -Be '%PATH%;C:\tools'
    }
    It 'reads SetEnvironmentVariable with Join-Path and keeps a Machine write apart' {
        (Get-P 'NODE_PATH')[0].Resolved | Should -Be ($script:AppDir + $script:Sep + 'node_modules')
        (Get-P 'PERSIST')[0].Scope | Should -Be 'machine'
    }
    It 'reads Set-Item env:' {
        (Get-P 'OPENSSL_CONF')[0].Resolved | Should -Be 'C:\ssl\openssl.cnf'
    }
    It 'marks a run-time value as computed and ignores comments and other variables' {
        (Get-P 'COMPUTED')[0].Computed | Should -BeTrue
        (Get-P 'COMMENTED').Count | Should -Be 0
        (Get-P 'notenv').Count | Should -Be 0
    }
    It 'substitutes an env variable the script set earlier' {
        (Get-P 'JAVA_TOOL_OPTIONS')[0].Resolved | Should -Be '-agentpath:C:\Qt\plugins\a.dll'
    }
}

Describe 'Launcher discovery' {
    It 'finds script paths in a command line' {
        $r = @(InModuleScope TCPK { Get-TcpkLauncherScriptFromCommand -CommandLine 'cmd.exe /c "C:\Program Files\Vendor\run.bat" -x & powershell.exe -File C:\Vendor\start.ps1' })
        $r | Should -Be @('C:\Program Files\Vendor\run.bat', 'C:\Vendor\start.ps1')
        @(InModuleScope TCPK { Get-TcpkLauncherScriptFromCommand -CommandLine 'C:\Vendor\svc.exe -batch' }).Count | Should -Be 0
    }
    It 'walks a tree for launchers and reports a cap' {
        $all = @(InModuleScope TCPK -Parameters @{ r = $script:App } { param($r) Get-TcpkTreeLauncherEnv -Root $r -Names 'SECOND', 'PYTHONHOME', 'QT_PLUGIN_PATH' })
        ($all | ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('PYTHONHOME', 'QT_PLUGIN_PATH', 'SECOND')
        $capped = InModuleScope TCPK -Parameters @{ r = $script:App } { param($r) Get-TcpkTreeLauncherEnv -Root $r -MaxFiles 1 -Verbose 4>&1 }
        @($capped | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] -and "$_" -match 'only the first 1' }).Count | Should -Be 1
    }
}

Describe 'Get-TcpkLoaderEnvironment' {
    It 'combines sources: launcher over service over machine, persistent writes apart' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Bat } {
            param($p)
            Mock Get-TcpkServiceEnvironment {
                [pscustomobject]@{ Ok = $true; Found = $true; ServiceName = 'VendorSvc'; Key = 'HKLM\svc'; Kind = 'MultiString'; Error = ''; Note = ''
                    Vars = @(
                        (New-TcpkLoaderEnvVar -Name 'PYTHONHOME' -Value 'C:\svc\python' -RawValue 'C:\svc\python' -Source 'service' -Origin 'HKLM\svc\Environment' -ExpansionUnverified $true),
                        (New-TcpkLoaderEnvVar -Name 'SVCONLY' -Value 'C:\svconly' -RawValue 'C:\svconly' -Source 'service' -Origin 'HKLM\svc\Environment' -ExpansionUnverified $true)
                    ) }
            }
            Mock Get-TcpkMachineEnvironment {
                [pscustomobject]@{ Ok = $true; Key = 'HKLM\m'; Error = ''
                    Vars = @((New-TcpkLoaderEnvVar -Name 'SVCONLY' -Value 'C:\machine' -RawValue 'C:\machine' -Source 'machine' -Origin 'HKLM\m' -Ambient $true)) }
            }
            Get-TcpkLoaderEnvironment -ServiceName 'VendorSvc' -LauncherPath $p -IncludeMachine
        }
        $r.Ok | Should -BeTrue
        $ph = @($r.Vars | Where-Object { $_.Name -eq 'PYTHONHOME' -and $_.Effective })
        $ph.Count | Should -Be 1
        $ph[0].Source | Should -Be 'launcher'
        $so = @($r.Vars | Where-Object { $_.Name -eq 'SVCONLY' -and $_.Effective })
        $so[0].Source | Should -Be 'service'
        @($r.Vars | Where-Object { $_.Source -eq 'machine' })[0].Ambient | Should -BeTrue
        @($r.Persistent | ForEach-Object { $_.Name }) | Should -Contain 'GLOBALX'
        @($r.Vars | Where-Object { $_.Name -eq 'GLOBALX' }).Count | Should -Be 0
        $ev = InModuleScope TCPK -Parameters @{ le = $r } { param($le) Get-TcpkLoaderEnvValue -LoaderEnv $le -Name 'pythonhome' }
        $ev.Source | Should -Be 'launcher'
    }
    It 'is not Ok when a launcher is missing or the service key is unreadable' {
        $r = InModuleScope TCPK -Parameters @{ p = (Join-Path $script:App 'absent.bat') } {
            param($p)
            Mock Get-TcpkServiceEnvironment { [pscustomobject]@{ Ok = $false; Found = $false; ServiceName = 'X'; Key = 'k'; Kind = ''; Vars = @(); Error = 'not-windows'; Note = '' } }
            Get-TcpkLoaderEnvironment -ServiceName 'X' -LauncherPath $p
        }
        $r.Ok | Should -BeFalse
        @($r.Sources | Where-Object { -not $_.Ok }).Count | Should -Be 2
    }
}

Describe 'Live machine values on Windows' {
    It 'reads SystemRoot and the Program Files directories from the registry' -Skip:(-not $script:OnWindows) {
        $f = InModuleScope TCPK { Clear-TcpkLoaderEnvCache; Get-TcpkMachineFixedEnv }
        $f.Ok | Should -BeTrue
        $f.Values['SystemRoot'] | Should -Be $env:SystemRoot
        $f.Sources['SystemRoot'] | Should -Be 'registry'
        if ($f.Os64) {
            $r = InModuleScope TCPK { Expand-TcpkLoaderEnvString -Value '%ProgramFiles%' -Bitness '32' }
            $r.Value | Should -Be ${env:ProgramFiles(x86)}
            $r64 = InModuleScope TCPK { Expand-TcpkLoaderEnvString -Value '%ProgramFiles%' -Bitness '64' }
            $r64.Value | Should -Be $env:ProgramW6432
        }
    }
}
