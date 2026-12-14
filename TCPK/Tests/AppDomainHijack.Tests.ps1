#requires -Version 5.1
# Test-TcpkAppDomainHijack and the readers behind it (_NetFxConfig.ps1).
# The programs are empty assemblies written with Mono.Cecil. The ACLs, the services and tasks, the
# registry and the global assembly cache are stand-ins, so everything runs on any host.

BeforeDiscovery {
    $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
    $script:HasCecil = Test-Path (Join-Path (Join-Path (Join-Path $base 'lib') 'Cecil') 'Mono.Cecil.dll')
}

AfterAll {
    # Release cached assemblies before Pester deletes TestDrive.
    InModuleScope TCPK { Clear-TcpkCecilCache }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $null = InModuleScope TCPK { Initialize-TcpkCecil }

    # An empty program. -Framework: value of its TargetFrameworkAttribute, none when empty.
    function New-Exe {
        param([string]$Path, [string]$Framework = '.NETFramework,Version=v4.8', [string]$Arch = 'I386')
        $n = [IO.Path]::GetFileNameWithoutExtension($Path)
        $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly((New-Object Mono.Cecil.AssemblyNameDefinition($n, [version]'1.0.0.0')), $n, [Mono.Cecil.ModuleKind]::Console)
        $mod = $asm.MainModule
        $mod.Architecture = [Mono.Cecil.TargetArchitecture]$Arch
        if ($Framework) {
            $t = New-Object Mono.Cecil.TypeReference('System.Runtime.Versioning', 'TargetFrameworkAttribute', $mod, $mod.TypeSystem.CoreLibrary)
            $ctor = New-Object Mono.Cecil.MethodReference('.ctor', $mod.TypeSystem.Void, $t)
            $ctor.HasThis = $true
            $ctor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $at = New-Object Mono.Cecil.CustomAttribute($ctor)
            $at.ConstructorArguments.Add((New-Object Mono.Cecil.CustomAttributeArgument($mod.TypeSystem.String, $Framework)))
            $asm.CustomAttributes.Add($at)
        }
        $asm.Write($Path)
        $asm.Dispose()
    }
    # A folder with Acme.exe and, with -Config, the text of Acme.exe.config.
    $script:No = 0
    function New-App {
        param([string]$Config, [string]$Framework = '.NETFramework,Version=v4.8')
        $script:No++
        $dir = Join-Path $TestDrive "app$($script:No)"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        New-Exe -Path (Join-Path $dir 'Acme.exe') -Framework $Framework
        if ($Config) { [IO.File]::WriteAllText((Join-Path $dir 'Acme.exe.config'), $Config) }
        return $dir
    }
    function Get-ManagerConfig {
        param([string]$Assembly = 'Acme.Boot', [string]$More = '')
        "<configuration><runtime><appDomainManagerAssembly value=`"$Assembly`"/><appDomainManagerType value=`"Acme.Boot.Manager`"/>$More</runtime></configuration>"
    }

    # Runs the check. -Acl: leaf name of a file or directory -> rights of BUILTIN\Users on it, 'DENY'
    # for an ACL that is not readable, or a list of '<sid> <mask> [io]' entries (io: inherit only).
    # Anything else: read and execute.
    # -Class: who runs the program. -Incomplete: the list of tasks was not complete.
    function Invoke-Check {
        param([string]$Path, [hashtable]$Acl = @{}, [string]$Class = 'none-found', [switch]$Incomplete, [hashtable]$MachineEnv = @{}, [hashtable]$ServiceEnv = @{}, [string]$Gac = '', [switch]$EnvDenied)
        $fx = @{ Acl = $Acl; Class = $Class; Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' }); M = $MachineEnv; S = $ServiceEnv; Gac = $Gac; EnvDenied = [bool]$EnvDenied }
        InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Assert-TcpkWindows { $true }
            Mock Find-TcpkGacAssembly { $script:TT.Gac }
            Mock Get-TcpkFileAceList {
                $m = $script:TT.Acl[[IO.Path]::GetFileName("$Path")]
                if ($m -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                if ($null -eq $m) { $m = 0x1200a9 }
                if ($m -is [int]) { $m = "S-1-5-32-545 $m" }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @(foreach ($e in @($m)) {
                    $f = "$e".Split(' ')
                    [pscustomobject]@{ Type = 'allow'; Sid = $f[0]; Mask = [int]$f[1]; InheritOnly = ($f -contains 'io'); ObjectInherit = ($f -contains 'io') }
                }) }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @()
                if ($script:TT.Class -eq 'elevated') { $c = @(New-TcpkLoaderContext -Kind 'manifest' -Name 'requireAdministrator' -Class 'elevated') }
                elseif ($script:TT.Class -ne 'none-found') { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $script:TT.Class) }
                [pscustomobject]@{ Contexts = $c; Class = $script:TT.Class; Privileged = [bool]$c.Count; Token = $(if ($c.Count) { $c[0].Tag } else { 'none-found' }); HostToken = "services:evaluated,tasks:$($script:TT.Tasks),service-dlls:evaluated,com:evaluated" }
            }
            $script:TT.Vars = { param($h) @(foreach ($k in $h.Keys) { [pscustomobject]@{ Name = $k; Value = $h[$k] } }) }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = (-not $script:TT.EnvDenied); Key = 'HKLM\Machine\Environment'; Vars = @(& $script:TT.Vars $script:TT.M); Error = 'access-denied' } }
            Mock Get-TcpkServiceEnvironment { [pscustomobject]@{ Ok = $true; Found = $true; Key = "HKLM\Services\$ServiceName"; Vars = @(& $script:TT.Vars $script:TT.S); Error = '' } }
            # The real one compares with '\', so it answers $false for every path off Windows.
            Mock Test-TcpkPathUnderTarget { "$Value".Trim('"').StartsWith("$InstallDir") }
            Test-TcpkAppDomainHijack -Path $tPath
        }
    }
}

Describe 'Programs that read an .exe.config' -Skip:(-not $script:HasCecil) {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'built for .NET Framework 4.8'; Framework = '.NETFramework,Version=v4.8'; Want = $true }
        @{ Case = 'built for .NET Framework 3.5, no attribute'; Framework = ''; Want = $true }
        @{ Case = 'built for .NET (Core)'; Framework = '.NETCoreApp,Version=v8.0'; Want = $false }
        @{ Case = 'built for the Windows Store'; Framework = '.NETCore,Version=v5.0'; Want = $false }
    ) {
        $f = Join-Path (New-App -Framework $Framework) 'Acme.exe'
        $r = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkNetFxExeInfo -Path $f }
        $r.NetFx | Should -Be $Want
        $r.TargetFramework | Should -Be $Framework
        $r.Error | Should -BeNullOrEmpty
    }
    It 'leaves out an assembly with a runtimeconfig.json' {
        $dir = New-App -Framework ''
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.runtimeconfig.json'), '{}')
        (InModuleScope TCPK -Parameters @{ f = (Join-Path $dir 'Acme.exe') } { param($f) Get-TcpkNetFxExeInfo -Path $f }).NetFx | Should -BeFalse
    }
    It 'leaves out a native program that carries managed metadata, as a single-file application does' {
        $dir = Join-Path $TestDrive 'native'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'Single.exe'), ('MZ' + ('x' * 400) + 'BSJB' + ('x' * 400)))
        @(Invoke-Check -Path $dir -Acl @{ native = 0x1301bf } -Class system).Count | Should -Be 0
    }
    It 'leaves out a native program with valid headers and does not call it unread' {
        $dir = Join-Path $TestDrive 'plain'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        # PE32+, one section, 16 empty data directories: no import table and no CLR header.
        $buf = New-Object byte[] 0x600
        foreach ($w in @(
            @(0x00, 0x5A4D), @(0x3C, 0x80), @(0x80, 0x4550), @(0x84, 0x8664), @(0x86, 1), @(0x94, 0xF0), @(0x96, 0x22)
            @(0x98, 0x20B), @(0xB8, 0x1000), @(0xBC, 0x200), @(0xC8, 6), @(0xD0, 0x2000), @(0xD4, 0x400), @(0xDC, 3), @(0x104, 16)
            @(0x188, 0x742E), @(0x190, 0x200), @(0x194, 0x1000), @(0x198, 0x200), @(0x19C, 0x400)
        )) { [BitConverter]::GetBytes([uint16]$w[1]).CopyTo($buf, $w[0]) }
        $f = Join-Path $dir 'Plain.exe'
        [IO.File]::WriteAllBytes($f, $buf)
        (InModuleScope TCPK -Parameters @{ f = $f } { param($f) Read-TcpkPe -Path $f }).Machine | Should -Be 0x8664
        @(Invoke-Check -Path $dir -Acl @{ plain = 0x1301bf } -Class system).Count | Should -Be 0
    }
    It 'a program that imports mscoree.dll and that reflection refuses, <Case>' -ForEach @(
        @{ Case = 'is examined when Mono.Cecil reads it'; Cecil = $true }
        @{ Case = 'is named when Mono.Cecil does not read it either'; Cecil = $false }
    ) {
        $r = InModuleScope TCPK -Parameters @{ f = (Join-Path (New-App) 'Acme.exe'); c = $Cecil } {
            param($f, $c)
            Mock Get-TcpkAssemblyIdentity { [pscustomobject]@{ Managed = $false; Name = ''; Version = ''; Token = ''; Error = '' } }
            Mock Read-TcpkPe { [pscustomobject]@{ Imports = @('kernel32.dll', 'mscoree.dll') } }
            if (-not $c) { Mock Get-TcpkCecilAssembly { } }
            Get-TcpkNetFxExeInfo -Path $f
        }
        $r.NetFx | Should -Be $Cecil
        [bool]$r.Error | Should -Be (-not $Cecil)
    }
    It 'examines a <Arch> program with metadata that the reflection API of .NET refuses' -ForEach @(@{ Arch = 'I386' }, @{ Arch = 'AMD64' }) {
        # The size of the #GUID stream points past the end. Only the 32-bit file imports mscoree.dll.
        $f = Join-Path (New-App) 'Bent.exe'
        New-Exe -Path $f -Arch $Arch
        $buf = [IO.File]::ReadAllBytes($f)
        $at = [Text.Encoding]::GetEncoding(28591).GetString($buf).IndexOf('#GUID')
        [BitConverter]::GetBytes([int]0x7000).CopyTo($buf, $at - 4)
        [IO.File]::WriteAllBytes($f, $buf)
        $r = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkNetFxExeInfo -Path $f }
        "$($r.NetFx) $($r.TargetFramework) $($r.Error)" | Should -Be 'True .NETFramework,Version=v4.8 '
    }
    It 'lists the .NET Framework programs of a folder with the services that run them' {
        $dir = New-App
        New-Exe -Path (Join-Path $dir 'Core.exe') -Framework '.NETCoreApp,Version=v8.0'
        $r = @(InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Get-TcpkImporterLoaderContext {
                [pscustomobject]@{ Class = 'system'; Token = 'x'; Contexts = @(
                    New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system'
                    New-TcpkLoaderContext -Kind 'task' -Name '\Acme\Run' -Account 'SYSTEM' -Class 'system') }
            }
            Get-TcpkNetFxPrograms -Path $d
        })
        $r.Count | Should -Be 1
        $r[0].Exe | Should -Be (Join-Path $dir 'Acme.exe')
        @($r[0].Services) | Should -Be @('AcmeSvc')
    }
    It 'reads name, version and key of a strong-named assembly' {
        $f = Join-Path (Join-Path (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'lib') 'Cecil') 'Mono.Cecil.dll'
        $r = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkAssemblyIdentity -Path $f }
        "$($r.Managed) $($r.Name) $($r.Token) $($r.Error)" | Should -Be 'True Mono.Cecil 50cebf1cceb9d05e '
    }
    It 'names a program it could not read' {
        $dir = New-App
        $r = @(InModuleScope TCPK -Parameters @{ d = $dir } {
            param($d)
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkNetFxExeInfo { [pscustomobject]@{ NetFx = $false; TargetFramework = ''; Error = 'The file is in use.' } }
            Test-TcpkAppDomainHijack -Path $d
        })
        @($r | ForEach-Object { "$($_.RuleId) $($_.Severity) $($_.Confidence)" }) | Should -Be @('appdomain.unread INFO Skipped')
        $r[0].Evidence | Should -BeLike '*Acme.exe (The file is in use.)*'
    }
}

Describe 'The .config file of a program' -Skip:(-not $script:HasCecil) {
    It 'reports nothing for a healthy install, with and without the file, whoever runs it' {
        foreach ($c in 'none-found', 'system') {
            @(Invoke-Check -Path (New-App) -Class $c).Count | Should -Be 0
            @(Invoke-Check -Path (New-App -Config '<configuration/>') -Class $c -Incomplete).Count | Should -Be 0
        }
    }
    It 'stock ACL of <Case>: <Want>' -ForEach @(
        # SYSTEM and Administrators hold full access everywhere and are left out.
        @{ Case = 'Program Files'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x1200a9 io', 'S-1-3-0 0x1f01ff io', 'S-1-15-2-1 0x1200a9'); Want = '' }
        @{ Case = 'the root of C:'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-11 0x4', 'S-1-5-11 0x1301bf io'); Want = '' }
        @{ Case = 'the profile of a user'; Aces = @('S-1-5-21-1-2-3-1001 0x1f01ff'); Want = '' }
        # Users may create files there, so a program that SYSTEM runs from there is open.
        @{ Case = 'a folder in ProgramData'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x116', 'S-1-3-0 0x1f01ff io'); Want = 'INFO' }
    ) {
        $dir = New-App
        $acl = @{ ([IO.Path]::GetFileName($dir)) = $Aces }
        "$(@(Invoke-Check -Path $dir -Acl $acl | ForEach-Object { $_.Severity }) -join ',')" | Should -Be $Want
        "$(@(Invoke-Check -Path $dir -Acl $acl -Class system | ForEach-Object { $_.Severity }) -join ',')" | Should -Be $Want.Replace('INFO', 'HIGH')
    }
    It 'a file that can be created, run by <Class>: <Sev> <Conf>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'service-account'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'elevated'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'none-found'; Inc = $false; Sev = 'INFO'; Conf = 'Confirmed'; Boundary = $false }
        @{ Class = 'none-found'; Inc = $true; Sev = 'HIGH'; Conf = 'Inferred'; Boundary = $false }
    ) {
        $dir = New-App
        $r = @(Invoke-Check -Path $dir -Acl @{ ([IO.Path]::GetFileName($dir)) = 0x1200ab } -Class $Class -Incomplete:$Inc)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('appdomain.config-plantable')
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be $Conf
        ($r[0].Evidence -like '*boundary=true*') | Should -Be $Boundary
        ($r[0].Evidence -like '*loader-lookup=incomplete*') | Should -Be $Inc
        $r[0].Evidence | Should -BeLike "state=missing; item=dir; plant-dir=$dir; *WriteData/AddFile*loader-class=$Class*"
        $r[0].File | Should -Be (Join-Path $dir 'Acme.exe.config')
    }
    It 'a file that exists, <Case>: <Want>' -ForEach @(
        @{ Case = 'writable itself'; OnFile = 0x1301bf; OnDir = 0x1200a9; Want = 'appdomain.config-writable' }
        @{ Case = 'only its attributes can be written'; OnFile = 0x120189; OnDir = 0x1200a9; Want = '' }
        @{ Case = 'removable and created again through the folder'; OnFile = 0x1200a9; OnDir = 0x1200eb; Want = 'appdomain.config-writable' }
        @{ Case = 'the folder only accepts new files'; OnFile = 0x1200a9; OnDir = 0x1200ab; Want = '' }
    ) {
        $dir = New-App -Config '<configuration/>'
        $r = @(Invoke-Check -Path $dir -Acl @{ 'Acme.exe.config' = $OnFile; ([IO.Path]::GetFileName($dir)) = $OnDir } -Class system)
        "$(@($r | ForEach-Object { $_.RuleId }) -join ',')" | Should -Be $Want
        if ($Want) {
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Evidence | Should -BeLike 'state=replaceable; item=file;*boundary=true*'
        }
    }
    It 'names an ACL it could not read, for a file that <Case>' -ForEach @(
        @{ Case = 'is missing'; Config = '' }
        @{ Case = 'exists'; Config = '<configuration/>' }
    ) {
        $dir = New-App -Config $Config
        $r = @(Invoke-Check -Path $dir -Acl @{ ([IO.Path]::GetFileName($dir)) = 'DENY' } -Class system)
        @($r | ForEach-Object { "$($_.RuleId) $($_.Severity) $($_.Confidence)" }) | Should -Be @('appdomain.unread INFO Skipped')
        $r[0].Evidence | Should -BeLike "count=1; $dir*(ACL)"
    }
    It 'names a file that is not well-formed' {
        $r = @(Invoke-Check -Path (New-App -Config '<configuration><runtime></configuration>'))
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('appdomain.unread')
        $r[0].Evidence | Should -BeLike '*Acme.exe.config (not well-formed XML)'
    }
    It 'emits nothing off Windows' {
        $dir = New-App
        $r = @(InModuleScope TCPK -Parameters @{ d = $dir } { param($d) Mock Test-TcpkIsWindows { $false }; Test-TcpkAppDomainHijack -Path $d -WarningAction SilentlyContinue })
        $r.Count | Should -Be 0
    }
}

Describe 'A manager that is configured' -Skip:(-not $script:HasCecil) {
    BeforeAll {
        function Get-Manager { param($Findings) @($Findings | Where-Object { $_.RuleId -eq 'appdomain.manager-configured' }) }
    }
    It 'reads the two elements and reports an assembly only administrators write as INFO' {
        $dir = New-App -Config (Get-ManagerConfig -Assembly 'Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null')
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        $r = @(Invoke-Check -Path $dir -Class system)
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $($r[0].Severity) $($r[0].Confidence)" | Should -Be 'appdomain.manager-configured INFO Confirmed'
        $r[0].Evidence | Should -BeLike 'manager-assembly=Acme.Boot, Version=1.0.0.0*; manager-type=Acme.Boot.Manager; state=protected; resolved=*Acme.Boot.dll;*'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'ignores elements inside a comment' {
        $c = '<configuration><runtime><!-- <appDomainManagerAssembly value="A"/><appDomainManagerType value="B"/> --></runtime></configuration>'
        @(Invoke-Check -Path (New-App -Config $c) -Class system).Count | Should -Be 0
    }
    It 'ignores the names outside <runtime>' {
        $c = '<configuration><acme><appDomainManagerAssembly value="A"/><appDomainManagerType value="B"/></acme><appSettings><add key="appDomainManagerAssembly" value="A"/></appSettings></configuration>'
        @(Invoke-Check -Path (New-App -Config $c) -Class system).Count | Should -Be 0
    }
    It 'keeps one element without the other at INFO, although the folder is writable' {
        $dir = New-App -Config '<configuration><runtime><appDomainManagerAssembly value="Acme.Boot"/></runtime></configuration>'
        $r = Get-Manager @(Invoke-Check -Path $dir -Class system -Acl @{ ([IO.Path]::GetFileName($dir)) = 0x1301ff })
        $r.Severity | Should -Be 'INFO'
        $r.Evidence | Should -BeLike '*state=incomplete;*'
    }
    It 'an assembly a standard user can replace, run by <Class>: <Sev>' -ForEach @(
        @{ Class = 'system'; Sev = 'HIGH'; Boundary = $true }
        @{ Class = 'none-found'; Sev = 'INFO'; Boundary = $false }
    ) {
        $dir = New-App -Config (Get-ManagerConfig)
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        $r = @(Invoke-Check -Path $dir -Class $Class -Acl @{ 'Acme.Boot.dll' = 0x1301bf })
        $r.Count | Should -Be 1
        "$($r[0].Severity) $($r[0].Confidence)" | Should -Be "$Sev Confirmed"
        $r[0].Evidence | Should -BeLike "*state=replaceable; resolved=*Acme.Boot.dll;*item=file; plant-dir=$dir;*"
        ($r[0].Evidence -like '*boundary=true*') | Should -Be $Boundary
    }
    It 'reports a folder that is searched before the one that holds the assembly' {
        $dir = New-App -Config (Get-ManagerConfig -More '<assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><probing privatePath="first;second"/></assemblyBinding>')
        foreach ($n in 'first', 'second') { New-Item -ItemType Directory -Path (Join-Path $dir $n) | Out-Null }
        [IO.File]::WriteAllText((Join-Path (Join-Path $dir 'second') 'Acme.Boot.dll'), 'x')
        $r = Get-Manager @(Invoke-Check -Path $dir -Class system -Acl @{ first = 0x1200ab })
        "$($r.Severity) $($r.Confidence)" | Should -Be 'HIGH Confirmed'
        $r.Evidence | Should -BeLike "*state=missing; resolved=$(Join-Path (Join-Path $dir 'first') 'Acme.Boot.dll');*item=dir;*boundary=true*"
        # Behind the assembly that is loaded, nothing is searched.
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        (Get-Manager @(Invoke-Check -Path $dir -Class system -Acl @{ first = 0x1200ab })).Evidence | Should -BeLike '*state=protected;*'
    }
    It 'keeps <Case> a lead' -ForEach @(
        @{ Case = 'a strong-named assembly'; Name = 'Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0011223344556677'; Framework = '.NETFramework,Version=v4.8'; There = $true }
        @{ Case = 'an assembly that exists nowhere'; Name = 'Acme.Boot'; Framework = '.NETFramework,Version=v4.8'; There = $false }
        @{ Case = 'a program not built for .NET Framework 4'; Name = 'Acme.Boot'; Framework = ''; There = $true }
    ) {
        $dir = New-App -Config (Get-ManagerConfig -Assembly $Name) -Framework $Framework
        if ($There) { [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x') }
        $r = Get-Manager @(Invoke-Check -Path $dir -Class system -Acl @{ ([IO.Path]::GetFileName($dir)) = 0x1301ff })
        "$($r.Severity) $($r.Confidence)" | Should -Be 'HIGH Inferred'
        $r.Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'takes a strong-named assembly from the global assembly cache first' {
        $dir = New-App -Config (Get-ManagerConfig -Assembly 'Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0011223344556677')
        $r = Get-Manager @(Invoke-Check -Path $dir -Class system -Gac 'C:\gac\Acme.Boot.dll' -Acl @{ ([IO.Path]::GetFileName($dir)) = 0x1200ab })
        "$($r.Severity) $($r.Evidence)" | Should -BeLike 'INFO *state=global-assembly-cache; resolved=C:\gac\Acme.Boot.dll;*'
    }
    It 'takes a strong-named assembly from its codeBase before the program directory' {
        $more = '<assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><dependentAssembly><assemblyIdentity name="Acme.Boot" publicKeyToken="0011223344556677"/><codeBase version="1.0.0.0" href="file:///C:/Shared/Acme.Boot.dll"/></dependentAssembly></assemblyBinding>'
        $dir = New-App -Config (Get-ManagerConfig -More $more -Assembly 'Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0011223344556677')
        $r = Get-Manager @(Invoke-Check -Path $dir -Class system -Acl @{ ([IO.Path]::GetFileName($dir)) = 0x1200ab })
        "$($r.Severity) $($r.Evidence)" | Should -BeLike 'INFO *state=codebase; resolved=file:///C:/Shared/Acme.Boot.dll;*'
    }
    It 'judges the file a relative codeBase names, for an assembly with <Case>, run by <Class>: <Want>' -ForEach @(
        @{ Case = 'no strong name'; Token = 'null'; Class = 'system'; Mask = 0x1301bf; Want = 'HIGH Inferred'; State = 'replaceable' }
        @{ Case = 'no strong name'; Token = 'null'; Class = 'none-found'; Mask = 0x1301bf; Want = 'INFO Inferred'; State = 'replaceable' }
        @{ Case = 'no strong name'; Token = 'null'; Class = 'system'; Mask = 0x1200a9; Want = 'INFO Confirmed'; State = 'protected' }
        @{ Case = 'a strong name'; Token = '0011223344556677'; Class = 'system'; Mask = 0x1301bf; Want = 'HIGH Inferred'; State = 'replaceable' }
    ) {
        $more = "<assemblyBinding xmlns=`"urn:schemas-microsoft-com:asm.v1`"><dependentAssembly><assemblyIdentity name=`"Acme.Boot`" publicKeyToken=`"$Token`"/><codeBase version=`"1.0.0.0`" href=`"plug/Boot1.dll`"/></dependentAssembly></assemblyBinding>"
        $dir = New-App -Config (Get-ManagerConfig -More $more -Assembly "Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=$Token")
        New-Item -ItemType Directory -Path (Join-Path $dir 'plug') | Out-Null
        [IO.File]::WriteAllText((Join-Path (Join-Path $dir 'plug') 'Boot1.dll'), 'x')
        $r = Get-Manager @(Invoke-Check -Path $dir -Class $Class -Acl @{ 'Boot1.dll' = $Mask })
        "$($r.Severity) $($r.Confidence)" | Should -Be $Want
        $r.Evidence | Should -BeLike "*state=$State; resolved=$(Join-Path (Join-Path $dir 'plug') 'Boot1.dll');*"
        $r.Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'does not follow a codeBase outside the program directory for an assembly without a strong name' {
        $more = '<assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><dependentAssembly><assemblyIdentity name="Acme.Boot"/><codeBase href="..\up\Acme.Boot.dll"/></dependentAssembly></assemblyBinding>'
        $dir = New-App -Config (Get-ManagerConfig -More $more)
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        (Get-Manager @(Invoke-Check -Path $dir -Class system)).Evidence | Should -BeLike "*state=protected; resolved=$(Join-Path $dir 'Acme.Boot.dll');*"
    }
    It 'does not call an assembly protected whose ACL was not read' {
        $dir = New-App -Config (Get-ManagerConfig)
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        $r = @(Invoke-Check -Path $dir -Class system -Acl @{ 'Acme.Boot.dll' = 'DENY' })
        (Get-Manager $r).Evidence | Should -BeLike '*state=not-read;*'
        @($r | Where-Object { $_.RuleId -eq 'appdomain.unread' }).Evidence | Should -BeLike '*Acme.Boot.dll (ACL)'
    }
}

Describe 'A manager set in an environment' -Skip:(-not $script:HasCecil) {
    BeforeAll { $script:Both = @{ APPDOMAIN_MANAGER_ASM = 'Agent'; APPDOMAIN_MANAGER_TYPE = 'Agent.Manager' } }
    It 'reports the machine environment as a state of the host' {
        $r = @(Invoke-Check -Path (New-App) -MachineEnv $script:Both)
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $($r[0].Severity)" | Should -Be 'appdomain.env-manager INFO'
        $r[0].Evidence | Should -BeLike 'scope=machine; manager-assembly=Agent;*read-on=scan-host'
        $r[0].Description | Should -BeLike '*rights on the registry key were not read here.'
        $r[0].AttributionBasis | Should -Not -BeLike 'established*'
    }
    It 'reports the environment of a service that runs the program, as INFO' {
        $r = @(Invoke-Check -Path (New-App) -ServiceEnv $script:Both -Class system)
        $r.Count | Should -Be 1
        "$($r[0].Severity) $($r[0].Evidence)" | Should -BeLike 'INFO scope=service:AcmeSvc;*'
        $r[0].AttributionBasis | Should -BeLike 'established*'
    }
    It 'needs both variables' {
        @(Invoke-Check -Path (New-App) -MachineEnv @{ APPDOMAIN_MANAGER_ASM = 'Agent' }).Count | Should -Be 0
    }
    It 'says nothing about the host when the target has no .NET Framework program' {
        @(Invoke-Check -Path (New-App -Framework '.NETCoreApp,Version=v8.0') -MachineEnv $script:Both).Count | Should -Be 0
    }
    It 'names an environment it could not read' {
        $r = @(Invoke-Check -Path (New-App) -EnvDenied)
        "$($r[0].RuleId) $($r[0].Evidence)" | Should -BeLike 'appdomain.unread *HKLM\Machine\Environment (access-denied)'
    }
}

Describe 'Where an assembly is looked for' {
    It 'lists the places in the order of the runtime and skips privatePath entries outside' {
        $r = InModuleScope TCPK { Get-TcpkAssemblySlots -DisplayName 'Acme.Boot' -BaseDir 'app' -PrivatePath @('bin', '..\up') }
        $want = 'app/Acme.Boot.dll', 'app/Acme.Boot/Acme.Boot.dll', 'app/bin/Acme.Boot.dll', 'app/bin/Acme.Boot/Acme.Boot.dll'
        $want += @($want | ForEach-Object { $_ -replace 'dll$', 'exe' })
        @($r.Slots | ForEach-Object { $_.Replace('\', '/') }) | Should -Be $want
    }
    It 'skips privatePath entries that are no path' {
        # [IO.Path]::Combine of .NET Framework throws on them, which would end the whole check.
        $r = InModuleScope TCPK { Get-TcpkAssemblySlots -DisplayName 'Acme.Boot' -BaseDir 'app' -PrivatePath @('a|b', 'c"d', '<e>', 'bin') }
        @($r.Slots).Count | Should -Be 8
        @($r.Slots | Where-Object { $_.IndexOfAny([char[]]'"<>|') -ge 0 }).Count | Should -Be 0
    }
    It 'looks below the culture for a culture-specific name' {
        (InModuleScope TCPK { Get-TcpkAssemblySlots -DisplayName 'Acme.Boot, Culture=de-DE' -BaseDir 'app' }).Slots[0].Replace('\', '/') | Should -Be 'app/de-DE/Acme.Boot.dll'
    }
    It 'does not turn <Name> into a path' -ForEach @(@{ Name = '..\..\x' }, @{ Name = 'C:x' }, @{ Name = '' }) {
        $r = InModuleScope TCPK -Parameters @{ n = $Name } { param($n) Get-TcpkAssemblySlots -DisplayName $n -BaseDir 'app' }
        $r.Error | Should -Not -BeNullOrEmpty
        @($r.Slots).Count | Should -Be 0
    }
    It 'finds <Case> in the global assembly cache: <Want>' -ForEach @(
        @{ Case = 'the version that is installed'; Version = '1.2.0.0'; Token = '0011223344556677'; Want = $true }
        @{ Case = 'another version'; Version = '9.0.0.0'; Token = '0011223344556677'; Want = $false }
        @{ Case = 'another key'; Version = '1.2.0.0'; Token = 'ffffffffffffffff'; Want = $false }
    ) {
        $dir = Join-Path $TestDrive 'win'
        foreach ($p1 in 'Microsoft.NET', 'assembly', 'GAC_MSIL', 'Acme.Boot', 'v4.0_1.2.0.0__0011223344556677') { $dir = Join-Path $dir $p1 }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.Boot.dll'), 'x')
        $r = InModuleScope TCPK -Parameters @{ w = (Join-Path $TestDrive 'win'); v = $Version; t = $Token } {
            param($w, $v, $t)
            $script:TT = @{ Win = $w }
            Mock Get-TcpkLoadPointSystemRoot { $script:TT.Win }
            Find-TcpkGacAssembly -Name 'Acme.Boot' -Token $t -Version $v
        }
        [bool]$r | Should -Be $Want
    }
}
