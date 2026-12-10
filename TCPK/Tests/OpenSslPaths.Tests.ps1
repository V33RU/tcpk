#requires -Version 5.1
# Test-TcpkOpenSslPaths and its readers (_OpenSslPaths.ps1).
# The libraries are small files that carry the texts OpenSSL compiles in. The ACLs, who runs the
# program, the drives and the environments are stand-ins, so everything runs on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # A file that carries the texts of an OpenSSL build. -Version '' leaves the version text out.
    function New-Lib {
        param([string]$Path, [string]$Version = '3.0.13', [string]$Dir = '', [string]$Engines = '', [string]$Modules = '', [switch]$Ssl, [int]$Pad = 0)
        $t = "MZ`0`0"
        if ($Version) { $t += "OpenSSL $Version  30 Jan 2024`0" }
        if ($Dir) { $t += "OPENSSLDIR: `"$Dir`"`0" }
        if ($Engines) { $t += "ENGINESDIR: `"$Engines`"`0" }
        if ($Modules) { $t += "MODULESDIR: `"$Modules`"`0" }
        if ($Ssl) { $t += "SSL_CTX_new`0" }
        if ($Pad) { $t += ('x' * $Pad) }
        [IO.File]::WriteAllText($Path, $t, [Text.Encoding]::ASCII)
    }
    # An application folder with Acme.exe and libcrypto-3-x64.dll (or -Name). -Libssl: libssl beside it.
    $script:No = 0
    function New-App {
        param([string]$Version = '3.0.13', [string]$Dir = '', [string]$Engines = '', [string]$Modules = '', [string]$Name = 'libcrypto-3-x64.dll', [switch]$Libssl)
        $script:No++
        $app = Join-Path $TestDrive "app$($script:No)"
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $app 'Acme.exe'), [byte[]](0x4D, 0x5A))
        New-Lib -Path (Join-Path $app $Name) -Version $Version -Dir $Dir -Engines $Engines -Modules $Modules
        if ($Libssl) { [IO.File]::WriteAllBytes((Join-Path $app 'libssl-1_1-x64.dll'), [byte[]](0x4D, 0x5A)) }
        return $app
    }
    # A folder in the test drive, created. -Missing: only its parent is created.
    function New-Place {
        param([string]$Name, [switch]$Missing)
        $d = Join-Path $TestDrive $Name
        if ($Missing) { New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($d)) -Force | Out-Null }
        else { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        return $d
    }

    # Runs the check with stand-ins.
    #   -Acl     leaf name -> rights of BUILTIN\Users, 'DENY', or '<sid> <mask> [io]' entries.
    #            Anything else: read and execute.
    #   -Class   who runs the program: none-found, system (a service), task (a SYSTEM task),
    #            elevated, unsure (a service whose context is not established)
    #   -Incomplete  the list of tasks was not complete
    #   -MachineEnv / -ServiceEnv  environment variables; ServiceEnv is that of service AcmeSvc
    #   -Stock   Get-TcpkStockAclNote answers that the grant is the Windows default of the place
    #   -NotWindows  the check runs off Windows
    # The system drive is <TestDrive>/sys and the drive of the program <TestDrive>/prog.
    function Invoke-Check {
        param(
            [string]$Path, [hashtable]$Acl = @{}, [string]$Class = 'none-found', [switch]$Incomplete,
            [hashtable]$MachineEnv = @{}, [hashtable]$ServiceEnv = @{}, [switch]$Stock, [switch]$NotWindows, [switch]$Calls, [string]$SslClass = ''
        )
        $fx = @{ Acl = $Acl; Class = $Class; SslClass = $SslClass; Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' }); M = $MachineEnv; S = $ServiceEnv
            Stock = [bool]$Stock; NotWindows = [bool]$NotWindows; Drive = "$TestDrive"; Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.NotWindows }
            Mock Get-TcpkFileAceList {
                $script:TT.Asked.Add("$Path")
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
                $cls = $script:TT.Class
                if ($script:TT.SslClass -and "$ImporterPath" -like '*libssl*') { $cls = $script:TT.SslClass }
                switch ($cls) {
                    'elevated' { $c = @(New-TcpkLoaderContext -Kind 'manifest' -Name 'requireAdministrator' -Class 'elevated') }
                    'task' { $c = @(New-TcpkLoaderContext -Kind 'task' -Name '\AcmeTask' -Account 'SYSTEM' -Class 'system') }
                    'unsure' { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system' -Unsure 'start-type-not-read') }
                    'none-found' { }
                    default { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $cls) }
                }
                $cls = 'none-found'
                if ($c.Count) { $cls = $c[0].Class }
                [pscustomobject]@{ Contexts = $c; Class = $cls; Privileged = [bool]$c.Count; Token = $(if ($c.Count) { $c[0].Tag } else { 'none-found' }); HostToken = "services:evaluated,tasks:$($script:TT.Tasks),service-dlls:evaluated,com:evaluated" }
            }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPathLocality {
                $v = "$Path"
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                if ($v.StartsWith($script:TT.Drive)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            Mock Get-TcpkOpenSslDriveRoots { [pscustomobject]@{ System = (Join-Path $script:TT.Drive 'sys'); Program = (Join-Path $script:TT.Drive 'prog') } }
            $script:TT.Vars = { param($h, $src) @(foreach ($k in $h.Keys) { [pscustomobject]@{ Name = $k; Value = $h[$k]; RawValue = $h[$k]; Source = $src; Effective = $true } }) }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Machine\Environment'; Vars = @(& $script:TT.Vars $script:TT.M 'machine'); Error = '' } }
            Mock Get-TcpkLoaderEnvironment { [pscustomobject]@{ Ok = $true; Vars = @(& $script:TT.Vars $script:TT.S 'service'); Sources = @(); Persistent = @() } }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkOpenSslPaths -Path $tPath)
        }
        if ($Calls) { return , $fx.Asked }
        return $out
    }
    function Get-Line { param($R) "$(@($R | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
}

Describe 'What an OpenSSL build compiles in' {
    It 'reads the version and the directories' {
        $f = Join-Path $TestDrive 'libcrypto-1_1-x64.dll'
        New-Lib -Path $f -Version '1.1.1w' -Dir 'C:\Program Files\Common Files\SSL' -Engines 'C:\Program Files\OpenSSL\lib\engines-1_1'
        $b = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkOpenSslBuild -Path $f }
        $b.Found | Should -BeTrue
        "$($b.Version) $($b.Major).$($b.Minor).$($b.Patch)" | Should -Be '1.1.1w 1.1.1'
        $b.OpensslDir | Should -Be 'C:\Program Files\Common Files\SSL'
        $b.EnginesDir | Should -Be 'C:\Program Files\OpenSSL\lib\engines-1_1'
        $b.ModulesDir | Should -Be ''
    }
    It 'reads the configuration by default for <Case>: <Want>' -ForEach @(
        @{ Case = '3.x'; Version = '3.2.1'; Ssl = $false; Want = 'init' }
        @{ Case = '1.1.1 with libssl'; Version = '1.1.1k'; Ssl = $true; Want = 'libssl-init' }
        @{ Case = '1.1.1 without libssl'; Version = '1.1.1k'; Ssl = $false; Want = 'on-request' }
        @{ Case = '1.1.0'; Version = '1.1.0l'; Ssl = $true; Want = 'on-request' }
        @{ Case = '1.0.2'; Version = '1.0.2u'; Ssl = $true; Want = 'on-request' }
        @{ Case = 'no version text'; Version = ''; Ssl = $true; Want = 'unknown' }
    ) {
        $f = Join-Path $TestDrive "v$($Version)$Ssl.dll"
        New-Lib -Path $f -Version $Version -Dir 'C:\x'
        $w = InModuleScope TCPK -Parameters @{ f = $f; s = $Ssl } { param($f, $s) (Get-TcpkOpenSslConfLoad -Build (Get-TcpkOpenSslBuild -Path $f) -Libssl $s).When }
        $w | Should -Be $Want
    }
    It 'a path without a drive is taken on <Case>' -ForEach @(
        @{ Case = 'the system drive and the drive of the program'; Sys = 'C:'; Prog = 'D:'; Want = 'C:\usr\local\ssl|system-drive,D:\usr\local\ssl|program-drive' }
        @{ Case = 'one drive when they are the same'; Sys = 'C:'; Prog = 'C:'; Want = 'C:\usr\local\ssl|system-drive' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ s = $Sys; g = $Prog } {
            param($s, $g)
            Mock Get-TcpkPathLocality {
                if ("$Path" -match '^[A-Za-z]:[\\/]') { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            @(Resolve-TcpkOpenSslDir -Value '/usr/local/ssl' -Drives ([pscustomobject]@{ System = $s; Program = $g }))
        }
        $sep = [string][IO.Path]::DirectorySeparatorChar
        "$(@($r | ForEach-Object { "$($_.Path)|$($_.Drive)" }) -join ',')" | Should -Be $Want.Replace('\', $sep)
        if ($Sys -eq $Prog) { $r[0].Also | Should -BeTrue }
    }
    It 'a service lands on the system drive for sure, a task does not' {
        InModuleScope TCPK {
            $svc = New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system'
            $wrapped = New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system' -Wrapper 'nssm'
            $task = New-TcpkLoaderContext -Kind 'task' -Name '\AcmeTask' -Account 'SYSTEM' -Class 'system'
            Test-TcpkOpenSslSureContext -Context $svc -Drive 'system-drive' | Should -BeTrue
            Test-TcpkOpenSslSureContext -Context $wrapped -Drive 'system-drive' | Should -BeFalse
            Test-TcpkOpenSslSureContext -Context $task -Drive 'system-drive' | Should -BeFalse
            Test-TcpkOpenSslSureContext -Context $task -Drive 'compiled' | Should -BeTrue
            Test-TcpkOpenSslSureContext -Context $svc -Drive 'program-drive' | Should -BeFalse
        }
    }
}

Describe 'The configuration file' {
    It 'reports nothing for a healthy install, whoever runs it' {
        $pf = New-Place 'pf/Common Files/SSL'
        foreach ($c in 'none-found', 'system') {
            @(Invoke-Check -Path (New-App -Dir $pf) -Class $c).Count | Should -Be 0
            @(Invoke-Check -Path (New-App -Dir $pf) -Class $c -Incomplete).Count | Should -Be 0
            @(Invoke-Check -Path (New-App -Dir (Join-Path $pf 'missing')) -Class $c -Incomplete).Count | Should -Be 0
        }
    }
    It 'reports nothing without OpenSSL, and nothing off Windows' {
        $dir = Join-Path $TestDrive 'plain'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $dir 'libcrypto-3-x64.dll'), [byte[]](0x4D, 0x5A))
        @(Invoke-Check -Path $dir -Class system).Count | Should -Be 0
        $w = New-Place 'offwin'
        @(Invoke-Check -Path (New-App -Dir $w) -Acl @{ offwin = 0x1200af } -Class system -NotWindows).Count | Should -Be 0
    }
    It 'stock ACL of <Case> where the file would go: <Want>' -ForEach @(
        @{ Case = 'Program Files'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x1200a9 io', 'S-1-3-0 0x1f01ff io', 'S-1-15-2-1 0x1200a9'); Stock = $false; Want = '' }
        @{ Case = 'the profile of a user'; Aces = @('S-1-5-21-1-2-3-1001 0x1f01ff'); Stock = $false; Want = '' }
        # Users may create files in a ProgramData subfolder and folders at the root of a drive.
        @{ Case = 'a folder in ProgramData'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x116', 'S-1-3-0 0x1f01ff io'); Stock = $true; Want = 'dllsearch.openssl-conf-plantable:INFO:Confirmed' }
    ) {
        $d = New-Place "stock$($Case.Length)"
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ ([IO.Path]::GetFileName($d)) = $Aces } -Stock:$Stock -Incomplete)
        Get-Line $r | Should -Be $Want
        if ($Want) {
            $r[0].Evidence | Should -BeLike '*acl=windows-default*'
            # A privileged program grades it like any other grant.
            Get-Line @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ ([IO.Path]::GetFileName($d)) = $Aces } -Stock:$Stock -Class system) | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Confirmed'
        }
    }
    It 'OpenSSL 3 with a file that can be created, run by <Class>: <Sev> <Conf>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'task'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'elevated'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'unsure'; Inc = $false; Sev = 'HIGH'; Conf = 'Inferred'; Boundary = $false }
        @{ Class = 'none-found'; Inc = $false; Sev = 'MEDIUM'; Conf = 'Confirmed'; Boundary = $false }
        @{ Class = 'none-found'; Inc = $true; Sev = 'HIGH'; Conf = 'Inferred'; Boundary = $false }
    ) {
        $d = New-Place "ssl3$Class$Inc"
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ ([IO.Path]::GetFileName($d)) = 0x1200ab } -Class $Class -Incomplete:$Inc)
        Get-Line $r | Should -Be "dllsearch.openssl-conf-plantable:${Sev}:$Conf"
        ($r[0].Evidence -like '*boundary=true*') | Should -Be $Boundary
        ($r[0].Evidence -like '*loader-lookup=incomplete*') | Should -Be $Inc
        $r[0].Evidence | Should -BeLike "item=dir; state=missing; config=$([IO.Path]::Combine($d, 'openssl.cnf')); openssldir=$d; drive=compiled; version=3.0.13; config-load=init; plant-dir=$d; *"
        $r[0].Subject | Should -Be ([IO.Path]::Combine($d, 'openssl.cnf'))
        $r[0].Dimension | Should -Be 'openssl-conf-write'
    }
    It 'a configuration file that exists and can be replaced' {
        $d = New-Place 'sslrep'
        [IO.File]::WriteAllText((Join-Path $d 'openssl.cnf'), '# config')
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ 'openssl.cnf' = 0x1301bf } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Confirmed'
        $r[0].Evidence | Should -BeLike 'item=file; state=replaceable;*'
    }
    It 'a folder that does not exist and can be created above it' {
        $d = New-Place 'top/usr/local/ssl' -Missing
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ local = 0x1200ad } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Confirmed'
        $r[0].Evidence | Should -BeLike "*creatable-under=$([IO.Path]::GetDirectoryName($d));*"
    }
    It 'reads the file by default for <Case>: <Want>' -ForEach @(
        @{ Case = '1.1.1 with libssl beside it'; Version = '1.1.1w'; Libssl = $true; Want = 'HIGH:Confirmed' }
        @{ Case = '1.1.1 without libssl'; Version = '1.1.1w'; Libssl = $false; Want = 'HIGH:Inferred' }
        @{ Case = '1.0.2'; Version = '1.0.2u'; Libssl = $true; Want = 'HIGH:Inferred' }
        @{ Case = 'no version text'; Version = ''; Libssl = $true; Want = 'HIGH:Inferred' }
    ) {
        $d = New-Place "rd$($Case.Length)$Libssl"
        $r = @(Invoke-Check -Path (New-App -Dir $d -Version $Version -Libssl:$Libssl) -Acl @{ ([IO.Path]::GetFileName($d)) = 0x1200ab } -Class system)
        Get-Line $r | Should -Be "dllsearch.openssl-conf-plantable:$Want"
        ($r[0].Evidence -like '*boundary=true*') | Should -Be ($Want -eq 'HIGH:Confirmed')
    }
    It '1.1.1: only a process that loads libssl reads the file' {
        $d = New-Place 'sslonly'
        $r = @(Invoke-Check -Path (New-App -Dir $d -Version '1.1.1w' -Libssl) -Acl @{ sslonly = 0x1200ab } -Class system -SslClass 'none-found')
        Get-Line $r | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Inferred'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'a path without a drive, run by <Class>: <Want>' -ForEach @(
        # A service is started in System32: the system drive for sure. The drive of the program
        # is an assumption.
        @{ Class = 'system'; Want = 'dllsearch.openssl-conf-plantable:HIGH:Confirmed' }
        @{ Class = 'task'; Want = 'dllsearch.openssl-conf-plantable:HIGH:Inferred' }
        @{ Class = 'none-found'; Want = 'dllsearch.openssl-conf-plantable:MEDIUM:Inferred' }
    ) {
        New-Place 'sys' | Out-Null
        New-Place 'prog' | Out-Null
        $r = @(Invoke-Check -Path (New-App -Dir '/usr/local/ssl') -Acl @{ sys = 0x1200af } -Class $Class)
        Get-Line $r | Should -Be $Want
        $r[0].Evidence | Should -BeLike '*drive=system-drive;*'
        $r[0].Description | Should -BeLike '*has no drive*'
    }
    It 'OPENSSL_CONF in <Case> replaces the compiled place' -ForEach @(
        @{ Case = 'the machine environment'; Machine = $true; Want = '' }
        @{ Case = 'the environment of the service'; Machine = $false; Want = 'dllsearch.openssl-conf-plantable:MEDIUM:Confirmed' }
    ) {
        $d = New-Place "ov$($Case.Length)"
        $e = @{ OPENSSL_CONF = 'C:\Program Files\Acme\openssl.cnf' }
        $m = @{}; $s = @{}
        if ($Machine) { $m = $e } else { $s = $e }
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ ([IO.Path]::GetFileName($d)) = 0x1200ab } -Class system -MachineEnv $m -ServiceEnv $s)
        Get-Line $r | Should -Be $Want
        if ($Want) { $r[0].Evidence | Should -BeLike '*conf-override=service:AcmeSvc*' }
    }
    It 'one finding for two libraries with the same directory' {
        $d = New-Place 'twolibs'
        $app = New-App -Dir $d
        New-Lib -Path (Join-Path $app 'libcrypto-3.dll') -Dir $d
        $r = @(Invoke-Check -Path $app -Acl @{ twolibs = 0x1200ab } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Confirmed'
        $r[0].Evidence | Should -BeLike '*library=*libcrypto-3-x64.dll*'
        $r[0].Evidence | Should -BeLike '*library=*libcrypto-3.dll*'
    }
    It 'finds a program that links OpenSSL statically' {
        $d = New-Place 'static'
        $app = Join-Path $TestDrive 'staticapp'
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        New-Lib -Path (Join-Path $app 'Acme.exe') -Dir $d -Pad 600000
        New-Lib -Path (Join-Path $app 'Small.exe') -Dir (New-Place 'static2') -Pad 10
        $r = @(Invoke-Check -Path $app -Acl @{ static = 0x1200ab; static2 = 0x1200ab } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-conf-plantable:HIGH:Confirmed'
        $r[0].File | Should -Be (Join-Path $app 'Acme.exe')
    }
    It 'does not open a directory on a share' {
        $asked = Invoke-Check -Path (New-App -Dir '\\srv\ssl') -Class system -Calls
        @($asked | Where-Object { $_ -like '*srv*' }).Count | Should -Be 0
        $r = @(Invoke-Check -Path (New-App -Dir '\\srv\ssl') -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*\\srv\ssl, on a share*'
    }
    It 'names an ACL it could not read' {
        $d = New-Place 'deny'
        $r = @(Invoke-Check -Path (New-App -Dir $d) -Acl @{ deny = 'DENY' } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of*deny*'
    }
    It 'a relative directory is not judged' {
        $r = @(Invoke-Check -Path (New-App -Dir 'ssl') -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-not-evaluated:INFO:Skipped'
    }
}

Describe 'Engine and provider directories' {
    It 'a <Name> a standard user can add to, run by <Class>: <Sev>' -ForEach @(
        @{ Name = 'ENGINESDIR'; Class = 'system'; Sev = 'MEDIUM' }
        @{ Name = 'MODULESDIR'; Class = 'system'; Sev = 'MEDIUM' }
        @{ Name = 'ENGINESDIR'; Class = 'none-found'; Sev = 'LOW' }
    ) {
        $pf = New-Place 'pfssl'
        $d = New-Place "mods$Name$Class"
        $app = $(if ($Name -eq 'ENGINESDIR') { New-App -Dir $pf -Engines $d } else { New-App -Dir $pf -Modules $d })
        $r = @(Invoke-Check -Path $app -Acl @{ ([IO.Path]::GetFileName($d)) = 0x1200ab } -Class $Class)
        Get-Line $r | Should -Be "dllsearch.openssl-modules-plantable:${Sev}:Inferred"
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $r[0].Dimension | Should -Be 'openssl-modules-write'
        $r[0].Evidence | Should -BeLike "item=dir; state=missing; dir=$d; $($Name.ToLowerInvariant())=$d;*"
    }
    It 'a DLL in it that can be replaced' {
        $d = New-Place 'engrep'
        [IO.File]::WriteAllBytes((Join-Path $d 'capi.dll'), [byte[]](0x4D, 0x5A))
        $r = @(Invoke-Check -Path (New-App -Dir (New-Place 'pfssl2') -Engines $d) -Acl @{ 'capi.dll' = 0x1301bf } -Class system)
        Get-Line $r | Should -Be 'dllsearch.openssl-modules-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike "item=file; state=replaceable; dir=$d; file=$(Join-Path $d 'capi.dll');*"
    }
    It 'reports nothing for a protected directory' {
        $d = New-Place 'engok'
        @(Invoke-Check -Path (New-App -Dir (New-Place 'pfssl3') -Engines $d -Modules $d) -Class system -Incomplete).Count | Should -Be 0
    }
}
