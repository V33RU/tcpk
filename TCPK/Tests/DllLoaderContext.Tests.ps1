#requires -Version 5.1
# Who loads a planted DLL (TCPK/Private/_DllLoader.ps1) and how it changes the import-table DLL
# findings and the attack graph.
#
# A plant crosses a privilege boundary only when the importer runs as someone other than the
# user who places the file. These tests pin: the loader context is read from services, tasks
# and the exe manifest; a DLL inherits it through the exe's import closure; boundary=true needs
# both a standard-user plant location and a privileged importer; and the attack graph claims
# an escalation only from that, never from unrelated findings that happen to co-exist.
#
# Host state is mocked (Get-TcpkLoaderHostIndex, Get-TcpkMachinePathPlantDirs and the
# resolver's live-OS readers), so every case gives the same answer on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Reuse the byte-level PE builder from DllPlantNative.Tests.ps1 instead of a fourth copy.
    $src = Join-Path (Split-Path $PSCommandPath -Parent) 'DllPlantNative.Tests.ps1'
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TestPe' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    function Imp([string]$Dll) { return @{ Dll = $Dll; Names = @('F') } }
    function Get-Utf8([string]$s) { return [Text.Encoding]::UTF8.GetBytes($s) }
    function New-LevelManifest([string]$Level) {
        return "<?xml version=""1.0"" encoding=""UTF-8"" standalone=""yes""?><assembly xmlns=""urn:schemas-microsoft-com:asm.v1"" manifestVersion=""1.0""><trustInfo xmlns=""urn:schemas-microsoft-com:asm.v3""><security><requestedPrivileges><requestedExecutionLevel level=""$Level"" uiAccess=""false""/></requestedPrivileges></security></trustInfo></assembly>"
    }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dllloader-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    # Runs checks inside the module with host state mocked.
    #   -Services  @(@{ Path; Name; Account; Class }) registered as services ($null = do not
    #              mock the host index, so the real one runs with the OS gate below)
    #   -PathPlant objects returned by Get-TcpkMachinePathPlantDirs
    #   -Grants    Get-TcpkPlantGrants result for every directory
    #   -Sys       names present in the scan host's system directory
    function Invoke-Ldr {
        param(
            [Parameter(Mandatory)][string]$Path,
            [string[]]$Checks = @('Test-TcpkPhantomDlls'),
            $Services = @(),
            [object[]]$PathPlant = @(),
            [object[]]$PathGaps = @(),            # objects returned by Get-TcpkMachinePathGaps
            $Grants = $null,
            [string[]]$Sys = @(),
            [string[]]$WritableDirs = @(),
            [int]$PathHolder = -1,
            [hashtable]$PathHolderBits = $null,   # '64'/'32' -> holder index, as each bitness sees PATH
            [string]$TaskState = 'evaluated',
            [switch]$Win
        )
        InModuleScope TCPK -Parameters @{ pg = $PathGaps; p = $Path; checks = $Checks; svc = $Services; pp = $PathPlant; grants = $Grants; sys = $Sys; wd = $WritableDirs; ph = $PathHolder; phb = $PathHolderBits; ts = $TaskState; win = [bool]$Win } {
            param($pg, $p, $checks, $svc, $pp, $grants, $sys, $wd, $ph, $phb, $ts, $win)
            $script:TT_Win = $win; $script:TT_Sys = @($sys); $script:TT_Grants = $grants; $script:TT_PP = @($pp); $script:TT_PH = $ph; $script:TT_PHB = $phb
            Mock Get-TcpkPathFirstHolder {
                if ($script:TT_PHB -and $script:TT_PHB.ContainsKey("$Bitness")) { return [int]$script:TT_PHB["$Bitness"] }
                $script:TT_PH
            }
            $script:TT_WD = @($wd | ForEach-Object { "$_".TrimEnd('\', '/').ToLowerInvariant() })
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants {
                # -WritableDirs: only those directories grant a standard user AddFile.
                if ($script:TT_WD.Count) {
                    $dir = "$([IO.Path]::GetDirectoryName($Path))".TrimEnd('\', '/').ToLowerInvariant()
                    $g = @()
                    if ($script:TT_WD -contains $dir) { $g = @('BUILTIN\Users -> WriteData/AddFile') }
                    return [pscustomobject]@{ Ok = $true; Anchor = $dir; Needed = 'WriteData/AddFile'; Grants = $g }
                }
                if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }
                $script:TT_Grants
            }
            Mock Test-TcpkDllInSystemDirs { if (-not $script:TT_Win) { return $null }; return ($script:TT_Sys -contains $Stem) }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@() }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            $script:TT_PG = @($pg)
            Mock Get-TcpkMachinePathPlantDirs { foreach ($x in $script:TT_PP) { if ($x) { $x } } }
            Mock Get-TcpkMachinePathGaps { foreach ($x in $script:TT_PG) { if ($x) { $x } } }
            if ($null -ne $svc) {
                $map = @{}
                foreach ($s in @($svc)) {
                    if (-not $s) { continue }
                    Add-TcpkLoaderEntry -Map $map -Key (ConvertTo-TcpkLoaderKey $s.Path) `
                        -Context (New-TcpkLoaderContext -Kind 'service' -Name $s.Name -Account $s.Account -Class $s.Class)
                }
                $script:TT_Host = [pscustomobject]@{ Map = $map; Services = 'evaluated'; Tasks = $ts; ServiceDlls = 'evaluated' }
                Mock Get-TcpkLoaderHostIndex { $script:TT_Host }
            } else {
                Clear-TcpkLoaderContextCache -IncludeHost
            }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            $out = New-Object 'System.Collections.Generic.List[object]'
            foreach ($c in $checks) { foreach ($f in @(& $c -Path $p)) { if ($f) { $out.Add($f) } } }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            Clear-TcpkLoaderContextCache -IncludeHost
            $out.ToArray()
        }
    }
    function Get-Graph([object[]]$Findings) {
        InModuleScope TCPK -Parameters @{ fs = $Findings } { param($fs) @($fs | Get-TcpkAttackGraph) }
    }
    function Find-Stem([object[]]$F, [string]$Stem) {
        @($F | Where-Object { ("$($_.Subject)" -split '\|')[-1] -eq $Stem })
    }

    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:GrantNone  = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Service image path from a command line' {
    It 'reads <Cmd> as <Want>' -ForEach @(
        @{ Cmd = '"C:\Program Files\Acme\svc.exe" -k run'; Want = 'C:\Program Files\Acme\svc.exe' }
        @{ Cmd = 'C:\Program Files\Acme\svc.exe -k run'; Want = 'C:\Program Files\Acme\svc.exe' }
        @{ Cmd = 'C:\Acme\svc.exe'; Want = 'C:\Acme\svc.exe' }
        @{ Cmd = '\??\C:\Acme\drv.exe'; Want = 'C:\Acme\drv.exe' }
        @{ Cmd = 'C:\Acme\noext'; Want = '' }
        @{ Cmd = '"C:\Acme\unterminated'; Want = '' }
        @{ Cmd = ''; Want = '' }
    ) {
        InModuleScope TCPK -Parameters @{ c = $Cmd } { param($c) Get-TcpkCommandImagePath -CommandLine $c } | Should -Be $Want
    }
}

Describe 'Account class of a loader principal' {
    It 'classifies <Name> (service=<Svc>) as <Class>' -ForEach @(
        @{ Name = ''; Svc = $true; Class = 'system' }
        @{ Name = 'LocalSystem'; Svc = $true; Class = 'system' }
        @{ Name = 'S-1-5-18'; Svc = $false; Class = 'system' }
        @{ Name = 'NT AUTHORITY\LocalService'; Svc = $true; Class = 'service-account' }
        @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Svc = $false; Class = 'service-account' }
        @{ Name = 'S-1-5-20'; Svc = $false; Class = 'service-account' }
        @{ Name = 'NT SERVICE\AcmeSvc'; Svc = $true; Class = 'service-account' }
        @{ Name = '.\bob'; Svc = $false; Class = 'user' }
        @{ Name = ''; Svc = $false; Class = 'user' }
        @{ Name = 'S-1-5-21-1-2-3-513'; Svc = $false; Class = 'group' }
        @{ Name = 'S-1-5-21-1-2-3-1001'; Svc = $false; Class = 'user' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ n = $Name; s = $Svc } { param($n, $s) Get-TcpkLoaderAccountClass -Name $n -Service:$s }
        $r.Class | Should -Be $Class
    }
}

Describe 'Loader context on phantom DLL findings' {
    BeforeAll {
        $script:SvcDir = New-FixDir 'svc'
        $script:SvcExe = Join-Path $script:SvcDir 'acmesvc.exe'
        $null = New-TestPe -Path $script:SvcExe -Imports @((Imp 'kernel32.dll'), (Imp 'acmehelper.dll'), (Imp 'tcpkghosta.dll'))
        # shipped helper reached from the service exe, importing its own phantom
        $null = New-TestPe -Path (Join-Path $script:SvcDir 'acmehelper.dll') -Imports @((Imp 'tcpkghostb.dll'))
        # shipped DLL nothing privileged imports
        $null = New-TestPe -Path (Join-Path $script:SvcDir 'acmeorphan.dll') -Imports @((Imp 'tcpkghostc.dll'))
        $script:Svc = @(@{ Path = $script:SvcExe; Name = 'AcmeSvc'; Account = 'LocalSystem'; Class = 'system' })
    }

    It 'names the service and its account and marks the boundary when the load dir is writable' {
        $r = Invoke-Ldr -Path $script:SvcDir -Win -Services $script:Svc -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghosta.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem(;|$)'
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Description | Should -Match 'runs as LocalSystem'
    }

    It 'gives a DLL in the service import closure the service context, via the exe' {
        $r = Invoke-Ldr -Path $script:SvcDir -Win -Services $script:Svc -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghostb.dll')
        $f.Count | Should -Be 1
        $f[0].File | Should -Match 'acmehelper\.dll$'
        $f[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem via acmesvc\.exe'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'does not give a DLL outside the closure any context' {
        $r = Invoke-Ldr -Path $script:SvcDir -Win -Services $script:Svc -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghostc.dll')
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'loader=none-found'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Severity | Should -Be 'MEDIUM' -Because 'the directory is writable, but no privileged process loads from it'
    }

    It 'is MEDIUM without a boundary when no service, task or manifest runs the importer' {
        $r = Invoke-Ldr -Path $script:SvcDir -Win -Services @() -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghosta.dll')
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'loader=none-found'
        $f[0].Evidence | Should -Match 'loader-host=services:evaluated,tasks:evaluated'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'records host state as not evaluated off Windows and claims no context' {
        $r = Invoke-Ldr -Path $script:SvcDir -Services $null
        $f = @(Find-Stem $r 'tcpkghosta.dll')
        $f[0].Evidence | Should -Match 'loader=none-found'
        $f[0].Evidence | Should -Match 'loader-host=services:not-evaluated,tasks:not-evaluated'
        $f[0].Severity | Should -Be 'MEDIUM'
    }

    It 'carries the same loader tokens on pe-imports.phantom' {
        $r = Invoke-Ldr -Path $script:SvcDir -Win -Services $script:Svc -Grants $script:GrantUsers -Checks @('Test-TcpkPeImports')
        $f = @($r | Where-Object { $_.RuleId -eq 'pe-imports.phantom' -and "$($_.Subject)" -like '*|tcpkghosta.dll' })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
}

Describe 'Elevation manifest as loader context' {
    BeforeAll {
        $script:ElvDir = New-FixDir 'elevated'
        $null = New-TestPe -Path (Join-Path $script:ElvDir 'setup.exe') -Imports @((Imp 'tcpkghostd.dll')) `
            -ManifestBytes (Get-Utf8 (New-LevelManifest 'requireAdministrator'))
        $null = New-TestPe -Path (Join-Path $script:ElvDir 'plain.exe') -Imports @((Imp 'tcpkghoste.dll')) `
            -ManifestBytes (Get-Utf8 (New-LevelManifest 'asInvoker'))
    }

    It 'reads requireAdministrator from the exe and marks it elevated' {
        $r = Invoke-Ldr -Path $script:ElvDir -Win -Services @() -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghostd.dll')
        $f[0].Evidence | Should -Match 'loader=manifest:requireAdministrator'
        $f[0].Evidence | Should -Match 'loader-class=elevated'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'gives an asInvoker exe no context' {
        $r = Invoke-Ldr -Path $script:ElvDir -Win -Services @() -Grants $script:GrantUsers
        $f = @(Find-Stem $r 'tcpkghoste.dll')
        $f[0].Evidence | Should -Match 'loader=none-found'
    }
}

Describe 'Severity changes from the loader model' {
    BeforeAll {
        $script:S32Dir = New-FixDir 's32'
        $null = New-TestPe -Path (Join-Path $script:S32Dir 'app.exe') -Imports @((Imp 'tcpksys.dll'))
        $script:PpDir = New-FixDir 'pathplant'
        $script:PpExe = Join-Path $script:PpDir 'agent.exe'
        $null = New-TestPe -Path $script:PpExe -Imports @((Imp 'tcpkghostf.dll'))
        $script:Pp = @([pscustomobject]@{ Dir = 'C:\Tools\bin'; Exists = $false; Anchor = 'C:\'; By = 'NT AUTHORITY\Authenticated Users -> AppendData/AddSubdirectory' })
    }

    It 'is LOW for a System32 name when the load directory is not writable' {
        $r = Invoke-Ldr -Path $script:S32Dir -Win -Services @() -Grants $script:GrantNone -Sys @('tcpksys.dll')
        $f = @(Find-Stem $r 'tcpksys.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Description | Should -Match 'crosses no boundary'
    }

    It 'is MEDIUM for a System32 name when the load directory is writable and no privileged loader was found' {
        $r = Invoke-Ldr -Path $script:S32Dir -Win -Services @() -Grants $script:GrantUsers -Sys @('tcpksys.dll')
        (@(Find-Stem $r 'tcpksys.dll'))[0].Severity | Should -Be 'MEDIUM'
    }

    It 'stays MEDIUM for a System32 name when writability was not evaluated' {
        $r = Invoke-Ldr -Path $script:S32Dir -Win -Services @() -Grants $null -Sys @('tcpksys.dll')
        (@(Find-Stem $r 'tcpksys.dll'))[0].Severity | Should -Be 'MEDIUM'
    }

    It 'raises a phantom to HIGH with boundary when a creatable machine PATH dir meets a privileged importer' {
        $svc = @(@{ Path = $script:PpExe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' })
        $r = Invoke-Ldr -Path $script:PpDir -Win -Services $svc -Grants $script:GrantNone -PathPlant $script:Pp
        $f = @(Find-Stem $r 'tcpkghostf.dll')
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'path-plant=C:\\Tools\\bin\(missing\)'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'records the PATH dir but keeps MEDIUM when the importer is not privileged' {
        $r = Invoke-Ldr -Path $script:PpDir -Win -Services @() -Grants $script:GrantNone -PathPlant $script:Pp
        $f = @(Find-Stem $r 'tcpkghostf.dll')
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'path-plant='
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'does not consult PATH for a System32 name' {
        $r = Invoke-Ldr -Path $script:S32Dir -Win -Services @() -Grants $script:GrantNone -Sys @('tcpksys.dll') -PathPlant $script:Pp
        (@(Find-Stem $r 'tcpksys.dll'))[0].Evidence | Should -Not -Match 'path-plant='
    }
}

Describe 'Side-load candidate carries the loader context per importer' {
    BeforeAll {
        $script:SlDir = New-FixDir 'sideload'
        $script:SlExe = Join-Path $script:SlDir 'updsvc.exe'
        $null = New-TestPe -Path $script:SlExe -Imports @((Imp 'version.dll'))
    }

    It 'marks the boundary when the privileged importer load dir is writable' {
        $svc = @(@{ Path = $script:SlExe; Name = 'AcmeUpd'; Account = 'LocalSystem'; Class = 'system' })
        $r = Invoke-Ldr -Path $script:SlDir -Win -Services $svc -Grants $script:GrantUsers -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'loader=service:AcmeUpd:LocalSystem'
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Severity | Should -Be 'HIGH'
    }

    It 'is LOW when every importer has the name in System32 and nothing is writable' {
        $r = Invoke-Ldr -Path $script:SlDir -Win -Services @() -Grants $script:GrantNone -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f[0].Severity | Should -Be 'LOW'
    }
}

Describe 'Attack graph uses the measured boundary, end to end' {
    BeforeAll {
        $script:GDir = New-FixDir 'graph'
        $script:GExe = Join-Path $script:GDir 'acmesvc.exe'
        $null = New-TestPe -Path $script:GExe -Imports @((Imp 'tcpkghostg.dll'))
    }

    It 'raises SYSTEM from a service importer with a writable load dir' {
        $svc = @(@{ Path = $script:GExe; Name = 'AcmeSvc'; Account = 'LocalSystem'; Class = 'system' })
        $r = Invoke-Ldr -Path $script:GDir -Win -Services $svc -Grants $script:GrantUsers
        $g = @(Get-Graph $r | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' })
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
        $g[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem'
    }

    It 'raises nothing when the same import has no privileged loader' {
        $r = Invoke-Ldr -Path $script:GDir -Win -Services @() -Grants $script:GrantUsers
        $g = @(Get-Graph $r | Where-Object { $_.RuleId -like 'attackgraph.dll-plant*' -or $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g.Count | Should -Be 0
    }
}

Describe 'A DLL in a privileged import closure is scored in the exe directory' {
    BeforeAll {
        $script:R1 = New-FixDir 'closure-appdir'
        $script:R1Bin = Join-Path $script:R1 'bin'
        New-Item -ItemType Directory -Path $script:R1Bin -Force | Out-Null
        $script:R1Exe = Join-Path $script:R1Bin 'agent.exe'
        $null = New-TestPe -Path $script:R1Exe -Imports @((Imp 'kernel32.dll'), (Imp 'agentcore.dll'))
        $null = New-TestPe -Path (Join-Path $script:R1Bin 'agentcore.dll') -Imports @((Imp 'tcpkghosth.dll'))
        $null = New-TestPe -Path (Join-Path $script:R1Bin 'loose.dll') -Imports @((Imp 'tcpkghosti.dll'))
        $script:R1Svc = @(@{ Path = $script:R1Exe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' })
    }

    It 'uses the exe directory, not the scan root, as the load directory' {
        $r = Invoke-Ldr -Path $script:R1 -Win -Services $script:R1Svc -WritableDirs @($script:R1Bin)
        $f = @(Find-Stem $r 'tcpkghosth.dll')
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:R1Bin) + '(;|$)')
        $f[0].Evidence | Should -Match 'load-dir writable=true'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'does not borrow a writable scan root for a closure DLL' {
        $r = Invoke-Ldr -Path $script:R1 -Win -Services $script:R1Svc -WritableDirs @($script:R1)
        $f = @(Find-Stem $r 'tcpkghosth.dll')
        $f[0].Evidence | Should -Match 'load-dir writable=false'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'keeps the scan root for a DLL no privileged exe reaches' {
        $r = Invoke-Ldr -Path $script:R1 -Win -Services $script:R1Svc -WritableDirs @($script:R1Bin)
        $f = @(Find-Stem $r 'tcpkghosti.dll')
        $f[0].Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:R1) + '(;|$)')
    }
}

Describe 'Side-load loader tokens describe the boundary importers' {
    BeforeAll {
        $script:SlRoot = New-FixDir 'sl-class'
        $script:SlA = Join-Path $script:SlRoot 'a'
        $script:SlB = Join-Path $script:SlRoot 'b'
        New-Item -ItemType Directory -Path $script:SlA, $script:SlB -Force | Out-Null
        $script:SlAExe = Join-Path $script:SlA 'netsvc.exe'
        $script:SlBExe = Join-Path $script:SlB 'syssvc.exe'
        $null = New-TestPe -Path $script:SlAExe -Imports @((Imp 'version.dll'))
        $null = New-TestPe -Path $script:SlBExe -Imports @((Imp 'version.dll'))
    }

    It 'reports the class of the importer that has the boundary, not the strongest overall' {
        $svc = @(
            @{ Path = $script:SlAExe; Name = 'NetSvc'; Account = 'NetworkService'; Class = 'service-account' }
            @{ Path = $script:SlBExe; Name = 'SysSvc'; Account = 'LocalSystem'; Class = 'system' }
        )
        # Only the NetworkService importer's directory is writable.
        $r = Invoke-Ldr -Path $script:SlRoot -Win -Services $svc -WritableDirs @($script:SlA) -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Evidence | Should -Match 'loader-class=service-account'
        $f[0].Evidence | Should -Match 'loader=service:NetSvc:NetworkService(;|$)'
        $f[0].Evidence | Should -Match ('plant-dir=' + [regex]::Escape($script:SlA))
        $g = @(Get-Graph $r | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' })
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'HIGH' -Because 'the plantable importer runs as NetworkService, not SYSTEM'
    }
}

Describe 'Service image path resolved against files on disk' {
    BeforeAll {
        $script:CmdDir = New-FixDir 'cmdline'
        New-Item -ItemType File -Path (Join-Path $script:CmdDir 'svc.exe') -Force | Out-Null
        $script:ComDir = Join-Path $script:CmdDir 'Acme.com Agent'
        New-Item -ItemType Directory -Path $script:ComDir -Force | Out-Null
        New-Item -ItemType File -Path (Join-Path $script:ComDir 'run.exe') -Force | Out-Null
    }

    It 'appends .exe to a quoted image with no extension' {
        $cmd = '"' + (Join-Path $script:CmdDir 'svc') + '" -k run'
        InModuleScope TCPK -Parameters @{ c = $cmd } { param($c) Get-TcpkCommandImagePath -CommandLine $c } |
            Should -Be (Join-Path $script:CmdDir 'svc.exe')
    }

    It 'walks past a directory whose name looks like an image' {
        $cmd = (Join-Path $script:ComDir 'run.exe') + ' /service'
        InModuleScope TCPK -Parameters @{ c = $cmd } { param($c) Get-TcpkCommandImagePath -CommandLine $c } |
            Should -Be (Join-Path $script:ComDir 'run.exe')
    }
}

Describe 'Host enumerators' {

    It 'maps services by account and skips disabled ones' {
        $r = InModuleScope TCPK {
            Mock Get-TcpkCimSafe {
                @(
                    [pscustomobject]@{ Name = 'A'; PathName = '"C:\P\a.exe" -k x'; StartName = 'LocalSystem'; StartMode = 'Auto' }
                    [pscustomobject]@{ Name = 'B'; PathName = 'C:\P\b.exe'; StartName = 'NT AUTHORITY\LocalService'; StartMode = 'Manual' }
                    [pscustomobject]@{ Name = 'C'; PathName = 'C:\P\c.exe'; StartName = '.\bob'; StartMode = 'Auto' }
                    [pscustomobject]@{ Name = 'D'; PathName = 'C:\P\d.exe'; StartName = 'LocalSystem'; StartMode = 'Disabled' }
                )
            }
            $m = @{}
            $st = Add-TcpkLoaderServices -Map $m
            [pscustomobject]@{ State = $st; Map = $m }
        }
        $r.State | Should -Be 'evaluated'
        $r.Map['c:\p\a.exe'][0].Class | Should -Be 'system'
        $r.Map['c:\p\b.exe'][0].Class | Should -Be 'service-account'
        $r.Map['c:\p\c.exe'][0].Class | Should -Be 'service-account' -Because 'a named account is a different principal from the planter'
        $r.Map.ContainsKey('c:\p\d.exe') | Should -BeFalse
    }

    It 'reports failed when services cannot be enumerated' {
        InModuleScope TCPK {
            Mock Get-TcpkCimSafe { throw 'access denied' }
            Add-TcpkLoaderServices -Map @{}
        } | Should -Be 'failed'
    }

    It 'maps scheduled tasks by principal and run level' {
        $r = InModuleScope TCPK {
            function New-FakeTask($Path, $Uid, $Gid, $Rl, $Exe, $Enabled = $true, $Type = 0, $Logon = 1) {
                [pscustomobject]@{
                    Path = $Path; Enabled = $Enabled
                    Definition = [pscustomobject]@{
                        Principal = [pscustomobject]@{ UserId = $Uid; GroupId = $Gid; RunLevel = $Rl; LogonType = $Logon }
                        Actions   = @([pscustomobject]@{ Type = $Type; Path = $Exe })
                    }
                }
            }
            function New-FakeFolder($Tasks, $Subs) {
                $o = [pscustomobject]@{ T = @($Tasks); S = @($Subs) }
                $o | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) $this.T }
                $o | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) $this.S }
                $o
            }
            $sub = New-FakeFolder @(
                (New-FakeTask '\Sub\UsersHighest' '' 'BUILTIN\Users' 1 'C:\T\high.exe'),
                (New-FakeTask '\Sub\UsersLimited' '' 'BUILTIN\Users' 0 'C:\T\limited.exe')
            ) @()
            $root = New-FakeFolder @(
                (New-FakeTask '\SysTask' 'S-1-5-18' '' 0 'C:\T\sys.exe'),
                (New-FakeTask '\Named' 'CONTOSO\backup' '' 0 'C:\T\named.exe'),
                (New-FakeTask '\Off' 'S-1-5-18' '' 0 'C:\T\off.exe' $false),
                (New-FakeTask '\NoPrincipal' '' '' 0 'C:\T\none.exe'),
                (New-FakeTask '\Com' 'S-1-5-18' '' 0 'C:\T\com.exe' $true 5),
                (New-FakeTask '\InterUser' 'S-1-5-21-9-9-9-1002' '' 0 'C:\T\inter.exe' $true 0 3),
                (New-FakeTask '\InterHigh' 'S-1-5-21-9-9-9-1002' '' 1 'C:\T\interhigh.exe' $true 0 3),
                (New-FakeTask '\InterPw' 'S-1-5-21-9-9-9-1002' '' 0 'C:\T\interpw.exe' $true 0 6),
                (New-FakeTask '\Self' 'S-1-5-21-1-2-3-1001' '' 0 'C:\T\self.exe' $true 0 1),
                (New-FakeTask '\SelfHigh' 'S-1-5-21-1-2-3-1001' '' 1 'C:\T\selfhigh.exe' $true 0 3),
                (New-FakeTask '\DomainUsers' '' 'S-1-5-21-1-2-3-513' 0 'C:\T\domusers.exe'),
                (New-FakeTask '\Admins' '' 'S-1-5-32-544' 0 'C:\T\admins.exe'),
                (New-FakeTask '\Operators' '' 'S-1-5-21-1-2-3-4000' 0 'C:\T\operators.exe')
            ) @($sub)
            $script:TT_Client = [pscustomobject]@{ R = $root }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($p) $this.R }
            Mock New-TcpkTaskSchedulerClient { $script:TT_Client }
            Mock Test-TcpkTaskListFiltered { $false }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            $m = @{}
            $st = Add-TcpkLoaderTasks -Map $m
            [pscustomobject]@{ State = $st; Map = $m }
        }
        $r.State | Should -Be 'evaluated'
        $r.Map['c:\t\sys.exe'][0].Class | Should -Be 'system'
        $r.Map['c:\t\high.exe'][0].Class | Should -Be 'elevated'
        $r.Map['c:\t\high.exe'][0].Tag | Should -Match '\(highest\)'
        $r.Map['c:\t\named.exe'][0].Class | Should -Be 'service-account'
        # Another named account runs the task with its own token whatever the logon type.
        foreach ($k in 'c:\t\inter.exe', 'c:\t\interhigh.exe', 'c:\t\interpw.exe') {
            $r.Map[$k][0].Class | Should -Be 'service-account' -Because "$k runs as another account, not the planter"
        }
        $r.Map['c:\t\interhigh.exe'][0].Tag | Should -Match '\(highest\)'
        $r.Map['c:\t\selfhigh.exe'][0].Class | Should -Be 'elevated' -Because 'the scanning account at the highest run level runs elevated'
        $r.Map['c:\t\admins.exe'][0].Class | Should -Be 'elevated' -Because 'the planter is never in Administrators'
        $r.Map['c:\t\admins.exe'][0].Tag | Should -Match '\(limited\)'
        foreach ($k in 'c:\t\limited.exe', 'c:\t\off.exe', 'c:\t\none.exe', 'c:\t\com.exe', 'c:\t\self.exe', 'c:\t\domusers.exe', 'c:\t\operators.exe') {
            $r.Map.ContainsKey($k) | Should -BeFalse -Because "$k must not get a loader context"
        }
    }

    It 'reports failed when the task scheduler is unavailable' {
        InModuleScope TCPK {
            Mock New-TcpkTaskSchedulerClient { throw 'no COM' }
            Add-TcpkLoaderTasks -Map @{}
        } | Should -Be 'failed'
    }

    It 'probes a drive-root PATH entry at the root and skips relative entries' {
        $r = InModuleScope TCPK {
            $script:TT_Probes = New-Object 'System.Collections.Generic.List[string]'
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPathVariable { 'C:\;C:\Tools\bin;relative\bin;C:rel' }
            Mock Get-TcpkPlantGrants {
                $script:TT_Probes.Add($Path)
                [pscustomobject]@{ Ok = $true; Anchor = 'C:\'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
            }
            $script:TcpkMachinePathPlantCache = $null
            $dirs = @(Get-TcpkMachinePathPlantDirs)
            $script:TcpkMachinePathPlantCache = $null
            [pscustomobject]@{ Dirs = @($dirs | ForEach-Object { $_.Dir }); Probes = $script:TT_Probes.ToArray() }
        }
        $r.Dirs | Should -Be @('C:\', 'C:\Tools\bin')
        $r.Probes.Count | Should -Be 2
        $r.Probes[0] | Should -BeLike 'C:\*tcpk-plant-probe.dll'
        @($r.Probes | Where-Object { $_ -like 'C:tcpk*' }).Count | Should -Be 0
    }
}

Describe 'Machine PATH entries that are not opened' {
    BeforeAll {
        # -Link: directories that lead to a share through a link.
        function Get-State {
            param([string]$MachinePath, [string[]]$Link = @())
            InModuleScope TCPK -Parameters @{ mp = $MachinePath; lk = $Link } {
                param($mp, $lk)
                $script:TT_MP = $mp; $script:TT_LK = $lk
                $script:TT_Probes = New-Object 'System.Collections.Generic.List[string]'
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Get-TcpkPathVariable { $script:TT_MP }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; Z = '\Device\LanmanRedirector\;Z:0000000000012345\filesrv\tools' } } }
                Mock Get-TcpkServiceDllRemoteLink { if ($script:TT_LK -contains $Path) { [pscustomobject]@{ Path = '\\filesrv\x'; Locality = 'unc'; Server = 'filesrv'; Share = 'x' } } }
                Mock Get-TcpkPlantGrants {
                    $script:TT_Probes.Add($Path)
                    if ($Path -like 'C:\Denied*') { return [pscustomobject]@{ Ok = $false; Anchor = ''; Needed = ''; Grants = @() } }
                    [pscustomobject]@{ Ok = $true; Anchor = 'C:\'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
                }
                Clear-TcpkLoaderContextCache -IncludeHost
                $o = [pscustomobject]@{ Plant = @(Get-TcpkMachinePathPlantDirs); Gaps = @(Get-TcpkMachinePathGaps); Probes = $script:TT_Probes.ToArray() }
                Clear-TcpkLoaderContextCache -IncludeHost
                $o
            }
        }
    }

    It 'classifies shares, mapped and missing drives by their text and reads only local directories' {
        $r = Get-State -MachinePath '\\filesrv\bin;Z:\bin;Q:\gone;C:\Denied;C:\LinkDir;C:\Tools' -Link 'C:\LinkDir'
        @($r.Plant | ForEach-Object { $_.Dir }) | Should -Be @('C:\Tools')
        $r.Plant[0].Index | Should -Be 5 -Because 'the position on PATH counts the entries that were not opened'
        (@($r.Gaps | ForEach-Object { "$($_.Index)=$($_.Why)" }) -join ',') | Should -Be '0=network,1=network,2=missing-drive,3=acl,4=network'
        # One read for C:\Denied, one for C:\Tools, both through the cached state.
        $r.Probes.Count | Should -Be 2
        @($r.Probes | Where-Object { $_ -notlike 'C:\*' -or $_ -like 'C:\LinkDir*' }).Count | Should -Be 0
    }

    It 'does not look for the name in an entry on a share' {
        $a = New-FixDir 'holder-net'; $b = New-FixDir 'holder-local'
        foreach ($x in $a, $b) { New-Item -ItemType File -Path (Join-Path $x 'tcpknetheld.dll') -Force | Out-Null }
        $r = InModuleScope TCPK -Parameters @{ a = $a; b = $b } {
            param($a, $b)
            $script:TT_Dirs = @($a, $b)
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkMachinePathDirs { $script:TT_Dirs }
            Mock Get-TcpkPathLocality { [pscustomobject]@{ IsNetwork = ($Path -like '*holder-net*'); Class = 'local'; Letter = '' } }
            Clear-TcpkLoaderContextCache -IncludeHost
            Get-TcpkPathFirstHolder -Stem 'tcpknetheld.dll'
            Clear-TcpkLoaderContextCache -IncludeHost
        }
        $r | Should -Be 1 -Because 'entry 0 is on a share and keeps its position'
    }

    It 'takes a service command on a share from its text' {
        $d = New-FixDir 'cmdnet'
        New-Item -ItemType File -Path (Join-Path $d 'agent.bin') -Force | Out-Null
        $cmd = "$(Join-Path $d 'agent.bin') run.exe -k"
        $r = InModuleScope TCPK -Parameters @{ c = $cmd } {
            param($c)
            $local = Get-TcpkCommandImagePath -CommandLine $c
            Mock Get-TcpkPathLocality { [pscustomobject]@{ IsNetwork = $true; Class = 'unc'; Letter = '' } }
            [pscustomobject]@{ Local = $local; Net = (Get-TcpkCommandImagePath -CommandLine $c) }
        }
        $r.Local | Should -BeLike '*agent.bin'
        $r.Net | Should -BeLike '*agent.bin run.exe'
        (InModuleScope TCPK { Get-TcpkCommandImagePath -CommandLine '\\filesrv\my share\svc.exe -k x' }) | Should -Be '\\filesrv\my share\svc.exe'
    }

    It 'are read again for the next audit' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPathVariable { $script:TT_MP }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3' } } }
            foreach ($x in '\\filesrv\a', '\\filesrv\b') {
                $script:TT_MP = $x
                Clear-TcpkLoaderContextCache -IncludeHost
                (Get-TcpkMachinePathGaps).Dir
            }
            Clear-TcpkLoaderContextCache -IncludeHost
        }
        $r | Should -Be @('\\filesrv\a', '\\filesrv\b')
    }

    Context 'in a finding' {
        BeforeAll {
            $script:GapDir = New-FixDir 'pathgaps'
            $script:GapExe = Join-Path $script:GapDir 'agent.exe'
            $null = New-TestPe -Path $script:GapExe -Imports @((Imp 'tcpkghostg.dll'))
            $script:GapSvc = @(@{ Path = $script:GapExe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' })
            function Gap([string]$Dir, [int]$Index, [string]$Why) { [pscustomobject]@{ Dir = $Dir; Index = $Index; Why = $Why } }
            function Get-GapFinding($Plant, $Gaps, $Svc = $script:GapSvc, [int]$Holder = -1) {
                $pp = @($Plant | ForEach-Object { [pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = $_ } })
                @(Find-Stem (Invoke-Ldr -Path $script:GapDir -Win -Services $Svc -Grants $script:GrantNone -PathPlant $pp -PathGaps $Gaps -PathHolder $Holder) 'tcpkghostg.dll')[0]
            }
        }
        It 'names the entries and raises nothing by them alone' {
            $f = Get-GapFinding @() @((Gap '\\filesrv\bin' 0 'network'), (Gap 'Q:\gone' 1 'missing-drive'), (Gap 'C:\Denied' 2 'acl'))
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence.Contains('path-network=\\filesrv\bin') | Should -BeTrue
            $f.Evidence.Contains('path-drive-missing=Q:\gone') | Should -BeTrue
            $f.Evidence.Contains('path-acl-not-read=C:\Denied') | Should -BeTrue
            $f.Evidence | Should -Not -Match 'boundary=true'
            $f.Description.Contains('\\filesrv\bin (on a share, not opened), Q:\gone (the drive does not exist in this session), C:\Denied (permissions not readable)') | Should -BeTrue
        }
        It 'claims no boundary for a plant directory behind a share' {
            $f = Get-GapFinding @(1) @((Gap '\\filesrv\bin' 0 'network'))
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'path-plant='
            $f.Evidence | Should -Not -Match 'boundary=true'
            $f.Description | Should -Match 'comes earlier on PATH, is on a share and was not looked into'
        }
        It 'keeps the boundary for a plant directory before <What>' -ForEach @(
            @{ What = 'the share'; Plant = 0; At = 1; Why = 'network' }
            @{ What = 'and after a missing drive'; Plant = 1; At = 0; Why = 'missing-drive' }
        ) {
            $f = Get-GapFinding @($Plant) @((Gap '\\filesrv\bin' $At $Why))
            $f.Evidence | Should -Match 'boundary=true'
            $f.Confidence | Should -Be 'Confirmed'
        }
        It 'leaves out an entry the search does not reach' {
            (Get-GapFinding @() @((Gap '\\filesrv\bin' 3 'network')) -Holder 2).Evidence | Should -Not -Match 'path-network='
        }
        It 'shows them in the side-load finding too' {
            $d = New-FixDir 'pathgaps2'
            $null = New-TestPe -Path (Join-Path $d 'agent.exe') -Imports @((Imp 'version.dll'))
            $r = @(Invoke-Ldr -Path $d -Win -Checks 'Test-TcpkDllSideload' -Grants $script:GrantNone -PathGaps @((Gap '\\filesrv\bin' 0 'network')))
            $r.Count | Should -Be 1
            $r[0].Evidence.Contains('path-network=\\filesrv\bin') | Should -BeTrue
        }
    }
}

Describe 'Load directories that are not read' {
    It 'measures nothing <Case>' -ForEach @(
        @{ Case = 'on a share'; Net = $true; Class = 'unc'; Why = 'network' }
        @{ Case = 'on a drive that does not exist'; Net = $false; Class = 'missing-drive'; Why = 'missing-drive' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ n = $Net; c = $Class } {
            param($n, $c)
            $script:TT_N = $n; $script:TT_C = $c
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPathLocality { [pscustomobject]@{ IsNetwork = $script:TT_N; Class = $script:TT_C; Letter = '' } }
            Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = ''; Grants = @('BUILTIN\Users -> WriteData/AddFile') } }
            Clear-TcpkDllResolveCache
            Get-TcpkDllLoadDirWritable -Dir 'Q:\app'
            Clear-TcpkDllResolveCache
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly
        }
        $r.Evaluated | Should -BeFalse
        $r.Writable | Should -BeFalse
        $r.Why | Should -Be $Why
    }

    It 'does not take the permissions of a copy unpacked for the scan for those of the installation' {
        $d = New-FixDir 'unpacked'
        $admin = New-LevelManifest 'requireAdministrator'
        $saved = InModuleScope TCPK { $script:TcpkWorkRootOverride }
        $app = Join-Path (Join-Path (Join-Path $d 'work') 'extract') 'acme'
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $app 'setup.exe') -Imports @((Imp 'tcpkghostc.dll')) -ManifestBytes (Get-Utf8 $admin)
        try {
            InModuleScope TCPK -Parameters @{ w = (Join-Path $d 'work') } { param($w) $script:TcpkWorkRootOverride = $w }
            $in = @(Invoke-Ldr -Path $app -Win -Grants $script:GrantUsers)
            InModuleScope TCPK -Parameters @{ w = (Join-Path $d 'other') } { param($w) $script:TcpkWorkRootOverride = $w }
            $out = @(Invoke-Ldr -Path $app -Win -Grants $script:GrantUsers)
        } finally { InModuleScope TCPK -Parameters @{ w = $saved } { param($w) $script:TcpkWorkRootOverride = $w } }
        $in[0].Severity | Should -Be 'MEDIUM'
        $in[0].Evidence | Should -Match 'load-dir writable=not-evaluated'
        $in[0].Evidence | Should -Match 'load-dir-not-read=copy'
        $in[0].Evidence | Should -Not -Match 'boundary=true'
        $in[0].Description | Should -Match 'a copy unpacked for the scan'
        $out[0].Severity | Should -Be 'HIGH' -Because 'the same directory counts when the scan did not create it'
        $out[0].Evidence | Should -Match 'boundary=true'
    }
}

Describe 'System directory probe on the scan host' {
    It 'finds a name in the System and Windows directories, not only System32' {
        $root = New-FixDir 'winroot'
        New-Item -ItemType Directory -Path (Join-Path $root 'System') -Force | Out-Null
        New-Item -ItemType File -Path (Join-Path (Join-Path $root 'System') 'tcpk16.dll') -Force | Out-Null
        New-Item -ItemType File -Path (Join-Path $root 'tcpkwin.dll') -Force | Out-Null
        $r = InModuleScope TCPK -Parameters @{ root = $root } {
            param($root)
            $saved = $env:SystemRoot
            try {
                $env:SystemRoot = $root
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $true }
                Clear-TcpkDllResolveCache -IncludeHostConstant
                [pscustomobject]@{
                    Sys16 = Test-TcpkDllInSystemDirs -Stem 'tcpk16.dll'
                    Win   = Test-TcpkDllInSystemDirs -Stem 'tcpkwin.dll'
                    None  = Test-TcpkDllInSystemDirs -Stem 'tcpknowhere.dll'
                }
            } finally {
                $env:SystemRoot = $saved
                Clear-TcpkDllResolveCache -IncludeHostConstant
            }
        }
        $r.Sys16 | Should -BeTrue
        $r.Win | Should -BeTrue
        $r.None | Should -BeFalse
    }
}

Describe 'PATH search order' {
    It 'drops a plantable PATH directory that comes after one already holding the name' {
        $d = New-FixDir 'pathorder'
        $exe = Join-Path $d 'agent.exe'
        $null = New-TestPe -Path $exe -Imports @((Imp 'tcpkghostj.dll'))
        $svc = @(@{ Path = $exe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' })
        $pp = @([pscustomobject]@{ Dir = 'C:\Tools\bin'; Exists = $false; Anchor = 'C:\'; By = 'BUILTIN\Users -> AppendData/AddSubdirectory'; Index = 1 })
        $r = Invoke-Ldr -Path $d -Win -Services $svc -Grants $script:GrantNone -PathPlant $pp -PathHolder 0
        $f = @(Find-Stem $r 'tcpkghostj.dll')
        $f[0].Evidence | Should -Not -Match 'path-plant='
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Severity | Should -Be 'MEDIUM'
        $r2 = Invoke-Ldr -Path $d -Win -Services $svc -Grants $script:GrantNone -PathPlant $pp -PathHolder 2
        (@(Find-Stem $r2 'tcpkghostj.dll'))[0].Evidence | Should -Match 'boundary=true' -Because 'the holder comes after the plantable directory'
    }

    It 'asks for the PATH holder as the importer bitness sees PATH' {
        # The name is in the 64-bit System32 (PATH[0]) but not in SysWOW64: a 32-bit importer
        # does not stop there and reaches the plantable PATH directory.
        $d = New-FixDir 'pathbits'
        $e32 = Join-Path $d 'agent32.exe'; $e64 = Join-Path $d 'agent64.exe'
        $null = New-TestPe -Path $e32 -Is64 $false -Imports @((Imp 'tcpkwow.dll'))
        $null = New-TestPe -Path $e64 -Imports @((Imp 'tcpkwow.dll'))
        $svc = @(
            @{ Path = $e32; Name = 'Agent32'; Account = 'LocalSystem'; Class = 'system' }
            @{ Path = $e64; Name = 'Agent64'; Account = 'LocalSystem'; Class = 'system' }
        )
        $pp = @([pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 1 })
        $r = Invoke-Ldr -Path $d -Win -Services $svc -Grants $script:GrantNone -PathPlant $pp -PathHolderBits @{ '64' = 0; '32' = -1 }
        $f32 = @($r | Where-Object { "$($_.Subject)" -like '*agent32.exe|tcpkwow.dll' })
        $f64 = @($r | Where-Object { "$($_.Subject)" -like '*agent64.exe|tcpkwow.dll' })
        $f32[0].Evidence | Should -Match 'boundary=true'
        $f32[0].Severity | Should -Be 'HIGH'
        $f64[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'maps System32 on PATH to the directory a process of each bitness sees' {
        $r = InModuleScope TCPK {
            $saved = $env:SystemRoot
            try {
                $env:SystemRoot = 'C:\Windows'
                Mock Test-TcpkDllResolveOs64 { $true }
                [pscustomobject]@{
                    S32   = Get-TcpkLoaderViewDir -Dir 'C:\WINDOWS\system32' -Bitness '32'
                    Wbem  = Get-TcpkLoaderViewDir -Dir 'C:\Windows\System32\Wbem' -Bitness '32'
                    Other = Get-TcpkLoaderViewDir -Dir 'C:\Tools' -Bitness '32'
                    Near  = Get-TcpkLoaderViewDir -Dir 'C:\Windows\System32x' -Bitness '32'
                    S64   = Get-TcpkLoaderViewDir -Dir 'C:\Windows\System32' -Bitness '64'
                }
            } finally { $env:SystemRoot = $saved }
        }
        if ([Environment]::Is64BitProcess) {
            $r.S32 | Should -Be 'C:\Windows\SysWOW64'
            $r.Wbem | Should -Be 'C:\Windows\SysWOW64\Wbem'
            $r.S64 | Should -Be 'C:\Windows\System32'
        } else {
            $r.S32 | Should -Be 'C:\WINDOWS\system32'
            $r.S64 | Should -Be 'C:\Windows\Sysnative'
        }
        $r.Other | Should -Be 'C:\Tools'
        $r.Near | Should -Be 'C:\Windows\System32x'
    }

    It 'finds the first PATH directory that holds a name' {
        $a = New-FixDir 'holder-a'; $b = New-FixDir 'holder-b'
        New-Item -ItemType File -Path (Join-Path $b 'tcpkheld.dll') -Force | Out-Null
        $r = InModuleScope TCPK -Parameters @{ a = $a; b = $b } {
            param($a, $b)
            $script:TT_Dirs = @($a, $b)
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkMachinePathDirs { $script:TT_Dirs }
            $script:TcpkPathHolderCache = @{}
            $o = [pscustomobject]@{ Held = (Get-TcpkPathFirstHolder -Stem 'tcpkheld.dll'); Absent = (Get-TcpkPathFirstHolder -Stem 'tcpknotheld.dll') }
            $script:TcpkPathHolderCache = @{}
            $o
        }
        $r.Held | Should -Be 1
        $r.Absent | Should -Be -1
    }
}

Describe 'Application directory of a DLL reached by an unprivileged exe' {
    BeforeAll {
        $script:U = New-FixDir 'unpriv'
        $script:UApp = Join-Path $script:U 'app'
        New-Item -ItemType Directory -Path $script:UApp -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $script:UApp 'tool.exe') -Imports @((Imp 'toolcore.dll'))
        $null = New-TestPe -Path (Join-Path $script:UApp 'toolcore.dll') -Imports @((Imp 'tcpksys2.dll'))
        $null = New-TestPe -Path (Join-Path $script:UApp 'plugin.dll') -Imports @((Imp 'tcpksys2.dll'))
    }

    It 'scores the DLL in the exe directory, which is writable' {
        $r = Invoke-Ldr -Path $script:U -Win -Services @() -WritableDirs @($script:UApp) -Sys @('tcpksys2.dll')
        $f = @($r | Where-Object { "$($_.Subject)" -like '*toolcore.dll|tcpksys2.dll' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM' -Because 'writable, and the exe that loads it is not privileged'
        $f[0].Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:UApp) + '(;|$)')
    }

    It 'does not lower a DLL no exe reaches to LOW on the scan-root approximation' {
        $r = Invoke-Ldr -Path $script:U -Win -Services @() -WritableDirs @() -Grants $script:GrantNone -Sys @('tcpksys2.dll')
        $f = @($r | Where-Object { "$($_.Subject)" -like '*plugin.dll|tcpksys2.dll' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
    }
}

Describe 'Application directory of an exe in a subdirectory' {
    BeforeAll {
        # main.exe ships tcpkshared.dll in the root; tools\helper.exe imports it too but is
        # searched in tools\, never in the root.
        $script:Sub = New-FixDir 'exe-subdir'
        $script:SubTools = Join-Path $script:Sub 'tools'
        New-Item -ItemType Directory -Path $script:SubTools -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $script:Sub 'main.exe') -Imports @((Imp 'tcpkshared.dll'))
        $null = New-TestPe -Path (Join-Path $script:Sub 'tcpkshared.dll')
        $null = New-TestPe -Path (Join-Path $script:SubTools 'helper.exe') -Imports @((Imp 'tcpkshared.dll'))
    }

    It 'gives a process image its own directory' {
        $r = InModuleScope TCPK -Parameters @{ e = (Join-Path $script:SubTools 'helper.exe'); root = $script:Sub } {
            param($e, $root) Get-TcpkImporterAppDirInfo -ImporterPath $e -Root $root
        }
        $r.Dir.TrimEnd('\', '/') | Should -Be $script:SubTools.TrimEnd('\', '/')
        $r.Known | Should -BeTrue
    }

    It 'does not let a copy shipped in the root hide the helper exe lead' {
        $r = Invoke-Ldr -Path $script:Sub -Win -Services @() -WritableDirs @($script:SubTools)
        $f = @($r | Where-Object { "$($_.Subject)" -like '*helper.exe|tcpkshared.dll' })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:SubTools) + '(;|$)')
        @($r | Where-Object { "$($_.Subject)" -like '*main.exe|tcpkshared.dll' }).Count | Should -Be 0 -Because 'main.exe takes the shipped copy'
    }
}

Describe 'Side-load picks one importer for loader, class and plant directory' {
    It 'pairs plant-dir with the SYSTEM importer when two boundary importers differ' {
        $root = New-FixDir 'sl-two'
        $a = Join-Path $root 'a'; $b = Join-Path $root 'b'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $a 'netsvc.exe') -Imports @((Imp 'version.dll'))
        $null = New-TestPe -Path (Join-Path $b 'syssvc.exe') -Imports @((Imp 'version.dll'))
        $svc = @(
            @{ Path = (Join-Path $a 'netsvc.exe'); Name = 'NetSvc'; Account = 'NetworkService'; Class = 'service-account' }
            @{ Path = (Join-Path $b 'syssvc.exe'); Name = 'SysSvc'; Account = 'LocalSystem'; Class = 'system' }
        )
        $r = Invoke-Ldr -Path $root -Win -Services $svc -WritableDirs @($a, $b) -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Match 'loader=service:SysSvc:LocalSystem(;|$)'
        $f[0].Evidence | Should -Match ('plant-dir=' + [regex]::Escape($b) + '(;|$)')
        $f[0].File | Should -Be (Join-Path $b 'syssvc.exe') -Because 'the finding names the importer that crosses the boundary'
    }

    It 'describes the importer that sets the severity, task list <Tasks>: <Sev>' -ForEach @(
        @{ Tasks = 'evaluated'; Sev = 'MEDIUM'; Open = $false }
        @{ Tasks = 'partial'; Sev = 'HIGH'; Open = $true }
    ) {
        # One importer is LOW (its directory is not writable), the other one sets the severity.
        # Both ways round, so the LOW one is the first importer seen in one of the two.
        $root = New-FixDir "sl-note-$Tasks"
        $a = Join-Path $root 'a4'; $b = Join-Path $root 'b4'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $a 'a.exe') -Imports @((Imp 'version.dll'))
        $null = New-TestPe -Path (Join-Path $b 'b.exe') -Imports @((Imp 'version.dll'))
        foreach ($w in $a, $b) {
            $r = Invoke-Ldr -Path $root -Win -Services @() -WritableDirs @($w) -Sys @('version.dll') -Checks @('Test-TcpkDllSideload') -TaskState $Tasks
            $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be $Sev
            $f[0].Evidence | Should -Match "; loader=none-found; loader-class=none-found; loader-host=services:evaluated,tasks:$Tasks"
            ($f[0].Evidence -match '; loader-lookup=incomplete') | Should -Be $Open
            $f[0].Evidence | Should -Not -Match 'boundary=true'
            $f[0].Description | Should -Not -Match 'Severity is LOW'
            ($f[0].Description -match 'Severity stays HIGH') | Should -Be $Open
        }
    }

    It 'does not raise severity from a writable directory whose importer has DependentLoadFlags 0x800' {
        $root = New-FixDir 'sl-dls'
        $a = Join-Path $root 'a2'; $b = Join-Path $root 'b2'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $a 'a.exe') -Imports @((Imp 'version.dll')) -LoadConfigSize 0x100 -DependentLoadFlags 0x800
        $null = New-TestPe -Path (Join-Path $b 'b.exe') -Imports @((Imp 'version.dll'))
        $r = Invoke-Ldr -Path $root -Win -Services @() -WritableDirs @($a) -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW' -Because 'a.exe never searches its own directory for the import and b.exe directory is not writable'
        $f[0].Evidence | Should -Match 'dir writable=True'
    }

    It 'keeps two same-named importers in different directories apart' {
        $root = New-FixDir 'sl-samename'
        $a = Join-Path $root 'a1'; $b = Join-Path $root 'b1'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $a 'upd.exe') -Imports @((Imp 'version.dll'))
        $null = New-TestPe -Path (Join-Path $b 'upd.exe') -Imports @((Imp 'version.dll'))
        $svc = @(@{ Path = (Join-Path $b 'upd.exe'); Name = 'Upd'; Account = 'LocalSystem'; Class = 'system' })
        $r = Invoke-Ldr -Path $root -Win -Services $svc -WritableDirs @($b) -Sys @('version.dll') -Checks @('Test-TcpkDllSideload')
        $f = @($r | Where-Object { $_.RuleId -eq 'dllsearch.sideload-candidate' })
        $f[0].Title | Should -Match 'imported by 2 module'
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Severity | Should -Be 'HIGH'
    }
}
