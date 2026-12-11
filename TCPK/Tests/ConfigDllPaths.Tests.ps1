#requires -Version 5.1
# Test-TcpkConfigDllPaths and its readers (_ConfigDllPath.ps1, _SearchPlant.ps1).
# The registry, the ACLs, who runs the programs and the environment are stand-ins; the NLog and
# text configuration files are real files in the test drive, so everything runs on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:No = 0
    # <TestDrive>/c<N>/Acme with Acme.exe. -Files: relative name -> text.
    function New-CfgApp {
        param([hashtable]$Files = @{}, [switch]$NoExe)
        $script:No++
        $app = Join-Path (Join-Path $TestDrive "c$($script:No)") 'Acme'
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        if (-not $NoExe) { [IO.File]::WriteAllBytes((Join-Path $app 'Acme.exe'), [byte[]](0x4D, 0x5A)) }
        foreach ($k in $Files.Keys) {
            $f = Join-Path $app $k
            New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($f)) -Force | Out-Null
            [IO.File]::WriteAllText($f, $Files[$k])
        }
        return $app
    }
    # A folder in the test drive, created.
    function New-Place {
        param([string]$Name)
        $d = Join-Path $TestDrive $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }
    function Get-Sep { [string][IO.Path]::DirectorySeparatorChar }

    # Runs the check with stand-ins.
    #   -Reg     key -> @{ Values = @(@{ Name; Kind; Value }); Sub = names } or 'DENY'. HKLM\SOFTWARE
    #            lists its subkeys in Sub.
    #   -Acl     leaf name -> rights of BUILTIN\Users, 'DENY', or '<sid> <mask> [io]' entries.
    #            Anything else: read and execute.
    #   -Class   who runs the programs of the target: none-found or system (a service)
    #   -Incomplete  the list of tasks was not complete
    #   -Stock   Get-TcpkStockAclNote answers that the grant is the Windows default of the place
    #   -NotWindows  the check runs off Windows
    #   -Calls   return the paths whose ACL was asked for instead of the findings
    #   -Wrappers  run the real Get-TcpkTargetLoaderUnion over a root index with nothing privileged
    #            whose service wrapper lookup is in this state
    # %TESTDRIVE% and %ProgramData% (<TestDrive>/pd) are the variables the stand-ins know.
    function Invoke-Check {
        param(
            [string]$Path, [hashtable]$Reg = @{}, [hashtable]$Acl = @{}, [string]$Class = 'none-found', [switch]$Incomplete,
            [switch]$Stock, [switch]$NotWindows, [switch]$Calls, [string]$Wrappers = ''
        )
        $fx = @{ Reg = $Reg; Acl = $Acl; Class = $Class; Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' })
            Stock = [bool]$Stock; NotWindows = [bool]$NotWindows; Drive = "$TestDrive"; Asked = (New-Object 'System.Collections.Generic.List[string]'); Wrappers = $Wrappers }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.NotWindows }
            Mock Get-TcpkRegHostViews { @('64') }
            Mock Read-TcpkRegKeyRaw {
                $k = $script:TT.Reg["$Key"]
                if ($null -eq $k) { return [pscustomobject]@{ Ok = $true; Exists = $false; Values = @(); SubKeyNames = @(); Error = '' } }
                if ("$k" -eq 'DENY') { return [pscustomobject]@{ Ok = $false; Exists = $true; Values = @(); SubKeyNames = @(); Error = 'access denied' } }
                [pscustomobject]@{ Ok = $true; Exists = $true; Values = @(foreach ($v in @($k.Values)) { [pscustomobject]$v }); SubKeyNames = @($k.Sub); Error = '' }
            }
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
            $script:TT.Ctx = {
                $c = @()
                if ($script:TT.Class -ne 'none-found') { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $script:TT.Class) }
                , $c
            }
            $script:TT.Host = "services:evaluated,tasks:$($script:TT.Tasks),service-dlls:evaluated,com:evaluated"
            if ($script:TT.Wrappers) {
                Mock Get-TcpkLoaderRootIndex { [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = $script:TT.Tasks; ServiceDlls = 'evaluated'; Com = 'evaluated'; Wrappers = $script:TT.Wrappers } }
            } else {
                Mock Get-TcpkTargetLoaderUnion { New-TcpkLoaderSummary -Contexts (& $script:TT.Ctx) -HostToken $script:TT.Host }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @(& $script:TT.Ctx)
                $cls = 'none-found'
                if ($c.Count) { $cls = $c[0].Class }
                [pscustomobject]@{ Contexts = $c; Class = $cls; Privileged = [bool]$c.Count; Token = $(if ($c.Count) { $c[0].Tag } else { 'none-found' }); HostToken = $script:TT.Host }
            }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPathLocality {
                $v = "$Path"
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                if ($v.StartsWith($script:TT.Drive)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            Mock Get-TcpkLoadPointSystemRoot { Join-Path $script:TT.Drive 'win' }
            $script:TT.Expand = { param($v) "$v".Replace('%TESTDRIVE%', $script:TT.Drive).Replace('%ProgramData%', (Join-Path $script:TT.Drive 'pd')) }
            Mock Expand-TcpkLoaderEnvString { $x = & $script:TT.Expand $Value; [pscustomobject]@{ Value = $x; Complete = (-not $x.Contains('%')); Unresolved = @() } }
            Mock Resolve-TcpkLoadPointDll {
                $v = & $script:TT.Expand $Value
                $r = [pscustomobject]@{ Status = 'resolved'; Path = $v; IsBare = $false; Detail = '' }
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { $r.Status = 'network'; $r.Detail = 'unc' }
                elseif ($v.IndexOfAny([char[]]@('/', '\')) -lt 0) { $r.Status = 'unresolved'; $r.IsBare = $true; $r.Path = '' }
                elseif ($v.Contains('%')) { $r.Status = 'unresolved'; $r.Detail = 'undefined variable'; $r.Path = '' }
                $r
            }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkConfigDllPaths -Path $tPath)
        }
        if ($Calls) { return , $fx.Asked }
        return $out
    }
    function Get-Line { param($R) "$(@($R | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
    # HKLM\SOFTWARE\Acme names the install folder and the values in -Values.
    function New-Reg {
        param([string]$App, [object[]]$Values = @(), [string]$KeyName = 'Acme', [switch]$Untied)
        $v = @(@{ Name = 'Version'; Kind = 'String'; Value = '1.0' })
        if (-not $Untied) { $v += @{ Name = 'InstallDir'; Kind = 'String'; Value = $App } }
        @{ 'HKLM\SOFTWARE' = @{ Sub = @($KeyName, 'Microsoft') }; "HKLM\SOFTWARE\$KeyName" = @{ Values = @($v + $Values); Sub = @() } }
    }
    function New-NLog {
        param([string[]]$Assembly = @(), [string[]]$Include = @())
        $x = '<?xml version="1.0"?><nlog xmlns="http://www.nlog-project.org/schemas/NLog.xsd"><extensions>'
        foreach ($a in $Assembly) { $x += "<add assemblyFile=`"$a`"/>" }
        $x += '</extensions>'
        foreach ($i in $Include) { $x += "<include file=`"$i`"/>" }
        $x + '<targets/><rules/></nlog>'
    }
}

Describe 'Names of the target' {
    It 'searches the registry for the folder names that are not generic' {
        $t = InModuleScope TCPK { @(Get-TcpkConfigSearchTerms -Root 'C:\Program Files\Acme Corp\Widget\bin') }
        ($t -join ',') | Should -Be 'Acme Corp,Widget'
    }
    It 'matches a key name <Case>: <Want>' -ForEach @(
        @{ Case = 'that holds a term'; Name = 'Acme Corpus Ltd'; Want = $true }
        @{ Case = 'that is a word of a term'; Name = 'Acme'; Want = $true }
        @{ Case = 'that is part of a word of a term'; Name = 'Corp'; Want = $false }
        @{ Case = 'that is short'; Name = 'Acm'; Want = $false }
        @{ Case = 'of another vendor'; Name = 'Contoso'; Want = $false }
    ) {
        InModuleScope TCPK -Parameters @{ n = $Name } { param($n) Test-TcpkConfigKeyName -Name $n -Terms @('Acme Corpus') } | Should -Be $Want
    }
}

Describe 'DLL paths the registry names' {
    It 'reports nothing for a healthy install, whoever runs it' {
        $app = New-CfgApp
        $pf = New-Place 'pf/Common/Acme'
        $pd = New-Place 'pd/Acme/Plugins'
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$pf$(Get-Sep)eng.dll" }, @{ Name = 'PluginDir'; Kind = 'String'; Value = $pd })
        foreach ($c in 'none-found', 'system') {
            @(Invoke-Check -Path $app -Reg $reg -Class $c).Count | Should -Be 0
            @(Invoke-Check -Path $app -Reg $reg -Class $c -Incomplete).Count | Should -Be 0
        }
    }
    It 'a DLL a standard user can create, read by <Class>: <Sev>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Stock = $false; Sev = 'MEDIUM' }
        @{ Class = 'none-found'; Inc = $true; Stock = $false; Sev = 'MEDIUM' }
        @{ Class = 'none-found'; Inc = $false; Stock = $false; Sev = 'LOW' }
        @{ Class = 'none-found'; Inc = $false; Stock = $true; Sev = 'INFO' }
        @{ Class = 'system'; Inc = $false; Stock = $true; Sev = 'MEDIUM' }
    ) {
        $app = New-CfgApp
        $sh = New-Place "shared$($Class.Length)$Inc$Stock"
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" })
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ ([IO.Path]::GetFileName($sh)) = 0x116 } -Class $Class -Incomplete:$Inc -Stock:$Stock)
        Get-Line $r | Should -Be "dllconfig.path-plantable:${Sev}:Inferred"
        $r[0].Evidence | Should -BeLike '*item=dir; state=missing*'
        $r[0].Evidence | Should -BeLike '*source=registry*'
        $r[0].Evidence | Should -BeLike '*named-in=HKLM\SOFTWARE\Acme (64-bit view): Engine*'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $r[0].Dimension | Should -Be 'config-dll-path'
    }
    It 'a DLL a standard user can replace' {
        $app = New-CfgApp
        $sh = New-Place 'shared-rep'
        [IO.File]::WriteAllBytes((Join-Path $sh 'eng.dll'), [byte[]](0x4D, 0x5A))
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = (Join-Path $sh 'eng.dll') })
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'eng.dll' = 0x1301bf } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*item=file; state=replaceable*'
    }
    It 'a key that only matches by name ties nothing' {
        $app = New-CfgApp
        $sh = New-Place 'shared-untied'
        $reg = New-Reg -App $app -Untied -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" })
        @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-untied' = 0x116 } -Class system).Count | Should -Be 0
    }
    It 'an unfinished service wrapper lookup is an incomplete lookup (wrappers <Wrappers>): <Sev>' -ForEach @(
        @{ Wrappers = 'partial'; Sev = 'MEDIUM' }
        @{ Wrappers = 'evaluated'; Sev = 'LOW' }
    ) {
        $app = New-CfgApp
        $sh = New-Place "shared-wrap-$Wrappers"
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" })
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ ([IO.Path]::GetFileName($sh)) = 0x116 } -Wrappers $Wrappers)
        Get-Line $r | Should -Be "dllconfig.path-plantable:${Sev}:Inferred"
        if ($Wrappers -eq 'partial') {
            $r[0].Evidence | Should -BeLike '*loader-host=*,wrappers:partial*'
            $r[0].Evidence | Should -BeLike '*loader-lookup=incomplete*'
        } else {
            $r[0].Evidence | Should -Not -BeLike '*wrappers:*'
            $r[0].Evidence | Should -Not -BeLike '*loader-lookup=incomplete*'
        }
    }
    It 'ties per product: a value of another product of the same vendor is not the target''s' {
        $app = New-CfgApp
        $own = New-Place 'shared-prod-own'
        $other = New-Place 'shared-prod-other'
        $sep = Get-Sep
        $reg = @{ 'HKLM\SOFTWARE' = @{ Sub = @('Acme') }; 'HKLM\SOFTWARE\Acme' = @{ Values = @(); Sub = @('Widget', 'Other') }
            'HKLM\SOFTWARE\Acme\Widget' = @{ Values = @(@{ Name = 'InstallDir'; Kind = 'String'; Value = $app }); Sub = @('Plugins') }
            'HKLM\SOFTWARE\Acme\Widget\Plugins' = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$own${sep}eng.dll" }); Sub = @() }
            'HKLM\SOFTWARE\Acme\Other' = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$other${sep}eng.dll" }); Sub = @() } }
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-prod-own' = 0x116; 'shared-prod-other' = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*named-in=HKLM\SOFTWARE\Acme\Widget\Plugins (64-bit view): Engine*'
    }
    It 'a vendor key that names the target ties its own values, not those of a product subkey that does not' {
        $app = New-CfgApp
        $own = New-Place 'shared-vend-own'
        $other = New-Place 'shared-vend-other'
        $sep = Get-Sep
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$own${sep}eng.dll" })
        $reg['HKLM\SOFTWARE\Acme'].Sub = @('Widget', 'Other')
        $reg['HKLM\SOFTWARE\Acme\Widget'] = @{ Values = @(@{ Name = 'InstallDir'; Kind = 'String'; Value = $app }); Sub = @() }
        $reg['HKLM\SOFTWARE\Acme\Other'] = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$other${sep}eng.dll" }); Sub = @() }
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-vend-own' = 0x116; 'shared-vend-other' = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*named-in=HKLM\SOFTWARE\Acme (64-bit view): Engine*'
    }
    It 'a vendor key that is the only one naming the target ties its subkeys (one product, Acme\Plugins)' {
        $app = New-CfgApp
        $sh = New-Place 'shared-vend-plug'
        $reg = New-Reg -App $app
        $reg['HKLM\SOFTWARE\Acme'].Sub = @('Plugins')
        $reg['HKLM\SOFTWARE\Acme\Plugins'] = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" }); Sub = @() }
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-vend-plug' = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*named-in=HKLM\SOFTWARE\Acme\Plugins (64-bit view): Engine*'
    }
    It 'a product key that names the target ties its subkeys' {
        $app = New-CfgApp
        $sh = New-Place 'shared-prod-sub'
        $reg = @{ 'HKLM\SOFTWARE' = @{ Sub = @('Vendor') }; 'HKLM\SOFTWARE\Vendor' = @{ Values = @(); Sub = @('Acme') }
            'HKLM\SOFTWARE\Vendor\Acme' = @{ Values = @(@{ Name = 'Path'; Kind = 'String'; Value = $app }); Sub = @('Plugins') }
            'HKLM\SOFTWARE\Vendor\Acme\Plugins' = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" }); Sub = @() } }
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-prod-sub' = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*named-in=HKLM\SOFTWARE\Vendor\Acme\Plugins (64-bit view): Engine*'
    }
    It 'a product ties every subkey of it when a value anywhere in it names the target (<Case>)' -ForEach @(
        @{ Case = 'below a vendor key'; Vendor = 'Acme'; Product = 'Widget' }
        @{ Case = 'a product key matched by name'; Vendor = 'Vendor'; Product = 'Acme' }
    ) {
        $app = New-CfgApp
        $sh = New-Place "shared-sib-$Vendor"
        $p = "HKLM\SOFTWARE\$Vendor\$Product"
        # InstallDir in one subkey of the product, the plug-in in another.
        $reg = @{ 'HKLM\SOFTWARE' = @{ Sub = @($Vendor) }; "HKLM\SOFTWARE\$Vendor" = @{ Values = @(); Sub = @($Product) }
            $p = @{ Values = @(@{ Name = 'Version'; Kind = 'String'; Value = '8.0' }); Sub = @('Setup', 'Plugins') }
            "$p\Setup" = @{ Values = @(@{ Name = 'InstallDir'; Kind = 'String'; Value = $app }); Sub = @() }
            "$p\Plugins" = @{ Values = @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" }); Sub = @() } }
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ ([IO.Path]::GetFileName($sh)) = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike "*named-in=$p\Plugins (64-bit view): Engine*"
    }
    It 'finds the product key below the vendor key' {
        $app = New-CfgApp
        $sh = New-Place 'shared-lvl2'
        $reg = @{ 'HKLM\SOFTWARE' = @{ Sub = @('Vendor') }; 'HKLM\SOFTWARE\Vendor' = @{ Values = @(); Sub = @('Acme') }
            'HKLM\SOFTWARE\Vendor\Acme' = @{ Values = @(@{ Name = 'Path'; Kind = 'String'; Value = $app }, @{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" }); Sub = @() } }
        Get-Line @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-lvl2' = 0x116 } -Class system) | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
    }
    It 'a plug-in folder by its value name, and not a folder of another name' {
        $app = New-CfgApp
        $pd = New-Place 'pd2/Acme'
        $plug = Join-Path $pd 'Plugins'
        $reg = New-Reg -App $app -Values @(@{ Name = 'PluginDir'; Kind = 'String'; Value = $plug })
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ Acme = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Dimension | Should -Be 'config-plugin-dir'
        $r[0].Evidence | Should -BeLike "*dir=$plug*"
        $reg = New-Reg -App $app -Values @(@{ Name = 'LogDir'; Kind = 'String'; Value = $plug })
        @(Invoke-Check -Path $app -Reg $reg -Acl @{ Acme = 0x116 } -Class system).Count | Should -Be 0
    }
    It 'leaves out DLLs in the tree and under Windows' {
        $app = New-CfgApp
        $win = New-Place 'win/System32'
        $reg = New-Reg -App $app -Values @(@{ Name = 'A'; Kind = 'String'; Value = (Join-Path $app 'own.dll') }, @{ Name = 'B'; Kind = 'String'; Value = (Join-Path $win 'os.dll') })
        @(Invoke-Check -Path $app -Reg $reg -Acl @{ Acme = 0x116; System32 = 0x116 } -Class system).Count | Should -Be 0
    }
    It 'opens nothing on a share' {
        $app = New-CfgApp
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = '\\srv\share\eng.dll' })
        $r = @(Invoke-Check -Path $app -Reg $reg -Class system)
        Get-Line $r | Should -Be 'dllconfig.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*network*'
        $asked = Invoke-Check -Path $app -Reg $reg -Class system -Calls
        @($asked | Where-Object { $_ -like '*srv*' }).Count | Should -Be 0
    }
    It 'says when a key or a permission was not read' {
        $app = New-CfgApp
        $reg = @{ 'HKLM\SOFTWARE' = @{ Sub = @('Acme') }; 'HKLM\SOFTWARE\Acme' = 'DENY' }
        $r = @(Invoke-Check -Path $app -Reg $reg -Class system)
        Get-Line $r | Should -Be 'dllconfig.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*access denied*'
        $sh = New-Place 'shared-deny'
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" })
        $r = @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-deny' = 'DENY' } -Class system)
        Get-Line $r | Should -Be 'dllconfig.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of*'
    }
    It 'reports nothing off Windows' {
        $app = New-CfgApp
        $sh = New-Place 'shared-off'
        $reg = New-Reg -App $app -Values @(@{ Name = 'Engine'; Kind = 'String'; Value = "$sh$(Get-Sep)eng.dll" })
        @(Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-off' = 0x116 } -Class system -NotWindows).Count | Should -Be 0
        (Invoke-Check -Path $app -Reg $reg -Acl @{ 'shared-off' = 0x116 } -Class system -NotWindows -Calls).Count | Should -Be 0
    }
}

Describe 'DLL paths text configuration names' {
    It 'reads an absolute DLL path from a configuration file of the tree' {
        $null = New-Place 'txtplug'
        $app = New-CfgApp -Files @{ 'conf/settings.json' = "{`n  ""engine"": ""%TESTDRIVE%\\txtplug\\eng.dll""`n}" }
        $r = @(Invoke-Check -Path $app -Acl @{ txtplug = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.path-plantable:MEDIUM:Inferred'
        $r[0].Evidence | Should -BeLike '*source=config-file*'
        $r[0].Evidence | Should -BeLike '*settings.json:2*'
    }
    It 'leaves out <Case>' -ForEach @(
        @{ Case = 'Java agent options'; Name = 'acme.cfg'; Text = '-agentpath:%TESTDRIVE%/txtplug2/agent.dll' }
        @{ Case = '.NET application configuration'; Name = 'Acme.exe.config'; Text = '<x path="%TESTDRIVE%/txtplug2/a.dll"/>' }
        @{ Case = 'a file that is not configuration'; Name = 'notes.txt'; Text = '%TESTDRIVE%/txtplug2/a.dll' }
        @{ Case = 'a commented-out example'; Name = 'acme.ini'; Text = "[engine]`n; Plugin=%TESTDRIVE%/txtplug2/a.dll`n# Plugin=%TESTDRIVE%/txtplug2/b.dll" }
    ) {
        $null = New-Place 'txtplug2'
        $app = New-CfgApp -Files @{ $Name = $Text }
        @(Invoke-Check -Path $app -Acl @{ txtplug2 = 0x116 } -Class system).Count | Should -Be 0
    }
}

Describe 'NLog configuration' {
    It 'reports nothing for a healthy NLog install' {
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'NLog.config' = (New-NLog -Assembly @('NLog.Extra.dll') -Include @('${basedir}/more.config')); 'more.config' = (New-NLog) }
        foreach ($c in 'none-found', 'system') { @(Invoke-Check -Path $app -Class $c -Incomplete).Count | Should -Be 0 }
    }
    It 'an extension assembly a standard user can create, run by <Class>: <Sev>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Stock = $false; Sev = 'HIGH' }
        @{ Class = 'none-found'; Inc = $true; Stock = $false; Sev = 'HIGH' }
        @{ Class = 'none-found'; Inc = $false; Stock = $false; Sev = 'MEDIUM' }
        @{ Class = 'none-found'; Inc = $false; Stock = $true; Sev = 'INFO' }
    ) {
        $null = New-Place 'nlext'
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'NLog.config' = (New-NLog -Assembly @('${environment:TESTDRIVE}/nlext/Acme.Log.dll')) }
        $r = @(Invoke-Check -Path $app -Acl @{ nlext = 0x116 } -Class $Class -Incomplete:$Inc -Stock:$Stock)
        Get-Line $r | Should -Be "dllconfig.assemblyfile-writable:${Sev}:Inferred"
        $r[0].Dimension | Should -Be 'nlog-assembly-write'
        $r[0].Evidence | Should -BeLike '*program=Acme.exe*'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'a configuration file or an included one a standard user can change' {
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'NLog.config' = (New-NLog -Include @('${specialfolder:folder=CommonApplicationData}/AcmeLog/extra.config')) }
        $null = New-Place 'pd'
        $r = @(Invoke-Check -Path $app -Acl @{ pd = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.assemblyfile-writable:HIGH:Inferred'
        $r[0].Dimension | Should -Be 'nlog-config-write'
        $r[0].Evidence | Should -BeLike '*state=missing*'
        $r[0].Evidence | Should -BeLike '*named-in=*NLog.config*'
        $r = @(Invoke-Check -Path $app -Acl @{ 'NLog.config' = 0x1301bf } -Class system)
        Get-Line $r | Should -Be 'dllconfig.assemblyfile-writable:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike '*item=file; state=replaceable*'
    }
    It 'reads <Name> for the programs NLog reads it for' -ForEach @(
        @{ Name = 'NLog.dll.nlog'; Progs = @('Acme.exe', 'Tool.exe') }
        @{ Name = 'Tool.exe.nlog'; Progs = @('Tool.exe') }
        @{ Name = 'Tool.dll.nlog'; Progs = @('Tool.exe') }
        @{ Name = 'Lib.dll.nlog'; Progs = @() }
        @{ Name = 'custom.nlog'; Progs = @() }
    ) {
        $null = New-Place 'nlext3'
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'Tool.exe' = 'MZ'; $Name = (New-NLog -Assembly @('${environment:TESTDRIVE}/nlext3/Acme.Log.dll')) }
        $r = @(Invoke-Check -Path $app -Acl @{ nlext3 = 0x116 } -Class system)
        if (-not $Progs.Count) { $r.Count | Should -Be 0; return }
        Get-Line $r | Should -Be 'dllconfig.assemblyfile-writable:HIGH:Inferred'
        $got = @(("$($r[0].Evidence)" -split '; ' | Where-Object { $_ -like 'program=*' }) -replace '^program=', '' -split ',' | Sort-Object)
        ($got -join ',') | Should -Be ($Progs -join ',')
    }
    It 'reads another *.nlog file when a configuration includes it' {
        $null = New-Place 'nlext4'
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'NLog.config' = (New-NLog -Include @('custom.nlog')); 'custom.nlog' = (New-NLog -Assembly @('${environment:TESTDRIVE}/nlext4/Acme.Log.dll')) }
        $r = @(Invoke-Check -Path $app -Acl @{ nlext4 = 0x116 } -Class system)
        Get-Line $r | Should -Be 'dllconfig.assemblyfile-writable:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike '*named-in=*custom.nlog*'
    }
    It 'reads nothing <Case>' -ForEach @(
        @{ Case = 'without NLog.dll beside the configuration'; Dll = $false; Exe = $true }
        @{ Case = 'without a program beside the configuration'; Dll = $true; Exe = $false }
    ) {
        $f = @{ 'NLog.config' = (New-NLog -Assembly @('${environment:TESTDRIVE}/nlext2/x.dll')) }
        if ($Dll) { $f['NLog.dll'] = 'MZ' }
        $app = New-CfgApp -Files $f -NoExe:(-not $Exe)
        $null = New-Place 'nlext2'
        @(Invoke-Check -Path $app -Acl @{ nlext2 = 0x116 } -Class system).Count | Should -Be 0
    }
    It 'says what it does not resolve: <Case>' -ForEach @(
        @{ Case = 'a wildcard include'; Inc = '${basedir}/conf/*.config'; Want = '*wildcard*' }
        @{ Case = 'a layout renderer'; Inc = '${gdc:item=dir}/x.config'; Want = '*layout renderer*' }
        @{ Case = 'a share'; Inc = '\\srv\share\x.config'; Want = '*not opened (unc)*' }
    ) {
        $app = New-CfgApp -Files @{ 'NLog.dll' = 'MZ'; 'NLog.config' = (New-NLog -Include @($Inc)) }
        $r = @(Invoke-Check -Path $app -Class system)
        Get-Line $r | Should -Be 'dllconfig.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike $Want
    }
}
