#requires -Version 5.1
# Test-TcpkWv2Sideload and its readers (_Wv2Runtime.ps1).
# The programs are written with Mono.Cecil or are empty files. The ACLs, who runs the host, the
# policy values and the environments are stand-ins, so everything runs on any host.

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

    # A managed Acme.exe whose Main calls CoreWebView2Environment.CreateAsync(folder, null, null),
    # or sets CoreWebView2CreationProperties.BrowserExecutableFolder with -Setter. -Folder $null: the
    # folder argument is read from a static field (computed).
    function New-HostExe {
        param([string]$Path, [AllowNull()][string]$Folder, [switch]$Setter)
        $n = [IO.Path]::GetFileNameWithoutExtension($Path)
        $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly((New-Object Mono.Cecil.AssemblyNameDefinition($n, [version]'1.0.0.0')), $n, [Mono.Cecil.ModuleKind]::Console)
        $mod = $asm.MainModule
        $scope = New-Object Mono.Cecil.AssemblyNameReference('Microsoft.Web.WebView2.Core', [version]'1.0.0.0')
        $mod.AssemblyReferences.Add($scope)
        $t = New-Object Mono.Cecil.TypeDefinition('Acme', 'Program', ([Mono.Cecil.TypeAttributes]::Public -bor [Mono.Cecil.TypeAttributes]::Class), $mod.TypeSystem.Object)
        $mod.Types.Add($t)
        $fld = New-Object Mono.Cecil.FieldDefinition('Folder', ([Mono.Cecil.FieldAttributes]::Public -bor [Mono.Cecil.FieldAttributes]::Static), $mod.TypeSystem.String)
        $t.Fields.Add($fld)
        $m = New-Object Mono.Cecil.MethodDefinition('Main', ([Mono.Cecil.MethodAttributes]::Public -bor [Mono.Cecil.MethodAttributes]::Static), $mod.TypeSystem.Void)
        $t.Methods.Add($m)
        $il = $m.Body.GetILProcessor()
        $push = { if ($null -eq $Folder) { $il.Emit([Mono.Cecil.Cil.OpCodes]::Ldsfld, $fld) } else { $il.Emit([Mono.Cecil.Cil.OpCodes]::Ldstr, $Folder) } }
        if ($Setter) {
            $pt = New-Object Mono.Cecil.TypeReference('Microsoft.Web.WebView2.WinForms', 'CoreWebView2CreationProperties', $mod, $scope)
            $mr = New-Object Mono.Cecil.MethodReference('set_BrowserExecutableFolder', $mod.TypeSystem.Void, $pt)
            $mr.HasThis = $true
            $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Ldnull)
            & $push
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Callvirt, $mr)
        } else {
            $et = New-Object Mono.Cecil.TypeReference('Microsoft.Web.WebView2.Core', 'CoreWebView2Environment', $mod, $scope)
            $mr = New-Object Mono.Cecil.MethodReference('CreateAsync', $mod.TypeSystem.Object, $et)
            $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.Object)))
            & $push
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Ldnull)
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Ldnull)
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Call, $mr)
            $il.Emit([Mono.Cecil.Cil.OpCodes]::Pop)
        }
        $il.Emit([Mono.Cecil.Cil.OpCodes]::Ret)
        $asm.Write($Path)
        $asm.Dispose()
    }

    # An application folder: Acme.exe beside WebView2Loader.dll. -Runtime: a shipped runtime in
    # 'rt' (msedgewebview2.exe and EBWebView\x64\EmbeddedBrowserWebView.dll). -Data: the data folder
    # Acme.exe.WebView2\EBWebView. -Folder: Acme.exe is a managed program that passes it as
    # browserExecutableFolder ('' for an empty Acme.exe). -NoMarker: no WebView2Loader.dll.
    $script:No = 0
    function New-App {
        param([switch]$Runtime, [switch]$Data, [AllowNull()][string]$Folder = '', [switch]$Setter, [switch]$NoMarker)
        $script:No++
        $dir = Join-Path $TestDrive "app$($script:No)"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        if ($PSBoundParameters.ContainsKey('Folder') -and ($null -eq $Folder -or $Folder)) { New-HostExe -Path (Join-Path $dir 'Acme.exe') -Folder $Folder -Setter:$Setter }
        else { [IO.File]::WriteAllBytes((Join-Path $dir 'Acme.exe'), [byte[]](0x4D, 0x5A)) }
        if (-not $NoMarker) { [IO.File]::WriteAllBytes((Join-Path $dir 'WebView2Loader.dll'), [byte[]](0x4D, 0x5A)) }
        if ($Runtime) {
            $eb = Join-Path (Join-Path (Join-Path $dir 'rt') 'EBWebView') 'x64'
            New-Item -ItemType Directory -Path $eb -Force | Out-Null
            [IO.File]::WriteAllBytes((Join-Path (Join-Path $dir 'rt') 'msedgewebview2.exe'), [byte[]](0x4D, 0x5A))
            [IO.File]::WriteAllBytes((Join-Path $eb 'EmbeddedBrowserWebView.dll'), [byte[]](0x4D, 0x5A))
        }
        if ($Data) { New-Item -ItemType Directory -Path (Join-Path (Join-Path $dir 'Acme.exe.WebView2') 'EBWebView') -Force | Out-Null }
        return $dir
    }

    # Runs the check with stand-ins.
    #   -Acl     leaf name of a file or directory -> rights of BUILTIN\Users on it, 'DENY' for an ACL
    #            that is not readable, or a list of '<sid> <mask> [io] [oi] [ci]' entries. Anything
    #            else: read and execute (Program Files).
    #   -Class   who runs the host: none-found, system (a service), elevated (a manifest), task
    #   -Incomplete  the list of tasks was not complete
    #   -Policy  HKLM BrowserExecutableFolder values (name -> folder), or 'DENY'; -Split: in two views
    #   -MachineEnv / -ServiceEnv  environment variables; ServiceEnv is that of service AcmeSvc
    #   -Stock   Get-TcpkStockAclNote answers that the grant is the Windows default of the place
    #   -NotWindows  the check runs off Windows
    function Invoke-Check {
        param(
            [string]$Path, [hashtable]$Acl = @{}, [string]$Class = 'none-found', [switch]$Incomplete, $Policy = @{}, [switch]$Split,
            [hashtable]$MachineEnv = @{}, [hashtable]$ServiceEnv = @{}, [switch]$Stock, [switch]$NotWindows, [switch]$Calls
        )
        $fx = @{ Acl = $Acl; Class = $Class; Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' }); Policy = $Policy; Split = [bool]$Split
            M = $MachineEnv; S = $ServiceEnv; Stock = [bool]$Stock; NotWindows = [bool]$NotWindows; Drive = "$TestDrive"; Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            $script:TT.Aces = {
                param($Leaf, $Default)
                $m = $script:TT.Acl[$Leaf]
                if ($null -eq $m) { $m = $Default }
                if ($m -is [int]) { $m = "S-1-5-32-545 $m" }
                return $m
            }
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.NotWindows }
            Mock Get-TcpkFileAceList {
                $script:TT.Asked.Add("$Path")
                $m = & $script:TT.Aces ([IO.Path]::GetFileName("$Path")) 0x1200a9
                if ($m -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @(foreach ($e in @($m)) {
                    $f = "$e".Split(' ')
                    [pscustomobject]@{ Type = 'allow'; Sid = $f[0]; Mask = [int]$f[1]; InheritOnly = ($f -contains 'io'); ObjectInherit = ($f -contains 'oi' -or $f -contains 'io') }
                }) }
            }
            # Get-TcpkInheritedFileWriteGrants reads the rules of the descriptor: the same entries.
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { [CmdletBinding()] param([string]$LiteralPath, [string]$Path) } }
            Mock Get-Acl {
                $script:TT.Asked.Add("$LiteralPath")
                $m = & $script:TT.Aces ([IO.Path]::GetFileName("$LiteralPath")) 'S-1-5-32-545 0x1200a9 oi ci'
                if ($m -eq 'DENY') { throw 'access denied' }
                $rules = @(foreach ($e in @($m)) {
                    $f = "$e".Split(' ')
                    $id = [pscustomobject]@{ Value = $f[0] }
                    $id | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) [pscustomobject]@{ Value = $this.Value } }
                    $fl = 0
                    if ($f -contains 'ci') { $fl = $fl -bor 1 }
                    if ($f -contains 'oi') { $fl = $fl -bor 2 }
                    [pscustomobject]@{ IdentityReference = $id; AccessControlType = 'Allow'; FileSystemRights = [int]$f[1]; InheritanceFlags = $fl }
                })
                [pscustomobject]@{ Sddl = ''; Access = $rules }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @()
                switch ($script:TT.Class) {
                    'elevated' { $c = @(New-TcpkLoaderContext -Kind 'manifest' -Name 'requireAdministrator' -Class 'elevated') }
                    'task' { $c = @(New-TcpkLoaderContext -Kind 'task' -Name '\AcmeTask' -Account 'SYSTEM' -Class 'system') }
                    'none-found' { }
                    'unsure' { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system' -Unsure 'start-type-not-read') }
                    default { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $script:TT.Class) }
                }
                $cls = 'none-found'
                if ($c.Count) { $cls = $c[0].Class }
                [pscustomobject]@{ Contexts = $c; Class = $cls; Privileged = [bool]$c.Count; Token = $(if ($c.Count) { $c[0].Tag } else { 'none-found' }); HostToken = "services:evaluated,tasks:$($script:TT.Tasks),service-dlls:evaluated,com:evaluated" }
            }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            # The real one knows Windows paths only: here the test drive is local and \\ is a share.
            Mock Get-TcpkPathLocality {
                $v = "$Path"
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                if ($v.StartsWith($script:TT.Drive)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            Mock Get-TcpkRegKeyBothViews {
                $pol = $script:TT.Policy
                if ($pol -is [string] -and $pol -eq 'DENY') { return @([pscustomobject]@{ Key = $Key; View = '64'; Ok = $false; Exists = $false; Values = @(); Error = 'access-denied' }) }
                $views = @('both')
                if ($script:TT.Split) { $views = @('64', '32') }
                foreach ($vw in $views) {
                    [pscustomobject]@{ Key = $Key; View = $vw; Ok = $true; Exists = ($pol.Count -gt 0); Error = ''
                        Values = @(foreach ($k in $pol.Keys) { [pscustomobject]@{ Name = $k; Kind = 'String'; Value = $pol[$k] } }) }
                }
            }
            $script:TT.Vars = { param($h, $src) @(foreach ($k in $h.Keys) { [pscustomobject]@{ Name = $k; Value = $h[$k]; RawValue = $h[$k]; Source = $src; Effective = $true } }) }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Machine\Environment'; Vars = @(& $script:TT.Vars $script:TT.M 'machine'); Error = '' } }
            Mock Get-TcpkLoaderEnvironment { [pscustomobject]@{ Ok = $true; Vars = @(& $script:TT.Vars $script:TT.S 'service'); Sources = @(); Persistent = @() } }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkWv2Sideload -Path $tPath)
        }
        if ($Calls) { return , $fx.Asked }
        return $out
    }
}

Describe 'Where the hosts and runtimes are' {
    It 'finds the host beside WebView2Loader.dll and the runtime by msedgewebview2.exe' {
        $dir = New-App -Runtime -Data
        $l = InModuleScope TCPK -Parameters @{ r = $dir } { param($r) Get-TcpkWv2Layout -Root $r }
        @($l.Hosts | ForEach-Object { [IO.Path]::GetFileName($_) }) | Should -Be @('Acme.exe')
        @($l.Runtimes) | Should -Be @((Join-Path $dir 'rt'))
        @($l.DataDirs) | Should -Be @((Join-Path $dir 'Acme.exe.WebView2'))
    }
    It 'does not take an EBWebView folder for a runtime' {
        $dir = New-App -Data
        New-Item -ItemType Directory -Path (Join-Path (Join-Path $dir 'EBWebView') 'x64') -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path (Join-Path (Join-Path $dir 'EBWebView') 'x64') 'EmbeddedBrowserWebView.dll'), [byte[]](0x4D, 0x5A))
        $l = InModuleScope TCPK -Parameters @{ r = $dir } { param($r) Get-TcpkWv2Layout -Root $r }
        @($l.Runtimes).Count | Should -Be 0
        @(Invoke-Check -Path $dir -Acl @{ EBWebView = 0x1301bf; x64 = 0x1301bf; 'EmbeddedBrowserWebView.dll' = 0x1301bf } -Class system | Where-Object { $_.RuleId -ne 'wv2.user-data-writable' }).Count | Should -Be 0
    }
    It 'finds a host that links the static loader when no marker file is there' {
        $dir = New-App -NoMarker
        [IO.File]::WriteAllText((Join-Path $dir 'Acme.exe'), 'MZ....WEBVIEW2_BROWSER_EXECUTABLE_FOLDER....')
        $l = InModuleScope TCPK -Parameters @{ r = $dir } { param($r) Get-TcpkWv2Layout -Root $r }
        @($l.Hosts | ForEach-Object { [IO.Path]::GetFileName($_) }) | Should -Be @('Acme.exe')
    }
    It 'reports nothing for a folder without WebView2, and nothing off Windows' {
        $dir = Join-Path $TestDrive 'plain'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'readme.txt'), 'hello')
        @(Invoke-Check -Path $dir -Class system).Count | Should -Be 0
        @(Invoke-Check -Path (New-App -Runtime) -Acl @{ 'msedgewebview2.exe' = 0x1301bf } -Class system -NotWindows).Count | Should -Be 0
    }
}

Describe 'A runtime shipped in the tree' {
    It 'reports nothing for a healthy install, whoever runs it' {
        foreach ($c in 'none-found', 'system') {
            @(Invoke-Check -Path (New-App -Runtime -Data) -Class $c).Count | Should -Be 0
            @(Invoke-Check -Path (New-App -Runtime -Data) -Class $c -Incomplete).Count | Should -Be 0
        }
    }
    It 'stock ACL of <Case> on the runtime folder: <Want>' -ForEach @(
        @{ Case = 'Program Files'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x1200a9 io', 'S-1-3-0 0x1f01ff io', 'S-1-15-2-1 0x1200a9'); Stock = $false; Want = '' }
        @{ Case = 'the root of C:'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-11 0x4', 'S-1-5-11 0x1301bf io'); Stock = $false; Want = '' }
        @{ Case = 'the profile of a user'; Aces = @('S-1-5-21-1-2-3-1001 0x1f01ff'); Stock = $false; Want = '' }
        # Users may add files there: a lead only, at INFO while nothing privileged runs the host.
        @{ Case = 'a folder in ProgramData'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x116', 'S-1-3-0 0x1f01ff io'); Stock = $true; Want = 'wv2.sideload-surface:INFO' }
    ) {
        $acl = @{ rt = $Aces }
        $r = @(Invoke-Check -Path (New-App -Runtime) -Acl $acl -Stock:$Stock)
        "$(@($r | ForEach-Object { "$($_.RuleId):$($_.Severity)" }) -join ',')" | Should -Be $Want
    }
    It 'a runtime whose files can be replaced, host run by <Class>: <Sev> <Conf>' -ForEach @(
        # The host is tied to the shipped runtime by presence only: no boundary.
        @{ Class = 'system'; Inc = $false; Sev = 'HIGH'; Conf = 'Inferred' }
        @{ Class = 'elevated'; Inc = $false; Sev = 'HIGH'; Conf = 'Inferred' }
        @{ Class = 'none-found'; Inc = $false; Sev = 'MEDIUM'; Conf = 'Confirmed' }
        @{ Class = 'none-found'; Inc = $true; Sev = 'HIGH'; Conf = 'Inferred' }
    ) {
        $dir = New-App -Runtime
        $r = @(Invoke-Check -Path $dir -Acl @{ 'msedgewebview2.exe' = 0x1301bf } -Class $Class -Incomplete:$Inc)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.fixed-version-writable')
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be $Conf
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        ($r[0].Evidence -like '*loader-lookup=incomplete*') | Should -Be $Inc
        $r[0].Evidence | Should -BeLike "item=file; state=replaceable; runtime=$(Join-Path $dir 'rt'); file=*msedgewebview2.exe; *"
        $r[0].Dimension | Should -Be 'wv2-runtime-write'
    }
    It 'measures EmbeddedBrowserWebView.dll as well' {
        $r = @(Invoke-Check -Path (New-App -Runtime) -Acl @{ 'EmbeddedBrowserWebView.dll' = 0x1301bf } -Class none-found)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.fixed-version-writable')
        $r[0].Evidence | Should -BeLike '*file=*EmbeddedBrowserWebView.dll;*'
    }
    It 'grades a folder that only accepts new files apart from one whose files can be replaced, run by <Class>: <Sev>' -ForEach @(
        @{ Class = 'system'; Sev = 'MEDIUM' }
        @{ Class = 'none-found'; Sev = 'LOW' }
    ) {
        $r = @(Invoke-Check -Path (New-App -Runtime) -Acl @{ rt = 0x1200ab } -Class $Class)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.sideload-surface')
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Dimension | Should -Be 'wv2-runtime-add'
        $r[0].Evidence | Should -BeLike 'item=dir; state=folder-accepts-files;*'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'names a runtime ACL it could not read' {
        $r = @(Invoke-Check -Path (New-App -Runtime) -Acl @{ rt = 'DENY'; 'msedgewebview2.exe' = 'DENY' } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.not-evaluated:INFO:Skipped')
        $r[0].Evidence | Should -BeLike '*permissions of*msedgewebview2.exe*'
    }
}

Describe 'A runtime folder configured for the host' -Skip:(-not $script:HasCecil) {
    It 'a browserExecutableFolder literal outside the tree that can be created, host run by <Class>: <Sev> <Conf>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'task'; Inc = $false; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'none-found'; Inc = $false; Sev = 'MEDIUM'; Conf = 'Confirmed'; Boundary = $false }
        @{ Class = 'none-found'; Inc = $true; Sev = 'HIGH'; Conf = 'Inferred'; Boundary = $false }
    ) {
        $ext = Join-Path $TestDrive "ext$Class$Inc"
        New-Item -ItemType Directory -Path $ext -Force | Out-Null
        $rt = Join-Path $ext 'rt'
        $dir = New-App -Folder $rt
        $r = @(Invoke-Check -Path $dir -Acl @{ ([IO.Path]::GetFileName($ext)) = 0x1200af } -Class $Class -Incomplete:$Inc)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.runtime-redirect-plantable')
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be $Conf
        ($r[0].Evidence -like '*boundary=true*') | Should -Be $Boundary
        $r[0].Evidence | Should -BeLike "item=dir; state=missing; runtime=$rt; *creatable-under=$ext; *source=il:Acme.exe; host=Acme.exe;*"
        $r[0].AttributionBasis | Should -Be 'established-code'
    }
    It 'reads the folder given to CoreWebView2CreationProperties.BrowserExecutableFolder' {
        $ext = Join-Path $TestDrive 'extset'
        New-Item -ItemType Directory -Path $ext -Force | Out-Null
        $r = @(Invoke-Check -Path (New-App -Folder (Join-Path $ext 'rt') -Setter) -Acl @{ extset = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Confirmed')
    }
    It 'ties nothing to a folder that is computed' {
        @(Invoke-Check -Path (New-App -Folder $null) -Class system).Count | Should -Be 0
        $r = InModuleScope TCPK -Parameters @{ f = (Join-Path (Join-Path $TestDrive "app$($script:No)") 'Acme.exe') } {
            param($f)
            $o = New-Object 'System.Collections.Generic.List[string]'
            @(Get-TcpkWv2IlFolders -Paths @($f) -Open $o).Count
        }
        $r | Should -Be 0
    }
    It 'a relative literal is taken from the program folder by assumption: no boundary' {
        $dir = New-App -Folder 'rt' -Runtime
        $r = @(Invoke-Check -Path $dir -Acl @{ 'msedgewebview2.exe' = 0x1301bf } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.fixed-version-writable:HIGH:Inferred')
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'an absolute literal that names the shipped runtime ties it for sure' {
        $dir = New-App -Runtime
        New-HostExe -Path (Join-Path $dir 'Acme.exe') -Folder (Join-Path $dir 'rt')
        $r = @(Invoke-Check -Path $dir -Acl @{ 'msedgewebview2.exe' = 0x1301bf } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.fixed-version-writable:HIGH:Confirmed')
        $r[0].Evidence | Should -BeLike '*boundary=true*'
    }
    It 'does not open a folder on a share' {
        $asked = Invoke-Check -Path (New-App -Folder '\\srv\share\rt') -Class system -Calls
        @($asked | Where-Object { $_ -like '*srv*' }).Count | Should -Be 0
        $r = @(Invoke-Check -Path (New-App -Folder '\\srv\share\rt') -Class system)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.not-evaluated')
        $r[0].Evidence | Should -BeLike '*\\srv\share\rt*on a share*'
    }
    # The host assembly of a self-contained folder sorts after hundreds of other files and the
    # framework assemblies. Neither may use up the read before it, and a cut is never silent.
    It 'reads the host assembly after 200 other files in its folder' {
        $ext = Join-Path $TestDrive 'extmany'
        New-Item -ItemType Directory -Path $ext -Force | Out-Null
        $dir = New-App
        foreach ($i in 1..201) { [IO.File]::WriteAllText((Join-Path $dir ('a{0:d3}.json' -f $i)), '{}') }
        New-HostExe -Path (Join-Path $dir 'Zeta.exe') -Folder (Join-Path $ext 'rt')
        $r = @(Invoke-Check -Path $dir -Acl @{ extmany = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Confirmed')
    }
    It 'framework assemblies do not use up the read before the host assembly' {
        $ext = Join-Path $TestDrive 'extfx'
        New-Item -ItemType Directory -Path $ext -Force | Out-Null
        $dir = New-App
        foreach ($i in 1..70) { [IO.File]::WriteAllBytes((Join-Path $dir ('System.Part{0:d3}.dll' -f $i)), [byte[]](0x4D, 0x5A)) }
        New-HostExe -Path (Join-Path $dir 'Zeta.exe') -Folder (Join-Path $ext 'rt')
        $r = @(Invoke-Check -Path $dir -Acl @{ extfx = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Confirmed')
    }
    It 'names the cut when more than 200 programs and libraries are beside the host (201 and Acme.exe)' {
        $dir = New-App
        foreach ($i in 1..201) { [IO.File]::WriteAllBytes((Join-Path $dir ('Part{0:d3}.dll' -f $i)), [byte[]](0x4D, 0x5A)) }
        $r = @(Invoke-Check -Path $dir -Class system)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.not-evaluated')
        $r[0].Evidence | Should -BeLike '*the first 200 of 202 read for browserExecutableFolder*'
    }
}

Describe 'A runtime folder from the policy or the service environment' {
    BeforeAll {
        $script:Ext = Join-Path $TestDrive 'polrt'
        New-Item -ItemType Directory -Path $script:Ext -Force | Out-Null
        $script:Rt = Join-Path $script:Ext 'rt'
    }
    It 'a policy value named after the host, run by <Class>: <Sev> <Conf>' -ForEach @(
        @{ Class = 'system'; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true }
        @{ Class = 'none-found'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Boundary = $false }
    ) {
        $r = @(Invoke-Check -Path (New-App) -Policy @{ 'Acme.exe' = $script:Rt } -Acl @{ polrt = 0x1200af } -Class $Class)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.runtime-redirect-plantable')
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be $Conf
        ($r[0].Evidence -like '*boundary=true*') | Should -Be $Boundary
        $r[0].Evidence | Should -BeLike '*source=policy:Acme.exe*'
    }
    It 'ignores a policy value for another program' {
        @(Invoke-Check -Path (New-App) -Policy @{ 'Other.exe' = $script:Rt; '*' = $script:Rt } -Acl @{ polrt = 0x1200af } -Class system).Count | Should -Be 0
    }
    It 'a policy value in two registry views gives no sure tie' {
        $r = @(Invoke-Check -Path (New-App) -Policy @{ 'Acme.exe' = $script:Rt } -Split -Acl @{ polrt = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Inferred')
    }
    It 'policy text <Case>: <Want>' -ForEach @(
        @{ Case = 'in quotes'; Value = '"{0}"'; Want = 'wv2.runtime-redirect-plantable' }
        @{ Case = 'with a trailing separator'; Value = '{0}/'; Want = 'wv2.runtime-redirect-plantable' }
        @{ Case = 'with a %VAR% in a plain string'; Value = '%ProgramData%\rt'; Want = 'wv2.not-evaluated' }
        @{ Case = 'relative'; Value = 'rt'; Want = 'wv2.not-evaluated' }
    ) {
        $v = $Value -f $script:Rt
        $r = @(Invoke-Check -Path (New-App) -Policy @{ 'Acme.exe' = $v } -Acl @{ polrt = 0x1200af } -Class system)
        "$(@($r | ForEach-Object { $_.RuleId }) -join ',')" | Should -Be $Want
    }
    It 'names a policy key it could not read' {
        $r = @(Invoke-Check -Path (New-App) -Policy 'DENY' -Class system)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.not-evaluated')
        $r[0].Evidence | Should -BeLike '*BrowserExecutableFolder (access-denied)*'
    }
    It 'two different folders for one host give no sure tie' {
        $two = Join-Path $script:Ext 'rt2'
        $r = @(Invoke-Check -Path (New-App) -Policy @{ 'Acme.exe' = $script:Rt } -ServiceEnv @{ WEBVIEW2_BROWSER_EXECUTABLE_FOLDER = $two } -Acl @{ polrt = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Inferred', 'wv2.runtime-redirect-plantable:HIGH:Inferred')
    }
    It 'the environment of the service that runs the host' {
        $r = @(Invoke-Check -Path (New-App) -ServiceEnv @{ WEBVIEW2_BROWSER_EXECUTABLE_FOLDER = $script:Rt } -Acl @{ polrt = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Confirmed')
        $r[0].Evidence | Should -BeLike '*source=service-env:AcmeSvc*boundary=true*'
    }
    It 'the machine environment is host state: INFO' {
        $r = @(Invoke-Check -Path (New-App) -MachineEnv @{ WEBVIEW2_BROWSER_EXECUTABLE_FOLDER = $script:Rt } -Acl @{ polrt = 0x1200af } -Class system)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity)" }) | Should -Be @('wv2.runtime-env-redirect:INFO')
        $r[0].Evidence | Should -BeLike 'scope=machine;*'
        @(Invoke-Check -Path (New-App) -MachineEnv @{ WEBVIEW2_BROWSER_EXECUTABLE_FOLDER = $script:Rt } -Class system).Count | Should -Be 0
    }
}

Describe 'The data folder' {
    It 'a data folder that hands write access to its files down to Users: MEDIUM' {
        $dir = New-App -Data
        $r = @(Invoke-Check -Path $dir -Acl @{ EBWebView = @('S-1-5-32-545 0x1301bf oi ci') })
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.user-data-writable:MEDIUM:Confirmed')
        $r[0].Subject | Should -Be (Join-Path $dir 'Acme.exe.WebView2')
        # Only write grants are measured: the finding does not claim that other users can read.
        $r[0].Description | Should -Not -BeLike '*can read*'
    }
    It 'names data folders past the cap instead of leaving them out silently' {
        $dir = New-App
        foreach ($i in 1..17) { New-Item -ItemType Directory -Path (Join-Path (Join-Path $dir "P$i.exe.WebView2") 'EBWebView') -Force | Out-Null }
        $r = @(Invoke-Check -Path $dir)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.not-evaluated')
        $r[0].Evidence | Should -BeLike '*data folders: 17 found, the first 16 measured*'
    }
    It 'stock ACL of <Case>: nothing' -ForEach @(
        @{ Case = 'Program Files'; Aces = @('S-1-5-32-545 0x1200a9 oi ci', 'S-1-3-0 0x1f01ff oi ci') }
        # ProgramData lets Users create files and folders (container inherit only): the files they
        # do not create are not theirs to write.
        @{ Case = 'a folder in ProgramData'; Aces = @('S-1-5-32-545 0x1200a9 oi ci', 'S-1-5-32-545 0x116 ci', 'S-1-3-0 0x1f01ff oi ci') }
        @{ Case = 'the profile of a user'; Aces = @('S-1-5-21-1-2-3-1001 0x1f01ff oi ci') }
    ) {
        @(Invoke-Check -Path (New-App -Data) -Acl @{ EBWebView = $Aces }).Count | Should -Be 0
    }
    It 'names a data folder ACL it could not read' {
        $r = @(Invoke-Check -Path (New-App -Data) -Acl @{ EBWebView = 'DENY' })
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('wv2.not-evaluated')
    }
    It 'does not look at the profile of the user who runs the scan' {
        $la = Join-Path $TestDrive 'la'
        New-Item -ItemType Directory -Path (Join-Path (Join-Path (Join-Path (Join-Path $la 'Microsoft') 'Edge') 'User Data') 'EBWebView') -Force | Out-Null
        $old = $env:LOCALAPPDATA
        try {
            $env:LOCALAPPDATA = $la
            $asked = Invoke-Check -Path (New-App) -Acl @{ 'User Data' = 0x1301bf } -Calls
        } finally { $env:LOCALAPPDATA = $old }
        @($asked | Where-Object { $_ -like "$la*" }).Count | Should -Be 0
    }
}

Describe 'Grades and readers' {
    It 'a privileged host with a sure tie and a file that can be replaced: HIGH Confirmed boundary' {
        $g = InModuleScope TCPK {
            $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system')
            $s = New-TcpkLoaderSummary -Contexts $c -HostToken 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
            Get-TcpkWv2Grade -Sure $s -All $s -State 'replaceable' -Owned $true
        }
        "$($g.Severity):$($g.Confidence):$($g.Boundary)" | Should -Be 'HIGH:Confirmed:True'
    }
    It 'a context that rests on something not read gives no boundary' {
        $ext = Join-Path $TestDrive 'unsure'
        New-Item -ItemType Directory -Path $ext -Force | Out-Null
        $r = @(Invoke-Check -Path (New-App) -Policy @{ 'Acme.exe' = (Join-Path $ext 'rt') } -Acl @{ unsure = 0x1200af } -Class unsure)
        @($r | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) | Should -Be @('wv2.runtime-redirect-plantable:HIGH:Inferred')
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }
    It 'reads a folder argument only when it is a literal' {
        InModuleScope TCPK {
            Resolve-TcpkWv2Folder -Value '%ProgramFiles%\rt' | ForEach-Object { $_.State } | Should -Be 'unresolved'
            Resolve-TcpkWv2Folder -Value 'rt' | ForEach-Object { $_.State } | Should -Be 'invalid'
            Resolve-TcpkWv2Folder -Value '\rt' -BaseDir 'C:\x' | ForEach-Object { $_.State } | Should -Be 'invalid'
            Resolve-TcpkWv2Folder -Value '' | ForEach-Object { $_.State } | Should -Be 'invalid'
        }
    }
}
