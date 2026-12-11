#requires -Version 5.1
# Test-TcpkPwshModulePath and its readers (_PwshModulePath.ps1, _SearchPlant.ps1).
# Scripts, manifests and module folders are real files in the test drive. The services and tasks,
# their accounts, the ACLs and the environments are stand-ins, so everything runs on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:No = 0
    # <TestDrive>/a<N>/Acme with maint.ps1 holding -Script.
    function New-PsApp {
        param([string]$Script = 'Import-Module AcmeTools')
        $script:No++
        $app = Join-Path (Join-Path $TestDrive "a$($script:No)") 'Acme'
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $app 'maint.ps1'), $Script)
        return $app
    }
    # A module folder <Dir>/<Name> with -Files: relative name -> text. Returns the folder of the module.
    function New-Module {
        param([string]$Dir, [string]$Name = 'AcmeTools', [hashtable]$Files = @{ 'AcmeTools.psm1' = 'function Get-Acme { 1 }' })
        $m = Join-Path $Dir $Name
        foreach ($k in $Files.Keys) {
            $f = Join-Path $m $k
            New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($f)) -Force | Out-Null
            [IO.File]::WriteAllText($f, $Files[$k])
        }
        return $m
    }
    function New-Place {
        param([string]$Name)
        $d = Join-Path $TestDrive $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }
    # The Program Files module folder of Windows PowerShell in the test drive.
    function Get-PfMods { Join-Path (Join-Path (Join-Path $TestDrive 'pf') 'WindowsPowerShell') 'Modules' }
    $script:DefaultPsmp = '%ProgramFiles%\WindowsPowerShell\Modules;%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules'

    # Runs the check with stand-ins.
    #   -Command  the command line of service AcmeSvc (or task \AcmeTask with -Kind task)
    #   -Class    who runs it: system, unsure (a context that is not established), none (no context:
    #             the task runs as whoever is logged on)
    #   -Psmp     the machine PSModulePath; -SvcPsmp the PSModulePath in the service's Environment
    #   -Acl      leaf name -> rights of BUILTIN\Users, 'DENY', or '<sid> <mask> [io]' entries.
    #             Anything else: read and execute.
    #   -Incomplete  the list of tasks was not complete
    #   -NotWindows  the check runs off Windows
    #   -Calls   return the paths whose ACL was asked for instead of the findings
    #   -Unreadable  wildcard of the paths that exist but the scan may not open
    #   -Pe32    wildcard of the programs whose PE header reads 32-bit; every other one reads 64-bit.
    #            Without it no PE header is read by a stand-in.
    #   -Command2  the command line of a second service, AcmeSvc2, run by the same account
    # %ProgramFiles% is <TestDrive>/pf (<TestDrive>/pf86 for a 32-bit process) and %SystemRoot%
    # <TestDrive>/win, where a 32-bit process reads System32 as SysWOW64.
    function Invoke-Check {
        param(
            [string]$Path, [string]$Command, [string]$Kind = 'service', [string]$Class = 'system', [string]$Psmp = $script:DefaultPsmp,
            [string]$SvcPsmp = '', [hashtable]$Acl = @{}, [switch]$Incomplete, [switch]$Stock, [switch]$NotWindows, [switch]$Calls,
            [string]$Account = 'LocalSystem', [switch]$SvcEnvFail, [string]$Unreadable = '', [switch]$SvcEnvString, [string]$Pe32 = '', [string]$Command2 = ''
        )
        $fx = @{ Cmd = $Command; Kind = $Kind; Class = $Class; Psmp = $Psmp; SvcPsmp = $SvcPsmp; Acl = $Acl; Account = $Account; SvcEnvFail = [bool]$SvcEnvFail
            Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' }); Stock = [bool]$Stock; NotWindows = [bool]$NotWindows
            Drive = "$TestDrive"; Asked = (New-Object 'System.Collections.Generic.List[string]'); Unreadable = $Unreadable; SvcEnvString = [bool]$SvcEnvString; Pe32 = $Pe32; Cmd2 = $Command2 }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.NotWindows }
            if ($script:TT.Unreadable) {
                # Called only for a folder Directory.Exists does not see: in the test drive, one that is not there.
                Mock Get-TcpkServiceDllFileState { 'missing' }
                Mock Get-TcpkServiceDllFileState { 'unreadable' } -ParameterFilter { "$Path" -like $script:TT.Unreadable }
            }
            Mock Get-TcpkJavaHostCommands {
                $c = @()
                $name = 'AcmeSvc'; if ($script:TT.Kind -eq 'task') { $name = '\AcmeTask' }
                switch ($script:TT.Class) {
                    'system' { $c = @(New-TcpkLoaderContext -Kind $script:TT.Kind -Name $name -Account $script:TT.Account -Class 'system') }
                    'unsure' { $c = @(New-TcpkLoaderContext -Kind $script:TT.Kind -Name $name -Account 'LocalSystem' -Class 'system' -Unsure 'start-type-not-read') }
                    default { }
                }
                $cmds = @([pscustomobject]@{ Kind = $script:TT.Kind; Name = $name; Image = ''; CommandLine = $script:TT.Cmd; WorkDir = ''; Contexts = $c })
                if ($script:TT.Cmd2) {
                    $c2 = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc2' -Account $script:TT.Account -Class 'system')
                    $cmds += [pscustomobject]@{ Kind = 'service'; Name = 'AcmeSvc2'; Image = ''; CommandLine = $script:TT.Cmd2; WorkDir = ''; Contexts = $c2 }
                }
                [pscustomobject]@{ Services = 'evaluated'; Tasks = $script:TT.Tasks; Commands = $cmds }
            }
            Mock Get-TcpkMachineEnvironment {
                $v = @()
                if ($script:TT.Psmp) { $v = @([pscustomobject]@{ Name = 'PSModulePath'; Value = $script:TT.Psmp; RawValue = $script:TT.Psmp; Effective = $true }) }
                [pscustomobject]@{ Ok = $true; Key = 'HKLM\Machine\Environment'; Vars = $v; Error = '' }
            }
            Mock Get-TcpkServiceEnvironment {
                if ($script:TT.SvcEnvFail) { return [pscustomobject]@{ Ok = $false; Found = $false; Key = 'HKLM\SYSTEM\Services\AcmeSvc'; Vars = @(); Error = 'access denied' } }
                if ($script:TT.SvcEnvString) { return [pscustomobject]@{ Ok = $true; Found = $true; Kind = 'String'; Key = 'HKLM\SYSTEM\Services\AcmeSvc'; Vars = @(); Error = ''; Note = 'Environment value is String, not REG_MULTI_SZ; not parsed' } }
                $v = @()
                if ($script:TT.SvcPsmp) { $v = @([pscustomobject]@{ Name = 'PSModulePath'; Value = $script:TT.SvcPsmp; RawValue = $script:TT.SvcPsmp; Effective = $true }) }
                [pscustomobject]@{ Ok = $true; Found = [bool]$v.Count; Kind = $(if ($v.Count) { 'MultiString' } else { '' }); Key = 'HKLM\SYSTEM\Services\AcmeSvc'; Vars = $v; Error = '' }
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
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPathLocality {
                $v = "$Path"
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                if ($v.StartsWith($script:TT.Drive)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            Mock Get-TcpkLoadPointSystemRoot { Join-Path $script:TT.Drive 'win' }
            Mock Get-TcpkLoaderAccountClass { [pscustomobject]@{ Class = 'system'; Account = "$Name"; Sid = '' } }
            if ($script:TT.Pe32) { Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = -not ("$Path" -like $script:TT.Pe32) } } }
            Mock Get-TcpkLoaderViewDir {
                $w = Join-Path $script:TT.Drive 'win'
                $s32 = Join-Path $w 'System32'
                $d = "$Dir"
                if ($Bitness -eq '32' -and ($d -ieq $s32 -or $d.StartsWith($s32 + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))) { return (Join-Path $w 'SysWOW64') + $d.Substring($s32.Length) }
                $d
            }
            Mock Expand-TcpkLoaderEnvString {
                $pf = 'pf'
                if ($Bitness -eq '32') { $pf = 'pf86' }
                $x = "$Value".Replace('%ProgramFiles%', (Join-Path $script:TT.Drive $pf)).Replace('%SystemRoot%', (Join-Path $script:TT.Drive 'win'))
                if ([IO.Path]::DirectorySeparatorChar -eq '/') { $x = $x.Replace('\', '/') }
                [pscustomobject]@{ Value = $x; Complete = (-not $x.Contains('%')); Unresolved = @() }
            }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkPwshModulePath -Path $tPath)
        }
        if ($Calls) { return , $fx.Asked }
        return $out
    }
    function Get-Line { param($R) "$(@($R | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
    function Get-Psmp { param([string[]]$Dirs) (@($Dirs) + @($script:DefaultPsmp)) -join ';' }
}

Describe 'What a PowerShell command line runs' {
    It '<Case>' -ForEach @(
        @{ Case = '-File with a quoted script'; Cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Acme\maint.ps1"'; Want = 'desktop|file|C:\Program Files\Acme\maint.ps1|' }
        @{ Case = 'abbreviated -f and -ep'; Cmd = 'powershell -nop -ep bypass -f C:\Acme\run.ps1 -x 1'; Want = 'desktop|file|C:\Acme\run.ps1|' }
        @{ Case = '-Command'; Cmd = 'powershell.exe -c "Import-Module AcmeTools; Invoke-Acme"'; Want = 'desktop|command||Import-Module AcmeTools; Invoke-Acme' }
        @{ Case = 'powershell run by cmd /c'; Cmd = 'cmd.exe /c "powershell -NoLogo -File C:\Acme\run.ps1"'; Want = 'desktop|file|C:\Acme\run.ps1|' }
        @{ Case = 'pwsh with a script and no parameter'; Cmd = '"C:\Program Files\PowerShell\7\pwsh.exe" C:\Acme\run.ps1'; Want = 'core|file|C:\Acme\run.ps1|' }
        @{ Case = 'powershell with text and no parameter'; Cmd = 'powershell.exe Get-Date'; Want = 'desktop|command||Get-Date' }
        @{ Case = '-File without a script'; Cmd = 'powershell.exe -File'; Want = 'desktop|file||' }
        @{ Case = 'another program'; Cmd = 'C:\Acme\acme.exe -File x.ps1'; Want = '' }
    ) {
        $p = InModuleScope TCPK -Parameters @{ c = $Cmd } { param($c) Get-TcpkPwshCommandParts -CommandLine $c }
        if (-not $Want) { $p | Should -BeNullOrEmpty; return }
        "$($p.Edition)|$($p.Mode)|$($p.Script)|$($p.Text)" | Should -Be $Want
        if ($Case -like '*without a script*') { $p.Problem | Should -Be '-File without a script' }
    }
    It 'decodes -EncodedCommand' {
        $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Import-Module Foo'))
        foreach ($sw in '-enc', '-e', '-EncodedCommand', '-ec') {
            $p = InModuleScope TCPK -Parameters @{ c = "powershell.exe -w hidden $sw $b" } { param($c) Get-TcpkPwshCommandParts -CommandLine $c }
            $p.Text | Should -Be 'Import-Module Foo'
        }
    }
}

Describe 'What a script imports' {
    It 'reads every kind of import without loading anything' {
        $t = "#Requires -Modules ReqMod`nusing module UsingMod`nusing assembly C:\Acme\x.dll`nImport-Module -Name AcmeTools -Force`nipmo Two, Three`nImport-Module (`$name)`n& 'C:\Acme\other.ps1'"
        $r = InModuleScope TCPK -Parameters @{ t = $t } { param($t) Get-TcpkPwshImports -Text $t }
        $r.Ok | Should -BeTrue
        "$(@($r.Imports | ForEach-Object { "$($_.How):$($_.Name)" }) -join ',')" | Should -Be 'requires:ReqMod,using:UsingMod,using-assembly:C:\Acme\x.dll,import-module:AcmeTools,import-module:Two,import-module:Three'
        $r.Computed | Should -Be 1
        $r.Scripts | Should -Be @('C:\Acme\other.ps1')
    }
    It 'counts a change of PSModulePath: <Case>' -ForEach @(
        @{ Case = 'assignment'; T = '$env:PSModulePath += ";C:\x"' }
        @{ Case = 'SetEnvironmentVariable'; T = "[Environment]::SetEnvironmentVariable('PSModulePath', 'C:\x', 'Process')" }
        @{ Case = 'Set-Item'; T = 'Set-Item env:PSModulePath C:\x' }
    ) {
        (InModuleScope TCPK -Parameters @{ t = $T } { param($t) Get-TcpkPwshImports -Text $t }).SetsModulePath | Should -Be 1
    }
    It 'reads using module in a script with Windows line ends, without resolving the module' {
        $t = "using module NoSuchModuleXyz`r`nusing assembly C:\Acme\x.dll`r`nImport-Module AcmeTools`r`n"
        $r = InModuleScope TCPK -Parameters @{ t = $t } { param($t) Get-TcpkPwshImports -Text $t }
        $r.Ok | Should -BeTrue
        "$(@($r.Imports | ForEach-Object { "$($_.How):$($_.Name)" }) -join ',')" | Should -Be 'using:NoSuchModuleXyz,using-assembly:C:\Acme\x.dll,import-module:AcmeTools'
    }
    It 'counts a script run by a path that is not in the text: <Case>' -ForEach @(
        @{ Case = 'dot-sourced'; T = '. "$PSScriptRoot\env.ps1"'; N = 1 }
        @{ Case = 'call operator'; T = '& (Join-Path $PSScriptRoot ''env.ps1'')'; N = 1 }
        @{ Case = 'a program, not a script'; T = '& $exe /quiet'; N = 0 }
        @{ Case = 'a script block'; T = '. { Get-Date }'; N = 0 }
    ) {
        (InModuleScope TCPK -Parameters @{ t = $T } { param($t) Get-TcpkPwshImports -Text $t }).HiddenScripts | Should -Be $N
    }
    It 'a script that does not parse does not run' {
        (InModuleScope TCPK { Get-TcpkPwshImports -Text 'Import-Module Foo; if (' }).Ok | Should -BeFalse
    }
    It 'reads the files a manifest loads' {
        $m = New-Module -Dir (New-Place 'mf') -Files @{ 'AcmeTools.psd1' = "using module NoSuchModuleXyz`n@{ RootModule = 'AcmeTools.psm1'; RequiredAssemblies = @('lib\Acme.dll', 'System.Drawing'); NestedModules = @(`$x) }" }
        $r = InModuleScope TCPK -Parameters @{ e = (Join-Path $m 'AcmeTools.psd1') } { param($e) Get-TcpkPwshModuleFiles -Entry $e }
        $r.Ok | Should -BeTrue
        @($r.Files | ForEach-Object { [IO.Path]::GetFileName($_) }) | Should -Be @('AcmeTools.psd1', 'AcmeTools.psm1', 'Acme.dll')
        $r.Computed | Should -Be 1
    }
}

Describe 'Modules a privileged PowerShell command imports by name' {
    It 'reports nothing for a healthy install' {
        $app = New-PsApp
        $null = New-Module -Dir (Get-PfMods)
        $cmd = "powershell.exe -NoProfile -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd).Count | Should -Be 0
        @(Invoke-Check -Path $app -Command $cmd -Incomplete | Where-Object { $_.RuleId -ne 'pwsh.module-not-evaluated' }).Count | Should -Be 0
    }
    It 'a PSModulePath folder searched before the module, for <Case>: <Sev> <Conf>' -ForEach @(
        @{ Case = 'a SYSTEM service'; Class = 'system'; Svc = $false; Sets = $false; Sev = 'HIGH'; Conf = 'Confirmed' }
        @{ Case = 'a service in its own Environment value'; Class = 'system'; Svc = $true; Sets = $false; Sev = 'HIGH'; Conf = 'Confirmed' }
        @{ Case = 'a context that is not established'; Class = 'unsure'; Svc = $false; Sets = $false; Sev = 'HIGH'; Conf = 'Inferred' }
        @{ Case = 'a script that changes PSModulePath'; Class = 'system'; Svc = $false; Sets = $true; Sev = 'HIGH'; Conf = 'Inferred' }
    ) {
        $s = 'Import-Module AcmeTools'
        if ($Sets) { $s = "`$env:PSModulePath = `$env:PSModulePath`n$s" }
        $app = New-PsApp -Script $s
        $null = New-Module -Dir (Get-PfMods)
        $pm = New-Place "plantmods$($Case.Length)"
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $acl = @{ ([IO.Path]::GetFileName($pm)) = 0x116 }
        if ($Svc) { $r = @(Invoke-Check -Path $app -Command $cmd -Class $Class -SvcPsmp (Get-Psmp $pm) -Acl $acl) }
        else { $r = @(Invoke-Check -Path $app -Command $cmd -Class $Class -Psmp (Get-Psmp $pm) -Acl $acl) }
        Get-Line $r | Should -Be "pwsh.module-path-plant:${Sev}:$Conf"
        $r[0].Dimension | Should -Be 'pwsh-module-plant'
        $r[0].Subject | Should -Be $pm
        $r[0].Evidence | Should -BeLike '*module=AcmeTools*'
        $r[0].Evidence | Should -BeLike '*consumer=service:AcmeSvc*'
        # powershell.exe by a bare name: the program is not read, 64-bit is taken.
        $r[0].Evidence | Should -BeLike '*host-bitness=assumed-64*'
        if ($Conf -eq 'Confirmed') { $r[0].Evidence | Should -BeLike '*boundary=true*' } else { $r[0].Evidence | Should -Not -BeLike '*boundary=true*' }
    }
    It 'is a lead when <Case>' -ForEach @(
        @{ Case = 'the script imports a module by a name that is not in its text'; S = "Import-Module AcmeTools`nImport-Module `$n"; Acct = 'LocalSystem'; Fail = $false }
        @{ Case = 'the Environment value of the service was not read'; S = 'Import-Module AcmeTools'; Acct = 'LocalSystem'; Fail = $true }
        @{ Case = 'the Environment value of the service is not a multi-string'; S = 'Import-Module AcmeTools'; Acct = 'LocalSystem'; Fail = $false; Str = $true }
        @{ Case = 'the profile folder of the account is not known'; S = 'Import-Module AcmeTools'; Acct = '.\AcmeSvcUser'; Fail = $false }
    ) {
        $app = New-PsApp -Script $S
        $null = New-Module -Dir (Get-PfMods)
        $pm = New-Place "plantmods-lead$($Case.Length)"
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ ([IO.Path]::GetFileName($pm)) = 0x116 } -Account $Acct -SvcEnvFail:$Fail -SvcEnvString:([bool]$Str) | Where-Object { $_.RuleId -ne 'pwsh.module-not-evaluated' })
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $r[0].Description | Should -BeLike '*This is a lead:*'
    }
    It 'takes an assembly by name from the global assembly cache, not from a folder' {
        $app = New-PsApp -Script "using assembly System.Windows.Forms`n[System.Windows.Forms.Form]::new()"
        $pm = New-Place 'plantmods-gac'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Psmp "$($script:DefaultPsmp);$pm" -Acl @{ 'plantmods-gac' = 0x116 }).Count | Should -Be 0
    }
    It 'ties nothing that is not the target''s' {
        $app = New-PsApp
        $other = New-PsApp
        $pm = New-Place 'plantmods-untied'
        $cmd = "powershell.exe -File `"$other$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-untied' = 0x116 }).Count | Should -Be 0
    }
    It 'ties nothing whose folder only starts with the name of the target folder' {
        $app = New-PsApp
        $other = "${app}Tools"
        New-Item -ItemType Directory -Path $other -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $other 'maint.ps1'), 'Import-Module AcmeTools')
        $pm = New-Place 'plantmods-prefix'
        $cmd = "powershell.exe -File `"$other$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-prefix' = 0x116 }).Count | Should -Be 0
    }
    It 'a folder before the plant that holds something the scan may not read makes it a lead' {
        $app = New-PsApp
        $null = New-Module -Dir (Get-PfMods)
        $pm = New-Place 'plantmods-unlisted'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $acl = @{ 'plantmods-unlisted' = 0x116 }
        Get-Line @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl $acl) | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        # The profile folder of LocalSystem holds a folder of that name that an audit that is not
        # elevated may not open: the module may be there, before the plant.
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl $acl -Unreadable '*systemprofile*AcmeTools')
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred,pwsh.module-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $r[1].Evidence | Should -BeLike '*AcmeTools not listed*'
    }
    It 'a module folder imported by path that the scan may not open is not evaluated, and the check goes on' {
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = New-PsApp -Script "Import-Module '$((Join-Path $TestDrive 'lockedmods'))${sep}AcmeTools'"
        $cmd = "powershell.exe -File `"$app${sep}maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Unreadable '*lockedmods*AcmeTools')
        Get-Line $r | Should -Be 'pwsh.module-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*AcmeTools not listed*'
    }
    It 'reads the scripts a script runs, and is a lead when one is run by a path that is not in the text' {
        $sep = [IO.Path]::DirectorySeparatorChar
        $null = New-Module -Dir (Get-PfMods)
        $pm = New-Place 'plantmods-nested'
        $acl = @{ 'plantmods-nested' = 0x116 }
        $app = New-PsApp -Script "Import-Module AcmeTools"
        $cmd = "powershell.exe -File `"$app${sep}maint.ps1`""
        Get-Line @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl $acl) | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        # maint.ps1 runs env.ps1, which changes PSModulePath.
        [IO.File]::WriteAllText((Join-Path $app 'env.ps1'), '$env:PSModulePath = "C:\x;" + $env:PSModulePath')
        [IO.File]::WriteAllText((Join-Path $app 'maint.ps1'), "& '$app${sep}env.ps1'`nImport-Module AcmeTools")
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl $acl)
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred'
        $r[0].Description | Should -BeLike '*changes PSModulePath*'
        # maint.ps1 dot-sources a script whose path is not in its text.
        [IO.File]::WriteAllText((Join-Path $app 'maint.ps1'), ". `"`$PSScriptRoot${sep}env.ps1`"`nImport-Module AcmeTools")
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl $acl)
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred,pwsh.module-not-evaluated:INFO:Skipped'
        $r[1].Evidence | Should -BeLike '*by a path that is not in the text*'
    }
    It 'reads using module in a script with Windows line ends' {
        $app = New-PsApp -Script "using module AcmeTools`r`nGet-Acme`r`n"
        $null = New-Module -Dir (Get-PfMods) -Files @{ 'AcmeTools.psm1' = 'function Get-Acme { 1 }' }
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Acl @{ 'AcmeTools.psm1' = 0x1301bf })
        Get-Line $r | Should -Be 'pwsh.module-file-replaceable:HIGH:Confirmed'
        $r[0].Evidence | Should -BeLike '*import=using*'
    }
    It 'gives nothing to a task that runs as whoever is logged on' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-user'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Kind task -Class none -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-user' = 0x116 }).Count | Should -Be 0
    }
    It 'stops at the first folder that holds the module' {
        $app = New-PsApp
        $first = New-Place 'firstmods'
        $null = New-Module -Dir $first
        $pm = New-Place 'plantmods-late'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp @($first, $pm)) -Acl @{ 'plantmods-late' = 0x116 }).Count | Should -Be 0
    }
    It 'a file of the module that is found, by <Case>' -ForEach @(
        @{ Case = 'Import-Module'; S = 'Import-Module AcmeTools' }
        @{ Case = 'using module, which is not loaded while the script is read'; S = "using module AcmeTools`nGet-Acme" }
        @{ Case = '#Requires'; S = "#Requires -Modules AcmeTools`nGet-Acme" }
    ) {
        $app = New-PsApp -Script $S
        $null = New-Module -Dir (Get-PfMods) -Files @{ 'AcmeTools.psd1' = "@{ RootModule = 'AcmeTools.psm1'; RequiredAssemblies = @('lib\Acme.dll') }"; 'AcmeTools.psm1' = ''; 'lib/Acme.dll' = 'MZ' }
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Acl @{ 'Acme.dll' = 0x1301bf })
        Get-Line $r | Should -Be 'pwsh.module-file-replaceable:HIGH:Confirmed'
        $r[0].Subject | Should -BeLike '*Acme.dll'
        $r[0].Evidence | Should -BeLike '*item=file; state=replaceable*'
    }
    It 'a module folder that takes a new version folder is a lead' {
        $app = New-PsApp
        $null = New-Module -Dir (Get-PfMods)
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Acl @{ AcmeTools = 0x116 })
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred'
        $r[0].Dimension | Should -Be 'pwsh-module-holder-plant'
    }
    It 'a folder before the Windows modules, for commands that are auto-loaded, is a lead' {
        $app = New-PsApp -Script 'Get-AcmeThing'
        $pm = New-Place 'plantmods-auto'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-auto' = 0x116 })
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred'
        $r[0].Dimension | Should -Be 'pwsh-module-autoload'
        # After the Windows module folders it is not searched first.
        @(Invoke-Check -Path $app -Command $cmd -Psmp "$($script:DefaultPsmp);$pm" -Acl @{ 'plantmods-auto' = 0x116 }).Count | Should -Be 0
    }
    It 'reads an inline command and a script run by cmd /c' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-inline'
        $null = New-Module -Dir (Get-PfMods)
        $sep = [IO.Path]::DirectorySeparatorChar
        foreach ($cmd in @("cmd.exe /c `"powershell -nop -f $app${sep}maint.ps1`"", "powershell.exe -c `"Import-Module AcmeTools; & '$app${sep}maint.ps1'`"")) {
            Get-Line @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-inline' = 0x116 }) | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        }
    }
    It 'opens nothing on a share, and a plant after it is a lead' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-share'
        $null = New-Module -Dir (Get-PfMods)
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp @('\\srv\mods', $pm)) -Acl @{ 'plantmods-share' = 0x116 })
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Inferred,pwsh.module-not-evaluated:INFO:Skipped'
        $r[1].Evidence | Should -BeLike '*srv*not a local absolute path*'
        $asked = Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp @('\\srv\mods', $pm)) -Calls
        @($asked | Where-Object { $_ -like '*srv*' }).Count | Should -Be 0
    }
    It 'says what was not read' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-deny'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-deny' = 'DENY' })
        Get-Line $r | Should -Be 'pwsh.module-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of*'
        $r = @(Invoke-Check -Path $app -Command "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)gone.ps1`"")
        Get-Line $r | Should -Be 'pwsh.module-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*does not exist*'
    }
    It 'grades a Windows default grant like any other for a privileged command' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-stock'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        Get-Line @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-stock' = 0x116 } -Stock) | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
    }
    It 'reports nothing off Windows' {
        $app = New-PsApp
        $pm = New-Place 'plantmods-off'
        $cmd = "powershell.exe -File `"$app$([IO.Path]::DirectorySeparatorChar)maint.ps1`""
        @(Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -Acl @{ 'plantmods-off' = 0x116 } -NotWindows).Count | Should -Be 0
        (Invoke-Check -Path $app -Command $cmd -Psmp (Get-Psmp $pm) -NotWindows -Calls).Count | Should -Be 0
    }
}

# Its own test drive: the other tests install the module in the Program Files folder.
Describe 'The bitness of the PowerShell program' {
    It 'a 32-bit PowerShell searches the Program Files (x86) module folder, before the System32 one' {
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = New-PsApp
        $wps32 = New-Place (Join-Path (Join-Path (Join-Path 'win' 'SysWOW64') 'WindowsPowerShell') 'v1.0')
        [IO.File]::WriteAllBytes((Join-Path $wps32 'powershell.exe'), [byte[]](0x4D, 0x5A))
        # Windows has the module in both module folders of Windows PowerShell.
        foreach ($s in 'system32', 'SysWOW64') { $null = New-Module -Dir (Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $TestDrive 'win') $s) 'WindowsPowerShell') 'v1.0') 'Modules') }
        $null = New-Place 'pf86'
        $cmd = "`"$wps32${sep}powershell.exe`" -NoProfile -File `"$app${sep}maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Acl @{ pf86 = 0x116 } -Pe32 '*SysWOW64*')
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        $r[0].Subject | Should -Be (Join-Path (Join-Path (Join-Path $TestDrive 'pf86') 'WindowsPowerShell') 'Modules')
        $r[0].Evidence | Should -BeLike '*host-bitness=32*'
        # The same folder for a program that reads 64-bit is not searched: nothing.
        @(Invoke-Check -Path $app -Command $cmd -Acl @{ pf86 = 0x116 } -Pe32 '*no-such-program*').Count | Should -Be 0
    }
    It 'reads the bitness of the PowerShell program only from a local file' {
        InModuleScope TCPK -Parameters @{ d = "$TestDrive" } {
            param($d)
            Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = $false } }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPathLocality {
                if ("$Path".StartsWith($d)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'unc'; IsNetwork = $true }
            }
            Get-TcpkPwshHostBitness -Image 'powershell.exe' | Should -Be ''
            Get-TcpkPwshHostBitness -Image '\\srv\share\powershell.exe' | Should -Be ''
            Get-TcpkPwshHostBitness -Image '/mnt/share/powershell.exe' | Should -Be ''
            Should -Invoke Read-TcpkPe -Times 0 -Exactly
            Get-TcpkPwshHostBitness -Image (Join-Path $d 'powershell.exe') | Should -Be '32'
        }
    }
}

Describe 'The bitness of a PowerShell program named with a variable' {
    It 'a <Kind> that runs %SystemRoot%\SysWOW64\...\powershell.exe searches the Program Files (x86) module folder' -ForEach @(
        @{ Kind = 'service' }
        @{ Kind = 'task' }
    ) {
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = New-PsApp
        $wps32 = New-Place (Join-Path (Join-Path (Join-Path 'win' 'SysWOW64') 'WindowsPowerShell') 'v1.0')
        [IO.File]::WriteAllBytes((Join-Path $wps32 'powershell.exe'), [byte[]](0x4D, 0x5A))
        foreach ($s in 'system32', 'SysWOW64') { $null = New-Module -Dir (Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $TestDrive 'win') $s) 'WindowsPowerShell') 'v1.0') 'Modules') }
        $null = New-Place 'pf86'
        $cmd = "`"%SystemRoot%${sep}SysWOW64${sep}WindowsPowerShell${sep}v1.0${sep}powershell.exe`" -NoProfile -File `"$app${sep}maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Kind $Kind -Acl @{ pf86 = 0x116 } -Pe32 '*SysWOW64*')
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        $r[0].Subject | Should -Be (Join-Path (Join-Path (Join-Path $TestDrive 'pf86') 'WindowsPowerShell') 'Modules')
        $r[0].Evidence | Should -BeLike '*host-bitness=32*'
    }
}

Describe 'A 32-bit PowerShell finds the module in the SysWOW64 module folder' {
    It 'a writable PSModulePath folder after the System32 module entry, <Case>' -ForEach @(
        @{ Case = '32-bit PowerShell: the module is found first, nothing'; Dir = 'SysWOW64'; Count = 0 }
        @{ Case = '64-bit PowerShell: no module before it, a plant'; Dir = 'System32'; Count = 1 }
    ) {
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = New-PsApp
        foreach ($s in 'System32', 'SysWOW64') {
            $d = New-Place (Join-Path (Join-Path (Join-Path 'win' $s) 'WindowsPowerShell') 'v1.0')
            [IO.File]::WriteAllBytes((Join-Path $d 'powershell.exe'), [byte[]](0x4D, 0x5A))
        }
        # The module is only in the module folder of the 32-bit Windows PowerShell.
        $null = New-Module -Dir (Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $TestDrive 'win') 'SysWOW64') 'WindowsPowerShell') 'v1.0') 'Modules')
        $w = New-Place 'late-mods'
        $exe = Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $TestDrive 'win') $Dir) 'WindowsPowerShell') 'v1.0') 'powershell.exe'
        $cmd = "`"$exe`" -NoProfile -File `"$app${sep}maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd -Psmp ($script:DefaultPsmp + ';' + $w) -Acl @{ 'late-mods' = 0x116 } -Pe32 '*SysWOW64*')
        $r.Count | Should -Be $Count
        if ($Count) {
            Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
            $r[0].Subject | Should -Be $w
            $r[0].Evidence | Should -BeLike '*host-bitness=64*'
        }
    }
}

Describe 'A finding shared by PowerShell programs of different bitness' {
    It 'names the bitness of each program that searches the folder' {
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = New-PsApp
        $wps32 = New-Place (Join-Path (Join-Path (Join-Path 'win' 'SysWOW64') 'WindowsPowerShell') 'v1.0')
        [IO.File]::WriteAllBytes((Join-Path $wps32 'powershell.exe'), [byte[]](0x4D, 0x5A))
        $w = New-Place 'shared-mods'
        $cmd32 = "`"$wps32${sep}powershell.exe`" -NoProfile -File `"$app${sep}maint.ps1`""
        $cmd64 = "powershell.exe -NoProfile -File `"$app${sep}maint.ps1`""
        $r = @(Invoke-Check -Path $app -Command $cmd32 -Command2 $cmd64 -Psmp ($w + ';' + $script:DefaultPsmp) -Acl @{ 'shared-mods' = 0x116 } -Pe32 '*SysWOW64*')
        Get-Line $r | Should -Be 'pwsh.module-path-plant:HIGH:Confirmed'
        $r[0].Subject | Should -Be $w
        $r[0].Evidence | Should -BeLike '*consumer=service:AcmeSvc,service:AcmeSvc2*'
        $r[0].Evidence | Should -BeLike '*host-bitness=32,assumed-64;*'
    }
}
