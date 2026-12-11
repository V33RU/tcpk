#requires -Version 5.1
# The tables of a Windows Installer package (_Msi.ps1) and Test-TcpkMsiCustomActions. No package is opened:
# the reader is replaced by rows written here. The host is the model of TaskDllTargets.Tests.ps1.

BeforeAll {
    $script:Psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $script:Psd1 -Force
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) 'TaskDllTargets.Tests.ps1'), [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-LaunchHost' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    # A package as the reader returns it.
    #   -Actions  @(name, type, source, target[, condition[, sequence number]]); sequence 0 is not in the
    #             table. Without a number the rows are in the order given, from 1000
    function New-Msi([object[]]$Actions, [hashtable]$Props = @{}, [int]$WordCount = 2, [object[]]$Dirs = @(), [object[]]$Comps = @(), [object[]]$Files = @()) {
        $rows = { param($x) $l = New-Object 'System.Collections.Generic.List[string[]]'; foreach ($r in $x) { $l.Add([string[]]@($r)) }; , $l }
        $seq = @(); $i = 1000
        foreach ($a in $Actions) {
            $i++
            $n = $i; if (@($a).Count -gt 5) { $n = $a[5] }
            $c = ''; if (@($a).Count -gt 4) { $c = $a[4] }
            if ($n) { $seq += , @($a[0], $c, "$n") }
        }
        $t = @{ CustomAction = (& $rows @($Actions | ForEach-Object { , @("$($_[0])", "$($_[1])", "$($_[2])", "$($_[3])") })); InstallExecuteSequence = (& $rows $seq)
            Property = (& $rows @($Props.Keys | ForEach-Object { , @($_, $Props[$_]) })); Directory = (& $rows $Dirs); Component = (& $rows $Comps); File = (& $rows $Files) }
        [pscustomobject]@{ Ok = $true; Error = ''; Tables = $t; Capped = $false; WordCount = $WordCount }
    }
    # Runs the check on one package below C:\Pkg.
    function Invoke-Chk($Msi, [hashtable]$H = @{}, [object[]]$Files = @('C:\Pkg\a.msi')) {
        $H['Msi'] = $Msi
        @(Invoke-LaunchHost -H $H -Arg @($Msi, $Files) -Block {
            param($msi, $files)
            $script:TT.Msi = $msi; $script:TT.Found = $files
            Mock Get-TcpkChildItemSafe { foreach ($f in $script:TT.Found) { [pscustomobject]@{ FullName = $f; Name = (Get-TcpkWinPathLeaf $f); Extension = $f.Substring($f.LastIndexOf('.')) } } }
            Mock Read-TcpkMsiDatabase { $script:TT.Opened.Add($Path); $script:TT.Msi }
            Mock Get-ItemProperty { throw 'no policy' }
            Mock Get-TcpkMachinePathPlantDirs { }
            Test-TcpkMsiCustomActions -Path 'C:\Pkg'
        })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('msi.custom-action', '').TrimStart('.', '-') + ":$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    $script:List = 'system-list:INFO:Confirmed'
    $script:Policy = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'
    $script:Secure = @{ SecureCustomProperties = 'OTHER;CMD' }
}

Describe 'The Type column' {
    # The numbers are those of the CustomAction table documentation.
    It '<Case> (<T>) is <Want>' -ForEach @(
        @{ Case = 'DLL in the Binary table, immediate'; T = 1; Want = 'dll/binary/immediate/False' }
        @{ Case = 'deferred, as the user'; T = 0x401; Want = 'dll/binary/deferred/False' }
        @{ Case = 'deferred, system context'; T = 0xC01; Want = 'dll/binary/deferred/True' }
        @{ Case = 'the same with a 64-bit script bit'; T = 0x1C05; Want = 'script/binary/deferred/True' }
        @{ Case = 'the same with a hidden target'; T = 0x2C01; Want = 'dll/binary/deferred/True' }
        @{ Case = 'the same with Terminal Server awareness'; T = 0x4C01; Want = 'dll/binary/deferred/True' }
        @{ Case = 'rollback, system context'; T = 0xD01; Want = 'dll/binary/rollback/True' }
        @{ Case = 'commit, system context'; T = 0xE02; Want = 'exe/binary/commit/True' }
        @{ Case = 'NoImpersonate without InScript'; T = 0x801; Want = 'dll/binary/immediate/False' }
        @{ Case = 'first-sequence option, no rollback'; T = 0x101; Want = 'dll/binary/immediate/False' }
        @{ Case = '64-bit script bit on an immediate action'; T = 0x1801; Want = 'dll/binary/immediate/False' }
        @{ Case = 'hidden target on an immediate action'; T = 0x2801; Want = 'dll/binary/immediate/False' }
        @{ Case = 'type 18 with the bits'; T = (18 + 0xC00); Want = 'exe/file/deferred/True' }
        @{ Case = 'type 34 with the bits'; T = (34 + 0xC00); Want = 'exe/directory/deferred/True' }
        @{ Case = 'type 50 with the bits'; T = (50 + 0xC00); Want = 'exe/property/deferred/True' }
        @{ Case = 'type 38 with the bits'; T = (38 + 0xC00); Want = 'script/inline/deferred/True' }
        @{ Case = 'type 54 with the bits'; T = (54 + 0xC00); Want = 'script/property/deferred/True' }
        @{ Case = 'set a property (51)'; T = 51; Want = 'text/property/immediate/False' }
        @{ Case = 'set a property, with the bits: no code runs'; T = (51 + 0xC00); Want = 'text/property/deferred/False' }
        @{ Case = 'a number that came back negative'; T = -29695; Want = 'dll/binary/deferred/True' }
    ) {
        InModuleScope TCPK -Parameters @{ t = $T } { param($t) $d = ConvertFrom-TcpkMsiActionType -Type $t; "$($d.Kind)/$($d.From)/$($d.Phase)/$($d.System)" } | Should -Be $Want
    }
}

Describe 'A condition in a sequence table' {
    It '<C> is <Want>' -ForEach @(
        @{ C = ''; Want = 'T' }
        @{ C = 'Installed'; Want = 'T' }
        @{ C = 'NOT Installed'; Want = 'F' }
        @{ C = 'not Installed'; Want = 'F' }
        @{ C = 'installed'; Want = 'U' }
        @{ C = 'REMOVE'; Want = 'F' }
        @{ C = 'REINSTALL="ALL"'; Want = 'T' }
        @{ C = 'REINSTALL = "all"'; Want = 'F' }
        @{ C = 'REINSTALL~="all"'; Want = 'T' }
        @{ C = 'NOT (REMOVE="ALL")'; Want = 'T' }
        @{ C = 'NOT Installed AND NOT REMOVE'; Want = 'F' }
        @{ C = '(NOT Installed) OR REINSTALL'; Want = 'T' }
        @{ C = 'NOT Installed OR UNKNOWN'; Want = 'U' }
        @{ C = 'Installed OR UNKNOWN'; Want = 'T' }
        @{ C = 'NOT Installed AND UNKNOWN'; Want = 'F' }
        @{ C = '$Comp=3'; Want = 'U' }
        @{ C = '(&Main=3) AND NOT (!Main=3)'; Want = 'U' }
        @{ C = '?Comp>2 AND REMOVE'; Want = 'F' }
        @{ C = '%TEMP'; Want = 'U' }
        # AND binds tighter than OR: T OR (F AND F).
        @{ C = 'Installed OR REMOVE AND REMOVE'; Want = 'T' }
        @{ C = 'Installed XOR REINSTALL'; Want = 'F' }
        @{ C = 'Installed EQV REINSTALL'; Want = 'T' }
        @{ C = 'REMOVE IMP Installed'; Want = 'T' }
        @{ C = 'Installed IMP REMOVE'; Want = 'F' }
        @{ C = '1'; Want = 'T' }
        @{ C = '0'; Want = 'F' }
        @{ C = '99999999999999999999'; Want = 'T' }
        @{ C = 'LEVEL >= 603'; Want = 'T' }
        @{ C = 'LEVEL < 603'; Want = 'F' }
        @{ C = 'REINSTALL > 5'; Want = 'F' }
        @{ C = 'REINSTALL <> 5'; Want = 'T' }
        @{ C = 'REINSTALL >< "LL"'; Want = 'T' }
        @{ C = 'REINSTALL << "AL"'; Want = 'T' }
        @{ C = 'REINSTALL >> "AL"'; Want = 'F' }
        # Text that does not parse is not false.
        @{ C = 'Installed AND'; Want = 'U' }
        @{ C = '(REMOVE'; Want = 'U' }
        @{ C = 'REMOVE )'; Want = 'U' }
        @{ C = 'REMOVE # 3'; Want = 'U' }
    ) {
        InModuleScope TCPK -Parameters @{ c = $C } { param($c) Resolve-TcpkMsiCondition -Text $c -Known @{ Installed = '00:00:00'; REINSTALL = 'ALL'; REMOVE = ''; LEVEL = '1000' } } | Should -Be $Want
    }
    It '<C> runs in: <Want>' -ForEach @(
        @{ C = ''; Want = 'T/T' }
        @{ C = 'NOT Installed'; Want = 'F/F' }
        @{ C = 'NOT Installed AND NOT REMOVE'; Want = 'F/F' }
        @{ C = 'NOT REMOVE'; Want = 'T/F' }
        @{ C = 'REMOVE="ALL"'; Want = 'F/T' }
        @{ C = 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'; Want = 'F/T' }
        @{ C = 'REINSTALL'; Want = 'T/F' }
        @{ C = 'VersionNT >= 603'; Want = 'U/U' }
    ) {
        InModuleScope TCPK -Parameters @{ c = $C } { param($c) $r = Get-TcpkMsiActionRuns -Action ([pscustomobject]@{ InSequence = $true; Condition = $c }); "$($r.Repair)/$($r.Remove)" } | Should -Be $Want
    }
    It 'says nothing about an action no sequence starts' {
        InModuleScope TCPK { $r = Get-TcpkMsiActionRuns -Action ([pscustomobject]@{ InSequence = $false; Condition = '' }); "$($r.Repair)/$($r.Remove)" } | Should -Be 'U/U'
    }
}

Describe 'A property in a system action' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'decides the program, listed in SecureCustomProperties'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{ SecureCustomProperties = 'OTHER;CMD' }; Want = '.system-elevation:HIGH:Inferred'; Ev = 'user-properties=CMD\(program/secure-custom-properties\)' }
        # The inverted case: a property that is NOT in the list is dropped by the installer.
        @{ Case = 'the same property, not listed'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{}; Want = '' }
        @{ Case = 'another property is listed'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{ SecureCustomProperties = 'CMDX;OTHER' }; Want = '' }
        @{ Case = 'the list has spaces'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{ SecureCustomProperties = 'OTHER; CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'EnableUserControl in the package'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{ EnableUserControl = '1' }; Want = '.system-elevation:HIGH:Inferred'; Ev = 'program/package-property' }
        @{ Case = 'EnableUserControl off'; A = @(, @('Run', 3122, 'CMD', '/q')); P = @{ EnableUserControl = '0' }; Want = '' }
        @{ Case = 'a private property with EnableUserControl'; A = @(, @('Run', 3122, 'CmdLine', '/q')); P = @{ EnableUserControl = '1' }; Want = '' }
        @{ Case = 'an argument of a program'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[#svc.exe]" --port [CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:MEDIUM:Inferred'; Ev = 'CMD\(argument/' }
        @{ Case = 'an argument from the fixed list'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[#svc.exe]" --t [TRANSFORMS]')); P = @{}; Want = '.system-elevation:MEDIUM:Inferred'; Ev = 'TRANSFORMS\(argument/default-list\)' }
        @{ Case = 'in a cmd command'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c echo [CMD] > x')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred'; Ev = 'CMD\(shell-argument/' }
        @{ Case = 'in a quoted PowerShell command'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -c [CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'a program with cmd in its name'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[INSTALLDIR]acmecmd.exe" [CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:MEDIUM:Inferred' }
        @{ Case = 'a program in the Binary table'; A = @(, @('Run', 3074, 'Tool', '-x [CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:MEDIUM:Inferred' }
        @{ Case = 'through a private property'; A = @(@('SetIt', 51, 'CmdLine', '[CMD]', '', 10), @('Run', 3122, 'CmdLine', '/q')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'through a loop of two properties'; A = @(@('S1', 51, 'Aa', '[Bb]'), @('S2', 51, 'Bb', '[Aa] [CMD]'), @('Run', 3122, 'Aa', '')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'the command of a quiet-exec DLL'; A = @(@('SetQ', 51, 'Q', '"[SystemFolder]netsh.exe" add [CMD]'), @('Q', 3073, 'WixCA', 'WixQuietExec')); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:MEDIUM:Inferred' }
        @{ Case = 'an action that impersonates'; A = @(, @('Run', 1074, 'CMD', '/q')); P = @{ SecureCustomProperties = 'CMD' }; Want = $null }
        @{ Case = 'an immediate action'; A = @(, @('Run', 2098, 'CMD', '/q')); P = @{ SecureCustomProperties = 'CMD' }; Want = $null }
        # Overwritten by the package before the action is queued.
        @{ Case = 'a value the package always sets first'; A = @(@('SetIt', 51, 'CMD', 'C:\x.exe', '', 10), @('Run', 3122, 'CMD', '/q', '', 20)); P = @{ SecureCustomProperties = 'CMD' }; Want = '' }
        @{ Case = 'a value the package adds to'; A = @(@('SetIt', 51, 'CMD', '"[CMD]" /quiet', '', 10), @('Run', 3122, 'CMD', '/q', '', 20)); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'a value the package sets later'; A = @(@('SetIt', 51, 'CMD', 'C:\x.exe', '', 30), @('Run', 3122, 'CMD', '/q', '', 20)); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'a value the package sets when it is empty'; A = @(@('SetIt', 51, 'CMD', 'C:\x.exe', 'NOT CMD', 10), @('Run', 3122, 'CMD', '/q', '', 20)); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        @{ Case = 'a value set only in the first sequence'; A = @(@('SetIt', (51 + 0x100), 'CMD', 'C:\x.exe', '', 10), @('Run', 3122, 'CMD', '/q', '', 20)); P = @{ SecureCustomProperties = 'CMD' }; Want = '.system-elevation:HIGH:Inferred' }
        # Brackets that are no property.
        @{ Case = 'a script with an array index'; A = @(, @('Run', 3110, '', 'x = a[CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '' }
        @{ Case = 'a file key of that name'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[#CMD]" [$CMD] [%CMD]')); P = @{ SecureCustomProperties = 'CMD' }; Want = '' }
    ) {
        $r = Invoke-Chk (New-Msi -Actions $A -Props $P)
        $exp = $script:List
        if ($null -eq $Want) { $exp = '' } elseif ($Want) { $exp = "$($Want.TrimStart('.')) $($script:List)" }
        Get-Rules $r | Should -Be (@($exp.Split(' ') | Sort-Object) -join ' ')
        $hit = @($r | Where-Object { $_.RuleId -eq 'msi.custom-action.system-elevation' })
        if ($Ev) { $hit[0].Evidence | Should -Match $Ev }
        foreach ($f in $r) { "$($f.Evidence)" | Should -Not -Match 'boundary=' }
    }
    It 'passes with the machine policy EnableUserControl = <V>: <Want>' -ForEach @(
        @{ V = 1; Want = 'system-elevation:HIGH:Inferred system-list:INFO:Confirmed' }
        @{ V = 0; Want = 'system-list:INFO:Confirmed' }
    ) {
        $r = Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q'))) @{ Reg = @{ $script:Policy = @{ EnableUserControl = $V } } }
        Get-Rules $r | Should -Be $Want
    }
    It 'names a policy that was not read' {
        $r = Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q'))) @{ Reg = @{ $script:Policy = '!denied' } }
        Get-Rules $r | Should -Be 'not-evaluated:INFO:Skipped system-list:INFO:Confirmed'
        (@($r | Where-Object { $_.Confidence -eq 'Skipped' })[0] | Out-String) | Should -Match 'EnableUserControl'
    }
    It 'does not tell the reader that the list protects a property' {
        $r = Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q')) -Props $script:Secure)
        $f = @($r | Where-Object { $_.RuleId -eq 'msi.custom-action.system-elevation' })[0]
        $f.Fix | Should -Match 'out of SecureCustomProperties'
        $f.Fix | Should -Not -Match '(?i)(add|list|declare)[^.]* (in|to) SecureCustomProperties'
    }
}

Describe 'The list of system actions' {
    It 'is one INFO record for an ordinary package' {
        $r = Invoke-Chk (New-Msi -Actions @(
            @('SetSvc', 51, 'SvcCfg', '[INSTALLDIR];[PORT]'), @('SvcCfg', 3073, 'AcmeCA', 'ConfigureService', 'NOT REMOVE'), @('SvcUndo', 3329, 'AcmeCA', 'Undo')
            @('Fw', 3106, 'INSTALLDIR', '"[SystemFolder]netsh.exe" advfirewall reset'), @('Ui', 1, 'AcmeCA', 'Check')
        ) -Props @{ SecureCustomProperties = 'INSTALLDIR;PORT;WIX_UPGRADE_DETECTED' } -Dirs @(@('TARGETDIR', '', 'SourceDir'), @('INSTALLDIR', 'TARGETDIR', 'Acme')))
        Get-Rules $r | Should -Be $script:List
        $r[0].Evidence | Should -Match 'actions=SvcCfg\(dll/binary/deferred\),SvcUndo\(dll/binary/rollback\),Fw\(exe/directory/deferred\);'
        $r[0].Evidence | Should -Match 'input-from-user-properties=SvcCfg:INSTALLDIR,SvcCfg:PORT$'
    }
    It 'a package without a system action: nothing' { Invoke-Chk (New-Msi -Actions @(@('A', 1, 'x', 'y'), @('B', 1025, 'x', 'y'), @('C', 51, 'X', 'y'))) | Should -BeNullOrEmpty }
    It 'a package for one user (<Case>): <Want>' -ForEach @(
        @{ Case = 'no elevation needed'; W = 10; P = @{}; Want = 'system-list:INFO:Confirmed' }
        @{ Case = 'the same, but ALLUSERS=1'; W = 10; P = @{ ALLUSERS = '1' }; Want = 'system-elevation:HIGH:Inferred system-list:INFO:Confirmed' }
        @{ Case = 'summary not read'; W = -1; P = @{}; Want = 'system-elevation:HIGH:Inferred system-list:INFO:Confirmed' }
    ) {
        $props = @{ SecureCustomProperties = 'CMD' }
        foreach ($k in $P.Keys) { $props[$k] = $P[$k] }
        Get-Rules (Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q')) -Props $props -WordCount $W)) | Should -Be $Want
    }
}

Describe 'What was not read' {
    It 'names a package that did not open' {
        $r = Invoke-Chk ([pscustomobject]@{ Ok = $false; Error = 'Windows Installer error 110 (open)'; Tables = @{}; Capped = $false; WordCount = -1 })
        Get-Rules $r | Should -Be 'not-evaluated:INFO:Skipped'
        ($r[0] | Out-String -Width 600) | Should -Match 'error 110'
    }
    It 'names a package that made the check fail, and reads the next one' {
        $m = New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q')) -Props $script:Secure
        $r = @(Invoke-LaunchHost -Arg @(, $m) -Block {
            param($m)
            $script:TT.Msi = $m
            Mock Get-TcpkChildItemSafe { foreach ($n in 'a', 'b') { [pscustomobject]@{ FullName = "C:\Pkg\$n.msi"; Name = "$n.msi"; Extension = '.msi' } } }
            Mock Get-ItemProperty { throw 'no policy' }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Read-TcpkMsiDatabase { if ($Path -like '*a.msi') { throw 'broken row' }; $script:TT.Msi }
            Test-TcpkMsiCustomActions -Path 'C:\Pkg'
        })
        Get-Rules $r | Should -Be 'not-evaluated:INFO:Skipped system-elevation:HIGH:Inferred system-list:INFO:Confirmed'
        @($r | Where-Object { $_.Confidence -eq 'Skipped' })[0].Evidence | Should -Match 'C:\\Pkg\\a\.msi \(broken row\)'
    }
    It 'names a table that was cut' {
        $m = New-Msi -Actions @(, @('A', 1, 'x', 'y')); $m.Capped = $true
        Get-Rules (Invoke-Chk $m) | Should -Be 'not-evaluated:INFO:Skipped'
    }
    It 'counts the packages after the first 20' {
        $r = Invoke-Chk (New-Msi -Actions @(, @('A', 1, 'x', 'y'))) @{} @(1..23 | ForEach-Object { "C:\Pkg\$_.msi" })
        Get-Rules $r | Should -Be 'not-evaluated:INFO:Skipped'
        ($r[0] | Out-String -Width 600) | Should -Match '3 more packages'
        @($script:Opened | Where-Object { $_ -like '*.msi' }).Count | Should -Be 20
    }
    It 'stops when the time of the check is used up, and says so' {
        $r = @(Invoke-LaunchHost -Block {
            Mock Get-TcpkChildItemSafe { [pscustomobject]@{ FullName = 'C:\Pkg\a.msi'; Name = 'a.msi'; Extension = '.msi' } }
            Mock Get-ItemProperty { throw 'no policy' }
            Mock Test-TcpkCheckBudgetExpired { $true }
            Mock Read-TcpkMsiDatabase { throw 'opened' }
            Test-TcpkMsiCustomActions -Path 'C:\Pkg'
        })
        Get-Rules $r | Should -Be 'not-evaluated:INFO:Skipped'
    }
    It 'opens installer databases only' {
        Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q')) -Props $script:Secure) @{} @('C:\Pkg\a.msix', 'C:\Pkg\a.msp', 'C:\Pkg\a.exe') | Should -BeNullOrEmpty
    }
    It 'reads a merge module' { Get-Rules (Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q', '', 0)) -Props $script:Secure) @{} @('C:\Pkg\a.MSM')) | Should -Match 'system-elevation' }
    It 'is silent off Windows' { Invoke-Chk (New-Msi -Actions @(, @('Run', 3122, 'CMD', '/q')) -Props $script:Secure) @{ Off = $true } | Should -BeNullOrEmpty }
    It 'finds <_>' -ForEach @('a package below a directory', 'a single package') {
        $at = Join-Path $TestDrive "t$($_.Length)"; [void](New-Item -ItemType Directory -Path (Join-Path $at 'sub') -Force)
        $one = Join-Path (Join-Path $at 'sub') 'a.msi'; [IO.File]::WriteAllText($one, 'x')
        if ($_ -like 'a single*') { $at = $one }
        InModuleScope TCPK -Parameters @{ at = $at } {
            param($at)
            Mock Assert-TcpkWindows { $true }
            Mock Get-ItemProperty { throw 'no policy' }
            Mock Read-TcpkMsiDatabase { [pscustomobject]@{ Ok = $false; Error = 'read'; Tables = @{}; Capped = $false; WordCount = -1 } }
            [void](Test-TcpkMsiCustomActions -Path $at)
            Should -Invoke Read-TcpkMsiDatabase -Times 1 -Exactly
        }
    }
}

Describe 'The DLLs a custom action DLL imports' {
    BeforeAll {
        # Two system actions in one Binary table DLL. -Set changes the answers of the DLL search.
        function Invoke-Dll([hashtable]$Set = @{}, [object[]]$Actions = @(@('One', 3073, 'AcmeCA', 'Go'), @('Two', 3073, 'AcmeCA', 'Stop'))) {
            $s = @{ Plant = @([pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users'; Index = 3 }); Holder = -1; Class = 'phantom'; NoPath = $false; Bin = $null; Gaps = @(); Work = $TestDrive; Pe = $true }
            foreach ($k in $Set.Keys) { $s[$k] = $Set[$k] }
            @(Invoke-LaunchHost -Arg @((New-Msi -Actions $Actions), $s) -Block {
                param($msi, $s)
                $script:TT.Msi = $msi; $script:TT.S = $s; $script:TT.Seen = New-Object 'System.Collections.Generic.List[string]'
                Mock Get-TcpkChildItemSafe { [pscustomobject]@{ FullName = 'C:\Pkg\a.msi'; Name = 'a.msi'; Extension = '.msi' } }
                Mock Read-TcpkMsiDatabase { $script:TT.Msi }
                Mock Get-ItemProperty { throw 'no policy' }
                Mock Get-TcpkMachinePathPlantDirs { $script:TT.S.Plant }
                Mock Get-TcpkMachinePathGaps { $script:TT.S.Gaps }
                Mock Read-TcpkMsiBinary { $script:TT.Seen.Add("read $Name"); if ($script:TT.S.Bin) { return $script:TT.S.Bin }; [pscustomobject]@{ Ok = $true; Error = ''; Data = [byte[]](77, 90) } }
                Mock Get-TcpkWorkDir { $x = [IO.Path]::Combine($script:TT.S.Work, $Leaf); [void][IO.Directory]::CreateDirectory($x); $script:TT.Seen.Add("dir $Kind"); $x }
                Mock Read-TcpkPe { $script:TT.Seen.Add("pe $([IO.Path]::GetFileName($Path)) $([IO.File]::Exists($Path))"); if ($script:TT.S.Pe) { [pscustomobject]@{ IsPE32Plus = $false; Imports = @('kernel32.dll', 'acmeghost.dll'); DelayImports = @() } } }
                Mock Resolve-TcpkDllPlantability { $script:TT.Seen.Add("app $AppDir"); $c = 'system'; if ($Name -eq 'acmeghost.dll') { $c = $script:TT.S.Class }; [pscustomobject]@{ Class = $c; DependentLoadNoCwdPath = $script:TT.S.NoPath; Stem = $Name } }
                Mock Get-TcpkPathFirstHolder { $script:TT.S.Holder }
                Test-TcpkMsiCustomActions -Path 'C:\Pkg'
            })
        }
    }
    It 'a name found nowhere and a writable PATH directory: one HIGH lead for the DLL' {
        $r = Invoke-Dll
        Get-Rules $r | Should -Be 'dll-phantom:HIGH:Inferred system-list:INFO:Confirmed'
        $f = @($r | Where-Object { $_.RuleId -eq 'msi.custom-action-dll-phantom' })[0]
        $f.Evidence | Should -Match 'binary=AcmeCA; names=acmeghost\.dll; actions=One,Two; importer-bitness=32; plant-dir=C:\\Tools;'
        $f.Evidence | Should -Match 'loader-class=system; unverified=search-flags-of-msiexec$'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It '<Case>: no finding' -ForEach @(
        @{ Case = 'no directory of PATH takes files'; Set = @{ Plant = @() } }
        @{ Case = 'the name is in a system directory'; Set = @{ Class = 'system' } }
        @{ Case = 'the DLL is linked to search System32 only'; Set = @{ NoPath = $true } }
        @{ Case = 'an earlier PATH directory has the file'; Set = @{ Holder = 2 } }
    ) { Get-Rules (Invoke-Dll $Set) | Should -Be $script:List }
    It 'a later PATH directory has the file' { Get-Rules (Invoke-Dll @{ Holder = 5 }) | Should -Match 'dll-phantom' }
    It 'says when an earlier PATH directory was not looked at' {
        (@(Invoke-Dll @{ Gaps = @([pscustomobject]@{ Index = 1 }) } | Where-Object { $_.RuleId -like '*phantom' })[0]).Evidence | Should -Match 'an-earlier-directory-was-not-looked-at'
        (@(Invoke-Dll @{ Gaps = @([pscustomobject]@{ Index = 4 }) } | Where-Object { $_.RuleId -like '*phantom' })[0]).Evidence | Should -Not -Match 'an-earlier-directory'
    }
    It 'does not read a DLL of an action that impersonates' { Invoke-Dll @{} @(, @('One', 1025, 'AcmeCA', 'Go')) | Should -BeNullOrEmpty }
    It 'names a stream that was not read' { Get-Rules (Invoke-Dll @{ Bin = [pscustomobject]@{ Ok = $false; Error = 'larger than 5 bytes'; Data = $null } }) | Should -Be 'not-evaluated:INFO:Skipped system-list:INFO:Confirmed' }
    It 'names a stream whose imports were not read' { Get-Rules (Invoke-Dll @{ Pe = $false }) | Should -Be 'not-evaluated:INFO:Skipped system-list:INFO:Confirmed' }
    It 'writes the stream to the work folder under a name nothing loads, and removes it' {
        $work = Join-Path $TestDrive 'w'; [void](New-Item -ItemType Directory -Path $work)
        [void](Invoke-Dll @{ Work = $work })
        $seen = InModuleScope TCPK { $script:TT.Seen.ToArray() }
        @($seen | Where-Object { $_ -like 'pe *' }) | Should -Be @('pe image.bin True')
        $seen | Should -Contain 'dir extract'
        $seen | Should -Contain 'app C:\Windows\SysWOW64'
        @(Get-ChildItem -LiteralPath $work -Recurse -Force).Count | Should -Be 0
    }
}

Describe 'The native reader' {
    It 'is C# 5 and never opens a package for writing' {
        $src = InModuleScope TCPK { $script:TcpkMsiSrc }
        $src | Should -Match 'MsiOpenDatabaseW\(path, IntPtr\.Zero, out db\)'
        $src | Should -Not -Match 'MsiInstallProduct|MsiReinstall|MsiConfigure|MsiDatabaseCommit|MsiDoAction|MsiOpenPackage'
        $text = $src.Replace('namespace Tcpk ', 'namespace TcpkMsiTest ')
        # Windows PowerShell compiles C# 5 only. PowerShell 7 is told to.
        if ($PSVersionTable.PSVersion.Major -ge 6) { Add-Type -TypeDefinition $text -CompilerOptions '/langversion:5' -ErrorAction Stop } else { Add-Type -TypeDefinition $text -ErrorAction Stop }
        ('TcpkMsiTest.MsiReader' -as [type]) | Should -Not -BeNullOrEmpty
    }
    It 'says why nothing was read off Windows' {
        InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            (Read-TcpkMsiDatabase -Path 'C:\a.msi' -Tables @{ Property = @('Property') }).Ok | Should -BeFalse
            (Read-TcpkMsiBinary -Path 'C:\a.msi' -Name 'x').Ok | Should -BeFalse
        }
    }
    It 'no file of these checks starts an installer' {
        $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        foreach ($f in 'Private/_Msi.ps1', 'Private/_MsiInstalled.ps1', 'Private/_MsiRepair.ps1', 'Public/OsIntegration/Test-TcpkMsiCustomActions.ps1', 'Public/OsIntegration/Test-TcpkMsiRepairSurface.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $base $f), [ref]$null, [ref]$null)
            $cmds = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
            $cmds | Should -Not -Contain 'msiexec'
            $cmds | Should -Not -Contain 'msiexec.exe'
            $cmds | Should -Not -Contain 'Start-Process'
            $cmds | Should -Not -Contain 'Invoke-Expression'
        }
    }
}

Describe 'AlwaysInstallElevated' {
    BeforeAll {
        # -Hklm / -Hkcu: the value read from that hive, $null when the read fails.
        function Invoke-Aie($Hklm, $Hkcu, [bool]$Admin = $true) {
            @(Invoke-LaunchHost -Arg @($Hklm, $Hkcu, $Admin) -Block {
                param($hklm, $hkcu, $admin)
                $script:TT.Aie = @{ HKLM = $hklm; HKCU = $hkcu }; $script:TT.Admin = $admin
                Mock Get-TcpkChildItemSafe { }
                Mock Test-TcpkIsAdmin { $script:TT.Admin }
                Mock Get-ItemProperty {
                    $v = $script:TT.Aie["$Path".Substring(0, 4)]
                    if ($null -eq $v) { throw 'no policy' }
                    [pscustomobject]@{ AlwaysInstallElevated = $v }
                }
                Test-TcpkMsiCustomActions -Path 'C:\Pkg'
            } | Where-Object { $_.RuleId -eq 'msi.always-install-elevated' })
        }
    }
    It 'both values 1: INFO, Confirmed, a state of the scanning host' {
        $f = Invoke-Aie 1 1
        $f.Count | Should -Be 1
        "$($f[0].Severity) $($f[0].Confidence) $($f[0].AttributionBasis)" | Should -Be 'INFO Confirmed unproven'
        $f[0].Title | Should -Match 'HKCU of the scanning account \(state of the scanning host\)$'
        $f[0].Title | Should -Not -Match 'all MSI|run as SYSTEM'
        $f[0].Evidence | Should -Be 'HKLM=1; HKCU=1; hkcu=scanning-account; scan-elevated=true; read-on=scan-host'
        $f[0].Description | Should -Match 'HKCU is the hive of the account that ran the scan: on an elevated scan it says nothing about a standard user'
        $f[0].Description | Should -Match 'state of the scanning host, not of the audited application'
        $f[0].Fix | Should -Match '^Disable AlwaysInstallElevated via GPO: '
    }
    It 'says whether the scan ran elevated' {
        (Invoke-Aie 1 1 $false)[0].Evidence | Should -Match '; scan-elevated=false;'
    }
    It 'is reported AMBIENT, INFO and Unverified, by the attribution filter of the audit' {
        # Host-state convention (attribution unproven): the detector says Confirmed for what it
        # read, the audit marks the row as ambient host state, not a finding of the target.
        $f = (Invoke-Aie 1 1)[0]
        $a = InModuleScope TCPK -Parameters @{ f = $f } { param($f) @($f | Invoke-TcpkAttributionFilter)[0] }
        "$($a.Severity) $($a.Confidence)" | Should -Be 'INFO Unverified'
        $a.Title | Should -Match '^AMBIENT: AlwaysInstallElevated'
        @($a.AdjustmentLog) -join ' ' | Should -Match '^CAP8: INFO->INFO; AttributionBasis=unproven'
    }
    It 'needs both values: HKLM <Hklm>, HKCU <Hkcu> gives nothing' -ForEach @(
        @{ Hklm = 1; Hkcu = $null }, @{ Hklm = $null; Hkcu = 1 }, @{ Hklm = 1; Hkcu = 0 }, @{ Hklm = 0; Hkcu = 1 }
    ) {
        Invoke-Aie $Hklm $Hkcu | Should -BeNullOrEmpty
    }
    It 'the help of the check gives the rule as INFO host state' {
        $h = Get-Content -LiteralPath (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/OsIntegration/Test-TcpkMsiCustomActions.ps1') -Raw
        $h | Should -Match 'msi\.always-install-elevated\s+INFO\. The policy of that name is 1 for the machine'
        $h | Should -Not -Match 'msi\.always-install-elevated\s+CRITICAL'
    }
}
