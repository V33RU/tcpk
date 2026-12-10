#requires -Version 5.1
# Installed products of Windows Installer (_MsiInstalled.ps1, _MsiRepair.ps1) and Test-TcpkMsiRepairSurface.
# The packages are rows written here, the host is the model of TaskDllTargets.Tests.ps1. Nothing is installed,
# repaired or opened.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    foreach ($x in @(@('TaskDllTargets.Tests.ps1', 'Invoke-LaunchHost'), @('MsiCustomActionFlags.Tests.ps1', 'New-Msi'))) {
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) $x[0]), [ref]$tok, [ref]$err)
        $fn = $ast.Find([scriptblock]::Create("param(`$n) `$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and `$n.Name -eq '$($x[1])'"), $true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    $script:App = 'C:\Program Files\Acme Suite'
    $script:Lib = 'C:\AcmeLib'
    $script:Code = '{90160000-008C-0000-1000-0000000FF1CE}'
    $script:Packed = '00006109C80000000100000000F01FEC'
    $script:UD = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18'
    $script:CL = 'HKLM\SOFTWARE\Classes\Installer\Products'
    $script:Policy = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'
    $script:Cache = 'C:\Windows\Installer\1a2b.msi'
    # Component ids as the packages below use them, and their packed form.
    function Get-Id([int]$n) { '{' + ('{0}{0}{0}{0}{0}{0}{0}{0}-0000-0000-0000-000000000000' -f $n) + '}' }
    function Get-Pk([int]$n) { ("$n" * 8) + ('0' * 24) }

    $script:Dirs = @(
        @('TARGETDIR', '', 'SourceDir'), @('ProgramFiles64Folder', 'TARGETDIR', '.'), @('INSTALLDIR', 'ProgramFiles64Folder', 'ACMESU~1|Acme Suite')
        @('CommonAppDataFolder', 'TARGETDIR', '.'), @('DATADIR', 'CommonAppDataFolder', 'AcmeData'), @('TempFolder', 'TARGETDIR', '.'), @('TMPSUB', 'TempFolder', 'acme')
        @('LIBDIR', 'TARGETDIR', 'AcmeLib'), @('SHAREDIR', 'TARGETDIR', 'x'), @('WindowsFolder', 'TARGETDIR', '.'), @('SystemFolder', 'TARGETDIR', '.')
    )
    # Component 1 is the program directory, 2 the library directory, 3 has no file on this host.
    $script:Comps = @(@('cMain', (Get-Id 1), 'INSTALLDIR', 'fSvc'), @('cLib', (Get-Id 2), 'LIBDIR', 'fTool'), @('cOpt', (Get-Id 3), 'DATADIR', 'fOpt'), @('cShare', (Get-Id 4), 'SHAREDIR', 'fNet'))
    $script:Files = @(@('fSvc', 'cMain', 'SVC~1.EXE|svc.exe'), @('fTool', 'cLib', 'tool.exe'), @('fDll', 'cLib', 'acme.dll'), @('fBat', 'cLib', 'setup.cmd'), @('fOpt', 'cOpt', 'opt.exe'), @('fNet', 'cShare', 'net.exe'))

    # A host with the product installed, its files there and only administrators writing, unless -More says
    # otherwise. -Product changes its InstallProperties, -Comp the component paths.
    function Box([hashtable]$More = @{}, [hashtable]$Product = @{}, [hashtable]$Comp = @{}) {
        $ip = @{ DisplayName = 'Acme Suite'; Publisher = 'Acme Ltd'; LocalPackage = $script:Cache }
        foreach ($k in $Product.Keys) { $ip[$k] = $Product[$k] }
        $c = @{ 1 = "$($script:App)\svc.exe"; 2 = "$($script:Lib)\tool.exe" }
        foreach ($k in $Comp.Keys) { $c[$k] = $Comp[$k] }
        $h = @{ Files = @("$($script:App)\svc.exe", "$($script:Lib)\tool.exe", "$($script:Lib)\acme.dll", "$($script:Lib)\setup.cmd", $script:Cache); Acl = @{}; Reg = @{}; Sys = @('regsvr32.exe', 'rundll32.exe', 'cmd.exe') }
        $h.Reg["$($script:UD)\Products\$($script:Packed)\InstallProperties"] = $ip
        foreach ($k in $c.Keys) { if ($c[$k]) { $h.Reg["$($script:UD)\Components\$(Get-Pk $k)"] = $(if ($c[$k] -eq '!denied') { '!denied' } else { @{ $script:Packed = $c[$k] } }) } }
        foreach ($k in $More.Keys) { if ($k -eq 'Reg') { foreach ($r in $More.Reg.Keys) { $h.Reg[$r] = $More.Reg[$r] } } elseif ($k -eq 'Files') { $h.Files += @($More.Files) } elseif ($k -eq 'NoFiles') { $h.Files = @($h.Files | Where-Object { @($More.NoFiles) -notcontains $_ }) } else { $h[$k] = $More[$k] } }
        return $h
    }
    function Acme([object[]]$Actions, [hashtable]$Props = @{}) { New-Msi -Actions $Actions -Props $Props -Dirs $script:Dirs -Comps $script:Comps -Files $script:Files }
    function Invoke-Chk([hashtable]$H, $Msi, [string]$Path = $script:App, [string[]]$Name = @('Acme')) {
        @(Invoke-LaunchHost -H $H -Arg @($Msi, $Path, $Name, $H['Plants']) -Block {
            param($msi, $path, $name, $plants)
            $script:TT.Msi = $msi; $script:TT.Plants = $plants
            Mock Read-TcpkMsiDatabase { $script:TT.Opened.Add($Path); $script:TT.Msi }
            Mock Get-TcpkServiceDllFileState { $script:TT.Opened.Add($Path); if ("$($script:TT.Acl[$Path])" -eq 'unread') { 'unreadable' } elseif (@($script:TT.Files) -contains $Path) { 'file' } else { 'missing' } }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMsiActionDllPlants { foreach ($x in @($script:TT.Plants)) { if ($x) { $x } } }
            Mock Get-TcpkIdentityTerms { @() }
            # As the real one, which also takes the directory itself.
            Mock Test-TcpkPathUnderTarget { ("$Value".Trim('"').TrimEnd('\') + '\').StartsWith("$InstallDir".TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase) }
            Test-TcpkMsiRepairSurface -Path $path -NameLike $name
        })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('msi.repair-', '') + ":$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    function Get-Open { @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }) }
    $script:Tool = @{ Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' } }
    $script:RunTool = @(, @('Run', 3090, 'fTool', '/install'))
    $script:Hit = 'elevated-writable-binary:HIGH:Confirmed'
    $script:Lead = 'elevated-writable-binary:HIGH:Inferred'
    $script:Skip = 'not-evaluated:INFO:Skipped'
}

Describe 'A packed GUID' {
    It 'is the known form, and back' {
        InModuleScope TCPK -Parameters @{ c = $script:Code; p = $script:Packed } {
            param($c, $p)
            ConvertTo-TcpkMsiPackedGuid $c | Should -Be $p
            ConvertFrom-TcpkMsiPackedGuid $p | Should -Be $c
        }
    }
    It 'is empty for <_>' -ForEach @('', 'abc', '{90160000-008C-0000-1000-0000000FF1CZ}', '00006109C800000001000000') { InModuleScope TCPK -Parameters @{ x = $_ } { param($x) ConvertTo-TcpkMsiPackedGuid $x } | Should -Be '' }
}

Describe 'An ordinary product' {
    BeforeAll {
        # What installers of services, drivers and firewall rules do.
        $script:Normal = @(
            @('Svc', 3090, 'fSvc', '--install'), @('SvcUndo', (18 + 0xD00), 'fSvc', '--undo'), @('Fw', 3106, 'INSTALLDIR', '"[SystemFolder]netsh.exe" advfirewall reset')
            @('SetQ', 51, 'Q', '"[WindowsFolder]System32\sc.exe" start acme'), @('Q', 3073, 'WixCA', 'WixQuietExec'), @('Reg', 3106, 'INSTALLDIR', 'regsvr32.exe /s "[INSTALLDIR]svc.dll"')
            @('SetD', 51, 'Cfg', '[INSTALLDIR];[PORT]'), @('Cfg', 3073, 'AcmeCA', 'Configure'), @('Vbs', 3110, '', 'x = 1')
            @('Ps', 3106, 'INSTALLDIR', 'powershell.exe -NoProfile -Command "exit 0"'), @('First', 3106, 'TempFolder', '"[TempFolder]a.exe"', 'NOT Installed')
        )
    }
    It 'in Program Files says nothing' { Invoke-Chk (Box) (Acme $script:Normal @{ SecureCustomProperties = 'PORT;INSTALLDIR' }) | Should -BeNullOrEmpty }
    It 'that was found by its install location says nothing' { Invoke-Chk (Box @{} @{ InstallLocation = "$($script:App)\" }) (Acme $script:Normal) | Should -BeNullOrEmpty }
    It 'of another vendor is not opened' {
        Invoke-Chk (Box $script:Tool @{ DisplayName = 'Other'; Publisher = 'Other Inc' }) (Acme $script:RunTool) | Should -BeNullOrEmpty
        $script:Opened | Should -Not -Contain $script:Cache
    }
    It 'off Windows nothing is read' { Invoke-Chk (Box (@{ Off = $true } + $script:Tool)) (Acme $script:RunTool) | Should -BeNullOrEmpty; $script:Opened.Count | Should -Be 0 }
    It 'starts a file below <Where>: <Want>' -ForEach @(
        @{ Where = 'Program Files, missing'; T = '"[ProgramFiles64Folder]Acme Suite\gone.exe"'; Want = '' }
        @{ Where = 'System32, missing'; T = '"[System64Folder]gone.exe"'; Want = '' }
        @{ Where = 'Windows\Temp, missing'; T = '"[WindowsFolder]Temp\t.exe"'; Want = 'elevated-writable-binary:HIGH:Inferred' }
        @{ Where = 'Windows\Temp, existing'; T = '"[WindowsFolder]Temp\t.dll"'; F = 'C:\Windows\Temp\t.dll'; D = $true; Want = '' }
        @{ Where = 'the root of C:, existing'; T = '"C:\AcmeLib\tool.exe"'; Want = '' }
        @{ Where = 'ProgramData, existing'; T = '"[CommonAppDataFolder]AcmeData\t.exe"'; F = 'C:\ProgramData\AcmeData\t.exe'; Want = 'elevated-writable-binary:MEDIUM:Inferred' }
    ) {
        # Stock permissions: ProgramData subfolders take new files, and a program there loads DLLs from them.
        if ($D) { $T = "rundll32.exe $T,Go" }
        $r = Invoke-Chk (Box @{ Files = @($F | Where-Object { $_ }) }) (Acme @(, @('Run', 3106, 'INSTALLDIR', $T)))
        Get-Rules $r | Should -Be $Want
    }
}

Describe 'A file a system action starts' {
    It 'that a standard user can replace is HIGH and Confirmed' {
        $r = Invoke-Chk (Box $script:Tool) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $script:Hit
        $r[0].Evidence | Should -Match 'product=Acme Suite; product-code=\{90160000-008C-0000-1000-0000000FF1CE\}; action=Run; action-type=0xC12; kind=exe; source=file; phase=deferred; condition=none; loader=msi-action:Run:LocalSystem; loader-class=system; runs-in=repair,removal; role=program; path=C:\\AcmeLib\\tool\.exe; item=file; file=replaceable;'
        $r[0].Evidence | Should -Match 'plant-dir=C:\\AcmeLib; target-tie=component; repair-started-by-a-standard-user=not-measured; boundary=true$'
        $r[0].Description | Should -Match 'Who can start a repair on this host was not measured'
        $r[0].File | Should -Be 'C:\AcmeLib\tool.exe'
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a DLL the product installed'; A = @(, @('Run', 3089, 'fDll', 'Go')); Acl = @{ 'C:\AcmeLib\acme.dll' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=dll' }
        @{ Case = 'a script the product installed'; A = @(, @('Run', 3094, 'fBat', '')); Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=script' }
        @{ Case = 'a file without any DACL'; A = @(, @('Run', 3090, 'fTool', '')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'null' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'a command with quotes and arguments'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[#fTool]" /i "[INSTALLDIR]"')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'a command without quotes'; A = @(, @('Run', 3106, 'INSTALLDIR', '[#fTool] /i')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'a directory key whose place was read'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[LIBDIR]tool.exe"')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'the directory of a component'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[$cLib]tool.exe"')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'a path in a property of the package'; A = @(, @('Run', 3122, 'TOOL', '/i')); P = @{ TOOL = 'C:\AcmeLib\tool.exe' }; Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred'; Ev = 'unverified=path-follows-from-the-package-tables' }
        @{ Case = 'a path an action puts together'; A = @(@('SetT', 51, 'TOOL', '[LIBDIR]tool.exe'), @('Run', 3122, 'TOOL', '/i')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'the DLL of a rundll32 command'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[SystemFolder]rundll32.exe" "[#fDll]",Go')); Acl = @{ 'C:\AcmeLib\acme.dll' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=dll; path=C:\\AcmeLib\\acme\.dll' }
        @{ Case = 'the DLL of a regsvr32 command'; A = @(, @('Run', 3106, 'INSTALLDIR', 'regsvr32 /s "[LIBDIR]acme.dll"')); Acl = @{ 'C:\AcmeLib\acme.dll' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'the script of a cmd command'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c "[LIBDIR]setup.cmd"')); Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'the program of cmd /c'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c ""[LIBDIR]tool.exe" /i"')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'the command of a quiet-exec DLL'; A = @(@('SetQ', 51, 'Q', '"[#fTool]" /i'), @('Q', 3073, 'WixCA', 'WixQuietExec64')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'a DLL in the command of a quiet-exec DLL'; A = @(@('SetQ', 51, 'Q', 'rundll32.exe "[#fDll]",Go'), @('Q', 3073, 'WixCA', 'WixQuietExec')); Acl = @{ 'C:\AcmeLib\acme.dll' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'a script in a command that a property holds'; A = @(, @('Run', 3122, 'CL', '')); P = @{ CL = 'cmd.exe /c "C:\AcmeLib\setup.cmd"' }; Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'a DLL in a command that a property holds'; A = @(, @('Run', 3122, 'CL', '')); P = @{ CL = 'rundll32.exe "C:\AcmeLib\acme.dll",Go' }; Acl = @{ 'C:\AcmeLib\acme.dll' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'a command in a property, below a folder of the user'; A = @(@('SetT', 51, 'TOOL', '[TempFolder]a.exe /q'), @('Run', 3122, 'TOOL', '')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'path=user:TempFolder\\a\.exe;' }
        @{ Case = 'the program of cmd /c in one pair of quotes'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c "[LIBDIR]tool.exe /i"')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred'; Ev = 'role=program; path=C:\\AcmeLib\\tool\.exe;' }
        @{ Case = 'the script of cmd /c in one pair of quotes'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c "[LIBDIR]setup.cmd arg"')); Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=script' }
        @{ Case = 'a script after another command'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c net stop acme & "[LIBDIR]setup.cmd"')); Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = 'HIGH:Inferred' }
        @{ Case = 'a script that is deleted'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c del /q "[LIBDIR]setup.cmd"')); Acl = @{ 'C:\AcmeLib\setup.cmd' = 'full' }; Want = '' }
        @{ Case = 'a script that PowerShell deletes'; A = @(, @('Run', 3106, 'INSTALLDIR', 'powershell.exe -Command Remove-Item [LIBDIR]x.ps1')); F = 'C:\AcmeLib\x.ps1'; Acl = @{ 'C:\AcmeLib\x.ps1' = 'full' }; Want = '' }
        @{ Case = 'the file of a PowerShell command'; A = @(, @('Run', 3106, 'INSTALLDIR', 'powershell.exe -NoProfile -File "[LIBDIR]x.ps1" -a')); F = 'C:\AcmeLib\x.ps1'; Acl = @{ 'C:\AcmeLib\x.ps1' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=script' }
        @{ Case = 'the script of the script host'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[SystemFolder]cscript.exe" //nologo "[LIBDIR]x.vbs" /a')); F = 'C:\AcmeLib\x.vbs'; Acl = @{ 'C:\AcmeLib\x.vbs' = 'full' }; Want = 'HIGH:Confirmed'; Ev = 'role=script' }
        @{ Case = 'a file key the product did not install'; A = @(, @('Run', 3090, 'fOpt', '')); Acl = @{}; Want = '' }
        @{ Case = 'an action that impersonates'; A = @(, @('Run', 1042, 'fTool', '')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = '' }
        @{ Case = 'a folder of the user'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[TempFolder]acme.exe"')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'path=user:TempFolder\\acme\.exe; item=file; file=user:TempFolder\\acme\.exe; folder=TempFolder; plant-dir=TempFolder;.*unverified=whose-folder' }
        @{ Case = 'a DLL in it, loaded by rundll32'; A = @(, @('Run', 3106, 'INSTALLDIR', 'rundll32.exe "[TempFolder]acme.dll",Go')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'role=dll; path=user:TempFolder\\acme\.dll' }
        @{ Case = 'a script in it'; A = @(, @('Run', 3106, 'INSTALLDIR', '[SystemFolder]cmd.exe /c "[LocalAppDataFolder]acme\x.cmd"')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'folder=LocalAppDataFolder' }
        @{ Case = 'the TEMP variable'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[%TEMP]\acme.exe" /i')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'path=user:TEMP\\acme\.exe' }
        @{ Case = 'a variable of the machine'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[%SystemDrive]\AcmeLib\tool.exe" /i')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred'; Ev = 'unverified=path-follows' }
        @{ Case = 'a variable only a shell expands'; A = @(, @('Run', 3106, 'INSTALLDIR', '"%SystemDrive%\AcmeLib\tool.exe" /i')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Inferred'; Ev = 'unverified=path-follows' }
        @{ Case = 'a name without an extension'; A = @(, @('Run', 3106, 'INSTALLDIR', '[LIBDIR]tool /i')); Acl = @{ 'C:\AcmeLib\tool.exe' = 'full' }; Want = 'HIGH:Confirmed' }
        @{ Case = 'a subfolder of it'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[TMPSUB]acme.exe"')); Acl = @{}; Want = 'HIGH:Inferred' }
        @{ Case = 'a missing file in a place everybody can create it'; A = @(, @('Run', 3106, 'INSTALLDIR', '"[DATADIR]new\t.exe"')); Acl = @{}; Want = 'HIGH:Inferred'; Ev = 'file=missing.*a-repair-does-not-write-the-file-again-first' }
        @{ Case = 'a protected program in a directory that takes files'; A = @(, @('Run', 3090, 'fTool', '')); Acl = @{ 'C:\AcmeLib' = 'add' }; Want = 'MEDIUM:Inferred'; Ev = 'file=protected.*the-program-loads-a-dll-by-name' }
        @{ Case = 'a protected DLL in such a directory'; A = @(, @('Run', 3089, 'fDll', 'Go')); Acl = @{ 'C:\AcmeLib' = 'add' }; Want = '' }
    ) {
        $props = @{}; if ($P) { $props = $P }
        $r = Invoke-Chk (Box @{ Acl = $Acl; Files = @($F | Where-Object { $_ }) }) (Acme $A $props)
        $exp = ''; if ($Want) { $exp = "elevated-writable-binary:$Want" }
        Get-Rules $r | Should -Be $exp
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
        if ($Want -and $Want -notlike '*Confirmed') { $r[0].Evidence | Should -Not -Match 'boundary='; $r[0].Evidence | Should -Match 'unverified=' }
    }
    It 'the condition <C>: <Want>' -ForEach @(
        @{ C = ''; Want = 'HIGH:Confirmed'; In = 'repair,removal' }
        @{ C = 'NOT REMOVE'; Want = 'HIGH:Inferred'; In = 'repair' }
        @{ C = 'REINSTALL'; Want = 'HIGH:Inferred'; In = 'repair' }
        @{ C = '$cLib=3'; Want = 'HIGH:Inferred'; In = 'repair\?,removal\?' }
        @{ C = 'broken ('; Want = 'HIGH:Inferred'; In = 'repair\?,removal\?' }
        @{ C = 'REMOVE="ALL"'; Want = 'MEDIUM:Inferred'; In = 'removal' }
        @{ C = 'NOT Installed'; Want = '' }
    ) {
        $r = Invoke-Chk (Box $script:Tool) (Acme @(, @('Run', 3090, 'fTool', '', $C)))
        $exp = ''; if ($Want) { $exp = "elevated-writable-binary:$Want" }
        Get-Rules $r | Should -Be $exp
        if ($Want) { $r[0].Evidence | Should -Match "runs-in=$In;"; if ($C) { $r[0].Evidence | Should -Match ([regex]::Escape("condition=$C;")); $r[0].Evidence | Should -Not -Match 'boundary=' } }
    }
    It '<Case> is not Confirmed' -ForEach @(
        @{ Case = 'an applied patch'; K = '{0}\Products\{1}\Patches\AB'; V = @{}; Why = 'patches-applied' }
        @{ Case = 'a patch list that was not read'; K = '{0}\Products\{1}\Patches'; V = '!denied'; Why = 'patches-not-read' }
        @{ Case = 'a transform'; K = 'HKLM\SOFTWARE\Classes\Installer\Products\{1}'; V = @{ Transforms = ':x.mst' }; Why = 'transforms-applied' }
        @{ Case = 'a transform value that was not read'; K = 'HKLM\SOFTWARE\Classes\Installer\Products\{1}'; V = '!denied'; Why = 'transforms-not-read' }
    ) {
        $r = Invoke-Chk (Box ($script:Tool + @{ Reg = @{ ($K -f $script:UD, $script:Packed) = $V } })) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $script:Lead
        $r[0].Evidence | Should -Match "unverified=$Why"
        $r[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'a rollback action is MEDIUM' { Get-Rules (Invoke-Chk (Box $script:Tool) (Acme @(, @('Run', (18 + 0xD00), 'fTool', '')))) | Should -Be 'elevated-writable-binary:MEDIUM:Inferred' }
    It 'a protected program of a removal in a directory that takes files is LOW' { Get-Rules (Invoke-Chk (Box @{ Acl = @{ 'C:\AcmeLib' = 'add' } }) (Acme @(, @('Run', 3090, 'fTool', '', 'REMOVE="ALL"')))) | Should -Be 'elevated-writable-binary:LOW:Inferred' }
    It 'a commit action is as a deferred one' { Get-Rules (Invoke-Chk (Box $script:Tool) (Acme @(, @('Run', (18 + 0xE00), 'fTool', '')))) | Should -Be $script:Hit }
    It 'an action no sequence starts is a lead' { Get-Rules (Invoke-Chk (Box $script:Tool) (Acme @(, @('Run', 3090, 'fTool', '', '', 0)))) | Should -Be $script:Lead }
    It 'is one finding for two actions, graded by the stronger one' {
        $r = Invoke-Chk (Box $script:Tool) (Acme @(@('Weak', 3090, 'fTool', '', 'REMOVE="ALL"'), @('Strong', 3106, 'INSTALLDIR', '"[#fTool]"')))
        Get-Rules $r | Should -Be $script:Hit
        $r[0].Evidence | Should -Match 'action=Strong;.*also-started-by=Weak'
    }
    It 'inside the audited tree refers to the directory check' {
        $h = Box @{ Acl = @{ 'C:\Program Files\Acme Suite\svc.exe' = 'full' } }
        $r = Invoke-Chk $h (Acme @(, @('Run', 3090, 'fSvc', '')))
        Get-Rules $r | Should -Be 'elevated-writable-binary:INFO:Confirmed'
        $r[0].Evidence | Should -Match 'permission-reported-by=install-dir\.user-writable'
        $r[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'a missing file inside the tree is not left to it' {
        $h = Box @{ Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; NoFiles = @("$($script:App)\svc.exe"); Files = @("$($script:App)\readme.txt") }
        Get-Rules (Invoke-Chk $h (Acme @(, @('Run', 3090, 'fSvc', '')))) | Should -Be $script:Lead
    }
    It 'of a shared component is found' { Get-Rules (Invoke-Chk (Box $script:Tool @{} @{ 2 = 'C?\AcmeLib\tool.exe' }) (Acme $script:RunTool)) | Should -Be $script:Hit }
    It 'of a component whose key path is a directory is found' { Get-Rules (Invoke-Chk (Box $script:Tool @{} @{ 2 = 'C:\AcmeLib\' }) (Acme $script:RunTool)) | Should -Be $script:Hit }
    It 'of a component whose key path is a registry key follows from the tables' {
        $r = Invoke-Chk (Box @{ Files = @('C:\Program Files\Acme Suite\tool.exe'); Acl = @{ 'C:\Program Files\Acme Suite\tool.exe' = 'full' } } @{ InstallLocation = $script:App } @{ 2 = '02:\SOFTWARE\Acme\x' }) `
            (New-Msi -Actions $script:RunTool -Dirs @(@('TARGETDIR', '', 'SourceDir'), @('ProgramFiles64Folder', 'TARGETDIR', '.'), @('LIBDIR', 'ProgramFiles64Folder', 'Acme Suite')) -Comps @(, @('cLib', (Get-Id 2), 'LIBDIR', 'r1')) -Files @(, @('fTool', 'cLib', 'tool.exe')))
        Get-Rules $r | Should -Be 'elevated-writable-binary:INFO:Inferred'
        $r[0].Evidence | Should -Match 'path-follows-from-the-package-tables'
    }
}

Describe 'A product that was installed in another place' {
    # INSTALLDIR has no component of its own, only its subdirectory bin has one.
    It '<T>: <Want>' -ForEach @(
        @{ T = '"[INSTALLDIR]bin\tool.exe" /i'; At = 'D:\Apps\Acme\bin\tool.exe'; Want = 'elevated-writable-binary:HIGH:Inferred' }
        @{ T = '"[BINDIR]tool.exe" /i'; At = 'D:\Apps\Acme\bin\tool.exe'; Want = 'elevated-writable-binary:HIGH:Confirmed' }
        # The subdirectory itself was moved, so it says nothing about the directory above.
        @{ T = '"[INSTALLDIR]bin\tool.exe" /i'; At = 'C:\ProgramData\abcd\tool.exe'; Want = '' }
    ) {
        $m = New-Msi -Actions @(, @('Run', 3106, 'ProgramFiles64Folder', $T)) -Dirs @(@('TARGETDIR', '', 'SourceDir'), @('ProgramFiles64Folder', 'TARGETDIR', '.'), @('INSTALLDIR', 'ProgramFiles64Folder', 'Acme'), @('BINDIR', 'INSTALLDIR', 'B|bin')) `
            -Comps @(, @('cLib', (Get-Id 2), 'BINDIR', 'fTool')) -Files @(, @('fTool', 'cLib', 'tool.exe'))
        $r = Invoke-Chk (Box @{ Files = @($At, 'D:\Apps\Acme\app\ui.exe'); Acl = @{ $At = 'full' } } @{ InstallLocation = 'D:\Apps\Acme\' } @{ 2 = $At }) $m 'D:\Apps\Acme\app'
        Get-Rules $r | Should -Be $Want
    }
}

Describe 'What a shell command starts' {
    # Want is role:path, '!' marks the script that runs before anything else.
    It '<S> <A> : <Want>' -ForEach @(
        @{ S = 'cmd'; A = '/c C:\L\a.cmd x'; Want = '!script:C:\L\a.cmd' }
        @{ S = 'cmd'; A = '/s /c "C:\L\a.cmd x"'; Want = '!script:C:\L\a.cmd' }
        @{ S = 'cmd'; A = '/C ""C:\L m\a.cmd" "x y""'; Want = '!script:C:\L m\a.cmd' }
        @{ S = 'cmd'; A = '/c "C:\L m\a.exe"'; Want = 'program:C:\L m\a.exe' }
        @{ S = 'cmd'; A = '/c "C:\L\tool"'; Want = 'program:C:\L\tool.exe' }
        # Commands that cmd breaks up: what the text means is a lead.
        @{ S = 'cmd'; A = '/c C:\L m\a.cmd x'; Want = 'script:C:\L m\a.cmd' }
        @{ S = 'cmd'; A = '/c "C:\L m\a.cmd" "x y"'; Want = 'script:C:\L m\a.cmd' }
        @{ S = 'cmd'; A = '/c "C:\L m\a.cmd" x'; Want = '!script:C:\L m\a.cmd' }
        @{ S = 'cmd'; A = '/c "C:\L\a.exe /log C:\L\b.cmd"'; Want = 'program:C:\L\a.exe' }
        @{ S = 'cmd'; A = '/c @call "C:\L\a.bat" > C:\L\log.txt'; Want = '!script:C:\L\a.bat' }
        @{ S = 'cmd'; A = '/c start "" /wait "C:\L\a.exe" /q'; Want = 'program:C:\L\a.exe' }
        @{ S = 'cmd'; A = '/c if exist "C:\L\a.cmd" "C:\L\a.cmd"'; Want = 'script:C:\L\a.cmd' }
        @{ S = 'cmd'; A = '/c if exist "C:\L\a.cmd" del "C:\L\a.cmd"'; Want = '' }
        @{ S = 'cmd'; A = '/c "del "C:\L\a.cmd""'; Want = '' }
        @{ S = 'cmd'; A = '/c copy "C:\L\a.cmd" "C:\M\"'; Want = '' }
        @{ S = 'cmd'; A = '/c mkdir <user:TempFolder>\a'; Want = '' }
        @{ S = 'cmd'; A = '/c echo.>C:\L\a.txt'; Want = '' }
        @{ S = 'cmd'; A = '/c cd /d "C:\R&D" && b.cmd'; Want = 'script:b.cmd' }
        @{ S = 'cmd'; A = '/c powershell -File "C:\L\a.ps1"'; Want = 'script:C:\L\a.ps1' }
        @{ S = 'cmd'; A = '/q'; Want = '' }
        @{ S = 'powershell'; A = '-ExecutionPolicy Bypass -Command "& ''C:\L m\a.ps1'' -x 1; exit 0"'; Want = 'script:C:\L m\a.ps1' }
        @{ S = 'powershell'; A = '-NoProfile "C:\L\a.ps1"'; Want = 'script:C:\L\a.ps1' }
        @{ S = 'powershell'; A = '-c "Unblock-File C:\L\a.ps1; C:\L\b.ps1"'; Want = 'script:C:\L\b.ps1' }
        @{ S = 'powershell'; A = '-c "Start-Process powershell -ArgumentList C:\L\a.ps1"'; Want = 'script:C:\L\a.ps1' }
        @{ S = 'powershell'; A = '-c "copy C:\L\a.ps1 C:\M"'; Want = '' }
        @{ S = 'cscript'; A = '//B //nologo C:\L\a.vbs b.vbs'; Want = '!script:C:\L\a.vbs' }
        @{ S = 'cscript'; A = '//nologo'; Want = 'script:' }
        @{ S = 'mshta'; A = 'javascript:close()'; Want = '' }
    ) {
        $r = @(Invoke-LaunchHost -Arg @($S, $A) -Block { param($s, $a) Get-TcpkMsiShellStarts -Shell $s -Arguments $a })
        (@($r | ForEach-Object { $(if ($_.First) { '!' }) + "$($_.Role):$($_.Path)" }) -join ' ') | Should -Be $Want
    }
}

Describe 'Which product is the target' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'tied by a component in the tree'; P = @{}; C = @{}; Want = 'HIGH:Confirmed'; Tie = 'component' }
        @{ Case = 'tied by the install location'; P = @{ InstallLocation = 'C:\Program Files\Acme Suite' }; C = @{ 1 = '' }; Want = 'HIGH:Confirmed'; Tie = 'InstallLocation' }
        @{ Case = 'tied by the location, with another name'; P = @{ InstallLocation = 'C:\Program Files\Acme Suite'; DisplayName = 'Zeta'; Publisher = 'Z' }; C = @{}; Want = 'HIGH:Confirmed' }
        @{ Case = 'the name only'; P = @{}; C = @{ 1 = 'C:\Other\svc.exe' }; Want = 'INFO:Confirmed'; Tie = 'name' }
        @{ Case = 'the publisher only'; P = @{ DisplayName = 'Zeta' }; C = @{ 1 = 'C:\Other\svc.exe' }; Want = 'INFO:Confirmed'; Tie = 'name' }
    ) {
        $r = Invoke-Chk (Box $script:Tool $P $C) (Acme $script:RunTool)
        Get-Rules $r | Should -Be "elevated-writable-binary:$Want"
        if ($Tie) { $r[0].Evidence | Should -Match "target-tie=$Tie" }
        if ($Want -like 'INFO*') { $r[0].Evidence | Should -Not -Match 'boundary=' } else { $r[0].Evidence | Should -Match 'boundary=true' }
    }
    It 'what is open about a product with the name only is not reported' { Invoke-Chk (Box @{ Acl = @{ 'C:\AcmeLib\tool.exe' = 'unread' } } @{} @{ 1 = 'C:\Other\svc.exe' }) (Acme $script:RunTool) | Should -BeNullOrEmpty }
    It 'a drive or Program Files itself is no target' { Get-Rules (Invoke-Chk (Box $script:Tool) (Acme $script:RunTool) 'C:\Program Files') | Should -Be $script:Skip }
    It 'a product with too many components to ask for is named' {
        $many = @(1..305 | ForEach-Object { , @("c$_", ('{{{0:D8}-0000-0000-0000-000000000000}}' -f $_), 'INSTALLDIR', '') })
        $r = Invoke-Chk (Box $script:Tool @{} @{ 1 = 'C:\Other\svc.exe' }) (New-Msi -Actions @(, @('Run', 3090, 'fTool', '', 'NOT Installed')) -Dirs $script:Dirs -Comps $many)
        Get-Rules $r | Should -Be $script:Skip
        $r[0].Evidence | Should -Match '5 of its components'
    }
    It 'a component with a file is asked for before 300 without one' {
        $many = @(1..305 | ForEach-Object { , @("a$_", ('{{{0:D8}-0000-0000-0000-000000000000}}' -f $_), 'INSTALLDIR', '') })
        Get-Rules (Invoke-Chk (Box $script:Tool) (New-Msi -Actions $script:RunTool -Dirs $script:Dirs -Comps ($many + $script:Comps) -Files $script:Files)) | Should -Be $script:Hit
    }
    It 'the products after the first 25 are counted' {
        $reg = @{}
        foreach ($i in 10..39) { $reg["$($script:UD)\Products\$('A' * 30)$i\InstallProperties"] = @{ DisplayName = "Acme $i"; LocalPackage = $script:Cache } }
        $r = Invoke-Chk (Box @{ Reg = $reg }) (Acme @(, @('A', 1, 'x', 'y')))
        Get-Rules $r | Should -Be $script:Skip
        ($r[0] | Out-String -Width 600) | Should -Match '6 products'
        @($script:Opened | Where-Object { $_ -eq $script:Cache }).Count | Should -BeLessOrEqual 50
    }
}

Describe 'What was not read' {
    It '<Case> is named' -ForEach @(
        @{ Case = 'the list of products'; H = { Box @{ Reg = @{ "$($script:UD)\Products" = '!denied' } } }; Want = 'Products' }
        @{ Case = 'one product'; H = { Box @{ Reg = @{ "$($script:UD)\Products\$($script:Packed)\InstallProperties" = '!denied' } } }; Want = '00006109C8' }
        @{ Case = 'permissions of a file'; H = { Box @{ Acl = @{ 'C:\AcmeLib\tool.exe' = 'unread' } } }; Want = 'permissions of C:\\AcmeLib\\tool\.exe' }
        @{ Case = 'the cached package'; H = { Box @{ Acl = @{ 'C:\Windows\Installer\1a2b.msi' = 'unread' } } }; Want = 'cached package C:\\Windows\\Installer\\1a2b\.msi \(unreadable\)' }
        @{ Case = 'a product without a cached package'; H = { Box @{} @{ LocalPackage = '' } }; Want = 'not-recorded' }
        @{ Case = 'the path of a component'; H = { Box @{} @{ InstallLocation = 'C:\Program Files\Acme Suite' } @{ 2 = '!denied' } }; Want = 'path of component cLib' }
        @{ Case = 'a package on a share'; H = { Box @{} @{ LocalPackage = '\\srv\share\a.msi' } }; Want = 'network' }
        @{ Case = 'a package behind a link to a share'; H = { Box @{ Links = @{ 'C:\Windows\Installer' = '\\srv\share' } } }; Want = 'network' }
        @{ Case = 'the repair policy'; H = { Box @{ Reg = @{ $script:Policy = '!denied' } } }; Want = 'SecureRepairPolicy' }
    ) {
        $r = Invoke-Chk (& $H) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $script:Skip
        ($r[0] | Out-String -Width 900) | Should -Match $Want
        (Get-Open).Count | Should -Be 0
    }
    It 'a product that made the check fail is named, and the next one is looked at' {
        $h = Box $script:Tool
        $h.Reg["$($script:UD)\Products\$('A' * 32)\InstallProperties"] = @{ DisplayName = 'Acme One'; InstallLocation = $script:App; LocalPackage = $script:Cache }
        $r = @(Invoke-LaunchHost -H $h -Arg @((Acme $script:RunTool), $script:App) -Block {
            param($msi, $path)
            $script:TT.Msi = $msi
            Mock Read-TcpkMsiDatabase { $script:TT.Msi }
            Mock Get-TcpkServiceDllFileState { 'file' }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMsiProductChanges { if ($Product.DisplayName -eq 'Acme One') { throw 'broken value' } }
            Test-TcpkMsiRepairSurface -Path $path -NameLike 'Acme'
        })
        Get-Rules $r | Should -Be "$($script:Hit) $($script:Skip)"
        @($r | Where-Object { $_.Confidence -eq 'Skipped' })[0].Evidence | Should -Match 'Acme One .*\(broken value\)'
    }
    It 'the reader failed' { Get-Rules (Invoke-Chk (Box $script:Tool) ([pscustomobject]@{ Ok = $false; Error = 'Windows Installer error 110 (open)'; Tables = @{}; Capped = $false; WordCount = -1 })) | Should -Be $script:Skip }
    It '<T> is named and not opened' -ForEach @(
        @{ T = '"\\srv\share\t.exe" /i' }, @{ T = '"S:\t.exe" /i' }, @{ T = '"[UNKNOWNDIR]t.exe"' }, @{ T = 'acmetool.exe /i' }, @{ T = 'bin\tool.exe /i' }
        @{ T = 'rundll32.exe "\\srv\share\x.dll",Go' }, @{ T = '[SystemFolder]cmd.exe /c "\\srv\share\x.cmd"' }
    ) {
        $r = Invoke-Chk (Box) (Acme @(, @('Run', 3106, 'INSTALLDIR', $T)))
        Get-Rules $r | Should -Be $script:Skip
        (Get-Open).Count | Should -Be 0
    }
    It 'a component installed on a share is not opened' {
        $r = Invoke-Chk (Box @{} @{} @{ 4 = '\\srv\share\net.exe' }) (Acme @(, @('Run', 3090, 'fNet', '')))
        (Get-Open).Count | Should -Be 0
        Get-Rules $r | Should -Be $script:Skip
    }
    It 'a file behind a link to a share is not opened' {
        $r = Invoke-Chk (Box (@{ Links = @{ 'C:\AcmeLib' = '\\srv\share\lib' } } + $script:Tool)) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $script:Skip
        @($script:Opened | Where-Object { $_ -like 'C:\AcmeLib*' }).Count | Should -Be 0
    }
}

Describe 'The credential prompt of a repair' {
    It '<Case>: off=<Off>' -ForEach @(
        @{ Case = 'the list of older Windows'; V = 2; L = 'SecureRepairWhitelist'; N = '{90160000-008C-0000-1000-0000000FF1CE}'; Off = $true }
        @{ Case = 'the list of Windows 11 24H2'; V = 2; L = 'SecureRepairAllowlist'; N = '{90160000-008C-0000-1000-0000000FF1CE}'; Off = $true }
        @{ Case = 'another product in the list'; V = 2; L = 'SecureRepairWhitelist'; N = '{00000000-008C-0000-1000-0000000FF1CE}'; Off = $false }
        @{ Case = 'the list without the policy'; V = 1; L = 'SecureRepairWhitelist'; N = '{90160000-008C-0000-1000-0000000FF1CE}'; Off = $false }
    ) {
        $r = Invoke-Chk (Box ($script:Tool + @{ Reg = @{ $script:Policy = @{ SecureRepairPolicy = $V }; "$($script:Policy)\$L" = @{ $N = '' } } })) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $script:Hit
        ($r[0].Evidence -match 'repair-prompt=off') | Should -Be $Off
        ($r[0].Description -match 'any user can start one') | Should -Be $Off
    }
}

Describe 'The working directory of an action' {
    BeforeAll {
        $script:Ghost = @{ Names = @{ 'C:\AcmeLib\tool.exe' = @(@{ Name = 'acmeghost.dll' }) } }
        function Work([string]$Dir, [string]$Cond = '') { Acme @(, @('Run', 3106, $Dir, '"[#fTool]" /i', $Cond)) }
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a subfolder of ProgramData'; D = 'DATADIR'; H = @{}; Want = 'workdir-plant:HIGH:Inferred' }
        @{ Case = 'TempFolder'; D = 'TempFolder'; H = @{}; Want = 'workdir-plant:HIGH:Inferred' }
        @{ Case = 'the install directory'; D = 'INSTALLDIR'; H = @{}; Want = '' }
        @{ Case = 'the directory of the program'; D = 'LIBDIR'; H = @{ Acl = @{ 'C:\AcmeLib' = 'add' } }; Want = 'elevated-writable-binary:MEDIUM:Inferred' }
        @{ Case = 'a program whose imports are found early'; D = 'DATADIR'; H = @{ Names = @{} }; Want = '' }
        @{ Case = 'a directory that is not in the package'; D = 'NOWHERE'; H = @{}; Want = 'not-evaluated:INFO:Skipped' }
    ) {
        $r = Invoke-Chk (Box ($script:Ghost + @{ Files = @('C:\ProgramData\AcmeData\x.txt') }) | ForEach-Object { foreach ($k in $H.Keys) { $_[$k] = $H[$k] }; $_ }) (Work $D)
        Get-Rules $r | Should -Be $Want
        $f = @($r | Where-Object { $_.RuleId -eq 'msi.repair-workdir-plant' })
        if ($f) { $f[0].Evidence | Should -Match 'acmeghost\.dll'; $f[0].Evidence | Should -Match 'unverified=current-directory-step-for-this-import'; $f[0].Evidence | Should -Not -Match 'boundary=' }
    }
    It 'that is protected: the imports of the program are not read' { Invoke-Chk (Box $script:Ghost) (Work 'INSTALLDIR') | Should -BeNullOrEmpty; $script:Asked | Should -Not -Contain 'names' }
    It 'of a removal is MEDIUM' { Get-Rules (Invoke-Chk (Box ($script:Ghost + @{ Files = @('C:\ProgramData\AcmeData\x.txt') })) (Work 'DATADIR' 'REMOVE="ALL"')) | Should -Be 'workdir-plant:MEDIUM:Inferred' }
    It 'whose permissions were not read is named' { Get-Rules (Invoke-Chk (Box ($script:Ghost + @{ Files = @('C:\ProgramData\AcmeData\x.txt'); Acl = @{ 'C:\ProgramData\AcmeData' = 'unread' } })) (Work 'DATADIR')) | Should -Be $script:Skip }
    It 'is LOW when a setting of the host keeps the DLL out' {
        $r = @(Invoke-LaunchHost -H (Box ($script:Ghost + @{ Files = @('C:\ProgramData\AcmeData\x.txt') })) -Arg @((Work 'DATADIR'), $script:App) -Block {
            param($msi, $path)
            $script:TT.Msi = $msi
            Mock Read-TcpkMsiDatabase { $script:TT.Msi }
            Mock Get-TcpkServiceDllFileState { 'file' }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkPlantCaps { [pscustomobject]@{ Caps = @('the current directory is out of the search.'); Tokens = @('plant-blocked=x'); NotRead = @() } }
            Test-TcpkMsiRepairSurface -Path $path -NameLike 'Acme'
        })
        Get-Rules $r | Should -Be 'workdir-plant:LOW:Inferred'
    }
}

Describe 'A property in a repair' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'decides the program'; A = @(, @('Run', 3122, 'CMD', '/q')); Want = 'HIGH:Inferred' }
        @{ Case = 'is an argument'; A = @(, @('Run', 3090, 'fSvc', '--x [CMD]')); Want = 'MEDIUM:Inferred' }
        @{ Case = 'is input of a DLL'; A = @(@('SetD', 51, 'Go', '[CMD]'), @('Go', 3073, 'AcmeCA', 'Go')); Want = '' }
        @{ Case = 'in an action of the first installation'; A = @(, @('Run', 3090, 'fSvc', '--x [CMD]', 'NOT Installed')); Want = '' }
        @{ Case = 'in an action of the removal'; A = @(, @('Run', 3090, 'fSvc', '--x [CMD]', 'REMOVE="ALL"')); Want = '' }
        @{ Case = 'that is not listed'; A = @(, @('Run', 3090, 'fSvc', '--x [OTHER]')); Want = '' }
    ) {
        $r = @(Invoke-Chk (Box) (Acme $A @{ SecureCustomProperties = 'CMD' }) | Where-Object { $_.RuleId -ne 'msi.repair-not-evaluated' })
        $exp = ''; if ($Want) { $exp = "action-property:$Want" }
        Get-Rules $r | Should -Be $exp
    }
    It 'says when a patch can have changed the tables' {
        $r = Invoke-Chk (Box @{ Reg = @{ "$($script:UD)\Products\$($script:Packed)\Patches\AB" = @{}; "$($script:CL)\$($script:Packed)" = @{ Transforms = 'x.mst' } } }) (Acme @(, @('Run', 3122, 'CMD', '/q')) @{ SecureCustomProperties = 'CMD' })
        @($r | Where-Object { $_.RuleId -eq 'msi.repair-action-property' })[0].Evidence | Should -Match 'unverified=patches-applied,transforms-applied$'
    }
    It 'of a product with the name only is INFO' { Get-Rules (Invoke-Chk (Box @{} @{} @{ 1 = 'C:\Other\svc.exe' }) (Acme @(, @('Run', 3122, 'CMD', '/q')) @{ SecureCustomProperties = 'CMD' })) | Should -Be 'action-property:INFO:Inferred' }
}

Describe 'A DLL name of a custom action DLL in the cached package' {
    BeforeAll { $script:Plant = [pscustomobject]@{ Binary = 'AcmeCA'; Actions = @('Go'); Names = @('acmeghost.dll'); Dir = 'C:\Tools'; By = 'BUILTIN\Users'; Bitness = '64'; GapBefore = $false } }
    It 'is a HIGH lead for the target' { Get-Rules (Invoke-Chk (Box @{ Plants = @($script:Plant) }) (Acme @(, @('Go', 3073, 'AcmeCA', 'Go')))) | Should -Be 'msi.custom-action-dll-phantom:HIGH:Inferred' }
    It 'is INFO for a product with the name only' { Get-Rules (Invoke-Chk (Box @{ Plants = @($script:Plant) } @{} @{ 1 = 'C:\Other\svc.exe' }) (Acme @(, @('Go', 3073, 'AcmeCA', 'Go')))) | Should -Be 'msi.custom-action-dll-phantom:INFO:Inferred' }
}

Describe 'A cached package that is gone' {
    BeforeAll {
        function Gone([string]$Last, [hashtable]$More = @{}, [hashtable]$Net = @{}) {
            $h = Box (@{ NoFiles = @($script:Cache) } + $More) @{ InstallLocation = $script:App }
            $h.Reg["$($script:CL)\$($script:Packed)\SourceList"] = @{ PackageName = 'acme.msi'; LastUsedSource = $Last }
            $h.Reg["$($script:CL)\$($script:Packed)\SourceList\Net"] = $Net
            return $h
        }
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a source a standard user can replace'; L = 'n;1;C:\Deploy\'; H = @{ Files = @('C:\Deploy\acme.msi'); Acl = @{ 'C:\Deploy\acme.msi' = 'full' } }; Want = 'source-writable:HIGH:Inferred' }
        @{ Case = 'a missing source a standard user can create'; L = 'n;1;C:\Deploy\'; H = @{ Files = @('C:\Deploy\x.txt'); Acl = @{ 'C:\Deploy' = 'add' } }; Want = 'source-writable:HIGH:Inferred' }
        @{ Case = 'a missing source where Windows lets everybody create it'; L = 'n;1;C:\ProgramData\Acme\'; H = @{ Files = @('C:\ProgramData\Acme\x.txt') }; Want = 'source-writable:MEDIUM:Inferred' }
        @{ Case = 'a protected source'; L = 'n;1;C:\Deploy\'; H = @{ Files = @('C:\Deploy\acme.msi') }; Want = '' }
        @{ Case = 'a source on a share'; L = 'n;1;\\srv\share\'; H = @{}; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a web source'; L = 'u;1;https://example.org/x/'; H = @{}; Want = 'not-evaluated:INFO:Skipped' }
    ) {
        $r = Invoke-Chk (Gone $L $H) (Acme $script:RunTool)
        Get-Rules $r | Should -Be $Want
        (Get-Open).Count | Should -Be 0
        foreach ($f in $r) { "$($f.Evidence)" | Should -Not -Match 'boundary=' }
    }
    It 'takes the further sources into account' {
        Get-Rules (Invoke-Chk (Gone 'n;1;C:\Safe\' @{ Files = @('C:\Safe\x.txt', 'C:\Deploy\acme.msi'); Acl = @{ 'C:\Deploy\acme.msi' = 'full' } } @{ '1' = 'C:\Deploy\' }) (Acme $script:RunTool)) | Should -Be 'source-writable:HIGH:Inferred'
    }
    It 'stops at the first source that holds a protected package' {
        Invoke-Chk (Gone 'n;1;C:\Safe\' @{ Files = @('C:\Safe\acme.msi', 'C:\Deploy\acme.msi'); Acl = @{ 'C:\Deploy\acme.msi' = 'full' } } @{ '1' = 'C:\Deploy\' }) (Acme $script:RunTool) | Should -BeNullOrEmpty
    }
    It 'says when an earlier source was not looked at (<Case>)' -ForEach @(
        @{ Case = 'a share'; L = '\\srv\share\'; A = @{} }
        @{ Case = 'permissions not read'; L = 'C:\Safe\'; A = @{ 'C:\Safe\acme.msi' = 'unread' } }
    ) {
        $r = Invoke-Chk (Gone "n;1;$L" @{ Files = @('C:\Safe\acme.msi', 'C:\Deploy\acme.msi'); Acl = ($A + @{ 'C:\Deploy\acme.msi' = 'full' }) } @{ '1' = 'C:\Deploy\' }) (Acme $script:RunTool)
        Get-Rules $r | Should -Be "$($script:Skip) source-writable:HIGH:Inferred"
        @($r | Where-Object { $_.RuleId -eq 'msi.repair-source-writable' })[0].Evidence | Should -Match 'unverified=installer-takes-a-changed-package,an-earlier-source-was-not-looked-at$'
    }
    It 'is not claimed for a package that could not be looked at' {
        $h = Gone 'n;1;C:\Deploy\' @{ Files = @('C:\Deploy\acme.msi'); Acl = @{ 'C:\Deploy\acme.msi' = 'full'; 'C:\Windows\Installer\1a2b.msi' = 'unread' } }
        Get-Rules (Invoke-Chk $h (Acme $script:RunTool)) | Should -Be $script:Skip
    }
    It 'of a product with the name only is INFO' {
        $h = Gone 'n;1;C:\Deploy\' @{ Files = @('C:\Deploy\acme.msi'); Acl = @{ 'C:\Deploy\acme.msi' = 'full' } }
        $h.Reg["$($script:UD)\Products\$($script:Packed)\InstallProperties"].Remove('InstallLocation')
        Get-Rules (Invoke-Chk $h (Acme $script:RunTool)) | Should -Be 'source-writable:INFO:Inferred'
    }
}

Describe 'In the audit' {
    It 'runs with the names and the path of the target, and is listed as gated by them' {
        $t = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1'))
        $t | Should -Match "_RunCheck 'Test-TcpkMsiRepairSurface'\s+\{ Test-TcpkMsiRepairSurface\s+-NameLike \`$idTerms -Path \`$expanded \}"
        $gated = [regex]::Match($t, '(?s)\$nameGatedChecks = @\((.*?)\r?\n    \)').Groups[1].Value
        $gated | Should -Match "'Test-TcpkMsiRepairSurface'"
        Get-Command Test-TcpkMsiRepairSurface -Module TCPK | Should -Not -BeNullOrEmpty
    }
}
