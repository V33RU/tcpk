#requires -Version 5.1
# What Windows starts for every user (_LogonLaunch.ps1) and Test-TcpkLogonLaunchers. The host is the model
# of TaskDllTargets.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) 'TaskDllTargets.Tests.ps1'), [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-LaunchHost' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    $script:App = 'C:\Program Files\Acme Suite'
    $script:Exe = "$($script:App)\tray.exe"
    $script:Dll = "$($script:App)\acme.dll"
    $script:Lib = 'C:\AcmeLib'
    $script:Cv = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'
    $script:As = 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components'
    $script:Menu = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'
    $script:Ghost = @{ $script:Exe = @(@{ Name = 'tcpkghost.dll' }) }
    # A host with the files of the target, both replaceable by Users unless -More says otherwise.
    function Box([hashtable]$More = @{}) {
        $h = @{ Files = @($script:Exe, $script:Dll, "$($script:Lib)\x.txt"); Acl = @{ $script:Exe = 'full'; $script:Dll = 'full' }; Reg = @{} }
        foreach ($k in $More.Keys) { $h[$k] = $More[$k] }
        return $h
    }
    function Run-Key([object]$Value, [string]$Key = 'Run', [hashtable]$More = @{}) { $h = Box $More; $h.Reg["$($script:Cv)\$Key"] = @{ Acme = $Value }; return $h }
    function Invoke-Chk([hashtable]$H, [string]$Path = $script:App) { @(Invoke-LaunchHost -H $H -Arg @($Path) -Block { param($x) Test-TcpkLogonLaunchers -Path $x }) }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('logon.', '') + ":$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    $script:Hit = 'target-plantable:MEDIUM:Confirmed'
    $script:Skip = 'not-evaluated:INFO:Skipped'
}

Describe 'A program behind a link to a share' {
    It 'is named and its manifest is not read: linked <Kind>' -ForEach @(@{ Kind = 'file'; L = 'C:\Program Files\Acme Suite\tray.exe' }, @{ Kind = 'directory'; L = 'C:\Program Files\Acme Suite' }) {
        $r = @(Invoke-LaunchHost -H (Run-Key '"C:\Program Files\Acme Suite\tray.exe"' 'Run' @{ Links = @{ $L = '\\srv\share\x' } }) -Arg @($script:App) -Block {
            param($x)
            Mock Get-TcpkPeExecutionLevel { $script:TT.Opened.Add("manifest $Path"); '' }
            Test-TcpkLogonLaunchers -Path $x
        })
        Get-Rules $r | Should -Be $script:Skip
        @($script:Opened | Where-Object { $_ -like '*tray.exe' }).Count | Should -Be 0
    }
}

Describe 'A command in an HKLM Run key' {
    It '<V>: <Want>' -ForEach @(
        @{ V = '"C:\Program Files\Acme Suite\tray.exe" /min'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = 'C:\Program Files\Acme Suite\tray.exe /min'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = 'C:\Program Files\Acme Suite\tray'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = @{ Kind = 'ExpandString'; Value = '"%ProgramFiles%\Acme Suite\tray.exe"' }; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = '"%ProgramFiles%\Acme Suite\tray.exe"'; Want = 'target-plantable:MEDIUM:Inferred'; Ev = 'unverified=variable-in-a-text-value-is-expanded' }
        @{ V = 'C:\PROGRA~1\ACMESU~1\tray.exe'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = 'rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Run'; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'loaded-by=rundll32' }
        @{ V = 'C:\Windows\SysWOW64\rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Run'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ V = 'regsvr32 /s "C:\Program Files\Acme Suite\acme.dll"'; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'loaded-by=regsvr32' }
        @{ V = 'cmd.exe /c "C:\Program Files\Acme Suite\tray.exe"'; Want = 'not-evaluated:INFO:Skipped'; Ev = 'argument of another program' }
        @{ V = '"C:\Other\acme.exe" /acme'; Want = '' }
        @{ V = 'rundll32.exe C:\Other\acme.dll,Run'; Want = '' }
        @{ V = 'rundll32.exe shell32.dll,Control_RunDLL'; Want = '' }
        @{ V = '%LOCALAPPDATA%\Acme\tray.exe'; Want = '' }
        @{ V = '\\srv\share\tray.exe'; Want = '' }
        @{ V = 'S:\tray.exe'; Want = '' }
        @{ V = ''; Want = '' }
        @{ V = 7; Want = '' }
    ) {
        $r = @(Invoke-Chk (Run-Key $V))
        Get-Rules $r | Should -Be $Want
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
        foreach ($f in $r) { "$($f.Evidence)" | Should -Not -Match 'boundary=' }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'the file: <Case>' -ForEach @(
        @{ Case = 'only administrators write'; Acl = @{}; Want = '' }
        # Creating files beside a program does not replace it. The import checks judge that directory.
        @{ Case = 'a directory that takes new files'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = '' }
        @{ Case = 'no DACL'; Acl = @{ 'C:\Program Files\Acme Suite\tray.exe' = 'null' }; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ Case = 'permissions not read'; Acl = @{ 'C:\Program Files\Acme Suite\tray.exe' = 'unread'; 'C:\Program Files\Acme Suite' = 'unread' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'missing in a protected directory'; V = '"C:\Program Files\Acme Suite\gone.exe"'; Acl = @{}; Want = '' }
        @{ Case = 'missing in an open directory'; V = '"C:\Program Files\Acme Suite\gone.exe"'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ Case = 'a link to a share'; Links = @{ 'C:\Program Files\Acme Suite\tray.exe' = '\\srv\share\tray.exe' }; Acl = @{ 'C:\Program Files\Acme Suite\tray.exe' = 'full' }; Want = 'not-evaluated:INFO:Skipped' }
    ) {
        if (-not $V) { $V = '"C:\Program Files\Acme Suite\tray.exe"' }
        $h = Run-Key $V 'Run' @{ Acl = $Acl }
        if ($Links) { $h.Links = $Links }
        Get-Rules (Invoke-Chk $h) | Should -Be $Want
    }
    It 'below ProgramData the files keep the permissions of Windows' {
        $f = 'C:\ProgramData\Acme\tray.exe'
        $h = Run-Key "`"$f`"" 'Run' @{ Acl = @{}; Files = @($f) }
        Get-Rules (Invoke-Chk $h 'C:\ProgramData\Acme') | Should -Be ''
        $h.Files = @('C:\ProgramData\Acme\x.txt')
        $r = @(Invoke-Chk $h 'C:\ProgramData\Acme')
        Get-Rules $r | Should -Be $script:Hit -Because 'a missing file can be created there'
        $r[0].Evidence | Should -Match 'acl=windows-default'
    }
}

Describe 'The other launchers' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'RunOnce'; Key = 'RunOnce'; Want = 'target-plantable:LOW:Inferred'; Ev = 'unverified=value-is-run-once' }
        @{ Case = 'the policy'; Key = 'Policies\Explorer\Run'; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'started-by=policy-run:Acme' }
        @{ Case = 'HKCU'; Reg = @{ 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' = @{ Acme = 'X' } }; Want = '' }
        @{ Case = 'the 32-bit view'; Reg = @{ '32|HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' = @{ Acme = 'X' } }; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'launcher=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run \(32-bit view\)' }
        @{ Case = 'Active Setup'; Reg = @{ 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\Acme' = @{ StubPath = 'X' } }; Want = 'target-plantable:MEDIUM:Inferred'; Ev = 'unverified=active-setup-' }
        @{ Case = 'Active Setup, installed'; Reg = @{ 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\Acme' = @{ StubPath = 'X'; IsInstalled = 1 } }; Want = 'target-plantable:MEDIUM:Inferred' }
        @{ Case = 'Active Setup, not installed'; Reg = @{ 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\Acme' = @{ StubPath = 'X'; IsInstalled = 0 } }; Want = '' }
        @{ Case = 'switched off in the Startup list'; Key = 'Run'; Off = 3; Want = 'target-plantable:LOW:Inferred'; Ev = 'unverified=switched-off' }
        @{ Case = 'switched on in the Startup list'; Key = 'Run'; Off = 2; Want = 'target-plantable:MEDIUM:Confirmed' }
    ) {
        $h = Box
        if ($Key) { $h.Reg["$($script:Cv)\$Key"] = @{ Acme = $script:Exe } }
        if ($Reg) { foreach ($k in $Reg.Keys) { $v = @{}; foreach ($n in $Reg[$k].Keys) { $v[$n] = $Reg[$k][$n]; if ("$($v[$n])" -eq 'X') { $v[$n] = $script:Exe } }; $h.Reg[$k] = $v } }
        if ($Off) { $h.Reg["$($script:Cv)\Explorer\StartupApproved\Run"] = @{ Acme = @{ Kind = 'Binary'; Value = [byte[]]@($Off, 0, 0, 0) } } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $Want
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
    }
    It 'a shortcut: <Case>: <Want>' -ForEach @(
        @{ Case = 'StartUp folder'; At = 'StartUp\Acme.lnk'; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'started-by=startup:Acme.lnk' }
        @{ Case = 'StartUp folder, switched off'; At = 'StartUp\Acme.lnk'; Off = $true; Want = 'target-plantable:LOW:Inferred' }
        @{ Case = 'Start Menu'; At = 'Acme\Acme.lnk'; Want = 'target-plantable:LOW:Confirmed'; Ev = 'started-by=start-menu:Acme.lnk' }
        @{ Case = 'Start Menu, the program asks for an administrator'; At = 'Acme\Acme.lnk'; Level = 'requireAdministrator'; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'manifest-level=requireAdministrator' }
        @{ Case = 'Start Menu, the program does not'; At = 'Acme\Acme.lnk'; Level = 'asInvoker'; Want = 'target-plantable:LOW:Confirmed' }
        @{ Case = 'Start Menu, the shortcut asks for an administrator'; At = 'Acme\Acme.lnk'; L = @{ RunAs = $true }; Want = 'target-plantable:MEDIUM:Confirmed'; Ev = 'launcher-asks-for-administrator=true' }
        @{ Case = 'a DLL behind rundll32'; At = 'Acme\Acme.lnk'; L = @{ TargetPath = 'C:\Windows\System32\rundll32.exe'; Arguments = '"C:\Program Files\Acme Suite\acme.dll",Run' }; Want = 'target-plantable:LOW:Confirmed'; Ev = 'loaded-by=rundll32' }
        @{ Case = 'a DLL by name in the start directory'; At = 'Acme\Acme.lnk'; L = @{ TargetPath = 'C:\Windows\System32\rundll32.exe'; Arguments = 'acme.dll,Run'; WorkingDirectory = 'C:\Program Files\Acme Suite' }; Want = 'target-plantable:LOW:Inferred'; Ev = 'unverified=dll-taken-from-the-start-directory' }
        @{ Case = 'a document'; At = 'Acme\Help.lnk'; L = @{ TargetPath = 'C:\Windows\hh.exe'; Arguments = 'C:\Program Files\Acme Suite\help.chm' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'the program of somebody else'; At = 'Acme Suite.lnk'; L = @{ TargetPath = 'C:\Other\tray.exe' }; Want = '' }
        @{ Case = 'a share'; At = 'Acme.lnk'; L = @{ TargetPath = '\\srv\share\tray.exe' }; Want = '' }
        @{ Case = 'a shell object'; At = 'Acme.lnk'; L = @{ TargetPath = '' }; Want = '' }
        @{ Case = 'a file that is no shortcut'; At = 'Acme.url'; Want = '' }
    ) {
        $s = @{ TargetPath = $script:Exe; Arguments = ''; WorkingDirectory = '' }
        if ($L) { foreach ($k in $L.Keys) { $s[$k] = $L[$k] } }
        $h = Box @{ Lnk = @{ "$($script:Menu)\$At" = $s } }
        if ($Level) { $h.Level = @{ $script:Exe = $Level } }
        if ($Off) { $h.Reg["$($script:Cv)\Explorer\StartupApproved\StartupFolder"] = @{ 'Acme.lnk' = @{ Kind = 'Binary'; Value = [byte[]]@(3, 0) } } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $Want
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'the folders of all users are where the registry says' {
        $k = "$($script:Cv)\Explorer\User Shell Folders"
        $h = Box @{ Lnk = @{ 'D:\Shared\Start\Acme.lnk' = @{ TargetPath = $script:Exe }; 'C:\Users\Public\Desktop\Acme.lnk' = @{ TargetPath = $script:Exe } } }
        $r = @(Invoke-Chk $h)
        $r[0].Evidence | Should -Match 'started-by=desktop:Acme.lnk;'
        $h.Reg[$k] = @{ 'Common Startup' = 'D:\Shared\Start' }
        (Invoke-Chk $h)[0].Evidence | Should -Match 'started-by=startup:Acme.lnk,desktop:Acme.lnk;'
        $h.Reg[$k] = @{ 'Common Startup' = '\\srv\share\Start' }
        Get-Rules (Invoke-Chk $h) | Should -Be "$($script:Skip) target-plantable:LOW:Confirmed"
        @($script:Opened | Where-Object { $_ -match '^\\\\' }).Count | Should -Be 0
    }
    It 'a verb: <Case>: <Want>' -ForEach @(
        @{ Case = 'rundll32'; C = 'rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Open %1'; Want = 'target-plantable:LOW:Confirmed'; Ev = 'started-by=verb:AcmeFile\\shell\\open\\command' }
        @{ Case = 'runas'; Verb = 'runas'; C = 'rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Open %1'; Want = 'target-plantable:MEDIUM:Confirmed' }
        @{ Case = 'with DelegateExecute'; C = 'rundll32.exe "C:\Program Files\Acme Suite\acme.dll",Open %1'; D = '{11111111-2222-3333-4444-555555555555}'; Want = 'target-plantable:LOW:Inferred'; Ev = 'unverified=verb-also-has-delegateexecute' }
        @{ Case = 'a program'; C = '"C:\Program Files\Acme Suite\tray.exe" "%1"'; Want = '' }
        @{ Case = 'the short name of the directory'; C = 'rundll32 C:\PROGRA~1\ACMESU~1\acme.dll,Open %1'; Want = 'target-plantable:LOW:Confirmed' }
        @{ Case = 'a DLL of somebody else'; C = 'rundll32.exe "C:\Acme Suite\acme.dll",Open'; Want = '' }
    ) {
        if (-not $Verb) { $Verb = 'open' }
        $v = @{ '' = $C }
        if ($D) { $v.DelegateExecute = $D }
        $r = @(Invoke-Chk (Box @{ Reg = @{ "HKLM\SOFTWARE\Classes\AcmeFile\shell\$Verb\command" = $v } }))
        Get-Rules $r | Should -Be $Want
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
    }
    It 'names what was not read: <K>' -ForEach @(
        @{ K = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' }
        @{ K = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' }
        @{ K = 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components' }
        @{ K = 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\Other' }
        @{ K = ''; Lnk = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Other.lnk' }
    ) {
        $h = Box
        if ($K) { $h.Reg[$K] = '!denied' } else { $h.Lnk = @{ $Lnk = '!denied' } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $script:Skip
        $r[0].Evidence | Should -Match ([regex]::Escape("$K$Lnk (access-denied)"))
    }
    It 'names a registry search that failed, and a directory that was not listed' {
        $r = @(Invoke-LaunchHost -H (Box @{ Lnk = @{ "$($script:Menu)\a.lnk" = @{ TargetPath = 'C:\x.exe' } } }) -Arg @($script:App) -Block {
            param($x)
            Mock Search-TcpkRegData { [pscustomobject]@{ Ok = $false; Keys = @(); Error = 'reg.exe exit code 5' } }
            Mock Get-TcpkChildItemSafe { Add-TcpkScanSkip -Kind 'Unreadable' -ItemPath $Path }
            Test-TcpkLogonLaunchers -Path $x
        })
        $r[0].Evidence | Should -Match 'verbs below HKLM\\SOFTWARE\\Classes \(reg.exe exit code 5\)'
        $r[0].Evidence | Should -Match 'a directory below C:\\ProgramData\\Microsoft\\Windows\\Start Menu \(not readable\)'
    }
    It 'names the key of a verb that was refused' {
        $k = 'HKLM\SOFTWARE\Classes\AcmeFile\shell\open\command'
        $r = @(Invoke-LaunchHost -H (Box @{ Reg = @{ $k = '!denied' } }) -Arg @($script:App, $k) -Block {
            param($x, $key)
            $script:TT.Verb = $key
            Mock Search-TcpkRegData { [pscustomobject]@{ Ok = $true; Keys = @($script:TT.Verb); Error = '' } }
            Test-TcpkLogonLaunchers -Path $x
        })
        Get-Rules $r | Should -Be $script:Skip
        $r[0].Evidence | Should -Match ([regex]::Escape("$k (access-denied)"))
    }
    It 'one finding per file, graded by the strongest launcher' {
        $h = Run-Key "`"$($script:Exe)`"" 'RunOnce' @{ Lnk = @{ "$($script:Menu)\Acme.lnk" = @{ TargetPath = $script:Exe }; "$($script:Menu)\StartUp\Acme.lnk" = @{ TargetPath = $script:Exe } } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $script:Hit
        $r[0].Evidence | Should -Match 'started-by=startup:Acme.lnk,start-menu:Acme.lnk,runonce:Acme;'
        $r[0].Subject | Should -Be $script:Exe
        $r[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It 'takes one file as -Path, ties nothing to a system-wide directory, and returns nothing off Windows' {
        $h = Run-Key "`"$($script:Exe)`""
        Get-Rules (Invoke-Chk $h $script:Exe) | Should -Be $script:Hit
        Get-Rules (Invoke-Chk $h $script:Dll) | Should -Be ''
        Get-Rules (Invoke-Chk $h 'C:\Program Files') | Should -Be $script:Skip
        $h.Off = $true
        (Invoke-Chk $h).Count | Should -Be 0
    }
}

Describe 'The start directory of a shortcut' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a directory Users can write'; S = 'C:\AcmeLib'; Want = 'startin-plant:LOW:Inferred'; Ev = '^names=tcpkghost.dll; imported-by=tray.exe; search-dir=C:\\AcmeLib; .*unverified=current-directory-step-for-this-import$' }
        @{ Case = 'at logon'; At = 'StartUp\a.lnk'; S = 'C:\AcmeLib'; Want = 'startin-plant:MEDIUM:Inferred' }
        @{ Case = 'asking for an administrator'; S = 'C:\AcmeLib'; Level = 'requireAdministrator'; Want = 'startin-plant:MEDIUM:Inferred' }
        @{ Case = 'the directory of the program'; S = '"C:\Program Files\Acme Suite\"'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = '' }
        @{ Case = 'a protected directory'; S = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'read' }; Want = '' }
        @{ Case = 'no DACL'; S = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'null' }; Want = 'startin-plant:LOW:Inferred' }
        @{ Case = 'permissions not read'; S = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'unread' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'the folder of the user'; S = '%HOMEDRIVE%%HOMEPATH%'; Want = '' }
        @{ Case = 'a share'; S = '\\srv\share'; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a mapped drive'; S = 'S:\lib'; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'nothing'; S = ''; Want = '' }
        @{ Case = 'no name gets there'; S = 'C:\AcmeLib'; Imports = @(); Want = '' }
        @{ Case = 'no name gets there, on a share'; S = '\\srv\share'; Imports = @(); Want = '' }
        @{ Case = 'the directory holds the DLL, protected'; S = 'C:\AcmeLib'; Files = 'C:\AcmeLib\tcpkghost.dll'; Want = '' }
        @{ Case = 'the folder below ProgramData'; S = 'C:\ProgramData\Acme'; Want = 'startin-plant:LOW:Inferred'; Ev = 'acl=windows-default' }
        @{ Case = 'a delay import the process may take out of the search'; At = 'StartUp\a.lnk'; S = 'C:\AcmeLib'; Imports = @(@{ Name = 'late.dll'; Delay = $true; NoCwd = $true }); Want = 'startin-plant:LOW:Inferred' }
    ) {
        if (-not $At) { $At = 'Acme\a.lnk' }
        $h = Box @{ Acl = @{ 'C:\AcmeLib' = 'add' }; Names = $script:Ghost; Lnk = @{ "$($script:Menu)\$At" = @{ TargetPath = $script:Exe; WorkingDirectory = $S } } }
        if ($Acl) { $h.Acl = $Acl }
        if ($Files) { $h.Files += $Files }
        if ($null -ne $Imports) { $h.Names = @{ $script:Exe = $Imports } }
        if ($Level) { $h.Level = @{ $script:Exe = $Level } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $Want
        if ($Ev) { $r[0].Evidence | Should -Match $Ev }
        foreach ($f in $r) { "$($f.Evidence)" | Should -Not -Match 'boundary=' }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'one finding per program and directory, and no import is parsed for the usual shortcut' {
        $h = Box @{ Acl = @{ 'C:\AcmeLib' = 'add' }; Names = $script:Ghost; Lnk = @{} }
        foreach ($n in 'a.lnk', 'StartUp\b.lnk') { $h.Lnk["$($script:Menu)\$n"] = @{ TargetPath = $script:Exe; WorkingDirectory = $script:Lib } }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be 'startin-plant:MEDIUM:Inferred'
        $r[0].Evidence | Should -Match 'launcher=\S.*StartUp\\b.lnk;'
        foreach ($n in @($h.Lnk.Keys)) { $h.Lnk[$n].WorkingDirectory = $script:App }
        $null = Invoke-Chk $h
        @($script:Asked | Where-Object { $_ -eq 'names' }).Count | Should -Be 0
    }
}

Describe 'Reading a shortcut' {
    BeforeAll {
        $script:OnWin = ([IO.Path]::DirectorySeparatorChar -eq '\')
        $script:LnkDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-lnk-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:LnkDir -Force | Out-Null
        function Read-Lnk([string[]]$Files) { @(InModuleScope TCPK -Parameters @{ f = $Files } { param($f) Read-TcpkShortcuts -Files $f }) }
    }
    AfterAll {
        if ($script:LnkDir -and (Test-Path -LiteralPath $script:LnkDir)) { Remove-Item -LiteralPath $script:LnkDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'says so when a file was not read' {
        $f = Join-Path $script:LnkDir 'gone.lnk'
        $r = @(Read-Lnk @($f))
        $r.Count | Should -Be 1
        $r[0].Path | Should -Be $f
        $r[0].Error | Should -Not -BeNullOrEmpty
        @(Read-Lnk @()).Count | Should -Be 0
    }
    It 'gives target, arguments, start directory and the administrator flag' {
        if (-not $script:OnWin) { Set-ItResult -Skipped -Because 'shortcuts are read with WScript.Shell'; return }
        $f = Join-Path $script:LnkDir 'a.lnk'
        $sh = New-Object -ComObject WScript.Shell
        $l = $sh.CreateShortcut($f)
        $l.TargetPath = "$env:SystemRoot\System32\rundll32.exe"
        $l.Arguments = 'a.dll,Run'
        $l.WorkingDirectory = '%HOMEDRIVE%\x'
        $l.Save()
        $r = @(Read-Lnk @($f))[0]
        $r.Error | Should -Be ''
        $r.TargetPath | Should -Be "$env:SystemRoot\System32\rundll32.exe"
        $r.Arguments | Should -Be 'a.dll,Run'
        $r.WorkingDirectory | Should -Be '%HOMEDRIVE%\x'
        $r.RunAs | Should -BeFalse
        $b = [IO.File]::ReadAllBytes($f)
        $b[0x15] = $b[0x15] -bor 0x20
        [IO.File]::WriteAllBytes($f, $b)
        @(Read-Lnk @($f))[0].RunAs | Should -BeTrue
    }
}

Describe 'The import checks name a program that starts at logon' {
    BeforeAll {
        # A phantom import of tray.exe, with a load directory Users can write or not.
        function Get-Ctx([hashtable]$H, [bool]$Writable = $true) {
            Invoke-LaunchHost -H $H -Arg @($script:Exe, $script:App, $Writable) -Block {
                param($e, $a, $w)
                $script:TT.Exe = $e
                Mock Get-TcpkPeFiles { [pscustomobject]@{ FullName = $script:TT.Exe; Name = 'tray.exe'; DirectoryName = (Get-TcpkWinPathDir $script:TT.Exe) } }
                $v = [pscustomobject]@{
                    Stem = 'tcpkghost.dll'; Class = 'phantom'; Confidence = 'Confirmed'; LoadDir = $a; LoadKind = 'static'; Bitness = '64'; DependentLoadFlags = 0
                    Writable = [pscustomobject]@{ Evaluated = $true; Writable = $w; By = 'S-1-5-32-545' }
                }
                Get-TcpkDllPlantContext -Verdict $v -ImporterPath $e -Root $a
            }
        }
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a Run value'; Key = 'Run'; W = $true; Want = 'started-at-logon=run:Acme' }
        @{ Case = 'a protected directory'; Key = 'Run'; W = $false; Want = '' }
        @{ Case = 'RunOnce'; Key = 'RunOnce'; W = $true; Want = '' }
        @{ Case = 'nothing starts it'; Key = ''; W = $true; Want = '' }
        @{ Case = 'another program'; Key = 'Run'; V = '"C:\Program Files\Acme Suite\other.exe"'; W = $true; Want = '' }
        # A service says more than a logon.
        @{ Case = 'a service runs it'; Key = 'Run'; W = $true; Svc = $true; Want = '' }
    ) {
        $h = Box
        if (-not $V) { $V = '"C:\Program Files\Acme Suite\tray.exe"' }
        if ($Key) { $h.Reg["$($script:Cv)\$Key"] = @{ Acme = $V } }
        if ($Svc) { $h.Services = @(@{ Name = 'Acme'; PathName = "`"$($script:Exe)`"" }) }
        $c = Get-Ctx $h $W
        (@($c.Evidence | Where-Object { $_ -like 'started-at-logon=*' }) -join ' ') | Should -Be $Want
        if ($Want) {
            $c.Boundary | Should -BeFalse
            $c.Note | Should -Match 'any user of the machine logs on'
            (Get-Ctx (Box) $W).Severity | Should -Be $c.Severity -Because 'the token of another user is no elevation'
        }
    }
    It 'reads the launchers once per audit and again after the caches were cleared' {
        $n = Invoke-LaunchHost -H (Run-Key "`"$($script:Exe)`"") -Block {
            $count = { @($script:TT.Asked | Where-Object { $_ -like '*\CurrentVersion\RunOnce' }).Count }
            $null = Get-TcpkLogonLaunchers; $null = Get-TcpkLogonLaunchers
            & $count
            Clear-TcpkLoaderContextCache -IncludeHost
            $null = Get-TcpkLogonLaunchers
            & $count
        }
        $n | Should -Be @(2, 4) -Because 'there are two registry views'
    }
    It 'walks the classes once for any number of audited directories' {
        $null = Invoke-LaunchHost -H (Box) -Arg @($script:App) -Block { param($x) $null = Test-TcpkLogonLaunchers -Path $x; $null = Test-TcpkLogonLaunchers -Path 'C:\AcmeLib' }
        @($script:Asked | Where-Object { $_ -like 'search *\Classes' }).Count | Should -Be 1
    }
}
