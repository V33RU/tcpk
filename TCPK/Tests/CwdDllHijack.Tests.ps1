#requires -Version 5.1
# The current directory as a step of the DLL search (Test-TcpkCwdDllHijack, _CwdSearch.ps1):
#   whether the host searches it (SafeDllSearchMode, CWDIllegalInDllSearch)
#   who sets it: the working directory of a scheduled task, the folder of an opened file
#   which imported names get that far
#
# The audited tree is real, with byte-built PE files. The task scheduler, the registry, the drive
# table, the system directory and the permissions are stand-ins, so every case gives the same answer
# on any host. Working directories are C:\ paths and never opened.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # The byte-level PE builder of DllPlantNative.Tests.ps1.
    $src = Join-Path (Split-Path $PSCommandPath -Parent) 'DllPlantNative.Tests.ps1'
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TestPe' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    function Imp([string]$Dll, [string]$Fn = 'F') { return @{ Dll = $Dll; Names = @($Fn) } }
    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-cwd-' + [guid]::NewGuid().ToString('N'))
    # A folder with app.exe. -Is for the imports, -Dl for the delay imports.
    function New-App([string]$Name, [object[]]$Is = @((Imp 'tcpkghost.dll')), [object[]]$Dl = @(), [int]$Flags = 0) {
        $dir = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $a = @{ Path = (Join-Path $dir 'app.exe'); Imports = $Is; DelayImports = $Dl }
        if ($Flags) { $a.LoadConfigSize = 0x100; $a.DependentLoadFlags = $Flags }
        $null = New-TestPe @a
        return $dir
    }
    # One task. Principal: SYSTEM unless given.
    function Task([string]$Exe, [string[]]$StartIn, [string]$Uid = 'S-1-5-18', [string]$Gid = '', [int]$Rl = 0, [bool]$On = $true, [string]$Name = '\Acme\Run') {
        [pscustomobject]@{
            Path = $Name; Enabled = $On
            Definition = [pscustomobject]@{
                Principal = [pscustomobject]@{ UserId = $Uid; GroupId = $Gid; RunLevel = $Rl }
                Actions   = @($StartIn | ForEach-Object { [pscustomobject]@{ Type = 0; Path = $Exe; Arguments = ''; WorkingDirectory = $_ } })
            }
        }
    }

    # Runs a block in the module with this host:
    #   Tasks  task objects, or 'failed'
    #   Reg    registry: key -> @{ value name = value }; an int is a DWORD, '!denied' refuses the key.
    #          Subkeys follow from the keys
    #   Dir    directory -> 'yes' (a standard user can add files), 'missing' (and can create it),
    #          'unread'. Any other directory: 'no'
    #   File   file that exists in a working directory -> 'replaceable', 'protected' or 'unread'
    #   Sys    names in the system directory
    #   Link   directory -> link target
    #   Policy what Get-ProcessMitigation returns for app.exe
    function Invoke-Cwd {
        param([hashtable]$H = @{}, [object[]]$Arg = @(), [Parameter(Mandatory)][scriptblock]$Block)
        InModuleScope TCPK -Parameters @{ o = @{ H = $H; Arg = $Arg; Block = $Block; OnWin = ([IO.Path]::DirectorySeparatorChar -eq '\') } } {
            param($o)
            $script:TT = $o.H
            foreach ($n in 'Reg', 'Dir', 'File', 'Link') { if (-not $script:TT[$n]) { $script:TT[$n] = @{} } }
            $script:TT.Opened = New-Object 'System.Collections.Generic.List[string]'
            Mock Assert-TcpkWindows { -not $script:TT.Off }
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.Off }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Test-TcpkDllInSystemDirs { @($script:TT.Sys) -contains $Stem }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@() }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Get-TcpkCimSafe { }
            Mock Test-TcpkTaskListFiltered { $false }
            Mock New-TcpkTaskSchedulerClient {
                if ("$($script:TT.Tasks)" -eq 'failed') { throw 'no scheduler' }
                $f = [pscustomobject]@{ T = @($script:TT.Tasks | Where-Object { $_ }) }
                $f | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
                $f | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($x) $this }
                $f | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($x) $this.T }
                $f | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($x) @() }
                $f
            }
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData' } } }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Error = ''; Vars = @([pscustomobject]@{ Name = 'ACME_ROOT'; Value = "$($script:TT.Var)" }) } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; S = '\Device\LanmanRedirector\;S:0001\srv\share'; X = '\??\C:\Users\me' } } }
            Mock Get-TcpkServiceDllLinkTarget { if ($script:TT.Link.ContainsKey($Path)) { $script:TT.Link[$Path] } else { '' } }
            Mock Get-TcpkPlantGrants {
                $script:TT.Opened.Add($Path)
                $cut = $Path.LastIndexOfAny([char[]]@('\', '/'))
                $dir = $Path.Substring(0, $cut)
                if ($dir.Length -eq 2) { $dir = "$dir\" }
                $r = [pscustomobject]@{ Ok = $true; Anchor = $dir; Needed = 'WriteData/AddFile'; Grants = @() }
                switch ("$($script:TT.Dir[$dir])") {
                    'yes'     { $r.Grants = @('BUILTIN\Users -> WriteData/AddFile') }
                    'missing' { $r.Anchor = 'C:\'; $r.Needed = 'AppendData/AddSubdirectory'; $r.Grants = @('Authenticated Users -> AppendData/AddSubdirectory') }
                    'unread'  { $r.Ok = $false }
                }
                $r
            }
            Mock Get-TcpkStartedFileRisk {
                $script:TT.Opened.Add($Path)
                $r = [pscustomobject]@{ State = ''; Dir = ''; Grants = @(); Unread = '' }
                if ($script:TT.File.ContainsKey($Path)) {
                    if ($script:TT.File[$Path] -eq 'replaceable') { $r.State = 'replaceable'; $r.Grants = @('BUILTIN\Users -> WriteData') }
                    if ($script:TT.File[$Path] -eq 'unread') { $r.Unread = $Path }
                    return $r
                }
                $g = Get-TcpkPlantGrants -Path $Path
                if (-not $g.Ok) { $r.Unread = $g.Anchor } elseif (@($g.Grants).Count) { $r.State = 'missing'; $r.Grants = $g.Grants }
                $r
            }
            Mock Read-TcpkRegKeyRaw {
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                $v = $script:TT.Reg[$Key]
                if ("$v" -eq '!denied') { $r.Ok = $false; $r.Exists = $true; $r.Error = 'access-denied'; return $r }
                $pre = "$Key\"
                $r.SubKeyNames = @($script:TT.Reg.Keys | Where-Object { $_.StartsWith($pre, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Substring($pre.Length).Split('\')[0] } | Select-Object -Unique)
                if ($v) {
                    $r.Values = @($v.Keys | Where-Object { -not $PesterBoundParameters.ContainsKey('ValueName') -or $ValueName -contains $_ } | ForEach-Object {
                        $kind = 'String'
                        if ($v[$_] -is [int]) { $kind = 'DWord' }
                        [pscustomobject]@{ Name = $_; Kind = $kind; Value = $v[$_] }
                    })
                }
                $r.Exists = ($null -ne $v -or $r.SubKeyNames.Count -gt 0)
                $r
            }
            Mock Read-TcpkIfeoMitigation { $script:TT.Policy }
            # The real one compares with '\', so it answers $false for every path off Windows.
            if (-not $o.OnWin) { Mock Test-TcpkPathUnderTarget { "$Value".StartsWith("$InstallDir/") } }
            $clear = { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost }
            & $clear
            try { $argv = $o.Arg; & ([scriptblock]::Create($o.Block.ToString())) @argv } finally { & $clear }
        }
    }
    function Invoke-Check([string]$Path, [hashtable]$H = @{}) { @(Invoke-Cwd -H $H -Arg @($Path) -Block { param($x) Test-TcpkCwdDllHijack -Path $x }) }
    function Get-Rule([object[]]$F, [string]$Rule) { @($F | Where-Object { $_.RuleId -eq "dllsearch.$Rule" }) }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('dllsearch.', '') + ':' + $_.Severity } | Sort-Object) -join ' ') }

    $script:Sm = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    $script:Ifeo = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\app.exe'
    $script:W = 'C:\Acme\work'
    $script:App = New-App 'app'
    $script:Exe = Join-Path $script:App 'app.exe'
    $script:Clean = New-App 'clean' @((Imp 'kernel32.dll'))
    $script:CleanExe = Join-Path $script:Clean 'app.exe'
    $script:K32 = @{ Dll = 'KERNEL32.dll'; Names = @('SetDllDirectoryW') }
    function New-Mitigation([string]$Group, [string]$Name) {
        $p = [pscustomobject]@{ ImageLoad = [pscustomobject]@{ PreferSystem32 = 'NOTSET'; BlockRemoteImageLoads = 'NOTSET'; BlockLowLabelImageLoads = 'NOTSET' }; BinarySignature = [pscustomobject]@{ MicrosoftSignedOnly = 'NOTSET' } }
        $p.$Group.$Name = 'ON'
        return $p
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Get-TcpkCwdSearchPolicy' {
    It '<Case>: <Cwd>, safe mode off <Off>' -ForEach @(
        @{ Case = 'no value'; H = @{}; P = @{}; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=absent'; Hst = '' }
        @{ Case = 'SafeDllSearchMode 1'; H = @{ SafeDllSearchMode = 1 }; P = @{}; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=1 cwd-illegal=absent'; Hst = '' }
        @{ Case = 'SafeDllSearchMode 0'; H = @{ SafeDllSearchMode = 0 }; P = @{}; Cwd = 'searched'; Off = $true; T = 'safe-dll-search=0 cwd-illegal=absent'; Hst = 'safe-dll-search=0' }
        @{ Case = '0xFFFFFFFF for the host'; H = @{ CWDIllegalInDllSearch = -1 }; P = @{}; Cwd = 'removed'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0xFFFFFFFF(global)'; Hst = 'cwd-illegal=0xFFFFFFFF(global)' }
        @{ Case = '2 for the host'; H = @{ CWDIllegalInDllSearch = 2 }; P = @{}; Cwd = 'no-remote'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0x2(global)'; Hst = 'cwd-illegal=0x2(global)' }
        @{ Case = '1 for the host'; H = @{ CWDIllegalInDllSearch = 1 }; P = @{}; Cwd = 'no-webdav'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0x1(global)'; Hst = 'cwd-illegal=0x1(global)' }
        @{ Case = 'another value is the default'; H = @{ CWDIllegalInDllSearch = 7 }; P = @{}; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0x7(global)'; Hst = '' }
        @{ Case = '0xFFFFFFFF for the program'; H = @{}; P = @{ CWDIllegalInDllSearch = -1 }; Cwd = 'removed'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0xFFFFFFFF(ifeo)'; Hst = '' }
        @{ Case = 'the program entry is used instead of the host value'; H = @{ CWDIllegalInDllSearch = -1 }; P = @{ CWDIllegalInDllSearch = 0 }; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=0x0(ifeo)'; Hst = 'cwd-illegal=0xFFFFFFFF(global)' }
        @{ Case = 'a program entry split by path is not used'; H = @{}; P = @{ CWDIllegalInDllSearch = -1; UseFilter = 1 }; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=absent cwd-illegal=not-read'; Hst = ''; Open = 1 }
        @{ Case = 'a value that is no DWORD is not used'; H = @{ SafeDllSearchMode = '0'; CWDIllegalInDllSearch = '2' }; P = @{}; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=not-read cwd-illegal=not-read'; Hst = ''; Open = 2 }
        @{ Case = 'a refused key'; H = '!denied'; P = @{}; Cwd = 'searched'; Off = $false; T = 'safe-dll-search=not-read cwd-illegal=not-read'; Hst = ''; Open = 2 }
    ) {
        $r = Invoke-Cwd -H @{ Reg = @{ $script:Sm = $H; $script:Ifeo = $P } } -Arg @($script:Exe) -Block { param($e) Get-TcpkCwdSearchPolicy -ImagePath $e }
        $r.Cwd | Should -Be $Cwd
        $r.SafeModeOff | Should -Be $Off
        $r.Tokens -join ' ' | Should -Be $T
        $r.HostTokens -join ' ' | Should -Be $Hst
        @($r.NotRead).Count | Should -Be ([int]$Open)
    }
    It 'reads the host values again after the caches were cleared' {
        $r = Invoke-Cwd -H @{ Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } } -Block {
            (Get-TcpkCwdSearchPolicy).SafeModeOff
            $script:TT.Reg = @{}
            (Get-TcpkCwdSearchPolicy).SafeModeOff
            Clear-TcpkDllResolveCache
            (Get-TcpkCwdSearchPolicy).SafeModeOff
        }
        $r | Should -Be @($true, $true, $false)
    }
}

Describe 'Resolve-TcpkTaskStartDir' {
    It "'<Raw>' is <Status> <Dir>" -ForEach @(
        @{ Raw = ''; Status = 'default'; Dir = '' }
        @{ Raw = ' "" '; Status = 'default'; Dir = '' }
        @{ Raw = 'C:\Acme\work'; Status = 'local'; Dir = 'C:\Acme\work' }
        @{ Raw = 'C:\Acme\work\'; Status = 'local'; Dir = 'C:\Acme\work' }
        @{ Raw = '"C:\Acme Inc\work dir"'; Status = 'local'; Dir = 'C:\Acme Inc\work dir' }
        @{ Raw = 'C:/Acme/work'; Status = 'local'; Dir = 'C:\Acme\work' }
        @{ Raw = 'C:\'; Status = 'local'; Dir = 'C:\' }
        @{ Raw = 'C:'; Status = 'unrooted'; Dir = '' }
        @{ Raw = 'work'; Status = 'unrooted'; Dir = '' }
        @{ Raw = '.'; Status = 'unrooted'; Dir = '' }
        @{ Raw = '\work'; Status = 'unrooted'; Dir = '' }
        @{ Raw = '%ProgramData%\Acme'; Status = 'local'; Dir = 'C:\ProgramData\Acme' }
        @{ Raw = '%ACME_ROOT%\data'; Status = 'local'; Dir = 'C:\Root\data' }
        @{ Raw = '%TEMP%'; Status = 'unresolved-variable'; Dir = '' }
        @{ Raw = '%USERPROFILE%\Acme'; Status = 'unresolved-variable'; Dir = '' }
        @{ Raw = '%NOSUCHVARIABLE%\Acme'; Status = 'unresolved-variable'; Dir = '' }
        @{ Raw = '\\srv\share\work'; Status = 'network'; Dir = '' }
        @{ Raw = 'S:\work'; Status = 'mapped-drive'; Dir = '' }
        @{ Raw = 'X:\work'; Status = 'other-drive'; Dir = '' }
        @{ Raw = 'Q:\work'; Status = 'other-drive'; Dir = '' }
        @{ Raw = 'C:\Acme\link\work'; Status = 'network'; Dir = '' }
    ) {
        $r = Invoke-Cwd -H @{ Var = 'C:\Root'; Link = @{ 'C:\Acme\link' = '\\srv\share' } } -Arg @($Raw) -Block { param($x) Resolve-TcpkTaskStartDir -Raw $x }
        $r.Status | Should -Be $Status
        $r.Dir | Should -Be $Dir
    }
}

Describe 'The loader index keeps the working directory of a task' {
    It 'of every action that starts the image, as stored' {
        $r = Invoke-Cwd -H @{ Tasks = @((Task 'C:\T\a.exe' @('%ProgramData%\One', '', 'C:\Two', 'C:\Two')), (Task 'C:\T\b.exe' @(''))) } -Block {
            $m = @{}
            $st = Add-TcpkLoaderTasks -Map $m
            [pscustomobject]@{ State = $st; A = $m['c:\t\a.exe'].ToArray(); B = $m['c:\t\b.exe'].ToArray() }
        }
        $r.State | Should -Be 'evaluated'
        $r.A.Count | Should -Be 1 -Because 'one task under one account is one context'
        $r.A[0].StartIn | Should -Be @('%ProgramData%\One', 'C:\Two')
        $r.A[0].Tag | Should -Be 'task:\Acme\Run:LocalSystem'
        @($r.B[0].StartIn).Count | Should -Be 0
    }
}

Describe 'Scheduled task with a working directory' {
    It 'SYSTEM, a directory Users can write and a name found nowhere earlier: HIGH, Inferred, with a boundary' {
        $f = @(Invoke-Check $script:App @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' } })
        Get-Rules $f | Should -Be 'cwd-plant:HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].File | Should -Be $script:Exe
        $f[0].Subject | Should -Be "$($script:Exe)|$($script:W)"
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Evidence | Should -BeLike "names=tcpkghost.dll; imported-by=app.exe; cwd=C:\Acme\work; cwd-controller=task:\Acme\Run; writable-by=BUILTIN\Users*; safe-dll-search=absent; cwd-illegal=absent; loader=task:\Acme\Run:LocalSystem; loader-class=system; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\Acme\work; boundary=true; unverified=*"
        $f[0].Description | Should -Match 'Not verified'
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'another named account'; T = @{ Uid = 'S-1-5-21-1-2-3-1002' }; Want = 'cwd-plant:HIGH'; Class = 'service-account' }
        @{ Case = 'Users at the highest run level'; T = @{ Uid = ''; Gid = 'S-1-5-32-545'; Rl = 1 }; Want = 'cwd-plant:MEDIUM'; Class = 'elevated' }
        @{ Case = 'Users, limited: whoever logs on, no boundary'; T = @{ Uid = ''; Gid = 'S-1-5-32-545' }; Want = '' }
        @{ Case = 'the scanning account, limited'; T = @{ Uid = 'S-1-5-21-1-2-3-1001' }; Want = '' }
        @{ Case = 'a disabled task'; T = @{ On = $false }; Want = '' }
    ) {
        $f = @(Invoke-Check $script:App @{ Tasks = (Task $script:Exe $script:W @T); Dir = @{ $script:W = 'yes' } })
        Get-Rules $f | Should -Be $Want
        if ($Want) { $f[0].Evidence | Should -Match "loader-class=$Class;.*boundary=true" }
    }
    It 'a program outside the audited tree with the same name: nothing' {
        Get-Rules (Invoke-Check $script:App @{ Tasks = (Task 'C:\Other\app.exe' $script:W); Dir = @{ $script:W = 'yes' } }) | Should -Be ''
    }
    It 'a tree that holds the whole machine ties nothing to a target: INFO, no boundary' {
        $f = @(Invoke-Cwd -H @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' } } -Arg @($script:App) -Block {
            param($x)
            Mock Test-TcpkLoadPointRootTooBroad { $true }
            Test-TcpkCwdDllHijack -Path $x
        })
        Get-Rules $f | Should -Be 'cwd-plant:INFO'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].AttributionBasis | Should -Be 'name-match-only'
    }
    It 'one task, two directories: a finding for each' {
        $f = @(Invoke-Check $script:App @{ Tasks = (Task $script:Exe @($script:W, 'C:\Two')); Dir = @{ $script:W = 'yes'; 'C:\Two' = 'yes' } })
        @($f | ForEach-Object { $_.Subject.Split('|')[1] }) | Should -Be @($script:W, 'C:\Two')
    }
    It 'two tasks, one directory: one finding with the stronger account' {
        $t = @((Task $script:Exe $script:W '' 'S-1-5-32-545' 1 -Name '\Acme\Logon'), (Task $script:Exe "$($script:W)\"))
        $f = @(Invoke-Check $script:App @{ Tasks = $t; Dir = @{ $script:W = 'yes' } })
        Get-Rules $f | Should -Be 'cwd-plant:HIGH'
        $f[0].Evidence | Should -Match 'cwd-controller=task:\\Acme\\Logon,task:\\Acme\\Run;'
    }
    It 'a missing directory a standard user can create: HIGH, and the finding says it is missing' {
        $f = @(Invoke-Check $script:App @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'missing' } })
        Get-Rules $f | Should -Be 'cwd-plant:HIGH'
        $f[0].Evidence | Should -Match 'cwd-missing=true; creatable-under=C:\\;'
        $f[0].Description | Should -Match 'does not exist'
    }
    It 'no working directory, the directory of the program, a directory only administrators write: nothing' {
        foreach ($w in '', $script:W, 'C:\Windows\System32') { Get-Rules (Invoke-Check $script:App @{ Tasks = (Task $script:Exe $w) }) | Should -Be '' -Because "'$w'" }
        # Its own directory is the application directory: Test-TcpkPhantomDlls reports it.
        $f = @(Invoke-Cwd -H @{ Tasks = (Task $script:Exe 'C:\own'); Dir = @{ 'C:\own' = 'yes' } } -Arg @($script:App) -Block {
            param($x)
            $script:TT.Own = $x
            Mock Resolve-TcpkTaskStartDir { [pscustomobject]@{ Status = 'local'; Dir = $script:TT.Own } }
            $script:TT.Dir[$x] = 'yes'
            Test-TcpkCwdDllHijack -Path $x
        })
        Get-Rules $f | Should -Be ''
    }

    Context 'no name that a standard user could supply' {
        It '<Case>: <Want>, no boundary' -ForEach @(
            @{ Case = 'SYSTEM'; T = @{}; Want = 'task-cwd-writable:MEDIUM' }
            @{ Case = 'elevated for whoever logs on'; T = @{ Uid = ''; Gid = 'S-1-5-32-545'; Rl = 1 }; Want = 'task-cwd-writable:LOW' }
        ) {
            $f = @(Invoke-Check $script:Clean @{ Tasks = (Task $script:CleanExe $script:W @T); Dir = @{ $script:W = 'yes' } })
            Get-Rules $f | Should -Be $Want
            $f[0].Confidence | Should -Be 'Inferred'
            $f[0].Evidence | Should -Not -Match 'boundary=true|names=|plant-dir='
        }
        It 'the program is the only one looked at when -Path is a file' {
            $x = New-App 'two'
            $null = New-TestPe -Path (Join-Path $x 'other.exe') -Imports @((Imp 'tcpkghost.dll'))
            $h = @{ Tasks = (Task (Join-Path $x 'app.exe') $script:W); Dir = @{ $script:W = 'yes' } }
            Get-Rules (Invoke-Check (Join-Path $x 'app.exe') $h) | Should -Be 'cwd-plant:HIGH'
            Get-Rules (Invoke-Check (Join-Path $x 'other.exe') $h) | Should -Be ''
        }
    }

    Context 'the directory already holds the DLL' {
        It '<State>: <Want>' -ForEach @(
            @{ State = 'replaceable'; D = 'no'; Want = 'cwd-plant:HIGH' }
            @{ State = 'protected'; D = 'no'; Want = '' }
            # Files can be added beside it, which does not change the DLL that is loaded.
            @{ State = 'protected'; D = 'yes'; Want = 'task-cwd-writable:MEDIUM' }
            @{ State = 'unread'; D = 'no'; Want = 'cwd-not-evaluated:INFO' }
        ) {
            $f = @(Invoke-Check $script:App @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = $D }; File = @{ "$($script:W)\tcpkghost.dll" = $State } })
            Get-Rules $f | Should -Be $Want
            if ($State -eq 'replaceable') {
                $f[0].Evidence | Should -Match '^replaceable=tcpkghost\.dll;'
                $f[0].Description | Should -Match 'can replace it'
                $f[0].Description | Should -Not -Match 'can create files there'
            }
        }
    }

    Context 'which names get to the current directory' {
        BeforeAll {
            function Get-Names([string]$Dir, [hashtable]$H = @{}) {
                $h2 = @{ Tasks = (Task (Join-Path $Dir 'app.exe') $script:W); Dir = @{ $script:W = 'yes' } }
                foreach ($k in $H.Keys) { $h2[$k] = $H[$k] }
                $script:Last = @(Invoke-Check $Dir $h2)
                $hit = @(Get-Rule $script:Last 'cwd-plant')
                if (-not $hit.Count) { return '' }
                return [regex]::Match($hit[0].Evidence, '^names=([^;]*)').Groups[1].Value
            }
        }
        It 'not a static import whose DependentLoadFlags leave it out; its delay import stays' {
            $x = New-App 'flags' @((Imp 'tcpkghost.dll')) @((Imp 'tcpklazy.dll')) 0x1000
            Get-Names $x | Should -Be 'tcpklazy.dll(delay)'
        }
        It 'names of a DLL the program loads, not of one it does not' {
            $x = New-App 'closure' @((Imp 'mid.dll'))
            $null = New-TestPe -Path (Join-Path $x 'mid.dll') -Imports @((Imp 'tcpkdeep.dll'))
            $null = New-TestPe -Path (Join-Path $x 'plugin.dll') -Imports @((Imp 'tcpkplug.dll'))
            Get-Names $x | Should -Be 'tcpkdeep.dll'
            $script:Last[0].Evidence | Should -Match 'imported-by=mid\.dll;'
        }
        It 'a System32 name only when SafeDllSearchMode is 0' {
            $x = New-App 'sys' @((Imp 'tcpksys.dll'))
            Get-Names $x @{ Sys = @('tcpksys.dll') } | Should -Be ''
            Get-Rules $script:Last | Should -Be 'task-cwd-writable:MEDIUM'
            Get-Names $x @{ Sys = @('tcpksys.dll'); Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } } | Should -Be 'tcpksys.dll'
            Get-Rules $script:Last | Should -Be 'cwd-plant:HIGH cwd-policy:INFO'
            # PreferSystem32 takes that name from System32 first.
            $h = @{ Sys = @('tcpksys.dll'); Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 }; $script:Ifeo = @{ MitigationOptions = 1 } }; Policy = (New-Mitigation 'ImageLoad' 'PreferSystem32') }
            Get-Names $x $h | Should -Be ''
        }
        It 'a delay import of a process that imports SetDllDirectory: LOW without a boundary, unless another name is free' {
            $x = New-App 'setdir' @($script:K32) @((Imp 'tcpklazy.dll'))
            Get-Names $x | Should -Be 'tcpklazy.dll(delay)'
            $script:Last[0].Severity | Should -Be 'LOW'
            $script:Last[0].Evidence | Should -Not -Match 'boundary=true|plant-dir='
            $script:Last[0].Description | Should -Match 'SetDllDirectory'
            $y = New-App 'setdir2' @($script:K32, (Imp 'tcpkghost.dll')) @((Imp 'tcpklazy.dll'))
            Get-Names $y | Should -Be 'tcpkghost.dll'
            $script:Last[0].Severity | Should -Be 'HIGH'
        }
        It 'the same for a DLL that a program without SetDllDirectory loads too' {
            # app.exe is the program of the task. other.exe leaves the current directory in its own search only.
            $x = New-App 'setdir3' @($script:K32, (Imp 'common.dll'))
            $null = New-TestPe -Path (Join-Path $x 'common.dll') -DelayImports @((Imp 'tcpklazy.dll'))
            $null = New-TestPe -Path (Join-Path $x 'other.exe') -Imports @((Imp 'common.dll'))
            Get-Names $x | Should -Be 'tcpklazy.dll(delay)'
            $script:Last[0].Severity | Should -Be 'LOW'
            $script:Last[0].Evidence | Should -Not -Match 'boundary=true|plant-dir='
        }
        It 'the same name as a delay import of the program and a static import of its DLL is no LOW, DLL read <Order>' -ForEach @(
            @{ Order = 'first'; Desc = $false }
            @{ Order = 'last'; Desc = $true }
        ) {
            $x = New-App "both$Order" @($script:K32, (Imp 'aaa.dll')) @((Imp 'tcpkghost.dll'))
            $null = New-TestPe -Path (Join-Path $x 'aaa.dll') -Imports @((Imp 'tcpkghost.dll'))
            $f = @(Invoke-Cwd -H @{ Tasks = (Task (Join-Path $x 'app.exe') $script:W); Dir = @{ $script:W = 'yes' }; Sys = @('kernel32.dll', 'kernel32'); Desc = $Desc } -Arg @($x) -Block {
                param($x)
                $script:TT.Pe = @(Get-TcpkPeFiles -Path $x | Sort-Object Name -Descending:$script:TT.Desc)
                Mock Get-TcpkPeFiles { $script:TT.Pe }
                Test-TcpkCwdDllHijack -Path $x
            })
            Get-Rules $f | Should -Be 'cwd-plant:HIGH'
            $f[0].Evidence | Should -BeLike 'names=tcpkghost.dll; imported-by=aaa.dll; *'
        }
        It 'a long list is cut with a count' {
            $x = New-App 'many' @(1..15 | ForEach-Object { Imp ('tcpkn{0:00}.dll' -f $_) })
            Get-Names $x | Should -BeLike '*,tcpkn12.dll,(+3 more)'
        }
        It 'says so when the import walk stopped at its cap' {
            $f = @(Invoke-Cwd -H @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' } } -Arg @($script:App) -Block {
                param($x)
                $keep = $script:TcpkLoaderClosureCap
                $script:TcpkLoaderClosureCap = 0
                try { Test-TcpkCwdDllHijack -Path $x } finally { $script:TcpkLoaderClosureCap = $keep }
            })
            (Get-Rule $f 'cwd-not-evaluated')[0].Evidence | Should -Match 'import walk stopped at its cap'
        }
    }

    Context 'settings that keep the current directory out' {
        It '<Case>: <Want>' -ForEach @(
            @{ Case = 'CWDIllegalInDllSearch 0xFFFFFFFF for the program'; P = @{ CWDIllegalInDllSearch = -1 }; Want = 'LOW'; Tok = 'cwd-illegal=0xFFFFFFFF\(ifeo\)' }
            @{ Case = 'the same for the host'; S = @{ CWDIllegalInDllSearch = -1 }; Want = 'LOW'; Tok = 'cwd-illegal=0xFFFFFFFF\(global\)' }
            @{ Case = 'for the host, with an exception for the program'; S = @{ CWDIllegalInDllSearch = -1 }; P = @{ CWDIllegalInDllSearch = 0 }; Want = 'HIGH'; Tok = 'cwd-illegal=0x0\(ifeo\)' }
            @{ Case = 'CWDIllegalInDllSearch 2 is about shares'; S = @{ CWDIllegalInDllSearch = 2 }; Want = 'HIGH'; Tok = 'cwd-illegal=0x2\(global\)' }
            @{ Case = 'a value that was not read is not credited'; P = '!denied'; Want = 'HIGH'; Tok = 'cwd-illegal=not-read' }
            @{ Case = 'only images signed by Microsoft'; P = @{ MitigationOptions = 1 }; M = @('BinarySignature', 'MicrosoftSignedOnly'); Want = 'LOW'; Tok = 'image-load-policy=ms-signed-only\(ifeo\)' }
            @{ Case = 'a policy that was not decoded is not credited'; P = @{ MitigationOptions = 1 }; Want = 'HIGH'; Tok = 'image-load-policy=not-read\(app\.exe\)' }
        ) {
            $reg = @{}
            if ($S) { $reg[$script:Sm] = $S }
            if ($P) { $reg[$script:Ifeo] = $P }
            $h = @{ Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' }; Reg = $reg }
            if ($M) { $h.Policy = New-Mitigation @M }
            $f = @(Get-Rule (Invoke-Check $script:App $h) 'cwd-plant')
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be $Want
            $f[0].Evidence | Should -Match $Tok
            ($f[0].Evidence -match 'boundary=true') | Should -Be ($Want -eq 'HIGH')
            # The writable directory alone follows the same rule.
            $h.Tasks = Task $script:CleanExe $script:W
            $f = @(Get-Rule (Invoke-Check $script:Clean $h) 'task-cwd-writable')
            $f[0].Severity | Should -Be $(if ($Want -eq 'HIGH') { 'MEDIUM' } else { 'LOW' })
        }
    }

    Context 'what could not be looked at' {
        It "a working directory '<Raw>' is named, and never opened" -ForEach @(
            @{ Raw = '\\srv\share\work'; Why = 'network' }
            @{ Raw = 'S:\work'; Why = 'mapped-drive' }
            @{ Raw = '%USERPROFILE%\Acme'; Why = 'unresolved-variable' }
            @{ Raw = 'work'; Why = 'unrooted' }
        ) {
            $r = Invoke-Cwd -H @{ Tasks = (Task $script:Exe $Raw) } -Arg @($script:App) -Block {
                param($x)
                $f = @(Test-TcpkCwdDllHijack -Path $x)
                [pscustomobject]@{ F = $f; Opened = @($script:TT.Opened | Where-Object { $_ -notlike "$x*" }) }
            }
            Get-Rules $r.F | Should -Be 'cwd-not-evaluated:INFO'
            $r.F[0].Confidence | Should -Be 'Skipped'
            $r.F[0].Evidence | Should -Match ([regex]::Escape("task \Acme\Run: working directory '$Raw' ($Why)"))
            $r.Opened.Count | Should -Be 0
        }
        It 'a DLL in the working directory that is a link to a share is named, and never opened' {
            $dll = "$($script:W)\tcpkghost.dll"
            $r = Invoke-Cwd -H @{ Tasks = (Task $script:Exe $script:W); Link = @{ $dll = '\\srv\share\x.dll' } } -Arg @($script:App) -Block {
                param($x)
                [pscustomobject]@{ F = @(Test-TcpkCwdDllHijack -Path $x); Opened = $script:TT.Opened }
            }
            Get-Rules $r.F | Should -Be 'cwd-not-evaluated:INFO'
            $r.F[0].Evidence | Should -Match 'tcpkghost\.dll \(a link to a share\)'
            $r.Opened | Should -Not -Contain $dll
        }
        It 'permissions that were not read, with and without a name' {
            foreach ($x in @(@($script:App, $script:Exe), @($script:Clean, $script:CleanExe))) {
                $f = @(Invoke-Check $x[0] @{ Tasks = (Task $x[1] $script:W); Dir = @{ $script:W = 'unread' } })
                Get-Rules $f | Should -Be 'cwd-not-evaluated:INFO'
                $f[0].Evidence | Should -Match 'permissions of C:\\Acme\\work'
            }
        }
        It 'the task list, and the host values' {
            $f = @(Invoke-Check $script:App @{ Tasks = 'failed'; Reg = @{ $script:Sm = '!denied' } })
            Get-Rules $f | Should -Be 'cwd-not-evaluated:INFO'
            $f[0].Evidence | Should -Match 'not evaluated \(3\): scheduled tasks: list failed; .*SafeDllSearchMode; .*CWDIllegalInDllSearch$'
        }
        It 'more than 20 items: the rest is counted' {
            $reg = @{}
            1..25 | ForEach-Object { $reg['HKLM\SOFTWARE\Classes\.x{0:00}' -f $_] = '!denied' }
            (Invoke-Check $script:App @{ Reg = $reg })[0].Evidence | Should -Match '^not evaluated \(25\): .*; \(\+5 more\)$'
        }
    }
    It 'off Windows: nothing' {
        Get-Rules (Invoke-Check $script:App @{ Off = $true; Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' }; Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } }) | Should -Be ''
    }
    It 'a tree without a program: nothing, host values included' {
        $x = Join-Path $script:FixDir 'noexe'
        New-Item -ItemType Directory -Path $x -Force | Out-Null
        $null = New-TestPe -Path (Join-Path $x 'a.dll') -Imports @((Imp 'tcpkghost.dll'))
        Get-Rules (Invoke-Check $x @{ Tasks = 'failed'; Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } }) | Should -Be ''
    }
}

Describe 'Working directories with the permissions Windows ships' {
    # The entries are those of a default installation, judged by the evaluator of the module.
    It '<Dir>, <Aces>: <Want>, without a DLL name <Bare>' -ForEach @(
        @{ Dir = 'C:\'; A = @(@('S-1-5-32-545', 0x1200a9, $false), @('S-1-5-11', 0x4, $false), @('S-1-5-11', 0x1301bf, $true)); Aces = 'default'; Want = ''; Bare = '' }
        @{ Dir = 'C:\Program Files\Other'; A = @(, @('S-1-5-32-545', 0x1200a9, $false)); Aces = 'default'; Want = ''; Bare = '' }
        @{ Dir = 'C:\Windows\System32'; A = @(, @('S-1-5-32-545', 0x1200a9, $false)); Aces = 'default'; Want = ''; Bare = '' }
        @{ Dir = 'C:\Users\svc\work'; A = @(, @('S-1-5-21-1-2-3-1005', 0x1f01ff, $false)); Aces = 'default'; Want = ''; Bare = '' }
        # These let every user add files. On its own that is how Windows ships; with a DLL name that
        # is searched for there the task is exposed.
        @{ Dir = 'C:\ProgramData\Acme'; A = @(@('S-1-5-32-545', 0x1200a9, $false), @('S-1-5-32-545', 0x116, $false)); Aces = 'default'; Want = 'cwd-plant:HIGH'; Bare = ''; Stock = $true }
        @{ Dir = 'C:\Windows\Temp'; A = @(, @('S-1-5-32-545', 0x100026, $false)); Aces = 'default'; Want = 'cwd-plant:HIGH'; Bare = ''; Stock = $true }
        @{ Dir = 'C:\gone'; Up = 'C:\'; A = @(, @('S-1-5-11', 0x4, $false)); Aces = 'default of the volume root, directory missing'; Want = 'cwd-plant:HIGH'; Bare = ''; Stock = $true }
        # Not what Windows sets.
        @{ Dir = 'C:\ProgramData\Acme'; A = @(, @('S-1-1-0', 0x1f01ff, $false)); Aces = 'Everyone full control'; Want = 'cwd-plant:HIGH'; Bare = 'task-cwd-writable:MEDIUM' }
        @{ Dir = 'C:\Acme\work'; A = @(, @('S-1-5-32-545', 0x116, $false)); Aces = 'Users create files'; Want = 'cwd-plant:HIGH'; Bare = 'task-cwd-writable:MEDIUM' }
    ) {
        $at = $Dir
        $bit = 'WriteData/AddFile'
        if ($Up) { $at = $Up; $bit = 'AppendData/AddSubdirectory' }
        $run = {
            param($x)
            Mock Get-TcpkFileAceList {
                $list = @(foreach ($a in $script:TT.Ace) { [pscustomobject]@{ Type = 'allow'; Sid = $a[0]; Mask = $a[1]; InheritOnly = $a[2] } })
                [pscustomobject]@{ Ok = $true; Aces = $list; NullDacl = $false }
            }
            Mock Get-TcpkPlantGrants {
                $l = Get-TcpkFileAceList -Path $script:TT.Cwd
                $g = @(Format-TcpkFileGrants -List $l -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$script:TT.Bit]))
                [pscustomobject]@{ Ok = $true; Anchor = $script:TT.Cwd; Needed = $script:TT.Bit; Grants = $g }
            }
            Test-TcpkCwdDllHijack -Path $x
        }
        $f = @(Invoke-Cwd -H @{ Tasks = (Task $script:Exe $Dir); Ace = $A; Cwd = $at; Bit = $bit } -Arg @($script:App) -Block $run)
        Get-Rules $f | Should -Be $Want
        if ($Want) {
            $f[0].Evidence.Contains('; acl=windows-default; ') | Should -Be ([bool]$Stock)
            $f[0].Description.Contains('Windows sets this permission') | Should -Be ([bool]$Stock)
        }
        Get-Rules (Invoke-Cwd -H @{ Tasks = (Task $script:CleanExe $Dir); Ace = $A; Cwd = $at; Bit = $bit } -Arg @($script:Clean) -Block $run) | Should -Be $Bare
        # A file that can be replaced is never the default of the directory.
        if ($Stock -and -not $Up) {
            $r = @(Invoke-Cwd -H @{ Tasks = (Task $script:Exe $Dir); Ace = $A; Cwd = $at; Bit = $bit; File = @{ "$Dir\tcpkghost.dll" = 'replaceable' } } -Arg @($script:App) -Block $run)
            Get-Rules $r | Should -Be 'cwd-plant:HIGH'
            $r[0].Evidence | Should -BeLike '*replaceable=tcpkghost.dll*'
            $r[0].Evidence | Should -Not -Match 'acl='
        }
    }
}

Describe 'File types that open with the program' {
    BeforeAll {
        $script:Hk = 'HKLM\SOFTWARE\Classes'
        function Get-Reg([string]$Command, [string]$Hive = $script:Hk, [hashtable]$Ext = @{ '' = 'Acme.Doc' }) {
            return @{ "$Hive\.abc" = $Ext; "$Hive\Acme.Doc\shell\open\command" = @{ '' = $Command } }
        }
        $script:Open = '"' + $script:Exe + '" "%1"'
    }
    It 'a name found nowhere earlier: MEDIUM, Inferred, no boundary' {
        $f = @(Invoke-Check $script:App @{ Reg = (Get-Reg $script:Open) })
        Get-Rules $f | Should -Be 'document-dir-plant:MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -BeLike 'names=tcpkghost.dll; imported-by=app.exe; cwd-controller=fileassoc:.abc; safe-dll-search=absent; cwd-illegal=absent; loader=none-found; loader-class=none-found; unverified=*'
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It 'every name is found earlier: nothing' {
        Get-Rules (Invoke-Check $script:Clean @{ Reg = (Get-Reg ('"' + $script:CleanExe + '" "%1"')) }) | Should -Be ''
    }
    It 'registered <Case>: <Want>' -ForEach @(
        @{ Case = 'for the current user'; Hive = 'HKCU\Software\Classes'; Want = 'document-dir-plant:MEDIUM' }
        @{ Case = 'through OpenWithProgids'; Ext = @{}; Owp = $true; Want = 'document-dir-plant:MEDIUM' }
        @{ Case = 'under a ProgID no extension names'; Ext = @{ '' = 'Other.Doc' }; Want = '' }
        @{ Case = 'without quotes'; Cmd = '{0} %1'; Want = 'document-dir-plant:MEDIUM' }
        @{ Case = 'with a machine variable'; Cmd = '"%ACME_ROOT%{1}app.exe" /o "%1"'; Want = 'document-dir-plant:MEDIUM' }
        @{ Case = 'with another program of the same name'; Cmd = '"C:\Other\app.exe" "%1"'; Want = '' }
        @{ Case = 'with the program as an argument of another'; Cmd = '"C:\Other\start.exe" "{0}" "%1"'; Want = '' }
        @{ Case = 'with no command'; Cmd = ''; Want = '' }
    ) {
        $line = $script:Open
        if ($_.ContainsKey('Cmd')) { $line = $Cmd -f $script:Exe, [IO.Path]::DirectorySeparatorChar }
        $hv = $script:Hk
        if ($Hive) { $hv = $Hive }
        $a = @{ Command = $line; Hive = $hv }
        if ($_.ContainsKey('Ext')) { $a.Ext = $Ext }
        $reg = Get-Reg @a
        if ($Owp) { $reg["$hv\.abc\OpenWithProgids"] = @{ 'Acme.Doc' = '' } }
        Get-Rules (Invoke-Check $script:App @{ Reg = $reg; Var = $script:App }) | Should -Be $Want
    }
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'CWDIllegalInDllSearch 1: shares stay open'; S = @{ CWDIllegalInDllSearch = 1 }; Want = 'MEDIUM' }
        @{ Case = 'CWDIllegalInDllSearch 2: no shares'; S = @{ CWDIllegalInDllSearch = 2 }; Want = 'LOW' }
        @{ Case = 'CWDIllegalInDllSearch 0xFFFFFFFF'; S = @{ CWDIllegalInDllSearch = -1 }; Want = 'LOW' }
        @{ Case = 'no images from a share'; M = @('ImageLoad', 'BlockRemoteImageLoads'); Want = 'LOW' }
        @{ Case = 'only images signed by Microsoft'; M = @('BinarySignature', 'MicrosoftSignedOnly'); Want = 'LOW' }
        @{ Case = 'a policy that does not matter here'; M = @('ImageLoad', 'BlockLowLabelImageLoads'); Want = 'MEDIUM' }
    ) {
        $h = @{ Reg = (Get-Reg $script:Open) }
        if ($S) { $h.Reg[$script:Sm] = $S }
        if ($M) { $h.Reg[$script:Ifeo] = @{ MitigationOptions = 1 }; $h.Policy = New-Mitigation @M }
        (Get-Rule (Invoke-Check $script:App $h) 'document-dir-plant')[0].Severity | Should -Be $Want
    }
    It 'a task and a file type for one program are two findings with their own subject and question' {
        $f = @(Invoke-Check $script:App @{ Reg = (Get-Reg $script:Open); Tasks = (Task $script:Exe $script:W); Dir = @{ $script:W = 'yes' } })
        Get-Rules $f | Should -Be 'cwd-plant:HIGH document-dir-plant:MEDIUM'
        @($f | ForEach-Object { $_.Subject } | Select-Object -Unique).Count | Should -Be 2
        @($f | ForEach-Object { $_.Dimension } | Select-Object -Unique).Count | Should -Be 2
    }
    It 'a packaged program has no current directory step: nothing' {
        $x = New-App (Join-Path 'WindowsApps' 'Acme.App_1.0.0.0_x64__abcdefgh12345')
        $e = Join-Path $x 'app.exe'
        Get-Rules (Invoke-Check $x @{ Reg = (Get-Reg ('"' + $e + '" "%1"')); Tasks = (Task $e $script:W); Dir = @{ $script:W = 'yes' } }) | Should -Be ''
    }
    It 'a hive or key that was refused is named' {
        $reg = Get-Reg $script:Open
        $reg["$($script:Hk)\.abc"] = '!denied'
        $f = @(Invoke-Check $script:App @{ Reg = $reg })
        Get-Rules $f | Should -Be 'cwd-not-evaluated:INFO'
        $f[0].Evidence | Should -Match 'registry key HKLM\\SOFTWARE\\Classes\\\.abc'
    }
}

Describe 'Settings of the host' {
    It '<Case>: one INFO record that is not tied to the target' -ForEach @(
        @{ Case = 'SafeDllSearchMode 0'; S = @{ SafeDllSearchMode = 0 }; Ev = 'safe-dll-search=0' }
        @{ Case = 'CWDIllegalInDllSearch 2'; S = @{ CWDIllegalInDllSearch = 2 }; Ev = 'cwd-illegal=0x2(global)' }
    ) {
        $f = @(Invoke-Check $script:App @{ Reg = @{ $script:Sm = $S } })
        Get-Rules $f | Should -Be 'cwd-policy:INFO'
        $f[0].Evidence | Should -Be $Ev
        $f[0].AttributionBasis | Should -Be 'unproven'
        $f[0].Description | Should -Match 'setting of the scan host'
    }
    It 'the Windows default: nothing' {
        Get-Rules (Invoke-Check $script:App @{ Reg = @{ $script:Sm = @{ SafeDllSearchMode = 1 } } }) | Should -Be ''
    }
    It 'a System32 name of Test-TcpkPhantomDlls stays LOW and does not say the search stops at System32' {
        $x = New-App 'phantom-sys' @((Imp 'tcpksys.dll'))
        $b = { param($p1) Test-TcpkPhantomDlls -Path $p1 }
        $on = @(Invoke-Cwd -H @{ Sys = @('tcpksys.dll') } -Arg @($x) -Block $b)
        $on[0].Severity | Should -Be 'LOW'
        $on[0].Description | Should -Match 'search stops there before the current directory'
        $on[0].Evidence | Should -Not -Match 'safe-dll-search'
        $off = @(Invoke-Cwd -H @{ Sys = @('tcpksys.dll'); Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } } -Arg @($x) -Block $b)
        $off[0].Severity | Should -Be 'LOW'
        $off[0].Description | Should -Not -Match 'search stops there before the current directory'
        $off[0].Evidence | Should -Match 'safe-dll-search=0'
        # With DependentLoadFlags the current directory is out whatever the host says.
        $y = New-App 'phantom-sys-flags' @((Imp 'tcpksys.dll')) @() 0x1000
        (Invoke-Cwd -H @{ Sys = @('tcpksys.dll'); Reg = @{ $script:Sm = @{ SafeDllSearchMode = 0 } } } -Arg @($y) -Block $b)[0].Evidence | Should -Not -Match 'safe-dll-search'
    }
}
