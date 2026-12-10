#requires -Version 5.1
# Where the modules of a live process came from, who can replace them, and what that is worth.
#
# Test-TcpkLoadedModulePaths and Test-TcpkLoadedModuleSignatures on one made-up host. The process, the
# token, the drive table, the profile list and the ACLs are stand-ins; path classification, the ACE
# evaluation, the loader context, the grade and the findings are the real code. Any file access to a
# path on a share fails the test that causes it.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:stubbedSigCmd = $false
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        function global:Get-AuthenticodeSignature { [CmdletBinding()] param([string]$FilePath, [string]$LiteralPath) }
        $script:stubbedSigCmd = $true
    }

    $script:Me = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    $script:Other = 'S-1-5-21-1111111111-2222222222-3333333333-1002'

    # One entry of an ACL. Flags: IO inherit only.
    function New-Ace([string]$Sid, [long]$Mask, [string]$Type = 'allow', [string]$Flags = '') {
        $sids = @{ SY = 'S-1-5-18'; BA = 'S-1-5-32-544'; BU = 'S-1-5-32-545'; AU = 'S-1-5-11'; CO = 'S-1-3-0' }
        if ($sids.ContainsKey($Sid)) { $Sid = $sids[$Sid] }
        [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = [int]$Mask; InheritOnly = ($Flags -like '*IO*'); ObjectInherit = $false }
    }
    $admins = @((New-Ace SY 0x1F01FF), (New-Ace BA 0x1F01FF))
    $read = New-Ace BU 0x1200A9
    $script:Acl = @{
        # What Windows sets up.
        ProgramFiles    = $admins + $read + (New-Ace CO 0x1F01FF -Flags 'IO')
        ProgramDataDir  = $admins + $read + (New-Ace BU 0x116) + (New-Ace CO 0x1F01FF -Flags 'IO')     # AddFile, AddSubdirectory
        File            = $admins + $read
        RootOfC         = $admins + $read + (New-Ace AU 0x4) + (New-Ace AU 0x1301BF -Flags 'IO')
        WindowsTemp     = $admins + (New-Ace BU 0x100026) + (New-Ace CO 0x1F01FF -Flags 'IO')
        MyProfile       = $admins + (New-Ace $script:Me 0x1F01FF)
        OtherProfile    = $admins + (New-Ace $script:Other 0x1F01FF)
        # What a product gets wrong.
        UsersModify     = $admins + (New-Ace BU 0x1301BF)
        UsersAddFile    = $admins + $read + (New-Ace BU 0x2)
        UsersAddDelete  = $admins + $read + (New-Ace BU 0x42)                                          # AddFile, DeleteChild
    }

    # -Modules: path, or @{ Path; Device }. The first one is the program. -Acls: path -> ACL; every
    # other path has the ACL of Program Files. 'DENY': the read fails.
    function Invoke-Lm {
        param(
            [object[]]$Modules, [hashtable]$Acls = @{}, [string]$Sid = 'S-1-5-18', [int]$Rid = 0x4000, [int]$Session = 1,
            [string]$Level = 'asInvoker', [object[]]$HostContexts = @(), [string]$HostState = 'evaluated', [string]$Cwd = 'C:\Windows\System32\',
            $Profiles = $null, [hashtable]$Links = @{}, $Drives = $null, [string]$Admin = 'no', [switch]$Signatures, [scriptblock]$Extra
        )
        if ($null -eq $Profiles) {
            $Profiles = [pscustomobject]@{ Ok = $true; Profiles = @(
                [pscustomobject]@{ Sid = $script:Me; Dir = 'C:\Users\me' }, [pscustomobject]@{ Sid = $script:Other; Dir = 'C:\Users\other' }) }
        }
        if ($null -eq $Drives) {
            $Drives = [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; D = '\Device\HarddiskVolume5'; M = '\Device\LanmanRedirector\;M:0000000000012345\fs01\apps'; V = '\Device\SomeVendorDisk1' } }
        }
        $mods = @($Modules | ForEach-Object { if ($_ -is [hashtable]) { $_ } else { @{ Path = "$_"; Device = '' } } })
        $fx = @{
            Mods = $mods; Acls = $Acls; Stock = $script:Acl; Sid = $Sid; Rid = $Rid; Session = $Session; Level = $Level; Contexts = $HostContexts
            HostState = $HostState; Cwd = $Cwd; Profiles = $Profiles; Links = $Links; Drives = $Drives; Me = $script:Me; Opened = (New-Object 'System.Collections.Generic.List[string]')
            SigState = 'NotSigned'; Admin = $Admin
        }
        $script:Fx = $fx
        InModuleScope TCPK -Parameters @{ tFx = $fx; tSig = [bool]$Signatures; tExtra = $Extra } {
            param($tFx, $tSig, $tExtra)
            $script:LM = $tFx
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkIsWindows { $true }
            Mock Write-TcpkHeartbeat { }
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; SystemDrive = 'C:'; ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } } }
            Mock Get-TcpkDosDeviceMap { $script:LM.Drives }
            Mock Get-TcpkProcess {
                [pscustomobject]@{ Name = 'acme'; Id = 4242; SessionId = $script:LM.Session
                    MainModule = [pscustomobject]@{ FileName = $script:LM.Mods[0].Path }
                    Modules = @($script:LM.Mods | ForEach-Object { [pscustomobject]@{ FileName = $_.Path; BaseAddress = [IntPtr]0x10000000 } }) }
            }
            Mock Get-TcpkWow64State { 0 }
            Mock Get-TcpkModuleDeviceNames { foreach ($m in $script:LM.Mods) { "$($m.Device)" } }
            Mock Get-TcpkProcessCurrentDirectory { $script:LM.Cwd }
            Mock Get-TcpkProcessOwnerSid { $script:LM.Sid }
            Mock Get-TcpkProcessIntegrityRid { $script:LM.Rid }
            Mock Get-TcpkCurrentUserSid { $script:LM.Me }
            Mock Get-TcpkPeExecutionLevel { $script:LM.Opened.Add("$Path"); $script:LM.Level }
            Mock Get-TcpkLoaderHostIndex {
                $map = @{}
                if ($script:LM.Contexts.Count) { $map[(ConvertTo-TcpkLoaderKey $script:LM.Mods[0].Path)] = $script:LM.Contexts }
                [pscustomobject]@{ Services = $script:LM.HostState; Tasks = $script:LM.HostState; Map = $map }
            }
            Mock Get-TcpkUserProfiles { $script:LM.Profiles }
            Mock Get-TcpkAccountAdminState { $script:LM.Admin }
            Mock Get-TcpkServiceDllRemoteLink { $script:LM.Links["$Path"] }
            Mock Get-TcpkFileAceList {
                $script:LM.Opened.Add("$Path")
                $a = $script:LM.Stock.ProgramFiles
                if ($script:LM.Acls.ContainsKey("$Path")) { $a = $script:LM.Acls["$Path"] }
                if ("$a" -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($a) }
            }
            # The original finds the directory with [IO.Path], which knows no '\' off Windows.
            Mock Get-TcpkPlantGrants {
                $dir = Get-TcpkWinPathDir $Path
                $l = Get-TcpkFileAceList -Path $dir
                $g = @()
                if ($l.Ok) { $g = @(Format-TcpkFileGrants -List $l -Bits $script:TcpkPlantRights -Want 0x000C0002) }
                [pscustomobject]@{ Ok = $l.Ok; Anchor = $dir; Needed = 'WriteData/AddFile'; Grants = $g }
            }
            Mock Test-Path { $script:LM.Opened.Add("$LiteralPath$Path"); $false }
            Mock Get-AuthenticodeSignature {
                $script:LM.Opened.Add("$LiteralPath$FilePath")
                if ($script:LM.SigState -eq 'THROW') { throw 'cannot open the file' }
                [pscustomobject]@{ Status = $script:LM.SigState; StatusMessage = ''; SignerCertificate = $null }
            }
            if ($tExtra) { . ([scriptblock]::Create($tExtra.ToString())) }
            if ($tSig) { Test-TcpkLoadedModuleSignatures -ProcessId 4242 } else { Test-TcpkLoadedModulePaths -ProcessId 4242 }
        }
        foreach ($o in $fx.Opened) { if ($o -like '\\*' -or $o -like 'M:*' -or $o -like 'Q:*') { throw "opened $o" } }
    }
    $script:Exe = 'C:\Program Files\Acme\acme.exe'
    $script:Dll = 'C:\Program Files\Acme\core.dll'
    $script:App = 'C:\Program Files\Acme'
    function Select-Above($Found) { @($Found | Where-Object { "$($_.Severity)" -ne 'INFO' }) }
}

AfterAll {
    if ($script:stubbedSigCmd) { Remove-Item -LiteralPath Function:\Get-AuthenticodeSignature -ErrorAction SilentlyContinue }
}

Describe 'Stock Windows ACLs' {
    It 'gives one INFO record for <Case>' -ForEach @(
        @{ Case = 'a service in Program Files'; Sid = 'S-1-5-18'; Rid = 0x4000; Level = 'asInvoker' }
        @{ Case = 'a program a user runs'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Level = 'asInvoker' }
        @{ Case = 'a program that always runs elevated'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Level = 'requireAdministrator' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll, 'C:\Windows\System32\ntdll.dll' -Sid $Sid -Rid $Rid -Level $Level)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.non-system-path-checked'
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Evidence | Should -Match '^not-writable=1; core\.dll; no-path=0; current-dir=local; loader=process:acme'
    }
    It 'says nothing above INFO about a module from <Dir> that a service loaded' -ForEach @(
        @{ Dir = 'the root of C:'; File = 'C:\x.dll'; Parent = 'C:\'; Key = 'RootOfC' }
        @{ Dir = 'a folder below ProgramData'; File = 'C:\ProgramData\Acme\x.dll'; Parent = 'C:\ProgramData\Acme'; Key = 'ProgramDataDir' }
        @{ Dir = 'Windows\Temp'; File = 'C:\Windows\Temp\x.dll'; Parent = 'C:\Windows\Temp'; Key = 'WindowsTemp' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $File -Acls @{ $File = $script:Acl.File; $Parent = $script:Acl[$Key] })
        $f.Count | Should -Be 1
        Select-Above $f | Should -BeNullOrEmpty
    }
    It 'says nothing about the modules of a program in the profile of the user who runs it' {
        $f = @(Invoke-Lm -Modules 'C:\Users\me\App\acme.exe', 'C:\Users\me\App\core.dll' -Sid $script:Me -Rid 0x2000 -Acls @{
            'C:\Users\me\App' = $script:Acl.MyProfile; 'C:\Users\me\App\core.dll' = $script:Acl.MyProfile })
        $f.RuleId | Should -Be 'loaded.non-system-path-checked'
    }
}

Describe 'Directories of Windows are recognised by prefix' {
    It 'skips <Path>' -ForEach @(
        @{ Path = 'C:\Windows\System32\drivers\x.dll' }
        @{ Path = 'C:\WINDOWS\SYSTEM32\x.dll' }
        @{ Path = '\\?\C:\Windows\SysWOW64\x.dll' }
        @{ Path = 'C:\Windows\WinSxS\amd64_x\comctl32.dll' }
        @{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll' }
        @{ Path = 'C:\Program Files\WindowsApps\Acme_1.0_x64__abc\x.dll' }
    ) {
        @(Invoke-Lm -Modules $script:Exe, $Path -Acls @{ $Path = $script:Acl.UsersModify }) | Should -BeNullOrEmpty
    }
    It 'checks <Path>' -ForEach @(
        @{ Path = 'C:\Users\Public\Temp\System32\x.dll' }
        @{ Path = 'D:\App\System32\x.dll' }
        @{ Path = 'D:\App\WinSxS\x.dll' }
        @{ Path = 'C:\Users\other\AppData\Local\Microsoft\WindowsApps\x.dll' }
        @{ Path = 'C:\Windows\System32x\x.dll' }
        @{ Path = 'C:\Windows\System32\..\Temp\x.dll' }
    ) {
        $file = $Path.Replace('System32\..\', '')
        $f = @(Invoke-Lm -Modules $script:Exe, $Path -Acls @{ $file = $script:Acl.UsersModify })
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.non-system-path'
        $f[0].File | Should -Be $file
    }
}

Describe 'The severity follows the account that loads the module' {
    It '<Case>: <Sev> <Conf>' -ForEach @(
        @{ Case = 'LocalSystem'; Sid = 'S-1-5-18'; Rid = 0x4000; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'system'; In = ' as LocalSystem ' }
        @{ Case = 'NetworkService'; Sid = 'S-1-5-20'; Rid = 0x4000; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'service-account'; In = ' as a service account ' }
        @{ Case = 'an application pool'; Sid = 'S-1-5-82-1-2-3-4-5'; Rid = 0x3000; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'service-account'; In = ' as a service account ' }
        @{ Case = 'a named account in session 0'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; Rid = 0x3000; Session = 0; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'service-account'; In = ' as a service account ' }
        @{ Case = 'the scanning user in session 0'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Session = 0; Sev = 'MEDIUM'; Conf = 'Confirmed'; Class = 'none-found'; In = 'acme loaded' }
        @{ Case = 'elevated by its manifest'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Level = 'requireAdministrator'; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'elevated'; By = 'manifest:requireAdministrator'; In = ' (elevated) ' }
        @{ Case = 'elevated by a task'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Ctx = 'elevated'; Sev = 'HIGH'; Conf = 'Confirmed'; Boundary = $true; Class = 'elevated'; By = 'task:AcmeTask'; In = ' (elevated) ' }
        @{ Case = 'a user instance of a LocalSystem service, elevated by hand'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Ctx = 'system'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Class = 'elevated'; By = 'this-instance'; In = ' (elevated) ' }
        @{ Case = 'elevated by hand'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Sev = 'MEDIUM'; Conf = 'Confirmed'; Class = 'elevated'; By = 'this-instance'; In = ' (elevated) ' }
        @{ Case = 'elevated, services and tasks not read'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; HostState = 'denied'; Sev = 'HIGH'; Conf = 'Inferred'; Class = 'elevated'; By = 'not-read'; In = ' (elevated) ' }
        @{ Case = 'a user'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Sev = 'MEDIUM'; Conf = 'Confirmed'; Class = 'none-found'; In = 'acme loaded' }
        @{ Case = 'an account that was not read'; Sid = ''; Rid = 0x2000; Sev = 'HIGH'; Conf = 'Inferred'; Class = 'unknown'; In = '(account not read)' }
        @{ Case = 'an integrity level that was not read'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = -1; Sev = 'HIGH'; Conf = 'Inferred'; Class = 'unknown'; In = '(account not read)' }
    ) {
        $more = @{}
        if ($null -ne $Session) { $more.Session = $Session }
        if ($Level) { $more.Level = $Level }
        if ($HostState) { $more.HostState = $HostState }
        if ($Ctx) { $more.HostContexts = @([pscustomobject]@{ Class = $Ctx; Tag = 'task:AcmeTask' }) }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Sid $Sid -Rid $Rid -Acls @{ $script:Dll = $script:Acl.UsersModify } @more)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.non-system-path'
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be $Conf
        $f[0].Title.Contains($In) | Should -BeTrue
        $f[0].Title | Should -Match 'a standard user can overwrite: core\.dll$'
        $f[0].Evidence | Should -Match "; loader-class=$Class; "
        ($f[0].Evidence -match '(^|; )boundary=true$') | Should -Be ([bool]$Boundary)
        if ($By) { $f[0].Evidence | Should -Match "; elevated-by=$([regex]::Escape($By)); " } else { $f[0].Evidence | Should -Not -Match 'elevated-by=' }
        $f[0].File | Should -Be $script:Dll
        $f[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It '<Case> the reason why the process of a user is elevated' -ForEach @(
        @{ Case = 'a NetworkService service is not'; Kind = 'service'; Class = 'service-account'; Account = 'S-1-5-20'; Is = $false }
        @{ Case = 'a service of another account is not'; Kind = 'service'; Class = 'service-account'; Account = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; Is = $false }
        @{ Case = 'a service of the same account is'; Kind = 'service'; Class = 'service-account'; Account = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Is = $true }
        @{ Case = 'a task of the same account with the highest run level is'; Kind = 'task'; Class = 'service-account'; Account = 'S-1-5-21-1111111111-2222222222-3333333333-1001 (highest)'; Is = $true }
        @{ Case = 'a task of the same account with the limited run level is not'; Kind = 'task'; Class = 'service-account'; Account = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Is = $false }
        @{ Case = 'a task of Administrators with the limited run level is not'; Kind = 'task'; Class = 'elevated'; Account = 'S-1-5-32-544 (limited)'; Is = $false }
        @{ Case = 'a task of Users with the highest run level is'; Kind = 'task'; Class = 'elevated'; Account = 'S-1-5-32-545 (highest)'; Is = $true }
    ) {
        $ctx = [pscustomobject]@{ Kind = $Kind; Class = $Class; Account = $Account; Tag = "${Kind}:Acme" }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Sid $script:Me -Rid 0x3000 -HostContexts @($ctx) -Acls @{ $script:Dll = $script:Acl.UsersModify })
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Confirmed'
        if ($Is) {
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Evidence | Should -Match "; elevated-by=${Kind}:Acme; .*; boundary=true$"
            $f[0].Description | Should -Match "This host starts it with an administrator token \(${Kind}:Acme\)"
        } else {
            $f[0].Severity | Should -Be 'MEDIUM'
            $f[0].Evidence | Should -Match '; elevated-by=this-instance; '
            $f[0].Evidence | Should -Not -Match 'boundary='
        }
    }
    It 'says of <Level> that it is elevated <When>' -ForEach @(
        @{ Level = 'requireAdministrator'; When = 'whenever it runs' }
        @{ Level = 'highestAvailable'; When = 'whenever an administrator starts it' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Sid $script:Me -Rid 0x3000 -Level $Level -Acls @{ $script:Dll = $script:Acl.UsersModify })
        $f[0].Description | Should -Match "with an administrator token $When \(manifest:$Level\)"
    }
    It 'keeps the finding of a service apart from that of a user, in the dedupe and in the correlation' {
        $acl = @{ $script:Dll = $script:Acl.UsersModify }
        $u = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Sid $script:Me -Rid 0x2000 -Acls $acl)[0]
        $hand = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Sid $script:Me -Rid 0x3000 -Acls $acl)[0]
        $always = @(Invoke-Lm -Modules 'C:\Program Files\Acme\admin.exe', $script:Dll -Sid $script:Me -Rid 0x3000 -Level 'requireAdministrator' -Acls $acl)[0]
        $s = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Acls $acl)[0]
        @($u, $hand, $always, $s | ForEach-Object { $_.Subject } | Sort-Object -Unique).Count | Should -Be 1
        @($u, $hand, $always, $s | ForEach-Object { $_.Dimension } | Sort-Object -Unique).Count | Should -Be 4
        $s.Title | Should -Not -Be $u.Title
        $kept = @(InModuleScope TCPK -Parameters @{ tAll = @($u, $hand, $always, $s) } { param($tAll) Invoke-TcpkRedundancyCorrelation -Findings $tAll })
        $kept.Count | Should -Be 4
    }
}

Describe 'Replacing a module and adding a file beside it are told apart' {
    It 'calls AddFile and DeleteChild on the directory delete and create again' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Acls @{ $script:App = $script:Acl.UsersAddDelete })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Title | Should -Match 'can delete and create again: core\.dll$'
        $f[0].Evidence | Should -Match '; file-writable=False; dir-writable=True; how=swap; '
        $f[0].Evidence | Should -Match '; item=dir; plant-dir=C:\\Program Files\\Acme; boundary=true$'
    }
    It 'AddFile alone on <Where>: <Sev> for a service, <UserSev> for a user, one finding per directory' -ForEach @(
        @{ Where = 'the directory of the program'; Dir = 'C:\Program Files\Acme'; Sev = 'MEDIUM'; UserSev = 'LOW'; Says = 'looks first'; Basis = 'established-footprint' }
        @{ Where = 'a directory below it'; Dir = 'C:\Program Files\Acme\plugins'; Sev = 'LOW'; UserSev = 'INFO'; Says = 'unless the program asks'; Basis = 'established-footprint' }
        @{ Where = 'another directory'; Dir = 'D:\Shared\Acme'; Sev = 'INFO'; UserSev = 'INFO'; Says = 'unless the program asks'; Basis = '' }
    ) {
        $acl = @{ $Dir = $script:Acl.UsersAddFile }
        $f = @(Invoke-Lm -Modules $script:Exe, "$Dir\a.dll", "$Dir\b.dll" -Acls $acl)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.non-system-path'
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].File | Should -Be $Dir
        $f[0].Title | Should -Match 'a standard user can add files to: '
        $f[0].Evidence | Should -Match '; file-writable=False; dir-writable=True; how=add; '
        $f[0].Evidence | Should -Match '; modules=2; a\.dll, b\.dll$'
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Match 'No right was found to replace the modules'
        $f[0].Description | Should -Match $Says
        $f[0].AttributionBasis | Should -Be $Basis
        $u = @(Invoke-Lm -Modules $script:Exe, "$Dir\a.dll" -Sid $script:Me -Rid 0x2000 -Acls $acl)
        $u[0].Severity | Should -Be $UserSev
        $u[0].Confidence | Should -Be 'Inferred'
    }
    It 'does not say the modules cannot be replaced when the ACL of one was not read' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll, "$($script:App)\b.dll" -Acls @{ $script:App = $script:Acl.UsersAddFile; $script:Dll = 'DENY' })
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match '; file-writable=not-read; dir-writable=True; how=add; '
        $f[0].Description | Should -Not -Match 'No right was found'
        $f[0].Description | Should -Match 'was not decided'
    }
    It 'does not let the name of a directory write into the evidence' {
        $dir = 'D:\a; boundary=true; loader-class=system'
        foreach ($k in 'UsersAddFile', 'UsersAddDelete') {
            $f = @(Invoke-Lm -Modules $script:Exe, "$dir\x; boundary=true.dll" -Sid $script:Me -Rid 0x2000 -Cwd "\\fs01\x; boundary=true\" -Acls @{ $dir = $script:Acl[$k] })
            $f.RuleId | Should -Be @('loaded.non-system-path', 'loaded.cwd-network')
            $f.Evidence | Should -Not -Match '(^|; )boundary='
        }
        $n = @(Invoke-Lm -Modules $script:Exe, '\\fs01\x; boundary=true\y; boundary=true.dll')
        $n.RuleId | Should -Be 'loaded.network-path'
        $n[0].Evidence | Should -Not -Match '(^|; )boundary='
    }
    It 'keeps the directory of one program apart from the same directory as a folder of another' {
        $acl = @{ 'D:\Shared\Acme' = $script:Acl.UsersAddFile }
        $a = @(Invoke-Lm -Modules $script:Exe, 'D:\Shared\Acme\a.dll' -Acls $acl)[0]
        $b = @(Invoke-Lm -Modules 'D:\Shared\Acme\tool.exe', 'D:\Shared\Acme\a.dll' -Acls $acl)[0]
        $a.Subject | Should -Be $b.Subject
        $a.Dimension | Should -Not -Be $b.Dimension
        $a.Title | Should -Not -Be $b.Title
    }
    It 'does not take a program in the root of a drive for the owner of the whole drive' {
        $f = @(Invoke-Lm -Modules 'D:\acme.exe', 'D:\Shared\a.dll' -Acls @{ 'D:\Shared' = $script:Acl.UsersAddFile })
        $f[0].Severity | Should -Be 'INFO'
        $f[0].AttributionBasis | Should -Be ''
    }
    It 'leaves the program itself to the checks of the files on disk' {
        @(Invoke-Lm -Modules $script:Exe -Acls @{ $script:Exe = $script:Acl.UsersModify }) | Should -BeNullOrEmpty
    }
}

Describe 'A module in the profile of one user' {
    BeforeAll {
        $script:OtherDll = 'C:\Users\other\AppData\Local\Acme\x.dll'
        $script:MyDll = 'C:\Users\me\AppData\Local\Acme\x.dll'
        $script:ProfileAcl = @{
            $script:OtherDll = $script:Acl.OtherProfile; 'C:\Users\other\AppData\Local\Acme' = $script:Acl.OtherProfile
            $script:MyDll = $script:Acl.MyProfile; 'C:\Users\me\AppData\Local\Acme' = $script:Acl.MyProfile
        }
    }
    It 'is HIGH when LocalSystem loaded it' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Title | Should -Match 'the user whose profile it is in can overwrite: x\.dll$'
        $f[0].Evidence | Should -Match '; file-writable=False; dir-writable=False; how=overwrite; writable-by=.*\(profile owner\); '
        $f[0].Evidence | Should -Match '; writer-is-admin=no; '
        $f[0].Evidence | Should -Match '; boundary=true$'
        $f[0].Description | Should -Match 'The owner of the profile is not an administrator of this host'
    }
    It 'is a lead without a boundary for <Who> when the owner of the profile is <Case>' -ForEach @(
        @{ Case = 'an administrator'; Admin = 'yes'; Text = 'is an administrator of this host'; Who = 'LocalSystem'; Sid = 'S-1-5-18'; Rid = 0x4000; Sev = 'HIGH' }
        @{ Case = 'perhaps an administrator'; Admin = 'not-read'; Text = 'is an administrator was not established'; Who = 'LocalSystem'; Sid = 'S-1-5-18'; Rid = 0x4000; Sev = 'HIGH' }
        @{ Case = 'an administrator'; Admin = 'yes'; Text = 'is an administrator of this host'; Who = 'another user'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Sev = 'MEDIUM' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl -Sid $Sid -Rid $Rid -Admin $Admin)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match "; writer-is-admin=$Admin; "
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Match $Text
    }
    It 'does not ask who the owner of the profile is when a group can replace the module' {
        $acl = @{ $script:OtherDll = $script:Acl.UsersModify }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $acl -Admin 'yes')
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match '; boundary=true$'
        $f[0].Evidence | Should -Not -Match 'writer-is-admin='
    }
    It 'is found under the 8.3 name of the profile, which %TEMP% has for a long user name' {
        $short = 'C:\Users\LONGNA~1\AppData\Local\Temp\x.dll'
        $list = [pscustomobject]@{ Ok = $true; Profiles = @([pscustomobject]@{ Sid = $script:Me; Dir = 'C:\Users\me' }, [pscustomobject]@{ Sid = $script:Other; Dir = 'C:\Users\longname.user' }) }
        $names = { Mock Get-TcpkDirShortName { if ($Dir -eq 'C:\Users\longname.user') { 'LONGNA~1' } else { $Dir.Split('\')[-1] } } }
        $acl = @{ $short = $script:Acl.OtherProfile; 'C:\Users\LONGNA~1\AppData\Local\Temp' = $script:Acl.OtherProfile }
        $f = @(Invoke-Lm -Modules $script:Exe, $short -Acls $acl -Profiles $list -Extra $names)
        $f.RuleId | Should -Be 'loaded.non-system-path'
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Title | Should -Match 'the user whose profile it is in can overwrite'
        # A short name of another directory is not that profile.
        $else = 'C:\Users\LONGNA~2\x.dll'
        $g = @(Invoke-Lm -Modules $script:Exe, $else -Acls @{ $else = $script:Acl.OtherProfile; 'C:\Users\LONGNA~2' = $script:Acl.OtherProfile } -Profiles $list -Extra $names)
        $g.RuleId | Should -Be 'loaded.non-system-path-checked'
    }
    It 'knows <Case> as <State>' -ForEach @(
        @{ Case = 'the user of an elevated scan'; Sid = 'S-1-5-21-1-2-3-1001'; Elevated = $true; State = 'yes' }
        @{ Case = 'the user of a scan that is not elevated'; Sid = 'S-1-5-21-1-2-3-1001'; State = 'no' }
        @{ Case = 'a member of Administrators'; Sid = 'S-1-5-21-1-2-3-1002'; Elevated = $true; State = 'yes' }
        @{ Case = 'a local account that is no member'; Sid = 'S-1-5-21-1-2-3-1003'; Elevated = $true; State = 'no' }
        @{ Case = 'a domain account that is no direct member'; Sid = 'S-1-5-21-7-8-9-1104'; Elevated = $true; State = 'not-read' }
        @{ Case = 'any other account, the group not read,'; Sid = 'S-1-5-21-1-2-3-1003'; Elevated = $true; Denied = $true; State = 'not-read' }
    ) {
        InModuleScope TCPK -Parameters @{ tSid = $Sid; tUp = [bool]$Elevated; tDenied = [bool]$Denied } {
            param($tSid, $tUp, $tDenied)
            $script:LM = @{ Up = $tUp; Denied = $tDenied }
            function Get-LocalGroupMember { [CmdletBinding()] param($SID) }
            function Get-LocalUser { [CmdletBinding()] param($SID) }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Test-TcpkIsAdmin { $script:LM.Up }
            Mock Get-LocalGroupMember {
                if ($script:LM.Denied) { throw 'Failed to compare two elements in the array.' }
                if ("$SID" -eq 'S-1-5-32-544') { foreach ($s in 'S-1-5-21-1-2-3-500', 'S-1-5-21-1-2-3-1002', 'S-1-5-21-7-8-9-512') { [pscustomobject]@{ SID = $s } } }
            }
            Mock Get-LocalUser { if ("$SID" -notlike 'S-1-5-21-1-2-3-*') { throw 'User was not found.' }; [pscustomobject]@{ SID = "$SID" } }
            Get-TcpkAccountAdminState -Sid $tSid
        } | Should -Be $State
    }
    It 'is HIGH when a program that always runs elevated loaded it as somebody else' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl -Sid $script:Me -Rid 0x3000 -Level 'requireAdministrator')
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match '; boundary=true$'
    }
    It 'is <Sev> <Conf> without a boundary when <Case> loaded it' -ForEach @(
        @{ Case = 'another user'; Rid = 0x2000; HostState = 'evaluated'; Sev = 'MEDIUM'; Conf = 'Confirmed' }
        @{ Case = 'a program another user elevated by hand'; Rid = 0x3000; HostState = 'evaluated'; Sev = 'MEDIUM'; Conf = 'Confirmed' }
        @{ Case = 'an elevated program of another user, the reason not read,'; Rid = 0x3000; HostState = 'denied'; Sev = 'HIGH'; Conf = 'Inferred' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl -Sid $script:Me -Rid $Rid -HostState $HostState)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be $Conf
        $f[0].Title | Should -Match 'the user whose profile it is in can overwrite'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'is LOW without a boundary when the same user runs the program elevated' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:MyDll -Acls $script:ProfileAcl -Sid $script:Me -Rid 0x3000 -Level 'requireAdministrator')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Title | Should -Match 'its own user without elevation can overwrite'
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Match 'does not treat the step between the two tokens of one user as a security boundary'
    }
    It 'is no finding for <Case>' -ForEach @(
        @{ Case = 'the user who runs the program'; Rid = 0x2000; Session = 1 }
        @{ Case = 'a program its user elevated by hand'; Rid = 0x3000; Session = 1 }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:MyDll -Acls $script:ProfileAcl -Sid $script:Me -Rid $Rid -Session $Session)
        $f.RuleId | Should -Be 'loaded.non-system-path-checked'
    }
    It 'is no finding for a service account that loads from its own profile' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl -Sid $script:Other -Rid 0x3000 -Session 0)
        $f.RuleId | Should -Be 'loaded.non-system-path-checked'
    }
    It 'is no finding when the owner of the profile can only read it' {
        $ro = @{ $script:OtherDll = $script:Acl.File; 'C:\Users\other\AppData\Local\Acme' = $script:Acl.File }
        @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $ro).RuleId | Should -Be 'loaded.non-system-path-checked'
    }
    It 'is named as not decided when the list of profiles was not read' {
        $none = [pscustomobject]@{ Ok = $false; Profiles = @() }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:OtherDll -Acls $script:ProfileAcl -Profiles $none)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.acl-unreadable'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Be 'not-read=1; x.dll (list of user profiles)'
        # What the groups can do is known all the same.
        $g = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Acls @{ $script:App = $script:Acl.UsersAddFile } -Profiles $none)
        $g.RuleId | Should -Be 'loaded.non-system-path'
    }
    It 'is named as not decided when <Case> was not read' -ForEach @(
        @{ Case = 'the account of the process'; Sid = ''; Rid = -1; HostState = 'evaluated' }
        @{ Case = 'its integrity level'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = -1; HostState = 'evaluated' }
        @{ Case = 'what elevates it'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; HostState = 'denied' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:MyDll, $script:Dll -Acls $script:ProfileAcl -Sid $Sid -Rid $Rid -HostState $HostState)
        $f.RuleId | Should -Be @('loaded.non-system-path-checked', 'loaded.acl-unreadable')
        $f[0].Evidence | Should -Match '^not-writable=1; core\.dll;'
        $f[1].Evidence | Should -Be 'not-read=1; x.dll (account or elevation of the process)'
    }
    It 'asks Windows for the members of Administrators without an error' -Skip:($env:OS -ne 'Windows_NT') {
        # The built-in administrator is always a member. 'not-read' where the host cannot list them all.
        $sid = "$((Get-LocalUser | Where-Object { "$($_.SID)" -like '*-500' }).SID)"
        if (-not $sid) { Set-ItResult -Skipped -Because 'this host has no local accounts'; return }
        InModuleScope TCPK -Parameters @{ tSid = $sid } { param($tSid) Get-TcpkAccountAdminState -Sid $tSid } | Should -BeIn @('yes', 'not-read')
    }
    It 'reads the list from ProfileList, people only' {
        $r = InModuleScope TCPK {
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Values = @{ SystemDrive = 'C:' } } }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; SubKeyNames = @('S-1-5-18', 'S-1-5-21-1-2-3-1001', 'S-1-12-1-4-5-6-7', 'S-1-5-21-1-2-3-1001.bak', 'S-1-5-82-1') } }
            Mock Get-TcpkRegValueRaw { [pscustomobject]@{ Ok = $true; Found = $true; Value = "%SystemDrive%\Users\$(@("$Key" -split '-')[-1])\" } }
            Get-TcpkUserProfiles
        }
        $r.Ok | Should -BeTrue
        @($r.Profiles).Count | Should -Be 2
        $r.Profiles[0].Dir | Should -Be 'C:\Users\1001'
        $r.Profiles[1].Sid | Should -Be 'S-1-12-1-4-5-6-7'
    }
    It 'says so when one profile, or the list, was not read' {
        $r = InModuleScope TCPK {
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Values = @{ SystemDrive = 'C:' } } }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; SubKeyNames = @('S-1-5-21-1-2-3-1001') } }
            Mock Get-TcpkRegValueRaw { [pscustomobject]@{ Ok = $false; Found = $false; Value = $null } }
            Get-TcpkUserProfiles
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $false; SubKeyNames = @() } }
            Get-TcpkUserProfiles
        }
        $r.Ok | Should -Be @($false, $false)
    }
}

Describe 'What ONE account can do to a file' {
    It '<Case>: <How>' -ForEach @(
        @{ Case = 'WriteData on the file'; F = 0x2; D = 0x0; How = 'overwrite' }
        @{ Case = 'AddFile and DeleteChild on the directory'; F = 0x0; D = 0x42; How = 'swap' }
        @{ Case = 'AddFile, and DELETE on the file'; F = 0x10000; D = 0x2; How = 'swap' }
        @{ Case = 'AddFile alone'; F = 0x0; D = 0x2; How = 'add' }
        @{ Case = 'read'; F = 0x1200A9; D = 0x1200A9; How = '' }
        @{ Case = 'WriteData, denied to Users'; F = 0x2; D = 0x0; Deny = 'S-1-5-32-545'; How = '' }
    ) {
        $fa = @(New-Ace $script:Other $F)
        if ($Deny) { $fa = @(New-Ace $Deny 0x2 'deny') + $fa }
        $r = InModuleScope TCPK -Parameters @{ tF = $fa; tD = @(New-Ace $script:Other $D); tSid = $script:Other } {
            param($tF, $tD, $tSid)
            $script:LM = @{ F = $tF; D = $tD }
            Mock Get-TcpkFileAceList { $a = $script:LM.D; if ("$Path" -like '*.dll') { $a = $script:LM.F }; [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($a) } }
            Get-TcpkAccountReplace -Path 'C:\Users\other\x.dll' -Sid $tSid
        }
        $r.Ok | Should -BeTrue
        $r.How | Should -Be $How
    }
}

Describe 'An ACL that was not read' {
    It 'is named for <What>' -ForEach @(
        @{ What = 'the file'; Deny = @('C:\Program Files\Acme\core.dll'); Text = 'core.dll (file)' }
        @{ What = 'the directory'; Deny = @('C:\Program Files\Acme'); Text = 'core.dll (directory)' }
        @{ What = 'both'; Deny = @('C:\Program Files\Acme\core.dll', 'C:\Program Files\Acme'); Text = 'core.dll (file, directory)' }
    ) {
        $acl = @{}
        foreach ($x in $Deny) { $acl[$x] = 'DENY' }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Acls $acl)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.acl-unreadable'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Be "not-read=1; $Text"
    }
}

Describe 'Modules from a network share are never opened' {
    It 'recognises <Case>' -ForEach @(
        @{ Case = 'a UNC path'; Path = '\\fs01\apps\x.dll'; Device = '' }
        @{ Case = 'a device name behind a drive this session lacks'; Path = 'Q:\x.dll'; Device = '\Device\Mup\fs01\apps\x.dll' }
        @{ Case = 'a device name behind a local path'; Path = 'C:\Program Files\Acme\link\x.dll'; Device = '\Device\Mup\fs01\apps\x.dll' }
        @{ Case = 'a mapped drive by its device name'; Path = 'M:\x.dll'; Device = '\Device\LanmanRedirector\;M:0000000000012345\fs01\apps\x.dll' }
        @{ Case = 'a link, without a device name'; Path = 'C:\Program Files\Acme\link\x.dll'; Device = ''; Link = $true }
    ) {
        $links = @{}
        if ($Link) { $links[$Path] = [pscustomobject]@{ Path = '\\fs01\apps\x.dll'; Locality = 'unc'; Server = 'fs01'; Share = 'apps' } }
        $f = @(Invoke-Lm -Modules $script:Exe, @{ Path = $Path; Device = $Device } -Links $links)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.network-path'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].File | Should -Be '\\fs01\apps\x.dll'
        $f[0].Title | Should -Match 'loaded modules from a network path: \\\\fs01\\apps$'
        $f[0].Evidence | Should -Match '; server=fs01; share=apps; .*; acl=not-read; .*; not-verified=server-control; modules=1; x\.dll$'
        $f[0].Evidence | Should -Not -Match 'boundary='
        # The signature check leaves it alone too and says so.
        $s = @(Invoke-Lm -Modules $script:Exe, @{ Path = $Path; Device = $Device } -Links $links -Signatures)
        $s.RuleId | Should -Be 'loaded.signature-unread'
        $s[0].Evidence | Should -Be 'not-read=1; x.dll (on \\fs01\apps, not opened)'
    }
    It 'is <Sev> for <Case>' -ForEach @(
        @{ Case = 'a user'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Share = 'apps'; Sev = 'LOW' }
        @{ Case = 'a program its user elevated by hand'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x3000; Share = 'apps'; Sev = 'LOW' }
        @{ Case = 'an account that was not read'; Sid = ''; Rid = -1; Share = 'apps'; Sev = 'MEDIUM' }
        @{ Case = 'a service that loads from SYSVOL'; Sid = 'S-1-5-18'; Rid = 0x4000; Share = 'SYSVOL'; Sev = 'INFO' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, "\\fs01\$Share\x.dll" -Sid $Sid -Rid $Rid)
        $f[0].RuleId | Should -Be 'loaded.network-path'
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Inferred'
    }
    It 'gives one finding per share, the program included, and does not open the program' {
        $f = @(Invoke-Lm -Modules '\\fs01\apps\acme.exe', '\\fs01\apps\a.dll', '\\fs01\apps\sub\b.dll', '\\fs02\lib\c.dll' -Sid $script:Me -Rid 0x3000)
        $f.RuleId | Should -Be @('loaded.network-path', 'loaded.network-path')
        $f[0].Evidence | Should -Match '; modules=3; acme\.exe, a\.dll, b\.dll$'
        $f[0].Evidence | Should -Match '; elevated-by=not-read; '
    }
    It 'does not open a module on <Case>, and says so' -ForEach @(
        @{ Case = 'a drive this session lacks'; Path = 'Q:\x.dll'; Device = ''; Why = 'drive Q: does not exist in the scan session' }
        @{ Case = 'a drive that is mapped in this session'; Path = 'M:\x.dll'; Device = ''; Why = 'drive M: is a network drive in the scan session' }
        @{ Case = 'a device of unknown kind'; Path = 'V:\x.dll'; Device = '\Device\SomeVendorDisk1\x.dll'; Why = 'drive V: could not be identified as a local one' }
        @{ Case = 'a drive letter that is another device in the process'; Path = 'D:\x.dll'; Device = '\Device\SomeRedirector\x.dll'; Why = 'drive D: of the process is another device than that of the scan session' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, @{ Path = $Path; Device = $Device })
        $f.RuleId | Should -Be 'loaded.acl-unreadable'
        $f[0].Evidence | Should -Be "not-read=1; x.dll ($Why)"
        $script:Fx.Opened | Should -Not -Contain $Path
        $s = @(Invoke-Lm -Modules $script:Exe, @{ Path = $Path; Device = $Device } -Signatures)
        $s.RuleId | Should -Be 'loaded.signature-unread'
        $s[0].Evidence | Should -Be "not-read=1; x.dll ($Why)"
        $script:Fx.Opened | Should -Not -Contain $Path
    }
    It 'does not trust a drive table that was not read, except for the system drive' {
        $none = [pscustomobject]@{ Ok = $false; Error = 'x'; Drives = @{} }
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll, 'D:\x.dll' -Drives $none)
        $f.RuleId | Should -Be @('loaded.non-system-path-checked', 'loaded.acl-unreadable')
        $f[0].Evidence | Should -Match '^not-writable=1; core\.dll;'
        $f[1].Evidence | Should -Be 'not-read=1; x.dll (drive D: could not be identified as a local one)'
    }
    It 'checks the file behind a substituted drive of the process under its real name' {
        $f = @(Invoke-Lm -Modules $script:Exe, @{ Path = 'Q:\x.dll'; Device = '\Device\HarddiskVolume5\Acme\x.dll' } -Acls @{ 'D:\Acme\x.dll' = $script:Acl.UsersModify })
        $f.RuleId | Should -Be 'loaded.non-system-path'
        $f[0].File | Should -Be 'D:\Acme\x.dll'
    }
}

Describe 'The current directory of the process' {
    It 'is <Sev> on a share for <Case>' -ForEach @(
        @{ Case = 'a service'; Sid = 'S-1-5-18'; Rid = 0x4000; Cwd = '\\fs01\home\'; Sev = 'LOW' }
        @{ Case = 'a service, on SYSVOL'; Sid = 'S-1-5-18'; Rid = 0x4000; Cwd = '\\dc01\SYSVOL\'; Sev = 'INFO' }
        @{ Case = 'a user'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Cwd = '\\fs01\home\'; Sev = 'INFO' }
        @{ Case = 'a user, through a mapped drive'; Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Rid = 0x2000; Cwd = 'M:\docs\'; Sev = 'INFO' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe -Sid $Sid -Rid $Rid -Cwd $Cwd)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.cwd-network'
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence.Contains("current-dir=$Cwd; ") | Should -BeTrue
        $f[0].Evidence | Should -Match '; not-verified=server-control,dll-names,search-policy$'
        ($f[0].Description -match 'session of this scan') | Should -Be ($Cwd -like 'M:*')
    }
    It 'names the drive when it is one of the remote desktop client' {
        $f = @(Invoke-Lm -Modules $script:Exe -Sid $script:Me -Rid 0x2000 -Cwd 'R:\docs\' -Drives ([pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; R = '\Device\RdpDr\;R:1\tsclient\C' } }))
        $f.RuleId | Should -Be 'loaded.cwd-network'
        $f[0].Title | Should -Be 'acme has its current directory on a network path: R:\docs\'
    }
    It 'is recorded as <State> when it is <Cwd>' -ForEach @(@{ Cwd = ''; State = 'not-read' }, @{ Cwd = 'D:\work\'; State = 'local' }) {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Cwd $Cwd)
        $f.RuleId | Should -Be 'loaded.non-system-path-checked'
        $f[0].Evidence | Should -Match "; current-dir=$State; "
    }
}

Describe 'A list of modules that is not complete' {
    It 'is a Skipped record of both checks, once in the report' {
        $refused = { Mock Get-TcpkProcess { [pscustomobject]@{ Name = 'acme'; Id = 4242; SessionId = 1; MainModule = $null; Modules = $null } }; Mock Get-TcpkProcessImagePath { 'C:\Program Files\Acme\acme.exe' } }
        $a = @(Invoke-Lm -Modules $script:Exe -Extra $refused)
        $b = @(Invoke-Lm -Modules $script:Exe -Extra $refused -Signatures)
        foreach ($f in $a, $b) {
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'loaded.module-list-incomplete'
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Confidence | Should -Be 'Skipped'
            $f[0].Evidence | Should -Match '^modules-read=0; The module list could not be read'
        }
        "$($a[0].File)|$($a[0].Title)" | Should -Be "$($b[0].File)|$($b[0].Title)"
    }
    It 'is one with a module whose file name was not read, for both checks' {
        $nameless = { Mock Get-TcpkProcess { [pscustomobject]@{ Name = 'acme'; Id = 4242; SessionId = 1; MainModule = [pscustomobject]@{ FileName = 'C:\Program Files\Acme\acme.exe' }
            Modules = @('C:\Program Files\Acme\acme.exe', '' | ForEach-Object { [pscustomobject]@{ FileName = $_; BaseAddress = [IntPtr]0x10000000 } }) } } }
        foreach ($sig in $false, $true) {
            $f = @(Invoke-Lm -Modules $script:Exe -Extra $nameless -Signatures:$sig)
            $f.RuleId | Should -Be 'loaded.module-list-incomplete'
            $f[0].Evidence | Should -Be 'modules-read=1; The file name of 1 module(s) could not be read.'
        }
    }
    It 'is still checked for what is in it' {
        $f = @(Invoke-Lm -Modules $script:Exe, 'C:\Windows\System32\wow64.dll', $script:Dll -Acls @{ $script:Dll = $script:Acl.UsersModify })
        $f.RuleId | Should -Be @('loaded.module-list-incomplete', 'loaded.non-system-path')
        $f[0].Evidence | Should -Match '^modules-read=3; .*32-bit DLLs are missing'
    }
}

Describe 'The time budget' {
    It 'ends the <Check> check with a record of what was left out' -ForEach @(@{ Check = 'path'; Sig = $false }, @{ Check = 'signature'; Sig = $true }) {
        # Expires after the list and one module were read.
        $stop = { $script:LM.Asked = 0; Mock Test-TcpkCheckBudgetExpired { $script:LM.Asked++; $script:LM.Asked -gt 3 } }
        $f = @(Invoke-Lm -Modules $script:Exe, 'D:\a.dll', 'D:\b.dll', 'D:\c.dll' -Extra $stop -Signatures:$Sig)
        $r = @($f | Where-Object { $_.RuleId -eq 'loaded.budget-exhausted' })
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Skipped'
        $r[0].Title | Should -Match "Loaded-module $Check check stopped early: 2 of 4 modules not "
        # The module that was reached has its answer.
        @($f | Where-Object { $_.RuleId -ne 'loaded.budget-exhausted' }).Count | Should -Be 1
    }
    It 'counts processes whose modules the <Check> check did not list' -ForEach @(@{ Check = 'path'; Sig = $false }, @{ Check = 'signature'; Sig = $true }) {
        $f = @(Invoke-Lm -Modules $script:Exe, 'D:\a.dll' -Extra { Mock Test-TcpkCheckBudgetExpired { $true } } -Signatures:$Sig)
        $f.RuleId | Should -Be 'loaded.budget-exhausted'
        $f[0].Title | Should -Match ': 0 of 0 modules and 1 process\(es\) not '
    }
}

Describe 'Signatures of loaded modules' {
    It 'an unsigned <Path> is <Sev>' -ForEach @(
        @{ Path = 'C:\Windows\System32\x.dll'; Sev = 'INFO' }
        @{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\x.dll'; Sev = 'INFO' }
        @{ Path = 'C:\Windows\assembly\NativeImages_v4.0.30319_64\Acme\1\Acme.ni.dll'; Sev = 'INFO' }
        @{ Path = 'C:\Windows\Microsoft.NET\assembly\GAC_MSIL\Acme\v4.0_1.0.0.0__1\Acme.dll'; Sev = 'MEDIUM' }
        @{ Path = 'C:\Program Files\WindowsApps\Acme\x.dll'; Sev = 'MEDIUM' }
        @{ Path = 'D:\App\System32\x.dll'; Sev = 'MEDIUM' }
        @{ Path = 'C:\Program Files\Acme\core.dll'; Sev = 'MEDIUM' }
    ) {
        $f = @(Invoke-Lm -Modules $script:Exe, $Path -Signatures)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.unsigned'
        $f[0].Severity | Should -Be $Sev
        $f[0].File | Should -Be $Path
    }
    It 'checks the file the kernel mapped, not the one a redirected path names' {
        $f = @(Invoke-Lm -Modules $script:Exe, @{ Path = 'C:\Windows\System32\x.dll'; Device = '\Device\HarddiskVolume3\Windows\SysWOW64\x.dll' } -Signatures)
        $f[0].File | Should -Be 'C:\Windows\SysWOW64\x.dll'
        $script:Fx.Opened | Should -Contain 'C:\Windows\SysWOW64\x.dll'
        $script:Fx.Opened | Should -Not -Contain 'C:\Windows\System32\x.dll'
    }
    It 'leaves out the program of a 32-bit process that lists it with a \\?\ prefix' {
        $wow = { Mock Get-TcpkWow64State { 1 }; Mock Get-TcpkModuleDeviceNames { }
            Mock Get-TcpkModulePathListEx { foreach ($n in 'acme.exe', 'core.dll') { [pscustomobject]@{ Path = "\\?\C:\Program Files\Acme\$n"; Base = 4096 } } } }
        $f = @(Invoke-Lm -Modules $script:Exe -Extra $wow -Signatures)
        $f.RuleId | Should -Be 'loaded.unsigned'
        $f[0].File | Should -Be $script:Dll
    }
    It 'names a file that could not be read' {
        $f = @(Invoke-Lm -Modules $script:Exe, $script:Dll -Signatures -Extra { $script:LM.SigState = 'THROW' })
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'loaded.signature-unread'
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Be 'not-read=1; core.dll (file not read)'
    }
    It 'says nothing about a module with a valid signature' {
        @(Invoke-Lm -Modules $script:Exe, $script:Dll -Signatures -Extra { $script:LM.SigState = 'Valid' }) | Should -BeNullOrEmpty
    }
}
