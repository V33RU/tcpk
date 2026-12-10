#requires -Version 5.1
# Test-TcpkServiceBinaryAcl: which images it considers, how it decides writability, what it says
# about the file and about its directory.
#
# Inputs the old check got wrong, each covered below:
#   - a localized group name (missed), 'Remote Desktop Users' (matched by '\bUsers\b')
#   - WriteAttributes only, AddSubdirectory only on the image directory, an inherit-only entry,
#     a denied right (all reported)
#   - tasks read from the localized schtasks CSV: none seen on non-English Windows
#   - a task that runs as the scanning user, a disabled task, a disabled service (reported HIGH)
#   - a PathName with %VAR%, a \??\ prefix or no extension, a missing image in a creatable
#     directory (missed)
#   - two findings for one image when both the file and its directory are writable
# Host state is mocked so this runs on any host. The mocks also supply what the old check read
# (account names and rights text from Get-Acl, the schtasks CSV), so going back to either one
# fails here with the old wrong answer.

BeforeDiscovery {
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # A Win32_Service row.
    function Svc([string]$Name, [string]$PathName, [string]$Account = 'LocalSystem', [string]$Mode = 'Auto', [string]$Display = '') {
        [pscustomobject]@{ Name = $Name; DisplayName = $Display; PathName = $PathName; StartName = $Account; StartMode = $Mode }
    }
    # A Task Scheduler COM task: -Uid/-Gid principal, -Rl 1 = highest run level.
    function Tsk([string]$Path, [string]$Exe, [string]$Uid = 'S-1-5-18', [string]$Gid = '', [int]$Rl = 0, [bool]$Enabled = $true) {
        [pscustomobject]@{
            Path = $Path; Enabled = $Enabled
            Definition = [pscustomobject]@{
                Principal = [pscustomobject]@{ UserId = $Uid; GroupId = $Gid; RunLevel = $Rl; LogonType = 1 }
                Actions   = @([pscustomobject]@{ Type = 0; Path = $Exe })
            }
        }
    }
    # Runs the check with the real loader index over mocked services, tasks and grants.
    #   -DirGrants   existing directory (lower case) -> Get-TcpkStandardUserWrites result
    #   -FileGrants  files (lower case) a standard user can overwrite
    #   -Missing     files and directories (lower case) that do not exist; everything else does
    #   -RunColumn   header of the program column in the schtasks CSV
    function Invoke-Sba {
        param([object[]]$Services = @(), [object[]]$Tasks = @(), [hashtable]$DirGrants = @{}, [string[]]$FileGrants = @(),
              [string[]]$Missing = @(), [string[]]$NameLike = @('acme'), [string]$Path = 'C:\Target', [switch]$NotWindows,
              [string]$RunColumn = 'Task To Run')
        InModuleScope TCPK -Parameters @{ sv = $Services; tk = $Tasks; dg = $DirGrants; fg = $FileGrants; ms = $Missing; nl = $NameLike; p = $Path; nw = [bool]$NotWindows; rc = $RunColumn } {
            param($sv, $tk, $dg, $fg, $ms, $nl, $p, $nw, $rc)
            $script:TT_Sv = @($sv); $script:TT_Dg = $dg; $script:TT_Fg = @($fg); $script:TT_Ms = @($ms)
            $script:TT_Csv = @('"TaskName","{0}"' -f $rc) + @($tk | Where-Object { $_ } | ForEach-Object { '"{0}","{1}"' -f $_.Path, "$($_.Definition.Actions[0].Path)".Trim('"') })
            $script:TT_Root = [pscustomobject]@{ T = @($tk) }
            $script:TT_Root | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) $this.T }
            $script:TT_Root | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) @() }
            $script:TT_Client = [pscustomobject]@{}
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($x) $script:TT_Root }
            if (-not $nw) { Mock Test-TcpkIsWindows { $true } } else { Mock Test-TcpkIsWindows { $false } }
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkCimSafe { $script:TT_Sv }
            Mock New-TcpkTaskSchedulerClient { $script:TT_Client }
            Mock Test-TcpkTaskListFiltered { $false }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Test-TcpkImageFileExists { $script:TT_Ms -notcontains "$Path".ToLowerInvariant() }
            Mock Get-TcpkStandardUserWrites {
                $k = "$Path".ToLowerInvariant()
                if ($Need -eq 'Overwrite') {
                    $g = @()
                    if ($script:TT_Fg -contains $k) { $g = @('BUILTIN\Users -> WriteData') }
                    return [pscustomobject]@{ Ok = $true; Item = 'file'; Grants = $g; CanReplace = $false }
                }
                if ($script:TT_Dg.ContainsKey($k) -and $script:TT_Dg[$k].Need -eq $Need) { return $script:TT_Dg[$k] }
                [pscustomobject]@{ Ok = $true; Item = 'dir'; Grants = @(); CanReplace = $false }
            }
            # What the old check read.
            function script:schtasks.exe { $script:TT_Csv }
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
            Mock Test-Path { $script:TT_Ms -notcontains "$LiteralPath".Replace('/', '\').ToLowerInvariant() }
            Mock Get-Acl {
                $k = "$LiteralPath".Replace('/', '\').ToLowerInvariant()
                $open = ($script:TT_Fg -contains $k)
                if ($script:TT_Dg.ContainsKey($k)) {
                    if (-not $script:TT_Dg[$k].Ok) { throw 'denied' }
                    $open = $true
                }
                $who = 'BUILTIN\Administrators'
                if ($open) { $who = 'BUILTIN\Users' }
                [pscustomobject]@{ Sddl = ''; Access = @([pscustomobject]@{ AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = $who }; FileSystemRights = 'Modify, Synchronize' }) }
            }
            Clear-TcpkLoaderContextCache -IncludeHost
            try { @(Test-TcpkServiceBinaryAcl -NameLike $nl -Path $p -WarningAction SilentlyContinue) }
            finally {
                Clear-TcpkLoaderContextCache -IncludeHost
                Remove-Item -LiteralPath 'function:schtasks.exe' -ErrorAction SilentlyContinue
            }
        }
    }
    function Acc([string]$Need, [string[]]$Grants, [bool]$Ok = $true, [bool]$CanReplace = $false) {
        [pscustomobject]@{ Ok = $Ok; Item = 'dir'; Grants = $Grants; CanReplace = $CanReplace; Need = $Need }
    }
    $script:AddFile = Acc 'AddFile' 'VORDEFINIERT\Benutzer -> WriteData/AddFile'
    $script:AddDir  = Acc 'AddSubdirectory' 'BUILTIN\Users -> AppendData/AddSubdirectory'
    $script:Denied  = Acc 'AddFile' 'BUILTIN\Users -> WriteData/AddFile' $false
    $script:Full    = Acc 'AddFile' 'Everyone -> WriteData/AddFile,AppendData/AddSubdirectory,DeleteChild,WriteDAC,WriteOwner' $true $true
}

Describe 'Service image directory' {
    It 'reports a SYSTEM service under -Path as HIGH with the loader and boundary tokens' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeAgent' '"C:\Target\bin\agent.exe" -k run') -DirGrants @{ 'c:\target\bin' = $script:AddFile })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'servicebin.user-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].AttributionBasis | Should -Be 'established-footprint'
        $r[0].File | Should -Be 'C:\target\bin'
        $r[0].Subject | Should -Be 'C:\target\bin'
        $r[0].Evidence | Should -BeLike 'item=dir; image=C:\target\bin\agent.exe; loader=service:AcmeAgent:LocalSystem; loader-class=system; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\target\bin; boundary=true; *Benutzer -> WriteData/AddFile'
    }

    It 'grades a service account as a boundary too' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeNet' 'C:\Target\bin\net.exe' 'NT AUTHORITY\NetworkService') -DirGrants @{ 'c:\target\bin' = $script:AddFile })
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'loader-class=service-account;.*boundary=true'
    }

    It 'includes an image under -Path whatever the service is called' {
        $r = @(Invoke-Sba -Services @(Svc 'XyzSvc' '"C:\Target\bin\xyz.exe"') -DirGrants @{ 'c:\target\bin' = $script:AddFile })
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
    }

    It 'treats a target directory whose name contains .com as the target' {
        $r = @(Invoke-Sba -Services @(Svc 'XyzSvc' '"C:\Acme.com Agent\svc.exe"') -DirGrants @{ 'c:\acme.com agent' = $script:AddFile } -NameLike 'zzz' -Path 'C:\Acme.com Agent')
        $r.Count | Should -Be 1
        $r[0].AttributionBasis | Should -Be 'established-footprint'
        $r[0].Severity | Should -Be 'HIGH'
    }

    It 'gives one finding for a directory shared by several services and tasks' {
        $r = @(Invoke-Sba -Services @((Svc 'AcmeA' '"C:\Target\bin\a.exe"' 'NT AUTHORITY\LocalService'), (Svc 'AcmeB' '"C:\Target\bin\b.exe"')) `
                -Tasks @(Tsk '\Acme\Up' 'C:\Target\bin\up.exe') -DirGrants @{ 'c:\target\bin' = $script:AddFile })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'servicebin.user-writable'
        $r[0].Title | Should -Match "^Service 'AcmeA' \(and 2 more\)"
        $r[0].Evidence | Should -Match 'service:AcmeA:LocalService,service:AcmeB:LocalSystem,task:\\Acme\\Up:LocalSystem; loader-class=system'
    }

    It 'expands %VAR% and drops a \??\ prefix in the registered path' {
        $saved = $env:TCPK_T_ROOT
        try {
            $env:TCPK_T_ROOT = 'C:\Target'
            $r = @(Invoke-Sba -Services @((Svc 'AcmeE' '%TCPK_T_ROOT%\env\e.exe'), (Svc 'AcmeN' '\??\C:\Target\nt\n.exe')) `
                    -DirGrants @{ 'c:\target\env' = $script:AddFile; 'c:\target\nt' = $script:AddFile })
        } finally { $env:TCPK_T_ROOT = $saved }
        $r.Count | Should -Be 2
    }

    It 'keeps the drive root of an image at the root of a drive' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeRoot' 'C:\agent.exe') -DirGrants @{ 'c:\' = $script:AddFile } -Path 'C:\')
        $r.Count | Should -Be 1
        $r[0].File | Should -Be 'C:\'
    }
}

Describe 'What is not reported' {
    It 'skips a disabled service' {
        @(Invoke-Sba -Services @(Svc 'AcmeOff' '"C:\Target\bin\off.exe"' 'LocalSystem' 'Disabled') -DirGrants @{ 'c:\target\bin' = $script:AddFile }).Count | Should -Be 0
    }

    It 'skips a task that runs as <Case>' -ForEach @(
        @{ Case = 'the scanning user at the limited level'; T = @{ Path = '\Acme\Self'; Exe = 'C:\Target\bin\t.exe'; Uid = 'S-1-5-21-1-2-3-1001' } }
        @{ Case = 'ordinary users at the limited level'; T = @{ Path = '\Acme\Users'; Exe = 'C:\Target\bin\t.exe'; Uid = ''; Gid = 'S-1-5-32-545' } }
        @{ Case = 'SYSTEM but is disabled'; T = @{ Path = '\Acme\Off'; Exe = 'C:\Target\bin\t.exe'; Enabled = $false } }
    ) {
        @(Invoke-Sba -Tasks @(Tsk @T) -DirGrants @{ 'c:\target\bin' = $script:AddFile } -FileGrants 'c:\target\bin\t.exe').Count | Should -Be 0
    }

    It 'reports nothing when no low-privilege group can add a file' {
        @(Invoke-Sba -Services @(Svc 'AcmeAgent' '"C:\Target\bin\agent.exe"')).Count | Should -Be 0
    }

    It 'skips an ACL it cannot read instead of calling it clean or writable' {
        @(Invoke-Sba -Services @(Svc 'AcmeAgent' '"C:\Target\bin\agent.exe"') -DirGrants @{ 'c:\target\bin' = $script:Denied }).Count | Should -Be 0
    }

    It 'does not read the ACL of a network path' {
        @(Invoke-Sba -Services @(Svc 'AcmeNet' '"\\srv\acme\agent.exe"') -DirGrants @{ '\\srv\acme' = $script:AddFile } -FileGrants '\\srv\acme\agent.exe').Count | Should -Be 0
    }

    It 'does not report the directory of a script image: the interpreter searches its own directory' {
        @(Invoke-Sba -Tasks @(Tsk '\Acme\Bat' 'C:\Target\bin\up.bat') -DirGrants @{ 'c:\target\bin' = $script:AddFile }).Count | Should -Be 0
    }

    It 'reports the directory of a script when the grant lets a standard user replace the script' {
        $r = @(Invoke-Sba -Tasks @(Tsk '\Acme\Bat' 'C:\Target\bin\up.bat') -DirGrants @{ 'c:\target\bin' = $script:Full })
        $r.Count | Should -Be 1
        $r[0].Title | Should -Be "Scheduled task '\Acme\Bat' runs from a directory a standard user can replace files in: bin"
        $r[0].Description | Should -Match 'delete or rename the image and create another under its name'
        $r[0].Description | Should -Not -Match 'KnownDLL' -Because 'a script loads no DLL from its own directory'
    }

    It 'emits nothing off Windows' {
        @(Invoke-Sba -Services @(Svc 'AcmeAgent' '"C:\Target\bin\agent.exe"') -DirGrants @{ 'c:\target\bin' = $script:AddFile } -NotWindows).Count | Should -Be 0
    }
}

Describe 'The image file' {
    It 'names the account that runs an overwritable file under -Path, the directory protected (<Case>)' -ForEach @(
        # Was: nothing from this check. install-dir.user-writable names the file only.
        @{ Case = 'service'; Rule = 'servicebin.user-writable'; Loader = 'service:AcmeAgent:LocalSystem' }
        @{ Case = 'task'; Rule = 'taskbin.user-writable'; Loader = 'task:\Acme\Up:LocalSystem' }
        @{ Case = 'script task'; Rule = 'taskbin.user-writable'; Loader = 'task:\Acme\Up:LocalSystem'; Exe = 'up.bat' }
    ) {
        $n = 'agent.exe'; if ($_.ContainsKey('Exe')) { $n = $_.Exe }
        $h = @{ Services = @(Svc 'AcmeAgent' "`"C:\Target\bin\$n`"") }
        if ($Case -ne 'service') { $h = @{ Tasks = @(Tsk '\Acme\Up' "C:\Target\bin\$n") } }
        $r = @(Invoke-Sba @h -FileGrants "c:\target\bin\$n")
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be $Rule
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].File | Should -Be "C:\target\bin\$n"
        $r[0].Evidence | Should -BeLike "item=file; image=C:\target\bin\$n; loader=$Loader; loader-class=system; *; boundary=true; BUILTIN\Users -> WriteData"
    }

    It 'is part of the directory finding when the directory is writable too, not a second one' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeAgent' '"C:\Target\bin\agent.exe"') -FileGrants 'c:\target\bin\agent.exe' -DirGrants @{ 'c:\target\bin' = $script:AddFile })
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -BeLike 'item=dir; image=C:\target\bin\agent.exe; image-writable=C:\target\bin\agent.exe (BUILTIN\Users -> WriteData); loader=*'
        $r[0].Description | Should -Match 'can also be overwritten directly'
        $r[0].Description | Should -Not -Match 'does not overwrite'
    }

    It 'is host state at INFO, without a boundary token, when the image is outside -Path' {
        $r = @(Invoke-Sba -Services @((Svc 'AcmeA' '"C:\Other\a.exe"'), (Svc 'AcmeB' '"C:\Else\b.exe"')) -FileGrants 'c:\other\a.exe' -DirGrants @{ 'c:\else' = $script:AddFile })
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        @($r | Where-Object { $_.AttributionBasis -ne 'name-match-only' }).Count | Should -Be 0
        @($r | Where-Object { $_.Evidence -match 'boundary=' }).Count | Should -Be 0
        @($r | Where-Object { $_.Evidence -like 'item=file; *' })[0].File | Should -Be 'C:\other\a.exe'
    }

    It 'selects an image outside -Path by service display name, and leaves an unrelated one out' {
        $r = @(Invoke-Sba -Services @((Svc 'Agt' '"C:\Other\agent.exe"' 'LocalSystem' 'Auto' 'Acme Agent'), (Svc 'Zed' '"C:\Zed\zed.exe"')) `
                -FileGrants 'c:\other\agent.exe', 'c:\zed\zed.exe')
        $r.Count | Should -Be 1
        $r[0].File | Should -Be 'C:\other\agent.exe'
    }
}

Describe 'Scheduled tasks' {
    It 'reports a privileged task from the Task Scheduler interface (<Case>)' -ForEach @(
        @{ Case = 'SYSTEM'; T = @{ Path = '\Acme\Up'; Exe = 'C:\Target\bin\up.exe' }; Class = 'system' }
        @{ Case = 'Administrators'; T = @{ Path = '\Acme\Up'; Exe = '"C:\Target\bin\up.exe"'; Uid = ''; Gid = 'S-1-5-32-544'; Rl = 1 }; Class = 'elevated' }
        @{ Case = 'another account'; T = @{ Path = '\Acme\Up'; Exe = 'C:\Target\bin\up.exe'; Uid = 'S-1-5-21-9-9-9-1002' }; Class = 'service-account' }
        @{ Case = 'program without an extension'; T = @{ Path = '\Acme\Up'; Exe = 'C:\Target\bin\up' }; Class = 'system'; Missing = 'c:\target\bin\up' }
    ) {
        $miss = @(); if ($_.ContainsKey('Missing')) { $miss = @($_.Missing) }
        $r = @(Invoke-Sba -Tasks @(Tsk @T) -DirGrants @{ 'c:\target\bin' = $script:AddFile } -Missing $miss -RunColumn 'Auszufuehrende Aufgabe')
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'taskbin.user-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Title | Should -Match '^Scheduled task .* runs from a directory'
        $r[0].Evidence | Should -Match "image=C:\\target\\bin\\up\.exe; .*loader-class=$Class;"
    }
}

Describe 'Missing image' {
    It 'reports a missing image in a directory a standard user can add files to' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeGone' '"C:\Target\old\gone.exe"') -DirGrants @{ 'c:\target\old' = $script:AddFile } -Missing 'c:\target\old\gone.exe')
        $r.Count | Should -Be 1
        $r[0].Title | Should -Be "Service 'AcmeGone' starts a missing image a standard user can create: gone.exe"
        $r[0].Evidence | Should -Match 'image=C:\\target\\old\\gone\.exe\(missing\);'
        $r[0].Evidence | Should -Not -Match 'create-under='
    }

    It 'names the ancestor when the directory is missing too, and verifies the ACL of the ancestor' {
        $r = @(Invoke-Sba -Services @(Svc 'AcmeGone' '"C:\ProgramData\Acme\bin\gone.exe"') -DirGrants @{ 'c:\programdata' = $script:AddDir } `
                -Missing 'c:\programdata\acme\bin\gone.exe', 'c:\programdata\acme\bin', 'c:\programdata\acme' -Path 'C:\ProgramData\Acme')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Title | Should -Be "Service 'AcmeGone' starts a missing image a standard user can create: C:\programdata\acme\bin\gone.exe"
        $r[0].Subject | Should -Be 'C:\programdata\acme\bin'
        $r[0].Evidence | Should -Match 'plant-dir=C:\\programdata\\acme\\bin; create-under=C:\\programdata;'
        # Was: Get-Acl on the missing directory, which fails.
        $hint = InModuleScope TCPK -Parameters @{ f = $r[0] } { param($f) Get-TcpkVerifyHint -RuleId $f.RuleId -File $f.File -Evidence $f.Evidence }
        $hint | Should -Match "\(Get-Acl -LiteralPath 'C:\\programdata'\)"
    }

    It 'reports nothing when no directory of the path exists (a drive that is gone)' {
        @(Invoke-Sba -Services @(Svc 'AcmeGone' '"C:\Target\gone.exe"') -DirGrants @{ 'c:\' = $script:AddDir } -Missing 'c:\target\gone.exe', 'c:\target', 'c:\').Count | Should -Be 0
    }

    It 'reads <Key> as <Want>' -ForEach @(
        # A task program field with the arguments left in it, in the forms the index can hold.
        @{ Key = 'c:\target\bin\up.exe \run'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\up.exe\run'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\up.exe -run'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\up.exe run'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\up.exe -cfg c:\x\y.exe'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\"up.exe'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\readme.txt'; Want = 'nothing' }
        @{ Key = 'c:\target\bin\up'; Want = 'c:\target\bin\up.exe' }
        @{ Key = 'c:\programdata\acme.com\up.exe'; Want = 'c:\programdata\acme.com\up.exe' }
        @{ Key = 'c:\acme.com agent\up.exe'; Want = 'c:\acme.com agent\up.exe' }
        @{ Key = 'c:\target\bin\up.cmd'; Want = 'c:\target\bin\up.cmd' }
    ) {
        $got = InModuleScope TCPK -Parameters @{ k = $Key } {
            param($k)
            Mock Test-TcpkImageFileExists { $false }
            Resolve-TcpkRegisteredImage -Key $k
        }
        if ($Want -eq 'nothing') { $got | Should -BeNullOrEmpty }
        else { $got.Image | Should -Be $Want; $got.Exists | Should -BeFalse }
    }

    It 'does not report a task whose program field carries arguments' {
        @(Invoke-Sba -Tasks @(Tsk '\Acme\Args' 'C:\Target\bin\up.exe /run') -DirGrants @{ 'c:\target\bin' = $script:AddDir } `
                -Missing 'c:\target\bin\up.exe \run', 'c:\target\bin\up.exe \run.exe', 'c:\target\bin\up.exe', 'c:\target\bin\up.exe ').Count | Should -Be 0
    }
}

Describe 'Which grants count' {
    BeforeAll {
        $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-sba-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Work -Force | Out-Null
        foreach ($n in 'agent.exe', 'up.bat') { Set-Content -LiteralPath (Join-Path $script:Work $n) -Value 'x' }

        # Findings for a SYSTEM service image in a real directory, through the real SID and mask
        # code.
        #   -Dir, -File  ACL of the directory and of the image, as @{ Sid; Name; Mask; Rights;
        #                Deny; InheritOnly }: a stand-in for the parsed descriptor, which .NET only
        #                parses on Windows. 'null' is a NULL DACL, which .NET shows as Everyone
        #                FullControl. Nothing given: administrators only.
        #   -Sddl        a real descriptor for the directory instead
        function Measure-Sba {
            param([object[]]$Dir = @(), [object[]]$File = @(), [string]$Sddl = '', [string]$Image = 'agent.exe')
            InModuleScope TCPK -Parameters @{ da = $Dir; fa = $File; sd = $Sddl; w = $script:Work; n = $Image } {
                param($da, $fa, $sd, $w, $n)
                $script:TT_Img = Join-Path $w $n
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
                $script:TT_Acl = @{}; $script:TT_Dacl = @{}
                foreach ($o in @(@('dir', $da), @('file', $fa))) {
                    $aces = @($o[1] | Where-Object { $_ })
                    if (-not $aces.Count) { $aces = @(@{ Sid = 'S-1-5-32-544'; Name = 'BUILTIN\Administrators'; Mask = 0x1f01ff; Rights = 'FullControl' }) }
                    $text = "D:$($o[0])"
                    if ("$($aces[0])" -eq 'null') {
                        $text = 'O:BAG:SYD:NO_ACCESS_CONTROL'
                        $aces = @(@{ Name = 'Everyone'; Rights = 'FullControl' })
                    }
                    $script:TT_Dacl[$text] = @($aces | ForEach-Object {
                        $fl = 0; if ($_.InheritOnly) { $fl = 8 }
                        $ty = 'AccessAllowed'; if ($_.Deny) { $ty = 'AccessDenied' }
                        [pscustomobject]@{ AceType = $ty; AceFlags = $fl; AccessMask = $_.Mask; SecurityIdentifier = [pscustomobject]@{ Value = $_.Sid } }
                    })
                    if ($text -like '*NO_ACCESS_CONTROL') { $script:TT_Dacl[$text] = $null }
                    $script:TT_Acl[$o[0]] = [pscustomobject]@{ Sddl = $text; Access = @($aces | ForEach-Object {
                        $ty = 'Allow'; if ($_.Deny) { $ty = 'Deny' }
                        [pscustomobject]@{ AccessControlType = $ty; IdentityReference = [pscustomobject]@{ Value = $_.Name }; FileSystemRights = $_.Rights }
                    }) }
                }
                if ($sd) {
                    $ds = New-Object System.Security.AccessControl.DirectorySecurity
                    $ds.SetSecurityDescriptorSddlForm($sd)
                    $script:TT_Acl['dir'] = [pscustomobject]@{ Sddl = $sd; Access = @($ds.GetAccessRules($true, $true, [System.Security.Principal.NTAccount])) }
                    $script:TT_Acl['file'] = [pscustomobject]@{ Sddl = 'O:BAG:SYD:(A;;FA;;;BA)'; Access = @() }
                } else {
                    # A function, not a Mock: a Mock would have to pass every other New-Object through.
                    function script:New-Object {
                        param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                        if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return [pscustomobject]@{ DiscretionaryAcl = $script:TT_Dacl["$($ArgumentList[0])"] } }
                        Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
                    }
                }
                Mock Test-TcpkIsWindows { $true }
                Mock Get-Acl { if ([System.IO.File]::Exists("$LiteralPath")) { $script:TT_Acl['file'] } else { $script:TT_Acl['dir'] } }
                Mock Get-TcpkCimSafe { [pscustomobject]@{ Name = 'AcmeAgent'; DisplayName = ''; PathName = "`"$($script:TT_Img)`""; StartName = 'LocalSystem'; StartMode = 'Auto' } }
                Mock Get-TcpkPrivilegedImages {
                    [pscustomobject]@{ HostToken = 'services:evaluated,tasks:evaluated'; Images = @([pscustomobject]@{
                        Image = $script:TT_Img; Exists = $true; UnderTarget = $true
                        Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeAgent' -Account 'LocalSystem' -Class 'system') }) }
                }
                try { @(Test-TcpkServiceBinaryAcl -NameLike 'acme' -Path $w) }
                finally { Remove-Item -LiteralPath 'function:New-Object' -ErrorAction SilentlyContinue }
            }
        }
        $script:UsersAdd = @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x2; Rights = 'CreateFiles' }
        $script:AllPackages = @{ Sid = 'S-1-15-2-1'; Name = 'APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }
    }
    AfterAll {
        if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'directory: <Case>: <Want> finding(s)' -ForEach @(
        @{ Case = 'Users may add files, under a localized name'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'VORDEFINIERT\Benutzer'; Mask = 0x2; Rights = 'CreateFiles' }) }
        @{ Case = 'Domain Users may add files, under a localized name'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-21-1-2-3-513'; Name = 'ACME\Benutzer'; Mask = 0x2; Rights = 'CreateFiles' }) }
        @{ Case = 'Users hold GENERIC_WRITE'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x40000000; Rights = '1073741824' }) }
        @{ Case = 'Remote Desktop Users may modify'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-555'; Name = 'BUILTIN\Remote Desktop Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
        @{ Case = 'only the application package groups may modify'; Want = 0; Aces = @(
            @{ Sid = 'S-1-15-2-1'; Name = 'APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }
            @{ Sid = 'S-1-15-2-2'; Name = 'APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
        @{ Case = 'Users may write attributes only'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x100; Rights = 'WriteAttributes' }) }
        @{ Case = 'Users may add a subdirectory only'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x4; Rights = 'AppendData' }) }
        @{ Case = 'Users may only delete files'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x40; Rights = 'DeleteSubdirectoriesAndFiles' }) }
        @{ Case = 'the grant is inherit-only'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize'; InheritOnly = $true }) }
        @{ Case = 'the right is denied to Everyone'; Want = 0; Aces = @(
            @{ Sid = 'S-1-1-0'; Name = 'Everyone'; Mask = 0x2; Rights = 'CreateFiles'; Deny = $true }
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x2; Rights = 'CreateFiles' }) }
        @{ Case = 'the right is denied to Domain Users, granted to Users'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-21-1-2-3-513'; Name = 'ACME\Domain Users'; Mask = 0x2; Rights = 'CreateFiles'; Deny = $true }
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x2; Rights = 'CreateFiles' }) }
        @{ Case = 'Administrators have full control'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-544'; Name = 'BUILTIN\Administrators'; Mask = 0x1f01ff; Rights = 'FullControl' }) }
    ) {
        $r = @(Measure-Sba -Dir $Aces)
        $r.Count | Should -Be $Want
        if ($Want) { $r[0].Evidence | Should -Match '^item=dir; ' }
    }

    It 'leaves the application package groups out of the evidence of a real grant' {
        $r = @(Measure-Sba -Dir $script:UsersAdd, $script:AllPackages)
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Not -Match 'S-1-15-2-1|APPLICATION PACKAGES'
    }

    It 'reads a NULL DACL as full access for everyone (<Case>)' -ForEach @(
        # Was: a NULL DACL has no entries to walk, so the most open ACL there is read as clean.
        @{ Case = 'directory'; H = @{ Dir = 'null' }; Item = 'dir' }
        @{ Case = 'file'; H = @{ File = 'null' }; Item = 'file' }
    ) {
        $r = @(Measure-Sba @H)
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match "^item=$Item; .*; boundary=true; .* -> WriteData.*,WriteDAC,WriteOwner \(NULL DACL\)$"
    }

    It 'says what <Case> on the directory allows (script reported: <Bat>)' -ForEach @(
        # Was: every directory grant read as "can add a file", so the directory of a script was
        # never reported and the text said the image cannot be overwritten.
        @{ Case = 'Full control'; Aces = @(@{ Sid = 'S-1-1-0'; Name = 'Everyone'; Mask = 0x1f01ff; Rights = 'FullControl' }); Bat = 1 }
        @{ Case = 'WriteDAC'; Aces = @(@{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x40000; Rights = 'ChangePermissions' }); Bat = 1 }
        @{ Case = 'WriteOwner'; Aces = @(@{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x80000; Rights = 'TakeOwnership' }); Bat = 1 }
        @{ Case = 'add file from one group and delete child from another'; Bat = 1; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x2; Rights = 'CreateFiles' }
            @{ Sid = 'S-1-1-0'; Name = 'Everyone'; Mask = 0x40; Rights = 'DeleteSubdirectoriesAndFiles' }) }
        @{ Case = 'Full control less a denied delete child, DACL and owner'; Bat = 0; Aces = @(
            @{ Sid = 'S-1-1-0'; Name = 'Everyone'; Mask = 0xC0040; Rights = 'DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'; Deny = $true }
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x1f01ff; Rights = 'FullControl' }) }
        @{ Case = 'Modify'; Aces = @(@{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }); Bat = 0 }
    ) {
        @(Measure-Sba -Dir $Aces -Image 'up.bat').Count | Should -Be $Bat
        $r = @(Measure-Sba -Dir $Aces)
        $r.Count | Should -Be 1
        $only = 'This right alone does not overwrite the existing image'
        $swap = 'create another under its name'
        if ($Bat) { $r[0].Description | Should -Match $swap; $r[0].Description | Should -Not -Match $only }
        else { $r[0].Description | Should -Match $only; $r[0].Description | Should -Not -Match $swap }
    }

    It 'file: <Case>: <Want> finding(s)' -ForEach @(
        @{ Case = 'Users may overwrite it, under a localized name'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'VORDEFINIERT\Benutzer'; Mask = 0x2; Rights = 'WriteData' }) }
        @{ Case = 'Users may append and write attributes'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x104; Rights = 'AppendData, WriteAttributes' }) }
        @{ Case = 'only ALL APPLICATION PACKAGES may modify it'; Want = 0; Aces = @(
            @{ Sid = 'S-1-15-2-1'; Name = 'APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
    ) {
        $r = @(Measure-Sba -File $Aces)
        $r.Count | Should -Be $Want
        if ($Want) { $r[0].Evidence | Should -Match '^item=file; .* -> WriteData$' }
    }

    It 'real descriptor, <Case>: <Want> finding(s)' -Skip:(-not $script:CanSddl) -ForEach @(
        @{ Case = 'Users may add files'; Sddl = 'O:BAG:SYD:(A;;0x2;;;BU)'; Want = 1 }
        @{ Case = 'a NULL DACL'; Sddl = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Want = 1 }
        @{ Case = 'only ALL APPLICATION PACKAGES may modify'; Sddl = 'O:BAG:SYD:(A;;0x1301bf;;;AC)'; Want = 0 }
        @{ Case = 'Domain Users may add files'; Sddl = 'O:BAG:SYD:(A;;0x2;;;S-1-5-21-1-2-3-513)'; Want = 1 }
        @{ Case = 'Remote Desktop Users may add files'; Sddl = 'O:BAG:SYD:(A;;0x2;;;S-1-5-32-555)'; Want = 0 }
        @{ Case = 'Users may write attributes only'; Sddl = 'O:BAG:SYD:(A;;0x100;;;BU)'; Want = 0 }
        @{ Case = 'Users may add a subdirectory only'; Sddl = 'O:BAG:SYD:(A;;0x4;;;BU)'; Want = 0 }
        @{ Case = 'the grant is inherit-only'; Sddl = 'O:BAG:SYD:(A;OICIIO;0x1301bf;;;BU)'; Want = 0 }
        @{ Case = 'the right is denied to Everyone'; Sddl = 'O:BAG:SYD:(D;;0x2;;;WD)(A;;0x2;;;BU)'; Want = 0 }
    ) {
        @(Measure-Sba -Sddl $Sddl).Count | Should -Be $Want
    }
}
