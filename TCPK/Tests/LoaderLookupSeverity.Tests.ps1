#requires -Version 5.1
# A load folder a standard user can write to: HIGH when a privileged process loads from it, MEDIUM
# when the search found none, and still HIGH when a place that can name such a process was not read
# completely, because then "none found" is not a result. What keeps the plant from loading wins over
# an incomplete search.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Full = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
    # -Loader   class of the process that loads the importer, or none-found
    # -Unsure   what the registration of that process rests on
    # -Hosted   the importer is a DLL in a process of Windows
    function Get-Plant {
        param([string]$Class = 'phantom', [bool]$Writable = $true, [string]$Loader = 'none-found', [string]$HostToken = $script:Full, [int]$Dlf = 0,
              [string]$LoadKind = 'static', [string]$Unsure = '', [switch]$Hosted, [switch]$DefaultDirs, [hashtable]$Policy = @{})
        $a = @{ Class = $Class; Writable = $Writable; Loader = $Loader; HostToken = $HostToken; Dlf = $Dlf; LoadKind = $LoadKind; Unsure = $Unsure; Hosted = [bool]$Hosted; DefaultDirs = [bool]$DefaultDirs; Policy = $Policy }
        InModuleScope TCPK -Parameters @{ a = $a } {
            param($a)
            $script:TT = $a
            Mock Get-TcpkImporterLoaderContext {
                $c = @()
                if ($script:TT.Loader -ne 'none-found') {
                    $h = ''; if ($script:TT.Hosted) { $h = 'C:\Windows\System32\svchost.exe' }
                    $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'X' -Class $script:TT.Loader -Unsure $script:TT.Unsure -HostImage $h)
                }
                New-TcpkLoaderSummary -Contexts $c -HostToken $script:TT.HostToken
            }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkImporterAppDirInfo { [pscustomobject]@{ Dir = 'C:\Acme'; Known = (-not $script:TT.Hosted); Hosted = $script:TT.Hosted } }
            Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = [bool]$script:TT.Policy['Ms']; PreferSystem32 = [bool]$script:TT.Policy['S32']; NoRemoteImages = $false; Token = 'x(ifeo)' } }
            Mock Get-TcpkDelaySearchControl { $n = ''; if ($script:TT.DefaultDirs) { $n = 'a.exe' }; [pscustomobject]@{ DefaultDirs = $n; SetDllDirectory = ''; AddDllDirectory = '' } }
            Mock Get-TcpkNamedUserWrite { [pscustomobject]@{ User = ''; Contexts = @(); Unknown = @() } }
            Mock Get-TcpkCwdSearchPolicy { [pscustomobject]@{ SafeModeOff = $false } }
            Mock Get-TcpkLogonStartNote { }
            $v = [pscustomobject]@{ Class = $a.Class; Stem = 'x.dll'; Bitness = '64'; LoadDir = 'C:\Acme'; LoadKind = $a.LoadKind; DependentLoadFlags = $a.Dlf; Confidence = 'Confirmed'
                Writable = [pscustomobject]@{ Evaluated = $true; Writable = $a.Writable } }
            Get-TcpkDllPlantContext -Verdict $v -ImporterPath 'C:\Acme\a.exe' -Root 'C:\Acme'
        }
    }
    $script:Rank = @{ LOW = 1; MEDIUM = 2; HIGH = 3 }
}

Describe 'A writable load folder' {
    It 'is HIGH with a boundary for a <_> loader' -ForEach @('system', 'service-account', 'elevated') {
        $r = Get-Plant -Loader $_
        $r.Severity | Should -Be 'HIGH'
        $r.Confidence | Should -Be 'Confirmed'
        $r.Evidence | Should -Contain 'boundary=true'
    }
    It 'is MEDIUM without a boundary when a complete search found no privileged loader' {
        $r = Get-Plant
        $r.Severity | Should -Be 'MEDIUM'
        $r.Confidence | Should -Be 'Confirmed'
        $r.LoaderOpen | Should -BeFalse
        $r.Evidence | Should -Not -Contain 'boundary=true'
        $r.Evidence | Should -Not -Contain 'loader-lookup=incomplete'
    }
    It 'stays HIGH and says so when the search was not complete: <_>' -ForEach @(
        'services:failed,tasks:evaluated,service-dlls:evaluated,com:evaluated'
        'services:evaluated,tasks:failed,service-dlls:evaluated,com:evaluated'
        'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'
        'services:evaluated,tasks:evaluated,service-dlls:partial,com:evaluated'
        'services:evaluated,tasks:evaluated,service-dlls:failed,com:evaluated'
        'services:evaluated,tasks:evaluated,service-dlls:not-evaluated,com:evaluated'
        'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:partial'
        'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:not-evaluated'
        'services:not-evaluated,tasks:not-evaluated,service-dlls:not-evaluated,com:not-evaluated'
        'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated,wrappers:partial'
        'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated,commands:partial'
        'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated,imports:capped'
        'services:evaluated,tasks:evaluated,com:evaluated'
        'services:evaluated,tasks:evaluated'
    ) {
        $r = Get-Plant -HostToken $_
        $r.Severity | Should -Be 'HIGH'
        $r.Confidence | Should -Be 'Confirmed' -Because 'the writable folder is measured'
        $r.LoaderOpen | Should -BeTrue
        $r.Evidence | Should -Contain 'loader-lookup=incomplete'
        $r.Evidence | Should -Not -Contain 'boundary=true'
        $r.Note | Should -BeLike '*search was incomplete*'
    }
    It 'says nothing about an incomplete search when a privileged loader is known' {
        $r = Get-Plant -Loader 'system' -HostToken 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'
        $r.Severity | Should -Be 'HIGH'
        $r.Evidence | Should -Not -Contain 'loader-lookup=incomplete'
    }
    It 'is HIGH and Inferred, without a boundary, when the registration of the loader is not established' {
        $r = Get-Plant -Loader 'system' -Unsure 'image-taken-from-the-start-directory'
        $r.Severity | Should -Be 'HIGH'
        $r.Confidence | Should -Be 'Inferred'
        $r.Evidence | Should -Not -Contain 'boundary=true'
    }
    It 'is never below a folder that is not writable: <Class>, <Loader>, <Token>' -ForEach @(
        foreach ($c in 'phantom', 'system32-name') { foreach ($l in 'none-found', 'system') { foreach ($t in 'evaluated', 'partial') {
            @{ Class = $c; Loader = $l; Token = "services:evaluated,tasks:$t,service-dlls:evaluated,com:evaluated" } } } }
    ) {
        $w = Get-Plant -Class $Class -Loader $Loader -HostToken $Token
        $n = Get-Plant -Class $Class -Loader $Loader -HostToken $Token -Writable $false
        $script:Rank[$w.Severity] | Should -BeGreaterOrEqual $script:Rank[$n.Severity]
    }
}

Describe 'What keeps a plant from loading' {
    BeforeAll { $script:Part = 'services:failed,tasks:partial,service-dlls:failed,com:partial' }

    It '<Case>: LOW and Inferred, whatever the search for a loader found' -ForEach @(
        @{ Case = 'DependentLoadFlags 0x800'; A = @{ Dlf = 0x800 } }
        @{ Case = 'DependentLoadFlags 0x400'; A = @{ Dlf = 0x400 } }
        @{ Case = 'the MicrosoftSignedOnly policy'; A = @{ Policy = @{ Ms = $true } } }
        @{ Case = 'the PreferSystem32 policy, for a name of System32'; A = @{ Class = 'system32-name'; Policy = @{ S32 = $true } } }
    ) {
        foreach ($x in @(@{}, @{ HostToken = $script:Part }, @{ Loader = 'system' })) {
            $r = Get-Plant @A @x
            $r.Severity | Should -Be 'LOW'
            $r.Confidence | Should -Be 'Inferred'
            ($r.Evidence -join ';') | Should -Match 'plant-blocked='
            $r.Evidence | Should -Not -Contain 'loader-lookup=incomplete'
            $r.Evidence | Should -Not -Contain 'boundary=true'
        }
    }
    It 'a policy that prefers System32 does not block a name System32 has not' {
        $r = Get-Plant -Policy @{ S32 = $true } -HostToken $script:Part
        $r.Severity | Should -Be 'HIGH'
        ($r.Evidence -join ';') | Should -Not -Match 'plant-blocked='
    }
    It 'a closed search stays LOW after an incomplete search: <Case>' -ForEach @(
        @{ Case = 'a name of System32'; A = @{ Class = 'system32-name' } }
        @{ Case = 'flags that leave out PATH'; A = @{ Dlf = 0x200 } }
        @{ Case = 'the folder of a side-by-side manifest'; A = @{ Class = 'sxs-private-missing' } }
        @{ Case = 'SetDefaultDllDirectories and a delay import'; A = @{ LoadKind = 'delay'; DefaultDirs = $true } }
    ) {
        $r = Get-Plant @A -Writable $false -HostToken $script:Part
        $r.Severity | Should -Be 'LOW'
        $r.Evidence | Should -Not -Contain 'loader-lookup=incomplete'
        (Get-Plant @A -HostToken $script:Part).Severity | Should -Be 'HIGH' -Because 'the same search with a writable folder is open'
    }
    It 'SetDefaultDllDirectories and a writable folder: <Sev> and Inferred for loader <Loader>, search <Token>' -ForEach @(
        @{ Loader = 'none-found'; Token = 'evaluated'; Sev = 'MEDIUM' }
        @{ Loader = 'none-found'; Token = 'partial'; Sev = 'HIGH' }
        @{ Loader = 'system'; Token = 'evaluated'; Sev = 'HIGH' }
    ) {
        $r = Get-Plant -LoadKind 'delay' -DefaultDirs -Loader $Loader -HostToken "services:evaluated,tasks:$Token,service-dlls:evaluated,com:evaluated"
        $r.Severity | Should -Be $Sev
        $r.Confidence | Should -Be 'Inferred'
        $r.Evidence | Should -Not -Contain 'boundary=true'
    }
    It 'the folder of a hosted DLL is a lead: <Kind> import, <Sev>' -ForEach @(
        @{ Kind = 'static'; Sev = 'HIGH' }
        @{ Kind = 'delay'; Sev = 'MEDIUM' }
    ) {
        foreach ($t in $script:Full, $script:Part) {
            $r = Get-Plant -Loader 'system' -Hosted -LoadKind $Kind -HostToken $t
            $r.Severity | Should -Be $Sev
            $r.Evidence | Should -Not -Contain 'boundary=true'
            $r.Evidence | Should -Not -Contain 'loader-lookup=incomplete'
            if ($Sev -eq 'HIGH') { $r.Confidence | Should -Be 'Inferred' }
        }
    }
}

Describe 'A task list that Windows filtered' {
    # Task Scheduler leaves out the tasks the caller may not read and reports no error, so the list
    # of a scan that is not elevated looks complete.
    It 'is <Want> when elevated=<Admin>' -ForEach @(
        @{ Admin = $true; Want = 'evaluated' }, @{ Admin = $false; Want = 'partial' }, @{ Admin = $null; Want = 'partial' }
    ) {
        InModuleScope TCPK -Parameters @{ a = $Admin } {
            param($a)
            $script:TT_Admin = $a
            Mock Test-TcpkIsWindows { $true }
            Mock Test-TcpkIsAdmin { if ($null -eq $script:TT_Admin) { throw 'no token' }; $script:TT_Admin }
            $folder = [pscustomobject]@{}
            $folder | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) @() }
            $folder | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) @() }
            $script:TT_Client = [pscustomobject]@{ R = $folder }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($f) $this.R }
            Mock New-TcpkTaskSchedulerClient { $script:TT_Client }
            Add-TcpkLoaderTasks -Map @{}
        } | Should -Be $Want
    }
}

Describe 'A task that cannot be read completely' {
    # A property whose getter fails is $null in PowerShell, without an exception.
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'every property is readable'; Bad = ''; Want = 'evaluated' }
        @{ Case = 'whether it is enabled is refused'; Bad = 'Enabled'; Want = 'partial' }
        @{ Case = 'the definition is refused'; Bad = 'Definition'; Want = 'partial' }
        @{ Case = 'the principal is refused'; Bad = 'Principal'; Want = 'partial' }
        @{ Case = 'the actions are refused'; Bad = 'Actions'; Want = 'partial' }
        @{ Case = 'the program of an action is refused'; Bad = 'Path'; Want = 'partial' }
    ) {
        InModuleScope TCPK -Parameters @{ bad = $Bad } {
            param($bad)
            function New-Part([hashtable]$Values) {
                $o = New-Object psobject
                foreach ($n in $Values.Keys) {
                    if ($n -eq $bad) { $o | Add-Member -MemberType ScriptProperty -Name $n -Value { throw 'access denied' } }
                    else { $o | Add-Member -MemberType NoteProperty -Name $n -Value $Values[$n] }
                }
                return $o
            }
            $act = New-Part @{ Type = 0; Path = 'C:\Acme\a.exe'; Arguments = ''; WorkingDirectory = '' }
            $def = New-Part @{ Principal = [pscustomobject]@{ UserId = 'S-1-5-18'; GroupId = ''; RunLevel = 0 }; Actions = @($act) }
            $task = New-Part @{ Name = 'Acme'; Enabled = $true; Definition = $def }
            $script:TT_Client = [pscustomobject]@{ T = @($task) }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($f) $this }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) $this.T }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) @() }
            Mock New-TcpkTaskSchedulerClient { $script:TT_Client }
            Mock Test-TcpkTaskListFiltered { $false }
            Add-TcpkLoaderTasks -Map @{}
        } | Should -Be $Want
    }
}

Describe 'A service for which Windows lists no account' {

    It '<Name>' -ForEach @(
        @{ Name = 'per-user service: no privileged loader'; Type = 0xD0; Ok = $true; Count = 0; Unsure = ''; State = 'evaluated' }
        @{ Name = 'no ObjectName: LocalSystem'; Type = 0x10; Ok = $true; Count = 1; Unsure = ''; State = 'evaluated' }
        @{ Name = 'type not read: not certain, and the list is incomplete'; Type = 0; Ok = $false; Count = 1; Unsure = 'service-type-not-read'; State = 'partial' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ c = $_ } {
            param($c)
            $script:TT_Svc = $c
            Mock Get-TcpkCimSafe { [pscustomobject]@{ Name = 'AcmeUser_1a2b3'; PathName = '"C:\Acme\u.exe"'; StartName = $null; StartMode = 'Auto' } }
            Mock Get-TcpkRegValueRaw { [pscustomobject]@{ Ok = $script:TT_Svc.Ok; Found = $script:TT_Svc.Ok; Value = [int]$script:TT_Svc.Type } } -ParameterFilter { $Name -eq 'Type' -and $Key -like '*\Services\AcmeUser_1a2b3' }
            $map = @{}
            $state = Add-TcpkLoaderServices -Map $map
            [pscustomobject]@{ State = $state; Contexts = @(foreach ($v in $map.Values) { $v }) }
        }
        $r.State | Should -Be $State
        $r.Contexts.Count | Should -Be $Count
        if ($Count) { $r.Contexts[0].Class | Should -Be 'system'; "$($r.Contexts[0].Unsure)" | Should -Be $Unsure }
    }
}
