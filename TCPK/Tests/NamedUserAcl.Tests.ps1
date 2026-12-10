#requires -Version 5.1
# Write access that permissions give to one named standard user (TCPK/Private/_NamedUserAcl.ps1). It
# counts only where SYSTEM or a service account loads from the place, and only for an enabled local
# account that is known not to be an administrator.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    foreach ($x in @(@('DllPlantNative', @('New-TestPe')), @('DllLoaderContext', @('Imp', 'New-FixDir', 'Invoke-Ldr', 'Find-Stem')))) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) "$($x[0]).Tests.ps1"), [ref]$null, [ref]$null)
        foreach ($n in $x[1]) {
            $script:FnName = $n
            $fn = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $script:FnName }, $true)
            . ([scriptblock]::Create($fn.Extent.Text))
        }
    }
    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-named-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null

    $script:Bob = 'S-1-5-21-1-2-3-1001'
    $script:Eve = 'S-1-5-21-1-2-3-1002'      # a local administrator
    $script:Dom = 'S-1-5-21-7-8-9-2001'      # an account of a domain
    $script:Entra = 'S-1-12-1-11-22-33-44'
    function Ace([string]$Sid, [int]$Mask = 0x1F01FF, [string]$Type = 'allow', [bool]$InheritOnly = $false) { [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = $InheritOnly } }
    function Ctx([string]$Class = 'system', [string]$Account = 'LocalSystem') {
        InModuleScope TCPK -Parameters @{ c = $Class; a = $Account } { param($c, $a) New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account $a -Class $c }
    }
    # -Dir, -File: ACE lists of the two objects. $null = the ACL was not read.
    function Ask {
        param($Dir = @(), $File = $null, [switch]$ForFile, $Contexts = @(Ctx), [switch]$UsersUnread)
        InModuleScope TCPK -Parameters @{ d = $Dir; f = $File; ff = [bool]$ForFile; c = $Contexts; un = [bool]$UsersUnread; bob = $script:Bob; eve = $script:Eve } {
            param($d, $f, $ff, $c, $un, $bob, $eve)
            $script:TT = @{ D = $d; F = $f; Un = $un; Bob = $bob; Eve = $eve }
            Mock Get-TcpkFileAceList {
                $a = $script:TT.D
                if ($Path -like '*.dll') { $a = $script:TT.F }
                if ($null -eq $a) { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($a) }
            }
            Mock Get-TcpkLocalUsers {
                if ($script:TT.Un) { return [pscustomobject]@{ Ok = $false; Standard = @{}; Other = @{}; Error = 'x' } }
                [pscustomobject]@{ Ok = $true; Standard = @{ $script:TT.Bob = 'bob' }; Other = @{ $script:TT.Eve = $true }; Error = '' }
            }
            Mock Get-TcpkSidDisplayName { $Sid }
            $a = @{ Dir = 'C:\Users\bob\App'; Contexts = @($c) }
            if ($ff) { $a.File = 'C:\Users\bob\App\lib.dll' }
            Get-TcpkNamedUserWrite @a
        }
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Adding a file to a directory' {
    It 'names the local user who can' {
        $r = Ask -Dir @((Ace 'S-1-5-18'), (Ace 'S-1-5-32-544'), (Ace $script:Bob))
        $r.User | Should -Be 'bob'
        $r.Sid | Should -Be $script:Bob
        $r.Contexts.Count | Should -Be 1
        $r.Unknown.Count | Should -Be 0
    }
    It 'names nobody for <Case>' -ForEach @(
        @{ Case = 'an administrator'; Who = 'Eve' }
        @{ Case = 'read access'; Mask = 0x1200A9 }
        @{ Case = 'an entry that only children inherit'; Only = $true }
    ) {
        $who = $script:Bob
        if ($_.Who) { $who = $script:Eve }
        $mask = 0x1F01FF
        if ($_.Mask) { $mask = $_.Mask }
        $r = Ask -Dir @(Ace $who $mask 'allow' ([bool]$_.Only))
        $r.User | Should -Be ''
        $r.Unknown.Count | Should -Be 0
    }
    It 'takes off what is denied to him or to his groups' {
        foreach ($d in @($script:Bob, 'S-1-5-32-545', 'S-1-1-0')) { (Ask -Dir @((Ace $d 0x1F01FF 'deny'), (Ace $script:Bob))).User | Should -Be '' }
    }
    It 'counts the right to change the permissions' {
        (Ask -Dir @(Ace $script:Bob 0x40000)).User | Should -Be 'bob'
    }
    It 'names <Case> without counting it' -ForEach @(@{ Case = 'a domain account'; V = 'Dom' }, @{ Case = 'an Entra account'; V = 'Entra' }) {
        $sid = Get-Variable -Name $V -Scope Script -ValueOnly
        $r = Ask -Dir @(Ace $sid)
        $r.User | Should -Be ''
        $r.Unknown | Should -Be @($sid)
    }
    It 'counts nobody when the members of Administrators were not read' {
        $r = Ask -Dir @(Ace $script:Bob) -UsersUnread
        $r.User | Should -Be ''
        $r.Unknown | Should -Be @($script:Bob)
    }
    It 'says when the permissions were not read' {
        (Ask -Dir $null).Ok | Should -BeFalse
    }
}

Describe 'Whose process it is' {
    It 'does not count the user against a process of his own (<Account>)' -ForEach @(@{ Account = 'PC\bob' }, @{ Account = '.\Bob' }, @{ Account = 'bob@pc.local' }, @{ Account = 'S-1-5-21-1-2-3-1001' }) {
        (Ask -Dir @(Ace $script:Bob) -Contexts @(Ctx 'service-account' $Account)).User | Should -Be ''
    }
    It 'does not count the user against a task of his own at the highest run level (<Account>)' -ForEach @(@{ Account = 'PC\bob' }, @{ Account = 'S-1-5-21-1-2-3-1001' }) {
        # The account as the task reader stores it.
        $c = InModuleScope TCPK -Parameters @{ u = $Account } {
            param($u)
            $script:TT_U = $u
            Mock New-TcpkTaskSchedulerClient {
                $a = [pscustomobject]@{ Type = 0; Path = 'C:\Users\bob\AppData\Local\Acme\upd.exe'; WorkingDirectory = ''; Arguments = '' }
                $t = [pscustomobject]@{ Enabled = $true; Path = '\Acme'; Definition = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $script:TT_U; GroupId = ''; RunLevel = 1 }; Actions = @($a) } }
                $f = [pscustomobject]@{ T = @($t) }
                $f | Add-Member ScriptMethod GetTasks { param($x) $this.T }
                $f | Add-Member ScriptMethod GetFolders { param($x) @() }
                $o = [pscustomobject]@{ F = $f }
                $o | Add-Member ScriptMethod Connect { }
                $o | Add-Member ScriptMethod GetFolder { param($x) $this.F }
                $o
            }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1009' }
            Mock Test-TcpkTaskListFiltered { $false }
            $map = @{}
            $null = Add-TcpkLoaderTasks -Map $map
            @($map.Values | ForEach-Object { $_ })
        }
        @($c).Count | Should -Be 1
        $c.Class | Should -Be 'service-account'
        $c.Account | Should -Match ' \(highest\)$'
        (Ask -Dir @(Ace $script:Bob) -Contexts @($c)).User | Should -Be ''
        (Ask -Dir @(Ace $script:Bob) -Contexts @(Ctx 'service-account' 'PC\svc (highest)')).User | Should -Be 'bob'
    }
    It 'does not name an account of unknown rights for a process of its own' {
        (Ask -Dir @(Ace $script:Dom) -Contexts @(Ctx 'service-account' $script:Dom)).Unknown.Count | Should -Be 0
        (Ask -Dir @(Ace $script:Dom) -Contexts @(Ctx 'service-account' 'PC\svc')).Unknown.Count | Should -Be 1
    }
    It 'keeps only the processes of others' {
        $r = Ask -Dir @(Ace $script:Bob) -Contexts @((Ctx 'service-account' 'PC\bob'), (Ctx 'service-account' 'PC\svc'))
        $r.User | Should -Be 'bob'
        @($r.Contexts | ForEach-Object { $_.Account }) | Should -Be @('PC\svc')
    }
    It 'does not ask for an elevation manifest' {
        (Ask -Dir @(Ace $script:Bob) -Contexts @(Ctx 'elevated' '')).User | Should -Be ''
    }
}

Describe 'Replacing a file' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'write access to the file'; F = 0x2; D = 0; Want = 'bob' }
        @{ Case = 'delete on the file and add in the folder'; F = 0x10000; D = 0x2; Want = 'bob' }
        @{ Case = 'add and delete-child in the folder'; F = 0; D = 0x42; Want = 'bob' }
        @{ Case = 'add in the folder only'; F = 0x1200A9; D = 0x2; Want = '' }
        @{ Case = 'delete on the file only'; F = 0x10000; D = 0x1200A9; Want = '' }
    ) {
        (Ask -ForFile -Dir @(Ace $script:Bob $D) -File @(Ace $script:Bob $F)).User | Should -Be $Want
    }
    It 'says when the permissions of the file were not read' {
        (Ask -ForFile -Dir @(Ace $script:Bob) -File $null).Ok | Should -BeFalse
    }
}

Describe 'Get-TcpkLocalUsers' {
    BeforeAll {
        function Read-Users([string[]]$Admins, [switch]$Throw, [bool]$Win = $true) {
            InModuleScope TCPK -Parameters @{ a = $Admins; t = [bool]$Throw; w = $Win } {
                param($a, $t, $w)
                $script:TT = @{ A = $a; T = $t; W = $w }
                Mock Test-TcpkDllResolveOnWindows { $script:TT.W }
                Mock Read-TcpkAdministratorSids { if ($script:TT.T) { throw 'no access' }; $script:TT.A }
                Mock Get-TcpkCimSafe {
                    [pscustomobject]@{ SID = 'S-1-5-21-1-2-3-1001'; Name = 'bob'; Disabled = $false }
                    [pscustomobject]@{ SID = 'S-1-5-21-1-2-3-1002'; Name = 'eve'; Disabled = $false }
                    [pscustomobject]@{ SID = 'S-1-5-21-1-2-3-1003'; Name = 'old'; Disabled = $true }
                }
                Clear-TcpkLoaderContextCache -IncludeHost
                Get-TcpkLocalUsers
                Clear-TcpkLoaderContextCache -IncludeHost
            }
        }
    }
    It 'leaves out administrators and disabled accounts' {
        $r = Read-Users @('S-1-5-21-1-2-3-500', 'S-1-5-21-1-2-3-1002')
        $r.Ok | Should -BeTrue
        @($r.Standard.Keys) | Should -Be @('S-1-5-21-1-2-3-1001')
        @($r.Other.Keys | Sort-Object) | Should -Be @('S-1-5-21-1-2-3-1002', 'S-1-5-21-1-2-3-1003')
    }
    It 'knows no standard user when <Case>' -ForEach @(@{ Case = 'the group could not be read'; A = @{ Throw = $true } }, @{ Case = 'the group came back empty'; A = @{ Admins = @() } }, @{ Case = 'the host is not Windows'; A = @{ Admins = @('S-1-5-21-1-2-3-500'); Win = $false } }) {
        $r = Read-Users @A
        $r.Ok | Should -BeFalse
        $r.Standard.Count | Should -Be 0
    }
}

Describe 'In a DLL finding' {
    BeforeAll {
        $script:App = New-FixDir 'peruser'
        $script:Exe = Join-Path $script:App 'agent.exe'
        $null = New-TestPe -Path $script:Exe -Imports @((Imp 'tcpkghost.dll'), (Imp 'tcpksys.dll'))
        $script:GrantNone = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }
        # Invoke-Ldr mocks the group question. The permissions and accounts of the named user are added here.
        function Find-Named([object[]]$Services, [string]$Sid, [string]$Stem = 'tcpkghost.dll') {
            InModuleScope TCPK -Parameters @{ s = $Sid } {
                param($s)
                $script:TT_Sid = $s
                Mock Get-TcpkFileAceList { [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @([pscustomobject]@{ Type = 'allow'; Sid = $script:TT_Sid; Mask = 0x1F01FF; InheritOnly = $false }) } }
                Mock Get-TcpkLocalUsers { [pscustomobject]@{ Ok = $true; Standard = @{ 'S-1-5-21-1-2-3-1001' = 'bob' }; Other = @{}; Error = '' } }
                Mock Get-TcpkSidDisplayName { $Sid }
            }
            @(Find-Stem (Invoke-Ldr -Path $script:App -Win -Services $Services -Grants $script:GrantNone -Sys 'tcpksys.dll') $Stem)[0]
        }
        $script:Sys = @(@{ Path = $script:Exe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' })
    }
    It 'a service of SYSTEM in the folder of a standard user is HIGH with the boundary' {
        foreach ($n in 'tcpkghost.dll', 'tcpksys.dll') {
            $f = Find-Named $script:Sys $script:Bob $n
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'writable-by-user=bob'
            $f.Evidence | Should -Match 'boundary=true'
            $f.Evidence.Contains("plant-dir=$($script:App);") | Should -BeTrue
            $f.Description | Should -Match 'the local user bob'
            $f.Description | Should -Not -Match 'is not writable by a standard user'
        }
    }
    It 'a program nobody else runs is not' {
        $f = Find-Named @() $script:Bob
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Not -Match 'writable-by-user'
    }
    It 'an account that is not known to be a standard user changes no severity' {
        $f = Find-Named $script:Sys $script:Dom
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence.Contains("writable-by-account=$($script:Dom)(standard-user-not-established)") | Should -BeTrue
        $f.Evidence | Should -Not -Match 'boundary=true'
        (Find-Named $script:Sys $script:Dom 'tcpksys.dll').Severity | Should -Be 'LOW'
    }
}
