#requires -Version 5.1
# Test-TcpkUpdaterStaging and its helpers (_UpdaterStaging.ps1).
# Paths are Windows path strings. The disk, the permissions, who runs the program and the machine
# environment are stand-ins, so everything runs on any host. The shared evaluator itself is asked on a
# real tree in StandardUserAccess.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Runs the check with stand-ins.
    #   -Text    file path -> its text. The program is C:\Program Files\Acme\AcmeUpdater.exe; other keys are
    #            files beside it (configuration files).
    #   -Dirs    directories that exist; their parents exist too. C:\, C:\ProgramData, C:\Users\Public
    #            and the install directory always exist.
    #   -Acl     directory -> 'add' (a standard user can add a file), 'add-replace' (and delete), 'files'
    #            (files created there inherit write), 'create' (a folder can be created below it),
    #            'unread' (the ACL was not read). Anything else: closed.
    #   -Class   who runs the program: system, service-account, elevated
    #   -Tasks   state of the task list (evaluated, partial)
    #   -Stock   the grant is the Windows default of the place
    #   -Bar     directory prefix -> what Get-TcpkDllDirBar answers for it
    function Invoke-Check {
        param(
            [hashtable]$Text = @{}, [string[]]$Dirs = @(), [hashtable]$Acl = @{}, [string]$Class = 'system',
            [string]$Tasks = 'evaluated', [switch]$Stock, [switch]$NotWindows, [switch]$Budget, [hashtable]$Bar = @{},
            [string[]]$NameLike = @('Acme'), [string]$Path = 'C:\Program Files\Acme', [switch]$Asked
        )
        $image = 'C:\Program Files\Acme\AcmeUpdater.exe'
        $ci = [System.StringComparer]::OrdinalIgnoreCase
        $all = New-Object 'System.Collections.Generic.HashSet[string]' ($ci)
        foreach ($d in @($Dirs) + @('C:\ProgramData', 'C:\Users\Public', $Path)) {
            $cur = "$d".TrimEnd('\')
            while ($cur) {
                [void]$all.Add($cur)
                $i = $cur.LastIndexOf('\')
                if ($i -lt 0) { break }
                $cur = $cur.Substring(0, $i)
            }
        }
        $files = New-Object 'System.Collections.Generic.List[string]'
        $files.Add($image)
        foreach ($k in $Text.Keys) { if ($k -ne $image) { $files.Add($k) } }
        $aclMap = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($ci)
        foreach ($k in $Acl.Keys) { $aclMap["$k".TrimEnd('\')] = "$($Acl[$k])" }
        $fx = @{ Text = $Text; Dirs = $all; Files = $files.ToArray(); Acl = $aclMap; Class = $Class; Tasks = $Tasks; Stock = [bool]$Stock
            NotWin = [bool]$NotWindows; Budget = [bool]$Budget; Bar = $Bar; Image = $image; Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx; tTerms = $NameLike } {
            param($tPath, $tFx, $tTerms)
            $script:TT = $tFx
            $script:TT.Key = { param($p) "$p".TrimEnd('\') }
            Mock Assert-TcpkWindows { -not $script:TT.NotWin }
            Mock Test-TcpkCheckBudgetExpired { $script:TT.Budget }
            Mock Add-TcpkScanSkip { $script:TT.Asked.Add("skip $Kind $ItemPath") }
            Mock Get-TcpkPrivilegedImages {
                $c = switch ($script:TT.Class) {
                    'elevated' { New-TcpkLoaderContext -Kind 'task' -Name '\AcmeUpdate' -Account 'BUILTIN\Administrators' -Class 'elevated' }
                    'service-account' { New-TcpkLoaderContext -Kind 'service' -Name 'AcmeUpd' -Account 'NT AUTHORITY\LocalService' -Class 'service-account' }
                    default { New-TcpkLoaderContext -Kind 'service' -Name 'AcmeUpd' -Account 'LocalSystem' -Class 'system' }
                }
                [pscustomobject]@{ HostToken = "services:evaluated,tasks:$($script:TT.Tasks)"; Images = @(
                    [pscustomobject]@{ Image = $script:TT.Image; Exists = $true; UnderTarget = $true; Contexts = @($c) }) }
            }
            Mock Read-TcpkAllText { $script:TT.Asked.Add("read $Path"); "$($script:TT.Text[$Path])" }
            Mock Get-TcpkStagingFileLength { 100 }
            Mock Test-TcpkDirPresent { $script:TT.Dirs.Contains((& $script:TT.Key $Path)) }
            Mock Get-TcpkDirChildNames {
                $k = & $script:TT.Key $Dir
                $src = @($script:TT.Files)
                if ($Directory) { $src = @($script:TT.Dirs) }
                $n = @(foreach ($x in $src) {
                    if ($x.StartsWith("$k\", [System.StringComparison]::OrdinalIgnoreCase) -and $x.Substring($k.Length + 1).IndexOf('\') -lt 0) { $x.Substring($k.Length + 1) }
                })
                [pscustomobject]@{ Ok = $true; Names = $n; Capped = $false }
            }
            Mock Get-TcpkChildItemSafe {
                $k = & $script:TT.Key $Path
                $md = 40
                if ($PesterBoundParameters.ContainsKey('MaxDepth')) { $md = $MaxDepth }
                foreach ($x in @($script:TT.Dirs)) {
                    if (-not $x.StartsWith("$k\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    if (@($x.Substring($k.Length + 1).Split('\')).Count -gt $md + 1) { continue }
                    [pscustomobject]@{ FullName = $x; Name = $x.Substring($x.LastIndexOf('\') + 1); PSIsContainer = $true; Attributes = [System.IO.FileAttributes]::Directory }
                }
            }
            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                    ProgramData = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'; SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'; ALLUSERSPROFILE = 'C:\ProgramData' } }
            }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Environment'; Vars = @(); Error = '' } }
            Mock Get-TcpkAclShareKind { '' }
            Mock Get-TcpkDllDirBar {
                foreach ($k in $script:TT.Bar.Keys) { if ("$Dir".StartsWith($k, [System.StringComparison]::OrdinalIgnoreCase)) { return $script:TT.Bar[$k] } }
                ''
            }
            Mock Get-TcpkNearestExistingDir {
                $cur = & $script:TT.Key $Dir
                while ($cur) {
                    if ($script:TT.Dirs.Contains($cur)) { if ($cur.Length -eq 2) { return "$cur\" }; return $cur }
                    $i = $cur.LastIndexOf('\')
                    if ($i -lt 0) { return '' }
                    $cur = $cur.Substring(0, $i)
                }
                ''
            }
            Mock Get-TcpkStandardUserWrites {
                $script:TT.Asked.Add("$Need $Path")
                $a = $script:TT.Acl[(& $script:TT.Key $Path)]
                if ($a -eq 'unread') { return [pscustomobject]@{ Ok = $false; Item = $Path; Grants = @(); CanReplace = $false } }
                if ($a -like 'add*') { return [pscustomobject]@{ Ok = $true; Item = $Path; Grants = @('BUILTIN\Users:AddFile'); CanReplace = ($a -eq 'add-replace') } }
                [pscustomobject]@{ Ok = $true; Item = $Path; Grants = @(); CanReplace = $false }
            }
            Mock Get-TcpkInheritedFileWriteGrants {
                $a = $script:TT.Acl[(& $script:TT.Key $Path)]
                if ($a -eq 'files') { return [pscustomobject]@{ Ok = $true; Grants = @('BUILTIN\Users:Write(files)') } }
                [pscustomobject]@{ Ok = $true; Grants = @() }
            }
            Mock Get-TcpkPlantGrants {
                $script:TT.Asked.Add("plant $Path")
                $near = Get-TcpkNearestExistingDir -Dir ("$Path".Substring(0, "$Path".LastIndexOf('\')))
                $a = $script:TT.Acl[(& $script:TT.Key $near)]
                if ($a -eq 'unread') { return [pscustomobject]@{ Ok = $false; Anchor = $near; Needed = 'AddSubdirectory'; Grants = @() } }
                $g = @()
                if ($a -eq 'create' -or $a -like 'add*') { $g = @('NT AUTHORITY\Authenticated Users:AddSubdirectory') }
                [pscustomobject]@{ Ok = $true; Anchor = $near; Needed = 'AddSubdirectory'; Grants = $g }
            }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkUpdaterStaging -Path $tPath -NameLike $tTerms -WarningAction SilentlyContinue)
        }
        if ($Asked) { return , $fx.Asked.ToArray() }
        return $out
    }
    function Get-Line { param($R) "$(@($R | Where-Object { $_ } | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
    $script:Exe = 'C:\Program Files\Acme\AcmeUpdater.exe'
}

Describe 'Which directory a privileged updater names' {
    It 'a SYSTEM service that names a staging directory a standard user can add files to' {
        $r = Invoke-Check -Text @{ $script:Exe = "MZ`0https://acme.example/pkg`0C:\ProgramData\Acme\Updates\1.2.3\AcmeSetup.exe`0" } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $f = $r[0]
        $f.Evidence | Should -Match '(^|; )item=dir(;|$)'
        $f.Evidence | Should -Match 'staging-dir=C:\\ProgramData\\Acme\\Updates(;|$)'
        $f.Evidence | Should -Match 'tie=path-string'
        $f.Evidence | Should -Match 'plant-dir=C:\\ProgramData\\Acme\\Updates(;|$)'
        $f.Evidence | Should -Match 'loader-class=system'
        $f.Evidence | Should -Match 'named-by=AcmeUpdater\.exe:C:\\ProgramData\\Acme\\Updates\\1\.2\.3\\AcmeSetup\.exe'
        $f.Evidence | Should -Not -Match 'boundary=true'
        $f.Subject | Should -Be 'C:\ProgramData\Acme\Updates'
        $f.Dimension | Should -Be 'updater-staging-write'
        $f.AttributionBasis | Should -Be 'established-code'
    }
    It 'a path with a variable is expanded as the account of the program sees it' {
        $r = Invoke-Check -Text @{ $script:Exe = '%ProgramData%\Acme\Download\{0}.msi' } -Dirs 'C:\ProgramData\Acme\Download' -Acl @{ 'C:\ProgramData\Acme\Download' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Evidence | Should -Match 'staging-dir=C:\\ProgramData\\Acme\\Download(;|$)'
        $r[0].Evidence | Should -Match 'named-by=AcmeUpdater\.exe:%ProgramData%\\Acme\\Download'
    }
    It 'a JSON configuration file beside the program names it' {
        $cfg = 'C:\Program Files\Acme\updater.json'
        $r = Invoke-Check -Text @{ $script:Exe = 'MZ'; $cfg = '{ "stagingDir": "C:\\ProgramData\\Acme\\Staging" }' } -Dirs 'C:\ProgramData\Acme\Staging' -Acl @{ 'C:\ProgramData\Acme\Staging' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Evidence | Should -Match 'named-by=updater\.json:'
    }
    It 'a relative path of two segments, for a directory below ProgramData of the vendor' {
        $r = Invoke-Check -Text @{ $script:Exe = "Path.Combine(commonAppData, `"Acme\\Updates`")" } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Evidence | Should -Match 'staging-dir=C:\\ProgramData\\Acme\\Updates(;|$)'
    }
    It 'a relative path ties nothing when no name term finds the vendor directory: <Terms>' -ForEach @(
        @{ Terms = @() }
        @{ Terms = @('Contoso') }
    ) {
        $r = Invoke-Check -NameLike $Terms -Text @{ $script:Exe = 'Acme\Updates' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'one segment is a word, not a path' {
        $r = Invoke-Check -Text @{ $script:Exe = 'Checking for Updates, Download failed (retrying)' } -Dirs 'C:\ProgramData\Acme\Updates', 'C:\Program Files\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add'; 'C:\Program Files\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'a longer name does not name the directory: <Text>' -ForEach @(
        @{ Text = 'Acme\UpdatesOld' }
        @{ Text = 'MyAcme\Updates' }
    ) {
        $r = Invoke-Check -Text @{ $script:Exe = $Text } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'the relative path inside a path of another base ties nothing: <Text>' -ForEach @(
        @{ Text = 'SOFTWARE\Acme\Updates' }
        @{ Text = 'C:\Program Files\Acme\Updates\pkg.msi' }
        @{ Text = 'C:\\Program Files\\Acme\\Updates' }
        @{ Text = '%LOCALAPPDATA%\Acme\Updates' }
        @{ Text = 'https://acme.example/Acme/Updates/latest.json' }
    ) {
        $r = Invoke-Check -Text @{ $script:Exe = "MZ`0$Text`0" } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Not -Match 'acl\.updater-staging-writable'
    }
    It 'the relative path as a string of its own with a leading separator still ties: <Case>' -ForEach @(
        @{ Case = 'after a NUL'; Before = "`0" }
        @{ Case = 'after the length byte of a .NET string literal'; Before = "$([char]0x1B00)" }
        @{ Case = 'after a quote'; Before = '"' }
    ) {
        $r = Invoke-Check -Text @{ $script:Exe = "MZ`0$Before\Acme\Updates`0" } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
    }
    It 'a directory that is not called like a staging place is another question' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\ProgramData\Acme\Logs\agent.log' } -Dirs 'C:\ProgramData\Acme\Logs' -Acl @{ 'C:\ProgramData\Acme\Logs' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'a directory in the profile of one account is left out, Public is not' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\Users\builder\src\Acme\Updates\x.cs' } -Dirs 'C:\Users\builder\src\Acme\Updates' -Acl @{ 'C:\Users\builder\src\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be ''
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\Users\Public\Acme\Updates\x.exe' } -Dirs 'C:\Users\Public\Acme\Updates' -Acl @{ 'C:\Users\Public\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
    }
    It 'the debug symbol path of the build ties nothing' {
        $r = Invoke-Check -Text @{ $script:Exe = "RSDS`0C:\agent\Updater\obj\Release\AcmeUpdater.pdb`0" } -Dirs 'C:\agent\Updater\obj\Release' -Acl @{ 'C:\agent\Updater' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'a file whose name holds a staging word is not a directory: <Text>' -ForEach @(
        @{ Text = 'C:\Windows\Temp\AcmeUpdate.log'; Near = 'C:\Windows\Temp' }
        @{ Text = '%ProgramData%\Acme\Logs\updater.log'; Near = 'C:\ProgramData\Acme\Logs' }
        @{ Text = 'C:\ProgramData\Acme\update.json'; Near = 'C:\ProgramData\Acme' }
    ) {
        $r = Invoke-Check -Text @{ $script:Exe = "MZ`0$Text`0" } -Dirs $Near -Acl @{ $Near = 'create' }
        Get-Line $r | Should -Be ''
    }
    It 'a directory name with a dot is still a directory' {
        # No name term: no relative tie, so only the absolute path can name it.
        $r = Invoke-Check -NameLike @() -Text @{ $script:Exe = "MZ`0C:\ProgramData\Acme\Acme.Updates`0" } -Dirs 'C:\ProgramData\Acme\Acme.Updates' -Acl @{ 'C:\ProgramData\Acme\Acme.Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
    }
    It 'the directory is the path up to its first staging segment' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\Pending\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates\Pending' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Subject | Should -Be 'C:\ProgramData\Acme\Updates'
    }
}

Describe 'What a standard user can do there' {
    It 'nothing is reported for a closed directory below Program Files' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\Program Files\Acme\Updates\pkg.msi' } -Dirs 'C:\Program Files\Acme\Updates'
        Get-Line $r | Should -Be ''
    }
    It 'files created there inherit write: item=files, no plant directory' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'files' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Evidence | Should -Match '(^|; )item=files(;|$)'
        $r[0].Evidence | Should -Not -Match 'plant-dir='
    }
    It 'a grant that covers deleting says files=replaceable' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add-replace' }
        $r[0].Evidence | Should -Match 'files=replaceable'
    }
    It 'a missing directory a standard user can create, with the Windows default of ProgramData' {
        $r = Invoke-Check -Stock -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Acl @{ 'C:\ProgramData' = 'create' }
        Get-Line $r | Should -Be 'acl.updater-staging-writable:HIGH:Inferred'
        $r[0].Evidence | Should -Match 'dir-state=missing'
        $r[0].Evidence | Should -Match 'create-under=C:\\ProgramData(;|$)'
        $r[0].Evidence | Should -Match 'acl=windows-default'
        $r[0].File | Should -Be 'C:\ProgramData'
        $r[0].Description | Should -Match 'Windows sets this permission in that place by default'
    }
    It 'a missing path of which nothing exists below the drive root is not claimed' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\BuildAgent\Updates\pkg.msi' } -Acl @{ 'C:' = 'create' }
        Get-Line $r | Should -Be ''
    }
    It 'an ACL that was not read is named, not passed as clean' {
        $r = Invoke-Check -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'unread' }
        Get-Line $r | Should -Be 'acl.updater-staging-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'permissions of C:\\ProgramData\\Acme\\Updates'
    }
    It 'a drive that does not exist is not opened' {
        $r = Invoke-Check -Bar @{ 'Q:' = 'missing-drive' } -Text @{ $script:Exe = 'Q:\Acme\Updates\pkg.msi' }
        Get-Line $r | Should -Be 'acl.updater-staging-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'Q:\\Acme\\Updates \(missing-drive, not opened\)'
    }
    It 'a variable the account has no value for is named' {
        $r = Invoke-Check -Text @{ $script:Exe = '%ACME_DATA%\Updates\pkg.msi' }
        Get-Line $r | Should -Be 'acl.updater-staging-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'ACME_DATA'
    }
}

Describe 'Who runs the updater' {
    It '<Class> gives <Sev>' -ForEach @(
        @{ Class = 'system'; Sev = 'HIGH' }
        @{ Class = 'service-account'; Sev = 'HIGH' }
        @{ Class = 'elevated'; Sev = 'MEDIUM' }
    ) {
        $r = Invoke-Check -Class $Class -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be "acl.updater-staging-writable:${Sev}:Inferred"
        $r[0].Evidence | Should -Match "loader-class=$Class"
    }
    It 'a task list that was not read completely is named' {
        $r = Invoke-Check -Tasks 'partial' -Text @{ $script:Exe = 'MZ' }
        Get-Line $r | Should -Be 'acl.updater-staging-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'tasks:partial'
    }
}

Describe 'Limits' {
    It 'off Windows nothing is reported and nothing is read' {
        $a = Invoke-Check -NotWindows -Asked -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        @($a).Count | Should -Be 0
        $r = Invoke-Check -NotWindows -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'the time budget stops the loop and says so' {
        $r = Invoke-Check -Budget -Text @{ $script:Exe = 'C:\ProgramData\Acme\Updates\pkg.msi' } -Dirs 'C:\ProgramData\Acme\Updates' -Acl @{ 'C:\ProgramData\Acme\Updates' = 'add' }
        Get-Line $r | Should -Be 'acl.updater-staging-not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'privileged programs of the target after the first 0'
    }
    It 'no program text is read without -Path' {
        $r = InModuleScope TCPK {
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkPrivilegedImages { throw 'asked' }
            @(Test-TcpkUpdaterStaging)
        }
        @($r).Count | Should -Be 0
    }
}

Describe 'Staging names' {
    It '<Seg> is a staging name: <Want>' -ForEach @(
        @{ Seg = 'Updates'; Want = $true }
        @{ Seg = 'AcmeUpdater'; Want = $true }
        @{ Seg = 'download_cache'; Want = $true }
        @{ Seg = 'Pending'; Want = $true }
        @{ Seg = 'Packages'; Want = $false }
        @{ Seg = 'Setup'; Want = $false }
        @{ Seg = 'Logs'; Want = $false }
        @{ Seg = 'Updates are'; Want = $false }
        @{ Seg = 'Updated'; Want = $false }
    ) {
        $w = InModuleScope TCPK -Parameters @{ s = $Seg } { param($s) Test-TcpkStagingSegment -Segment $s }
        $w | Should -Be $Want
    }
}
