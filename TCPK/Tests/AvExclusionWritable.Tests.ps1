#requires -Version 5.1
# Test-TcpkAvExclusions and its helpers (_AvExclusion.ps1).
# Paths are Windows path strings. The Defender lists, the disk, the permissions and the machine
# environment are stand-ins, so everything runs on any host. The shared evaluator itself is asked on a
# real tree in StandardUserAccess.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Runs the check with stand-ins.
    #   -Paths, -Processes, -Extensions  the Defender lists
    #   -State   read | not-admin | no-cmdlet | error
    #   -Dirs    directories that exist; their parents exist too. The install directory always exists.
    #   -Files   files that exist (their directories exist)
    #   -Acl     path -> 'add' (a standard user can add a file to the folder), 'replace' (can replace the
    #            file), 'subdir' (can create a folder in it), 'create' (a missing path below it can be
    #            created), 'unread'. Anything else: closed.
    #   -Asked   return what the stand-ins were asked instead of the findings
    #   -Bar     path prefix -> what Get-TcpkDllDirBar answers for it (copy, missing-drive)
    function Invoke-Av {
        param(
            [string[]]$Paths = @(), [string[]]$Processes = @(), [string[]]$Extensions = @(), [string]$State = 'read',
            [string[]]$Dirs = @(), [string[]]$Files = @(), [hashtable]$Acl = @{}, [string[]]$NameLike = @('Acme'),
            [string]$Path = 'C:\Program Files\Acme', [switch]$NotWindows, [switch]$Budget, [switch]$Asked,
            [hashtable]$Bar = @{}
        )
        $ci = [System.StringComparer]::OrdinalIgnoreCase
        $all = New-Object 'System.Collections.Generic.HashSet[string]' ($ci)
        $add = {
            param($d)
            $cur = "$d".TrimEnd('\')
            while ($cur) {
                [void]$all.Add($cur)
                $i = $cur.LastIndexOf('\')
                if ($i -lt 0) { break }
                $cur = $cur.Substring(0, $i)
            }
        }
        foreach ($d in @($Dirs) + @($Path)) { & $add $d }
        foreach ($f in $Files) { & $add $f.Substring(0, $f.LastIndexOf('\')) }
        $aclMap = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($ci)
        foreach ($k in $Acl.Keys) { $aclMap["$k".TrimEnd('\')] = "$($Acl[$k])" }
        $fileSet = New-Object 'System.Collections.Generic.HashSet[string]' ($ci)
        foreach ($f in $Files) { [void]$fileSet.Add($f) }
        $fx = @{ Ex = [pscustomobject]@{ State = $State; Paths = $Paths; Processes = $Processes; Extensions = $Extensions; Error = 'RPC failed' }
            Dirs = $all; Files = $fileSet; Acl = $aclMap; NotWin = [bool]$NotWindows; Budget = [bool]$Budget; Asked = (New-Object 'System.Collections.Generic.List[string]')
            Bar = $Bar }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx; tTerms = $NameLike } {
            param($tPath, $tFx, $tTerms)
            $script:TT = $tFx
            $script:TT.Key = { param($p) "$p".TrimEnd('\') }
            $script:TT.Get = { param($p) $v = $null; if ($script:TT.Acl.TryGetValue((& $script:TT.Key $p), [ref]$v)) { $v } else { '' } }
            Mock Assert-TcpkWindows { -not $script:TT.NotWin }
            Mock Test-TcpkCheckBudgetExpired { $script:TT.Budget }
            Mock Add-TcpkScanSkip { $script:TT.Asked.Add("skip $Kind $ItemPath") }
            Mock Read-TcpkDefenderExclusions { $script:TT.Asked.Add('read'); $script:TT.Ex }
            Mock Test-TcpkDirPresent { $script:TT.Dirs.Contains((& $script:TT.Key $Path)) }
            Mock Test-TcpkImageFileExists { $script:TT.Files.Contains("$Path") }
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
                foreach ($x in @($script:TT.Dirs | Sort-Object)) {
                    if (-not $x.StartsWith("$k\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    [pscustomobject]@{ FullName = $x; Name = $x.Substring($x.LastIndexOf('\') + 1); PSIsContainer = $true; Attributes = [System.IO.FileAttributes]::Directory }
                }
            }
            Mock Get-TcpkTreeFileIndex {
                $k = & $script:TT.Key $Root
                $idx = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($f in @($script:TT.Files)) {
                    if (-not $f.StartsWith("$k\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    $n = $f.Substring($f.LastIndexOf('\') + 1)
                    if (-not $idx.ContainsKey($n)) { $idx[$n] = New-Object 'System.Collections.Generic.List[object]' }
                    $idx[$n].Add([pscustomobject]@{ Path = $f; Length = 10 })
                }
                return , $idx
            }
            Mock Get-TcpkPathLocality {
                $net = "$Path".StartsWith('\\')
                [pscustomobject]@{ Class = $(if ($net) { 'unc' } else { 'local' }); IsNetwork = $net }
            }
            Mock Get-TcpkAclShareKind { if ("$Path".StartsWith('\\')) { 'share' } else { '' } }
            Mock Get-TcpkDllDirBar {
                foreach ($k in $script:TT.Bar.Keys) { if ("$Dir".StartsWith($k, [System.StringComparison]::OrdinalIgnoreCase)) { return $script:TT.Bar[$k] } }
                ''
            }
            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                    ProgramData = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'; SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'; ALLUSERSPROFILE = 'C:\ProgramData' } }
            }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Environment'; Vars = @(); Error = '' } }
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
            Mock Get-TcpkItemWriteGrants {
                $script:TT.Asked.Add("dir $Path")
                $a = & $script:TT.Get $Path
                if ($a -eq 'unread') { return [pscustomobject]@{ Ok = $false; Item = 'dir'; Grants = @() } }
                $g = @()
                if ($a -eq 'add') { $g = @('BUILTIN\Users:AddFile') }
                [pscustomobject]@{ Ok = $true; Item = 'dir'; Grants = $g }
            }
            Mock Get-TcpkStandardUserWrites {
                $script:TT.Asked.Add("$Need $Path")
                $a = & $script:TT.Get $Path
                if ($a -eq 'unread') { return [pscustomobject]@{ Ok = $false; Item = $Path; Grants = @(); CanReplace = $false } }
                $g = @()
                if (($Need -eq 'Overwrite' -and $a -eq 'replace') -or ($Need -eq 'AddSubdirectory' -and $a -eq 'subdir')) { $g = @("BUILTIN\Users:$Need") }
                [pscustomobject]@{ Ok = $true; Item = $Path; Grants = $g; CanReplace = $false }
            }
            Mock Get-TcpkPlantGrants {
                $script:TT.Asked.Add("plant $Path")
                $near = Get-TcpkNearestExistingDir -Dir ("$Path".Substring(0, "$Path".LastIndexOf('\')))
                $a = & $script:TT.Get $near
                if ($a -eq 'unread') { return [pscustomobject]@{ Ok = $false; Anchor = $near; Needed = 'AddSubdirectory'; Grants = @() } }
                $g = @()
                if ($a -eq 'create') { $g = @('NT AUTHORITY\Authenticated Users:AddSubdirectory') }
                [pscustomobject]@{ Ok = $true; Anchor = $near; Needed = 'AddSubdirectory'; Grants = $g }
            }
            @(Test-TcpkAvExclusions -Path $tPath -NameLike $tTerms -WarningAction SilentlyContinue)
        }
        if ($Asked) { return , $fx.Asked.ToArray() }
        return $out
    }
    function Get-Line { param($R) "$(@($R | Where-Object { $_ } | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
    $script:App = 'C:\Program Files\Acme'
}

Describe 'Reading the lists' {
    It '<State>: INFO Skipped, never a clean result' -ForEach @(
        @{ State = 'not-admin'; Text = 'Re-run elevated' }
        @{ State = 'no-cmdlet'; Text = 'Get-MpPreference is not available' }
        @{ State = 'error'; Text = 'Get-MpPreference failed: RPC failed' }
    ) {
        $r = Invoke-Av -State $State
        Get-Line $r | Should -Be 'avexclusion.not-readable:INFO:Skipped'
        $r[0].Evidence | Should -Match ([regex]::Escape($Text))
    }
    It 'off Windows nothing is reported and nothing is read' {
        $a = Invoke-Av -NotWindows -Asked -Paths $script:App
        @($a).Count | Should -Be 0
        Get-Line (Invoke-Av -NotWindows -Paths $script:App) | Should -Be ''
    }
    It 'nothing is reported when no exclusion touches the app' {
        $r = Invoke-Av -Paths 'D:\Backups' -Processes 'sqlservr.exe' -Extensions 'ldf'
        Get-Line $r | Should -Be ''
    }
}

Describe 'Path exclusions' {
    It 'the install folder is excluded and a standard user can add files to a folder below it' {
        $r = Invoke-Av -Paths $script:App -Dirs "$($script:App)\plugins" -Acl @{ "$($script:App)\plugins" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $f = $r[0]
        $f.Evidence | Should -Match 'tie=in-tree'
        $f.Evidence | Should -Match '(^|; )item=dir(;|$)'
        $f.Evidence | Should -Match 'writable=C:\\Program Files\\Acme\\plugins(;|$)'
        $f.Evidence | Should -Match 'BUILTIN\\Users:AddFile'
        $f.Dimension | Should -Be 'av-exclusion-path'
        $f.Subject | Should -Be $script:App
        $f.AttributionBasis | Should -Be 'established-footprint'
    }
    It 'the install folder is excluded and closed: LOW, the exclusion alone' {
        $r = Invoke-Av -Paths $script:App -Dirs "$($script:App)\bin"
        Get-Line $r | Should -Be 'avexclusion.path:LOW:Confirmed'
        $r[0].Evidence | Should -Match 'writable=none'
    }
    It 'a folder of the tree whose ACL was not read: MEDIUM Inferred and named' {
        $r = Invoke-Av -Paths $script:App -Dirs "$($script:App)\bin" -Acl @{ "$($script:App)\bin" = 'unread' }
        Get-Line $r | Should -Be 'avexclusion.path:MEDIUM:Inferred,avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'writable=not-read'
        $r[1].Evidence | Should -Match 'permissions of C:\\Program Files\\Acme\\bin'
    }
    It 'an excluded file of the tree a standard user can replace' {
        $exe = "$($script:App)\agent.exe"
        $r = Invoke-Av -Paths $exe -Files $exe -Acl @{ $exe = 'replace' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Description | Should -Match 'replace the excluded file'
        $r[0].Evidence | Should -Match '(^|; )item=file(;|$)'
    }
    It 'a missing excluded folder a standard user can create' {
        $r = Invoke-Av -Paths "$($script:App)\cache" -Acl @{ $script:App = 'create' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'create-under=C:\\Program Files\\Acme(;|$)'
    }
    It 'a folder whose name only starts like the install folder is not in it' {
        $r = Invoke-Av -NameLike 'Contoso' -Paths 'C:\Program Files\AcmeOther' -Dirs 'C:\Program Files\AcmeOther' -Acl @{ 'C:\Program Files\AcmeOther' = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'brackets in the install folder name are matched as they are' {
        $app = 'C:\Program Files\Acme [x64]'
        $r = Invoke-Av -NameLike 'Contoso' -Path $app -Paths "$app\cache" -Dirs "$app\cache" -Acl @{ "$app\cache" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
    }
    It 'a folder above the tree that is not machine-wide: Inferred, covers-target' {
        $app = 'C:\Tools\Acme'
        $r = Invoke-Av -Path $app -Paths 'C:\Tools' -Acl @{ $app = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Inferred'
        $r[0].Evidence | Should -Match 'tie=covers-target'
        $r[0].Description | Should -Match 'who added the exclusion is not established'
    }
    It 'a machine-wide folder above the tree ties nothing: <Excl>' -ForEach @(
        @{ Excl = 'C:\' }
        @{ Excl = 'C:\Program Files' }
        @{ Excl = 'C:\ProgramData' }
    ) {
        $r = Invoke-Av -NameLike 'Contoso' -Paths $Excl -Acl @{ $script:App = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'the profile of one user above the tree ties nothing' {
        $app = 'C:\Users\bob\AppData\Local\Acme'
        $r = Invoke-Av -NameLike 'Contoso' -Path $app -Paths 'C:\Users\bob' -Acl @{ $app = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'a name term alone is host state: INFO' {
        $r = Invoke-Av -Paths 'D:\AcmeData' -Dirs 'D:\AcmeData' -Acl @{ 'D:\AcmeData' = 'add' }
        Get-Line $r | Should -Be 'avexclusion.path:INFO:Confirmed'
        $r[0].AttributionBasis | Should -Be 'name-match-only'
        $r[0].Evidence | Should -Match 'tie=name-only'
    }
    It 'a share is never opened' {
        $a = Invoke-Av -Asked -Paths '\\filer\Acme\cache'
        @($a | Where-Object { $_ -like 'dir *' -or $_ -like 'plant *' }).Count | Should -Be 0
        Get-Line (Invoke-Av -Paths '\\filer\Acme\cache') | Should -Be 'avexclusion.path:INFO:Confirmed'
        # An audited tree on a share: the exclusion is in it, and still not opened.
        $r = Invoke-Av -NameLike 'Contoso' -Path '\\filer\Acme' -Paths '\\filer\Acme\cache' -Dirs '\\filer\Acme\cache' -Acl @{ '\\filer\Acme\cache' = 'add' }
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'a share, not opened'
    }
    It 'a copy unpacked for the scan is not measured as the installed app: <Case>' -ForEach @(
        @{ Case = 'excluded name of a program of the copy'; Paths = @(); Processes = @('AcmeSvc.exe') }
        @{ Case = 'excluded folder of the scanner above the copy'; Paths = @('C:\Tools\Tcpk'); Processes = @() }
    ) {
        $copy = 'C:\Tools\Tcpk\work\extract\msi-1'
        $r = Invoke-Av -NameLike 'Contoso' -Path $copy -Paths $Paths -Processes $Processes -Files "$copy\bin\AcmeSvc.exe" `
            -Acl @{ $copy = 'add'; "$copy\bin" = 'add' } -Bar @{ 'C:\Tools\Tcpk\work\extract' = 'copy' }
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'copy, not opened'
    }
    It 'a program on a share gives no verdict on its folder, only the place not opened' {
        $r = Invoke-Av -NameLike 'Contoso' -Path '\\filer\Acme' -Processes 'AcmeSvc.exe' -Files '\\filer\Acme\bin\AcmeSvc.exe'
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'a share or a link to one, not opened'
    }
    It 'a variable SYSTEM has no value for, below the tree, is named' {
        $r = Invoke-Av -NameLike 'Contoso' -Paths "$($script:App)\%ACME_CACHE%"
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'ACME_CACHE'
    }
    It 'a variable is expanded as SYSTEM sees it' {
        $r = Invoke-Av -Path 'C:\ProgramData\Acme' -Paths '%ProgramData%\Acme\cache' -Dirs 'C:\ProgramData\Acme\cache' -Acl @{ 'C:\ProgramData\Acme\cache' = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'expanded=C:\\ProgramData\\Acme\\cache'
    }
}

Describe 'Path exclusions with a pattern' {
    It "'*' for a folder: the folders it matches, and a folder a standard user can create in the base" {
        $r = Invoke-Av -Paths "$($script:App)\*\cache" -Dirs "$($script:App)\a\cache", "$($script:App)\b" -Acl @{ $script:App = 'subdir' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Description | Should -Match 'create a folder below C:\\Program Files\\Acme that the pattern covers'
        $a = Invoke-Av -Asked -Paths "$($script:App)\*\cache" -Dirs "$($script:App)\a\cache", "$($script:App)\b" -Acl @{ $script:App = 'subdir' }
        $a | Should -Contain "dir $($script:App)\a\cache"
        $a | Should -Not -Contain "dir $($script:App)\b"
    }
    It "'*' in the last segment: new files in the folder, and the folders it matches" {
        $r = Invoke-Av -Paths "$($script:App)\logs*" -Dirs "$($script:App)\logs2", "$($script:App)\bin" -Acl @{ "$($script:App)\logs2" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'pattern=logs\*'
    }
    It 'only wildcards at the level of the tree folder name every folder there, machine-wide: <Excl>' -ForEach @(
        @{ Excl = 'C:\Program Files\*' }
        @{ Excl = 'C:\Program Files\*\plugins' }
        @{ Excl = 'C:\Program Files\????' }
    ) {
        $r = Invoke-Av -NameLike 'Contoso' -Paths $Excl -Dirs "$($script:App)\plugins" -Acl @{ "$($script:App)\plugins" = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'only wildcards at the level of the tree folder, below a folder that is not machine-wide: covers-target' {
        $app = 'C:\Tools\Acme'
        $r = Invoke-Av -NameLike 'Contoso' -Path $app -Paths 'C:\Tools\*' -Acl @{ $app = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Inferred'
        $r[0].Evidence | Should -Match 'tie=covers-target'
    }
    It 'a pattern that spells the tree folder still ties it: <Excl>' -ForEach @(
        @{ Excl = 'C:\Program Files\Acme*' }
        @{ Excl = 'C:\*\Acme' }
    ) {
        $r = Invoke-Av -NameLike 'Contoso' -Paths $Excl -Dirs "$($script:App)\plugins" -Acl @{ "$($script:App)\plugins" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-path:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'tie=in-tree'
    }
    It 'a bracket in a pattern is a character, not a class' {
        $rx = InModuleScope TCPK { ConvertTo-TcpkAvSegmentRegex -Segment 'a[1]*.exe' }
        'a[1]x.exe' | Should -Match $rx
        'a1x.exe' | Should -Not -Match $rx
        'a[1]x\y.exe' | Should -Not -Match $rx
    }
}

Describe 'Process exclusions' {
    It 'a name without a folder, of a program in a folder a standard user can write' {
        $exe = "$($script:App)\bin\AcmeSvc.exe"
        $r = Invoke-Av -Processes 'AcmeSvc.exe' -Files $exe -Acl @{ "$($script:App)\bin" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-process-dir:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'scope=any-path'
        $r[0].Evidence | Should -Match 'tie=tree-name'
        $r[0].Dimension | Should -Be 'av-exclusion-process'
    }
    It 'a name without a folder, program folder closed: MEDIUM, any program of that name' {
        $exe = "$($script:App)\bin\AcmeSvc.exe"
        $r = Invoke-Av -Processes 'AcmeSvc.exe' -Files $exe
        Get-Line $r | Should -Be 'avexclusion.process:MEDIUM:Confirmed'
        $r[0].Description | Should -Match 'from a folder a standard user owns'
    }
    It 'a full path in the tree, folder closed: LOW' {
        $exe = "$($script:App)\bin\AcmeSvc.exe"
        $r = Invoke-Av -NameLike 'Contoso' -Processes $exe -Files $exe
        Get-Line $r | Should -Be 'avexclusion.process:LOW:Confirmed'
        $r[0].Evidence | Should -Match 'scope=this-path'
    }
    It 'a full path in the tree that does not exist, which a standard user can create' {
        $exe = "$($script:App)\bin\helper.exe"
        $r = Invoke-Av -NameLike 'Contoso' -Processes $exe -Dirs "$($script:App)\bin" -Acl @{ "$($script:App)\bin" = 'create' }
        Get-Line $r | Should -Be 'avexclusion.writable-process-dir:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'image-state=missing'
        $r[0].Evidence | Should -Match '(^|; )item=file(;|$)'
    }
    It 'a pattern that matches a program of the tree' {
        $exe = "$($script:App)\x64\agent-host.exe"
        $r = Invoke-Av -NameLike 'Contoso' -Processes "$($script:App)\*\agent*.exe" -Files $exe
        Get-Line $r | Should -Be 'avexclusion.process:LOW:Confirmed'
    }
    It 'a program of a tree on a share, excluded by its full path, is named as not measured' {
        $exe = '\\filer\Acme\bin\AcmeSvc.exe'
        $r = Invoke-Av -NameLike 'Contoso' -Path '\\filer\Acme' -Processes $exe -Files $exe
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'process exclusion [^;]*AcmeSvc\.exe \(a share, not opened\)'
    }
    It 'a pattern with only wildcards for the name or for the tree folder is machine-wide: <Excl>' -ForEach @(
        @{ Excl = '*.exe' }
        @{ Excl = '*' }
        @{ Excl = 'C:\Program Files\*\*.exe' }
    ) {
        $exe = "$($script:App)\AcmeSvc.exe"
        $r = Invoke-Av -NameLike 'Contoso' -Processes $Excl -Files $exe -Acl @{ $script:App = 'add' }
        Get-Line $r | Should -Be ''
    }
    It 'a name pattern with letters of the program still ties it' {
        $exe = "$($script:App)\bin\AcmeSvc.exe"
        $r = Invoke-Av -NameLike 'Contoso' -Processes 'Acme*.exe' -Files $exe -Acl @{ "$($script:App)\bin" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.writable-process-dir:MEDIUM:Confirmed'
        $r[0].Evidence | Should -Match 'tie=tree-name'
    }
    It 'a program of another vendor ties nothing' {
        $r = Invoke-Av -Processes 'notepad.exe' -Files "$($script:App)\bin\AcmeSvc.exe"
        Get-Line $r | Should -Be ''
    }
    It 'a name term alone is host state: INFO' {
        $r = Invoke-Av -Processes 'AcmeHelper.exe'
        Get-Line $r | Should -Be 'avexclusion.process:INFO:Confirmed'
        $r[0].AttributionBasis | Should -Be 'name-match-only'
    }
}

Describe 'Extension exclusions' {
    It 'an extension of code is machine-wide host state: INFO, <Ext>' -ForEach @(
        @{ Ext = 'dll' }
        @{ Ext = '.ps1' }
        @{ Ext = '*.exe' }
    ) {
        $r = Invoke-Av -Extensions $Ext -Files "$($script:App)\x.dll"
        Get-Line $r | Should -Be 'avexclusion.extension:INFO:Confirmed'
        $r[0].Evidence | Should -Match 'scope=machine'
        $r[0].Evidence | Should -Match 'type=code'
    }
    It 'an extension the tree ships: LOW' {
        $r = Invoke-Av -Extensions 'dat' -Files "$($script:App)\data\model.dat"
        Get-Line $r | Should -Be 'avexclusion.extension:LOW:Confirmed'
        $r[0].Evidence | Should -Match 'tree-files=model\.dat'
    }
    It 'an extension the tree does not have ties nothing' {
        Get-Line (Invoke-Av -Extensions 'xyz' -Files "$($script:App)\data\model.dat") | Should -Be ''
    }
}

Describe 'Limits' {
    It 'the time budget stops the loop and says so' {
        $r = Invoke-Av -Budget -Paths $script:App -Dirs "$($script:App)\plugins" -Acl @{ "$($script:App)\plugins" = 'add' }
        Get-Line $r | Should -Be 'avexclusion.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -Match 'time budget'
    }
}
