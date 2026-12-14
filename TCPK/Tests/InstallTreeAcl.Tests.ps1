#requires -Version 5.1
# Writable items of an application tree: Test-TcpkInstallDirAcl, Test-TcpkFolderAcls and
# Test-TcpkProgramDataAcls (_TreeAcl.ps1, _DirSwap.ps1), and the walks of Test-TcpkMsiLaunchConditions and
# Get-TcpkPrivilegedImages. The permissions of each path are given as ACE records, so the real evaluator
# decides who can write. Who runs a file is given as well; DllLoaderContext.Tests.ps1 covers that lookup.

BeforeDiscovery {
    $script:HasLink = $false
    $t = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-ita-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $t -Force | Out-Null
    try { New-Item -ItemType SymbolicLink -Path (Join-Path $t 'l') -Target $t -ErrorAction Stop | Out-Null; $script:HasLink = $true } catch { $script:HasLink = $false }
    Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue
    # A directory its owner may not list: file modes, and not as root.
    $script:CanHide = ([IO.Path]::DirectorySeparatorChar -eq '/' -and "$(& id -u 2>$null)" -ne '0')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # Exercise the exact SID regardless of the OS language or account lookup availability.
    Mock Get-TcpkSidDisplayName -ModuleName TCPK { param($Sid) $Sid }
    foreach ($x in @(@('DllPlantNative', 'New-TestPe'), @('DllLoaderContext', 'Imp'))) {
        $script:FnName = $x[1]
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) "$($x[0]).Tests.ps1"), [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $script:FnName }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-ita-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    $script:Root = (Get-Item -LiteralPath $script:Root).FullName
    function Sub([string]$Rel) { return [IO.Path]::Combine($script:Root, $Rel.Replace('/', [string][IO.Path]::DirectorySeparatorChar)) }
    function Put([string]$Rel, [string]$Text = 'x') {
        $f = Sub $Rel
        New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($f)) -Force | Out-Null
        [IO.File]::WriteAllText($f, $Text)
    }
    function Pe([string]$Rel, [hashtable]$With = @{}) {
        $f = Sub $Rel
        New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($f)) -Force | Out-Null
        $null = New-TestPe -Path $f @With
    }

    # Entries of a DACL. Not listed: what Program Files gives.
    $script:Bu = 'S-1-5-32-545'; $script:Au = 'S-1-5-11'
    function Ace([string]$Sid, [int]$Mask, [string]$Type = 'allow', [switch]$InheritOnly) {
        [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly; ObjectInherit = $false }
    }
    $script:Read   = 0x1200A9
    $script:Modify = 0x1301BF
    $script:PdStock = @((Ace $script:Bu 0x1200A9), (Ace $script:Bu 0x116))      # ProgramData hands this down
    $script:Full = @((Ace $script:Bu 0x1F01FF))
    $script:Add  = @((Ace $script:Bu 0x1200AB))                                 # read and add a file

    # One privileged process that uses a file.
    function Ctx([string]$Class = 'system', [string]$Unsure = '', [string]$HostImage = '', [string]$Via = '', [string]$Kind = 'service', [string]$Name = 'Acme') {
        @{ Kind = $Kind; Name = $Name; Account = 'LocalSystem'; Class = $Class; Unsure = $Unsure; HostImage = $HostImage; Via = $Via }
    }
    $script:Done = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
    $script:Cut  = 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'

    # -Acl       path below the fixture -> ACE records, or 'DENY'
    # -Loaders   file name -> Ctx records
    # -Commands  service and task commands { Kind; Name; Image; CommandLine; WorkDir; Ctx }
    # -Stock     the directory 'pd' of the fixture stands for C:\ProgramData
    function Run {
        param(
            [string]$Check = 'Test-TcpkInstallDirAcl', [string]$Path = 'app', [hashtable]$Acl = @{}, [hashtable]$Loaders = @{}, [string]$HostToken = $script:Done,
            [object[]]$Commands = @(), [string[]]$SignedOnly = @(), [hashtable]$Arguments = $null, [scriptblock]$More = { }
        )
        $args2 = $Arguments
        if ($null -eq $args2) { $args2 = @{ Path = (Sub $Path) } }
        $a = @{}
        foreach ($k in $Acl.Keys) { $a[(Sub $k)] = $Acl[$k] }
        $fx = @{ Root = $script:Root; Acl = $a; Loaders = $Loaders; Host = $HostToken; Commands = $Commands; Signed = $SignedOnly; Default = @((Ace 'S-1-5-32-544' 0x1F01FF), (Ace $script:Bu 0x1200A9)) }
        InModuleScope TCPK -Parameters @{ tFx = $fx; tCheck = $Check; tArgs = $args2; tMore = $More } {
            param($tFx, $tCheck, $tArgs, $tMore)
            $script:TT = $tFx
            Mock Assert-TcpkWindows { $true }
            Mock Write-TcpkHeartbeat { }
            Mock Get-TcpkFileAceList {
                $p = "$Path"
                $aces = $script:TT.Default
                if ($script:TT.Acl.ContainsKey($p)) { $aces = $script:TT.Acl[$p] }
                if ("$aces" -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($aces) }
            }
            Mock Get-TcpkInheritedFileWriteGrants { [pscustomobject]@{ Ok = $true; Grants = @() } }
            Mock Get-TcpkImporterLoaderContext {
                $c = @($script:TT.Loaders[[IO.Path]::GetFileName($ImporterPath)] | Where-Object { $_ } | ForEach-Object { $h = $_; New-TcpkLoaderContext @h })
                if (-not $IncludeUnverified) { $c = @($c | Where-Object { -not $_.Unsure }) }
                New-TcpkLoaderSummary -Contexts $c -HostToken $script:TT.Host
            }
            Mock Get-TcpkJavaHostCommands {
                $st = @{}
                foreach ($x in $script:TT.Host.Split(',')) { $st[$x.Split(':')[0]] = $x.Split(':')[1] }
                [pscustomobject]@{ Services = $st['services']; Tasks = $st['tasks']; Commands = @($script:TT.Commands | ForEach-Object {
                    $ctx = @($_.Ctx | Where-Object { $_ } | ForEach-Object { $h = $_; New-TcpkLoaderContext @h })
                    [pscustomobject]@{ Kind = $_.Kind; Name = $_.Name; Image = $_.Image; CommandLine = $_.CommandLine; WorkDir = "$($_.WorkDir)"; Contexts = $ctx }
                }) }
            }
            Mock Get-TcpkImageLoadPolicy { if ($script:TT.Signed -contains [IO.Path]::GetFileName($ImagePath)) { [pscustomobject]@{ Read = $true; MicrosoftSignedOnly = $true; PreferSystem32 = $false } } }
            # The real helper compares Windows paths.
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ ProgramData = 'C:\ProgramData'; SystemRoot = 'C:\Windows'; SystemDrive = 'C:' } } }
            Mock Get-TcpkStockAclNote {
                $at = "$Dir".Replace($script:TT.Root, 'C:').Replace('/', '\').Replace('C:\pd', 'C:\ProgramData')
                "$(Get-TcpkServiceDllDefaultAclNote -Dir $at -Records @(Resolve-TcpkFileReplace -DirAces @((Get-TcpkFileAceList -Path $Dir).Aces)) -Need $Need)"
            }
            & ([scriptblock]::Create($tMore.ToString()))
            @(& $tCheck @tArgs)
        }
    }
    function Of($Found, [string]$Rel) { return @($Found | Where-Object { $_.File -eq (Sub $Rel) }) }
    function Grade($F) { return "$($F.Severity) $($F.Confidence)" }

    Pe 'app/svc.exe' @{ Imports = @((Imp 'app.dll')) }
    foreach ($n in 'app.dll', 'cli.exe') { Pe "app/$n" }
    Put 'app/readme.txt'
    Put 'app/run.bat' 'echo'
    Put 'app/svc.exe.config' '<configuration/>'
    Put 'app/gone.exe.config' '<configuration/>'
    Put 'app/effect.aex' 'MZ plugin'
    New-Item -ItemType Directory -Path (Sub 'app/plugins') -Force | Out-Null
    Put 'app/data/settings.db'
    Put 'app/My Scripts/job one.cmd' 'echo'
    Pe 'app/hosted/ext.dll'
    Pe 'app/flags/locked.exe' @{ LoadConfigSize = 0x100; DependentLoadFlags = 0x800; Imports = @((Imp 'version.dll')) }
    Pe 'app/delay/lazy.exe' @{ LoadConfigSize = 0x100; DependentLoadFlags = 0x800; DelayImports = @((Imp 'version.dll')) }
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'A file a standard user can overwrite' {
    It 'is HIGH with the boundary when a service runs or loads it: <_>' -ForEach 'svc.exe', 'app.dll' {
        $r = Run -Acl @{ "app/$_" = $script:Full } -Loaders @{ $_ = (Ctx) }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'install-dir.user-writable'
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].File | Should -Be (Sub "app/$_")
        $r[0].Evidence | Should -Match '^item=file; S-1-5-32-545 -> WriteData,WriteDAC,WriteOwner; role=(program|library); loader=service:Acme:LocalSystem; loader-class=system; loader-host=services:evaluated,[^;]*; boundary=true$'
        $r[0].Description | Should -Match 'runs as LocalSystem'
    }
    It 'names the class of the process: <C>' -ForEach @(@{ C = 'service-account' }, @{ C = 'elevated' }) {
        $r = Run -Acl @{ 'app/svc.exe' = $script:Full } -Loaders @{ 'svc.exe' = (Ctx -Class $C) }
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match "loader-class=$C; .*boundary=true"
    }
    It 'is a lead without a boundary when the registration is not established' {
        $r = Run -Acl @{ 'app/svc.exe' = $script:Full } -Loaders @{ 'svc.exe' = (Ctx -Unsure 'service-type-not-read') }
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Not -Match 'boundary='
        $r[0].Evidence | Should -Match 'loader-class=system'
        $r[0].Description | Should -Match 'service-type-not-read'
    }
    It 'is MEDIUM when a complete search found no such process' {
        $r = Run -Acl @{ 'app/cli.exe' = $script:Full }
        Grade $r[0] | Should -Be 'MEDIUM Confirmed'
        $r[0].Evidence | Should -Match 'loader=none-found; loader-class=none-found'
        $r[0].Evidence | Should -Not -Match 'loader-lookup|boundary'
    }
    It 'is HIGH when the search was incomplete' {
        $r = Run -Acl @{ 'app/cli.exe' = $script:Full } -HostToken $script:Cut
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'loader-class=none-found; loader-host=services:evaluated,tasks:partial[^;]*; loader-lookup=incomplete$'
    }
    It 'is LOW when it is data, whoever runs the application and however complete the search was' {
        $r = Run -Acl @{ 'app/readme.txt' = $script:Full; 'app/gone.exe.config' = $script:Full } -Loaders @{ 'svc.exe' = (Ctx) } -HostToken $script:Cut
        $r.Count | Should -Be 2
        foreach ($f in $r) { Grade $f | Should -Be 'LOW Confirmed'; $f.Evidence | Should -Match '; role=data$' }
    }
    It 'is code when its content is a Windows image under another extension' {
        $r = Run -Acl @{ 'app/effect.aex' = $script:Full }
        Grade $r[0] | Should -Be 'MEDIUM Confirmed'
        $r[0].Evidence | Should -Match 'role=library'
    }
    It 'is a lead when it is the configuration of a privileged program' {
        $r = Run -Acl @{ 'app/svc.exe.config' = $script:Full } -Loaders @{ 'svc.exe' = (Ctx) }
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Match 'role=load-config; loader=service:Acme:LocalSystem'
        $r[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'is LOW when the only process that loads the DLL takes nothing but files signed by Microsoft' {
        $r = Run -Acl @{ 'app/app.dll' = $script:Full } -Loaders @{ 'app.dll' = (Ctx -Via 'svc.exe') } -SignedOnly 'svc.exe'
        Grade $r[0] | Should -Be 'LOW Inferred'
        $r[0].Evidence | Should -Match 'plant-blocked=svc\.exe\(image-load-policy\)'
        $r[0].Evidence | Should -Not -Match 'boundary='
        # The policy is about DLLs. The program itself is still replaced.
        Grade (Run -Acl @{ 'app/svc.exe' = $script:Full } -Loaders @{ 'svc.exe' = (Ctx) } -SignedOnly 'svc.exe')[0] | Should -Be 'HIGH Confirmed'
    }
    It 'gives nothing for <Case>' -ForEach @(
        @{ Case = 'the permissions of Program Files'; Aces = 'none' }
        @{ Case = 'full control of one named account (a per-user installation)'; Aces = @('S-1-5-21-1-2-3-1001', 0x1F01FF) }
        @{ Case = 'WriteAttributes only'; Aces = @('S-1-5-32-545', 0x1201A9) }
    ) {
        $acl = @{}
        if ($Aces -ne 'none') { foreach ($p in 'app', 'app/svc.exe', 'app/plugins') { $acl[$p] = @((Ace $Aces[0] $Aces[1])) } }
        (Run -Acl $acl -Loaders @{ 'svc.exe' = (Ctx) } -HostToken $script:Cut).Count | Should -Be 0
    }
}

Describe 'A script a standard user can overwrite' {
    BeforeAll {
        $script:Bat = Sub 'app/run.bat'
        $script:Job = Sub 'app/My Scripts/job one.cmd'
        $script:AppDir = Sub 'app'
    }
    It 'crosses the boundary when a privileged command runs it: <Case>' -ForEach @(
        @{ Case = 'it is the program of the task'; File = 'app/run.bat'; Image = '{bat}'; Line = '"{bat}" /quiet' }
        @{ Case = 'cmd /c with a quoted path'; File = 'app/run.bat'; Image = 'C:\Windows\System32\cmd.exe'; Line = '"C:\Windows\System32\cmd.exe" /c "{bat}" arg' }
        @{ Case = 'a quoted path with spaces'; File = 'app/My Scripts/job one.cmd'; Image = 'cmd.exe'; Line = '"cmd.exe" /c "{job}"' }
        @{ Case = 'an unquoted path with spaces'; File = 'app/My Scripts/job one.cmd'; Image = 'cmd.exe'; Line = '"cmd.exe" /c {job} /now' }
        @{ Case = 'a bare name and the working directory'; File = 'app/run.bat'; Image = 'CMD'; Line = '"CMD" /c run.bat'; Work = '{app}' }
    ) {
        $fill = { param($t) "$t".Replace('{bat}', $script:Bat).Replace('{job}', $script:Job).Replace('{app}', $script:AppDir) }
        $c = @{ Kind = 'task'; Name = '\Acme'; Image = (& $fill $Image); CommandLine = (& $fill $Line); WorkDir = (& $fill $Work); Ctx = (Ctx -Kind 'task' -Name '\Acme') }
        $r = Run -Acl @{ $File = $script:Full } -Commands @($c)
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'role=script; loader=task:\\Acme:LocalSystem; loader-class=system; .*boundary=true'
    }
    It 'is a lead when the command may only pass its path on' {
        $c = @{ Kind = 'service'; Name = 'Acme'; Image = 'C:\Other\svc.exe'; CommandLine = "C:\Other\svc.exe --hook ""$($script:Bat)"""; Ctx = (Ctx) }
        $r = Run -Acl @{ 'app/run.bat' = $script:Full } -Commands @($c)
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'is not tied to a command that names another script, or that runs as the logged-on user' {
        $other = @{ Kind = 'task'; Name = '\B'; Image = 'cmd.exe'; CommandLine = """cmd.exe"" /c ""$($script:Job)"""; Ctx = (Ctx) }
        $user = @{ Kind = 'task'; Name = '\C'; Image = 'cmd.exe'; CommandLine = """cmd.exe"" /c ""$($script:Bat)"""; Ctx = @() }
        Grade (Run -Acl @{ 'app/run.bat' = $script:Full } -Commands @($other, $user))[0] | Should -Be 'MEDIUM Confirmed'
    }
    It 'rests on services and tasks only: COM that was not read does not matter, tasks do' {
        Grade (Run -Acl @{ 'app/run.bat' = $script:Full } -HostToken 'services:evaluated,tasks:evaluated,com:failed')[0] | Should -Be 'MEDIUM Confirmed'
        Grade (Run -Acl @{ 'app/run.bat' = $script:Full } -HostToken $script:Cut)[0] | Should -Be 'HIGH Confirmed'
    }
}

Describe 'A library or module that a privileged program may load at run time' {
    BeforeAll {
        foreach ($n in 'Agent.exe', 'Agent.dll', 'Core.dll', 'plugins/p.dll', 'tools/uninstall.exe', 'tools/t.dll') { Pe "late/$n" }
        Put 'late/plugins/m.jar'
        Pe 'jv/jre/bin/java.exe'
        foreach ($n in 'jv/lib/a.jar', 'jv/lib/ext/b.jar', 'jv/other/c.jar') { Put $n }
        $script:Agent = @{ 'Agent.exe' = (Ctx) }
    }
    It 'is a lead when the program is in its folder or above it: <_>' -ForEach 'Agent.dll', 'Core.dll', 'plugins/p.dll', 'plugins/m.jar' {
        $r = Run -Path 'late' -Acl @{ "late/$_" = $script:Full } -Loaders $script:Agent
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Match 'loader=service:Acme:LocalSystem via Agent\.exe; loader-class=system'
        $r[0].Evidence | Should -Not -Match 'boundary='
        $r[0].Description | Should -Match 'was not established \(loading-at-run-time-not-read\)'
    }
    It 'keeps the grade of an incomplete search' {
        $r = Run -Path 'late' -Acl @{ 'late/Core.dll' = $script:Full } -Loaders $script:Agent -HostToken $script:Cut
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'loader-lookup=incomplete$'
    }
    It 'asks that of a directory only when the files in it can be replaced' {
        $r = Run -Path 'late' -Acl @{ 'late/plugins' = $script:Add } -Loaders $script:Agent
        Grade $r[0] | Should -Be 'MEDIUM Confirmed'
        $r[0].Description | Should -Match 'loads it by path at run time is not seen by this search'
        Grade (Run -Path 'late' -Acl @{ 'late/plugins' = @((Ace $script:Bu 0x42)) } -Loaders $script:Agent)[0] | Should -Be 'HIGH Inferred'
    }
    It 'stays MEDIUM for <Case>' -ForEach @(
        @{ Case = 'a program in a folder below it'; File = 'Core.dll'; Exe = 'uninstall.exe'; With = @{} }
        @{ Case = 'a program in a folder beside it'; File = 'plugins/p.dll'; Exe = 'uninstall.exe'; With = @{} }
        @{ Case = 'the elevation manifest of another program'; File = 'tools/t.dll'; Exe = 'uninstall.exe'; With = @{ Kind = 'manifest'; Name = 'requireAdministrator'; Class = 'elevated' } }
        @{ Case = 'a program that takes only files signed by Microsoft'; File = 'Core.dll'; Exe = 'Agent.exe'; With = @{}; Signed = 'Agent.exe' }
    ) {
        $r = Run -Path 'late' -Acl @{ "late/$File" = $script:Full } -Loaders @{ $Exe = (Ctx @With) } -SignedOnly @($Signed | Where-Object { $_ })
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'MEDIUM Confirmed'
        $r[0].Evidence | Should -Match 'loader=none-found'
    }
    It 'counts the elevation manifest of the program that has the name of the library, as in .NET' {
        $l = @{ 'Agent.exe' = (Ctx -Kind 'manifest' -Name 'requireAdministrator' -Class 'elevated') }
        Grade (Run -Path 'late' -Acl @{ 'late/Agent.dll' = $script:Full } -Loaders $l)[0] | Should -Be 'HIGH Inferred'
        Grade (Run -Path 'late' -Acl @{ 'late/Core.dll' = $script:Full } -Loaders $l)[0] | Should -Be 'MEDIUM Confirmed'
    }
    It 'is a lead when a privileged command names its folder, as a class path does: <File>, <Who>' -ForEach @(
        @{ File = 'jv/lib/a.jar'; Who = 'a service'; Want = 'HIGH Inferred' }
        @{ File = 'jv/lib/ext/b.jar'; Who = 'a service'; Want = 'HIGH Inferred' }
        @{ File = 'jv/other/c.jar'; Who = 'a service'; Want = 'MEDIUM Confirmed' }
        @{ File = 'jv/lib/a.jar'; Who = 'the logged-on user'; Want = 'MEDIUM Confirmed' }
    ) {
        $java = Sub 'jv/jre/bin/java.exe'
        $by = $null
        if ($Who -eq 'a service') { $by = Ctx }
        $c = @{ Kind = 'service'; Name = 'Acme'; Image = $java; CommandLine = """$java"" -cp ""$(Sub 'jv/lib')$([IO.Path]::DirectorySeparatorChar)*"" com.acme.Main"; Ctx = $by }
        Grade (Run -Path 'jv' -Acl @{ $File = $script:Full } -Commands @($c))[0] | Should -Be $Want
    }
}

Describe 'A directory a standard user can add a file to' {
    It 'is HIGH with the boundary when a privileged program is in it' {
        $r = Run -Acl @{ 'app' = $script:Add } -Loaders @{ 'svc.exe' = (Ctx); 'app.dll' = (Ctx -Via 'svc.exe') }
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        # Both files support the same grade. Directory enumeration can put either first.
        $r[0].Evidence | Should -Match '^item=dir; S-1-5-32-545 -> WriteData/AddFile; role=program; holds=(svc\.exe,app\.dll|app\.dll,svc\.exe),cli\.exe; loader=service:Acme:LocalSystem( via svc\.exe)?; loader-class=system; .*boundary=true; plant-dir=.+$'
        $r[0].Evidence | Should -Not -Match 'files=replaceable'
        $r[0].Description | Should -Match '^A standard user can add files to this directory\. '
    }
    It 'is MEDIUM with other code and HIGH when the search was incomplete' {
        Grade (Run -Acl @{ 'app' = $script:Add })[0] | Should -Be 'MEDIUM Confirmed'
        $r = Run -Acl @{ 'app' = $script:Add } -HostToken $script:Cut
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'loader-lookup=incomplete'
        $r[0].Evidence | Should -Not -Match 'plant-dir='
    }
    It 'is LOW without code in it, with nothing said about a loader' {
        $r = Run -Acl @{ 'app/plugins' = $script:Add; 'app/data' = $script:Add } -Loaders @{ 'svc.exe' = (Ctx) } -HostToken $script:Cut
        $r.Count | Should -Be 2
        foreach ($f in $r) { Grade $f | Should -Be 'LOW Confirmed'; $f.Evidence | Should -Be 'item=dir; S-1-5-32-545 -> WriteData/AddFile' }
    }
    It 'is a lead when a Windows process hosts the DLL in it, and proven when the DLL itself can be replaced' {
        $l = @{ 'ext.dll' = (Ctx -HostImage 'C:\Windows\System32\svchost.exe') }
        $r = Run -Acl @{ 'app/hosted' = $script:Add } -Loaders $l
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Not -Match 'boundary='
        $r = Run -Acl @{ 'app/hosted' = @((Ace $script:Bu 0x42)) } -Loaders $l
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'boundary=true; .*files=replaceable'
        $r[0].Description | Should -Match 'delete or replace the files in it'
    }
    It 'counts a script only when the script can be replaced' {
        $c = @{ Kind = 'task'; Name = '\Acme'; Image = 'cmd.exe'; CommandLine = """cmd.exe"" /c ""$(Sub 'app/My Scripts/job one.cmd')"""; Ctx = (Ctx) }
        Grade (Run -Acl @{ 'app/My Scripts' = $script:Add } -Commands @($c))[0] | Should -Be 'LOW Confirmed'
        Grade (Run -Acl @{ 'app/My Scripts' = @((Ace $script:Bu 0x42)) } -Commands @($c))[0] | Should -Be 'HIGH Confirmed'
    }
    It 'is LOW and Inferred when the privileged program takes no DLL from it: <Case>' -ForEach @(
        @{ Case = 'dependent load flags'; Dir = 'flags'; Exe = 'locked.exe'; Signed = @(); Why = 'locked\.exe\(dependent-load-flags\)' }
        @{ Case = 'image load policy'; Dir = 'delay'; Exe = 'lazy.exe'; Signed = @('lazy.exe'); Why = 'lazy\.exe\(image-load-policy\)' }
    ) {
        $r = Run -Acl @{ "app/$Dir" = $script:Add } -Loaders @{ $Exe = (Ctx) } -SignedOnly $Signed
        Grade $r[0] | Should -Be 'LOW Inferred'
        $r[0].Evidence | Should -Match "plant-blocked=$Why"
        $r[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'does not credit the flags when the program has delay imports, or when it can be replaced' {
        Grade (Run -Acl @{ 'app/delay' = $script:Add } -Loaders @{ 'lazy.exe' = (Ctx) })[0] | Should -Be 'HIGH Confirmed'
        Grade (Run -Acl @{ 'app/flags' = @((Ace $script:Bu 0x42)) } -Loaders @{ 'locked.exe' = (Ctx) })[0] | Should -Be 'HIGH Confirmed'
    }
    It 'keeps the grade of the other programs when one refuses the file' {
        $r = Run -Acl @{ 'app' = $script:Add } -Loaders @{ 'svc.exe' = (Ctx) } -SignedOnly 'svc.exe'
        Grade $r[0] | Should -Be 'MEDIUM Confirmed'
        $r[0].Evidence | Should -Match 'loader-limited=svc\.exe\(image-load-policy\)'
        $r[0].Evidence | Should -Not -Match 'plant-blocked|boundary'
    }
    It 'counts an empty .local folder as part of its program' {
        $mf = [Text.Encoding]::UTF8.GetBytes('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"></assembly>')
        Pe 'red/plain.exe'
        Pe 'red/named.exe' @{ ManifestBytes = $mf }
        foreach ($n in 'plain.exe.local', 'named.exe.local', 'gone.exe.local') { New-Item -ItemType Directory -Path (Sub "red/$n") -Force | Out-Null }
        $acl = @{ 'red/plain.exe.local' = $script:Add; 'red/named.exe.local' = $script:Add; 'red/gone.exe.local' = $script:Add }
        $r = Run -Path 'red' -Acl $acl
        $f = (Of $r 'red/plain.exe.local')[0]
        Grade $f | Should -Be 'MEDIUM Confirmed'
        $f.Evidence | Should -Match 'role=load-config; redirects=plain\.exe; loader=none-found'
        # A manifest switches the redirection off, and without the program there is nothing to redirect.
        Grade (Of $r 'red/named.exe.local')[0] | Should -Be 'LOW Confirmed'
        Grade (Of $r 'red/gone.exe.local')[0] | Should -Be 'LOW Confirmed'
        $f = (Of (Run -Path 'red' -Acl $acl -Loaders @{ 'plain.exe' = (Ctx) }) 'red/plain.exe.local')[0]
        Grade $f | Should -Be 'HIGH Inferred'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'says so when not every file of unknown type was looked at' {
        foreach ($i in 1..4) { Put "many/$i.bin" }
        $r = Run -Path 'many' -Acl @{ 'many' = $script:Add } -More { $script:TcpkAclSniffCap = 3 }
        InModuleScope TCPK { $script:TcpkAclSniffCap = 200 }
        @($r | Where-Object { $_.RuleId -eq 'acl.not-evaluated' })[0].Evidence | Should -Match 'after the first 3 without a known extension'
    }
}

Describe 'An application in a place that Windows opens to every user' {
    BeforeAll { foreach ($p in 'pd/AcmeApp', 'Windows/Temp/AcmeApp') { Pe "$p/app.exe" } }
    It '<Check> on <Place>: INFO with the permissions of Windows, graded with more or with a service' -ForEach @(
        @{ Check = 'Test-TcpkInstallDirAcl'; Place = 'pd/AcmeApp' }
        @{ Check = 'Test-TcpkFolderAcls'; Place = 'pd/AcmeApp' }
        @{ Check = 'Test-TcpkInstallDirAcl'; Place = 'Windows/Temp/AcmeApp' }
    ) {
        $r = Run -Check $Check -Path $Place -Acl @{ $Place = $script:PdStock } -HostToken $script:Cut
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'INFO Confirmed'
        $r[0].Evidence | Should -Match 'acl=windows-default'
        Grade (Run -Check $Check -Path $Place -Acl @{ $Place = $script:PdStock } -Loaders @{ 'app.exe' = (Ctx) })[0] | Should -Be 'HIGH Confirmed'
        Grade (Run -Check $Check -Path $Place -Acl @{ $Place = @((Ace $script:Bu $script:Modify)) })[0] | Should -Be 'MEDIUM Confirmed'
    }
}

Describe 'Test-TcpkInstallDirAcl and Test-TcpkFolderAcls' {
    It 'give the same answer, and an audit keeps one finding per item' {
        $acl = @{ 'app' = $script:Add; 'app/svc.exe' = $script:Full; 'app/readme.txt' = $script:Full; 'app/plugins' = 'DENY' }
        $a = Run -Acl $acl -Loaders @{ 'svc.exe' = (Ctx) }
        $b = Run -Check 'Test-TcpkFolderAcls' -Acl $acl -Loaders @{ 'svc.exe' = (Ctx) }
        $a.Count | Should -Be 4
        $sig = { param($x) @($x | ForEach-Object { "$($_.File)|$($_.Severity)|$($_.Confidence)|$($_.Evidence)|$($_.Subject)|$($_.Dimension)|$($_.ObsValue)" }) -join "`n" }
        (& $sig $b) | Should -Be (& $sig $a)
        $kept = @(InModuleScope TCPK -Parameters @{ f = @($a + $b) } { param($f) @($f | Resolve-TcpkFindings -AggregateOnly) | Invoke-TcpkRedundancyCorrelation })
        # Two HIGH items are one row, the LOW file is one. Which of the two rules stays depends on the order.
        $w = @($kept | Where-Object { $_.RuleId -match 'user-writable$' })
        $w.Count | Should -Be 2
        @($w | ForEach-Object { $_.RuleId } | Select-Object -Unique).Count | Should -Be 1
        @($kept | Where-Object { $_.RuleId -eq 'acl.not-evaluated' }).Count | Should -Be 1
    }
    It 'do nothing for a path that is not there' {
        (Run -Path 'nowhere').Count | Should -Be 0
    }
    It 'do nothing off Windows' {
        $r = InModuleScope TCPK -Parameters @{ p = (Sub 'app') } {
            param($p)
            Mock Assert-TcpkWindows { $false }
            Mock Get-TcpkFileAceList { throw 'read' }
            @(Test-TcpkInstallDirAcl -Path $p) + @(Test-TcpkFolderAcls -Path $p) + @(Test-TcpkProgramDataAcls -NameLike 'app')
        }
        @($r | Where-Object { $_ }).Count | Should -Be 0
    }
    It 'take a path that ends in a separator' {
        $sep = [IO.Path]::DirectorySeparatorChar
        $r = Run -Arguments @{ Path = "$(Sub 'app')$sep" } -Acl @{ 'app' = $script:Add }
        $r[0].File | Should -Be (Sub 'app')
    }
}

Describe 'Permissions that say nothing about the installation' {
    BeforeAll {
        Pe 'work/extract/msi-1/app.exe'
        Put 'down/setup.msi' 'x'
        $script:NoRead = { Mock Get-TcpkWorkDir { Join-Path (Join-Path $script:TT.Root 'work') 'extract' }; Mock Get-TcpkItemWriteGrants { throw 'the permissions were read' } }
    }
    It '<Check>: a target that was unpacked for the scan gives one INFO record' -ForEach @(@{ Check = 'Test-TcpkInstallDirAcl' }, @{ Check = 'Test-TcpkFolderAcls' }) {
        foreach ($rel in 'work/extract/msi-1', 'work/extract/msi-1/app.exe') {
            $r = Run -Check $Check -Path $rel -Acl @{ 'work/extract/msi-1' = $script:Full; 'work/extract/msi-1/app.exe' = $script:Full } -Loaders @{ 'app.exe' = (Ctx) } -More $script:NoRead
            $r.Count | Should -Be 1
            "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'acl.not-evaluated INFO Skipped'
            $r[0].Evidence | Should -Match 'a copy unpacked for the scan, not the installed files'
        }
    }
    It 'a directory beside the extraction folder is measured' {
        Pe 'work/extracted-app/app.exe'
        (Run -Path 'work/extracted-app' -Acl @{ 'work/extracted-app' = $script:Add } -More { Mock Get-TcpkWorkDir { Join-Path (Join-Path $script:TT.Root 'work') 'extract' } })[0].RuleId | Should -Be 'install-dir.user-writable'
    }
    It 'a package that could not be unpacked is not judged by the folder it was saved in' {
        $r = Run -Path 'down/setup.msi' -Acl @{ 'down' = $script:Full; 'down/setup.msi' = $script:Full } -More $script:NoRead
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'an installation package'
    }
    It 'a package inside an installation is an ordinary file of it' {
        Grade (Run -Path 'down' -Acl @{ 'down/setup.msi' = $script:Full })[0] | Should -Be 'MEDIUM Confirmed'
    }
    It 'a share is not opened: <_>' -ForEach '\\fileserver\apps\acme', '\\fileserver\apps\acme\app.exe', '\\?\UNC\fileserver\apps', 'Z:\apps\acme' {
        $r = Run -Arguments @{ Path = $_ } -More {
            Mock Get-TcpkDosDeviceMap { @{ 'Z' = '\Device\LanmanRedirector\;Z:00000000000abcde\fileserver\apps' } }
            foreach ($n in 'Get-TcpkItemWriteGrants', 'Get-TcpkAclTreeItems', 'Get-TcpkServiceDllRemoteLink', 'Get-TcpkPackageContext', 'Test-Path', 'Get-Item') { Mock $n { throw 'opened' } }
        }
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'acl.not-evaluated INFO Skipped'
        $r[0].Evidence | Should -Match 'on a share'
    }
}

Describe 'What could not be measured' {
    It 'names an ACL that was not read and goes on' {
        $r = Run -Acl @{ 'app/svc.exe' = 'DENY'; 'app/cli.exe' = $script:Full }
        $r.Count | Should -Be 2
        $r[1].RuleId | Should -Be 'acl.not-evaluated'
        $r[1].Evidence | Should -Be "not evaluated (1): permissions of $(Sub 'app/svc.exe')"
        $r[1].File | Should -Be (Sub 'app')
    }
    It 'counts the rest of a long list' {
        $acl = @{}
        foreach ($i in 1..20) { Put "wide/f$i.txt"; $acl["wide/f$i.txt"] = 'DENY' }
        $r = Run -Path 'wide' -Acl $acl
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'permissions of 5 more items'
    }
    It '<Check>: says where the time budget ended the walk' -ForEach @(@{ Check = 'Test-TcpkInstallDirAcl' }, @{ Check = 'Test-TcpkFolderAcls' }) {
        $r = Run -Check $Check -Acl @{ 'app' = $script:Add } -More { $script:TT.Asked = 0; Mock Test-TcpkCheckBudgetExpired { $script:TT.Asked++; $script:TT.Asked -gt 1 }; Mock Add-TcpkScanSkip { } }
        @($r | Where-Object { $_.RuleId -match 'user-writable$' }).Count | Should -Be 1
        @($r | Where-Object { $_.RuleId -eq 'acl.not-evaluated' })[0].Evidence | Should -Match '\d+ of \d+ items \(time budget\)'
    }
    It '<Check>: an item that cannot be handled is named and does not end the check' -ForEach @(@{ Check = 'Test-TcpkInstallDirAcl' }, @{ Check = 'Test-TcpkFolderAcls' }) {
        $r = Run -Check $Check -Acl @{ 'app/cli.exe' = $script:Full; 'app/svc.exe' = $script:Full; 'app/readme.txt' = $script:Full } -More {
            Mock Get-TcpkAclFileUse { if ($Path -like '*cli.exe') { throw 'too long' }; [pscustomobject]@{ Path = $Path; Role = $Role; Sure = @(); Lead = @(); Refused = @(); HostToken = $script:TT.Host; Complete = $true } }
        }
        (@($r | Where-Object { $_.RuleId -match 'user-writable$' } | ForEach-Object { $_.File } | Sort-Object) -join '|') | Should -Be "$(Sub 'app/readme.txt')|$(Sub 'app/svc.exe')"
        @($r | Where-Object { $_.RuleId -eq 'acl.not-evaluated' })[0].Evidence.Contains("$(Sub 'app/cli.exe') (too long)") | Should -BeTrue
    }
    It 'keeps the findings when the question about the directories fails' {
        $r = Run -Acl @{ 'app/cli.exe' = $script:Full } -More { Mock Find-TcpkSwappableDir { throw 'too long' } }
        $r.Count | Should -Be 2
        $r[0].File | Should -Be (Sub 'app/cli.exe')
        $r[1].Evidence | Should -Match 'whether protected directories can be replaced as a whole \(too long\)'
    }
    It 'names a directory that could not be listed when earlier checks have used up the shared sample' -Skip:(-not $script:CanHide) {
        Put 'hid2/in/a.dll'
        & chmod 000 (Sub 'hid2/in')
        try {
            $r = Run -Path 'hid2' -More { Reset-TcpkScanStats; foreach ($i in 1..$script:TcpkScanSampleCap) { Add-TcpkScanSkip -Kind 'Unreadable' -ItemPath "earlier$i" } }
        } finally { & chmod 755 (Sub 'hid2/in') }
        $r[0].Evidence | Should -BeLike "*the content of 1 directory that could not be listed: $(Sub 'hid2/in')"
        # What the audit reports at its end: the count goes up, the sample stays as it was.
        $st = InModuleScope TCPK { $s = Get-TcpkScanStats; "$($s.UnreadableCount - $script:TcpkScanSampleCap) $($s.UnreadableSample.Count - $script:TcpkScanSampleCap) $($s.UnreadableSample[0])"; Reset-TcpkScanStats }
        $st | Should -Be '1 0 earlier1'
    }
    It 'names a directory that could not be listed' -Skip:(-not $script:CanHide) {
        Put 'hid/in/a.dll'
        & chmod 000 (Sub 'hid/in')
        try { $r = Run -Path 'hid' } finally { & chmod 755 (Sub 'hid/in') }
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -BeLike "*the content of 1 directory that could not be listed: $(Sub 'hid/in')"
    }
}

Describe 'Links' -Skip:(-not $script:HasLink) {
    BeforeAll {
        Pe 'lnk/app.exe'
        Put 'lnk/sub/a.txt'
        Pe 'elsewhere/out.exe'
        New-Item -ItemType SymbolicLink -Path (Sub 'lnk/loop') -Target (Sub 'lnk') | Out-Null
        New-Item -ItemType SymbolicLink -Path (Sub 'lnk/sub/up') -Target (Sub 'lnk') | Out-Null
        New-Item -ItemType SymbolicLink -Path (Sub 'lnk2/out') -Target (Sub 'elsewhere') -Force | Out-Null
    }
    It '<Check>: a loop gives one finding per real directory' -ForEach @(@{ Check = 'Test-TcpkInstallDirAcl' }, @{ Check = 'Test-TcpkFolderAcls' }) {
        $acl = @{}
        foreach ($p in 'lnk', 'lnk/sub', 'lnk/loop', 'lnk/sub/up') { $acl[$p] = $script:Add }
        $r = Run -Check $Check -Path 'lnk' -Acl $acl
        (@($r | ForEach-Object { $_.File } | Sort-Object) -join '|') | Should -Be "$(Sub 'lnk')|$(Sub 'lnk/sub')"
    }
    It 'a link out of the tree is measured, and its loaders count as not looked up' {
        $r = Run -Path 'lnk2' -Acl @{ 'lnk2/out' = $script:Add }
        $r.Count | Should -Be 1
        Grade $r[0] | Should -Be 'HIGH Confirmed'
        $r[0].Evidence | Should -Match 'link-target:not-evaluated; loader-lookup=incomplete; link-to='
    }
    It 'a link that cannot be handled is named and does not end the check' {
        $r = Run -Path 'lnk2' -Acl @{ 'lnk2' = $script:Add } -More { Mock Get-TcpkLinkTarget { throw 'too long' } }
        $r.Count | Should -Be 2
        $r[0].File | Should -Be (Sub 'lnk2')
        $r[1].Evidence | Should -Be 'not evaluated (1): out (too long)'
    }
    It 'a link to a share is named and not opened' {
        $r = Run -Path 'lnk2' -Acl @{ 'lnk2/out' = $script:Add } -More {
            Mock Get-TcpkLinkTarget { '\\fileserver\apps\x' }
            Mock Get-TcpkItemWriteGrants { if ($Path -like '*out*') { throw 'opened' }; [pscustomobject]@{ Ok = $true; Grants = @() } }
        }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'acl.not-evaluated'
        $r[0].Evidence | Should -Match 'out \(a link to a share, not opened\)'
    }
}

Describe 'A protected directory that can be replaced as a whole' {
    BeforeAll {
        Pe 'sw/Vendor/App/svc.exe'
        Put 'sw/Vendor/App/docs/readme.txt'
        $script:Svc = @{ 'svc.exe' = (Ctx) }
        function Swap([hashtable]$Acl, [hashtable]$Loaders = $script:Svc, [string]$HostToken = $script:Done, [scriptblock]$More = { }) { Run -Path 'sw/Vendor/App' -Acl $Acl -Loaders $Loaders -HostToken $HostToken -More $More }
    }
    It 'is a lead without a boundary: <Case>' -ForEach @(
        @{ Case = 'full control of the parent'; Parent = @(, @('S-1-5-32-545', 0x1F01FF)); Want = 'AddSubdirectory,DeleteChild,WriteDAC,WriteOwner on the parent' }
        @{ Case = 'generic write and delete children on the parent'; Parent = @(, @('S-1-5-32-545', 0x40000040)); Want = 'AddSubdirectory,DeleteChild on the parent' }
        @{ Case = 'generic all on the parent'; Parent = @(, @('S-1-1-0', 0x10000000)); Want = 'S-1-1-0 -> AddSubdirectory,DeleteChild' }
        @{ Case = 'add a directory and delete children'; Parent = @(, @('S-1-5-32-545', 0x44)); Want = 'AddSubdirectory,DeleteChild on the parent' }
        @{ Case = 'the two rights from two groups'; Parent = @(@('S-1-5-11', 0x4), @('S-1-5-32-545', 0x40)); Want = 'S-1-5-11 -> AddSubdirectory on the parent; S-1-5-32-545 -> DeleteChild on the parent' }
        @{ Case = 'delete on the directory'; Parent = @(, @('S-1-5-32-545', 0x4)); Own = @(, @('S-1-5-32-545', 0x10000)); Want = 'AddSubdirectory on the parent; S-1-5-32-545 -> Delete on the directory' }
        @{ Case = 'WriteDAC on the parent'; Parent = @(, @('S-1-5-32-545', 0x40000)); Want = 'WriteDAC on the parent' }
    ) {
        $acl = @{ 'sw/Vendor' = @($Parent | ForEach-Object { Ace $_[0] $_[1] }) }
        if ($Own) { $acl['sw/Vendor/App'] = @($Own | ForEach-Object { Ace $_[0] $_[1] }) }
        $r = Swap $acl
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'install-dir.user-replaceable-dir HIGH Inferred'
        $r[0].File | Should -Be (Sub 'sw/Vendor/App')
        $r[0].Evidence.Contains($Want) | Should -BeTrue -Because $r[0].Evidence
        $r[0].Evidence | Should -Match 'loader=service:Acme:LocalSystem; loader-class=system'
        $r[0].Evidence | Should -Not -Match 'boundary=|item='
        $r[0].Description | Should -Match 'was not tested'
    }
    It 'gives nothing for <Case>' -ForEach @(
        @{ Case = 'Modify on the parent, which has no right to delete children'; Parent = @('S-1-5-11', 0x1301BF) }
        @{ Case = 'the right to delete children alone'; Parent = @('S-1-5-32-545', 0x40) }
        @{ Case = 'the right to add files and delete children'; Parent = @('S-1-5-32-545', 0x42) }
        @{ Case = 'the right to add a directory alone'; Parent = @('S-1-5-32-545', 0x4) }
        @{ Case = 'an entry that only children inherit'; Parent = @('S-1-5-32-545', 0x1F01FF); Io = $true }
        @{ Case = 'delete on the directory alone'; Parent = @('S-1-5-32-545', 0x1200A9); Own = @('S-1-5-32-545', 0x10000) }
        @{ Case = 'the owner of a per-user installation'; Parent = @('S-1-5-21-1-2-3-1001', 0x1F01FF) }
    ) {
        $acl = @{ 'sw/Vendor' = @(Ace $Parent[0] $Parent[1] -InheritOnly:([bool]$Io)) }
        if ($Own) { $acl['sw/Vendor/App'] = @(Ace $Own[0] $Own[1]) }
        (Swap $acl).Count | Should -Be 0
    }
    It 'honours a deny' {
        (Swap @{ 'sw/Vendor' = @((Ace 'S-1-1-0' 0x40 'deny'), (Ace $script:Bu 0x44)) }).Count | Should -Be 0
        (Swap @{ 'sw/Vendor' = @((Ace 'S-1-1-0' 0x4 'deny'), (Ace $script:Bu 0x44)) }).Count | Should -Be 0
    }
    It 'gives nothing for what Windows sets: <Case>' -ForEach @(
        @{ Case = 'below ProgramData'; Top = @(@('S-1-5-32-545', 0x1200A9), @('S-1-5-32-545', 0x116)); Mid = @(@('S-1-5-32-545', 0x1200A9), @('S-1-5-32-545', 0x116)) }
        @{ Case = 'the root of the Windows volume'; Top = @(@('S-1-5-11', 0x4), @('S-1-5-32-545', 0x1200A9)); Mid = @(, @('S-1-5-32-545', 0x1200A9)) }
        @{ Case = 'the root of a data volume'; Top = @(, @('S-1-5-11', 0x1301BF)); Mid = @(, @('S-1-5-32-545', 0x1200A9)) }
    ) {
        (Swap @{ 'sw' = @($Top | ForEach-Object { Ace $_[0] $_[1] }); 'sw/Vendor' = @($Mid | ForEach-Object { Ace $_[0] $_[1] }) }).Count | Should -Be 0
    }
    It 'finds the directory above the installation that can be renamed' {
        # C:\Vendor with the Modify that folders in the root of a volume inherit, and a protected App in it.
        $r = Swap @{ 'sw' = @((Ace $script:Au 0x4)); 'sw/Vendor' = @((Ace $script:Au $script:Modify)) }
        $r.Count | Should -Be 1
        $r[0].File | Should -Be (Sub 'sw/Vendor')
        $r[0].Evidence | Should -Match 'S-1-5-11 -> Delete on the directory'
        $r[0].Evidence.Contains("holds=$(Sub 'sw/Vendor/App/svc.exe')") | Should -BeTrue
    }
    It 'is MEDIUM when no privileged process uses the code, HIGH when that is not known' {
        Grade (Swap @{ 'sw/Vendor' = $script:Full } @{})[0] | Should -Be 'MEDIUM Inferred'
        $r = Swap @{ 'sw/Vendor' = $script:Full } @{} $script:Cut
        Grade $r[0] | Should -Be 'HIGH Inferred'
        $r[0].Evidence | Should -Match 'loader-lookup=incomplete'
    }
    It 'is not added to a directory that takes new files, nor for directories without code' {
        $r = Swap @{ 'sw/Vendor' = $script:Full; 'sw/Vendor/App' = $script:Full }
        @($r | ForEach-Object { $_.RuleId } | Select-Object -Unique) | Should -Be 'install-dir.user-writable'
        (Run -Path 'sw/Vendor/App/docs' -Acl @{ 'sw/Vendor/App' = $script:Full }).Count | Should -Be 0
    }
    It 'says when the time budget ended before it' {
        $r = Swap @{ 'sw/Vendor' = $script:Full } -More { Mock Add-TcpkScanSkip { }; Mock Test-TcpkCheckBudgetExpired { @(Get-PSCallStack | ForEach-Object { $_.Command }) -contains 'Get-TcpkDirSwapFindings' } }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'acl.not-evaluated'
        $r[0].Evidence | Should -Match 'whether protected directories can be replaced as a whole, 1 of 1 \(time budget\)'
    }
    It 'names permissions above the installation that were not read' {
        $r = Swap @{ 'sw/Vendor' = 'DENY' }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'acl.not-evaluated'
        $r[0].Evidence.Contains("permissions of $(Sub 'sw/Vendor') (whether the directory below it can be replaced)") | Should -BeTrue
    }
}

Describe 'Test-TcpkProgramDataAcls below the first level' {
    BeforeAll {
        Put 'pd/Acme/logs/a.log'
        Put 'pd/Acme/logs/old/b.log'
        Pe 'pd/Acme/logs/tool/up.exe'
        Pe 'pd/Acme/bin/agent.exe'
        Put 'pd/Other/x.txt'
        Put 'Users/Public/Acme/share.txt'
        Pe 'Users/Public/Acme/run/app.exe'
        function Pd {
            param([hashtable]$Acl = @{}, [hashtable]$Loaders = @{}, [string]$HostToken = $script:Done, [scriptblock]$More = { }, [switch]$Public)
            $was = @($env:ProgramData, $env:SystemDrive)
            try {
                $env:ProgramData = Sub 'pd'
                $env:SystemDrive = Sub 'pd'
                if ($Public) {
                    $env:ProgramData = Sub 'nothing'
                    $env:SystemDrive = $script:Root
                }
                Run -Check 'Test-TcpkProgramDataAcls' -Arguments @{ NameLike = 'Acme' } -Acl $Acl -Loaders $Loaders -HostToken $HostToken -More $More
            } finally { $env:ProgramData = $was[0]; $env:SystemDrive = $was[1] }
        }
        $script:PdAll = @{}
        foreach ($p in 'pd/Acme', 'pd/Acme/logs', 'pd/Acme/logs/old', 'pd/Acme/logs/tool', 'pd/Acme/bin', 'pd/Other') { $script:PdAll[$p] = $script:PdStock }
    }
    It 'reports a writable directory below a protected one' {
        $r = Pd @{ 'pd/Acme/bin' = $script:Full } @{ 'agent.exe' = (Ctx) }
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'acl.programdata-user-writable HIGH Confirmed'
        $r[0].File | Should -Be (Sub 'pd/Acme/bin')
        $r[0].Evidence | Should -Match '^item=dir; .*loader=service:Acme:LocalSystem.*boundary=true'
    }
    It 'reports below a writable directory only what holds code' {
        $r = Pd @{ 'pd/Acme/logs' = $script:Full; 'pd/Acme/logs/old' = $script:Full; 'pd/Acme/logs/tool' = $script:Full }
        (@($r | ForEach-Object { "$($_.File) $(Grade $_)" } | Sort-Object) -join '|') | Should -Be "$(Sub 'pd/Acme/logs') LOW Confirmed|$(Sub 'pd/Acme/logs/tool') MEDIUM Confirmed"
    }
    It 'stays at INFO for the permissions Windows hands down, complete search or not' -ForEach @(@{ H = 'Done' }, @{ H = 'Cut' }) {
        $t = $script:Done
        if ($H -eq 'Cut') { $t = $script:Cut }
        $r = Pd $script:PdAll @{} $t
        $r.Count | Should -BeGreaterThan 0
        @($r | ForEach-Object { Grade $_ } | Select-Object -Unique) | Should -Be 'INFO Confirmed'
        foreach ($f in $r) { $f.Evidence | Should -Match 'acl=windows-default' }
    }
    It 'is HIGH for the same permissions when a service runs a program there' {
        $r = Pd $script:PdAll @{ 'agent.exe' = (Ctx) }
        $f = (Of $r 'pd/Acme/bin')[0]
        Grade $f | Should -Be 'HIGH Confirmed'
        $f.Evidence | Should -Match 'boundary=true; .*acl=windows-default'
        Grade (Of $r 'pd/Acme')[0] | Should -Be 'INFO Confirmed'
    }
    It 'does not take more than the default for the default' {
        Grade (Pd @{ 'pd/Acme' = @((Ace $script:Bu $script:Modify)) })[0] | Should -Be 'LOW Confirmed'
        Grade (Pd @{ 'pd/Acme' = @((Ace 'S-1-1-0' 0x116)) })[0] | Should -Be 'LOW Confirmed'
    }
    It 'reports a data directory below Users\Public as INFO and code there by who runs it' {
        $m = @((Ace 'S-1-5-4' 0x1301FF))
        $r = Pd @{ 'Users/Public/Acme' = $m; 'Users/Public/Acme/run' = $m } -Public
        $r.Count | Should -Be 2
        Grade (Of $r 'Users/Public/Acme')[0] | Should -Be 'INFO Confirmed'
        (Of $r 'Users/Public/Acme')[0].Evidence | Should -Match 'place=users-public'
        Grade (Of $r 'Users/Public/Acme/run')[0] | Should -Be 'MEDIUM Confirmed'
    }
    It 'goes on below a directory whose permissions it could not read' {
        $r = Pd @{ 'pd/Acme' = 'DENY'; 'pd/Acme/bin' = $script:Full }
        $r.Count | Should -Be 2
        $r[0].File | Should -Be (Sub 'pd/Acme/bin')
        $r[1].Evidence.Contains("permissions of $(Sub 'pd/Acme')") | Should -BeTrue
    }
    It 'names permissions it could not read' {
        $r = Pd @{ 'pd/Acme/bin' = 'DENY' }
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'acl.programdata-not-evaluated INFO Skipped'
        $r[0].Evidence.Contains("permissions of $(Sub 'pd/Acme/bin')") | Should -BeTrue
    }
    It 'names a directory that cannot be handled and goes on' {
        $r = Pd @{ 'pd/Acme/bin' = $script:Full; 'pd/Acme/logs/tool' = $script:Full } -More {
            Mock Get-TcpkAclFileUse { if ($Path -like '*agent.exe') { throw 'too long' }; [pscustomobject]@{ Path = $Path; Role = $Role; Sure = @(); Lead = @(); Refused = @(); HostToken = $script:TT.Host; Complete = $true } }
        }
        $r.Count | Should -Be 2
        $r[0].File | Should -Be (Sub 'pd/Acme/logs/tool')
        $r[1].Evidence.Contains("$(Sub 'pd/Acme/bin') (too long)") | Should -BeTrue
    }
    It 'says where the cap or the time budget ended it' {
        $r = Pd @{} -More { $script:TcpkProgramDataDirCap = 2; Mock Add-TcpkScanSkip { } }
        InModuleScope TCPK { $script:TcpkProgramDataDirCap = 2000 }
        $r.Count | Should -Be 1
        "$($r[0].RuleId) $(Grade $r[0])" | Should -Be 'acl.programdata-not-evaluated INFO Skipped'
        $r[0].Evidence | Should -Match 'directories below .*Acme after the first 2'
        $r = Pd @{} -More { Mock Test-TcpkCheckBudgetExpired { $true }; Mock Add-TcpkScanSkip { } }
        $r[0].Evidence | Should -Match 'Acme \(time budget\)'
    }
    It 'does not walk into a loop' -Skip:(-not $script:HasLink) {
        New-Item -ItemType SymbolicLink -Path (Sub 'pd/Acme/bin/loop') -Target (Sub 'pd/Acme') | Out-Null
        try { $r = Pd @{ 'pd/Acme/bin' = $script:Full; 'pd/Acme/bin/loop' = $script:Full } } finally { [IO.Directory]::Delete((Sub 'pd/Acme/bin/loop')) }
        $r.Count | Should -Be 1
        $r[0].File | Should -Be (Sub 'pd/Acme/bin')
    }
}

Describe 'The other walks' {
    It 'Test-TcpkMsiLaunchConditions does not follow a loop and says when it stops' -Skip:(-not $script:HasLink) {
        foreach ($i in 1..21) { Put "msi/p$i.msi" }
        New-Item -ItemType SymbolicLink -Path (Sub 'msi/loop') -Target (Sub 'msi') | Out-Null
        $r = Run -Check 'Test-TcpkMsiLaunchConditions' -Path 'msi'
        $cap = @($r | Where-Object { $_.RuleId -eq 'msi.launch-conditions.capped' })
        $cap.Count | Should -Be 1
        "$($cap[0].Severity) $($cap[0].Confidence)" | Should -Be 'INFO Skipped'
        $cap[0].Evidence | Should -Match '^1 of 21 packages'
        [IO.File]::Delete((Sub 'msi/p21.msi'))
        @(Run -Check 'Test-TcpkMsiLaunchConditions' -Path 'msi' | Where-Object { $_.RuleId -eq 'msi.launch-conditions.capped' }).Count | Should -Be 0
    }
    It 'Test-TcpkMsiLaunchConditions: <Case>' -ForEach @(
        @{ Case = 'a package that cannot be opened was not read'; Tables = $null; Want = 'msi.launch-conditions.unread INFO Skipped' }
        @{ Case = 'a package without the table declares no conditions'; Tables = @{}; Want = 'msi.launch-conditions-absent LOW Confirmed' }
        @{ Case = 'an empty table declares no conditions'; Tables = @{ LaunchCondition = @() }; Want = 'msi.launch-conditions-absent LOW Confirmed' }
        @{ Case = 'conditions without a Windows version'; Tables = @{ LaunchCondition = @('Privileged') }; Want = 'msi.launch-condition-no-platform-floor INFO Confirmed' }
        @{ Case = 'a Windows version'; Tables = @{ LaunchCondition = @('Privileged', 'VersionNT >= 603') }; Want = '' }
    ) {
        Put 'one/setup.msi'
        $r = InModuleScope TCPK -Parameters @{ tTables = $Tables; tPath = (Sub 'one') } {
            param($tTables, $tPath)
            # The objects of Windows Installer: a query on a table that is not there throws.
            $script:TT = @{ Tables = $tTables }
            $db = [pscustomobject]@{}
            $db | Add-Member ScriptMethod OpenView {
                param($Sql)
                $rows = [System.Collections.Queue]::new()
                $name = [regex]::Match($Sql, 'FROM `(\w+)`').Groups[1].Value
                $asked = [regex]::Match($Sql, "= '(\w+)'").Groups[1].Value
                if ($name -eq '_Tables') { if ($script:TT.Tables.ContainsKey($asked)) { $rows.Enqueue($asked) } }
                elseif ($script:TT.Tables.ContainsKey($name)) { foreach ($x in $script:TT.Tables[$name]) { $rows.Enqueue($x) } }
                else { throw 'OpenView,Sql' }
                $v = [pscustomobject]@{ Rows = $rows }
                $v | Add-Member ScriptMethod Execute { }
                $v | Add-Member ScriptMethod Fetch { if ($this.Rows.Count) { $o = [pscustomobject]@{ Text = $this.Rows.Dequeue() }; $o | Add-Member ScriptMethod StringData { $this.Text }; $o } }
                $v
            }
            $com = [pscustomobject]@{ Db = $db }
            $com | Add-Member ScriptMethod OpenDatabase { if ($null -eq $script:TT.Tables) { throw 'OpenDatabase,DatabasePath,OpenMode' }; $this.Db }
            $script:TT.Com = $com
            # New-Object has no -ComObject off Windows, so it cannot be mocked there.
            function New-Object {
                [CmdletBinding()] param([Parameter(Position = 0)]$TypeName, [string]$ComObject)
                if ($ComObject) { return $script:TT.Com }
                return , (Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName)
            }
            Mock Assert-TcpkWindows { $true }
            @(Test-TcpkMsiLaunchConditions -Path $tPath)
        }
        (@($r | Where-Object { $_ } | ForEach-Object { "$($_.RuleId) $(Grade $_)" }) -join '|') | Should -Be $Want
    }
    It 'Get-TcpkPrivilegedImages stops at the time budget and reports the lists as partial' {
        $r = InModuleScope TCPK {
            $c = New-Object 'System.Collections.Generic.List[object]'
            $c.Add((New-TcpkLoaderContext -Kind 'service' -Name 'A' -Account 'LocalSystem' -Class 'system'))
            $script:TT = @{ Map = @{ 'c:\acme\a.exe' = $c; 'c:\acme\b.exe' = $c }; Asked = 0; Limit = 1 }
            Mock Get-TcpkLoaderHostIndex { [pscustomobject]@{ Services = 'evaluated'; Tasks = 'evaluated'; Map = $script:TT.Map } }
            Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = 'local' } }
            Mock Test-TcpkImageFileExists { $true }
            Mock Add-TcpkScanSkip { }
            Mock Test-TcpkCheckBudgetExpired { $script:TT.Asked++; $script:TT.Asked -gt $script:TT.Limit }
            Get-TcpkPrivilegedImages
            $script:TT.Limit = 99
            Get-TcpkPrivilegedImages
        }
        $r[0].Images.Count | Should -Be 1
        $r[0].HostToken | Should -Be 'services:partial,tasks:partial'
        $r[1].Images.Count | Should -Be 2
        $r[1].HostToken | Should -Be 'services:evaluated,tasks:evaluated'
    }
    It 'none of these files recurses with Get-ChildItem' {
        $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        foreach ($n in 'Public/OsIntegration/Test-TcpkInstallDirAcl', 'Public/OsIntegration/Test-TcpkFolderAcls', 'Public/OsIntegration/Test-TcpkProgramDataAcls', 'Public/OsIntegration/Test-TcpkMsiLaunchConditions', 'Private/_PrivilegedImage', 'Private/_TreeAcl', 'Private/_DirSwap') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $base "$n.ps1"), [ref]$null, [ref]$null)
            $hit = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] -and $a.GetCommandName() -eq 'Get-ChildItem' -and $a.Extent.Text -match '-Recurse' }, $true))
            $hit.Count | Should -Be 0 -Because $n
        }
    }
    It 'an audit forgets the commands of the audit before it' {
        $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        [IO.File]::ReadAllText((Join-Path $base 'Public/Invoke-TcpkAudit.ps1')) | Should -Match '(?m)^\s+Clear-TcpkJavaLaunchCache\b'
    }
}
