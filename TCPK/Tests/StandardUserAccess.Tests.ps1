#requires -Version 5.1
# One answer to "what can a standard user write here", whichever check asks.
#
# Each case is a pair of security descriptors (a file and the directory it is in) and the answers
# Windows gives. It is fed to every path a check uses to reach an answer, so two checks cannot
# disagree about the same ACL:
#   replace     the file exists: can a standard user change what it holds, by overwriting it or by
#               removing it and creating another under its name
#   write       the file exists: can it be overwritten through its own ACL
#   create      the file is missing, its directory exists
#   create-dir  the directory is missing too, its parent exists
# The checks run for real on a directory tree in the temp folder. Stand-ins: Get-Acl, the flags of
# the volume, the registry, the lists of services and processes, what a check reads out of a PE, and
# off Windows the SDDL parser of .NET, which exists there only.

BeforeDiscovery {
    $script:Du = 'S-1-5-21-1111111111-2222222222-3333333333-513'
    $cond = '(@User.clearance=="high")'
    # F, D: SDDL of the file and of the directory. Not given: read and execute for standard users.
    # 'DENY': the read is refused. Vol: flags of the volume, not given: NTFS, writable.
    # Replace, Write, Create, CreateDir: yes, no or unread.
    # Not given: no. A case with D only leaves Write at 'no', a case with F only leaves the rest.
    $script:Cases = @(
        @{ Case = 'standard users may read' }

        # One object, one right.
        @{ Case = 'WriteData on the file for Users'; F = 'O:BAG:SYD:(A;;0x2;;;BU)'; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'WriteDAC on the file for Authenticated Users'; F = 'O:BAG:SYD:(A;;WD;;;AU)'; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'WriteOwner on the file for Domain Users'; F = "O:BAG:SYD:(A;;WO;;;$($script:Du))"; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'GENERIC_WRITE on the file for Everyone'; F = 'O:BAG:SYD:(A;;GW;;;WD)'; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'AppendData and WriteAttributes on the file'; F = 'O:BAG:SYD:(A;;0x1201ad;;;BU)' }
        @{ Case = 'DELETE alone on the file'; F = 'O:BAG:SYD:(A;;SD;;;BU)' }
        @{ Case = 'Modify on the file for Remote Desktop Users'; F = 'O:BAG:SYD:(A;;0x1301bf;;;S-1-5-32-555)' }
        @{ Case = 'AddFile on the directory for Users'; D = 'O:BAG:SYD:(A;;0x2;;;BU)'; Create = 'yes' }
        @{ Case = 'AddFile on the directory for Guests'; D = 'O:BAG:SYD:(A;;0x2;;;S-1-5-32-546)'; Create = 'yes' }
        @{ Case = 'AddSubdirectory on the directory'; D = 'O:BAG:SYD:(A;;LC;;;AU)'; CreateDir = 'yes' }
        @{ Case = 'Modify on the directory'; D = 'O:BAG:SYD:(A;;0x1301bf;;;BU)'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'WriteDAC on the directory'; D = 'O:BAG:SYD:(A;;WD;;;BU)'; Replace = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'GENERIC_ALL on the directory'; D = 'O:BAG:SYD:(A;;GA;;;BU)'; Replace = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'DeleteChild alone on the directory'; D = 'O:BAG:SYD:(A;;0x40;;;BU)' }
        @{ Case = 'an inherit-only Modify on the directory'; D = 'O:BAG:SYD:(A;OICIIO;0x1301bf;;;BU)' }

        # Two rights that one person has to hold.
        @{ Case = 'AddFile and DeleteChild for one group'; D = 'O:BAG:SYD:(A;;0x42;;;BU)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Users, DeleteChild for Authenticated Users'; D = 'O:BAG:SYD:(A;;0x2;;;BU)(A;;0x40;;;AU)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Domain Users, DeleteChild for Users'; D = "O:BAG:SYD:(A;;0x2;;;$($script:Du))(A;;0x40;;;BU)"; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Guests, DeleteChild for Users'; D = 'O:BAG:SYD:(A;;0x2;;;S-1-5-32-546)(A;;0x40;;;BU)'; Create = 'yes' }
        @{ Case = 'AddFile for Guests, DeleteChild for Everyone'; D = 'O:BAG:SYD:(A;;0x2;;;S-1-5-32-546)(A;;0x40;;;WD)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for ANONYMOUS, DeleteChild for Everyone'; D = 'O:BAG:SYD:(A;;0x2;;;S-1-5-7)(A;;0x40;;;WD)'; Create = 'yes' }
        @{ Case = 'AddFile, and DELETE on the file, for one group'; D = 'O:BAG:SYD:(A;;0x2;;;BU)'; F = 'O:BAG:SYD:(A;;SD;;;BU)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Users, DELETE on the file for Everyone'; D = 'O:BAG:SYD:(A;;0x2;;;BU)'; F = 'O:BAG:SYD:(A;;SD;;;WD)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Domain Users, DELETE on the file for Users'; D = "O:BAG:SYD:(A;;0x2;;;$($script:Du))"; F = 'O:BAG:SYD:(A;;SD;;;BU)'; Replace = 'yes'; Create = 'yes' }
        @{ Case = 'AddFile for Guests, DELETE on the file for Users'; D = 'O:BAG:SYD:(A;;0x2;;;S-1-5-32-546)'; F = 'O:BAG:SYD:(A;;SD;;;BU)'; Create = 'yes' }

        # Denies.
        @{ Case = 'WriteData for Users, denied to Everyone'; F = 'O:BAG:SYD:(D;;0x2;;;WD)(A;;0x2;;;BU)' }
        @{ Case = 'WriteData for Users, denied to Domain Users'; F = "O:BAG:SYD:(D;;0x2;;;$($script:Du))(A;;0x2;;;BU)"; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'WriteData for Users, GENERIC_WRITE denied'; F = 'O:BAG:SYD:(D;;GW;;;BU)(A;;0x2;;;BU)' }
        @{ Case = 'AddFile for Domain Users, denied to the same'; D = "O:BAG:SYD:(D;;0x2;;;$($script:Du))(A;;0x2;;;$($script:Du))" }
        @{ Case = 'AddFile and DeleteChild, DeleteChild denied to Everyone'; D = 'O:BAG:SYD:(D;;0x40;;;WD)(A;;0x42;;;BU)'; Create = 'yes' }
        @{ Case = 'AddFile for Users but denied to Domain Users, who hold DeleteChild'
            D = "O:BAG:SYD:(D;;0x2;;;$($script:Du))(A;;0x40;;;$($script:Du))(A;;0x2;;;BU)"; Create = 'yes' }
        @{ Case = 'an inherit-only deny beside AddFile'; D = 'O:BAG:SYD:(D;OICIIO;0x2;;;WD)(A;;0x2;;;BU)'; Create = 'yes' }

        # A NULL DACL grants everything; an empty one grants nothing. Get-Acl writes the first form.
        @{ Case = 'a NULL DACL on the file, no D: section'; F = 'O:BAG:SY'; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'a NULL DACL on the file, NO_ACCESS_CONTROL'; F = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'a NULL DACL on the directory, no D: section'
            D = "O:$($script:Du)G:S-1-5-18"; Replace = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'a NULL DACL on the directory, NO_ACCESS_CONTROL'; D = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Replace = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'an empty DACL on both'; F = 'O:BAG:SYD:'; D = 'O:BAG:SYD:P' }

        # A file system without ACLs has a NULL DACL for everything. Nobody writes to a read-only
        # volume. An ACL that is stored on the volume says what the product set, read-only or not.
        @{ Case = 'FAT'; F = 'O:WDG:WD'; D = 'O:WDG:WD'; Vol = 0x6; Replace = 'yes'; Write = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'a mounted ISO image'; F = 'O:WDG:WD'; D = 'O:WDG:WD'; Vol = 0x1080001 }
        @{ Case = 'a file system without ACLs whose volume flags were not read'; F = 'O:WDG:WD'; D = 'O:WDG:WD'; Vol = -1; Replace = 'yes'; Write = 'yes'; Create = 'yes'; CreateDir = 'yes' }
        @{ Case = 'a NULL DACL stored on a read-only NTFS volume'; F = 'O:BAG:SY'; Vol = 0x3e706ff -bor 0x80000; Replace = 'yes'; Write = 'yes' }
        @{ Case = 'an ACL on a read-only NTFS volume'; F = 'O:BAG:SYD:(A;;0x2;;;BU)'; Vol = 0x3e706ff -bor 0x80000; Replace = 'yes'; Write = 'yes' }

        # Not read is neither clean nor open.
        @{ Case = 'a file whose ACL is refused'; F = 'DENY'; Replace = 'unread'; Write = 'unread' }
        @{ Case = 'a file whose ACL has no text'; F = ''; Replace = 'unread'; Write = 'unread' }
        @{ Case = 'a file whose ACL text does not parse'; F = 'O:BAG:SYD:(A;;'; Replace = 'unread'; Write = 'unread' }
        @{ Case = 'a file whose ACL text is no descriptor'; F = 'not-an-sddl'; Replace = 'unread'; Write = 'unread' }
        @{ Case = 'a directory whose ACL is refused'; D = 'DENY'; Replace = 'unread'; Create = 'unread'; CreateDir = 'unread' }
        @{ Case = 'a directory whose ACL has no text'; D = ''; Replace = 'unread'; Create = 'unread'; CreateDir = 'unread' }
        @{ Case = 'a directory whose ACL text does not parse'; D = 'O:BAG:SYD:(A;;'; Replace = 'unread'; Create = 'unread'; CreateDir = 'unread' }
        @{ Case = 'an unread directory of a file Users can overwrite'; F = 'O:BAG:SYD:(A;;0x2;;;BU)'; D = 'DENY'; Replace = 'yes'; Write = 'yes'; Create = 'unread'; CreateDir = 'unread' }
        @{ Case = 'an unread file that can be replaced through its directory'; F = 'DENY'; D = 'O:BAG:SYD:(A;;0x42;;;BU)'; Replace = 'yes'; Write = 'unread'; Create = 'yes' }

        # An AppContainer needs the access granted to the user as well, and no other token holds
        # these SIDs.
        @{ Case = 'Modify for the application package groups on both'
            F = 'O:BAG:SYD:(A;;0x1301bf;;;S-1-15-2-1)'; D = 'O:BAG:SYD:(A;;FA;;;S-1-15-2-1)(A;;FA;;;S-1-15-2-2)' }
        @{ Case = 'AddFile for Users, DeleteChild for an application package group'; D = 'O:BAG:SYD:(A;;0x2;;;BU)(A;;0x40;;;S-1-15-2-1)'; Create = 'yes' }

        # Whether a condition holds is not measured: it does not grant, and it may deny.
        @{ Case = 'a conditional allow on both'; F = "O:BAG:SYD:(XA;;0x1301bf;;;BU;$cond)"; D = "O:BAG:SYD:(XA;;FA;;;BU;$cond)" }
        @{ Case = 'a conditional deny beside an allow, on both'
            F = "O:BAG:SYD:(XD;;0x2;;;WD;$cond)(A;;0x2;;;BU)"; D = "O:BAG:SYD:(XD;;0x46;;;WD;$cond)(A;;0x46;;;BU)" }
    )
    foreach ($c in $script:Cases) {
        foreach ($k in 'Replace', 'Write', 'Create', 'CreateDir') { if (-not $c.ContainsKey($k)) { $c[$k] = 'no' } }
        foreach ($k in 'F', 'D') { if (-not $c.ContainsKey($k)) { $c[$k] = 'O:BAG:SYD:(A;;FA;;;BA)(A;;0x1200a9;;;BU)' } }
        if (-not $c.ContainsKey('Vol')) { $c.Vol = 0x3e706ff }
    }
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-sua-' + [guid]::NewGuid().ToString('N'))
    $script:App = Join-Path $script:Root 'app'
    New-Item -ItemType Directory -Path (Join-Path $script:App 'resources') -Force | Out-Null
    foreach ($n in 'here.dll', 'here.bat', 'here.sys', 'resources/app.asar') { [IO.File]::WriteAllText((Join-Path $script:App $n), 'x') }
    New-Item -ItemType Directory -Path (Join-Path $script:Root 'java') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $script:App 'here.exe.config'), '<configuration/>')

    # Text -> an object with the DiscretionaryAcl of RawSecurityDescriptor.
    $script:FakeSd = {
        param([string]$Text)
        $sids = @{ WD = 'S-1-1-0'; AU = 'S-1-5-11'; BU = 'S-1-5-32-545'; BA = 'S-1-5-32-544'; SY = 'S-1-5-18' }
        $bits = @{ GA = 0x10000000; GW = 0x40000000; FA = 0x1F01FF; KA = 0xF003F; LC = 4; SD = 0x10000; WD = 0x40000; WO = 0x80000 }
        $ace = '\((?<t>X?[AD]);(?<f>[A-Z]*);(?<r>[^;]*);;;(?<s>[^;)]+)(?:;\([^)]*\))?\)'
        if ($Text -notmatch "^(O:[-\w]+?)?(G:[-\w]+?)?D:[A-Z]*($ace)*$") { throw "stand-in parser: '$Text'" }
        # Not a list: like the RawAcl of .NET, an empty one must still be an object.
        $aces = New-Object 'System.Collections.Generic.Queue[object]'
        foreach ($m in [regex]::Matches($Text, $ace)) {
            $r = $m.Groups['r'].Value
            if ($r -like '0x*') { $mask = [Convert]::ToInt32($r, 16) } else { $mask = $bits[$r] }
            $sid = $m.Groups['s'].Value
            if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
            $flags = 0
            if ($m.Groups['f'].Value -match '^(..)*OI') { $flags = $flags -bor 1 }
            if ($m.Groups['f'].Value -match '^(..)*CI') { $flags = $flags -bor 2 }
            if ($m.Groups['f'].Value -match '^(..)*IO') { $flags = $flags -bor 8 }
            $type = 'AccessAllowed'
            if ($m.Groups['t'].Value -like '*D') { $type = 'AccessDenied' }
            if ($m.Groups['t'].Value -like 'X*') { $type = $type + 'Callback' }
            $aces.Enqueue([pscustomobject]@{ AceType = $type; AceFlags = $flags; AccessMask = $mask; SecurityIdentifier = [pscustomobject]@{ Value = $sid } })
        }
        [pscustomobject]@{ DiscretionaryAcl = $aces }
    }

    # One COM class of the application, whose server is $script:TT.Dll.
    $script:ComClass = {
        Mock Test-TcpkDllResolveOs64 { $true }
        Mock Get-TcpkComClassIndex { [pscustomobject]@{ Views = @('64'); HKLM = @{ '64' = $null }; HKCU = @{ '64' = $null }; Unread = @() } }
        Mock Get-TcpkComActivations { [ordered]@{} }
        Mock Find-TcpkComClassIds { [pscustomobject]@{ Ids = @('{11111111-2222-3333-4444-555555555555}'); Unread = @() } }
        Mock Get-TcpkComClass {
            $k = "HKLM\SOFTWARE\Classes\CLSID\$Clsid"
            $t = [pscustomobject]@{ Raw = 'x'; Kind = 'String'; Path = $script:TT.Dll; Arguments = ''; Status = 'resolved'; IsBare = $false; ExpansionUnverified = $false; Detail = '' }
            $s = [pscustomobject]@{ Source = 'default'; Key = "$k\InprocServer32"; Raw = 'x'; Kind = 'String'; Managed = $false; StrongNamed = $false; Target = $t; SubKey = 'InprocServer32'; Views = @('64'); AppId = '' }
            [pscustomobject]@{ Clsid = $Clsid; Key = $k; Views = @('64'); SubKeys = @{ '64' = @('InprocServer32') }; AppIds = @{}; Servers = @($s); Unread = @() }
        }
        Mock Get-TcpkServiceDllRemoteLink { $null }
    }

    # Runs $Block in the module with Get-Acl answering F for a file and D for anything else.
    function Invoke-Sua {
        param([string]$F, [string]$D, [int]$Vol = 0x3e706ff, [hashtable]$Data = @{}, [Parameter(Mandatory)][scriptblock]$Block)
        $fx = @{ F = $F; D = $D; Vol = $Vol; Root = $script:Root; App = $script:App; Data = $Data; Fake = $script:FakeSd; Com = [scriptblock]::Create($script:ComClass.ToString()); OnWin = ([IO.Path]::DirectorySeparatorChar -eq '\') }
        InModuleScope TCPK -Parameters @{ tFx = $fx; tReal = $script:CanSddl; tBlock = $Block } {
            param($tFx, $tReal, $tBlock)
            $script:TT = $tFx
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                function script:Get-Acl { [CmdletBinding()] param([string]$LiteralPath, [string]$Path) }
            }
            Mock Get-Acl {
                $sd = $script:TT.D
                if ("$LiteralPath" -match '\.(dll|bat|sys|asar|config)$') { $sd = $script:TT.F }
                if ($sd -eq 'DENY') { throw 'Attempted to perform an unauthorized operation.' }
                [pscustomobject]@{ Sddl = $sd }
            }
            Mock Read-TcpkVolumeFlags { $script:TT.Vol }
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOnWindows { $true }
            if (-not $tReal) {
                # A function, not a Mock: a Mock would have to pass every other New-Object through.
                function script:New-Object {
                    param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                    if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return (& $script:TT.Fake "$($ArgumentList[0])") }
                    Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
                }
            }
            try { & ([scriptblock]::Create($tBlock.ToString())) }
            finally { if (-not $tReal) { Remove-Item -LiteralPath 'function:New-Object' -ErrorAction SilentlyContinue } }
        }
    }

    # Every path to an answer, as 'question|path' -> yes, no or unread. A path that has no way to
    # say "unread" and stays silent instead is marked with '*' and answers no.
    $script:Ask = {
        $ans = [ordered]@{}
        $say = { param($Yes, $Ok) if ($Yes) { 'yes' } elseif ($Ok) { 'no' } else { 'unread' } }
        $sep = [IO.Path]::DirectorySeparatorChar
        $app = $script:TT.App
        $here = "$app${sep}here.dll"
        $gone = "$app${sep}gone.dll"
        $deep = "$app${sep}nodir${sep}gone.dll"
        $three = @(@('replace', $here), @('create', $gone), @('createdir', $deep))
        $has = { param($Found, [string]$Rule, [string]$Text) @($Found | Where-Object { $_.RuleId -match $Rule -and $_.Evidence -match $Text }).Count }

        # The shared helpers.
        $r = Get-TcpkItemWriteGrants -Path $here
        $ans['write|Get-TcpkItemWriteGrants'] = & $say $r.Grants.Count $r.Ok
        $r = Get-TcpkItemWriteGrants -Path $app -Directory
        $ans['create|Get-TcpkItemWriteGrants -Directory'] = & $say $r.Grants.Count $r.Ok
        $r = Get-TcpkPlantGrants -Path $gone
        $ans['create|Get-TcpkPlantGrants'] = & $say $r.Grants.Count $r.Ok
        $r = Get-TcpkPlantGrants -Path $deep
        $ans['createdir|Get-TcpkPlantGrants'] = & $say $r.Grants.Count $r.Ok
        # The DLL search order resolver.
        $script:TcpkDllAclCache = @{}
        $r = Get-TcpkDllLoadDirWritable -Dir $app
        $ans['create|DLL resolver'] = & $say $r.Writable $r.Evaluated
        $script:TcpkDllAclCache = @{}
        # The machine PATH as the loader searches it.
        Mock Get-TcpkMachinePathDirs { $script:TT.App; "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)nodir" }
        $script:TcpkMachinePathPlantCache = $null
        $r = @(Get-TcpkMachinePathPlantDirs)
        $gaps = @(Get-TcpkMachinePathGaps | Where-Object { $_.Why -eq 'acl' })
        $script:TcpkMachinePathPlantCache = $null
        $ans['create|loader PATH'] = & $say @($r | Where-Object { $_.Exists }).Count (-not @($gaps | Where-Object { $_.Dir -notlike '*nodir' }).Count)
        $ans['createdir|loader PATH'] = & $say @($r | Where-Object { -not $_.Exists }).Count (-not @($gaps | Where-Object { $_.Dir -like '*nodir' }).Count)

        # Files and directories on their own: the install directory, any folder, ProgramData, PATH.
        # Who runs the files is not the question here.
        Mock Get-TcpkAclFileUse { [pscustomobject]@{ Path = $Path; Role = $Role; Sure = @(); Lead = @(); Refused = @(); HostToken = 'services:evaluated'; Complete = $true } }
        foreach ($x in @(@('Test-TcpkInstallDirAcl', 'install directory'), @('Test-TcpkFolderAcls', 'folder'))) {
            $r = @(& $x[0] -Path $here)
            $ans["write|$($x[1])"] = & $say (& $has $r '' '^item=file;') (-not (& $has $r '^acl\.not-evaluated$' 'permissions of [^;]*here\.dll(;|$)'))
            $ans["create|$($x[1])"] = & $say (& $has $r '' '^item=dir;') (-not (& $has $r '^acl\.not-evaluated$' 'permissions of [^;]*app(;|$)'))
        }
        $env1 = @($env:ProgramData, $env:SystemDrive, $env:USERPROFILE, $env:OS)
        try {
            $env:ProgramData = $script:TT.Root; $env:SystemDrive = $script:TT.Root
            $r = @(Test-TcpkProgramDataAcls -NameLike 'app')
        } finally { $env:ProgramData = $env1[0]; $env:SystemDrive = $env1[1] }
        $ans['create|ProgramData'] = & $say (& $has $r '' '^item=dir;') (-not (& $has $r '^acl\.programdata-not-evaluated$' 'permissions of [^;]*app(;|$)'))
        Mock Get-TcpkPathVariable { if ($Target -eq 'Machine') { "$($script:TT.App);$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)nodir" } }
        $r = @(Test-TcpkWritablePath -Path $app)
        $ans['create|PATH'] = & $say (& $has $r '^path\.writable-entry$' '^system PATH; (?!missing)') (-not (& $has $r '^path\.not-evaluated$' 'app \(system PATH'))
        $ans['createdir|PATH'] = & $say (& $has $r '^path\.writable-entry$' '^system PATH; missing;') (-not (& $has $r '^path\.not-evaluated$' 'nodir \(system PATH'))

        # A DLL in a running process.
        Mock Get-TcpkProcess { [pscustomobject]@{ Name = 'acme'; Id = 7; MainModule = $null; Modules = @([pscustomobject]@{ FileName = $script:TT.Dll }) } }
        $script:TT.Dll = $here
        $r = @(Test-TcpkLoadedModulePaths -ProcessId 7)
        if ($r.Count -ne 1) { throw "the loaded DLL has $($r.Count) findings" }
        foreach ($x in @(@('write', 'file'), @('create', 'directory'))) {
            $no = $(if ($r[0].RuleId -eq 'loaded.acl-unreadable') { $r[0].Evidence -notmatch "here\.dll \([a-z, ]*$($x[1])" } else { $r[0].Evidence -notmatch "$($x[1].Substring(0, 3))[a-z]*-writable=not-read" })
            $ans["$($x[0])|loaded DLL"] = & $say ($r[0].Evidence -match "$($x[1].Substring(0, 3))[a-z]*-writable=True") $no
        }

        # Uninstall commands and PowerShell profiles.
        Mock Get-TcpkPwshProfileSlots { [pscustomobject]@{ Scope = 'test'; Path = $script:TT.Dll; HostDir = '' } }
        Mock Get-TcpkPwshProfileRefs { }
        Mock Get-TcpkUninstallEntries {
            [pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\x'; Id = 'x'; DisplayName = 'Acme'; InstallLocation = ''; Error = ''
                Commands = [ordered]@{ UninstallString = "rundll32.exe `"$($script:TT.Dll)`",Remove" } }
        }
        foreach ($x in $three) {
            $script:TT.Dll = $x[1]
            $r = Get-TcpkStartedFileRisk -Path $x[1]
            $ans["$($x[0])|started file"] = & $say $r.State (-not $r.Unread)
            $r = @(Test-TcpkPwshProfileAcl)
            $ans["$($x[0])|PowerShell profile"] = & $say (& $has $r '-writable$' '') (-not (& $has $r 'acl-unreadable$' ''))
            $r = @(Test-TcpkUninstallStringHijack)
            $ans["$($x[0])|uninstall DLL"] = & $say (& $has $r 'dll-writable$' '') (-not (& $has $r 'acl-unreadable$' ''))
        }

        # Kernel drivers.
        Mock Read-TcpkPe { [pscustomobject]@{ Imports = @('ntoskrnl.exe') } }
        Mock Get-TcpkPeInfo { [pscustomobject]@{ Subsystem = 'Native' } }
        $script:TT.Gci = Get-Command Get-ChildItem -CommandType Cmdlet
        Mock Get-ChildItem { if ("$Path" -notlike 'HKLM:*') { & $script:TT.Gci @PesterBoundParameters } }
        $r = @(Test-TcpkVendorDriverAcl -Path $app)
        if (-not (& $has $r 'kernel-pe-confirmed$' '')) { throw 'the driver was not examined' }
        $ans['replace|driver'] = & $say (& $has $r 'sys-(file|folder)-dacl-writable$' '') (-not (& $has $r 'dacl-unreadable$' ''))

        # COM servers.
        & $script:TT.Com
        if (-not $script:TT.OnWin) {
            # The real one compares with '\', so it answers $false for every path off Windows.
            Mock Test-TcpkPathUnderTarget { "$Value".Trim('"').StartsWith("$InstallDir/") }
        }
        Mock Read-TcpkRegKeySddl { [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = '64'; Sddl = 'D:(A;;KA;;;BA)'; Error = '' } }
        foreach ($x in $three) {
            $script:TT.Dll = $x[1]
            $r = @(Test-TcpkComHijack -Path $app)
            $ans["$($x[0])|COM server"] = & $say (& $has $r '^comhijack\.server-(writable|missing-plantable)$' '') (-not (& $has $r '^comhijack\.(unread|server-missing)$' 'ACL'))
        }

        # JVM agents named by a launch option.
        Mock Test-TcpkIsWindows { $true }
        Mock Test-TcpkDllResolveOs64 { $true }
        Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $false; Drives = @{}; Error = 'none' } }
        Mock Get-TcpkCimSafe { }
        $folder = [pscustomobject]@{}
        foreach ($n in 'GetTasks', 'GetFolders', 'Connect') { $folder | Add-Member -MemberType ScriptMethod -Name $n -Value { param($f) @() } }
        $folder | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($f) $this }
        $script:TT.Tasks = $folder
        Mock New-TcpkTaskSchedulerClient { $script:TT.Tasks }
        Mock Test-TcpkTaskListFiltered { $false }
        Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
        Mock Get-TcpkMachinePathPlantDirs { }
        Mock Get-TcpkMachinePathGaps { }
        Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = ($Key -like '*\Session Manager\Environment'); Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' } }
        $clear = { Clear-TcpkLoaderContextCache -IncludeHost; Clear-TcpkLoaderEnvCache; Clear-TcpkJavaLaunchCache }
        $java = "$($script:TT.Root)${sep}java"
        foreach ($x in @(@('write', $here), $three[1], $three[2])) {
            [IO.File]::WriteAllText("$java${sep}acme.vmoptions", "-agentpath:$($x[1])")
            try { $env:OS = 'Windows_NT'; & $clear; $r = @(Test-TcpkJavaNativeLoad -Path $java) } finally { $env:OS = $env1[3]; & $clear }
            $ans["$($x[0])|JVM agent"] = & $say (& $has $r '^jni\.agent-plantable$' '') (-not (& $has $r '^jni\.load-path-unevaluated$' 'could not have their ACL read'))
        }

        # Persistence load points and AppInit_DLLs.
        foreach ($x in $three) {
            $r = Get-TcpkLoadTargetGrants -Target ([pscustomobject]@{ Status = 'resolved'; Path = $x[1] })
            $ans["$($x[0])|load point"] = & $say $r.How $r.AclOk
        }

        # Electron: the archive, and the directory it is in.
        $r = @(Get-TcpkElectronCodeGrants -AppDir $app)
        $ans['replace|Electron archive*'] = & $say @($r | Where-Object { $_.Kind -eq 'asar' }).Count $true
        $ans['create|Electron directory*'] = & $say @($r | Where-Object { $_.Kind -eq 'dir' }).Count $true

        # Service images. A script, because a file added beside it loads nowhere: a finding for
        # one that exists means that the script itself can be replaced.
        Mock Get-TcpkPrivilegedImages {
            [pscustomobject]@{ HostToken = 'services:evaluated,tasks:evaluated'; Images = @([pscustomobject]@{
                Image = $script:TT.Image; Exists = [System.IO.File]::Exists($script:TT.Image); UnderTarget = $true
                Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system') }) }
        }
        foreach ($x in @(@('replace', 'here.bat'), @('create', 'gone.bat'), @('createdir', "nodir${sep}gone.bat"))) {
            $script:TT.Image = "$app$sep$($x[1])"
            $ans["$($x[0])|service image*"] = & $say @(Test-TcpkServiceBinaryAcl -Path $app).Count $true
        }

        # The next two compare and cut paths at '\', and the second takes drive-letter paths only.
        # Off Windows the tree gets such paths, which Get-TcpkPlantGrants has to turn back.
        if (-not $script:TT.OnWin) {
            $script:TT.Pg = ${function:Get-TcpkPlantGrants}
            Mock Get-TcpkPlantGrants { & $script:TT.Pg -Path ($Path -replace '^C:', '' -replace '\\', '/') }
        }

        # DLLs that registry load points of the application name.
        $script:TT.Gi = Get-Command Get-Item -CommandType Cmdlet
        Mock Get-Item {
            if ("$LiteralPath" -notlike 'HK*') { return (& $script:TT.Gi @PesterBoundParameters) }
            if ("$LiteralPath" -notlike '*RuntimeExceptionHelperModules') { throw 'no such key' }
            [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { $script:TT.Dll } -PassThru
        }
        foreach ($x in $three) {
            $script:TT.Dll = $app + $x[1].Substring($app.Length).Replace('/', '\')
            $r = @(Test-TcpkRegistryLoadPoints -Path $app)
            if (-not (& $has $r '^loadpoint\.app-registered$' 'wer|faulting')) { throw 'the load point was not examined' }
            # 'plant' adds a file beside the DLL and leaves the DLL as it is.
            $ans["$($x[0])|registry load point"] = & $say (& $has $r '^loadpoint\.writable$' '^(?!.*how=plant)') (-not (& $has $r '^loadpoint\.acl-unreadable$' ''))
        }

        # Service DLLs.
        Mock Test-TcpkDllResolveOs64 { $true }
        Mock Get-TcpkServiceDllScopeRoot { '' }
        Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3' } } }
        Mock Get-TcpkServiceDllLinkTarget { '' }
        Mock Get-TcpkServiceDllFileState { if ($Path -like '*here.dll') { 'file' } else { 'missing' } }
        Mock Read-TcpkRegKeySddl { [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = '64'; Sddl = 'D:(A;;KA;;;BA)'; Error = '' } }
        Mock Read-TcpkRegKeyRaw {
            $o = [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; Display = $Key; View = '64'; Values = @(); SubKeyNames = @('Acme'); Error = '' }
            if ($Key -like '*\Parameters') {
                $o.SubKeyNames = @()
                $o.Values = @([pscustomobject]@{ Name = 'ServiceDll'; Kind = 'String'; Value = $script:TT.Dll })
            } elseif ($Key -like '*\Acme') {
                $o.SubKeyNames = @('Parameters')
                $o.Values = @(
                    [pscustomobject]@{ Name = 'ImagePath'; Kind = 'String'; Value = 'C:\Windows\System32\svchost.exe -k Acme' }
                    [pscustomobject]@{ Name = 'ObjectName'; Kind = 'String'; Value = 'LocalSystem' }
                    [pscustomobject]@{ Name = 'Start'; Kind = 'DWord'; Value = 2 }
                    [pscustomobject]@{ Name = 'Type'; Kind = 'DWord'; Value = 0x20 })
            }
            $o
        }
        $drive = ''
        if (-not $script:TT.OnWin) { $drive = 'C:' }
        foreach ($x in $three) {
            $script:TT.Dll = $drive + $x[1].Replace('/', '\')
            $all = @(Test-TcpkServiceDll)
            $sum = @($all | Where-Object { $_.RuleId -eq 'servicedll.enumerated' })[0]
            if (-not $sum -or "$($sum.Evidence)" -notmatch 'ACL checks attempted=[1-9]\d*, denied=(\d+)') { throw 'the service DLL was not examined' }
            $denied = [int]$matches[1]
            # 'plant' adds a file beside the DLL and leaves the DLL as it is.
            $hit = @($all | Where-Object { @('servicedll.writable', 'servicedll.missing-plantable') -contains $_.RuleId -and $_.Evidence -notmatch 'how=plant' })
            $ans["$($x[0])|service DLL"] = & $say $hit.Count (-not $denied)
        }

        # A DLL in the working directory of a scheduled task. The program is in another directory.
        $exe = "$java${sep}acme.exe"
        $script:TT.Exe = [pscustomobject]@{ Name = 'acme.exe'; FullName = $exe; DirectoryName = $java }
        Mock Get-TcpkPeFiles { $script:TT.Exe }
        Mock Get-TcpkLoaderRootIndex {
            $k = ConvertTo-TcpkLoaderKey $script:TT.Exe.FullName
            [pscustomobject]@{
                Services = 'evaluated'; Tasks = 'evaluated'; AppCapped = $false; ExePaths = @{ $k = $script:TT.Exe.FullName }
                Map = @{ $k = @(New-TcpkLoaderContext -Kind 'task' -Name '\Acme' -Account 'LocalSystem' -Class 'system' -StartIn @($script:TT.Cwd)) }
            }
        }
        Mock Get-TcpkCwdReachNames { [pscustomobject]@{ Name = $script:TT.Dll; Delay = $false; InSystem32 = $false; Restricted = $false } }
        if (-not $script:TT.OnWin) {
            $script:TT.Sf = ${function:Get-TcpkStartedFileRisk}
            Mock Get-TcpkStartedFileRisk { & $script:TT.Sf -Path ($Path -replace '^C:', '' -replace '\\', '/') }
        }
        foreach ($x in $three) {
            $script:TT.Dll = [IO.Path]::GetFileName($x[1])
            $script:TT.Cwd = $drive + [IO.Path]::GetDirectoryName($x[1]).Replace('/', '\')
            $r = @(Test-TcpkCwdDllHijack -Path $java)
            # task-cwd-writable says that a file can be added beside the DLL, which stays as it is.
            $ans["$($x[0])|task working directory"] = & $say (& $has $r '^dllsearch\.cwd-plant$' '') (-not (& $has $r '^dllsearch\.cwd-not-evaluated$' 'permissions of'))
        }

        # The DLL of a WMI provider.
        Mock Get-TcpkTargetComHosts {
            [pscustomobject]@{ State = 'evaluated'; Unread = @(); Hosts = @([pscustomobject]@{
                Path = $script:TT.Dll; Status = 'resolved'; Kind = 'wmi'; Name = 'root\acme:Acme'; Account = 'LocalSystem'; Class = 'system'
                HostImage = 'C:\Windows\System32\wbem\WmiPrvSE.exe'; Clsid = '{11111111-2222-3333-4444-555555555555}'; Detail = ''; Unsure = '' }) }
        }
        foreach ($x in $three) {
            $script:TT.Dll = $drive + $x[1].Replace('/', '\')
            $r = @(Test-TcpkComHostContext -Path $app)
            $ans["$($x[0])|WMI provider"] = & $say (& $has $r '^comhost\.wmi-provider-plantable$' '') (-not (& $has $r '^comhost\.not-evaluated$' 'permissions of'))
        }

        # The DLL a scheduled task loads with rundll32. The question is asked in _PlantFacts.ps1.
        Mock Get-TcpkTargetCommandDlls {
            [pscustomobject]@{ State = 'evaluated'; Unread = @(); Items = @([pscustomobject]@{
                Source = 'task'; Name = '\Acme'; Account = 'LocalSystem'; Class = 'system'; How = 'rundll32'; HostImage = 'C:\Windows\System32\rundll32.exe'
                Path = $script:TT.Dll; Clsid = ''; Wrapper = ''; Unsure = ''; HostUnsure = '' }) }
        }
        foreach ($x in $three) {
            $script:TT.Dll = $drive + $x[1].Replace('/', '\')
            $r = @(Test-TcpkTaskDllTargets -Path $app)
            $ans["$($x[0])|task DLL"] = & $say (& $has $r '^scheduled-task\.dll-target-plantable$' '') (-not (& $has $r '^scheduled-task\.dll-not-evaluated$' 'permissions of'))
        }

        # A DLL the application ships and a program that runs as SYSTEM imports.
        $script:TT.Dll = $here
        Mock Get-TcpkPrivilegedBundledDlls {
            [pscustomobject]@{ Path = $script:TT.Dll; Uses = @([pscustomobject]@{ Importer = $script:TT.Exe.FullName; Delay = $false; Verdict = [pscustomobject]@{
                Stem = 'here.dll'; Verdict = 'app-dir-lead'; Class = 'bundled-beside'; LoadDir = $script:TT.App; Writable = $null; Confidence = 'Confirmed'; LoadKind = 'import'; DependentLoadFlags = 0 } }) }
        }
        $r = @(Test-TcpkBundledDllReplace -Path $app)
        $ans['replace|shipped DLL'] = & $say (& $has $r '^dllsearch\.bundled-replaceable$' '') (-not (& $has $r '^dllsearch\.bundled-not-evaluated$' 'permissions of'))

        # Load calls of a .NET assembly in another directory, run by a SYSTEM service: a file it loads
        # by path, and a directory it loads every file of. The question is asked in _ManagedLoad.ps1.
        Mock Get-TcpkPeFiles { $script:TT.Exe }
        Mock Get-TcpkManagedRunners {
            $l = New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system') -HostToken 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
            $l | Add-Member -NotePropertyName Sure -NotePropertyValue $true
            [pscustomobject]@{ Known = $true; Programs = @([pscustomobject]@{ Exe = $script:TT.Exe.FullName; AppDir = ''; Config = $null; Loader = $l }) }
        }
        Mock Get-TcpkManagedLoadSitesCached { $script:TT.Mls }
        $mls = {
            param([string]$Kind, [string]$At)
            $via = 'direct'; if ($Kind -eq 'dir') { $via = 'element' }
            $site = [pscustomobject]@{ Kind = $Kind; Api = 'Assembly.LoadFrom'; Key = ''; Type = 'T'; Method = 'M'; MethodKey = ''; Token = ''
                Shape = (New-TcpkIlShape 'literal' $At); Text = $At; Pattern = '*.dll'; Via = $via; Verify = '' }
            $script:TT.Mls = [pscustomobject]@{ Ok = $true; Managed = $true; Error = ''; Name = 'acme'; EntryPoint = $true; Sites = @($site); Costura = @(); Capped = $false }
            @(Test-TcpkReflectionLoading -Path $java)
        }
        foreach ($x in $three) {
            $r = & $mls 'file' ($drive + $x[1].Replace('/', '\'))
            $ans["$($x[0])|managed load path"] = & $say (& $has $r '^dllload\.managed-path-plantable$' '') (-not (& $has $r '^dllload\.managed-load-unread$' 'permissions of'))
        }
        foreach ($x in @(@('create', $app), @('createdir', "$app${sep}nodir"))) {
            $r = & $mls 'dir' ($drive + $x[1].Replace('/', '\'))
            $ans["$($x[0])|plugin directory"] = & $say (& $has $r '^dllload\.plugin-dir-plantable$' '') (-not (& $has $r '^dllload\.managed-load-unread$' 'permissions of'))
        }

        # The configuration files of two .NET Framework programs. One of them exists.
        Mock Get-TcpkPeFiles { foreach ($n in 'here.exe', 'gone.exe') { [pscustomobject]@{ Name = $n; Extension = '.exe'; DirectoryName = $script:TT.App; FullName = "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)$n" } } }
        Mock Get-TcpkNetFxExeInfo { [pscustomobject]@{ NetFx = $true; TargetFramework = ''; Error = '' } }
        Mock Get-TcpkImporterLoaderContext { [pscustomobject]@{ Contexts = @(); Class = 'none-found'; Privileged = $false; Token = 'none-found'; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' } }
        $r = @(Test-TcpkAppDomainHijack -Path $app)
        $ans['replace|.NET configuration'] = & $say (& $has $r '^appdomain\.config-writable$' '') (-not (& $has $r '^appdomain\.unread$' 'here\.exe\.config \(ACL\)'))
        $ans['create|.NET configuration'] = & $say (& $has $r '^appdomain\.config-plantable$' '') (-not (& $has $r '^appdomain\.unread$' 'app \(ACL\)'))

        # The runtime folder an HKLM policy value names for a WebView2 program, and the configuration
        # file in the OPENSSLDIR an OpenSSL library has compiled in. Both are missing; the folder
        # holds the file or is the one above it. Who runs them is the stand-in above (none-found).
        Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
        Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Environment'; Vars = @(); Error = '' } }
        Mock Get-TcpkWv2Layout { [pscustomobject]@{ Hosts = @("$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)here.exe"); Runtimes = @(); DataDirs = @(); MarkerDirs = @(); Capped = @() } }
        Mock Get-TcpkWv2PolicyFolders { [pscustomobject]@{ Ok = $true; Error = ''; Key = 'HKLM\Policies'; Entries = @([pscustomobject]@{ Name = 'here.exe'; Value = $script:TT.Folder; Kind = 'String'; View = 'both' }) } }
        Mock Get-TcpkPeFiles { [pscustomobject]@{ Name = 'libcrypto-3-x64.dll'; Extension = '.dll'; Length = 10; DirectoryName = $script:TT.App; FullName = "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)libcrypto-3-x64.dll" } }
        Mock Get-TcpkOpenSslBuild { [pscustomobject]@{ Found = $true; Version = '3.0.13'; Major = 3; Minor = 0; Patch = 13; OpensslDir = $script:TT.Folder; EnginesDir = ''; ModulesDir = ''; Ssl = $false; Note = '' } }
        foreach ($x in @(@('create', $app), @('createdir', "$app${sep}nodir"))) {
            $script:TT.Folder = $x[1]
            $r = @(Test-TcpkWv2Sideload -Path $app)
            $ans["$($x[0])|WebView2 runtime"] = & $say (& $has $r '^wv2\.(fixed-version-writable|runtime-redirect-plantable)$' '') (-not (& $has $r '^wv2\.not-evaluated$' 'permissions of'))
            $r = @(Test-TcpkOpenSslPaths -Path $app)
            $ans["$($x[0])|OpenSSL configuration"] = & $say (& $has $r '^dllsearch\.openssl-conf-plantable$' '') (-not (& $has $r '^dllsearch\.openssl-not-evaluated$' 'permissions of'))
        }

        # A ._pth entry of a Python runtime in another directory, and the directory a PyInstaller
        # onefile program unpacks into (pyi-runtime-tmpdir). The question is asked in _PythonPath.ps1.
        $py = "$($script:TT.Root)${sep}py"
        New-Item -ItemType Directory -Path $py -Force | Out-Null
        Mock Get-TcpkPeFiles { foreach ($n in 'python311.dll', 'agent.exe') { [pscustomobject]@{ Name = $n; Extension = [IO.Path]::GetExtension($n); Length = 10; DirectoryName = "$($script:TT.Root)$([IO.Path]::DirectorySeparatorChar)py"; FullName = "$($script:TT.Root)$([IO.Path]::DirectorySeparatorChar)py$([IO.Path]::DirectorySeparatorChar)$n" } } }
        Mock Get-TcpkImporterProcessImages { [pscustomobject]@{ Paths = [string[]]@(); Known = $false } }
        Mock Read-TcpkPyInstallerArchive { [pscustomobject]@{ Path = $Path; Found = $true; Ok = $true; ReadFailed = $false; Error = ''; ArchiveBase = 256; PyText = '3.11'
            Entries = @([pscustomobject]@{ Name = 'python311.dll'; Type = 'b' }, [pscustomobject]@{ Name = "pyi-runtime-tmpdir $($script:TT.Folder)"; Type = 'o' }); Truncated = $false } }
        Mock Get-TcpkPyiBootloaderInfo { [pscustomobject]@{ Read = $true; Error = ''; State = 'default'; Templates = @(); TempApi = 'GetTempPathW'; SetsDllDirectory = $false; Partial = $false } }
        Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = $true } }
        foreach ($x in @(@('create', $app), @('createdir', "$app${sep}nodir"))) {
            $script:TT.Folder = $x[1]
            [IO.File]::WriteAllText("$py${sep}python311._pth", $x[1])
            $r = @(Test-TcpkPythonLoadPath -Path $py)
            $ans["$($x[0])|Python path"] = & $say (& $has $r '^dllsearch\.python-path-plantable$' '') (-not (& $has $r '^dllsearch\.python-path-not-evaluated$' 'permissions of'))
            $r = @(Test-TcpkPyInstallerExtract -Path $py)
            $ans["$($x[0])|PyInstaller unpack directory"] = & $say (& $has $r '^dllsearch\.pyinstaller-extract-plantable$' '') (-not (& $has $r '^dllsearch\.pyinstaller-not-evaluated$' 'permissions of'))
        }
        # What a LocalSystem process did during an ETW trace: probed a DLL that was not there,
        # created a file, loaded a module. The questions are asked in _EtwRules.ps1.
        Mock Get-TcpkUserProfiles { [pscustomobject]@{ Ok = $true; Profiles = @() } }
        $etwCtx = @{ 7 = [pscustomobject]@{ Name = 'acme'; Image = ''; Context = [pscustomobject]@{
            Class = 'system'; Sid = 'S-1-5-18'; ElevatedBy = ''; Sure = $true; Integrity = 'System'; Privileged = $true
            Tag = 'process:acme:system'; Title = ' as LocalSystem'; Text = 'It runs as LocalSystem.' } } }
        $etwDm = [pscustomobject]@{ Ok = $false; Drives = @{} }
        $etwRec = {
            param([int]$Id, [hashtable]$F, [string]$Prov = 'Microsoft-Windows-Kernel-File')
            New-TcpkEtwRecord -EventId $Id -Provider $Prov -RaisedBy 7 -Fields $F
        }
        foreach ($x in @(@('create', $gone), @('createdir', $deep))) {
            $ev = @((& $etwRec 12 @{ Irp = '1'; FileName = $x[1] }), (& $etwRec 24 @{ Irp = '1'; Status = '0xC0000034' }))
            $r = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -Contexts $etwCtx -DriveMap $etwDm)
            $ans["$($x[0])|DLL probe (ETW)"] = & $say (& $has $r '^dll-search\.name-not-found$' '') (-not (& $has $r '^dll-search\.not-evaluated$' 'permissions of'))
        }
        $ev = @((& $etwRec 12 @{ Irp = '2'; FileObject = '9'; FileName = $gone; CreateOptions = '0x02000040' }), (& $etwRec 24 @{ Irp = '2'; Status = '0x0'; ExtraInformation = '2' }))
        $r = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -Contexts $etwCtx -DriveMap $etwDm)
        $ans['create|privileged write (ETW)'] = & $say (& $has $r '^redirect\.privileged-write-user-dir$' '') (-not (& $has $r '^redirect\.not-evaluated$' 'permissions of'))
        $ev = @(& $etwRec 5 @{ ProcessID = '7'; ImageName = $here } 'Microsoft-Windows-Kernel-Process')
        $r = @(ConvertTo-TcpkImageLoadFinding -Events $ev -ProcName 'acme' -Contexts $etwCtx -DriveMap $etwDm)
        $ans['replace|module load (ETW)'] = & $say (& $has $r '^loaded\.non-system-path$' 'how=(overwrite|swap);') (-not (& $has $r '^loaded\.acl-unreadable$' 'here\.dll'))
        # A folder a Defender path exclusion names, and the staging folder a SYSTEM updater of the
        # application names. Both are the application folder, or a missing folder in it.
        Mock Read-TcpkDefenderExclusions { [pscustomobject]@{ State = 'read'; Paths = @($script:TT.Folder); Processes = @(); Extensions = @(); Error = '' } }
        Mock Get-TcpkPrivilegedImages {
            [pscustomobject]@{ HostToken = 'services:evaluated,tasks:evaluated'; Images = @([pscustomobject]@{
                Image = "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)here.exe"; Exists = $true; UnderTarget = $true
                Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeUpdate' -Account 'LocalSystem' -Class 'system') }) }
        }
        Mock Get-TcpkStagingTexts { [pscustomobject]@{ File = 'here.exe'; Text = 'x' } }
        Mock Get-TcpkStagingKnownDirs { }
        Mock Get-TcpkStagingPathRefs { [pscustomobject]@{ Dir = $script:TT.Folder; Named = 'x'; Form = 'absolute' } }
        foreach ($x in @(@('create', $app), @('createdir', "$app${sep}nodir"))) {
            $script:TT.Folder = $x[1]
            $r = @(Test-TcpkAvExclusions -Path $app)
            $ans["$($x[0])|Defender path exclusion"] = & $say (& $has $r '^avexclusion\.writable-path$' '') (-not (& $has $r '^avexclusion\.not-evaluated$' 'permissions of [^;]*app( \(|;|$)'))
            $r = @(Test-TcpkUpdaterStaging -Path $app)
            $ans["$($x[0])|updater staging"] = & $say (& $has $r '^acl\.updater-staging-writable$' '^item=dir;') (-not (& $has $r '^acl\.updater-staging-not-evaluated$' 'permissions of [^;]*app( \(|;|$)'))
        }
        # The folder a Lua library has compiled into its module search, and a plug-in folder a
        # configuration names (the shared place reader of Test-TcpkConfigDllPaths). Both are
        # missing; the folder holds the file or is the one above it.
        Mock Get-TcpkPeFiles { [pscustomobject]@{ Name = 'lua54.dll'; Extension = '.dll'; Length = 10; DirectoryName = $script:TT.App; FullName = "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)lua54.dll" } }
        Mock Get-TcpkLuaBuild { [pscustomobject]@{ Found = $true; CPath = "$($script:TT.Folder)$([IO.Path]::DirectorySeparatorChar)?.dll"; LPath = ''; CEnv = @('LUA_CPATH'); LEnv = @('LUA_PATH'); Version = '5.4'; Jit = $false; Note = '' } }
        Mock Get-TcpkImporterProcessImages { [pscustomobject]@{ Paths = [string[]]@("$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)here.exe"); Known = $true } }
        foreach ($x in @(@('create', $app), @('createdir', "$app${sep}nodir"))) {
            $script:TT.Folder = $x[1]
            $r = @(Test-TcpkInterpreterNativePaths -Path $app)
            $ans["$($x[0])|Lua module search"] = & $say (& $has $r '^interp\.native-path-plant$' '') (-not (& $has $r '^interp\.not-evaluated$' 'permissions of'))
            $p = Get-TcpkSearchDirPlace -Dir $x[1]
            $ans["$($x[0])|Get-TcpkSearchDirPlace"] = & $say ($p.State -eq 'missing') (-not $p.Unread)
        }
        $ans
    }
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Every check gives the same answer' {
    It '<Case>' -ForEach $script:Cases {
        $ans = Invoke-Sua -F $F -D $D -Vol $Vol -Block $script:Ask
        @($ans.Keys).Count | Should -Be 83
        $want = @{ replace = $Replace; write = $Write; create = $Create; createdir = $CreateDir }
        $wrong = @(foreach ($k in $ans.Keys) {
            $w = $want[$k.Split('|')[0]]
            if ($w -eq 'unread' -and $k.EndsWith('*')) { $w = 'no' }
            if ($ans[$k] -ne $w) { "$k says $($ans[$k]), not $w" }
        })
        $wrong -join '; ' | Should -BeNullOrEmpty
    }
}

Describe 'Registry keys' {
    # Set: change a value of the key. Any: that, or create a subkey. Content: change or remove its
    # values. Any and Content are the answer for Set unless given. Given: the answer when the text
    # is handed over instead of read.
    It '<Case>: <Set>' -ForEach @(
        @{ Case = 'standard users may read'; K = 'D:(A;;KA;;;BA)(A;;0x20019;;;BU)'; Set = 'no' }
        @{ Case = 'SetValue for Users'; K = 'D:(A;;0x2;;;BU)'; Set = 'yes' }
        @{ Case = 'GENERIC_WRITE denied to Everyone'; K = 'D:(D;;GW;;;WD)(A;;0x2;;;BU)'; Set = 'no' }
        @{ Case = 'CreateSubKey alone'; K = 'D:(A;;LC;;;BU)'; Set = 'no'; Any = 'yes' }
        @{ Case = 'DELETE alone'; K = 'D:(A;;SD;;;BU)'; Set = 'no'; Content = 'yes' }
        @{ Case = 'an entry that only subkeys inherit'; K = 'D:(A;CIIO;KA;;;BU)'; Set = 'no' }
        @{ Case = 'full control for an application package group'; K = 'D:(A;;KA;;;S-1-15-2-1)'; Set = 'no' }
        @{ Case = 'a conditional allow'; K = 'D:(XA;;KA;;;BU;(@User.clearance=="high"))'; Set = 'no' }
        @{ Case = 'a conditional deny beside an allow'; K = 'D:(XD;;0x2;;;WD;(@User.clearance=="high"))(A;;0x2;;;BU)'; Set = 'no' }
        @{ Case = 'an empty DACL'; K = 'D:'; Set = 'no' }
        @{ Case = 'a NULL DACL, NO_ACCESS_CONTROL'; K = 'D:NO_ACCESS_CONTROL'; Set = 'yes' }
        # Read without an error and no text: the DACL was asked for and there is none.
        @{ Case = 'a NULL DACL, no D: section'; K = ''; Set = 'yes'; Given = 'unread' }
        @{ Case = 'text that does not parse'; K = 'D:(A;;'; Set = 'unread' }
    ) {
        $want = @{ Set = $Set; Any = $Set; Content = $Set; Given = $Set }
        foreach ($q in 'Any', 'Content', 'Given') { if ($_.ContainsKey($q)) { $want[$q] = $_[$q] } }
        $ok = 'O:BAG:SYD:(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
        $ans = Invoke-Sua -F $ok -D $ok -Data @{ K = $K } -Block {
            $ans = [ordered]@{}
            $say = { param($Yes, $Ok) if ($Yes) { 'yes' } elseif ($Ok) { 'no' } else { 'unread' } }
            $count = { param($Found, [string]$Rule, [string]$Title = '') @($Found | Where-Object { $_.RuleId -eq $Rule -and $_.Title -match $Title }).Count }
            Mock Read-TcpkRegKeySddl { [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = '64'; Sddl = $script:TT.Data.K; Error = '' } }
            foreach ($n in @(@('Set', 'SetValue'), @('Any', 'Any'), @('Content', 'Content'))) {
                $g = Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Acme' -Need $n[1]
                $ans["$($n[0])|Get-TcpkKeyWriteGrants"] = & $say $g.Grants.Count $g.Ok
            }
            $g = Get-TcpkKeyWriteGrants -Key 'HKLM\SOFTWARE\Acme' -Sddl $script:TT.Data.K
            $ans['Given|Get-TcpkKeyWriteGrants -Sddl'] = & $say $g.Grants.Count $g.Ok

            # The KnownDLLs key. No other key exists.
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = '64'; Values = @(); SubKeyNames = @(); Error = '' } }
            $r = @(Test-TcpkPersistenceLoadPoints -Path $script:TT.App)
            $ans['Content|KnownDLLs'] = & $say (& $count $r 'loadpoint.knowndlls-writable') (-not (& $count $r 'loadpoint.persistence-unread'))

            # The server key of a COM class.
            & $script:TT.Com
            Mock Test-TcpkPathUnderTarget { $true }
            $script:TT.Dll = "$($script:TT.App)$([IO.Path]::DirectorySeparatorChar)here.dll"
            $r = @(Test-TcpkComHijack -Path $script:TT.App)
            $ans['Set|COM server key'] = & $say (& $count $r 'comhijack.key-writable') (-not (& $count $r 'comhijack.unread'))

            # The service key of a kernel driver.
            Mock Read-TcpkPe { [pscustomobject]@{ Imports = @('ntoskrnl.exe') } }
            Mock Get-TcpkPeInfo { [pscustomobject]@{ Subsystem = 'Native' } }
            $script:TT.Gci = Get-Command Get-ChildItem -CommandType Cmdlet
            Mock Get-ChildItem {
                if ("$Path" -notlike 'HKLM:*') { return (& $script:TT.Gci @PesterBoundParameters) }
                [pscustomobject]@{ PSChildName = 'here'; PSPath = 'HKLM:\here' }
            }
            $script:TT.Gip = Get-Command Get-ItemProperty -CommandType Cmdlet
            Mock Get-ItemProperty {
                if ("$LiteralPath" -notlike 'HKLM:*') { return (& $script:TT.Gip @PesterBoundParameters) }
                [pscustomobject]@{ Type = 1; ImagePath = "$($script:TT.App)\here.sys" }
            }
            $r = @(Test-TcpkVendorDriverAcl -Path $script:TT.App)
            $ans['Any|driver service'] = & $say (& $count $r 'driver.service-regkey-dacl-writable') (-not (& $count $r 'driver.dacl-unreadable'))

            # The key of a service and its Parameters subkey.
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkServiceDllScopeRoot { '' }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3' } } }
            Mock Get-TcpkServiceDllLinkTarget { '' }
            Mock Get-TcpkServiceDllFileState { 'file' }
            Mock Read-TcpkRegKeyRaw {
                $o = [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; Display = $Key; View = '64'; Values = @(); SubKeyNames = @('Acme'); Error = '' }
                if ($Key -like '*\Parameters') {
                    $o.SubKeyNames = @()
                    $o.Values = @([pscustomobject]@{ Name = 'ServiceDll'; Kind = 'ExpandString'; Value = 'C:\Acme\here.dll' })
                } elseif ($Key -like '*\Acme') {
                    $o.SubKeyNames = @('Parameters')
                    $o.Values = @(
                        [pscustomobject]@{ Name = 'ImagePath'; Kind = 'String'; Value = 'C:\Windows\System32\svchost.exe -k Acme' }
                        [pscustomobject]@{ Name = 'ObjectName'; Kind = 'String'; Value = 'LocalSystem' }
                        [pscustomobject]@{ Name = 'Start'; Kind = 'DWord'; Value = 2 }
                        [pscustomobject]@{ Name = 'Type'; Kind = 'DWord'; Value = 0x20 })
                }
                $o
            }
            $r = @(Test-TcpkServiceDll)
            $sum = @($r | Where-Object { $_.RuleId -eq 'servicedll.enumerated' })[0]
            if (-not $sum -or "$($sum.Evidence)" -notmatch 'ACL checks attempted=4, denied=([02])\b') { throw "the service was not examined: $($sum.Evidence)" }
            $read = ($matches[1] -eq '0')
            $ans['Any|service key'] = & $say (& $count $r 'servicedll.key-writable' '^Service (service )?key ') $read
            $ans['Set|service Parameters'] = & $say (& $count $r 'servicedll.key-writable' '^Service Parameters subkey ') $read

            # A COM class that can be started elevated, and the path of a type library.
            $ck = 'HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}'
            $srv = [pscustomobject]@{ SubKey = 'LocalServer32'; Key = "$ck\LocalServer32"; Raw = 'here.dll'; Kind = 'String'; InTree = $true; Managed = $false; Verified = $true
                Target = [pscustomobject]@{ Status = 'resolved'; Path = (Join-Path $script:TT.App 'here.dll'); IsBare = $false; ExpansionUnverified = $false } }
            $script:TT.Com = [pscustomobject]@{ Root = $script:TT.App; RootNames = @(); SearchTerms = @(); Unread = @(); Classes = @([pscustomobject]@{
                Ok = $true; Exists = $true; Clsid = '{11111111-2222-3333-4444-555555555555}'; View = '64'; Bitness = '64'; Key = $ck; AppId = ''; Servers = @($srv)
                TreatAs = ''; AutoTreatAs = ''; LibId = '{11111111-2222-3333-4444-666666666666}'; Elevated = $true; InTree = $true; Unread = @() }) }
            Mock Get-TcpkComTargetClasses { $script:TT.Com }
            Mock Get-TcpkRegValueRaw { [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $true; Key = $Key; Name = $Name; View = '64'; Kind = 'String'; Value = '@here.dll,-1'; Error = '' } } -ParameterFilter { $Name -eq 'LocalizedString' }
            Mock Get-TcpkTypeLibEntries {
                $e = @(if ($Classes -like 'HKLM*') { [pscustomobject]@{ LibId = $LibId; Slot = '1.0\0\win64'; Key = 'HKLM\lib'; View = '64'; Raw = 'x'; Kind = 'String'; Value = [pscustomobject]@{ Form = 'unresolved'; Target = $null; Index = ''; InTree = $true } } })
                [pscustomobject]@{ Entries = $e; Unread = @() }
            }
            $r = @(Test-TcpkComPrivilegeEscalation -Path $script:TT.App)
            $ans['Any|elevated COM class'] = & $say (& $count $r 'com.appid.elevated-key-writable') (-not (& $count $r 'com.appid.not-evaluated'))
            $r = @(Test-TcpkTypeLibHijack -Path $script:TT.App)
            $ans['Set|type library'] = & $say (& $count $r 'comhijack.typelib-key-writable') (-not (& $count $r 'comhijack.typelib-unread'))

            # The key a service wrapper takes its program from.
            Mock Get-TcpkLoaderHostIndex {
                [pscustomobject]@{ Services = 'evaluated'; Tasks = 'evaluated'; Map = @{}; DllCommands = @(); Payloads = @([pscustomobject]@{
                    Service = 'Acme'; Account = 'LocalSystem'; Class = 'system'; Wrapper = 'nssm'; WrapperImage = "$($script:TT.App)\nssm.exe"
                    Config = 'HKLM\SYSTEM\CurrentControlSet\Services\Acme\Parameters'; ConfigKind = 'key'; Program = 'C:\Acme\here.exe'; Status = 'local'
                    StartIn = ''; Env = @(); EnvReplaced = $false; Overrides = @{}; Unsure = ''; Error = '' }) }
            }
            $r = @(Test-TcpkServicePayload -Path $script:TT.App)
            $ans['Set|service wrapper'] = & $say (& $count $r 'service.wrapper-config-writable') (-not (& $count $r 'service.payload-not-evaluated'))
            $ans
        }
        @($ans.Keys).Count | Should -Be 12
        $wrong = @(foreach ($q in $ans.Keys) { $w = $want[$q.Split('|')[0]]; if ($ans[$q] -ne $w) { "$q says $($ans[$q]), not $w" } })
        $wrong -join '; ' | Should -BeNullOrEmpty
    }
}

Describe 'Who asks' {
    BeforeAll {
        # Command name -> the module files that call it.
        $script:Callers = @{}
        $names = @('Get-TcpkSddlLowPrivGrants', 'Get-TcpkKeyAceList', 'Get-TcpkFileAceList', 'Get-TcpkItemWriteGrants', 'Get-TcpkPlantGrants',
            'Get-TcpkInheritedFileWriteGrants', 'Get-TcpkFileReplaceGrants', 'Get-TcpkStartedFileRisk', 'Get-TcpkStandardUserWrites',
            'Get-TcpkKeyWriteGrants', 'Get-TcpkProcessTakeoverGrants', 'Get-TcpkServiceControlGrants')
        $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $base 'Private'), (Join-Path $base 'Public') -Recurse -Filter '*.ps1')) {
            $text = [IO.File]::ReadAllText($f.FullName)
            $in = @($names | Where-Object { $text.Contains($_) })
            if (-not $in.Count) { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $n = $c.GetCommandName()
                if ($in -contains $n) { $script:Callers[$n] = @($script:Callers[$n]) + @($f.BaseName) | Where-Object { $_ } | Sort-Object -Unique }
            }
        }
    }
    It 'runs every caller of the evaluator above' {
        # A file that is not in this list is a new way to an answer: add it to the questions above.
        $asked = @(
            # 'Every check gives the same answer'
            '_DllLoader', '_DllResolve', '_ElectronResources', '_LoadPointTarget', '_UninstallCommand'
            'Test-TcpkComHijack', 'Test-TcpkFolderAcls', 'Test-TcpkInstallDirAcl', 'Test-TcpkJavaNativeLoad', 'Test-TcpkLoadedModulePaths'
            'Test-TcpkProgramDataAcls', 'Test-TcpkPwshProfileAcl', 'Test-TcpkRegistryLoadPoints', 'Test-TcpkServiceBinaryAcl'
            'Test-TcpkServiceDll', 'Test-TcpkUninstallStringHijack', 'Test-TcpkVendorDriverAcl', 'Test-TcpkWritablePath'
            '_NetFxConfig', 'Test-TcpkAppDomainHijack'
            'Test-TcpkAssemblyBindingTrust'   # DEVPATH directories: AssemblyBindingTrust.Tests.ps1
            # Folders of programs and <program>.local: DotLocalRedirection.Tests.ps1
            '_DotLocal'
            'Test-TcpkCwdDllHijack'
            'Test-TcpkComHostContext'
            # Test-TcpkBundledDllReplace
            '_BundledDll'
            # Test-TcpkTaskDllTargets, Test-TcpkServicePayload, Test-TcpkLogonLaunchers, Test-TcpkAppPaths
            # Test-TcpkReflectionLoading (_ManagedLoad): 'managed load path' and 'plugin directory'
            '_PlantFacts'
            # Files and working directories of installer actions: MsiRepairSurface.Tests.ps1
            '_MsiRepair'
            # 'Registry keys'
            'Test-TcpkPersistenceLoadPoints'
            'Test-TcpkComPrivilegeEscalation'
            'Test-TcpkTypeLibHijack'
            'Test-TcpkServicePayload'
            # One named user instead of a group: NamedUserAcl.Tests.ps1
            '_NamedUserAcl'
            # Process objects: AclCheckBySid.Tests.ps1
            'Test-TcpkProcessDacl'
            # One named account instead of the groups: LoadedModuleOrigin.Tests.ps1
            '_ModuleLoader'
            # Service objects and service programs: ServicePermissions.Tests.ps1
            'Test-TcpkServicePermissions'
            # Native libraries of managed code: ManagedNativeLoad.Tests.ps1
            '_Pinvoke'
            # Configuration files of the .NET host: DotnetHostLoad.Tests.ps1
            '_DotnetHostCheck'
            # A directory that is replaced as a whole, and files replaced through their directory: InstallTreeAcl.Tests.ps1
            '_DirSwap', '_TreeAcl'
            # WebView2 runtime and data folders: Wv2Sideload.Tests.ps1, and 'Every check gives the same answer'
            '_Wv2Runtime', 'Test-TcpkWv2Sideload'
            # Electron V8 heap-snapshot writable path (CVE-2025-55305): ElectronV8Snapshot.Tests.ps1
            'Test-TcpkElectronV8Snapshot'
            # OpenSSL configuration and module directories: OpenSslPaths.Tests.ps1, and the same
            'Test-TcpkOpenSslPaths'
            # Python module search path and the PyInstaller unpack directory: PythonLoadPath.Tests.ps1,
            # PyInstaller.Tests.ps1, and 'Every check gives the same answer'
            '_PythonPath'
            # DLL probes, privileged writes and module loads of an ETW trace: 'Every check gives the same answer'
            '_EtwRules'
            # Folders a Defender exclusion covers: AvExclusionWritable.Tests.ps1, and the same
            '_AvExclusion'
            # Staging folders of privileged updaters: UpdaterStaging.Tests.ps1, and the same
            '_UpdaterStaging'
            # PowerShell module folders, configuration DLL paths and Lua module searches:
            # PwshModulePath.Tests.ps1, ConfigDllPaths.Tests.ps1, InterpreterNativePaths.Tests.ps1, and the same
            '_SearchPlant'
        )
        $helpers = @('_AceMasks', '_ObjSecurity', '_RegLoadPoint')
        $found = @($script:Callers.Keys | Where-Object { $_ -ne 'Get-TcpkSddlLowPrivGrants' } | ForEach-Object { $script:Callers[$_] } |
            Where-Object { $helpers -notcontains $_ } | Sort-Object -Unique)
        $found | Should -Be @($asked | Sort-Object -Unique)
    }
    It 'lists raw entries for kernel objects only' {
        # It subtracts no denies, so its answer for a file or a key is not what a standard user can do.
        @($script:Callers['Get-TcpkSddlLowPrivGrants']) | Should -Be @('Test-TcpkHandleDacl', 'Test-TcpkThreadDacl', 'Test-TcpkTokenDacl')
    }
}

Describe 'Get-TcpkSddlLowPrivGrants' {
    It 'lists <Case>: <Want>' -ForEach @(
        @{ Case = 'an allow for Users'; S = 'D:(A;;0x20;;;BU)'; Want = 'S-1-5-32-545' }
        @{ Case = 'a right that is not asked for'; S = 'D:(A;;0x100;;;BU)'; Want = '' }
        @{ Case = 'an application package group, for kernel objects'; S = 'D:(A;;0x20;;;S-1-15-2-1)'; Want = 'S-1-15-2-1' }
        @{ Case = 'a conditional allow'; S = 'D:(XA;;0x20;;;BU;(@User.clearance=="high"))'; Want = '' }
        @{ Case = 'an entry that only child objects inherit'; S = 'D:(A;CIIO;0x20;;;BU)'; Want = '' }
        @{ Case = 'a NULL DACL as the Windows API writes it'; S = 'D:NO_ACCESS_CONTROL'; Want = 'S-1-1-0' }
        @{ Case = 'a NULL DACL as Get-Acl writes it'; S = 'O:BAG:SY'; Want = 'S-1-1-0' }
        @{ Case = 'an empty DACL'; S = 'O:BAG:SYD:'; Want = '' }
        @{ Case = 'no text'; S = ''; Want = '' }
        @{ Case = 'text that is no descriptor'; S = 'not-an-sddl'; Want = '' }
    ) {
        $r = @(Invoke-Sua -Data @{ S = $S } -Block { Get-TcpkSddlLowPrivGrants -Sddl $script:TT.Data.S -RightsMap ([ordered]@{ VM_WRITE = 0x20; WRITE_DAC = 0x40000 }) })
        "$(@($r | ForEach-Object { $_.Sid }) -join ',')" | Should -Be $Want
        if ($Want -eq 'S-1-1-0') { $r[0].Granted | Should -Be @('VM_WRITE', 'WRITE_DAC') }
    }
}

Describe 'Get-TcpkInheritedFileWriteGrants' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'an entry for the files only'; D = 'O:BAG:SYD:(A;OIIO;0x1301bf;;;BU)'; Want = 'yes' }
        @{ Case = 'an entry that files do not inherit'; D = 'O:BAG:SYD:(A;CI;0x1301bf;;;BU)'; Want = 'no' }
        @{ Case = 'WriteData denied by an entry files inherit'; D = 'O:BAG:SYD:(D;OIIO;GW;;;WD)(A;OIIO;0x2;;;BU)'; Want = 'no' }
        @{ Case = 'WriteData denied for the directory alone'; D = 'O:BAG:SYD:(D;;0x2;;;WD)(A;OI;0x2;;;BU)'; Want = 'yes' }
        @{ Case = 'an application package group'; D = 'O:BAG:SYD:(A;OI;FA;;;S-1-15-2-1)'; Want = 'no' }
        @{ Case = 'a conditional allow'; D = 'O:BAG:SYD:(XA;OI;FA;;;BU;(@User.clearance=="high"))'; Want = 'no' }
        @{ Case = 'a NULL DACL, which has nothing to inherit'; D = 'O:BAG:SY'; Want = 'no' }
        @{ Case = 'text that does not parse'; D = 'O:BAG:SYD:(A;;'; Want = 'unread' }
        @{ Case = 'a refused read'; D = 'DENY'; Want = 'unread' }
    ) {
        $r = Invoke-Sua -D $D -Block { Get-TcpkInheritedFileWriteGrants -Path $script:TT.App }
        $(if ($r.Grants.Count) { 'yes' } elseif ($r.Ok) { 'no' } else { 'unread' }) | Should -Be $Want
    }
}

Describe 'Get-TcpkComSdLowPrivAces' {
    It 'reads a stored descriptor without a DACL, <Case>' -ForEach @(
        @{ Case = 'as open to everyone'; Owner = 'S-1-5-18'; Ok = $true; Sddl = 'D:NO_ACCESS_CONTROL'; Bad = 'NULL DACL, every access for Everyone' }
        @{ Case = 'without an owner, as not readable'; Owner = ''; Ok = $false; Sddl = ''; Bad = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ o = $Owner } {
            param($o)
            $script:TT = @{ Owner = $o }
            function script:New-Object {
                param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return [pscustomobject]@{ DiscretionaryAcl = $null; Owner = $script:TT.Owner; Group = 'S-1-5-18' } }
                Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
            }
            try { Get-TcpkComSdLowPrivAces -Binary ([byte[]](1, 0, 0, 0x80)) } finally { Remove-Item -LiteralPath 'function:New-Object' -ErrorAction SilentlyContinue }
        }
        $r.Ok | Should -Be $Ok
        $r.Sddl | Should -Be $Sddl
        "$($r.BadAces)" | Should -Be $Bad
    }
}

Describe 'What the finding says' {
    It 'names both halves of a swap when two groups hold them' {
        $r = Invoke-Sua -F 'O:BAG:SYD:(A;;SD;;;WD)' -D 'O:BAG:SYD:(A;;0x2;;;BU)' -Block { Get-TcpkFileReplaceGrants -Path (Join-Path $script:TT.App 'here.dll') }
        $r.Overwrite.Count | Should -Be 0
        $r.Swap.Count | Should -Be 2
        $r.Swap[0] | Should -Match ' -> AddFile on the folder$'
        $r.Swap[1] | Should -Match ' -> Delete on the file$'
    }
    It 'does not call a script that can only be deleted and created again overwritable' {
        $r = @(Invoke-Sua -F 'O:BAG:SYD:(A;;SD;;;BU)' -D 'O:BAG:SYD:(A;;0x2;;;BU)' -Block {
            Mock Get-TcpkPrivilegedImages {
                [pscustomobject]@{ HostToken = 'services:evaluated,tasks:evaluated'; Images = @([pscustomobject]@{
                    Image = (Join-Path $script:TT.App 'here.bat'); Exists = $true; UnderTarget = $true
                    Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system') }) }
            }
            Test-TcpkServiceBinaryAcl -Path $script:TT.App
        })
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match 'a standard user can replace: here\.bat$'
        $r[0].Description | Should -Match "can delete '.*here\.bat' and create another file under its name"
        $r[0].Description | Should -Not -Match 'overwrite'
    }
    It 'does not count a loaded module whose ACL was not read as checked' {
        # here.sys answers F (refused), other.ocx answers D like every path that is not a known file.
        $r = @(Invoke-Sua -F 'DENY' -D 'O:BAG:SYD:(A;;FA;;;BA)(A;;0x1200a9;;;BU)' -Block {
            Mock Get-TcpkProcess {
                [pscustomobject]@{ Name = 'acme'; Id = 7; MainModule = $null; Modules = @('here.sys', 'other.ocx', '' | ForEach-Object {
                    [pscustomobject]@{ FileName = $(if ($_) { Join-Path $script:TT.App $_ }) } }) }
            }
            Test-TcpkLoadedModulePaths -ProcessId 7
        })
        $r.RuleId | Should -Be @('loaded.non-system-path-checked', 'loaded.acl-unreadable')
        $r[0].Title | Should -Match '\b1 '
        $r[0].Evidence | Should -Match 'other\.ocx'
        $r[0].Evidence | Should -Not -Match 'here\.sys'
        $r[1].Confidence | Should -Be 'Skipped'
        $r[1].Evidence | Should -Be 'not-read=1; here.sys (file)'
    }
    It 'says what adding a file beside a registered DLL does and does not do' {
        $r = @(Invoke-Sua -F 'O:BAG:SYD:(A;;FA;;;BA)' -D 'O:BAG:SYD:(A;;0x2;;;BU)' -Block {
            $script:TT.Gi = Get-Command Get-Item -CommandType Cmdlet
            $script:TT.Dll = $script:TT.App + '\here.dll'
            Mock Get-Item {
                if ("$LiteralPath" -notlike 'HK*') { return (& $script:TT.Gi @PesterBoundParameters) }
                if ("$LiteralPath" -notlike '*RuntimeExceptionHelperModules') { throw 'no such key' }
                [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { $script:TT.Dll } -PassThru
            }
            Test-TcpkRegistryLoadPoints -Path $script:TT.App | Where-Object { $_.RuleId -eq 'loadpoint.writable' }
        })
        $r.Count | Should -BeGreaterThan 0
        foreach ($f in $r) {
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Match 'file-grants=\[\]; dir-grants=\[.*\[S-1-5-32-545\] -> AddFile\]; how=plant;'
            $f.Description | Should -Match 'cannot replace the DLL itself'
        }
    }

    It 'does not say a registered DLL cannot be replaced when its ACL was not read' {
        $r = @(Invoke-Sua -F 'DENY' -D 'O:BAG:SYD:(A;;0x2;;;BU)' -Block {
            $script:TT.Gi = Get-Command Get-Item -CommandType Cmdlet
            $script:TT.Dll = $script:TT.App + '\here.dll'
            Mock Get-Item {
                if ("$LiteralPath" -notlike 'HK*') { return (& $script:TT.Gi @PesterBoundParameters) }
                if ("$LiteralPath" -notlike '*RuntimeExceptionHelperModules') { throw 'no such key' }
                [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { $script:TT.Dll } -PassThru
            }
            Test-TcpkRegistryLoadPoints -Path $script:TT.App | Where-Object { $_.RuleId -eq 'loadpoint.writable' }
        })
        $r.Count | Should -BeGreaterThan 0
        foreach ($f in $r) {
            $f.Evidence | Should -Match '; how=plant;'
            $f.Description | Should -Match 'whether the DLL itself can be replaced was not read'
            $f.Description | Should -Not -Match 'cannot replace'
        }
    }

    It 'keeps a registered DLL that can be decided by a standard user at HIGH: how=<How>' -ForEach @(
        @{ How = 'replace'; Leaf = 'here.dll'; F = 'O:BAG:SYD:(A;;0x2;;;BU)'; D = 'O:BAG:SYD:(A;;FA;;;BA)' }
        @{ How = 'create'; Leaf = 'gone.dll'; F = 'O:BAG:SYD:(A;;FA;;;BA)'; D = 'O:BAG:SYD:(A;;0x2;;;BU)' }
        @{ How = ''; Leaf = 'here.dll'; F = 'O:BAG:SYD:(A;;FA;;;BA)'; D = 'O:BAG:SYD:(A;;FA;;;BA)' }
    ) {
        $r = @(Invoke-Sua -F $F -D $D -Data @{ Leaf = $Leaf } -Block {
            $script:TT.Gi = Get-Command Get-Item -CommandType Cmdlet
            $script:TT.Dll = $script:TT.App + '\' + $script:TT.Data.Leaf
            Mock Get-Item {
                if ("$LiteralPath" -notlike 'HK*') { return (& $script:TT.Gi @PesterBoundParameters) }
                if ("$LiteralPath" -notlike '*RuntimeExceptionHelperModules') { throw 'no such key' }
                [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { $script:TT.Dll } -PassThru
            }
            Test-TcpkRegistryLoadPoints -Path $script:TT.App | Where-Object { $_.RuleId -eq 'loadpoint.writable' }
        })
        if (-not $How) { $r.Count | Should -Be 0 -Because 'only administrators can write'; return }
        $r.Count | Should -BeGreaterThan 0
        foreach ($f in $r) {
            $f.Evidence | Should -Match "; how=$How;"
            $f.Severity | Should -Be 'HIGH'
        }
    }
}
