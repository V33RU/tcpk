#requires -Version 5.1
# A52 DotLocal redirection: what <program>.local does, and who can decide what is in it.
#
# The check runs for real on a tree in the temp folder with programs built byte by byte. Stand-ins:
# the DACL of each path (as ACE records, so the module's own evaluator judges them), the list of
# services and tasks, the two registry values it reads and the KnownDLL list. Nothing is loaded.

BeforeDiscovery {
    $script:CanSetAcl = ([IO.Path]::DirectorySeparatorChar -eq '\')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # A 64-bit PE with an import table (DLL names, one function each) and, when asked for, a load
    # config with DependentLoadFlags and an RT_MANIFEST. Enough for the readers, not runnable.
    function New-Program {
        param([string]$Path, [string[]]$Imports = @('KERNEL32.dll', 'VERSION.dll'), [string]$Manifest = '', [int]$ManifestId = 1, [int]$LoadFlags = 0)
        $buf = New-Object byte[] 0x3400
        function W16([int]$o, [int]$v)  { [Array]::Copy([BitConverter]::GetBytes([uint16]$v), 0, $buf, $o, 2) }
        function W32([int]$o, [long]$v) { [Array]::Copy([BitConverter]::GetBytes([uint32]$v), 0, $buf, $o, 4) }
        function WStr([int]$o, [string]$s) { $b = [Text.Encoding]::UTF8.GetBytes($s); [Array]::Copy($b, 0, $buf, $o, $b.Length) }
        W16 0 0x5A4D; W32 0x3C 0x80; W32 0x80 0x4550
        W16 0x84 0x8664; W16 0x86 1; W16 0x94 0xF0; W16 0x96 0x22
        $opt = 0x98
        W16 $opt 0x20B; W32 ($opt + 32) 0x1000; W32 ($opt + 36) 0x200; W32 ($opt + 56) 0x4000; W32 ($opt + 60) 0x400
        W16 ($opt + 68) 3; W32 ($opt + 108) 16
        $dd = $opt + 112
        $sh = $opt + 0xF0
        WStr $sh '.rdata'; W32 ($sh + 8) 0x3000; W32 ($sh + 12) 0x1000; W32 ($sh + 16) 0x3000; W32 ($sh + 20) 0x400; W32 ($sh + 36) 0x40000040
        $cur = 0x400   # section offsets: descriptors at 0, names and thunks from here
        $i = 0
        foreach ($dll in $Imports) {
            $name = $cur; WStr (0x400 + $name) $dll; $cur += 64
            $hint = $cur; WStr (0x400 + $hint + 2) 'Fn'; $cur += 16
            $thunk = $cur; W32 (0x400 + $thunk) (0x1000 + $hint); $cur += 16
            W32 (0x400 + $i * 20) (0x1000 + $thunk); W32 (0x400 + $i * 20 + 12) (0x1000 + $name); W32 (0x400 + $i * 20 + 16) (0x1000 + $thunk)
            $i++
        }
        if ($i) { W32 ($dd + 8) 0x1000; W32 ($dd + 12) (($i + 1) * 20) }
        if ($LoadFlags) { W32 (0x400 + 0x1800) 0x94; W16 (0x400 + 0x1800 + 0x4E) $LoadFlags; W32 ($dd + 80) 0x2800; W32 ($dd + 84) 0x94 }
        if ($Manifest) {
            $r = 0x2400; $hi = [long]2147483648; $len = [Text.Encoding]::UTF8.GetByteCount($Manifest)
            W16 ($r + 14) 1; W32 ($r + 16) 24; W32 ($r + 20) ($hi + 24)
            W16 ($r + 38) 1; W32 ($r + 40) $ManifestId; W32 ($r + 44) ($hi + 48)
            W16 ($r + 62) 1; W32 ($r + 64) 0x409; W32 ($r + 68) 72
            W32 ($r + 72) 0x3060; W32 ($r + 76) $len; WStr ($r + 96) $Manifest
            W32 ($dd + 16) 0x3000; W32 ($dd + 20) (96 + $len)
        }
        [IO.File]::WriteAllBytes($Path, $buf)
    }
    $head = '<?xml version="1.0" encoding="UTF-8"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
    $script:WithAssembly = $head + '<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency></assembly>'
    $script:NoAssembly = $head + '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>'
    $script:AdminAssembly = $script:WithAssembly.Replace('</assembly>', '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>')

    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dotlocal-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Work -Force | Out-Null
    $script:Sep = [IO.Path]::DirectorySeparatorChar

    # A new folder with one program, svc.exe, and below it the folders and files of -Local.
    # -Local 'svc.exe.local/' makes a folder, 'svc.exe.local' a file, '*.dll' a DLL.
    function New-App {
        param([string[]]$Local = @(), [hashtable]$Program = @{})
        $d = Join-Path $script:Work ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        New-Program -Path (Join-Path $d 'svc.exe') @Program
        foreach ($l in $Local) {
            $x = Join-Path $d $l.TrimEnd('/').Replace('/', [string]$script:Sep)
            if ($l.EndsWith('/')) { New-Item -ItemType Directory -Path $x -Force | Out-Null } else { [IO.File]::WriteAllText($x, 'x') }
        }
        return $d
    }

    # Runs the check with the host mocked.
    #   -Acl       path below the app folder ('' is the folder) -> ACEs 'allow|deny:SID:mask[:io]',
    #              'NULL' for a missing DACL, 'DENY' for one that is not read. Not named: read and
    #              execute for Users, full control for Administrators
    #   -Services  name -> Type of a service that runs svc.exe as LocalSystem; -1: Type not readable
    #   -Tasks     state of the task list
    $script:Users = 'S-1-5-32-545'
    function Invoke-DotLocal {
        param(
            [string]$App, [string]$Path = '', [hashtable]$Acl = @{}, [hashtable]$Services = @{}, [string]$Tasks = 'evaluated', [string]$Override = 'absent',
            [string[]]$Known = @('kernel32.dll', 'ntdll.dll'), [switch]$NotWindows, [switch]$TooBroad, [switch]$DriveRoot, [scriptblock]$Then = { }
        )
        if (-not $Path) { $Path = $App }
        $map = @{}
        foreach ($k in $Acl.Keys) { $map[(Join-Path $App $k.Replace('/', [string]$script:Sep)).TrimEnd('\', '/').ToLowerInvariant()] = $Acl[$k] }
        $fx = @{ Acl = $map; Svc = $Services; App = $App; Path = $Path; Tasks = $Tasks; Override = $Override; Known = $Known; Win = (-not $NotWindows); Broad = [bool]$TooBroad; Root = [bool]$DriveRoot; AclReads = 0; Then = $Then }
        InModuleScope TCPK -Parameters @{ tFx = $fx } {
            param($tFx)
            $script:TT = $tFx
            Mock Test-TcpkDllResolveOnWindows { $script:TT.Win }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT.Known) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Mock Test-TcpkLoadPointRootTooBroad { $script:TT.Broad }
            Mock Test-TcpkDotLocalDriveRoot { $script:TT.Root }
            Mock Get-TcpkFileAceList {
                $script:TT.AclReads++
                $spec = $script:TT.Acl["$Path".TrimEnd('\', '/').ToLowerInvariant()]
                if ($spec -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                if ($spec -eq 'NULL') { return (Get-TcpkKeyAceList -Sddl 'D:NO_ACCESS_CONTROL') }
                if (-not $spec) { $spec = @('allow:S-1-5-32-545:0x1200a9') }
                $aces = @(foreach ($a in @(@($spec) + 'allow:S-1-5-32-544:0x1f01ff')) {
                    $f = $a.Split(':')
                    [pscustomobject]@{ Type = $f[0]; Sid = $f[1]; Mask = [Convert]::ToInt32($f[2], 16); InheritOnly = ($f.Count -gt 3); ObjectInherit = $false }
                })
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = $aces }
            }
            Mock Get-TcpkRegValueRaw {
                $o = [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $false; Key = $Key; Name = $Name; View = '64'; Kind = 'DWord'; Value = $null; Error = '' }
                if ($Name -eq 'DevOverrideEnable') {
                    if ($script:TT.Override -eq 'not-read') { $o.Ok = $false } elseif ($script:TT.Override -ne 'absent') { $o.Found = $true; $o.Value = [int]$script:TT.Override }
                } elseif ($Name -eq 'Type') {
                    $t = $script:TT.Svc[$Key.Split('\')[-1]]
                    if ($t -ge 0) { $o.Found = $true; $o.Value = $t } else { $o.Ok = $false }
                } else { throw "registry value '$Name' is not expected" }
                $o
            }
            $index = @{}
            foreach ($n in $tFx.Svc.Keys) {
                Add-TcpkLoaderEntry -Map $index -Key (ConvertTo-TcpkLoaderKey ([IO.Path]::Combine($tFx.App, 'svc.exe'))) -Context (New-TcpkLoaderContext -Kind 'service' -Name $n -Account 'LocalSystem' -Class 'system')
            }
            $script:TT.Index = [pscustomobject]@{ Map = $index; Services = 'evaluated'; Tasks = $tFx.Tasks; ServiceDlls = 'evaluated' }
            Mock Get-TcpkLoaderHostIndex { $script:TT.Index }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            . ([scriptblock]::Create($tFx.Then.ToString()))
            try { Test-TcpkDotLocalRedirection -Path $tFx.Path }
            finally { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost }
        }
    }
    function Select-Rule([object[]]$Found, [string]$Rule) { @($Found | Where-Object { $_ -and $_.RuleId -eq $Rule }) }
    $script:Plant = 'dllredirect.dotlocal-plantable'
    $script:Present = 'dllredirect.dotlocal'
    $script:Unread = 'dllredirect.dotlocal-unread'
    $script:AddFolder = "allow:$($script:Users):0x1200ad"   # read, execute and AddSubdirectory
    $script:AddFile = "allow:$($script:Users):0x1200ab"     # read, execute and AddFile
    $script:System = @{ Acme = 0x10 }
}

AfterAll {
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { try { [System.IO.Directory]::Delete($script:Work, $true) } catch { } }
}

Describe 'A redirection that is present' {
    It 'lists a <Form> as INFO and says where the DLLs come from' -ForEach @(
        @{ Form = 'file'; Local = @('svc.exe.local'); Says = 'try the folder of svc\.exe first .* full path' }
        @{ Form = 'dir'; Local = @('svc.exe.local/', 'svc.exe.local/version.dll'); Says = 'load a DLL that is in it from there, before the folder of svc\.exe' }
    ) {
        $f = @(Invoke-DotLocal -App (New-App -Local $Local))
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be $script:Present
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Description | Should -Match $Says
        $f[0].Description | Should -Match 'no application manifest, so the redirection is in effect'
        $f[0].Evidence | Should -Match "^form=$Form; .*redirect-dir-writable=none; manifest=none; devoverride=absent; loader=none-found"
        if ($Form -eq 'dir') { $f[0].Evidence | Should -Match 'content=version\.dll;' }
    }
    It 'finds the name without case' {
        $f = @(Invoke-DotLocal -App (New-App -Local 'SVC.Exe.LOCAL'))
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match '^form=file;'
    }
    It 'ignores <Name>' -ForEach @(
        @{ Name = 'plugin.dll.local/' }, @{ Name = 'notes.local' }, @{ Name = 'gone.exe.local' }, @{ Name = 'svc.exe.localized' }
    ) {
        $app = New-App -Local $Name, 'plugin.dll'
        @(Invoke-DotLocal -App $app -Services $script:System).Count | Should -Be 0
    }
    It 'says what a manifest makes of a <Form>: <Case>' -ForEach @(
        @{ Case = 'without assemblies'; Form = 'dir'; Local = 'svc.exe.local/'; M = 'NoAssembly'; Yes = 'then ignores the redirection unless DevOverrideEnable=1'; No = 'WinSxS' }
        @{ Case = 'with an assembly'; Form = 'dir'; Local = 'svc.exe.local/'; M = 'WithAssembly'; Yes = 'before WinSxS, with default settings. That is not documented'; No = 'is in effect' }
        @{ Case = 'with an assembly'; Form = 'file'; Local = 'svc.exe.local'; M = 'WithAssembly'; Yes = 'ignores redirection of plain DLL names'; No = 'WinSxS' }
    ) {
        $f = @(Invoke-DotLocal -App (New-App -Local $Local -Program @{ Manifest = (Get-Variable -Name $M -Scope Script -ValueOnly) }))
        $f.Count | Should -Be 1
        $f[0].Description | Should -Match $Yes
        $f[0].Description | Should -Not -Match $No
        $f[0].Evidence | Should -Match 'manifest=embedded;'
    }
    It 'reads the manifest beside the program when none is embedded' {
        $app = New-App -Local 'svc.exe.local'
        [IO.File]::WriteAllText((Join-Path $app 'svc.exe.manifest'), $script:NoAssembly)
        @(Invoke-DotLocal -App $app)[0].Evidence | Should -Match 'manifest=sidecar;'
    }
    It 'claims no permission off Windows' {
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl @{ '' = $script:AddFolder; 'svc.exe.local' = $script:AddFile } -NotWindows)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be $script:Present
        $f[0].Evidence | Should -Match 'redirect-dir-writable=not-evaluated; .*devoverride=not-evaluated'
    }
    It 'does not follow a link' {
        $app = New-App
        $out = Join-Path $script:Work 'elsewhere'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        try { New-Item -ItemType SymbolicLink -Path (Join-Path $app 'svc.exe.local') -Target $out -ErrorAction Stop | Out-Null } catch { Set-ItResult -Skipped -Because 'no right to create a link' ; return }
        $f = @(Invoke-DotLocal -App $app -Acl @{ '' = $script:AddFolder; 'svc.exe.local' = $script:AddFile } -Services $script:System)
        (Select-Rule $f $script:Plant).Count | Should -Be 0
        (Select-Rule $f $script:Present)[0].Evidence | Should -Match '^form=link; .*redirect-dir-writable=not-read'
        (Select-Rule $f $script:Unread)[0].Evidence | Should -Match 'a link, not followed'
    }
    It 'is reported by one check only' {
        $app = New-App -Local 'svc.exe.local', 'other.dll.local', 'svc.exe.manifest'
        $f = @(Test-TcpkSxsManifests -Path $app)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'sxs.manifest'
    }
}

Describe 'The .local folder is missing and can be created' {
    It 'is HIGH and Confirmed for a LocalSystem program without a manifest' {
        $app = New-App
        $f = @(Invoke-DotLocal -App $app -Acl @{ '' = $script:AddFolder } -Services $script:System)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be $script:Plant
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $app
        $f[0].Evidence | Should -Match '^how=create; item=dir; image=[^;]*svc\.exe; manifest=none; '
        $f[0].Evidence | Should -Match 'loader=service:Acme:LocalSystem; loader-class=system; '
        $f[0].Evidence | Should -Match 'redirected-imports=version\.dll; set-source=live-knowndlls; plant-dir=[^;]*svc\.exe\.local; boundary=true; '
        $f[0].Evidence | Should -Match '-> AppendData/AddSubdirectory$'
        $f[0].Description | Should -Match 'accepts no new files from a standard user'
    }
    It 'is a lead without boundary for a manifest that names an assembly' {
        $f = @(Invoke-DotLocal -App (New-App -Program @{ Manifest = $script:WithAssembly }) -Acl @{ '' = $script:AddFolder } -Services $script:System)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'side-by-side=Microsoft\.Windows\.Common-Controls; '
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Match 'not documented and was not verified here, so this is a lead'
    }
    It 'reports nothing for a manifest without assemblies, with DevOverrideEnable <Override>' -ForEach @(@{ Override = 'absent' }, @{ Override = '1' }) {
        @(Invoke-DotLocal -App (New-App -Program @{ Manifest = $script:NoAssembly }) -Acl @{ '' = $script:AddFolder } -Services $script:System -Override $Override).Count | Should -Be 0
    }
    It 'writes DevOverrideEnable <Override> down and grades the same' -ForEach @(@{ Override = 'absent' }, @{ Override = '0' }, @{ Override = '1' }, @{ Override = 'not-read' }) {
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Services $script:System -Override $Override)
        "$($f[0].Severity) $($f[0].Confidence)" | Should -Be 'HIGH Confirmed'
        $f[0].Evidence | Should -Match "devoverride=$Override;"
    }
    It 'is not Confirmed when <Case>' -ForEach @(
        @{ Case = 'the program imports KnownDLLs, API sets and mscoree only'; Program = @{ Imports = @('KERNEL32.dll', 'api-ms-win-crt-heap-l1-1-0.dll', 'mscoree.dll') }; Want = 'redirected-imports=none-found' }
        @{ Case = 'the KnownDLLs of the host were not read'; Known = @(); Want = 'set-source=static-fallback' }
        # The registry does not list the DLLs a KnownDLL depends on, and Windows takes those for known too.
        @{ Case = 'only the registry list of KnownDLLs was read'; Known = @(); Want = 'redirected-imports=version\.dll; set-source=registry'
            Then = { Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@('kernel32.dll') } } }
        @{ Case = 'the program limits its DLL search'; Program = @{ LoadFlags = 0x800 }; Want = 'dependent-load-flags=0x800' }
        @{ Case = 'the type of the service was not read'; Services = @{ Acme = -1 }; Want = 'loader-class=system' }
        @{ Case = 'the context says that its account is not certain'; Want = 'loader-class=system'
            Then = { foreach ($c in @($script:TT.Index.Map.Values | ForEach-Object { $_ })) { $c | Add-Member -NotePropertyName Unsure -NotePropertyValue 'the account' -Force } } }
    ) {
        $a = @{ App = (New-App -Program $(if ($Program) { $Program } else { @{} })); Acl = @{ '' = $script:AddFolder }; Services = $script:System }
        if ($null -ne $Known) { $a.Known = $Known }
        if ($Services) { $a.Services = $Services }
        if ($Then) { $a.Then = $Then }
        $f = @(Invoke-DotLocal @a)
        $f.Count | Should -Be 1
        "$($f[0].Severity) $($f[0].Confidence)" | Should -Be 'HIGH Inferred'
        $f[0].Evidence | Should -Match $Want
        $f[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'counts a program that asks for elevation' {
        $f = @(Invoke-DotLocal -App (New-App -Program @{ Manifest = $script:AdminAssembly }) -Acl @{ '' = $script:AddFolder })
        "$($f.Count) $($f[0].Severity) $($f[0].Confidence)" | Should -Be '1 HIGH Inferred'
        $f[0].Evidence | Should -Match 'loader=manifest:requireAdministrator; loader-class=elevated'
    }
    It 'is LOW, once per folder, when nobody privileged runs the programs' {
        $app = New-App
        foreach ($n in 'b.exe', 'c.scr', 'd.exe', 'e.exe', 'f.exe', 'g.exe') { New-Program -Path (Join-Path $app $n) }
        New-Program -Path (Join-Path $app 'inert.exe') -Manifest $script:NoAssembly
        $f = @(Invoke-DotLocal -App $app -Acl @{ '' = $script:AddFolder })
        $f.Count | Should -Be 1
        "$($f[0].Severity) $($f[0].Confidence)" | Should -Be 'LOW Inferred'
        $f[0].Title | Should -Match '7 programs'
        $f[0].Evidence | Should -Match '\(\+2 more\)'
        $f[0].Evidence | Should -Not -Match 'boundary=|loader-lookup|inert'
    }
    It 'stays HIGH, as a lead, when the tasks of the host were not all read' {
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Tasks 'partial')
        "$($f.Count) $($f[0].Severity) $($f[0].Confidence)" | Should -Be '1 HIGH Inferred'
        $f[0].Evidence | Should -Match 'loader-lookup=incomplete'
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Match 'Severity stays HIGH for that reason'
    }
    It 'does not count a per-user service as another account' {
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Services @{ AcmeUser = 0x50 })
        "$($f.Count) $($f[0].Severity)" | Should -Be '1 LOW'
        $f[0].Evidence | Should -Match 'loader=none-found'
    }
    It 'reports nothing for <Case>' -ForEach @(
        @{ Case = 'read and execute'; Acl = @() }
        # Stock ACLs. In a ProgramData subfolder and in Windows\Temp users may add files as well.
        @{ Case = 'Program Files'; Acl = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-3-0:0x10000000:io', 'allow:S-1-15-2-1:0x1200a9', 'allow:S-1-15-2-2:0x1200a9') }
        @{ Case = 'a ProgramData subfolder'; Acl = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-5-32-545:0x116', 'allow:S-1-3-0:0x10000000:io') }
        @{ Case = 'Windows\Temp'; Acl = @('allow:S-1-5-32-545:0x100026') }
        @{ Case = 'a folder of a user profile'; Acl = @('allow:S-1-5-18:0x1f01ff', 'allow:S-1-5-21-1-2-3-1001:0x1f01ff') }
        # The folder accepts files: install-dir.user-writable has it.
        @{ Case = 'Modify for Users'; Acl = @('allow:S-1-5-32-545:0x1301bf') }
        @{ Case = 'WriteDAC for Users'; Acl = @('allow:S-1-5-32-545:0x40000') }
        @{ Case = 'a NULL DACL'; Acl = 'NULL' }
        # No right to add a folder.
        @{ Case = 'an inherit-only entry'; Acl = @('allow:S-1-5-32-545:0x4:io') }
        @{ Case = 'a right that is denied'; Acl = @('deny:S-1-1-0:0x4', 'allow:S-1-5-32-545:0x4') }
        @{ Case = 'an application package group'; Acl = @('allow:S-1-15-2-1:0x4') }
    ) {
        @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $Acl } -Services $script:System).Count | Should -Be 0
    }
    It 'reports a program in a drive root only when a service starts it there: <Case>' -ForEach @(
        @{ Case = 'one does'; Services = @{ Acme = 0x10 }; Manifest = ''; Want = 1 }
        @{ Case = 'nothing does'; Services = @{}; Manifest = ''; Want = 0 }
        @{ Case = 'it only asks for elevation'; Services = @{}; Manifest = 'AdminAssembly'; Want = 0 }
    ) {
        $m = ''
        if ($Manifest) { $m = Get-Variable -Name $Manifest -Scope Script -ValueOnly }
        $app = New-App -Program @{ Manifest = $m }
        # The stock ACL of a drive root.
        $acl = @{ '' = @('allow:S-1-5-11:0x100004', 'allow:S-1-5-11:0x1301bf:io', 'allow:S-1-5-32-545:0x1200a9') }
        @(Invoke-DotLocal -App $app -Path (Join-Path $app 'svc.exe') -Acl $acl -Services $Services -Tasks 'partial' -DriveRoot).Count | Should -Be $Want
    }
    It 'knows a drive root' {
        $root = [IO.Path]::GetPathRoot($script:Work)
        InModuleScope TCPK -Parameters @{ r = $root; w = $script:Work } { param($r, $w) "$(Test-TcpkDotLocalDriveRoot -Path $r) $(Test-TcpkDotLocalDriveRoot -Path $w)" } | Should -Be 'True False'
    }
    It 'is blocked by a file of that name' {
        # Windows does not read the file, so it makes no difference who can write it.
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local') -Acl @{ '' = $script:AddFolder; 'svc.exe.local' = 'allow:S-1-5-32-545:0x1301bf' } -Services $script:System)
        "$($f.RuleId)" | Should -Be $script:Present
    }
    It 'is INFO and not tied to the target when the path holds the whole machine' {
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Services $script:System -TooBroad)
        "$($f.Count) $($f[0].Severity) $($f[0].AttributionBasis)" | Should -Be '1 INFO unproven'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }
    It 'takes a single program as the target and leaves its neighbours alone' {
        $app = New-App -Local 'b.exe.local/'
        New-Program -Path (Join-Path $app 'b.exe')
        $f = @(Invoke-DotLocal -App $app -Path (Join-Path $app 'svc.exe') -Acl @{ '' = $script:AddFolder } -Services $script:System `
            -Then { $script:TT.Walked = @(); Mock Get-TcpkPeFiles { $script:TT.Walked += $Path; Get-Item -LiteralPath $Path } })
        "$($f.Count) $($f[0].Severity) $($f[0].Confidence)" | Should -Be '1 HIGH Confirmed'
        $f[0].Evidence | Should -Not -Match 'b\.exe'
        # The folder can be a drive root: the lookup of the loader does not walk it either.
        InModuleScope TCPK { @($script:TT.Walked | Select-Object -Unique) -join ',' } | Should -Be (Join-Path $app 'svc.exe')
    }
    It 'reads the permissions of a real folder' -Skip:(-not $script:CanSetAcl) {
        $app = New-App
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$me)(A;OICI;FA;;;BA)(A;;0x1200ad;;;BU)", 'Access')
        Set-Acl -LiteralPath $app -AclObject $sd
        $r = InModuleScope TCPK -Parameters @{ d = $app } { param($d) Get-TcpkDotLocalFolderAccess -Path $d }
        "$($r.Ok) $($r.AddFolder.Count) $($r.AddFile.Count)" | Should -Be 'True 1 0'
    }
}

Describe 'The .local folder exists with an ACL of its own' {
    It 'is HIGH and Confirmed when a standard user can add a DLL that a LocalSystem program imports' {
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl @{ 'svc.exe.local' = $script:AddFile } -Services $script:System)
        $p = Select-Rule $f $script:Plant
        "$($f.Count) $($p.Count) $($p[0].Severity) $($p[0].Confidence)" | Should -Be '2 1 HIGH Confirmed'
        $p[0].File | Should -BeLike '*svc.exe.local'
        $p[0].Evidence | Should -Match '^how=add; item=dir; .*redirected-imports=version\.dll; .*plant-dir=[^;]*svc\.exe\.local; boundary=true; '
        (Select-Rule $f $script:Present)[0].Evidence | Should -Match 'redirect-dir-writable=[^;]+ -> WriteData/AddFile'
    }
    It 'stays INFO when nobody privileged runs the program' -ForEach @(@{ Tasks = 'evaluated' }, @{ Tasks = 'partial' }) {
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl @{ 'svc.exe.local' = $script:AddFile } -Tasks $Tasks)
        "$($f.Count) $($f[0].RuleId) $($f[0].Severity)" | Should -Be "1 $($script:Present) INFO"
    }
    It 'stays INFO when the program folder accepts files anyway' {
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl @{ '' = $script:AddFile; 'svc.exe.local' = $script:AddFile } -Services $script:System)
        "$($f.Count) $($f[0].RuleId)" | Should -Be "1 $($script:Present)"
    }
    It 'tells adding a DLL from replacing one: <Case>' -ForEach @(
        @{ Case = 'the imported name is taken and cannot be removed'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=add Inferred' }
        @{ Case = 'the imported name is taken and can be removed'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x42' }; Want = 'how=add Confirmed' }
        @{ Case = 'the imported DLL can be overwritten'; Acl = @{ 'svc.exe.local/version.dll' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=replace Confirmed' }
        @{ Case = 'a DLL that is not imported can be overwritten'; Acl = @{ 'svc.exe.local/extra.dll' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=replace Inferred' }
        @{ Case = 'files can be added and the imported DLL overwritten'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x2'; 'svc.exe.local/version.dll' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=replace Confirmed' }
        @{ Case = 'a subfolder can be added, which plain names ignore'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x4' }; Want = '' }
        @{ Case = 'nothing is open'; Acl = @{}; Want = '' }
    ) {
        $app = New-App -Local 'svc.exe.local/', 'svc.exe.local/version.dll', 'svc.exe.local/extra.dll'
        $p = Select-Rule @(Invoke-DotLocal -App $app -Acl $Acl -Services $script:System) $script:Plant
        "$(@($p | ForEach-Object { "$($_.Evidence.Split(';')[0]) $($_.Confidence)" }) -join ',')" | Should -Be $Want
    }
    It 'knows an imported module that is not named .dll: <Case>' -ForEach @(
        @{ Case = 'it can be overwritten'; Acl = @{ 'svc.exe.local/winspool.drv' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=replace Confirmed' }
        @{ Case = 'its name is taken and cannot be removed'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=add Inferred' }
        @{ Case = 'another file that is no DLL can be overwritten'; Acl = @{ 'svc.exe.local/notes.txt' = 'allow:S-1-5-32-545:0x2' }; Want = '' }
    ) {
        $app = New-App -Local 'svc.exe.local/', 'svc.exe.local/winspool.drv', 'svc.exe.local/notes.txt' -Program @{ Imports = @('KERNEL32.dll', 'WINSPOOL.DRV') }
        $p = Select-Rule @(Invoke-DotLocal -App $app -Acl $Acl -Services $script:System) $script:Plant
        "$(@($p | ForEach-Object { "$($_.Evidence.Split(';')[0]) $($_.Confidence)" }) -join ',')" | Should -Be $Want
    }
    It 'says about the program folder only what was read: <Case>' -ForEach @(
        @{ Case = 'read'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x2' }; Yes = '^The program folder accepts no new files'; No = 'not read' }
        @{ Case = 'not read'; Acl = @{ '' = 'DENY'; 'svc.exe.local' = 'allow:S-1-5-32-545:0x2' }; Yes = '^The permissions of the program folder were not read\. A standard user can add files'; No = 'accepts no new files|is protected' }
    ) {
        $p = Select-Rule @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl $Acl -Services $script:System) $script:Plant
        "$($p.Count) $($p[0].Severity)" | Should -Be '1 HIGH'
        $p[0].Description | Should -Match $Yes
        $p[0].Description | Should -Not -Match $No
    }
    It 'side-by-side form, <Case>' -ForEach @(
        @{ Case = 'an assembly folder can be added'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x4' }; Want = 'how=add-folder HIGH Inferred' }
        @{ Case = 'an assembly folder accepts files'; Acl = @{ 'svc.exe.local/asm' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=add HIGH Inferred' }
        @{ Case = 'a DLL of an assembly can be overwritten'; Acl = @{ 'svc.exe.local/asm/comctl32.dll' = 'allow:S-1-5-32-545:0x2' }; Want = 'how=replace HIGH Inferred' }
        @{ Case = 'only files can be added beside the assembly folders'; Acl = @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x2' }; Want = '' }
    ) {
        $app = New-App -Local 'svc.exe.local/', 'svc.exe.local/asm/', 'svc.exe.local/asm/comctl32.dll' -Program @{ Manifest = $script:WithAssembly }
        $p = Select-Rule @(Invoke-DotLocal -App $app -Acl $Acl -Services $script:System) $script:Plant
        "$(@($p | ForEach-Object { "$($_.Evidence.Split(';')[0]) $($_.Severity) $($_.Confidence)" }) -join ',')" | Should -Be $Want
        "$($p.Evidence)" | Should -Not -Match 'boundary='
    }
    It 'is LOW when only a new assembly folder is possible and nobody privileged runs the program' {
        $app = New-App -Local 'svc.exe.local/' -Program @{ Manifest = $script:WithAssembly }
        $p = Select-Rule @(Invoke-DotLocal -App $app -Acl @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x4' }) $script:Plant
        "$($p.Count) $($p[0].Severity)" | Should -Be '1 LOW'
        # With AddFile as well the folder is in install-dir.user-writable.
        (Select-Rule @(Invoke-DotLocal -App $app -Acl @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x6' }) $script:Plant).Count | Should -Be 0
    }
    It 'reports no plant for a manifest without assemblies' {
        $app = New-App -Local 'svc.exe.local/' -Program @{ Manifest = $script:NoAssembly }
        (Select-Rule @(Invoke-DotLocal -App $app -Acl @{ 'svc.exe.local' = 'allow:S-1-5-32-545:0x1301bf' } -Services $script:System -Override '1') $script:Plant).Count | Should -Be 0
    }
}

Describe 'What could not be read' {
    It 'names <Case>' -ForEach @(
        @{ Case = 'the program folder'; Local = @(); Acl = @{ '' = 'DENY' }; Want = '\(ACL\)' }
        @{ Case = 'the .local folder'; Local = @('svc.exe.local/'); Acl = @{ 'svc.exe.local' = 'DENY' }; Want = 'svc\.exe\.local \(ACL\)' }
        @{ Case = 'a DLL in it'; Local = @('svc.exe.local/', 'svc.exe.local/version.dll'); Acl = @{ 'svc.exe.local/version.dll' = 'DENY' }; Want = 'version\.dll \(ACL\)' }
        @{ Case = 'a program that is no PE'; Local = @('svc.exe'); Acl = @{ '' = 'allow:S-1-5-32-545:0x4' }; Want = 'svc\.exe \(manifest: not-read\)' }
        @{ Case = 'a manifest under another id'; Local = @(); Program = @{ ManifestId = 5 }; Acl = @{ '' = 'allow:S-1-5-32-545:0x4' }; Want = 'manifest: embedded-id-5' }
    ) {
        $prog = @{}
        if ($Program) { $prog = @{ ManifestId = 5; Manifest = $script:NoAssembly } }
        $f = @(Invoke-DotLocal -App (New-App -Local $Local -Program $prog) -Acl $Acl -Services $script:System)
        (Select-Rule $f $script:Plant).Count | Should -Be 0
        $u = Select-Rule $f $script:Unread
        "$($u.Count) $($u[0].Severity) $($u[0].Confidence)" | Should -Be '1 INFO Skipped'
        $u[0].Evidence | Should -Match "not-read=1; first=.*$Want"
    }
    It 'judges no permission on a share and says so' {
        $f = @(Invoke-DotLocal -App (New-App -Local 'svc.exe.local/') -Acl @{ '' = $script:AddFolder; 'svc.exe.local' = $script:AddFile } -Services $script:System `
            -Then { Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } } })
        (Select-Rule $f $script:Plant).Count | Should -Be 0
        (Select-Rule $f $script:Present)[0].Evidence | Should -Match 'redirect-dir-writable=not-evaluated'
        (Select-Rule $f $script:Unread)[0].Evidence | Should -Match 'on a share'
        InModuleScope TCPK { $script:TT.AclReads } | Should -Be 0
    }
    It 'says that the time budget ran out' {
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Services $script:System -Then { Mock Test-TcpkCheckBudgetExpired { $true } })
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be $script:Unread
        $f[0].Evidence | Should -Match 'time budget used up'
    }
    It 'does not take a lookup that the budget cut short for a result' {
        # Expired from the moment the programs of the target are listed for the loader lookup.
        $then = {
            Mock Test-TcpkCheckBudgetExpired { [bool]$script:TT.Late }
            Mock Get-TcpkImporterLoaderContext { $script:TT.Late = $true; [pscustomobject]@{ Contexts = @(); Class = 'none-found'; Privileged = $false; Token = 'none-found'; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' } }
        }
        $f = Select-Rule @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Then $then) $script:Plant
        "$($f.Count) $($f[0].Severity) $($f[0].Confidence)" | Should -Be '1 HIGH Inferred'
        $f[0].Evidence | Should -Match 'programs:cut; loader-lookup=incomplete'
    }
    It 'looks at what is present first' {
        $app = New-App
        foreach ($n in 'a.exe', 'z.exe') { New-Program -Path (Join-Path $app $n) }
        [IO.File]::WriteAllText((Join-Path $app 'z.exe.local'), '')
        # Time for the list and for one program.
        $f = @(Invoke-DotLocal -App $app -Then { $script:TT.Calls = 0; Mock Test-TcpkCheckBudgetExpired { $script:TT.Calls++; $script:TT.Calls -gt 5 } })
        (Select-Rule $f $script:Present).Count | Should -Be 1
        (Select-Rule $f $script:Unread).Count | Should -Be 1
    }
}

Describe 'How it fits in' {
    It 'reads one folder once and opens no program of a healthy install' {
        $app = New-App
        foreach ($n in 1..20) { New-Program -Path (Join-Path $app "p$n.exe") }
        $f = @(Invoke-DotLocal -App $app -Services $script:System -Then {
            Mock Read-TcpkPe { throw 'opened a program' }
            Mock Get-TcpkImporterLoaderContext { throw 'looked for a loader' }
        })
        $f.Count | Should -Be 0
        InModuleScope TCPK { $script:TT.AclReads } | Should -Be 2
    }
    It 'forgets the target of the audit before' {
        $stale = {
            $k = ConvertTo-TcpkLoaderKey $script:TT.Path
            $script:TcpkLoaderRootIndex[$k] = [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Capped = $false; Reached = $null }
        }
        $f = @(Invoke-DotLocal -App (New-App) -Acl @{ '' = $script:AddFolder } -Services $script:System -Then $stale)
        $f[0].Severity | Should -Be 'HIGH'
    }
    It 'keeps every finding apart in the redundancy pass' {
        $app = New-App -Local 'svc.exe.local/'
        New-Program -Path (Join-Path $app 'b.exe')
        New-Program -Path (Join-Path $app 'c.exe') -Manifest $script:AdminAssembly
        New-Program -Path (Join-Path $app 'd.exe') -Manifest $script:WithAssembly
        $f = @(Invoke-DotLocal -App $app -Acl @{ '' = $script:AddFolder; 'svc.exe.local' = $script:AddFile } -Services $script:System)
        # svc.exe: present and plantable. b.exe, c.exe, d.exe: another manifest or another loader each.
        $f.Count | Should -Be 5
        $k = @(InModuleScope TCPK -Parameters @{ f = $f } { param($f) $f | Invoke-TcpkRedundancyCorrelation })
        $k.Count | Should -Be 5
    }
    It 'keeps two groups of the same size in one folder' {
        # Triage drops a finding with the rule, file and title of another one.
        $app = New-App
        New-Program -Path (Join-Path $app 'b.exe')
        foreach ($n in 'c.exe', 'd.exe') { New-Program -Path (Join-Path $app $n) -Manifest $script:WithAssembly }
        $f = @(@(Invoke-DotLocal -App $app -Acl @{ '' = $script:AddFolder }) | Resolve-TcpkFindings -NoAggregate)
        "$($f.Count) $(@($f.Severity) -join ',')" | Should -Be '2 LOW,LOW'
        foreach ($n in 'svc.exe', 'b.exe', 'c.exe', 'd.exe') { "$($f.Evidence)" | Should -BeLike "*$n*" }
    }
    It 'scores the weakness as an escalation and the records as hardening' {
        $a = InModuleScope TCPK {
            foreach ($id in 'dllredirect.dotlocal-plantable', 'dllredirect.dotlocal', 'dllredirect.dotlocal-unread') {
                foreach ($m in $script:TcpkCvssRuleArchetype) { if ($id -match $m.Rx) { $m.A; break } }
            }
        }
        $a -join ',' | Should -Be 'local-privesc,hardening,hardening'
    }
}
