#requires -Version 5.1
# Test-TcpkNativeLoadLibrary and the reader behind it. The images are built from bytes with real call
# instructions (_LoadSitePe.ps1) and never run. Permissions, services, PATH and System32 are a model.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadSitePe.ps1')

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-loadlib-' + [guid]::NewGuid().ToString('N'))
    function New-FixDir([string]$Name) {
        $x = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $x -Force | Out-Null
        return $x
    }
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null

    function Read-Sites([string]$Path) { InModuleScope TCPK -Parameters @{ f = $Path } { param($f) Get-TcpkNativeLoadSites -Path $f } }

    # One program with these calls in a directory of its own. Returns its path.
    function New-App([string]$Dir, [object[]]$Calls = @(), [string[]]$Strings = @(), [string]$Name = 'acme.exe', [object[]]$Imports = @(), [string[]]$Kernel = @()) {
        $f = Join-Path (New-FixDir $Dir) $Name
        New-LoadSitePe -Path $f -Calls $Calls -Strings $Strings -Imports $Imports -Kernel $Kernel
        return $f
    }

    # Runs the check on a modelled host.
    #   -Service    programs a service runs as LocalSystem
    #   -Hosted     DLLs svchost.exe loads for a service as LocalSystem
    #   -Writable   directories a standard user can add files to; -Unread: their permissions are refused
    #   -PathPlant  a machine PATH directory a standard user can write
    #   -OnPath     names a machine PATH directory holds
    #   -Sys        names in the system directory; -Known: KnownDLLs
    #   -Risk       leaf name -> replaceable, missing, unread or throw, for a file named by path
    #   -SlowRead   milliseconds it takes to read one image; -MaxSeconds: as the parameter of the check
    #   -Links      leaf names that are links to a share
    #   -Tasks      state of the task lookup
    #   -User       a local user with write access to the directory of the program, where no group has it
    #   -Policy     image-load policy of every program: MicrosoftSignedOnly or PreferSystem32
    #   -Repaired   runs the check twice and returns the second result; nothing is writable by then
    #   -Aces       directory -> ACE records: permissions then go through the module's evaluator
    function Invoke-Load {
        param(
            [Parameter(Mandatory)][string]$Path, [string[]]$Service = @(), [string[]]$Hosted = @(), [string[]]$Writable = @(), [string[]]$Unread = @(), [string]$PathPlant = '',
            [string[]]$OnPath = @(), [string[]]$Sys = @(), [string[]]$Known = @(), [hashtable]$Risk = @{}, [string[]]$Links = @(), [string]$Tasks = 'evaluated', [hashtable]$Aces = $null,
            [switch]$Off, [string]$Bar = '', [switch]$Expired, [switch]$NoReader, [switch]$Repaired, [string]$Policy = '', [string]$User = '',
            [int]$SlowRead = 0, [int]$MaxSeconds = 180
        )
        $o = @{ Path = $Path; Svc = $Service; Hosted = $Hosted; PP = $PathPlant; OnPath = $OnPath; Sys = $Sys; Known = $Known; Risk = $Risk; Links = $Links; Tasks = $Tasks
            Aces = $Aces; On = -not $Off; Bar = $Bar; Expired = [bool]$Expired; Policy = $Policy; User = $User; Repaired = [bool]$Repaired; NoReader = [bool]$NoReader; Slow = $SlowRead; Max = $MaxSeconds; Fix = $script:FixDir; W = @($Writable | ForEach-Object { $_.ToLowerInvariant() })
            U = @($Unread | ForEach-Object { $_.ToLowerInvariant() }); Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $script:Asked = $o.Asked
        @(InModuleScope TCPK -Parameters @{ o = $o } {
            param($o)
            $script:TT = $o
            Mock Test-TcpkDllResolveOnWindows { $script:TT.On }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Test-TcpkDllInSystemDirs { if (-not $script:TT.On) { return $null }; $script:TT.Sys -contains $Stem }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT.Known) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Mock Get-TcpkPathFirstHolder { if ($script:TT.OnPath -contains $Stem) { 0 } else { -1 } }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkMachinePathPlantDirs { if ($script:TT.PP) { [pscustomobject]@{ Dir = $script:TT.PP; Exists = $true; Anchor = $script:TT.PP; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 1 } } }
            Mock Get-TcpkCwdSearchPolicy { [pscustomobject]@{ SafeModeOff = $false } }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; D = '\Device\HarddiskVolume4'; S = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
            Mock Get-TcpkServiceDllRemoteLink { $script:TT.Asked.Add("$Path"); if ($script:TT.Links -contains ("$Path" -split '[\\/]')[-1]) { [pscustomobject]@{ Path = '\\srv\x' } } }
            Mock Get-TcpkStartedFileRisk {
                $script:TT.Asked.Add("$Path")
                $s = "$($script:TT.Risk[("$Path" -split '[\\/]')[-1]])"
                $r = [pscustomobject]@{ State = $s; Dir = 'C:\Acme'; Grants = @(); Unread = '' }
                if ($s -eq 'throw') { throw 'The path is too long.' }
                if ($s -eq 'unread') { $r.State = ''; $r.Unread = "$Path" } elseif ($s) { $r.Grants = @('BUILTIN\Users -> WriteData/AddFile') }
                $r
            }
            Mock Get-TcpkStockAclNote { '' }
            if ($o.Bar) { Mock Get-TcpkDllDirBar { $script:TT.Bar } }
            if ($o.Aces) { Mock Get-TcpkFileAceList { [pscustomobject]@{ Ok = $true; Aces = @($script:TT.Aces[$Path]); Error = '' } } }
            else {
                Mock Get-TcpkPlantGrants {
                    $x = "$([IO.Path]::GetDirectoryName($Path))".TrimEnd('\', '/').ToLowerInvariant()
                    if ($script:TT.U -contains $x) { return [pscustomobject]@{ Ok = $false; Anchor = $x; Needed = ''; Grants = @() } }
                    $g = @()
                    if ($script:TT.W -contains $x) { $g = @('BUILTIN\Users -> WriteData/AddFile') }
                    [pscustomobject]@{ Ok = $true; Anchor = $x; Needed = 'WriteData/AddFile'; Grants = $g }
                }
                Mock Get-TcpkNamedUserWrite { [pscustomobject]@{ User = $script:TT.User; Contexts = @($Contexts); Unknown = @() } }
            }
            if ($o.Expired) {
                $script:TT.Files = @(Get-TcpkPeFiles -Path $o.Path)
                Mock Get-TcpkPeFiles { $script:TT.Files }
                Mock Test-TcpkCheckBudgetExpired { $true }
            }
            if ($o.Policy) {
                $script:TT.Pol = [pscustomobject]@{ MicrosoftSignedOnly = ($o.Policy -eq 'MicrosoftSignedOnly'); PreferSystem32 = ($o.Policy -eq 'PreferSystem32'); Token = $o.Policy }
                Mock Get-TcpkImporterImageLoadPolicy { $script:TT.Pol }
                Mock Get-TcpkImageLoadPolicy { $script:TT.Pol }
            }
            if ($o.NoReader) { Mock Initialize-TcpkLoadSiteReader { $false } }
            if ($o.Slow) { $null = Initialize-TcpkLoadSiteReader; Mock Initialize-TcpkLoadSiteReader { Start-Sleep -Milliseconds $script:TT.Slow; $true } }
            $map = @{}
            foreach ($s in $o.Svc) { Add-TcpkLoaderEntry -Map $map -Key (ConvertTo-TcpkLoaderKey $s) -Context (New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system') }
            $dlls = @{}
            foreach ($s in $o.Hosted) { Add-TcpkLoaderEntry -Map $dlls -Key (ConvertTo-TcpkLoaderKey $s) -Context (New-TcpkLoaderContext -Kind 'service' -Name 'AcmeHost' -Account 'LocalSystem' -Class 'system' -HostImage (Join-Path $o.Fix 'sys/svchost.exe')) }
            $script:TT.Index = [pscustomobject]@{ Map = $map; Services = 'evaluated'; Tasks = $o.Tasks; Hosted = $dlls; ServiceDlls = 'evaluated' }
            Mock Get-TcpkLoaderHostIndex { $script:TT.Index }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            Clear-TcpkLoaderContextCache -IncludeHost
            try {
                if ($o.Repaired) { $null = Test-TcpkNativeLoadLibrary -Path $o.Path; $script:TT.W = @() }
                Test-TcpkNativeLoadLibrary -Path $o.Path -MaxSeconds $o.Max
            } finally {
                Clear-TcpkDllResolveCache -IncludeHostConstant
                Clear-TcpkLoaderContextCache -IncludeHost
            }
        })
    }
    function Get-Plant($R) { return @($R | Where-Object RuleId -eq 'dllsearch.loadlibrary-plantable') }
    function Get-Loose($R) { return @($R | Where-Object RuleId -eq 'dllsearch.loadlibrary-unresolved') }
    function Get-Open($R) { return @($R | Where-Object RuleId -eq 'dllsearch.loadlibrary-not-evaluated') }
    New-LoadSitePe -Path (Join-Path (New-FixDir 'sys') 'svchost.exe') -NoLoader
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Reading the calls (x86: <X86>)' -ForEach @(@{ X86 = $false }, @{ X86 = $true }) {
    BeforeAll {
        $script:Img = Join-Path (New-FixDir "read-$X86") 'a.exe'
        New-LoadSitePe -Path $script:Img -X86:$X86 -Calls @(
            (Site 'wide.dll'), (Site 'narrow.dll' 'LoadLibraryA'), (Site 'noext' 'LoadLibraryA'), (Site 'sys32.dll' 'LoadLibraryExW' 0x800), (Site 'zero.dll' 'LoadLibraryExA' 0),
            (Site 'hidden.dll' 'LoadLibraryExW' -1), (Site 'stub.dll' -Form 'stub'), (Site 'reg.dll' -Form 'reg'), (Site 'regnoext' -Form 'reg'),
            (Site 'between.dll' -Form 'gone'), (Site 'handle.dll' -Form 'other'))
        $script:Got = Read-Sites $script:Img
    }
    It 'finds <Name> with its function and flags' -ForEach @(
        @{ Name = 'wide.dll'; Fn = 'LoadLibraryW'; Flags = 0 }
        @{ Name = 'narrow.dll'; Fn = 'LoadLibraryA'; Flags = 0 }
        @{ Name = 'noext'; Fn = 'LoadLibraryA'; Flags = 0 }
        @{ Name = 'sys32.dll'; Fn = 'LoadLibraryExW'; Flags = 0x800 }
        @{ Name = 'zero.dll'; Fn = 'LoadLibraryExA'; Flags = 0 }
        @{ Name = 'hidden.dll'; Fn = 'LoadLibraryExW'; Flags = -1 }
        @{ Name = 'stub.dll'; Fn = 'LoadLibraryW'; Flags = 0 }
        @{ Name = 'reg.dll'; Fn = 'LoadLibraryW'; Flags = 0 }
    ) {
        $c = @($script:Got.Calls | Where-Object Name -eq $Name)
        $c.Count | Should -Be 1
        $c[0].Function | Should -Be $Fn
        $c[0].Flags | Should -Be $Flags
    }
    It 'takes no string that goes to another function' { @($script:Got.Calls.Name) | Should -Not -Contain 'handle.dll' }
    It 'takes no string with another call before the load' { @($script:Got.Calls.Name) | Should -Not -Contain 'between.dll' }
    It 'takes only a .dll name through a register' { @($script:Got.Calls.Name) | Should -Not -Contain 'regnoext' }
    It 'counts the calls without a literal' { $script:Got.OpenCalls | Should -Be 2 }
}

Describe 'Reading an image' {
    It 'needs no type of System.Core.dll, which Windows PowerShell does not give the compiler' {
        InModuleScope TCPK { $script:TcpkLoadSiteSource } | Should -Not -Match 'HashSet<|System\.Linq'
    }
    It 'keeps the call that searches furthest when a name is loaded twice' {
        $f = New-App 'twice' @((Site 'x.dll' 'LoadLibraryExW' 0x800), (Site 'X.DLL' 'LoadLibraryExW' 0x1000), (Site 'x.dll' 'LoadLibraryExW' 0x2))
        $r = Read-Sites $f
        @($r.Calls).Count | Should -Be 1
        $r.Calls[0].Reach | Should -Be 'app-dir'
    }
    It 'sees no call without the import' {
        $f = Join-Path (New-FixDir 'noload') 'a.exe'
        New-LoadSitePe -Path $f -NoLoader -Strings 'x.dll'
        $r = Read-Sites $f
        $r.ImportsLoader | Should -BeFalse
        @($r.Calls).Count | Should -Be 0
    }
    It 'reads names but no calls for another processor' {
        $f = Join-Path (New-FixDir 'arm') 'a.exe'
        New-LoadSitePe -Path $f -Machine 0xAA64 -Calls @((Site 'x.dll'))
        $r = Read-Sites $f
        $r.CodeRead | Should -BeFalse
        @($r.Calls).Count | Should -Be 0
        @($r.Names) | Should -Contain 'x.dll'
    }
    It 'takes whole names only, narrow and wide, and nothing behind the sections' {
        $f = Join-Path (New-FixDir 'names') 'a.exe'
        New-LoadSitePe -Path $f -Strings 'one.dll', 'cannot load two.dll', 'C:\dir\three.dll', 'four.dll.config' -WideStrings 'five.dll' -Tail ([Text.Encoding]::ASCII.GetBytes("`0payload.dll`0"))
        $n = @((Read-Sites $f).Names)
        $n | Should -Contain 'one.dll'
        $n | Should -Contain 'five.dll'
        foreach ($x in 'two.dll', 'three.dll', 'four.dll', 'payload.dll') { $n | Should -Not -Contain $x }
    }
    It 'says when there are more names than it keeps' {
        $f = Join-Path (New-FixDir 'cap') 'a.exe'
        New-LoadSitePe -Path $f -Strings 'one.dll', 'two.dll', 'three.dll'
        $r = InModuleScope TCPK -Parameters @{ f = $f } {
            param($f)
            $keep = $script:TcpkLoadSiteMaxNames
            try { $script:TcpkLoadSiteMaxNames = 2; Get-TcpkNativeLoadSites -Path $f } finally { $script:TcpkLoadSiteMaxNames = $keep }
        }
        $r.NamesCapped | Should -BeTrue
        @($r.Names).Count | Should -Be 2
    }
    It 'finds the text SetDefaultDllDirectories, and leaves out the table of the C runtime' {
        (Read-Sites (New-App 'dd1' -Strings 'SetDefaultDllDirectories', 'SetDllDirectoryW')).NamesDefaultDirs | Should -BeTrue
        (Read-Sites (New-App 'dd2' -Strings 'CreateSymbolicLinkW', 'SetDefaultDllDirectories', 'EnumSystemLocalesEx')).NamesDefaultDirs | Should -BeFalse
        (Read-Sites (New-App 'dd3')).NamesDefaultDirs | Should -BeFalse
    }
    It 'says why a file was not read' {
        $dir = New-FixDir 'bad'
        $t = Join-Path $dir 'text.dll'
        [IO.File]::WriteAllText($t, 'x' * 600)
        (Read-Sites $t).Why | Should -Be 'not-pe'
        $gone = Read-Sites (Join-Path $dir 'gone.dll')
        $gone.Read | Should -BeFalse
        $gone.Why | Should -Not -BeNullOrEmpty
        $big = InModuleScope TCPK -Parameters @{ f = (New-App 'big') } {
            param($f)
            $keep = $script:TcpkLoadSiteMaxBytes
            try { $script:TcpkLoadSiteMaxBytes = 0x1000; Get-TcpkNativeLoadSites -Path $f } finally { $script:TcpkLoadSiteMaxBytes = $keep }
        }
        $big.Why | Should -Be 'too-large'
    }
    It 'survives an image cut off anywhere' {
        $whole = [IO.File]::ReadAllBytes((New-App 'cut' @((Site 'x.dll'), (Site 'y.dll' 'LoadLibraryExW' 8))))
        $f = Join-Path (New-FixDir 'cut2') 'a.exe'
        foreach ($n in 0, 1, 64, 130, 260, 400, 512, 1030, 1100, 5000, 5200, 6000) {
            [IO.File]::WriteAllBytes($f, [byte[]]@($whole | Select-Object -First $n))
            { Read-Sites $f } | Should -Not -Throw
        }
    }
}

Describe 'What a name and its flags mean' {
    It 'flags <Flags> search: <Want>' -ForEach @(
        @{ Flags = 0; Want = 'search' }, @{ Flags = 0x8; Want = 'search' }, @{ Flags = 0x200; Want = 'app-dir' }, @{ Flags = 0x1000; Want = 'app-dir' }, @{ Flags = 0xA00; Want = 'app-dir' }
        @{ Flags = 0x800; Want = 'closed' }, @{ Flags = 0x400; Want = 'closed' }, @{ Flags = 0x100; Want = 'closed' }, @{ Flags = 0x4000; Want = 'closed' }
        @{ Flags = 0x1; Want = 'no-code' }, @{ Flags = 0x2; Want = 'no-code' }, @{ Flags = 0x20; Want = 'no-code' }, @{ Flags = 0x40; Want = 'no-code' }, @{ Flags = 0x1002; Want = 'no-code' }
        @{ Flags = 0x80; Want = 'signed-only' }, @{ Flags = -1; Want = 'unknown' }
    ) { InModuleScope TCPK -Parameters @{ v = $Flags } { param($v) Get-TcpkLoadFlagReach -Flags $v } | Should -Be $Want }

    It '<Name> is <Want>' -ForEach @(
        @{ Name = 'x.dll'; Want = 'bare' }, @{ Name = 'x'; Want = 'bare' }, @{ Name = 'bin\x.dll'; Want = 'relative' }, @{ Name = 'bin/x.dll'; Want = 'relative' }
        @{ Name = 'C:\Acme\x.dll'; Want = 'absolute' }, @{ Name = 'C:/Acme/x.dll'; Want = 'absolute' }, @{ Name = 'S:\x.dll'; Want = 'network' }, @{ Name = 'Q:\x.dll'; Want = 'other' }
        @{ Name = '\\srv\share\x.dll'; Want = 'network' }, @{ Name = '//srv/share/x.dll'; Want = 'network' }, @{ Name = '\\?\UNC\srv\share\x.dll'; Want = 'network' }
        @{ Name = '.\x.dll'; Want = 'other' }, @{ Name = '..\x.dll'; Want = 'other' }, @{ Name = '\Acme\x.dll'; Want = 'other' }, @{ Name = 'C:x.dll'; Want = 'other' }
        @{ Name = '%TEMP%\x.dll'; Want = 'not-a-name' }, @{ Name = '%s.dll'; Want = 'not-a-name' }, @{ Name = 'x*.dll'; Want = 'not-a-name' }
    ) {
        InModuleScope TCPK -Parameters @{ v = $Name } {
            param($v)
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; S = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
            Get-TcpkLoadNameKind -Name $v
        } | Should -Be $Want
    }
}

Describe 'A healthy installation' {
    BeforeAll {
        # A service with run-time loads of system names and one optional DLL that is not there.
        $script:Ok = New-App 'healthy' @((Site 'version.dll'), (Site 'dbghelp.dll' 'LoadLibraryA'), (Site 'optional.dll')) -Strings 'olddriver.dll', 'version.dll'
        $script:OkDir = Split-Path $script:Ok -Parent
        $script:Sn = @('version.dll', 'dbghelp.dll')
    }
    It 'gives one INFO record and nothing else' {
        $r = @(Invoke-Load -Path $script:OkDir -Service $script:Ok -Sys $script:Sn)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'dllsearch.loadlibrary-unresolved'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Be 'loaded=optional.dll(acme.exe); named=olddriver.dll(acme.exe)'
    }
    It 'stays so with the permissions Windows gives Program Files' {
        . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')
        $r = @(Invoke-Load -Path $script:OkDir -Service $script:Ok -Sys $script:Sn -Aces @{ $script:OkDir = $script:StockAcl['C:\Program Files'] })
        @($r | Where-Object Severity -ne 'INFO').Count | Should -Be 0
        (Get-Open $r).Count | Should -Be 0
        # The same model with one more right is a finding, so the evaluator was asked.
        $w = @(Invoke-Load -Path $script:OkDir -Service $script:Ok -Sys $script:Sn -Aces @{ $script:OkDir = @((Ace 'S-1-5-32-545' 0x2)) })
        (Get-Plant $w).Count | Should -Be 1
    }
    It 'gives nothing when every name is found' {
        $f = New-App 'clean' @((Site 'version.dll'))
        @(Invoke-Load -Path (Split-Path $f -Parent) -Service $f -Sys 'version.dll').Count | Should -Be 0
    }
}

Describe 'A directory a standard user can write' {
    BeforeAll {
        $script:App = New-App 'writable' @((Site 'version.dll'), (Site 'optional.dll' 'LoadLibraryExW' 0x1000), (Site 'late.dll' 'LoadLibraryA'))
        $script:Dir = Split-Path $script:App -Parent
    }
    It 'is one HIGH lead with a boundary for a service' {
        $r = @(Invoke-Load -Path $script:Dir -Service $script:App -Writable $script:Dir -Sys 'version.dll')
        $r.Count | Should -Be 1
        $f = $r[0]
        $f.RuleId | Should -Be 'dllsearch.loadlibrary-plantable'
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match '^names=optional\.dll,late\.dll; system-names=version\.dll; call=LoadLibraryW at rva 0x[0-9A-F]+; load-dir='
        $f.Evidence | Should -Match 'load-dir writable=true; writable-by=BUILTIN'
        $f.Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem; loader-class=system;'
        $f.Evidence | Should -Match ('plant-dir=' + [regex]::Escape($script:Dir) + '; boundary=true')
        $f.Description | Should -Match 'searched before System32'
        $f.Dimension | Should -Be 'dll-runtime-load'
        $f.Subject | Should -Be "$($script:App)|$($script:Dir)"
    }
    It 'is MEDIUM without a boundary when no privileged loader exists' {
        $f = (Get-Plant (Invoke-Load -Path $script:Dir -Writable $script:Dir -Sys 'version.dll'))[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Match 'loader-class=none-found'
        $f.Evidence | Should -Not -Match 'boundary=true|loader-lookup='
    }
    It 'is HIGH without a boundary when the loader lookup was incomplete' {
        $f = (Get-Plant (Invoke-Load -Path $script:Dir -Writable $script:Dir -Sys 'version.dll' -Tasks 'partial'))[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader-lookup=incomplete'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'gives no boundary when the program names SetDefaultDllDirectories' {
        $a = New-App 'dd-dir' @((Site 'optional.dll')) -Strings 'SetDefaultDllDirectories', 'x'
        $d1 = Split-Path $a -Parent
        $f = (Get-Plant (Invoke-Load -Path $d1 -Service $a -Writable $d1))[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'default-dll-directories=named\(acme\.exe\)'
        $f.Evidence | Should -Not -Match 'boundary=true|plant-dir='
        $f.Description | Should -Match 'no boundary is claimed'
        $f.Description | Should -Not -Match 'crosses a privilege boundary'
    }
    It 'says so when the permissions were not read' {
        $r = @(Invoke-Load -Path $script:Dir -Service $script:App -Unread $script:Dir -Sys 'version.dll')
        (Get-Plant $r).Count | Should -Be 0
        $o = (Get-Open $r)[0]
        $o.Severity | Should -Be 'INFO'
        $o.Confidence | Should -Be 'Skipped'
        $o.Evidence | Should -Match '^not evaluated \(1\): permissions of '
    }
    It 'counts when one named user can write it' {
        $f = (Get-Plant (Invoke-Load -Path $script:Dir -Service $script:App -Sys 'version.dll' -User 'HOST\operator'))[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'load-dir writable=false; '
        $f.Evidence | Should -Match 'writable-by-user=HOST\\operator'
        $f.Description | Should -Match 'takes new files from a standard user: the local user HOST\\operator'
    }
    It 'is LOW when a policy of the process refuses the file' {
        $r = @(Invoke-Load -Path $script:Dir -Service $script:App -Writable $script:Dir -Sys 'version.dll' -Policy 'MicrosoftSignedOnly')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'LOW'
        $r[0].Evidence | Should -Match 'plant-blocked=image-load-policy'
        $r[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'leaves out the names a policy refuses when others load' {
        $r = @(Invoke-Load -Path $script:Dir -Service $script:App -Writable $script:Dir -Sys 'version.dll' -Policy 'PreferSystem32')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match '^names=optional\.dll,late\.dll; call='
        $r[0].Evidence | Should -Not -Match 'system-names='
    }
    It 'is not judged for a copy made for the scan' {
        $r = @(Invoke-Load -Path $script:Dir -Writable $script:Dir -Bar 'copy' -Sys 'version.dll')
        (Get-Plant $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match '\(copy\)'
    }
}

Describe 'Names that are not a lead even in a writable directory' {
    It 'leaves out <Why>' -ForEach @(
        @{ Why = 'a call that keeps to System32'; Call = @('x.dll', 'LoadLibraryExW', 0x800) }
        @{ Why = 'a file mapped as data'; Call = @('x.dll', 'LoadLibraryExW', 0x2) }
        @{ Why = 'a call that wants a signature'; Call = @('x.dll', 'LoadLibraryExW', 0x80) }
        @{ Why = 'a format string'; Call = @('%s.dll', 'LoadLibraryA', 0) }
        @{ Why = 'a KnownDLL'; Call = @('user32.dll', 'LoadLibraryW', 0) }
        @{ Why = 'an API set'; Call = @('api-ms-win-core-synch-l1-2-0.dll', 'LoadLibraryW', 0) }
        @{ Why = 'a name of the import table'; Call = @('imported.dll', 'LoadLibraryW', 0) }
        @{ Why = 'a DLL every process has'; Call = @('kernelbase.dll', 'LoadLibraryW', 0) }
        @{ Why = 'a DLL beside the program'; Call = @('beside.dll', 'LoadLibraryW', 0) }
    ) {
        $f = New-App 'never' @((Site $Call[0] $Call[1] $Call[2])) -Imports @(@{ Dll = 'imported.dll'; Names = @('F') })
        $at = Split-Path $f -Parent
        [IO.File]::WriteAllText((Join-Path $at 'beside.dll'), 'x')
        @(Invoke-Load -Path $f -Service $f -Writable $at -Known 'user32.dll' -Sys 'kernelbase.dll').Count | Should -Be 0
    }
    It 'lists a call whose flags were not read' {
        $f = New-App 'noflags' @((Site 'x.dll' 'LoadLibraryExW' -1))
        $at = Split-Path $f -Parent
        $r = @(Invoke-Load -Path $at -Service $f -Writable $at)
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match '^loaded=x\.dll\(flags not read\)\(acme\.exe\)'
    }
    It 'does not say of such a call that nobody can supply the file' {
        $f = New-App 'noflags2' @((Site 'x.dll' 'LoadLibraryExW' -1))
        $at = Split-Path $f -Parent
        (Invoke-Load -Path $at -Service $f -Writable $at)[0].Description | Should -Match 'does not hold for the names with a remark in brackets'
        $g = New-App 'noflags3' @((Site 'x.dll'))
        (Invoke-Load -Path $g)[0].Description | Should -Not -Match 'remark in brackets'
    }
    It 'lists no such call for a name that PATH holds' {
        $f = New-App 'noflags4' @((Site 'x.dll' 'LoadLibraryExW' -1))
        @(Invoke-Load -Path $f -OnPath 'x.dll').Count | Should -Be 0
    }
    It 'records such a call for a name of Windows only in a writable directory' {
        $f = New-App 'noflags5' @((Site 'version.dll' 'LoadLibraryExW' -1))
        $at = Split-Path $f -Parent
        $r = @(Invoke-Load -Path $at -Service $f -Writable $at -Sys 'version.dll')
        @($r.RuleId) | Should -Be @('dllsearch.loadlibrary-not-evaluated')
        $r[0].Evidence | Should -Match 'version\.dll, which acme\.exe loads and a standard user can supply in .*flags of the call were not read'
        @(Invoke-Load -Path $at -Service $f -Sys 'version.dll').Count | Should -Be 0
    }
    It 'reads no DLL that other makers ship' {
        $f = New-App 'foreign' @((Site 'x.dll')) -Name 'msvcp140.dll'
        @(Invoke-Load -Path (Split-Path $f -Parent) -Writable (Split-Path $f -Parent)).Count | Should -Be 0
    }
}

Describe 'A machine PATH directory a standard user can write' {
    It 'is a HIGH lead for a missing name in a service' {
        $f = New-App 'path' @((Site 'optional.dll'), (Site 'version.dll'))
        $r = @(Invoke-Load -Path (Split-Path $f -Parent) -Service $f -PathPlant 'C:\Tools' -Sys 'version.dll')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match '^names=optional\.dll; '
        $r[0].Evidence | Should -Not -Match 'version\.dll'
        $r[0].Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
        $r[0].ObsValue | Should -Be 'plantable-path'
    }
    It 'does not hide that the directory of the program was not read' {
        $f = New-App 'path-unread' @((Site 'optional.dll'))
        $r = @(Invoke-Load -Path $f -Service $f -PathPlant 'C:\Tools' -Unread (Split-Path $f -Parent))
        (Get-Plant $r)[0].Evidence | Should -Match 'load-dir writable=not-evaluated'
        (Get-Open $r)[0].Evidence | Should -Match '^not evaluated \(1\): permissions of '
    }
    It 'is only listed when <Why>' -ForEach @(
        @{ Why = 'nobody privileged runs the program'; Svc = $false; Flags = 0; Text = 'x' }
        @{ Why = 'the flags leave PATH out'; Svc = $true; Flags = 0x1000; Text = 'x' }
        @{ Why = 'the program names SetDefaultDllDirectories'; Svc = $true; Flags = 0; Text = 'SetDefaultDllDirectories' }
    ) {
        $f = New-App 'path-no' @((Site 'optional.dll' 'LoadLibraryExW' $Flags)) -Strings $Text, 'y'
        $run = @()
        if ($Svc) { $run = @($f) }
        $r = @(Invoke-Load -Path (Split-Path $f -Parent) -Service $run -PathPlant 'C:\Tools')
        (Get-Plant $r).Count | Should -Be 0
        (Get-Loose $r)[0].Evidence | Should -Match 'loaded=optional\.dll'
    }
    It 'does not count for a name the target ships in another folder' {
        $f = New-App 'path-ship' @((Site 'plug.dll'))
        $null = New-App 'path-ship/plugins' -Name 'plug.dll'
        @(Invoke-Load -Path (Split-Path $f -Parent) -Service $f -PathPlant 'C:\Tools').Count | Should -Be 0
    }
    It 'lists no name that PATH holds' {
        $f = New-App 'path-has' @((Site 'optional.dll')) -Strings 'other.dll'
        @(Invoke-Load -Path (Split-Path $f -Parent) -OnPath 'optional.dll', 'other.dll').Count | Should -Be 0
    }
}

Describe 'A DLL that makes the call' {
    It 'searches the directory of its program and not its own' {
        $exe = New-App 'plug' -Name 'acme.exe'
        $at = Split-Path $exe -Parent
        $dll = New-App 'plug/plugins' @((Site 'optional.dll')) -Name 'p.dll'
        $own = Split-Path $dll -Parent
        (Get-Plant (Invoke-Load -Path $at -Writable $own)).Count | Should -Be 0
        $f = (Get-Plant (Invoke-Load -Path $at -Writable $at))[0]
        $f.File | Should -Be $dll
        $f.Evidence | Should -Match 'load-dir-basis=scan-root'
    }
    It 'does not find a file that only lies beside it: <With>' -ForEach @(@{ With = 'no program in that folder'; Exe = $false; Want = 1 }, @{ With = 'a program in that folder'; Exe = $true; Want = 0 }) {
        $at = New-FixDir "near-$Exe"
        $null = New-App "near-$Exe/plugins" @((Site 'near.dll')) -Name 'p.dll'
        $null = New-App "near-$Exe/plugins" -Name 'near.dll'
        if ($Exe) { $null = New-App "near-$Exe/plugins" -Name 'host.exe' }
        $r = @(Get-Plant (Invoke-Load -Path $at -Writable $at))
        $r.Count | Should -Be $Want
        if ($Want) { $r[0].Evidence | Should -Match '^names=near\.dll; ' }
    }
    It 'runs as the program that imports it' {
        $exe = New-App 'via' -Name 'acme.exe' -Imports @(@{ Dll = 'core.dll'; Names = @('F') })
        $at = Split-Path $exe -Parent
        $dll = New-App 'via' @((Site 'optional.dll')) -Name 'core.dll'
        $f = (Get-Plant (Invoke-Load -Path $at -Service $exe -Writable $at))[0]
        $f.File | Should -Be $dll
        $f.Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem via acme\.exe'
        $f.Evidence | Should -Match 'boundary=true'
        $f.Evidence | Should -Not -Match 'load-dir-basis'
    }
    It 'takes SetDefaultDllDirectories from the program that loads it' {
        $exe = New-App 'via-dd' -Name 'acme.exe' -Imports @(@{ Dll = 'core.dll'; Names = @('F') }) -Strings 'SetDefaultDllDirectories', 'x'
        $null = New-App 'via-dd' @((Site 'optional.dll')) -Name 'core.dll'
        $r = @(Invoke-Load -Path (Split-Path $exe -Parent) -Service $exe -PathPlant 'C:\Tools')
        (Get-Plant $r).Count | Should -Be 0
        (Get-Loose $r).Count | Should -Be 1
    }
    It 'in svchost.exe is not searched for in its own folder, but on PATH' {
        $dll = New-App 'hosted' @((Site 'optional.dll')) -Name 'svc.dll'
        $at = Split-Path $dll -Parent
        (Get-Plant (Invoke-Load -Path $at -Hosted $dll -Writable $at)).Count | Should -Be 0
        $f = (Get-Plant (Invoke-Load -Path $at -Hosted $dll -Writable $at -PathPlant 'C:\Tools'))[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader=service:AcmeHost:LocalSystem in svchost\.exe'
        $f.Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
    }
    It 'in svchost.exe does not depend on the permissions of its own folder' {
        $dll = New-App 'hosted3' @((Site 'optional.dll')) -Name 'svc.dll'
        $at = Split-Path $dll -Parent
        (Get-Open (Invoke-Load -Path $at -Hosted $dll -Unread $at)).Count | Should -Be 0
    }
    It 'in svchost.exe does not find a file that only lies beside it' {
        $dll = New-App 'hosted2' @((Site 'near.dll')) -Name 'svc.dll'
        $null = New-App 'hosted2' -Name 'near.dll'
        # It ships, so it is no PATH lead; it is not where the process looks either.
        @(Invoke-Load -Path (Split-Path $dll -Parent) -Hosted $dll -PathPlant 'C:\Tools').Count | Should -Be 0
    }
}

Describe 'A path in the call' {
    It 'is a lead when the file is <State>' -ForEach @(
        @{ State = 'missing'; Text = 'does not exist, and a standard user can create it' }
        @{ State = 'replaceable'; Text = 'A standard user can replace hook\.dll' }
    ) {
        $f = New-App 'abs' @((Site 'C:\Acme\hook.dll' 'LoadLibraryExW' 8))
        $r = @(Invoke-Load -Path (Split-Path $f -Parent) -Service $f -Risk @{ 'hook.dll' = $State })
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match ('^call=LoadLibraryExW at rva 0x[0-9A-F]+ flags 0x8; target=C:\\Acme\\hook\.dll; item=file; file=' + $State)
        $r[0].Evidence | Should -Match 'boundary=true'
        $r[0].Description | Should -Match $Text
        $r[0].Subject | Should -Be "$f|C:\Acme\hook.dll"
    }
    It 'keeps its boundary when the program has SetDefaultDllDirectories: <How>' -ForEach @(@{ How = 'import'; K = @('SetDefaultDllDirectories'); T = @() }, @{ How = 'text'; K = @(); T = @('SetDefaultDllDirectories', 'x') }) {
        $f = New-App "abs-dd-$How" @((Site 'C:\Acme\hook.dll')) -Kernel $K -Strings $T
        $r = @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'plant-dir=C:\\Acme; boundary=true'
        $r[0].Evidence | Should -Not -Match 'default-dll-directories'
        $r[0].Description | Should -Not -Match 'SetDefaultDllDirectories|delay'
    }
    It 'in svchost.exe is not described as a search' {
        $f = New-App 'abs-hosted' @((Site 'C:\Acme\hook.dll')) -Name 'svc.dll'
        $r = @(Invoke-Load -Path $f -Hosted $f -Risk @{ 'hook.dll' = 'missing' })
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Description | Should -Match 'a DLL that svchost\.exe loads, itself or through an import\. The call was read'
        $r[0].Description | Should -Not -Match 'static import|delay import'
    }
    It 'gets .dll appended as LoadLibrary does' {
        $f = New-App 'abs-noext' @((Site 'C:\Acme\hook'))
        (Get-Plant (Invoke-Load -Path $f -Risk @{ 'hook.dll' = 'missing' })).Count | Should -Be 1
    }
    It 'is nothing when the file is protected' {
        $f = New-App 'abs-ok' @((Site 'C:\Acme\hook.dll'))
        @(Invoke-Load -Path $f -Service $f).Count | Should -Be 0
    }
    It 'is not scored when the flags were not read' {
        $f = New-App 'abs-flags' @((Site 'C:\Acme\hook.dll' 'LoadLibraryExW' -1))
        $r = @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        (Get-Open $r)[0].Evidence | Should -Match 'hook\.dll.*the flags of the call were not read'
    }
    It 'on a share is named and never opened: <Name>' -ForEach @(@{ Name = '\\srv\share\hook.dll' }, @{ Name = 'S:\hook.dll' }) {
        $f = New-App 'unc' @((Site $Name))
        $r = @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        (Get-Open $r)[0].Evidence | Should -Match 'hook\.dll, which acme\.exe loads: on a share, not opened'
        $script:Asked.Count | Should -Be 0
    }
    It 'behind a link to a share is not opened' {
        $f = New-App 'link' @((Site 'C:\Acme\hook.dll'))
        $r = @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' } -Links 'hook.dll')
        (Get-Plant $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'a link to a share, not opened'
    }
    It 'below the program and behind a link to a share is not opened' {
        $f = New-App 'rel-link' @((Site 'bin\hook.dll'))
        $r = @(Invoke-Load -Path $f -Service $f -Links 'hook.dll')
        @($r.RuleId) | Should -Be @('dllsearch.loadlibrary-not-evaluated')
    }
    It 'is not looked up on this host for a copy made for the scan' {
        $f = New-App 'abs-copy' @((Site 'C:\Acme\hook.dll'))
        $r = @(Invoke-Load -Path $f -Risk @{ 'hook.dll' = 'missing' } -Bar 'copy')
        (Get-Plant $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'not the installation \(copy\)'
        $script:Asked.Count | Should -Be 0
    }
    It 'is reported as not read when the permissions are refused' {
        $f = New-App 'abs-acl' @((Site 'C:\Acme\hook.dll'))
        (Get-Open (Invoke-Load -Path $f -Risk @{ 'hook.dll' = 'unread' }))[0].Evidence | Should -Match 'permissions of C:\\Acme\\hook\.dll'
    }
    It 'below the program is a lead when the file can be created' {
        $f = New-App 'rel' @((Site 'bin\hook.dll'))
        $r = @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        $r[0].ObsValue | Should -Be 'plantable-file'
        $r[0].Evidence | Should -Match 'file=missing'
    }
    It 'below the program is left to the permission checks when the file ships' {
        $f = New-App 'rel2' @((Site 'bin\hook.dll'))
        @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'replaceable' } | Where-Object Severity -ne 'INFO').Count | Should -Be 0
    }
    It 'below the program is not searched for with System32 flags' {
        $f = New-App 'rel3' @((Site 'bin\hook.dll' 'LoadLibraryExW' 0x800))
        @(Invoke-Load -Path $f -Service $f -Risk @{ 'hook.dll' = 'missing' }).Count | Should -Be 0
    }
    It 'below a program that is not known is listed' {
        $f = New-App 'rel4' @((Site 'bin\hook.dll')) -Name 'p.dll'
        $r = @(Invoke-Load -Path $f -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        (Get-Loose $r)[0].Evidence | Should -Match 'hook\.dll\(program not known\)'
        $script:Asked.Count | Should -Be 0
    }
    It 'that depends on the current directory is listed' {
        $f = New-App 'dot' @((Site '.\hook.dll'))
        (Get-Loose (Invoke-Load -Path $f))[0].Evidence | Should -Match 'hook\.dll\(current directory or drive\)'
    }
}

Describe 'Coverage' {
    It 'names no DLL without a call when it <Why>' -ForEach @(
        @{ Why = 'ships anywhere in the target'; Name = 'shipped.dll' }, @{ Why = 'is a name of Windows'; Name = 'version.dll' }
        @{ Why = 'is on PATH'; Name = 'onpath.dll' }, @{ Why = 'is an API set'; Name = 'ext-ms-win-ntuser-window-l1-1-0.dll' }, @{ Why = 'is imported'; Name = 'kernel32.dll' }
    ) {
        $f = New-App 'named' -Strings $Name
        $null = New-App 'named/sub' -Name 'shipped.dll'
        @(Invoke-Load -Path (Split-Path $f -Parent) -Sys 'version.dll' -OnPath 'onpath.dll').Count | Should -Be 0
    }
    It 'names no DLL of an image that cannot load one' {
        $f = Join-Path (New-FixDir 'named-no') 'a.exe'
        New-LoadSitePe -Path $f -NoLoader -Strings 'ghost.dll'
        @(Invoke-Load -Path $f).Count | Should -Be 0
    }
    It 'cuts a long list and says by how much' {
        $f = New-App 'many' -Strings @(1..30 | ForEach-Object { "ghost$_.dll" })
        $r = @(Invoke-Load -Path $f)
        $r.Count | Should -Be 1
        $r[0].Title | Should -Match '30 only named'
        $r[0].Evidence | Should -Match '\(\+10 more\)$'
    }
    It 'measures nothing off Windows and says so' {
        $f = New-App 'off' @((Site 'optional.dll'), (Site 'C:\Acme\hook.dll')) -Strings 'ghost.dll'
        $r = @(Invoke-Load -Path $f -Off -Writable (Split-Path $f -Parent) -Risk @{ 'hook.dll' = 'missing' })
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Evidence | Should -Match 'loaded=.*optional\.dll'
        $r[0].Evidence | Should -Match 'system-probe=skipped'
        $r[0].Evidence | Should -Not -Match 'ghost\.dll'
        $script:Asked.Count | Should -Be 0
    }
    It 'records the images the time did not reach' {
        $f = New-App 'late' @((Site 'optional.dll'))
        $r = @(Invoke-Load -Path (Split-Path $f -Parent) -Expired)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'dllsearch.loadlibrary-not-evaluated'
        $r[0].Evidence | Should -Match '1 image\(s\).*the time for this check ran out.*acme\.exe'
        $r[0].Evidence | Should -Match 'the list is incomplete'
    }
    It 'keeps time to judge what was read' {
        $f = New-App 'slow' @((Site 'optional.dll')) -Name 'a.exe'
        $null = New-App 'slow' @((Site 'optional.dll')) -Name 'b.exe'
        $at = Split-Path $f -Parent
        $r = @(Invoke-Load -Path $at -Writable $at -SlowRead 2200 -MaxSeconds 4)
        (Get-Plant $r).Count | Should -Be 1
        (Get-Open $r)[0].Evidence | Should -Match '1 image\(s\), the time for this check ran out'
    }
    It 'goes on after an image that cannot be judged' {
        $f = New-App 'throws' @((Site 'C:\Acme\bad.dll')) -Name 'a.exe'
        $null = New-App 'throws' @((Site 'optional.dll')) -Name 'b.exe'
        $at = Split-Path $f -Parent
        $r = @(Invoke-Load -Path $at -Writable $at -Risk @{ 'bad.dll' = 'throw' })
        @((Get-Plant $r).File) | Should -Be @(Join-Path $at 'b.exe')
        (Get-Open $r)[0].Evidence | Should -Match 'a\.exe \(The path is too long\.\)'
    }
    It 'records a host without the compiler' {
        $f = New-App 'nocsc' @((Site 'optional.dll'))
        (Get-Open (Invoke-Load -Path $f -NoReader))[0].Evidence | Should -Match 'could not be compiled'
    }
    It 'records code of another processor' {
        $f = Join-Path (New-FixDir 'arm2') 'a.exe'
        New-LoadSitePe -Path $f -Machine 0xAA64 -Calls @((Site 'x.dll'))
        (Get-Open (Invoke-Load -Path $f))[0].Evidence | Should -Match 'code of a processor that is not read'
    }
    It 'keeps nothing from one run to the next' {
        $f = New-App 'twice-run' @((Site 'optional.dll'))
        $at = Split-Path $f -Parent
        (Get-Plant (Invoke-Load -Path $at -Writable $at)).Count | Should -Be 1
        (Get-Plant (Invoke-Load -Path $at -Writable $at -Repaired)).Count | Should -Be 0
    }
}
