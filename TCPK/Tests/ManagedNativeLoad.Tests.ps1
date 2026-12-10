#requires -Version 5.1
# Test-TcpkManagedNativeLoad: native libraries that managed code loads by a call, and the preloader of
# System.Data.SQLite. The assemblies are real (Mono.Cecil writes them), the host is the one of
# _ManagedFixture.ps1. Nothing is loaded, started or planted.

BeforeAll {
    Import-Module "$PSScriptRoot/../TCPK.psd1" -Force
    . "$PSScriptRoot/_ManagedFixture.ps1"

    $script:Check = 'Test-TcpkManagedNativeLoad'
    $script:Name = 'pinvoke.dynamic-load-bare-name'
    $script:PathRule = 'pinvoke.dynamic-load-path-writable'
    $script:Sqlite = 'pinvoke.sqlite-preload-plantable'
    $script:Surface = 'pinvoke.native-load-surface'
    $script:Skipped = 'pinvoke.not-evaluated'
    $script:System = @{ 'App.exe' = 'system' }
    $script:ReadOnly = 'allow:S-1-5-32-545:0x1200a9'
    $script:PrivatePath = '<configuration><runtime><assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><probing privatePath="lib"/></assemblyBinding></runtime></configuration>'

    # The calls that Read-TcpkNativeLoadCalls finds in an assembly.
    function Read-Calls([hashtable]$Asm) {
        $r = New-ManagedTarget @{ 'Core.dll' = $Asm }
        InModuleScope TCPK -Parameters @{ p = (Join-Path $r 'Core.dll') } { param($p) Read-TcpkNativeLoadCalls -Path $p }
    }
    # App.exe -> Core.dll, which holds the calls.
    function New-Loader([hashtable[]]$Calls, [hashtable]$With = @{}, [hashtable]$Core = @{}) {
        $c = @{ Calls = $Calls }
        foreach ($k in $Core.Keys) { $c[$k] = $Core[$k] }
        $f = @{ 'App.exe' = @{ Refs = @('Core') }; 'Core.dll' = $c }
        foreach ($k in $With.Keys) { $f[$k] = $With[$k] }
        New-ManagedTarget $f
    }
    function Find-Load([string]$Root, [hashtable]$Host1 = @{}) { @(Invoke-Managed -Root $Root -Check $script:Check @Host1) }
}
AfterAll { Remove-ManagedFixture }

Describe 'Reading the calls from IL' {
    It 'follows the arguments of <Api> to the literal' -ForEach @(
        @{ Api = 'LoadLibrary'; Call = @{}; Says = 'LoadLibraryW'; Form = 'os'; Number = $null }
        @{ Api = 'LoadLibraryEx'; Call = @{ Flags = 0x800 }; Says = 'LoadLibraryExW'; Form = 'os'; Number = 0x800 }
        @{ Api = 'Load'; Call = @{}; Says = 'NativeLibrary.Load'; Form = 'os'; Number = $null }
        @{ Api = 'TryLoad'; Call = @{}; Says = 'NativeLibrary.TryLoad'; Form = 'os'; Number = $null }
        @{ Api = 'LoadFor'; Call = @{ Sp = 0x1000 }; Says = 'NativeLibrary.Load'; Form = 'assembly'; Number = 0x1000 }
        @{ Api = 'LoadFor'; Call = @{}; Says = 'NativeLibrary.Load'; Form = 'assembly'; Number = $null }
        @{ Api = 'FromPath'; Call = @{}; Says = 'AssemblyLoadContext.LoadUnmanagedDllFromPath'; Form = 'path'; Number = $null }
    ) {
        $c = $Call.Clone()
        $c.Api = $Api; $c.Name = 'x.dll'
        $r = Read-Calls @{ Calls = @($c) }
        $r.Ok | Should -BeTrue
        $r.Dynamic | Should -Be 0
        $r.Calls.Count | Should -Be 1
        $r.Calls[0].Name | Should -Be 'x.dll'
        $r.Calls[0].Api | Should -Be $Says
        $r.Calls[0].Form | Should -Be $Form
        $r.Calls[0].NumberKnown | Should -BeTrue
        $r.Calls[0].Number | Should -Be $Number
        $r.Calls[0].Where | Should -Be 'Acme.Native::Run'
    }
    It 'takes the attribute of the assembly when the searchPath argument is null' {
        (Read-Calls @{ AsmSp = 0x800; Calls = @(@{ Api = 'LoadFor'; Name = 'x' }) }).Calls[0].Number | Should -Be 0x800
        (Read-Calls @{ AsmSp = 0x800; Calls = @(@{ Api = 'LoadFor'; Name = 'x'; Sp = 0x2 }) }).Calls[0].Number | Should -Be 0x2
        (Read-Calls @{ AsmSp = 0x800; Calls = @(@{ Api = 'Load'; Name = 'x' }) }).Calls[0].Number | Should -BeNullOrEmpty
    }
    It 'says that flags are not known when they come from a field' {
        foreach ($c in @(@{ Api = 'LoadLibraryEx'; Name = 'x'; Flags = 'field' }, @{ Api = 'LoadFor'; Name = 'x'; Sp = 'field' })) {
            $r = Read-Calls @{ Calls = @($c) }
            $r.Calls.Count | Should -Be 1
            $r.Calls[0].NumberKnown | Should -BeFalse
        }
    }
    It 'counts a name from <Shape> and does not judge it' -ForEach @(@{ Shape = 'field' }, @{ Shape = 'branch' }, @{ Shape = 'branch-to-call' }) {
        $r = Read-Calls @{ Calls = @(@{ Api = 'Load'; Name = 'x'; Shape = $Shape }) }
        $r.Calls.Count | Should -Be 0
        $r.Dynamic | Should -Be 1
    }
    It 'reads a literal at the start of an else block' {
        (Read-Calls @{ Calls = @(@{ Api = 'Load'; Name = 'x'; Shape = 'after-branch' }) }).Calls[0].Name | Should -Be 'x'
    }
    It 'lists the hooks' {
        $r = Read-Calls @{ Calls = @(@{ Api = 'Resolver' }, @{ Api = 'Resolving' }); OverrideLoad = $true }
        $r.Hooks -join '|' | Should -Match 'SetDllImportResolver in Acme\.Native::Run'
        $r.Hooks -join '|' | Should -Match 'ResolvingUnmanagedDll in Acme\.Native::Run'
        $r.Hooks -join '|' | Should -Match 'LoadUnmanagedDll overridden in Acme\.PluginContext'
    }
    It 'ignores a function of that name in another module' {
        $r = Read-Calls @{ Calls = @(@{ Api = 'LoadLibrary'; Name = 'x.dll'; Module = 'acme.dll' }) }
        $r.Ok | Should -BeTrue
        $r.Calls.Count + $r.Dynamic | Should -Be 0
    }
    It 'reports a file it cannot read' {
        $r = New-ManagedTarget @{ 'Core.dll' = 'native' }
        (InModuleScope TCPK -Parameters @{ p = (Join-Path $r 'Core.dll') } { param($p) Read-TcpkNativeLoadCalls -Path $p }).Ok | Should -BeFalse
    }
}

Describe 'What a call hands over' {
    It '<Text> with <Api> is <Kind>' -ForEach @(
        @{ Text = 'x.dll'; Api = 'LoadLibraryW'; Kind = 'bare' }
        @{ Text = 'C:\Acme\x.dll'; Api = 'LoadLibraryW'; Kind = 'full' }
        @{ Text = 'lib\x.dll'; Api = 'LoadLibraryW'; Kind = 'relative' }
        @{ Text = './lib/x.dll'; Api = 'LoadLibraryW'; Kind = 'relative' }
        @{ Text = '\\srv\share\x.dll'; Api = 'LoadLibraryW'; Kind = 'none'; Open = 'on a share' }
        @{ Text = '\x.dll'; Api = 'LoadLibraryW'; Kind = 'none'; Open = 'current directory' }
        @{ Text = 'C:x.dll'; Api = 'LoadLibraryW'; Kind = 'none'; Open = 'current directory' }
        @{ Text = 'lib\x.dll'; Api = 'AssemblyLoadContext.LoadUnmanagedDllFromPath'; Form = 'path'; Kind = 'none' }
        @{ Text = 'x*.dll'; Api = 'LoadLibraryW'; Kind = 'none' }
        @{ Text = 'x.dll'; Api = 'LoadLibraryExW'; Number = 0x2; Kind = 'none' }
        @{ Text = 'x.dll'; Api = 'LoadLibraryExW'; Number = 0x60; Kind = 'none' }
        @{ Text = 'x.dll'; Api = 'LoadLibraryExW'; Number = 0x80; Kind = 'none' }
        @{ Text = 'x.dll'; Api = 'LoadLibraryExW'; Number = 0x8; Kind = 'bare' }
    ) {
        $c = [pscustomobject]@{ Api = $Api; Form = $(if ($Form) { $Form } else { 'os' }); Name = $Text; Number = $Number; NumberKnown = $true }
        $r = InModuleScope TCPK -Parameters @{ c = $c } { param($c) Get-TcpkNativeLoadName -Call $c }
        $r.Kind | Should -Be $Kind
        if ($Open) { $r.Open | Should -Match $Open } else { $r.Open | Should -BeNullOrEmpty }
    }
}

Describe 'A bare name' {
    It 'prints nothing above INFO for a closed install' {
        $r = New-Loader @(@{ Api = 'LoadLibrary'; Name = 'ghost.dll' }, @{ Api = 'Load'; Name = 'version' }, @{ Api = 'Load'; Name = 'shipped.dll' }, @{ Api = 'Load'; Name = 'kernel32' }) -With @{ 'shipped.dll' = 'native' }
        $f = Find-Load $r @{ Run = $script:System }
        @(Select-Above $f).Count | Should -Be 0
        @(Select-Rule $f $script:Name | ForEach-Object { $_.Dimension }) | Sort-Object | Should -Be @('native-load:ghost.dll', 'native-load:version.dll')
        @(Select-Rule $f $script:Surface).Count | Should -Be 1
        @(Select-Rule $f $script:Skipped).Count | Should -Be 0
    }
    It 'prints nothing for managed code without such calls' {
        @(Find-Load (New-Loader @()) @{ Run = $script:System; Acl = @{ '' = $script:MfModify } }).Count | Should -Be 0
    }
    It 'is HIGH and Confirmed in a SYSTEM process with a writable program folder' {
        $r = New-Loader @(@{ Api = 'LoadLibrary'; Name = 'ghost' })
        $f = Get-OnlyFinding (Find-Load $r @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }) $script:Name
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match '^module=ghost\.dll; api=LoadLibraryW; called-in=Acme\.Native::Run; flags=none; '
        $f.Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem; .*boundary=true'
        $f.Evidence | Should -Match 'searched=application-dir,system-dirs,current-dir,path;'
    }
    It 'is MEDIUM without a privileged process, and HIGH without a boundary when the lookup was incomplete' {
        $r = New-Loader @(@{ Api = 'LoadLibrary'; Name = 'ghost.dll' })
        $f = Get-OnlyFinding (Find-Load $r @{ Acl = @{ '' = $script:MfAddFile } }) $script:Name
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f = Get-OnlyFinding (Find-Load $r @{ Acl = @{ '' = $script:MfAddFile }; Services = 'partial' }) $script:Name
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader-lookup=incomplete'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'searches the folder of the program and not of the assembly, except for a call that names an assembly' {
        $with = @{ 'App.exe.config' = $script:PrivatePath }
        foreach ($c in @(@{ Api = 'LoadLibrary'; Sev = 'INFO' }, @{ Api = 'Load'; Sev = 'INFO' }, @{ Api = 'LoadFor'; Sev = 'HIGH' })) {
            $with['App.exe'] = @{ Refs = @('Plug') }
            $with['lib/Plug.dll'] = @{ Calls = @(@{ Api = $c.Api; Name = 'ghost.dll' }) }
            $f = Get-OnlyFinding (Find-Load (New-Loader @() -With $with) @{ Run = $script:System; Acl = @{ 'lib' = $script:MfAddFile } }) $script:Name
            $f.Severity | Should -Be $c.Sev -Because $c.Api
        }
    }
    It 'honours the flags of LoadLibraryEx: 0x<Hex> gives <Sev>' -ForEach @(
        @{ Flags = 0x800; Hex = '800'; Sev = '' }, @{ Flags = 0x2; Hex = '2'; Sev = '' }, @{ Flags = 0x80; Hex = '80'; Sev = '' }
        @{ Flags = 0x1000; Hex = '1000'; Sev = 'HIGH' }, @{ Flags = 0; Hex = '0'; Sev = 'HIGH' }
    ) {
        $f = Find-Load (New-Loader @(@{ Api = 'LoadLibraryEx'; Name = 'ghost.dll'; Flags = $Flags })) @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }
        if ($Sev) { (Get-OnlyFinding $f $script:Name).Severity | Should -Be $Sev } else { @(Select-Above $f).Count | Should -Be 0 }
    }
    It 'keeps PATH out of the search for LOAD_LIBRARY_SEARCH_DEFAULT_DIRS' {
        $h = @{ Run = $script:System; PathDir = 'C:\Tools' }
        (Get-OnlyFinding (Find-Load (New-Loader @(@{ Api = 'LoadLibraryEx'; Name = 'ghost.dll'; Flags = 0 })) $h) $script:Name).Severity | Should -Be 'HIGH'
        (Get-OnlyFinding (Find-Load (New-Loader @(@{ Api = 'LoadLibraryEx'; Name = 'ghost.dll'; Flags = 0x1000 })) $h) $script:Name).Severity | Should -Be 'INFO'
    }
    It 'is a lead when the flags are not known' {
        $f = Get-OnlyFinding (Find-Load (New-Loader @(@{ Api = 'LoadLibraryEx'; Name = 'ghost.dll'; Flags = 'field' })) @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }) $script:Name
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'flags=not-known'
        $f.Evidence | Should -Match 'open=the flags argument'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'reports only the strongest of several calls for one name' {
        $r = New-Loader @(@{ Api = 'LoadLibraryEx'; Name = 'ghost.dll'; Flags = 0x800 }, @{ Api = 'Load'; Name = 'GHOST' })
        $f = Get-OnlyFinding (Find-Load $r @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }) $script:Name
        $f.Evidence | Should -Match 'api=NativeLibrary\.Load; .*calls=2'
    }
    It 'is a lead when the target ships the library in a folder that is not searched' {
        $c = @(@{ Api = 'LoadLibrary'; Name = 'native.dll' })
        foreach ($h in @{ PathDir = 'C:\Tools' }, @{ Acl = @{ '' = $script:MfAddFile } }) {
            (Get-OnlyFinding (Find-Load (New-Loader $c) (@{ Run = $script:System } + $h)) $script:Name).Confidence | Should -Be 'Confirmed'
            $f = Get-OnlyFinding (Find-Load (New-Loader $c @{ 'x64/native.dll' = 'native' }) (@{ Run = $script:System } + $h)) $script:Name
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=whether the program has loaded its own copy by then \([^)]*x64.native\.dll\)'
            $f.Evidence | Should -Not -Match 'boundary='
        }
    }
    It 'is Confirmed when the copy the search finds can be replaced' {
        $f = Get-OnlyFinding (Find-Load (New-Loader @(@{ Api = 'LoadLibrary'; Name = 'native.dll' }) @{ 'native.dll' = 'native' }) @{ Run = $script:System; Acl = @{ 'native.dll' = 'allow:S-1-5-32-545:0x1301bf' } }) $script:Name
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match 'plant=replace'
        $f.Evidence | Should -Match 'boundary=true'
    }
    It 'says off Windows that nothing was measured' {
        $f = Find-Load (New-Loader @(@{ Api = 'Load'; Name = 'ghost.dll' }, @{ Api = 'Load'; Name = 'C:\ProgramData\Acme\x.dll' })) @{ NotWindows = $true; Run = $script:System; Acl = @{ '' = $script:MfModify; 'C:\ProgramData' = $script:MfModify } }
        $x = Get-OnlyFinding $f $script:Name
        $x.Confidence | Should -Be 'Inferred'
        $x.Evidence | Should -Match 'plant=not-evaluated'
        $x.Evidence | Should -Not -Match 'boundary=|loader='
        $x.Description | Should -Match 'system directory was not looked into'
    }
}

Describe 'A literal path' {
    BeforeAll {
        $script:Far = 'C:\ProgramData\Acme\native.dll'
        function Find-Path([hashtable]$Host1, [string]$Lit = $script:Far, [hashtable]$Call = @{}, [hashtable]$With = @{}) {
            $c = @{ Api = 'LoadLibrary'; Name = $Lit }
            foreach ($k in $Call.Keys) { $c[$k] = $Call[$k] }
            Find-Load (New-Loader @($c) -With $With) $Host1
        }
    }
    It 'is HIGH and Confirmed when a SYSTEM process loads a <Case>' -ForEach @(
        @{ Case = 'file a user can overwrite'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme\native.dll' = 'allow:S-1-5-32-545:0x1301bf' }; How = 'overwrite' }
        @{ Case = 'file in a folder where a user can swap it'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme' = 'allow:S-1-5-32-545:0x1200eb' }; How = 'replace-in-dir' }
        @{ Case = 'missing file in a folder that takes files'; Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = 'allow:S-1-5-32-545:0x1200ab' }; How = 'create' }
        @{ Case = 'missing folder that a user can create'; Outside = @(); Acl = @{ 'C:\ProgramData' = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-5-32-545:0x100116') }; How = 'create' }
        @{ Case = 'file without a DACL'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme\native.dll' = 'NULL' }; How = 'overwrite' }
    ) {
        $f = Get-OnlyFinding (Find-Path @{ Run = $script:System; Outside = $Outside; Acl = $Acl }) $script:PathRule
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Subject | Should -Be $script:Far
        $f.Evidence | Should -Match "file=C:\\ProgramData\\Acme\\native\.dll; state=(?:present|absent); how=$How; "
        $f.Evidence | Should -Match 'app-link=references; loader=service:AcmeSvc:LocalSystem; .*boundary=true'
    }
    It 'prints nothing for <Case>' -ForEach @(
        @{ Case = 'a file that only administrators write'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{} }
        @{ Case = 'a folder that takes new files beside it'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme' = 'allow:S-1-5-32-545:0x1200ab' } }
        # The ACLs of a clean installation. Users add files to the first two and replace nothing there.
        @{ Case = 'a file in a folder of ProgramData'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData' = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-5-32-545:0x100116'); 'C:\ProgramData\Acme' = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-5-32-545:0x100116') } }
        @{ Case = 'a file in Windows\Temp'; Lit = 'C:\Windows\Temp\native.dll'; Outside = @('C:\Windows\Temp\native.dll'); Acl = @{ 'C:\Windows\Temp' = 'allow:S-1-5-32-545:0x100026'; 'C:\Windows\Temp\native.dll' = 'allow:S-1-5-18:0x1f01ff' } }
        @{ Case = 'a missing file in System32'; Lit = 'C:\Windows\System32\native.dll'; Outside = @('C:\Windows\System32\'); Acl = @{ 'C:\Windows\System32' = 'allow:S-1-5-32-545:0x1200a9' } }
        @{ Case = 'the drive root as Windows sets it up'; Lit = 'C:\native.dll'; Outside = @(); Acl = @{ 'C:\' = @('allow:S-1-5-11:0x4', 'allow:S-1-5-11:0x1301bf:io', 'allow:S-1-5-32-545:0x1200a9') } }
        @{ Case = 'a resource load'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme\native.dll' = 'NULL' }; Call = @{ Api = 'LoadLibraryEx'; Flags = 0x22 } }
    ) {
        $a = @{}
        if ($Lit) { $a.Lit = $Lit }
        if ($Call) { $a.Call = $Call }
        $f = Find-Path @{ Run = $script:System; Outside = $Outside; Acl = $Acl } @a
        @(Select-Above $f).Count | Should -Be 0
        @(Select-Rule $f $script:Skipped).Count | Should -Be 0
    }
    It 'is <Sev> for a <Case> when no privileged process was found' -ForEach @(
        @{ Case = 'file that exists'; Outside = @('C:\ProgramData\Acme\native.dll'); Acl = @{ 'C:\ProgramData\Acme\native.dll' = 'allow:S-1-5-32-545:0x1301bf' }; Sev = 'MEDIUM' }
        @{ Case = 'missing file'; Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = 'allow:S-1-5-32-545:0x1200ab' }; Sev = 'LOW' }
    ) {
        $f = Get-OnlyFinding (Find-Path @{ Outside = $Outside; Acl = $Acl }) $script:PathRule
        $f.Severity | Should -Be $Sev
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'stays HIGH without a boundary when the list of services was incomplete' {
        $f = Get-OnlyFinding (Find-Path @{ Outside = @($script:Far); Acl = @{ $script:Far = 'NULL' }; Services = 'partial' }) $script:PathRule
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'loader-lookup=incomplete'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'is a lead when <Case>' -ForEach @(
        @{ Case = 'no reference leads to the assembly'; Plugin = $true; Unsure = ''; Flags = 0; Says = 'no reference leads to it' }
        @{ Case = 'the registration is not established'; Plugin = $false; Unsure = 'search-order'; Flags = 0; Says = 'the registration of the service' }
        @{ Case = 'the flags are not known'; Plugin = $false; Unsure = ''; Flags = 'field'; Says = 'the flags of the call' }
    ) {
        $c = @{ Calls = @(@{ Api = 'LoadLibraryEx'; Name = $script:Far; Flags = $Flags }) }
        $t = @{ 'App.exe' = @{ Refs = @('Core') }; 'Core.dll' = $c }
        if ($Plugin) { $t = @{ 'App.exe' = @{}; 'Core.dll' = $c } }
        $f = Get-OnlyFinding (Find-Load (New-ManagedTarget $t) @{ Run = $script:System; Unsure = $Unsure; Outside = @($script:Far); Acl = @{ $script:Far = 'NULL' } }) $script:PathRule
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary='
        $f.Description | Should -Match $Says
    }
    It 'names a path that was not read and never opens a share: <Case>' -ForEach @(
        @{ Case = 'a share'; Lit = '\\srv\share\x.dll'; More = @{}; Says = 'on a share' }
        @{ Case = 'a link to a share'; Lit = 'C:\ProgramData\Acme\x.dll'; More = @{ Links = @{ 'C:\ProgramData\Acme' = '\\srv\share' } }; Says = 'leads to the network' }
        @{ Case = 'refused'; Lit = 'C:\ProgramData\Acme\x.dll'; More = @{ Outside = @('C:\ProgramData\Acme\x.dll'); Acl = @{ 'C:\ProgramData\Acme\x.dll' = 'DENY' } }; Says = 'permissions of .* were not read' }
    ) {
        $f = Find-Path (@{ Run = $script:System } + $More) -Lit $Lit
        @(Select-Above $f).Count | Should -Be 0
        $s = @(Select-Rule $f $script:Skipped)
        $s.Count | Should -Be 1
        $s[0].Confidence | Should -Be 'Skipped'
        $s[0].Evidence | Should -Match $Says
        @($script:MfOpened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
        if ($More.Links) { @($script:MfOpened | Where-Object { $_ -like 'C:\ProgramData\Acme*' }).Count | Should -Be 0 }
    }
}

Describe 'A relative path' {
    # On a model host with C:\ paths, so that the join with the program folder can be judged anywhere.
    BeforeAll {
        . "$PSScriptRoot/_LoadPointHost.ps1"
        function Find-Relative([string]$Lit, [hashtable]$Acl = @{}, [string[]]$Files = @(), [string]$Class = 'system') {
            $ctx = @()
            if ($Class) { $ctx = @(@{ Class = $Class }) }
            $script:Out = Invoke-OnHost -Model @{ Files = @('C:\Program Files\Acme\App.exe') + $Files; Acl = $Acl; Data = @{ Lit = $Lit; Ctx = $ctx } } -Run {
                Mock Get-TcpkServiceDllLinkTarget { '' }
                Mock Get-TcpkServiceDllFileState { if ($script:TT.Files -contains $Path) { 'file' } elseif (TtIsDir $Path) { 'directory' } else { 'missing' } }
                $c = @($script:TT.Data.Ctx | ForEach-Object { New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $_.Class })
                $ldr = New-TcpkLoaderSummary -Contexts $c -HostToken 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
                $h = New-TcpkManagedHost -Image 'C:\Program Files\Acme\App.exe' -Entry 'C:\Program Files\Acme\App.exe' -Runtime 'framework' -Bitness '64' -Loader $ldr
                $h.Link = 'references'
                $map = [pscustomobject]@{ Root = 'C:\Program Files\Acme'; OnWindows = $true; Run = (New-TcpkDotnetRun -Root 'C:\Program Files\Acme') }
                $unit = [pscustomobject]@{ As = 'C:\Program Files\Acme\Core.dll'; Judge = @([pscustomobject]@{ Item = $h }); Bitness = '64' }
                $call = [pscustomobject]@{ Api = 'LoadLibraryW'; Form = 'os'; Name = $script:TT.Data.Lit; Number = $null; NumberKnown = $true; Where = 'T::M'; Il = '' }
                $r = Resolve-TcpkNativeLoadPath -Map $map -Unit $unit -Call $call -Name (Get-TcpkNativeLoadName -Call $call)
                [pscustomobject]@{ Hit = $r; Skipped = @($map.Run.Skipped) }
            }
            return $script:Out
        }
    }
    It 'is judged in the folder of the program, always as a lead' {
        $r = Find-Relative '.\lib/x.dll' -Acl @{ 'C:\Program Files\Acme' = @((Ace 'S-1-5-32-545' 0x1200AD)) }
        $r.Hit.Risk.Path | Should -Be 'C:\Program Files\Acme\lib\x.dll'
        $r.Hit.Risk.How | Should -Be 'create'
        $r.Hit.Grade.Severity | Should -Be 'HIGH'
        $r.Hit.Grade.Confidence | Should -Be 'Inferred'
        $r.Hit.Grade.Evidence -join ';' | Should -Not -Match 'boundary='
    }
    It 'gives nothing for a closed folder, and for a path that leaves it names the path' {
        (Find-Relative 'lib\x.dll').Hit | Should -BeNullOrEmpty
        $r = Find-Relative '..\x.dll' -Acl @{ 'C:\Program Files\Acme' = @((Ace 'S-1-5-32-545' 0x1301BF)) }
        $r.Hit | Should -BeNullOrEmpty
        $r.Skipped -join ';' | Should -Match 'leaves the directory of the program'
    }
    It 'leaves a file of the target that can be replaced to the install directory check, unless the process is privileged' {
        $a = @{ 'C:\Program Files\Acme\lib\x.dll' = @((Ace 'S-1-5-32-545' 0x1301BF)) }
        (Find-Relative 'lib\x.dll' -Acl $a -Files 'C:\Program Files\Acme\lib\x.dll' -Class '').Hit | Should -BeNullOrEmpty
        (Find-Relative 'lib\x.dll' -Acl $a -Files 'C:\Program Files\Acme\lib\x.dll').Hit.Grade.Severity | Should -Be 'HIGH'
    }
}

Describe 'The preloader of System.Data.SQLite' {
    BeforeAll {
        # A provider that preloads: the setting name is in its code.
        $script:Provider = @{ PInvoke = @(@{ Module = 'SQLite.Interop.dll' }); Strings = @('PreLoadSQLite_BaseDirectory') }
        function New-SqliteApp([hashtable]$With = @{}) {
            $f = @{ 'App.exe' = @{ Refs = @('System.Data.SQLite') }; 'System.Data.SQLite.dll' = $script:Provider; 'x64/SQLite.Interop.dll' = 'native'; 'x86/SQLite.Interop.dll' = 'native32' }
            foreach ($k in $With.Keys) { if ($null -eq $With[$k]) { $f.Remove($k) } else { $f[$k] = $With[$k] } }
            New-ManagedTarget $f
        }
        function New-Setting([hashtable]$Values) { '<configuration><appSettings>' + (($Values.Keys | ForEach-Object { "<add key=`"$_`" value=`"$($Values[$_])`"/>" }) -join '') + '</appSettings></configuration>' }
        $script:FolderOnly = @{ '' = $script:MfAddFolder; 'x64' = $script:ReadOnly; 'x86' = $script:ReadOnly }
    }
    It 'prints nothing for a closed install' {
        @(Find-Load (New-SqliteApp) @{ Run = $script:System }).Count | Should -Be 0
    }
    It 'reports the missing folder in front of the shipped one when users can create folders' {
        $r = New-SqliteApp
        $f = Get-OnlyFinding (Find-Load $r @{ Run = $script:System; Acl = $script:FolderOnly }) $script:Sqlite
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'via=architecture-folder; file=[^;]*AMD64.SQLite\.Interop\.dll; state=missing; source=default search;'
        $f.Evidence | Should -Not -Match 'boundary='
        $f.Subject | Should -Match 'AMD64.SQLite\.Interop\.dll$'
    }
    It 'is MEDIUM when no privileged process was found, and names no boundary' {
        $f = Get-OnlyFinding (Find-Load (New-SqliteApp) @{ Acl = $script:FolderOnly }) $script:Sqlite
        $f.Severity | Should -Be 'MEDIUM'
    }
    It 'asks for the folders of the bitness the program has' {
        $r = New-SqliteApp @{ 'App.exe' = @{ Refs = @('System.Data.SQLite'); Bits = '32' } }
        @(Find-Load $r @{ Run = $script:System; Acl = $script:FolderOnly }).Count | Should -Be 0          # x86 is the first one, and it ships
        $r = New-SqliteApp @{ 'App.exe' = @{ Refs = @('System.Data.SQLite'); Bits = '32' }; 'x86/SQLite.Interop.dll' = $null }
        (Get-OnlyFinding (Find-Load $r @{ Run = $script:System; Acl = $script:FolderOnly }) $script:Sqlite).Evidence | Should -Match 'file=[^;]*x86.SQLite\.Interop\.dll'
    }
    It 'leaves a directory that takes files to the install directory check' {
        @(Find-Load (New-SqliteApp) @{ Run = $script:System; Acl = @{ '' = $script:MfModify } }).Count | Should -Be 0
    }
    It 'gives nothing when <Case>' -ForEach @(
        @{ Case = 'the preloader is turned off in the configuration'; Cfg = @{ No_PreLoadSQLite = '1' }; Env = @() }
        @{ Case = 'the preloader is turned off in the environment'; Cfg = $null; Env = @('No_PreLoadSQLite=1') }
        @{ Case = 'the architecture is set to the shipped folder'; Cfg = @{ PreLoadSQLite_ProcessorArchitecture = 'x64' }; Env = @() }
    ) {
        $w = @{}
        if ($Cfg) { $w['System.Data.SQLite.dll.config'] = New-Setting $Cfg }
        @(Find-Load (New-SqliteApp $w) @{ Run = $script:System; Acl = $script:FolderOnly; Env = $Env }).Count | Should -Be 0
    }
    It 'ignores a provider that does not preload' {
        @(Find-Load (New-SqliteApp @{ 'System.Data.SQLite.dll' = @{ PInvoke = @(@{ Module = 'SQLite.Interop.dll' }) } }) @{ Run = $script:System; Acl = $script:FolderOnly }).Count | Should -Be 0
    }
    It 'reports a base directory outside the target from <From>' -ForEach @(
        @{ From = 'the configuration'; Cfg = $true; Env = @(); Says = 'source=[^;]*System\.Data\.SQLite\.dll\.config' }
        @{ From = 'the service environment'; Cfg = $false; Env = @('PreLoadSQLite_BaseDirectory=C:\ProgramData\Acme'); Says = 'source=HKLM\\AcmeSvc\\Environment' }
    ) {
        $w = @{}
        if ($Cfg) { $w['System.Data.SQLite.dll.config'] = New-Setting @{ PreLoadSQLite_BaseDirectory = 'C:\ProgramData\Acme' } }
        $f = Get-OnlyFinding (Find-Load (New-SqliteApp $w) @{ Run = $script:System; Env = $Env; Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = $script:MfModify } }) $script:Sqlite
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Subject | Should -Be 'C:\ProgramData\Acme\AMD64\SQLite.Interop.dll'
        $f.Evidence | Should -Match '^via=base-directory; '
        $f.Evidence | Should -Match $Says
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'uses the base directory of a provider <Case> <When>' -ForEach @(
        @{ Case = 'up to 1.0.118'; Methods = @{ GetBaseDirectory = 0 }; When = 'not when a copy ships'; Ships = $true; Count = 0 }
        @{ Case = 'up to 1.0.118'; Methods = @{ GetBaseDirectory = 0 }; When = 'when no copy ships'; Ships = $false; Count = 1 }
        @{ Case = 'from 1.0.119 on'; Methods = @{ GetBaseDirectory = 1; GetRuntimeName = 2 }; When = 'before the copy that ships'; Ships = $true; Count = 1 }
    ) {
        $w = @{ 'System.Data.SQLite.dll.config' = (New-Setting @{ PreLoadSQLite_BaseDirectory = 'C:\ProgramData\Acme' }); 'System.Data.SQLite.dll' = ($script:Provider + @{ Methods = $Methods }) }
        if (-not $Ships) { $w['x64/SQLite.Interop.dll'] = $null }
        $f = @(Find-Load (New-SqliteApp $w) @{ Run = $script:System; Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = $script:MfModify } })
        $f.Count | Should -Be $Count
        if ($Count) { $f[0].Subject | Should -Be 'C:\ProgramData\Acme\AMD64\SQLite.Interop.dll' }
    }
    It 'knows no runtimes folder for a provider up to 1.0.118' {
        $w = @{ 'x64/SQLite.Interop.dll' = $null; 'runtimes/win-x64/native/SQLite.Interop.dll' = 'native'; 'System.Data.SQLite.dll.config' = (New-Setting @{ PreLoadSQLite_BaseDirectory = 'C:\ProgramData\Acme' }) }
        $h = @{ Run = $script:System; Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = $script:MfModify } }
        $w['System.Data.SQLite.dll'] = $script:Provider + @{ Methods = @{ GetBaseDirectory = 0 } }
        @(Find-Load (New-SqliteApp $w) $h).Count | Should -Be 1
        $w['System.Data.SQLite.dll'] = $script:Provider + @{ Methods = @{ GetBaseDirectory = 0; GetRuntimeName = 2 } }
        @(Find-Load (New-SqliteApp $w) $h).Count | Should -Be 0
    }
    It 'gives nothing for a folder beside a library that lies in the directory itself: <Case>' -ForEach @(
        @{ Case = 'alone'; With = @{ 'SQLite.Interop.dll' = 'native'; 'x64/SQLite.Interop.dll' = $null } }
        @{ Case = 'and in x64'; With = @{ 'SQLite.Interop.dll' = 'native' } }
    ) {
        @(Find-Load (New-SqliteApp $With) @{ Run = $script:System; Acl = $script:FolderOnly }).Count | Should -Be 0
    }
    It 'gives nothing for a base directory that only administrators write' {
        $w = @{ 'System.Data.SQLite.dll.config' = (New-Setting @{ PreLoadSQLite_BaseDirectory = 'C:\ProgramData\Acme' }) }
        @(Find-Load (New-SqliteApp $w) @{ Run = $script:System; Outside = @('C:\ProgramData\Acme\') }).Count | Should -Be 0
    }
    It 'names a base directory it cannot judge and never opens a share: <Value>' -ForEach @(
        @{ Value = '\\srv\share\sqlite'; Says = 'on a share' }, @{ Value = 'native'; Says = 'depends on the current directory' }, @{ Value = '%LOCALAPPDATA%\Acme'; Says = 'not known for that account' }
    ) {
        $w = @{ 'System.Data.SQLite.dll.config' = (New-Setting @{ PreLoadSQLite_BaseDirectory = $Value }) }
        $f = Find-Load (New-SqliteApp $w) @{ Run = $script:System; Acl = $script:FolderOnly }
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match $Says
        @($script:MfOpened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
    }
    It 'never opens a base directory that is a link to a share' {
        $w = @{ 'System.Data.SQLite.dll.config' = (New-Setting @{ PreLoadSQLite_BaseDirectory = 'C:\ProgramData\Acme' }) }
        $f = Find-Load (New-SqliteApp $w) @{ Run = $script:System; Outside = @('C:\ProgramData\Acme\'); Links = @{ 'C:\ProgramData\Acme' = '\\srv\share' }; Acl = @{ 'C:\ProgramData\Acme' = 'NULL' } }
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match 'leads to a share'
        @($script:MfOpened | Where-Object { $_ -like 'C:\ProgramData\Acme*' }).Count | Should -Be 0
    }
    It 'leaves to the install directory check <Case>' -ForEach @(
        @{ Case = 'a library in the first folder that can be replaced'; With = @{ 'AMD64/SQLite.Interop.dll' = 'native' }; Acl = @{ 'AMD64/SQLite.Interop.dll' = 'allow:S-1-5-32-545:0x1301bf' } }
        @{ Case = 'a first folder that exists and takes files'; With = @{ 'AMD64/readme.txt' = 'x' }; Acl = @{ 'AMD64' = 'allow:S-1-5-32-545:0x1200ab' } }
    ) {
        @(Find-Load (New-SqliteApp $With) @{ Run = $script:System; Acl = $Acl }).Count | Should -Be 0
    }
    It 'takes the base directory of a start script for a program users start, and not for a service' {
        $r = New-SqliteApp @{ 'start.cmd' = "@echo off`r`nset PreLoadSQLite_BaseDirectory=C:\ProgramData\Acme`r`nApp.exe`r`n" }
        $h = @{ Outside = @('C:\ProgramData\Acme\'); Acl = @{ 'C:\ProgramData\Acme' = $script:MfModify } }
        $f = Get-OnlyFinding (Find-Load $r $h) $script:Sqlite
        $f.Severity | Should -Be 'MEDIUM'
        $f.Description | Should -Match 'whether the program is started by .*start\.cmd:2'
        $h.Run = $script:System
        @(Find-Load $r $h).Count | Should -Be 0
    }
    It 'names a base directory that a script works out' {
        $r = New-SqliteApp @{ 'start.ps1' = "`$env:PreLoadSQLite_BaseDirectory = (Get-Location).Path`r`n" }
        $f = Find-Load $r @{}
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match 'PreLoadSQLite_BaseDirectory in .* is worked out when the script runs'
    }
    It 'names a directory whose permissions were not read' {
        $f = Find-Load (New-SqliteApp) @{ Run = $script:System; Acl = @{ '' = 'DENY' } }
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match 'permissions of .* were not read'
    }
    It 'prints nothing off Windows' {
        @(Find-Load (New-SqliteApp) @{ NotWindows = $true; Acl = $script:FolderOnly }).Count | Should -Be 0
    }
}

Describe 'Files unpacked from a single-file program' {
    BeforeAll {
        # The program is in the install directory, its assemblies were unpacked to <carve>\App\.
        function New-Bundle([hashtable]$Core, [string[]]$Also = @(), [string[]]$Refs = @('Core')) {
            $app = @{ 'App.exe' = 'native' }
            foreach ($n in $Also) { $app[$n] = 'native' }
            $script:Install = New-ManagedTarget $app
            $script:Carve = New-ManagedTarget @{ 'App/App.dll' = @{ Refs = $Refs }; 'App/Core.dll' = $Core }
        }
        $script:IsBundle = {
            Mock Get-TcpkBundleInfo {
                $e = @('App.dll', 'Core.dll', 'inside.dll' | ForEach-Object { [pscustomobject]@{ Rel = $_; Offset = 0; Size = 1; Type = 1 } })
                [pscustomobject]@{ Ok = $true; IsBundle = $true; Entries = $e; Error = '' }
            } -ParameterFilter { $Path -like '*App.exe' }
            Mock Get-TcpkBundleInfo { [pscustomobject]@{ Ok = $true; IsBundle = $false; Entries = @(); Error = '' } }
        }
        function Find-Bundle([string]$Check, [hashtable]$Host1) {
            @(Invoke-Managed -Root $script:Install -Check $Check -Arguments @{ Path = $script:Carve; BundleSource = $script:Install } -Then $script:IsBundle @Host1)
        }
    }
    It 'are judged in the folder of the program: <Check>' -ForEach @(
        @{ Check = 'Test-TcpkPInvokeSurface'; Core = @{ PInvoke = @(@{ Module = 'ghost.dll' }) }; Rule = 'pinvoke.bare-name' }
        @{ Check = 'Test-TcpkManagedNativeLoad'; Core = @{ Calls = @(@{ Api = 'Load'; Name = 'ghost.dll' }) }; Rule = 'pinvoke.dynamic-load-bare-name' }
    ) {
        New-Bundle $Core
        $f = Get-OnlyFinding (Find-Bundle $Check @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }) $Rule
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match ([regex]::Escape("plant-dir=$($script:Install)"))
        $f.Evidence | Should -Not -Match ([regex]::Escape("load-dir=$($script:Carve)"))
        # The permissions of the folder the files were unpacked to say nothing.
        @($script:MfOpened | Where-Object { $_.StartsWith($script:Carve) -and $_ -notlike '*.dll' -and $_ -notlike '*.exe' -and $_ -ne $script:Carve }).Count | Should -Be 0
        (Get-OnlyFinding (Find-Bundle $Check @{ Run = $script:System }) $Rule).Severity | Should -Be 'INFO'
    }
    It 'are a lead when no reference leads to the assembly' {
        New-Bundle @{ PInvoke = @(@{ Module = 'ghost.dll' }) } -Refs @('Other')
        $f = Get-OnlyFinding (Find-Bundle 'Test-TcpkPInvokeSurface' @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile } }) 'pinvoke.bare-name'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary='
    }
    It 'find a module that ships beside the program, or inside it' {
        New-Bundle @{ PInvoke = @(@{ Module = 'beside.dll' }, @{ Module = 'inside.dll' }) } -Also 'beside.dll'
        @(Find-Bundle 'Test-TcpkPInvokeSurface' @{ Run = $script:System }).Count | Should -Be 0
    }
    It 'are named when the program is not known' {
        New-Bundle @{ PInvoke = @(@{ Module = 'ghost.dll' }) }
        $f = @(Invoke-Managed -Root $script:Install -Arguments @{ Path = $script:Carve; BundleSource = $script:Install } -Run $script:System -Acl @{ '' = $script:MfAddFile })
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match 'belong to 0 single-file programs'
    }
}

Describe 'Not read' {
    It 'names an assembly whose code was cut off by the time limit' {
        $f = Find-Load (New-Loader @(@{ Api = 'Load'; Name = 'ghost.dll' })) @{ Run = $script:System; Acl = @{ '' = $script:MfAddFile }; Budget = 1 }
        @(Select-Above $f).Count | Should -Be 0
        $s = @(Select-Rule $f $script:Skipped)
        $s.Count | Should -Be 1
        $s[0].Severity | Should -Be 'INFO'
        $s[0].Confidence | Should -Be 'Skipped'
    }
    It 'names an assembly whose metadata is damaged' {
        $r = New-Loader @(@{ Api = 'Load'; Name = 'ghost.dll' })
        Set-Damaged (Join-Path $r 'Core.dll')
        $f = Find-Load $r @{ Run = $script:System }
        @(Select-Above $f).Count | Should -Be 0
        (Select-Rule $f $script:Skipped)[0].Evidence | Should -Match 'the code of Core\.dll was not read to the end'
    }
    It 'names a library that cannot be opened: <Check>' -ForEach @(@{ Check = 'Test-TcpkManagedNativeLoad' }, @{ Check = 'Test-TcpkPInvokeSurface' }) {
        $r = New-ManagedTarget @{ 'Core.dll' = @{ Calls = @(@{ Api = 'Load'; Name = 'ghost.dll' }) } }
        $lock = [IO.File]::Open((Join-Path $r 'Core.dll'), 'Open', 'ReadWrite', 'None')
        try { $f = @(Invoke-Managed -Root $r -Check $Check -Run $script:System) } finally { $lock.Dispose() }
        $s = @(Select-Rule $f $script:Skipped)
        $s.Count | Should -Be 1
        $s[0].Evidence | Should -Match 'Core\.dll (?:could not be|were not) read'
    }
    It 'keeps what each check left open through the aggregation' {
        $r = New-ManagedTarget @{ 'App.exe' = @{ Refs = @('Core') }; 'Core.dll' = @{} }
        Set-Damaged (Join-Path $r 'Core.dll')
        $f = @(@(Invoke-Managed -Root $r -Run $script:System) + @(Find-Load $r @{ Run = $script:System }) | Resolve-TcpkFindings -AggregateOnly)
        $s = @(Select-Rule $f $script:Skipped)
        $s.Count | Should -Be 1
        @($s[0].Affected).Count | Should -Be 2
        $s[0].Evidence | Should -Match 'P/Invoke declarations of Core\.dll'
        $s[0].Evidence | Should -Match 'the code of Core\.dll'
    }
    It 'forgets one run before the next' {
        $r = New-Loader @(@{ Api = 'Load'; Name = 'ghost.dll' })
        (Get-OnlyFinding (Find-Load $r @{ Run = $script:System; KeepCache = $true; Acl = @{ '' = $script:MfAddFile } }) $script:Name).Severity | Should -Be 'HIGH'
        (Get-OnlyFinding (Find-Load $r @{ Run = $script:System; KeepCache = $true }) $script:Name).Severity | Should -Be 'INFO'
    }
}
