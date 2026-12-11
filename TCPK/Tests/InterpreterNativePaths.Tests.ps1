#requires -Version 5.1
# Test-TcpkInterpreterNativePaths and its readers (_LuaSearch.ps1, _SearchPlant.ps1).
# The Lua libraries are small files that carry the texts Lua compiles in. The ACLs, who runs the
# program, the drives and the environments are stand-ins, so everything runs on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Lua54C = '!\?.dll;!\..\lib\lua\5.4\?.dll;!\loadall.dll;.\?.dll'
    $script:Lua54L = '!\lua\?.lua;!\lua\?\init.lua;!\?.lua;!\?\init.lua;!\..\share\lua\5.4\?.lua;!\..\share\lua\5.4\?\init.lua;.\?.lua;.\?\init.lua'
    # A file that carries the texts of a Lua build. -Version 'JIT 2.1' for LuaJIT, '' for none.
    function New-LuaLib {
        param([string]$Path, [string]$Version = '5.4', [string]$CPath = $script:Lua54C, [string]$LPath = $script:Lua54L, [int]$Pad = 0)
        $t = "MZ`0`0"
        if ($Version -like 'JIT *') { $t += "LuaJIT $($Version.Substring(4))`0" } elseif ($Version) { $t += "Lua $Version`0Lua $Version.6  Copyright (C) 1994-2023 Lua.org, PUC-Rio`0" }
        $t += "LUA_PATH`0LUA_CPATH`0_5_4`0$CPath`0$LPath`0"
        if ($Pad) { $t += ('x' * $Pad) }
        [IO.File]::WriteAllText($Path, $t, [Text.Encoding]::ASCII)
    }
    # <TestDrive>/<Name>/Acme/bin with Acme.exe and lua54.dll (-Lib ''). -Scripts: name -> text of
    # .lua files in bin. -Have: files to create, relative to Acme.
    $script:No = 0
    function New-LuaApp {
        param([string]$Version = '5.4', [string]$Lib = 'lua54.dll', [hashtable]$Scripts = @{}, [string[]]$Have = @(), [string]$CPath = $script:Lua54C, [string]$LPath = $script:Lua54L)
        $script:No++
        $top = Join-Path $TestDrive "c$($script:No)"
        $bin = Join-Path (Join-Path $top 'Acme') 'bin'
        New-Item -ItemType Directory -Path $bin -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $bin 'Acme.exe'), [byte[]](0x4D, 0x5A))
        if ($Lib) { New-LuaLib -Path (Join-Path $bin $Lib) -Version $Version -CPath $CPath -LPath $LPath }
        foreach ($k in $Scripts.Keys) { [IO.File]::WriteAllText((Join-Path $bin $k), $Scripts[$k]) }
        foreach ($h in $Have) {
            $f = Join-Path (Join-Path $top 'Acme') $h
            New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($f)) -Force | Out-Null
            [IO.File]::WriteAllText($f, '-- module')
        }
        return $bin
    }

    # Runs the check with stand-ins.
    #   -Acl     leaf name -> rights of BUILTIN\Users, 'DENY', or '<sid> <mask> [io]' entries.
    #            Anything else: read and execute.
    #   -Class   who runs Acme.exe: none-found, system (a service), task (a SYSTEM task, -StartIn),
    #            unsure (a service whose context is not established)
    #   -Incomplete  the list of tasks was not complete
    #   -MachineEnv / -ServiceEnv  environment variables; ServiceEnv is that of service AcmeSvc
    #   -Stock   Get-TcpkStockAclNote answers that the grant is the Windows default of the place
    #   -NotWindows  the check runs off Windows
    #   -Calls   return the paths whose ACL was asked for instead of the findings
    function Invoke-Check {
        param(
            [string]$Path, [hashtable]$Acl = @{}, [string]$Class = 'none-found', [switch]$Incomplete, [string]$StartIn = '',
            [hashtable]$MachineEnv = @{}, [hashtable]$ServiceEnv = @{}, [switch]$Stock, [switch]$NotWindows, [switch]$Calls, [switch]$NoImporter
        )
        $fx = @{ Acl = $Acl; Class = $Class; Tasks = $(if ($Incomplete) { 'partial' } else { 'evaluated' }); M = $MachineEnv; S = $ServiceEnv; StartIn = $StartIn
            Stock = [bool]$Stock; NotWindows = [bool]$NotWindows; Drive = "$TestDrive"; NoImporter = [bool]$NoImporter; Asked = (New-Object 'System.Collections.Generic.List[string]') }
        $out = InModuleScope TCPK -Parameters @{ tPath = $Path; tFx = $fx } {
            param($tPath, $tFx)
            $script:TT = $tFx
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.NotWindows }
            Mock Get-TcpkFileAceList {
                $script:TT.Asked.Add("$Path")
                $m = $script:TT.Acl[[IO.Path]::GetFileName("$Path")]
                if ($m -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                if ($null -eq $m) { $m = 0x1200a9 }
                if ($m -is [int]) { $m = "S-1-5-32-545 $m" }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @(foreach ($e in @($m)) {
                    $f = "$e".Split(' ')
                    [pscustomobject]@{ Type = 'allow'; Sid = $f[0]; Mask = [int]$f[1]; InheritOnly = ($f -contains 'io'); ObjectInherit = ($f -contains 'io') }
                }) }
            }
            Mock Get-TcpkImporterProcessImages {
                if ($script:TT.NoImporter) { return [pscustomobject]@{ Paths = [string[]]@(); Known = $false } }
                [pscustomobject]@{ Paths = [string[]]@([IO.Path]::Combine([IO.Path]::GetDirectoryName("$ImporterPath"), 'Acme.exe')); Known = $true }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @()
                switch ($script:TT.Class) {
                    'task' { $c = @(New-TcpkLoaderContext -Kind 'task' -Name '\AcmeTask' -Account 'SYSTEM' -Class 'system' -StartIn @($script:TT.StartIn)) }
                    'unsure' { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system' -Unsure 'start-type-not-read') }
                    'none-found' { }
                    default { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $script:TT.Class) }
                }
                $sure = @($c | Where-Object { -not $_.Unsure })
                $cls = 'none-found'
                if ($sure.Count) { $cls = $sure[0].Class }
                [pscustomobject]@{ Contexts = $c; Class = $cls; Privileged = [bool]$sure.Count; Token = $(if ($c.Count) { $c[0].Tag } else { 'none-found' }); HostToken = "services:evaluated,tasks:$($script:TT.Tasks),service-dlls:evaluated,com:evaluated" }
            }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPathLocality {
                $v = "$Path"
                if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                if ($v.StartsWith($script:TT.Drive)) { return [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                [pscustomobject]@{ Class = 'relative'; IsNetwork = $false }
            }
            Mock Get-TcpkLoadPointSystemRoot { Join-Path $script:TT.Drive 'win' }
            Mock Resolve-TcpkTaskStartDir { if ("$Raw") { [pscustomobject]@{ Status = 'local'; Dir = "$Raw" } } else { [pscustomobject]@{ Status = 'default'; Dir = '' } } }
            $script:TT.Vars = { param($h, $src) @(foreach ($k in $h.Keys) { [pscustomobject]@{ Name = $k; Value = $h[$k]; RawValue = $h[$k]; Source = $src; Effective = $true; Ambient = $false } }) }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Machine\Environment'; Vars = @(& $script:TT.Vars $script:TT.M 'machine'); Error = '' } }
            Mock Get-TcpkLoaderEnvironment { [pscustomobject]@{ Ok = $true; Vars = @(& $script:TT.Vars $script:TT.S 'service'); Sources = @(); Persistent = @() } }
            Mock Get-TcpkStockAclNote { if ($script:TT.Stock) { ' NOTE: the Windows default of this place.' } else { '' } }
            @(Test-TcpkInterpreterNativePaths -Path $tPath)
        }
        if ($Calls) { return , $fx.Asked }
        return $out
    }
    function Get-Line { param($R) "$(@($R | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" }) -join ',')" }
    # Users may add folders to the folder of the install above bin.
    $script:AcmeOpen = @{ Acme = 0x116 }
}

Describe 'What a Lua build compiles in' {
    It 'reads <Case>' -ForEach @(
        @{ Case = 'Lua 5.4'; Version = '5.4'; Env = 'LUA_CPATH_5_4,LUA_CPATH'; Jit = $false }
        @{ Case = 'Lua 5.3'; Version = '5.3'; Env = 'LUA_CPATH_5_3,LUA_CPATH'; Jit = $false }
        @{ Case = 'Lua 5.1, which reads no versioned name'; Version = '5.1'; Env = 'LUA_CPATH'; Jit = $false }
        @{ Case = 'LuaJIT, which reads no versioned name'; Version = 'JIT 2.1'; Env = 'LUA_CPATH'; Jit = $true }
        @{ Case = 'a build without a version text'; Version = ''; Env = 'LUA_CPATH'; Jit = $false }
    ) {
        $f = Join-Path $TestDrive "build$($Version.Replace(' ', '')).dll"
        New-LuaLib -Path $f -Version $Version
        $b = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkLuaBuild -Path $f }
        $b.Found | Should -BeTrue
        $b.CPath | Should -Be $script:Lua54C
        $b.LPath | Should -Be $script:Lua54L
        ($b.CEnv -join ',') | Should -Be $Env
        $b.Jit | Should -Be $Jit
        if (-not $Version) { $b.Note | Should -BeLike '*version not read*' }
    }
    It 'takes no text for a template that is not one' {
        $f = Join-Path $TestDrive 'nolua.dll'
        [IO.File]::WriteAllText($f, "MZ`0`0Lua 5.4`0%s?.dll`0C:\Program Files\Acme\?.dll`0name?.lua;other.lua`0", [Text.Encoding]::ASCII)
        (InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkLuaBuild -Path $f }).Found | Should -BeFalse
    }
    It 'replaces the default with a variable and puts it back for ;;' {
        $r = InModuleScope TCPK {
            $b = [pscustomobject]@{ CPath = '!\?.dll'; LPath = '!\?.lua'; CEnv = @('LUA_CPATH_5_4', 'LUA_CPATH'); LEnv = @('LUA_PATH_5_4', 'LUA_PATH') }
            @(Get-TcpkLuaSearchEntries -Build $b -Env @{ LUA_CPATH = 'X:\plain\?.dll'; LUA_CPATH_5_4 = 'X:\v\?.dll;;'; LUA_PATH = 'X:\l\?.lua' })
        }
        "$(@($r | ForEach-Object { "$($_.Kind)=$($_.Template)@$($_.From)" }) -join ' ')" | Should -Be 'lua=X:\l\?.lua@LUA_PATH c=X:\v\?.dll@LUA_CPATH_5_4 c=!\?.dll@LUA_CPATH_5_4'
    }
    It 'places an entry: <Case>' -ForEach @(
        @{ Case = 'beside the program'; T = '!\?.dll'; Cwd = ''; Want = 'opt/acme/bin/socket/core.dll' }
        @{ Case = 'above the program'; T = '!\..\share\lua\5.4\?.lua'; Cwd = ''; Want = 'opt/acme/share/lua/5.4/socket/core.lua' }
        @{ Case = 'the current directory, not known'; T = '.\?.lua'; Cwd = ''; Want = '' }
        @{ Case = 'the current directory of a task'; T = '.\?.lua'; Cwd = '/work'; Want = 'work/socket/core.lua' }
    ) {
        $sep = [string][IO.Path]::DirectorySeparatorChar
        $r = InModuleScope TCPK -Parameters @{ t = $T; c = $Cwd; s = $sep } { param($t, $c, $s) Resolve-TcpkLuaEntry -Template $t -Name 'socket.core' -ExeDir "${s}opt${s}acme${s}bin" -Cwd $c }
        if ($Want) { $r.Path | Should -BeLike "*$($Want.Replace('/', $sep))" } else { $r.Problem | Should -Be 'current directory not known' }
    }
    It 'reads require names from the scripts' {
        $d = Join-Path $TestDrive 'req'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'main.lua'), "local s = require('socket.core')`nlocal j = require ""cjson""`nlocal x = obj:require('nope')`nlocal y = require(name)")
        $n = InModuleScope TCPK -Parameters @{ d = $d } {
            param($d)
            $o = New-Object 'System.Collections.Generic.List[string]'
            @(Get-TcpkLuaRequires -Files @(Get-ChildItem -LiteralPath $d -File) -Open $o)
        }
        ($n -join ',') | Should -Be 'socket.core,cjson'
    }
}

Describe 'The Lua module search of a program' {
    It 'reports nothing for a healthy install, whoever runs it' {
        foreach ($c in 'none-found', 'system') {
            @(Invoke-Check -Path (New-LuaApp) -Class $c).Count | Should -Be 0
            @(Invoke-Check -Path (New-LuaApp) -Class $c -Incomplete).Count | Should -Be 0
        }
    }
    It 'reports nothing without Lua, and nothing off Windows' {
        @(Invoke-Check -Path (New-LuaApp -Lib '') -Acl $script:AcmeOpen -Class system).Count | Should -Be 0
        $bin = New-LuaApp
        @(Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system -NotWindows).Count | Should -Be 0
        (Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system -NotWindows -Calls).Count | Should -Be 0
    }
    It 'a folder above the program a standard user can add to, run by <Class>: <Sev> <Conf>' -ForEach @(
        @{ Class = 'system'; Inc = $false; Sev = 'HIGH'; Conf = 'Inferred' }
        @{ Class = 'unsure'; Inc = $false; Sev = 'MEDIUM'; Conf = 'Inferred' }
        @{ Class = 'none-found'; Inc = $false; Sev = 'MEDIUM'; Conf = 'Inferred' }
        @{ Class = 'none-found'; Inc = $true; Sev = 'HIGH'; Conf = 'Inferred' }
    ) {
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -Class $Class -Incomplete:$Inc)
        # share\lua\5.4 (Lua files) and lib\lua\5.4 (C libraries) are both missing below Acme.
        Get-Line $r | Should -Be "interp.native-path-plant:${Sev}:$Conf,interp.native-path-plant:${Sev}:$Conf"
        $r[0].Evidence | Should -BeLike '*item=dir; state=missing*'
        $r[0].Evidence | Should -BeLike '*search=lua*'
        $r[1].Evidence | Should -BeLike '*search=c*'
        $r[0].Evidence | Should -BeLike '*module=(no require found)*'
        $r[0].Evidence | Should -BeLike '*lua-version=5.4*'
        $r[0].Evidence | Should -Not -BeLike '*boundary=true*'
        if ($Inc) { $r[0].Evidence | Should -BeLike '*loader-lookup=incomplete*' } else { $r[0].Evidence | Should -Not -BeLike '*loader-lookup=incomplete*' }
        $r[0].Dimension | Should -Be 'lua-search-plant'
        $r[0].Subject | Should -BeLike "*share$([IO.Path]::DirectorySeparatorChar)lua$([IO.Path]::DirectorySeparatorChar)5.4"
    }
    It 'stock ACL of the place: INFO without a privileged program, HIGH with one' {
        Get-Line @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -Stock) | Should -Be 'interp.native-path-plant:INFO:Inferred,interp.native-path-plant:INFO:Inferred'
        Get-Line @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -Stock -Class system) | Should -Be 'interp.native-path-plant:HIGH:Inferred,interp.native-path-plant:HIGH:Inferred'
    }
    It 'stock ACL of <Case> above the program: <Want>' -ForEach @(
        @{ Case = 'Program Files'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x1200a9 io', 'S-1-3-0 0x1f01ff io', 'S-1-15-2-1 0x1200a9'); Stock = $false; Want = '' }
        @{ Case = 'System32'; Aces = @('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464 0x1f01ff', 'S-1-5-32-545 0x1200a9', 'S-1-5-32-544 0x1301bf'); Stock = $false; Want = '' }
        @{ Case = 'the profile of a user'; Aces = @('S-1-5-21-1-2-3-1001 0x1f01ff'); Stock = $false; Want = '' }
        # Users may create files in a ProgramData subfolder, Windows\Temp, and folders at the root of a drive.
        @{ Case = 'a folder in ProgramData'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-32-545 0x116', 'S-1-3-0 0x1f01ff io'); Stock = $true; Want = 'interp.native-path-plant:INFO:Inferred,interp.native-path-plant:INFO:Inferred' }
        @{ Case = 'Windows\Temp'; Aces = @('S-1-5-32-545 0x100026', 'S-1-3-0 0x1f01ff io'); Stock = $true; Want = 'interp.native-path-plant:INFO:Inferred,interp.native-path-plant:INFO:Inferred' }
        @{ Case = 'the root of a drive'; Aces = @('S-1-5-32-545 0x1200a9', 'S-1-5-11 0x4', 'S-1-5-11 0x1301bf io'); Stock = $true; Want = 'interp.native-path-plant:INFO:Inferred,interp.native-path-plant:INFO:Inferred' }
    ) {
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl @{ Acme = $Aces } -Stock:$Stock)
        Get-Line $r | Should -Be $Want
        if ($Want) { $r[0].Evidence | Should -BeLike '*acl=windows-default*' }
    }
    It 'stops at the folder that holds the module a script requires' {
        # socket.core is in Acme\bin\lua\socket\core.lua, the first entry: nothing after it is reached.
        $bin = New-LuaApp -Scripts @{ 'main.lua' = "require('socket.core')" } -Have @('bin/lua/socket/core.lua')
        @(Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system).Count | Should -Be 0
        # A module that is only a C library is looked for in every Lua folder first.
        $bin = New-LuaApp -Scripts @{ 'main.lua' = "require('socket.core')" } -Have @('bin/socket/core.dll')
        $r = @(Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system)
        Get-Line $r | Should -Be 'interp.native-path-plant:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike '*search=lua*'
        $r[0].Evidence | Should -BeLike '*module=socket.core*'
    }
    It 'reads LUA_PATH_5_4 for Lua 5.4 and not for Lua 5.1' {
        $dir = Join-Path $TestDrive 'envlua'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $sep = [IO.Path]::DirectorySeparatorChar
        $m = @{ LUA_PATH_5_4 = "$dir${sep}?.lua;;" }
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl @{ envlua = 0x116 } -MachineEnv $m -Class system)
        Get-Line $r | Should -Be 'interp.native-path-plant:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike '*from=LUA_PATH_5_4*'
        @(Invoke-Check -Path (New-LuaApp -Version '5.1') -Acl @{ envlua = 0x116 } -MachineEnv $m -Class system).Count | Should -Be 0
        # Without a version text the versioned name is not judged, and that is said.
        $r = @(Invoke-Check -Path (New-LuaApp -Version '') -Acl @{ envlua = 0x116 } -MachineEnv $m -Class system)
        Get-Line $r | Should -Be 'interp.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*Lua version not read*'
    }
    It 'reads the Environment value of the service that runs the program' {
        $dir = Join-Path $TestDrive 'svclua'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $s = @{ LUA_CPATH = "$dir$([IO.Path]::DirectorySeparatorChar)?.dll" }
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl @{ svclua = 0x116 } -ServiceEnv $s -Class system)
        Get-Line $r | Should -Be 'interp.native-path-plant:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike '*from=LUA_CPATH*'
        $r[0].Evidence | Should -BeLike '*program=Acme.exe (service AcmeSvc)*'
        # The same folder for a program no service runs is not in its search.
        @(Invoke-Check -Path (New-LuaApp) -Acl @{ svclua = 0x116 } -ServiceEnv $s -Class 'none-found').Count | Should -Be 0
    }
    It 'judges entries relative to the current directory in the Start in folder of a task only' {
        $work = Join-Path $TestDrive 'taskwork'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl @{ taskwork = 0x116 } -Class task -StartIn $work)
        Get-Line $r | Should -Be 'interp.native-path-plant:HIGH:Inferred'
        $r[0].Evidence | Should -BeLike "*cwd=$work*"
        $r[0].Evidence | Should -BeLike '*entry=.\?.lua*'
        @(Invoke-Check -Path (New-LuaApp) -Acl @{ taskwork = 0x116 } -Class system).Count | Should -Be 0
    }
    It 'opens nothing on a share' {
        $m = @{ LUA_PATH_5_4 = '\\srv\share\lua\?.lua;;' }
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -MachineEnv $m -Class system)
        Get-Line $r | Should -Be 'interp.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*not opened (unc)*'
        $asked = Invoke-Check -Path (New-LuaApp) -MachineEnv $m -Class system -Calls
        @($asked | Where-Object { $_ -like '*srv*' }).Count | Should -Be 0
    }
    It 'says when a permission was not read' {
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl @{ Acme = 'DENY' } -Class system)
        Get-Line $r | Should -Be 'interp.not-evaluated:INFO:Skipped'
        $r[0].Evidence | Should -BeLike '*permissions of*'
    }
    It 'reads a program for a static Lua only when the tree has Lua scripts' {
        $bin = New-LuaApp -Lib ''
        New-LuaLib -Path (Join-Path $bin 'Acme.exe') -Pad 140000
        @(Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system).Count | Should -Be 0
        [IO.File]::WriteAllText((Join-Path $bin 'main.lua'), 'print(1)')
        Get-Line @(Invoke-Check -Path $bin -Acl $script:AcmeOpen -Class system) | Should -Be 'interp.native-path-plant:HIGH:Inferred,interp.native-path-plant:HIGH:Inferred'
    }
    It 'takes the programs beside a Lua library no program imports' {
        $r = @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -Class system -NoImporter)
        Get-Line $r | Should -Be 'interp.native-path-plant:HIGH:Inferred,interp.native-path-plant:HIGH:Inferred'
    }
    It 'is never Confirmed and never claims a boundary' {
        foreach ($c in 'system', 'task', 'elevated') {
            $r = @(Invoke-Check -Path (New-LuaApp) -Acl $script:AcmeOpen -Class $c -StartIn '')
            @($r | Where-Object { $_.Confidence -eq 'Confirmed' -or $_.Evidence -like '*boundary=true*' }).Count | Should -Be 0
            @($r | Where-Object { $_.Severity -eq 'CRITICAL' }).Count | Should -Be 0
        }
    }
}
