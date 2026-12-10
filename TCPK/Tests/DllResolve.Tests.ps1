#requires -Version 5.1
# The shared DLL plantability resolver (_DllResolve.ps1) and the PE facts it reads.
#
# Every decision-order step has its own case. Windows-only facts (live \KnownDlls, the registry
# key, System32 presence, directory ACLs) cannot be observed on a non-Windows test host, so those
# branches are driven by mocking the live-OS gate (Test-TcpkDllResolveOnWindows) and the readers
# behind it. The offline cases mock the gate to $false so they give the same answer on any host.
#
# PE fixtures are built byte by byte (New-TestPe, extended from PeImportContract.Tests.ps1 with a
# load config directory and a resource section that holds an RT_MANIFEST entry). They are enough
# structure for a PE reader and are not runnable code.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:ModuleRoot = Split-Path $psd1 -Parent

    # Returns @{ SecRaw; SecRva; RsrcRel; RsrcFile; LoadCfgFile; DataDir; OptHeader } so a test can
    # patch the bytes it wants to break.
    function New-TestPe {
        param(
            [Parameter(Mandatory)][string]$Path,
            [bool]$Is64 = $true,
            [int]$Subsystem = 3,
            [object[]]$Imports = @(),        # @{ Dll = ''; Names = @(); Ordinals = @(); NoOft = $false }
            [object[]]$DelayImports = @(),   # @{ Dll = ''; Names = @() }
            $LoadConfigSize = $null,         # load config Size field; $null = no load config
            [int]$DependentLoadFlags = 0,
            [byte[]]$ManifestBytes = $null,  # RT_MANIFEST body; $null = no resource section
            [int]$ManifestId = 1
        )
        $secRva = 0x1000; $secRaw = 0x400; $secSize = 0x3000
        $lcRel = 0x1800; $rsRel = 0x2000
        $buf = New-Object byte[] ($secRaw + $secSize)

        function W16([int]$o, [int]$v)  { $b = [BitConverter]::GetBytes([uint16]$v); [Array]::Copy($b, 0, $buf, $o, 2) }
        function W32([int]$o, [long]$v) { $b = [BitConverter]::GetBytes([uint32]$v); [Array]::Copy($b, 0, $buf, $o, 4) }
        function WStr([int]$o, [string]$s) { $b = [Text.Encoding]::ASCII.GetBytes($s); [Array]::Copy($b, 0, $buf, $o, $b.Length) }

        # DOS header, PE signature
        $buf[0] = 0x4D; $buf[1] = 0x5A
        W32 0x3C 0x80
        $buf[0x80] = 0x50; $buf[0x81] = 0x45
        # COFF header
        $coff = 0x84
        $optSize = 0xE0; $machine = 0x14C; $chars = 0x102
        if ($Is64) { $optSize = 0xF0; $machine = 0x8664; $chars = 0x22 }
        W16 $coff $machine
        W16 ($coff + 2) 1
        W16 ($coff + 16) $optSize
        W16 ($coff + 18) $chars
        # Optional header
        $opt = $coff + 20
        if ($Is64) { W16 $opt 0x20B } else { W16 $opt 0x10B }
        W32 ($opt + 4) 0x200                      # SizeOfCode
        if ($Is64) { W32 ($opt + 24) 0x40000000; W32 ($opt + 28) 1 } else { W32 ($opt + 28) 0x400000 }
        W32 ($opt + 32) 0x1000                    # SectionAlignment
        W32 ($opt + 36) 0x200                     # FileAlignment
        W16 ($opt + 48) 6                         # MajorSubsystemVersion
        W32 ($opt + 56) ($secRva + $secSize)      # SizeOfImage
        W32 ($opt + 60) $secRaw                   # SizeOfHeaders
        W16 ($opt + 68) $Subsystem
        W16 ($opt + 70) 0x0140                    # DYNAMIC_BASE | NX_COMPAT
        $dd = $opt + 96
        if ($Is64) { W32 ($opt + 108) 16; $dd = $opt + 112 } else { W32 ($opt + 92) 16 }
        # Section header
        $sh = $opt + $optSize
        WStr $sh '.rdata'
        W32 ($sh + 8)  $secSize
        W32 ($sh + 12) $secRva
        W32 ($sh + 16) $secSize
        W32 ($sh + 20) $secRaw
        W32 ($sh + 36) 0x40000040

        $stride = 4
        if ($Is64) { $stride = 8 }
        $impCount = @($Imports).Count
        $dlyCount = @($DelayImports).Count
        $impOff = 0
        $dlyOff = ($impCount + 1) * 20
        $cur = $dlyOff + ($dlyCount + 1) * 32     # first free byte in the section

        # Writes one DLL name, its hint/name entries and two thunk arrays. Returns the RVAs.
        function Add-Table($entry) {
            $nameOff = $cur
            WStr ($secRaw + $cur) "$($entry.Dll)"
            $cur = $cur + "$($entry.Dll)".Length + 1
            if ($cur % 2) { $cur++ }
            $thunks = New-Object 'System.Collections.Generic.List[object]'
            foreach ($n in @($entry.Names)) {
                if (-not $n) { continue }
                $hn = $cur
                WStr ($secRaw + $cur + 2) "$n"
                $cur = $cur + 2 + "$n".Length + 1
                if ($cur % 2) { $cur++ }
                $thunks.Add(@{ Rva = ($secRva + $hn); Ord = -1 })
            }
            foreach ($o in @($entry.Ordinals)) {
                if ($null -eq $o) { continue }
                $thunks.Add(@{ Rva = 0; Ord = [int]$o })
            }
            while ($cur % 8) { $cur++ }
            $arrays = @()
            foreach ($pass in 1, 2) {
                $arrOff = $cur
                foreach ($t in $thunks) {
                    $f = $secRaw + $cur
                    if ($t.Ord -ge 0) { W16 $f $t.Ord; $buf[$f + $stride - 1] = 0x80 }   # ordinal flag = top bit
                    else { W32 $f $t.Rva }
                    $cur = $cur + $stride
                }
                $cur = $cur + $stride             # zero terminator
                $arrays += ($secRva + $arrOff)
            }
            Set-Variable -Name cur -Value $cur -Scope 1
            return @{ NameRva = ($secRva + $nameOff); IntRva = $arrays[0]; IatRva = $arrays[1] }
        }

        $i = 0
        foreach ($e in @($Imports)) {
            $t = Add-Table $e
            $d = $secRaw + $impOff + ($i * 20)
            if (-not $e.NoOft) { W32 $d $t.IntRva }
            W32 ($d + 12) $t.NameRva
            W32 ($d + 16) $t.IatRva
            $i++
        }
        if ($impCount) { W32 ($dd + 8) ($secRva + $impOff); W32 ($dd + 12) (($impCount + 1) * 20) }

        $i = 0
        foreach ($e in @($DelayImports)) {
            $t = Add-Table $e
            $d = $secRaw + $dlyOff + ($i * 32)
            W32 $d 1                              # grAttrs: fields are RVAs
            W32 ($d + 4) $t.NameRva
            W32 ($d + 12) $t.IatRva
            W32 ($d + 16) $t.IntRva
            $i++
        }
        if ($dlyCount) { W32 ($dd + 104) ($secRva + $dlyOff); W32 ($dd + 108) (($dlyCount + 1) * 32) }
        if ($cur -gt $lcRel) { throw 'New-TestPe: import tables overflow the load config area' }

        # Load config directory (data directory 10): Size, then DependentLoadFlags at +0x36 (PE32)
        # or +0x4E (PE32+).
        if ($null -ne $LoadConfigSize) {
            $lcFile = $secRaw + $lcRel
            W32 $lcFile ([long]$LoadConfigSize)
            $dlf = 0x36
            if ($Is64) { $dlf = 0x4E }
            W16 ($lcFile + $dlf) $DependentLoadFlags
            W32 ($dd + 80) ($secRva + $lcRel)
            W32 ($dd + 84) ([long]$LoadConfigSize)
        }

        # Resource directory (data directory 2): root -> type 24 -> id $ManifestId -> language
        # 0x409 -> data entry -> manifest bytes. Subdirectory offsets carry the high bit.
        $hi = [long]2147483648
        if ($null -ne $ManifestBytes) {
            $r = $secRaw + $rsRel
            W16 ($r + 14) 1
            W32 ($r + 16) 24
            W32 ($r + 20) ($hi + 24)
            W16 ($r + 24 + 14) 1
            W32 ($r + 40) $ManifestId
            W32 ($r + 44) ($hi + 48)
            W16 ($r + 48 + 14) 1
            W32 ($r + 64) 0x409
            W32 ($r + 68) 72
            W32 ($r + 72) ($secRva + $rsRel + 96)
            W32 ($r + 76) $ManifestBytes.Length
            [Array]::Copy($ManifestBytes, 0, $buf, $r + 96, $ManifestBytes.Length)
            W32 ($dd + 16) ($secRva + $rsRel)
            W32 ($dd + 20) (96 + $ManifestBytes.Length)
        }

        [IO.File]::WriteAllBytes($Path, $buf)
        return @{
            SecRaw = $secRaw; SecRva = $secRva; RsrcRel = $rsRel
            RsrcFile = ($secRaw + $rsRel); LoadCfgFile = ($secRaw + $lcRel)
            DataDir = $dd; OptHeader = $opt
        }
    }

    function Set-FileBytes([string]$Path, [int]$Offset, [byte[]]$Bytes) {
        $b = [IO.File]::ReadAllBytes($Path)
        [Array]::Copy($Bytes, 0, $b, $Offset, $Bytes.Length)
        [IO.File]::WriteAllBytes($Path, $b)
    }
    function U32([long]$v) { return [BitConverter]::GetBytes([uint32]$v) }
    function U16([int]$v)  { return [BitConverter]::GetBytes([uint16]$v) }

    function New-Manifest([string[]]$Assemblies) {
        $deps = ''
        foreach ($a in $Assemblies) {
            $deps += "<dependency><dependentAssembly><assemblyIdentity type=""win32"" name=""$a"" version=""9.0.21022.8"" processorArchitecture=""x86"" publicKeyToken=""1fc8b3b9a1e18e3b""/></dependentAssembly></dependency>"
        }
        return "<?xml version=""1.0"" encoding=""UTF-8"" standalone=""yes""?><assembly xmlns=""urn:schemas-microsoft-com:asm.v1"" manifestVersion=""1.0"">$deps</assembly>"
    }
    function Get-Utf8([string]$s) { return [Text.Encoding]::UTF8.GetBytes($s) }

    # Resolve with the live-OS gate and every live reader mocked. -Win drives the Windows branches.
    # $Grants: the Get-TcpkPlantGrants result ($null = ACL read throws). $InSys: System32 probe.
    function Invoke-Resolve {
        param([hashtable]$A, [switch]$Win, $Grants = $null, $InSys = $null, [string[]]$Live = @(), [string[]]$Reg = @())
        InModuleScope TCPK -Parameters @{ a = $A; win = [bool]$Win; grants = $Grants; insys = $InSys; live = $Live; reg = $Reg } {
            param($a, $win, $grants, $insys, $live, $reg)
            $script:TT_Win = $win; $script:TT_Grants = $grants; $script:TT_InSys = $insys
            $script:TT_Live = @($live); $script:TT_Reg = @($reg)
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants { if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }; $script:TT_Grants }
            Mock Test-TcpkDllInSystemDirs { if ($script:TT_Win) { $script:TT_InSys } else { $null } }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT_Live) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@($script:TT_Reg) }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            Resolve-TcpkDllPlantability @a
        }
    }

    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:GrantNone  = [pscustomobject]@{ Ok = $true; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @() }
    $script:GrantFail  = [pscustomobject]@{ Ok = $false; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @() }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dllres-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    # Importers used by several cases.
    $script:AppDir = New-FixDir 'app'
    $script:AppExe = Join-Path $script:AppDir 'app.exe'
    $null = New-TestPe -Path $script:AppExe -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('ExitProcess') })
    [IO.File]::WriteAllBytes((Join-Path $script:AppDir 'helper.dll'), [byte[]](1, 2, 3))
    [IO.File]::WriteAllBytes((Join-Path $script:AppDir 'helper2.dll.deploy'), [byte[]](1, 2, 3))
    [IO.File]::WriteAllBytes((Join-Path $script:AppDir 'appside.dll'), [byte[]](1, 2, 3))
    $sub = New-FixDir 'app/plugins'
    $script:PluginDll = Join-Path $sub 'plug.dll'
    $null = New-TestPe -Path $script:PluginDll -Imports @(@{ Dll = 'appside.dll'; Names = @('F') })
    $deep = New-FixDir 'app/other'
    [IO.File]::WriteAllBytes((Join-Path $deep 'deep.dll'), [byte[]](1, 2, 3))

    $script:NodeAddon = Join-Path $script:AppDir 'watcher.node'
    $null = New-TestPe -Path $script:NodeAddon -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('GetModuleHandleA') }) `
        -DelayImports @(@{ Dll = 'node.exe'; Names = @('napi_create_object') })
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Read-TcpkPe Subsystem and DependentLoadFlags' {
    It 'reads Subsystem <sub> from a <name> image' -ForEach @(
        @{ name = 'PE32+'; is64 = $true;  sub = 1 }
        @{ name = 'PE32+'; is64 = $true;  sub = 2 }
        @{ name = 'PE32+'; is64 = $true;  sub = 3 }
        @{ name = 'PE32';  is64 = $false; sub = 1 }
        @{ name = 'PE32';  is64 = $false; sub = 2 }
        @{ name = 'PE32';  is64 = $false; sub = 3 }
    ) {
        $p = Join-Path $script:FixDir "sub-$is64-$sub.exe"
        $null = New-TestPe -Path $p -Is64 $is64 -Subsystem $sub -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('ExitProcess') })
        $pe = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Read-TcpkPe -Path $p }
        $pe.Subsystem | Should -Be $sub
        $pe.DllCharacteristics | Should -Be 0x0140
        @($pe.Imports) | Should -Contain 'kernel32.dll'
    }

    It 'reads DependentLoadFlags <flags> from a <name> load config' -ForEach @(
        @{ name = 'PE32+'; is64 = $true;  flags = 0x800; size = 0x100 }
        @{ name = 'PE32';  is64 = $false; flags = 0x800; size = 0x48 }
        @{ name = 'PE32+'; is64 = $true;  flags = 0x1800; size = 0x50 }
        @{ name = 'PE32';  is64 = $false; flags = 0x200; size = 0x38 }
    ) {
        $p = Join-Path $script:FixDir "dlf-$is64-$flags.dll"
        $null = New-TestPe -Path $p -Is64 $is64 -LoadConfigSize $size -DependentLoadFlags $flags
        $pe = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Read-TcpkPe -Path $p }
        $pe.DependentLoadFlags | Should -Be $flags
    }

    It 'returns DependentLoadFlags 0 when the <name> load config Size does not cover the field' -ForEach @(
        @{ name = 'PE32+'; is64 = $true;  size = 0x4F }
        @{ name = 'PE32';  is64 = $false; size = 0x37 }
    ) {
        $p = Join-Path $script:FixDir "dlfshort-$is64.dll"
        $null = New-TestPe -Path $p -Is64 $is64 -LoadConfigSize $size -DependentLoadFlags 0x800
        $pe = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Read-TcpkPe -Path $p }
        $pe.DependentLoadFlags | Should -Be 0
    }

    It 'returns DependentLoadFlags 0 when there is no load config' {
        $p = Join-Path $script:FixDir 'nolc.dll'
        $null = New-TestPe -Path $p
        $pe = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Read-TcpkPe -Path $p }
        $pe.DependentLoadFlags | Should -Be 0
        $pe.StackCookie | Should -Be 'No'
    }

    It 'carries Subsystem and DependentLoadFlags on the early return for a truncated <name> header' -ForEach @(
        @{ name = 'PE32+'; is64 = $true;  cut = 0xF4 }
        @{ name = 'PE32';  is64 = $false; cut = 0xF0 }
    ) {
        $p = Join-Path $script:FixDir "trunc-$is64.sys"
        $null = New-TestPe -Path $p -Is64 $is64 -Subsystem 1
        $b = [IO.File]::ReadAllBytes($p)
        [IO.File]::WriteAllBytes($p, $b[0..($cut - 1)])
        $pe = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Read-TcpkPe -Path $p }
        $pe | Should -Not -BeNullOrEmpty
        $pe.PSObject.Properties.Name | Should -Contain 'Subsystem'
        $pe.PSObject.Properties.Name | Should -Contain 'DependentLoadFlags'
        $pe.Subsystem | Should -Be 1
        $pe.DependentLoadFlags | Should -Be 0
        @($pe.Imports).Count | Should -Be 0
    }

    It 'reads a Subsystem of 2 or 3 from a real shipped PE' {
        $dll = Join-Path $script:ModuleRoot 'lib/Cecil/Mono.Cecil.dll'
        $pe = InModuleScope TCPK -Parameters @{ p = $dll } { param($p) Read-TcpkPe -Path $p }
        $pe.Subsystem | Should -BeIn @(2, 3)
        $pe.DependentLoadFlags | Should -BeOfType [int]
    }
}

Describe 'Get-TcpkPeManifestXml' {
    BeforeAll {
        $script:ManText = New-Manifest @('Microsoft.VC90.CRT')
    }

    It 'returns the RT_MANIFEST text and resource id from a <name> image' -ForEach @(
        @{ name = 'PE32+'; is64 = $true }
        @{ name = 'PE32';  is64 = $false }
    ) {
        $p = Join-Path $script:FixDir "man-$is64.exe"
        $null = New-TestPe -Path $p -Is64 $is64 -ManifestBytes (Get-Utf8 $script:ManText) -ManifestId 1
        $m = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Get-TcpkPeManifestXml -Path $p }
        $m | Should -Not -BeNullOrEmpty
        $m.ResourceId | Should -Be 1
        $m.Language | Should -Be 0x409
        $m.Text | Should -Be $script:ManText
    }

    It 'returns resource id 2 and honours -ResourceId' {
        $p = Join-Path $script:FixDir 'man-id2.dll'
        $null = New-TestPe -Path $p -ManifestBytes (Get-Utf8 $script:ManText) -ManifestId 2
        $r = InModuleScope TCPK -Parameters @{ p = $p } {
            param($p)
            [pscustomobject]@{
                Any = Get-TcpkPeManifestXml -Path $p
                Two = Get-TcpkPeManifestXml -Path $p -ResourceId 2
                One = Get-TcpkPeManifestXml -Path $p -ResourceId 1
            }
        }
        $r.Any.ResourceId | Should -Be 2
        $r.Two.ResourceId | Should -Be 2
        $r.One | Should -BeNullOrEmpty
    }

    It 'strips a UTF-8 byte order mark and decodes a UTF-16 manifest' {
        $p8 = Join-Path $script:FixDir 'man-bom.exe'
        $null = New-TestPe -Path $p8 -ManifestBytes ([byte[]](0xEF, 0xBB, 0xBF) + (Get-Utf8 $script:ManText))
        $p16 = Join-Path $script:FixDir 'man-u16.exe'
        $null = New-TestPe -Path $p16 -ManifestBytes ([byte[]](0xFF, 0xFE) + [Text.Encoding]::Unicode.GetBytes($script:ManText))
        $r = InModuleScope TCPK -Parameters @{ a = $p8; b = $p16 } {
            param($a, $b)
            @((Get-TcpkPeManifestXml -Path $a).Text, (Get-TcpkPeManifestXml -Path $b).Text)
        }
        $r[0] | Should -Be $script:ManText
        $r[1] | Should -Be $script:ManText
    }

    It 'returns $null for an image with no resource directory, a missing file, a non-PE file and an empty path' {
        $p = Join-Path $script:FixDir 'noman.exe'
        $null = New-TestPe -Path $p
        $txt = Join-Path $script:FixDir 'notpe.exe'
        [IO.File]::WriteAllText($txt, ('MZ' + ('x' * 400)))
        $r = InModuleScope TCPK -Parameters @{ p = $p; t = $txt; m = (Join-Path $script:FixDir 'missing.exe') } {
            param($p, $t, $m)
            @(
                ($null -eq (Get-TcpkPeManifestXml -Path $p)),
                ($null -eq (Get-TcpkPeManifestXml -Path $m)),
                ($null -eq (Get-TcpkPeManifestXml -Path $t)),
                ($null -eq (Get-TcpkPeManifestXml -Path ''))
            )
        }
        $r | Should -Be @($true, $true, $true, $true)
    }

    Context 'malformed resource directories' {
        It 'does not throw and returns $null when <case>' -ForEach @(
            @{ case = 'the resource RVA lies outside every section';              patch = 'rva' }
            @{ case = 'the root claims 65535 entries and the first is not type 24'; patch = 'count' }
            @{ case = 'a subdirectory offset points back at the root';             patch = 'loop' }
            @{ case = 'the data entry size is huge';                               patch = 'size' }
            @{ case = 'the data entry RVA is outside every section';               patch = 'datarva' }
            @{ case = 'NumberOfRvaAndSizes does not cover the resource directory'; patch = 'nrs' }
            @{ case = 'the file is cut inside the resource tree';                  patch = 'cut' }
            @{ case = 'the type entry points at a data entry, not a directory';    patch = 'notdir' }
        ) {
            $p = Join-Path $script:FixDir "bad-$patch.exe"
            $lay = New-TestPe -Path $p -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT')))
            $r = $lay.RsrcFile
            $hi = [long]2147483648
            switch ($patch) {
                'rva'     { Set-FileBytes $p ($lay.DataDir + 16) (U32 0x90000) }
                'count'   { Set-FileBytes $p ($r + 12) ((U16 0xFFFF) + (U16 0xFFFF)); Set-FileBytes $p ($r + 16) (U32 99) }
                'loop'    { Set-FileBytes $p ($r + 20) (U32 ($hi + 0)) }
                'size'    { Set-FileBytes $p ($r + 76) (U32 0x7FFFFFF0) }
                'datarva' { Set-FileBytes $p ($r + 72) (U32 0x00F00000) }
                'nrs'     { Set-FileBytes $p ($lay.OptHeader + 108) (U32 2) }
                'cut'     { $b = [IO.File]::ReadAllBytes($p); [IO.File]::WriteAllBytes($p, $b[0..($r + 40)]) }
                'notdir'  { Set-FileBytes $p ($r + 20) (U32 72) }
            }
            { $script:res = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Get-TcpkPeManifestXml -Path $p } } | Should -Not -Throw
            $script:res | Should -BeNullOrEmpty
            { InModuleScope TCPK -Parameters @{ p = $p } { param($p) $null = Read-TcpkPe -Path $p } } | Should -Not -Throw
        }
    }
}

Describe 'Get-TcpkPeManifestDeps' {
    It 'maps an embedded id 1 manifest of an exe through the assembly table' {
        $d = New-FixDir 'deps1'
        $p = Join-Path $d 'legacy.exe'
        $null = New-TestPe -Path $p -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT', 'Microsoft.VC90.MFC', 'Microsoft.Windows.Common-Controls', 'Some.Unknown.Assembly')))
        $set = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Clear-TcpkDllResolveCache; $s = Get-TcpkPeManifestDeps -Path $p; ,@($s) }
        foreach ($n in 'msvcr90.dll', 'msvcp90.dll', 'msvcm90.dll', 'mfc90u.dll', 'mfc90.dll', 'comctl32.dll') { $set | Should -Contain $n }
        $set | Should -Not -Contain 'gdiplus.dll'
    }

    It 'reads a not well-formed manifest through the bounded fallback' {
        $d = New-FixDir 'deps2'
        $p = Join-Path $d 'broken.exe'
        $txt = '<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.GdiPlus" version="1.0.0.0"/></dependentAssembly></dependency><broken></assembly>'
        $null = New-TestPe -Path $p -ManifestBytes (Get-Utf8 $txt)
        $set = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Clear-TcpkDllResolveCache; $s = Get-TcpkPeManifestDeps -Path $p; ,@($s) }
        $set | Should -Contain 'gdiplus.dll'
    }

    It 'returns an empty set for an image with no manifest and for an empty path' {
        $p = Join-Path $script:FixDir 'nodeps.exe'
        $null = New-TestPe -Path $p
        $r = InModuleScope TCPK -Parameters @{ p = $p } { param($p) Clear-TcpkDllResolveCache; @((Get-TcpkPeManifestDeps -Path $p).Count, (Get-TcpkPeManifestDeps -Path '').Count) }
        $r | Should -Be @(0, 0)
    }
}

Describe 'Resolve-TcpkDllPlantability' {
    It 'returns exactly the documented fields' {
        $r = Invoke-Resolve @{ Name = 'foo.dll'; ImporterPath = $script:AppExe }
        @($r.PSObject.Properties.Name) | Should -Be @('Stem', 'Verdict', 'Class', 'Reason', 'ReasonText', 'LoadDir', 'Writable', 'Confidence', 'SetSource', 'Basis', 'DependentLoadSystem32', 'Bitness', 'LoadKind', 'DependentLoadFlags', 'DependentLoadNoCwdPath', 'Addon', 'Package')
    }

    It 'gives the same verdict for the same inputs on repeated calls' {
        $a = Invoke-Resolve @{ Name = 'helper.dll'; ImporterPath = $script:AppExe }
        $b = Invoke-Resolve @{ Name = 'helper.dll'; ImporterPath = $script:AppExe }
        ($a | ConvertTo-Json -Depth 4) | Should -Be ($b | ConvertTo-Json -Depth 4)
    }

    Context 'step 1: blank' {
        It 'skips <label>' -ForEach @(
            @{ label = 'an empty name'; n = '' }
            @{ label = 'a whitespace name'; n = '   ' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe }
            $r.Verdict | Should -Be 'skip'
            $r.Class | Should -Be 'blank'
            $r.Writable | Should -BeNullOrEmpty
        }
    }

    Context 'invalid path characters' {
        It 'does not throw and skips <label>' -ForEach @(
            @{ label = 'angle brackets';        n = 'foo<1>.dll' }
            @{ label = 'a pipe in a directory'; n = 'C:\a|b\x.dll' }
            @{ label = 'a control character';   n = "bad`tname.dll" }
            @{ label = 'a NUL character';       n = "a$([char]0)b.dll" }
            @{ label = 'a wildcard';            n = 'x?.dll' }
            @{ label = 'a colon in the name';   n = 'C:\a\b:c.dll' }
            @{ label = 'a quote';               n = 'my"lib.dll' }
            @{ label = 'an empty leaf';         n = 'C:\dir\' }
        ) {
            { $script:inv = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe } -Win -Grants $script:GrantUsers -InSys $false } | Should -Not -Throw
            $script:inv.Verdict | Should -Be 'skip'
            $script:inv.Class | Should -Be 'invalid'
        }
    }

    Context 'step 2: path-qualified name' {
        It 'is not-plantable off Windows, with writability not evaluated' {
            $r = Invoke-Resolve @{ Name = 'C:\Program Files\App\plugin.dll'; ImporterPath = $script:AppExe }
            $r.Verdict | Should -Be 'not-plantable'
            $r.Class | Should -Be 'absolute'
            $r.Stem | Should -Be 'plugin.dll'
            $r.LoadDir | Should -Be 'C:\Program Files\App'
            $r.Writable.Evaluated | Should -BeFalse
            $r.Confidence | Should -Be 'Inferred'
            $r.ReasonText | Should -BeLike '*writable=not-evaluated*'
        }
        It 'is an app-dir-lead for a KnownDLL name in a writable directory' {
            $r = Invoke-Resolve @{ Name = 'C:\Users\Public\kernel32.dll'; ImporterPath = $script:AppExe } -Win -Grants $script:GrantUsers
            $r.Verdict | Should -Be 'app-dir-lead'
            $r.Reason | Should -Be 'path-writable-dir'
            $r.Stem | Should -Be 'kernel32.dll'
            $r.Writable.Writable | Should -BeTrue
            $r.Writable.By | Should -BeLike '*Users*'
            $r.Confidence | Should -Be 'Confirmed'
            $r.Basis | Should -Be 'Measured'
        }
        It 'is not-plantable when the directory is evaluated and not writable' {
            $r = Invoke-Resolve @{ Name = 'C:\Program Files\App\plugin.dll'; ImporterPath = $script:AppExe } -Win -Grants $script:GrantNone
            $r.Verdict | Should -Be 'not-plantable'
            $r.Writable.Evaluated | Should -BeTrue
            $r.ReasonText | Should -BeLike '*not writable by Everyone / Authenticated Users / Users / INTERACTIVE*'
        }
        It 'is not-plantable when the ACL read fails (<label>)' -ForEach @(
            @{ label = 'Ok false'; g = 'fail' }
            @{ label = 'throws';   g = 'throw' }
        ) {
            $grant = $null
            if ($g -eq 'fail') { $grant = $script:GrantFail }
            $r = Invoke-Resolve @{ Name = 'C:\Program Files\App\plugin.dll'; ImporterPath = $script:AppExe } -Win -Grants $grant
            $r.Verdict | Should -Be 'not-plantable'
            $r.Writable.Evaluated | Should -BeFalse
        }
        It 'treats <label> as path-qualified' -ForEach @(
            @{ label = 'a forward slash';     n = 'lib/foo.dll' }
            @{ label = 'a relative backslash'; n = 'lib\foo.dll' }
            @{ label = 'a drive-relative name'; n = 'C:foo.dll' }
            @{ label = 'a UNC path';           n = '\\server\share\foo.dll' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe }
            $r.Class | Should -Be 'absolute'
            $r.Stem | Should -Be 'foo.dll'
        }
    }

    Context 'step 3: API set name' {
        It 'is host-resolved for <n>' -ForEach @(
            @{ n = 'api-ms-win-core-synch-l1-2-0.dll' }
            @{ n = 'API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL' }
            @{ n = 'ext-ms-win-ntuser-window-l1-1-0.dll' }
            @{ n = 'api-ms-onecoreuap-print-render-l1-1-0.dll' }
            @{ n = 'Ext-MS-OneCore-AppModel-StateRepository-Cache-L1-1-0' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe } -Win -InSys $false
            $r.Verdict | Should -Be 'host-resolved'
            $r.Class | Should -Be 'apiset'
            $r.Reason | Should -Be 'api-set-prefix'
        }
        It 'does not treat a name that merely starts with "api" as an API set' {
            $r = Invoke-Resolve @{ Name = 'apisetlike.dll'; ImporterPath = $script:AppExe }
            $r.Class | Should -Not -Be 'apiset'
            $r.Verdict | Should -Be 'phantom-lead'
        }
        It 'Test-TcpkIsApiSetName: <n> -> <want>' -ForEach @(
            @{ n = '';            want = $false }
            @{ n = 'api-x.dll';   want = $true }
            @{ n = 'EXT-y';       want = $true }
            @{ n = 'apix.dll';    want = $false }
            @{ n = 'myapi-x.dll'; want = $false }
        ) {
            InModuleScope TCPK -Parameters @{ n = $n } { param($n) Test-TcpkIsApiSetName -Name $n } | Should -Be $want
        }
    }

    Context 'step 4: kernel-mode importer' {
        It 'skips every import of a kernel image (<n>)' -ForEach @(
            @{ n = 'wdfldr.sys' }
            @{ n = 'usbd.sys' }
            @{ n = 'kernel32.dll' }
        ) {
            $info = [pscustomobject]@{ Subsystem = 1; IsPE32Plus = $true; DependentLoadFlags = 0; Imports = @('ntoskrnl.exe', 'wdfldr.sys', 'usbd.sys'); DelayImports = @() }
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = (Join-Path $script:FixDir 'drv.sys'); ImporterInfo = $info }
            $r.Verdict | Should -Be 'skip'
            $r.Class | Should -Be 'kernel-image'
        }
        It 'reads the kernel facts from a byte-built driver when no ImporterInfo is given' {
            $d = New-FixDir 'drv'
            $p = Join-Path $d 'libusbk.sys'
            $null = New-TestPe -Path $p -Subsystem 1 -Imports @(
                @{ Dll = 'ntoskrnl.exe'; Names = @('IoCreateDevice') }
                @{ Dll = 'WDFLDR.SYS';   Names = @('WdfVersionBind') }
                @{ Dll = 'USBD.SYS';     Names = @('USBD_ParseConfigurationDescriptorEx') })
            $r = Invoke-Resolve @{ Name = 'wdfldr.sys'; ImporterPath = $p }
            $r.Verdict | Should -Be 'skip'
            $r.Class | Should -Be 'kernel-image'
        }
        It 'treats Subsystem 1 with ntdll.dll as native user-mode and resolves each import' {
            $info = [pscustomobject]@{ Subsystem = 1; IsPE32Plus = $true; DependentLoadFlags = 0; Imports = @('ntdll.dll', 'foo.dll', 'hal.dll'); DelayImports = @() }
            InModuleScope TCPK -Parameters @{ i = $info } { param($i) Test-TcpkIsKernelImage -Info $i } | Should -BeFalse
            $r = Invoke-Resolve @{ Name = 'foo.dll'; ImporterPath = (Join-Path $script:FixDir 'native.exe'); ImporterInfo = $info }
            $r.Verdict | Should -Be 'phantom-lead'
        }
        It 'Test-TcpkIsKernelImage: <label> -> <want>' -ForEach @(
            @{ label = 'Subsystem 3 importing ntoskrnl.exe'; sub = 3; imps = @('ntoskrnl.exe');   want = $false }
            @{ label = 'Subsystem 1 importing hal.dll';      sub = 1; imps = @('hal.dll');        want = $true }
            @{ label = 'Subsystem 1 with no kernel module';  sub = 1; imps = @('foo.dll');        want = $false }
            @{ label = 'Subsystem 1 importing only a .sys';  sub = 1; imps = @('WMILIB.SYS');     want = $true }
        ) {
            $info = [pscustomobject]@{ Subsystem = $sub; Imports = $imps; DelayImports = @() }
            InModuleScope TCPK -Parameters @{ i = $info } { param($i) Test-TcpkIsKernelImage -Info $i } | Should -Be $want
        }
        It 'Test-TcpkIsKernelImage is $false for $null and for an object without Subsystem' {
            InModuleScope TCPK { @((Test-TcpkIsKernelImage -Info $null), (Test-TcpkIsKernelImage -Info ([pscustomobject]@{ Imports = @('ntoskrnl.exe') }))) } | Should -Be @($false, $false)
        }
    }

    Context 'step 5: node.exe delay import from a .node addon' {
        It 'is host-resolved for <label>' -ForEach @(
            @{ label = 'node.exe';  n = 'node.exe' }
            @{ label = 'NODE.EXE';  n = 'NODE.EXE' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; LoadKind = 'delay'; ImporterPath = $script:NodeAddon }
            $r.Verdict | Should -Be 'host-resolved'
            $r.Reason | Should -Be 'node-exe-host'
        }
        It 'falls through for <label>' -ForEach @(
            @{ label = 'a static import of node.exe';          n = 'node.exe';   kind = 'import'; imp = 'addon' }
            @{ label = 'node.exe delay-imported by a .dll';    n = 'node.exe';   kind = 'delay';  imp = 'dll' }
            @{ label = 'another .exe delay-imported by .node'; n = 'helper.exe'; kind = 'delay';  imp = 'addon' }
            @{ label = 'libnode.dll delay-imported by .node';  n = 'libnode.dll'; kind = 'delay'; imp = 'addon' }
        ) {
            $ip = $script:NodeAddon
            if ($imp -eq 'dll') { $ip = Join-Path $script:AppDir 'native.dll' }
            $r = Invoke-Resolve @{ Name = $n; LoadKind = $kind; ImporterPath = $ip }
            $r.Verdict | Should -Be 'phantom-lead'
        }
    }

    Context 'step 6: managed DefaultDllImportSearchPaths' {
        It '<label>' -ForEach @(
            @{ label = '0x800 is not-plantable (System32 only)';            sp = 0x800;  n = 'wintrust.dll'; verdict = 'not-plantable'; class = 'searchpath-system32' }
            @{ label = '0x802 falls through (AssemblyDirectory set)';      sp = 0x802;  n = 'wintrust.dll'; verdict = 'phantom-lead';  class = 'phantom' }
            @{ label = '0x802 falls through to the KnownDLL step';         sp = 0x802;  n = 'kernel32';     verdict = 'not-plantable'; class = 'knowndll' }
            @{ label = '0x200 is an application-directory-only lead';      sp = 0x200;  n = 'myplugin.dll'; verdict = 'app-dir-lead';  class = 'searchpath-appdir' }
            @{ label = '0x1000 is an application-directory-only lead';     sp = 0x1000; n = 'myplugin.dll'; verdict = 'app-dir-lead';  class = 'searchpath-appdir' }
            @{ label = '0xA00 (System32 + ApplicationDirectory) is a lead'; sp = 0xA00; n = 'myplugin.dll'; verdict = 'app-dir-lead';  class = 'searchpath-appdir' }
            @{ label = '0 (LegacyBehavior) falls through';                 sp = 0;      n = 'myplugin.dll'; verdict = 'phantom-lead';  class = 'phantom' }
            @{ label = 'absent falls through';                             sp = $null;  n = 'myplugin.dll'; verdict = 'phantom-lead';  class = 'phantom' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = (Join-Path $script:AppDir 'Managed.dll'); Managed = $true; SearchPaths = $sp }
            $r.Verdict | Should -Be $verdict
            $r.Class | Should -Be $class
            if ($class -eq 'searchpath-appdir') { $r.ReasonText | Should -BeLike '*application directory only*' }
        }
        It 'KnownDLL <n> under SearchPaths=<sp> falls through to the KnownDLL step' -ForEach @(
            @{ sp = 0x1000; n = 'kernel32' }
            @{ sp = 0x200;  n = 'user32' }
            @{ sp = 0xA00;  n = 'KERNEL32.DLL' }
            @{ sp = 0x1002; n = 'advapi32.dll' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = (Join-Path $script:AppDir 'Managed.dll'); Managed = $true; SearchPaths = $sp }
            $r.Verdict | Should -Be 'not-plantable'
            $r.Class | Should -Be 'knowndll'
            $r.Reason | Should -Be 'knowndll-static-fallback'
            $r.ReasonText | Should -Not -BeLike '*application directory only*'
        }
        It 'a writable app dir on Windows does not turn a SafeDirectories KnownDLL into a Confirmed lead' {
            $r = Invoke-Resolve @{ Name = 'kernel32'; ImporterPath = (Join-Path $script:AppDir 'Managed.dll'); Managed = $true; SearchPaths = 0x1000 } -Win -Live @('kernel32.dll') -InSys $true -Grants $script:GrantUsers
            $r.Verdict | Should -Be 'not-plantable'
            $r.Class | Should -Be 'knowndll'
            $r.SetSource | Should -Be 'live-knowndlls'
        }
        It 'a non-KnownDLL name under SafeDirectories stays a lead when the live set is read' {
            $r = Invoke-Resolve @{ Name = 'myplugin.dll'; ImporterPath = (Join-Path $script:AppDir 'Managed.dll'); Managed = $true; SearchPaths = 0x1000 } -Win -Live @('kernel32.dll') -InSys $false -Grants $script:GrantUsers
            $r.Verdict | Should -Be 'app-dir-lead'
            $r.Class | Should -Be 'searchpath-appdir'
            $r.Confidence | Should -Be 'Confirmed'
        }
        It 'ignores SearchPaths when the import is not managed' {
            $r = Invoke-Resolve @{ Name = 'wintrust.dll'; ImporterPath = $script:AppExe; SearchPaths = 0x800 }
            $r.Verdict | Should -Be 'phantom-lead'
        }
    }

    Context 'step 7: KnownDLL on the scan host' {
        It 'is not-plantable for <n> from the static fallback' -ForEach @(
            @{ n = 'kernel32.dll' }
            @{ n = 'KERNEL32' }
            @{ n = 'Kernel32.DLL' }
            @{ n = 'ntdll.dll' }
            @{ n = 'kernelbase.dll' }
            @{ n = 'shcore.dll' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe }
            $r.Verdict | Should -Be 'not-plantable'
            $r.Class | Should -Be 'knowndll'
            $r.SetSource | Should -Be 'static-fallback'
            $r.Reason | Should -Be 'knowndll-static-fallback'
            $r.ReasonText | Should -BeLike '*KnownDLL on the scan host*'
            $r.Confidence | Should -Be 'Inferred'
        }
        It 'is not-plantable for a managed bare KnownDLL name, with no managed lead' {
            $r = Invoke-Resolve @{ Name = 'kernel32'; ImporterPath = (Join-Path $script:AppDir 'Managed.dll'); Managed = $true }
            $r.Verdict | Should -Be 'not-plantable'
            $r.Reason | Should -Not -BeLike '*managed*'
        }
        It 'uses the live \KnownDlls set first' {
            $r = Invoke-Resolve @{ Name = 'foo.dll'; ImporterPath = $script:AppExe } -Win -Live @('foo.dll', 'kernel32.dll') -Reg @('bar.dll') -InSys $false -Grants $script:GrantNone
            $r.Verdict | Should -Be 'not-plantable'
            $r.SetSource | Should -Be 'live-knowndlls'
            $r.Confidence | Should -Be 'Confirmed'
            $r.Basis | Should -Be 'Measured'
            $s = Invoke-Resolve @{ Name = 'shcore.dll'; ImporterPath = $script:AppExe } -Win -Live @('foo.dll', 'kernel32.dll') -InSys $true -Grants $script:GrantNone
            $s.Class | Should -Be 'system32-name'
        }
        It 'falls back to the registry key, adding ntdll.dll and kernelbase.dll' {
            foreach ($n in 'bar.dll', 'ntdll.dll', 'kernelbase.dll') {
                $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe } -Win -Live @() -Reg @('bar.dll') -InSys $false -Grants $script:GrantNone
                $r.Verdict | Should -Be 'not-plantable'
                $r.SetSource | Should -Be 'registry'
            }
        }
        It 'falls back to the static list on Windows when both live sources are empty' {
            $r = Invoke-Resolve @{ Name = 'kernel32.dll'; ImporterPath = $script:AppExe } -Win -Live @() -Reg @() -InSys $true -Grants $script:GrantNone
            $r.SetSource | Should -Be 'static-fallback'
        }
        It 'reads \KnownDlls32 for a 32-bit importer on a 64-bit OS' {
            $r = InModuleScope TCPK {
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkKnownDllObjectNames { ,[string[]]@('only32.dll') } -ParameterFilter { $Directory -eq '\KnownDlls32' }
                Mock Get-TcpkKnownDllObjectNames { ,[string[]]@('only64.dll') } -ParameterFilter { $Directory -eq '\KnownDlls' }
                Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Grants = @() } }
                Mock Test-TcpkDllInSystemDirs { $false }
                Clear-TcpkDllResolveCache -IncludeHostConstant
                $i32 = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $false; DependentLoadFlags = 0; Imports = @(); DelayImports = @() }
                $i64 = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $true;  DependentLoadFlags = 0; Imports = @(); DelayImports = @() }
                @(
                    (Resolve-TcpkDllPlantability -Name 'only32.dll' -ImporterPath 'C:\a\x86.exe' -ImporterInfo $i32).Verdict
                    (Resolve-TcpkDllPlantability -Name 'only64.dll' -ImporterPath 'C:\a\x86.exe' -ImporterInfo $i32).Verdict
                    (Resolve-TcpkDllPlantability -Name 'only64.dll' -ImporterPath 'C:\a\x64.exe' -ImporterInfo $i64).Verdict
                )
            }
            $r | Should -Be @('not-plantable', 'phantom-lead', 'not-plantable')
        }
        It 'Get-TcpkKnownDllSet off Windows is the static fallback without closure names it cannot cite' {
            $ks = InModuleScope TCPK { Mock Test-TcpkDllResolveOnWindows { $false }; Clear-TcpkDllResolveCache -IncludeHostConstant; Get-TcpkKnownDllSet }
            $ks.Source | Should -Be 'static-fallback'
            foreach ($n in 'kernel32.dll', 'ntdll.dll', 'kernelbase.dll', 'user32.dll') { $ks.Set.Contains($n) | Should -BeTrue }
            foreach ($n in 'version.dll', 'comctl32.dll', 'dwmapi.dll', 'ucrtbase.dll', 'gdi32full.dll') { $ks.Set.Contains($n) | Should -BeFalse }
        }
    }

    Context 'step 8: side-by-side dependency, before the shipped-names step' {
        BeforeAll {
            $script:SxsDir = New-FixDir 'sxs'
            $script:SxsExe = Join-Path $script:SxsDir 'legacy.exe'
            $null = New-TestPe -Path $script:SxsExe -Is64 $false -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT', 'Microsoft.VC90.MFC', 'Microsoft.Windows.Common-Controls')))
            [IO.File]::WriteAllBytes((Join-Path $script:SxsDir 'msvcr90.dll'), [byte[]](1, 2, 3))

            $script:SideDir = New-FixDir 'sxs-side'
            $script:SideExe = Join-Path $script:SideDir 'legacy2.exe'
            $null = New-TestPe -Path $script:SideExe -Is64 $false
            [IO.File]::WriteAllText("$script:SideExe.manifest", (New-Manifest @('Microsoft.VC90.CRT')))

            $script:EmbDir = New-FixDir 'sxs-emb'
            $script:EmbExe = Join-Path $script:EmbDir 'legacy3.exe'
            $null = New-TestPe -Path $script:EmbExe -Is64 $false -ManifestBytes (Get-Utf8 (New-Manifest @()))
            [IO.File]::WriteAllText("$script:EmbExe.manifest", (New-Manifest @('Microsoft.VC90.CRT')))

            $script:DllDir = New-FixDir 'sxs-dll'
            $script:Dll2 = Join-Path $script:DllDir 'plugin.dll'
            $null = New-TestPe -Path $script:Dll2 -Is64 $false -ManifestId 2 -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT')))
            $script:Dll1 = Join-Path $script:DllDir 'plugin1.dll'
            $null = New-TestPe -Path $script:Dll1 -Is64 $false -ManifestId 1 -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT')))
        }
        It 'is host-resolved for <n> declared in the embedded manifest' -ForEach @(
            @{ n = 'msvcr90.dll' }
            @{ n = 'mfc90u.dll' }
            @{ n = 'comctl32.dll' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:SxsExe }
            $r.Verdict | Should -Be 'host-resolved'
            $r.Class | Should -Be 'sxs-assembly'
        }
        It 'runs before the shipped-names step (msvcr90.dll also ships beside the exe)' {
            Test-Path -LiteralPath (Join-Path $script:SxsDir 'msvcr90.dll') | Should -BeTrue
            (Invoke-Resolve @{ Name = 'msvcr90.dll'; ImporterPath = $script:SxsExe }).Reason | Should -Be 'sxs-dependent'
        }
        It 'reads a sidecar manifest of an exe that embeds none' {
            (Invoke-Resolve @{ Name = 'msvcr90.dll'; ImporterPath = $script:SideExe }).Verdict | Should -Be 'host-resolved'
        }
        It 'ignores a sidecar manifest when the exe embeds one' {
            (Invoke-Resolve @{ Name = 'msvcr90.dll'; ImporterPath = $script:EmbExe }).Verdict | Should -Be 'phantom-lead'
        }
        It 'reads id 2 for a DLL and does not take id 1 as its static-import manifest' {
            (Invoke-Resolve @{ Name = 'msvcr90.dll'; ImporterPath = $script:Dll2 }).Verdict | Should -Be 'host-resolved'
            (Invoke-Resolve @{ Name = 'msvcr90.dll'; ImporterPath = $script:Dll1 }).Verdict | Should -Be 'phantom-lead'
        }
        It 'keeps an SxS name host-resolved when the importer directory is writable (limit B)' {
            $r = Invoke-Resolve @{ Name = 'comctl32.dll'; ImporterPath = $script:SxsExe } -Win -InSys $true -Grants $script:GrantUsers
            $r.Verdict | Should -Be 'host-resolved'
        }
    }

    Context 'step 9: shipped beside the importer' {
        It 'is a bundled-beside lead for <n>' -ForEach @(
            @{ n = 'helper.dll' }
            @{ n = 'HELPER' }
            @{ n = 'helper2.dll' }
        ) {
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe }
            $r.Verdict | Should -Be 'app-dir-lead'
            $r.Class | Should -Be 'bundled-beside'
            $r.LoadDir | Should -Be $script:AppDir
        }
        It 'uses the application directory for an importer in a subdirectory' {
            $r = Invoke-Resolve @{ Name = 'appside.dll'; ImporterPath = $script:PluginDll; AppDir = $script:AppDir }
            $r.Class | Should -Be 'bundled-beside'
            $r.LoadDir | Should -Be $script:AppDir
            (Invoke-Resolve @{ Name = 'appside.dll'; ImporterPath = $script:PluginDll }).Verdict | Should -Be 'phantom-lead'
        }
        It 'does not search the whole tree' {
            (Invoke-Resolve @{ Name = 'deep.dll'; ImporterPath = $script:AppExe; AppDir = $script:AppDir }).Verdict | Should -Be 'phantom-lead'
        }
        It 'ranks a writable directory with the grant that allows it' {
            $r = Invoke-Resolve @{ Name = 'helper.dll'; ImporterPath = $script:AppExe } -Win -InSys $false -Grants $script:GrantUsers
            $r.Writable.Writable | Should -BeTrue
            $r.Confidence | Should -Be 'Confirmed'
        }
        It 'Get-TcpkDllShippedNames returns the same set on repeated calls and unwraps .deploy' {
            $r = InModuleScope TCPK -Parameters @{ p = $script:AppExe } {
                param($p)
                Clear-TcpkDllResolveCache
                $s1 = Get-TcpkDllShippedNames -ImporterPath $p
                $s2 = Get-TcpkDllShippedNames -ImporterPath $p
                $a = @(@($s1) | Sort-Object)
                $b = @(@($s2) | Sort-Object)
                [pscustomobject]@{ A = ($a -join ','); B = ($b -join ','); Has = ($a -contains 'helper2.dll') }
            }
            $r.A | Should -Be $r.B
            $r.Has | Should -BeTrue
        }
    }

    Context 'step 10: present in the system directory' {
        It 'is an app-dir-lead for a non-KnownDLL System32 name' {
            $r = Invoke-Resolve @{ Name = 'version.dll'; ImporterPath = $script:AppExe } -Win -Live @('kernel32.dll') -InSys $true -Grants $script:GrantNone
            $r.Verdict | Should -Be 'app-dir-lead'
            $r.Class | Should -Be 'system32-name'
            $r.Reason | Should -Be 'system32-appdir-precedes'
            $r.LoadDir | Should -Be $script:AppDir
            $r.Confidence | Should -Be 'Confirmed'
            $r.ReasonText | Should -BeLike '*not writable by Everyone / Authenticated Users / Users / INTERACTIVE*'
        }
    }

    Context 'step 11: phantom' {
        It 'is an Inferred phantom-lead off Windows with system-probe=skipped' {
            $r = Invoke-Resolve @{ Name = 'ucrtbased.dll'; ImporterPath = $script:AppExe }
            $r.Verdict | Should -Be 'phantom-lead'
            $r.Confidence | Should -Be 'Inferred'
            $r.Basis | Should -Be 'Inferred'
            $r.ReasonText | Should -BeLike '*system-probe=skipped*'
            $r.SetSource | Should -Be 'static-fallback'
        }
        It 'is a Confirmed phantom-lead when the live probe finds nothing' {
            $r = Invoke-Resolve @{ Name = 'ucrtbased.dll'; ImporterPath = $script:AppExe } -Win -Live @('kernel32.dll') -InSys $false -Grants $script:GrantUsers
            $r.Verdict | Should -Be 'phantom-lead'
            $r.Confidence | Should -Be 'Confirmed'
            $r.ReasonText | Should -BeLike '*system-resolved=false*'
            $r.Writable.Writable | Should -BeTrue
        }
    }

    Context 'DependentLoadFlags' {
        It 'flags=<flags> kind=<kind> managed=<managed> -> DependentLoadSystem32=<want>' -ForEach @(
            @{ flags = 0x800;  kind = 'import'; managed = $false; want = $true }
            # DEFAULT_DIRS (0x1000) includes the application directory, whatever else is set.
            @{ flags = 0x1800; kind = 'import'; managed = $false; want = $false }
            @{ flags = 0xA00;  kind = 'import'; managed = $false; want = $false }
            @{ flags = 0x900;  kind = 'import'; managed = $false; want = $false }
            @{ flags = 0xC00;  kind = 'import'; managed = $false; want = $true }
            @{ flags = 0x2800; kind = 'import'; managed = $false; want = $true }
            @{ flags = 0x400;  kind = 'import'; managed = $false; want = $false }
            @{ flags = 0x800;  kind = 'delay';  managed = $false; want = $false }
            @{ flags = 0x1000; kind = 'import'; managed = $false; want = $false }
            @{ flags = 0;      kind = 'import'; managed = $false; want = $false }
            @{ flags = 0x800;  kind = 'import'; managed = $true;  want = $false }
        ) {
            $info = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $true; DependentLoadFlags = $flags; Imports = @(); DelayImports = @() }
            $a = @{ Name = 'ucrtbased.dll'; LoadKind = $kind; ImporterPath = $script:AppExe; ImporterInfo = $info }
            if ($managed) { $a.Managed = $true }
            $r = Invoke-Resolve $a
            $r.Verdict | Should -Be 'phantom-lead'
            $r.DependentLoadSystem32 | Should -Be $want
            if ($want) { $r.ReasonText | Should -BeLike '*dependent-load-flags=0x800*' }
        }
        It 'states a <verdict> lead as conditional on the flag instead of contradicting it' -ForEach @(
            @{ n = 'helper.dll';    verdict = 'app-dir-lead' }
            @{ n = 'ucrtbased.dll'; verdict = 'phantom-lead' }
        ) {
            $info = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $true; DependentLoadFlags = 0x800; Imports = @(); DelayImports = @() }
            $r = Invoke-Resolve @{ Name = $n; ImporterPath = $script:AppExe; ImporterInfo = $info }
            $r.Verdict | Should -Be $verdict
            $r.DependentLoadSystem32 | Should -BeTrue
            $r.ReasonText | Should -BeLike 'dependent-load-flags=0x800:*holds only where that flag is not applied*'
        }
        It 'appends the flag note to a not-plantable verdict' {
            $info = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $true; DependentLoadFlags = 0x800; Imports = @(); DelayImports = @() }
            $r = Invoke-Resolve @{ Name = 'kernel32.dll'; ImporterPath = $script:AppExe; ImporterInfo = $info }
            $r.Verdict | Should -Be 'not-plantable'
            $r.DependentLoadSystem32 | Should -BeTrue
            $r.ReasonText | Should -BeLike '*KnownDLL on the scan host*(dependent-load-flags=0x800:*)'
            $r.ReasonText | Should -Not -BeLike '*holds only where*'
        }
        It 'reads the flag from a byte-built importer when no ImporterInfo is given' {
            $d = New-FixDir 'dlf'
            $p = Join-Path $d 'hard.exe'
            $null = New-TestPe -Path $p -LoadConfigSize 0x100 -DependentLoadFlags 0x800
            $r = Invoke-Resolve @{ Name = 'missing.dll'; ImporterPath = $p }
            $r.Verdict | Should -Be 'phantom-lead'
            $r.DependentLoadSystem32 | Should -BeTrue
        }
    }
}

Describe 'Get-TcpkDllLoadDirWritable' {
    It 'is not evaluated off Windows' {
        $w = InModuleScope TCPK { Mock Test-TcpkDllResolveOnWindows { $false }; Clear-TcpkDllResolveCache; Get-TcpkDllLoadDirWritable -Dir 'C:\Program Files\App' }
        $w.Evaluated | Should -BeFalse
        $w.Writable | Should -BeFalse
    }
    It 'is not evaluated for an empty directory or one with invalid characters' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPlantGrants { throw 'must not be called' }
            Clear-TcpkDllResolveCache
            @((Get-TcpkDllLoadDirWritable -Dir '').Evaluated, (Get-TcpkDllLoadDirWritable -Dir "C:\a$([char]0)b").Evaluated)
        }
        $r | Should -Be @($false, $false)
    }
    It 'maps <label>' -ForEach @(
        @{ label = 'a low-privileged grant to Writable';   g = 'users'; ev = $true;  wr = $true }
        @{ label = 'no grant to not writable';             g = 'none';  ev = $true;  wr = $false }
        @{ label = 'an unreadable ACL to not evaluated';   g = 'fail';  ev = $false; wr = $false }
        @{ label = 'a throwing ACL read to not evaluated'; g = 'throw'; ev = $false; wr = $false }
    ) {
        $grant = $null
        switch ($g) { 'users' { $grant = $script:GrantUsers } 'none' { $grant = $script:GrantNone } 'fail' { $grant = $script:GrantFail } }
        $w = InModuleScope TCPK -Parameters @{ g = $grant } {
            param($g)
            $script:TT_Grants = $g
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPlantGrants { if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }; $script:TT_Grants }
            Clear-TcpkDllResolveCache
            Get-TcpkDllLoadDirWritable -Dir 'C:\Program Files\App'
        }
        $w.Evaluated | Should -Be $ev
        $w.Writable | Should -Be $wr
        if ($wr) { $w.By | Should -BeLike '*Users*' }
    }
    It 'caches per directory until Clear-TcpkDllResolveCache' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Grants = @('Everyone -> WriteData/AddFile') } }
            Clear-TcpkDllResolveCache
            $a = (Get-TcpkDllLoadDirWritable -Dir 'C:\App').Writable
            Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Grants = @() } }
            $b = (Get-TcpkDllLoadDirWritable -Dir 'C:\App').Writable
            Clear-TcpkDllResolveCache
            $c = (Get-TcpkDllLoadDirWritable -Dir 'C:\App').Writable
            @($a, $b, $c)
        }
        $r | Should -Be @($true, $true, $false)
    }
}

Describe 'Get-TcpkPInvokeImportVerdicts SearchPaths' {
    BeforeAll {
        $script:cecil = $false
        try { $script:cecil = & (Get-Module TCPK) { Test-TcpkCecilAvailable } } catch { }
        $script:spOk = $false
        if ($script:cecil) {
            $d = New-FixDir 'pinv'
            $src = @'
using System; using System.Runtime.InteropServices;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
public class SpFixture {
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr a, IntPtr b, IntPtr c);
  [DllImport("myplugin")] static extern int DoThing();
}
'@
            $src2 = @'
using System; using System.Runtime.InteropServices;
public class SpNone {
  [DllImport("myplugin.dll")] static extern int DoThing();
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32 | DllImportSearchPath.AssemblyDirectory)]
  [DllImport("other.dll")] static extern int Other();
}
'@
            $script:SpDll = Join-Path $d 'SpFixture.dll'
            $script:SpNoneDll = Join-Path $d 'SpNone.dll'
            try {
                Add-Type -TypeDefinition $src -OutputAssembly $script:SpDll -OutputType Library -ErrorAction Stop
                Add-Type -TypeDefinition $src2 -OutputAssembly $script:SpNoneDll -OutputType Library -ErrorAction Stop
                $script:spRows = @(& (Get-Module TCPK) { param($p) Get-TcpkPInvokeImportVerdicts -DllPath $p } $script:SpDll)
                $script:spNoneRows = @(& (Get-Module TCPK) { param($p) Get-TcpkPInvokeImportVerdicts -DllPath $p } $script:SpNoneDll)
                $script:spOk = $true
            } catch { $script:spOk = $false }
        }
    }
    BeforeEach {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available' }
        elseif (-not $script:spOk) { Set-ItResult -Skipped -Because 'the fixture assembly could not be compiled on this host' }
    }
    It 'takes the method attribute over the assembly attribute' {
        $row = @($script:spRows | Where-Object { $_.Kind -eq 'import' -and $_.Module -eq 'wintrust.dll' })[0]
        $row.SearchPaths | Should -Be 0x800
    }
    It 'falls back to the assembly attribute' {
        $row = @($script:spRows | Where-Object { $_.Kind -eq 'import' -and $_.Module -eq 'myplugin' })[0]
        $row.SearchPaths | Should -Be 0x1000
    }
    It 'returns $null, not a sentinel, when neither attribute is present' {
        $row = @($script:spNoneRows | Where-Object { $_.Kind -eq 'import' -and $_.Module -eq 'myplugin.dll' })[0]
        $null -eq $row.SearchPaths | Should -BeTrue
        $row2 = @($script:spNoneRows | Where-Object { $_.Kind -eq 'import' -and $_.Module -eq 'other.dll' })[0]
        $row2.SearchPaths | Should -Be 0x802
    }
    It 'adds AsmDir and Managed and keeps every existing field' {
        $row = @($script:spRows | Where-Object { $_.Kind -eq 'import' })[0]
        foreach ($f in 'Kind', 'File', 'Type', 'Method', 'Module', 'EntryPoint', 'SearchPaths', 'AsmDir', 'Managed') {
            $row.PSObject.Properties.Name | Should -Contain $f
        }
        $row.Managed | Should -BeTrue
        $row.AsmDir | Should -Be (Split-Path -Parent $script:SpDll)
        $row.File | Should -Be 'SpFixture.dll'
        (@($script:spRows | Where-Object { $_.Kind -eq 'summary' })[0]).PSObject.Properties.Name | Should -Contain 'HardenedSearch'
    }
    It 'feeds the resolver: the method System32 attribute makes wintrust.dll not-plantable' {
        $row = @($script:spRows | Where-Object { $_.Kind -eq 'import' -and $_.Module -eq 'wintrust.dll' })[0]
        $r = Invoke-Resolve @{ Name = $row.Module; ImporterPath = $script:SpDll; Managed = $true; SearchPaths = $row.SearchPaths }
        $r.Verdict | Should -Be 'not-plantable'
        $r.Class | Should -Be 'searchpath-system32'
    }
}
