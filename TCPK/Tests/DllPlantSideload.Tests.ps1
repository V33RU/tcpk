#requires -Version 5.1
# Test-TcpkDllSideload and Get-TcpkDependencyTree wired to the shared DLL plantability resolver.
#
# Windows-only facts (live \KnownDlls, System32 presence, directory ACLs) cannot be observed on
# a non-Windows test host, so those branches are driven by mocking the resolver's live-OS gate
# (Test-TcpkDllResolveOnWindows) and the readers behind it inside the module scope. The offline
# cases mock the gate to $false so they give the same answer on any host.
#
# PE fixtures are built byte by byte (New-TestPe, copied from DllResolve.Tests.ps1). They are
# enough structure for a PE reader and are not runnable code.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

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


    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-sideload-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:GrantNone  = [pscustomobject]@{ Ok = $true; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @() }

    # Run Test-TcpkDllSideload with the resolver's live readers mocked. -Win drives the Windows
    # branches. $Grants: Get-TcpkPlantGrants result ($null = ACL read throws). $InSys: System32
    # probe result. $Live: live \KnownDlls names (empty = fall through to registry / fallback).
    function Invoke-Sideload {
        param([string]$Dir, [switch]$Win, $Grants = $null, $InSys = $null, [string[]]$Live = @())
        InModuleScope TCPK -Parameters @{ d = $Dir; win = [bool]$Win; grants = $Grants; insys = $InSys; live = $Live } {
            param($d, $win, $grants, $insys, $live)
            $script:TT_Win = $win; $script:TT_Grants = $grants; $script:TT_InSys = $insys; $script:TT_Live = @($live)
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            # The services and tasks of this host are not read, so a writable directory stays HIGH.
            Mock Get-TcpkLoaderHostIndex { $s = 'not-evaluated'; if ($script:TT_Win) { $s = 'failed' }; [pscustomobject]@{ Map = @{}; Services = $s; Tasks = $s; ServiceDlls = $s } }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMachinePathGaps { }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants { if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }; $script:TT_Grants }
            Mock Test-TcpkDllInSystemDirs { if ($script:TT_Win) { $script:TT_InSys } else { $null } }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT_Live) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            @(Test-TcpkDllSideload -Path $d)
        }
    }
}

AfterAll {
    InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant }
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Test-TcpkDllSideload resolver gating' {
    It 'no longer reports shcore.dll (a KnownDLL)' {
        $d = New-FixDir 'shcore'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(
            @{ Dll = 'KERNEL32.dll'; Names = @('ExitProcess') }
            @{ Dll = 'SHCORE.dll';   Names = @('SetProcessDpiAwareness') }
        )
        $f = Invoke-Sideload -Dir $d
        @($f | Where-Object { "$($_.Title)" -match 'shcore' }).Count | Should -Be 0
    }

    It 'drops a curated name that is a KnownDLL on the (mocked) scan host' {
        $d = New-FixDir 'known-live'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d -Win -Grants $script:GrantUsers -InSys $true -Live @('kernel32.dll', 'version.dll')
        $f.Count | Should -Be 0
    }

    It 'reports a phantom lead offline as Inferred with writability not evaluated' {
        $d = New-FixDir 'offline'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.sideload-candidate'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'verdict=phantom-lead/phantom-resolves-nowhere'
        $f[0].Evidence | Should -Match 'dir writable=not-evaluated'
        $f[0].Description | Should -Match 'system-probe=skipped'
    }

    It 'keeps the title shape AttackSurface2.Tests.ps1 parses' {
        $d = New-FixDir 'title'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d
        $f[0].Title | Should -Be 'DLL sideload target: version.dll (imported by 1 module(s))'
        ($f[0].Title -replace '.*:\s*(\S+\.dll).*', '$1') | Should -Be 'version.dll'
    }

    It 'reports a System32 non-KnownDLL name as HIGH Confirmed when the app dir is Users-writable (Windows mocked)' {
        $d = New-FixDir 'win-writable'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d -Win -Grants $script:GrantUsers -InSys $true -Live @('kernel32.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'verdict=app-dir-lead/system32-appdir-precedes'
        $f[0].Evidence | Should -Match 'dir writable=True'
        $f[0].Evidence | Should -Match 'set-source=live-knowndlls'
        $f[0].Description | Should -Match 'BUILTIN\\Users'
    }

    It 'uses the SID-based negative wording when no low-privileged SID can write (Windows mocked)' {
        $d = New-FixDir 'win-notwritable'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d -Win -Grants $script:GrantNone -InSys $true -Live @('kernel32.dll')
        $f.Count | Should -Be 1
        # LOW: the name is in System32 and the directory is not writable, so only a copy of the
        # binary started elsewhere loads a plant (Get-TcpkDllPlantContext).
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match 'dir writable=False'
        $f[0].Description | Should -Match 'not writable by Everyone / Authenticated Users / Users / INTERACTIVE'
        $f[0].Description | Should -Not -Match 'NOT user-writable'
        $f[0].Description | Should -Not -Match 'not currently writable by non-admin users'
    }

    It 'reports not-evaluated (never not-writable) when the ACL read fails (Windows mocked)' {
        $d = New-FixDir 'win-aclfail'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d -Win -Grants $null -InSys $true -Live @('kernel32.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'dir writable=not-evaluated'
    }

    It 'does not report a name shipped beside the importer' {
        $d = New-FixDir 'shipped'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        [IO.File]::WriteAllBytes((Join-Path $d 'version.dll'), [byte[]](1, 2, 3))
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 0
    }

    It 'still reports a name shipped only in an unrelated subfolder (shipped set is not tree-wide)' {
        $d = New-FixDir 'shipped-elsewhere'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $o = New-FixDir 'shipped-elsewhere/other'
        [IO.File]::WriteAllBytes((Join-Path $o 'version.dll'), [byte[]](1, 2, 3))
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 1
    }

    It 'skips a kernel-mode image whatever its extension' {
        $d = New-FixDir 'kernel'
        $null = New-TestPe -Path (Join-Path $d 'drv.dll') -Subsystem 1 -Imports @(
            @{ Dll = 'ntoskrnl.exe'; Names = @('IoCreateDevice') }
            @{ Dll = 'VERSION.dll';  Names = @('GetFileVersionInfoW') }
        )
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 0
    }

    It 'does not skip a Subsystem 1 image that imports ntdll.dll (native user mode)' {
        $d = New-FixDir 'native-user'
        $null = New-TestPe -Path (Join-Path $d 'nat.exe') -Subsystem 1 -Imports @(
            @{ Dll = 'ntdll.dll';   Names = @('NtClose') }
            @{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') }
        )
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 1
    }

    It 'caps at LOW with the dependent-load-flags token when the importer sets 0x800' {
        $d = New-FixDir 'dlf'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -LoadConfigSize 0x100 -DependentLoadFlags 0x800 -Imports @(
            @{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') }
        )
        $f = Invoke-Sideload -Dir $d -Win -Grants $script:GrantUsers -InSys $true -Live @('kernel32.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match 'dependent-load-flags=0x800'
    }

    It 'does not cap a delay import (DependentLoadFlags governs static imports only)' {
        $d = New-FixDir 'dlf-delay'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -LoadConfigSize 0x100 -DependentLoadFlags 0x800 `
            -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('ExitProcess') }) `
            -DelayImports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d -Win -Grants $script:GrantUsers -InSys $true -Live @('kernel32.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match '\[delay-load\]'
        $f[0].Evidence | Should -Not -Match 'dependent-load-flags'
    }

    It 'merges importers that spell the name differently into one finding' {
        $d = New-FixDir 'merge'
        $null = New-TestPe -Path (Join-Path $d 'a.exe') -Imports @(@{ Dll = 'VERSION.dll'; Names = @('GetFileVersionInfoW') })
        $null = New-TestPe -Path (Join-Path $d 'b.dll') -Imports @(@{ Dll = 'version'; Names = @('GetFileVersionInfoW') })
        $f = Invoke-Sideload -Dir $d
        $f.Count | Should -Be 1
        $f[0].Title | Should -Match 'imported by 2 module'
    }

    It 'clears the resolver cache at the start of the cmdlet' {
        $d = New-FixDir 'cache'
        InModuleScope TCPK -Parameters @{ d = $d } {
            param($d)
            Mock Clear-TcpkDllResolveCache { }
            $null = Test-TcpkDllSideload -Path $d
            Should -Invoke Clear-TcpkDllResolveCache -Times 1 -Exactly
        }
    }
}

Describe 'Get-TcpkDependencyTree shared predicates' {
    BeforeAll {
        $script:FakeRoot = New-FixDir 'fakewin'
        New-Item -ItemType Directory -Path (Join-Path $script:FakeRoot 'System32') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $script:FakeRoot 'SysWOW64') -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path (Join-Path $script:FakeRoot 'System32') 'kernel32.dll'), [byte[]](1, 2, 3))
        [IO.File]::WriteAllBytes((Join-Path (Join-Path $script:FakeRoot 'System32') 'version.dll'), [byte[]](1, 2, 3))
        $script:TreeDir = New-FixDir 'tree'
        $script:TreeExe = Join-Path $script:TreeDir 'app.exe'
        $null = New-TestPe -Path $script:TreeExe -Imports @(
            @{ Dll = 'kernel32.dll'; Names = @('ExitProcess') }
            @{ Dll = 'version.dll';  Names = @('GetFileVersionInfoW') }
            @{ Dll = 'api-ms-win-core-synch-l1-2-0.dll'; Names = @('Sleep') }
            @{ Dll = 'ext-ms-onecore-appmodel-l1-1-0.dll'; Names = @('Foo') }
            @{ Dll = 'tcpk-no-such-module.dll'; Names = @('Nothing') }
        )
        # Same-named copies in the application directory.
        [IO.File]::WriteAllBytes((Join-Path $script:TreeDir 'kernel32.dll'), [byte[]](1, 2, 3))
        [IO.File]::WriteAllBytes((Join-Path $script:TreeDir 'version.dll'), [byte[]](1, 2, 3))

        function Invoke-Tree {
            param([switch]$Win, [string[]]$Live = @(), [string]$By = '', [string[]]$PathDirs = @(), [string]$Exe = $script:TreeExe)
            $saved = $env:SystemRoot
            try {
                $env:SystemRoot = $script:FakeRoot
                InModuleScope TCPK -Parameters @{ exe = $Exe; win = [bool]$Win; live = $Live; by = $By; pathDirs = $PathDirs } {
                    param($exe, $win, $live, $by, $pathDirs)
                    $script:TT_Win = $win; $script:TT_Live = @($live)
                    Mock Test-TcpkIsWindows { $true }
                    Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
                    Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
                    Mock Test-TcpkDllResolveOs64 { $true }
                    Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT_Live) }
                    Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
                    $script:TT_By = $by; $script:TT_PathDirs = @($pathDirs)
                    Mock Get-TcpkMachinePathDirs { $script:TT_PathDirs }
                    Mock Get-TcpkPathLocality { [pscustomobject]@{ IsNetwork = ($Path -like '*netshare*'); Class = 'local'; Letter = '' } }
                    Mock Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = ''; Grants = @($script:TT_By | Where-Object { $_ }) } }
                    Clear-TcpkDllResolveCache -IncludeHostConstant
                    @(Get-TcpkDependencyTree -Path $exe -MaxDepth 1)
                }
            } finally { $env:SystemRoot = $saved }
        }
    }

    It 'classifies api- and ext- contract names as API-SET through Test-TcpkIsApiSetName' {
        $n = Invoke-Tree
        ($n | Where-Object { $_.DllName -like 'api-ms-*' }).Status | Should -Be 'API-SET'
        ($n | Where-Object { $_.DllName -like 'ext-ms-onecore-*' }).Status | Should -Be 'API-SET'
    }

    It 'treats a KnownDLL from the shared set as FOUND-SYSTEM32 even with an app-dir copy' {
        $n = Invoke-Tree
        $k = $n | Where-Object { $_.DllName -eq 'kernel32.dll' }
        $k.Status | Should -Be 'FOUND-SYSTEM32'
        $k.HijackRisk | Should -Be 'NONE'
    }

    It 'resolves a non-KnownDLL app-dir copy as FOUND-APPDIR' {
        $n = Invoke-Tree
        ($n | Where-Object { $_.DllName -eq 'version.dll' }).Status | Should -Be 'FOUND-APPDIR'
    }

    It 'uses the live \KnownDlls set when the resolver reads one (Windows mocked)' {
        $n = Invoke-Tree -Win -Live @('version.dll')
        ($n | Where-Object { $_.DllName -eq 'version.dll' }).Status | Should -Be 'FOUND-SYSTEM32'
        # kernel32 is not in this mocked live set, so the app-dir copy is taken.
        ($n | Where-Object { $_.DllName -eq 'kernel32.dll' }).Status | Should -Be 'FOUND-APPDIR'
    }

    It 'still reports a name that resolves nowhere as MISSING / HIGH' {
        $n = Invoke-Tree
        $m = $n | Where-Object { $_.DllName -eq 'tcpk-no-such-module.dll' }
        $m.Status | Should -Be 'MISSING'
        $m.HijackRisk | Should -Be 'HIGH'
    }

    It 'rates the application directory by what a standard user can do, and writes nothing to it' {
        $before = @(Get-ChildItem -LiteralPath $script:TreeDir).Count
        $stamp = (Get-Item -LiteralPath $script:TreeDir).LastWriteTimeUtc
        ((Invoke-Tree -Win -Live 'kernel32.dll') | Where-Object { $_.DllName -eq 'version.dll' }).HijackRisk | Should -Be 'MEDIUM'
        $n = Invoke-Tree -Win -Live 'kernel32.dll' -By 'BUILTIN\Users -> WriteData/AddFile'
        ($n | Where-Object { $_.DllName -eq 'version.dll' }).HijackRisk | Should -Be 'HIGH'
        ($n | Where-Object { $_.DllName -eq 'kernel32.dll' }).HijackRisk | Should -Be 'NONE'
        ($n | Where-Object { $_.DllName -like 'api-ms-*' }).HijackRisk | Should -Be 'NONE'
        @(Get-ChildItem -LiteralPath $script:TreeDir).Count | Should -Be $before
        (Get-Item -LiteralPath $script:TreeDir).LastWriteTimeUtc | Should -Be $stamp
    }

    It 'rates a System32 name HIGH when a copy planted in the application directory would win' {
        $d = New-FixDir 'tree-s32'
        $exe = Join-Path $d 'app.exe'
        $null = New-TestPe -Path $exe -Imports @(@{ Dll = 'version.dll'; Names = @('F') })
        $n = @(Invoke-Tree -Win -Exe $exe)
        $n[0].Status | Should -Be 'FOUND-SYSTEM32'
        $n[0].HijackRisk | Should -Be 'NONE'
        (@(Invoke-Tree -Win -Exe $exe -By 'BUILTIN\Users -> WriteData/AddFile'))[0].HijackRisk | Should -Be 'HIGH'
    }

    It 'looks in the system directory a 32-bit program sees' {
        $d = New-FixDir 'tree-32'
        $exe = Join-Path $d 'app.exe'
        $null = New-TestPe -Path $exe -Is64 $false -Imports @(@{ Dll = 'version.dll'; Names = @('F') })
        (@(Invoke-Tree -Win -Exe $exe))[0].Status | Should -Be 'MISSING'
    }

    It 'searches the machine PATH and never an entry on a share' {
        $net = New-FixDir 'netshare'; $loc = New-FixDir 'pathlocal'
        [IO.File]::WriteAllBytes((Join-Path $net 'tcpk-no-such-module.dll'), [byte[]](1, 2, 3))
        ((Invoke-Tree -Win -PathDirs $net) | Where-Object { $_.DllName -eq 'tcpk-no-such-module.dll' }).Status | Should -Be 'MISSING'
        [IO.File]::WriteAllBytes((Join-Path $loc 'tcpk-no-such-module.dll'), [byte[]](1, 2, 3))
        $m = (Invoke-Tree -Win -PathDirs $net, $loc) | Where-Object { $_.DllName -eq 'tcpk-no-such-module.dll' }
        $m.Status | Should -Be 'FOUND-PATH'
        $m.HijackRisk | Should -Be 'MEDIUM'
    }
}
