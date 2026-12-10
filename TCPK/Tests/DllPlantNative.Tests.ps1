#requires -Version 5.1
# Test-TcpkPhantomDlls and Test-TcpkPeImports wired to the shared DLL plantability resolver.
#
# Both checks are run on byte-built PE trees. Windows-only facts (live \KnownDlls, the System32
# probe, directory ACLs) cannot be observed on a non-Windows host, so every case drives them by
# mocking the live-OS gate (Test-TcpkDllResolveOnWindows) and the readers behind it inside the
# module. The offline cases mock the gate to $false so they give the same answer on any host.
#
# The fold-determinism cases feed both checks' output through the real triage path
# (Resolve-TcpkFindings -AggregateOnly, which runs _TcpkAggregate, then
# Invoke-TcpkRedundancyCorrelation, as Invoke-TcpkAudit does; and the default Resolve-TcpkFindings
# pipeline) and assert one surviving occurrence per import.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # PE builder copied from DllResolve.Tests.ps1 (itself extended from PeImportContract.Tests.ps1).
    # The images carry enough structure for Read-TcpkPe and are not runnable code.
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

    function New-Manifest([string[]]$Assemblies) {
        $deps = ''
        foreach ($a in $Assemblies) {
            $deps += "<dependency><dependentAssembly><assemblyIdentity type=""win32"" name=""$a"" version=""9.0.21022.8"" processorArchitecture=""x86"" publicKeyToken=""1fc8b3b9a1e18e3b""/></dependentAssembly></dependency>"
        }
        return "<?xml version=""1.0"" encoding=""UTF-8"" standalone=""yes""?><assembly xmlns=""urn:schemas-microsoft-com:asm.v1"" manifestVersion=""1.0"">$deps</assembly>"
    }
    function Get-Utf8([string]$s) { return [Text.Encoding]::UTF8.GetBytes($s) }
    function Imp([string]$Dll) { return @{ Dll = $Dll; Names = @('F') } }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dllplant-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    # Runs one or both checks inside the module with the live-OS readers mocked.
    #   -Win      drive the Windows branches (otherwise the offline path: static fallback set,
    #             no System32 probe, writability not evaluated)
    #   -Sys      names present in the scan host's system directory (Windows only)
    #   -Live     names in the live \KnownDlls directory (empty = registry tier, then fallback)
    #   -Grants   Get-TcpkPlantGrants result; $null makes the ACL read throw
    #   -Checks   cmdlet names, run in this order
    function Invoke-Checks {
        param(
            [Parameter(Mandatory)][string]$Path,
            [string[]]$Checks = @('Test-TcpkPhantomDlls', 'Test-TcpkPeImports'),
            [switch]$Win,
            [string[]]$Sys = @(),
            [string[]]$Live = @(),
            $Grants = $null
        )
        InModuleScope TCPK -Parameters @{ p = $Path; checks = $Checks; win = [bool]$Win; sys = $Sys; live = $Live; grants = $Grants } {
            param($p, $checks, $win, $sys, $live, $grants)
            $script:TT_Win = $win; $script:TT_Sys = @($sys); $script:TT_Live = @($live); $script:TT_Grants = $grants
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            # The services and tasks of this host are not read, so a writable directory stays HIGH.
            Mock Get-TcpkLoaderHostIndex { $s = 'not-evaluated'; if ($script:TT_Win) { $s = 'failed' }; [pscustomobject]@{ Map = @{}; Services = $s; Tasks = $s; ServiceDlls = $s } }
            Mock Get-TcpkMachinePathPlantDirs { }
            Mock Get-TcpkMachinePathGaps { }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants { if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }; $script:TT_Grants }
            Mock Test-TcpkDllInSystemDirs { if (-not $script:TT_Win) { return $null }; return ($script:TT_Sys -contains $Stem) }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT_Live) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            $out = New-Object 'System.Collections.Generic.List[object]'
            foreach ($c in $checks) { foreach ($f in @(& $c -Path $p)) { if ($f) { $out.Add($f) } } }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            $out.ToArray()
        }
    }
    function Get-Stem($f) { return ("$($f.Subject)" -split '\|')[-1] }

    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:GrantNone  = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }
    $script:NativeRules = @('dllsearch.phantom-dll', 'dllsearch.delayload-phantom', 'pe-imports.phantom')
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Kernel-mode importer' {
    BeforeAll {
        $script:DrvDir = New-FixDir 'drv'
        $null = New-TestPe -Path (Join-Path $script:DrvDir 'usbfilter.sys') -Subsystem 1 `
            -Imports @((Imp 'ntoskrnl.exe'), (Imp 'WDFLDR.SYS'), (Imp 'USBD.SYS'), (Imp 'wmilib.sys'), (Imp 'ghostk.dll'))
        $script:NatDir = New-FixDir 'native-user'
        $null = New-TestPe -Path (Join-Path $script:NatDir 'nativetool.exe') -Subsystem 1 `
            -Imports @((Imp 'ntdll.dll'), (Imp 'nativeghost.dll'))
    }
    It 'reports no import of a .sys kernel image from either check' {
        $r = Invoke-Checks -Path $script:DrvDir
        @($r).Count | Should -Be 0
    }
    It 'still evaluates a Subsystem 1 image that imports ntdll.dll (native user mode)' {
        $r = Invoke-Checks -Path $script:NatDir
        @($r | ForEach-Object { "$($_.RuleId)|$(Get-Stem $_)" } | Sort-Object) |
            Should -Be @('dllsearch.phantom-dll|nativeghost.dll', 'pe-imports.phantom|nativeghost.dll')
    }
}

Describe 'node.exe delay import from a .node addon' {
    BeforeAll {
        $script:NodeDir = New-FixDir 'node'
        $null = New-TestPe -Path (Join-Path $script:NodeDir 'watcher.node') `
            -Imports @((Imp 'KERNEL32.dll')) -DelayImports @((Imp 'node.exe'))
        $null = New-TestPe -Path (Join-Path $script:NodeDir 'plugin.dll') `
            -Imports @((Imp 'KERNEL32.dll')) -DelayImports @((Imp 'missingdelay.dll'), (Imp 'node.exe'))
    }
    It 'reports node.exe from the .node addon as nothing, and keeps a real missing delay import' {
        $r = @(Invoke-Checks -Path $script:NodeDir)
        $keys = @($r | ForEach-Object { "$($_.RuleId)|$(Split-Path $_.File -Leaf)|$(Get-Stem $_)" } | Sort-Object)
        $keys | Should -Not -Contain 'dllsearch.delayload-phantom|watcher.node|node.exe'
        $keys | Should -Contain 'dllsearch.delayload-phantom|plugin.dll|missingdelay.dll'
        # Only the .node importer is exempt: node.exe delay-loaded by an ordinary DLL is evaluated.
        $keys | Should -Contain 'dllsearch.delayload-phantom|plugin.dll|node.exe'
    }
    It 'leaves delay imports to PhantomDlls (PeImports reads the normal import table only)' {
        $r = @(Invoke-Checks -Path $script:NodeDir -Checks 'Test-TcpkPeImports')
        $r.Count | Should -Be 0
    }
}

Describe 'Side-by-side manifest CRT' {
    BeforeAll {
        $script:SxsDir = New-FixDir 'sxs'
        $null = New-TestPe -Path (Join-Path $script:SxsDir 'legacy.exe') -Is64 $false `
            -Imports @((Imp 'MSVCR90.dll'), (Imp 'msvcp90.dll'), (Imp 'mfc90u.dll'), (Imp 'COMCTL32.dll')) `
            -ManifestBytes (Get-Utf8 (New-Manifest @('Microsoft.VC90.CRT', 'Microsoft.VC90.MFC', 'Microsoft.Windows.Common-Controls')))
        $script:NoManDir = New-FixDir 'sxs-none'
        $null = New-TestPe -Path (Join-Path $script:NoManDir 'legacy.exe') -Is64 $false `
            -Imports @((Imp 'MSVCR90.dll'), (Imp 'msvcp90.dll'))
    }
    It 'reports no CRT, MFC or comctl32 name the embedded manifest supplies' {
        @(Invoke-Checks -Path $script:SxsDir).Count | Should -Be 0
        @(Invoke-Checks -Path $script:SxsDir -Win -Sys @('comctl32.dll') -Grants $script:GrantUsers).Count | Should -Be 0
    }
    It 'reports the same names when the importer has no manifest' {
        $r = @(Invoke-Checks -Path $script:NoManDir -Checks 'Test-TcpkPhantomDlls')
        @($r | ForEach-Object { Get-Stem $_ } | Sort-Object) | Should -Be @('msvcp90.dll', 'msvcr90.dll')
    }
}

Describe 'API set contract names' {
    BeforeAll {
        $script:ApiDir = New-FixDir 'apiset'
        $null = New-TestPe -Path (Join-Path $script:ApiDir 'app.exe') -Imports @(
            (Imp 'api-ms-win-core-synch-l1-2-0.dll'),
            (Imp 'API-MS-ONECOREUAP-PRINT-RENDER-L1-1-0.dll'),
            (Imp 'ext-ms-win-ntuser-window-l1-1-0.dll'),
            (Imp 'ext-ms-onecore-appmodel-staterepository-cache-l1-1-0.dll'),
            (Imp 'apisetlike.dll'))
    }
    It 'reports no api- or ext- name from either check, on or off Windows' {
        foreach ($win in $false, $true) {
            $r = @(Invoke-Checks -Path $script:ApiDir -Win:$win -Grants $script:GrantNone)
            @($r | Where-Object { (Get-Stem $_) -match '^(api|ext)-' }).Count | Should -Be 0
            # A name that only looks like a contract is still a file.
            @($r | ForEach-Object { Get-Stem $_ } | Select-Object -Unique) | Should -Be @('apisetlike.dll')
        }
    }
}

Describe 'KnownDLL names' {
    BeforeAll {
        $script:KdDir = New-FixDir 'knowndll'
        $null = New-TestPe -Path (Join-Path $script:KdDir 'app.exe') -Imports @(
            (Imp 'KERNEL32.dll'), (Imp 'user32'), (Imp 'shcore.dll'), (Imp 'KERNELBASE.dll'), (Imp 'ntdll.dll'))
    }
    It 'reports none of them off Windows (static fallback set)' {
        @(Invoke-Checks -Path $script:KdDir).Count | Should -Be 0
    }
    It 'reports none of them with the live set read and a Users-writable directory (limit B)' {
        $live = @('kernel32.dll', 'user32.dll', 'shcore.dll', 'kernelbase.dll', 'ntdll.dll')
        $r = Invoke-Checks -Path $script:KdDir -Win -Live $live -Sys $live -Grants $script:GrantUsers
        @($r).Count | Should -Be 0
    }
    It 'uses the scan host set: a System32 name missing from the live set becomes an application-directory lead' {
        $r = @(Invoke-Checks -Path $script:KdDir -Win -Live @('kernel32.dll', 'kernelbase.dll', 'ntdll.dll', 'shcore.dll') `
            -Sys @('kernel32.dll', 'user32.dll', 'shcore.dll', 'kernelbase.dll', 'ntdll.dll') -Grants $script:GrantNone)
        @($r | ForEach-Object { Get-Stem $_ } | Select-Object -Unique) | Should -Be @('user32.dll')
        foreach ($f in $r) {
            $f.ObsValue | Should -Be 'app-dir-lead'
            $f.Evidence | Should -Match 'set-source=live-knowndlls'
        }
    }
}

Describe 'Debug CRT absent from the system directory' {
    BeforeAll {
        $script:DbgDir = New-FixDir 'debugcrt'
        $null = New-TestPe -Path (Join-Path $script:DbgDir 'app.exe') -Imports @(
            (Imp 'ucrtbased.dll'), (Imp 'VCRUNTIME140D.dll'), (Imp 'msvcp140d.dll'))
        $script:DbgStems = @('msvcp140d.dll', 'ucrtbased.dll', 'vcruntime140d.dll')
    }
    It 'is a phantom lead from both checks off Windows, MEDIUM and Inferred' {
        $r = @(Invoke-Checks -Path $script:DbgDir)
        foreach ($rule in 'dllsearch.phantom-dll', 'pe-imports.phantom') {
            @($r | Where-Object RuleId -eq $rule | ForEach-Object { Get-Stem $_ } | Sort-Object) | Should -Be $script:DbgStems
        }
        foreach ($f in $r) {
            $f.ObsValue | Should -Be 'phantom-lead'
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'load-dir writable=not-evaluated'
            $f.Evidence | Should -Match 'system-probe=skipped'
            $f.Evidence | Should -Match 'set-source=static-fallback'
            $f.Title | Should -Match ': (ucrtbased|vcruntime140d|msvcp140d)\.dll \(imports, in app\.exe\)$'
        }
    }
    It 'is MEDIUM with load-dir writable=false, and HIGH with load-dir writable=true, on Windows' {
        $r = @(Invoke-Checks -Path $script:DbgDir -Win -Grants $script:GrantNone)
        $r.Count | Should -Be 6
        foreach ($f in $r) {
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'load-dir writable=false'
            $f.Evidence | Should -Match 'system-resolved=false'
            $f.Description | Should -Match 'not writable by Everyone / Authenticated Users / Users / INTERACTIVE'
            $f.Description | Should -Not -Match 'NOT user-writable'
        }
        $r = @(Invoke-Checks -Path $script:DbgDir -Win -Grants $script:GrantUsers)
        $r.Count | Should -Be 6
        foreach ($f in $r) {
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'load-dir writable=true'
            $f.Evidence | Should -Match 'writable-by=BUILTIN\\Users'
        }
    }
    It 'holds MEDIUM with load-dir writable=not-evaluated when the ACL read fails on Windows' {
        $r = @(Invoke-Checks -Path $script:DbgDir -Win -Grants $null)
        $r.Count | Should -Be 6
        foreach ($f in $r) {
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Match 'load-dir writable=not-evaluated'
        }
    }
}

Describe 'Shipped beside the importer' {
    BeforeAll {
        $script:ShipDir = New-FixDir 'shipped'
        $null = New-TestPe -Path (Join-Path $script:ShipDir 'app.exe') -Imports @((Imp 'helper.dll'), (Imp 'deployed.dll'), (Imp 'deep.dll'))
        [IO.File]::WriteAllBytes((Join-Path $script:ShipDir 'helper.dll'), [byte[]](1, 2, 3))
        [IO.File]::WriteAllBytes((Join-Path $script:ShipDir 'deployed.dll.deploy'), [byte[]](1, 2, 3))
        $plug = New-FixDir 'shipped/plugins'
        $null = New-TestPe -Path (Join-Path $plug 'plug.dll') -Imports @((Imp 'helper.dll'), (Imp 'plugside.dll'))
        [IO.File]::WriteAllBytes((Join-Path $plug 'plugside.dll'), [byte[]](1, 2, 3))
        $other = New-FixDir 'shipped/other'
        [IO.File]::WriteAllBytes((Join-Path $other 'deep.dll'), [byte[]](1, 2, 3))
    }
    It 'reports no name shipped in the importer directory or the application directory' {
        $r = @(Invoke-Checks -Path $script:ShipDir -Win -Grants $script:GrantUsers)
        $stems = @($r | ForEach-Object { Get-Stem $_ } | Select-Object -Unique)
        $stems | Should -Not -Contain 'helper.dll'
        $stems | Should -Not -Contain 'deployed.dll'
        $stems | Should -Not -Contain 'plugside.dll'
    }
    It 'does not treat a copy elsewhere in the tree as shipped' {
        $r = @(Invoke-Checks -Path $script:ShipDir)
        @($r | ForEach-Object { "$($_.RuleId)|$(Get-Stem $_)" } | Sort-Object) |
            Should -Be @('dllsearch.phantom-dll|deep.dll', 'pe-imports.phantom|deep.dll')
    }
}

Describe 'System32 name that is not a KnownDLL' {
    BeforeAll {
        $script:SysDir = New-FixDir 'sys32name'
        $null = New-TestPe -Path (Join-Path $script:SysDir 'app.exe') -Imports @((Imp 'VERSION.dll'), (Imp 'kernel32.dll'))
    }
    It 'is an application-directory lead from both checks, not a suppression' {
        $r = @(Invoke-Checks -Path $script:SysDir -Win -Live @('kernel32.dll') -Sys @('version.dll', 'kernel32.dll') -Grants $script:GrantNone)
        $r.Count | Should -Be 2
        foreach ($f in $r) {
            Get-Stem $f | Should -Be 'version.dll'
            $f.ObsValue | Should -Be 'app-dir-lead'
            # LOW: present in System32 and the load directory is not writable, so the search
            # never reaches CWD or PATH and only a relocated copy of the binary loads a plant.
            $f.Severity | Should -Be 'LOW'
            $f.Evidence | Should -Match 'system-resolved=true'
            $f.Evidence | Should -Match 'reason=system32-appdir-precedes'
        }
        ($r | Where-Object RuleId -eq 'dllsearch.phantom-dll').Title | Should -Be 'DLL search-order plantable: version.dll (imports, in app.exe)'
        ($r | Where-Object RuleId -eq 'pe-imports.phantom').Title | Should -Be 'Search-order DLL import: version.dll (imports, in app.exe)'
    }
}

Describe 'DependentLoadFlags 0x800 on the importer' {
    BeforeAll {
        $script:DlfDir = New-FixDir 'dlf'
        $null = New-TestPe -Path (Join-Path $script:DlfDir 'hard.exe') -LoadConfigSize 0x100 -DependentLoadFlags 0x800 `
            -Imports @((Imp 'ucrtbased.dll')) -DelayImports @((Imp 'lazyghost.dll'))
    }
    It 'caps a static-import lead at LOW and records the flag, in both checks, even with a writable directory' {
        $r = @(Invoke-Checks -Path $script:DlfDir -Win -Grants $script:GrantUsers | Where-Object { (Get-Stem $_) -eq 'ucrtbased.dll' })
        $r.Count | Should -Be 2
        foreach ($f in $r) {
            $f.Severity | Should -Be 'LOW'
            $f.ObsValue | Should -Be 'phantom-lead'
            $f.Evidence | Should -Match 'dependent-load-flags=0x800'
        }
    }
    It 'does not cap a delay import of the same importer' {
        $r = @(Invoke-Checks -Path $script:DlfDir -Win -Grants $script:GrantUsers -Checks 'Test-TcpkPhantomDlls' |
            Where-Object RuleId -eq 'dllsearch.delayload-phantom')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Not -Match 'dependent-load-flags'
    }
}

Describe 'Identical observation contract in both checks' {
    BeforeAll {
        $script:PairDir = New-FixDir 'pair'
        $null = New-TestPe -Path (Join-Path $script:PairDir 'app.exe') -Imports @(
            (Imp 'ghost1.dll'), (Imp 'VERSION.dll'), (Imp 'kernel32.dll'), (Imp 'ghost1.dll'))
        $null = New-TestPe -Path (Join-Path $script:PairDir 'System.Native.Interop.dll') -Imports @((Imp 'fwghost.dll'))
    }
    It 'sets Subject, Dimension, ObsValue, Severity and Confidence identically, Basis per check' {
        foreach ($win in $false, $true) {
            $r = @(Invoke-Checks -Path $script:PairDir -Win:$win -Live @('kernel32.dll') -Sys @('version.dll', 'kernel32.dll') -Grants $script:GrantNone)
            $ph = @($r | Where-Object RuleId -eq 'dllsearch.phantom-dll')
            $pi = @($r | Where-Object RuleId -eq 'pe-imports.phantom')
            $ph.Count | Should -Be 2
            $pi.Count | Should -Be 2
            # A framework file is skipped by both checks.
            @($r | Where-Object { (Get-Stem $_) -eq 'fwghost.dll' }).Count | Should -Be 0
            $sig = { param($f) "$($f.Subject)|$($f.Dimension)|$($f.ObsValue)|$($f.Severity)|$($f.Confidence)" }
            @($ph | ForEach-Object { & $sig $_ }) | Should -Be @($pi | ForEach-Object { & $sig $_ })
            foreach ($f in $ph) { $f.Basis | Should -Be 'Measured'; $f.Dimension | Should -Be 'dll-load-resolution' }
            foreach ($f in $pi) { $f.Basis | Should -Be 'Inferred' }
            $ph[0].Subject | Should -Match '[\\/]app\.exe\|ghost1\.dll$'
        }
    }
}

Describe 'Fold determinism through aggregation and redundancy' {
    BeforeAll {
        $script:FoldDir = New-FixDir 'fold'
        $null = New-TestPe -Path (Join-Path $script:FoldDir 'app.exe') -Imports @(
            (Imp 'ghost1.dll'), (Imp 'ghost2.dll'), (Imp 'VERSION.dll'), (Imp 'kernel32.dll'), (Imp 'api-ms-win-core-synch-l1-2-0.dll'))
        $plug = New-FixDir 'fold/plugins'
        $null = New-TestPe -Path (Join-Path $plug 'plug.dll') -Imports @((Imp 'ghost3.dll'), (Imp 'dwmapi.dll'))
        $script:FoldSys  = @('version.dll', 'dwmapi.dll', 'kernel32.dll')
        $script:FoldLive = @('kernel32.dll')
        $script:FoldWant = @('dwmapi.dll (imports, in plug.dll)', 'ghost1.dll (imports, in app.exe)',
                             'ghost2.dll (imports, in app.exe)', 'ghost3.dll (imports, in plug.dll)',
                             'version.dll (imports, in app.exe)')

        # Every occurrence label carried by a set of findings: the Affected list of an aggregate,
        # else the Title detail after ': ' (what _TcpkLocLabel keeps).
        function Get-OccurrenceLabels($Findings) {
            $labels = New-Object 'System.Collections.Generic.List[string]'
            foreach ($f in @($Findings)) {
                if ($script:NativeRules -notcontains "$($f.RuleId)") { continue }
                $aff = @($f.Affected | Where-Object { $_ })
                if ($aff.Count) { foreach ($a in $aff) { $labels.Add("$a") } ; continue }
                $t = "$($f.Title)"; $ci = $t.IndexOf(': ')
                if ($ci -ge 0) { $labels.Add($t.Substring($ci + 2).Trim()) }
            }
            return $labels.ToArray()
        }
        function Get-Raw([switch]$Reverse, [switch]$Win) {
            $order = @('Test-TcpkPhantomDlls', 'Test-TcpkPeImports')
            if ($Reverse) { $order = @('Test-TcpkPeImports', 'Test-TcpkPhantomDlls') }
            return @(Invoke-Checks -Path $script:FoldDir -Checks $order -Win:$Win -Live $script:FoldLive -Sys $script:FoldSys -Grants $script:GrantNone)
        }
    }

    It 'the fixture produces every import from both checks, including the non-KnownDLL System32 names' {
        $raw = Get-Raw -Win
        @(Get-OccurrenceLabels ($raw | Where-Object RuleId -eq 'dllsearch.phantom-dll') | Sort-Object) | Should -Be $script:FoldWant
        @(Get-OccurrenceLabels ($raw | Where-Object RuleId -eq 'pe-imports.phantom') | Sort-Object) | Should -Be $script:FoldWant
        @($raw | Where-Object { $_.ObsValue -eq 'app-dir-lead' } | ForEach-Object { Get-Stem $_ } | Sort-Object -Unique) | Should -Be @('dwmapi.dll', 'version.dll')
    }

    It 'leaves one Measured survivor per import from the un-aggregated set (order=<name>, win=<win>)' -ForEach @(
        @{ name = 'PhantomDlls first'; rev = $false; win = $true }
        @{ name = 'PeImports first';   rev = $true;  win = $true }
        @{ name = 'PhantomDlls first'; rev = $false; win = $false }
        @{ name = 'PeImports first';   rev = $true;  win = $false }
    ) {
        $raw = Get-Raw -Reverse:$rev -Win:$win
        $out = @(InModuleScope TCPK -Parameters @{ r = $raw } { param($r) @($r | Invoke-TcpkRedundancyCorrelation) })
        @(Get-OccurrenceLabels $out | Sort-Object) | Should -Be $script:FoldWant
        @($out | Where-Object RuleId -eq 'pe-imports.phantom').Count | Should -Be 0
        foreach ($f in @($out | Where-Object RuleId -eq 'dllsearch.phantom-dll')) {
            $f.Basis | Should -Be 'Measured'
            @($f.AdjustmentLog) -join ' ' | Should -Match "REDUNDANCY: 'pe-imports\.phantom' \(REFINED\)"
        }
    }

    It 'leaves one survivor per import after _TcpkAggregate then redundancy, as the audit runs it (order=<name>, win=<win>)' -ForEach @(
        @{ name = 'PhantomDlls first'; rev = $false; win = $true }
        @{ name = 'PeImports first';   rev = $true;  win = $true }
        @{ name = 'PhantomDlls first'; rev = $false; win = $false }
        @{ name = 'PeImports first';   rev = $true;  win = $false }
    ) {
        $raw = Get-Raw -Reverse:$rev -Win:$win
        $out = @(InModuleScope TCPK -Parameters @{ r = $raw } {
            param($r)
            $agg = @($r | Resolve-TcpkFindings -AggregateOnly)
            @($agg | Invoke-TcpkRedundancyCorrelation)
        })
        $labels = @(Get-OccurrenceLabels $out | Sort-Object)
        $labels | Should -Be $script:FoldWant
        @($out | Where-Object RuleId -eq 'pe-imports.phantom').Count | Should -Be 0
        # One aggregate per severity: with Windows mocked the System32 names are LOW and the
        # phantoms MEDIUM, and the aggregator does not merge across severities.
        $sevs = @($raw | Where-Object RuleId -eq 'dllsearch.phantom-dll' | ForEach-Object { "$($_.Severity)" } | Sort-Object -Unique)
        @($out | Where-Object RuleId -eq 'dllsearch.phantom-dll').Count | Should -Be $sevs.Count
    }

    It 'leaves one survivor per import through the default Resolve-TcpkFindings pipeline (order=<name>)' -ForEach @(
        @{ name = 'PhantomDlls first'; rev = $false }
        @{ name = 'PeImports first';   rev = $true }
    ) {
        $raw = Get-Raw -Reverse:$rev -Win
        $out = @(InModuleScope TCPK -Parameters @{ r = $raw } { param($r) @($r | Resolve-TcpkFindings) })
        @(Get-OccurrenceLabels $out | Sort-Object) | Should -Be $script:FoldWant
        @($out | Where-Object RuleId -eq 'pe-imports.phantom').Count | Should -Be 0
    }
}
