#requires -Version 5.1
# Test-TcpkExportForwarders and the export forwarder reader behind it (_PeForwarders.ps1,
# _ForwarderPlant.ps1). The images are built from bytes with an export directory, import tables and
# no code; they are never run. Permissions, services, PATH and System32 are a model, so every case
# runs on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # A PE image with one section. Exports: @{ Name = 'F'; Forward = 'mod.F' }; Name '' exports by
    # ordinal only, Forward '' points at code (outside the export directory). Imports and
    # DelayImports: @{ Dll = 'x.dll'; Names = @('F') }. -BadExportRva puts the export directory
    # outside every section.
    function New-FwdPe {
        param(
            [Parameter(Mandatory)][string]$Path,
            [bool]$Is64 = $true,
            [object[]]$Exports = @(),
            [object[]]$Imports = @(),
            [object[]]$DelayImports = @(),
            [switch]$BadExportRva,
            [switch]$NoExportDir
        )
        $secRva = 0x1000; $secRaw = 0x400; $secSize = 0x4000; $expRel = 0x2000
        $buf = New-Object byte[] ($secRaw + $secSize)
        function W16([int]$o, [int]$v)  { $b = [BitConverter]::GetBytes([uint16]$v); [Array]::Copy($b, 0, $buf, $o, 2) }
        function W32([int]$o, [long]$v) { $b = [BitConverter]::GetBytes([uint32]$v); [Array]::Copy($b, 0, $buf, $o, 4) }
        function WStr([int]$o, [string]$s) { $b = [Text.Encoding]::ASCII.GetBytes($s); [Array]::Copy($b, 0, $buf, $o, $b.Length) }

        $buf[0] = 0x4D; $buf[1] = 0x5A
        W32 0x3C 0x80
        $buf[0x80] = 0x50; $buf[0x81] = 0x45
        $coff = 0x84
        $optSize = 0xE0; $machine = 0x14C; $chars = 0x2102
        if ($Is64) { $optSize = 0xF0; $machine = 0x8664; $chars = 0x2022 }
        W16 $coff $machine
        W16 ($coff + 2) 1
        W16 ($coff + 16) $optSize
        W16 ($coff + 18) $chars
        $opt = $coff + 20
        if ($Is64) { W16 $opt 0x20B } else { W16 $opt 0x10B }
        W32 ($opt + 4) 0x200
        if ($Is64) { W32 ($opt + 24) 0x40000000; W32 ($opt + 28) 1 } else { W32 ($opt + 28) 0x400000 }
        W32 ($opt + 32) 0x1000
        W32 ($opt + 36) 0x200
        W16 ($opt + 48) 6
        W32 ($opt + 56) ($secRva + $secSize)
        W32 ($opt + 60) $secRaw
        W16 ($opt + 68) 3
        W16 ($opt + 70) 0x0140
        $dd = $opt + 96
        if ($Is64) { W32 ($opt + 108) 16; $dd = $opt + 112 } else { W32 ($opt + 92) 16 }
        $sh = $opt + $optSize
        WStr $sh '.rdata'
        W32 ($sh + 8)  $secSize
        W32 ($sh + 12) $secRva
        W32 ($sh + 16) $secSize
        W32 ($sh + 20) $secRaw
        W32 ($sh + 36) 0x40000040

        # Import and delay import tables at the start of the section.
        $stride = 4
        if ($Is64) { $stride = 8 }
        $impCount = @($Imports).Count
        $dlyCount = @($DelayImports).Count
        $dlyOff = ($impCount + 1) * 20
        $cur = $dlyOff + ($dlyCount + 1) * 32
        function Add-Table($entry) {
            $nameOff = $cur
            WStr ($secRaw + $cur) "$($entry.Dll)"
            $cur = $cur + "$($entry.Dll)".Length + 1
            if ($cur % 2) { $cur++ }
            $hns = @()
            foreach ($n in @($entry.Names)) {
                if (-not $n) { continue }
                $hns += ($secRva + $cur)
                WStr ($secRaw + $cur + 2) "$n"
                $cur = $cur + 2 + "$n".Length + 1
                if ($cur % 2) { $cur++ }
            }
            while ($cur % 8) { $cur++ }
            $arrays = @()
            foreach ($pass in 1, 2) {
                $arrOff = $cur
                foreach ($h in $hns) { W32 ($secRaw + $cur) $h; $cur = $cur + $stride }
                $cur = $cur + $stride
                $arrays += ($secRva + $arrOff)
            }
            Set-Variable -Name cur -Value $cur -Scope 1
            return @{ NameRva = ($secRva + $nameOff); IntRva = $arrays[0]; IatRva = $arrays[1] }
        }
        $i = 0
        foreach ($e in @($Imports)) {
            $t = Add-Table $e
            $d = $secRaw + ($i * 20)
            W32 $d $t.IntRva
            W32 ($d + 12) $t.NameRva
            W32 ($d + 16) $t.IatRva
            $i++
        }
        if ($impCount) { W32 ($dd + 8) $secRva; W32 ($dd + 12) (($impCount + 1) * 20) }
        $i = 0
        foreach ($e in @($DelayImports)) {
            $t = Add-Table $e
            $d = $secRaw + $dlyOff + ($i * 32)
            W32 $d 1
            W32 ($d + 4) $t.NameRva
            W32 ($d + 12) $t.IatRva
            W32 ($d + 16) $t.IntRva
            $i++
        }
        if ($dlyCount) { W32 ($dd + 104) ($secRva + $dlyOff); W32 ($dd + 108) (($dlyCount + 1) * 32) }
        if ($cur -gt $expRel) { throw 'New-FwdPe: import tables overflow the export area' }

        # Export directory at $expRel: header, address table, name pointers, name ordinals, then
        # the DLL name, the export names and the forwarder texts.
        $ex = @($Exports)
        if ($ex.Count -and -not $NoExportDir) {
            $n = $ex.Count
            $named = @(for ($k = 0; $k -lt $n; $k++) { if ($ex[$k].Name) { [pscustomobject]@{ Name = "$($ex[$k].Name)"; Index = $k } } })
            $named = @($named | Sort-Object { $_.Name } -CaseSensitive)
            $m = $named.Count
            $aFun = $expRel + 40
            $aNames = $aFun + 4 * $n
            $aOrds = $aNames + 4 * $m
            $p = $aOrds + 2 * $m
            $dllNameRel = $p
            WStr ($secRaw + $p) ([IO.Path]::GetFileName($Path)); $p = $p + ([IO.Path]::GetFileName($Path)).Length + 1
            for ($j = 0; $j -lt $m; $j++) {
                W32 ($secRaw + $aNames + 4 * $j) ($secRva + $p)
                W16 ($secRaw + $aOrds + 2 * $j) $named[$j].Index
                WStr ($secRaw + $p) $named[$j].Name; $p = $p + $named[$j].Name.Length + 1
            }
            for ($k = 0; $k -lt $n; $k++) {
                if ($ex[$k].Forward) {
                    W32 ($secRaw + $aFun + 4 * $k) ($secRva + $p)
                    WStr ($secRaw + $p) "$($ex[$k].Forward)"; $p = $p + "$($ex[$k].Forward)".Length + 1
                } else {
                    W32 ($secRaw + $aFun + 4 * $k) ($secRva + 0x10)
                }
            }
            if ($p -gt $secSize) { throw 'New-FwdPe: export area overflows the section' }
            $e0 = $secRaw + $expRel
            W32 ($e0 + 12) ($secRva + $dllNameRel)
            W32 ($e0 + 16) 1
            W32 ($e0 + 20) $n
            W32 ($e0 + 24) $m
            W32 ($e0 + 28) ($secRva + $aFun)
            W32 ($e0 + 32) ($secRva + $aNames)
            W32 ($e0 + 36) ($secRva + $aOrds)
            $expRva = $secRva + $expRel
            if ($BadExportRva) { $expRva = 0x90000 }
            W32 ($dd + 0) $expRva
            W32 ($dd + 4) ($p - $expRel)
        }
        [IO.File]::WriteAllBytes($Path, $buf)
    }
    function Fwd([string]$Name, [string]$Forward) { return @{ Name = $Name; Forward = $Forward } }
    function Code([string]$Name) { return @{ Name = $Name; Forward = '' } }
    function Imp([string]$Dll, [string[]]$Names) { return @{ Dll = $Dll; Names = $Names } }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-fwd-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $x = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $x -Force | Out-Null
        return $x
    }

    # An application: acme.exe imports Use1 and Code1 from core.dll; core.dll forwards Use1 and
    # Spare to missingmod.dll (or to the module given) and has Code1 itself.
    #   -Consumer  '' = acme.exe imports no forwarded export, 'delay' = it delay-imports Use1
    function New-App {
        param([string]$Dir, [string]$Target = 'missingmod', [string]$Consumer = 'import', [object[]]$More = @(), [object[]]$CoreImports = @())
        $d = New-FixDir $Dir
        $exports = @((Fwd 'Use1' "$Target.Use1"), (Fwd 'Spare' "$Target.Spare"), (Code 'Code1')) + @($More)
        New-FwdPe -Path (Join-Path $d 'core.dll') -Exports $exports -Imports $CoreImports
        $imp = @((Imp 'core.dll' @('Use1', 'Code1')))
        $dly = @()
        if ($Consumer -eq '') { $imp = @((Imp 'core.dll' @('Code1'))) }
        if ($Consumer -eq 'delay') { $imp = @((Imp 'kernel32.dll' @('Sleep'))); $dly = @((Imp 'core.dll' @('Use1'))) }
        New-FwdPe -Path (Join-Path $d 'acme.exe') -Imports $imp -DelayImports $dly
        return $d
    }

    function Read-Fwd([string]$Path) { InModuleScope TCPK -Parameters @{ f = $Path } { param($f) Get-TcpkPeExportForwarders -Path $f } }

    # Runs the check on a modelled host.
    #   -Service   programs a service runs as LocalSystem
    #   -Writable  directories a standard user can add files to; -Unread: their permissions are refused
    #   -Aces      directory -> ACE records: permissions then go through the module's evaluator
    #   -PathPlant a machine PATH directory a standard user can write
    #   -Sys       names in the system directory; -Known: KnownDLLs (empty: the static fallback set)
    #   -Off       not a Windows host; -Bar: why every load directory is not read (network, ...)
    #   -Tasks     state of the task lookup; -Expired: the time for the check has run out
    #   -Repaired  run twice, nothing writable the second time; the second result is returned
    #   -Risk      leaf name -> replaceable, missing, unread or '' for a file named by full path
    function Invoke-Fwd {
        param(
            [Parameter(Mandatory)][string]$Path, [string[]]$Service = @(), [string[]]$Writable = @(), [string[]]$Unread = @(), [hashtable]$Aces = $null,
            [string]$PathPlant = '', [string[]]$Sys = @(), [string[]]$Known = @(), [switch]$Off, [string]$Bar = '', [string]$Tasks = 'evaluated',
            [switch]$Expired, [switch]$Repaired, [hashtable]$Risk = $null, [switch]$NoFnImports, [hashtable]$Sxs = $null
        )
        $o = @{ Path = $Path; Svc = $Service; Aces = $Aces; PP = $PathPlant; Sys = $Sys; Known = $Known; On = -not $Off; Bar = $Bar; Tasks = $Tasks
            Expired = [bool]$Expired; Repaired = [bool]$Repaired; Risk = $Risk; NoFn = [bool]$NoFnImports; Sxs = $Sxs
            W = @($Writable | ForEach-Object { $_.TrimEnd('\', '/').ToLowerInvariant() }); U = @($Unread | ForEach-Object { $_.TrimEnd('\', '/').ToLowerInvariant() })
            Asked = (New-Object 'System.Collections.Generic.List[string]') }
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
            Mock Get-TcpkPathFirstHolder { -1 }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkMachinePathPlantDirs { if ($script:TT.PP) { [pscustomobject]@{ Dir = $script:TT.PP; Exists = $true; Anchor = $script:TT.PP; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 1 } } }
            Mock Get-TcpkCwdSearchPolicy { [pscustomobject]@{ SafeModeOff = $false } }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3' } } }
            Mock Get-TcpkNamedUserWrite { [pscustomobject]@{ User = ''; Contexts = @($Contexts); Unknown = @() } }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkStockAclNote { '' }
            if ($o.NoFn) { Mock Get-TcpkPeFunctionImports { $null } }
            # -Sxs: name -> folder of a private side-by-side assembly whose manifest lists that file, which is missing.
            if ($o.Sxs) {
                Mock Get-TcpkSxsPrivateAssemblyMap {
                    $m = @{}
                    foreach ($k in $script:TT.Sxs.Keys) {
                        $sd = $script:TT.Sxs[$k]
                        $m[$k] = [pscustomobject]@{ Assembly = 'Acme.Private'; Dir = $sd; File = (Join-Path $sd $k); Exists = $false; Manifest = (Join-Path $sd 'Acme.Private.manifest') }
                    }
                    $m
                }
            }
            if ($o.Risk) {
                Mock Get-TcpkStartedFileRisk {
                    $script:TT.Asked.Add("$Path")
                    $s = "$($script:TT.Risk[("$Path" -split '[\\/]')[-1]])"
                    $r = [pscustomobject]@{ State = $s; Dir = [IO.Path]::GetDirectoryName("$Path"); Grants = @(); Unread = '' }
                    if ($s -eq 'unread') { $r.State = ''; $r.Unread = "$Path" } elseif ($s) { $r.Grants = @('BUILTIN\Users -> WriteData/AddFile') }
                    $r
                }
            }
            if ($o.Bar) { Mock Get-TcpkDllDirBar { $script:TT.Bar } }
            if ($o.Aces) {
                Mock Get-TcpkFileAceList { $script:TT.Asked.Add("$Path"); [pscustomobject]@{ Ok = $true; Aces = @($script:TT.Aces[$Path]); NullDacl = $false; Error = '' } }
            } else {
                Mock Get-TcpkPlantGrants {
                    $x = "$([IO.Path]::GetDirectoryName($Path))".TrimEnd('\', '/').ToLowerInvariant()
                    $script:TT.Asked.Add($x)
                    if ($script:TT.U -contains $x) { return [pscustomobject]@{ Ok = $false; Anchor = $x; Needed = ''; Grants = @() } }
                    $g = @()
                    if ($script:TT.W -contains $x) { $g = @('BUILTIN\Users -> WriteData/AddFile') }
                    [pscustomobject]@{ Ok = $true; Anchor = $x; Needed = 'WriteData/AddFile'; Grants = $g }
                }
            }
            if ($o.Expired) {
                $script:TT.Files = @(Get-TcpkPeFiles -Path $o.Path)
                Mock Get-TcpkPeFiles { $script:TT.Files }
                Mock Test-TcpkCheckBudgetExpired { $true }
            }
            $map = @{}
            foreach ($s in $o.Svc) { Add-TcpkLoaderEntry -Map $map -Key (ConvertTo-TcpkLoaderKey $s) -Context (New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system') }
            $script:TT.Index = [pscustomobject]@{ Map = $map; Services = 'evaluated'; Tasks = $o.Tasks; Hosted = @{}; ServiceDlls = 'evaluated' }
            Mock Get-TcpkLoaderHostIndex { $script:TT.Index }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            Clear-TcpkLoaderContextCache -IncludeHost
            try {
                if ($o.Repaired) { $null = Test-TcpkExportForwarders -Path $o.Path; $script:TT.W = @() }
                Test-TcpkExportForwarders -Path $o.Path
            } finally {
                Clear-TcpkDllResolveCache -IncludeHostConstant
                Clear-TcpkLoaderContextCache -IncludeHost
            }
        })
    }
    function Get-Fwd($R) { return @($R | Where-Object RuleId -eq 'dllsearch.forwarder-phantom') }
    function Get-Open($R) { return @($R | Where-Object RuleId -eq 'dllsearch.forwarder-not-evaluated') }
    function Get-Tok($F, [string]$Name) {
        foreach ($t in ("$($F.Evidence)" -split '; ')) { if ($t.StartsWith("$Name=")) { return $t.Substring($Name.Length + 1) } }
        return $null
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Reading the export forwarders (64-bit: <Is64>)' -ForEach @(@{ Is64 = $true }, @{ Is64 = $false }) {
    BeforeAll {
        $script:Img = Join-Path (New-FixDir "read-$Is64") 'fwd.dll'
        New-FwdPe -Path $script:Img -Is64 $Is64 -Exports @((Fwd 'Alpha' 'NTDLL.RtlAllocateHeap'), (Code 'Beta'), (Fwd '' 'other.#27'), (Fwd 'Gamma' 'C:\Windows\System32\version.GetFileVersionInfoA'))
        $script:Got = Read-Fwd $script:Img
    }
    It 'reads the table' {
        $script:Got.Read | Should -BeTrue
        $script:Got.IsPe | Should -BeTrue
        $script:Got.Ok | Should -BeTrue
        $script:Got.IsPE32Plus | Should -Be $Is64
        $script:Got.FunctionCount | Should -Be 4
        $script:Got.DllName | Should -Be 'fwd.dll'
    }
    It 'lists forwarded entries only, by name and by ordinal' {
        $f = @($script:Got.Forwarders)
        $f.Count | Should -Be 3
        @($f.Export) | Should -Not -Contain 'Beta'
        $a = @($f | Where-Object Export -eq 'Alpha')[0]
        $a.Module | Should -Be 'NTDLL'
        $a.Function | Should -Be 'RtlAllocateHeap'
        $a.Ordinal | Should -Be 1
        $o = @($f | Where-Object Export -eq '#3')[0]
        $o.Module | Should -Be 'other'
        $o.Function | Should -Be '#27'
        @($o.Names).Count | Should -Be 0
        $g = @($f | Where-Object Export -eq 'Gamma')[0]
        $g.Module | Should -Be 'C:\Windows\System32\version'
        $g.Ambiguous | Should -BeFalse
    }
}

Describe 'Reading an image that is not a clean table' {
    It 'says Ok with nothing for an image without an export table' {
        $f = Join-Path (New-FixDir 'noexp') 'plain.dll'
        New-FwdPe -Path $f -Imports @((Imp 'kernel32.dll' @('Sleep')))
        $r = Read-Fwd $f
        $r.Ok | Should -BeTrue
        @($r.Forwarders).Count | Should -Be 0
    }
    It 'says not a PE for other bytes' {
        $f = Join-Path (New-FixDir 'notpe') 'x.dll'
        [IO.File]::WriteAllBytes($f, [byte[]](1..200))
        $r = Read-Fwd $f
        $r.Read | Should -BeTrue
        $r.IsPe | Should -BeFalse
    }
    It 'says not Ok, with the reason, for an export directory outside every section' {
        $f = Join-Path (New-FixDir 'badexp') 'x.dll'
        New-FwdPe -Path $f -Exports @((Fwd 'A' 'm.A')) -BadExportRva
        $r = Read-Fwd $f
        $r.IsPe | Should -BeTrue
        $r.Ok | Should -BeFalse
        $r.Why | Should -Be 'export-directory-not-mapped'
    }
    It 'lists a forwarder text without a module as not understood' {
        $f = Join-Path (New-FixDir 'nodot') 'x.dll'
        New-FwdPe -Path $f -Exports @((Fwd 'A' 'nodot'), (Fwd 'B' 'm.B'))
        $r = Read-Fwd $f
        $r.Ok | Should -BeTrue
        @($r.Forwarders).Count | Should -Be 1
        @($r.Unparsed).Count | Should -Be 1
        $r.Unparsed[0] | Should -BeLike 'A:*'
    }
    It 'says Capped when the table has more entries than it reads' {
        $f = Join-Path (New-FixDir 'cap') 'x.dll'
        New-FwdPe -Path $f -Exports @((Fwd 'A' 'm.A'), (Fwd 'B' 'm.B'), (Fwd 'C' 'm.C'))
        $r = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkPeExportForwarders -Path $f -MaxFunctions 2 }
        $r.Capped | Should -BeTrue
        @($r.Forwarders).Count | Should -Be 2
    }
}

Describe 'Splitting a forwarder text' {
    It 'splits <T> into <M> and <F>, ambiguous <A>' -ForEach @(
        @{ T = 'NTDLL.RtlAllocateHeap'; M = 'NTDLL'; F = 'RtlAllocateHeap'; A = $false }
        @{ T = 'other.#27'; M = 'other'; F = '#27'; A = $false }
        @{ T = 'x.dll.Func'; M = 'x.dll'; F = 'Func'; A = $false }
        @{ T = 'C:\a.b\version.Func'; M = 'C:\a.b\version'; F = 'Func'; A = $true }
    ) {
        $r = InModuleScope TCPK -Parameters @{ t = $T } { param($t) Split-TcpkForwarderTarget -Target $t }
        $r.Ok | Should -BeTrue
        $r.Module | Should -Be $M
        $r.Function | Should -Be $F
        $r.Ambiguous | Should -Be $A
    }
    It 'refuses <_>' -ForEach @('nodot', '.Func', 'mod.', '') {
        (InModuleScope TCPK -Parameters @{ t = $_ } { param($t) Split-TcpkForwarderTarget -Target $t }).Ok | Should -BeFalse
    }
}

Describe 'A forward to a module that is nowhere' {
    BeforeAll { $script:App = New-App 'phantom' }
    It 'is HIGH with a SYSTEM service consumer and a writable directory, Inferred and without boundary=true' {
        $exe = Join-Path $script:App 'acme.exe'
        $r = @(Invoke-Fwd -Path $script:App -Service $exe -Writable $script:App)
        $f = Get-Fwd $r
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Evidence | Should -Not -Match 'plant-dir='
        $f[0].Evidence | Should -Match 'forwarder-search=unverified'
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Match 'load-dir writable=true'
        Get-Tok $f[0] 'forwards-to' | Should -Be 'missingmod.dll'
        Get-Tok $f[0] 'forwarder' | Should -Be 'Use1->missingmod.Use1,Spare->missingmod.Spare'
        Get-Tok $f[0] 'consumer' | Should -BeLike '*acme.exe(import)'
        $f[0].Description | Should -Not -Match 'crosses a privilege boundary'
        $f[0].Description | Should -Match 'claims no privilege boundary'
        $f[0].Subject | Should -Be "$(Join-Path $script:App 'core.dll')|missingmod.dll"
        $f[0].Dimension | Should -Be 'dll-forwarder-resolution'
        $f[0].ObsValue | Should -Be 'phantom-lead'
        (Get-Open $r).Count | Should -Be 0
    }
    It 'is MEDIUM with no privileged loader and a protected directory (same user, no boundary)' {
        $r = @(Invoke-Fwd -Path $script:App)
        $f = Get-Fwd $r
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'loader-class=none-found'
        $f[0].Evidence | Should -Match 'load-dir writable=false'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'stays HIGH, never CRITICAL, with loader-lookup=incomplete when the task list was not read' {
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Writable $script:App -Tasks 'partial')
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-lookup=incomplete'
    }
    It 'grades the consumer a SYSTEM service runs, wherever it is among more consumers than are looked up' {
        $d = New-FixDir 'six-consumers'
        New-FwdPe -Path (Join-Path $d 'core.dll') -Exports @((Fwd 'Use1' 'missingmod.Use1'), (Code 'Code1'))
        foreach ($n in 'a1', 'a2', 'a3', 'a4', 'a5', 'a6') { New-FwdPe -Path (Join-Path $d "$n.exe") -Imports @((Imp 'core.dll' @('Use1'))) }
        $f = Get-Fwd @(Invoke-Fwd -Path $d -Service (Join-Path $d 'a6.exe') -Writable $d)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-class=system'
        Get-Tok $f[0] 'consumer' | Should -BeLike '*a6.exe(import),*'
    }
    It 'follows a delay-import consumer too' {
        $d = New-App 'phantom-delay' -Consumer 'delay'
        $f = Get-Fwd @(Invoke-Fwd -Path $d)
        $f.Count | Should -Be 1
        Get-Tok $f[0] 'consumer' | Should -BeLike '*acme.exe(delay-import)'
        $f[0].Severity | Should -Be 'MEDIUM'
    }
    It 'reads the permissions again in a second audit' {
        $exe = Join-Path $script:App 'acme.exe'
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Service $exe -Writable $script:App -Repaired)
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'load-dir writable=false'
    }
}

Describe 'A forward nothing in the tree binds' {
    BeforeAll { $script:App = New-App 'unbound' -Consumer '' }
    It 'is INFO when nobody can place the file' {
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Service (Join-Path $script:App 'acme.exe'))
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'INFO'
        Get-Tok $f[0] 'consumer' | Should -Be 'none-found(getprocaddress-or-ordinal-import-only)'
    }
    It 'is LOW at most when a standard user can place it, even for a SYSTEM service' {
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Service (Join-Path $script:App 'acme.exe') -Writable $script:App)
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'does not count an image whose import of the name lands on another file' {
        $d = New-App 'elsewhere' -Consumer ''
        $other = New-FixDir 'elsewhere/tools'
        New-FwdPe -Path (Join-Path $other 'helper.exe') -Imports @((Imp 'core.dll' @('Use1')))
        New-FwdPe -Path (Join-Path $other 'core.dll') -Exports @((Code 'Use1'))
        $f = Get-Fwd @(Invoke-Fwd -Path $d)
        Get-Tok $f[0] 'consumer' | Should -Be 'none-found(getprocaddress-or-ordinal-import-only)'
        $f[0].Severity | Should -Be 'INFO'
    }
    It 'finds no consumer for an export forwarded by ordinal only' {
        $d = New-FixDir 'ordinal'
        New-FwdPe -Path (Join-Path $d 'core.dll') -Exports @((Fwd '' 'missingmod.#5'), (Code 'Code1'))
        New-FwdPe -Path (Join-Path $d 'acme.exe') -Imports @((Imp 'core.dll' @('Code1')))
        $f = Get-Fwd @(Invoke-Fwd -Path $d)
        $f.Count | Should -Be 1
        Get-Tok $f[0] 'forwarder' | Should -Be '#1->missingmod.#5'
        Get-Tok $f[0] 'consumer' | Should -Be 'none-found(getprocaddress-or-ordinal-import-only)'
    }
}

Describe 'Not a Windows host, and permissions not read' {
    It 'writes no finding off Windows and names the module in the not-evaluated record' {
        $d = New-App 'offwin'
        $r = @(Invoke-Fwd -Path $d -Off)
        (Get-Fwd $r).Count | Should -Be 0
        $o = Get-Open $r
        $o.Count | Should -Be 1
        $o[0].Severity | Should -Be 'INFO'
        $o[0].Confidence | Should -Be 'Skipped'
        $o[0].Evidence | Should -Match 'missingmod\.dll'
        $o[0].Evidence | Should -Match 'not a Windows host'
    }
    It 'writes no finding off Windows for the missing file of a private side-by-side assembly either' {
        $d = New-App 'offwin-sxs' -Target 'acmert'
        $r = @(Invoke-Fwd -Path $d -Off -Sxs @{ 'acmert.dll' = (Join-Path $d 'Acme.Private') })
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'acmert\.dll \(not a Windows host'
    }
    It 'keeps a missing module with load-dir writable=not-evaluated when the ACL read fails' {
        $d = New-App 'aclfail'
        $f = Get-Fwd @(Invoke-Fwd -Path $d -Unread $d)
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'load-dir writable=not-evaluated'
        $f[0].Severity | Should -Be 'MEDIUM'
    }
    It 'names a System32 module in the not-evaluated record when the directory before it was not read' {
        $d = New-App 'aclfail-sys' -Target 'sysmod'
        $r = @(Invoke-Fwd -Path $d -Unread $d -Sys 'sysmod.dll')
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'sysmod\.dll'
    }
    It 'never opens a load directory on a share' {
        $d = New-App 'share' -Target 'sysmod'
        $r = @(Invoke-Fwd -Path $d -Sys 'sysmod.dll' -Bar 'network')
        @($script:Asked).Count | Should -Be 0
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'network'
    }
    It 'names an export table it could not read' {
        $d = New-FixDir 'badtable'
        New-FwdPe -Path (Join-Path $d 'broken.dll') -Exports @((Fwd 'A' 'missingmod.A')) -BadExportRva
        $o = Get-Open @(Invoke-Fwd -Path $d)
        $o.Count | Should -Be 1
        $o[0].Evidence | Should -Match 'broken\.dll \(export table not read: export-directory-not-mapped\)'
    }
    It 'names a forwarder text that names no module' {
        $d = New-FixDir 'nodot'
        New-FwdPe -Path (Join-Path $d 'odd.dll') -Exports @((Fwd 'A' 'nodot'))
        (Get-Open @(Invoke-Fwd -Path $d))[0].Evidence | Should -Match 'odd\.dll \(A: forwarder text'
    }
    It 'names a forwarding DLL whose modules are more than are judged' {
        $d = New-FixDir 'many-modules'
        New-FwdPe -Path (Join-Path $d 'wide.dll') -Exports @(0..64 | ForEach-Object { Fwd "F$_" "m$_.F$_" })
        $r = @(Invoke-Fwd -Path $d)
        (Get-Fwd $r).Count | Should -Be 64
        (Get-Open $r)[0].Evidence | Should -Match 'wide\.dll \(forwards to 65 modules, the first 64 were judged\)'
    }
    It 'names an image whose function imports it could not read' {
        $d = New-App 'nofn'
        $r = @(Invoke-Fwd -Path $d -NoFnImports)
        (Get-Fwd $r)[0].Evidence | Should -Match 'consumer=none-found'
        (Get-Open $r)[0].Evidence | Should -Match 'acme\.exe \(function imports not read'
    }
    It 'says so when the time for the check ran out' {
        $d = New-App 'expired'
        $r = @(Invoke-Fwd -Path $d -Expired)
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'time for this check ran out'
    }
}

Describe 'The missing file of a private side-by-side assembly' {
    It 'says that the side-by-side step fixes the folder, not that the search goes on to PATH' {
        $d = New-App 'sxs-on' -Target 'acmert'
        $sd = Join-Path $d 'Acme.Private'
        $f = Get-Fwd @(Invoke-Fwd -Path $d -Writable $sd -Sxs @{ 'acmert.dll' = $sd })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'reason=sxs-private-file-missing'
        $f[0].Description | Should -Match 'the one folder the side-by-side step takes it from'
        $f[0].Description | Should -Not -Match 'not in the system directory, so the search goes on'
    }
}

Describe 'A module System32 has' {
    BeforeAll { $script:App = New-App 'sys32' -Target 'sysmod' }
    It 'gives nothing when the directory searched before System32 is protected' {
        @(Invoke-Fwd -Path $script:App -Sys 'sysmod.dll' -Service (Join-Path $script:App 'acme.exe')).Count | Should -Be 0
    }
    It 'is a finding when that directory takes new files from a standard user' {
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Sys 'sysmod.dll' -Writable $script:App -Service (Join-Path $script:App 'acme.exe'))
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'system-resolved=true'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Title | Should -BeLike 'Export forwarder resolves from a writable directory before System32*'
    }
}

Describe 'A forward by full path' {
    BeforeAll {
        $script:App = New-FixDir 'abs'
        $script:Plug = New-FixDir 'abs/plug'
        $script:Two = New-FixDir 'abs/two'
        $sep = [IO.Path]::DirectorySeparatorChar
        New-FwdPe -Path (Join-Path $script:App 'core.dll') -Exports @(
            (Fwd 'Use1' "$($script:Plug)$($sep)plugmod.Use1"), (Fwd 'Use2' "$($script:Two)$($sep)plugmod.Use2"), (Code 'Code1'))
        New-FwdPe -Path (Join-Path $script:App 'acme.exe') -Imports @((Imp 'core.dll' @('Use1', 'Code1')))
        $script:PlugFile = Join-Path $script:Plug 'plugmod.dll'
    }
    AfterEach { if (Test-Path -LiteralPath $script:PlugFile) { Remove-Item -LiteralPath $script:PlugFile -Force } }
    It 'is a finding when a standard user can create the missing file, one per folder' {
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Writable $script:Plug)
        $f.Count | Should -Be 1
        $f[0].Title | Should -BeLike 'Export forwarder names by full path a DLL a standard user can create*'
        Get-Tok $f[0] 'target' | Should -Be $script:PlugFile
        Get-Tok $f[0] 'file' | Should -Be 'missing'
        Get-Tok $f[0] 'item' | Should -Be 'file'
        $f[0].Description | Should -Match 'a path in an export forwarder as the file to load is not documented'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Subject | Should -Be "$(Join-Path $script:App 'core.dll')|$("$($script:Plug)\plugmod.dll".ToLowerInvariant())"
        # The second folder takes nothing; both folders writable are two findings.
        (Get-Fwd @(Invoke-Fwd -Path $script:App -Writable $script:Plug, $script:Two)).Count | Should -Be 2
    }
    It 'gives nothing for a file that is there in a folder that takes new files, when the file cannot be replaced' {
        New-FwdPe -Path $script:PlugFile -Exports @((Code 'Use1'))
        . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')
        $acl = @{ $script:Plug = @((Ace 'S-1-5-32-545' 0x2)); $script:PlugFile = @((Ace 'S-1-5-32-545' 0x1200A9)) }
        $r = @(Invoke-Fwd -Path $script:App -Aces $acl)
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r).Count | Should -Be 0
        # Write access to the file itself is a finding.
        $acl[$script:PlugFile] = @((Ace 'S-1-5-32-545' 0x2))
        $f = Get-Fwd @(Invoke-Fwd -Path $script:App -Aces $acl)
        $f.Count | Should -Be 1
        Get-Tok $f[0] 'file' | Should -Be 'replaceable'
        $f[0].Title | Should -BeLike 'Export forwarder names by full path a DLL a standard user can replace*'
    }
    It 'gives nothing when the folder is protected' {
        @(Invoke-Fwd -Path $script:App).Count | Should -Be 0
    }
    It 'names it in the not-evaluated record when its permissions were not read' {
        $r = @(Invoke-Fwd -Path $script:App -Unread $script:Plug)
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'by full path'
    }
    It 'does not look at a folder on a share, nor off Windows' {
        $r = @(Invoke-Fwd -Path $script:App -Bar 'network' -Risk @{ 'plugmod.dll' = 'missing' })
        @($script:Asked).Count | Should -Be 0
        (Get-Fwd $r).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'not read: network'
        $r = @(Invoke-Fwd -Path $script:App -Off -Risk @{ 'plugmod.dll' = 'missing' })
        @($script:Asked).Count | Should -Be 0
        (Get-Open $r)[0].Evidence | Should -Match 'not a Windows host'
    }
}

Describe 'A healthy installation' {
    BeforeAll {
        # Forwards to a KnownDLL, an API set, a System32 module, a module the application ships, the
        # DLL itself and a module the DLL imports; a SYSTEM service runs the program.
        $script:Ok = New-FixDir 'healthy'
        New-FwdPe -Path (Join-Path $script:Ok 'shipped.dll') -Exports @((Code 'X'))
        New-FwdPe -Path (Join-Path $script:Ok 'core.dll') -Imports @((Imp 'dep.dll' @('D'))) -Exports @(
            (Fwd 'A' 'KERNEL32.Sleep'), (Fwd 'B' 'api-ms-win-core-synch-l1-2-0.WaitOnAddress'), (Fwd 'C' 'ucrtbase.malloc'),
            (Fwd 'D' 'shipped.X'), (Fwd 'E' 'core.Code1'), (Fwd 'F' 'dep.D'), (Code 'Code1'))
        New-FwdPe -Path (Join-Path $script:Ok 'dep.dll') -Exports @((Code 'D'))
        New-FwdPe -Path (Join-Path $script:Ok 'acme.exe') -Imports @((Imp 'core.dll' @('A', 'B', 'C', 'D', 'E', 'F')))
        $script:Exe = Join-Path $script:Ok 'acme.exe'
    }
    It 'gives nothing' {
        @(Invoke-Fwd -Path $script:Ok -Service $script:Exe -Sys 'ucrtbase.dll').Count | Should -Be 0
    }
    It 'stays so with the permissions Windows gives <_>' -ForEach @('C:\', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\Windows', 'C:\Windows\System32') {
        . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')
        $r = @(Invoke-Fwd -Path $script:Ok -Service $script:Exe -Sys 'ucrtbase.dll' -Aces @{ $script:Ok = $script:StockAcl[$_] })
        @($r | Where-Object Severity -ne 'INFO').Count | Should -Be 0
        (Get-Open $r).Count | Should -Be 0
        @($script:Asked).Count | Should -BeGreaterThan 0
        # The same model with one more right is a finding, so the evaluator was asked.
        $w = @(Invoke-Fwd -Path $script:Ok -Service $script:Exe -Sys 'ucrtbase.dll' -Aces @{ $script:Ok = @((Ace 'S-1-5-32-545' 0x2)) })
        (Get-Fwd $w).Count | Should -Be 1
        (Get-Fwd $w)[0].Evidence | Should -Match 'forwards-to=ucrtbase\.dll'
    }
}

Describe 'Files and forwards that are left out' {
    It 'leaves out a <Why>' -ForEach @(
        @{ Why = 'file named like an API set'; Name = 'ext-ms-win-acme-l1-1-0.dll' }
        @{ Why = 'UCRT redistributable file'; Name = 'api-ms-win-crt-runtime-l1-1-0.dll' }
        @{ Why = 'C runtime file'; Name = 'vcruntime140_1.dll' }
        @{ Why = '.NET or SDK file'; Name = 'Microsoft.Acme.Native.dll' }
    ) {
        $d = New-FixDir ("skip-" + ($Name -replace '[^a-z0-9]', ''))
        New-FwdPe -Path (Join-Path $d $Name) -Exports @((Fwd 'Use1' 'missingmod.Use1'))
        New-FwdPe -Path (Join-Path $d 'acme.exe') -Imports @((Imp $Name @('Use1')))
        @(Invoke-Fwd -Path $d).Count | Should -Be 0
        # The same file under an ordinary name is judged.
        $d2 = New-FixDir ("keep-" + ($Name -replace '[^a-z0-9]', ''))
        New-FwdPe -Path (Join-Path $d2 'acmecore.dll') -Exports @((Fwd 'Use1' 'missingmod.Use1'))
        New-FwdPe -Path (Join-Path $d2 'acme.exe') -Imports @((Imp 'acmecore.dll' @('Use1')))
        (Get-Fwd @(Invoke-Fwd -Path $d2)).Count | Should -Be 1
    }
    It 'leaves out <Why>' -ForEach @(
        @{ Why = 'a forward to the DLL itself'; Target = 'core' }
        @{ Why = 'a module shipped beside the DLL'; Target = 'shipped' }
        @{ Why = 'a KnownDLL'; Target = 'kernel32' }
        @{ Why = 'an API set'; Target = 'api-ms-win-core-file-l1-1-0' }
    ) {
        $d = New-App ("leave-" + ($Target -replace '[^a-z0-9]', ''))  -Target $Target
        New-FwdPe -Path (Join-Path $d 'shipped.dll') -Exports @((Code 'Use1'), (Code 'Spare'))
        @(Invoke-Fwd -Path $d -Writable $d).Count | Should -Be 0
    }
    It 'leaves out the forwarders of a kernel-mode image, one by full path too' {
        $d = New-FixDir 'kernel-image'
        $k = Join-Path $d 'acmekd.dll'
        New-FwdPe -Path $k -Exports @((Fwd 'KeUse' 'C:\Acme\drv\helper.KeUse')) -Imports @((Imp 'ntoskrnl.exe' @('KeBugCheck')))
        (Get-Fwd @(Invoke-Fwd -Path $d -Risk @{ 'helper.dll' = 'replaceable' })).Count | Should -Be 1
        # Subsystem 1 (native) with an import of ntoskrnl.exe: a kernel-mode image.
        $b = [IO.File]::ReadAllBytes($k); $b[0x98 + 68] = 1; $b[0x98 + 69] = 0; [IO.File]::WriteAllBytes($k, $b)
        @(Invoke-Fwd -Path $d -Risk @{ 'helper.dll' = 'replaceable' }).Count | Should -Be 0
    }
    It 'leaves a module the forwarding DLL imports itself to the import checks' {
        $d = New-App 'imported' -CoreImports @((Imp 'missingmod.dll' @('Other')))
        @(Invoke-Fwd -Path $d -Writable $d).Count | Should -Be 0
        $d2 = New-App 'not-imported'
        (Get-Fwd @(Invoke-Fwd -Path $d2 -Writable $d2)).Count | Should -Be 1
    }
}

Describe 'One finding per forwarding DLL and module' {
    It 'groups forwarders by the module and keeps two modules apart' {
        $d = New-App 'two' -More @((Fwd 'Other' 'secondmod.Other'))
        $f = Get-Fwd @(Invoke-Fwd -Path $d)
        $f.Count | Should -Be 2
        @($f.Subject | Select-Object -Unique).Count | Should -Be 2
        @($f | Where-Object { (Get-Tok $_ 'forwards-to') -eq 'missingmod.dll' }).Count | Should -Be 1
        @($f | Where-Object { (Get-Tok $_ 'forwards-to') -eq 'secondmod.dll' })[0].Severity | Should -Be 'INFO'
    }
    It 'maps both rule IDs' {
        foreach ($id in 'dllsearch.forwarder-phantom', 'dllsearch.forwarder-not-evaluated') {
            @(InModuleScope TCPK -Parameters @{ id = $id } { param($id) Get-TcpkAttackTechnique -RuleId $id }).Count | Should -BeGreaterThan 0
        }
    }
    It 'is run by the audit' {
        $text = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1'))
        $text | Should -Match "_RunCheck 'Test-TcpkExportForwarders'"
    }
}
