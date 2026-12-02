#requires -Version 5.1
# Test-TcpkInstallerPlanting wired to the shared DLL plantability resolver.
#
# The check is Windows-gated (Assert-TcpkWindows) and the resolver's live facts (KnownDlls, the
# System32 probe, directory ACLs) cannot be observed on a non-Windows host, so every case drives
# them by mocking the live-OS gates (Test-TcpkIsWindows and Test-TcpkDllResolveOnWindows) and the
# readers behind the resolver inside the module. Installer PEs are byte-built and not runnable.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # PE builder copied from DllPlantNative.Tests.ps1 (itself from DllResolve / PeImportContract).
    function New-TestPe {
        param(
            [Parameter(Mandatory)][string]$Path,
            [bool]$Is64 = $true,
            [int]$Subsystem = 2,
            [object[]]$Imports = @(),
            [object[]]$DelayImports = @(),
            $LoadConfigSize = $null,
            [int]$DependentLoadFlags = 0
        )
        $secRva = 0x1000; $secRaw = 0x400; $secSize = 0x3000
        $lcRel = 0x1800; $rsRel = 0x2000
        $buf = New-Object byte[] ($secRaw + $secSize)

        function W16([int]$o, [int]$v)  { $b = [BitConverter]::GetBytes([uint16]$v); [Array]::Copy($b, 0, $buf, $o, 2) }
        function W32([int]$o, [long]$v) { $b = [BitConverter]::GetBytes([uint32]$v); [Array]::Copy($b, 0, $buf, $o, 4) }
        function WStr([int]$o, [string]$s) { $b = [Text.Encoding]::ASCII.GetBytes($s); [Array]::Copy($b, 0, $buf, $o, $b.Length) }

        $buf[0] = 0x4D; $buf[1] = 0x5A
        W32 0x3C 0x80
        $buf[0x80] = 0x50; $buf[0x81] = 0x45
        $coff = 0x84
        $optSize = 0xE0; $machine = 0x14C; $chars = 0x102
        if ($Is64) { $optSize = 0xF0; $machine = 0x8664; $chars = 0x22 }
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
        W16 ($opt + 68) $Subsystem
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

        $stride = 4
        if ($Is64) { $stride = 8 }
        $impCount = @($Imports).Count
        $dlyCount = @($DelayImports).Count
        $impOff = 0
        $dlyOff = ($impCount + 1) * 20
        $cur = $dlyOff + ($dlyCount + 1) * 32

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
            while ($cur % 8) { $cur++ }
            $arrays = @()
            foreach ($pass in 1, 2) {
                $arrOff = $cur
                foreach ($t in $thunks) {
                    $f = $secRaw + $cur
                    W32 $f $t.Rva
                    $cur = $cur + $stride
                }
                $cur = $cur + $stride
                $arrays += ($secRva + $arrOff)
            }
            Set-Variable -Name cur -Value $cur -Scope 1
            return @{ NameRva = ($secRva + $nameOff); IntRva = $arrays[0]; IatRva = $arrays[1] }
        }

        $i = 0
        foreach ($e in @($Imports)) {
            $t = Add-Table $e
            $d = $secRaw + $impOff + ($i * 20)
            W32 $d $t.IntRva
            W32 ($d + 12) $t.NameRva
            W32 ($d + 16) $t.IatRva
            $i++
        }
        if ($impCount) { W32 ($dd + 8) ($secRva + $impOff); W32 ($dd + 12) (($impCount + 1) * 20) }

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
        if ($cur -gt $lcRel) { throw 'New-TestPe: import tables overflow the load config area' }

        if ($null -ne $LoadConfigSize) {
            $lcFile = $secRaw + $lcRel
            W32 $lcFile ([long]$LoadConfigSize)
            $dlf = 0x36
            if ($Is64) { $dlf = 0x4E }
            W16 ($lcFile + $dlf) $DependentLoadFlags
            W32 ($dd + 80) ($secRva + $lcRel)
            W32 ($dd + 84) ([long]$LoadConfigSize)
        }

        [IO.File]::WriteAllBytes($Path, $buf)
    }
    function Imp([string]$Dll, [string[]]$Names = @('F')) { return @{ Dll = $Dll; Names = $Names } }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-installer-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    # Runs the installer check inside the module against $ExePath with the live-OS readers mocked.
    #   -Win    drive the Windows branches (always $true here, since the check is Windows-gated)
    #   -Sys    names present in the scan host system directory
    #   -Live   names in the live \KnownDlls directory
    #   -Grants Get-TcpkPlantGrants result; $null makes the ACL read throw
    function Invoke-Installer {
        param(
            [Parameter(Mandatory)][string]$ExePath,
            [bool]$Win = $true,
            [string[]]$Sys = @(),
            [string[]]$Live = @(),
            $Grants = $null
        )
        InModuleScope TCPK -Parameters @{ p = $ExePath; win = $Win; sys = $Sys; live = $Live; grants = $Grants } {
            param($p, $win, $sys, $live, $grants)
            $script:TT_Win = $win; $script:TT_Sys = @($sys); $script:TT_Live = @($live); $script:TT_Grants = $grants
            Mock Test-TcpkIsWindows { $true }
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants { if ($null -eq $script:TT_Grants) { throw 'ACL read failed' }; $script:TT_Grants }
            Mock Test-TcpkDllInSystemDirs { if (-not $script:TT_Win) { return $null }; return ($script:TT_Sys -contains $Stem) }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@($script:TT_Live) }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            $out = New-Object 'System.Collections.Generic.List[object]'
            foreach ($f in @(Test-TcpkInstallerPlanting -Path $p)) { if ($f) { $out.Add($f) } }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            $out.ToArray()
        }
    }

    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:GrantNone  = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }

    # Writes <exe>.manifest beside a byte-built installer. The byte-built PE has no resource
    # section, so Get-TcpkPeExecutionLevel falls back to this sidecar, which is read for real.
    function Set-Manifest {
        param([string]$Exe, [string]$Level, [switch]$Commented, [string]$Prefix = '', [string]$Quote = '"')
        $decl = "<${Prefix}requestedExecutionLevel level=$Quote$Level$Quote uiAccess=${Quote}false$Quote/>"
        if ($Commented) { $decl = "<!-- $decl -->" }
        $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`r`n" +
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">' + "`r`n" +
            '  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>' +
            $decl + '</requestedPrivileges></security></trustInfo>' + "`r`n" + '</assembly>'
        [IO.File]::WriteAllText("$Exe.manifest", $xml)
    }
    function Get-Level([string]$Exe) {
        InModuleScope TCPK -Parameters @{ p = $Exe } { param($p) Get-TcpkPeExecutionLevel -Path $p }
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Test-TcpkInstallerPlanting resolver wiring' {
    # Severity follows what the installer manifest declares, not which kind of plantable name it
    # is. Without an elevation request the planted DLL runs as the user, so MEDIUM.
    It 'flags a phantom import as installer.plantable-import MEDIUM when no elevation is requested' {
        $d = New-FixDir 'phantom'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        $r = @(Invoke-Installer -ExePath $exe -Sys @() -Grants $script:GrantNone)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'ghostinst.dll'
        $f[0].Evidence | Should -Match 'execution-level=none'
        @($r | Where-Object RuleId -eq 'installer.searchorder-import').Count | Should -Be 0
    }

    It 'flags a phantom import HIGH when the installer manifest requests requireAdministrator' {
        $d = New-FixDir 'phantom-admin'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        Set-Manifest -Exe $exe -Level 'requireAdministrator'
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantNone)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'execution-level=requireAdministrator'
        $f[0].Description | Should -Match 'Administrator rights'
    }

    # The disclosed case this check exists for: dwmapi.dll is a System32 name, so it takes the
    # searchorder path, and an elevating installer makes it HIGH exactly like a phantom name.
    It 'flags the dwmapi.dll case HIGH when the installer manifest requests elevation' {
        $d = New-FixDir 'dwmapi-admin'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'dwmapi.dll'))
        Set-Manifest -Exe $exe -Level 'requireAdministrator'
        $r = @(Invoke-Installer -ExePath $exe -Sys @('dwmapi.dll') -Grants $script:GrantNone)
        $f = @($r | Where-Object RuleId -eq 'installer.searchorder-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
    }

    It 'treats highestAvailable as an elevation request (HIGH)' {
        $d = New-FixDir 'phantom-highest'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        Set-Manifest -Exe $exe -Level 'highestAvailable'
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantNone)
        @($r | Where-Object RuleId -eq 'installer.plantable-import')[0].Severity | Should -Be 'HIGH'
    }

    It 'keeps MEDIUM for an explicit asInvoker manifest' {
        $d = New-FixDir 'phantom-invoker'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        Set-Manifest -Exe $exe -Level 'asInvoker'
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantNone)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'execution-level=asInvoker'
    }

    It 'ignores a commented-out elevation request (MEDIUM)' {
        $d = New-FixDir 'phantom-commented'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        Set-Manifest -Exe $exe -Level 'requireAdministrator' -Commented
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantNone)
        @($r | Where-Object RuleId -eq 'installer.plantable-import')[0].Severity | Should -Be 'MEDIUM'
    }

    It 'flags a non-KnownDLL System32 import as installer.searchorder-import MEDIUM' {
        $d = New-FixDir 'sysname'
        $exe = Join-Path $d 'app-installer.exe'
        New-TestPe -Path $exe -Imports @((Imp 'dwmapi.dll'))
        $r = @(Invoke-Installer -ExePath $exe -Sys @('dwmapi.dll') -Grants $script:GrantNone)
        $f = @($r | Where-Object RuleId -eq 'installer.searchorder-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'dwmapi.dll'
        @($r | Where-Object RuleId -eq 'installer.plantable-import').Count | Should -Be 0
    }

    It 'does not flag a KnownDLL import, and records coverage instead' {
        $d = New-FixDir 'knowndll'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'kernel32.dll'))
        $r = @(Invoke-Installer -ExePath $exe -Live @('kernel32.dll') -Grants $script:GrantUsers)
        @($r | Where-Object { $_.RuleId -like 'installer.plantable-import' -or $_.RuleId -eq 'installer.searchorder-import' }).Count | Should -Be 0
        @($r | Where-Object RuleId -eq 'installer.imports-resolved').Count | Should -Be 1
    }

    It 'does not flag an API set contract import' {
        $d = New-FixDir 'apiset'
        $exe = Join-Path $d 'installer.exe'
        New-TestPe -Path $exe -Imports @((Imp 'api-ms-win-core-synch-l1-2-0.dll'))
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        @($r | Where-Object { $_.RuleId -eq 'installer.plantable-import' -or $_.RuleId -eq 'installer.searchorder-import' }).Count | Should -Be 0
    }

    It 'does not flag a DLL shipped beside the installer (bundled-beside)' {
        $d = New-FixDir 'beside'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'helper.dll'))
        Set-Content -LiteralPath (Join-Path $d 'helper.dll') -Value 'x'
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        @($r | Where-Object { $_.RuleId -eq 'installer.plantable-import' -or $_.RuleId -eq 'installer.searchorder-import' }).Count | Should -Be 0
    }

    It 'caps a phantom import at LOW when the installer sets DependentLoadFlags 0x800' {
        $d = New-FixDir 'dls32'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll')) -LoadConfigSize 0x70 -DependentLoadFlags 0x800
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match 'dependent-load-flags=0x800'
    }

    It 'keeps the 0x800 cap at LOW even when the installer requests elevation' {
        $d = New-FixDir 'dls32-admin'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll')) -LoadConfigSize 0x70 -DependentLoadFlags 0x800
        Set-Manifest -Exe $exe -Level 'requireAdministrator'
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        @($r | Where-Object RuleId -eq 'installer.plantable-import')[0].Severity | Should -Be 'LOW'
    }

    # DependentLoadFlags governs an importer's static imports only. A delay import of the same
    # installer still walks the default search order, so it is not capped.
    It 'does not cap a delay import under DependentLoadFlags 0x800' {
        $d = New-FixDir 'dls32-delay'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -DelayImports @((Imp 'ghostdelay.dll')) -LoadConfigSize 0x70 -DependentLoadFlags 0x800
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Not -Match 'dependent-load-flags=0x800'
    }

    It 'caps only the static name when a capped static and an uncapped delay import are both plantable' {
        $d = New-FixDir 'dls32-mixed'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghoststatic.dll')) -DelayImports @((Imp 'ghostdelay.dll')) -LoadConfigSize 0x70 -DependentLoadFlags 0x800
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantUsers)
        $f = @($r | Where-Object RuleId -eq 'installer.plantable-import')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'ghoststatic.dll: these are capped; the others are not'
        $f[0].Evidence | Should -Match 'ghostdelay.dll'
    }

    It 'returns nothing when not on Windows (the check is gated)' {
        $d = New-FixDir 'nowin'
        $exe = Join-Path $d 'setup.exe'
        New-TestPe -Path $exe -Imports @((Imp 'ghostinst.dll'))
        $r = @(InModuleScope TCPK -Parameters @{ p = $exe } {
            param($p)
            Mock Test-TcpkIsWindows { $false }
            @(Test-TcpkInstallerPlanting -Path $p)
        })
        $r.Count | Should -Be 0
    }
}

Describe 'Get-TcpkPeExecutionLevel' {
    BeforeAll {
        $script:LvlDir = New-FixDir 'levels'
        $script:LvlExe = Join-Path $script:LvlDir 'setup.exe'
        New-TestPe -Path $script:LvlExe -Imports @((Imp 'kernel32.dll'))
    }
    AfterEach {
        $side = "$script:LvlExe.manifest"
        if (Test-Path -LiteralPath $side) { Remove-Item -LiteralPath $side -Force }
    }

    It 'returns empty for an empty path' {
        InModuleScope TCPK { Get-TcpkPeExecutionLevel -Path '' } | Should -Be ''
    }
    It 'returns empty for a missing file' {
        Get-Level (Join-Path $script:LvlDir 'nope.exe') | Should -Be ''
    }
    It 'returns empty when there is no manifest' {
        Get-Level $script:LvlExe | Should -Be ''
    }
    It 'reads <level> from a sidecar manifest' -ForEach @(
        @{ level = 'requireAdministrator' }
        @{ level = 'highestAvailable' }
        @{ level = 'asInvoker' }
    ) {
        Set-Manifest -Exe $script:LvlExe -Level $level
        Get-Level $script:LvlExe | Should -Be $level
    }
    It 'normalises the case of the declared value' {
        Set-Manifest -Exe $script:LvlExe -Level 'REQUIREADMINISTRATOR'
        Get-Level $script:LvlExe | Should -Be 'requireAdministrator'
    }
    It 'reads a namespace-prefixed element with single-quoted attributes' {
        Set-Manifest -Exe $script:LvlExe -Level 'requireAdministrator' -Prefix 'ms_asmv2:' -Quote "'"
        Get-Level $script:LvlExe | Should -Be 'requireAdministrator'
    }
    It 'ignores a declaration inside an XML comment' {
        Set-Manifest -Exe $script:LvlExe -Level 'requireAdministrator' -Commented
        Get-Level $script:LvlExe | Should -Be ''
    }
    It 'returns empty for an unknown level value' {
        Set-Manifest -Exe $script:LvlExe -Level 'sometimes'
        Get-Level $script:LvlExe | Should -Be ''
    }
}
