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
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadSitePe.ps1')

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
    #   -Protected  directories that count as installed and closed to a standard user
    #   -Identity   leaf name -> text of the process manifest embedded in that program
    #   -Detection  EnableInstallerDetection: a value, 'unset' or 'denied'
    #   -SlowMark   milliseconds it takes to look for the mark of a framework
    #   -Throws     judging the LoadLibrary names fails
    function Invoke-Installer {
        param(
            [Parameter(Mandatory)][string]$ExePath,
            [bool]$Win = $true,
            [string[]]$Sys = @(),
            [string[]]$Live = @(),
            $Grants = $null, [string[]]$Protected = @(), [hashtable]$Identity = @{}, $Detection = 'unset', [hashtable]$More = @{}, [switch]$Expired, [int]$SlowMark = 0, [switch]$Throws
        )
        InModuleScope TCPK -Parameters @{ p = $ExePath; win = $Win; sys = $Sys; live = $Live; grants = $Grants; x = @{ Closed = $Protected; Id = $Identity; Det = $Detection; More = $More; Expired = [bool]$Expired; Slow = $SlowMark; Throws = [bool]$Throws } } {
            param($p, $win, $sys, $live, $grants, $x)
            $script:TT_X = $x
            if ($x.Closed.Count) { Mock Test-TcpkInstallerInProtectedDir { $script:TT_X.Closed -contains $Dir } }
            if ($x.Id.Count) { Mock Get-TcpkPeManifestXml { $t = $script:TT_X.Id[[IO.Path]::GetFileName($Path)]; if ($t) { [pscustomobject]@{ Text = $t; Id = 1 } } } }
            if ($x.Expired) { Mock Test-TcpkCheckBudgetExpired { $true } }
            if ($x.Slow) { Mock Get-TcpkInstallerMarker { Start-Sleep -Milliseconds $script:TT_X.Slow; '' } }
            if ($x.Throws) { Mock Get-TcpkRuntimeLoadOwnNames { throw 'no names' } }
            Mock Get-TcpkRegValueRaw {
                $v = $script:TT_X.Det
                if ($Name -ne 'EnableInstallerDetection') { $v = 'unset' }
                [pscustomobject]@{ Ok = ("$v" -ne 'denied'); KeyExists = $true; Found = ("$v" -notin 'unset', 'denied'); Key = $Key; Name = $Name; View = $View; Kind = 'DWord'; Value = $v; Error = '' }
            }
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
            $more = $x.More
            foreach ($f in @(Test-TcpkInstallerPlanting -Path $p @more)) { if ($f) { $out.Add($f) } }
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

Describe 'Names a setup program passes to LoadLibrary' {
    BeforeAll {
        function New-Setup([string]$Dir, [object[]]$Calls = @(), [string[]]$Strings = @(), [string]$Name = 'setup.exe', [switch]$X86, [object[]]$Imports = @(), [string]$SectionName = '.rdata') {
            $f = Join-Path (New-FixDir $Dir) $Name
            New-LoadSitePe -Path $f -Calls $Calls -Strings $Strings -X86:$X86 -Imports $Imports -SectionName $SectionName
            return $f
        }
        function Get-Dyn($R) { return @($R | Where-Object RuleId -eq 'installer.dynamic-load-name') }
        $script:Kn = @('kernel32.dll')
        $script:Inno = '<assembly><assemblyIdentity type="win32" name="JR.Inno.Setup" version="1.0.0.0"/></assembly>'
        $script:Nsis = "<assembly><assemblyIdentity version='1.0.0.0' processorArchitecture='*' name='Nullsoft.NSIS.exehead' type='win32'/></assembly>"
    }

    It 'are one finding, MEDIUM without elevation' {
        $exe = New-Setup 'dyn' @((Site 'ghost.dll'), (Site 'version.dll' 'LoadLibraryA'), (Site 'plug.dll' 'LoadLibraryExW' 0x1000))
        $r = @(Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone)
        $r.Count | Should -Be 1
        $f = (Get-Dyn $r)[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'missing=ghost\.dll,plug\.dll; system-resident=version\.dll; call=LoadLibraryW at rva 0x[0-9A-F]+; execution-level=none'
        $f.Evidence | Should -Not -Match 'uac-installer-detection|installer-framework|setdefaultdlldirectories'
    }
    It 'are HIGH when the manifest asks for elevation' {
        $exe = New-Setup 'dyn-admin' @((Site 'version.dll'))
        Set-Manifest -Exe $exe -Level 'requireAdministrator'
        $f = (Get-Dyn (Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone))[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Description | Should -Match 'Administrator rights'
    }
    It 'are LOW when the image names SetDefaultDllDirectories' {
        $exe = New-Setup 'dyn-dd' @((Site 'version.dll')) -Strings 'SetDefaultDllDirectories', 'KERNEL32'
        Set-Manifest -Exe $exe -Level 'requireAdministrator'
        $f = (Get-Dyn (Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone))[0]
        $f.Severity | Should -Be 'LOW'
        $f.Evidence | Should -Match 'setdefaultdlldirectories=present'
    }
    It 'are not a finding when <Why>' -ForEach @(
        @{ Why = 'the call keeps to System32'; Call = @('version.dll', 'LoadLibraryExW', 0x800) }
        @{ Why = 'the file is mapped as data'; Call = @('version.dll', 'LoadLibraryExW', 0x2) }
        @{ Why = 'the name has a path'; Call = @('C:\Windows\System32\version.dll', 'LoadLibraryW', 0) }
        @{ Why = 'every process has the DLL'; Call = @('ntdll.dll', 'LoadLibraryW', 0) }
        @{ Why = 'the DLL lies beside the installer'; Call = @('helper.dll', 'LoadLibraryW', 0) }
    ) {
        $exe = New-Setup 'dyn-no' @((Site $Call[0] $Call[1] $Call[2]))
        [IO.File]::WriteAllText((Join-Path (Split-Path $exe -Parent) 'helper.dll'), 'x')
        $r = @(Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll', 'ntdll.dll' -Grants $script:GrantNone)
        @($r.RuleId) | Should -Be @('installer.imports-resolved')
    }
    It 'are recorded as not judged when the flags were not read, outside a protected directory' {
        $exe = New-Setup 'dyn-flags' @((Site 'version.dll' 'LoadLibraryExW' -1))
        $r = @(Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone)
        @($r.RuleId) | Should -Be @('installer.imports-resolved', 'installer.not-evaluated')
        $r[1].Evidence | Should -Match 'setup\.exe for version\.dll: the flags were not read'
        $r = @(Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone -Protected (Split-Path $exe -Parent))
        @($r.RuleId) | Should -Be @('installer.imports-resolved')
    }
    It 'are not repeated for a name of the import table' {
        $exe = New-Setup 'dyn-both' @((Site 'dwmapi.dll')) -Imports @(@{ Dll = 'dwmapi.dll'; Names = @('F') })
        $r = @(Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'dwmapi.dll' -Grants $script:GrantNone)
        @($r.RuleId) | Should -Be @('installer.searchorder-import')
    }
    It 'are not taken from text that no call uses' {
        $exe = New-Setup 'dyn-text' -Strings 'ghost.dll'
        @((Invoke-Installer -ExePath $exe -Live $script:Kn -Grants $script:GrantNone).RuleId) | Should -Be @('installer.imports-resolved')
    }

    It 'are read from a program without a setup name by the mark of <Want>' -ForEach @(@{ Want = 'inno-setup' }, @{ Want = 'nsis' }, @{ Want = 'wix-burn' }) {
        $sec = '.rdata'
        $id = @{ 'other.exe' = '<assembly><assemblyIdentity name="Acme.Tool"/><!-- <assemblyIdentity name="JR.Inno.Setup"/> --></assembly>' }
        if ($Want -eq 'wix-burn') { $sec = '.wixburn' } else { $id['Product-1.2.3.exe'] = @{ 'inno-setup' = $script:Inno; 'nsis' = $script:Nsis }[$Want] }
        $exe = New-Setup "mark-$Want" @((Site 'version.dll')) -Name 'Product-1.2.3.exe' -SectionName $sec
        $null = New-Setup "mark-$Want" @((Site 'version.dll')) -Name 'other.exe'
        $r = @(Invoke-Installer -ExePath (Split-Path $exe -Parent) -Live $script:Kn -Sys 'version.dll' -Grants $script:GrantNone -Identity $id)
        $r.Count | Should -Be 1
        $r[0].File | Should -Be $exe
        $r[0].Evidence | Should -Match "installer-framework=$Want"
    }
    It 'are not read from an uninstaller, which has the same mark: <Name>' -ForEach @(
        @{ Name = 'unins000.exe' }, @{ Name = 'uninst.exe' }, @{ Name = 'Uninstall Acme.exe' }, @{ Name = 'acme-uninstaller.exe' }
    ) {
        $exe = New-Setup ('un-' + ($Name -replace '\W', '')) @((Site 'version.dll')) -Name $Name -Imports @(@{ Dll = 'dwmapi.dll'; Names = @('F') })
        $id = @{ $Name = $script:Inno }
        @(Invoke-Installer -ExePath (Split-Path $exe -Parent) -Live $script:Kn -Sys 'version.dll', 'dwmapi.dll' -Grants $script:GrantNone -Identity $id | Where-Object { $_ }).Count | Should -Be 0
        (Get-Dyn (Invoke-Installer -ExePath $exe -Live $script:Kn -Sys 'version.dll', 'dwmapi.dll' -Grants $script:GrantNone -Identity $id)).Count | Should -Be 1
    }
}

Describe 'Setup programs in a directory' {
    It '<Name> is looked at by its name: <Want>' -ForEach @(
        @{ Name = 'setup.exe'; Want = $true }, @{ Name = 'Acme Setup 1.2.3.exe'; Want = $true }, @{ Name = 'acme-installer.exe'; Want = $true }
        @{ Name = 'acme.exe'; Want = $false }, @{ Name = 'reinstalled.exe'; Want = $false }
    ) {
        $at = New-FixDir ('name-' + ($Name -replace '\W', ''))
        New-LoadSitePe -Path (Join-Path $at $Name)
        @(Invoke-Installer -ExePath $at -Live 'kernel32.dll' -Grants $script:GrantNone).Count | Should -Be ([int]$Want)
    }
}

Describe 'A setup or update program in its installation' {
    It 'is one INFO record when a standard user cannot add files beside it' {
        $at = New-FixDir 'installed'
        New-LoadSitePe -Path (Join-Path $at 'updater.exe') -Calls @((Site 'ghost.dll')) -Imports @(@{ Dll = 'dwmapi.dll'; Names = @('F') }, @{ Dll = 'gone.dll'; Names = @('F') })
        Set-Manifest -Exe (Join-Path $at 'updater.exe') -Level 'requireAdministrator'
        $r = @(Invoke-Installer -ExePath $at -Live 'kernel32.dll' -Sys 'dwmapi.dll' -Grants $script:GrantNone -Protected $at)
        @($r.RuleId) | Should -Be @('installer.protected-location')
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Evidence | Should -Match 'updater\.exe; dir-writable=false'
        $open = @(Invoke-Installer -ExePath $at -Live 'kernel32.dll' -Sys 'dwmapi.dll' -Grants $script:GrantNone)
        @($open | Where-Object Severity -eq 'HIGH').Count | Should -Be 3
    }
    It '<Dir> writable=<W> read=<E> is protected: <Want>' -ForEach @(
        @{ Dir = 'C:\Program Files\Acme'; W = $false; E = $true; Want = $true }
        @{ Dir = 'C:\Program Files (x86)\Acme\bin'; W = $false; E = $true; Want = $true }
        @{ Dir = 'C:\Windows\Installer'; W = $false; E = $true; Want = $true }
        @{ Dir = 'C:\Program Files\Acme'; W = $true; E = $true; Want = $false }
        @{ Dir = 'C:\Program Files\Acme'; W = $false; E = $false; Want = $false }
        @{ Dir = 'C:\Windows\Temp'; W = $true; E = $true; Want = $false }
        @{ Dir = 'C:\Users\me\Downloads'; W = $false; E = $true; Want = $false }
        @{ Dir = 'C:\Program Files Acme'; W = $false; E = $true; Want = $false }
    ) {
        InModuleScope TCPK -Parameters @{ o = @{ Dir = $Dir; W = $W; E = $E } } {
            param($o)
            $script:TT_O = $o
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } } }
            Mock Get-TcpkDllLoadDirWritable { [pscustomobject]@{ Writable = $script:TT_O.W; By = ''; Evaluated = $script:TT_O.E; Why = '' } }
            Test-TcpkInstallerInProtectedDir -Dir $o.Dir
        } | Should -Be $Want
    }
}

Describe 'UAC installer detection' {
    It 'is shown as <Want> and does not change the severity' -ForEach @(
        @{ Value = 1; Want = 'uac-installer-detection=1(elevation-likely)' }, @{ Value = 0; Want = 'uac-installer-detection=0' }
        @{ Value = 'unset'; Want = 'uac-installer-detection=not-set' }, @{ Value = 'denied'; Want = 'uac-installer-detection=not-read' }
    ) {
        $exe = Join-Path (New-FixDir 'uac') 'setup.exe'
        New-LoadSitePe -Path $exe -X86 -Calls @((Site 'ghost.dll')) -Imports @(@{ Dll = 'gone.dll'; Names = @('F') })
        $r = @(Invoke-Installer -ExePath $exe -Live 'kernel32.dll' -Grants $script:GrantNone -Detection $Value)
        $r.Count | Should -Be 2
        foreach ($f in $r) {
            $f.Severity | Should -Be 'MEDIUM'
            ($f.Evidence -split '; ') | Should -Contain $Want
        }
    }
    It 'is left out for <Why>' -ForEach @(@{ Why = 'a 64-bit program'; X86 = $false; Level = '' }, @{ Why = 'a declared level'; X86 = $true; Level = 'asInvoker' }) {
        $exe = Join-Path (New-FixDir "uac-no-$X86") 'setup.exe'
        New-LoadSitePe -Path $exe -X86:$X86 -Calls @((Site 'ghost.dll'))
        if ($Level) { Set-Manifest -Exe $exe -Level $Level }
        (Invoke-Installer -ExePath $exe -Live 'kernel32.dll' -Grants $script:GrantNone -Detection 1)[0].Evidence | Should -Not -Match 'uac-installer-detection'
    }
}

Describe 'Setup programs that were not looked at' {
    BeforeAll {
        $script:Many = New-FixDir 'cover'
        foreach ($n in 'setup1.exe', 'setup2.exe', 'setup3.exe') { New-LoadSitePe -Path (Join-Path $script:Many $n) }
    }
    It 'are counted when -MaxFiles cuts the list' {
        $r = @(Invoke-Installer -ExePath $script:Many -Live 'kernel32.dll' -Grants $script:GrantNone -More @{ MaxFiles = 2 })
        $f = @($r | Where-Object RuleId -eq 'installer.not-evaluated')[0]
        $f.Confidence | Should -Be 'Skipped'
        $f.Severity | Should -Be 'INFO'
        $f.Evidence | Should -Match '1 more setup program\(s\) than -MaxFiles 2'
        @($r | Where-Object RuleId -eq 'installer.imports-resolved')[0].Evidence | Should -Be 'inspected=2'
    }
    It 'are not counted as clean when they cannot be read' {
        $exe = Join-Path (New-FixDir 'cover-bad') 'setup.exe'
        [IO.File]::WriteAllText($exe, 'x' * 300)
        $r = @(Invoke-Installer -ExePath $exe -Grants $script:GrantNone)
        @($r.RuleId) | Should -Be @('installer.not-evaluated')
        $r[0].Evidence | Should -Match 'setup\.exe \(not a readable program image\)'
    }
    It 'are named when the time runs out' {
        $r = @(Invoke-Installer -ExePath $script:Many -Live 'kernel32.dll' -Grants $script:GrantNone -Expired)
        @($r.RuleId) | Should -Be @('installer.not-evaluated')
        $r[0].Evidence | Should -Match '^not evaluated \(3\): .*the time ran out'
    }
    It 'are not those found by name when the search for marks is slow' {
        $at = New-FixDir 'cover-slow'
        foreach ($n in 'a.exe', 'b.exe', 'setup.exe') { New-LoadSitePe -Path (Join-Path $at $n) -Calls @((Site 'ghost.dll')) }
        $r = @(Invoke-Installer -ExePath $at -Live 'kernel32.dll' -Grants $script:GrantNone -SlowMark 2200 -More @{ MaxSeconds = 4 })
        @($r | Where-Object RuleId -eq 'installer.dynamic-load-name').File | Should -Be (Join-Path $at 'setup.exe')
        @($r | Where-Object RuleId -eq 'installer.not-evaluated')[0].Evidence | Should -Match '1 program\(s\) not looked at for the mark'
    }
    It 'keep their import findings when the LoadLibrary names cannot be judged' {
        $exe = Join-Path (New-FixDir 'cover-throw') 'setup.exe'
        New-LoadSitePe -Path $exe -Calls @((Site 'ghost.dll')) -Imports @(@{ Dll = 'gone.dll'; Names = @('F') })
        $r = @(Invoke-Installer -ExePath $exe -Live 'kernel32.dll' -Grants $script:GrantNone -Throws)
        @($r.RuleId) | Should -Be @('installer.plantable-import', 'installer.not-evaluated')
        $r[1].Evidence | Should -Match 'LoadLibrary calls of .*setup\.exe \(no names\)'
    }
    It 'are named when their LoadLibrary calls could not be read' {
        $exe = Join-Path (New-FixDir 'cover-arm') 'setup.exe'
        New-LoadSitePe -Path $exe -Machine 0xAA64 -Calls @((Site 'ghost.dll'))
        @(Invoke-Installer -ExePath $exe -Live 'kernel32.dll' -Grants $script:GrantNone | Where-Object RuleId -eq 'installer.not-evaluated')[0].Evidence | Should -Match 'LoadLibrary calls of .*setup\.exe'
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
