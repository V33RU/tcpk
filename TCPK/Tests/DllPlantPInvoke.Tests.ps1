#requires -Version 5.1
# P/Invoke DLL-planting checks (Test-TcpkPInvokeSurface pinvoke.bare-name and the
# Test-TcpkPInvokeImportMap inventory) wired to the shared resolver (_DllResolve.ps1).
#
# The real P/Invoke rows come from Cecil over a compiled assembly, and the IL fixtures only
# compile on Windows Desktop PowerShell (see IlProcessSafety.Tests.ps1). Here the IL reader is
# mocked instead: each fake assembly file holds the rows Get-TcpkPInvokeImportVerdicts would
# return, as JSON, and the mock reads them back from the path it is given. Everything after the
# reader (stem normalisation, the resolver, severity, Evidence, aggregation) is the real code.
#
# Windows-only resolver facts (live \KnownDlls, the System32 probe, directory ACLs) are driven by
# mocking the live-OS gate and the readers behind it, the way DllResolve.Tests.ps1 does. The
# offline cases mock the gate to $false so they give the same answer on any host.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-pinvplant-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Work -Force | Out-Null

    # Writes a fake managed assembly whose content is the JSON row set the mocked IL reader
    # returns. $Imports: @{ Module; Entry; Sp } with Sp the DefaultDllImportSearchPaths int or $null.
    function New-FakeAsm {
        param([string]$Dir, [string]$Name, [object[]]$Imports = @(), [switch]$Hardened)
        if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        $p = Join-Path $Dir $Name
        $rows = New-Object 'System.Collections.Generic.List[object]'
        $rows.Add([ordered]@{ Kind = 'summary'; File = $Name; HardenedSearch = [bool]$Hardened })
        foreach ($i in $Imports) {
            $sp = $null
            if ($i.ContainsKey('Sp')) { $sp = $i.Sp }
            $entry = 'Fn'
            if ($i.ContainsKey('Entry')) { $entry = $i.Entry }
            $rows.Add([ordered]@{
                Kind = 'import'; File = $Name; Type = 'Native'; Method = $entry
                Module = "$($i.Module)".ToLowerInvariant(); EntryPoint = $entry
                SearchPaths = $sp; AsmDir = $Dir; Managed = $true
            })
        }
        $json = ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 4
        [IO.File]::WriteAllText($p, $json)
        return $p
    }

    function New-Dir([string]$Name) {
        $d = Join-Path $script:Work $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }

    # Installs the IL-reader mocks and the offline live-OS gate.
    function Set-PinvMocks {
        Mock -ModuleName TCPK Get-TcpkPInvokeImportVerdicts {
            $o = $null
            try { $o = ConvertFrom-Json ([IO.File]::ReadAllText($DllPath)) } catch { $o = $null }
            foreach ($x in @($o)) { if ($x -is [array]) { foreach ($y in $x) { $y } } elseif ($null -ne $x) { $x } }
        }
        Mock -ModuleName TCPK Get-TcpkDllSearchWidenVerdicts { @() }
        Mock -ModuleName TCPK Test-TcpkDllResolveOnWindows { $false }
        InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant }
    }

    function Get-Bare([object[]]$F) { @($F | Where-Object { $_.RuleId -eq 'pinvoke.bare-name' }) }
}

AfterAll {
    InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant }
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) {
        Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'pinvoke.bare-name: stem normalisation and the resolver (offline)' {
    BeforeEach { Set-PinvMocks }

    It 'treats kernel32, KERNEL32 and kernel32.dll as one KnownDLL module and reports none of them' {
        $d = New-Dir 'stem-k32'
        $null = New-FakeAsm -Dir $d -Name 'K.dll' -Imports @(
            @{ Module = 'kernel32'; Entry = 'GetTickCount' }
            @{ Module = 'KERNEL32'; Entry = 'Sleep' }
            @{ Module = 'kernel32.dll'; Entry = 'ExitProcess' }
            @{ Module = 'user32'; Entry = 'MessageBoxW' })
        $f = @(Test-TcpkPInvokeSurface -Path $d)
        (Get-Bare $f).Count | Should -Be 0

        $g = InModuleScope TCPK -Parameters @{ p = (Join-Path $d 'K.dll') } {
            param($p)
            $rows = @(Get-TcpkPInvokeImportVerdicts -DllPath $p | Where-Object { $_.Kind -eq 'import' })
            @(Get-TcpkPInvokeModuleVerdicts -Rows $rows -ImporterPath $p)
        }
        $g.Count | Should -Be 2
        $k = @($g | Where-Object { $_.Stem -eq 'kernel32.dll' })
        $k.Count | Should -Be 1
        $k[0].Decls | Should -Be 3
        $k[0].Result.Verdict | Should -Be 'not-plantable'
        $k[0].Result.Reason | Should -Be 'knowndll-static-fallback'
    }

    It 'emits one finding for myplugin and myplugin.dll, MEDIUM phantom-lead, title ending with the module' {
        $d = New-Dir 'stem-plugin'
        $null = New-FakeAsm -Dir $d -Name 'P.dll' -Imports @(
            @{ Module = 'myplugin'; Entry = 'A' }
            @{ Module = 'myplugin.dll'; Entry = 'B' })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'MEDIUM'
        $b[0].Confidence | Should -Be 'Inferred'
        $b[0].Title | Should -BeLike '*: myplugin.dll'
        $b[0].Title | Should -BeLike '*P.dll*'
        $b[0].Evidence | Should -Match 'verdict=phantom-lead'
        $b[0].Evidence | Should -Match 'reason=phantom-resolves-nowhere'
        $b[0].Evidence | Should -Match 'system-probe=skipped'
        $b[0].Evidence | Should -Match 'writable=not-evaluated'
        $b[0].Evidence | Should -Match '2 declaration\(s\); entry points: A, B'
        $b[0].Evidence | Should -Not -Match 'default search order applies'
        $b[0].Subject | Should -Be (Join-Path $d 'P.dll')
    }

    It 'caps a phantom-lead at LOW when the assembly imports SetDefaultDllDirectories' {
        $d = New-Dir 'hardened'
        $null = New-FakeAsm -Dir $d -Name 'H.dll' -Hardened -Imports @(
            @{ Module = 'myplugin.dll'; Entry = 'DoThing' }
            @{ Module = 'kernel32.dll'; Entry = 'SetDefaultDllDirectories' })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Title | Should -BeLike '*: myplugin.dll'
        $b[0].Severity | Should -Be 'LOW'
        $b[0].Evidence | Should -Match 'SetDefaultDllDirectories imported by the assembly: severity capped at LOW'
    }

    It 'reports nothing for API set contracts and stock KnownDLL names' {
        $d = New-Dir 'apiset-known'
        $mods = @('api-ms-win-core-winrt-l1-1-0.dll', 'api-ms-win-shcore-scaling-l1-1-1.dll',
                  'ext-ms-win-ntuser-window-l1-1-0.dll', 'ext-ms-onecore-appmodel-staterepository-cache-l1-1-0.dll',
                  'shcore.dll', 'combase.dll', 'comdlg32.dll', 'imm32.dll', 'gdiplus.dll', 'normaliz.dll',
                  'sechost.dll', 'wldap32.dll', 'msctf.dll', 'imagehlp.dll', 'ntdll', 'kernelbase.dll')
        $null = New-FakeAsm -Dir $d -Name 'A.dll' -Imports @($mods | ForEach-Object { @{ Module = $_ } })
        (Get-Bare @(Test-TcpkPInvokeSurface -Path $d)).Count | Should -Be 0
    }

    It 'reports nothing for DefaultDllImportSearchPaths System32 (0x800) without AssemblyDirectory' {
        $d = New-Dir 'sp-system32'
        $null = New-FakeAsm -Dir $d -Name 'S.dll' -Imports @(
            @{ Module = 'wintrust.dll'; Entry = 'WinVerifyTrust'; Sp = 0x800 }
            @{ Module = 'hid.dll'; Entry = 'HidD_GetHidGuid'; Sp = 0x800 })
        (Get-Bare @(Test-TcpkPInvokeSurface -Path $d)).Count | Should -Be 0
    }

    It 'reports an application-directory-only LOW lead for SearchPaths <sp>' -ForEach @(
        @{ sp = 0x200 }
        @{ sp = 0x1000 }
    ) {
        $d = New-Dir ("sp-appdir-$sp")
        $null = New-FakeAsm -Dir $d -Name 'D.dll' -Imports @(@{ Module = 'myplugin.dll'; Sp = $sp })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'LOW'
        $b[0].Evidence | Should -Match 'class=searchpath-appdir'
        $b[0].Evidence | Should -Match 'application directory only'
        $b[0].Evidence | Should -Match ('DefaultDllImportSearchPaths: 0x{0:X}' -f $sp)
    }

    It 'keeps a KnownDLL not-plantable under SafeDirectories (resolver step 6 falls through)' {
        $d = New-Dir 'sp-safe-known'
        $null = New-FakeAsm -Dir $d -Name 'Q.dll' -Imports @(@{ Module = 'kernel32'; Sp = 0x1000 })
        (Get-Bare @(Test-TcpkPInvokeSurface -Path $d)).Count | Should -Be 0
    }

    It 'takes the most plantable verdict when declarations of one module carry different SearchPaths' {
        $d = New-Dir 'sp-mixed'
        $null = New-FakeAsm -Dir $d -Name 'M.dll' -Imports @(
            @{ Module = 'wintrust.dll'; Entry = 'WinVerifyTrust'; Sp = 0x800 }
            @{ Module = 'wintrust'; Entry = 'CryptCATAdminAcquireContext' })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'MEDIUM'
        $b[0].Title | Should -BeLike '*: wintrust.dll'
        $b[0].Evidence | Should -Match 'DefaultDllImportSearchPaths: 0x800, none'
        $b[0].Evidence | Should -Match 'other declarations of this module: DefaultDllImportSearchPaths=0x800 -> not-plantable \(searchpath-system32\)'
    }

    It 'rates a module shipped beside the assembly LOW app-dir-lead, not Confirmed' {
        $d = New-Dir 'bundled'
        $null = New-FakeAsm -Dir $d -Name 'F21_BundledBeside.dll' -Imports @(@{ Module = 'sqlite-vector.dll'; Entry = 'sqlite3_vector_init' })
        [IO.File]::WriteAllBytes((Join-Path $d 'sqlite-vector.dll'), [byte[]](0x4D, 0x5A))
        $b = @(Get-Bare @(Test-TcpkPInvokeSurface -Path $d) | Where-Object { $_.Title -like '*: sqlite-vector.dll' })
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'LOW'
        $b[0].Confidence | Should -Be 'Inferred'
        $b[0].Evidence | Should -Match 'class=bundled-beside'
        $b[0].Description | Should -Match 'ships in the assembly or application directory'
    }

    It 'does not report a path-qualified module as a bare-name import' {
        $d = New-Dir 'pathq'
        $null = New-FakeAsm -Dir $d -Name 'Z.dll' -Imports @(
            @{ Module = 'C:\Program Files\App\native.dll' }
            @{ Module = 'lib/other.dll' })
        (Get-Bare @(Test-TcpkPInvokeSurface -Path $d)).Count | Should -Be 0
    }

    It 'caps at LOW and records dependent-load-flags=0x800 when the resolver sets DependentLoadSystem32' {
        $d = New-Dir 'dls'
        $null = New-FakeAsm -Dir $d -Name 'L.dll' -Imports @(@{ Module = 'myplugin.dll' })
        Mock -ModuleName TCPK Resolve-TcpkDllPlantability {
            [pscustomobject]@{
                Stem = 'myplugin.dll'; Verdict = 'phantom-lead'; Class = 'phantom'; Reason = 'phantom-resolves-nowhere'
                ReasonText = 'dependent-load-flags=0x800: test'; LoadDir = ''; Writable = $null; Confidence = 'Inferred'
                SetSource = 'static-fallback'; Basis = 'Inferred'; DependentLoadSystem32 = $true
            }
        }
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'LOW'
        $b[0].Evidence | Should -Match 'dependent-load-flags=0x800: severity capped at LOW'
    }

    It 'passes -Managed and each row SearchPaths value to the resolver' {
        $d = New-Dir 'args'
        $null = New-FakeAsm -Dir $d -Name 'R.dll' -Imports @(
            @{ Module = 'one.dll'; Sp = 0x200 }
            @{ Module = 'two' })
        Mock -ModuleName TCPK Resolve-TcpkDllPlantability {
            [pscustomobject]@{ Stem = ''; Verdict = 'skip'; Class = 'blank'; Reason = 'blank'; ReasonText = ''; LoadDir = ''
                Writable = $null; Confidence = ''; SetSource = ''; Basis = 'Inferred'; DependentLoadSystem32 = $false }
        }
        $null = @(Test-TcpkPInvokeSurface -Path $d)
        Should -Invoke -ModuleName TCPK Resolve-TcpkDllPlantability -Times 1 -Exactly -ParameterFilter {
            $Managed -and $Name -eq 'one.dll' -and $SearchPaths -eq 0x200 -and $ImporterPath -like '*R.dll' -and $LoadKind -eq 'import'
        }
        Should -Invoke -ModuleName TCPK Resolve-TcpkDllPlantability -Times 1 -Exactly -ParameterFilter {
            $Managed -and $Name -eq 'two' -and $null -eq $SearchPaths
        }
    }

    It 'calls Clear-TcpkDllResolveCache at the start of each cmdlet' {
        $d = New-Dir 'clear'
        $null = New-FakeAsm -Dir $d -Name 'C.dll' -Imports @(@{ Module = 'myplugin.dll' })
        Mock -ModuleName TCPK Clear-TcpkDllResolveCache { }
        $null = @(Test-TcpkPInvokeSurface -Path $d)
        Should -Invoke -ModuleName TCPK Clear-TcpkDllResolveCache -Times 1 -Exactly
        $null = @(Test-TcpkPInvokeImportMap -Path $d)
        Should -Invoke -ModuleName TCPK Clear-TcpkDllResolveCache -Times 2 -Exactly
    }
}

Describe 'pinvoke.bare-name: Windows resolver branches (live-OS gate mocked)' {
    BeforeEach {
        Set-PinvMocks
        Mock -ModuleName TCPK Test-TcpkDllResolveOnWindows { $true }
        Mock -ModuleName TCPK Test-TcpkDllResolveOs64 { $true }
        Mock -ModuleName TCPK Get-TcpkKnownDllObjectNames { ,[string[]]@('kernel32.dll', 'user32.dll', 'ntdll.dll', 'shcore.dll') }
        Mock -ModuleName TCPK Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
        Mock -ModuleName TCPK Test-TcpkDllInSystemDirs { $Stem -eq 'version.dll' -or $Stem -eq 'dwmapi.dll' }
        Mock -ModuleName TCPK Get-TcpkPlantGrants { [pscustomobject]@{ Ok = $true; Anchor = 'C:\x'; Needed = 'WriteData/AddFile'; Grants = @() } }
        InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant }
    }
    AfterEach { InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant } }

    It 'reports a non-KnownDLL System32 name (version, dwmapi) as a LOW app-dir lead' {
        $d = New-Dir 'win-sys32'
        $null = New-FakeAsm -Dir $d -Name 'V.dll' -Imports @(
            @{ Module = 'version.dll'; Entry = 'GetFileVersionInfoW' }
            @{ Module = 'dwmapi'; Entry = 'DwmSetWindowAttribute' }
            @{ Module = 'shcore.dll'; Entry = 'SetProcessDpiAwareness' })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        @($b | ForEach-Object { ($_.Title -split ': ')[-1] } | Sort-Object) | Should -Be @('dwmapi.dll', 'version.dll')
        foreach ($x in $b) {
            $x.Severity | Should -Be 'LOW'
            $x.Evidence | Should -Match 'class=system32-name'
            $x.Evidence | Should -Match 'not writable by Everyone / Authenticated Users / Users / INTERACTIVE'
        }
    }

    It 'reports a name absent from System32 as a MEDIUM phantom-lead with system-resolved=false' {
        $d = New-Dir 'win-phantom'
        $null = New-FakeAsm -Dir $d -Name 'W.dll' -Imports @(@{ Module = 'ucrtbased.dll' })
        $b = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'MEDIUM'
        $b[0].Evidence | Should -Match 'system-resolved=false'
        $b[0].Evidence | Should -Not -Match 'system-probe=skipped'
    }

    It 'keeps a live KnownDLL not-plantable' {
        $d = New-Dir 'win-known'
        $null = New-FakeAsm -Dir $d -Name 'K.dll' -Imports @(@{ Module = 'user32' }, @{ Module = 'shcore.dll' })
        (Get-Bare @(Test-TcpkPInvokeSurface -Path $d)).Count | Should -Be 0
    }
}

Describe 'Test-TcpkPInvokeImportMap after retiring interop.pinvoke-unqualified-module' {
    BeforeEach { Set-PinvMocks }

    It 'no longer emits interop.pinvoke-unqualified-module and keeps the inventory and unsafe-native rules' {
        $d = New-Dir 'map'
        $null = New-FakeAsm -Dir $d -Name 'Map.dll' -Imports @(
            @{ Module = 'myplugin.dll'; Entry = 'DoThing' }
            @{ Module = 'myplugin'; Entry = 'DoOther' }
            @{ Module = 'kernel32'; Entry = 'WriteProcessMemory' }
            @{ Module = 'kernel32.dll'; Entry = 'VirtualAllocEx' }
            @{ Module = 'msvcrt.dll'; Entry = 'strcpy' })
        $f = @(Test-TcpkPInvokeImportMap -Path $d)
        @($f | Where-Object { $_.RuleId -eq 'interop.pinvoke-unqualified-module' }).Count | Should -Be 0
        $inv = @($f | Where-Object { $_.RuleId -eq 'interop.pinvoke-surface' })
        $inv.Count | Should -Be 1
        $inv[0].Severity | Should -Be 'INFO'
        $inv[0].Title | Should -BeLike '*declares 5 P/Invoke entry point(s) across 3 native module(s)'
        $inv[0].Evidence | Should -Match 'kernel32\.dll x2, msvcrt\.dll x1, myplugin\.dll x2'
        $inv[0].Evidence | Should -Match 'myplugin\.dll=phantom-lead \(phantom-resolves-nowhere\)'
        $inv[0].Evidence | Should -Match 'kernel32\.dll=not-plantable \(knowndll-static-fallback\)'
        $un = @($f | Where-Object { $_.RuleId -eq 'interop.pinvoke-unsafe-native' })
        $un.Count | Should -Be 1
        $un[0].Evidence | Should -Match 'kernel32\.dll!WriteProcessMemory \(remote write\)'
        $un[0].Evidence | Should -Match 'msvcrt\.dll!strcpy \(memory-unsafe CRT\)'
    }

    It 'has no emit site for the retired rule id left in the source' {
        $src = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Discovery/Test-TcpkPInvokeImportMap.ps1'
        (Get-Content -LiteralPath $src -Raw) | Should -Not -Match "-RuleId\s+'interop\.pinvoke-unqualified-module'"
    }

    It 'keeps the P/Invoke checklist pattern matching pinvoke.bare-name and the retired id' {
        $cl = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Data/checklist/thick-client-checklist.json'
        $tc10 = @((Get-Content -LiteralPath $cl -Raw | ConvertFrom-Json).cases | Where-Object { $_.id -eq 'TC10' })
        $tc10.Count | Should -Be 1
        'pinvoke.bare-name' | Should -Match $tc10[0].rule
        'interop.pinvoke-unqualified-module' | Should -Match $tc10[0].rule
    }
}

Describe 'pinvoke.bare-name survives audit aggregation with every module name' {
    BeforeEach { Set-PinvMocks }

    It 'keeps every module and importer through Resolve-TcpkFindings (<mode>)' -ForEach @(
        @{ mode = 'default' }
        @{ mode = 'AggregateOnly' }
    ) {
        $d = New-Dir ("agg-$mode")
        $null = New-FakeAsm -Dir $d -Name 'F05.dll' -Imports @(
            @{ Module = 'wintrust.dll' }, @{ Module = 'hid.dll' }, @{ Module = 'myplugin.dll' })
        $null = New-FakeAsm -Dir $d -Name 'G06.dll' -Imports @(
            @{ Module = 'myplugin' }, @{ Module = 'foo.dll' }, @{ Module = 'bar' })
        $raw = Get-Bare @(Test-TcpkPInvokeSurface -Path $d)
        $raw.Count | Should -Be 6
        @($raw | Where-Object { $_.Severity -ne 'MEDIUM' }).Count | Should -Be 0

        $out = if ($mode -eq 'AggregateOnly') { @($raw | Resolve-TcpkFindings -AggregateOnly) } else { @($raw | Resolve-TcpkFindings) }
        $agg = Get-Bare $out
        $agg.Count | Should -Be 1
        $aff = @($agg[0].Affected)
        $aff.Count | Should -Be 6
        foreach ($want in @('F05.dll: wintrust.dll', 'F05.dll: hid.dll', 'F05.dll: myplugin.dll',
                            'G06.dll: myplugin.dll', 'G06.dll: foo.dll', 'G06.dll: bar.dll')) {
            $aff | Should -Contain $want
        }
        # Evidence keeps the per-module values (evidence-preserving family), not only a file list.
        $agg[0].Evidence | Should -Match 'module wintrust\.dll in F05\.dll'
        $agg[0].Evidence | Should -Match '\[6 affected: '
    }

    It 'keeps the per-module Evidence for interop, pe-imports and dllsearch families too' {
        $mk = {
            param($rule, $file, $mod)
            InModuleScope TCPK -Parameters @{ r = $rule; f = $file; m = $mod } {
                param($r, $f, $m)
                New-TcpkFinding -Module 'static' -RuleId $r -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title "lead: $f`: $m" -File $f -Evidence "module $m in $f"
            }
        }
        foreach ($rule in 'interop.x', 'pe-imports.phantom', 'dllsearch.phantom-dll') {
            $in = @((& $mk $rule 'a.exe' 'one.dll'), (& $mk $rule 'b.exe' 'two.dll'))
            $o = @($in | Resolve-TcpkFindings -AggregateOnly | Where-Object { $_.RuleId -eq $rule })
            $o.Count | Should -Be 1
            $o[0].Evidence | Should -Match 'module one\.dll in a\.exe'
            $o[0].Evidence | Should -Match 'module two\.dll in b\.exe'
        }
    }
}
