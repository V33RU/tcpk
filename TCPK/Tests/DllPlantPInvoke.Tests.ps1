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

# From here on the assemblies are real (Mono.Cecil writes them) and the host is the one of
# _ManagedFixture.ps1: which program loads the assembly, who runs it and who can write.
Describe 'pinvoke.bare-name in the program that loads the assembly' {
    BeforeAll {
        . "$PSScriptRoot/_ManagedFixture.ps1"
        # App.exe references Core.dll, and Core.dll calls into ghost.dll. Plugin.dll is referenced by nobody.
        function New-Service([hashtable]$With = @{}) {
            $f = @{ 'App.exe' = @{ Refs = @('Core') }; 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            foreach ($k in $With.Keys) { if ($null -eq $With[$k]) { $f.Remove($k) } else { $f[$k] = $With[$k] } }
            New-ManagedTarget $f
        }
        $script:System = @{ 'App.exe' = 'system' }
        $script:B = 'pinvoke.bare-name'
        $script:Private = '<configuration><runtime><assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><probing privatePath="lib"/></assemblyBinding></runtime></configuration>'
        # A .NET application that 'dotnet App.dll' starts.
        $script:NetApp = @{ 'App.exe' = $null; 'App.dll' = @{ Refs = @('Core') }; 'App.runtimeconfig.json' = $script:MfConfig }
        $script:DotnetExe = 'C:\Acme\dotnet\dotnet.exe'
        $script:DotnetFiles = @($script:DotnetExe)
    }
    AfterAll { Remove-ManagedFixture }

    Context 'nothing to plant' {
        It 'prints nothing above INFO for a closed install: <Who>' -ForEach @(
            @{ Who = 'a SYSTEM service'; Run = @{ 'App.exe' = 'system' } }
            @{ Who = 'a program users start'; Run = @{} }
        ) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }, @{ Module = 'version.dll' }, @{ Module = 'shipped.dll' }, @{ Module = 'kernel32' }) }; 'shipped.dll' = 'native' }
            $f = @(Invoke-Managed -Root $r -Run $Run)
            @(Select-Above $f).Count | Should -Be 0
            $b = @(Select-Rule $f $script:B)
            @($b | ForEach-Object { $_.Dimension }) | Sort-Object | Should -Be @('pinvoke-load:ghost.dll', 'pinvoke-load:version.dll')
            foreach ($x in $b) {
                $x.Confidence | Should -Be 'Inferred'
                $x.Evidence | Should -Match 'plant=closed'
                $x.Evidence | Should -Match 'app-link=references'
                $x.Evidence | Should -Not -Match 'boundary='
                $x.Description | Should -Match 'listed and not scored'
            }
        }
        It 'keeps the stock ACL of <Place> closed' -ForEach @(
            @{ Place = 'Program Files'; Acl = @('allow:S-1-5-32-545:0x1200a9', 'allow:S-1-15-2-1:0x1200a9') }
            @{ Place = 'the drive root, inherited'; Acl = @('allow:S-1-5-11:0x1301bf:io', 'allow:S-1-5-32-545:0x1200a9') }
            @{ Place = 'a profile'; Acl = @('allow:S-1-5-21-1-2-3-1001:0x1f01ff') }
            @{ Place = 'a folder where users may create folders only'; Acl = @('allow:S-1-5-11:0x4', 'allow:S-1-5-32-545:0x1200a9') }
        ) {
            $f = @(Invoke-Managed -Root (New-Service) -Run $script:System -Acl @{ '' = $Acl })
            @(Select-Above $f).Count | Should -Be 0
            (Get-OnlyFinding $f $script:B).Evidence | Should -Match 'plant=closed'
        }
        It 'prints INFO for an assembly that no program of the target is tied to' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-ManagedTarget @{ 'bin/App.exe' = @{}; 'lib/Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } })) $script:B
            $f.Severity | Should -Be 'INFO'
            $f.Evidence | Should -Match 'app-image=not-known'
            $f.Evidence | Should -Match 'open=which program loads the assembly'
        }
        It 'keeps MEDIUM for a library on its own: the program that uses it is not there' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-ManagedTarget @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } })) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
        }
        It 'reports nothing for a declaration with System32 alone, writable directory or not' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll'; Sp = 0x800 }) } }
            @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfModify } -PathDir 'C:\Tools').Count | Should -Be 0
        }
    }

    Context 'a writable directory' {
        It 'is HIGH and Confirmed for a <Class> service whose references reach the assembly' -ForEach @(
            @{ Class = 'system' }, @{ Class = 'service-account' }
        ) {
            $r = New-Service
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run @{ 'App.exe' = $Class } -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match "loader-class=$Class"
            $f.Evidence | Should -Match 'plant=dir \| '
            $f.Evidence | Should -Match 'boundary=true'
            $f.Evidence | Should -Match ([regex]::Escape("plant-dir=$r"))
            $f.Evidence | Should -Not -Match 'open='
            $f.ObsValue | Should -Be 'phantom-lead/dir'
        }
        It 'treats a missing DACL as writable for everyone' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System -Acl @{ '' = 'NULL' }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'boundary=true'
        }
        It 'is MEDIUM without a boundary when no privileged process was found' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Not -Match 'boundary=|loader-lookup='
        }
        It 'stays HIGH, without a boundary, when the list of <What> was incomplete' -ForEach @(
            @{ What = 'services'; Services = 'partial'; Tasks = 'evaluated' }, @{ What = 'tasks'; Services = 'evaluated'; Tasks = 'not-readable' }
        ) {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Acl @{ '' = $script:MfAddFile } -Services $Services -Tasks $Tasks) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'loader-lookup=incomplete'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'gives no boundary for a registration that is not established' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System -Unsure 'search-order' -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'gives no boundary for a plug-in that no reference leads to' {
            $r = New-Service @{ 'Core.dll' = @{}; 'Plugin.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'app-link=same-folder'
            $f.Evidence | Should -Not -Match 'boundary=|plant-dir='
            $f.Description | Should -Match 'no reference leads to it'
            $f.Description | Should -Match 'This is a lead'
        }
        It 'is MEDIUM without a boundary when no code calls into the module' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll'; Called = $false }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=whether anything calls into the module'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'is MEDIUM for a declaration that no code calls when the list of tasks was incomplete' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll'; Called = $false }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Tasks 'partial' -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Match 'no code of this assembly does'
            $f.Description | Should -Not -Match 'Severity stays HIGH'
        }
        It 'is a lead when the assembly installs a resolver' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }); Calls = @(@{ Api = 'Resolver' }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=what the resolver that the assembly installs'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'is LOW and a lead for <Module>, which only Unix systems have' -ForEach @(
            @{ Module = 'libc' }, @{ Module = 'libdl.so.2' }, @{ Module = 'libobjc.dylib' }, @{ Module = 'libX11' }
        ) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = $Module }) } }
            foreach ($h in @{ Acl = @{ '' = $script:MfAddFile } }, @{ PathDir = 'C:\Tools' }) {
                $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System @h) $script:B
                $f.Severity | Should -Be 'LOW'
                $f.Confidence | Should -Be 'Inferred'
                $f.Evidence | Should -Not -Match 'boundary='
                $f.Description | Should -Not -Match 'crosses a privilege boundary'
            }
            # A copy of which nothing was measured does not rank above that.
            (Get-OnlyFinding @(Invoke-Managed -Root $r -NotWindows) $script:B).Severity | Should -Be 'LOW'
        }
        It 'keeps the score of a library with such a name that the target ships <Where>' -ForEach @(
            @{ Where = 'beside the assembly'; File = 'libutil.dll'; Acl = @{ 'libutil.dll' = 'allow:S-1-5-32-545:0x1301bf' } }
            @{ Where = 'in another folder'; File = 'x64/libutil.dll'; Acl = @{ '' = 'allow:S-1-5-32-545:0x1200ab' } }
        ) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'libutil' }) }; $File = 'native' }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl $Acl) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
        }
        It 'keeps the score of <Module>, which Windows programs ship' -ForEach @(@{ Module = 'libcrypto-3-x64.dll' }, @{ Module = 'libcurl' }, @{ Module = 'solib.dll' }) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = $Module }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
        }
        It 'decides a name that System32 has, and a module the assembly directory holds' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'version.dll' }, @{ Module = 'shipped.dll' }) }; 'shipped.dll' = 'native' }
            $f = @(Select-Rule @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B)
            # A file can be added beside shipped.dll. That replaces nothing.
            $f.Count | Should -Be 1
            $f[0].Dimension | Should -Be 'pinvoke-load:version.dll'
            $f[0].Severity | Should -Be 'HIGH'
        }
        It 'judges the replacement of the copy that loads by the ACL of the file: <Case>' -ForEach @(
            @{ Case = 'the file takes writes'; Acl = @{ 'shipped.dll' = 'allow:S-1-5-32-545:0x1301bf' }; Hit = $true }
            @{ Case = 'the directory takes files and deletes'; Acl = @{ '' = 'allow:S-1-5-32-545:0x1200eb' }; Hit = $true }
            @{ Case = 'the directory takes files only'; Acl = @{ '' = 'allow:S-1-5-32-545:0x1200ab' }; Hit = $false }
        ) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'shipped.dll' }) }; 'shipped.dll' = 'native' }
            $f = @(Invoke-Managed -Root $r -Run $script:System -Acl $Acl)
            if (-not $Hit) { @(Select-Above $f).Count | Should -Be 0; return }
            $x = Get-OnlyFinding $f $script:B
            $x.Severity | Should -Be 'HIGH'
            $x.Confidence | Should -Be 'Confirmed'
            $x.Evidence | Should -Match 'plant=replace'
            $x.Evidence | Should -Match 'replace-file=.*shipped\.dll'
            $x.Description | Should -Match 'can replace .*shipped\.dll, the copy that loads'
        }
        It 'names a copy whose permissions were not read, and never opens a link to a share: <Case>' -ForEach @(
            @{ Case = 'refused'; Link = $false; Says = 'the permissions of .*shipped\.dll were not read' }, @{ Case = 'link'; Link = $true; Says = 'a link to a share, not opened' }
        ) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'shipped.dll' }) }; 'shipped.dll' = 'native' }
            $copy = Join-Path $r 'shipped.dll'
            $more = @{ Acl = @{ 'shipped.dll' = 'DENY' } }
            if ($Link) { $more = @{ Acl = @{ 'shipped.dll' = 'NULL' }; Links = @{ $copy = '\\srv\share\shipped.dll' } } }
            $f = @(Invoke-Managed -Root $r -Run $script:System @more)
            # LOW as for every name whose place was not measured.
            $x = Get-OnlyFinding $f $script:B
            $x.Severity | Should -Be 'LOW'
            $x.Evidence | Should -Match 'plant=not-evaluated'
            $x.Description | Should -Match $Says
            if ($Link) { @($script:MfAclRead | Where-Object { $_ -eq $copy }).Count | Should -Be 0 }
        }
        It 'is the directory of the program when that comes first: plug-in folder closed, program folder open' {
            $r = New-Service @{ 'Core.dll' = $null; 'App.exe' = @{ Refs = @('Core') }; 'lib/Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) }
                'App.exe.config' = $script:Private }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile; 'lib' = 'allow:S-1-5-32-545:0x1200a9' }) $script:B
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'app-link=references'
            $f.Evidence | Should -Match ([regex]::Escape("load-dir=$r |"))
        }
    }

    Context 'the search' {
        It 'does not reach PATH under 0x<Hex>' -ForEach @(@{ Sp = 0x802; Hex = '802' }, @{ Sp = 0x1000; Hex = '1000' }) {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll'; Sp = $Sp }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -PathDir 'C:\Tools') $script:B
            $f.Severity | Should -Be 'INFO'
            $f.Evidence | Should -Not -Match 'path-plant='
        }
        It 'looks in the program folder only where the value does: 0x802 leaves it out' {
            $f = @{ 'App.exe' = @{ Refs = @('Core') }; 'App.exe.config' = $script:Private }
            foreach ($c in @(@{ Sp = 0x802; Sev = 'INFO' }, @{ Sp = 0xA00; Sev = 'HIGH' })) {
                $f['lib/Core.dll'] = @{ PInvoke = @(@{ Module = 'ghost.dll'; Sp = $c.Sp }) }
                (Get-OnlyFinding @(Invoke-Managed -Root (New-ManagedTarget $f) -Run $script:System -Acl @{ '' = $script:MfAddFile; 'lib' = 'allow:S-1-5-32-545:0x1200a9' }) $script:B).Severity | Should -Be $c.Sev
            }
        }
        It 'reaches a writable PATH directory in a privileged process' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System -PathDir 'C:\Tools') $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'plant=path \|.*path-plant=C:\\Tools.*boundary=true'
        }
        It 'is LOW for that PATH directory when nothing privileged was found' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -PathDir 'C:\Tools') $script:B
            $f.Severity | Should -Be 'LOW'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'gives no boundary through PATH for a module the target ships in another folder, and one through the assembly directory' {
            $r = New-Service @{ 'x64/ghost.dll' = 'native' }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -PathDir 'C:\Tools') $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=whether the program has loaded its own copy by then'
            $f.Evidence | Should -Not -Match 'boundary='
            $f.Description | Should -Not -Match 'not shipped'
            # The runtime asks for <assembly directory>\ghost.dll by full path, whatever is loaded.
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B).Confidence | Should -Be 'Confirmed'
        }
        It 'names the native library folders in the search of .NET only' {
            (Get-OnlyFinding @(Invoke-Managed -Root (New-Service)) $script:B).Evidence | Should -Match 'searched=assembly-dir,'
            (Get-OnlyFinding @(Invoke-Managed -Root (New-Service $script:NetApp)) $script:B).Evidence | Should -Match 'searched=native-library-dirs,assembly-dir,'
        }
        It 'names PATH entries that were not read instead of calling the search closed' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System -PathGap '\\srv\tools') $script:B
            $f.Severity | Should -Be 'INFO'
            $f.Description | Should -Match 'Not established: 1 machine PATH entries that were not read'
        }
        It 'stops at PATH after SetDefaultDllDirectories, and not at the assembly directory' {
            $r = New-Service @{ 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }, @{ Module = 'kernel32'; Entry = 'SetDefaultDllDirectories' }) } }
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -PathDir 'C:\Tools') $script:B).Severity | Should -Be 'INFO'
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'boundary=true'
            $f.Evidence | Should -Not -Match 'severity capped'
        }
        It 'is a lead after SetDefaultDllDirectories when only the program folder is writable' {
            $r = New-ManagedTarget @{ 'App.exe' = @{ Refs = @('Core') }; 'App.exe.config' = $script:Private
                'lib/Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }, @{ Module = 'kernel32'; Entry = 'SetDefaultDllDirectories' }) } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile; 'lib' = 'allow:S-1-5-32-545:0x1200a9' }) $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=whether SetDefaultDllDirectories'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'does not follow a privatePath that leaves the program folder' {
            $r = New-ManagedTarget @{ 'app/App.exe' = @{ Refs = @('Core') }; 'app/App.exe.config' = $script:Private.Replace('"lib"', '"..\other"'); 'other/Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run @{ 'app/App.exe' = 'system' }) $script:B).Evidence | Should -Match 'app-image=not-known'
        }
        It 'uses the system directory of the bitness the program has' {
            # 'legacy.dll' is in the 64-bit system directory and not in the 32-bit one.
            foreach ($c in @(@{ Bits = '32'; Class = 'phantom' }, @{ Bits = '64'; Class = 'system32-name' })) {
                $r = New-Service @{ 'App.exe' = @{ Refs = @('Core'); Bits = $c.Bits }; 'Core.dll' = @{ PInvoke = @(@{ Module = 'legacy.dll' }) } }
                $f = Get-OnlyFinding @(Invoke-Managed -Root $r -System 'legacy.dll' -System32Bit @()) $script:B
                $f.Evidence | Should -Match "class=$($c.Class) "
                $f.Evidence | Should -Match "bitness=$($c.Bits) "
            }
        }
        It 'ends after the assembly directory for AssemblyDirectory alone from .NET 10 on: <Tfm>' -ForEach @(@{ Tfm = 'net8.0'; Sev = 'HIGH' }, @{ Tfm = 'net10.0'; Sev = 'INFO' }) {
            $r = New-Service @{ 'App.exe' = 'native'; 'App.dll' = @{ Refs = @('Core') }; 'App.runtimeconfig.json' = $script:MfConfig.Replace('net8.0', $Tfm); 'Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll'; Sp = 0x2 }) } }
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -PathDir 'C:\Tools') $script:B).Severity | Should -Be $Sev
        }
        It 'keeps the native folders of the deps.json a lead' {
            $deps = '{ "runtimeTarget": { "name": "t" }, "targets": { "t": { "N/1.0.0": { "runtimeTargets": { "runtimes/win-x64/native/n.dll": { "rid": "win-x64", "assetType": "native" } } } } } }'
            $r = New-Service @{ 'App.exe' = 'native'; 'App.dll' = @{ Refs = @('Core') }; 'App.runtimeconfig.json' = $script:MfConfig; 'App.deps.json' = $deps; 'runtimes/win-x64/native/n.dll' = 'native' }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ 'runtimes/win-x64/native' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'load-dir=[^|]*native \|.*open=whether the host takes native libraries'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'is LOW when a policy of this host refuses the plant' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System -Acl @{ '' = $script:MfAddFile } -Then {
                Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = $true; PreferSystem32 = $false; Token = 'MicrosoftSignedOnly' } }
            }) $script:B
            $f.Severity | Should -Be 'LOW'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'plant-blocked=image-load-policy'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'judges the strongest account of programs that search alike' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service @{ 'Zed.exe' = @{ Refs = @('Core') } }) -Run @{ 'Zed.exe' = 'system' } -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Evidence | Should -Match 'app-image=[^|]*Zed\.exe'
            $f.Evidence | Should -Match 'boundary=true'
        }
        It 'judges the weakest of several programs that load the assembly' {
            $r = New-Service @{ 'Tool.exe' = @{ Refs = @('Core'); Bits = '32' } }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run @{ 'Tool.exe' = 'system' } -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'app-image=[^|]*Tool\.exe'
        }
        It 'says that the permissions were not read: <Case>' -ForEach @(
            @{ Case = 'refused'; More = @{ Acl = @{ '' = 'DENY' } } }, @{ Case = 'not Windows'; More = @{ NotWindows = $true; Acl = @{ '' = 'allow:S-1-5-32-545:0x1301bf' } } }
        ) {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -Run $script:System @More) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'plant=not-evaluated'
            $f.Evidence | Should -Not -Match 'boundary=|loader='
        }
    }

    Context 'dotnet App.dll' {
        It 'takes the account from the command and the program folder from dotnet.exe: <Case>' -ForEach @(
            @{ Case = 'quoted'; Cmd = '"C:\Acme\dotnet\dotnet.exe" "{root}\App.dll"' }
            @{ Case = 'with host options and arguments'; Cmd = '"C:\Acme\dotnet\dotnet.exe" exec "{root}\App.dll" --run Other.dll' }
        ) {
            $r = New-Service $script:NetApp
            $cmd = $Cmd.Replace('{root}\', "$r$($script:MfSep)")
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet $cmd -Outside $script:DotnetFiles -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'app-image=C:\\Acme\\dotnet\\dotnet\.exe'
            $f.Evidence | Should -Match 'loader=service:AcmeNet'
            $f.Evidence | Should -Match 'boundary=true'
        }
        It 'prints nothing above INFO when all of it is closed' {
            $r = New-Service $script:NetApp
            $f = @(Invoke-Managed -Root $r -Dotnet "`"$($script:DotnetExe)`" `"$r$($script:MfSep)App.dll`"" -Outside $script:DotnetFiles)
            (Get-OnlyFinding $f $script:B).Severity | Should -Be 'INFO'
        }
        It 'names the folder of dotnet.exe as open when no command is known' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service $script:NetApp)) $script:B
            $f.Severity | Should -Be 'INFO'
            $f.Evidence | Should -Match 'app-image=dotnet\.exe\(not-known\).*open=the folder of the dotnet\.exe'
        }
        It 'gives no boundary through PATH when an entry on a share comes first' {
            $r = New-Service $script:NetApp
            $h = @{ Dotnet = "`"$($script:DotnetExe)`" `"$r$($script:MfSep)App.dll`""; Outside = $script:DotnetFiles; PathDir = 'C:\Tools' }
            (Get-OnlyFinding @(Invoke-Managed -Root $r @h) $script:B).Confidence | Should -Be 'Confirmed'
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r @h -PathGap '\\srv\tools') $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'is LOW for a writable PATH directory when nothing privileged was found, tasks <Tasks>' -ForEach @(@{ Tasks = 'evaluated' }, @{ Tasks = 'partial' }) {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service $script:NetApp) -PathDir 'C:\Tools' -Tasks $Tasks) $script:B
            $f.Severity | Should -Be 'LOW'
            $f.Description | Should -Not -Match 'Severity stays HIGH'
            # The same as for a program of the target.
            (Get-OnlyFinding @(Invoke-Managed -Root (New-Service) -PathDir 'C:\Tools' -Tasks $Tasks) $script:B).Severity | Should -Be 'LOW'
        }
        It 'is LOW when a policy refuses the plant, and names the account of the command, not of another service that runs dotnet.exe' {
            $r = New-Service $script:NetApp
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"$($script:DotnetExe)`" `"$r$($script:MfSep)App.dll`"" -Outside $script:DotnetFiles -Acl @{ '' = $script:MfAddFile } -Then {
                Add-TcpkLoaderEntry -Map $script:TT.Index.Map -Key (ConvertTo-TcpkLoaderKey 'C:\Acme\dotnet\dotnet.exe') -Context (New-TcpkLoaderContext -Kind 'service' -Name 'OtherProduct' -Account 'LocalSystem' -Class 'system')
                Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = $true; PreferSystem32 = $false; Token = 'MicrosoftSignedOnly' } }
            }) $script:B
            $f.Severity | Should -Be 'LOW'
            $f.Evidence | Should -Match 'plant-blocked=image-load-policy'
            $f.Evidence | Should -Match 'loader=service:AcmeNet'
            $f.Evidence | Should -Not -Match 'OtherProduct|boundary='
        }
        It 'gives no boundary to an application that no command starts, whoever else runs dotnet.exe' {
            $f = Get-OnlyFinding @(Invoke-Managed -Root (New-Service $script:NetApp) -Outside $script:DotnetFiles -Acl @{ '' = $script:MfAddFile } -Then {
                Add-TcpkLoaderEntry -Map $script:TT.Index.Map -Key (ConvertTo-TcpkLoaderKey 'C:\Acme\dotnet\dotnet.exe') -Context (New-TcpkLoaderContext -Kind 'service' -Name 'OtherProduct' -Account 'LocalSystem' -Class 'system')
            }) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Not -Match 'OtherProduct|boundary='
        }
        It 'gives no boundary for a per-user service' {
            $r = New-Service $script:NetApp
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"$($script:DotnetExe)`" `"$r$($script:MfSep)App.dll`"" -Outside $script:DotnetFiles -Acl @{ '' = $script:MfAddFile } -Then {
                Mock Get-TcpkDotnetService { [pscustomobject]@{ PerUser = $true; Class = 'user' } }
            }) $script:B
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'never opens a dotnet.exe on a share' {
            $r = New-Service $script:NetApp
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"\\srv\share\dotnet.exe`" `"$r$($script:MfSep)App.dll`"") $script:B
            $f.Evidence | Should -Match 'app-image=dotnet\.exe\(not-known\)'
            @($script:MfOpened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"\\srv\share\dotnet.exe`" `"$r$($script:MfSep)App.dll`"" -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'open=which dotnet\.exe runs the application'
            $f.Evidence | Should -Not -Match 'boundary='
            # A local folder that is a link to the share.
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"$($script:DotnetExe)`" `"$r$($script:MfSep)App.dll`"" -Outside $script:DotnetFiles -Links @{ 'C:\Acme\dotnet' = '\\srv\share' }) $script:B
            $f.Evidence | Should -Match 'app-image=dotnet\.exe\(not-known\)'
        }
        It 'gives no boundary for a dotnet.exe of the target that is not known to be the .NET host' {
            $r = New-Service (@{ 'dotnet.exe' = 'native' } + $script:NetApp)
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Dotnet "`"$r$($script:MfSep)dotnet.exe`" `"$r$($script:MfSep)App.dll`"" -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Confidence | Should -Be 'Inferred'
            $f.Description | Should -Match 'whether the dotnet\.exe that the target ships is the \.NET host'
            $f.Evidence | Should -Not -Match 'boundary='
        }
        It 'reads the account of an apphost from its own path' {
            $r = New-Service @{ 'App.exe' = 'native'; 'App.dll' = @{ Refs = @('Core') }; 'App.runtimeconfig.json' = $script:MfConfig }
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System -Acl @{ '' = $script:MfAddFile }) $script:B
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'app-link=references'
        }
    }

    Context 'limits' {
        It 'names the files it had no time for' {
            $f = @(Invoke-Managed -Root (New-Service) -Run $script:System -Acl @{ '' = $script:MfAddFile } -Budget 1)
            @(Select-Above $f).Count | Should -Be 0
            $s = @(Select-Rule $f 'pinvoke.not-evaluated')
            $s.Count | Should -Be 1
            $s[0].Severity | Should -Be 'INFO'
            $s[0].Confidence | Should -Be 'Skipped'
            $s[0].Evidence | Should -Match 'time ran out'
        }
        It 'looks at one file and not at its neighbours when it is given one file' {
            $r = New-Service
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Arguments @{ Path = (Join-Path $r 'Core.dll') } -Run $script:System) $script:B
            $f.Evidence | Should -Match 'app-image=not-known'
        }
        It 'names an assembly whose metadata is damaged' {
            $r = New-Service
            Set-Damaged (Join-Path $r 'Core.dll')
            $f = @(Invoke-Managed -Root $r -Run $script:System)
            @(Select-Above $f).Count | Should -Be 0
            (Select-Rule $f 'pinvoke.not-evaluated')[0].Evidence | Should -Match 'P/Invoke declarations of Core\.dll were not read'
        }
        It 'judges a limited number of different programs, the privileged ones first, and says so' {
            $r = New-Service @{ 'Tool.exe' = @{ Refs = @('Core'); Bits = '32' } }
            $f = @(Invoke-Managed -Root $r -Run @{ 'Tool.exe' = 'system' } -Acl @{ '' = $script:MfAddFile } -Then { $script:TcpkManagedMaxHosts = 1 })
            InModuleScope TCPK { $script:TcpkManagedMaxHosts = 8 }
            (Get-OnlyFinding $f $script:B).Evidence | Should -Match 'app-image=[^|]*Tool\.exe'
            (Select-Rule $f 'pinvoke.not-evaluated')[0].Evidence | Should -Match 'loaded by 2 different programs, of which 1 were judged'
        }
        It 'does not look for assemblies in <Case>' -ForEach @(
            @{ Case = 'a privatePath folder that is a link to a share'; Dir = 'lib'; Cfg = $true }, @{ Case = 'a folder of the assembly name that is one'; Dir = 'Core'; Cfg = $false }
        ) {
            $t = @{ 'App.exe' = @{ Refs = @('Core') }; "$Dir/Core.dll" = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            if ($Cfg) { $t['App.exe.config'] = $script:Private }
            $r = New-ManagedTarget $t
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System) $script:B).Evidence | Should -Match 'app-link=references'
            $f = @(Invoke-Managed -Root $r -Run $script:System -Links @{ (Join-Path $r $Dir) = '\\srv\share' })
            (Get-OnlyFinding $f $script:B).Evidence | Should -Match 'app-link=same-folder'
            (Select-Rule $f 'pinvoke.not-evaluated')[0].Evidence | Should -Match "$Dir leads to a share"
        }
        It 'does not look for assemblies in a privatePath folder below a link to a share' {
            $r = New-ManagedTarget @{ 'App.exe' = @{ Refs = @('Core') }; 'App.exe.config' = $script:Private.Replace('"lib"', '"plug\bin"'); 'plug/bin/Core.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            (Get-OnlyFinding @(Invoke-Managed -Root $r -Run $script:System) $script:B).Evidence | Should -Match 'app-link=references'
            # 'plug' is the link: the folder itself is an ordinary one on the share.
            $f = @(Invoke-Managed -Root $r -Run $script:System -Then { Mock Get-TcpkServiceDllRemoteLink { if ($Path -match 'plug.bin$') { [pscustomobject]@{ Path = '\\srv\share\bin' } } } })
            (Get-OnlyFinding $f $script:B).Evidence | Should -Match 'app-link=same-folder'
            (Select-Rule $f 'pinvoke.not-evaluated')[0].Evidence | Should -Match 'plug.bin leads to a share'
        }
        It 'looks up where the references of a file lead once for the programs of a folder' {
            $t = @{ 'Core.dll' = @{ Refs = @('Deep') }; 'Deep.dll' = @{ PInvoke = @(@{ Module = 'ghost.dll' }) } }
            foreach ($n in 1..6) { $t["App$n.exe"] = @{ Refs = @('Core') } }
            $r = New-ManagedTarget $t
            $f = Get-OnlyFinding @(Invoke-Managed -Root $r -Run @{ 'App4.exe' = 'system' } -Acl @{ '' = $script:MfAddFile } -Then {
                $script:TT.Looked = New-Object 'System.Collections.Generic.List[string]'
                $script:TT.Find = (Get-Command Find-TcpkManagedReferenceFiles).ScriptBlock
                Mock Find-TcpkManagedReferenceFiles { $script:TT.Looked.Add([IO.Path]::GetFileName($Path)); & $script:TT.Find -Map $Map -Path $Path -Dirs $Dirs -NameFolders:$NameFolders }
            }) $script:B
            $f.Evidence | Should -Match 'app-image=[^|]*App4\.exe'
            $f.Evidence | Should -Match 'boundary=true'
            $looked = InModuleScope TCPK { @($script:TT.Looked) }
            @($looked | Where-Object { $_ -eq 'Core.dll' }).Count | Should -Be 1
            @($looked).Count | Should -Be 8
        }
        It 'follows references at most as far as the limit and says so' {
            $f = @(Invoke-Managed -Root (New-Service) -Run $script:System -Acl @{ '' = $script:MfAddFile } -Then { $script:TcpkManagedMaxReads = 0 })
            InModuleScope TCPK { $script:TcpkManagedMaxReads = 3000 }
            (Get-OnlyFinding $f $script:B).Evidence | Should -Match 'app-link=same-folder'
            (Select-Rule $f 'pinvoke.not-evaluated')[0].Evidence | Should -Match 'were not followed to the end'
        }
    }
}
