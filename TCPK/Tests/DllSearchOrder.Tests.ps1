#requires -Version 5.1
# What narrows or redirects the DLL search of an importer, and what the import-table DLL checks
# make of it:
#   DependentLoadFlags other than 0x800, and SetDefaultDllDirectories in the import table
#   the image-load policy of the exe in Image File Execution Options (_ImageLoadPolicy.ps1)
#   private side-by-side assemblies (_SxsManifest.ps1)
#   native library folders of a .NET deps.json (_NativeAssets.ps1)
#
# Host state (services, PATH, ACLs, System32, the registry, Get-ProcessMitigation) is mocked, so
# every case gives the same answer on any host. The PE files are byte-built and not runnable.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # The byte-level PE builder of DllPlantNative.Tests.ps1.
    $src = Join-Path (Split-Path $PSCommandPath -Parent) 'DllPlantNative.Tests.ps1'
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-TestPe' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    function Imp([string]$Dll, [string]$Fn = 'F') { return @{ Dll = $Dll; Names = @($Fn) } }
    function Get-Utf8([string]$s) { return [Text.Encoding]::UTF8.GetBytes($s) }

    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dllsearch-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    function New-FixDir([string]$Name) {
        $d = Join-Path $script:FixDir $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }
    function New-Text([string]$Path, [string]$Text) {
        New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($Path)) -Force | Out-Null
        [IO.File]::WriteAllText($Path, $Text)
    }

    # Runs a block inside the module with the host mocked.
    #   -Writable   directories that grant a standard user AddFile; every other ACL reads clean
    #   -NoAcl      every ACL read fails
    #   -Sys        names in the system directory
    #   -Services   exe paths registered as LocalSystem services
    #   -PathPlant  a machine PATH directory a standard user can write
    #   -Ifeo       exe name -> Image File Execution Options entry: @{ Raw = @{}; Error = ''; Policy = <object>; Throw = '' }
    #   -Off        not Windows
    function Invoke-Srch {
        param(
            [Parameter(Mandatory)][scriptblock]$Block, [object[]]$Arg = @(),
            [string[]]$Writable = @(), [switch]$NoAcl, [string[]]$Sys = @(), [string[]]$Services = @(),
            [string]$PathPlant = '', [hashtable]$Ifeo = @{}, [switch]$Off
        )
        InModuleScope TCPK -Parameters @{ o = @{ Block = $Block; Arg = $Arg; W = $Writable; NoAcl = [bool]$NoAcl; Sys = $Sys; Svc = $Services; PP = $PathPlant; Ifeo = $Ifeo; Off = [bool]$Off } } {
            param($o)
            $script:TT = $o
            $script:TT_IfeoReads = 0
            $script:TT_PolicyReads = 0
            $script:TT_WD = @($o.W | ForEach-Object { "$_".TrimEnd('\', '/').ToLowerInvariant() })
            Mock Test-TcpkDllResolveOnWindows { -not $script:TT.Off }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkPlantGrants {
                if ($script:TT.NoAcl) { return [pscustomobject]@{ Ok = $false; Anchor = ''; Needed = ''; Grants = @() } }
                $dir = "$([IO.Path]::GetDirectoryName($Path))".TrimEnd('\', '/').ToLowerInvariant()
                $g = @()
                if ($script:TT_WD -contains $dir) { $g = @('BUILTIN\Users -> WriteData/AddFile') }
                [pscustomobject]@{ Ok = $true; Anchor = $dir; Needed = 'WriteData/AddFile'; Grants = $g }
            }
            Mock Test-TcpkDllInSystemDirs { if ($script:TT.Off) { return $null }; return ($script:TT.Sys -contains $Stem) }
            Mock Get-TcpkKnownDllObjectNames { ,[string[]]@() }
            Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
            Mock Get-TcpkPathFirstHolder { -1 }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkMachinePathPlantDirs {
                if ($script:TT.PP) { [pscustomobject]@{ Dir = $script:TT.PP; Exists = $true; Anchor = $script:TT.PP; By = 'BUILTIN\Users -> WriteData/AddFile' } }
            }
            $map = @{}
            foreach ($s in $o.Svc) { Add-TcpkLoaderEntry -Map $map -Key (ConvertTo-TcpkLoaderKey $s) -Context (New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system') }
            $script:TT_Host = [pscustomobject]@{ Map = $map; Services = 'evaluated'; Tasks = 'evaluated'; ServiceDlls = 'evaluated' }
            Mock Get-TcpkLoaderHostIndex { $script:TT_Host }
            Mock Read-TcpkRegKeyRaw {
                $script:TT_IfeoReads++
                $leaf = $Key.Substring($Key.LastIndexOf('\') + 1)
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                $e = $script:TT.Ifeo[$leaf]
                if (-not $e) { return $r }
                $r.Exists = $true
                if ($e.Error) { $r.Ok = $false; $r.Error = $e.Error; return $r }
                $vals = $e.Raw
                if ($null -eq $vals) { $vals = @{ MitigationOptions = [byte[]]@(1, 0) } }
                $r.Values = @($vals.Keys | ForEach-Object { [pscustomobject]@{ Name = $_; Kind = 'Binary'; Value = $vals[$_] } })
                $r
            }
            Mock Read-TcpkIfeoMitigation {
                $script:TT_PolicyReads++
                $e = $script:TT.Ifeo[$Name]
                if ($e.Throw) { throw $e.Throw }
                $e.Policy
            }
            Clear-TcpkDllResolveCache -IncludeHostConstant
            try {
                $sb = $o.Block
                $argv = $o.Arg
                & ([scriptblock]::Create($sb.ToString())) @argv
            } finally {
                Clear-TcpkDllResolveCache -IncludeHostConstant
                Clear-TcpkLoaderContextCache -IncludeHost
            }
        }
    }
    # One check over a tree. Splat the host state of Invoke-Srch.
    function Invoke-Check([string]$Path, [hashtable]$HostState = @{}, [string]$Check = 'Test-TcpkPhantomDlls') {
        @(Invoke-Srch @HostState -Arg @($Path, $Check) -Block { param($p, $c) & $c -Path $p })
    }
    function Invoke-Res([hashtable]$A, [hashtable]$HostState = @{}) {
        Invoke-Srch @HostState -Arg @($A) -Block { param($a) Resolve-TcpkDllPlantability @a }
    }
    function Find-Stem([object[]]$F, [string]$Stem) { @($F | Where-Object { ("$($_.Subject)" -split '\|')[-1] -eq $Stem }) }

    # What Get-ProcessMitigation returns, cut to the parts that are read.
    function New-Policy([hashtable]$Image = @{}, [hashtable]$Signature = @{}) {
        $img = @{ PreferSystem32 = 'NOTSET'; BlockRemoteImageLoads = 'NOTSET'; BlockLowLabelImageLoads = 'NOTSET'; AuditPreferSystem32 = 'NOTSET' }
        foreach ($k in $Image.Keys) { $img[$k] = $Image[$k] }
        $sig = @{ MicrosoftSignedOnly = 'NOTSET'; AuditMicrosoftSignedOnly = 'NOTSET' }
        foreach ($k in $Signature.Keys) { $sig[$k] = $Signature[$k] }
        [pscustomobject]@{ ImageLoad = [pscustomobject]$img; BinarySignature = [pscustomobject]$sig }
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) {
        Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'DependentLoadFlags: which directories stay in the search' {
    It '<flags>: <label>' -ForEach @(
        @{ flags = 0;      restricted = $false; noDir = $false; s32 = $false; tokens = '';                              label = 'no restriction' }
        @{ flags = 0x2000; restricted = $false; noDir = $false; s32 = $false; tokens = '';                              label = 'SAFE_CURRENT_DIRS is not a search flag' }
        @{ flags = 0x100;  restricted = $true;  noDir = $false; s32 = $false; tokens = 'dependent-load-flags=0x100';    label = 'importer folder' }
        @{ flags = 0x200;  restricted = $true;  noDir = $false; s32 = $false; tokens = 'dependent-load-flags=0x200';    label = 'application directory' }
        @{ flags = 0x400;  restricted = $true;  noDir = $true;  s32 = $false; tokens = 'dependent-load-flags=0x400';    label = 'only directories added at run time' }
        @{ flags = 0x800;  restricted = $true;  noDir = $true;  s32 = $true;  tokens = 'dependent-load-flags=0x800';    label = 'System32 only' }
        @{ flags = 0xC00;  restricted = $true;  noDir = $true;  s32 = $true;  tokens = 'dependent-load-flags=0x800;dependent-load-user-dirs=true'; label = 'System32 and directories added at run time' }
        @{ flags = 0x1000; restricted = $true;  noDir = $false; s32 = $false; tokens = 'dependent-load-flags=0x1000';   label = 'default directories' }
        @{ flags = 0x1800; restricted = $true;  noDir = $false; s32 = $false; tokens = 'dependent-load-flags=0x1800';   label = 'default directories with System32 named again' }
    ) {
        $i = InModuleScope TCPK -Parameters @{ f = $flags } { param($f) Get-TcpkDependentLoadInfo -Flags $f }
        $i.Restricted | Should -Be $restricted
        $i.NoPlantDir | Should -Be $noDir
        $i.System32Only | Should -Be $s32
        ($i.Tokens -join ';') | Should -Be $tokens
    }
}

Describe 'The directory that decides, of several that are searched' {
    It '<label>' -ForEach @(
        @{ label = 'the writable one, wherever it comes';              dirs = @('clean', 'unread', 'open'); want = 'open' }
        @{ label = 'one that was not read, rather than a clean one';   dirs = @('clean', 'unread');         want = 'unread' }
        @{ label = 'the first when all are clean';                     dirs = @('clean', 'clean2');         want = 'clean' }
        @{ label = 'none for an empty list';                           dirs = @('', $null);                 want = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ d = $dirs } {
            param($d)
            Mock Get-TcpkDllLoadDirWritable { [pscustomobject]@{ Writable = ($Dir -eq 'open'); By = ''; Evaluated = ($Dir -ne 'unread') } }
            Select-TcpkPlantSearchDir -Dirs $d
        }
        $r.Dir | Should -Be $want
    }
}

Describe 'DependentLoadFlags on a static import' {
    BeforeAll {
        $script:Flag = @{}
        foreach ($f in 0, 0x100, 0x400, 0x800, 0xC00, 0x200, 0x1000, 0x1800) {
            $d = New-FixDir ('dlf-{0:X}' -f $f)
            $null = New-TestPe -Path (Join-Path $d 'svc.exe') -LoadConfigSize 0x100 -DependentLoadFlags $f -Imports @((Imp 'tcpkghost.dll')) -DelayImports @((Imp 'tcpklazy.dll'))
            $script:Flag[$f] = $d
        }
        function Get-Flag([int]$F, [string]$Stem = 'tcpkghost.dll', [switch]$DirWritable, [switch]$NoAcl, [string]$Check = 'Test-TcpkPhantomDlls') {
            $d = $script:Flag[$F]
            $h = @{ Services = @((Join-Path $d 'svc.exe')); PathPlant = 'C:\Tools'; NoAcl = $NoAcl }
            if ($DirWritable) { $h.Writable = @($d) }
            $r = @(Find-Stem (Invoke-Check $d $h $Check) $Stem)
            $r.Count | Should -Be 1
            $r[0]
        }
    }
    It 'without flags a SYSTEM service reaches the writable PATH directory (reference case)' {
        $f = Get-Flag 0
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
    }
    It '<_>: no PATH pairing, no boundary, LOW and Inferred when the directory is not writable' -ForEach @(0x200, 0x1000, 0x1800, 0x100) {
        foreach ($check in 'Test-TcpkPhantomDlls', 'Test-TcpkPeImports') {
            $f = Get-Flag $_ -Check $check
            $f.Severity | Should -Be 'LOW'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match ('dependent-load-flags=0x{0:X}(;|$)' -f $_)
            $f.Evidence | Should -Not -Match 'path-plant=|boundary=true|plant-blocked='
            $f.Description | Should -Not -Match 'the search reaches the current directory and PATH'
        }
    }
    It '<_>: a writable application directory is still searched, so HIGH, Confirmed, boundary' -ForEach @(0x200, 0x1000, 0x1800) {
        $f = Get-Flag $_ -DirWritable
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match 'plant-dir=.*; boundary=true'
    }
    It '0x1000: an ACL that was not read keeps MEDIUM' {
        $f = Get-Flag 0x1000 -NoAcl
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Match 'load-dir writable=not-evaluated'
    }
    It '<_>: neither directory is searched, so LOW and no boundary even when it is writable' -ForEach @(0x400, 0x800, 0xC00) {
        $f = Get-Flag $_ -DirWritable
        $f.Severity | Should -Be 'LOW'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'plant-blocked=dependent-load-flags'
        $f.Evidence | Should -Not -Match 'path-plant=|boundary=true'
    }
    It 'does not touch the delay import of the same importer' {
        $f = Get-Flag 0x1000 -Stem 'tcpklazy.dll'
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Not -Match 'dependent-load-flags'
        $f.Evidence | Should -Match 'path-plant='
    }

    Context 'a DLL no exe is seen to load' {
        BeforeAll {
            $script:PlugRoot = New-FixDir 'dlf-plugin'
            $script:PlugDir = New-FixDir 'dlf-plugin/plugins'
            $null = New-TestPe -Path (Join-Path $script:PlugDir 'own.dll') -LoadConfigSize 0x100 -DependentLoadFlags 0x900 -Imports @((Imp 'tcpkown.dll'))
            $null = New-TestPe -Path (Join-Path $script:PlugDir 'def.dll') -LoadConfigSize 0x100 -DependentLoadFlags 0x1000 -Imports @((Imp 'tcpkdef.dll'))
            $null = New-TestPe -Path (Join-Path $script:PlugDir 'both.dll') -LoadConfigSize 0x100 -DependentLoadFlags 0x1100 -Imports @((Imp 'tcpkboth.dll'))
        }
        It '0x100 takes the plant from the importer folder: MEDIUM there without a privileged loader, Inferred because the flag decides it' {
            $f = (Find-Stem (Invoke-Check $script:PlugRoot @{ Writable = @($script:PlugDir) }) 'tcpkown.dll')[0]
            $f.Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:PlugDir) + '; load-dir writable=true')
            $f.Severity | Should -Be 'MEDIUM'
            $f.Confidence | Should -Be 'Inferred'
        }
        It '0x100 alone does not search the scan root' {
            $f = (Find-Stem (Invoke-Check $script:PlugRoot @{ Writable = @($script:PlugRoot) }) 'tcpkown.dll')[0]
            $f.Severity | Should -Be 'LOW'
        }
        It '0x1100 searches both and reports the writable one' {
            $f = (Find-Stem (Invoke-Check $script:PlugRoot @{ Writable = @($script:PlugRoot) }) 'tcpkboth.dll')[0]
            $f.Evidence | Should -Match ('load-dir=' + [regex]::Escape($script:PlugRoot) + '; load-dir writable=true')
            $f.Severity | Should -Be 'MEDIUM'
        }
        It '0x1000 stays MEDIUM: a clean scan root does not prove the unknown application directory clean' {
            $f = (Find-Stem (Invoke-Check $script:PlugRoot) 'tcpkdef.dll')[0]
            $f.Severity | Should -Be 'MEDIUM'
            $f.Description | Should -Match 'its application directory is not known'
            $f.Description | Should -Not -Match 'later on the search path'
        }
        It 'claims no boundary for a folder searched only because of 0x100' {
            $r = Invoke-Srch -Writable @($script:PlugDir) -Arg @($script:PlugRoot, (Join-Path $script:PlugDir 'own.dll')) -Block {
                param($root, $dll)
                Mock Get-TcpkImporterLoaderContext { New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'service' -Name 'X' -Account 'LocalSystem' -Class 'system') -HostToken 'x' }
                $v = Resolve-TcpkDllPlantability -Name 'tcpkown.dll' -ImporterPath $dll -AppDir $root
                Get-TcpkDllPlantContext -Verdict $v -ImporterPath $dll -Root $root
            }
            $r.Writable | Should -BeTrue
            $r.Boundary | Should -BeFalse
        }
    }

    It 'the side-load check scores 0x1800 in a writable directory like an importer without flags' {
        $d = New-FixDir 'dlf-side'
        $null = New-TestPe -Path (Join-Path $d 'svc.exe') -LoadConfigSize 0x100 -DependentLoadFlags 0x1800 -Imports @((Imp 'version.dll'))
        $f = @(Invoke-Check $d @{ Writable = @($d); Sys = @('version.dll'); Services = @((Join-Path $d 'svc.exe')) } 'Test-TcpkDllSideload')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'svc\.exe \[dependent-load-flags=0x1800\]'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
}

Describe 'SetDefaultDllDirectories and delay imports' {
    BeforeAll {
        $script:K32 = @{ Dll = 'KERNEL32.dll'; Names = @('SetDefaultDllDirectories', 'ExitProcess') }
        $script:CtlDir = New-FixDir 'ctl'
        $script:CtlExe = Join-Path $script:CtlDir 'svc.exe'
        $null = New-TestPe -Path $script:CtlExe -Imports @($script:K32, (Imp 'tcpkstatic.dll')) -DelayImports @((Imp 'tcpklazy.dll'))
        $script:CtlHost = @{ Services = @($script:CtlExe); PathPlant = 'C:\Tools' }
    }
    It 'is LOW and Inferred without PATH pairing, and stays reported' {
        $f = @(Find-Stem (Invoke-Check $script:CtlDir $script:CtlHost) 'tcpklazy.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'default-dll-directories=imported\(svc\.exe\)'
        $f[0].Evidence | Should -Not -Match 'path-plant=|boundary=true'
    }
    It 'leaves the static import of the same exe alone' {
        $f = (Find-Stem (Invoke-Check $script:CtlDir $script:CtlHost) 'tcpkstatic.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match 'boundary=true'
        $f.Evidence | Should -Not -Match 'default-dll-directories'
    }
    It 'keeps HIGH for a writable load directory, Inferred and without a boundary' {
        $h = $script:CtlHost.Clone(); $h.Writable = @($script:CtlDir)
        $f = (Find-Stem (Invoke-Check $script:CtlDir $h) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It '<label>: changes nothing' -ForEach @(
        @{ label = 'the same function name exported by another DLL'; dll = 'wrapper.dll';  fn = 'SetDefaultDllDirectories'; tok = '' }
        @{ label = 'SetDllDirectoryW, which leaves PATH in the search'; dll = 'KERNEL32.dll'; fn = 'SetDllDirectoryW'; tok = 'set-dll-directory=imported\(svc\.exe\)' }
        @{ label = 'AddDllDirectory'; dll = 'api-ms-win-core-libraryloader-l1-1-0.dll'; fn = 'AddDllDirectory'; tok = 'add-dll-directory=imported\(svc\.exe\)' }
    ) {
        $d = New-FixDir ('ctl-' + $fn + $dll.Length)
        $null = New-TestPe -Path (Join-Path $d 'svc.exe') -Imports @((Imp $dll $fn)) -DelayImports @((Imp 'tcpklazy.dll'))
        $f = (Find-Stem (Invoke-Check $d @{ Services = @((Join-Path $d 'svc.exe')); PathPlant = 'C:\Tools' }) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'boundary=true'
        $f.Evidence | Should -Not -Match 'default-dll-directories'
        if ($tok) { $f.Evidence | Should -Match $tok }
    }

    Context 'a DLL and the exes that load it' {
        BeforeAll {
            function New-Pair([string]$Name, [bool]$SecondHas) {
                $d = New-FixDir $Name
                $null = New-TestPe -Path (Join-Path $d 'a.exe') -Imports @($script:K32, (Imp 'mid.dll'))
                $two = @((Imp 'mid.dll'))
                if ($SecondHas) { $two = @($script:K32, (Imp 'mid.dll')) }
                $null = New-TestPe -Path (Join-Path $d 'b.exe') -Imports $two
                $null = New-TestPe -Path (Join-Path $d 'mid.dll') -Imports @((Imp 'leaf.dll'))
                # leaf.dll imports mid.dll back: the walk to the exes has to survive a cycle.
                $null = New-TestPe -Path (Join-Path $d 'leaf.dll') -Imports @((Imp 'mid.dll')) -DelayImports @((Imp 'tcpklazy.dll'))
                return $d
            }
            $script:PairBoth = New-Pair 'ctl-both' $true
            $script:PairOne = New-Pair 'ctl-one' $false
        }
        It 'finds every exe whose import closure reaches the DLL' {
            $r = Invoke-Srch -Arg @($script:PairBoth) -Block { param($d) Get-TcpkImporterProcessImages -ImporterPath ([IO.Path]::Combine($d, 'leaf.dll')) -Root $d }
            $r.Known | Should -BeTrue
            @($r.Paths | ForEach-Object { [IO.Path]::GetFileName($_) }) | Should -Be @('a.exe', 'b.exe')
        }
        It 'counts when all of them import the function' {
            $f = (Find-Stem (Invoke-Check $script:PairBoth) 'tcpklazy.dll')[0]
            $f.Severity | Should -Be 'LOW'
            $f.Evidence | Should -Match 'default-dll-directories=imported\(a\.exe\)'
        }
        It 'does not count when one of them does not' {
            $f = (Find-Stem (Invoke-Check $script:PairOne) 'tcpklazy.dll')[0]
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Not -Match 'default-dll-directories'
        }
        It 'does not count when the import walk stopped at its cap' {
            $r = Invoke-Srch -Arg @($script:PairBoth) -Block {
                param($d)
                $keep = $script:TcpkLoaderClosureCap
                $script:TcpkLoaderClosureCap = 3
                try { Get-TcpkImporterProcessImages -ImporterPath ([IO.Path]::Combine($d, 'mid.dll')) -Root $d } finally { $script:TcpkLoaderClosureCap = $keep }
            }
            $r.Known | Should -BeFalse
            @($r.Paths).Count | Should -Be 0
        }
    }
}

Describe 'Image-load policy from Image File Execution Options' {
    BeforeAll {
        $script:PolDir = New-FixDir 'pol'
        $script:PolExe = Join-Path $script:PolDir 'svc.exe'
        $null = New-TestPe -Path $script:PolExe -Imports @((Imp 'tcpkghost.dll'), (Imp 'tcpksys.dll'))
        function Get-Pol($Entry, [string]$Stem = 'tcpkghost.dll', [string]$Check = 'Test-TcpkPhantomDlls') {
            $h = @{ Services = @($script:PolExe); Writable = @($script:PolDir); PathPlant = 'C:\Tools'; Sys = @('tcpksys.dll') }
            if ($Entry) { $h.Ifeo = @{ 'svc.exe' = $Entry } }
            $r = @(Find-Stem (Invoke-Check $script:PolDir $h $Check) $Stem)
            $r.Count | Should -Be 1
            $r[0]
        }
    }
    It 'without an entry the writable directory of a SYSTEM service is HIGH with a boundary (reference case)' {
        $f = Get-Pol $null
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'boundary=true'
        $f.Evidence | Should -Not -Match 'image-load-policy'
    }
    It 'MicrosoftSignedOnly: LOW, Inferred, no boundary, still reported' {
        foreach ($check in 'Test-TcpkPhantomDlls', 'Test-TcpkPeImports') {
            $f = Get-Pol @{ Policy = (New-Policy -Signature @{ MicrosoftSignedOnly = 'ON' }) } -Check $check
            $f.Severity | Should -Be 'LOW'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'image-load-policy=ms-signed-only\(ifeo\); plant-blocked=image-load-policy'
            $f.Evidence | Should -Not -Match 'boundary=true'
            $f.Description | Should -Match 'matched by exe file name'
        }
    }
    It 'PreferSystem32: LOW for a System32 name, no effect on a name that is not there' {
        $e = @{ Policy = (New-Policy -Image @{ PreferSystem32 = 'ON' }) }
        $f = Get-Pol $e 'tcpksys.dll'
        $f.Severity | Should -Be 'LOW'
        $f.Evidence | Should -Not -Match 'boundary=true'
        $g = Get-Pol $e 'tcpkghost.dll'
        $g.Severity | Should -Be 'HIGH'
        $g.Confidence | Should -Be 'Confirmed'
        $g.Evidence | Should -Match 'boundary=true'
    }
    It '<label>: no effect on severity' -ForEach @(
        @{ label = 'audit mode only';           img = @{ AuditPreferSystem32 = 'ON' };      sig = @{ AuditMicrosoftSignedOnly = 'ON' }; tok = '' }
        @{ label = 'set to OFF';                img = @{ PreferSystem32 = 'OFF' };          sig = @{ MicrosoftSignedOnly = 'OFF' };     tok = '' }
        @{ label = 'no low-label images';       img = @{ BlockLowLabelImageLoads = 'ON' };  sig = @{}; tok = '' }
        @{ label = 'no images from a share';    img = @{ BlockRemoteImageLoads = 'ON' };    sig = @{}; tok = 'image-load-policy=no-remote\(ifeo\)' }
    ) {
        foreach ($stem in 'tcpkghost.dll', 'tcpksys.dll') {
            $f = Get-Pol @{ Policy = (New-Policy -Image $img -Signature $sig) } $stem
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'boundary=true'
            if ($tok) { $f.Evidence | Should -Match $tok } else { $f.Evidence | Should -Not -Match 'image-load-policy' }
        }
    }
    It '<label>: not credited, and the finding says the entry was not read' -ForEach @(
        @{ label = 'access denied';              e = @{ Error = 'access-denied' } }
        @{ label = 'an entry split by path';     e = @{ Raw = @{ MitigationOptions = [byte[]]@(1); UseFilter = 1 } }; on = $true }
        @{ label = 'the cmdlet fails';           e = @{ Throw = 'not available' } }
        @{ label = 'an object of another shape'; e = @{ Policy = [pscustomobject]@{ DEP = 'ON' } } }
    ) {
        $entry = $e.Clone()
        if ($on) { $entry.Policy = New-Policy -Signature @{ MicrosoftSignedOnly = 'ON' } }
        $f = Get-Pol $entry
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'image-load-policy=not-read\(svc\.exe\)'
        $f.Evidence | Should -Match 'boundary=true'
        $f.Description | Should -Match 'could not be decoded'
    }
    It 'does not run Get-ProcessMitigation for an entry without mitigation options' {
        $r = Invoke-Srch -Ifeo @{ 'svc.exe' = @{ Raw = @{ GlobalFlag = 512 }; Throw = 'must not be called' } } -Arg @($script:PolExe) -Block {
            param($exe)
            $one = Get-TcpkImageLoadPolicy -ImagePath $exe
            @(($null -eq $one), $script:TT_IfeoReads, $script:TT_PolicyReads)
        }
        $r | Should -Be @($true, 1, 0)
    }
    It 'reads nothing off Windows' {
        $r = Invoke-Srch -Off -Ifeo @{ 'svc.exe' = @{ Policy = 'x' } } -Arg @($script:PolDir, $script:PolExe) -Block {
            param($d, $exe)
            $t = (Get-TcpkImporterImageLoadPolicy -ImporterPath $exe -Root $d).Token
            @(($null -eq (Get-TcpkImageLoadPolicy -ImagePath $exe)), $t, $script:TT_IfeoReads)
        }
        $r | Should -Be @($true, '', 0)
    }
    It 'reads the entry again after Clear-TcpkDllResolveCache' {
        $r = Invoke-Srch -Arg @($script:PolDir, $script:PolExe) -Block {
            param($d, $exe)
            $null = Get-TcpkImporterImageLoadPolicy -ImporterPath $exe -Root $d
            $null = Get-TcpkImporterImageLoadPolicy -ImporterPath $exe -Root $d
            $a = $script:TT_IfeoReads
            Clear-TcpkDllResolveCache
            $null = Get-TcpkImporterImageLoadPolicy -ImporterPath $exe -Root $d
            @($a, $script:TT_IfeoReads)
        }
        $r | Should -Be @(1, 2)
    }
    It 'counts for a DLL only when every exe that loads it has the policy (<label>)' -ForEach @(
        @{ label = 'both'; both = $true;  want = 'LOW' }
        @{ label = 'one';  both = $false; want = 'MEDIUM' }
    ) {
        $d = New-FixDir "pol-dll-$label"
        foreach ($x in 'a.exe', 'b.exe') { $null = New-TestPe -Path (Join-Path $d $x) -Imports @((Imp 'mid.dll')) }
        $null = New-TestPe -Path (Join-Path $d 'mid.dll') -Imports @((Imp 'tcpkghost.dll'))
        $pol = @{ Policy = (New-Policy -Signature @{ MicrosoftSignedOnly = 'ON' }) }
        $h = @{ Writable = @($d); Ifeo = @{ 'a.exe' = $pol } }
        if ($both) { $h.Ifeo['b.exe'] = $pol }
        (Find-Stem (Invoke-Check $d $h) 'tcpkghost.dll')[0].Severity | Should -Be $want
    }
    It 'the side-load check does not call a refused plant straightforward' {
        $d = New-FixDir 'pol-side'
        $null = New-TestPe -Path (Join-Path $d 'svc.exe') -Imports @((Imp 'version.dll'))
        $h = @{ Writable = @($d); Sys = @('version.dll'); Services = @((Join-Path $d 'svc.exe')); Ifeo = @{ 'svc.exe' = @{ Policy = (New-Policy -Image @{ PreferSystem32 = 'ON' }) } } }
        $f = @(Invoke-Check $d $h 'Test-TcpkDllSideload')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'svc\.exe \[image-load-policy=prefer-system32\(ifeo\)\]'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Description | Should -Not -Match 'exploitation is straightforward'
    }
    It 'the side-load confidence is that of the importer that gives the severity' {
        $d = New-FixDir 'pol-conf'
        $a = New-FixDir 'pol-conf/a'; $b = New-FixDir 'pol-conf/b'
        # a.exe: delay import under SetDefaultDllDirectories in a writable directory: MEDIUM, Inferred.
        $null = New-TestPe -Path (Join-Path $a 'a.exe') -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('SetDefaultDllDirectories') }) -DelayImports @((Imp 'version.dll'))
        # b.exe: static import in a clean directory: LOW, Confirmed.
        $null = New-TestPe -Path (Join-Path $b 'b.exe') -Imports @((Imp 'version.dll'))
        $f = @(Invoke-Check $d @{ Writable = @($a); Sys = @('version.dll') } 'Test-TcpkDllSideload')
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
    }
}

Describe 'A DLL that a privileged process and another program load' {
    # common.dll is imported by svc.exe (a service of SYSTEM) and by app.exe (whoever starts it). What
    # holds in app.exe must not be reported as if svc.exe did it.
    BeforeAll {
        $k = @{ Dll = 'KERNEL32.dll'; Names = @('SetDefaultDllDirectories', 'ExitProcess') }
        $script:TwoDir = New-FixDir 'two'
        $script:TwoSvc = Join-Path $script:TwoDir 'svc.exe'
        $null = New-TestPe -Path $script:TwoSvc -Imports @($k, (Imp 'common.dll'))
        $null = New-TestPe -Path (Join-Path $script:TwoDir 'app.exe') -Imports @((Imp 'common.dll'))
        $null = New-TestPe -Path (Join-Path $script:TwoDir 'common.dll') -Imports @((Imp 'tcpkghost.dll'), (Imp 'tcpksys.dll')) -DelayImports @((Imp 'tcpklazy.dll'))
        function Find-Two([string]$Stem, [hashtable]$HostState) {
            $HostState.Services = @($script:TwoSvc)
            $HostState.Sys = @('tcpksys.dll')
            @(Find-Stem (Invoke-Check $script:TwoDir $HostState) $Stem)[0]
        }
        # acme.dll is the DLL of a service of SYSTEM in -Exe, and app.exe imports it.
        $script:MixDir = New-FixDir 'hosted-and-app'
        $script:MixDll = Join-Path $script:MixDir 'acme.dll'
        $null = New-TestPe -Path (Join-Path $script:MixDir 'app.exe') -Imports @((Imp 'acme.dll'))
        $null = New-TestPe -Path $script:MixDll -Imports @((Imp 'tcpkghost.dll')) -DelayImports @((Imp 'tcpklazy.dll'), (Imp 'shipped.dll'))
        $null = New-TestPe -Path (Join-Path $script:MixDir 'shipped.dll')
        $script:HostDir = New-FixDir 'windows'
        $null = New-TestPe -Path (Join-Path $script:HostDir 'plain.exe') -Imports @((Imp 'KERNEL32.dll'))
        $null = New-TestPe -Path (Join-Path $script:HostDir 'strict.exe') -Imports @($k)
        function Invoke-Mix([hashtable]$HostState, [string]$Exe = 'plain.exe', [string]$Check = 'Test-TcpkPhantomDlls') {
            @(Invoke-Srch @HostState -Arg @($script:MixDir, $script:MixDll, (Join-Path $script:HostDir $Exe), $Check) -Block {
                param($dir, $dll, $exe, $check)
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkFileReplaceGrants { [pscustomobject]@{ Ok = $true; Dir = [IO.Path]::GetDirectoryName($Path); Overwrite = @('BUILTIN\Users -> WriteData/AddFile'); Swap = @(); AddOnly = @() } }
                $hm = @{}
                Add-TcpkLoaderEntry -Map $hm -Key (ConvertTo-TcpkLoaderKey $dll) -Context (New-TcpkLoaderContext -Kind 'service' -Name 'AcmeDll' -Account 'LocalSystem' -Class 'system' -HostImage $exe)
                $script:TT_Host | Add-Member -NotePropertyName Hosted -NotePropertyValue $hm -Force
                & $check -Path $dir
            })
        }
    }
    It 'SetDefaultDllDirectories in the service only: no boundary on PATH for a delay import' {
        $f = Find-Two 'tcpklazy.dll' @{ PathPlant = 'C:\Tools' }
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Not -Match 'boundary=true'
        $f.Evidence.Contains('loader-limited=svc.exe(default-dll-directories)') | Should -BeTrue
    }
    It 'SetDefaultDllDirectories in the service only: a lead in a writable folder' {
        $f = Find-Two 'tcpklazy.dll' @{ Writable = @($script:TwoDir) }
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'leaves the static import of the same DLL alone' {
        foreach ($h in @(@{ PathPlant = 'C:\Tools' }, @{ Writable = @($script:TwoDir) })) {
            $f = Find-Two 'tcpkghost.dll' $h
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Confirmed'
            $f.Evidence | Should -Match 'boundary=true'
            $f.Evidence | Should -Not -Match 'loader-limited='
        }
    }
    It 'a policy of the service that refuses the plant gives MEDIUM without a boundary (<Stem>, <Where>)' -ForEach @(
        @{ Stem = 'tcpkghost.dll'; Where = 'folder' }, @{ Stem = 'tcpkghost.dll'; Where = 'PATH' }, @{ Stem = 'tcpksys.dll'; Where = 'folder' }
    ) {
        $h = @{ Ifeo = @{ 'svc.exe' = @{ Policy = (New-Policy -Signature @{ MicrosoftSignedOnly = 'ON' }) } } }
        if ($Where -eq 'PATH') { $h.PathPlant = 'C:\Tools' } else { $h.Writable = @($script:TwoDir) }
        $f = Find-Two $Stem $h
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Not -Match 'boundary=true|plant-blocked='
        $f.Evidence.Contains('loader-limited=svc.exe(image-load-policy)') | Should -BeTrue
        $f.Description | Should -Not -Match 'crosses a privilege boundary'
    }
    It 'PreferSystem32 of the service counts for a name System32 has, and for no other' {
        $h = @{ Writable = @($script:TwoDir); Ifeo = @{ 'svc.exe' = @{ Policy = (New-Policy -Image @{ PreferSystem32 = 'ON' }) } } }
        (Find-Two 'tcpksys.dll' $h).Severity | Should -Be 'MEDIUM'
        $f = Find-Two 'tcpkghost.dll' $h
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'boundary=true'
    }
    It 'a policy of the other program changes nothing' {
        $f = Find-Two 'tcpkghost.dll' @{ Writable = @($script:TwoDir); Ifeo = @{ 'app.exe' = @{ Policy = (New-Policy -Signature @{ MicrosoftSignedOnly = 'ON' }) } } }
        $f.Severity | Should -Be 'HIGH'
        $f.Evidence | Should -Match 'boundary=true'
    }
    It 'the static import of a hosted DLL stays a lead when a program imports the DLL too' {
        $f = @(Find-Stem (Invoke-Mix @{ Writable = @($script:MixDir) }) 'tcpkghost.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'the host does not search that folder for a delay import, so it is not HIGH' {
        $f = @(Find-Stem (Invoke-Mix @{ Writable = @($script:MixDir) }) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'nor can a shipped DLL that only such a delay import names be replaced for the host' {
        @(Invoke-Mix @{ } -Check 'Test-TcpkBundledDllReplace' | Where-Object { $_.RuleId -eq 'dllsearch.bundled-replaceable' -and $_.Evidence -match 'dll=shipped\.dll' }).Count | Should -Be 0
    }
    It 'PATH is searched by a host without SetDefaultDllDirectories, and not by one with it' {
        $f = @(Find-Stem (Invoke-Mix @{ PathPlant = 'C:\Tools' }) 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'HIGH'
        $f.Confidence | Should -Be 'Confirmed'
        $f.Evidence | Should -Match 'boundary=true'
        $f = @(Find-Stem (Invoke-Mix @{ PathPlant = 'C:\Tools' } -Exe 'strict.exe') 'tcpklazy.dll')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
}

Describe 'A name that System32 has, with a load directory whose permissions were not read' {
    It 'is a lead: the claim rests on somebody being able to write that directory' {
        $d = New-FixDir 'noacl'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @((Imp 'tcpkghost.dll'), (Imp 'tcpksys.dll'))
        $h = @{ NoAcl = $true; Sys = @('tcpksys.dll') }
        $f = @(Find-Stem (Invoke-Check $d $h) 'tcpksys.dll')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'load-dir writable=not-evaluated'
        @(Invoke-Check $d $h 'Test-TcpkPeImports' | Where-Object { $_.Confidence -eq 'Confirmed' -and $_.Evidence -match 'tcpksys' }).Count | Should -Be 0
        # That nothing supplies a phantom was measured all the same.
        @(Find-Stem (Invoke-Check $d $h) 'tcpkghost.dll')[0].Confidence | Should -Be 'Confirmed'
    }
}

Describe 'Private side-by-side assemblies' {
    BeforeAll {
        function New-AppManifest([string[]]$Assemblies, [string]$Language = '') {
            $deps = ''
            foreach ($a in $Assemblies) {
                $l = ''
                if ($Language) { $l = " language=""$Language""" }
                $deps += "<dependency><dependentAssembly><assemblyIdentity type=""win32"" name=""$a"" version=""1.0.0.0"" processorArchitecture=""amd64""$l/></dependentAssembly></dependency>"
            }
            return "<?xml version=""1.0"" encoding=""UTF-8""?><assembly xmlns=""urn:schemas-microsoft-com:asm.v1"" manifestVersion=""1.0"">$deps</assembly>"
        }
        function New-AsmManifest([string]$Name, [string[]]$Files, [string[]]$DependsOn = @()) {
            $x = ''
            foreach ($f in $Files) { $x += "<file name=""$f""/>" }
            foreach ($a in $DependsOn) { $x += "<dependency><dependentAssembly><assemblyIdentity type=""win32"" name=""$a"" version=""1.0.0.0""/></dependentAssembly></dependency>" }
            return "<?xml version=""1.0"" encoding=""UTF-8""?><assembly xmlns=""urn:schemas-microsoft-com:asm.v1"" manifestVersion=""1.0""><assemblyIdentity type=""win32"" name=""$Name"" version=""1.0.0.0""/>$x</assembly>"
        }
        # An application whose exe imports vendor.dll and depends on Acme.Parts.
        function New-SxsApp([string]$Name, [string]$Assembly = 'Acme.Parts', [string]$Language = '', [int]$Flags = 0) {
            $d = New-FixDir $Name
            $null = New-TestPe -Path (Join-Path $d 'app.exe') -LoadConfigSize 0x100 -DependentLoadFlags $Flags -Imports @((Imp 'vendor.dll')) -ManifestBytes (Get-Utf8 (New-AppManifest @($Assembly) $Language))
            return $d
        }
        function Get-Sxs([string]$Dir, [hashtable]$HostState = @{}) {
            Invoke-Res @{ Name = 'vendor.dll'; ImporterPath = (Join-Path $Dir 'app.exe'); AppDir = $Dir } $HostState
        }
    }
    It 'takes the DLL from <label>' -ForEach @(
        @{ label = 'app\Acme.Parts\Acme.Parts.manifest';       dir = 'Acme.Parts';       lang = '' }
        @{ label = 'app\Acme.Parts.manifest';                  dir = '';                 lang = '' }
        @{ label = 'app\de-DE\Acme.Parts\Acme.Parts.manifest'; dir = 'de-DE/Acme.Parts'; lang = 'de-DE' }
        @{ label = 'the neutral folder when the language one is absent'; dir = 'Acme.Parts'; lang = 'fr-FR' }
    ) {
        $d = New-SxsApp ('sxs-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -Language $lang
        $asm = $d
        if ($dir) { $asm = Join-Path $d $dir }
        New-Text (Join-Path $asm 'Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('vendor.dll'))
        New-Text (Join-Path $asm 'vendor.dll') 'x'
        $v = Get-Sxs $d
        $v.Verdict | Should -Be 'host-resolved'
        $v.Class | Should -Be 'sxs-private'
        [IO.Path]::GetFullPath($v.LoadDir) | Should -Be ([IO.Path]::GetFullPath($asm))
        $v.Writable.Evaluated | Should -BeTrue
        foreach ($check in 'Test-TcpkPhantomDlls', 'Test-TcpkPeImports') {
            @(Find-Stem (Invoke-Check $d @{} $check) 'vendor.dll').Count | Should -Be 0
        }
    }
    It 'reads the assembly manifest embedded in <assembly>.dll' {
        $d = New-SxsApp 'sxs-embedded'
        $asm = New-FixDir 'sxs-embedded/Acme.Parts'
        $null = New-TestPe -Path (Join-Path $asm 'Acme.Parts.dll') -ManifestBytes (Get-Utf8 (New-AsmManifest 'Acme.Parts' @('vendor.dll')))
        New-Text (Join-Path $asm 'vendor.dll') 'x'
        (Get-Sxs $d).Class | Should -Be 'sxs-private'
    }
    It 'follows an assembly the private assembly depends on' {
        $d = New-SxsApp 'sxs-chain'
        New-Text (Join-Path $d 'Acme.Parts/Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('other.dll') @('Acme.Base', 'Acme.Parts'))
        New-Text (Join-Path $d 'Acme.Base/Acme.Base.manifest') (New-AsmManifest 'Acme.Base' @('vendor.dll'))
        New-Text (Join-Path $d 'Acme.Base/vendor.dll') 'x'
        $v = Get-Sxs $d
        $v.Class | Should -Be 'sxs-private'
        $v.ReasonText | Should -Match 'Acme\.Base'
    }
    It 'stays a phantom when <label>' -ForEach @(
        @{ label = 'there is no private assembly';                           name = 'Acme.Parts';      file = '';                                  id = '' }
        @{ label = 'the manifest found is of another assembly';              name = 'Acme.Parts';      file = 'Acme.Parts/Acme.Parts.manifest';     id = 'Other.Parts' }
        @{ label = 'the assembly name climbs out of the application folder'; name = '../sxs-outside/Out'; file = '../sxs-outside/Out.manifest';     id = '../sxs-outside/Out' }
        @{ label = 'the manifest is not well-formed';                        name = 'Acme.Parts';      file = 'Acme.Parts/Acme.Parts.manifest';     id = 'BROKEN' }
    ) {
        $d = New-SxsApp ('sxs-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -Assembly $name
        if ($file) {
            $mf = [IO.Path]::GetFullPath((Join-Path $d $file))
            $text = New-AsmManifest $id @('vendor.dll')
            if ($id -eq 'BROKEN') { $text = (New-AsmManifest 'Acme.Parts' @('vendor.dll')) -replace '</assembly>', '<' }
            New-Text $mf $text
            New-Text (Join-Path ([IO.Path]::GetDirectoryName($mf)) 'vendor.dll') 'x'
        }
        $v = Get-Sxs $d
        $v.Verdict | Should -Be 'phantom-lead'
        $v.Class | Should -Be 'phantom'
    }
    It 'does not follow a file name with a path in it' {
        $d = New-SxsApp 'sxs-filepath'
        New-Text (Join-Path $d 'Acme.Parts/Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('../vendor.dll', '\\host\share\vendor.dll'))
        (Get-Sxs $d).Class | Should -Be 'phantom'
    }
    It 'leaves the shared Microsoft assemblies to their table' {
        $d = New-FixDir 'sxs-vc90'
        $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @((Imp 'msvcr90.dll')) -ManifestBytes (Get-Utf8 (New-AppManifest @('Microsoft.VC90.CRT')))
        New-Text (Join-Path $d 'Microsoft.VC90.CRT/Microsoft.VC90.CRT.manifest') (New-AsmManifest 'Microsoft.VC90.CRT' @('msvcr90.dll'))
        $v = Invoke-Res @{ Name = 'msvcr90.dll'; ImporterPath = (Join-Path $d 'app.exe'); AppDir = $d }
        $v.Verdict | Should -Be 'host-resolved'
        $v.Class | Should -Be 'sxs-assembly'
    }
    It 'for a DLL with its own manifest looks in the DLL folder, then in the application directory' {
        $d = New-FixDir 'sxs-dll'
        $p2 = New-FixDir 'sxs-dll/plug'
        $dll = Join-Path $p2 'plug.dll'
        $null = New-TestPe -Path $dll -Imports @((Imp 'vendor.dll')) -ManifestId 2 -ManifestBytes (Get-Utf8 (New-AppManifest @('Acme.Parts')))
        $a = @{ Name = 'vendor.dll'; ImporterPath = $dll; AppDir = $d }
        (Invoke-Res $a).Class | Should -Be 'phantom'
        New-Text (Join-Path $d 'Acme.Parts/Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('vendor.dll'))
        New-Text (Join-Path $d 'Acme.Parts/vendor.dll') 'x'
        (Invoke-Res $a).LoadDir | Should -Be (Join-Path $d 'Acme.Parts')
        New-Text (Join-Path $p2 'Acme.Parts/Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('vendor.dll'))
        New-Text (Join-Path $p2 'Acme.Parts/vendor.dll') 'x'
        (Invoke-Res $a).LoadDir | Should -Be (Join-Path $p2 'Acme.Parts')
    }
    It 'forgets the assemblies with Clear-TcpkDllResolveCache' {
        $d = New-SxsApp 'sxs-cache'
        $mf = Join-Path $d 'Acme.Parts/Acme.Parts.manifest'
        New-Item -ItemType Directory -Path (Join-Path $d 'Acme.Parts') -Force | Out-Null
        $r = Invoke-Srch -Arg @((Join-Path $d 'app.exe'), $mf, (New-AsmManifest 'Acme.Parts' @('vendor.dll'))) -Block {
            param($exe, $mf, $text)
            $a = (Get-TcpkSxsPrivateAssemblyMap -Path $exe).Count
            [IO.File]::WriteAllText($mf, $text)
            $b = (Get-TcpkSxsPrivateAssemblyMap -Path $exe).Count
            Clear-TcpkDllResolveCache
            @($a, $b, (Get-TcpkSxsPrivateAssemblyMap -Path $exe).Count)
        }
        $r | Should -Be @(0, 0, 1)
    }

    Context 'the assembly lists a file it does not ship' {
        BeforeAll {
            # 0x800 on the importer: the side-by-side step comes first, so the flag must not matter.
            $script:MissDir = New-SxsApp 'sxs-missing' -Flags 0x800
            $script:MissAsm = Join-Path $script:MissDir 'Acme.Parts'
            New-Text (Join-Path $script:MissAsm 'Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('vendor.dll'))
            $script:MissHost = @{ Services = @((Join-Path $script:MissDir 'app.exe')); PathPlant = 'C:\Tools' }
        }
        It 'is HIGH with a boundary when a standard user can write the assembly folder' {
            $h = $script:MissHost.Clone(); $h.Writable = @($script:MissAsm)
            $f = (Find-Stem (Invoke-Check $script:MissDir $h) 'vendor.dll')[0]
            $f.Severity | Should -Be 'HIGH'
            $f.Confidence | Should -Be 'Inferred'
            $f.Evidence | Should -Match 'reason=sxs-private-file-missing'
            $f.Evidence | Should -Match ('plant-dir=' + [regex]::Escape($script:MissAsm) + '; boundary=true')
            $f.Evidence | Should -Not -Match 'path-plant=|dependent-load-flags|plant-blocked'
        }
        It 'is LOW when only the application directory is writable: it is not searched' {
            $h = $script:MissHost.Clone(); $h.Writable = @($script:MissDir)
            $f = (Find-Stem (Invoke-Check $script:MissDir $h) 'vendor.dll')[0]
            $f.Severity | Should -Be 'LOW'
            $f.Evidence | Should -Not -Match 'boundary=true|path-plant='
        }
        It 'is MEDIUM when the ACL was not read' {
            $h = $script:MissHost.Clone(); $h.NoAcl = $true
            (Find-Stem (Invoke-Check $script:MissDir $h) 'vendor.dll')[0].Severity | Should -Be 'MEDIUM'
        }
        It 'is not lowered by SetDefaultDllDirectories for a delay import' {
            $d = New-FixDir 'sxs-missing-delay'
            $null = New-TestPe -Path (Join-Path $d 'app.exe') -Imports @(@{ Dll = 'KERNEL32.dll'; Names = @('SetDefaultDllDirectories') }) -DelayImports @((Imp 'vendor.dll')) -ManifestBytes (Get-Utf8 (New-AppManifest @('Acme.Parts')))
            New-Text (Join-Path $d 'Acme.Parts/Acme.Parts.manifest') (New-AsmManifest 'Acme.Parts' @('vendor.dll'))
            $f = (Find-Stem (Invoke-Check $d @{ NoAcl = $true }) 'vendor.dll')[0]
            $f.Severity | Should -Be 'MEDIUM'
            $f.Evidence | Should -Not -Match 'default-dll-directories'
        }
    }
}

Describe 'Native library folders from deps.json' {
    BeforeAll {
        # -Assets: relative path -> @{ rid; assetType }
        function New-Deps([string]$Dir, [System.Collections.IDictionary]$Assets, [string]$Name = 'app.deps.json') {
            $doc = [ordered]@{
                runtimeTarget = @{ name = '.NETCoreApp,Version=v8.0'; signature = '' }
                targets = @{ '.NETCoreApp,Version=v8.0' = [ordered]@{ 'app/1.0.0' = @{ runtime = @{ 'app.dll' = @{} } }; 'Acme.Native/1.2.3' = @{ runtimeTargets = $Assets } } }
            }
            New-Text (Join-Path $Dir $Name) ($doc | ConvertTo-Json -Depth 8)
        }
        function New-NetApp([string]$Name, [System.Collections.IDictionary]$Assets, [string[]]$Ship) {
            $d = New-FixDir $Name
            New-Text (Join-Path $d 'app.dll') 'x'
            New-Deps $d $Assets
            foreach ($s in $Ship) { New-Text (Join-Path $d $s) 'x' }
            return $d
        }
        function Get-Net([string]$Dir, [hashtable]$More = @{}, [hashtable]$HostState = @{}) {
            $a = @{ Name = 'acmenative'; ImporterPath = (Join-Path $Dir 'app.dll'); Managed = $true }
            foreach ($k in $More.Keys) { $a[$k] = $More[$k] }
            Invoke-Res $a $HostState
        }
        $script:X64 = 'runtimes/win-x64/native/acmenative.dll'
        $script:X86 = 'runtimes/win-x86/native/acmenative.dll'
        $script:NetDir = New-NetApp 'net-x64' @{ $script:X64 = @{ rid = 'win-x64'; assetType = 'native' } } @($script:X64)
        $script:NetNative = [IO.Path]::GetDirectoryName((Join-Path $script:NetDir $script:X64))
    }
    It 'takes a module from runtimes\win-x64\native' {
        $v = Get-Net $script:NetDir
        $v.Verdict | Should -Be 'app-dir-lead'
        $v.Class | Should -Be 'native-asset'
        [IO.Path]::GetFullPath($v.LoadDir) | Should -Be ([IO.Path]::GetFullPath($script:NetNative))
        $v.Confidence | Should -Be 'Inferred'
        $v.Writable.Evaluated | Should -BeTrue
    }
    It 'reaches the P/Invoke checks without a change there' {
        $g = Invoke-Srch -Arg @((Join-Path $script:NetDir 'app.dll')) -Block {
            param($dll)
            Get-TcpkPInvokeModuleVerdicts -ImporterPath $dll -Rows @([pscustomobject]@{ Kind = 'import'; Module = 'acmenative'; EntryPoint = 'F'; SearchPaths = $null })
        }
        $g.Result.Class | Should -Be 'native-asset'
    }
    It 'finds the deps.json for an assembly in runtimes\win\lib\net8.0' {
        $lib = Join-Path $script:NetDir 'runtimes/win/lib/net8.0/Acme.Client.dll'
        New-Text $lib 'x'
        (Get-Net $script:NetDir @{ ImporterPath = $lib }).Class | Should -Be 'native-asset'
    }
    It 'reads the deps.json of -AppDir and the folders in -ProbeDirs' {
        $other = New-FixDir 'net-other'
        $imp = Join-Path $other 'plugin.dll'
        (Get-Net $other @{ ImporterPath = $imp }).Class | Should -Be 'phantom'
        (Get-Net $other @{ ImporterPath = $imp; AppDir = $script:NetDir }).Class | Should -Be 'native-asset'
        (Get-Net $other @{ ImporterPath = $imp; ProbeDirs = @($script:NetNative) }).Class | Should -Be 'native-asset'
    }
    It 'keeps DefaultDllImportSearchPaths System32 not-plantable' {
        (Get-Net $script:NetDir @{ SearchPaths = 0x800 }).Verdict | Should -Be 'not-plantable'
    }
    It 'does not apply to a native importer' {
        (Get-Net $script:NetDir @{ Managed = $false; ImporterInfo = [pscustomobject]@{ Subsystem = 2; IsPE32Plus = $true; DependentLoadFlags = 0; Imports = @(); DelayImports = @() } }).Class | Should -Be 'phantom'
    }
    It 'keeps a KnownDLL name not-plantable when a file of that name is in the folder' {
        $k = 'runtimes/win-x64/native/kernel32.dll'
        $d = New-NetApp 'net-known' @{ $k = @{ rid = 'win-x64'; assetType = 'native' } } @($k)
        (Get-Net $d @{ Name = 'kernel32' }).Class | Should -Be 'knowndll'
    }
    It 'stays a phantom when <label>' -ForEach @(
        @{ label = 'the asset is declared but not shipped'; path = 'runtimes/win-x64/native/acmenative.dll';   rid = 'win-x64';   type = 'native';  ship = $false }
        @{ label = 'the asset is for Linux';                path = 'runtimes/linux-x64/native/acmenative.dll'; rid = 'linux-x64'; type = 'native';  ship = $true }
        @{ label = 'the asset is a managed one';            path = 'runtimes/win/lib/net8.0/acmenative.dll';   rid = 'win';       type = 'runtime'; ship = $true }
        @{ label = 'the path climbs out of the folder';     path = '../net-outside/acmenative.dll';            rid = 'win-x64';   type = 'native';  ship = $true }
    ) {
        $sh = @()
        if ($ship) { $sh = @($path) }
        $d = New-NetApp ('net-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) @{ $path = @{ rid = $rid; assetType = $type } } $sh
        (Get-Net $d).Class | Should -Be 'phantom'
        # The folder itself does not count either: the host adds it only for an asset it resolved.
        @(Invoke-Srch -Arg @($d) -Block { param($d) Get-TcpkDepsNativeDirs -Dir $d }).Count | Should -Be 0
    }
    It 'survives a deps.json that does not parse' {
        $d = New-FixDir 'net-broken'
        New-Text (Join-Path $d 'app.deps.json') '{ "targets": '
        New-Text (Join-Path $d $script:X64) 'x'
        (Get-Net $d).Class | Should -Be 'phantom'
    }
    It 'x86 only, bitness <bits>: <want>' -ForEach @(
        @{ bits = '';   want = 'native-asset' }
        @{ bits = '32'; want = 'native-asset' }
        @{ bits = '64'; want = 'phantom' }
    ) {
        $d = New-NetApp "net-x86-$bits" @{ $script:X86 = @{ rid = 'win-x86'; assetType = 'native' } } @($script:X86)
        $v = Get-Net $d @{ Bitness = $bits }
        $v.Class | Should -Be $want
        $b = '64'
        if ($bits) { $b = $bits }
        $v.Bitness | Should -Be $b
    }
    It 'prefers the x64 folder when both ship, the x86 one for a 32-bit process' {
        $d = New-NetApp 'net-two' ([ordered]@{ $script:X86 = @{ rid = 'win-x86'; assetType = 'native' }; $script:X64 = @{ rid = 'win-x64'; assetType = 'native' } }) @($script:X64, $script:X86)
        (Get-Net $d).LoadDir | Should -BeLike '*win-x64*'
        (Get-Net $d @{ Bitness = '32' }).LoadDir | Should -BeLike '*win-x86*'
    }
    It 'reports a writable native folder as the load directory of a module that ships nowhere' {
        $v = Get-Net $script:NetDir @{ Name = 'tcpkghost' } @{ Writable = @($script:NetNative) }
        $v.Verdict | Should -Be 'phantom-lead'
        [IO.Path]::GetFullPath($v.LoadDir) | Should -Be ([IO.Path]::GetFullPath($script:NetNative))
        $v.Writable.Writable | Should -BeTrue
        $v.Confidence | Should -Be 'Inferred'
    }
    It 'RID <rid> -> <want>' -ForEach @(
        @{ rid = 'win-x64'; want = 'x64' }
        @{ rid = 'win10-x86'; want = 'x86' }
        @{ rid = 'win-arm64'; want = 'arm64' }
        @{ rid = 'win'; want = '' }
        @{ rid = 'any'; want = '' }
        @{ rid = 'linux-x64'; want = $null }
        @{ rid = 'osx'; want = $null }
        @{ rid = ''; want = $null }
    ) {
        $r = InModuleScope TCPK -Parameters @{ r = $rid } { param($r) $a = Get-TcpkWindowsRidArch -Rid $r; if ($null -eq $a) { 'none' } else { "[$a]" } }
        $w = 'none'
        if ($null -ne $want) { $w = "[$want]" }
        $r | Should -Be $w
    }
    It 'forgets the folders with Clear-TcpkDllResolveCache' {
        $d = New-FixDir 'net-cache'
        New-Text (Join-Path $d $script:X64) 'x'
        New-Deps $d @{}
        $full = New-NetApp 'net-cache-src' @{ $script:X64 = @{ rid = 'win-x64'; assetType = 'native' } } @()
        $r = Invoke-Srch -Arg @($d, (Join-Path $d 'app.deps.json'), (Join-Path $full 'app.deps.json')) -Block {
            param($d, $to, $from)
            $a = @(Get-TcpkDepsNativeDirs -Dir $d).Count
            [IO.File]::WriteAllText($to, [IO.File]::ReadAllText($from))
            $b = @(Get-TcpkDepsNativeDirs -Dir $d).Count
            Clear-TcpkDllResolveCache
            @($a, $b, @(Get-TcpkDepsNativeDirs -Dir $d).Count)
        }
        $r | Should -Be @(0, 0, 1)
    }
}
