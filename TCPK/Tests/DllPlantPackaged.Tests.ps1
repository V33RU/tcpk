#requires -Version 5.1
# DLL imports of a program in an MSIX package (TCPK/Private/_PackageContext.ps1). Such a program does not
# search the current directory or PATH, and the permissions of a copy of the package say nothing about
# the installed one. Host state is mocked by Invoke-Ldr of DllLoaderContext.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    foreach ($x in @(@('DllPlantNative', @('New-TestPe')), @('DllLoaderContext', @('Imp', 'New-FixDir', 'Invoke-Ldr', 'Find-Stem')))) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) "$($x[0]).Tests.ps1"), [ref]$null, [ref]$null)
        foreach ($n in $x[1]) {
            $script:FnName = $n
            $fn = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $script:FnName }, $true)
            . ([scriptblock]::Create($fn.Extent.Text))
        }
    }
    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-pkg-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    $script:GrantNone = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }
    $script:GrantUsers = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') }
    $script:Plant = @([pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 0 })
    $script:Three = @('Test-TcpkPhantomDlls', 'Test-TcpkPeImports', 'Test-TcpkDllSideload')

    # A package with app\agent.exe. -Installed puts it below WindowsApps. Returns { Root; App; Exe; Svc }.
    function New-Package {
        param([string]$Name, [switch]$Installed, [string[]]$Imports = @('tcpkghost.dll'), [string]$Extra = '', [string]$AppAttr = '',
            [string]$Applications = '', [switch]$NoBlockMap, [string]$Manifest = '')
        $root = New-FixDir $Name
        if ($Installed) { $root = Join-Path (Join-Path $root 'WindowsApps') 'Acme.Agent_1.0.0.0_x64__8wekyb3d8bbwe' }
        $app = Join-Path $root 'app'
        New-Item -ItemType Directory -Path $app -Force | Out-Null
        if (-not $Applications) { $Applications = "<Applications><Application Id=""App"" Executable=""app\agent.exe"" EntryPoint=""Windows.FullTrustApplication"" $AppAttr /></Applications>" }
        if (-not $Manifest) {
            $Manifest = '<?xml version="1.0" encoding="utf-8"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" ' +
                'xmlns:uap6="http://schemas.microsoft.com/appx/manifest/uap/windows10/6" xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10" ' +
                'xmlns:desktop6="http://schemas.microsoft.com/appx/manifest/desktop/windows10/6">' +
                "<Identity Name=""Acme.Agent"" Publisher=""CN=Acme"" Version=""1.0.0.0"" />$Applications$Extra</Package>"
        }
        [IO.File]::WriteAllText((Join-Path $root 'AppxManifest.xml'), $Manifest)
        if (-not $NoBlockMap) { [IO.File]::WriteAllText((Join-Path $root 'AppxBlockMap.xml'), '<BlockMap/>') }
        $exe = Join-Path $app 'agent.exe'
        $null = New-TestPe -Path $exe -Imports @($Imports | ForEach-Object { Imp $_ })
        [pscustomobject]@{ Root = $root; App = $app; Exe = $exe; Svc = @(@{ Path = $exe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' }) }
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Installed package' {
    It 'reports no missing name that nobody can plant, writable PATH directory or not' {
        $p = New-Package 'closed' -Installed
        @(Invoke-Ldr -Path $p.Root -Win -Checks $script:Three -Services $p.Svc -Grants $script:GrantNone -PathPlant $script:Plant).Count | Should -Be 0
    }
    It 'reports it as before when the program is not in a package' {
        $d = New-FixDir 'plain'
        $exe = Join-Path $d 'agent.exe'
        $null = New-TestPe -Path $exe -Imports @((Imp 'tcpkghost.dll'))
        $f = @(Invoke-Ldr -Path $d -Win -Services @(@{ Path = $exe; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' }) -Grants $script:GrantNone -PathPlant $script:Plant)
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'reports a name a standard user can plant beside the program, with the boundary' {
        $p = New-Package 'open' -Installed
        $f = @(Invoke-Ldr -Path $p.Root -Win -Services $p.Svc -WritableDirs @($p.App) -PathPlant $script:Plant)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'packaged=Acme\.Agent'
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Evidence | Should -Not -Match 'path-plant='
        $f[0].Description | Should -Match 'without the current directory and PATH'
    }
    It 'measures the root of the package and other folders it searches, as a lead' {
        $ovr = '<Extensions><uap6:Extension Category="windows.loaderSearchPathOverride"><uap6:LoaderSearchPathOverride><uap6:LoaderSearchPathEntry FolderPath="libs\x64" /></uap6:LoaderSearchPathOverride></uap6:Extension></Extensions>'
        $p = New-Package 'dirs' -Installed -Extra $ovr
        $libs = Join-Path (Join-Path $p.Root 'libs') 'x64'
        New-Item -ItemType Directory -Path $libs -Force | Out-Null
        foreach ($w in @($p.Root, $libs)) {
            $f = @(Invoke-Ldr -Path $p.Root -Win -Services $p.Svc -WritableDirs @($w))
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Inferred'
            $f[0].Evidence.Contains("load-dir=$w;") | Should -BeTrue
            $f[0].Evidence | Should -Not -Match 'boundary=true'
        }
        # A file shipped there is found.
        [IO.File]::WriteAllText((Join-Path $libs 'tcpkghost.dll'), 'x')
        @(Invoke-Ldr -Path $p.Root -Win -WritableDirs @($libs)).Count | Should -Be 0
    }
    It 'takes no folder outside the package from the manifest' {
        $ovr = '<Extensions><uap6:Extension Category="windows.loaderSearchPathOverride"><uap6:LoaderSearchPathOverride><uap6:LoaderSearchPathEntry FolderPath="..\other" /><uap6:LoaderSearchPathEntry FolderPath="D:\x" /><uap6:LoaderSearchPathEntry FolderPath="libs" /></uap6:LoaderSearchPathOverride></uap6:Extension></Extensions>'
        $p = New-Package 'outside' -Installed -Extra $ovr
        $r = InModuleScope TCPK -Parameters @{ a = $p.App } { param($a) Clear-TcpkDllResolveCache; (Get-TcpkPackageContext -Dir $a).SearchDirs }
        $r | Should -Be @($p.Root, (Join-Path $p.Root 'libs'))
    }
    It 'finds the manifest when only the folder of the program is scanned' {
        $p = New-Package 'sub' -Installed
        @(Invoke-Ldr -Path $p.App -Win -Grants $script:GrantNone -PathPlant $script:Plant).Count | Should -Be 0
    }
    It 'closes a DLL that no program of the package imports' {
        $p = New-Package 'plugin' -Installed -Imports 'kernel32.dll'
        $null = New-TestPe -Path (Join-Path $p.App 'plugin.dll') -Imports @((Imp 'tcpkghost.dll'))
        @(Find-Stem (Invoke-Ldr -Path $p.Root -Win -Grants $script:GrantNone) 'tcpkghost.dll').Count | Should -Be 0
    }
    It 'leaves the folder of a private assembly to the side-by-side manifest that names it' {
        $p = New-Package 'sxs' -Installed
        $r = InModuleScope TCPK -Parameters @{ e = $p.Exe; a = $p.App; r = $p.Root } {
            param($e, $a, $r)
            Mock Get-TcpkImporterLoaderContext { New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system') -HostToken 'x' }
            Clear-TcpkDllResolveCache
            foreach ($c in 'sxs-private-missing', 'phantom') {
                $v = Resolve-TcpkDllPlantability -Name 'tcpkghost.dll' -ImporterPath $e -AppDir $a
                $v.Class = $c
                $v.Confidence = 'Confirmed'
                $v.LoadDir = [IO.Path]::Combine($a, 'asm')
                $v.Writable = [pscustomobject]@{ Writable = $true; By = 'x'; Evaluated = $true; Why = '' }
                (Get-TcpkDllPlantContext -Verdict $v -ImporterPath $e -Root $r).Boundary
            }
        }
        $r | Should -Be @($true, $false)
    }
    It 'keeps a System32 name with a protected load directory at LOW' {
        $p = New-Package 's32' -Installed -Imports 'tcpksys.dll'
        $f = @(Invoke-Ldr -Path $p.Root -Win -Grants $script:GrantNone -Sys 'tcpksys.dll')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
    }
    It 'tells the current directory check that the directory is not searched' {
        $p = New-Package 'cwd' -Installed
        InModuleScope TCPK -Parameters @{ e = $p.Exe; a = $p.App } {
            param($e, $a)
            Clear-TcpkDllResolveCache
            (Resolve-TcpkDllPlantability -Name 'tcpkghost.dll' -ImporterPath $e -AppDir $a).DependentLoadNoCwdPath
        } | Should -BeTrue
    }
}

Describe 'Copy of a package' {
    It 'measures no permissions and writes one record for all names (<Os>)' -ForEach @(@{ Os = 'Windows'; Win = $true }, @{ Os = 'another system'; Win = $false }) {
        $p = New-Package "copy-$Win" -Imports 'tcpkghost.dll', 'version.dll', 'tcpkother.dll'
        $f = @(Invoke-Ldr -Path $p.Root -Win:$Win -Services $p.Svc -Grants $script:GrantUsers -PathPlant $script:Plant -Sys 'version.dll')
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.packaged-not-evaluated'
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Match 'not evaluated \(3\)'
        foreach ($n in 'tcpkghost.dll', 'version.dll', 'tcpkother.dll') { $f[0].Evidence.Contains("$n (agent.exe)") | Should -BeTrue }
    }
    It 'gives the same Subject, Dimension and value from all three checks' {
        $p = New-Package 'three' -Imports 'version.dll'
        $f = @(Invoke-Ldr -Path $p.Root -Win -Checks $script:Three -Grants $script:GrantUsers -Sys 'version.dll')
        $f.Count | Should -Be 3
        @($f | ForEach-Object { "$($_.RuleId)|$($_.Subject)|$($_.Dimension)|$($_.ObsValue)" } | Select-Object -Unique).Count | Should -Be 1
        @($f | Where-Object { $_.Basis -eq 'Measured' }).Count | Should -Be 1
    }
    It 'writes nothing when every import is satisfied' {
        $p = New-Package 'clean' -Imports 'tcpkdep.dll'
        $null = New-TestPe -Path (Join-Path $p.Root 'tcpkdep.dll')
        @(Invoke-Ldr -Path $p.Root -Win -Checks $script:Three -Grants $script:GrantUsers).Count | Should -Be 0
    }
}

Describe 'What is not taken for a package' {
    It '<Case>' -ForEach @(
        @{ Case = 'a manifest left beside the program, without AppxBlockMap.xml'; A = @{ NoBlockMap = $true } }
        @{ Case = 'a package with the program outside'; A = @{ Extra = '<Properties><uap10:AllowExternalContent>true</uap10:AllowExternalContent></Properties>' } }
        @{ Case = 'a framework package'; A = @{ Extra = '<Properties><Framework>true</Framework></Properties>' } }
        @{ Case = 'a package without a program'; A = @{ Applications = '<Dependencies />' } }
        @{ Case = 'a package with folders the user may change'; A = @{ Extra = '<Extensions><desktop6:Extension Category="windows.mutablePackageDirectories"><desktop6:MutablePackageDirectories><desktop6:MutablePackageDirectory Target="mods" /></desktop6:MutablePackageDirectories></desktop6:Extension></Extensions>' } }
        @{ Case = 'a program declared as win32App'; A = @{ AppAttr = 'uap10:RuntimeBehavior="win32App"' } }
        @{ Case = 'a manifest that does not parse'; A = @{ Manifest = '<Package' } }
    ) {
        $p = New-Package ('not-' + [guid]::NewGuid().ToString('N')) @A
        $f = @(Invoke-Ldr -Path $p.Root -Win -Services $p.Svc -Grants $script:GrantNone -PathPlant $script:Plant)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.phantom-dll'
        $f[0].Evidence | Should -Match 'path-plant='
        $f[0].Evidence | Should -Not -Match 'packaged='
    }
    It 'is decided again for the next target' {
        $p = New-Package 'again' -NoBlockMap
        $r = InModuleScope TCPK -Parameters @{ a = $p.App; r = $p.Root } {
            param($a, $r)
            Clear-TcpkDllResolveCache
            $null -ne (Get-TcpkPackageContext -Dir $a)
            [IO.File]::WriteAllText([IO.Path]::Combine($r, 'AppxBlockMap.xml'), '<BlockMap/>')
            Clear-TcpkDllResolveCache
            $null -ne (Get-TcpkPackageContext -Dir $a)
        }
        $r | Should -Be @($false, $true)
    }
    It 'reads AllowExternalContent=false as a normal package' {
        $p = New-Package 'ext-false' -Extra '<Properties><uap10:AllowExternalContent>false</uap10:AllowExternalContent></Properties>'
        @(Invoke-Ldr -Path $p.Root -Win -Grants $script:GrantNone)[0].RuleId | Should -Be 'dllsearch.packaged-not-evaluated'
    }
}
