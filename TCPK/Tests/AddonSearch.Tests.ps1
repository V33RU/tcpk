#requires -Version 5.1
# Which directories are searched for the imports of a Node.js addon (.node) and of a Python extension
# module (.pyd), TCPK/Private/_AddonSearch.ps1. The runtime loads both by path, so the folder of the
# module is searched and not, or not only, that of the program. Python from 3.8 on leaves out the
# current directory and PATH. Host state is mocked by Invoke-Ldr of DllLoaderContext.Tests.ps1.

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
    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-addon-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null

    $script:GrantNone = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }
    $script:Plant = @([pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 0 })

    # An application with one module in a folder below it. Returns { Root; Dir; File }.
    function New-Addon {
        param([string]$Name, [string]$File = 'mod.node', [string[]]$Imports = @('tcpkghost.dll'), [string[]]$Delay = @(), [int]$Flags = 0, [string]$Sub = 'native')
        $root = New-FixDir $Name
        $dir = Join-Path $root $Sub
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $a = @{ Path = (Join-Path $dir $File); Imports = @($Imports | ForEach-Object { Imp $_ }); DelayImports = @($Delay | ForEach-Object { Imp $_ }) }
        if ($Flags) { $a.LoadConfigSize = 0x100; $a.DependentLoadFlags = $Flags }
        $null = New-TestPe @a
        [pscustomobject]@{ Root = $root; Dir = $dir; File = $a.Path }
    }
    function One($Found, [string]$Stem = 'tcpkghost.dll') { $r = @(Find-Stem $Found $Stem); $r.Count | Should -Be 1; $r[0] }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Version of Python in a file name' {
    It '<Name>: <Want>' -ForEach @(
        @{ Name = 'python311.dll'; Want = 311 }
        @{ Name = 'PYTHON39.DLL'; Want = 309 }
        @{ Name = 'python27.dll'; Want = 207 }
        @{ Name = 'python313t.dll'; Want = 313 }
        @{ Name = 'python312_d.dll'; Want = 312 }
        @{ Name = 'python3.dll'; Want = 0 }
        @{ Name = 'python3_d.dll'; Want = 0 }
        @{ Name = 'pythoncom311.dll'; Want = 0 }
        @{ Name = 'xpython311.dll'; Want = 0 }
        @{ Name = ''; Want = 0 }
    ) {
        InModuleScope TCPK -Parameters @{ n = $Name } { param($n) ConvertTo-TcpkPythonVersion $n } | Should -Be $Want
    }
}

Describe 'Node.js addon' {
    It 'measures the folder of the addon: writable is MEDIUM without a privileged loader, Inferred and no boundary' {
        $a = New-Addon 'node-w'
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Dir))
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'load-dir writable=true'
        $f.Evidence.Contains("load-dir=$($a.Dir);") | Should -BeTrue
        $f.Evidence.Contains('addon-search=own-folder(node)') | Should -BeTrue
        $f.Evidence | Should -Not -Match 'boundary=true'
        $f.Description | Should -Match 'LOAD_WITH_ALTERED_SEARCH_PATH'
        $g = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Dir) -TaskState 'partial')
        $g.Severity | Should -Be 'HIGH' -Because 'a task that loads the addon can have been missed'
        $g.Confidence | Should -Be 'Inferred'
        $g.Evidence | Should -Match 'loader-lookup=incomplete'
    }
    It 'does not count the folder of the program' {
        $a = New-Addon 'node-root'
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Root))
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Confirmed' -Because 'that the name resolves nowhere does not rest on the flag'
    }
    It 'still reaches PATH' {
        $a = New-Addon 'node-path'
        (One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone -PathPlant $script:Plant)).Evidence | Should -Match 'path-plant='
    }
    It 'rates a name System32 has LOW when the folder of the addon is protected' {
        $a = New-Addon 'node-s32' -Imports 'tcpksys.dll'
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Root) -Sys 'tcpksys.dll') 'tcpksys.dll'
        $f.Severity | Should -Be 'LOW'
        $f.Confidence | Should -Be 'Inferred'
    }
    It 'searches a delay import from the program' {
        $a = New-Addon 'node-delay' -Imports @() -Delay 'tcpkghost.dll'
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Root))
        $f.Severity | Should -Be 'MEDIUM'
        $f.Evidence | Should -Match 'load-dir writable=true'
        $f.Evidence.Contains("load-dir=$($a.Root);") | Should -BeTrue
        $f.Evidence | Should -Not -Match 'addon-search='
    }
    It 'lets the flags of the image itself decide' {
        $a = New-Addon 'node-flags' -Flags 0x800
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Dir))
        $f.Severity | Should -Be 'LOW'
        $f.Evidence | Should -Match 'dependent-load-flags=0x800'
        $f.Evidence | Should -Not -Match 'addon-search='
    }
    It 'says that the folder was not evaluated off Windows' {
        $a = New-Addon 'node-off'
        $f = One (Invoke-Ldr -Path $a.Root)
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'load-dir writable=not-evaluated'
    }
}

Describe 'Python extension module' {
    It 'does not report the interpreter it imports' {
        $a = New-Addon 'py-host' -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll'
        $r = Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone
        @(Find-Stem $r 'python311.dll').Count | Should -Be 0
        @(Find-Stem $r 'tcpkghost.dll').Count | Should -Be 1
    }
    It 'reports that name for any other importer' {
        $d = New-FixDir 'py-embed'
        $null = New-TestPe -Path (Join-Path $d 'host.exe') -Imports @((Imp 'python311.dll'))
        @(Find-Stem (Invoke-Ldr -Path $d -Win -Grants $script:GrantNone) 'python311.dll').Count | Should -Be 1
    }
    It 'pairs no PATH directory from 3.8 on (<Py>: <Paired>)' -ForEach @(
        @{ Py = 'python311.dll'; Paired = $false }
        @{ Py = 'python38.dll'; Paired = $false }
        @{ Py = 'python37.dll'; Paired = $true }
        @{ Py = 'python27.dll'; Paired = $true }
        @{ Py = 'python3.dll'; Paired = $true }
    ) {
        $a = New-Addon "py-path-$Py" -File 'mod.pyd' -Imports $Py, 'tcpkghost.dll'
        $f = One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone -PathPlant $script:Plant)
        ($f.Evidence -match 'path-plant=') | Should -Be $Paired
        $f.Evidence.Contains('python-load-flags=0x1100') | Should -Be (-not $Paired)
        $f.Evidence | Should -Not -Match 'dependent-load-flags'
        if (-not $Paired) { $f.Description | Should -Match 'without the current directory and PATH' }
    }
    It 'takes the version of a stable ABI module from the interpreter shipped above it' {
        $a = New-Addon 'py-abi3' -File 'mod.pyd' -Imports 'python3.dll', 'tcpkghost.dll' -Sub 'pkg/core'
        [IO.File]::WriteAllText((Join-Path $a.Root 'python312.dll'), 'x')
        (One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone -PathPlant $script:Plant)).Evidence | Should -Match 'python-load-flags=0x1100'
        # Two versions: the one with the wider search counts.
        [IO.File]::WriteAllText((Join-Path $a.Root 'python37.dll'), 'x')
        $f = One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone -PathPlant $script:Plant)
        $f.Evidence.Contains('addon-search=own-folder(python307)') | Should -BeTrue
        $f.Evidence | Should -Match 'path-plant='
    }
    It 'does not look above the scanned directory' {
        $a = New-Addon 'py-above' -File 'mod.pyd' -Imports 'tcpkghost.dll' -Sub 'app/pkg'
        [IO.File]::WriteAllText((Join-Path $a.Root 'python312.dll'), 'x')
        $f = One (Invoke-Ldr -Path (Join-Path $a.Root 'app') -Win -Grants $script:GrantNone)
        $f.Evidence.Contains('addon-search=unknown(python)') | Should -BeTrue
        $f.Confidence | Should -Be 'Inferred'
        $f.Description | Should -Match 'version of Python that loads this module is not known'
    }
    It 'measures the folder of the module and that of the program (<Where>)' -ForEach @(@{ Where = 'Dir' }, @{ Where = 'Root' }) {
        $a = New-Addon "py-both-$Where" -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll'
        $null = New-TestPe -Path (Join-Path $a.Root 'python.exe') -Imports @((Imp 'python311.dll'))
        $null = New-TestPe -Path (Join-Path $a.Root 'python311.dll')
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.$Where))
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'load-dir writable=true'
        $f.Evidence.Contains("load-dir=$($a.$Where);") | Should -BeTrue
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'measures both folders when the version is not known (<Where>)' -ForEach @(@{ Where = 'Dir' }, @{ Where = 'Root' }) {
        $a = New-Addon "py-unknown-$Where" -File 'mod.pyd'
        $f = One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.$Where))
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'load-dir writable=true'
        $f.Evidence.Contains("load-dir=$($a.$Where);") | Should -BeTrue
        $f.Evidence.Contains('addon-search=unknown(python)') | Should -BeTrue
    }
    It 'is LOW when the program is known and neither folder is writable, MEDIUM when it is not' {
        $a = New-Addon 'py-low' -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll' -Sub 'py/DLLs'
        $py = Split-Path $a.Dir -Parent
        $null = New-TestPe -Path (Join-Path $py 'python311.dll')
        (One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone)).Severity | Should -Be 'MEDIUM'
        $null = New-TestPe -Path (Join-Path $py 'python.exe') -Imports @((Imp 'python311.dll'))
        $f = One (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone)
        $f.Severity | Should -Be 'LOW'
        $f.Confidence | Should -Be 'Inferred'
        $f.Description | Should -Match 'os\.add_dll_directory'
        $f.Description | Should -Not -Match 'DependentLoadFlags'
        # The directory of the program is py, not the scan root.
        (One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($a.Root))).Severity | Should -Be 'LOW'
        (One (Invoke-Ldr -Path $a.Root -Win -WritableDirs @($py))).Severity | Should -Be 'MEDIUM'
    }
    It 'does not call the program known when two folders have one' {
        $a = New-Addon 'py-two' -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll'
        $info = InModuleScope TCPK -Parameters @{ f = $a.File; r = $a.Root } {
            param($f, $r)
            Mock Get-TcpkPythonRuntime { [pscustomobject]@{ Version = 311; Source = 'import'; Dll = 'x/python311.dll'; Dir = 'x' } }
            Mock Get-TcpkImporterProcessImages { [pscustomobject]@{ Known = $true; Paths = @('/one/a.exe', '/two/b.exe') } }
            Get-TcpkImporterAppDirInfo -ImporterPath $f -Root $r
        }
        $info.Known | Should -BeFalse
    }
    It 'takes a DLL beside the interpreter for found' {
        $a = New-Addon 'py-beside' -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll' -Sub '_internal/pkg'
        $int = Split-Path $a.Dir -Parent
        [IO.File]::WriteAllText((Join-Path $int 'python311.dll'), 'x')
        @(Find-Stem (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone) 'tcpkghost.dll').Count | Should -Be 1
        [IO.File]::WriteAllText((Join-Path $int 'tcpkghost.dll'), 'x')
        @(Find-Stem (Invoke-Ldr -Path $a.Root -Win -Grants $script:GrantNone) 'tcpkghost.dll').Count | Should -Be 0
    }
    It 'does not take the interpreter of another version for that of the module' {
        $a = New-Addon 'py-othver' -File 'mod.pyd' -Imports 'python311.dll', 'tcpkghost.dll'
        [IO.File]::WriteAllText((Join-Path $a.Dir 'python39.dll'), 'x')
        foreach ($n in 'python311.dll', 'tcpkghost.dll') { [IO.File]::WriteAllText((Join-Path $a.Root $n), 'x') }
        $r = InModuleScope TCPK -Parameters @{ f = $a.File; r = $a.Root } {
            param($f, $r)
            Clear-TcpkDllResolveCache
            Get-TcpkPythonRuntime -ImporterPath $f -Info (Read-TcpkPe -Path $f) -Top $r
        }
        $r.Version | Should -Be 311
        $r.Dir | Should -Be $a.Root
    }
    It 'tells the current directory check that the directory is not searched' {
        $r = foreach ($x in @(@('cwd311', 'mod.pyd', 'python311.dll'), @('cwd37', 'mod.pyd', 'python37.dll'), @('cwdnode', 'mod.node', 'x.dll'))) {
            $a = New-Addon $x[0] -File $x[1] -Imports $x[2], 'tcpkghost.dll'
            InModuleScope TCPK -Parameters @{ f = $a.File; r = $a.Root } {
                param($f, $r)
                Clear-TcpkDllResolveCache
                (Resolve-TcpkDllPlantability -Name 'tcpkghost.dll' -ImporterPath $f -AppDir $r).DependentLoadNoCwdPath
            }
        }
        $r | Should -Be @($true, $false, $false)
    }
}
