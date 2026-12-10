#requires -Version 5.1
# Test-TcpkPythonLoadPath and the helpers in _PythonPath.ps1.
#
# The ._pth files and directories are real files in a temp tree. Stand-ins: who loads the runtime,
# the import table of the programs, the service, launcher and machine environments, and what a
# standard user can do to a directory (asked through the shared evaluator in
# StandardUserAccess.Tests.ps1, which feeds this check real descriptors).
# Covered:
#   * the ._pth file: found by DLL name, then by program name; '#', blank and 'import' lines
#   * a ._pth entry a standard user can add to, from a LocalSystem service: HIGH, Confirmed,
#     boundary=true when nothing sets the path itself and site is imported or the entry comes first
#   * each condition of that proof taken away: an imported path setter, an entry after the standard
#     library with site off, an import table that was not read
#   * an entry inside the audited tree that exists, and a runtime older than 3.6: not judged
#   * PYTHONPATH and PYTHONHOME of a service and of a launcher script: leads
#   * the machine environment: INFO, host state
#   * the same user, a grant Windows sets, a lookup that was not complete
#   * not read, a share, a variable that is not known, off Windows: no measured claim

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-pypath-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $script:App = Join-Path $script:tmp 'app'
    $script:Out = Join-Path $script:tmp 'outside'
    foreach ($x in $script:App, $script:Out, (Join-Path $script:App 'Lib')) { New-Item -ItemType Directory -Path $x -Force | Out-Null }
    $script:Dll = Join-Path $script:App 'python311.dll'
    $script:Exe = Join-Path $script:App 'app.exe'
    foreach ($x in $script:Dll, $script:Exe) { [IO.File]::WriteAllText($x, 'MZ') }
    [IO.File]::WriteAllText((Join-Path $script:App 'python311.zip'), 'PK')
    $script:Pth = Join-Path $script:App 'python311._pth'
    $script:Svc = @{ Kind = 'service'; Name = 'AcmePy'; Account = 'LocalSystem'; Class = 'system' }

    # Runs the check in the module.
    #   Pth      text of python311._pth, $null for none
    #   Ctx      loader contexts; none: nobody but the user loads it
    #   Setters  functions app.exe imports from python311.dll; 'UNREAD' when its import table is not read
    #   Risk     what a standard user can do to a directory outside the tree: add|create|closed|unread
    #   SvcEnv   PYTHONPATH / PYTHONHOME of the service; Launch: launcher assignments; Machine: machine values
    function Invoke-PyPath {
        param($Pth = $null, [object[]]$Ctx = @(), [string[]]$Setters = @(), [string]$Risk = 'add', [string]$Stock = '',
            [hashtable]$SvcEnv = @{}, [object[]]$Launch = @(), [hashtable]$Machine = @{}, [bool]$OnWin = $true, [string]$Dll = $script:Dll,
            [string]$HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated', [bool]$Tied = $false, [string]$Locality = 'local',
            [bool]$Known = $true)
        Remove-Item -LiteralPath $script:Pth -Force -ErrorAction SilentlyContinue
        if ($null -ne $Pth) { [IO.File]::WriteAllText($script:Pth, $Pth) }
        $a = @{ Ctx = $Ctx; Setters = $Setters; Risk = $Risk; Stock = $Stock; SvcEnv = $SvcEnv; Launch = $Launch; Machine = $Machine; OnWin = $OnWin
            Dll = $Dll; Exe = $script:Exe; App = $script:App; Host = $HostToken; Tied = $Tied; Locality = $Locality; Known = $Known }
        InModuleScope TCPK -Parameters @{ tA = $a } {
            param($tA)
            $script:PA = $tA
            $script:PA.Asked = New-Object 'System.Collections.Generic.List[string]'
            Mock Test-TcpkDllResolveOnWindows { $script:PA.OnWin }
            Mock Get-TcpkPeFiles { Get-Item -LiteralPath $script:PA.Dll }
            Mock Get-TcpkImporterProcessImages {
                if (-not $script:PA.Known) { return [pscustomobject]@{ Paths = [string[]]@(); Known = $false } }
                [pscustomobject]@{ Paths = [string[]]@($script:PA.Exe); Known = $true }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @(foreach ($x in @($script:PA.Ctx)) { New-TcpkLoaderContext -Kind $x.Kind -Name $x.Name -Account $x.Account -Class $x.Class })
                New-TcpkLoaderSummary -Contexts $c -HostToken $script:PA.Host
            }
            Mock Get-TcpkPeFunctionImports {
                if (@($script:PA.Setters) -contains 'UNREAD') { return $null }
                [pscustomobject]@{ Imported = @{ 'python311.dll' = @(@('Py_Initialize') + @($script:PA.Setters)) }; DelayImported = @{} }
            }
            Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = $script:PA.Locality; IsNetwork = ($script:PA.Locality -eq 'unc') } }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkPythonDirPlantRisk {
                $script:PA.Asked.Add($Dir)
                if ($script:PA.Risk -eq 'unread') { $Open.Add("permissions of $Dir") }
                $g = @(); if (@('add', 'create') -contains $script:PA.Risk) { $g = @('BUILTIN\Users') }
                [pscustomobject]@{ State = $script:PA.Risk; Anchor = $Dir; Grants = $g; Stock = $script:PA.Stock }
            }
            Mock Get-TcpkStartedFileFacts {
                $script:PA.Asked.Add($Path)
                if ($script:PA.Risk -eq 'unread') { $Open.Add("permissions of $Path"); return $null }
                if (@('add', 'create') -notcontains $script:PA.Risk) { return $null }
                [pscustomobject]@{ State = 'replaceable'; Dir = [IO.Path]::GetDirectoryName($Path); Who = 'BUILTIN\Users'; Tokens = @(); Text = ''; Stock = '' }
            }
            Mock Get-TcpkLoaderEnvironment {
                $v = @(foreach ($k in @($script:PA.SvcEnv.Keys)) {
                    [pscustomobject]@{ Name = $k; Value = $script:PA.SvcEnv[$k]; RawValue = $script:PA.SvcEnv[$k]; Source = 'service'; Origin = 'HKLM\SYSTEM\CurrentControlSet\Services\AcmePy\Environment'; Ambient = $false; Effective = $true; Computed = $false; ExpansionUnverified = $true }
                })
                [pscustomobject]@{ Ok = $true; Vars = $v; Sources = @(); Persistent = @() }
            }
            Mock Get-TcpkMachineEnvironment {
                $v = @(foreach ($k in @($script:PA.Machine.Keys)) { [pscustomobject]@{ Name = $k; Value = $script:PA.Machine[$k]; RawValue = $script:PA.Machine[$k]; Source = 'machine'; Origin = 'HKLM\Env'; Ambient = $true; Effective = $true } })
                [pscustomobject]@{ Ok = $true; Key = 'HKLM\Env'; Vars = $v; Error = '' }
            }
            Mock Get-TcpkTreeLauncherEnv { $script:PA.Launch }
            Mock Get-TcpkJavaHostCommands { [pscustomobject]@{ Services = 'evaluated'; Tasks = 'evaluated'; Commands = @() } }
            Mock Get-TcpkJavaTargetCommands {
                if (-not $script:PA.Tied) { return }
                $k = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($l in @($script:PA.Launch)) { [void]$k.Add((ConvertTo-TcpkLoaderKey $l.File)) }
                [pscustomobject]@{ Kind = 'service'; Name = 'AcmePy'; Image = 'cmd.exe'; CommandLine = ''; WorkDir = ''; PathKeys = $k
                    Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmePy' -Account 'LocalSystem' -Class 'system'); Tokens = @() }
            }
            $f = @(Test-TcpkPythonLoadPath -Path $script:PA.App)
            [pscustomobject]@{ F = $f; Asked = @($script:PA.Asked) }
        }
    }
    $script:Plant = { param($R) @($R.F | Where-Object { $_.RuleId -eq 'dllsearch.python-path-plantable' }) }
    $script:NotEv = { param($R) @($R.F | Where-Object { $_.RuleId -eq 'dllsearch.python-path-not-evaluated' }) }
}

AfterAll {
    if ($script:tmp) { Remove-Item -LiteralPath $script:tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'The ._pth file' {
    It 'is found by the name of the DLL before the name of the program' {
        [IO.File]::WriteAllText($script:Pth, 'x')
        $exePth = Join-Path $script:App 'app._pth'
        [IO.File]::WriteAllText($exePth, 'y')
        try {
            InModuleScope TCPK -Parameters @{ tD = $script:Dll; tE = $script:Exe } { param($tD, $tE) Get-TcpkPythonPthFile -Dll $tD -Images @($tE) } | Should -Be $script:Pth
            Remove-Item -LiteralPath $script:Pth -Force
            InModuleScope TCPK -Parameters @{ tD = $script:Dll; tE = $script:Exe } { param($tD, $tE) Get-TcpkPythonPthFile -Dll $tD -Images @($tE) } | Should -Be $exePth
        } finally { Remove-Item -LiteralPath (Join-Path $script:App 'app._pth') -Force -ErrorAction SilentlyContinue }
        InModuleScope TCPK -Parameters @{ tD = $script:Dll; tE = $script:Exe } { param($tD, $tE) Get-TcpkPythonPthFile -Dll $tD -Images @($tE) } | Should -Be ''
    }
    It 'reads entries, site and the place of the standard library' {
        [IO.File]::WriteAllText($script:Pth, "# comment`r`n`r`n..\shared  # trailing`r`npython311.zip`r`n.`r`nimport site`r`nimport foo")
        $d = InModuleScope TCPK -Parameters @{ tP = $script:Pth } { param($tP) Read-TcpkPythonPth -Path $tP }
        $d.Ok | Should -BeTrue
        @($d.Entries | ForEach-Object { $_.Text }) -join '|' | Should -Be '..\shared|python311.zip|.'
        $d.Site | Should -BeTrue
        $d.StdlibIndex | Should -Be 1
        Remove-Item -LiteralPath $script:Pth -Force
    }
    It 'does not take a commented import site for one' {
        [IO.File]::WriteAllText($script:Pth, "python311.zip`n#import site")
        $d = InModuleScope TCPK -Parameters @{ tP = $script:Pth } { param($tP) Read-TcpkPythonPth -Path $tP }
        $d.Site | Should -BeFalse
        Remove-Item -LiteralPath $script:Pth -Force
    }
    It 'splits PYTHONPATH and turns PYTHONHOME into its DLLs and Lib directories' {
        $sep = [IO.Path]::DirectorySeparatorChar
        @(InModuleScope TCPK { Get-TcpkPythonEnvDirs -Name 'PYTHONPATH' -Value 'C:\a; "C:\b" ;;' }) -join '|' | Should -Be 'C:\a|C:\b'
        @(InModuleScope TCPK { Get-TcpkPythonEnvDirs -Name 'PYTHONHOME' -Value '/opt/py/' }) -join '|' | Should -Be "/opt/py${sep}DLLs|/opt/py${sep}Lib"
    }
}

Describe 'Get-TcpkPythonPathGrade' {
    It '<Case>' -ForEach @(
        @{ Case = 'LocalSystem and proven: HIGH, Confirmed, boundary'; Class = 'system'; Proven = $true; Stock = $false; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'; Sev = 'HIGH'; Conf = 'Confirmed'; B = $true }
        @{ Case = 'LocalSystem, not proven: HIGH lead, no boundary'; Class = 'system'; Proven = $false; Stock = $false; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'; Sev = 'HIGH'; Conf = 'Inferred'; B = $false }
        @{ Case = 'LocalSystem and a grant Windows sets: still HIGH'; Class = 'system'; Proven = $true; Stock = $true; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'; Sev = 'HIGH'; Conf = 'Confirmed'; B = $true }
        @{ Case = 'nobody privileged, complete lookup: MEDIUM'; Class = ''; Proven = $true; Stock = $false; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'; Sev = 'MEDIUM'; Conf = 'Confirmed'; B = $false }
        @{ Case = 'nobody privileged, incomplete lookup: HIGH lead'; Class = ''; Proven = $true; Stock = $false; HostToken = 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'; Sev = 'HIGH'; Conf = 'Inferred'; B = $false }
        @{ Case = 'nobody privileged, a grant Windows sets: INFO'; Class = ''; Proven = $false; Stock = $true; HostToken = 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'; Sev = 'INFO'; Conf = 'Inferred'; B = $false }
    ) {
        $g = InModuleScope TCPK -Parameters @{ tC = $Class; tP = $Proven; tS = $Stock; tH = $HostToken } {
            param($tC, $tP, $tS, $tH)
            $c = @(); if ($tC) { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'S' -Account 'LocalSystem' -Class $tC) }
            Get-TcpkPythonPathGrade -Loader (New-TcpkLoaderSummary -Contexts $c -HostToken $tH) -Proven $tP -Stock $tS
        }
        $g.Severity | Should -Be $Sev
        $g.Confidence | Should -Be $Conf
        $g.Boundary | Should -Be $B
        (@($g.Evidence) -contains 'boundary=true') | Should -Be $B
    }
}

Describe 'Test-TcpkPythonLoadPath: the ._pth file' {
    It 'proves an entry Users can add to, in front of the standard library, for a LocalSystem service' {
        $r = Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc)
        $p = & $script:Plant $r
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Confidence | Should -Be 'Confirmed'
        $p[0].Evidence | Should -Match 'boundary=true'
        $p[0].Evidence | Should -Match 'before-stdlib=true'
        $p[0].Evidence | Should -Match 'source=pth'
        $p[0].Subject | Should -Be $script:Out
    }
    It 'proves an entry after the standard library when the file imports site' {
        $p = & $script:Plant (Invoke-PyPath -Pth "python311.zip`n$($script:Out)`nimport site" -Ctx @($script:Svc))
        $p.Count | Should -Be 1
        $p[0].Confidence | Should -Be 'Confirmed'
        $p[0].Evidence | Should -Match 'site=imported'
    }
    It 'keeps an entry after the standard library with site off a lead' {
        $p = & $script:Plant (Invoke-PyPath -Pth "python311.zip`n$($script:Out)" -Ctx @($script:Svc))
        $p.Count | Should -Be 1
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'keeps it a lead when a program sets its own path' {
        $p = & $script:Plant (Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -Setters @('Py_SetPath'))
        $p.Count | Should -Be 1
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Match 'path-setters=Py_SetPath'
    }
    It 'keeps it a lead, and says so, when the import table was not read' {
        $r = Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -Setters @('UNREAD')
        (& $script:Plant $r)[0].Confidence | Should -Be 'Inferred'
        @(& $script:NotEv $r | Where-Object { $_.Evidence -match 'imports of' }).Count | Should -Be 1
    }
    It 'keeps it a lead when the programs that load the runtime were not all found' {
        $p = & $script:Plant (Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -Known $false)
        $p.Count | Should -Be 1
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Match 'process-images=unknown'
    }
    It 'ties a ._pth named after a program to that program, not to a service that runs another one' {
        # app._pth is read by app.exe only. The LocalSystem service runs python.exe, which loads the
        # same DLL and has no ._pth of its own.
        $py = Join-Path $script:App 'python.exe'
        $apth = Join-Path $script:App 'app._pth'
        [IO.File]::WriteAllText($py, 'MZ')
        [IO.File]::WriteAllText($apth, "$($script:Out)`npython311.zip")
        Remove-Item -LiteralPath $script:Pth -Force -ErrorAction SilentlyContinue
        try {
            $f = InModuleScope TCPK -Parameters @{ tA = @{ Dll = $script:Dll; Py = $py; Exe = $script:Exe; App = $script:App } } {
                param($tA)
                $script:PT = $tA
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Get-TcpkPeFiles { Get-Item -LiteralPath $script:PT.Dll }
                Mock Get-TcpkImporterProcessImages { [pscustomobject]@{ Paths = [string[]]@($script:PT.Exe, $script:PT.Py); Known = $true } }
                Mock Get-TcpkImporterLoaderContext {
                    $c = @()
                    if (@($script:PT.Dll, $script:PT.Py) -contains $ImporterPath) { $c = @(New-TcpkLoaderContext -Kind 'service' -Name 'PySvc' -Account 'LocalSystem' -Class 'system') }
                    New-TcpkLoaderSummary -Contexts $c -HostToken 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
                }
                Mock Get-TcpkPeFunctionImports { [pscustomobject]@{ Imported = @{ 'python311.dll' = @('Py_Main') }; DelayImported = @{} } }
                Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = 'local'; IsNetwork = $false } }
                Mock Get-TcpkServiceDllRemoteLink { $null }
                Mock Get-TcpkPythonDirPlantRisk { [pscustomobject]@{ State = 'add'; Anchor = $Dir; Grants = @('BUILTIN\Users'); Stock = '' } }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\Env'; Vars = @(); Error = '' } }
                Mock Get-TcpkTreeLauncherEnv { }
                @(Test-TcpkPythonLoadPath -Path $script:PT.App)
            }
        } finally {
            Remove-Item -LiteralPath $py, $apth -Force -ErrorAction SilentlyContinue
        }
        $p = @($f | Where-Object { $_.RuleId -eq 'dllsearch.python-path-plantable' })
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'MEDIUM'
        $p[0].Evidence | Should -Match 'loader-class=none-found'
        $p[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'leaves an entry inside the audited tree that exists to the install directory checks' {
        $r = Invoke-PyPath -Pth "Lib`npython311.zip`n.`nimport site" -Ctx @($script:Svc)
        $r.Asked.Count | Should -Be 0
        $r.F.Count | Should -Be 0
    }
    It 'judges an entry inside the tree that is missing' {
        $r = Invoke-PyPath -Pth "gone`npython311.zip" -Ctx @($script:Svc) -Risk 'closed'
        @($r.Asked | Where-Object { $_ -like '*gone' }).Count | Should -Be 1
        $r.F.Count | Should -Be 0
    }
    It 'reports a zip entry outside the tree that Users can replace' {
        $zip = Join-Path $script:Out 'extra.zip'
        $p = & $script:Plant (Invoke-PyPath -Pth "$zip`npython311.zip" -Ctx @($script:Svc))
        $p.Count | Should -Be 1
        $p[0].Evidence | Should -Match 'item=file; state=replace'
        $p[0].Subject | Should -Be $zip
    }
    It 'ignores the ._pth of a runtime older than 3.6' {
        $old = Join-Path $script:App 'python27.dll'
        [IO.File]::WriteAllText($old, 'MZ')
        [IO.File]::WriteAllText((Join-Path $script:App 'python27._pth'), $script:Out)
        try { $r = Invoke-PyPath -Dll $old -Ctx @($script:Svc) }
        finally { Remove-Item -LiteralPath (Join-Path $script:App 'python27._pth') -Force; Remove-Item -LiteralPath $old -Force }
        $r.Asked.Count | Should -Be 0
        $r.F.Count | Should -Be 0
    }
    It 'gives MEDIUM for the same grant when nothing privileged loads the runtime' {
        $p = & $script:Plant (Invoke-PyPath -Pth "$($script:Out)`npython311.zip")
        $p[0].Severity | Should -Be 'MEDIUM'
        $p[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'gives INFO for a grant Windows sets there when nothing privileged loads it' {
        $p = & $script:Plant (Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Stock 'Windows sets this.')
        $p[0].Severity | Should -Be 'INFO'
        $p[0].Evidence | Should -Match 'acl=windows-default'
    }
    It 'prints nothing above INFO for a healthy install' {
        $r = Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -Risk 'closed'
        @($r.F | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
    It 'reports an entry whose permissions were not read as not read' {
        $r = Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -Risk 'unread'
        (& $script:Plant $r).Count | Should -Be 0
        $n = & $script:NotEv $r
        $n.Count | Should -Be 1
        $n[0].Confidence | Should -Be 'Skipped'
    }
    It 'does not open an entry on a share' {
        $r = Invoke-PyPath -Pth "\\files\py`npython311.zip" -Ctx @($script:Svc) -Locality 'unc'
        $r.Asked.Count | Should -Be 0
        @(& $script:NotEv $r | Where-Object { $_.Evidence -match 'on a share' }).Count | Should -Be 1
    }
    It 'reports nothing off Windows' {
        $r = Invoke-PyPath -Pth "$($script:Out)`npython311.zip" -Ctx @($script:Svc) -OnWin $false
        $r.F.Count | Should -Be 0
        $r.Asked.Count | Should -Be 0
    }
}

Describe 'Test-TcpkPythonLoadPath: the environment' {
    It 'reports PYTHONPATH of the service as a lead' {
        $p = & $script:Plant (Invoke-PyPath -Ctx @($script:Svc) -SvcEnv @{ PYTHONPATH = $script:Out })
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Match 'source=service-env'
        $p[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'measures DLLs and Lib below PYTHONHOME' {
        $r = Invoke-PyPath -Ctx @($script:Svc) -SvcEnv @{ PYTHONHOME = $script:Out }
        @($r.Asked | Sort-Object) -join '|' | Should -Be (@((Join-Path $script:Out 'DLLs'), (Join-Path $script:Out 'Lib')) -join '|')
    }
    It 'does not read the environment when a ._pth file replaces the path' {
        $r = Invoke-PyPath -Pth "python311.zip" -Ctx @($script:Svc) -SvcEnv @{ PYTHONPATH = $script:Out } -Machine @{ PYTHONPATH = $script:Out }
        $r.Asked.Count | Should -Be 0
        $r.F.Count | Should -Be 0
    }
    It 'says a variable it cannot expand was not judged' {
        $r = Invoke-PyPath -Ctx @($script:Svc) -SvcEnv @{ PYTHONPATH = '%TCPK_NOT_DEFINED_X%\py' }
        $r.Asked.Count | Should -Be 0
        @(& $script:NotEv $r | Where-Object { $_.Evidence -match 'TCPK_NOT_DEFINED_X' }).Count | Should -Be 1
    }
    It 'reports a launcher a LocalSystem service runs as HIGH, and one nobody privileged runs as MEDIUM' {
        $l = [pscustomobject]@{ Name = 'PYTHONPATH'; Value = $script:Out; Resolved = $script:Out; Computed = $false; Scope = 'process'; File = (Join-Path $script:App 'run.bat'); Line = 3 }
        $p = & $script:Plant (Invoke-PyPath -Launch @($l) -Tied $true)
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Match 'source=launcher'
        (& $script:Plant (Invoke-PyPath -Launch @($l)))[0].Severity | Should -Be 'MEDIUM'
    }
    It 'does not judge a value a launcher computes at run time' {
        $l = [pscustomobject]@{ Name = 'PYTHONPATH'; Value = '%X%'; Resolved = ''; Computed = $true; Scope = 'process'; File = (Join-Path $script:App 'run.bat'); Line = 3 }
        $r = Invoke-PyPath -Launch @($l)
        $r.Asked.Count | Should -Be 0
        @(& $script:NotEv $r | Where-Object { $_.Evidence -match 'computed' }).Count | Should -Be 1
    }
    It 'reports the machine environment as INFO host state' {
        $r = Invoke-PyPath -Machine @{ PYTHONPATH = $script:Out }
        (& $script:Plant $r).Count | Should -Be 0
        $a = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.python-path-ambient' })
        $a.Count | Should -Be 1
        $a[0].Severity | Should -Be 'INFO'
        $a[0].AttributionBasis | Should -Be 'unproven'
    }
}
