#requires -Version 5.1
# Auto-attach scope (audit finding S10#3). A running process belongs to the audit target only
# when its image sits under the audited path. A name match alone picks the operator's own
# python.exe, node.exe or pwsh.exe and the live-process checks then report host state as the
# target's. Windows-only pieces (process enumeration, image path, parent PID) are mocked so
# this runs on Linux too; the first test uses the real pwsh process on either platform.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    function New-ScopeTestDir {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-scope-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
}

Describe 'S10#3 Resolve-TcpkTargetProcess ties the process to the audited path' {
    It 'does not attach to a same-named process whose image is outside the target' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                # The real pwsh running this test lives elsewhere; a dummy pwsh.exe in the
                # target must not pull it in.
                $me = Get-Process -Id $PID
                Set-Content -LiteralPath (Join-Path $Dir "$($me.ProcessName).exe") -Value 'x' -Encoding ASCII
                Resolve-TcpkTargetProcess -Path $Dir -IdTerms @($me.ProcessName) | Should -BeNullOrEmpty
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'returns the PID whose image is under the target and flags a shared name' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                New-Item -ItemType Directory -Path (Join-Path $Dir 'bin') -Force | Out-Null
                $script:scopeInside = Join-Path (Join-Path $Dir 'bin') 'tcpkscopeapp.exe'
                Set-Content -LiteralPath $script:scopeInside -Value 'x' -Encoding ASCII
                Mock Get-Process {
                    @([pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4101 },
                      [pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4102 },
                      [pscustomobject]@{ ProcessName = 'unrelated';    Id = 7 })
                }
                Mock Get-TcpkProcessImagePath {
                    if ($Process.Id -eq 4102) { return $script:scopeInside }
                    if ($Process.Id -eq 4101) { return (Join-Path ([IO.Path]::GetTempPath()) 'elsewhere-tcpk/tcpkscopeapp.exe') }
                    return $null
                }
                $r = Resolve-TcpkTargetProcess -Path $Dir
                $r.Name       | Should -Be 'tcpkscopeapp'
                $r.ProcId     | Should -Be 4102
                @($r.ProcIds) | Should -Be @(4102)
                $r.SharedName | Should -BeTrue
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'keeps every instance and no shared flag when all same-named processes are the target' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                $script:scopeInside = Join-Path $Dir 'tcpkscopeapp.exe'
                Set-Content -LiteralPath $script:scopeInside -Value 'x' -Encoding ASCII
                Mock Get-Process {
                    @([pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4101 },
                      [pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4102 })
                }
                Mock Get-TcpkProcessImagePath { $script:scopeInside }
                Mock Get-TcpkParentProcessMap { @{} }
                $r = Resolve-TcpkTargetProcess -Path $Dir
                $r.ProcId     | Should -Be 4101
                @($r.ProcIds) | Should -Be @(4101, 4102)
                $r.SharedName | Should -BeFalse
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'picks the root instance, not the lowest PID, as ProcId' {
        # Electron-style: the main process (4105) started its GPU and renderer helpers from the
        # same exe; the helpers got lower PIDs through PID reuse.
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                $script:scopeInside = Join-Path $Dir 'tcpkscopeapp.exe'
                Set-Content -LiteralPath $script:scopeInside -Value 'x' -Encoding ASCII
                Mock Get-Process {
                    @([pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4101 },
                      [pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4103 },
                      [pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4105 })
                }
                Mock Get-TcpkProcessImagePath { $script:scopeInside }
                Mock Get-TcpkParentProcessMap { @{ 4101 = 4105; 4103 = 4105; 4105 = 600 } }
                $r = Resolve-TcpkTargetProcess -Path $Dir
                $r.ProcId     | Should -Be 4105
                @($r.ProcIds) | Should -Be @(4101, 4103, 4105)
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'drops a process whose image path cannot be read' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                Set-Content -LiteralPath (Join-Path $Dir 'tcpkscopeapp.exe') -Value 'x' -Encoding ASCII
                Mock Get-Process { @([pscustomobject]@{ ProcessName = 'tcpkscopeapp'; Id = 4101 }) }
                Mock Get-TcpkProcessImagePath { $null }
                Resolve-TcpkTargetProcess -Path $Dir | Should -BeNullOrEmpty
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'S10#3 Get-TcpkRootProcessId' {
    It 'returns the instance whose parent is not another instance' {
        InModuleScope TCPK {
            Mock Get-TcpkParentProcessMap { @{ 10 = 30; 20 = 30; 30 = 1 } }
            Get-TcpkRootProcessId -ProcessIds @(10, 20, 30) | Should -Be 30
        }
    }
    It 'falls back to the first PID when parents cannot be read' {
        InModuleScope TCPK {
            Mock Get-TcpkParentProcessMap { @{} }
            Get-TcpkRootProcessId -ProcessIds @(10, 20) | Should -Be 10
        }
    }
    It 'does not look up parents for a single PID' {
        InModuleScope TCPK {
            Mock Get-TcpkParentProcessMap { @{} }
            Get-TcpkRootProcessId -ProcessIds @(42) | Should -Be 42
            Should -Invoke Get-TcpkParentProcessMap -Times 0 -Exactly
        }
    }
}

Describe 'S10#3 Test-TcpkImageUnderPath' {
    BeforeAll {
        $script:root = New-ScopeTestDir
        New-Item -ItemType Directory -Path (Join-Path $script:root 'App') -Force | Out-Null
        $script:exe = Join-Path (Join-Path $script:root 'App') 'app.exe'
        Set-Content -LiteralPath $script:exe -Value 'x' -Encoding ASCII
    }
    AfterAll { Remove-Item -LiteralPath $script:root -Recurse -Force -ErrorAction SilentlyContinue }

    It 'accepts an image under the root folder' {
        InModuleScope TCPK -Parameters @{ Root = (Join-Path $script:root 'App'); Exe = $script:exe } {
            param($Root, $Exe)
            Test-TcpkImageUnderPath -ImagePath $Exe -Root $Root | Should -BeTrue
            Test-TcpkImageUnderPath -ImagePath $Exe -Root ($Root + [IO.Path]::DirectorySeparatorChar) | Should -BeTrue
        }
    }
    It 'rejects a sibling folder that shares the prefix' {
        InModuleScope TCPK -Parameters @{ Root = (Join-Path $script:root 'App'); Base = $script:root } {
            param($Root, $Base)
            $evil = Join-Path (Join-Path $Base 'AppEvil') 'app.exe'
            Test-TcpkImageUnderPath -ImagePath $evil -Root $Root | Should -BeFalse
        }
    }
    It 'treats a single-file target as an exact match' {
        InModuleScope TCPK -Parameters @{ Exe = $script:exe; Base = $script:root } {
            param($Exe, $Base)
            Test-TcpkImageUnderPath -ImagePath $Exe -Root $Exe | Should -BeTrue
            Test-TcpkImageUnderPath -ImagePath (Join-Path $Base 'other.exe') -Root $Exe | Should -BeFalse
        }
    }
    It 'resolves a relative root against the current location' {
        InModuleScope TCPK -Parameters @{ Base = $script:root; Exe = $script:exe } {
            param($Base, $Exe)
            Push-Location -LiteralPath $Base
            try { Test-TcpkImageUnderPath -ImagePath $Exe -Root 'App' | Should -BeTrue }
            finally { Pop-Location }
        }
    }
    It 'returns false for empty input' {
        InModuleScope TCPK {
            Test-TcpkImageUnderPath -ImagePath '' -Root 'x' | Should -BeFalse
            Test-TcpkImageUnderPath -ImagePath 'x' -Root '' | Should -BeFalse
        }
    }
}

Describe 'S10#3 Get-TcpkLiveProcessPlan' {
    It 'routes by PID, one call per verified instance, when the auto-attached name is shared' {
        InModuleScope TCPK {
            $auto = [pscustomobject]@{ Name = 'node'; ProcId = 4105; ProcIds = @(4101, 4103, 4105); SharedName = $true }
            $p = Get-TcpkLiveProcessPlan -ProcessName 'node' -Path 'x' -AutoProcess $auto
            $p.ById | Should -BeTrue
            # Root first, then the rest; no by-name call anywhere.
            @($p.Each | ForEach-Object { $_.ProcessId }) | Should -Be @(4105, 4101, 4103)
            @($p.Each | Where-Object { $_.ContainsKey('ProcessName') }).Count | Should -Be 0
            $p.Root.ProcessId | Should -Be 4105
            $p.Root.ContainsKey('ProcessName') | Should -BeFalse
        }
    }
    It 'keeps the by-name route when the name is not shared' {
        InModuleScope TCPK {
            $auto = [pscustomobject]@{ Name = 'myapp'; ProcId = 4102; ProcIds = @(4101, 4102); SharedName = $false }
            $p = Get-TcpkLiveProcessPlan -ProcessName 'myapp' -Path 'x' -AutoProcess $auto
            $p.ById | Should -BeFalse
            @($p.Each).Count | Should -Be 1
            $p.Each[0].ProcessName | Should -Be 'myapp'
            $p.Root.ProcessName | Should -Be 'myapp'
        }
    }
    It 'routes a launched target by PID, with its inside siblings, when a same-named process runs from elsewhere' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                $script:scopeInside = Join-Path $Dir 'updater.exe'
                Mock Get-Process {
                    @([pscustomobject]@{ ProcessName = 'updater'; Id = 900 },
                      [pscustomobject]@{ ProcessName = 'updater'; Id = 901 },
                      [pscustomobject]@{ ProcessName = 'updater'; Id = 902 })
                } -ParameterFilter { $Name -eq 'updater' }
                Mock Get-TcpkProcessImagePath {
                    if ($Process.Id -eq 900) { return (Join-Path ([IO.Path]::GetTempPath()) 'vendor-x/updater.exe') }
                    return $script:scopeInside
                }
                $launched = [pscustomobject]@{ Id = 901 }
                $p = Get-TcpkLiveProcessPlan -ProcessName 'updater' -Path $Dir -LaunchedProc $launched
                $p.ById | Should -BeTrue
                @($p.Each | ForEach-Object { $_.ProcessId }) | Should -Be @(901, 902)
                $p.Root.ProcessId | Should -Be 901
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'does not count the launched instance as outside when its own image cannot be read' {
        $dir = New-ScopeTestDir
        try {
            InModuleScope TCPK -Parameters @{ Dir = $dir } {
                param($Dir)
                Mock Get-Process { @([pscustomobject]@{ ProcessName = 'updater'; Id = 901 }) } -ParameterFilter { $Name -eq 'updater' }
                Mock Get-TcpkProcessImagePath { $null }
                $p = Get-TcpkLiveProcessPlan -ProcessName 'updater' -Path $Dir -LaunchedProc ([pscustomobject]@{ Id = 901 })
                $p.ById | Should -BeFalse
                $p.Each[0].ProcessName | Should -Be 'updater'
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'leaves an explicit -ProcessName alone' {
        InModuleScope TCPK {
            $p = Get-TcpkLiveProcessPlan -ProcessName 'operatorpick' -Path 'x'
            $p.ById | Should -BeFalse
            $p.Each[0].ProcessName | Should -Be 'operatorpick'
        }
    }
}

Describe 'S10#3 Invoke-TcpkAudit attaches by PID when the auto-attached name is shared' {
    BeforeAll {
        # Every live-process check the audit runs, so none touches a real process here.
        $script:liveChecks = @(
            'Test-TcpkProcessMitigations','Test-TcpkLoadedModuleSignatures','Test-TcpkListeningPorts',
            'Test-TcpkLoadedModulePaths','Test-TcpkHandleEnumeration','Test-TcpkWindowEnumeration',
            'Test-TcpkUiDataExposure','Test-TcpkGuiInspector','Test-TcpkProcessToken',
            'Test-TcpkChildProcesses','Test-TcpkProcessDacl','Test-TcpkProcessEnvSecrets',
            'Test-TcpkWindowMessages','Test-TcpkSharedMemoryDacl','Test-TcpkMemoryRegions',
            'Test-TcpkThreadDacl','Test-TcpkTokenDacl','Test-TcpkProcessVirtualization',
            'Test-TcpkHandleDacl','Test-TcpkThreadStart',
            'Invoke-TcpkActivityTrace','Test-TcpkMemoryDump','Test-TcpkMemorySecrets','Invoke-TcpkManagedCarve'
        )
        # A second live PID, so the per-instance runs are not dropped as exited. The lowest
        # non-zero PID is long-lived on both platforms (init on Linux, System on Windows).
        $script:otherPid = (Get-Process | Where-Object { $_.Id -ne $PID -and $_.Id -gt 0 } | Sort-Object Id | Select-Object -First 1).Id
    }

    It 'passes -ProcessId to the live checks and gates the name-only ones' {
        $fx = New-ScopeTestDir
        Set-Content -LiteralPath (Join-Path $fx 'app.js') -Value 'var a = 1;' -Encoding ASCII
        $od = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-scope-od-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            foreach ($c in $script:liveChecks) { Mock -ModuleName TCPK -CommandName $c -MockWith { } }
            # The real pwsh name so the old by-name gate sees a running process.
            Mock -ModuleName TCPK Resolve-TcpkTargetProcess {
                $n = (Get-Process -Id $PID).ProcessName
                [pscustomobject]@{ Name = $n; ProcId = $PID; ProcIds = @($PID); SharedName = $true; Count = 1; Candidates = @($n) }
            }
            Invoke-TcpkAudit -Target $fx -OutDir $od -Acknowledge -ScanProfile Quick -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null

            Should -Invoke -ModuleName TCPK Resolve-TcpkTargetProcess -Times 1 -Exactly
            Should -Invoke -ModuleName TCPK Test-TcpkProcessMitigations -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters['ProcessId'] -eq $PID }
            Should -Invoke -ModuleName TCPK Test-TcpkProcessMitigations -Times 0 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('ProcessName') }
            Should -Invoke -ModuleName TCPK Test-TcpkProcessEnvSecrets -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters['ProcessId'] -eq $PID }
            Should -Invoke -ModuleName TCPK Test-TcpkMemoryRegions -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters['ProcessId'] -eq $PID }
            # Name-only and would also match the outside process.
            Should -Invoke -ModuleName TCPK Test-TcpkGuiInspector -Times 0 -Exactly

            $j = Get-Content -LiteralPath (Join-Path $od 'coverage.json') -Raw | ConvertFrom-Json
            "$(@($j.checks | Where-Object { $_.name -eq 'Test-TcpkGuiInspector' })[0].status)" | Should -Be 'GatedNoProcess'
            $j.attachedPid | Should -Be $PID
        } finally {
            Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $od -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'still runs the static capture-API half of Test-TcpkUiDataExposure when attached by PID' {
        # That half reads -Path only; gating the whole check lost ui.capture-api-referenced.
        $fx = New-ScopeTestDir
        Set-Content -LiteralPath (Join-Path $fx 'app.js') -Value 'var a = 1;' -Encoding ASCII
        $od = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-scope-od-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            foreach ($c in $script:liveChecks) { Mock -ModuleName TCPK -CommandName $c -MockWith { } }
            Mock -ModuleName TCPK Resolve-TcpkTargetProcess {
                $n = (Get-Process -Id $PID).ProcessName
                [pscustomobject]@{ Name = $n; ProcId = $PID; ProcIds = @($PID); SharedName = $true; Count = 1; Candidates = @($n) }
            }
            Invoke-TcpkAudit -Target $fx -OutDir $od -Acknowledge -ScanProfile Quick -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null

            Should -Invoke -ModuleName TCPK Test-TcpkUiDataExposure -Times 1 -Exactly -ParameterFilter {
                $PesterBoundParameters.ContainsKey('Path') -and $Path -and -not $PesterBoundParameters.ContainsKey('ProcessName')
            }
            Should -Invoke -ModuleName TCPK Test-TcpkUiDataExposure -Times 0 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('ProcessName') }
            $j = Get-Content -LiteralPath (Join-Path $od 'coverage.json') -Raw | ConvertFrom-Json
            "$(@($j.checks | Where-Object { $_.name -eq 'Test-TcpkUiDataExposure' })[0].status)" | Should -Be 'Ran'
        } finally {
            Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $od -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'covers every verified instance, not only the first, when the name is shared' {
        $fx = New-ScopeTestDir
        Set-Content -LiteralPath (Join-Path $fx 'app.js') -Value 'var a = 1;' -Encoding ASCII
        $od = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-scope-od-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            foreach ($c in $script:liveChecks) { Mock -ModuleName TCPK -CommandName $c -MockWith { } }
            # Two target instances under -Path (root is the second one) plus an outside copy.
            $other = $script:otherPid
            Mock -ModuleName TCPK Resolve-TcpkTargetProcess {
                $n = (Get-Process -Id $PID).ProcessName
                [pscustomobject]@{ Name = $n; ProcId = $script:otherPid; ProcIds = @($PID, $script:otherPid); SharedName = $true; Count = 1; Candidates = @($n) }
            }
            Invoke-TcpkAudit -Target $fx -OutDir $od -Acknowledge -ScanProfile Quick -Offline -EnableDeepRuntime 6>$null 5>$null 4>$null 3>$null | Out-Null

            $byMe    = { $PesterBoundParameters['ProcessId'] -eq $PID }
            $byOther = [scriptblock]::Create("`$PesterBoundParameters['ProcessId'] -eq $other")
            $byName  = { $PesterBoundParameters.ContainsKey('ProcessName') }
            foreach ($c in 'Test-TcpkProcessMitigations','Test-TcpkListeningPorts','Test-TcpkProcessEnvSecrets','Test-TcpkProcessDacl','Test-TcpkThreadStart','Test-TcpkMemorySecrets','Invoke-TcpkManagedCarve') {
                Should -Invoke -ModuleName TCPK $c -Times 1 -Exactly -ParameterFilter $byMe
                Should -Invoke -ModuleName TCPK $c -Times 1 -Exactly -ParameterFilter $byOther
                Should -Invoke -ModuleName TCPK $c -Times 0 -Exactly -ParameterFilter $byName
            }
            # One 30 s capture on the root instance; -IncludeChildren follows the helpers.
            Should -Invoke -ModuleName TCPK Invoke-TcpkActivityTrace -Times 1 -Exactly
            Should -Invoke -ModuleName TCPK Invoke-TcpkActivityTrace -Times 1 -Exactly -ParameterFilter $byOther

            # One coverage row per check, not one per instance; attachedPid is the root.
            $j = Get-Content -LiteralPath (Join-Path $od 'coverage.json') -Raw | ConvertFrom-Json
            @($j.checks | Where-Object { $_.name -eq 'Test-TcpkProcessMitigations' }).Count | Should -Be 1
            $j.attachedPid | Should -Be $other
        } finally {
            Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $od -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'keeps the by-name route when no outside process shares the name' {
        $fx = New-ScopeTestDir
        Set-Content -LiteralPath (Join-Path $fx 'app.js') -Value 'var a = 1;' -Encoding ASCII
        $od = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-scope-od-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            foreach ($c in $script:liveChecks) { Mock -ModuleName TCPK -CommandName $c -MockWith { } }
            Mock -ModuleName TCPK Resolve-TcpkTargetProcess {
                $n = (Get-Process -Id $PID).ProcessName
                [pscustomobject]@{ Name = $n; ProcId = $PID; ProcIds = @($PID); SharedName = $false; Count = 1; Candidates = @($n) }
            }
            Invoke-TcpkAudit -Target $fx -OutDir $od -Acknowledge -ScanProfile Quick -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null
            $n = (Get-Process -Id $PID).ProcessName
            Should -Invoke -ModuleName TCPK Test-TcpkProcessMitigations -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters['ProcessName'] -eq $n }
            Should -Invoke -ModuleName TCPK Test-TcpkGuiInspector -Times 1 -Exactly
            Should -Invoke -ModuleName TCPK Test-TcpkUiDataExposure -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters['ProcessName'] -eq $n }
        } finally {
            Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $od -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
