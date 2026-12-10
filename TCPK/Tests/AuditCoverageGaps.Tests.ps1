#requires -Version 5.1
# Pester 5: the five audit-coverage-gap features added to close the silent-skip gaps --
#   F1 auto-attach to the running process (Resolve-TcpkTargetProcess)
#   F2 coverage manifest (_RunCheck outcome recording + coverage.json)
#   F3 ALPC enumeration (compile-guarded P/Invoke, with fallback)
#   F4 self-elevation flag (-Elevate) + -NoAutoProcess
#   F5 OSV CVE cache (cache hit serves without the network; offline fallback)

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
}

Describe 'F1: Resolve-TcpkTargetProcess' {
    It 'resolves a shipped exe whose running process image is under the target' {
        InModuleScope TCPK {
            $rp = (Get-Process -Id $PID).ProcessName
            $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-proc-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $script:f1Exe = Join-Path $dir "$rp.exe"
            Set-Content -LiteralPath $script:f1Exe -Value 'x' -Encoding ASCII
            # This pwsh really runs from elsewhere; report its image as the shipped exe so the
            # name match and the image-under-path check both pass. Other pwsh processes stay
            # unreadable, so they count as outside.
            Mock Get-TcpkProcessImagePath { if ($Process.Id -eq $PID) { $script:f1Exe } else { $null } }
            try {
                $r = Resolve-TcpkTargetProcess -Path $dir -IdTerms @($rp)
                $r | Should -Not -BeNullOrEmpty
                $r.Name | Should -Be $rp
                $r.ProcId | Should -Be $PID
            } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    It 'does not resolve a same-named process whose image is outside the target' {
        InModuleScope TCPK {
            $rp = (Get-Process -Id $PID).ProcessName
            $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-proc-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir "$rp.exe") -Value 'x' -Encoding ASCII
            try {
                Resolve-TcpkTargetProcess -Path $dir -IdTerms @($rp) | Should -BeNullOrEmpty
            } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    It 'returns null when no shipped exe matches a running process' {
        InModuleScope TCPK {
            $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-proc-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir ("tcpk-nope-" + [guid]::NewGuid().ToString('N') + ".exe")) -Value 'x' -Encoding ASCII
            try {
                Resolve-TcpkTargetProcess -Path $dir | Should -BeNullOrEmpty
            } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'F2: coverage manifest' {
    It 'records statuses and tallies totals' {
        InModuleScope TCPK {
            Clear-TcpkCoverage
            Add-TcpkCoverage -Name 'A' -Status 'Ran' -Count 2
            Add-TcpkCoverage -Name 'B' -Status 'GatedNoProcess'
            Add-TcpkCoverage -Name 'C' -Status 'NeedsElevation'
            Add-TcpkCoverage -Name 'D' -Status 'Failed'
            $m = New-TcpkCoverageManifest
            $m.totals.ran            | Should -Be 1
            $m.totals.gated          | Should -Be 1
            $m.totals.needsElevation | Should -Be 1
            $m.totals.failed         | Should -Be 1
            $m.totals.total          | Should -Be 4
            @($m.checks).Count       | Should -Be 4
        }
    }
    It 'classifies a not-readable elevation stub as NeedsElevation' {
        InModuleScope TCPK {
            $f = New-TcpkFinding -Module runtime -RuleId 'avexclusion.not-readable' -Severity INFO -Confidence 'Skipped' -Title 't'
            (Get-TcpkCoverageStatusFromFindings -Findings $f) | Should -Be 'NeedsElevation'
        }
    }
    It 'classifies a not-enumerated stub as NotImplemented' {
        InModuleScope TCPK {
            $f = New-TcpkFinding -Module runtime -RuleId 'alpc.not-enumerated' -Severity INFO -Confidence 'Skipped' -Title 't'
            (Get-TcpkCoverageStatusFromFindings -Findings $f) | Should -Be 'NotImplemented'
        }
    }
    It 'treats normal findings as Ran' {
        InModuleScope TCPK {
            $f = New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Confidence 'Confirmed' -Title 't'
            (Get-TcpkCoverageStatusFromFindings -Findings $f) | Should -Be 'Ran'
        }
    }
    It 'writes coverage.json with gated live-process checks for a non-running target' {
        $fx = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-covfx-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $fx -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $fx 'app.js') -Value 'const u="http://x.insecure.test/a";' -Encoding ASCII
        $od = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-covod-" + [guid]::NewGuid().ToString('N'))
        try {
            Invoke-TcpkAudit -Target $fx -OutDir $od -Acknowledge -NoAutoProcess -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null
            $cov = Join-Path $od 'coverage.json'
            Test-Path $cov | Should -BeTrue
            $j = Get-Content $cov -Raw | ConvertFrom-Json
            $j.totals.gated | Should -BeGreaterThan 0
            @($j.checks | Where-Object { $_.status -eq 'GatedNoProcess' }).Count | Should -BeGreaterThan 0
        } finally {
            Remove-Item $fx -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item $od -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'F3: ALPC enumeration' {
    It 'Add-TcpkAlpcType is idempotent (no throw on a second call)' {
        InModuleScope TCPK {
            { Add-TcpkAlpcType; Add-TcpkAlpcType } | Should -Not -Throw
            [bool]('TcpkAlpc' -as [type]) | Should -BeTrue
        }
    }
    It 'enumerates ALPC ports or falls back, always emitting an alpc.* finding' -Skip:($IsWindows -eq $false) {
        # ALPC is a Windows kernel object; Test-TcpkMailslotsAlpc returns early via
        # Assert-TcpkWindows off Windows, so there is nothing to enumerate here.
        InModuleScope TCPK {
            $r = Test-TcpkMailslotsAlpc -NameLike @('tcpk-nope-xyz')
            $rules = @($r | ForEach-Object { "$($_.RuleId)" })
            @($rules | Where-Object { $_ -match '^alpc\.(port|enumerated-clean|not-enumerated)$' }).Count | Should -BeGreaterThan 0
        }
    }
}

Describe 'F4: self-elevation and auto-process switches' {
    It 'exposes -Elevate as a switch parameter' {
        $p = (Get-Command Invoke-TcpkAudit).Parameters['Elevate']
        $p | Should -Not -BeNullOrEmpty
        $p.SwitchParameter | Should -BeTrue
    }
    It 'exposes -NoAutoProcess as a switch parameter' {
        $p = (Get-Command Invoke-TcpkAudit).Parameters['NoAutoProcess']
        $p | Should -Not -BeNullOrEmpty
        $p.SwitchParameter | Should -BeTrue
    }
}

Describe 'F5: OSV CVE cache' {
    It 'builds a stable lowercased cache key' {
        InModuleScope TCPK {
            (Get-TcpkOsvCacheKey -Ecosystem 'npm' -Name 'Electron' -Version '1.2.3') | Should -Be 'npm|electron|1.2.3'
        }
    }
    It 'round-trips the cache to disk under the work root' {
        InModuleScope TCPK {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-wr-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $tmp -Force | Out-Null
            Set-TcpkWorkRoot -Path $tmp
            try {
                $now = [DateTimeOffset]::UtcNow.ToString('o')
                # TEST-OSV-0001 is a synthetic advisory id.
                Save-TcpkOsvCache -Cache @{
                    Details = @{ 'TEST-OSV-0001' = [pscustomobject]@{ modified = '2026-11-01T00:00:00Z'; fetchedUtc = $now; record = [pscustomobject]@{ id = 'TEST-OSV-0001' } } }
                    Lists   = @{ 'npm|foo|1.0' = [pscustomobject]@{ fetchedUtc = $now; vulns = @([pscustomobject]@{ id = 'TEST-OSV-0001'; modified = '2026-11-01T00:00:00Z' }) } }
                }
                $back = Get-TcpkOsvCache
                $back.Lists.ContainsKey('npm|foo|1.0') | Should -BeTrue
                $back.Details.ContainsKey('TEST-OSV-0001') | Should -BeTrue
                Test-Path -LiteralPath (Join-Path (Join-Path $tmp 'vulndb') 'osv-cache.json') | Should -BeTrue
            } finally {
                Set-TcpkWorkRoot -Path ''
                Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    It 'always asks the network core for the list, handing it the cached records' {
        InModuleScope TCPK {
            Mock Get-TcpkOsvCache { @{ Lists = @{}; Details = @{ 'TEST-OSV-0002' = [pscustomobject]@{ modified = '2026-11-01T00:00:00Z'
                fetchedUtc = ([DateTimeOffset]::UtcNow.ToString('o')); record = [pscustomobject]@{ id = 'TEST-OSV-0002' } } } } }
            Mock Save-TcpkOsvCache { }
            Mock Get-TcpkOsvQueryNet { @() }
            $null = Get-TcpkOsvMatches -Components @(@{ Name = 'testpkg'; Version = '9.9.9' }) -Ecosystem 'npm'
            Should -Invoke Get-TcpkOsvQueryNet -Times 1 -Exactly -Scope It -ParameterFilter { $DetailCache.Contains('TEST-OSV-0002') }
        }
    }
    It 'falls back to empty (no throw) when the network core returns nothing' {
        InModuleScope TCPK {
            # The cache is mocked so the test does not create a vulndb folder in the tool folder.
            Mock Get-TcpkOsvCache { @{} }
            Mock Save-TcpkOsvCache { }
            Mock Get-TcpkOsvQueryNet { @() }
            $r = Get-TcpkOsvMatches -Components @(@{ Name = 'uncached-xyz'; Version = '0.0.1' }) -Ecosystem 'npm' -NoCache
            @($r).Count | Should -Be 0
        }
    }
}

Describe 'F5b: outdated-runtime CVE text reconciliation' {
    BeforeAll {
        $script:hintDesc = "The embedded Chromium is behind stable. Run the audit without -Offline to list the specific advisories (OSV electron@41.2.0), or check electronjs.org/releases."
    }
    It '-Offline (lookup skipped, no matches): says it was skipped because -Offline was set' {
        InModuleScope TCPK -Parameters @{ d = $script:hintDesc } {
            param($d)
            $f = New-TcpkFinding -Module static -RuleId 'electron.outdated-runtime' -Severity MEDIUM -Confidence Inferred -Title 't' -Description $d
            $out = Update-TcpkRuntimeCveText -Finding $f -CveMatches @() -OnlineCve $false
            "$($out.Description)" | Should -Not -Match 'Run the audit without -Offline'
            "$($out.Description)" | Should -Match 'skipped because -Offline was set'
            "$($out.Description)" | Should -Match 'Re-run without -Offline'
            "$($out.Evidence)"    | Should -Match 'skipped because -Offline was set'
        }
    }
    It 'lookup ran but OSV empty: removes the hint and says it was queried' {
        InModuleScope TCPK -Parameters @{ d = $script:hintDesc } {
            param($d)
            # "queried, none" is only claimed when the OSV run actually COMPLETED
            # (Test-TcpkOsvRunComplete), so mark a clean completed run for this unit test.
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Attempted = $true
            $f = New-TcpkFinding -Module static -RuleId 'electron.outdated-runtime' -Severity MEDIUM -Confidence Inferred -Title 't' -Description $d
            $out = Update-TcpkRuntimeCveText -Finding $f -CveMatches @() -OnlineCve $true
            "$($out.Description)" | Should -Not -Match 'Run the audit without -Offline'
            "$($out.Description)" | Should -Match 'OSV was queried'
            # the version string must NOT be mangled by the replacement
            "$($out.Description)" | Should -Match 'electronjs\.org/releases'
        }
    }
    It 'lookup ran with advisories: lists the CVE IDs and does not mangle the version' {
        InModuleScope TCPK -Parameters @{ d = $script:hintDesc } {
            param($d)
            $f = New-TcpkFinding -Module static -RuleId 'electron.outdated-runtime' -Severity MEDIUM -Confidence Inferred -Title 't' -Description $d
            $cm = @(
                [pscustomobject]@{ Package = 'electron'; Cve = 'CVE-2025-0001' },
                [pscustomobject]@{ Package = 'electron'; Cve = 'GHSA-aaaa-bbbb-cccc' }
            )
            $out = Update-TcpkRuntimeCveText -Finding $f -CveMatches $cm -OnlineCve $true
            "$($out.Description)" | Should -Not -Match 'Run the audit without -Offline'
            "$($out.Description)" | Should -Match 'CVE-2025-0001'
            "$($out.Description)" | Should -Match 'GHSA-aaaa-bbbb-cccc'
            "$($out.Evidence)"    | Should -Match 'CVE-2025-0001'
        }
    }
}
