#requires -Version 5.1
# Pester 5: the CVE part of the report and console says what actually happened.
#   a) zero inventory is its own state, not "lookup did not complete ... network failure"
#   b) an NVD failure keeps the run from reading as complete or "matched live"
#   c) a KEV fetch failure warns, marks the session and is not cached
#   d) with -Offline the report and the console say CVE matching was skipped because of -Offline
#   e) the SBOM's tcpk:cve-lookup is the state the HTML report shows
#   f) a version-based lead (Node.js read from an Electron exe) is not stated as a fact
#   g) a run whose OSV records came from the cache (list live) is complete, not "did NOT complete"
#   h) end to end through Invoke-TcpkAudit: SBOM = HTML, CVE gaps reach the coverage finding
#
# Offline. Invoke-RestMethod is mocked in module scope, as OsvCacheIntegrity.Tests.ps1 does.
# php8ts.dll / php 8.3.10, CVE-2026-109618 and its 8.3.36 fix come from the 2026-12-02 CVE
# diagnosis (NVD cpeName php:php:8.3.10 result, KEV catalog 2026.11.30). So do node.js 24.21.0,
# CVE-2026-111497 (NVD range 23.0.0 to before 24.22.1, on the KEV catalog) and GHSA-cvvh-rhrc-wg4q
# / CVE-2026-47302 (OSV record for Microsoft.NETCore.App.Runtime.win-x64 8.0.20).

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }
    $script:auditPs1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1'

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cvestate-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    # Render the HTML report and return only its CVE section.
    function Get-TcpkTestCveSection {
        param($Lookup, [object[]]$CveRows = @(), [bool]$Checked = $true, [bool]$Attempted = $true)
        $out = Join-Path $script:work ('r-' + [guid]::NewGuid().ToString('N') + '.html')
        InModuleScope TCPK -Parameters @{ out = $out; lookup = $Lookup; rows = $CveRows; checked = $Checked; attempted = $Attempted } {
            param($out, $lookup, $rows, $checked, $attempted)
            $f = New-TcpkFinding -Module 'static' -RuleId 'test.placeholder' -Severity 'LOW' -Confidence 'Inferred' `
                    -Title 'placeholder' -Description 'placeholder'
            $p = @{ OutFile = $out; CveMatches = @($rows); CveChecked = $checked; CveAttempted = $attempted }
            if ($lookup) { $p['CveLookup'] = $lookup }
            $null = @($f) | Export-TcpkReportHtml @p
        }
        $html = [IO.File]::ReadAllText($out)
        $m = [regex]::Match($html, "<section class='card cve'>.*?</section>", [Text.RegularExpressions.RegexOptions]::Singleline)
        if (-not $m.Success) { throw 'CVE section not found in the report' }
        $m.Value
    }

    # One NVD match row shaped like Get-TcpkCveMatches output.
    function New-TcpkTestNvdRow {
        [pscustomobject]@{
            Cve = 'CVE-2026-109618'; CveAlias = 'CVE-2026-109618'; Aliases = @()
            Package = 'php'; ShippedVersion = '8.3.10'; FixedVersion = '8.3.36'
            Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = 'CRITICAL'; Area = 'native-cve'
            Cwe = @(); Title = 'php 8.3.10: CVE-2026-109618'; Summary = 'test row'
            Kev = $false; References = @(); Exploit = $null; File = 'php8ts.dll'; Source = 'NVD'
        }
    }

    # The Node.js string read from an Electron exe, shaped like Get-TcpkCveMatches output.
    function New-TcpkTestElectronNodeRow {
        [pscustomobject]@{
            Cve = 'CVE-2026-111497'; CveAlias = 'CVE-2026-111497'; Aliases = @()
            Package = 'node.js'; ShippedVersion = '24.21.0'; FixedVersion = '24.22.1'
            Status = 'Vulnerable'; Confidence = 'Inferred'; Severity = 'CRITICAL'; Area = 'native-cve'
            Cwe = @(); Title = 'node.js 24.21.0 (in Electron): CVE-2026-111497'
            Summary = 'NVD reports node.js 24.21.0 is affected by CVE-2026-111497 (fixed in 24.22.1); the version is the Node.js string embedded in the Electron 44.7.0 executable LabElectron.exe, so this is a lead.'
            Kev = $true; References = @('https://nvd.nist.gov/vuln/detail/CVE-2026-111497'); Exploit = $null
            File = 'LabElectron.exe'; Source = 'NVD'
        }
    }

    # Export-TcpkSbom with one component; returns the parsed BOM.
    function Get-TcpkTestSbom {
        param($Lookup, [object[]]$CveRows = @())
        $out = Join-Path $script:work ('s-' + [guid]::NewGuid().ToString('N') + '.cdx.json')
        $comp = [pscustomobject]@{ Name = 'LabElectron'; Version = '44.7.0'; Publisher = ''; Sha256 = 'aa'; Managed = $false
                                   Purl = 'pkg:generic/LabElectron@44.7.0'; Type = 'application'; BomRef = 'LabElectron@44.7.0'; Path = 'LabElectron.exe' }
        $p = @{ Components = @($comp); OutFile = $out; CveMatches = @($CveRows) }
        if ($Lookup) { $p['CveLookup'] = $Lookup }
        $null = Export-TcpkSbom @p 6>$null
        Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    }
    function Get-TcpkTestSbomProp {
        param($Bom, [string]$Name)
        $p = @($Bom.metadata.properties | Where-Object { $_.name -eq $Name } | Select-Object -First 1)
        if ($p.Count) { "$($p[0].value)" } else { $null }
    }

    # Run Invoke-TcpkAudit (CVE lookup on by default; -Offline when asked) on a one-file tree with
    # Get-TcpkCveMatches replaced by $Engine (it sets the session the way the real engine does
    # and returns the matches).
    # No network: every other online call is mocked. Returns console text and the artifacts.
    function Invoke-TcpkTestCveAudit {
        param([Parameter(Mandatory)][scriptblock]$Engine, [switch]$Offline)
        $dir = Join-Path $script:work ('audit-' + [guid]::NewGuid().ToString('N'))
        $tgt = Join-Path $dir 'tgt'; $out = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $con = InModuleScope TCPK -Parameters @{ tgt = $tgt; out = $out; engine = $Engine; offline = [bool]$Offline } {
            param($tgt, $out, $engine, $offline)
            # Re-created here so it runs in module scope and can reach the private session helpers.
            $script:TcpkTestEngine = [scriptblock]::Create($engine.ToString())
            Mock Get-TcpkCveMatches { & $script:TcpkTestEngine }
            Mock Get-TcpkLibraryCurrency { }
            Mock Invoke-RestMethod { throw 'network must not be used (test)' }
            Mock Invoke-WebRequest { throw 'network must not be used (test)' }
            $p = @{ Target = $tgt; OutDir = $out; Acknowledge = $true; NoAutoProcess = $true; ScanProfile = 'Quick' }
            if ($offline) { $p['Offline'] = $true }
            Invoke-TcpkAudit @p 6>&1 3>&1 2>$null | Out-String
        }
        $html = [IO.File]::ReadAllText((Join-Path $out 'index.html'))
        [pscustomobject]@{
            Console  = $con
            Findings = @((Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
            Sbom     = (Get-Content -LiteralPath (Join-Path $out 'sbom.cdx.json') -Raw | ConvertFrom-Json)
            CveHtml  = [regex]::Match($html, "<section class='card cve'>.*?</section>", [Text.RegularExpressions.RegexOptions]::Singleline).Value
        }
    }
}

AfterAll {
    InModuleScope TCPK { $script:TcpkKevCache = $null; Reset-TcpkOsvSession }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { [IO.Directory]::Delete($script:work, $true) }
}

Describe 'CVE lookup state from the session' {

    It 'is not-run when the audit ran with -Offline, whatever the session holds' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 5
            (Get-TcpkCveLookupSummary -Requested $false).State | Should -Be 'not-run'
        }
    }

    It 'is no-components when asked but nothing was identified' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            $r = Get-TcpkCveLookupSummary -Requested $true
            $r.State | Should -Be 'no-components'
            $r.Inventory | Should -Be 0
        }
    }

    It 'is complete only with inventory and no failures' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 3
            (Get-TcpkCveLookupSummary -Requested $true).State | Should -Be 'complete'
        }
    }

    It 'is incomplete on <Why>' -TestCases @(
        @{ Why = 'an OSV batch failure';  Set = { param($s) $s.Failures = 1 } }
        @{ Why = 'the OSV detail cap';    Set = { param($s) $s.Truncated = $true } }
        @{ Why = 'an unanswered OSV component'; Set = { param($s) $s.Incomplete = 1 } }
        @{ Why = 'an NVD failure';        Set = { param($s) $s.NvdQueried = 2; $s.NvdFailures = 1 } }
        @{ Why = 'the engine throwing';   Set = { param($s) $s.EngineFailed = $true } }
    ) {
        param($Why, $Set)
        InModuleScope TCPK -Parameters @{ set = $Set } {
            param($set)
            Reset-TcpkOsvSession
            $s = Get-TcpkOsvSession
            $s.Inventory = 4
            & $set $s
            (Get-TcpkCveLookupSummary -Requested $true).State | Should -Be 'incomplete'
        }
    }

    It 'stays incomplete, not no-components, when the engine threw before inventorying anything' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            Register-TcpkCveSessionFailure -Part 'Engine' -Reason 'collector threw (test)'
            $r = Get-TcpkCveLookupSummary -Requested $true
            $r.State | Should -Be 'incomplete'
            Format-TcpkCveLookupGaps -Summary $r | Should -Match 'engine'
        }
    }

    It 'does not change the state on a KEV failure, but reports it' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 2
            Register-TcpkCveSessionFailure -Part 'Kev' -Reason 'proxy refused (test)'
            $r = Get-TcpkCveLookupSummary -Requested $true
            $r.State | Should -Be 'complete'
            $r.KevFailed | Should -BeTrue
        }
    }
}

Describe 'a) zero inventory is not a network failure' {

    It 'a tree with nothing CVE-addressable sends nothing and reads no-components' {
        $dir = Join-Path $script:work 'nothing'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'readme.txt'), 'plain text, no manifest', [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            Reset-TcpkOsvSession
            Mock Invoke-RestMethod { throw 'network must not be used (test)' }
            Mock Invoke-WebRequest { throw 'network must not be used (test)' }
            Mock Add-TcpkScanSkip { }
            $m = @(Get-TcpkCveMatches -Path $dir)
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly
            [pscustomobject]@{ Count = $m.Count; Summary = (Get-TcpkCveLookupSummary -Requested $true); OsvGate = (Test-TcpkOsvRunComplete) }
        }
        $r.Count | Should -Be 0
        $r.Summary.State | Should -Be 'no-components'
        $r.Summary.Inventory | Should -Be 0
        $r.OsvGate | Should -BeFalse -Because 'the OSV-only gate is unchanged; the report no longer reads it'
    }

    It 'the report says no components were identified, not that the lookup failed' {
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $true }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -Checked $false -Attempted $true
        $sec | Should -Match 'No components TCPK can look up were identified'
        $sec | Should -Match 'not a clean result and not a network failure'
        $sec | Should -Match '\(no components identified\)'
        $sec | Should -Not -Match 'did not complete'
        $sec | Should -Not -Match 'No known vulnerabilities'
    }

    It 'components whose advisory records all come from the OSV cache count as inventory and read complete' {
        # The advisory list is always asked for live; only the record (same 'modified') is reused.
        # TEST-OSV-9001 is a synthetic id.
        $r = InModuleScope TCPK {
            Reset-TcpkOsvSession
            Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'TEST-OSV-9001'; modified = '2026-11-20T10:00:00Z' }) }) }
            }
            Mock Invoke-RestMethod { throw 'record fetch must not be used (test)' }
            Mock Get-TcpkOsvCache { @{ Lists = @{}; Details = @{ 'TEST-OSV-9001' = [pscustomobject]@{ modified = '2026-11-20T10:00:00Z'
                fetchedUtc = [DateTimeOffset]::UtcNow.ToString('o'); record = [pscustomobject]@{ id = 'TEST-OSV-9001'; summary = 'Synthetic test advisory' } } } } }
            Mock Save-TcpkOsvCache { }
            $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'lodash'; Version = '4.17.15' }) -Ecosystem 'npm')
            Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } -Times 1 -Exactly
            Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -ne 'Post' } -Times 0 -Exactly
            [pscustomobject]@{ Count = $m.Count; Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
        }
        $r.Count | Should -Be 1
        $r.Lookup.Inventory | Should -Be 1
        $r.Lookup.OsvComponents | Should -Be 1
        $r.Lookup.OsvCached | Should -Be 1
        $r.Lookup.State | Should -Be 'complete' -Because 'a record confirmed current by the live list is a checked component, not an unknown'
    }
}

Describe 'b) NVD failures count' {

    It 'a failed NVD query is counted and the run is incomplete even though OSV completed' {
        $r = InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Attempted = $true      # OSV ran and answered
            $script:TcpkTestSkips = New-Object 'System.Collections.Generic.List[string]'
            Mock Invoke-RestMethod { throw 'HTTP 503 (test)' }
            Mock Start-Sleep { }   # a failure with no HTTP status is sent once more (_Nvd.ps1)
            Mock Add-TcpkScanSkip { $script:TcpkTestSkips.Add("$Kind|$ItemPath") }
            $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'php8ts.dll'; Version = '8.3.10'; File = 'php8ts.dll' }) -WarningAction SilentlyContinue)
            [pscustomobject]@{ Count = $m.Count; Summary = (Get-TcpkCveLookupSummary -Requested $true)
                               OsvGate = (Test-TcpkOsvRunComplete); Skips = @($script:TcpkTestSkips) }
        }
        $r.Count | Should -Be 0
        $r.OsvGate | Should -BeTrue -Because 'this OSV-only gate is what the report used to read'
        $r.Summary.NvdQueried | Should -Be 1
        $r.Summary.NvdFailures | Should -Be 1
        $r.Summary.Inventory | Should -Be 1
        $r.Summary.State | Should -Be 'incomplete'
        @($r.Skips | Where-Object { $_ -match '^CveLookupFailed\|NVD php@8\.3\.10' }).Count | Should -Be 1
    }

    It 'an answered NVD query counts as inventory and the run reads complete' {
        $r = InModuleScope TCPK {
            Reset-TcpkOsvSession
            Mock Invoke-RestMethod { [pscustomobject]@{ vulnerabilities = @() } }
            $null = @(Get-TcpkNvdMatches -Components @(@{ Name = 'php8ts.dll'; Version = '8.3.10'; File = 'php8ts.dll' }))
            Get-TcpkCveLookupSummary -Requested $true
        }
        $r.NvdQueried | Should -Be 1
        $r.NvdFailures | Should -Be 0
        $r.OsvComponents | Should -Be 0
        $r.State | Should -Be 'complete'
    }

    It 'the report does not claim a live match when NVD failed' {
        $lookup = InModuleScope TCPK {
            Reset-TcpkOsvSession
            $s = Get-TcpkOsvSession
            $s.Attempted = $true; $s.Inventory = 3
            Add-TcpkNvdSessionQuery -Failed -Reason 'php@8.3.10: HTTP 503 (test)'
            Get-TcpkCveLookupSummary -Requested $true
        }
        # The old wiring passed CveChecked from the OSV-only gate, which was true here.
        $sec = Get-TcpkTestCveSection -Lookup $lookup -Checked $true -Attempted $true
        $sec | Should -Not -Match 'matched <b>live</b>'
        $sec | Should -Not -Match 'No known vulnerabilities'
        $sec | Should -Match 'did not complete'
        $sec | Should -Match 'NVD: 1 of 1 CPE query'
    }

    It 'with matches, an incomplete lookup says the list can be short' {
        $lookup = InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 1
            Add-TcpkNvdSessionQuery -Failed -Reason 'timeout (test)'
            Get-TcpkCveLookupSummary -Requested $true
        }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -CveRows @(New-TcpkTestNvdRow) -Checked $false
        $sec | Should -Match 'Lookup incomplete: NVD: 1 of 1'
        $sec | Should -Match 'CVE-2026-109618'
    }

    It 'a complete lookup with matches carries no incomplete note' {
        $lookup = InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 1
            Get-TcpkCveLookupSummary -Requested $true
        }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -CveRows @(New-TcpkTestNvdRow)
        $sec | Should -Not -Match 'Lookup incomplete'
        $sec | Should -Not -Match 'KEV list could not be read'
    }

    It 'Invoke-TcpkAudit takes the report state from the combined summary, not the OSV-only gate' {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:auditPs1, [ref]$tokens, [ref]$errs)
        $calls = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Export-TcpkReportHtml' }, $true))
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) {
            $names = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
            $names | Should -Contain 'CveLookup'
        }
        $osvGateCalls = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Test-TcpkOsvRunComplete' }, $true))
        $osvGateCalls.Count | Should -Be 0
    }
}

Describe 'c) KEV failure is loud and not cached' {

    BeforeEach { InModuleScope TCPK { $script:TcpkKevCache = $null; Reset-TcpkOsvSession } }
    AfterEach  { InModuleScope TCPK { $script:TcpkKevCache = $null } }

    It 'warns, registers a coverage gap, marks the session and retries on the next call' {
        $r = InModuleScope TCPK {
            $script:TcpkTestSkips = New-Object 'System.Collections.Generic.List[string]'
            $script:TcpkTestWarn  = New-Object 'System.Collections.Generic.List[string]'
            Mock Invoke-RestMethod { throw 'proxy refused (test)' }
            Mock Add-TcpkScanSkip { $script:TcpkTestSkips.Add("$Kind|$ItemPath") }
            Mock Write-Warning { $script:TcpkTestWarn.Add("$Message") }
            $first  = Get-TcpkKevSet
            $second = Get-TcpkKevSet
            Should -Invoke Invoke-RestMethod -Times 2 -Exactly
            [pscustomobject]@{
                Type = $first.GetType().Name; Count = $first.Count; SecondCount = $second.Count
                Cached = ($null -ne $script:TcpkKevCache); Warn = @($script:TcpkTestWarn); Skips = @($script:TcpkTestSkips)
                KevFailed = (Get-TcpkCveLookupSummary -Requested $true).KevFailed
            }
        }
        $r.Type | Should -Match 'HashSet'
        $r.Count | Should -Be 0
        $r.SecondCount | Should -Be 0
        $r.Cached | Should -BeFalse -Because 'an empty set from a failed fetch must not stick for the session'
        ($r.Warn -join ' ') | Should -Match 'CISA KEV list could not be read \(proxy refused'
        @($r.Skips | Where-Object { $_ -match '^CveLookupFailed\|CISA KEV list: proxy refused' }).Count | Should -Be 2
        $r.KevFailed | Should -BeTrue
    }

    It 'treats an HTTP 200 with no rows as a failure, not an empty catalog' {
        $r = InModuleScope TCPK {
            $script:TcpkTestWarn = New-Object 'System.Collections.Generic.List[string]'
            Mock Invoke-RestMethod { [pscustomobject]@{ vulnerabilities = @() } }
            Mock Add-TcpkScanSkip { }
            Mock Write-Warning { $script:TcpkTestWarn.Add("$Message") }
            $null = Get-TcpkKevSet
            [pscustomobject]@{ Cached = ($null -ne $script:TcpkKevCache); Warn = @($script:TcpkTestWarn) }
        }
        $r.Cached | Should -BeFalse
        ($r.Warn -join ' ') | Should -Match 'no CVE entries'
    }

    It 'caches a good feed and does not fetch it again' {
        $r = InModuleScope TCPK {
            Mock Invoke-RestMethod { [pscustomobject]@{ vulnerabilities = @([pscustomobject]@{ cveID = 'CVE-2026-109618' }) } }
            Mock Add-TcpkScanSkip { }
            $null = Get-TcpkKevSet
            $kev = Get-TcpkKevSet
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
            Should -Invoke Add-TcpkScanSkip -Times 0 -Exactly
            [pscustomobject]@{ Hit = $kev.Contains('cve-2026-109618'); KevFailed = (Get-TcpkOsvSession).KevFailed }
        }
        $r.Hit | Should -BeTrue
        $r.KevFailed | Should -BeFalse
    }

    It 'the report notes the KEV failure next to the matches' {
        $lookup = InModuleScope TCPK {
            (Get-TcpkOsvSession).Inventory = 1
            Register-TcpkCveSessionFailure -Part 'Kev' -Reason 'proxy refused (test)'
            Get-TcpkCveLookupSummary -Requested $true
        }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -CveRows @(New-TcpkTestNvdRow)
        $sec | Should -Match 'CISA KEV list could not be read'
        $sec | Should -Not -Match 'Lookup incomplete'
    }
}

Describe 'd) -Offline says CVE matching was not run' {

    It 'the report says it was not run and names the switch' {
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $false }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -Checked $false -Attempted $false
        $sec | Should -Match 'CVE matching was not run'
        $sec | Should -Match 'skipped because -Offline was set'
        $sec | Should -Match 'Re-run the audit without -Offline'
        $sec | Should -Match 'not a clean result'
        $sec | Should -Match '\(not run\)'
        $sec | Should -Not -Match 'OnlineCve'
    }

    It 'a caller with no -CveLookup gets the same not-run text from the two flags' {
        $sec = Get-TcpkTestCveSection -Lookup $null -Checked $false -Attempted $false
        $sec | Should -Match 'CVE matching was not run'
        # Nothing told the report that -Offline was set, so it does not say so.
        $sec | Should -Not -Match '-Offline was set'
        $sec | Should -Match 'without -Offline'
    }

    It 'a caller that passes no CVE flags at all gets not run, not a live-match claim' {
        $out = Join-Path $script:work ('bare-' + [guid]::NewGuid().ToString('N') + '.html')
        InModuleScope TCPK -Parameters @{ out = $out } {
            param($out)
            $f = New-TcpkFinding -Module 'static' -RuleId 'test.placeholder' -Severity 'LOW' -Confidence 'Inferred' -Title 'placeholder' -Description 'placeholder'
            $null = @($f) | Export-TcpkReportHtml -OutFile $out
        }
        $sec = [regex]::Match([IO.File]::ReadAllText($out), "<section class='card cve'>.*?</section>", [Text.RegularExpressions.RegexOptions]::Singleline).Value
        $sec | Should -Match 'CVE matching was not run'
        $sec | Should -Not -Match 'No known vulnerabilities'
        $sec | Should -Not -Match 'matched <b>live</b>'
    }

    It 'the heading names the live sources only when a lookup ran' {
        $notRun = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $false }
        $none   = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $true }
        $done   = InModuleScope TCPK { Reset-TcpkOsvSession; (Get-TcpkOsvSession).Inventory = 2; Get-TcpkCveLookupSummary -Requested $true }
        (Get-TcpkTestCveSection -Lookup $notRun) | Should -Not -Match 'live: OSV \+ NVD'
        (Get-TcpkTestCveSection -Lookup $none)   | Should -Not -Match 'live: OSV \+ NVD'
        (Get-TcpkTestCveSection -Lookup $done)   | Should -Match 'live: OSV \+ NVD'
    }

    It 'the no-components text does not claim there was no manifest' {
        # A manifest whose entries carry no usable version (CPM PackageReference, npm 'latest')
        # also ends here, so "found no package manifest" can be false.
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $true }
        $sec = Get-TcpkTestCveSection -Lookup $lookup
        $sec | Should -Not -Match 'found no package manifest'
        $sec | Should -Match 'usable name and version'
    }

    It 'Invoke-TcpkAudit prints a not-run line with -Offline, and the lookup is on by default' {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:auditPs1, [ref]$tokens, [ref]$errs)
        $ifs = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text.Trim() -eq '$cveOnline' -and $n.ElseClause }, $true))
        $ifs.Count | Should -BeGreaterThan 0
        $said = $false
        foreach ($i in $ifs) {
            foreach ($c in $i.ElseClause.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-Information' }, $true)) {
                # Names the switch and says how to run the check, as the HTML does.
                if ($c.Extent.Text -match 'NOT run' -and $c.Extent.Text -match 'skipped because -Offline was set' -and
                    $c.Extent.Text -match 'Re-run without -Offline') { $said = $true }
            }
        }
        $said | Should -BeTrue
        foreach ($name in 'Offline', 'OnlineCve', 'RefreshCve') {
            $p = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] -and $n.Name.VariablePath.UserPath -eq $name }.GetNewClosure(), $true))
            $p.Count | Should -Be 1 -Because "-$name is declared once"
            $p[0].StaticType.Name | Should -Be 'SwitchParameter'
            $p[0].DefaultValue | Should -BeNullOrEmpty -Because "-$name is off unless passed"
        }
        $src = Get-Content -LiteralPath $script:auditPs1 -Raw
        $src | Should -Match '\$cveOnline = -not \$Offline'
        $src | Should -Not -Match 'on top of the offline catalog'
        $src | Should -Not -Match 'if \(\$OnlineCve\)'
    }
}

Describe 'e) the SBOM states the same CVE lookup state as the report' {

    It 'reads <Expect> for <Why>' -TestCases @(
        @{ Why = 'an NVD failure';        Expect = 'incomplete';    Set = { param($s) $s.Inventory = 1; Add-TcpkNvdSessionQuery -Failed -Reason 'HTTP 503 (test)' } }
        @{ Why = 'an engine failure';     Expect = 'incomplete';    Set = { param($s) Register-TcpkCveSessionFailure -Part 'Engine' -Reason 'threw (test)' } }
        @{ Why = 'a cache-only answer';   Expect = 'complete';      Set = { param($s) $s.Inventory = 1; $s.OsvCached = 1 } }
        @{ Why = 'an NVD-only answer';    Expect = 'complete';      Set = { param($s) Add-TcpkNvdSessionQuery } }
        @{ Why = 'zero inventory';        Expect = 'no-components'; Set = { param($s) } }
    ) {
        param($Why, $Expect, $Set)
        $lookup = InModuleScope TCPK -Parameters @{ set = $Set } {
            param($set)
            Reset-TcpkOsvSession
            & ([scriptblock]::Create($set.ToString())) (Get-TcpkOsvSession)
            Get-TcpkCveLookupSummary -Requested $true
        }
        $bom = Get-TcpkTestSbom -Lookup $lookup
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup' | Should -Be $Expect
        $lookup.State | Should -Be $Expect -Because 'the HTML report renders this same State'
    }

    It 'an incomplete lookup names the NVD and engine counts' {
        $lookup = InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 1
            Add-TcpkNvdSessionQuery -Failed -Reason 'HTTP 503 (test)'
            Get-TcpkCveLookupSummary -Requested $true
        }
        $bom = Get-TcpkTestSbom -Lookup $lookup
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup-nvd-queried'   | Should -Be '1'
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup-nvd-failures'  | Should -Be '1'
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup-engine-failed' | Should -Be 'False'
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup-note' | Should -Match 'UNKNOWN, not verified clean'
    }

    It 'not run and no components both say an empty vulnerabilities[] is not clean' {
        $notRun = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $false }
        $none   = InModuleScope TCPK { Reset-TcpkOsvSession; Get-TcpkCveLookupSummary -Requested $true }
        $b1 = Get-TcpkTestSbom -Lookup $notRun
        Get-TcpkTestSbomProp $b1 'tcpk:cve-lookup' | Should -Be 'not-run'
        Get-TcpkTestSbomProp $b1 'tcpk:cve-lookup-note' | Should -Match 'NOT verified clean'
        Get-TcpkTestSbomProp $b1 'tcpk:cve-lookup-note' | Should -Match 'skipped because -Offline was set'
        Get-TcpkTestSbomProp $b1 'tcpk:cve-lookup-note' | Should -Match 'Re-run the audit without -Offline'
        $b2 = Get-TcpkTestSbom -Lookup $none
        Get-TcpkTestSbomProp $b2 'tcpk:cve-lookup' | Should -Be 'no-components'
        Get-TcpkTestSbomProp $b2 'tcpk:cve-lookup-note' | Should -Match 'NOT verified clean'
    }

    It 'a KEV failure is recorded as tcpk:kev-lookup = failed' {
        $lookup = InModuleScope TCPK {
            Reset-TcpkOsvSession
            (Get-TcpkOsvSession).Inventory = 1
            Register-TcpkCveSessionFailure -Part 'Kev' -Reason 'proxy refused (test)'
            Get-TcpkCveLookupSummary -Requested $true
        }
        $bom = Get-TcpkTestSbom -Lookup $lookup -CveRows @(New-TcpkTestNvdRow)
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup' | Should -Be 'complete'
        Get-TcpkTestSbomProp $bom 'tcpk:kev-lookup' | Should -Be 'failed'
    }

    It 'a direct call with no -CveLookup does not read an NVD failure as complete' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            $s = Get-TcpkOsvSession; $s.Attempted = $true; $s.Inventory = 1     # OSV answered
            Add-TcpkNvdSessionQuery -Failed -Reason 'HTTP 503 (test)'
        }
        $bom = Get-TcpkTestSbom -Lookup $null
        Get-TcpkTestSbomProp $bom 'tcpk:cve-lookup' | Should -Be 'incomplete'
        InModuleScope TCPK { Reset-TcpkOsvSession }
    }

    It 'Invoke-TcpkAudit passes the same summary to every Export-TcpkSbom call' {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:auditPs1, [ref]$tokens, [ref]$errs)
        $calls = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Export-TcpkSbom' }, $true))
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) {
            $names = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
            $names | Should -Contain 'CveLookup'
        }
    }
}

Describe 'f) a version-based lead is labelled as a lead' {

    It 'the HTML table labels it and counts it apart from confirmed matches' {
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; (Get-TcpkOsvSession).Inventory = 2; Get-TcpkCveLookupSummary -Requested $true }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -CveRows @(New-TcpkTestElectronNodeRow)
        $sec | Should -Match 'Vulnerable \(lead\)'
        $sec | Should -Match '1 match, 0 vulnerable, 1 version-based lead\)'
    }

    It 'a confirmed match keeps the plain Vulnerable label and count' {
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; (Get-TcpkOsvSession).Inventory = 2; Get-TcpkCveLookupSummary -Requested $true }
        $sec = Get-TcpkTestCveSection -Lookup $lookup -CveRows @(New-TcpkTestNvdRow)
        $sec | Should -Not -Match '\(lead\)'
        $sec | Should -Match '1 match, 1 vulnerable\)'
    }

    It 'the SBOM puts it in triage and names the embedded version string' {
        $lookup = InModuleScope TCPK { Reset-TcpkOsvSession; (Get-TcpkOsvSession).Inventory = 2; Get-TcpkCveLookupSummary -Requested $true }
        $bom = Get-TcpkTestSbom -Lookup $lookup -CveRows @(New-TcpkTestElectronNodeRow)
        $v = @($bom.vulnerabilities)[0]
        $v.id | Should -Be 'CVE-2026-111497'
        $v.analysis.state | Should -Be 'in_triage'
        $v.analysis.detail | Should -Match 'Version-based lead: the Node\.js version string 24\.21\.0 was read from LabElectron\.exe'
    }

    It 'the SBOM gives a confirmed match no triage state' {
        $bom = Get-TcpkTestSbom -Lookup $null -CveRows @(New-TcpkTestNvdRow)
        @($bom.vulnerabilities)[0].PSObject.Properties.Name | Should -Not -Contain 'analysis'
    }
}

Describe 'g) a run whose OSV records came from the cache is complete' {

    It 'the OSV gate is true when the live list was answered and the records came from the cache' {
        # electron 38.0.0: the live list has no advisory. lodash: one advisory whose record is
        # reused from the cache (same 'modified'). TEST-OSV-9002 is a synthetic id.
        $r = InModuleScope TCPK {
            Reset-TcpkOsvSession
            Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                $q = @(($Body | ConvertFrom-Json).queries)
                [pscustomobject]@{ results = @($q | ForEach-Object {
                    if ("$($_.package.name)" -eq 'lodash') { [pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'TEST-OSV-9002'; modified = '2026-11-20T10:00:00Z' }) } }
                    else { [pscustomobject]@{} } }) }
            }
            Mock Invoke-RestMethod { throw 'record fetch must not be used (test)' }
            Mock Get-TcpkOsvCache { @{ Lists = @{}; Details = @{ 'TEST-OSV-9002' = [pscustomobject]@{ modified = '2026-11-20T10:00:00Z'
                fetchedUtc = [DateTimeOffset]::UtcNow.ToString('o'); record = [pscustomobject]@{ id = 'TEST-OSV-9002'; summary = 'Synthetic test advisory' } } } } }
            Mock Save-TcpkOsvCache { }
            $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'electron'; Version = '38.0.0' }, @{ Name = 'lodash'; Version = '4.17.15' }) -Ecosystem 'npm')
            Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -ne 'Post' } -Times 0 -Exactly
            $f = New-TcpkFinding -Module 'static' -RuleId 'electron.outdated-runtime' -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title 'old electron' -Description 'Bundled electron@38.0.0 is behind. Run the audit without -Offline to list the specific advisories.'
            [pscustomobject]@{ Gate = (Test-TcpkOsvRunComplete); Cached = (Get-TcpkCveLookupSummary -Requested $true).OsvCached
                               Text = (Update-TcpkRuntimeCveText -Finding $f -CveMatches $m -OnlineCve $true).Description }
        }
        $r.Gate | Should -BeTrue
        $r.Cached | Should -Be 1
        $r.Text | Should -Not -Match 'did NOT complete'
        $r.Text | Should -Match 'returned no advisories'
    }

    It 'the OSV gate is false when the engine threw after OSV answered' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            $s = Get-TcpkOsvSession; $s.Inventory = 1; $s.Attempted = $true
            Test-TcpkOsvRunComplete | Should -BeTrue
            Register-TcpkCveSessionFailure -Part 'Engine' -Reason 'engine threw (test)'
            Test-TcpkOsvRunComplete | Should -BeFalse -Because 'the OSV answers were lost when the engine threw'
        }
    }

    It 'the OSV gate stays false with no OSV component at all' {
        InModuleScope TCPK {
            Reset-TcpkOsvSession
            Add-TcpkNvdSessionQuery     # NVD only
            Test-TcpkOsvRunComplete | Should -BeFalse
        }
    }
}

Describe 'h) end to end through Invoke-TcpkAudit' {

    It 'Electron embedded Node: emitted as a lead, with the Electron remedy, and SBOM = HTML' {
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            $s.Inventory = 1; $s.Attempted = $true          # electron 44.7.0 answered by OSV
            Add-TcpkNvdSessionQuery                         # node.js 24.21.0 answered by NVD
            [pscustomobject]@{
                Cve = 'CVE-2026-111497'; CveAlias = 'CVE-2026-111497'; Aliases = @()
                Package = 'node.js'; ShippedVersion = '24.21.0'; FixedVersion = '24.22.1'
                Status = 'Vulnerable'; Confidence = 'Inferred'; Severity = 'CRITICAL'; Area = 'native-cve'
                Cwe = @(); Title = 'node.js 24.21.0 (in Electron): CVE-2026-111497'; Summary = 'lead (test)'
                Kev = $true; References = @('https://nvd.nist.gov/vuln/detail/CVE-2026-111497'); Exploit = $null
                File = 'LabElectron.exe'; Source = 'NVD'
            }
        }
        $f = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.CVE-2026-111497' })
        $f.Count | Should -Be 1 -Because 'a lead is still emitted as a finding'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Fix | Should -Match '^Upgrade the bundled Electron to a release that ships Node\.js 24\.22\.1 or later'
        $f[0].Fix | Should -Match 'version string is a lead'
        $f[0].Fix | Should -Not -Match '^Upgrade node\.js'
        $r.Console | Should -Match '0 confirmed-vulnerable, 1 version-based lead'
        $r.Console | Should -Match 'Online CVE: lookup complete'
        $r.CveHtml | Should -Match 'Vulnerable \(lead\)'
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup' | Should -Be 'complete'
        @($r.Sbom.vulnerabilities)[0].analysis.state | Should -Be 'in_triage'
    }

    It 'NVD failure: SBOM and HTML both say incomplete, and the gap is in the coverage finding' {
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            $s.Inventory = 1; $s.Attempted = $true
            # What Get-TcpkNvdMatches does on a failed query.
            Add-TcpkNvdSessionQuery -Failed -Reason 'php@8.3.10: HTTP 503 (test)'
            Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath 'NVD php@8.3.10: HTTP 503 (test)'
        }
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup' | Should -Be 'incomplete'
        $r.CveHtml | Should -Match 'UNKNOWN -- lookup incomplete'
        $cov = @($r.Findings | Where-Object { $_.RuleId -eq 'scan.incomplete-coverage' })
        $cov.Count | Should -Be 1
        "$($cov[0].Evidence)" | Should -Match 'cve-lookup-failed: NVD php@8\.3\.10'
        $r.Console | Should -Not -Match 'live match'
        $r.Console | Should -Match 'lookup INCOMPLETE \(NVD: 1 of 1'
    }

    It 'KEV failure: the CVE finding says KEV is unknown, the SBOM records it, no false coverage claim' {
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            $s.Inventory = 1; $s.Attempted = $true
            Add-TcpkNvdSessionQuery
            Register-TcpkKevFailure -Reason 'proxy refused (test)' 3>$null
            [pscustomobject]@{
                Cve = 'CVE-2026-109618'; CveAlias = 'CVE-2026-109618'; Aliases = @()
                Package = 'php'; ShippedVersion = '8.3.10'; FixedVersion = '8.3.36'
                Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = 'CRITICAL'; Area = 'native-cve'
                Cwe = @(); Title = 'php 8.3.10: CVE-2026-109618'; Summary = 'test row'
                Kev = $false; References = @('https://nvd.nist.gov/vuln/detail/CVE-2026-109618'); Exploit = $null
                File = 'php8ts.dll'; Source = 'NVD'
            }
        }
        $f = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.CVE-2026-109618' })
        $f.Count | Should -Be 1
        "$($f[0].Evidence)" | Should -Match 'CISA KEV: unknown'
        $f[0].Fix | Should -Match '^Upgrade php to 8\.3\.36 or later'
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:kev-lookup' | Should -Be 'failed'
        @($r.Findings | Where-Object { $_.RuleId -eq 'scan.incomplete-coverage' -and "$($_.Title)" -match 'could not reach OSV/NVD' }).Count | Should -Be 0
    }

    It 'OSV failure plus KEV failure: the OSV gap still reaches the coverage finding' {
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            $s.Inventory = 2; $s.Attempted = $true; $s.Failures = 1
            # What Get-TcpkOsvQueryNet does on a failed batch.
            Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath 'OSV querybatch (1 component(s)): HTTP 503 (test)'
            Register-TcpkKevFailure -Reason 'proxy refused (test)' 3>$null
        }
        $cov = @($r.Findings | Where-Object { $_.RuleId -eq 'scan.incomplete-coverage' })
        $cov.Count | Should -Be 1
        "$($cov[0].Evidence)" | Should -Match 'cve-lookup-failed: OSV querybatch'
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup' | Should -Be 'incomplete'
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:kev-lookup' | Should -Be 'failed'
    }

    It 'zero inventory: SBOM says no-components, not not-attempted' {
        $r = Invoke-TcpkTestCveAudit -Engine { }
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup' | Should -Be 'no-components'
        $r.CveHtml | Should -Match 'no components identified'
        $r.Console | Should -Not -Match 'live match'
    }

    It 'with -Offline: SBOM says not-run with a note, HTML says not run' {
        $r = Invoke-TcpkTestCveAudit -Offline -Engine { throw 'the engine must not run with -Offline (test)' }
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup' | Should -Be 'not-run'
        Get-TcpkTestSbomProp $r.Sbom 'tcpk:cve-lookup-note' | Should -Match 'NOT verified clean'
        $r.CveHtml | Should -Match '\(not run\)'
        $r.Console | Should -Match 'Re-run without -Offline'
        $r.Console | Should -Not -Match 'Online CVE lookup failed'
    }

    It 'a match with no fixed version: the fix and evidence say so, never "to  or later" or "fixed in "' {
        # CVE-2024-4741 lists OpenSSL 3.3 only as the exact entry ...:openssl:3.3.0 (NVD answer of
        # 2026-12-02), so its row has no FixedVersion. CVE-2024-4603 (fixed in 3.3.1) is the guard.
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            $s.Inventory = 2; $s.Attempted = $true
            Add-TcpkNvdSessionQuery
            foreach ($x in @(@{ Cve = 'CVE-2024-4741'; Fixed = '' }, @{ Cve = 'CVE-2024-4603'; Fixed = '3.3.1' })) {
                [pscustomobject]@{
                    Cve = $x.Cve; CveAlias = $x.Cve; Aliases = @()
                    Package = 'openssl'; ShippedVersion = '3.3.0'; FixedVersion = $x.Fixed
                    Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = 'HIGH'; Area = 'native-cve'
                    Cwe = @(); Title = "openssl 3.3.0: $($x.Cve)"; Summary = 'row (test)'
                    Kev = $false; References = @("https://nvd.nist.gov/vuln/detail/$($x.Cve)"); Exploit = $null
                    File = 'libcrypto-3-x64.dll'; Source = 'NVD'
                }
            }
            # An OSV lead with no fix event (synthetic advisory id).
            [pscustomobject]@{
                Cve = 'TEST-OSV-9701'; CveAlias = ''; Aliases = @()
                Package = 'demo-lib'; ShippedVersion = '1.0.0'; FixedVersion = ''
                Status = 'Vulnerable'; Confidence = 'Inferred'; Severity = 'MEDIUM'; Area = 'npm'
                Cwe = @(); Title = 'demo-lib 1.0.0: TEST-OSV-9701'; Summary = 'lead (test)'
                Kev = $false; References = @('https://osv.dev/vulnerability/TEST-OSV-9701'); Exploit = $null
                File = 'package.json'; Source = 'osv.dev'
            }
        }
        $nf = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.CVE-2024-4741' })
        $nf.Count | Should -Be 1
        $nf[0].Fix | Should -Match '^Upgrade openssl to the latest supported release \(NVD names no fixed release for this version\)\. Ref: https://nvd\.nist\.gov/'
        $nf[0].Evidence | Should -Match '^shipped 3\.3\.0; NVD names no fixed release for this version'
        $lf = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.TEST-OSV-9701' })
        $lf.Count | Should -Be 1
        $lf[0].Fix | Should -Match '^Version-based lead: confirm the shipped demo-lib version first\. If it is affected, upgrade demo-lib to the latest supported release \(the advisory names no fixed version\)\.'
        $lf[0].Evidence | Should -Match '^shipped 1\.0\.0; the advisory names no fixed version; version-based lead'
        foreach ($t in @($nf[0].Fix, $nf[0].Evidence, $lf[0].Fix, $lf[0].Evidence)) {
            "$t" | Should -Not -Match 'to\s+or later'
            "$t" | Should -Not -Match 'fixed in\s*(;|$)'
        }
        $gf = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.CVE-2024-4603' })
        $gf[0].Fix | Should -Match '^Upgrade openssl to 3\.3\.1 or later \(ideally the latest supported release\)\. Ref: '
        $gf[0].Evidence | Should -Match '^shipped 3\.3\.0; fixed in 3\.3\.1'
    }
}

Describe 'Get-TcpkCveMatches with an XML manifest and a match' {

    # Regression guard for the merge loop in Get-TcpkCveMatches: it reused $x, which the
    # packages.config / .csproj / pom.xml reader type-constrains as [xml], so the first match
    # threw "Cannot convert ... to type System.Xml.XmlDocument" and the audit lost every match.
    It 'returns the match when the tree holds a packages.config' {
        $dir = Join-Path $script:work ('xmlman-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'packages.config'),
            '<?xml version="1.0"?><packages><package id="Microsoft.NETCore.App.Runtime.win-x64" version="8.0.20" /></packages>', [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            Reset-TcpkOsvSession
            Mock Invoke-RestMethod { throw 'network must not be used (test)' }
            Mock Get-TcpkNvdMatches { }
            Mock Get-TcpkKevSet { $k = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase); [void]$k.Add('CVE-2021-44228'); , $k }
            Mock Get-TcpkOsvMatches {
                if ($Ecosystem -ne 'NuGet') { return }
                (Get-TcpkOsvSession).Inventory += 1
                [pscustomobject]@{
                    Cve = 'CVE-2026-47302'; CveAlias = 'CVE-2026-47302'; Aliases = @('GHSA-cvvh-rhrc-wg4q', 'CVE-2026-47302')
                    Package = 'Microsoft.NETCore.App.Runtime.win-x64'; ShippedVersion = '8.0.20'; FixedVersion = ''
                    Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = 'HIGH'; Area = 'Dependency (OSV)'
                    Cwe = @(); Title = 'test'; Summary = 'test'; Kev = $false; References = @(); Exploit = $null
                    File = 'packages.config'; Source = 'osv.dev'
                }
            }
            $err = $null; $m = @()
            try { $m = @(Get-TcpkCveMatches -Path $dir 3>$null 6>$null) } catch { $err = "$($_.Exception.Message)" }
            [pscustomobject]@{ Err = $err; Count = $m.Count; Cve = "$(@($m)[0].Cve)" }
        }
        $r.Err | Should -BeNullOrEmpty
        $r.Count | Should -Be 1
        $r.Cve | Should -Be 'CVE-2026-47302'
    }
}

Describe 'i) the lead keeps its label in the exploit plan, Excel and the Verify recipe' {

    It 'the exploit plan does not call a lead a vulnerable version' {
        $plan = @(Get-TcpkExploitPlan -CveMatches @(New-TcpkTestElectronNodeRow))
        $plan.Count | Should -Be 1
        $plan[0].Status | Should -Match '^Version-based lead'
        $plan[0].Status | Should -Not -Match 'Vulnerable version shipped'
    }

    It 'the exploit plan keeps the plain wording for a confirmed match' {
        $plan = @(Get-TcpkExploitPlan -CveMatches @(New-TcpkTestNvdRow))
        $plan[0].Status | Should -Be 'Vulnerable version shipped'
    }

    It 'the Excel CVEs sheet labels the lead, shows Confidence, and keeps one match on one row' {
        $xlsx = Join-Path $script:work ('cves-' + [guid]::NewGuid().ToString('N') + '.xlsx')
        $row = New-TcpkTestElectronNodeRow
        InModuleScope TCPK -Parameters @{ xlsx = $xlsx; row = $row } {
            param($xlsx, $row)
            $f = New-TcpkFinding -Module 'static' -RuleId 'test.rule' -Severity 'INFO' -Confidence 'Confirmed' -Title 't'
            Export-TcpkReportExcel -Findings @($f) -OutFile $xlsx -CveMatches @($row) 6>$null | Out-Null
        }
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($xlsx)
        try {
            $sheet = $null
            foreach ($e in $zip.Entries) {
                if ($e.FullName -notlike 'xl/worksheets/sheet*.xml') { continue }
                $sr = New-Object IO.StreamReader($e.Open()); $x = $sr.ReadToEnd(); $sr.Dispose()
                if ($x -match '>Fixed in<') { $sheet = $x }
            }
        } finally { $zip.Dispose() }
        $sheet | Should -Not -BeNullOrEmpty
        $cell = { param($ref) [regex]::Match($sheet, "<c r=""$ref""[^>]*>.*?<t[^>]*>(.*?)</t>").Groups[1].Value }
        & $cell 'A1' | Should -Be 'Status'
        & $cell 'B1' | Should -Be 'Confidence'
        & $cell 'A2' | Should -Be 'Vulnerable (lead)'
        & $cell 'B2' | Should -Be 'Inferred'
        & $cell 'D2' | Should -Be 'CVE-2026-111497'
        $sheet | Should -Not -Match '<c r="A3"' -Because 'one match is one row, not nine cells down column A'
    }

    It 'the Verify recipe for the embedded Node.js lead reads the runtime strings, not the exe FileVersion' {
        $h = InModuleScope TCPK {
            Get-TcpkVerifyHint -RuleId 'cve.CVE-2026-111497' -File 'C:\lab\LabElectron.exe' `
                -Evidence 'shipped 24.21.0; fixed in 24.22.1; version-based lead (Node.js version string read from the runtime executable)'
        }
        "$h" | Should -Match 'Select-String'
        "$h" | Should -Match 'node\\\.js/v\?'
        "$h" | Should -Not -Match 'VersionInfo\.FileVersion'
        "$h" | Should -Match 'release notes'
    }

    It 'a confirmed CVE keeps the FileVersion recipe' {
        $h = InModuleScope TCPK { Get-TcpkVerifyHint -RuleId 'cve.CVE-2026-47302' -File 'C:\lab\app\x.dll' -Evidence 'shipped 8.0.20; fixed in 8.0.29' }
        "$h" | Should -Match 'VersionInfo\.FileVersion'
    }

    It 'a Chromium-based runtime gets a readable fix and the marker the Verify recipe keys on' {
        $r = Invoke-TcpkTestCveAudit -Engine {
            $s = Get-TcpkOsvSession
            Add-TcpkNvdSessionQuery
            [pscustomobject]@{
                Cve = 'CVE-2026-111497'; CveAlias = 'CVE-2026-111497'; Aliases = @()
                Package = 'node.js'; ShippedVersion = '24.21.0'; FixedVersion = '24.22.1'
                Status = 'Vulnerable'; Confidence = 'Inferred'; Severity = 'CRITICAL'; Area = 'native-cve'
                Cwe = @(); Title = 'node.js 24.21.0 (in LabBrowser.exe): CVE-2026-111497'; Summary = 'lead (test)'
                Kev = $false; References = @('https://nvd.nist.gov/vuln/detail/CVE-2026-111497'); Exploit = $null
                File = 'LabBrowser.exe'; Source = 'NVD'
            }
        }
        $f = @($r.Findings | Where-Object { $_.RuleId -eq 'cve.CVE-2026-111497' })
        $f.Count | Should -Be 1
        $f[0].Fix | Should -Match '^Upgrade the bundled Chromium-based runtime to a release that ships Node\.js 24\.22\.1 or later'
        $f[0].Fix | Should -Not -Match 'bundled the '
        $f[0].Fix | Should -Match 'the Chromium-based runtime release can backport'
        $f[0].Evidence | Should -Match 'version-based lead \(Node\.js version string read from the runtime executable\)'
    }
}
