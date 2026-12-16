#requires -Version 5.1
# Pester 5: .NET runtimes named in runtimeconfig.json go to the CVE lookup.
#   framework-dependent (framework / frameworks[]): one lead per runtime, queried under the
#     runtime pack id <framework>.Runtime.<rid>, never under the bare framework name
#   self-contained (includedFrameworks): a shipped component like any other
#   platform from the deps.json runtime target, else the apphost machine type, else win-x64
#
# Offline. OSV, NVD and KEV are mocked. The advisory ids, CVE ids, bands and fixed versions are
# the ones osv.dev returned for Microsoft.NETCore.App.Runtime.win-x64 10.0.0 on 2026-12-11
# (GHSA-f3q6-ghr7-mw27 = CVE-2026-133293 HIGH fixed 10.0.16, GHSA-wxxw-5cvc-53j7 = CVE-2026-66822
# fixed 10.0.13 (GitHub writes MODERATE, which TCPK reads as MEDIUM), GHSA-73j8-2gch-69rq = CVE-2026-26127 HIGH fixed 10.0.4, GHSA-p3jp-9v83-76w9 has
# no CVE alias and is fixed in 10.0.14). The same query for Microsoft.NETCore.App 10.0.0 returned
# no record.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cvertc-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    function Set-TcpkTestFile([string]$Dir, [string]$Name, [string]$Text) {
        [IO.File]::WriteAllText((Join-Path $Dir $Name), $Text, [Text.Encoding]::ASCII)
    }
    # Smallest PE32+ header Read-TcpkClrHeader accepts, with no CLI header: a native apphost.
    function Set-TcpkTestApphost([string]$Dir, [string]$Name, [int]$Machine) {
        $b = New-Object byte[] 1024
        $b[0] = 0x4D; $b[1] = 0x5A
        [BitConverter]::GetBytes([uint32]0x80).CopyTo($b, 0x3C)
        $b[0x80] = 0x50; $b[0x81] = 0x45
        [BitConverter]::GetBytes([uint16]$Machine).CopyTo($b, 0x84)
        [BitConverter]::GetBytes([uint16]240).CopyTo($b, 0x94)      # SizeOfOptionalHeader
        [BitConverter]::GetBytes([uint16]0x20B).CopyTo($b, 0x98)    # PE32+
        [IO.File]::WriteAllBytes((Join-Path $Dir $Name), $b)
    }

    $script:rtc = '{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.NETCore.App","version":"10.0.0"}}}'
    $script:hits10 = @(
        @{ Ghsa = 'GHSA-f3q6-ghr7-mw27'; Cve = 'CVE-2026-133293'; Sev = 'HIGH';    Fix = '10.0.16'; Title = '.NET Remote Code Execution Vulnerability' }
        @{ Ghsa = 'GHSA-wxxw-5cvc-53j7'; Cve = 'CVE-2026-66822';  Sev = 'MEDIUM';  Fix = '10.0.13'; Title = '.NET Information Disclosure Vulnerability' }
        @{ Ghsa = 'GHSA-73j8-2gch-69rq'; Cve = 'CVE-2026-26127';  Sev = 'HIGH';    Fix = '10.0.4';  Title = '.NET Denial of Service Vulnerability' }
        @{ Ghsa = 'GHSA-p3jp-9v83-76w9'; Cve = '';                Sev = 'HIGH';    Fix = '10.0.14'; Title = '.NET Brotli Decoder Out-of-bounds Write' }
    )

    # Runs Get-TcpkCveMatches on $Dir with OSV answering $Hits for the component key
    # '<name lower-case>|<version>'. Returns @{ Names = 'Eco|Name|Version' sent; Rows = output }.
    function Invoke-TcpkTestCve([string]$Dir, [hashtable]$Hits, [string[]]$Kev = @()) {
        InModuleScope TCPK -Parameters @{ dir = $Dir; hits = $Hits; kev = $Kev } {
            param($dir, $hits, $kev)
            $script:TcpkTestNames = New-Object 'System.Collections.Generic.List[string]'
            $script:TcpkTestHits = $hits
            $script:TcpkTestKev = $kev
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    $script:TcpkTestNames.Add("$Ecosystem|$($c.Name)|$($c.Version)")
                    $k = "$("$($c.Name)".ToLowerInvariant())|$($c.Version)"
                    if (-not $script:TcpkTestHits.ContainsKey($k)) { continue }
                    foreach ($h in $script:TcpkTestHits[$k]) {
                        $id = $h.Ghsa
                        if ($h.Cve) { $id = $h.Cve }
                        [pscustomobject]@{
                            Cve = $id; CveAlias = $h.Cve; Aliases = @(@($h.Ghsa, $h.Cve) | Where-Object { $_ })
                            Package = $c.Name; ShippedVersion = $c.Version; FixedVersion = $h.Fix
                            Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = $h.Sev
                            Area = 'Dependency (OSV)'; Cwe = @(); Title = $h.Title; Summary = $h.Title
                            Kev = $false; References = @("https://osv.dev/vulnerability/$($h.Ghsa)"); Exploit = $null
                            File = $c.File; Source = 'osv.dev'
                        }
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet {
                $s = New-Object 'System.Collections.Generic.HashSet[string]'
                foreach ($c in $script:TcpkTestKev) { $null = $s.Add($c) }
                , $s
            }
            $rows = @(Get-TcpkCveMatches -Path $dir)
            @{ Names = @($script:TcpkTestNames); Rows = $rows }
        }
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force }
}

Describe 'framework-dependent app (runtimeconfig.json framework)' {
    BeforeAll {
        # Shaped like a MAUI Windows build: RID-specific, old-style RID in the runtime target.
        $script:maui = New-TcpkTestDir 'maui'
        Set-TcpkTestFile $script:maui 'MauiApp.runtimeconfig.json' $script:rtc
        Set-TcpkTestFile $script:maui 'MauiApp.deps.json' ('{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0/win10-x64"},' +
            '"libraries":{"MauiApp/1.0.0":{"type":"project"},"Microsoft.Maui.Core/10.0.0":{"type":"package"}}}')
        $script:r = Invoke-TcpkTestCve $script:maui @{ 'microsoft.netcore.app.runtime.win-x64|10.0.0' = $script:hits10 } @('CVE-2026-133293')
        $script:lead = @($script:r.Rows | Where-Object { $_.Package -eq 'Microsoft.NETCore.App.Runtime.win-x64' })
    }
    It 'queries the runtime pack for the deps.json platform, not the bare framework name' {
        $script:r.Names | Should -Contain 'NuGet|Microsoft.NETCore.App.Runtime.win-x64|10.0.0'
        @($script:r.Names | Where-Object { $_ -like 'NuGet|Microsoft.NETCore.App|*' }).Count | Should -Be 0
        $script:r.Names | Should -Contain 'NuGet|Microsoft.Maui.Core|10.0.0'
    }
    It 'returns one lead for the runtime, not one row per advisory' {
        $script:lead.Count | Should -Be 1
        $script:lead[0].Confidence | Should -Be 'Inferred'
        $script:lead[0].GroupCount | Should -Be 4
        $script:lead[0].File | Should -Be 'MauiApp.runtimeconfig.json'
        $script:lead[0].Title | Should -Be 'Microsoft.NETCore.App 10.0.0 (framework-dependent): 4 OSV advisories for the 10.0 runtime'
    }
    It 'carries every id, the highest band and the version that fixes all of them' {
        $l = $script:lead[0]
        foreach ($id in 'CVE-2026-133293', 'GHSA-f3q6-ghr7-mw27', 'CVE-2026-66822', 'CVE-2026-26127', 'GHSA-p3jp-9v83-76w9') { @($l.Aliases) | Should -Contain $id }
        $l.Severity | Should -Be 'HIGH'
        $l.Cve | Should -Be 'CVE-2026-133293'
        $l.FixedVersion | Should -Be '10.0.16'
        $l.Summary | Should -Match ([regex]::Escape('(HIGH 3, MEDIUM 1)'))
        $l.Summary | Should -Match 'fixed in 10\.0\.4 to 10\.0\.16'
        $l.Summary | Should -Match "dotnet --list-runtimes"
        $l.Summary | Should -Match 'lowest it accepts'
        $l.Summary | Should -Not -Match 'assumed'
    }
    It 'flags KEV from any CVE inside the lead' {
        $script:lead[0].Kev | Should -BeTrue
        $script:lead[0].Summary | Should -Match 'CISA KEV lists CVE-2026-133293 among these CVEs'
    }
    It 'gives no row when OSV has nothing for the runtime' {
        $r = Invoke-TcpkTestCve $script:maui @{}
        @($r.Rows | Where-Object { $_.Package -like 'Microsoft.NETCore.App*' }).Count | Should -Be 0
    }
}

Describe 'runtimeconfig.json frameworks[], platform and rollForward' {
    It 'takes the platform from an x86 apphost when there is no deps.json, for every framework' {
        $d = New-TcpkTestDir 'wpf86'
        Set-TcpkTestFile $d 'Wpf.runtimeconfig.json' ('{"runtimeOptions":{"tfm":"net8.0","frameworks":[' +
            '{"name":"Microsoft.NETCore.App","version":"8.0.0"},{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}]}}')
        Set-TcpkTestApphost $d 'Wpf.exe' 0x14C
        $fws = InModuleScope TCPK -Parameters @{ p = (Join-Path $d 'Wpf.runtimeconfig.json') } { param($p) @(Get-TcpkRuntimeConfigFrameworks -Path $p) }
        @($fws.Pack) | Should -Be @('Microsoft.NETCore.App.Runtime.win-x86', 'Microsoft.WindowsDesktop.App.Runtime.win-x86')
        @($fws | Where-Object { $_.RidFrom -ne 'apphost' -or $_.Shipped }).Count | Should -Be 0
        $r = Invoke-TcpkTestCve $d @{}
        $r.Names | Should -Contain 'NuGet|Microsoft.WindowsDesktop.App.Runtime.win-x86|8.0.0'
    }
    It 'says the platform is assumed when nothing names it' {
        $d = New-TcpkTestDir 'portable'
        Set-TcpkTestFile $d 'Tool.runtimeconfig.json' $script:rtc
        $r = Invoke-TcpkTestCve $d @{ 'microsoft.netcore.app.runtime.win-x64|10.0.0' = $script:hits10 }
        $l = @($r.Rows | Where-Object { $_.Package -eq 'Microsoft.NETCore.App.Runtime.win-x64' })
        $l.Count | Should -Be 1
        $l[0].Summary | Should -Match 'assumed to be win-x64'
    }
    It 'says every advisory applies when rollForward is Disable' {
        $d = New-TcpkTestDir 'pinned'
        Set-TcpkTestFile $d 'Pinned.runtimeconfig.json' '{"runtimeOptions":{"rollForward":"Disable","framework":{"name":"Microsoft.NETCore.App","version":"10.0.0"}}}'
        $r = Invoke-TcpkTestCve $d @{ 'microsoft.netcore.app.runtime.win-x64|10.0.0' = $script:hits10 }
        $l = @($r.Rows | Where-Object { $_.Package -eq 'Microsoft.NETCore.App.Runtime.win-x64' })
        $l[0].Summary | Should -Match 'starts only on exactly 10\.0\.0'
        $l[0].Confidence | Should -Be 'Inferred'
    }
    It 'maps runtime identifiers to the pack names: <In> -> <Out>' -ForEach @(
        @{ In = 'win10-x64'; Out = 'win-x64' }
        @{ In = 'win7-x86';  Out = 'win-x86' }
        @{ In = 'WIN-ARM64'; Out = 'win-arm64' }
        @{ In = 'linux-x64'; Out = 'linux-x64' }
        @{ In = 'any';       Out = '' }
        @{ In = 'win10-x64-aot'; Out = '' }
    ) {
        InModuleScope TCPK -Parameters @{ i = $In } { param($i) ConvertTo-TcpkDotnetPackRid $i } | Should -Be $Out
    }
}

Describe 'self-contained app (runtimeconfig.json includedFrameworks)' {
    It 'looks the shipped runtime up as a component, once, next to the deps.json runtime pack' {
        $d = New-TcpkTestDir 'selfcontained'
        Set-TcpkTestFile $d 'App.runtimeconfig.json' ('{"runtimeOptions":{"tfm":"net10.0","includedFrameworks":[' +
            '{"name":"Microsoft.NETCore.App","version":"10.0.3"},{"name":"Microsoft.WindowsDesktop.App","version":"10.0.3"}]}}')
        Set-TcpkTestFile $d 'App.deps.json' ('{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0/win-x64"},' +
            '"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/10.0.3":{"type":"runtimepack"}}}')
        $r = Invoke-TcpkTestCve $d @{ 'microsoft.netcore.app.runtime.win-x64|10.0.3' = @($script:hits10[0]) }
        @($r.Names | Where-Object { $_ -eq 'NuGet|Microsoft.NETCore.App.Runtime.win-x64|10.0.3' }).Count | Should -Be 1
        $r.Names | Should -Contain 'NuGet|Microsoft.WindowsDesktop.App.Runtime.win-x64|10.0.3'
        $rows = @($r.Rows | Where-Object { $_.Package -eq 'Microsoft.NETCore.App.Runtime.win-x64' })
        $rows.Count | Should -Be 1
        $rows[0].Confidence | Should -Be 'Confirmed (OSV)'
        $rows[0].PSObject.Properties['GroupCount'] | Should -BeNullOrEmpty
    }
}

Describe 'what is left out' {
    It 'ignores runtimeconfig.dev.json, other framework names and a file that is not JSON' {
        $d = New-TcpkTestDir 'noise'
        Set-TcpkTestFile $d 'A.runtimeconfig.dev.json' $script:rtc
        Set-TcpkTestFile $d 'B.runtimeconfig.json' '{"runtimeOptions":{"framework":{"name":"Contoso.Runtime","version":"1.0.0"}}}'
        Set-TcpkTestFile $d 'C.runtimeconfig.json' '{"runtimeOptions": {'
        $r = Invoke-TcpkTestCve $d @{}
        @($r.Names | Where-Object { $_ -like '*Runtime*' -or $_ -like '*NETCore*' }).Count | Should -Be 0
    }
}

Describe 'end to end through Invoke-TcpkAudit' {
    It 'emits the runtime lead with a machine-side fix, "asks for" evidence and a dotnet --list-runtimes hint' {
        $dir = New-TcpkTestDir ('audit-' + [guid]::NewGuid().ToString('N'))
        $tgt = Join-Path $dir 'tgt'; $out = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        # The row New-TcpkDotnetRuntimeLead builds for the MAUI fixture above.
        $lead = InModuleScope TCPK -Parameters @{ hits = $script:hits10 } {
            param($hits)
            $rows = foreach ($h in $hits) {
                $id = $h.Ghsa; if ($h.Cve) { $id = $h.Cve }
                [pscustomobject]@{ Cve = $id; CveAlias = $h.Cve; Aliases = @(@($h.Ghsa, $h.Cve) | Where-Object { $_ }); Severity = $h.Sev
                                   FixedVersion = $h.Fix; Title = $h.Title; References = @("https://osv.dev/vulnerability/$($h.Ghsa)") }
            }
            $fw = [pscustomobject]@{ Name = 'Microsoft.NETCore.App'; Pack = 'Microsoft.NETCore.App.Runtime.win-x64'; Version = '10.0.0'
                                     Shipped = $false; RollForward = ''; Rid = 'win-x64'; RidFrom = 'deps.json'; File = 'MauiApp.runtimeconfig.json' }
            New-TcpkDotnetRuntimeLead -Framework $fw -Hits @($rows)
        }
        $findings = InModuleScope TCPK -Parameters @{ tgt = $tgt; out = $out; lead = $lead } {
            param($tgt, $out, $lead)
            $script:TcpkTestLead = $lead
            Mock Get-TcpkCveMatches { $s = Get-TcpkOsvSession; $s.Inventory = 1; $s.Attempted = $true; $script:TcpkTestLead }
            Mock Get-TcpkLibraryCurrency { }
            Mock Invoke-RestMethod { throw 'network must not be used (test)' }
            Mock Invoke-WebRequest { throw 'network must not be used (test)' }
            $null = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick 6>&1 3>&1 2>$null | Out-String
            @((Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
        }
        $f = @($findings | Where-Object { $_.RuleId -eq 'cve.CVE-2026-133293' })
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Fix | Should -Match '^Update the Microsoft\.NETCore\.App 10\.0 runtime on every machine that runs this app to 10\.0\.16 or later'
        $f[0].Fix | Should -Not -Match 'confirm the shipped'
        $f[0].Evidence | Should -Match '^asks for 10\.0\.0 or later; fixed in 10\.0\.16; version-based lead \(framework-dependent \.NET runtime, not shipped with the app; 4 OSV advisories grouped in this lead\)'
        $hint = InModuleScope TCPK -Parameters @{ f = $f[0] } { param($f) Get-TcpkVerifyHint -RuleId $f.RuleId -File 'C:\app\MauiApp.runtimeconfig.json' -Evidence $f.Evidence }
        "$hint" | Should -Match 'dotnet --list-runtimes'
        "$hint" | Should -Not -Match 'VersionInfo\.FileVersion'
    }
}
