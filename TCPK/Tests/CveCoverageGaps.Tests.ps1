#requires -Version 5.1

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    Mock Invoke-RestMethod -ModuleName TCPK { throw 'network must not be used (test)' }
    Mock Invoke-WebRequest -ModuleName TCPK { throw 'network must not be used (test)' }
    Mock Invoke-TcpkNuGetHttpGet -ModuleName TCPK { throw 'network must not be used (test)' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-cvegap-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    $script:srcId = '2025-07-17 13:25:10 3ce993b8657d6d9deda380a93cdd6404a8c8ba1b185b2bc423703e41ae5f2543'
    $script:n = 0
    function New-TestDir {
        $script:n++
        $d = Join-Path $script:work "t$($script:n)"
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    function Write-TestFile([string]$Dir, [string]$Name, [string]$Text) {
        $p = Join-Path $Dir $Name
        [IO.File]::WriteAllText($p, $Text, [Text.Encoding]::ASCII)
        $p
    }
    function Write-TestDeps([string]$Dir, [hashtable]$Packages) {
        $lib = [ordered]@{}
        foreach ($k in $Packages.Keys) { $lib["$k/$($Packages[$k])"] = @{ type = 'package'; serviceable = $true } }
        $null = Write-TestFile $Dir 'app.deps.json' (@{ libraries = $lib } | ConvertTo-Json -Depth 5)
    }
    function New-TestAdvisory([string]$Id, [string]$Range, [string]$Fixed, [string]$Severity = 'medium', [string]$Name = 'SSH.NET', [string]$Cve, [string]$Eco = 'nuget') {
        [pscustomobject]@{
            ghsa_id = $Id; cve_id = $Cve; summary = "advisory $Id"; severity = $Severity; state = 'published'; withdrawn_at = $null; cwe_ids = @('CWE-22')
            vulnerabilities = @([pscustomobject]@{ package = [pscustomobject]@{ ecosystem = $Eco; name = $Name }; vulnerable_version_range = $Range; patched_versions = $Fixed })
        }
    }
    $script:sshNet = @(
        (New-TestAdvisory 'GHSA-fpgr-j7rx-jw2p' '<=2026.0' '2026.0.1')
        (New-TestAdvisory 'GHSA-h4g8-5qcx-7ccw' '<= 2026.0.0' '2026.0.1')
        (New-TestAdvisory 'GHSA-h5q6-2gr6-3g3m' '<=2025.1.0' '2026.0.0' 'high')
        (New-TestAdvisory 'GHSA-vhpg-4g9v-rppq' '<=2025.1.0' '2026.0.0')
        (New-TestAdvisory 'GHSA-q939-rpr3-3284' '>= 0, <= 2025.1.0' '2026.0.0' 'high' 'SSH.NET' 'CVE-2026-48798')
        (New-TestAdvisory 'GHSA-mggc-4xg6-vcxf' '>= 0, <= 2025.1.0' '2026.0.0' 'high' 'SSH.NET' 'CVE-2026-85756')
        (New-TestAdvisory 'GHSA-72p8-v4hg-v45p' '2020.0.0, 2020.0.1' '2020.0.2' 'medium' 'SSH.NET' 'CVE-2022-29245' '.net')
    )
    $script:sshNuspec = [Text.Encoding]::UTF8.GetBytes('<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>SSH.NET</id><repository type="git" url="https://github.com/sshnet/SSH.NET" /></metadata></package>')
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { try { [IO.Directory]::Delete($script:work, $true) } catch { Write-Verbose "not removed: $_" } }
}

Describe 'SQLite version from a file with no "SQLite 3.x" text' {
    It '<Name>' -TestCases @(
        @{ Name = 'reads the bare version next to the source id'; Text = "x`0{SRC}`03.50.3`0y"; Want = '3.50.3' }
        @{ Name = 'reads nothing without the source id'; Text = "x`03.50.3`0y"; Want = $null }
        @{ Name = 'reads nothing when two versions are present'; Text = "x`0{SRC}`03.50.3`03.7.1`0y"; Want = $null }
        @{ Name = 'does not cut a version out of a longer number'; Text = "x`0{SRC}`013.50.3`03.50.3.1.9`0y"; Want = $null }
        @{ Name = 'still prefers the named banner'; Text = "x`0{SRC}`03.50.3`0SQLite version 3.49.1`0y"; Want = '3.49.1' }
    ) {
        $f = Write-TestFile (New-TestDir) 'e_sqlite3.dll' ($Text.Replace('{SRC}', $script:srcId))
        $got = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkNativeLibVersionString -Path $f -Product 'sqlite' }
        $got | Should -Be $Want
    }

    It 'does not use the bare version for another product' {
        $f = Write-TestFile (New-TestDir) 'zlib1.dll' "x`0$($script:srcId)`03.50.3`0y"
        InModuleScope TCPK -Parameters @{ f = $f } { param($f) Get-TcpkNativeLibVersionString -Path $f -Product 'zlib' } | Should -BeNullOrEmpty
    }
}

Describe 'Native libraries in Get-TcpkCveMatches' {
    BeforeEach {
        Mock Get-TcpkOsvMatches -ModuleName TCPK { @() }
        Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
        Mock Add-TcpkScanSkip -ModuleName TCPK { }
        Mock Get-TcpkNvdMatches -ModuleName TCPK {
            @(foreach ($c in $Components) { [pscustomobject]@{ Cve = 'CVE-2026-119371'; Package = 'sqlite'; ShippedVersion = $c.Version; FixedVersion = '3.54.0'; Severity = 'medium'; Title = 't'; File = $c.File } })
        }
        Mock Get-TcpkKevSet -ModuleName TCPK { , (New-Object 'System.Collections.Generic.HashSet[string]') }
    }

    It 'looks up e_sqlite3.dll by its bare version, as Confirmed' {
        $d = New-TestDir
        $null = Write-TestFile $d 'e_sqlite3.dll' "MZ`0$($script:srcId)`03.50.3`0"
        $r = @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck)
        $r.Count | Should -Be 1
        $r[0].ShippedVersion | Should -Be '3.50.3'
        $r[0].Confidence | Should -Be 'Confirmed'
    }

    It 'a CVE of the SQLite command-line shell is a lead for a DLL, not for sqlite3.exe' {
        Mock Get-TcpkNvdMatches -ModuleName TCPK {
            @(foreach ($c in $Components) { [pscustomobject]@{ Cve = 'CVE-2026-119586'; Package = 'sqlite'; ShippedVersion = $c.Version; FixedVersion = ''; Severity = 'high'; Title = 'SQLite command-line shell through 3.54.1 contains a command injection vulnerability'; File = $c.File } })
        }
        foreach ($case in @(@('e_sqlite3.dll', 'Inferred'), @('sqlite3.exe', 'Confirmed'))) {
            $d = New-TestDir
            $null = Write-TestFile $d $case[0] "MZ`0$($script:srcId)`03.50.3`0"
            $r = @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck)
            $r.Count | Should -Be 1
            $r[0].Confidence | Should -Be $case[1]
        }
    }

    It 'falls back to the package version in deps.json, as a lead' {
        $d = New-TestDir
        $null = Write-TestFile $d 'e_sqlite3.dll' 'MZ no version here'
        Write-TestDeps $d @{ 'SQLitePCLRaw.lib.e_sqlite3' = '3.50.3' }
        $r = @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck)
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Summary | Should -Match 'SQLitePCLRaw\.lib\.e_sqlite3 package in app\.deps\.json'
    }

    It 'does not read package version 2.1.x as a SQLite version, and reports the gap' {
        $d = New-TestDir
        $null = Write-TestFile $d 'e_sqlite3.dll' 'MZ no version here'
        Write-TestDeps $d @{ 'SQLitePCLRaw.lib.e_sqlite3' = '2.1.6' }
        $w = $null
        $r = @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck -WarningVariable w -WarningAction SilentlyContinue)
        $r.Count | Should -Be 0
        "$w" | Should -Match '1 native file\(s\) show no version and were NOT checked for CVEs: e_sqlite3\.dll'
        Should -Invoke Add-TcpkScanSkip -ModuleName TCPK -Times 1 -Exactly -ParameterFilter { $Kind -eq 'CveLookupFailed' -and $ItemPath -match 'e_sqlite3\.dll.*version unknown' }
    }
}

Describe 'Test-TcpkAdvisoryRange' {
    It '<Version> in "<Range>" is <Want>' -TestCases @(
        @{ Version = '2026.0.0'; Range = '<=2026.0'; Want = $true }
        @{ Version = '2026.0.1'; Range = '<=2026.0'; Want = $false }
        @{ Version = '2026.0.0'; Range = '<= 2026.0.0'; Want = $true }
        @{ Version = '2026.0.0'; Range = '>= 0, <= 2025.1.0'; Want = $false }
        @{ Version = '2025.1.0'; Range = '>= 0, <= 2025.1.0'; Want = $true }
        @{ Version = '2020.0.1'; Range = '2020.0.0, 2020.0.1'; Want = $true }
        @{ Version = '2020.0.2'; Range = '2020.0.0, 2020.0.1'; Want = $false }
        @{ Version = '1.5.0'; Range = '>= 1.0 < 2.0'; Want = $true }
        @{ Version = '3.1.0'; Range = '< 2.0 || >= 3.0, < 3.2'; Want = $true }
        @{ Version = '2.5.0'; Range = '< 2.0 || >= 3.0, < 3.2'; Want = $false }
        @{ Version = '1.0.0'; Range = '= 1.0.0'; Want = $true }
        @{ Version = '1.0.0'; Range = '1.x'; Want = $null }
        @{ Version = '1.0.0'; Range = '1.0 - 2.0'; Want = $null }
        @{ Version = '1.0.0'; Range = 'all versions before 2.0'; Want = $null }
        @{ Version = '1.0.0'; Range = ''; Want = $null }
    ) {
        $got = InModuleScope TCPK -Parameters @{ v = $Version; r = $Range } { param($v, $r) Test-TcpkAdvisoryRange -Version $v -Range $r }
        if ($null -eq $Want) { $null -eq $got | Should -BeTrue } else { $got | Should -BeExactly $Want }
    }
}

Describe 'Get-TcpkGitHubRepoName' {
    It '<Url> gives "<Want>"' -TestCases @(
        @{ Url = 'https://github.com/sshnet/SSH.NET'; Want = 'sshnet/SSH.NET' }
        @{ Url = 'https://github.com/sshnet/SSH.NET.git'; Want = 'sshnet/SSH.NET' }
        @{ Url = 'git@github.com:a-b/c_d.git'; Want = 'a-b/c_d' }
        @{ Url = 'https://www.github.com/a/b/tree/main?x=1'; Want = 'a/b' }
        @{ Url = 'https://github.com/a/..'; Want = '' }
        @{ Url = 'https://github.com/a/../../user'; Want = '' }
        @{ Url = 'https://github.com.evil.test/a/b'; Want = '' }
        @{ Url = 'https://evil.test/github.com/a/b'; Want = '' }
        @{ Url = 'https://example.test/a/b'; Want = '' }
        @{ Url = ''; Want = '' }
    ) {
        InModuleScope TCPK -Parameters @{ u = $Url } { param($u) Get-TcpkGitHubRepoName -Url $u } | Should -BeExactly $Want
    }
}

Describe 'GitHub repository advisories' {
    BeforeEach {
        InModuleScope TCPK { Reset-TcpkCveHostState }
        Mock Read-TcpkRepoAdvisoryCache -ModuleName TCPK { @{ Repos = @{}; Lists = @{} } }
        Mock Save-TcpkRepoAdvisoryCache -ModuleName TCPK { }
        Mock Add-TcpkScanSkip -ModuleName TCPK { }
        $bytes = $script:sshNuspec
        Mock Invoke-TcpkNuGetHttpGet -ModuleName TCPK { , $bytes }.GetNewClosure()
        $adv = $script:sshNet
        Mock Invoke-TcpkGitHubAdvisoryList -ModuleName TCPK { [pscustomobject]@{ Items = $adv; More = $false } }.GetNewClosure()
    }

    It 'SSH.NET 2026.0.0 gives exactly the two advisories fixed in 2026.0.1' {
        $r = @(InModuleScope TCPK { Get-TcpkRepoAdvisoryMatches -Components @(@{ Name = 'SSH.NET'; Version = '2026.0.0'; File = 'app.deps.json' }) })
        @($r.Cve | Sort-Object) | Should -Be @('GHSA-fpgr-j7rx-jw2p', 'GHSA-h4g8-5qcx-7ccw')
        @($r.FixedVersion | Sort-Object -Unique) | Should -Be @('2026.0.1')
        @($r.Confidence | Sort-Object -Unique) | Should -Be @('Confirmed')
        Should -Invoke Invoke-TcpkGitHubAdvisoryList -ModuleName TCPK -Times 1 -Exactly -ParameterFilter { $Repo -eq 'sshnet/SSH.NET' }
    }

    It 'SSH.NET 2026.0.1 gives none' {
        @(InModuleScope TCPK { Get-TcpkRepoAdvisoryMatches -Components @(@{ Name = 'SSH.NET'; Version = '2026.0.1'; File = 'app.deps.json' }) }).Count | Should -Be 0
    }

    It 'a package that only a DLL names is a lead' {
        $r = @(InModuleScope TCPK { Get-TcpkRepoAdvisoryMatches -Components @(@{ Name = 'SSH.NET'; Version = '2026.0.0'; File = 'Renci.SshNet.dll' }) })
        $r.Count | Should -Be 2
        @($r.Confidence | Sort-Object -Unique) | Should -Be @('Inferred')
    }

    It 'sends nothing for System.*, Microsoft.* and Azure.* packages' {
        $r = @(InModuleScope TCPK { Get-TcpkRepoAdvisoryMatches -Components @(@{ Name = 'System.Text.Json'; Version = '8.0.0'; File = 'a.deps.json' }, @{ Name = 'Microsoft.Data.Sqlite'; Version = '8.0.0'; File = 'a.deps.json' }, @{ Name = 'Azure.Core'; Version = '1.0.0'; File = 'a.deps.json' }) })
        $r.Count | Should -Be 0
        Should -Invoke Invoke-TcpkNuGetHttpGet -ModuleName TCPK -Times 0 -Exactly
    }

    It 'a rate limit is a warning and a coverage gap, and stops further requests' {
        Mock Get-TcpkHttpStatusCode -ModuleName TCPK { 403 }
        Mock Invoke-TcpkGitHubAdvisoryList -ModuleName TCPK { throw 'rate limited (test)' }
        $w = $null
        $null = InModuleScope TCPK {
            Mock Get-TcpkNuspecRepoName { "owner/repo$(($script:TcpkTestN = [int]$script:TcpkTestN + 1))" }
            Get-TcpkRepoAdvisoryMatches -Components @(@{ Name = 'A'; Version = '1.0.0'; File = 'a.deps.json' }, @{ Name = 'B'; Version = '1.0.0'; File = 'a.deps.json' }) -WarningVariable ww -WarningAction SilentlyContinue
            $script:TcpkTestW = "$ww"
        }
        $w = InModuleScope TCPK { $script:TcpkTestW }
        $w | Should -Match 'not checked for 2 item\(s\).*HTTP 403.*GITHUB_TOKEN'
        Should -Invoke Invoke-TcpkGitHubAdvisoryList -ModuleName TCPK -Times 1 -Exactly
        Should -Invoke Add-TcpkScanSkip -ModuleName TCPK -Times 1 -Exactly -ParameterFilter { $Kind -eq 'CveLookupFailed' }
    }

    It 'skips drafts, withdrawn advisories, other packages and other ecosystems' {
        $draft = New-TestAdvisory 'GHSA-aaaa-aaaa-aaaa' '<= 2.0' '2.1'; $draft.state = 'draft'
        $gone = New-TestAdvisory 'GHSA-bbbb-bbbb-bbbb' '<= 2.0' '2.1'; $gone.withdrawn_at = '2026-01-01T00:00:00Z'
        $other = New-TestAdvisory 'GHSA-cccc-cccc-cccc' '<= 2.0' '2.1' 'high' 'Other.Package'
        $npm = New-TestAdvisory 'GHSA-dddd-dddd-dddd' '<= 2.0' '2.1' 'high' 'SSH.NET' '' 'npm'
        $r = InModuleScope TCPK -Parameters @{ a = @($draft, $gone, $other, $npm) } { param($a) ConvertFrom-TcpkRepoAdvisory -Advisories $a -Id 'SSH.NET' -Version '1.0.0' -Repo 'o/r' }
        @($r.Matches).Count | Should -Be 0
    }

    It 'an unreadable range is compared with the fixed version as a lead, or reported as unread' {
        $a = New-TestAdvisory 'GHSA-aaaa-aaaa-aaaa' 'everything before 2.1' '2.1.0'
        $b = New-TestAdvisory 'GHSA-bbbb-bbbb-bbbb' 'see text' 'none'
        $r = InModuleScope TCPK -Parameters @{ a = @($a, $b) } { param($a) ConvertFrom-TcpkRepoAdvisory -Advisories $a -Id 'SSH.NET' -Version '1.0.0' -Repo 'o/r' }
        @($r.Matches).Count | Should -Be 1
        $r.Matches[0].Confidence | Should -Be 'Inferred'
        $r.Unread | Should -Be 'GHSA-bbbb-bbbb-bbbb'
    }

    It 'refuses a nuspec with a DTD' {
        $x = [Text.Encoding]::UTF8.GetBytes('<!DOCTYPE p [<!ENTITY e "x">]><package><metadata><projectUrl>https://github.com/a/b</projectUrl></metadata></package>')
        { InModuleScope TCPK -Parameters @{ x = $x } { param($x) Get-TcpkNuspecRepoName -Bytes $x } } | Should -Throw
    }

    It 'an advisory OSV also has gives one row in Get-TcpkCveMatches' {
        Mock Get-TcpkNvdMatches -ModuleName TCPK { @() }
        Mock Get-TcpkKevSet -ModuleName TCPK { , (New-Object 'System.Collections.Generic.HashSet[string]') }
        Mock Get-TcpkOsvMatches -ModuleName TCPK {
            [pscustomobject]@{ Cve = 'GHSA-h4g8-5qcx-7ccw'; CveAlias = ''; Aliases = @('GHSA-h4g8-5qcx-7ccw'); Package = 'SSH.NET'; ShippedVersion = '2026.0.0'; FixedVersion = '2026.0.1'
                Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = 'MEDIUM'; Area = 'Dependency (OSV)'; Cwe = @(); Title = 'o'; Summary = 'o'; Kev = $false; References = @(); Exploit = $null; File = ''; Source = 'osv.dev' }
        }
        $d = New-TestDir
        Write-TestDeps $d @{ 'SSH.NET' = '2026.0.0' }
        $r = @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck)
        @($r.Cve | Sort-Object) | Should -Be @('GHSA-fpgr-j7rx-jw2p', 'GHSA-h4g8-5qcx-7ccw')
    }

    It '-SkipRepoAdvisories sends nothing' {
        Mock Get-TcpkOsvMatches -ModuleName TCPK { @() }
        $d = New-TestDir
        Write-TestDeps $d @{ 'SSH.NET' = '2026.0.0' }
        @(Get-TcpkCveMatches -Path $d -SkipDeprecation -SkipOutdatedCheck -SkipRepoAdvisories).Count | Should -Be 0
        Should -Invoke Invoke-TcpkNuGetHttpGet -ModuleName TCPK -Times 0 -Exactly
    }
}

Describe 'GitHub advisory request' {
    It 'GITHUB_TOKEN goes only into the Authorization header of api.github.com' {
        $old = $env:GITHUB_TOKEN
        try {
            $env:GITHUB_TOKEN = 'test-token-value'
            Mock Invoke-RestMethod -ModuleName TCPK { @() }
            $null = InModuleScope TCPK { Invoke-TcpkGitHubAdvisoryList -Repo 'o/r' }
            Should -Invoke Invoke-RestMethod -ModuleName TCPK -Times 1 -Exactly -ParameterFilter { "$Uri" -like 'https://api.github.com/repos/o/r/*' -and "$Uri" -notmatch 'test-token' -and $Headers['Authorization'] -eq 'Bearer test-token-value' }
        } finally { $env:GITHUB_TOKEN = $old }
    }
    It 'an answer that is not an advisory list is an error' {
        Mock Invoke-RestMethod -ModuleName TCPK { '<html>proxy</html>' }
        { InModuleScope TCPK { Invoke-TcpkGitHubAdvisoryList -Repo 'o/r' } } | Should -Throw '*not a GitHub advisory list*'
    }
}

Describe '.NET runtime lead detail' {
    It 'lists every advisory with a note, highest severity first' {
        $mk = { param($cve, $sev, $title) [pscustomobject]@{ Cve = $cve; CveAlias = $cve; Aliases = @($cve); Severity = $sev; FixedVersion = '10.0.16'; Title = $title; References = @("https://example.test/$cve") } }
        $hits = @((& $mk 'CVE-2026-1001' 'HIGH' '.NET Denial of Service Vulnerability'), (& $mk 'CVE-2026-1002' 'CRITICAL' 'Microsoft QUIC Remote Code Execution Vulnerability'), (& $mk 'CVE-2026-1003' 'HIGH' 'Visual Studio Remote Code Execution Vulnerability'))
        $fw = [pscustomobject]@{ Name = 'Microsoft.NETCore.App'; Version = '10.0.0'; Pack = 'Microsoft.NETCore.App.Runtime.win-x64'; RollForward = ''; RidFrom = ''; Rid = 'win-x64'; File = 'app.runtimeconfig.json' }
        $r = InModuleScope TCPK -Parameters @{ fw = $fw; h = $hits } { param($fw, $h) New-TcpkDotnetRuntimeLead -Framework $fw -Hits $h }
        $r.Advisories.Count | Should -Be $r.GroupCount
        $r.Advisories[0].Id | Should -Be 'CVE-2026-1002'
        $r.Advisories[0].Note | Should -Match 'QUIC'
        ($r.Advisories | Where-Object Id -EQ 'CVE-2026-1001').Note | Should -Be ''
        ($r.Advisories | Where-Object Id -EQ 'CVE-2026-1003').Note | Should -Match 'Visual Studio'
    }
}

Describe 'Deprecated and outdated summary' {
    BeforeEach {
        Mock Get-TcpkOsvMatches -ModuleName TCPK { @() }
        Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
        Mock Invoke-TcpkNuGetDeprecationCheck -ModuleName TCPK { }
        Mock Invoke-TcpkNuGetOutdatedCheck -ModuleName TCPK { }
        Mock Get-TcpkNuGetDeprecationResult -ModuleName TCPK { [pscustomobject]@{ Ran = $true; Candidates = 70; Checked = 60; Deprecated = @([pscustomobject]@{ Id = 'Old.Lib'; Version = '1.0.0' }) } }
        Mock Get-TcpkNuGetOutdatedResult -ModuleName TCPK { [pscustomobject]@{ Outdated = @([pscustomobject]@{ Id = 'Auth.Lib'; Version = '7.0.0'; Latest = '8.1.0' }) } }
        $script:d = New-TestDir
        Write-TestDeps $script:d @{ 'Old.Lib' = '1.0.0' }
    }
    It 'a standalone run names them on the information stream, not in the output' {
        $info = $null
        $r = @(Get-TcpkCveMatches -Path $script:d -InformationVariable info 6>$null)
        $r.Count | Should -Be 0
        "$info" | Should -Match 'Deprecated NuGet packages \(1\): Old\.Lib 1\.0\.0'
        "$info" | Should -Match 'Outdated NuGet packages \(1\): Auth\.Lib 7\.0\.0 \(latest 8\.1\.0\)'
        "$info" | Should -Match 'Not checked for a deprecation: 10 of 70'
    }
    It 'a call from the audit (-SingleFileRoot) does not repeat them' {
        $info = $null
        $null = @(Get-TcpkCveMatches -Path $script:d -SingleFileRoot '' -InformationVariable info 6>$null)
        "$info" | Should -Not -Match 'Deprecated NuGet packages'
    }
}
