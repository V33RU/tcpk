#requires -Version 5.1
# Pester 5: NuGet version check (_NuGetMeta.ps1), its run inside Get-TcpkCveMatches and its
# INFO findings in Invoke-TcpkAudit.
#   version parts and numeric order, the latest stable version from a version index, every
#   rule (incl. .NET-aligned and WebView2), prerelease filtering, 4-part versions, 404,
#   connection failure, the cap and the order, one request per id, DLL-only leads,
#   -SkipOutdatedCheck, -Offline, the audit findings and console line, the verify hint, the
#   labels, the module load and the front ends.
#
# Offline. Invoke-TcpkNuGetJson is mocked by a fake that serves trimmed copies of the
# flat-container version indexes api.nuget.org returned on 2026-12-11
# (https://api.nuget.org/v3-flatcontainer/<id>/index.json, version lists only). Every version
# below is a real one from those indexes, in their order; the newest release of each major a
# test reads is kept. Invoke-TcpkNuGetHttpGet (the HTTP call under Invoke-TcpkNuGetJson),
# Invoke-WebRequest and Invoke-RestMethod are mocked to throw, so nothing here can reach the
# network. Each test gets its own work root (Set-TcpkWorkRoot) under the
# temp folder.

BeforeAll {
    $script:repo = Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }

    Mock Invoke-TcpkNuGetHttpGet -ModuleName TCPK { throw 'network must not be used (test)' }
    Mock Invoke-WebRequest -ModuleName TCPK { throw 'network must not be used (test)' }
    Mock Invoke-RestMethod -ModuleName TCPK { throw 'network must not be used (test)' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-nugetold-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    function Set-TcpkTestFile([string]$Dir, [string]$Name, [string]$Text) {
        [IO.File]::WriteAllText((Join-Path $Dir $Name), $Text, [Text.Encoding]::ASCII)
    }

    # The fake api.nuget.org, defined in module scope so the mocks inside InModuleScope reach it.
    & (Get-Module TCPK) {
        $script:TcpkTestFlatBase = 'https://api.nuget.org/v3-flatcontainer/'
        # Trimmed live indexes (2026-12-11). Live latest stable of each: ProtectedData 11.0.1,
        # JwtBearer 11.0.1, IdentityModel.Tokens 8.25.0, Tokens.Jwt 8.25.0, WebView2 1.0.4370.26
        # (latest of any kind 1.0.4438-prerelease), Azure.Identity 1.21.0, Newtonsoft.Json 13.0.4
        # (latest of any kind 14.0.1-beta2), Dapper 2.1.100, Serilog 4.4.2.
        $script:TcpkTestFlatLive = [ordered]@{
            'system.security.cryptography.protecteddata'    = '{"versions":["0.0.1-alpha","4.5.0-rc1","4.5.0","4.7.0","5.0.0","6.0.0","7.0.1","8.0.0","9.0.23","10.0.16","11.0.0-rc.3.26522.148","11.0.0","11.0.1"]}'
            'microsoft.aspnetcore.authentication.jwtbearer' = '{"versions":["2.0.0-preview1-final","8.0.34","9.0.23","10.0.0","10.0.3","10.0.16","11.0.0-preview.7.26381.103","11.0.0-rc.3.26522.148","11.0.0","11.0.1"]}'
            'microsoft.identitymodel.tokens'                = '{"versions":["5.7.2","6.36.0","7.1.2","7.7.3","8.25.0"]}'
            'system.identitymodel.tokens.jwt'               = '{"versions":["4.0.4.403061554","5.7.2","6.36.0","7.1.2","7.7.3","8.25.0"]}'
            'microsoft.web.webview2'                        = '{"versions":["0.9.622.11","1.0.864.35","1.0.4370.26","1.0.4392-prerelease","1.0.4438-prerelease"]}'
            'azure.identity'                                = '{"versions":["1.9.0","1.10.0","1.18.0-beta.3","1.21.0"]}'
            'newtonsoft.json'                               = '{"versions":["9.0.1","12.0.3","13.0.1","13.0.3","13.0.4-beta1","13.0.4","13.0.5-beta1","14.0.1-beta1","14.0.1-beta2"]}'
            'dapper'                                        = '{"versions":["1.50.2","2.1.89","2.1.100"]}'
            'serilog'                                       = '{"versions":["2.12.0","3.1.1","4.4.1-dev-02501","4.4.1","4.4.2","4.4.3-dev-02521"]}'
        }
        function script:Reset-TcpkTestFlat {
            $script:TcpkTestFlat = @{
                Docs     = @{}      # URL -> JSON text
                Fail     = @{}      # URL -> exception thrown for it
                FailAll  = $null    # exception thrown for every URL
                Fallback = $null    # JSON text for a flat-container URL with no document
                Calls    = New-Object 'System.Collections.Generic.List[string]'
            }
            foreach ($k in $script:TcpkTestFlatLive.Keys) { $script:TcpkTestFlat.Docs["$script:TcpkTestFlatBase$k/index.json"] = $script:TcpkTestFlatLive[$k] }
        }
        function script:Invoke-TcpkTestFlatFake([string]$Uri) {
            $script:TcpkTestFlat.Calls.Add($Uri)
            if ($null -ne $script:TcpkTestFlat.FailAll) { throw $script:TcpkTestFlat.FailAll }
            if ($script:TcpkTestFlat.Fail.ContainsKey($Uri)) { throw $script:TcpkTestFlat.Fail[$Uri] }
            if ($script:TcpkTestFlat.Docs.ContainsKey($Uri)) { return ($script:TcpkTestFlat.Docs[$Uri] | ConvertFrom-Json) }
            if ($null -ne $script:TcpkTestFlat.Fallback -and $Uri -like "$script:TcpkTestFlatBase*") { return ($script:TcpkTestFlat.Fallback | ConvertFrom-Json) }
            throw "no test document for $Uri"
        }
        function script:Get-TcpkTestFlatCalls {
            @($script:TcpkTestFlat.Calls.ToArray() | Where-Object { $_ -like "$script:TcpkTestFlatBase*" })
        }
        # A Get-TcpkNuGetLatestVersion result for a live id, from the fake.
        function script:Get-TcpkTestLatest([string]$Id) {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Get-TcpkNuGetLatestVersion -Id $Id
        }
    }

    # A fresh work root, fake service, host state and results for each test.
    function Initialize-TcpkTestCase {
        InModuleScope TCPK -Parameters @{ r = (New-TcpkTestDir 'root') } {
            param($r)
            Set-TcpkWorkRoot -Path $r
            Reset-TcpkTestFlat
            Reset-TcpkCveHostState
            Reset-TcpkNuGetDeprecationResult
            Reset-TcpkNuGetOutdatedResult
        }
    }

    # Get-TcpkCveMatches on $Dir with no OSV match, NVD and KEV empty, api.nuget.org answered by
    # the fake. $Extra: more parameters. $Managed replaces the DLL identity reader.
    function Invoke-TcpkTestCve([string]$Dir, [hashtable]$Extra = @{}, [object[]]$Managed, [hashtable]$Hits = @{}) {
        InModuleScope TCPK -Parameters @{ dir = $Dir; extra = $Extra; managed = $Managed; hits = $Hits } {
            param($dir, $extra, $managed, $hits)
            $script:TcpkTestHits = $hits
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    $k = "$("$($c.Name)".ToLowerInvariant())|$($c.Version)"
                    if (-not $script:TcpkTestHits.ContainsKey($k)) { continue }
                    foreach ($id in $script:TcpkTestHits[$k]) {
                        [pscustomobject]@{
                            Cve = $id; CveAlias = ''; Aliases = , $id
                            Package = $c.Name; ShippedVersion = $c.Version; FixedVersion = '99.0.0'
                            Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = 'HIGH'
                            Area = 'Dependency (OSV)'; Cwe = @(); Title = 'synthetic advisory (test)'; Summary = 'synthetic advisory (test)'
                            Kev = $false; References = , "https://osv.dev/vulnerability/$id"; Exploit = $null
                            File = $c.File; Source = 'osv.dev'
                        }
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            if ($null -ne $managed) {
                $script:TcpkTestManaged = $managed
                Mock Get-TcpkManagedNugetComponents { $script:TcpkTestManaged }
            }
            $a = @{ Path = $dir }
            foreach ($k in $extra.Keys) { $a[$k] = $extra[$k] }
            $all = @(Get-TcpkCveMatches @a 6>&1)
            $info = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { "$($_.MessageData)" })
            $rows = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
            @{ Rows = $rows; Old = Get-TcpkNuGetOutdatedResult; Dep = Get-TcpkNuGetDeprecationResult; Info = $info
               Calls = $script:TcpkTestFlat.Calls.ToArray() }
        }
    }

    # deps.json naming the packages the brief's live check names (synthetic app).
    $script:deps = '{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0/win-x64"},"libraries":{' +
        '"App/1.0.0":{"type":"project"},' +
        '"System.Security.Cryptography.ProtectedData/4.5.0":{"type":"package"},' +
        '"Microsoft.AspNetCore.Authentication.JwtBearer/10.0.16":{"type":"package"},' +
        '"Microsoft.IdentityModel.Tokens/7.1.2":{"type":"package"},' +
        '"Microsoft.Web.WebView2/1.0.864.35":{"type":"package"},' +
        '"Newtonsoft.Json/9.0.1":{"type":"package"},' +
        '"Azure.Identity/1.10.0":{"type":"package"}}}'
}

AfterAll {
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkCveHostState; Reset-TcpkNuGetDeprecationResult; Reset-TcpkNuGetOutdatedResult }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force }
}

Describe 'version parts and order' {
    BeforeEach { Initialize-TcpkTestCase }

    It '<A> is above <B> as numbers, not as strings' -ForEach @(
        @{ A = '1.0.4370.26'; B = '1.0.864.35' }
        @{ A = '10.0.16';     B = '9.0.23' }
        @{ A = '1.21.0';      B = '1.9.0' }
        @{ A = '2.1.100';     B = '2.1.89' }
        @{ A = '4.0.4.403061554'; B = '4.0.4' }
        @{ A = '11.0.0';      B = '11.0.0-rc.3.26522.148' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ a = $A; b = $B } {
            param($a, $b)
            $pa = ConvertTo-TcpkNuGetVersionParts -Version $a; $pb = ConvertTo-TcpkNuGetVersionParts -Version $b
            @((Compare-TcpkNuGetVersionParts -A $pa -B $pb), (Compare-TcpkNuGetVersionParts -A $pb -B $pa), (Compare-TcpkNuGetVersionParts -A $pa -B $pa))
        }
        $r | Should -Be @(1, -1, 0)
    }
    It 'reads the parts, the major and the prerelease label' {
        $r = InModuleScope TCPK {
            @{ Four = ConvertTo-TcpkNuGetVersionParts -Version '4.0.4.403061554'; Pre = ConvertTo-TcpkNuGetVersionParts -Version '1.0.4438-prerelease'
               Three = ConvertTo-TcpkNuGetVersionParts -Version '13.0.4'; Bad = ConvertTo-TcpkNuGetVersionParts -Version 'not-a-version' }
        }
        $r.Four.Nums | Should -Be @(4, 0, 4, 403061554)
        $r.Four.Major | Should -Be 4
        $r.Four.Prerelease | Should -BeFalse
        $r.Pre.Nums | Should -Be @(1, 0, 4438, 0)
        $r.Pre.Prerelease | Should -BeTrue
        $r.Three.Nums | Should -Be @(13, 0, 4, 0)
        $r.Three.Text | Should -Be '13.0.4'
        $r.Bad | Should -BeNullOrEmpty
    }
}

Describe 'one package id (Get-TcpkNuGetLatestVersion)' {
    BeforeEach { Initialize-TcpkTestCase }

    It '<Id>: latest stable <Latest>, newest of major <Major>: <Newest>' -ForEach @(
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Latest = '11.0.1'; LMajor = 11; Major = 4;  Newest = '4.7.0'; Stable = 10 }
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Latest = '11.0.1'; LMajor = 11; Major = 10; Newest = '10.0.16'; Stable = 7 }
        @{ Id = 'Microsoft.IdentityModel.Tokens'; Latest = '8.25.0'; LMajor = 8; Major = 7; Newest = '7.7.3'; Stable = 5 }
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Latest = '8.25.0'; LMajor = 8; Major = 4; Newest = '4.0.4.403061554'; Stable = 6 }
        @{ Id = 'Microsoft.Web.WebView2'; Latest = '1.0.4370.26'; LMajor = 1; Major = 0; Newest = '0.9.622.11'; Stable = 3 }
        @{ Id = 'Azure.Identity'; Latest = '1.21.0'; LMajor = 1; Major = 1; Newest = '1.21.0'; Stable = 3 }
        @{ Id = 'Newtonsoft.Json'; Latest = '13.0.4'; LMajor = 13; Major = 13; Newest = '13.0.4'; Stable = 5 }
        @{ Id = 'Dapper'; Latest = '2.1.100'; LMajor = 2; Major = 2; Newest = '2.1.100'; Stable = 3 }
    ) {
        $r = InModuleScope TCPK -Parameters @{ id = $Id } { param($id) @{ L = Get-TcpkTestLatest $id; Calls = Get-TcpkTestFlatCalls } }
        $r.L.LatestStable | Should -Be $Latest
        $r.L.LatestStableMajor | Should -Be $LMajor
        $r.L.LatestPerMajor[$Major] | Should -Be $Newest
        $r.L.StableCount | Should -Be $Stable
        $r.L.Id | Should -Be $Id
        $r.L.Url | Should -Be "https://api.nuget.org/v3-flatcontainer/$($Id.ToLowerInvariant())/index.json"
        $r.Calls | Should -Be @($r.L.Url)
    }
    It 'leaves prerelease versions out, also when they are the highest in the index' {
        $r = InModuleScope TCPK { @{ N = Get-TcpkTestLatest 'Newtonsoft.Json'; W = Get-TcpkTestLatest 'Microsoft.Web.WebView2'; S = Get-TcpkTestLatest 'Serilog' } }
        $r.N.LatestStable | Should -Be '13.0.4'
        $r.N.VersionCount | Should -Be 9
        @($r.N.LatestPerMajor.Keys | Sort-Object) | Should -Be @(9, 12, 13)
        $r.W.LatestStable | Should -Be '1.0.4370.26'
        $r.S.LatestStable | Should -Be '4.4.2'
    }
    It 'does not depend on the order of the index' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $u = 'https://api.nuget.org/v3-flatcontainer/microsoft.aspnetcore.authentication.jwtbearer/index.json'
            $v = @(($script:TcpkTestFlat.Docs[$u] | ConvertFrom-Json).versions)
            [array]::Reverse($v)
            $script:TcpkTestFlat.Docs[$u] = ConvertTo-Json -InputObject @{ versions = $v } -Compress
            Get-TcpkNuGetLatestVersion -Id 'Microsoft.AspNetCore.Authentication.JwtBearer'
        }
        $r.LatestStable | Should -Be '11.0.1'
        $r.LatestPerMajor[10] | Should -Be '10.0.16'
        $r.LatestPerMajor[9] | Should -Be '9.0.23'
    }
    It 'HTTP 404 gives $null' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $script:TcpkTestFlat.Fail['https://api.nuget.org/v3-flatcontainer/demo.missing/index.json'] = [Microsoft.PowerShell.Commands.HttpResponseException]::new(
                'Response status code does not indicate success: 404 (Not Found). (test)',
                [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::NotFound))
            @{ R = Get-TcpkNuGetLatestVersion -Id 'Demo.Missing'; Calls = Get-TcpkTestFlatCalls }
        }
        $r.R | Should -BeNullOrEmpty
        $r.Calls.Count | Should -Be 1
    }
    It 'throws on any other failure, and on a body with no version list' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.nolist/index.json'] = '{"items":[]}'
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.text/index.json'] = '{"versions":"13.0.4"}'
            $o = @{}
            foreach ($id in 'Demo.Nolist', 'Demo.Text', 'Demo.Unknown') {
                try { $null = Get-TcpkNuGetLatestVersion -Id $id; $o[$id] = 'returned' } catch { $o[$id] = "$($_.Exception.Message)" }
            }
            $o
        }
        $r['Demo.Nolist'] | Should -Be 'api.nuget.org sent a version index with no version list'
        $r['Demo.Text'] | Should -Be 'api.nuget.org sent a version index with no version list'
        $r['Demo.Unknown'] | Should -Be 'no test document for https://api.nuget.org/v3-flatcontainer/demo.unknown/index.json'
    }
    It 'reads an index of up to TcpkNuGetIndexMax entries and refuses a longer one' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # Real Newtonsoft.Json versions; the cap is lowered for the test and put back after.
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.three/index.json'] = '{"versions":["9.0.1","12.0.3","13.0.1"]}'
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.four/index.json'] = '{"versions":["9.0.1","12.0.3","13.0.1","13.0.3"]}'
            $keep = $script:TcpkNuGetIndexMax
            $o = @{ Default = $keep }
            try {
                $script:TcpkNuGetIndexMax = 3
                foreach ($id in 'Demo.Three', 'Demo.Four') {
                    try { $o[$id] = (Get-TcpkNuGetLatestVersion -Id $id).LatestStable } catch { $o[$id] = "$($_.Exception.Message)" }
                }
            } finally { $script:TcpkNuGetIndexMax = $keep }
            $o.After = $script:TcpkNuGetIndexMax
            $o
        }
        $r.Default | Should -Be 50000
        $r['Demo.Three'] | Should -Be '13.0.1'
        $r['Demo.Four'] | Should -Be 'api.nuget.org sent a version index of 4 entries; more than 3 are not read'
        $r.After | Should -Be 50000
    }
    It 'skips index entries that are not versions' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # Synthetic hostile index around two real Newtonsoft.Json versions.
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.mixed/index.json'] = '{"versions":["13.0.3",99,null,"x.y.z","99999999999.0.0","13.0.4",{"a":1}]}'
            Get-TcpkNuGetLatestVersion -Id 'Demo.Mixed'
        }
        $r.LatestStable | Should -Be '13.0.4'
        $r.StableCount | Should -Be 2
    }
    It 'refuses an id it cannot put in a URL, with no request: <Id>' -ForEach @(
        @{ Id = '../evil' }
        @{ Id = 'a b' }
        @{ Id = "Newtonsoft.Json`n" }
        @{ Id = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ id = $Id } {
            param($id)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $m = ''
            try { $null = Get-TcpkNuGetLatestVersion -Id $id } catch { $m = "$($_.Exception.Message)" }
            @{ M = $m; Calls = $script:TcpkTestFlat.Calls.Count }
        }
        $r.M | Should -Match 'is not a NuGet package id; not looked up$'
        $r.Calls | Should -Be 0
    }
}

Describe 'the rules (Get-TcpkNuGetOutdatedVerdict)' {
    BeforeEach { Initialize-TcpkTestCase }

    It '<Id> <Version>: <Expect>' -ForEach @(
        # Security, .NET-aligned (System., latest 11.0.1 is M.0.p): 7 majors behind.
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; Expect = 'major'; Gap = 7; Word = 'Cryptography'; Aligned = $true }
        # Security, aligned: one major behind and fully patched is not reported.
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.16'; Expect = 'none' }
        # Security, aligned: behind the newest 10.x (10.0.16).
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.3'; Expect = 'patch'; Gap = 1; Word = 'Auth'; Aligned = $true; Newest = '10.0.16' }
        # Security, aligned: 2 majors behind, also when it is the newest 9.x.
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '9.0.23'; Expect = 'major'; Gap = 2; Word = 'Auth'; Aligned = $true }
        # Security, aligned, current major: behind 11.0.1.
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '11.0.0'; Expect = 'patch'; Gap = 0; Word = 'Auth'; Aligned = $true; Newest = '11.0.1' }
        # Security, not aligned (no aligned prefix): one major behind is reported.
        @{ Id = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; Expect = 'major'; Gap = 1; Word = 'Identity'; Aligned = $false }
        # The keyword match ignores case.
        @{ Id = 'microsoft.identitymodel.tokens'; Version = '7.7.3'; Expect = 'major'; Gap = 1; Word = 'Identity'; Aligned = $false }
        # System. prefix, but the latest stable 8.25.0 has minor 25: not aligned, so the newest
        # 7.x is still one major behind.
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Version = '7.7.3'; Expect = 'major'; Gap = 1; Word = 'Identity'; Aligned = $false }
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Version = '7.1.2'; Expect = 'major'; Gap = 1; Word = 'Identity'; Aligned = $false }
        # Not aligned, same major: the patch rule is for aligned packages only.
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Version = '8.25.0'; Expect = 'none' }
        @{ Id = 'Microsoft.IdentityModel.Tokens'; Version = '8.25.0'; Expect = 'none' }
        # 4-part versions: WebView2 is 1.0.x for every release, so no major rule fires.
        @{ Id = 'Microsoft.Web.WebView2'; Version = '1.0.864.35'; Expect = 'none' }
        @{ Id = 'Microsoft.Web.WebView2'; Version = '0.9.622.11'; Expect = 'major'; Gap = 1; Word = 'WebView'; Aligned = $false }
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Version = '4.0.4.403061554'; Expect = 'major'; Gap = 4; Word = 'Identity'; Aligned = $false }
        # Security, one major only.
        @{ Id = 'Azure.Identity'; Version = '1.10.0'; Expect = 'none' }
        # Not a security package: 2 majors or more.
        @{ Id = 'Newtonsoft.Json'; Version = '9.0.1'; Expect = 'major'; Gap = 4; Word = ''; Aligned = $false }
        @{ Id = 'Newtonsoft.Json'; Version = '12.0.3'; Expect = 'none' }
        @{ Id = 'Newtonsoft.Json'; Version = '13.0.1'; Expect = 'none' }
        @{ Id = 'Newtonsoft.Json'; Version = '13.0.3'; Expect = 'none' }
        @{ Id = 'Serilog'; Version = '2.12.0'; Expect = 'major'; Gap = 2; Word = ''; Aligned = $false }
        @{ Id = 'Serilog'; Version = '3.1.1'; Expect = 'none' }
        @{ Id = 'Dapper'; Version = '1.50.2'; Expect = 'none' }
        # A shipped prerelease is never compared, however far behind.
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0-rc1'; Expect = 'none' }
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Version = '0.0.1-alpha'; Expect = 'none' }
        @{ Id = 'Newtonsoft.Json'; Version = '14.0.1-beta2'; Expect = 'none' }
        # At the latest stable.
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Version = '11.0.1'; Expect = 'none' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ id = $Id; v = $Version } {
            param($id, $v)
            Get-TcpkNuGetOutdatedVerdict -Id $id -Version $v -Latest (Get-TcpkTestLatest $id)
        }
        if ($Expect -eq 'none') {
            $r | Should -BeNullOrEmpty
        } else {
            $r.Rule | Should -Be $Expect
            $r.Gap | Should -Be $Gap
            $r.SecurityWord | Should -Be $Word
            $r.Aligned | Should -Be $Aligned
            $r.Version | Should -Be $Version
            if ($Newest) { $r.NewestOfMajor | Should -Be $Newest }
        }
    }
    It 'never reports a shipped version above the latest stable' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # Synthetic index of real JwtBearer versions that stops at 9.0.23; the app ships 11.0.1.
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.ahead/index.json'] = '{"versions":["8.0.34","9.0.23"]}'
            $l = Get-TcpkNuGetLatestVersion -Id 'Demo.Ahead'
            @((Get-TcpkNuGetOutdatedVerdict -Id 'Demo.Ahead.Security' -Version '11.0.1' -Latest $l), $l.LatestStable)
        }
        $r[0] | Should -BeNullOrEmpty
        $r[1] | Should -Be '9.0.23'
    }
    It 'an index with no release version reports nothing' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $script:TcpkTestFlat.Docs['https://api.nuget.org/v3-flatcontainer/demo.preonly/index.json'] = '{"versions":["1.0.4392-prerelease","1.0.4438-prerelease"]}'
            $l = Get-TcpkNuGetLatestVersion -Id 'Demo.PreOnly'
            @{ L = $l; V = Get-TcpkNuGetOutdatedVerdict -Id 'Demo.PreOnly.WebView' -Version '1.0.864.35' -Latest $l }
        }
        $r.L.LatestStable | Should -Be ''
        $r.L.LatestStableMajor | Should -Be -1
        $r.L.StableCount | Should -Be 0
        $r.V | Should -BeNullOrEmpty
    }
    It '.NET-aligned needs an aligned prefix and a latest stable with minor 0: <Id> <Latest> -> <Want>' -ForEach @(
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Latest = '11.0.1'; Want = $true }
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Latest = '11.0.1'; Want = $true }
        @{ Id = 'system.security.cryptography.protecteddata'; Latest = '11.0.1'; Want = $true }
        @{ Id = 'System.IdentityModel.Tokens.Jwt'; Latest = '8.25.0'; Want = $false }
        @{ Id = 'Microsoft.IdentityModel.Tokens'; Latest = '8.25.0'; Want = $false }
        @{ Id = 'Azure.Identity'; Latest = '1.21.0'; Want = $false }
        @{ Id = 'Microsoft.Web.WebView2'; Latest = '1.0.4370.26'; Want = $false }
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Latest = '11.0.0-rc.3.26522.148'; Want = $false }
    ) {
        InModuleScope TCPK -Parameters @{ id = $Id; l = $Latest } { param($id, $l) Test-TcpkNuGetDotnetAligned -Id $id -LatestStable $l } | Should -Be $Want
    }
    It 'the security words: <Id> -> <Word>' -ForEach @(
        @{ Id = 'System.Security.Cryptography.ProtectedData'; Word = 'Cryptography' }
        @{ Id = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Word = 'Auth' }
        @{ Id = 'Azure.Identity'; Word = 'Identity' }
        @{ Id = 'Microsoft.Web.WebView2'; Word = 'WebView' }
        @{ Id = 'Demo.SSL.Pinning'; Word = 'Ssl' }
        @{ Id = 'Demo.TLS'; Word = 'Tls' }
        @{ Id = 'Demo.Security'; Word = 'Security' }
        @{ Id = 'Newtonsoft.Json'; Word = '' }
        @{ Id = 'Dapper'; Word = '' }
    ) {
        InModuleScope TCPK -Parameters @{ id = $Id } { param($id) Get-TcpkNuGetSecurityWord -Id $id } | Should -Be $Word
    }
}

Describe 'the run over all packages (Invoke-TcpkNuGetOutdatedCheck)' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'sends one request per id and judges every shipped version of it from that answer' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.16'; File = 'App.deps.json' }
                @{ Name = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.3'; File = 'Other.deps.json' }
                @{ Name = 'microsoft.aspnetcore.authentication.jwtbearer'; Version = '9.0.23'; File = 'packages.config' }
                @{ Name = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.3.0'; File = 'App.deps.json' })
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; Calls = Get-TcpkTestFlatCalls; Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $r.Calls | Should -Be @('https://api.nuget.org/v3-flatcontainer/microsoft.aspnetcore.authentication.jwtbearer/index.json')
        $r.Res.Ran | Should -BeTrue
        $r.Res.Candidates | Should -Be 1
        $r.Res.Checked | Should -Be 1
        $o = @($r.Res.Outdated | Sort-Object Version)
        # 10.0.3 and 10.0.3.0 are one version; the component first by File (sorted) gives its File.
        # Each version keeps the spelling of the File it cites (-BeExactly: case counts).
        (@($o | ForEach-Object { "$($_.Id) $($_.Version) $($_.Rule) $($_.File)" }) -join '|') |
            Should -BeExactly 'Microsoft.AspNetCore.Authentication.JwtBearer 10.0.3 patch App.deps.json|microsoft.aspnetcore.authentication.jwtbearer 9.0.23 major packages.config'
        @($o | Where-Object { $_.Inferred }).Count | Should -Be 0
        $o[0].Url | Should -Be 'https://api.nuget.org/v3-flatcontainer/microsoft.aspnetcore.authentication.jwtbearer/index.json'
        $o[0].Latest | Should -Be '11.0.1'
        $o[0].NewestOfMajor | Should -Be '10.0.16'
        # Ids are counted, outdated package versions are counted apart: one id, two versions.
        $r.Line.Text | Should -Be 'NuGet version check: checked 1 of 1 package id(s): 2 outdated package version(s), 0 not on nuget.org, 0 not answered, 0 not checked (cap 30)'
    }
    It 'spells the id as the cited File does, and gives the same result whatever the order of the components' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # Get-TcpkCveMatches passes a list built from a hashtable, so its order changes from
            # run to run. The first component of the id (App.deps.json, sorted) spells it in lower
            # case; 9.0.1 and 9.0.1.0 are one version, named by two other manifests.
            $comps = @(
                @{ Name = 'NEWTONSOFT.JSON'; Version = '9.0.1.0'; File = 'sub/packages.config' }
                @{ Name = 'newtonsoft.json'; Version = '12.0.3'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'lib/packages.config' })
            # A DLL sorted before the manifest that names the same version: the manifest gives
            # the File and the spelling.
            $dll = @(
                @{ Name = 'newtonsoft.json'; Version = '9.0.1.0'; File = 'bin/Newtonsoft.Json.dll' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'packages.config' })
            $o = @{}
            foreach ($k in 'asis', 'reversed', 'dll', 'dll-reversed') {
                $c = @($comps)
                if ($k -like 'dll*') { $c = @($dll) }
                if ($k -like '*reversed') { [array]::Reverse($c) }
                Reset-TcpkTestFlat
                Invoke-TcpkNuGetOutdatedCheck -Components $c
                $res = Get-TcpkNuGetOutdatedResult
                $o[$k] = @{ Out = @($res.Outdated | ForEach-Object { "$($_.Id) $($_.Version) $($_.File) $($_.Inferred)" })
                            Title = @($res.Outdated | ForEach-Object { (New-TcpkNuGetOutdatedFinding -Entry $_).Title })
                            Calls = Get-TcpkTestFlatCalls }
            }
            $o
        }
        foreach ($k in 'asis', 'reversed') {
            # 12.0.3 is one major behind 13.0.4 and not a security package: not reported.
            # -BeExactly: Should -Be compares strings without case.
            ($r[$k].Out -join '|') | Should -BeExactly 'Newtonsoft.Json 9.0.1 lib/packages.config False' -Because $k
            ($r[$k].Title -join '|') | Should -BeExactly 'Newtonsoft.Json 9.0.1 is 4 major versions behind 13.0.4 on NuGet' -Because $k
            $r[$k].Calls | Should -Be @('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json') -Because $k
        }
        foreach ($k in 'dll', 'dll-reversed') {
            ($r[$k].Out -join '|') | Should -BeExactly 'Newtonsoft.Json 9.0.1 packages.config False' -Because $k
            $r[$k].Calls.Count | Should -Be 1 -Because $k
        }
    }
    It 'stops at the cap of 30 requests by default, and checks security ids from a manifest, security DLL-only ids, other manifest ids, other DLL-only ids' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # Synthetic ids Demo.Fill01..28 answer with the trimmed Newtonsoft.Json index.
            $script:TcpkTestFlat.Fallback = $script:TcpkTestFlatLive['newtonsoft.json']
            $comps = New-Object 'System.Collections.Generic.List[object]'
            foreach ($i in 1..28) { $comps.Add(@{ Name = ('Demo.Fill{0:D2}' -f $i); Version = '13.0.3'; File = 'App.deps.json' }) }
            $comps.Add(@{ Name = 'Serilog'; Version = '2.12.0'; File = 'Serilog.dll' })
            $comps.Add(@{ Name = 'Dapper'; Version = '1.50.2'; File = 'Dapper.dll [single-file bundle of App.exe]' })
            $comps.Add(@{ Name = 'Azure.Identity'; Version = '1.10.0'; File = 'Azure.Identity.dll' })
            $comps.Add(@{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            $comps.Add(@{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'packages.config' })
            $comps.Add(@{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'App.deps.json' })
            $comps.Add(@{ Name = 'Microsoft.Web.WebView2'; Version = '0.9.622.11'; File = 'Microsoft.Web.WebView2.Core.dll' })
            Invoke-TcpkNuGetOutdatedCheck -Components $comps.ToArray()
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; Calls = Get-TcpkTestFlatCalls; Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $ids = @($r.Calls | ForEach-Object { ($_ -split '/')[-2] })
        $ids.Count | Should -Be 30
        $ids[0..4] | Should -Be @('microsoft.identitymodel.tokens', 'system.security.cryptography.protecteddata',
                                  'azure.identity', 'microsoft.web.webview2', 'demo.fill01')
        $ids[28..29] | Should -Be @('demo.fill25', 'demo.fill26')
        $r.Res.Candidates | Should -Be 35
        $r.Res.Checked | Should -Be 30
        $r.Res.Capped | Should -Be 5
        $r.Res.MaxChecks | Should -Be 30
        # Not reached: Demo.Fill27 and 28, Newtonsoft.Json and both non-security DLL-only ids.
        @($r.Res.Outdated | ForEach-Object { "$($_.Id) $($_.Version)" } | Sort-Object) |
            Should -Be @('Microsoft.IdentityModel.Tokens 7.1.2', 'Microsoft.Web.WebView2 0.9.622.11', 'System.Security.Cryptography.ProtectedData 4.5.0')
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Be ('NuGet version check: checked 30 of 35 package id(s): 3 outdated package version(s), 0 not on nuget.org, 0 not answered, ' +
                                   '5 not checked (cap 30; raise -MaxOutdatedChecks to 35 to check them)')
    }
    It 'orders other manifest ids before other DLL-only ids, by id within each' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -MaxChecks 3 -Components @(
                @{ Name = 'Dapper'; Version = '1.50.2'; File = 'Dapper.dll' }
                @{ Name = 'Serilog'; Version = '2.12.0'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'Newtonsoft.Json.dll' }
                @{ Name = 'Newtonsoft.Json'; Version = '12.0.3'; File = 'App.deps.json' }
                @{ Name = 'Azure.Identity'; Version = '1.10.0'; File = 'Azure.Identity.dll' })
            @{ Res = Get-TcpkNuGetOutdatedResult; Calls = Get-TcpkTestFlatCalls }
        }
        # Newtonsoft.Json: a manifest names one of its versions, so the id is a manifest id.
        @($r.Calls | ForEach-Object { ($_ -split '/')[-2] }) | Should -Be @('azure.identity', 'newtonsoft.json', 'serilog')
        $r.Res.Capped | Should -Be 1
        # Newtonsoft.Json 9.0.1 only a DLL names: a lead. 12.0.3 is one major behind: not reported.
        $o = @($r.Res.Outdated | Sort-Object Id)
        @($o | ForEach-Object { "$($_.Id) $($_.Version) $($_.Inferred)" }) | Should -Be @('Newtonsoft.Json 9.0.1 True', 'Serilog 2.12.0 False')
    }
    It '-MaxChecks 0 sends nothing and counts every id as capped' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -MaxChecks 0 -Components @(@{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            @{ Res = Get-TcpkNuGetOutdatedResult; Calls = $script:TcpkTestFlat.Calls.Count }
        }
        $r.Calls | Should -Be 0
        $r.Res.Capped | Should -Be 1
        $r.Res.Checked | Should -Be 0
    }
    It 'a connection failure marks the host down and the later ids are not requested' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $script:TcpkTestFlat.FailAll = New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure)
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' }
                @{ Name = 'Azure.Identity'; Version = '1.10.0'; File = 'App.deps.json' })
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; Calls = $script:TcpkTestFlat.Calls.Count; Down = (Get-TcpkCveHostDown -Name 'nuget'); Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $r.Calls | Should -Be 1
        $r.Down | Should -Match 'could not be resolved'
        $r.Res.Checked | Should -Be 1
        $r.Res.Failed | Should -Be 1
        $r.Res.NotSent | Should -Be 2
        $r.Res.Capped | Should -Be 0
        $r.Res.Reason | Should -Match '^api\.nuget\.org unreachable \(.*could not be resolved'
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Match '^NuGet version check: checked 1 of 3 package id\(s\): 0 outdated package version\(s\), 0 not on nuget\.org, 1 not answered \(api\.nuget\.org unreachable \(.*\), 2 not checked \(api\.nuget\.org failed earlier in this run\), 0 not checked \(cap 30\)$'
    }
    It 'sends nothing when api.nuget.org already failed in this run (the deprecation check before it)' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Set-TcpkCveHostDown -Name 'nuget' -Reason 'connection refused (test)'
            Invoke-TcpkNuGetOutdatedCheck -Components @(@{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; Calls = $script:TcpkTestFlat.Calls.Count; Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $r.Calls | Should -Be 0
        $r.Res.NotSent | Should -Be 1
        $r.Res.Reason | Should -Be 'api.nuget.org unreachable (connection refused (test))'
        # No request failed, so the reason goes with the ids not sent, not with '0 not answered'.
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Be ('NuGet version check: checked 0 of 1 package id(s): 0 outdated package version(s), 0 not on nuget.org, 0 not answered, ' +
                                   '1 not checked (api.nuget.org failed earlier in this run: api.nuget.org unreachable (connection refused (test))), 0 not checked (cap 30)')
    }
    It 'any other failure loses only that id' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'Azure.Identity'; Version = '1.10.0'; File = 'App.deps.json' }
                @{ Name = 'Demo.Unknown'; Version = '1.0.0'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            @{ Res = Get-TcpkNuGetOutdatedResult; Calls = $script:TcpkTestFlat.Calls.Count; Down = (Get-TcpkCveHostDown -Name 'nuget') }
        }
        $r.Calls | Should -Be 3
        $r.Down | Should -Be ''
        $r.Res.Failed | Should -Be 1
        $r.Res.Reason | Should -Be 'api.nuget.org request failed (no test document for https://api.nuget.org/v3-flatcontainer/demo.unknown/index.json)'
        @($r.Res.Outdated | ForEach-Object { $_.Id }) | Should -Be @('Newtonsoft.Json')
    }
    It 'HTTP 404 counts as not on nuget.org and as an answer from the host' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $script:TcpkTestFlat.Fail['https://api.nuget.org/v3-flatcontainer/contoso.internal/index.json'] = [Microsoft.PowerShell.Commands.HttpResponseException]::new(
                'Response status code does not indicate success: 404 (Not Found). (test)',
                [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::NotFound))
            Invoke-TcpkNuGetOutdatedCheck -Components @(@{ Name = 'Contoso.Internal'; Version = '1.0.0'; File = 'Contoso.Internal.dll' })
            @{ Res = Get-TcpkNuGetOutdatedResult; Down = (Get-TcpkCveHostDown -Name 'nuget'); Answered = $script:TcpkCveHostAnswered.ContainsKey('nuget') }
        }
        $r.Res.NotFound | Should -Be 1
        $r.Res.Failed | Should -Be 0
        $r.Down | Should -Be ''
        $r.Answered | Should -BeTrue
    }
    It 'a version only a DLL names is a lead with the default reason, or the reason it is given' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'Microsoft.IdentityModel.Tokens.dll' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'Json.dll [single-file bundle of App.exe]' }
                @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'System.Security.Cryptography.ProtectedData.dll' }
                @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'App.deps.json' }
            ) -Inferred @{ 'newtonsoft.json|9.0.1' = 'given reason (test)' }
            Get-TcpkNuGetOutdatedResult
        }
        $o = @($r.Outdated | Sort-Object Id)
        $o.Count | Should -Be 3
        $o[0].Id | Should -Be 'Microsoft.IdentityModel.Tokens'
        $o[0].Inferred | Should -BeTrue
        $o[0].InferredReason | Should -Match '^the package id and version were read from Microsoft\.IdentityModel\.Tokens\.dll .*no manifest of the app'
        $o[1].Id | Should -Be 'Newtonsoft.Json'
        $o[1].InferredReason | Should -Be 'given reason (test)'
        # A manifest names ProtectedData 4.5.0 too: not a lead, and its File is the manifest.
        $o[2].Inferred | Should -BeFalse
        $o[2].File | Should -Be 'App.deps.json'
        $o[2].InferredReason | Should -Be ''
    }
    It 'sends no request for an id shipped only as prerelease, and skips what it cannot send' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0-rc1'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '14.0.1-beta2'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' }
                @{ Name = 'bad id'; Version = '1.0.0'; File = 'App.deps.json' }
                @{ Name = 'Dapper'; Version = 'latest'; File = 'App.deps.json' }
                $null)
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; Calls = Get-TcpkTestFlatCalls; Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $r.Calls | Should -Be @('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json')
        $r.Res.Candidates | Should -Be 1
        $r.Res.Prerelease | Should -Be 2
        $r.Res.Unusable | Should -Be 2
        @($r.Res.Outdated).Count | Should -Be 1
        $r.Line.Level | Should -Be 'INFO'
        $r.Line.Text | Should -Be ('NuGet version check: checked 1 of 1 package id(s): 1 outdated package version(s), 0 not on nuget.org, 0 not answered, ' +
                                   '0 not checked (cap 30), 2 prerelease version(s) not compared, 2 skipped (no NuGet id or version)')
    }
    It 'stops at the time limit, counts the ids not reached as TimeLimited, gives no request more than the time left, and the line says so' {
        $r = InModuleScope TCPK {
            $script:TcpkTestTo = New-Object 'System.Collections.Generic.List[int]'
            Mock Invoke-TcpkNuGetJson { $script:TcpkTestTo.Add($TimeoutSec); Start-Sleep -Milliseconds 1100; Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' }
                @{ Name = 'Dapper'; Version = '1.50.2'; File = 'App.deps.json' }
                @{ Name = 'Serilog'; Version = '2.12.0'; File = 'App.deps.json' }
            ) -TimeBudgetSec 1
            $res = Get-TcpkNuGetOutdatedResult
            @{ Res = $res; To = $script:TcpkTestTo.ToArray(); Calls = Get-TcpkTestFlatCalls; Line = Format-TcpkNuGetOutdatedSummary -Result $res }
        }
        $r.Calls | Should -Be @('https://api.nuget.org/v3-flatcontainer/dapper/index.json')
        $r.To | Should -Be @(1)
        $r.Res.Candidates | Should -Be 3
        $r.Res.Checked | Should -Be 1
        $r.Res.TimeLimited | Should -Be 2
        $r.Res.TimeBudgetSec | Should -Be 1
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Be ('NuGet version check: checked 1 of 3 package id(s): 0 outdated package version(s), 0 not on nuget.org, 0 not answered, ' +
                                   '0 not checked (cap 30), 2 not checked (time limit 1 s)')
    }
    It 'the default time limit is 2 s per request to send, at least 60 s, and a request gets the per-request timeout when that is less' {
        $r = InModuleScope TCPK {
            $script:TcpkTestTo = New-Object 'System.Collections.Generic.List[int]'
            Mock Invoke-TcpkNuGetJson { $script:TcpkTestTo.Add($TimeoutSec); Invoke-TcpkTestFlatFake -Uri $Uri }
            $c = @(@{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' })
            Invoke-TcpkNuGetOutdatedCheck -Components $c
            $a = (Get-TcpkNuGetOutdatedResult).TimeBudgetSec
            Invoke-TcpkNuGetOutdatedCheck -Components $c -MaxChecks 1000
            $b = (Get-TcpkNuGetOutdatedResult).TimeBudgetSec
            Invoke-TcpkNuGetOutdatedCheck -Components $c -MaxChecks 0
            $z = (Get-TcpkNuGetOutdatedResult).TimeBudgetSec
            $many = @(1..50 | ForEach-Object { @{ Name = "Budget.Pkg$_"; Version = '1.0.0'; File = 'App.deps.json' } })
            $to = $script:TcpkTestTo.ToArray()
            $line = (Format-TcpkNuGetOutdatedSummary -Result (Get-TcpkNuGetOutdatedResult)).Text
            Mock Invoke-TcpkNuGetJson { $null }
            Invoke-TcpkNuGetOutdatedCheck -Components $many -MaxChecks 1000
            $m = (Get-TcpkNuGetOutdatedResult).TimeBudgetSec
            @{ Budgets = @($a, $b, $z, $m); To = $to; Line = $line }
        }
        $r.Budgets | Should -Be @(60, 60, 60, 100)
        $r.To | Should -Be @(8, 8)
        $r.Line | Should -Not -Match 'time limit'
    }
    It 'the summary line for a skipped, a stopped and a never-run check' {
        $r = InModuleScope TCPK {
            @{ Skip = Format-TcpkNuGetOutdatedSummary -Result (New-TcpkNuGetOutdatedResultObject -Reason '-SkipOutdatedCheck was set')
               Stop = Format-TcpkNuGetOutdatedSummary -Result (New-TcpkNuGetOutdatedResultObject -Reason 'the check stopped: boom (test)')
               None = Format-TcpkNuGetOutdatedSummary -Result (New-TcpkNuGetOutdatedResultObject) }
        }
        $r.Skip.Text | Should -Be 'NuGet version check: not checked (-SkipOutdatedCheck was set)'
        $r.Skip.Level | Should -Be 'INFO'
        $r.Stop.Text | Should -Be 'NuGet version check: not checked (the check stopped: boom (test))'
        $r.Stop.Level | Should -Be 'WARN'
        $r.None | Should -BeNullOrEmpty
    }
}

Describe 'Get-TcpkCveMatches' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'reports the outdated packages of a deps.json, sends only package ids, and leaves the CVE rows unchanged' {
        $d = New-TcpkTestDir 'deps'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        # TEST-OSV-7101 is a synthetic advisory id.
        $hits = @{ 'newtonsoft.json|9.0.1' = @('TEST-OSV-7101') }
        $on = Invoke-TcpkTestCve $d @{ SkipDeprecation = $true } -Hits $hits
        InModuleScope TCPK { Reset-TcpkTestFlat }
        $off = Invoke-TcpkTestCve $d @{ SkipDeprecation = $true; SkipOutdatedCheck = $true } -Hits $hits

        $sig = { param($rows) @($rows | ForEach-Object { "$($_.Cve)|$($_.Package)|$($_.ShippedVersion)|$($_.Severity)|$($_.Confidence)|$($_.Title)|$($_.Summary)|$($_.File)" }) }
        @($on.Rows).Count | Should -Be 1
        (& $sig $on.Rows) | Should -Be (& $sig $off.Rows)

        $on.Old.Ran | Should -BeTrue
        $on.Old.Candidates | Should -Be 6
        $on.Old.Checked | Should -Be 6
        @($on.Old.Outdated | ForEach-Object { "$($_.Id) $($_.Version) $($_.Rule) $($_.Gap)" } | Sort-Object) | Should -Be @(
            'Microsoft.IdentityModel.Tokens 7.1.2 major 1'
            'Newtonsoft.Json 9.0.1 major 4'
            'System.Security.Cryptography.ProtectedData 4.5.0 major 7')
        @($on.Old.Outdated | Where-Object { $_.File -ne 'App.deps.json' -or $_.Inferred }).Count | Should -Be 0
        # Only the id is in each URL; the app's own project is not sent.
        foreach ($u in $on.Calls) { $u | Should -Match '^https://api\.nuget\.org/v3-flatcontainer/[a-z0-9._-]+/index\.json$' }
        @($on.Calls | Where-Object { $_ -like '*/app/*' }).Count | Should -Be 0
        @($on.Calls | ForEach-Object { ($_ -split '/')[-2] }) | Should -Be @(
            'azure.identity', 'microsoft.aspnetcore.authentication.jwtbearer', 'microsoft.identitymodel.tokens',
            'microsoft.web.webview2', 'system.security.cryptography.protecteddata', 'newtonsoft.json')
        ($on.Info -join ' | ') | Should -Match ([regex]::Escape('[TCPK] NuGet version check (api.nuget.org): 6 package id(s) to look up, at most 1000. Only the package id is sent to api.nuget.org'))

        $off.Calls.Count | Should -Be 0
        $off.Old.Ran | Should -BeFalse
        $off.Old.Reason | Should -Be '-SkipOutdatedCheck was set'
    }
    It 'runs after the deprecation check, which is unchanged by it' {
        $d = New-TcpkTestDir 'both'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        $both = Invoke-TcpkTestCve $d @{}
        InModuleScope TCPK { Reset-TcpkTestFlat; Reset-TcpkCveHostState }
        $depOnly = Invoke-TcpkTestCve $d @{ SkipOutdatedCheck = $true }
        $reg = { param($calls) @($calls | Where-Object { $_ -like '*/registration5-gz-semver2/*' }) }
        $flat = { param($calls) @($calls | Where-Object { $_ -like '*/v3-flatcontainer/*' }) }
        (& $reg $both.Calls).Count | Should -Be 6
        (& $reg $both.Calls) | Should -Be (& $reg $depOnly.Calls)
        (& $flat $both.Calls).Count | Should -Be 6
        (& $flat $depOnly.Calls).Count | Should -Be 0
        # The version requests come after every deprecation request.
        $lastReg = [array]::LastIndexOf([string[]]$both.Calls, (& $reg $both.Calls)[-1])
        $firstFlat = [array]::IndexOf([string[]]$both.Calls, (& $flat $both.Calls)[0])
        $firstFlat | Should -BeGreaterThan $lastReg
        $both.Dep.Ran | Should -BeTrue
        $both.Dep.Checked | Should -Be $depOnly.Dep.Checked
        $both.Dep.Failed | Should -Be $depOnly.Dep.Failed
        @($both.Old.Outdated).Count | Should -Be 3
    }
    It 'passes -MaxOutdatedChecks through, and checks the security ids first' {
        $d = New-TcpkTestDir 'cap'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        $r = Invoke-TcpkTestCve $d @{ SkipDeprecation = $true; MaxOutdatedChecks = 2 }
        @($r.Calls | ForEach-Object { ($_ -split '/')[-2] }) | Should -Be @('azure.identity', 'microsoft.aspnetcore.authentication.jwtbearer')
        $r.Old.Checked | Should -Be 2
        $r.Old.Capped | Should -Be 4
        $r.Old.MaxChecks | Should -Be 2
    }
    It 'a DLL read under several ids is a lead with the several-ids reason' {
        $d = New-TcpkTestDir 'merge'
        Set-TcpkTestFile $d 'readme.txt' 'no manifest here (test)'
        # Synthetic DLL: one assembly read under two NuGet ids (the shape Get-TcpkManagedNugetComponents returns).
        $managed = @(
            [pscustomobject]@{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'Shared.Tokens.dll'; Assembly = 'Shared.Tokens'; Group = 'nuget-asm|shared.tokens|7.1.2' }
            [pscustomobject]@{ Name = 'System.IdentityModel.Tokens.Jwt'; Version = '7.1.2'; File = 'Shared.Tokens.dll'; Assembly = 'Shared.Tokens'; Group = 'nuget-asm|shared.tokens|7.1.2' }
        )
        $r = Invoke-TcpkTestCve $d @{ SkipDeprecation = $true } -Managed $managed
        $o = @($r.Old.Outdated | Sort-Object Id)
        $o.Count | Should -Be 2
        foreach ($e in $o) {
            $e.Inferred | Should -BeTrue
            $e.InferredReason | Should -Match '^the package id was inferred from Shared\.Tokens\.dll, which ships in more than one NuGet package'
        }
        $f = InModuleScope TCPK -Parameters @{ e = $o[0] } { param($e) New-TcpkNuGetOutdatedFinding -Entry $e }
        $f.Confidence | Should -Be 'Inferred'
        $f.Description | Should -Match 'This is a lead: the package id was inferred from Shared\.Tokens\.dll'
        $f.Fix | Should -Match '^Only if Shared\.Tokens\.dll comes from the nuget\.org package Microsoft\.IdentityModel\.Tokens 7\.1\.2 \(see the description\): Move to Microsoft\.IdentityModel\.Tokens 8\.25\.0'
    }
    It 'the version check line counts only the ids it looks up, and names the ones it skips and why' {
        $d = New-TcpkTestDir 'skips'
        # Synthetic app: two release ids, two ids shipped only as prerelease, a name that is not a
        # NuGet id and a version that is not a NuGet version.
        Set-TcpkTestFile $d 'App.deps.json' ('{"libraries":{"App/1.0.0":{"type":"project"},' +
            '"Newtonsoft.Json/13.0.3":{"type":"package"},"Dapper/2.1.89":{"type":"package"},' +
            '"Foo.Preview/1.0.0-beta1":{"type":"package"},"Bar.Preview/2.0.0-rc.1":{"type":"package"},' +
            '"Bad Id/1.0.0":{"type":"package"},"Baz/1.0.0.0.0":{"type":"package"}}}')
        $r = Invoke-TcpkTestCve $d @{ SkipDeprecation = $true }
        @($r.Calls | ForEach-Object { ($_ -split '/')[-2] }) | Should -Be @('dapper', 'newtonsoft.json')
        $line = @($r.Info | Where-Object { $_ -like '*NuGet version check*' })
        $line.Count | Should -Be 1
        $line[0] | Should -Be ('[TCPK] NuGet version check (api.nuget.org): 2 package id(s) to look up, at most 1000; not looked up: ' +
                               '2 id(s) shipped only as prerelease versions (never compared); 2 component(s) with no NuGet id or version to send. ' +
                               'Only the package id is sent to api.nuget.org; an id read from a DLL is its assembly name.')
        $r.Old.Candidates | Should -Be 2
        $r.Old.Prerelease | Should -Be 2
        $r.Old.Unusable | Should -Be 2
    }
    It 'Get-TcpkNuGetOutdatedPlan is what the check requests: the same ids in the same order' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            $c = @(
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' }
                @{ Name = 'Azure.Identity'; Version = '1.10.0'; File = 'Azure.Identity.dll' }
                @{ Name = 'Dapper'; Version = '2.1.89-preview'; File = 'App.deps.json' }
                @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'App.deps.json' }
            )
            $plan = Get-TcpkNuGetOutdatedPlan -Components $c
            Invoke-TcpkNuGetOutdatedCheck -Components $c
            @{ Plan = @($plan.Order | ForEach-Object { $_.Id.ToLowerInvariant() }); Pre = $plan.PrereleaseOnly
               Calls = @(Get-TcpkTestFlatCalls | ForEach-Object { ($_ -split '/')[-2] }) }
        }
        $r.Plan | Should -Be @('system.security.cryptography.protecteddata', 'azure.identity', 'newtonsoft.json')
        $r.Calls | Should -Be $r.Plan
        $r.Pre | Should -Be 1
    }
    It 'never throws when the version step fails' {
        $d = New-TcpkTestDir 'boom'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            Mock Get-TcpkOsvMatches { }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Mock Invoke-TcpkNuGetOutdatedCheck { throw 'boom (test)' }
            $w = @(Get-TcpkCveMatches -Path $dir -SkipDeprecation 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
            @{ Warn = @($w | ForEach-Object { "$_" }); Res = Get-TcpkNuGetOutdatedResult }
        }
        ($r.Warn -join ' | ') | Should -Match 'NuGet version check stopped \(boom \(test\)\)'
        $r.Res.Ran | Should -BeFalse
        $r.Res.Reason | Should -Be 'the check stopped: boom (test)'
    }
}

Describe 'the finding and its verify hint' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'builds the INFO finding for the major and the patch rule' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components @(
                @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'App.deps.json' }
                @{ Name = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.3'; File = 'App.deps.json' }
                @{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            $o = @{}
            foreach ($e in (Get-TcpkNuGetOutdatedResult).Outdated) { $o[$e.Id] = New-TcpkNuGetOutdatedFinding -Entry $e }
            $o
        }
        $p = $r['System.Security.Cryptography.ProtectedData']
        $p.RuleId | Should -Be 'deps.nuget-outdated'
        $p.Severity | Should -Be 'INFO'
        $p.Confidence | Should -Be 'Confirmed'
        $p.File | Should -Be 'App.deps.json'
        $p.Title | Should -Be 'System.Security.Cryptography.ProtectedData 4.5.0 is 7 major versions behind 11.0.1 on NuGet'
        $p.Evidence | Should -Be ("nuget.org: System.Security.Cryptography.ProtectedData 4.5.0 shipped; latest stable 11.0.1; newest 4.x 4.7.0; 7 major(s) behind; " +
                                  "package: security, .NET-aligned (id contains 'Cryptography'); index: https://api.nuget.org/v3-flatcontainer/system.security.cryptography.protecteddata/index.json")
        @($p.Cwe) | Should -Be @('CWE-1104')
        $p.Description | Should -Match 'This is not a CVE and claims no vulnerability'
        $p.Description | Should -Match 'two major versions or more behind, or behind the newest release of its own major'
        $p.Description | Should -Not -Match '(?i)\byears?\b'
        $p.Fix | Should -Match ([regex]::Escape('Move to System.Security.Cryptography.ProtectedData 11.0.1, the latest stable version: https://www.nuget.org/packages/System.Security.Cryptography.ProtectedData/11.0.1'))
        "$($p.Cvss)" | Should -Be ''

        $j = $r['Microsoft.AspNetCore.Authentication.JwtBearer']
        $j.Title | Should -Be 'Microsoft.AspNetCore.Authentication.JwtBearer 10.0.3 is behind 10.0.16, the newest 10.x release'
        @($j.Cwe).Count | Should -Be 0
        $j.Fix | Should -Be 'Move to Microsoft.AspNetCore.Authentication.JwtBearer 10.0.16, the newest 10.x release, which stays on the same major version: https://www.nuget.org/packages/Microsoft.AspNetCore.Authentication.JwtBearer/10.0.16'
        $j.Evidence | Should -Match '^nuget\.org: Microsoft\.AspNetCore\.Authentication\.JwtBearer 10\.0\.3 shipped; latest stable 11\.0\.1; newest 10\.x 10\.0\.16; 1 major\(s\) behind; '
        $j.Description | Should -Match 'latest stable overall: 11\.0\.1'

        $t = $r['Microsoft.IdentityModel.Tokens']
        $t.Title | Should -Be 'Microsoft.IdentityModel.Tokens 7.1.2 is 1 major version behind 8.25.0 on NuGet'
        $t.Description | Should -Match "security package \(its id contains 'Identity'\), so TCPK reports it when it is one major version or more behind"

        $n = $r['Newtonsoft.Json']
        $n.Title | Should -Be 'Newtonsoft.Json 9.0.1 is 4 major versions behind 13.0.4 on NuGet'
        $n.Evidence | Should -Match 'package: not in the security category;'
        $n.Description | Should -Match 'outside the security category when it is two major versions or more behind'
        foreach ($f in $r.Values) {
            @([Text.Encoding]::UTF8.GetBytes("$($f.Title)|$($f.Description)|$($f.Evidence)|$($f.Fix)") | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        }
    }
    It 'maps the rule to the Dependencies area, no known-vulnerability label and no CVSS score' {
        $r = InModuleScope TCPK {
            $f = New-TcpkFinding -Module 'static' -RuleId 'deps.nuget-outdated' -Severity INFO -Title 'x (test)'
            [pscustomobject]@{ Cat = @(Get-TcpkCategoryList -RuleId 'deps.nuget-outdated'); Da = (Get-TcpkOwaspDa -RuleId 'deps.nuget-outdated')
                               Cve = (Get-TcpkOwaspDa -RuleId 'deps.cve'); Cvss = (Get-TcpkCvssVector -Finding $f) }
        }
        $r.Cat | Should -Be @('Dependencies')
        $r.Da | Should -Be ''
        $r.Cve | Should -Match '^DA9 ' -Because 'a CVE match keeps its label'
        $r.Cvss.Score | Should -BeNullOrEmpty
        $r.Cvss.Source | Should -Be 'info'
    }
    It 'the verify hint lists the release versions from the version index of the id in the Evidence' {
        $h = InModuleScope TCPK {
            Get-TcpkVerifyHint -RuleId 'deps.nuget-outdated' -File 'App.deps.json' `
                -Evidence 'nuget.org: System.Security.Cryptography.ProtectedData 4.5.0 shipped; latest stable 11.0.1; newest 4.x 4.7.0; 7 major(s) behind; package: x; index: https://api.nuget.org/v3-flatcontainer/system.security.cryptography.protecteddata/index.json'
        }
        $h | Should -Match ([regex]::Escape("Invoke-RestMethod -Uri 'https://api.nuget.org/v3-flatcontainer/system.security.cryptography.protecteddata/index.json'"))
        $h | Should -Match ([regex]::Escape('Sort-Object { [version]$_ }'))
        $h | Should -Match 'the shipped 4\.5\.0'
        $h | Should -Match ([regex]::Escape('https://www.nuget.org/packages/System.Security.Cryptography.ProtectedData'))
        $code = @(($h -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' })
        $code.Count | Should -Be 1
        $err = $null; $tok = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($h, [ref]$tok, [ref]$err)
        @($err).Count | Should -Be 0
    }
    It 'the verify hint command reads a version index the way the finding does' {
        # The command of the hint, run against the trimmed live index with Invoke-RestMethod faked.
        $h = InModuleScope TCPK { Get-TcpkVerifyHint -RuleId 'deps.nuget-outdated' -File 'x' -Evidence 'nuget.org: Microsoft.AspNetCore.Authentication.JwtBearer 10.0.3 shipped; rest' }
        $code = @(($h -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' })[0]
        $doc = InModuleScope TCPK { $script:TcpkTestFlatLive['microsoft.aspnetcore.authentication.jwtbearer'] }
        $out = & {
            function Invoke-RestMethod { param($Uri) $script:hintUri = $Uri; $doc | ConvertFrom-Json }
            Invoke-Expression $code
        }
        $script:hintUri | Should -Be 'https://api.nuget.org/v3-flatcontainer/microsoft.aspnetcore.authentication.jwtbearer/index.json'
        $out | Should -Be @('latest stable: 11.0.1', 'newest of each major: 8.0.34, 9.0.23, 10.0.16, 11.0.1')
    }
    It 'Evidence that does not pass the id and version rules leaves placeholders and adds no command: <Name>' -ForEach @(
        @{ Name = 'quote in id';      Ver = '1.0.0';     Id = '<id>';     Ev = "nuget.org: x';Invoke-TcpkHintMarker;'x 1.0.0 shipped; rest" }
        @{ Name = 'subexpression';    Ver = '1.0.0';     Id = '<id>';     Ev = 'nuget.org: $(Invoke-TcpkHintMarker) 1.0.0 shipped; rest' }
        @{ Name = 'quote in version'; Ver = '<version>'; Id = 'demo.pkg'; Ev = "nuget.org: Demo.Pkg 1.0.0';Invoke-TcpkHintMarker;' shipped; rest" }
        @{ Name = 'line feed';        Ver = '<version>'; Id = '<id>';     Ev = "nuget.org: Demo.Pkg 1.0.0`nInvoke-TcpkHintMarker shipped; rest" }
        @{ Name = 'curly quote';      Ver = '1.0.0';     Id = '<id>';     Ev = 'nuget.org: x' + [char]0x2019 + ';Invoke-TcpkHintMarker;' + [char]0x2018 + 'x 1.0.0 shipped; rest' }
    ) {
        $h = InModuleScope TCPK -Parameters @{ ev = $Ev } { param($ev) Get-TcpkVerifyHint -RuleId 'deps.nuget-outdated' -File 'App.deps.json' -Evidence $ev }
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($h, [ref]$tok, [ref]$err)
        @($err).Count | Should -Be 0
        $cmds = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $cmds | Should -Not -Contain 'Invoke-TcpkHintMarker'
        @(($h -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' }).Count | Should -Be 1
        $h | Should -Not -Match 'Invoke-TcpkHintMarker'
        $h | Should -Match ([regex]::Escape("'https://api.nuget.org/v3-flatcontainer/$Id/index.json'"))
        $h | Should -Match ([regex]::Escape("the shipped $Ver."))
    }
}

Describe 'end to end through Invoke-TcpkAudit' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'adds the INFO deps.nuget-outdated findings and one console line, leaves the CVE line unchanged, and passes -MaxOutdatedChecks' {
        $dir = New-TcpkTestDir 'audit'
        $tgt = Join-Path $dir 'tgt'
        New-Item -ItemType Directory -Path $tgt -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $comps = @(
            @{ Name = 'System.Security.Cryptography.ProtectedData'; Version = '4.5.0'; File = 'App.deps.json' }
            @{ Name = 'Microsoft.AspNetCore.Authentication.JwtBearer'; Version = '10.0.16'; File = 'App.deps.json' }
            @{ Name = 'Microsoft.IdentityModel.Tokens'; Version = '7.1.2'; File = 'Microsoft.IdentityModel.Tokens.dll' }
            @{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' })
        # The results the fake gives: a complete run, and one cut short by a cap of 1.
        $full = InModuleScope TCPK -Parameters @{ c = $comps } {
            param($c)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components $c
            Get-TcpkNuGetOutdatedResult
        }
        @($full.Outdated).Count | Should -Be 2
        $capped = InModuleScope TCPK -Parameters @{ c = $comps } {
            param($c)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            Invoke-TcpkNuGetOutdatedCheck -Components $c -MaxChecks 1
            Get-TcpkNuGetOutdatedResult
        }
        $capped.Capped | Should -Be 3
        $runs = foreach ($case in @(@{ Name = 'base'; Old = $null; Max = 30 }, @{ Name = 'full'; Old = $full; Max = 7 }, @{ Name = 'capped'; Old = $capped; Max = 1 })) {
            $out = Join-Path $dir "out-$($case.Name)"
            New-Item -ItemType Directory -Path $out -Force | Out-Null
            InModuleScope TCPK -Parameters @{ tgt = $tgt; out = $out; old = $case.Old; max = $case.Max } {
                param($tgt, $out, $old, $max)
                $script:TcpkTestOld = $old
                $script:TcpkTestSeenMax = $null
                Mock Get-TcpkCveMatches {
                    $script:TcpkTestSeenMax = $MaxOutdatedChecks
                    $s = Get-TcpkOsvSession; $s.Inventory = 4; $s.Attempted = $true
                    if ($null -ne $script:TcpkTestOld) { $script:TcpkNuGetOutdatedResult = $script:TcpkTestOld }
                }
                Mock Get-TcpkLibraryCurrency { }
                $txt = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick -MaxOutdatedChecks $max 6>&1 3>&1 2>$null | Out-String
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{
                    Cve      = @(($txt -split "`r?`n") | Where-Object { $_ -match '^\s*Online CVE:' })
                    Old      = @(($txt -split "`r?`n") | Where-Object { $_ -match '^\s*NuGet version check:' })
                    State    = "$($lk.State)|$($lk.Inventory)|$(@($lk.Reasons) -join ';')"
                    Seen     = $script:TcpkTestSeenMax
                    Log      = @(Get-ChildItem -LiteralPath $out -Recurse -File -Filter '*.log' | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ -match 'nuget\.outdated' })
                    Findings = @((Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
                }
            }
        }
        $base = $runs[0]; $with = $runs[1]; $cap = $runs[2]
        $base.Cve.Count | Should -Be 1
        $with.Cve | Should -Be $base.Cve
        $with.State | Should -Be $base.State
        $base.Old.Count | Should -Be 0
        @($base.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-outdated' }).Count | Should -Be 0
        $with.Seen | Should -Be 7
        $cap.Seen | Should -Be 1

        $with.Old.Count | Should -Be 1
        $with.Old[0].Trim() | Should -Be 'NuGet version check: checked 4 of 4 package id(s): 2 outdated package version(s), 0 not on nuget.org, 0 not answered, 0 not checked (cap 30)'
        $f = @($with.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-outdated' } | Sort-Object Title)
        $f.Count | Should -Be 2
        $f[0].Title | Should -Be 'Microsoft.IdentityModel.Tokens 7.1.2 is 1 major version behind 8.25.0 on NuGet'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Severity | Should -Be 'INFO'
        $f[1].Title | Should -Be 'System.Security.Cryptography.ProtectedData 4.5.0 is 7 major versions behind 11.0.1 on NuGet'
        $f[1].Confidence | Should -Be 'Confirmed'
        $f[1].File | Should -Be 'App.deps.json'
        @($with.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count | Should -Be @($base.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count

        # No silent cap: the line names the ids not checked and the parameter to raise.
        $cap.Old.Count | Should -Be 1
        $cap.Old[0].Trim() | Should -Be 'NuGet version check: checked 1 of 4 package id(s): 0 outdated package version(s), 0 not on nuget.org, 0 not answered, 3 not checked (cap 1; raise -MaxOutdatedChecks to 4 to check them)'
        @($cap.Log | Where-Object { $_ -match [regex]::Escape('3 not checked (cap 1; raise -MaxOutdatedChecks to 4') }).Count | Should -BeGreaterThan 0
        $cap.Cve | Should -Be $base.Cve
    }
    It '-Offline runs no CVE step, sends nothing and reports no stale result' {
        $dir = New-TcpkTestDir 'offline'
        $tgt = Join-Path $dir 'tgt'; $out = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ tgt = $tgt; out = $out } {
            param($tgt, $out)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestFlatFake -Uri $Uri }
            # A result left from an earlier run in this session.
            Invoke-TcpkNuGetOutdatedCheck -Components @(@{ Name = 'Newtonsoft.Json'; Version = '9.0.1'; File = 'App.deps.json' })
            $script:TcpkTestFlat.Calls.Clear()
            Mock Get-TcpkCveMatches { throw 'must not run with -Offline (test)' }
            Mock Get-TcpkLibraryCurrency { }
            $txt = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick -Offline 6>&1 3>&1 2>$null | Out-String
            [pscustomobject]@{
                Txt = $txt; Calls = $script:TcpkTestFlat.Calls.Count
                Findings = @((Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
            }
        }
        $r.Calls | Should -Be 0
        $r.Txt | Should -Match 'CVE matching: NOT run, skipped because -Offline was set'
        $r.Txt | Should -Not -Match 'NuGet version check'
        $r.Txt | Should -Not -Match 'must not run with -Offline'
        @($r.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-outdated' }).Count | Should -Be 0
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
    }
}

Describe 'module load, parameters and the front ends' {

    It 'the module defines Get-TcpkNuGetLatestVersion after Import-Module, from _NuGetMeta.ps1, loaded once by the Private glob' {
        $c = InModuleScope TCPK { Get-Command -Name 'Get-TcpkNuGetLatestVersion' -CommandType Function -ErrorAction Stop }
        $c | Should -Not -BeNullOrEmpty
        (Split-Path -Leaf $c.ScriptBlock.File) | Should -Be '_NuGetMeta.ps1'
        (Get-Module TCPK).ExportedFunctions.ContainsKey('Get-TcpkNuGetLatestVersion') | Should -BeFalse
        # TCPK.psm1 dot-sources every TCPK\Private\*.ps1; a dot-source of its own would load it twice.
        (Get-Content -Raw -LiteralPath (Join-Path $script:repo 'TCPK/TCPK.psm1')) | Should -Not -Match '_NuGetMeta'
    }
    It 'Get-TcpkCveMatches and Invoke-TcpkAudit take the new parameters with a default of 1000' {
        foreach ($cmd in 'Get-TcpkCveMatches', 'Invoke-TcpkAudit') {
            $p = (Get-Command $cmd).Parameters['MaxOutdatedChecks']
            $p | Should -Not -BeNullOrEmpty
            $p.ParameterType | Should -Be ([int])
            $v = @($p.Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateRangeAttribute] })
            $v.Count | Should -Be 1
            $v[0].MinRange | Should -Be 0
            $v[0].MaxRange | Should -Be 100000
        }
        (Get-Command Get-TcpkCveMatches).Parameters['SkipOutdatedCheck'].SwitchParameter | Should -BeTrue
        $d = (Get-Command Get-TcpkCveMatches).ScriptBlock.Ast.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'MaxOutdatedChecks' }
        "$($d.DefaultValue)" | Should -Be '1000'
        $a = (Get-Command Invoke-TcpkAudit).ScriptBlock.Ast.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'MaxOutdatedChecks' }
        "$($a.DefaultValue)" | Should -Be '1000'
    }
    It 'the MCP CVE tool skips the version check, and the MCP audit tool names it' {
        $mcp = Get-Content -Raw -LiteralPath (Join-Path $script:repo 'Start-TcpkMcpServer.ps1')
        $i = $mcp.IndexOf("'tcpk_cve_match' = {"); $j = $mcp.IndexOf("'tcpk_list_modules' = {")
        $i | Should -BeGreaterThan 0
        $body = $mcp.Substring($i, $j - $i)
        $calls = @($body -split "`n" | Where-Object { $_ -match '^[^#]*Get-TcpkCveMatches -Path' })
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) { $c | Should -Match '-SkipOutdatedCheck\b' }
        $mcp | Should -Match "name = 'tcpk_audit'; description = '[^']*NuGet package ids alone to api\.nuget\.org for a check against the latest stable version"
    }
    It 'the desktop GUI tooltip names the version check' {
        $gui = Get-Content -Raw -LiteralPath (Join-Path $script:repo 'Start-TCPKGui.ps1')
        $gui | Should -Match 'SetToolTip\(\$chkOnlineCve, "[^"]*api\.nuget\.org for an owner deprecation and against their latest stable version'
    }
    It 'the new and changed files are ASCII only' {
        foreach ($f in 'TCPK/Private/_NuGetMeta.ps1', 'TCPK/Tests/NuGetOutdated.Tests.ps1') {
            $b = [IO.File]::ReadAllBytes((Join-Path $script:repo $f))
            @($b | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because $f
        }
    }
}
