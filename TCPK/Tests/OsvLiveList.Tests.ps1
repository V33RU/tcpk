#requires -Version 5.1
# Pester 5: the OSV advisory list is live on every run, and the cache only saves record fetches.
#   a) a component with a cached list and records still gets a NEW advisory from the live list
#   b) an unchanged 'modified' reuses the cached record (no GET), a changed one is fetched again
#   c) next_page_token is followed and every page's advisories are returned
#   d) 179 components go out as querybatch requests of at most 50
#   e) 80 advisories are all fetched by default; an explicit -MaxDetail still truncates
#   f) a failed list request is answered from the saved list (dated, incomplete), or not at all
#   g) one connection-level failure stops further OSV requests in the run (and NVD, KEV); a
#      timeout does so only before the host answered (OSV list requests: three in a row), or
#      after three timeouts in a row
#   h) the cache lives under the work dir only, never %LOCALAPPDATA%; written whole, fails open
#   i) -RefreshCve fetches every record again, and Get-TcpkCveMatches passes it through
#   j) one slow querybatch request loses only its own components; the other requests are
#      still sent and answered live
#
# Offline. Invoke-RestMethod is mocked by a small fake of the two OSV endpoints (POST
# /v1/querybatch returning results[i].vulns = [{id, modified}] plus next_page_token, GET
# /v1/vulns/{id} returning the record), the response shape checked live against api.osv.dev on
# 2026-12-02. Advisory ids are synthetic TEST-OSV-* ids, not real advisories. Each test gets its
# own work root (Set-TcpkWorkRoot) and its own %LOCALAPPDATA%, both under the temp folder.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-osvlive-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }

    # The fake OSV service, defined in module scope so the mocks inside InModuleScope reach it.
    & (Get-Module TCPK) {
        function script:Reset-TcpkTestOsvFake {
            $script:TcpkTestOsv = @{
                Lists    = @{}    # 'name|version' (lower-case name) -> @( @{ id; modified } )
                Records  = @{}    # advisory id -> record
                PageSize = 0      # 0 = every advisory in one page
                Posts    = (New-Object 'System.Collections.Generic.List[string]')
                Gets     = (New-Object 'System.Collections.Generic.List[string]')
                FailPost = $null  # thrown on POST when set
                FailPostAt = @{}  # POST number (1-based, counted over the test) -> thrown on that POST only
                FailGet  = $null  # thrown on GET when set
                FailGetIds = @{}  # advisory id -> thrown on the GET of that id only
            }
        }
        function script:New-TcpkTestOsvRecord {
            param([string]$Id, [string]$Package = 'demo-pkg', [string]$Fixed = '1.0.5',
                  [string]$Modified = '2026-11-01T10:00:00Z', [string]$Ecosystem = 'npm')
            [pscustomobject]@{
                id = $Id; modified = $Modified; aliases = @()
                summary = "Synthetic test advisory $Id"
                database_specific = [pscustomobject]@{ severity = 'HIGH' }
                affected = @([pscustomobject]@{
                    package = [pscustomobject]@{ name = $Package; ecosystem = $Ecosystem }
                    ranges  = @([pscustomobject]@{ type = 'SEMVER'; events = @(
                        [pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = $Fixed }) }) })
                references = @()
            }
        }
        # Put advisory $Id on the live list of name@version and serve its record.
        function script:Add-TcpkTestOsvAdvisory {
            param([string]$Name = 'demo-pkg', [string]$Version = '1.0.0', [string]$Id,
                  [string]$Modified = '2026-11-01T10:00:00Z', [string]$Fixed = '1.0.5', [string]$Ecosystem = 'npm')
            $k = "$($Name.ToLowerInvariant())|$Version"
            $f = $script:TcpkTestOsv
            if (-not $f.Lists.ContainsKey($k)) { $f.Lists[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $f.Lists[$k].Add(@{ id = $Id; modified = $Modified })
            $f.Records[$Id] = New-TcpkTestOsvRecord -Id $Id -Package $Name -Fixed $Fixed -Modified $Modified -Ecosystem $Ecosystem
        }
        function script:Invoke-TcpkTestOsvFake {
            param($Method, $Uri, $Body)
            $f = $script:TcpkTestOsv
            if ("$Method" -eq 'Post') {
                $f.Posts.Add("$Body")
                if ($null -ne $f.FailPost) { throw $f.FailPost }
                if ($f.FailPostAt.ContainsKey($f.Posts.Count)) { throw $f.FailPostAt[$f.Posts.Count] }
                $res = @(foreach ($x in @(($Body | ConvertFrom-Json).queries)) {
                    $k = "$("$($x.package.name)".ToLowerInvariant())|$($x.version)"
                    $all = @()
                    if ($f.Lists.ContainsKey($k)) { $all = $f.Lists[$k].ToArray() }
                    $start = 0
                    if ("$($x.page_token)") { $start = [int]("$($x.page_token)".Substring(1)) }
                    $size = $all.Count - $start
                    if ($f.PageSize -gt 0 -and $size -gt $f.PageSize) { $size = $f.PageSize }
                    $page = @()
                    if ($size -gt 0) { $page = @($all[$start..($start + $size - 1)]) }
                    $o = [ordered]@{ vulns = @($page | ForEach-Object { [pscustomobject]@{ id = $_.id; modified = $_.modified } }) }
                    if ($start + $size -lt $all.Count) { $o['next_page_token'] = "p$($start + $size)" }
                    [pscustomobject]$o
                })
                return [pscustomobject]@{ results = $res }
            }
            $id = ("$Uri" -split '/')[-1]
            $f.Gets.Add($id)
            if ($null -ne $f.FailGet) { throw $f.FailGet }
            if ($f.FailGetIds.ContainsKey($id)) { throw $f.FailGetIds[$id] }
            if ($f.Records.ContainsKey($id)) { return $f.Records[$id] }
            throw "HTTP 404 (test): $id"
        }
    }
}

AfterAll {
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkOsvSession }
    & (Get-Module TCPK) {
        foreach ($fn in 'Reset-TcpkTestOsvFake', 'New-TcpkTestOsvRecord', 'Add-TcpkTestOsvAdvisory', 'Invoke-TcpkTestOsvFake') {
            Remove-Item -LiteralPath "function:$fn" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Name TcpkTestOsv -Scope Script -ErrorAction SilentlyContinue
    }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [IO.Directory]::Delete($script:work, $true) } catch { Write-Warning "could not remove $($script:work): $($_.Exception.Message)" }
    }
}

Describe 'OSV live list and cache' {

    BeforeEach {
        $script:root = New-TcpkTestDir 'root'
        $script:lad  = New-TcpkTestDir 'lad'
        $script:oldLad = $env:LOCALAPPDATA
        $env:LOCALAPPDATA = $script:lad
        InModuleScope TCPK -Parameters @{ root = $script:root } {
            param($root)
            Set-TcpkWorkRoot -Path $root
            Reset-TcpkOsvSession
            Reset-TcpkTestOsvFake
        }
    }

    AfterEach {
        $env:LOCALAPPDATA = $script:oldLad
        InModuleScope TCPK { Set-TcpkWorkRoot -Path '' }
    }

    Describe 'a) the advisory list is live on every run' {

        It 'a component with a cached list and records still gets an advisory published since' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $c = @(@{ Name = 'demo-pkg'; Version = '1.0.0'; File = 'package.json' })
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0001'
                $first = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm' 3>$null)
                # Published after the first run.
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0002' -Modified '2026-12-01T09:00:00Z'
                $f = $script:TcpkTestOsv
                $postsBefore = $f.Posts.Count; $getsBefore = $f.Gets.Count
                Reset-TcpkOsvSession
                $second = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm' 3>$null)
                [pscustomobject]@{
                    First = @($first | ForEach-Object { $_.Cve }); Second = @($second | ForEach-Object { $_.Cve } | Sort-Object)
                    Posts = $f.Posts.Count - $postsBefore
                    Gets  = @($f.Gets | Select-Object -Skip $getsBefore)
                    Lookup = (Get-TcpkCveLookupSummary -Requested $true)
                }
            }
            $r.First | Should -Be @('TEST-OSV-0001')
            $r.Posts | Should -Be 1 -Because 'the list is asked for on every run, cached or not'
            $r.Second | Should -Be @('TEST-OSV-0001', 'TEST-OSV-0002')
            $r.Gets | Should -Be @('TEST-OSV-0002') -Because 'only the new advisory needs its record'
            $r.Lookup.State | Should -Be 'complete'
            $r.Lookup.OsvCached | Should -Be 1
        }
    }

    Describe 'b) cached records are reused only on an unchanged modified date' {

        It 'reuses an unchanged record and fetches a changed one again' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $c = @(@{ Name = 'demo-pkg'; Version = '1.0.0'; File = 'package.json' })
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0010' -Fixed '1.0.5'
                $f = $script:TcpkTestOsv
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $g1 = $f.Gets.Count

                Reset-TcpkOsvSession
                $same = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $g2 = $f.Gets.Count
                $cached = (Get-TcpkCveLookupSummary -Requested $true).OsvCached

                # OSV updates the advisory: new modified date, new fixed version.
                $f.Lists['demo-pkg|1.0.0'][0].modified = '2026-12-01T12:30:00Z'
                $f.Records['TEST-OSV-0010'] = New-TcpkTestOsvRecord -Id 'TEST-OSV-0010' -Fixed '1.0.7' -Modified '2026-12-01T12:30:00Z'
                Reset-TcpkOsvSession
                $changed = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                [pscustomobject]@{ G1 = $g1; G2 = $g2; G3 = $f.Gets.Count; Cached = $cached
                                   SameFix = $same[0].FixedVersion; NewFix = $changed[0].FixedVersion; Posts = $f.Posts.Count }
            }
            $r.G1 | Should -Be 1
            $r.G2 | Should -Be 1 -Because "an unchanged 'modified' needs no GET"
            $r.Cached | Should -Be 1
            $r.SameFix | Should -Be '1.0.5'
            $r.G3 | Should -Be 2 -Because "a changed 'modified' means the record is fetched again"
            $r.NewFix | Should -Be '1.0.7'
            $r.Posts | Should -Be 3
        }

        It 'fetches the record when the list gives no modified date' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $c = @(@{ Name = 'demo-pkg'; Version = '1.0.0' })
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0011' -Modified ''
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $script:TcpkTestOsv.Gets.Count
            }
            $r | Should -Be 2 -Because 'nothing says the cached copy is current'
        }
    }

    Describe 'c) pagination' {

        It 'follows next_page_token and returns the advisories of every page' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $f = $script:TcpkTestOsv
                $f.PageSize = 2
                foreach ($i in 1..5) { Add-TcpkTestOsvAdvisory -Id ('TEST-OSV-02{0:D2}' -f $i) }
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm')
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve } | Sort-Object); Posts = @($f.Posts)
                                   Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
            }
            $r.Ids | Should -Be @('TEST-OSV-0201', 'TEST-OSV-0202', 'TEST-OSV-0203', 'TEST-OSV-0204', 'TEST-OSV-0205')
            $r.Posts.Count | Should -Be 3
            @(($r.Posts[1] | ConvertFrom-Json).queries)[0].page_token | Should -Be 'p2'
            @(($r.Posts[2] | ConvertFrom-Json).queries)[0].page_token | Should -Be 'p4'
            $r.Lookup.State | Should -Be 'complete'
        }

        It 'stops at the page cap, warns, and leaves the component unanswered' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $old = $script:TcpkOsvMaxPages
                $script:TcpkOsvMaxPages = 2
                try {
                    $f = $script:TcpkTestOsv
                    $f.PageSize = 1
                    foreach ($i in 1..4) { Add-TcpkTestOsvAdvisory -Id ('TEST-OSV-03{0:D2}' -f $i) }
                    $w = $null
                    $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                    $lk = Get-TcpkCveLookupSummary -Requested $true
                    [pscustomobject]@{ Count = $m.Count; Posts = $f.Posts.Count; Warn = (@($w) -join ' '); Lookup = $lk
                                       Gaps = (Format-TcpkCveLookupGaps -Summary $lk) }
                } finally { $script:TcpkOsvMaxPages = $old }
            }
            $r.Posts | Should -Be 2
            $r.Count | Should -Be 2 -Because 'the pages that arrived are still reported'
            $r.Warn | Should -Match 'more advisory pages'
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Gaps | Should -Match 'not fully answered'
        }
    }

    Describe 'd) querybatch chunking' {

        It 'sends 179 components as four requests of at most 50 queries' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $c = @(1..179 | ForEach-Object { @{ Name = ('demo-{0:D4}' -f $_); Version = '1.0.0' } })
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $f = $script:TcpkTestOsv
                [pscustomobject]@{ Sizes = @($f.Posts | ForEach-Object { @(($_ | ConvertFrom-Json).queries).Count })
                                   Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
            }
            $r.Sizes | Should -Be @(50, 50, 50, 29)
            $r.Lookup.Inventory | Should -Be 179
            $r.Lookup.OsvIncomplete | Should -Be 0
            $r.Lookup.State | Should -Be 'complete'
        }
    }

    Describe 'e) no default cap on advisory records' {

        It 'fetches all 80 advisories of a component by default' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                foreach ($i in 1..80) { Add-TcpkTestOsvAdvisory -Id ('TEST-OSV-1{0:D3}' -f $i) }
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                [pscustomobject]@{ Count = $m.Count; Gets = $script:TcpkTestOsv.Gets.Count; Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
            }
            $r.Gets | Should -Be 80
            $r.Count | Should -Be 80
            $r.Lookup.OsvTruncated | Should -BeFalse
            $r.Lookup.State | Should -Be 'complete'
        }

        It 'an explicit -MaxDetail still truncates and marks the run incomplete' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                foreach ($i in 1..12) { Add-TcpkTestOsvAdvisory -Id ('TEST-OSV-4{0:D3}' -f $i) }
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -MaxDetail 10 3>$null)
                [pscustomobject]@{ Count = $m.Count; Gets = $script:TcpkTestOsv.Gets.Count; Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
            }
            $r.Gets | Should -Be 10
            $r.Count | Should -Be 10
            $r.Lookup.OsvTruncated | Should -BeTrue
            $r.Lookup.OsvIncomplete | Should -Be 1
            $r.Lookup.State | Should -Be 'incomplete'
        }
    }

    Describe 'f) a failed list request falls back to the saved list' {

        It 'answers from the saved list, reads incomplete, and names the list date' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $c = @(@{ Name = 'demo-pkg'; Version = '1.0.0'; File = 'app.asar' })
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0501'
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                # Pin the saved list's date so the text can be checked exactly.
                $cache = Get-TcpkOsvCache
                $cache.Lists['npm|demo-pkg|1.0.0'].fetchedUtc = '2026-11-30T08:15:00Z'
                Save-TcpkOsvCache -Cache $cache

                $script:TcpkTestOsv.FailPost = 'HTTP 503 Service Unavailable (test)'
                Reset-TcpkOsvSession
                $w = $null
                $m = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Matches = $m; Lookup = $lk; Gaps = (Format-TcpkCveLookupGaps -Summary $lk)
                                   Gate = (Test-TcpkOsvRunComplete); Warn = (@($w) -join ' '); Reasons = ($lk.Reasons -join ' ') }
            }
            @($r.Matches | ForEach-Object { $_.Cve }) | Should -Be @('TEST-OSV-0501')
            $r.Matches[0].File | Should -Be 'app.asar'
            $r.Lookup.State | Should -Be 'incomplete' -Because 'a stale-served run is never complete'
            $r.Lookup.OsvStaleServed | Should -Be 1
            $r.Lookup.OsvStaleListDate | Should -Be '2026-11-30 08:15 UTC'
            $r.Gate | Should -BeFalse
            $r.Gaps | Should -Match ([regex]::Escape('OSV list query failed: 1 component(s) answered from the saved list dated 2026-11-30 08:15 UTC, newer advisories are not included'))
            $r.Reasons | Should -Match '2026-11-30 08:15 UTC'
            $r.Warn | Should -Match 'saved list dated 2026-11-30 08:15 UTC'
            # HTTP 503 is an answer from OSV, so nothing may say it was unreachable.
            foreach ($t in @($r.Gaps, $r.Reasons, $r.Warn)) { $t | Should -Not -Match 'unreachable' }
        }

        It 'leaves a component with no saved list unanswered' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0502'
                $script:TcpkTestOsv.FailPost = 'HTTP 503 Service Unavailable (test)'
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Count = $m.Count; Lookup = $lk; Gaps = (Format-TcpkCveLookupGaps -Summary $lk)
                                   CacheFile = (Test-Path -LiteralPath (Get-TcpkOsvCachePath)) }
            }
            $r.Count | Should -Be 0
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.OsvFailures | Should -Be 1
            $r.Lookup.OsvStaleServed | Should -Be 0
            $r.Gaps | Should -Not -Match 'saved list'
            $r.CacheFile | Should -BeFalse -Because 'nothing was answered, so nothing is saved'
        }
    }

    Describe 'g) one connection-level failure per host per run' {

        It 'makes no further OSV request after the first one fails to connect' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestOsv.FailPost = New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure)
                # 1500 components: the second chunk is not sent either.
                $big = @(1..1500 | ForEach-Object { @{ Name = ('demo-{0:D4}' -f $_); Version = '1.0.0' } })
                $null = @(Get-TcpkOsvMatches -Components $big -Ecosystem 'npm' 3>$null)
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'Demo.Package'; Version = '2.0.0' }) -Ecosystem 'NuGet' 3>$null)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestOsv.Posts.Count + $script:TcpkTestOsv.Gets.Count; Lookup = $lk
                                   Reasons = ($lk.Reasons -join ' ') }
            }
            $r.Calls | Should -Be 1
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.OsvFailures | Should -Be 2
            $r.Reasons | Should -Match 'not sent after an OSV connection failure or timeout earlier in this run'
        }

        It 'stops OSV record fetches after one fails to connect' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                foreach ($i in 1..5) { Add-TcpkTestOsvAdvisory -Id ('TEST-OSV-06{0:D2}' -f $i) }
                Add-Type -AssemblyName System.Net.Http
                $sock = New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::ConnectionRefused)
                $script:TcpkTestOsv.FailGet = New-Object System.Net.Http.HttpRequestException('Connection refused (test)', $sock)
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                [pscustomobject]@{ Gets = $script:TcpkTestOsv.Gets.Count; State = (Get-TcpkCveLookupSummary -Requested $true).State }
            }
            $r.Gets | Should -Be 1
            $r.State | Should -Be 'incomplete'
        }

        It 'keeps trying OSV after an HTTP error, which is an answer from the host' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestOsv.FailPost = 'HTTP 503 Service Unavailable (test)'
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'a'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'b'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                $script:TcpkTestOsv.Posts.Count
            }
            $r | Should -Be 2
        }

        It 'sends nothing more to NVD after one connection failure, and records every skipped CPE' {
            $r = InModuleScope TCPK {
                $script:TcpkTestNvdCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdCalls++
                    throw (New-Object System.Net.WebException('Unable to connect to the remote server (test)', [System.Net.WebExceptionStatus]::ConnectFailure))
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $m = @(Get-TcpkNvdMatches -Components @(
                        @{ Name = 'libcurl.dll'; Version = '8.1.0'; File = 'libcurl.dll' },
                        @{ Name = 'zlib1.dll';   Version = '1.2.11'; File = 'zlib1.dll' },
                        @{ Name = 'sqlite3.dll'; Version = '3.40.0'; File = 'sqlite3.dll' }) -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Count = $m.Count; Calls = $script:TcpkTestNvdCalls; Lookup = $lk; Reasons = ($lk.Reasons -join ' ') }
            }
            $r.Calls | Should -Be 2 -Because 'the first request is sent once more (NvdRetry.Tests.ps1), then nothing else'
            $r.Count | Should -Be 0
            $r.Lookup.NvdQueried | Should -Be 3
            $r.Lookup.NvdFailures | Should -Be 3
            $r.Reasons | Should -Match 'not sent after an NVD connection failure or timeout earlier in this run'
        }

        It 'does not ask the KEV host again in the same run after a connection failure' {
            $r = InModuleScope TCPK {
                $script:TcpkKevCache = $null
                $script:TcpkTestKevCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestKevCalls++
                    throw (New-Object System.Net.WebException('The operation has timed out (test)', [System.Net.WebExceptionStatus]::Timeout))
                }
                Mock Add-TcpkScanSkip { }
                $null = Get-TcpkKevSet 3>$null
                $null = Get-TcpkKevSet 3>$null
                [pscustomobject]@{ Calls = $script:TcpkTestKevCalls; Failures = (Get-TcpkOsvSession).KevFailures }
            }
            $r.Calls | Should -Be 1
            $r.Failures | Should -Be 2 -Because 'the skipped read is still recorded'
        }

        It 'classifies connection failures and HTTP answers' {
            $r = InModuleScope TCPK {
                Add-Type -AssemblyName System.Net.Http
                $hostNotFound = New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::HostNotFound)
                $reset = New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::ConnectionReset)
                [pscustomobject]@{
                    Dns     = Test-TcpkConnectionFailure (New-Object System.Net.Http.HttpRequestException('Name or service not known (test)', $hostNotFound))
                    Timeout = Test-TcpkConnectionFailure (New-Object System.Threading.Tasks.TaskCanceledException('canceled (test)', (New-Object System.TimeoutException('timeout (test)'))))
                    WebDns  = Test-TcpkConnectionFailure (New-Object System.Net.WebException('x (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure))
                    Reset   = Test-TcpkConnectionFailure (New-Object System.Net.Http.HttpRequestException('reset (test)', $reset))
                    Plain   = Test-TcpkConnectionFailure (New-Object System.Management.Automation.RuntimeException('HTTP 503 (test)'))
                }
            }
            $r.Dns | Should -BeTrue
            $r.Timeout | Should -BeTrue
            $r.WebDns | Should -BeTrue
            $r.Reset | Should -BeFalse
            $r.Plain | Should -BeFalse
        }

        It 'Get-TcpkCveMatches starts a run with every host tried again' {
            $r = InModuleScope TCPK {
                Set-TcpkCveHostDown -Name 'osv' -Reason 'earlier (test)'
                $dir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-osvlive-empty-' + [guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                try {
                    Mock Invoke-RestMethod { throw 'network must not be used (test)' }
                    $null = @(Get-TcpkCveMatches -Path $dir)
                } finally { [IO.Directory]::Delete($dir, $true) }
                Get-TcpkCveHostDown -Name 'osv'
            }
            $r | Should -Be ''
        }

        It 'a record timeout after OSV answered loses that record only; later requests are still sent' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                foreach ($i in 1..3) { Add-TcpkTestOsvAdvisory -Name 'Pkg.N' -Id ('TEST-OSV-080{0}' -f $i) -Ecosystem 'NuGet' }
                Add-TcpkTestOsvAdvisory -Name 'pkg-m' -Version '3.0.0' -Id 'TEST-OSV-0804'
                # pwsh 7 shape of -TimeoutSec running out: TaskCanceledException over TimeoutException.
                $script:TcpkTestOsv.FailGetIds['TEST-OSV-0801'] = New-Object System.Threading.Tasks.TaskCanceledException(
                    'The request was canceled due to the configured HttpClient.Timeout of 20 seconds elapsing (test)',
                    (New-Object System.TimeoutException('The operation was canceled (test)')))
                $n = @(Get-TcpkOsvMatches -Components @(@{ Name = 'Pkg.N'; Version = '1.0.0' }) -Ecosystem 'NuGet' 3>$null)
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'pkg-m'; Version = '3.0.0' }) -Ecosystem 'npm' 3>$null)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{
                    NuGet = @($n | ForEach-Object { $_.Cve } | Sort-Object); Npm = @($m | ForEach-Object { $_.Cve })
                    Posts = $script:TcpkTestOsv.Posts.Count; Gets = @($script:TcpkTestOsv.Gets | Sort-Object)
                    Down = (Get-TcpkCveHostDown -Name 'osv'); Lookup = $lk; Reasons = ($lk.Reasons -join ' ')
                }
            }
            $r.Posts | Should -Be 2 -Because 'the second ecosystem is still sent'
            $r.Gets | Should -Be @('TEST-OSV-0801', 'TEST-OSV-0802', 'TEST-OSV-0803', 'TEST-OSV-0804')
            $r.NuGet | Should -Be @('TEST-OSV-0802', 'TEST-OSV-0803')
            $r.Npm | Should -Be @('TEST-OSV-0804')
            $r.Down | Should -Be '' -Because 'one slow answer from a host that answered does not mark it down'
            $r.Lookup.State | Should -Be 'incomplete' -Because 'TEST-OSV-0801 was not read'
            $r.Lookup.OsvIncomplete | Should -Be 1
            $r.Reasons | Should -Not -Match 'earlier in this run'
        }

        It 'list requests that time out before OSV answered stop further requests after three in a row' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestOsv.FailPost = New-Object System.Threading.Tasks.TaskCanceledException('canceled (test)',
                    (New-Object System.TimeoutException('timeout (test)')))
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'a'; Version = '1.0.0' }) -Ecosystem 'npm' 3>$null)
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'B.Pkg'; Version = '1.0.0' }) -Ecosystem 'NuGet' 3>$null)
                $afterTwo = Get-TcpkCveHostDown -Name 'osv'
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'c'; Version = '1.0.0' }) -Ecosystem 'PyPI' 3>$null)
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'd'; Version = '1.0.0' }) -Ecosystem 'Go' 3>$null)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Posts = $script:TcpkTestOsv.Posts.Count; AfterTwo = $afterTwo; Down = (Get-TcpkCveHostDown -Name 'osv')
                                   Reasons = ($lk.Reasons -join ' ') }
            }
            $r.AfterTwo | Should -BeNullOrEmpty -Because 'two slow requests do not prove OSV is unreachable'
            $r.Posts | Should -Be 3 -Because 'the fourth request is not sent after three timeouts in a row'
            $r.Down | Should -Match '3 requests in a row timed out before any answer'
            $r.Reasons | Should -Match 'not sent after an OSV connection failure or timeout earlier in this run'
        }

        It 'other hosts are still marked down by the first timeout before they answered' {
            $d = InModuleScope TCPK {
                $t = New-Object System.Threading.Tasks.TaskCanceledException('canceled (test)', (New-Object System.TimeoutException('timeout (test)')))
                $null = Register-TcpkCveHostFailure -Name 'nvd' -Failure $t -Reason 'timeout (test)'
                Get-TcpkCveHostDown -Name 'nvd'
            }
            $d | Should -Be 'timeout (test)'
        }

        It 'a timeout on one NVD CPE after NVD answered does not drop the CPEs after it' {
            $r = InModuleScope TCPK {
                $script:TcpkTestNvdCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdCalls++
                    if ($script:TcpkTestNvdCalls -eq 2) {
                        throw (New-Object System.Threading.Tasks.TaskCanceledException('canceled after 25 seconds (test)',
                            (New-Object System.TimeoutException('timeout (test)'))))
                    }
                    [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $c = @(1..5 | ForEach-Object { @{ Name = "test$_.dll"; Version = '1.0.0'; File = "test$_.dll"; Cpe = @('testvendor', "testprod$_") } })
                $null = @(Get-TcpkNvdMatches -Components $c -ApiKey 'test' -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvdCalls; Lookup = $lk; Reasons = ($lk.Reasons -join ' ')
                                   Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 5
            $r.Lookup.NvdQueried | Should -Be 5
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Down | Should -Be ''
            $r.Reasons | Should -Not -Match 'earlier in this run'
        }

        It 'marks a host that answered after three timeouts in a row, so a host gone dark does not stall the run' {
            $r = InModuleScope TCPK {
                $script:TcpkTestNvdCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdCalls++
                    if ($script:TcpkTestNvdCalls -ge 2) { throw (New-Object System.TimeoutException('timeout (test)')) }
                    [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $c = @(1..6 | ForEach-Object { @{ Name = "test$_.dll"; Version = '1.0.0'; File = "test$_.dll"; Cpe = @('testvendor', "testprod$_") } })
                $null = @(Get-TcpkNvdMatches -Components $c -ApiKey 'test' -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvdCalls; Lookup = $lk; Reasons = ($lk.Reasons -join ' ')
                                   Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 4 -Because 'one answer, then three timeouts; CPEs 5 and 6 are not sent'
            $r.Lookup.NvdQueried | Should -Be 6
            $r.Lookup.NvdFailures | Should -Be 5
            $r.Down | Should -Match '3 requests in a row timed out after earlier answers'
            $r.Reasons | Should -Match 'not sent after an NVD connection failure or timeout earlier in this run'
        }

        It 'an answer between timeouts starts the count again' {
            $r = InModuleScope TCPK {
                $script:TcpkTestNvdCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdCalls++
                    # answer, timeout, timeout, answer, timeout, timeout, answer
                    if ($script:TcpkTestNvdCalls -in 2, 3, 5, 6) { throw (New-Object System.TimeoutException('timeout (test)')) }
                    [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $c = @(1..7 | ForEach-Object { @{ Name = "test$_.dll"; Version = '1.0.0'; File = "test$_.dll"; Cpe = @('testvendor', "testprod$_") } })
                $null = @(Get-TcpkNvdMatches -Components $c -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvdCalls; Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures
                                   Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 7
            $r.Failures | Should -Be 4
            $r.Down | Should -Be ''
        }

        It 'an HTTP error is an answer: a timeout after it does not mark NVD down' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
            $r = InModuleScope TCPK {
                $script:TcpkTestNvdCalls = 0
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdCalls++
                    if ($script:TcpkTestNvdCalls -eq 1) {
                        throw ([Microsoft.PowerShell.Commands.HttpResponseException]::new('Response status code does not indicate success: 500 (test)',
                            [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::InternalServerError)))
                    }
                    if ($script:TcpkTestNvdCalls -eq 2) { throw (New-Object System.TimeoutException('timeout (test)')) }
                    [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $c = @(1..4 | ForEach-Object { @{ Name = "test$_.dll"; Version = '1.0.0'; File = "test$_.dll"; Cpe = @('testvendor', "testprod$_") } })
                $null = @(Get-TcpkNvdMatches -Components $c -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvdCalls; Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 4
            $r.Down | Should -Be ''
        }

        It 'classifies answers, connection failures and timeouts' {
            $r = InModuleScope TCPK {
                Add-Type -AssemblyName System.Net.Http
                $refused = New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::ConnectionRefused)
                $timedOut = New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::TimedOut)
                [pscustomobject]@{
                    Refused  = Get-TcpkConnectionFailureKind (New-Object System.Net.Http.HttpRequestException('refused (test)', $refused))
                    SockTime = Get-TcpkConnectionFailureKind (New-Object System.Net.Http.HttpRequestException('timed out (test)', $timedOut))
                    Canceled = Get-TcpkConnectionFailureKind (New-Object System.Threading.Tasks.TaskCanceledException('canceled (test)', (New-Object System.TimeoutException('timeout (test)'))))
                    WebTime  = Get-TcpkConnectionFailureKind (New-Object System.Net.WebException('timed out (test)', [System.Net.WebExceptionStatus]::Timeout))
                    WebConn  = Get-TcpkConnectionFailureKind (New-Object System.Net.WebException('connect (test)', [System.Net.WebExceptionStatus]::ConnectFailure))
                    Plain    = Get-TcpkConnectionFailureKind (New-Object System.Management.Automation.RuntimeException('HTTP 503 (test)'))
                }
            }
            $r.Refused | Should -Be 'connect'
            $r.SockTime | Should -Be 'timeout'
            $r.Canceled | Should -Be 'timeout'
            $r.WebTime | Should -Be 'timeout'
            $r.WebConn | Should -Be 'connect'
            $r.Plain | Should -Be ''
        }

        It 'an empty NVD page before totalResults is reached leaves the CPE failed and keeps what arrived' {
            $r = InModuleScope TCPK {
                # Page 1: 2 of the 4 results NVD says exist. Page 2 (startIndex=2): none.
                $page1 = @(foreach ($id in 'TEST-NVD-0001', 'TEST-NVD-0002') {
                    [pscustomobject]@{ cve = [pscustomobject]@{ id = $id
                        descriptions = @([pscustomobject]@{ lang = 'en'; value = "Synthetic test CVE $id" })
                        metrics = [pscustomobject]@{}
                        configurations = @([pscustomobject]@{ nodes = @([pscustomobject]@{ operator = 'OR'; cpeMatch = @(
                            [pscustomobject]@{ vulnerable = $true; criteria = 'cpe:2.3:a:testvendor:testprod:*:*:*:*:*:*:*:*'
                                               versionStartIncluding = '1.0.0'; versionEndExcluding = '1.0.9' }) }) }) } }
                })
                $script:TcpkTestNvdPage1 = [pscustomobject]@{ totalResults = 4; vulnerabilities = $page1 }
                $script:TcpkTestNvdUris = New-Object 'System.Collections.Generic.List[string]'
                Mock Invoke-RestMethod {
                    $script:TcpkTestNvdUris.Add("$Uri")
                    if ("$Uri" -match 'startIndex=') { return [pscustomobject]@{ totalResults = 4; vulnerabilities = @() } }
                    $script:TcpkTestNvdPage1
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'test.dll'; Version = '1.0.5'; File = 'test.dll'; Cpe = @('testvendor', 'testprod') }) -ApiKey 'test' -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve }); Uris = $script:TcpkTestNvdUris.ToArray(); Lookup = $lk
                                   Gaps = (Format-TcpkCveLookupGaps -Summary $lk); Reasons = ($lk.Reasons -join ' ') }
            }
            $r.Uris.Count | Should -Be 2
            $r.Uris[1] | Should -Match 'startIndex=2'
            $r.Ids | Should -Be @('TEST-NVD-0001', 'TEST-NVD-0002')
            $r.Lookup.State | Should -Be 'incomplete' -Because 'NVD said 4 results exist and 2 were read'
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Gaps | Should -Match 'NVD: 1 of 1 CPE query'
            $r.Reasons | Should -Match 'only 2 of the NVD results were read \(NVD returned an empty page at startIndex 2 of 4\)'
        }
    }

    Describe 'j) one slow querybatch request loses only its own components' {

        BeforeEach {
            # 179 components, as in the scan that lost every one of them to a single timeout.
            # Advisories on one component in the first request, one in the second and one in the last.
            InModuleScope TCPK {
                $script:TcpkTestBig = @(1..179 | ForEach-Object { @{ Name = ('Demo.Pkg{0:D4}' -f $_); Version = '1.0.0'; File = 'app.deps.json' } })
                Add-TcpkTestOsvAdvisory -Name 'Demo.Pkg0001' -Id 'TEST-OSV-0901' -Ecosystem 'NuGet'
                Add-TcpkTestOsvAdvisory -Name 'Demo.Pkg0075' -Id 'TEST-OSV-0902' -Ecosystem 'NuGet'
                Add-TcpkTestOsvAdvisory -Name 'Demo.Pkg0179' -Id 'TEST-OSV-0903' -Ecosystem 'NuGet'
            }
        }

        It 'the first request timing out before any answer: the other three are sent and answered live' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                # A good run first, so every component has a saved list.
                $null = @(Get-TcpkOsvMatches -Components $script:TcpkTestBig -Ecosystem 'NuGet')
                Reset-TcpkOsvSession
                $f = $script:TcpkTestOsv
                $f.FailPostAt[$f.Posts.Count + 1] = New-Object System.Threading.Tasks.TaskCanceledException('canceled (test)',
                    (New-Object System.TimeoutException('The request was canceled due to the configured HttpClient.Timeout of 20 seconds elapsing (test)')))
                $before = $f.Posts.Count
                $w = $null
                $m = @(Get-TcpkOsvMatches -Components $script:TcpkTestBig -Ecosystem 'NuGet' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Sent = ($f.Posts.Count - $before); Ids = @($m | ForEach-Object { $_.Cve } | Sort-Object)
                                   Lookup = $lk; Down = (Get-TcpkCveHostDown -Name 'osv'); Warn = (@($w) -join ' ') }
            }
            $r.Sent | Should -Be 4 -Because 'one slow request must not keep the others from being sent'
            $r.Down | Should -BeNullOrEmpty
            $r.Ids | Should -Be @('TEST-OSV-0901', 'TEST-OSV-0902', 'TEST-OSV-0903')
            $r.Lookup.OsvStaleServed | Should -Be 50 -Because 'only the 50 components of the slow request come from the saved list'
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Warn | Should -Match 'The 50 component\(s\) in request 1 of 4 were not answered live'
            $r.Warn | Should -Match '50 NuGet component\(s\) answered from the saved list'
        }

        It 'a request in the middle timing out after answers: only its 50 come from the saved list' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $null = @(Get-TcpkOsvMatches -Components $script:TcpkTestBig -Ecosystem 'NuGet')
                Reset-TcpkOsvSession
                $f = $script:TcpkTestOsv
                $f.FailPostAt[$f.Posts.Count + 2] = New-Object System.TimeoutException('timeout (test)')
                # A new advisory published after the saved lists: the live requests must see it.
                Add-TcpkTestOsvAdvisory -Name 'Demo.Pkg0179' -Id 'TEST-OSV-0904' -Ecosystem 'NuGet'
                $m = @(Get-TcpkOsvMatches -Components $script:TcpkTestBig -Ecosystem 'NuGet' 3>$null)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve } | Sort-Object); Lookup = $lk; Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Ids | Should -Be @('TEST-OSV-0901', 'TEST-OSV-0902', 'TEST-OSV-0903', 'TEST-OSV-0904')
            $r.Lookup.OsvStaleServed | Should -Be 50
            $r.Down | Should -BeNullOrEmpty
        }

        It 'a network that drops every request: three requests, then the rest are not sent' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestOsv.FailPost = New-Object System.TimeoutException('timeout (test)')
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components $script:TcpkTestBig -Ecosystem 'NuGet' -WarningVariable w -WarningAction SilentlyContinue)
                [pscustomobject]@{ Posts = $script:TcpkTestOsv.Posts.Count; Warn = (@($w) -join ' '); Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Posts | Should -Be 3
            $r.Down | Should -Match '3 requests in a row timed out before any answer'
            $r.Warn | Should -Match '29 NuGet component\(s\) were not sent'
        }
    }

    Describe 'h) cache location and file handling' {

        It 'writes the cache under the work dir and nothing under %LOCALAPPDATA%' {
            $r = InModuleScope TCPK -Parameters @{ root = $script:root; lad = $script:lad } {
                param($root, $lad)
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0701'
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm')
                $vdb = Join-Path $root 'vulndb'
                [pscustomobject]@{
                    Lad      = @(Get-ChildItem -LiteralPath $lad -Recurse -Force -ErrorAction SilentlyContinue).Count
                    Path     = Get-TcpkOsvCachePath
                    Expected = Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'osv-cache.json'
                    Files    = @(Get-ChildItem -LiteralPath $vdb -Force | ForEach-Object { $_.Name })
                    Json     = (Get-Content -LiteralPath (Join-Path $vdb 'osv-cache.json') -Raw | ConvertFrom-Json)
                }
            }
            $r.Lad | Should -Be 0 -Because '%LOCALAPPDATA% is outside the tool folder'
            $r.Path | Should -Be $r.Expected
            $r.Files | Should -Be @('osv-cache.json') -Because 'the temp file of the atomic write is gone'
            "$($r.Json.schema)" | Should -Be '3'
            $r.Json.details.'TEST-OSV-0701'.record.id | Should -Be 'TEST-OSV-0701'
            "$($r.Json.details.'TEST-OSV-0701'.modified)" | Should -Not -BeNullOrEmpty
            @($r.Json.lists.'npm|demo-pkg|1.0.0'.vulns)[0].id | Should -Be 'TEST-OSV-0701'
        }

        It 'treats a broken cache file as empty and rewrites it' {
            $r = InModuleScope TCPK -Parameters @{ root = $script:root } {
                param($root)
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $p = Get-TcpkOsvCachePath
                [IO.File]::WriteAllText($p, '{ not json', (New-Object System.Text.UTF8Encoding($false)))
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0702'
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm')
                [pscustomobject]@{ Count = $m.Count; Back = (Get-TcpkOsvCache) }
            }
            $r.Count | Should -Be 1
            $r.Back.Details.ContainsKey('TEST-OSV-0702') | Should -BeTrue
        }

        It 'drops entries of the old per-component match cache on load' -ForEach @(
            @{ Name = 'schema 2'; Schema = 2 }
            @{ Name = 'no schema'; Schema = $null }
        ) {
            $r = InModuleScope TCPK -Parameters @{ schema = $Schema } {
                param($schema)
                $entry = [ordered]@{ fetchedUtc = [DateTimeOffset]::UtcNow.ToString('o'); matches = @() }
                if ($null -ne $schema) { $entry['schema'] = $schema }
                $json = [pscustomobject]@{ 'npm|demo-pkg|1.0.0' = [pscustomobject]$entry } | ConvertTo-Json -Depth 8
                [IO.File]::WriteAllText((Get-TcpkOsvCachePath), $json, (New-Object System.Text.UTF8Encoding($false)))
                Get-TcpkOsvCache
            }
            $r.Details.Count | Should -Be 0
            $r.Lists.Count | Should -Be 0
        }
    }

    Describe 'i) -RefreshCve' {

        It 'fetches every advisory record again and still writes the cache' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestOsvFake -Method $Method -Uri $Uri -Body $Body }
                $c = @(@{ Name = 'demo-pkg'; Version = '1.0.0' })
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0801'
                Add-TcpkTestOsvAdvisory -Id 'TEST-OSV-0802'
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $f = $script:TcpkTestOsv
                $before = $f.Gets.Count
                $stamp1 = (ConvertTo-TcpkUtcDate (Get-TcpkOsvCache).Details['TEST-OSV-0801'].fetchedUtc).UtcTicks
                Start-Sleep -Milliseconds 20
                Reset-TcpkOsvSession
                $m = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm' -RefreshCve)
                $stamp2 = (ConvertTo-TcpkUtcDate (Get-TcpkOsvCache).Details['TEST-OSV-0801'].fetchedUtc).UtcTicks
                $null = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm' -NoCache)
                [pscustomobject]@{ Refetched = @($f.Gets | Select-Object -Skip $before); Count = $m.Count
                                   Cached = (Get-TcpkCveLookupSummary -Requested $true).OsvCached; Rewritten = ($stamp2 -gt $stamp1) }
            }
            @($r.Refetched | Select-Object -First 2 | Sort-Object) | Should -Be @('TEST-OSV-0801', 'TEST-OSV-0802')
            $r.Refetched.Count | Should -Be 4 -Because '-NoCache is an alias of -RefreshCve'
            $r.Count | Should -Be 2
            $r.Cached | Should -Be 0
            $r.Rewritten | Should -BeTrue
        }

        It 'Get-TcpkCveMatches -RefreshCve passes the switch to every OSV call' {
            $dir = New-TcpkTestDir 'refresh'
            [IO.File]::WriteAllText((Join-Path $dir 'package.json'), '{"dependencies":{"demo-pkg":"1.0.0"}}', [Text.Encoding]::ASCII)
            [IO.File]::WriteAllText((Join-Path $dir 'packages.config'), '<packages><package id="Demo.Package" version="2.0.0" /></packages>', [Text.Encoding]::ASCII)
            $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
                param($dir)
                $script:TcpkTestRefresh = New-Object 'System.Collections.Generic.List[string]'
                Mock Get-TcpkOsvMatches { $script:TcpkTestRefresh.Add("$Ecosystem=$([bool]$RefreshCve)"); @() }
                Mock Get-TcpkNvdMatches { @() }
                Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
                $null = @(Get-TcpkCveMatches -Path $dir -RefreshCve)
                $with = @($script:TcpkTestRefresh)
                $script:TcpkTestRefresh.Clear()
                $null = @(Get-TcpkCveMatches -Path $dir)
                [pscustomobject]@{ With = $with; Without = @($script:TcpkTestRefresh) }
            }
            ($r.With | Sort-Object) | Should -Be @('npm=True', 'NuGet=True')
            ($r.Without | Sort-Object) | Should -Be @('npm=False', 'NuGet=False')
        }
    }
}
