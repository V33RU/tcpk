#requires -Version 5.1
# Pester 5: CVE component identification and OSV result mapping.
#   a) .exe / .node names map like .dll       e) deps.json 'runtimepack.' prefix stripped
#   b) PHP binaries map to php:php             f) OSV fixed version per package and range
#   c) split brotli libraries map to brotli    g) CVE id from summary/details for KEV and dedup
#   d) Node: node.exe, libnode, Electron lead  h) collector File carried through
#   plus: order-independent dedup (band, ids, KEV, higher fix kept), per-ecosystem version order,
#   unsorted range events, .node addons, and the KEV / runtime-read failure paths.
#   i) one advisory shared by several components, and cache entries from an older mapper.
#
# Offline. NVD, OSV and KEV are mocked. Advisory fixtures are trimmed copies of records saved
# on 2026-12-02 (osv.dev GHSA-p3jp-9v83-76w9, GHSA-cvvh-rhrc-wg4q, GHSA-jr5w-w6x2-84p9,
# GHSA-6q48-6c7w-9gw2, PYSEC-2026-4320; NVD CVE-2026-109618, CVE-2026-109619, CVE-2026-111497;
# KEV catalog 2026.11.30). Shipped versions come from the same records or the diagnosis fixtures.
#
# Version reads: FileVersionInfo returns nothing for a native PE on Linux, so php.exe and node.exe
# are managed stub assemblies built with AssemblyFileVersion, named
# like the native file. FileVersionInfo reads that metadata on Linux and the Win32 resource on Windows.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    . (Join-Path $PSScriptRoot 'VersionStub.ps1')
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cveinv-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    # Managed stub that reports $Version as its FileVersion (and $Product as its ProductName when
    # given), saved under the native file's name.
    function New-TcpkVersionStub([string]$Dir, [string]$FileName, [string]$Version, [string]$Product = '') {
        $ns = 'TcpkStub' + [guid]::NewGuid().ToString('N')
        $prod = ''
        if ($Product) { $prod = "[assembly: System.Reflection.AssemblyProduct(""$Product"")]" }
        $src = "[assembly: System.Reflection.AssemblyFileVersion(""$Version"")] $prod namespace $ns { public class S { } }"
        $tmp = Join-Path $script:work ($ns + '.dll')
        Write-TcpkVersionStub -Source $src -Path $tmp -Version $Version
        Move-Item -LiteralPath $tmp -Destination (Join-Path $Dir $FileName) -Force
    }

    # A PyPI component the collector finds: <name>-<ver>.dist-info/METADATA.
    function New-TcpkPyPiDir([string]$Name, [string]$Pkg, [string]$Ver) {
        $d = New-TcpkTestDir $Name
        $di = Join-Path $d "$Pkg-$Ver.dist-info"
        New-Item -ItemType Directory -Path $di -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $di 'METADATA'), "Metadata-Version: 2.1`nName: $Pkg`nVersion: $Ver`n", [Text.Encoding]::ASCII)
        $d
    }

    $script:fx = @{}
    $script:fx.p3jp = @'
{"id":"GHSA-p3jp-9v83-76w9",
 "summary":"Microsoft Security Advisory CVE-2026-111497 - .NET Brotli Decoder Out-of-bounds Write Vulnerability",
 "details":"### External Links\n\n[CVE-2026-111497](https://www.cve.org/CVERecord?id=CVE-2026-111497)",
 "database_specific":{"severity":"HIGH"},
 "references":[{"type":"WEB","url":"https://github.com/dotnet/runtime/security/advisories/GHSA-p3jp-9v83-76w9"}],
 "affected":[
  {"package":{"name":"Microsoft.DotNet.ILCompiler","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"8.0.0"},{"fixed":"8.0.33"}]}]},
  {"package":{"name":"Microsoft.NETCore.App.Runtime.win-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"8.0.0"},{"fixed":"8.0.33"}]}]},
  {"package":{"name":"Microsoft.DotNet.ILCompiler","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"9.0.0"},{"fixed":"9.0.22"}]}]},
  {"package":{"name":"Microsoft.NETCore.App.Runtime.win-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"9.0.0"},{"fixed":"9.0.22"}]}]},
  {"package":{"name":"Microsoft.NETCore.App.Runtime.win-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"},{"fixed":"10.0.14"}]}]},
  {"package":{"name":"Microsoft.NETCore.App.Runtime.win-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"11.0.0-preview.1"},{"fixed":"11.0.0-rc.3.26522.148"}]}]}
 ]}
'@ | ConvertFrom-Json

    # The record spells the package 'NetCore'; deps.json spells it 'NETCore'.
    $script:fx.cvvh = @'
{"id":"GHSA-cvvh-rhrc-wg4q",
 "aliases":["BIT-dotnet-2026-47302","BIT-dotnet-sdk-2026-47302","CVE-2026-47302"],
 "affected":[
  {"package":{"name":"System.Security.Cryptography.Xml","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"},{"fixed":"10.0.10"}]}]},
  {"package":{"name":"Microsoft.NetCore.App.Runtime.linux-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"},{"fixed":"10.0.10"}]}]},
  {"package":{"name":"Microsoft.NetCore.App.Runtime.linux-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"9.0.0"},{"fixed":"9.0.18"}]}]},
  {"package":{"name":"Microsoft.NetCore.App.Runtime.linux-x64","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"8.0.0"},{"fixed":"8.0.29"}]}]}
 ]}
'@ | ConvertFrom-Json

    $script:fx.jr5w = @'
{"id":"GHSA-jr5w-w6x2-84p9",
 "summary":"Electron: Mitigation for compromised eMudhra intermediate certificates",
 "aliases":["CVE-2026-115570"],
 "details":"Other software has shipped the same mitigation, including Go (CVE-2026-111943) and Firefox (CVE-2026-113470).",
 "database_specific":{"severity":"HIGH"},
 "affected":[
  {"package":{"name":"electron","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"45.0.0-alpha.1"},{"fixed":"45.0.0-beta.6"}]}]},
  {"package":{"name":"electron","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"44.0.0-alpha.1"},{"fixed":"44.9.1"}]}]},
  {"package":{"name":"electron","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"43.0.0-alpha.1"},{"fixed":"43.8.1"}]}]},
  {"package":{"name":"electron","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"42.11.16"}]}]}
 ]}
'@ | ConvertFrom-Json

    $script:fx.ghsa6q48 = @'
{"id":"GHSA-6q48-6c7w-9gw2","aliases":["PYSEC-2026-4320"],
 "summary":"certifi bundles emSign root CAs with compromised intermediate CA keys",
 "database_specific":{"severity":"CRITICAL"},
 "affected":[{"package":{"name":"certifi","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2019.03.09"},{"fixed":"2026.10.18"}]}]}]}
'@ | ConvertFrom-Json
    $script:fx.pysec4320 = @'
{"id":"PYSEC-2026-4320","aliases":["GHSA-6q48-6c7w-9gw2"],
 "summary":"certifi bundles emSign root CAs with compromised intermediate CA keys",
 "affected":[{"package":{"name":"certifi","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2019.03.09"},{"fixed":"2026.10.18"}]}]}]}
'@ | ConvertFrom-Json

    # NVD cpeName responses, trimmed to the php:php / nodejs:node.js nodes of each CVE.
    $script:fx.nvdPhp = @'
{"vulnerabilities":[
 {"cve":{"id":"CVE-2026-109618","descriptions":[{"lang":"en","value":"PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"7.3.0","versionEndExcluding":"8.2.35"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.3.0","versionEndExcluding":"8.3.36"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.4.0","versionEndExcluding":"8.4.27"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.5.0","versionEndExcluding":"8.5.12"}]}]}]}},
 {"cve":{"id":"CVE-2026-109619","descriptions":[{"lang":"en","value":"PHP has various global state that temporarily points into request memory."}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"5.4.0","versionEndExcluding":"8.2.35"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.3.0","versionEndExcluding":"8.3.36"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.4.0","versionEndExcluding":"8.4.27"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.5.0","versionEndExcluding":"8.5.12"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvdNode = @'
{"vulnerabilities":[
 {"cve":{"id":"CVE-2026-111497","descriptions":[{"lang":"en","value":"A buffer overflow vulnerability in the Brotli decoder (c/dec/decode.c)"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*","versionEndExcluding":"22.23.4"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*","versionStartIncluding":"23.0.0","versionEndExcluding":"24.22.1"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*","versionStartIncluding":"25.0.0","versionEndExcluding":"26.12.1"}]}]}]}}]}
'@ | ConvertFrom-Json

    $script:kevIds = @('CVE-2026-109618', 'CVE-2026-109619', 'CVE-2026-111497')

    # Mock bodies run in module scope; hand them the fixtures through module variables.
    & (Get-Module TCPK) { param($fx, $kev) $script:TcpkTestFx = $fx; $script:TcpkTestKev = $kev } $script:fx $script:kevIds
}

AfterAll {
    & (Get-Module TCPK) { Remove-Variable -Name TcpkTestFx, TcpkTestKev, TcpkTestUris, TcpkTestOsvNames, TcpkTestRecs, TcpkTestNvdComps, TcpkTestSkips, TcpkTestPosts -Scope Script -ErrorAction SilentlyContinue }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch { Write-Warning "could not remove $($script:work): $($_.Exception.Message)" }
    }
}

Describe 'a) .exe and .node names map like .dll' {
    It 'maps curl.exe, sqlite3.exe, openssl.exe and zlib.node (were NULL)' {
        InModuleScope TCPK {
            (Get-TcpkNvdCpe 'curl.exe') -join ':'    | Should -Be 'haxx:curl'
            (Get-TcpkNvdCpe 'sqlite3.exe') -join ':' | Should -Be 'sqlite:sqlite'
            (Get-TcpkNvdCpe 'openssl.exe') -join ':' | Should -Be 'openssl:openssl'
            (Get-TcpkNvdCpe 'zlib.node') -join ':'   | Should -Be 'zlib:zlib'
        }
    }
    It 'still leaves an unknown exe unmapped' {
        InModuleScope TCPK { Get-TcpkNvdCpe 'MyApp.exe' | Should -BeNullOrEmpty }
    }
    It 'does not send the FileVersion of a .node addon to NVD as the library version' {
        # 5.1.6 is a placeholder addon version. The addon carries no zlib banner.
        $dir = New-TcpkTestDir 'addon-filever'
        New-TcpkVersionStub -Dir $dir -FileName 'zlib.node' -Version '5.1.6'
        $comps = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestNvdComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { param($Components) foreach ($c in $Components) { $script:TcpkTestNvdComps.Add("$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            @($script:TcpkTestNvdComps)
        }
        @($comps | Where-Object { $_ -match '^zlib' }).Count | Should -Be 0
    }
    It 'still reads the library version of a .node addon from its banner' {
        $dir = New-TcpkTestDir 'addon-banner'
        [IO.File]::WriteAllText((Join-Path $dir 'zlib.node'), ('pad ' * 20) + ' deflate 1.2.11 Copyright 1995-2017 ' + ('pad ' * 20), [Text.Encoding]::ASCII)
        $comps = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestNvdComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { param($Components) foreach ($c in $Components) { $script:TcpkTestNvdComps.Add("$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            @($script:TcpkTestNvdComps)
        }
        $comps | Should -Contain 'zlib.node|1.2.11'
    }
}

Describe 'b) PHP binaries map to php:php' {
    It 'maps <_>' -ForEach @('php.exe', 'php-cgi.exe', 'php-win.exe', 'php5ts.dll', 'php7ts.dll', 'php8ts.dll',
                             'php7.dll', 'php8.dll', 'php7apache2_4.dll', 'php8apache2_4.dll') {
        InModuleScope TCPK -Parameters @{ n = $_ } { param($n) (Get-TcpkNvdCpe $n) -join ':' | Should -Be 'php:php' }
    }
    It 'does not map PHP extension DLLs (their FileVersion is not a PHP release)' {
        InModuleScope TCPK { Get-TcpkNvdCpe 'php_curl.dll' | Should -BeNullOrEmpty }
    }
    It 'php.exe 8.3.10 is queried as php:php and flagged for CVE-2026-109618 / 109619 with KEV' {
        $dir = New-TcpkTestDir 'php83'
        # ProductName 'PHP' as php-src win32/build/template.rc sets it.
        New-TcpkVersionStub -Dir $dir -FileName 'php.exe' -Version '8.3.10' -Product 'PHP'
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Start-Sleep { }
            Mock Invoke-RestMethod { $script:TcpkTestUris.Add("$Uri"); $script:TcpkTestFx.nvdPhp }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            [pscustomobject]@{ Matches = @(Get-TcpkCveMatches -Path $dir); Uris = @($script:TcpkTestUris) }
        }
        ($r.Uris -join ' ') | Should -Match 'php%3Aphp%3A8\.3\.10'
        $m = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2026-109618' })
        $m.Count | Should -Be 1
        $m[0].FixedVersion | Should -Be '8.3.36'
        $m[0].Confidence   | Should -Be 'Confirmed'
        $m[0].Kev          | Should -BeTrue
        $m[0].File         | Should -Be 'php.exe'
        $m[0].Summary      | Should -Match 'FileVersion of php\.exe'
        @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2026-109619' }).Count | Should -Be 1
    }
}

Describe 'c) split brotli libraries map to google:brotli' {
    It 'maps <_>' -ForEach @('brotlicommon.dll', 'brotlidec.dll', 'brotlienc.dll',
                             'libbrotlicommon.dll', 'libbrotlidec.dll', 'libbrotlienc.dll') {
        InModuleScope TCPK -Parameters @{ n = $_ } { param($n) (Get-TcpkNvdCpe $n) -join ':' | Should -Be 'google:brotli' }
    }
}

Describe 'd) Node.js' {
    It 'maps node.exe and libnode.dll to nodejs:node.js' {
        InModuleScope TCPK {
            (Get-TcpkNvdCpe 'node.exe') -join ':'    | Should -Be 'nodejs:node.js'
            (Get-TcpkNvdCpe 'libnode.dll') -join ':' | Should -Be 'nodejs:node.js'
        }
    }
    It 'maps node.exe but not <_> (host-embedded Node or an addon, version source unverified)' -ForEach @(
        'node.dll', 'node_x64.dll', 'node-x64.dll', 'node64.dll', 'node32.dll', 'node-12.dll', 'node.node') {
        InModuleScope TCPK -Parameters @{ n = $_ } {
            param($n)
            (Get-TcpkNvdCpe 'node.exe') -join ':' | Should -Be 'nodejs:node.js'
            Get-TcpkNvdCpe $n | Should -BeNullOrEmpty
        }
    }
    It 'standalone node.exe 22.14.0 is a Confirmed NVD match (FileVersion)' {
        $dir = New-TcpkTestDir 'node22'
        # ProductName 'Node.js' as nodejs/node src/res/node.rc sets it.
        New-TcpkVersionStub -Dir $dir -FileName 'node.exe' -Version '22.14.0' -Product 'Node.js'
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            Mock Start-Sleep { }
            Mock Invoke-RestMethod { $script:TcpkTestFx.nvdNode }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Cve -eq 'CVE-2026-111497' })
        $m.Count | Should -Be 1
        $m[0].Package      | Should -Be 'node.js'
        $m[0].FixedVersion | Should -Be '22.23.4'
        $m[0].Confidence   | Should -Be 'Confirmed'
    }
    It 'sends nothing for a <File> whose ProductName is "<Product>"' -ForEach @(
        @{ File = 'node.exe'; Version = '1.1.1'; Product = 'Some Launcher' }
        @{ File = 'node.exe'; Version = '1.1.1'; Product = '' }
        @{ File = 'php.exe';  Version = '2.0.3'; Product = 'Other Tool' }
    ) {
        # Placeholder versions and names: a launcher or shim named like the runtime. Its own
        # FileVersion would fall inside the node.js ranges that open at 0.
        $dir = New-TcpkTestDir ('prodname-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-TcpkVersionStub -Dir $dir -FileName $File -Version $Version -Product $Product
        $comps = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestNvdComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { param($Components) foreach ($c in $Components) { $script:TcpkTestNvdComps.Add("$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            @($script:TcpkTestNvdComps)
        }
        @($comps).Count | Should -Be 0
    }
    It 'gates the FileVersion on ProductName for the node.js and php CPEs only' {
        InModuleScope TCPK {
            Test-TcpkNvdFileProduct -CpeProduct 'node.js' -ProductName 'Node.js' | Should -BeTrue
            Test-TcpkNvdFileProduct -CpeProduct 'php' -ProductName 'PHP' | Should -BeTrue
            Test-TcpkNvdFileProduct -CpeProduct 'node.js' -ProductName '' | Should -BeFalse
            Test-TcpkNvdFileProduct -CpeProduct 'php' -ProductName 'PHP Tools' | Should -BeFalse
            Test-TcpkNvdFileProduct -CpeProduct 'openssl' -ProductName '' | Should -BeTrue
        }
    }
    It "Electron's embedded Node 24.21.0 reaches NVD and comes back as an Inferred lead with KEV" {
        $dir = New-TcpkTestDir 'electron44'
        [IO.File]::WriteAllText((Join-Path $dir 'chrome_100_percent.pak'), 'pak', [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $dir 'MyApp.exe'), ('MZ pad ' * 20) + 'Electron/44.7.0' + (' pad' * 20) + 'node.js/v24.21.0' + (' pad' * 20), [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Start-Sleep { }
            Mock Invoke-RestMethod { $script:TcpkTestUris.Add("$Uri"); $script:TcpkTestFx.nvdNode }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            [pscustomobject]@{ Matches = @(Get-TcpkCveMatches -Path $dir); Uris = @($script:TcpkTestUris) }
        }
        ($r.Uris -join ' ') | Should -Match 'nodejs%3Anode\.js%3A24\.21\.0'
        $m = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2026-111497' })
        $m.Count | Should -Be 1
        $m[0].ShippedVersion | Should -Be '24.21.0'
        $m[0].FixedVersion   | Should -Be '24.22.1'
        $m[0].Confidence     | Should -Be 'Inferred'
        $m[0].Summary        | Should -Match 'backported'
        $m[0].Summary        | Should -Match 'Electron 44\.7\.0 executable MyApp\.exe'
        $m[0].Title          | Should -Match '\(in Electron\)'
        $m[0].File           | Should -Be 'MyApp.exe'
        $m[0].Kev            | Should -BeTrue
    }
    It 'a Node marker with only a Chrome/ marker (no Electron/) is a lead worded without Electron' {
        $dir = New-TcpkTestDir 'chromium-node'
        [IO.File]::WriteAllText((Join-Path $dir 'chrome_100_percent.pak'), 'pak', [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $dir 'Host.exe'), ('MZ pad ' * 20) + 'Chrome/120.0.1.2' + (' pad' * 20) + 'node.js/v24.21.0' + (' pad' * 20), [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            Mock Start-Sleep { }
            Mock Invoke-RestMethod { $script:TcpkTestFx.nvdNode }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Cve -eq 'CVE-2026-111497' })
        $m.Count | Should -Be 1
        $m[0].Confidence | Should -Be 'Inferred'
        $m[0].Title      | Should -Not -Match 'Electron'
        $m[0].Title      | Should -Match '\(embedded\)'
        $m[0].Summary    | Should -Match 'no Electron marker found'
    }
}

Describe 'e) deps.json runtime packs are queried without the runtimepack. prefix' {
    It 'sends Microsoft.NETCore / AspNetCore / WindowsDesktop runtime packs to OSV under their NuGet ids' {
        $dir = New-TcpkTestDir 'selfcontained'
        # The NETCore key shape is the one in a shipped pwsh.deps.json. The AspNetCore and
        # WindowsDesktop keys assume the same 'runtimepack.<id>/<ver>' shape (UNVERIFIED, not seen yet).
        $deps = '{"libraries":{' +
            '"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack","serviceable":false,"sha512":""},' +
            '"runtimepack.Microsoft.AspNetCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack","serviceable":false,"sha512":""},' +
            '"runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64/8.0.27":{"type":"runtimepack","serviceable":false,"sha512":""}}}'
        [IO.File]::WriteAllText((Join-Path $dir 'app.deps.json'), $deps, [Text.Encoding]::ASCII)
        $names = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            $script:TcpkTestOsvNames = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkOsvMatches { param($Components, $Ecosystem) foreach ($c in $Components) { $script:TcpkTestOsvNames.Add("$Ecosystem|$($c.Name)") }; @() }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            @($script:TcpkTestOsvNames)
        }
        $names | Should -Contain 'NuGet|Microsoft.NETCore.App.Runtime.win-x64'
        $names | Should -Contain 'NuGet|Microsoft.AspNetCore.App.Runtime.win-x64'
        $names | Should -Contain 'NuGet|Microsoft.WindowsDesktop.App.Runtime.win-x64'
        @($names | Where-Object { $_ -match '\|runtimepack\.' }).Count | Should -Be 0
    }
}

Describe 'f) OSV fixed version comes from the matched package and range' {
    It 'GHSA-p3jp: <Ver> -> <Fix>' -ForEach @(
        @{ Ver = '8.0.27';  Fix = '8.0.33' }
        @{ Ver = '9.0.9';   Fix = '9.0.22' }
        @{ Ver = '10.0.9';  Fix = '10.0.14' }
        @{ Ver = '11.0.0-preview.1.26104.118'; Fix = '11.0.0-rc.3.26522.148' }
    ) {
        $m = InModuleScope TCPK -Parameters @{ v = $Ver } {
            param($v) ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.p3jp -Package 'Microsoft.NETCore.App.Runtime.win-x64' -ShippedVersion $v -Ecosystem 'NuGet'
        }
        $m.FixedVersion | Should -Be $Fix
    }
    It 'GHSA-cvvh: runtime 8.0.27 gets 8.0.29 (not 10.0.10), matching NetCore vs NETCore case-insensitively' {
        $m = InModuleScope TCPK {
            ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.cvvh -Package 'Microsoft.NETCore.App.Runtime.linux-x64' -ShippedVersion '8.0.27' -Ecosystem 'NuGet'
        }
        $m.FixedVersion | Should -Be '8.0.29'
        $m.Cve          | Should -Be 'CVE-2026-47302'
    }
    It 'GHSA-jr5w: electron <Ver> -> <Fix>' -ForEach @(
        @{ Ver = '44.7.0';         Fix = '44.9.1' }
        @{ Ver = '42.11.0';        Fix = '42.11.16' }
        @{ Ver = '45.0.0-alpha.1'; Fix = '45.0.0-beta.6' }
    ) {
        $m = InModuleScope TCPK -Parameters @{ v = $Ver } {
            param($v) ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.jr5w -Package 'electron' -ShippedVersion $v -Ecosystem 'npm'
        }
        $m.FixedVersion | Should -Be $Fix
    }
    It 'does not borrow a fix when the shipped version is outside every range for the package' {
        # 43.8.1 is the fix of the 43 line and below the 44 line's start.
        $m = InModuleScope TCPK {
            ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.jr5w -Package 'electron' -ShippedVersion '43.8.1' -Ecosystem 'npm'
        }
        $m.FixedVersion | Should -BeNullOrEmpty
        $m.Summary      | Should -Match 'no fixed version'
    }
    It 'orders pre-releases below the release and compares long numeric parts without overflow' {
        InModuleScope TCPK {
            Compare-TcpkOsvVersion -A '44.0.0' -B '44.0.0-alpha.1' | Should -Be 1
            Compare-TcpkOsvVersion -A '11.0.0-preview.1' -B '11.0.0-rc.3.26522.148' | Should -Be -1
            Compare-TcpkOsvVersion -A 'v0.0.0-20260101000000' -B '0.0.0-20251231235959' | Should -Be 1
            Compare-TcpkOsvVersion -A '2019.03.09' -B '2019.3.9' | Should -Be 0
            Compare-TcpkOsvVersion -A 'abc123' -B '1.0.0' | Should -BeNullOrEmpty
        }
    }
    It '<A> vs <B> [<Eco>] is <Want>' -ForEach @(
        @{ A = '1.0.dev1';       B = '1.0a1';       Eco = 'PyPI';  Want = -1 }
        @{ A = '1.0rc1';         B = '1.0';         Eco = 'PyPI';  Want = -1 }
        @{ A = '1.0.post1';      B = '1.0';         Eco = 'PyPI';  Want = 1 }
        @{ A = '1.0-1';          B = '1.0';         Eco = 'PyPI';  Want = 1 }
        @{ A = '1.0a1.dev1';     B = '1.0a1';       Eco = 'PyPI';  Want = -1 }
        @{ A = '1!2.0';          B = '3.0';         Eco = 'PyPI';  Want = 1 }
        @{ A = '1.0.0-1';        B = '1.0.0';       Eco = 'Maven'; Want = 1 }
        @{ A = '1.0.0-SNAPSHOT'; B = '1.0.0';       Eco = 'Maven'; Want = -1 }
        @{ A = '1.0.0-M1';       B = '1.0.0-RC1';   Eco = 'Maven'; Want = -1 }
        @{ A = '1.0.0-sp1';      B = '1.0.0';       Eco = 'Maven'; Want = 1 }
        @{ A = '1.0.0.Final';    B = '1.0.0';       Eco = 'Maven'; Want = 0 }
        # SemVer 2.0 section 11: every pre-release sorts below its release, whatever the word.
        @{ A = '2.0.0-sp.1';      B = '2.0.0';      Eco = 'npm';   Want = -1 }
        @{ A = '2.0.0-post.1';    B = '2.0.0';      Eco = 'NuGet'; Want = -1 }
        @{ A = '1.0.0-spike';     B = '1.0.0';      Eco = 'NuGet'; Want = -1 }
        @{ A = '1.0.0-special.1'; B = '1.0.0';      Eco = '';      Want = -1 }
        # final / ga / release equal the release in Maven only.
        @{ A = '1.0.0-release';   B = '1.0.0';      Eco = 'npm';   Want = -1 }
        @{ A = '1.0.0-final';     B = '1.0.0';      Eco = 'NuGet'; Want = -1 }
        @{ A = '1.0.0-RELEASE';   B = '1.0.0';      Eco = 'Maven'; Want = 0 }
        @{ A = '1.0.0.GA';        B = '1.0.0.Final'; Eco = 'Maven'; Want = 0 }
    ) {
        InModuleScope TCPK -Parameters @{ a = $A; b = $B; e = $Eco } {
            param($a, $b, $e) Compare-TcpkOsvVersion -A $a -B $b -Ecosystem $e
        } | Should -Be $Want
    }
    It 'places a PyPI dev release inside a range that ends at the first alpha' {
        # Synthetic range, no advisory: PEP 440 puts 2.0.dev1 before 2.0a1.
        $v = [pscustomobject]@{ id = 'TEST-0003'; summary = 'placeholder'
              affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'PyPI' }
                           ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @(@{ introduced = '0' }, @{ fixed = '2.0a1' }) }) }) }
        $m = InModuleScope TCPK -Parameters @{ v = $v } {
            param($v) ConvertFrom-TcpkOsvVuln -Vuln $v -Package 'demo' -ShippedVersion '2.0.dev1' -Ecosystem 'PyPI'
        }
        $m.FixedVersion | Should -Be '2.0a1'
    }
    It 'places an npm pre-release named sp inside the range that ends at its release' {
        $v = [pscustomobject]@{ id = 'TEST-0004'; summary = 'placeholder'
              affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'npm' }
                           ranges = @([pscustomobject]@{ type = 'SEMVER'; events = @(@{ introduced = '0' }, @{ fixed = '2.0.0' }) }) }) }
        $m = InModuleScope TCPK -Parameters @{ v = $v } {
            param($v) ConvertFrom-TcpkOsvVuln -Vuln $v -Package 'demo' -ShippedVersion '2.0.0-sp.1' -Ecosystem 'npm'
        }
        $m.FixedVersion | Should -Be '2.0.0'
    }
    It 'sorts range events before walking them: <Name>' -ForEach @(
        @{ Name = '[fixed 1.2.0, introduced 0], 1.0.0';     Ev = @(@{ fixed = '1.2.0' }, @{ introduced = '0' });     Ver = '1.0.0'; Fix = '1.2.0' }
        @{ Name = '[fixed 1.2.0, introduced 1.0.0], 1.1.0'; Ev = @(@{ fixed = '1.2.0' }, @{ introduced = '1.0.0' }); Ver = '1.1.0'; Fix = '1.2.0' }
    ) {
        # Synthetic ranges, no advisory. The OSV schema recommends sorted events but does not
        # require them, and its evaluation pseudocode sorts first.
        $v = [pscustomobject]@{ id = 'TEST-0005'; summary = 'placeholder'
              affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'npm' }
                           ranges = @([pscustomobject]@{ type = 'SEMVER'; events = $Ev }) }) }
        $m = InModuleScope TCPK -Parameters @{ v = $v; ver = $Ver } {
            param($v, $ver) ConvertFrom-TcpkOsvVuln -Vuln $v -Package 'demo' -ShippedVersion $ver -Ecosystem 'npm'
        }
        $m.FixedVersion | Should -Be $Fix
        $m.Summary      | Should -Not -Match 'no fixed version'
    }
    It 'keeps the given event order when two events cannot be ordered' {
        $ev = InModuleScope TCPK {
            @(Get-TcpkOsvSortedEvents -Events @(@{ introduced = 'abc123' }, @{ fixed = '1.0.0' }) -Ecosystem 'npm')
        }
        $ev.Count | Should -Be 2
        $ev[0].introduced | Should -Be 'abc123'
    }
}

Describe 'g) CVE id when aliases has none' {
    It 'GHSA-p3jp keeps its id and carries CVE-2026-111497 from the summary as CveAlias' {
        $m = InModuleScope TCPK {
            ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.p3jp -Package 'Microsoft.NETCore.App.Runtime.win-x64' -ShippedVersion '8.0.27' -Ecosystem 'NuGet'
        }
        $m.Cve      | Should -Be 'GHSA-p3jp-9v83-76w9'
        $m.CveAlias | Should -Be 'CVE-2026-111497'
    }
    It 'takes the alias, not the unrelated CVEs cited in details (GHSA-jr5w)' {
        $m = InModuleScope TCPK {
            ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.jr5w -Package 'electron' -ShippedVersion '44.7.0' -Ecosystem 'npm'
        }
        $m.CveAlias | Should -Be 'CVE-2026-115570'
    }
    It 'does not guess when details cite two CVEs and there is no alias' {
        $a = InModuleScope TCPK {
            $v = [pscustomobject]@{ id = 'GHSA-jr5w-w6x2-84p9'; summary = "$($script:TcpkTestFx.jr5w.summary)"; details = "$($script:TcpkTestFx.jr5w.details)" }
            Get-TcpkOsvCveAlias -Vuln $v
        }
        $a | Should -BeNullOrEmpty
    }
    # Real summary / details text (trimmed). The last three records carry their own CVE in
    # aliases (CVE-2024-8926, CVE-2026-91766, CVE-2026-102675); it is removed here so the text
    # path runs. The CVE their text cites is another issue, and CVE-2024-4577 is KEV-listed.
    It 'takes a CVE from the text only when the advisory names itself with it (<Id>)' -ForEach @(
        @{ Id = 'GHSA-p3jp-9v83-76w9'; Want = 'CVE-2026-111497'
           Summary = 'Microsoft Security Advisory CVE-2026-111497 - .NET Brotli Decoder Out-of-bounds Write Vulnerability'; Details = '' }
        @{ Id = 'GHSA-4vgm-c2wm-63mw'; Want = 'CVE-2026-26130'
           Summary = '.NET Denial of Service Vulnerability'
           Details = "# Microsoft Security Advisory CVE-2026-26130`n`nMicrosoft is releasing this security advisory to provide information about a vulnerability" }
        @{ Id = 'BIT-php-2024-8926'; Want = ''
           Summary = 'PHP CGI Parameter Injection Vulnerability (CVE-2024-4577 bypass)'; Details = '' }
        @{ Id = 'BIT-php-2026-91766'; Want = ''
           Summary = 'Cross-origin credential leak in HTTP stream wrapper redirects'
           Details = 'This is the same class of issue that libcurl fixed in 7.58.0 ( CVE-2018-1000007' }
        @{ Id = 'GHSA-j84w-jfhq-vhvj'; Want = ''
           Summary = 'Electron: File and HTTP protocol handlers allow cross-origin reads without corsEnabled'
           Details = 'This completes the fix for CVE-2026-70604.' }
    ) {
        $a = InModuleScope TCPK -Parameters @{ v = [pscustomobject]@{ id = $Id; aliases = @(); summary = $Summary; details = $Details } } {
            param($v) Get-TcpkOsvCveAlias -Vuln $v
        }
        "$a" | Should -Be $Want
    }
    It 'does not take a CVE after "Security Advisory" without Microsoft' {
        # Synthetic text that cites a KEV-listed CVE it is not about.
        $a = InModuleScope TCPK {
            Get-TcpkOsvCveAlias -Vuln ([pscustomobject]@{ id = 'TEST-SA1'; aliases = @(); summary = 'Security Advisory: CVE-2024-4577 bypass via soft hyphen'; details = '' })
        }
        "$a" | Should -Be ''
    }
    It 'keeps a record that only cites a KEV-listed CVE apart from it, with its own fix and no KEV flag (<Order>)' -ForEach @(
        @{ Order = 'cve,cites' }
        @{ Order = 'cites,cve' }
    ) {
        # Synthetic TEST-* records. TEST-R1 has no aliases and its summary cites the CVE of TEST-R2.
        $dir = New-TcpkPyPiDir "cites-$($Order -replace ',', '-')" 'demo' '1.0.0'
        $r = InModuleScope TCPK -Parameters @{ dir = $dir; order = $Order } {
            param($dir, $order)
            $mk = {
                param($id, $al, $sum, $fix)
                [pscustomobject]@{ id = $id; aliases = $al; summary = $sum; database_specific = @{ severity = 'HIGH' }
                    affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'PyPI' }
                                 ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @(@{ introduced = '0' }, @{ fixed = $fix }) }) }) }
            }
            $byName = @{
                cve   = (& $mk 'TEST-R2' @('CVE-2026-111497') 'demo overflow' '1.1.0')
                cites = (& $mk 'TEST-R1' @() 'Incomplete fix for CVE-2026-111497 in demo' '1.2.0')
            }
            $script:TcpkTestRecs = @($order -split ',' | ForEach-Object { $byName[$_] })
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    foreach ($v in $script:TcpkTestRecs) {
                        ConvertFrom-TcpkOsvVuln -Vuln $v -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Package -eq 'demo' })
        $m.Count | Should -Be 2
        $c = @($m | Where-Object { $_.Cve -eq 'CVE-2026-111497' })
        $c.Count           | Should -Be 1
        $c[0].FixedVersion | Should -Be '1.1.0'
        $c[0].Kev          | Should -BeTrue
        $t = @($m | Where-Object { $_.Cve -eq 'TEST-R1' })
        $t.Count           | Should -Be 1
        $t[0].FixedVersion | Should -Be '1.2.0'
        $t[0].Kev          | Should -BeFalse
        $t[0].Summary      | Should -Not -Match 'CISA KEV'
    }
    It 'Join-TcpkCveMatch keeps the higher fixed version in either order' {
        $r = InModuleScope TCPK {
            # Synthetic records for one CVE whose ranges disagree on the fix.
            $mk = {
                param($id, $al, $fix)
                $v = [pscustomobject]@{ id = $id; aliases = $al; summary = 's'
                    affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'PyPI' }
                                 ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @(@{ introduced = '0' }, @{ fixed = $fix }) }) }) }
                ConvertFrom-TcpkOsvVuln -Vuln $v -Package 'demo' -ShippedVersion '1.0.0' -Ecosystem 'PyPI'
            }
            $gp = Join-TcpkCveMatch -A (& $mk 'TEST-G1' @('CVE-2026-111497') '1.1.0') -B (& $mk 'TEST-P1' @('CVE-2026-111497', 'TEST-G1') '1.2.0') -Ecosystem 'PyPI'
            $pg = Join-TcpkCveMatch -A (& $mk 'TEST-P1' @('CVE-2026-111497', 'TEST-G1') '1.2.0') -B (& $mk 'TEST-G1' @('CVE-2026-111497') '1.1.0') -Ecosystem 'PyPI'
            @($gp, $pg)
        }
        $r[0].FixedVersion | Should -Be '1.2.0'
        $r[1].FixedVersion | Should -Be '1.2.0'
        # The lower fix is named, not dropped: the records disagree on which release fixes it.
        # Each fix is credited to the advisory that lists it, whichever record was kept.
        foreach ($x in $r) {
            $x.Summary | Should -Match 'TEST-G1 lists 1\.1\.0'
            $x.Summary | Should -Match 'TEST-P1 lists 1\.2\.0'
            $x.Summary | Should -Not -Match 'TEST-G1 lists 1\.2\.0|TEST-P1 lists 1\.1\.0'
        }
    }
    It 'Join-TcpkCveMatch takes "no fix on this line" over "could not place" (<Order>)' -ForEach @(
        @{ Order = 'j1,j2' }
        @{ Order = 'j2,j1' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ order = $Order } {
            param($order)
            # Synthetic records for one CVE. TEST-J1 has no range holding 1.0.0 (FixedVersion $null),
            # TEST-J2 has an open range (FixedVersion ''). TEST-J1 sorts first, so it is the kept one.
            $mk = {
                param($id, $ev)
                $v = [pscustomobject]@{ id = $id; aliases = @('CVE-2026-111497'); summary = "s $id"
                    affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'npm' }
                                 ranges = @([pscustomobject]@{ type = 'SEMVER'; events = $ev }) }) }
                ConvertFrom-TcpkOsvVuln -Vuln $v -Package 'demo' -ShippedVersion '1.0.0' -Ecosystem 'npm'
            }
            $j = @{ j1 = (& $mk 'TEST-J1' @(@{ introduced = '2.0.0' }, @{ fixed = '2.1.0' })); j2 = (& $mk 'TEST-J2' @(@{ introduced = '0' })) }
            $o = @($order -split ',')
            Join-TcpkCveMatch -A $j[$o[0]] -B $j[$o[1]] -Ecosystem 'npm'
        }
        ($null -eq $r.FixedVersion) | Should -BeFalse
        "$($r.FixedVersion)" | Should -Be ''
        $r.Summary | Should -Match 'no fixed version for this release line'
        $r.Summary | Should -Not -Match 'could not place'
    }
    It 'flags KEV through CveAlias and re-stamps File from the deps.json collector (e + g + h)' {
        $dir = New-TcpkTestDir 'p3jp-e2e'
        [IO.File]::WriteAllText((Join-Path $dir 'app.deps.json'),
            '{"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack","serviceable":false,"sha512":""}}}', [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            # File '(deps.json / OSV)' is what an entry cached before this change carries.
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    if ($c.Name -eq 'Microsoft.NETCore.App.Runtime.win-x64') {
                        ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.p3jp -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File '(deps.json / OSV)'
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Cve -eq 'GHSA-p3jp-9v83-76w9' })
        $m.Count | Should -Be 1
        $m[0].Kev          | Should -BeTrue
        $m[0].FixedVersion | Should -Be '8.0.33'
        $m[0].File         | Should -Be 'app.deps.json'
        $m[0].Summary      | Should -Match 'CISA KEV lists CVE-2026-111497'
    }
    It 'reports GHSA-6q48 and PYSEC-2026-4320 once, CRITICAL, whichever arrives first (<Order>)' -ForEach @(
        @{ Order = 'ghsa,pysec' }
        @{ Order = 'pysec,ghsa' }
    ) {
        $dir = New-TcpkPyPiDir "certifi-$($Order -replace ',', '-')" 'certifi' '2025.1.31'
        $r = InModuleScope TCPK -Parameters @{ dir = $dir; order = $Order } {
            param($dir, $order)
            $byName = @{ ghsa = $script:TcpkTestFx.ghsa6q48; pysec = $script:TcpkTestFx.pysec4320 }
            $script:TcpkTestRecs = @($order -split ',' | ForEach-Object { $byName[$_] })
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    foreach ($v in $script:TcpkTestRecs) {
                        ConvertFrom-TcpkOsvVuln -Vuln $v -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Package -eq 'certifi' })
        $m.Count           | Should -Be 1
        $m[0].Cve          | Should -Be 'GHSA-6q48-6c7w-9gw2'
        $m[0].Severity     | Should -Be 'CRITICAL'
        $m[0].FixedVersion | Should -Be '2026.10.18'
        $m[0].Aliases      | Should -Contain 'PYSEC-2026-4320'
    }
    It 'keeps a per-CVE record apart from a record listing two CVEs, and flags KEV on both (<Order>)' -ForEach @(
        @{ Order = 'a,b' }
        @{ Order = 'b,a' }
    ) {
        # TEST-A / TEST-B are synthetic. CVE-2026-111497 is in the KEV catalog 2026.11.30,
        # CVE-2026-115570 is not. Before the fix the merge kept TEST-A only and lost both.
        $dir = New-TcpkPyPiDir "demo-$($Order -replace ',', '-')" 'demo' '1.0.0'
        $r = InModuleScope TCPK -Parameters @{ dir = $dir; order = $Order } {
            param($dir, $order)
            $aff = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'demo'; ecosystem = 'PyPI' }
                     ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @(@{ introduced = '0' }, @{ fixed = '1.1.0' }) }) })
            $byName = @{
                a = [pscustomobject]@{ id = 'TEST-A'; aliases = @('CVE-2026-115570', 'CVE-2026-111497'); summary = 'a'; database_specific = @{ severity = 'HIGH' }; affected = $aff }
                b = [pscustomobject]@{ id = 'TEST-B'; aliases = @('CVE-2026-111497'); summary = 'b'; database_specific = @{ severity = 'CRITICAL' }; affected = $aff }
            }
            $script:TcpkTestRecs = @($order -split ',' | ForEach-Object { $byName[$_] })
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    foreach ($v in $script:TcpkTestRecs) {
                        ConvertFrom-TcpkOsvVuln -Vuln $v -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            @(Get-TcpkCveMatches -Path $dir)
        }
        $m = @($r | Where-Object { $_.Package -eq 'demo' })
        $m.Count | Should -Be 2
        $b = @($m | Where-Object { $_.Cve -eq 'CVE-2026-111497' })
        $b.Count       | Should -Be 1
        $b[0].Severity | Should -Be 'CRITICAL'
        $b[0].Kev      | Should -BeTrue
        $a = @($m | Where-Object { $_.Cve -eq 'CVE-2026-115570' })
        $a.Count       | Should -Be 1
        $a[0].Kev      | Should -BeTrue
        $a[0].Summary  | Should -Match 'CISA KEV lists CVE-2026-111497'
    }
    It 'Join-TcpkCveMatch gives the same result in either order' {
        $r = InModuleScope TCPK {
            $mk = {
                ConvertFrom-TcpkOsvVuln -Vuln $args[0] -Package 'certifi' -ShippedVersion '2025.1.31' -Ecosystem 'PyPI' -File 'METADATA'
            }
            $ab = Join-TcpkCveMatch -A (& $mk $script:TcpkTestFx.ghsa6q48) -B (& $mk $script:TcpkTestFx.pysec4320)
            $ba = Join-TcpkCveMatch -A (& $mk $script:TcpkTestFx.pysec4320) -B (& $mk $script:TcpkTestFx.ghsa6q48)
            @($ab, $ba)
        }
        foreach ($p in 'Cve', 'Severity', 'FixedVersion', 'Title') { "$($r[0].$p)" | Should -Be "$($r[1].$p)" }
        $r[0].Severity | Should -Be 'CRITICAL'
        @($r[0].Aliases | Sort-Object) -join ',' | Should -Be (@($r[1].Aliases | Sort-Object) -join ',')
    }
    It 'keeps records for one package that share no id' {
        $dir = New-TcpkTestDir 'certifi-unlinked'
        $di = Join-Path $dir 'certifi-2025.1.31.dist-info'
        New-Item -ItemType Directory -Path $di -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $di 'METADATA'), "Name: certifi`nVersion: 2025.1.31`n", [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            # Two placeholder records (TEST-*) with no aliases and no CVE in their text.
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) {
                    foreach ($id in 'TEST-0001', 'TEST-0002') {
                        ConvertFrom-TcpkOsvVuln -Vuln ([pscustomobject]@{ id = $id; summary = 'placeholder' }) -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File
                    }
                }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            @(Get-TcpkCveMatches -Path $dir)
        }
        @($r | Where-Object { $_.Package -eq 'certifi' }).Count | Should -Be 2
    }
}

Describe 'h) the collector File is carried through' {
    It 'ConvertFrom-TcpkOsvVuln uses the File it is given, not a hard-coded deps.json label' {
        $m = InModuleScope TCPK {
            ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.ghsa6q48 -Package 'certifi' -ShippedVersion '2025.1.31' -Ecosystem 'PyPI' -File 'METADATA'
        }
        $m.File | Should -Be 'METADATA'
    }
    It 'Get-TcpkOsvQueryNet passes the component File and ecosystem to the mapper' {
        $m = InModuleScope TCPK {
            Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'GHSA-jr5w-w6x2-84p9' }) }) }
            }
            Mock Invoke-RestMethod { $script:TcpkTestFx.jr5w }
            @(Get-TcpkOsvQueryNet -Components @(@{ Name = 'electron'; Version = '44.7.0'; File = 'MyApp.exe' }) -Ecosystem 'npm')
        }
        $m.Count | Should -Be 1
        $m[0].File         | Should -Be 'MyApp.exe'
        $m[0].FixedVersion | Should -Be '44.9.1'
    }
}

Describe 'failures in the CVE pass are reported, not swallowed' {
    BeforeAll {
        # One self-contained runtime pack that OSV (mocked) answers with GHSA-p3jp.
        $script:depsDir = New-TcpkTestDir 'fail-paths'
        [IO.File]::WriteAllText((Join-Path $script:depsDir 'app.deps.json'),
            '{"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack","serviceable":false,"sha512":""}}}', [Text.Encoding]::ASCII)
    }
    It 'warns and registers a coverage gap when the KEV list cannot be read' {
        $r = InModuleScope TCPK -Parameters @{ dir = $script:depsDir } {
            param($dir)
            Reset-TcpkOsvSession
            $script:TcpkTestSkips = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) { ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.p3jp -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { throw 'KEV fetch failed (test)' }
            Mock Add-TcpkScanSkip { $script:TcpkTestSkips.Add("$Kind|$ItemPath") }
            $w = $null
            $m = @(Get-TcpkCveMatches -Path $dir -WarningVariable w -WarningAction SilentlyContinue)
            [pscustomobject]@{ Matches = $m; Warnings = @($w | ForEach-Object { "$_" }); Skips = @($script:TcpkTestSkips)
                               Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
        }
        @($r.Matches | Where-Object { $_.Cve -eq 'GHSA-p3jp-9v83-76w9' }).Count | Should -Be 1
        $r.Matches[0].Kev | Should -BeFalse
        @($r.Warnings | Where-Object { $_ -match 'KEV' }).Count | Should -Be 1
        @($r.Skips | Where-Object { $_ -match '^CveLookupFailed\|.*KEV' }).Count | Should -Be 1
        $r.Lookup.KevFailed | Should -BeTrue -Because 'the report reads the KEV state from the session, and the console said KEV was unavailable'
    }
    It 'marks the lookup incomplete when the Electron runtime version cannot be read' {
        $dir = New-TcpkTestDir 'runtime-read-fail'
        [IO.File]::WriteAllText((Join-Path $dir 'chrome_100_percent.pak'), 'pak', [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $dir 'MyApp.exe'), ('MZ pad ' * 20) + 'Electron/44.7.0' + (' pad' * 20), [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir } {
            param($dir)
            Reset-TcpkOsvSession
            $script:TcpkTestSkips = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkRuntimeVersions { throw 'runtime read failed (test)' }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Add-TcpkScanSkip { $script:TcpkTestSkips.Add("$Kind|$ItemPath") }
            $w = $null
            $m = @(Get-TcpkCveMatches -Path $dir -WarningVariable w -WarningAction SilentlyContinue)
            $lk = Get-TcpkCveLookupSummary -Requested $true
            [pscustomobject]@{ Count = $m.Count; Lookup = $lk; Gaps = (Format-TcpkCveLookupGaps -Summary $lk)
                               Warnings = @($w | ForEach-Object { "$_" }); Skips = @($script:TcpkTestSkips) }
        }
        $r.Count | Should -Be 0
        $r.Lookup.State | Should -Be 'incomplete' -Because 'the runtime was present and never looked up, which is not "no components"'
        # A local read failure, not an unanswered OSV component: the report must not blame OSV.
        $r.Lookup.RuntimeReadFailed | Should -BeTrue
        $r.Lookup.OsvIncomplete | Should -Be 0
        $r.Gaps | Should -Match 'could not be read from the main executable'
        $r.Gaps | Should -Not -Match 'OSV:'
        ($r.Lookup.Reasons -join ' ') | Should -Match 'runtime read failed'
        ($r.Warnings -join ' ') | Should -Match 'bundled Electron runtime version and its embedded Node\.js were not checked'
        ($r.Warnings -join ' ') | Should -Not -Match 'NOT checked against any CVE source'
        @($r.Skips | Where-Object { $_ -match '^CveLookupFailed\|Electron/Node' }).Count | Should -Be 1
    }
    It 'keeps the OSV results when the runtime read fails and the gap cannot be recorded' {
        $r = InModuleScope TCPK -Parameters @{ dir = $script:depsDir } {
            param($dir)
            Mock Get-TcpkOsvMatches {
                param($Components, $Ecosystem)
                foreach ($c in $Components) { ConvertFrom-TcpkOsvVuln -Vuln $script:TcpkTestFx.p3jp -Package $c.Name -ShippedVersion $c.Version -Ecosystem $Ecosystem -File $c.File }
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Get-TcpkRuntimeVersions { throw 'runtime read failed (test)' }
            Mock Add-TcpkScanSkip { throw 'coverage store failed (test)' }
            $w = $null
            $m = @(Get-TcpkCveMatches -Path $dir -WarningVariable w -WarningAction SilentlyContinue)
            [pscustomobject]@{ Matches = $m; Warnings = @($w | ForEach-Object { "$_" }) }
        }
        @($r.Matches | Where-Object { $_.Cve -eq 'GHSA-p3jp-9v83-76w9' }).Count | Should -Be 1
        ($r.Warnings -join ' ') | Should -Match 'Electron/Node'
        ($r.Warnings -join ' ') | Should -Match 'coverage store failed'
    }
}

Describe 'i) one advisory for several components, and cache entries from an older mapper' {
    It 'gives every component OSV listed for a shared advisory its own row and range' {
        $r = InModuleScope TCPK {
            Reset-TcpkOsvSession
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                $q = @(($Body | ConvertFrom-Json).queries)
                [pscustomobject]@{ results = @($q | ForEach-Object { [pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'GHSA-cvvh-rhrc-wg4q' }) } }) }
            }
            Mock Invoke-RestMethod { $script:TcpkTestUris.Add("$Uri"); $script:TcpkTestFx.cvvh }
            $m = @(Get-TcpkOsvQueryNet -Components @(
                    @{ Name = 'System.Security.Cryptography.Xml'; Version = '10.0.3'; File = 'app.deps.json' },
                    @{ Name = 'Microsoft.NETCore.App.Runtime.linux-x64'; Version = '8.0.27'; File = 'app.deps.json' }) -Ecosystem 'NuGet')
            [pscustomobject]@{ Matches = $m; Gets = @($script:TcpkTestUris); Answered = @((Get-TcpkOsvQueryStatus).Answered) }
        }
        $r.Matches.Count | Should -Be 2
        @($r.Matches | Where-Object { $_.Package -eq 'System.Security.Cryptography.Xml' })[0].FixedVersion | Should -Be '10.0.10'
        @($r.Matches | Where-Object { $_.Package -eq 'Microsoft.NETCore.App.Runtime.linux-x64' })[0].FixedVersion | Should -Be '8.0.29'
        @($r.Matches | ForEach-Object { $_.Cve } | Select-Object -Unique) | Should -Be @('CVE-2026-47302')
        $r.Gets.Count | Should -Be 1 -Because 'the advisory detail is fetched once and mapped per component'
        $r.Answered.Count | Should -Be 2
    }
    It 'reports both packages of a self-contained deps.json and caches neither as checked-none' {
        # GHSA-cvvh-rhrc-wg4q lists the runtime pack and System.Security.Cryptography.Xml.
        $dir = New-TcpkTestDir 'shared-advisory'
        $root = New-TcpkTestDir 'shared-advisory-root'
        [IO.File]::WriteAllText((Join-Path $dir 'app.deps.json'),
            '{"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/10.0.3":{"type":"runtimepack","serviceable":false,"sha512":""},' +
            '"System.Security.Cryptography.Xml/10.0.3":{"type":"package","serviceable":true,"sha512":""}}}', [Text.Encoding]::ASCII)
        $r = InModuleScope TCPK -Parameters @{ dir = $dir; root = $root } {
            param($dir, $root)
            Reset-TcpkOsvSession
            # The cache lives under the work root; point it at the temp folder for this test.
            Set-TcpkWorkRoot -Path $root
            try {
                # OSV answers only the names it knows: no 'runtimepack.' prefix.
                Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                    $q = @(($Body | ConvertFrom-Json).queries)
                    [pscustomobject]@{ results = @($q | ForEach-Object {
                        if ("$($_.package.name)" -in 'Microsoft.NETCore.App.Runtime.linux-x64', 'System.Security.Cryptography.Xml') {
                            [pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'GHSA-cvvh-rhrc-wg4q' }) }
                        } else { [pscustomobject]@{} } }) }
                }
                Mock Invoke-RestMethod { $script:TcpkTestFx.cvvh }
                Mock Get-TcpkNvdMatches { @() }
                Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
                $m = @(Get-TcpkCveMatches -Path $dir)
                [pscustomobject]@{ Matches = $m; State = (Get-TcpkCveLookupSummary -Requested $true).State
                                   Cache = (Get-Content -LiteralPath (Get-TcpkOsvCachePath) -Raw | ConvertFrom-Json) }
            } finally { Set-TcpkWorkRoot -Path '' }
        }
        $rows = @($r.Matches | ForEach-Object { "$($_.Package)|$($_.ShippedVersion)|$($_.FixedVersion)" } | Sort-Object)
        $rows | Should -Be @('Microsoft.NETCore.App.Runtime.linux-x64|10.0.3|10.0.10', 'System.Security.Cryptography.Xml|10.0.3|10.0.10')
        $r.State | Should -Be 'complete'
        # Each component's saved list names the advisory, so neither reads as checked-none.
        @($r.Cache.lists.PSObject.Properties).Count | Should -Be 2
        foreach ($p in $r.Cache.lists.PSObject.Properties) {
            @($p.Value.vulns | ForEach-Object { "$($_.id)" }) | Should -Be @('GHSA-cvvh-rhrc-wg4q') -Because "$($p.Name) was answered with GHSA-cvvh"
        }
        $r.Cache.details.'GHSA-cvvh-rhrc-wg4q'.record.id | Should -Be 'GHSA-cvvh-rhrc-wg4q'
    }
    It 'drops an entry of the old per-component match cache and answers live (<Name>)' -ForEach @(
        @{ Name = 'no schema field, first-fixed match'; Schema = $null; Old = 'match' }
        @{ Name = 'no schema field, checked-none';      Schema = $null; Old = 'none' }
        @{ Name = 'older schema value';                 Schema = 1;     Old = 'match' }
        @{ Name = 'schema 2, the last match cache';     Schema = 2;     Old = 'match' }
    ) {
        $root = New-TcpkTestDir ('cache-old-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        # What the old match cache stored for electron 44.7.0 and GHSA-jr5w: the record's first
        # 'fixed' event, no CveAlias, no Aliases, the old File label. Six days old, inside its TTL.
        $oldMatch = [pscustomobject][ordered]@{ Cve = 'CVE-2026-115570'; Package = 'electron'; ShippedVersion = '44.7.0'; FixedVersion = '45.0.0-beta.6'
            Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = 'HIGH'; Area = 'Dependency (OSV)'; Cwe = @()
            Title = "$($script:fx.jr5w.summary)"; Summary = "$($script:fx.jr5w.summary)"; Kev = $false
            References = @('https://osv.dev/vulnerability/GHSA-jr5w-w6x2-84p9'); Exploit = $null; File = '(deps.json / OSV)'; Source = 'osv.dev' }
        $entry = [ordered]@{ fetchedUtc = [DateTimeOffset]::UtcNow.AddDays(-6).ToString('o'); matches = @() }
        if ($Old -eq 'match') { $entry['matches'] = @($oldMatch) }
        if ($null -ne $Schema) { $entry['schema'] = $Schema }
        $json = [pscustomobject]@{ 'npm|electron|44.7.0' = [pscustomobject]$entry } | ConvertTo-Json -Depth 8
        $r = InModuleScope TCPK -Parameters @{ root = $root; json = $json } {
            param($root, $json)
            Reset-TcpkOsvSession
            Set-TcpkWorkRoot -Path $root
            try {
                # The old shape, written where the cache now lives.
                [IO.File]::WriteAllText((Get-TcpkOsvCachePath), $json, (New-Object System.Text.UTF8Encoding($false)))
                $script:TcpkTestPosts = 0
                Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                    $script:TcpkTestPosts++
                    [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'GHSA-jr5w-w6x2-84p9' }) }) }
                }
                Mock Invoke-RestMethod { $script:TcpkTestFx.jr5w }
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'electron'; Version = '44.7.0'; File = 'MyApp.exe' }) -Ecosystem 'npm')
                [pscustomobject]@{ Matches = $m; Posts = $script:TcpkTestPosts; Schema = $script:TcpkOsvCacheSchema
                                   Saved = (Get-Content -LiteralPath (Get-TcpkOsvCachePath) -Raw | ConvertFrom-Json) }
            } finally { Set-TcpkWorkRoot -Path '' }
        }
        $r.Posts | Should -Be 1
        $r.Matches.Count | Should -Be 1
        $r.Matches[0].FixedVersion | Should -Be '44.9.1'
        $r.Matches[0].CveAlias     | Should -Be 'CVE-2026-115570'
        $r.Matches[0].File         | Should -Be 'MyApp.exe'
        "$($r.Saved.schema)"       | Should -Be "$($r.Schema)"
        @($r.Saved.PSObject.Properties.Name) | Should -Not -Contain 'npm|electron|44.7.0' -Because 'the old entry is dropped, not carried over'
        @($r.Saved.lists.'npm|electron|44.7.0'.vulns)[0].id | Should -Be 'GHSA-jr5w-w6x2-84p9'
        $r.Saved.details.'GHSA-jr5w-w6x2-84p9'.record.id    | Should -Be 'GHSA-jr5w-w6x2-84p9'
    }
    It 'reuses the record this version saved: the list is live, the record is not fetched again' {
        $root = New-TcpkTestDir 'cache-current'
        $r = InModuleScope TCPK -Parameters @{ root = $root } {
            param($root)
            Reset-TcpkOsvSession
            Set-TcpkWorkRoot -Path $root
            try {
                $script:TcpkTestPosts = 0
                $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
                # The fixture has no 'modified'; the list gives one (test value), as OSV's list does.
                Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'Post' } {
                    $script:TcpkTestPosts++
                    [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'GHSA-jr5w-w6x2-84p9'; modified = '2026-11-30T00:00:00Z' }) }) }
                }
                Mock Invoke-RestMethod { $script:TcpkTestUris.Add("$Uri"); $script:TcpkTestFx.jr5w }
                $c = @(@{ Name = 'electron'; Version = '44.7.0'; File = 'MyApp.exe' })
                $first = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                $second = @(Get-TcpkOsvMatches -Components $c -Ecosystem 'npm')
                [pscustomobject]@{ First = $first; Second = $second; Posts = $script:TcpkTestPosts; Gets = $script:TcpkTestUris.Count }
            } finally { Set-TcpkWorkRoot -Path '' }
        }
        $r.Posts | Should -Be 2 -Because 'the advisory list is asked for on every run'
        $r.Gets  | Should -Be 1 -Because "the record's 'modified' did not change"
        $r.Second.Count | Should -Be 1
        $r.Second[0].FixedVersion | Should -Be '44.9.1'
        $r.Second[0].CveAlias     | Should -Be 'CVE-2026-115570'
    }
}
