#requires -Version 5.1
# Pester 5: components the CVE engine used to leave out of every lookup.
#   a) Go standard library: toolchain version read from the build-info header, sent as 'stdlib'
#   b) .NET single-file bundle and PyInstaller extraction fed to the CVE inventory
#   c) Electron / CEF Chromium sent to NVD as google:chrome, one grouped lead; NVD paging
#   d) Qt, CPython and 7-Zip DLLs mapped to their CPEs
#   e) FFmpeg libraries queried with the FFmpeg release, not the libav* FileVersion
#   f) npm: installed versions, unpacked native modules, lockfiles, declared ranges as leads
#
# Offline. OSV, NVD and KEV are mocked. NVD records are trimmed copies of responses saved on
# 2026-12-02 (cpeName google:chrome:152.0.7977.130, qt:qt:6.4.0, python:python:3.11.4,
# 7-zip:7-zip:23.01, ffmpeg:ffmpeg:5.1.6), cut to the vendor's cpeMatch nodes and a short
# description. KEV ids are from the CISA catalog 2026.11.30. Versions in file stubs are the
# ones read from real builds (Qt6Core.dll 6.4.0.0 / 'Qt6', avcodec-59.dll FileVersion 59.37.100
# with ProductVersion 5.1.6 / 'FFmpeg', a go1.22.2 build-info header) or placeholders where
# only the name matters.
#
# Version reads: FileVersionInfo returns nothing for a native PE on Linux, so native DLLs are
# managed stub assemblies named like the native file. FileVersionInfo
# reads their metadata on Linux and the Win32 resource on Windows.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    . (Join-Path $PSScriptRoot 'VersionStub.ps1')
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-cvegaps-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    # Everything TCPK writes during these tests (extractions, caches) goes to a temp work root.
    & (Get-Module TCPK) { param($w) Set-TcpkWorkRoot -Path $w } (Join-Path $script:work 'workroot')

    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    function Write-TcpkTestFile([string]$Path, [string]$Text) {
        $p = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
        [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    }
    # Managed stub that reports $Version as FileVersion, $Product as ProductName and $Info as
    # ProductVersion (AssemblyInformationalVersion), saved under the native file's name.
    function New-TcpkVersionStub([string]$Dir, [string]$FileName, [string]$Version, [string]$Product = '', [string]$Info = '') {
        $ns = 'TcpkStub' + [guid]::NewGuid().ToString('N')
        $attrs = "[assembly: System.Reflection.AssemblyFileVersion(""$Version"")]"
        if ($Product) { $attrs += " [assembly: System.Reflection.AssemblyProduct(""$Product"")]" }
        if ($Info)    { $attrs += " [assembly: System.Reflection.AssemblyInformationalVersion(""$Info"")]" }
        $src = "$attrs namespace $ns { public class S { } }"
        $tmp = Join-Path $script:work ($ns + '.dll')
        Write-TcpkVersionStub -Source $src -Path $tmp -Version $Version
        if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        Move-Item -LiteralPath $tmp -Destination (Join-Path $Dir $FileName) -Force
    }
    # Synthetic Go binary: Go 1.18+ build-info header (magic, ptrSize 8, flags, padding to 32
    # bytes), then the uvarint-prefixed toolchain version and module text. The module text has
    # no 'go<TAB>' line, as in a real go1.22.2 build.
    function New-TcpkGoBinary([string]$Path, [string]$GoVersion, [int]$Flags = 2) {
        $ms = New-Object System.IO.MemoryStream
        $w = { param([byte[]]$b) $ms.Write($b, 0, $b.Length) }
        & $w ([Text.Encoding]::ASCII.GetBytes("MZ synthetic Go fixture`nGo build ID: `"abc/def`"`n"))
        & $w ([byte[]](1..13 | ForEach-Object { 0 }))
        & $w ([byte[]]@(0xFF, 0x20, 0x47, 0x6F, 0x20, 0x62, 0x75, 0x69, 0x6C, 0x64, 0x69, 0x6E, 0x66, 0x3A))
        & $w ([byte[]]@(8, $Flags))
        & $w ([byte[]](1..16 | ForEach-Object { 0 }))
        $gv = [Text.Encoding]::ASCII.GetBytes($GoVersion)
        & $w ([byte[]]@($gv.Length)); & $w $gv
        $mod = [Text.Encoding]::ASCII.GetBytes("path`texample.com/labgo`nmod`texample.com/labgo`t(devel)`t`ndep`tgolang.org/x/net`tv0.8.0`th1:AAAA=`nbuild`t-compiler=gc`n")
        $lo = ($mod.Length -band 0x7F) -bor 0x80
        $hi = $mod.Length -shr 7
        & $w ([byte[]]@($lo, $hi)); & $w $mod
        & $w ([Text.Encoding]::ASCII.GetBytes("`ntrailing filler`n"))
        [IO.File]::WriteAllBytes($Path, $ms.ToArray())
        $ms.Dispose()
    }

    $script:fx = @{}
    # NVD cpeName google:chrome:152.0.7977.130: two KEV-listed CVEs, a CRITICAL one that NVD ties
    # to Android through an AND configuration, and CVE-2012-2647, where chrome is only a
    # non-vulnerable platform node (dropped).
    $script:fx.nvdChrome = @'
{"resultsPerPage":4,"startIndex":0,"totalResults":4,"vulnerabilities":[
 {"cve":{"id":"CVE-2026-87491","descriptions":[{"lang":"en","value":"Out of bounds write in V8 in Google Chrome prior to 153.0.8010.36 allowed a remote attacke"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"153.0.8010.36"}]}]}]}},
 {"cve":{"id":"CVE-2026-95357","descriptions":[{"lang":"en","value":"Out of bounds write in GPU in Google Chrome on on Android prior to 154.0.8037.57 allowed a"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"154.0.8037.57"}]},
   {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2026-125350","descriptions":[{"lang":"en","value":"Use after free in XML in Google Chrome prior to 157.0.8103.50 allowed a remote attacker to"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"157.0.8103.50"}]}]}]}},
 {"cve":{"id":"CVE-2012-2647","descriptions":[{"lang":"en","value":"Yahoo! Toolbar"}],
  "configurations":[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:yahoo:toolbar:*:*:*:*:*:*:*:*","versionEndIncluding":"1.0.0.5"}]},
   {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvdQt = @'
{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2023-51714","descriptions":[{"lang":"en","value":"An issue was discovered in the HTTP2 implementation in Qt before 5.15.17, 6.x before 6.2.1"}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[
  {"vulnerable":true,"criteria":"cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*","versionStartIncluding":"5.7","versionEndExcluding":"5.15.17"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*","versionStartIncluding":"6.0.0","versionEndExcluding":"6.2.11"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*","versionStartIncluding":"6.3.0","versionEndExcluding":"6.5.4"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*","versionStartIncluding":"6.6.0","versionEndExcluding":"6.6.2"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvdPython = @'
{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2023-40217","descriptions":[{"lang":"en","value":"An issue was discovered in Python before 3.8.18, 3.9.x before 3.9.18, 3.10.x before 3.10.1"}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"MEDIUM"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[
  {"vulnerable":true,"criteria":"cpe:2.3:a:python:python:*:*:*:*:*:*:*:*","versionEndExcluding":"3.8.18"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:python:python:*:*:*:*:*:*:*:*","versionStartIncluding":"3.9.0","versionEndExcluding":"3.9.18"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:python:python:*:*:*:*:*:*:*:*","versionStartIncluding":"3.10.0","versionEndExcluding":"3.10.13"},
  {"vulnerable":true,"criteria":"cpe:2.3:a:python:python:*:*:*:*:*:*:*:*","versionStartIncluding":"3.11.0","versionEndExcluding":"3.11.5"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvd7z = @'
{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-0411","descriptions":[{"lang":"en","value":"7-Zip Mark-of-the-Web Bypass Vulnerability. This vulnerability allows remote attackers to "}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*","versionEndExcluding":"24.09"}]}]}]}}]}
'@ | ConvertFrom-Json
    # ffmpeg:ffmpeg:5.1.6, split over two pages for the paging tests.
    $script:fx.nvdFfmpegP1 = @'
{"resultsPerPage":2,"startIndex":0,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-36617","descriptions":[{"lang":"en","value":"FFmpeg n6.1.1 has an integer overflow vulnerability in the FFmpeg CAF decoder."}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*","versionStartIncluding":"5.0","versionEndExcluding":"6.1.2"}]}]}]}},
 {"cve":{"id":"CVE-2024-31578","descriptions":[{"lang":"en","value":"FFmpeg version n6.1.1 was discovered to contain a heap use-after-free via the av"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*","versionEndExcluding":"7.0"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvdFfmpegP2 = @'
{"resultsPerPage":1,"startIndex":2,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2026-30754","descriptions":[{"lang":"en","value":"A memory corruption vulnerability exists in FFmpeg before 8.1. The RTP encoding "}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*","versionEndExcluding":"8.1"}]}]}]}}]}
'@ | ConvertFrom-Json
    $script:fx.nvdEmpty = '{"totalResults":0,"vulnerabilities":[]}' | ConvertFrom-Json
    $script:kevIds = @('CVE-2026-87491', 'CVE-2026-125350', 'CVE-2025-0411')

    & (Get-Module TCPK) { param($fx, $kev) $script:TcpkTestFx = $fx; $script:TcpkTestKev = $kev } $script:fx $script:kevIds
}

AfterAll {
    & (Get-Module TCPK) {
        Remove-Variable -Name TcpkTestFx, TcpkTestKev, TcpkTestComps, TcpkTestUris, TcpkTestCarve, TcpkTestPyStub, TcpkTestResp -Scope Script -ErrorAction SilentlyContinue
        Set-TcpkWorkRoot -Path ''
    }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch { Write-Warning "could not remove $($script:work): $($_.Exception.Message)" }
    }
}

Describe 'a) Go standard library' {
    It 'maps toolchain strings to the OSV stdlib version: <Raw> -> <Want>' -ForEach @(
        @{ Raw = 'go1.22.2'; Want = '1.22.2' }
        @{ Raw = 'go1.20'; Want = '1.20.0' }
        @{ Raw = 'go1.21rc2'; Want = '1.21.0-rc.2' }
        @{ Raw = 'go1.22.2 X:boringcrypto'; Want = '1.22.2' }
        @{ Raw = 'devel go1.23-abc123 Tue'; Want = '' }
    ) {
        InModuleScope TCPK -Parameters @{ r = $Raw; w = $Want } { param($r, $w) ConvertTo-TcpkGoStdlibVersion -Raw $r | Should -Be $w }
    }
    It 'reads go1.22.2 from the build-info header, not from a go-tab text line' {
        $d = New-TcpkTestDir 'go'
        New-TcpkGoBinary -Path (Join-Path $d 'LabGo.exe') -GoVersion 'go1.22.2'
        $i = InModuleScope TCPK -Parameters @{ p = (Join-Path $d 'LabGo.exe') } { param($p) Get-TcpkGoRustBinaryInfo -Path $p }
        $i.MagicFound | Should -BeTrue
        $i.GoToolchain | Should -Be '1.22.2'
        $i.GoToolchainSource | Should -Be 'buildinfo-header'
        $i.GoStdlibVersion | Should -Be '1.22.2'
    }
    It 'returns stdlib@1.22.2 as a Go component next to the modules' {
        $d = New-TcpkTestDir 'go'
        New-TcpkGoBinary -Path (Join-Path $d 'LabGo.exe') -GoVersion 'go1.22.2'
        $c = @(InModuleScope TCPK -Parameters @{ p = $d } { param($p) Get-TcpkGoRustBinaryComponents -Dir $p -Ecosystem 'Go' })
        $s = @($c | Where-Object { $_.Name -eq 'stdlib' })
        $s.Count | Should -Be 1
        $s[0].Version | Should -Be '1.22.2'
        $s[0].Ecosystem | Should -Be 'Go'
        $s[0].File | Should -Be 'LabGo.exe'
        @($c | Where-Object { $_.Name -eq 'golang.org/x/net' }).Version | Should -Be '0.8.0'
    }
    It 'Get-TcpkCveMatches sends {stdlib, Go, 1.22.2} to OSV' {
        $d = New-TcpkTestDir 'go'
        New-TcpkGoBinary -Path (Join-Path $d 'LabGo.exe') -GoVersion 'go1.22.2'
        $comps = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkOsvMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$Ecosystem|$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            $script:TcpkTestComps.ToArray()
        }
        $comps | Should -Contain 'Go|stdlib|1.22.2'
        $comps | Should -Contain 'Go|golang.org/x/net|0.8.0'
    }
    It 'sends no stdlib for pointer-form build info (Go before 1.18) and says why' {
        $d = New-TcpkTestDir 'go-old'
        New-TcpkGoBinary -Path (Join-Path $d 'Old.exe') -GoVersion 'go1.16.5' -Flags 0
        $i = InModuleScope TCPK -Parameters @{ p = (Join-Path $d 'Old.exe') } { param($p) Get-TcpkGoRustBinaryInfo -Path $p }
        $i.GoStdlibVersion | Should -BeNullOrEmpty
        $i.GoToolchainNote | Should -Match 'pointer-form'
        $c = @(InModuleScope TCPK -Parameters @{ p = $d } { param($p) Get-TcpkGoRustBinaryComponents -Dir $p -Ecosystem 'Go' })
        @($c | Where-Object { $_.Name -eq 'stdlib' }).Count | Should -Be 0
    }
}

Describe 'b) bundles are fed to the CVE inventory' {
    It 'looks up the runtime pack inside a .NET single-file bundle (deps.json in the carve)' {
        $d = New-TcpkTestDir 'sf'
        Write-TcpkTestFile (Join-Path $d 'LabSf.exe') 'MZ apphost stub'
        $carve = New-TcpkTestDir 'sf-carve'
        Write-TcpkTestFile (Join-Path $carve 'LabSf/LabSf.deps.json') '{"libraries":{"LabSf/1.0.0":{"type":"project"},"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack"}}}'
        $r = InModuleScope TCPK -Parameters @{ dir = $d; carve = $carve } {
            param($dir, $carve)
            $script:TcpkTestCarve = $carve
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Expand-TcpkSingleFileForScan { $script:TcpkTestCarve }
            Mock Get-TcpkOsvMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$Ecosystem|$($c.Name)|$($c.Version)|$($c.File)") }; @() }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Reset-TcpkOsvSession
            $null = Get-TcpkCveMatches -Path $dir
            $script:TcpkTestComps.ToArray()
        }
        $rt = @($r | Where-Object { $_ -like 'NuGet|Microsoft.NETCore.App.Runtime.win-x64|8.0.27|*' })
        $rt.Count | Should -Be 1
        $rt[0] | Should -Match 'LabSf\.deps\.json \[single-file bundle of LabSf\.exe\]'
    }
    It 'uses -SingleFileRoot as given and does not extract the bundle again' {
        $d = New-TcpkTestDir 'sf2'
        Write-TcpkTestFile (Join-Path $d 'LabSf.exe') 'MZ apphost stub'
        $carve = New-TcpkTestDir 'sf2-carve'
        Write-TcpkTestFile (Join-Path $carve 'LabSf/LabSf.deps.json') '{"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27":{"type":"runtimepack"}}}'
        $r = InModuleScope TCPK -Parameters @{ dir = $d; carve = $carve } {
            param($dir, $carve)
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Expand-TcpkSingleFileForScan { throw 'must not be called' }
            Mock Get-TcpkOsvMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$Ecosystem|$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir -SingleFileRoot $carve -FrozenPythonRoot ''
            Should -Invoke Expand-TcpkSingleFileForScan -Times 0 -Exactly
            $script:TcpkTestComps.ToArray()
        }
        $r | Should -Contain 'NuGet|Microsoft.NETCore.App.Runtime.win-x64|8.0.27'
    }
    It 'looks up native libraries inside a PyInstaller archive' {
        $d = New-TcpkTestDir 'py'
        Write-TcpkTestFile (Join-Path $d 'LabPy.exe') 'MZ bootloader stub'
        $stubDir = New-TcpkTestDir 'py-stub'
        # Placeholder version; sqlite3.dll is mapped in every tree, so only the extraction matters.
        New-TcpkVersionStub -Dir $stubDir -FileName 'sqlite3.dll' -Version '3.40.0'
        $r = InModuleScope TCPK -Parameters @{ dir = $d; stub = (Join-Path $stubDir 'sqlite3.dll') } {
            param($dir, $stub)
            $script:TcpkTestPyStub = $stub
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Expand-TcpkPyInstaller {
                $root = Join-Path $OutDir 'LabPy'
                New-Item -ItemType Directory -Path $root -Force | Out-Null
                Copy-Item -LiteralPath $script:TcpkTestPyStub -Destination (Join-Path $root 'sqlite3.dll')
                $root
            }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkNvdMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$($c.Name)|$($c.Version)|$($c.File)") }; @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            $script:TcpkTestComps.ToArray()
        }
        $r | Should -Contain 'sqlite3.dll|3.40.0|sqlite3.dll [frozen Python archive of LabPy]'
    }
    It 'Invoke-TcpkAudit hands its carves to Get-TcpkCveMatches' {
        $src = Get-Content -LiteralPath (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Invoke-TcpkAudit.ps1') -Raw
        $src | Should -Match "\`$cveArgs\['SingleFileRoot'\]\s*=\s*`"\`$sfRoot`""
        $src | Should -Match "\`$cveArgs\['FrozenPythonRoot'\]\s*=\s*\`$pyCarve"
    }
}

Describe 'c) embedded Chromium' {
    It 'sends the Electron Chromium version to NVD as google:chrome and returns one Inferred lead with the KEV ids' {
        $d = New-TcpkTestDir 'electron'
        Write-TcpkTestFile (Join-Path $d 'chrome_100_percent.pak') 'pak'
        Write-TcpkTestFile (Join-Path $d 'LabElectron.exe') (('MZ pad ' * 20) + 'Chrome/152.0.7977.130 Electron/44.7.0' + (' pad' * 20) + 'node.js/v24.21.0' + (' pad' * 20))
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Start-Sleep { }
            Mock Invoke-RestMethod {
                $script:TcpkTestUris.Add("$Uri")
                if ("$Uri" -match 'google%3Achrome%3A') { return $script:TcpkTestFx.nvdChrome }
                return $script:TcpkTestFx.nvdEmpty
            }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            [pscustomobject]@{ Matches = @(Get-TcpkCveMatches -Path $dir); Uris = $script:TcpkTestUris.ToArray() }
        }
        ($r.Uris -join ' ') | Should -Match 'google%3Achrome%3A152\.0\.7977\.130'
        $c = @($r.Matches | Where-Object { $_.Package -eq 'chrome' })
        $c.Count | Should -Be 1
        $c[0].Confidence | Should -Be 'Inferred'
        $c[0].ShippedVersion | Should -Be '152.0.7977.130'
        # The Android-only CVE is counted but not the one shown.
        $c[0].Cve | Should -Be 'CVE-2026-87491'
        $c[0].Severity | Should -Be 'HIGH'
        $c[0].Summary | Should -Match 'NVD scopes 1 of them to another platform only \(android\)'
        $c[0].FixedVersion | Should -Be '157.0.8103.50'
        @($c[0].Aliases).Count | Should -Be 3
        @($c[0].Aliases) | Should -Not -Contain 'CVE-2012-2647'
        $c[0].Title | Should -Match '\(in Electron 44\.7\.0\): 3 NVD CVE'
        $c[0].Summary | Should -Match 'backport'
        $c[0].Kev | Should -BeTrue
        $c[0].Summary | Should -Match 'CISA KEV lists CVE-2026-125350, CVE-2026-87491'
    }
    It 'reads the Chromium version of a CEF app from libcef.dll and sends it with the google:chrome CPE' {
        $d = New-TcpkTestDir 'cef'
        Write-TcpkTestFile (Join-Path $d 'v8_context_snapshot.bin') 'snapshot'
        Write-TcpkTestFile (Join-Path $d 'LabCef.exe') 'MZ small CEF host'
        # The CEF version string as it appears in a real CEF 75 libcef build.
        Write-TcpkTestFile (Join-Path $d 'libcef.dll') (('MZ pad ' * 50) + "hd1080`0" + '75.0.3+g699a922+chromium-75.0.3770.80' + "`0" + ('pad ' * 50))
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$(@($c.Cpe) -join ':')|$($c.Version)|$($c.File)|$($c.Runtime)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            $script:TcpkTestComps.ToArray()
        }
        $r | Should -Contain 'google:chrome|75.0.3770.80|libcef.dll|CEF'
    }
    It 'does not map a file named chrome.exe (only the embedded version is sent)' {
        InModuleScope TCPK { Get-TcpkNvdCpe 'chrome.exe' | Should -BeNullOrEmpty }
    }
    It 'names the OS of a match NVD ties to one platform, and none when another configuration is unscoped' {
        $r = InModuleScope TCPK {
            # TEST-NVD-MIXED is a test-only record: the Android configuration of CVE-2026-95357
            # next to a configuration with no OS node.
            $mixed = '{"cve":{"id":"TEST-NVD-MIXED","descriptions":[{"lang":"en","value":"test"}],"configurations":[' +
                     '{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"154.0.8037.57"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"}]}]},' +
                     '{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"154.0.8037.57"}]}]}]}}' | ConvertFrom-Json
            $resp = [pscustomobject]@{ totalResults = 5; vulnerabilities = @(@($script:TcpkTestFx.nvdChrome.vulnerabilities) + @($mixed)) }
            $script:TcpkTestResp = $resp
            Mock Start-Sleep { }
            Mock Invoke-RestMethod { $script:TcpkTestResp }
            Reset-TcpkOsvSession
            @(Get-TcpkNvdMatches -Components @(@{ Name = 'chrome'; Cpe = @('google', 'chrome'); Version = '152.0.7977.130'; File = 'x.exe' }))
        }
        (@($r | Where-Object { $_.Cve -eq 'CVE-2026-95357' })[0].Platforms -join ',') | Should -Be 'google:android'
        @(@($r | Where-Object { $_.Cve -eq 'CVE-2026-87491' })[0].Platforms).Count | Should -Be 0
        @(@($r | Where-Object { $_.Cve -eq 'TEST-NVD-MIXED' })[0].Platforms).Count | Should -Be 0
    }
    It 'reads every NVD page (startIndex) for one CPE' {
        $r = InModuleScope TCPK {
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Start-Sleep { }
            Mock Invoke-RestMethod {
                $script:TcpkTestUris.Add("$Uri")
                if ("$Uri" -match 'startIndex=2') { return $script:TcpkTestFx.nvdFfmpegP2 }
                return $script:TcpkTestFx.nvdFfmpegP1
            }
            Reset-TcpkOsvSession
            $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'avcodec-59.dll'; Version = '5.1.6'; File = 'avcodec-59.dll' }))
            [pscustomobject]@{ Matches = $m; Uris = $script:TcpkTestUris.ToArray(); Summary = (Get-TcpkCveLookupSummary) }
        }
        @($r.Uris).Count | Should -Be 2
        $r.Uris[1] | Should -Match 'startIndex=2$'
        @($r.Matches | ForEach-Object { $_.Cve } | Sort-Object) | Should -Be @('CVE-2024-31578', 'CVE-2024-36617', 'CVE-2026-30754')
        $r.Summary.NvdQueried | Should -Be 1
        $r.Summary.NvdFailures | Should -Be 0
    }
    It 'keeps the matches of the pages that arrived and records the CPE as failed when a later page fails' {
        $r = InModuleScope TCPK {
            Mock Start-Sleep { }
            Mock Invoke-RestMethod {
                if ("$Uri" -match 'startIndex=2') { throw 'HTTP 503 from the test' }
                return $script:TcpkTestFx.nvdFfmpegP1
            }
            Mock Add-TcpkScanSkip { }
            Reset-TcpkOsvSession
            $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'avcodec-59.dll'; Version = '5.1.6'; File = 'avcodec-59.dll' }) 3>$null)
            [pscustomobject]@{ Matches = $m; Summary = (Get-TcpkCveLookupSummary) }
        }
        @($r.Matches).Count | Should -Be 2
        $r.Summary.NvdFailures | Should -Be 1
        $r.Summary.State | Should -Be 'incomplete'
        ($r.Summary.Reasons -join ' ') | Should -Match 'only 2 of the NVD results were read'
    }
}

Describe 'd) Qt, CPython and 7-Zip' {
    It 'maps <N> to <Want>' -ForEach @(
        @{ N = 'Qt6Core.dll'; Want = 'qt:qt' }
        @{ N = 'Qt5Core.dll'; Want = 'qt:qt' }
        @{ N = 'Qt6Network.dll'; Want = 'qt:qt' }
        @{ N = 'Qt5WebEngineCore.dll'; Want = 'qt:qt' }
        @{ N = 'python311.dll'; Want = 'python:python' }
        @{ N = 'python3.dll'; Want = 'python:python' }
        @{ N = '7z.dll'; Want = '7-zip:7-zip' }
    ) {
        InModuleScope TCPK -Parameters @{ n = $N; w = $Want } { param($n, $w) (Get-TcpkNvdCpe $n) -join ':' | Should -Be $w }
    }
    It 'queries qt 6.4.0, python 3.11.4 and 7-zip 23.01; Qt and 7-Zip hits are leads, CPython is Confirmed' {
        $d = New-TcpkTestDir 'native'
        New-TcpkVersionStub -Dir $d -FileName 'Qt6Core.dll' -Version '6.4.0.0' -Product 'Qt6'
        New-TcpkVersionStub -Dir $d -FileName 'python311.dll' -Version '3.11.4' -Product 'Python' -Info '3.11.4'
        New-TcpkVersionStub -Dir $d -FileName '7z.dll' -Version '23.01' -Product '7-Zip'
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestUris = New-Object 'System.Collections.Generic.List[string]'
            Mock Start-Sleep { }
            Mock Invoke-RestMethod {
                $script:TcpkTestUris.Add("$Uri")
                if ("$Uri" -match 'qt%3Aqt%3A6\.4\.0%3A') { return $script:TcpkTestFx.nvdQt }
                if ("$Uri" -match 'python%3Apython%3A3\.11\.4%3A') { return $script:TcpkTestFx.nvdPython }
                if ("$Uri" -match '7-zip%3A7-zip%3A23\.01%3A') { return $script:TcpkTestFx.nvd7z }
                return $script:TcpkTestFx.nvdEmpty
            }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $script:TcpkTestKev) { [void]$s.Add($k) }; , $s }
            [pscustomobject]@{ Matches = @(Get-TcpkCveMatches -Path $dir); Uris = $script:TcpkTestUris.ToArray() }
        }
        $q = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2023-51714' })
        $q.Count | Should -Be 1
        $q[0].Package | Should -Be 'qt'
        $q[0].ShippedVersion | Should -Be '6.4.0'
        $q[0].FixedVersion | Should -Be '6.5.4'
        $q[0].Confidence | Should -Be 'Inferred'
        $q[0].Summary | Should -Match 'Qt module'
        $p = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2023-40217' })
        $p.Count | Should -Be 1
        $p[0].ShippedVersion | Should -Be '3.11.4'
        $p[0].Confidence | Should -Be 'Confirmed'
        $p[0].Summary | Should -Match 'ProductVersion of python311\.dll'
        $z = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2025-0411' })
        $z.Count | Should -Be 1
        $z[0].Confidence | Should -Be 'Inferred'
        $z[0].Kev | Should -BeTrue
    }
    It 'does not send the FileVersion of a Qt-named DLL whose ProductName is not Qt' {
        $d = New-TcpkTestDir 'qtpas'
        # Placeholder: a binding library named like a Qt module with its own version.
        New-TcpkVersionStub -Dir $d -FileName 'Qt5Pas.dll' -Version '2.6.0.0' -Product 'Lazarus Qt5 bindings'
        $comps = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            $null = Get-TcpkCveMatches -Path $dir
            $script:TcpkTestComps.ToArray()
        }
        @($comps | Where-Object { $_ -like 'Qt5Pas*' }).Count | Should -Be 0
    }
}

Describe 'e) FFmpeg release version' {
    It 'Get-TcpkNvdFileVersion uses the FFmpeg ProductVersion, never the libav* FileVersion' {
        InModuleScope TCPK {
            $v = Get-TcpkNvdFileVersion -CpeProduct 'ffmpeg' -FileVersion '59.37.100' -ProductVersion '5.1.6' -ProductName 'FFmpeg'
            $v.Version | Should -Be '5.1.6'; $v.Source | Should -Be 'ProductVersion'
            (Get-TcpkNvdFileVersion -CpeProduct 'ffmpeg' -FileVersion '59.37.100' -ProductVersion 'n5.1.6' -ProductName 'FFmpeg').Version | Should -Be '5.1.6'
            (Get-TcpkNvdFileVersion -CpeProduct 'ffmpeg' -FileVersion '59.37.100' -ProductVersion 'N-62994-g2baf1c8' -ProductName 'FFmpeg').Version | Should -BeNullOrEmpty
            (Get-TcpkNvdFileVersion -CpeProduct 'ffmpeg' -FileVersion '44.7.0' -ProductVersion '44.7.0' -ProductName 'Electron').Version | Should -BeNullOrEmpty
            (Get-TcpkNvdFileVersion -CpeProduct 'zlib' -FileVersion '1.2.11' -ProductVersion 'x' -ProductName '').Version | Should -Be '1.2.11'
        }
    }
    It 'maps the other FFmpeg libraries: <_>' -ForEach @('avutil-57.dll', 'swscale-6.dll', 'swresample-4.dll', 'avfilter-8.dll', 'avdevice-59.dll', 'postproc-56.dll') {
        InModuleScope TCPK -Parameters @{ n = $_ } { param($n) (Get-TcpkNvdCpe $n) -join ':' | Should -Be 'ffmpeg:ffmpeg' }
    }
    It 'reads a release from the FFmpeg banner and skips a git snapshot' {
        $d = New-TcpkTestDir 'ffbanner'
        Write-TcpkTestFile (Join-Path $d 'a.bin') ('pad ' * 20 + "FFmpeg version n5.1.6`0" + 'pad ' * 20)
        Write-TcpkTestFile (Join-Path $d 'b.bin') ('pad ' * 20 + "FFmpeg version N-62994-g2baf1c8`0" + 'pad ' * 20)
        InModuleScope TCPK -Parameters @{ d = $d } {
            param($d)
            Get-TcpkNativeLibVersionString -Path (Join-Path $d 'a.bin') -Product 'ffmpeg' | Should -Be '5.1.6'
            Get-TcpkNativeLibVersionString -Path (Join-Path $d 'b.bin') -Product 'ffmpeg' | Should -BeNullOrEmpty
        }
    }
    It 'avcodec-59.dll is queried as ffmpeg 5.1.6 (ProductVersion), not 59.37.100; a git snapshot is recorded, not sent' {
        $d = New-TcpkTestDir 'ffmpeg'
        New-TcpkVersionStub -Dir $d -FileName 'avcodec-59.dll' -Version '59.37.100' -Product 'FFmpeg' -Info '5.1.6'
        New-TcpkVersionStub -Dir $d -FileName 'avformat-60.dll' -Version '60.3.100' -Product 'FFmpeg' -Info 'N-62994-g2baf1c8'
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkNvdMatches { foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$($c.Name)|$($c.Version)") }; @() }
            Mock Get-TcpkOsvMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Reset-TcpkScanStats
            $null = Get-TcpkCveMatches -Path $dir
            [pscustomobject]@{ Comps = $script:TcpkTestComps.ToArray(); Stats = (Get-TcpkScanStats) }
        }
        $r.Comps | Should -Contain 'avcodec-59.dll|5.1.6'
        @($r.Comps | Where-Object { $_ -like '*|59.37.100' -or $_ -like 'avformat*' }).Count | Should -Be 0
        $r.Stats.CveLookupFailedCount | Should -BeGreaterOrEqual 1
        (@($r.Stats.CveLookupFailedSample) -join ' ') | Should -Match 'avformat-60\.dll.*not a release'
    }
}

Describe 'f) npm inventory' {
    BeforeAll {
        function Invoke-TcpkNpmCapture([string]$Dir) {
            InModuleScope TCPK -Parameters @{ dir = $Dir } {
                param($dir)
                $script:TcpkTestComps = New-Object 'System.Collections.Generic.List[string]'
                Mock Get-TcpkOsvMatches {
                    foreach ($c in @($Components)) { $script:TcpkTestComps.Add("$Ecosystem|$($c.Name)|$($c.Version)") }
                    # axios 1.0.0 is inside the range of GHSA-wf5p-g6vw-rhxx (CVE-2023-45857, fixed 1.6.0).
                    foreach ($c in @($Components)) {
                        if ($Ecosystem -eq 'npm' -and "$($c.Name)" -eq 'axios' -and "$($c.Version)" -eq '1.0.0') {
                            [pscustomobject]@{ Cve = 'CVE-2023-45857'; CveAlias = 'CVE-2023-45857'; Aliases = @('GHSA-wf5p-g6vw-rhxx', 'CVE-2023-45857')
                                Package = 'axios'; ShippedVersion = '1.0.0'; FixedVersion = '1.6.0'; Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'
                                Severity = 'MEDIUM'; Area = 'Dependency (OSV)'; Cwe = @(); Title = 'Axios Cross-Site Request Forgery Vulnerability'
                                Summary = 'Axios Cross-Site Request Forgery Vulnerability'; Kev = $false; References = @(); Exploit = $null; File = ''; Source = 'osv.dev' }
                        }
                    }
                }
                Mock Get-TcpkNvdMatches { @() }
                Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
                $m = @(Get-TcpkCveMatches -Path $dir)
                [pscustomobject]@{ Comps = $script:TcpkTestComps.ToArray(); Matches = $m }
            }
        }
    }
    It 'sends the installed axios 1.7.2, not the floor 1.0.0 of the declared range ^1.0.0' {
        $d = New-TcpkTestDir 'npm-a'
        Write-TcpkTestFile (Join-Path $d 'app/package.json') '{"name":"lab-node-svc","version":"1.0.0","dependencies":{"axios":"^1.0.0"}}'
        Write-TcpkTestFile (Join-Path $d 'app/node_modules/axios/package.json') '{"name":"axios","version":"1.7.2","dependencies":{"follow-redirects":"^1.15.6"}}'
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|axios|1.7.2'
        $r.Comps | Should -Not -Contain 'npm|axios|1.0.0'
        # A range declared inside an installed package is not an installed version either.
        @($r.Comps | Where-Object { $_ -like 'npm|follow-redirects|*' }).Count | Should -Be 0
    }
    It 'sends a native module unpacked to app.asar.unpacked (sqlite3 5.1.4)' {
        $d = New-TcpkTestDir 'npm-b'
        Write-TcpkTestFile (Join-Path $d 'resources/app.asar.unpacked/node_modules/sqlite3/package.json') '{"name":"sqlite3","version":"5.1.4","dependencies":{"tar":"^6.1.11"}}'
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|sqlite3|5.1.4'
        @($r.Comps | Where-Object { $_ -like 'npm|tar|*' }).Count | Should -Be 0
    }
    It 'reads a lockfile v3 with the "" root key and keeps the npm scope (@grpc/grpc-js 1.8.0)' {
        $d = New-TcpkTestDir 'npm-c'
        Write-TcpkTestFile (Join-Path $d 'app/package.json') '{"name":"lab-pubsub","version":"1.0.0","dependencies":{"@google-cloud/pubsub":"^3.2.0"}}'
        Write-TcpkTestFile (Join-Path $d 'app/package-lock.json') @'
{
  "name": "lab-pubsub",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "lab-pubsub", "version": "1.0.0", "dependencies": { "@google-cloud/pubsub": "^3.2.0" } },
    "node_modules/@google-cloud/pubsub": { "version": "3.2.0" },
    "node_modules/@grpc/grpc-js": { "version": "1.8.0" }
  }
}
'@
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|@grpc/grpc-js|1.8.0'
        $r.Comps | Should -Contain 'npm|@google-cloud/pubsub|3.2.0'
        $r.Comps | Should -Not -Contain 'npm|grpc-js|1.8.0'
    }
    It 'reads nested lockfile v1 dependencies (minimist 0.0.8 under mkdirp)' {
        $d = New-TcpkTestDir 'npm-d'
        Write-TcpkTestFile (Join-Path $d 'app/package-lock.json') '{"name":"lab-cli","lockfileVersion":1,"dependencies":{"minimist":{"version":"1.2.8"},"mkdirp":{"version":"0.5.1","dependencies":{"minimist":{"version":"0.0.8"}}}}}'
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|minimist|0.0.8'
        $r.Comps | Should -Contain 'npm|minimist|1.2.8'
    }
    It 'does not read a lockfile published inside a node_modules package (its own development tree)' {
        $d = New-TcpkTestDir 'npm-g'
        Write-TcpkTestFile (Join-Path $d 'app/node_modules/somelib/package.json') '{"name":"somelib","version":"2.0.0"}'
        Write-TcpkTestFile (Join-Path $d 'app/node_modules/somelib/package-lock.json') '{"name":"somelib","lockfileVersion":1,"dependencies":{"devonly":{"version":"0.1.0"}}}'
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|somelib|2.0.0'
        @($r.Comps | Where-Object { $_ -like 'npm|devonly|*' }).Count | Should -Be 0
    }
    It 'reports a declared range with no installed copy as an Inferred lead, never Confirmed' {
        $d = New-TcpkTestDir 'npm-e'
        Write-TcpkTestFile (Join-Path $d 'app/package.json') '{"name":"lab-bundled","version":"1.0.0","dependencies":{"axios":"^1.0.0","left":"github:user/left"}}'
        $r = Invoke-TcpkNpmCapture $d
        $r.Comps | Should -Contain 'npm|axios|1.0.0'
        @($r.Comps | Where-Object { $_ -like 'npm|left|*' }).Count | Should -Be 0
        $m = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2023-45857' })
        $m.Count | Should -Be 1
        $m[0].Confidence | Should -Be 'Inferred'
        $m[0].Summary | Should -Match "lowest version the range '\^1\.0\.0'"
    }
}
