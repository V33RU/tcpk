#requires -Version 5.1
# Pester 5: NuGet deprecation check (_NuGetDeprecation.ps1), its run inside Get-TcpkCveMatches
# and its INFO findings in Invoke-TcpkAudit.
#   version normalization, gzip bodies, the four live records below, 404, connection failure,
#   the cap and its order, refused catalog URLs and ids, hostile registry text, the catalog
#   cache, leads for a DLL queried under several ids, CVE output unchanged, the audit finding
#   and its verify hint, and the gap finding for packages the check did not reach.
#
# Offline. Invoke-TcpkNuGetJson is mocked by a fake that serves trimmed copies of what
# api.nuget.org returned on 2026-12-11 (registration leaf, then the catalog leaf it names):
#   microsoft.identitymodel.jsonwebtokens 7.1.2  deprecated: reasons Legacy, message
#                                                'Move to latest https://aka.ms/IdentityModel/LTS'
#   sqlitepclraw.lib.e_sqlite3 2.1.10            deprecated: reasons Legacy, alternative
#                                                SourceGear.sqlite3 range '*', message
#   sqlitepclraw.lib.e_sqlite3 2.1.11            deprecated: reasons CriticalBugs only
#   newtonsoft.json 13.0.3                       not deprecated
# The URLs are the live ones. Every other record is marked synthetic where it is defined. Each
# test gets its own work root (Set-TcpkWorkRoot) under the temp folder, so the catalog cache
# never lands in the tool folder. The HTTP call itself (Invoke-TcpkNuGetHttpGet) is tested
# against a TcpListener on 127.0.0.1 in this process (Start-TcpkTestHttp), never the network.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-nugetdep-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    function Set-TcpkTestFile([string]$Dir, [string]$Name, [string]$Text) {
        [IO.File]::WriteAllText((Join-Path $Dir $Name), $Text, [Text.Encoding]::ASCII)
    }
    function ConvertTo-TcpkTestGzip([string]$Text) {
        $ms = [IO.MemoryStream]::new()
        $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress, $true)
        $b = [Text.Encoding]::UTF8.GetBytes($Text)
        $gz.Write($b, 0, $b.Length)
        $gz.Dispose()
        , $ms.ToArray()
    }

    # A local HTTP server for Invoke-TcpkNuGetHttpGet: a TcpListener on 127.0.0.1 served from a
    # background runspace, one connection at a time, each closed after its answer. $Routes:
    # path -> @{ Head = status line and headers; Body = bytes; Wait = seconds before the head;
    # Drip = bytes sent one per 200 ms after Body; Hold = seconds the connection is kept open }.
    # Log: each path asked for, and 'closed <path>' when the client closed a held connection.
    # Heads: the request line and headers of each request, in order.
    function Start-TcpkTestHttp([hashtable]$Routes) {
        $l = New-Object System.Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
        $l.Start()
        $log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
        $heads = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
        $ps = [powershell]::Create()
        $null = $ps.AddScript({
            param($l, $routes, $log, $heads)
            while ($true) {
                $c = $null
                try { $c = $l.AcceptTcpClient() } catch { break }
                $path = ''
                try {
                    $s = $c.GetStream()
                    $s.ReadTimeout = 5000
                    $buf = New-Object byte[] 4096
                    $head = ''
                    while ($head.IndexOf("`r`n`r`n") -lt 0) {
                        $n = $s.Read($buf, 0, $buf.Length)
                        if ($n -le 0) { break }
                        $head += [Text.Encoding]::ASCII.GetString($buf, 0, $n)
                    }
                    $path = ($head -split ' ')[1]
                    [void]$heads.Add($head)
                    [void]$log.Add($path)
                    $r = $routes[$path]
                    if ($null -eq $r) { $r = @{ Head = "HTTP/1.1 404 Not Found`r`nContent-Length: 0" } }
                    if ($r.Wait) { Start-Sleep -Seconds $r.Wait }
                    $h = [Text.Encoding]::ASCII.GetBytes("$($r.Head)`r`nConnection: close`r`n`r`n")
                    $s.Write($h, 0, $h.Length)
                    if ($r.Body) { $s.Write($r.Body, 0, $r.Body.Length) }
                    $s.Flush()
                    for ($i = 0; $i -lt [int]$r.Drip; $i++) { Start-Sleep -Milliseconds 200; $s.WriteByte(32); $s.Flush() }
                    if ($r.Hold) {
                        $until = [DateTime]::UtcNow.AddSeconds($r.Hold)
                        while ([DateTime]::UtcNow -lt $until) {
                            if ($c.Client.Poll(100000, [System.Net.Sockets.SelectMode]::SelectRead) -and $c.Client.Available -eq 0) { [void]$log.Add("closed $path"); break }
                        }
                    }
                } catch {
                    [void]$log.Add("ended $path")
                } finally {
                    $c.Close()
                }
            }
        }).AddArgument($l).AddArgument($Routes).AddArgument($log).AddArgument($heads)
        $null = $ps.BeginInvoke()
        @{ Port = $l.LocalEndpoint.Port; Base = "http://127.0.0.1:$($l.LocalEndpoint.Port)"; Log = $log; Heads = $heads; Listener = $l; Ps = $ps }
    }
    function Stop-TcpkTestHttp($Server) {
        if ($null -eq $Server) { return }
        try { $Server.Listener.Stop() } catch { Write-Verbose "listener: $($_.Exception.Message)" }
        try { $Server.Ps.Stop() } catch { Write-Verbose "runspace: $($_.Exception.Message)" }
        try { $Server.Ps.Dispose() } catch { Write-Verbose "runspace: $($_.Exception.Message)" }
    }
    # 200 with a JSON content type, Content-Length and any extra header lines.
    function New-TcpkTestRoute([byte[]]$Body, [string]$Extra = '') {
        $h = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($Body.Length)"
        if ($Extra) { $h += "`r`n$Extra" }
        @{ Head = $h; Body = $Body }
    }
    # The failure a script block throws, with how TCPK classifies it and how long it took.
    function Get-TcpkTestFailure([scriptblock]$Call) {
        InModuleScope TCPK -Parameters @{ call = $Call } {
            param($call)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $f = $null
            try { $null = & $call } catch { $f = $_ }
            $sec = $sw.Elapsed.TotalSeconds
            if ($null -eq $f) { return [pscustomobject]@{ Threw = $false; Sec = $sec } }
            [pscustomobject]@{ Threw = $true; Sec = $sec; Type = $f.Exception.GetType().FullName; Message = "$($f.Exception.Message)"
                               Kind = (Get-TcpkConnectionFailureKind $f); Code = (Get-TcpkHttpStatusCode $f) }
        }
    }

    # The fake api.nuget.org, defined in module scope so the mocks inside InModuleScope reach it.
    & (Get-Module TCPK) {
        $script:TcpkTestRegBase = 'https://api.nuget.org/v3/registration5-gz-semver2/'
        $script:TcpkTestCatBase = 'https://api.nuget.org/v3/catalog0/data/'
        function script:Reset-TcpkTestNuGet {
            $script:TcpkTestNuGet = @{
                Docs    = @{}       # URL -> JSON text
                Fail    = @{}       # URL -> exception thrown for it
                FailAll = $null     # exception thrown for every URL
                Calls   = New-Object 'System.Collections.Generic.List[string]'
            }
        }
        # A registration leaf and the catalog leaf it names. $Deprecation: hashtable or $null.
        # Returns the registration leaf URL.
        function script:Add-TcpkTestNuGetPackage([string]$Id, [string]$Version, [string]$Catalog, $Deprecation) {
            $leafUrl = "$script:TcpkTestRegBase$($Id.ToLowerInvariant())/$Version.json"
            $leaf = [ordered]@{ '@id' = $leafUrl; catalogEntry = $Catalog; listed = $true }
            $script:TcpkTestNuGet.Docs[$leafUrl] = ConvertTo-Json -InputObject $leaf -Compress
            $cat = [ordered]@{ '@id' = $Catalog; id = $Id; version = $Version }
            if ($null -ne $Deprecation) { $cat['deprecation'] = $Deprecation }
            $script:TcpkTestNuGet.Docs[$Catalog] = ConvertTo-Json -InputObject $cat -Compress -Depth 6
            $leafUrl
        }
        # The four live records (trimmed).
        function script:Add-TcpkTestNuGetLive {
            $null = Add-TcpkTestNuGetPackage 'Microsoft.IdentityModel.JsonWebTokens' '7.1.2' `
                "$($script:TcpkTestCatBase)2025.05.09.21.37.26/microsoft.identitymodel.jsonwebtokens.7.1.2.json" `
                @{ message = 'Move to latest https://aka.ms/IdentityModel/LTS'; reasons = , 'Legacy' }
            $null = Add-TcpkTestNuGetPackage 'SQLitePCLRaw.lib.e_sqlite3' '2.1.10' `
                "$($script:TcpkTestCatBase)2026.06.18.13.02.15/sqlitepclraw.lib.e_sqlite3.2.1.10.json" `
                @{ alternatePackage = @{ id = 'SourceGear.sqlite3'; range = '*' }; message = 'The ID of this package has changed to SourceGear.sqlite3.'; reasons = , 'Legacy' }
            $null = Add-TcpkTestNuGetPackage 'SQLitePCLRaw.lib.e_sqlite3' '2.1.11' `
                "$($script:TcpkTestCatBase)2026.07.07.15.56.11/sqlitepclraw.lib.e_sqlite3.2.1.11.json" `
                @{ reasons = , 'CriticalBugs' }
            $null = Add-TcpkTestNuGetPackage 'Newtonsoft.Json' '13.0.3' `
                "$($script:TcpkTestCatBase)2023.03.08.07.46.17/newtonsoft.json.13.0.3.json" $null
        }
        function script:Invoke-TcpkTestNuGetFake([string]$Uri) {
            $script:TcpkTestNuGet.Calls.Add($Uri)
            if ($null -ne $script:TcpkTestNuGet.FailAll) { throw $script:TcpkTestNuGet.FailAll }
            if ($script:TcpkTestNuGet.Fail.ContainsKey($Uri)) { throw $script:TcpkTestNuGet.Fail[$Uri] }
            if ($script:TcpkTestNuGet.Docs.ContainsKey($Uri)) { return ($script:TcpkTestNuGet.Docs[$Uri] | ConvertFrom-Json) }
            throw "no test document for $Uri"
        }
        function script:Get-TcpkTestRegCalls {
            @($script:TcpkTestNuGet.Calls.ToArray() | Where-Object { $_ -like "$script:TcpkTestRegBase*" })
        }
    }

    # Get-TcpkCveMatches on $Dir with OSV answering $Hits ('<name lower>|<version>' -> advisory
    # ids) and api.nuget.org answered by the fake. $Managed replaces the DLL identity reader.
    function Invoke-TcpkTestCveDep([string]$Dir, [hashtable]$Hits, [switch]$Skip, [object[]]$Managed) {
        InModuleScope TCPK -Parameters @{ dir = $Dir; hits = $Hits; skip = [bool]$Skip; managed = $Managed } {
            param($dir, $hits, $skip, $managed)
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
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            if ($null -ne $managed) {
                $script:TcpkTestManaged = $managed
                Mock Get-TcpkManagedNugetComponents { $script:TcpkTestManaged }
            }
            # The version check (its own suite, NuGetOutdated.Tests.ps1) also asks api.nuget.org:
            # off here, so the calls below are the deprecation check's only.
            $a = @{ Path = $dir; SkipOutdatedCheck = $true }
            if ($skip) { $a['SkipDeprecation'] = $true }
            $rows = @(Get-TcpkCveMatches @a)
            @{ Rows = $rows; Dep = Get-TcpkNuGetDeprecationResult; Calls = $script:TcpkTestNuGet.Calls.ToArray() }
        }
    }

    # A dummy native e_sqlite3.dll (MZ and zeros: no managed assembly, no version resource) at
    # $Rel under $Root.
    function New-TcpkTestNativeDll([string]$Root, [string]$Rel) {
        $p = Join-Path $Root $Rel
        New-Item -ItemType Directory -Path (Split-Path $p -Parent) -Force | Out-Null
        $b = New-Object byte[] 1024; $b[0] = 0x4D; $b[1] = 0x5A
        [IO.File]::WriteAllBytes($p, $b)
    }
    function Get-TcpkTestNuspec([string]$Id, [string]$Version) {
        '<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">' +
            "<metadata><id>$Id</id><version>$Version</version></metadata></package>"
    }

    # A fresh work root, fake service, host state and result for each test.
    function Initialize-TcpkTestCase {
        InModuleScope TCPK -Parameters @{ r = (New-TcpkTestDir 'root') } {
            param($r)
            Set-TcpkWorkRoot -Path $r
            Reset-TcpkTestNuGet
            Add-TcpkTestNuGetLive
            Reset-TcpkCveHostState
            Reset-TcpkNuGetDeprecationResult
        }
    }

    # deps.json listing the four live packages' versions (one of each id).
    $script:deps = '{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0/win-x64"},"libraries":{' +
        '"App/1.0.0":{"type":"project"},' +
        '"Microsoft.IdentityModel.JsonWebTokens/7.1.2":{"type":"package"},' +
        '"SQLitePCLRaw.lib.e_sqlite3/2.1.10":{"type":"package"},' +
        '"Newtonsoft.Json/13.0.3":{"type":"package"}}}'
}

AfterAll {
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkCveHostState; Reset-TcpkNuGetDeprecationResult }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force }
}

Describe 'ConvertTo-TcpkNuGetVersion' {
    BeforeEach { Initialize-TcpkTestCase }

    It '<In> -> <Out>' -ForEach @(
        @{ In = '7.1.2';           Out = '7.1.2' }
        @{ In = '13.0.4+abc123';   Out = '13.0.4' }
        @{ In = '1.0';             Out = '1.0.0' }
        @{ In = '1';               Out = '1.0.0' }
        @{ In = '1.2.3.0';         Out = '1.2.3' }
        @{ In = '1.2.3.4';         Out = '1.2.3.4' }
        @{ In = '01.002.0003';     Out = '1.2.3' }
        @{ In = '1.0.0-Beta.1';    Out = '1.0.0-beta.1' }
        @{ In = '1.2.3.0-RC1+sha'; Out = '1.2.3-rc1' }
        @{ In = ' 2.1.10 ';        Out = '2.1.10' }
        @{ In = '';                Out = '' }
        @{ In = 'abc';             Out = '' }
        @{ In = 'v1.2.3';          Out = '' }
        @{ In = '1.2.3.4.5';       Out = '' }
        @{ In = '1.0.0-';          Out = '' }
        @{ In = '1.0.0-be ta';     Out = '' }
        @{ In = '[1.0,2.0)';       Out = '' }
        @{ In = '99999999999.0.0'; Out = '' }
    ) {
        InModuleScope TCPK -Parameters @{ v = $In } { param($v) ConvertTo-TcpkNuGetVersion -Version $v } | Should -BeExactly $Out
    }
}

Describe 'response bodies (ConvertFrom-TcpkNuGetBody)' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'unpacks real gzip bytes and parses the JSON' {
        $gz = ConvertTo-TcpkTestGzip '{"catalogEntry":"https://api.nuget.org/v3/catalog0/data/x/y.json","listed":true}'
        $gz[0] | Should -Be 0x1F
        $gz[1] | Should -Be 0x8B
        $o = InModuleScope TCPK -Parameters @{ b = $gz } { param($b) ConvertFrom-TcpkNuGetBody -Bytes $b }
        $o.catalogEntry | Should -Be 'https://api.nuget.org/v3/catalog0/data/x/y.json'
        $o.listed | Should -BeTrue
    }
    It 'reads a plain body, with or without a BOM' {
        $plain = [Text.Encoding]::UTF8.GetBytes('{"id":"A"}')
        $bom = [byte[]](@(0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('{"id":"B"}'))
        $r = InModuleScope TCPK -Parameters @{ p = $plain; b = $bom } {
            param($p, $b)
            @((ConvertFrom-TcpkNuGetBody -Bytes $p).id, (ConvertFrom-TcpkNuGetBody -Bytes $b).id)
        }
        $r | Should -Be @('A', 'B')
    }
    It 'throws on an empty body, a body that is not a JSON object, and a body over the cap' {
        $gzBig = ConvertTo-TcpkTestGzip ('{"m":"' + ('A' * 5000) + '"}')
        $r = InModuleScope TCPK -Parameters @{ big = $gzBig } {
            param($big)
            $out = @{}
            foreach ($case in @(@{ N = 'empty'; B = [byte[]]@() }, @{ N = 'html'; B = [Text.Encoding]::UTF8.GetBytes('<html>captive</html>') },
                                @{ N = 'number'; B = [Text.Encoding]::UTF8.GetBytes('42') })) {
                try { $null = ConvertFrom-TcpkNuGetBody -Bytes $case.B; $out[$case.N] = 'no error' } catch { $out[$case.N] = 'threw' }
            }
            $keep = $script:TcpkNuGetBodyMax
            $script:TcpkNuGetBodyMax = 1000
            try { $null = ConvertFrom-TcpkNuGetBody -Bytes $big; $out['cap'] = 'no error' } catch { $out['cap'] = "$($_.Exception.Message)" }
            finally { $script:TcpkNuGetBodyMax = $keep }
            $out
        }
        $r['empty'] | Should -Be 'threw'
        $r['html'] | Should -Be 'threw'
        $r['number'] | Should -Be 'threw'
        $r['cap'] | Should -Match 'more than 1000 bytes'
    }
}

Describe 'the HTTP call (Invoke-TcpkNuGetHttpGet, Invoke-TcpkNuGetJson) against a local server' {
    BeforeEach { Initialize-TcpkTestCase; $script:srv = $null }
    AfterEach { Stop-TcpkTestHttp $script:srv }

    It 'returns a gzip body as sent, not unpacked, and Invoke-TcpkNuGetJson unpacks and parses it' {
        $gz = ConvertTo-TcpkTestGzip '{"catalogEntry":"https://api.nuget.org/v3/catalog0/data/a/b.json"}'
        $script:srv = Start-TcpkTestHttp @{ '/gz' = (New-TcpkTestRoute $gz 'Content-Encoding: gzip') }
        $r = InModuleScope TCPK -Parameters @{ u = "$($script:srv.Base)/gz" } {
            param($u)
            @{ Raw = (Invoke-TcpkNuGetHttpGet -Uri $u); Obj = (Invoke-TcpkNuGetJson -Uri $u) }
        }
        $r.Raw.Length | Should -Be $gz.Length
        $r.Raw[0] | Should -Be 0x1F
        $r.Raw[1] | Should -Be 0x8B
        $r.Obj.catalogEntry | Should -Be 'https://api.nuget.org/v3/catalog0/data/a/b.json'
    }
    It 'names itself in the User-Agent as TCPK and the module version' {
        $script:srv = Start-TcpkTestHttp @{ '/ua' = (New-TcpkTestRoute ([Text.Encoding]::ASCII.GetBytes('{"a":1}'))) }
        $v = InModuleScope TCPK -Parameters @{ u = "$($script:srv.Base)/ua" } { param($u); $null = Invoke-TcpkNuGetHttpGet -Uri $u; "$(Get-TcpkModuleVersion)" }
        $v | Should -Not -BeNullOrEmpty
        $script:srv.Heads.Count | Should -Be 1
        $ua = @("$($script:srv.Heads[0])" -split "`r`n" | Where-Object { $_ -like 'User-Agent:*' })
        $ua.Count | Should -Be 1
        $ua[0] | Should -Be "User-Agent: TCPK/$v"
    }
    It 'applies the cap to the body as received: Content-Length over it unread, a body with no length while reading, gzip while unpacking' {
        $gz = ConvertTo-TcpkTestGzip ('{"m":"' + ('A' * 8000) + '"}')
        $sp = [byte[]](,32 * 4096)
        $script:srv = Start-TcpkTestHttp @{
            '/len'   = (New-TcpkTestRoute $sp)
            '/close' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Type: application/json"; Body = $sp }
            '/gz'    = (New-TcpkTestRoute $gz 'Content-Encoding: gzip')
        }
        $gz.Length | Should -BeLessThan 1024
        $b = $script:srv.Base
        InModuleScope TCPK { $script:TcpkTestKeepMax = $script:TcpkNuGetBodyMax; $script:TcpkNuGetBodyMax = 1024 }
        try {
            $len = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$b/len'"))
            $close = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$b/close'"))
            $unz = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetJson -Uri '$b/gz'"))
        } finally {
            InModuleScope TCPK { $script:TcpkNuGetBodyMax = $script:TcpkTestKeepMax }
        }
        $len.Message | Should -Be 'api.nuget.org body is larger than 1024 bytes; not read'
        $close.Message | Should -Be 'api.nuget.org body is larger than 1024 bytes; not read'
        $unz.Message | Should -Be 'api.nuget.org body unpacks to more than 1024 bytes; not read'
        @($len, $close, $unz | ForEach-Object { $_.Kind }) | Should -Be @('', '', '')
    }
    It 'stops a request whose headers do not come within -TimeoutSec: a timeout' {
        $script:srv = Start-TcpkTestHttp @{ '/slow' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Length: 7"; Body = [Text.Encoding]::ASCII.GetBytes('{"a":1}'); Wait = 4 } }
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$($script:srv.Base)/slow' -TimeoutSec 1"))
        $f.Type | Should -Be 'System.TimeoutException'
        $f.Kind | Should -Be 'timeout'
        $f.Sec | Should -BeLessThan 3
    }
    It 'stops a body that stalls after the headers at -TimeoutSec, and closes the connection' {
        $script:srv = Start-TcpkTestHttp @{ '/stall' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: 100"
                                                        Body = [Text.Encoding]::ASCII.GetBytes('{"a":"0123'); Hold = 8 } }
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$($script:srv.Base)/stall' -TimeoutSec 1"))
        $f.Type | Should -Be 'System.TimeoutException'
        $f.Message | Should -Match 'did not send the whole answer within 1 s'
        $f.Kind | Should -Be 'timeout'
        $f.Sec | Should -BeLessThan 3
        # The request was stopped, not left waiting: the server sees the connection close.
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 5 -and -not ($script:srv.Log -contains 'closed /stall')) { Start-Sleep -Milliseconds 100 }
        @($script:srv.Log) | Should -Contain 'closed /stall'
    }
    It 'stops a body that keeps coming one byte at a time at -TimeoutSec: one deadline for the whole request' {
        $script:srv = Start-TcpkTestHttp @{ '/drip' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: 1000"; Drip = 40 } }
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$($script:srv.Base)/drip' -TimeoutSec 1"))
        $f.Type | Should -Be 'System.TimeoutException'
        $f.Kind | Should -Be 'timeout'
        $f.Sec | Should -BeLessThan 3
    }
    It 'HTTP 404 reads as an HTTP answer with status 404, and as not found for both checks' {
        $nf = @{ Head = "HTTP/1.1 404 Not Found`r`nContent-Type: application/xml`r`nContent-Length: 40"; Body = [Text.Encoding]::ASCII.GetBytes('<Error><Code>BlobNotFound</Code></Error>') }
        $script:srv = Start-TcpkTestHttp @{
            '/x.json' = $nf
            '/v3-flatcontainer/demo.missing/index.json' = $nf
            '/reg/demo.missing/1.0.0.json' = $nf
        }
        $b = $script:srv.Base
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$b/x.json'"))
        $r = InModuleScope TCPK -Parameters @{ b = $b } {
            param($b)
            $keepFlat = $script:TcpkNuGetFlatBase; $keepReg = $script:TcpkNuGetRegBase
            try {
                $script:TcpkNuGetFlatBase = "$b/v3-flatcontainer/"
                $script:TcpkNuGetRegBase = "$b/reg/"
                @{ Latest = (Get-TcpkNuGetLatestVersion -Id 'Demo.Missing')
                   Dep = (Get-TcpkNuGetDeprecation -Id 'Demo.Missing' -Version '1.0.0') }
            } finally { $script:TcpkNuGetFlatBase = $keepFlat; $script:TcpkNuGetRegBase = $keepReg }
        }
        $f.Type | Should -Be 'System.Net.WebException'
        $f.Kind | Should -Be 'http'
        $f.Code | Should -Be 404
        $r.Latest | Should -BeNullOrEmpty
        $r.Dep.State | Should -Be 'not-found'
        @($script:srv.Log) | Should -Be @('/x.json', '/v3-flatcontainer/demo.missing/index.json', '/reg/demo.missing/1.0.0.json')
    }
    It 'answers in a row after several 404s (an error answer does not hold its connection)' {
        $script:srv = Start-TcpkTestHttp @{ '/ok' = (New-TcpkTestRoute ([Text.Encoding]::ASCII.GetBytes('{"a":1}'))) }
        $b = $script:srv.Base
        $r = InModuleScope TCPK -Parameters @{ b = $b } {
            param($b)
            $codes = foreach ($i in 1..6) { try { $null = Invoke-TcpkNuGetHttpGet -Uri "$b/missing$i" -TimeoutSec 3; 0 } catch { Get-TcpkHttpStatusCode $_ } }
            @{ Codes = @($codes); Ok = (Invoke-TcpkNuGetJson -Uri "$b/ok" -TimeoutSec 3).a }
        }
        $r.Codes | Should -Be @(404, 404, 404, 404, 404, 404)
        $r.Ok | Should -Be 1
    }
    It 'a refused connection reads as a connection failure' {
        $l = New-Object System.Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
        $l.Start(); $port = $l.LocalEndpoint.Port; $l.Stop()
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri 'http://127.0.0.1:$port/x.json' -TimeoutSec 3"))
        $f.Kind | Should -Be 'connect'
        $f.Sec | Should -BeLessThan 3
    }
    It 'does not follow a redirect, and a 3xx reads as an HTTP answer with its status' {
        $moved = @{ Head = "HTTP/1.1 302 Found`r`nLocation: /ok`r`nContent-Length: 5"; Body = [Text.Encoding]::ASCII.GetBytes('moved') }
        $script:srv = Start-TcpkTestHttp @{
            '/r'  = $moved
            '/reg/demo.moved/1.0.0.json' = $moved
            '/ok' = (New-TcpkTestRoute ([Text.Encoding]::ASCII.GetBytes('{"a":1}')))
        }
        $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetJson -Uri '$($script:srv.Base)/r'"))
        $r = InModuleScope TCPK -Parameters @{ b = $script:srv.Base } {
            param($b)
            $keepReg = $script:TcpkNuGetRegBase
            try {
                $script:TcpkNuGetRegBase = "$b/reg/"
                $d = Get-TcpkNuGetDeprecation -Id 'Demo.Moved' -Version '1.0.0'
                @{ State = $d.State; Error = $d.Error; Answered = $script:TcpkCveHostAnswered.ContainsKey('nuget') }
            } finally { $script:TcpkNuGetRegBase = $keepReg }
        }
        $f.Message | Should -Match 'HTTP 302 instead of 200'
        $f.Type | Should -Be 'System.Net.WebException'
        $f.Kind | Should -Be 'http'
        $f.Code | Should -Be 302
        $r.State | Should -Be 'failed'
        $r.Error | Should -Be 'api.nuget.org returned an error (HTTP 302)'
        $r.Answered | Should -BeTrue
        @($script:srv.Log) | Should -Be @('/r', '/reg/demo.moved/1.0.0.json')
    }
    It 'a pipeline stop (Ctrl+C) ends a waiting request within 2 s and closes its connection' {
        $script:srv = Start-TcpkTestHttp @{
            '/body' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: 100"
                         Body = [Text.Encoding]::ASCII.GetBytes('{"a":"0123'); Hold = 20 }
            '/head' = @{ Head = "HTTP/1.1 200 OK`r`nContent-Length: 7"; Body = [Text.Encoding]::ASCII.GetBytes('{"a":1}'); Wait = 20 }
        }
        # A second runspace with TCPK loaded; each request runs there and is stopped from here.
        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        try {
            $ps = [powershell]::Create(); $ps.Runspace = $rs
            $null = $ps.AddScript('param($m) Import-Module $m -Force').AddArgument((Join-Path (Get-Module TCPK).ModuleBase 'TCPK.psd1')).Invoke()
            $ps.Dispose()
            # /body: headers, then the body stalls. /head: no headers. The server takes one
            # connection at a time, so /head is only read once /body's connection is closed.
            $took = foreach ($p in '/body', '/head') {
                $ps = [powershell]::Create(); $ps.Runspace = $rs
                $null = $ps.AddScript('param($u) & (Get-Module TCPK) { param($u) Invoke-TcpkNuGetHttpGet -Uri $u -TimeoutSec 30 } $u').AddArgument("$($script:srv.Base)$p")
                $null = $ps.BeginInvoke()
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.Elapsed.TotalSeconds -lt 10 -and -not ($script:srv.Log -contains $p)) { Start-Sleep -Milliseconds 50 }
                Start-Sleep -Milliseconds 500
                $sw.Restart()
                $ps.Stop()
                [pscustomobject]@{ Path = $p; Sec = $sw.Elapsed.TotalSeconds; State = "$($ps.InvocationStateInfo.State)" }
                $ps.Dispose()
            }
        } finally {
            $rs.Dispose()
        }
        foreach ($t in $took) {
            $t.State | Should -Be 'Stopped' -Because $t.Path
            $t.Sec | Should -BeLessThan 2 -Because $t.Path
        }
        @($script:srv.Log)[0..2] | Should -Be @('/body', 'closed /body', '/head')
    }
    It 'refuses a URL that is not http or https, with no request' {
        foreach ($u in 'file:///etc/hosts', 'ftp://127.0.0.1/x.json', 'not a url') {
            $f = Get-TcpkTestFailure ([scriptblock]::Create("Invoke-TcpkNuGetHttpGet -Uri '$u'"))
            $f.Message | Should -Match '^not an http or https URL, not requested' -Because $u
        }
    }
    It 'adds TLS 1.2 to the allowed protocols without removing any, and leaves SystemDefault alone' {
        $ok = New-TcpkTestRoute ([Text.Encoding]::ASCII.GetBytes('{"a":1}'))
        $script:srv = Start-TcpkTestHttp @{ '/ok' = $ok }
        $r = InModuleScope TCPK -Parameters @{ u = "$($script:srv.Base)/ok" } {
            param($u)
            $keep = [Net.ServicePointManager]::SecurityProtocol
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls11
                $null = Invoke-TcpkNuGetJson -Uri $u
                $or = [int][Net.ServicePointManager]::SecurityProtocol
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]0
                $null = Invoke-TcpkNuGetJson -Uri $u
                $sys = [int][Net.ServicePointManager]::SecurityProtocol
            } finally { [Net.ServicePointManager]::SecurityProtocol = $keep }
            @{ Or = $or; Sys = $sys }
        }
        $r.Or | Should -Be ([int][Net.SecurityProtocolType]::Tls11 -bor [int][Net.SecurityProtocolType]::Tls12)
        $r.Sys | Should -Be 0
    }
}

Describe 'one package version (Get-TcpkNuGetDeprecation)' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'Microsoft.IdentityModel.JsonWebTokens 7.1.2 is deprecated as Legacy with its message' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Get-TcpkNuGetDeprecation -Id 'Microsoft.IdentityModel.JsonWebTokens' -Version '7.1.2'
        }
        $r.State | Should -Be 'deprecated'
        @($r.Reasons) | Should -Be @('Legacy')
        $r.Message | Should -Be 'Move to latest https://aka.ms/IdentityModel/LTS'
        $r.AlternateId | Should -Be ''
        $r.Version | Should -Be '7.1.2'
    }
    It 'SQLitePCLRaw.lib.e_sqlite3 2.1.10 names SourceGear.sqlite3 for any version' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Get-TcpkNuGetDeprecation -Id 'SQLitePCLRaw.lib.e_sqlite3' -Version '2.1.10'
        }
        $r.State | Should -Be 'deprecated'
        @($r.Reasons) | Should -Be @('Legacy')
        $r.AlternateId | Should -Be 'SourceGear.sqlite3'
        $r.AlternateRange | Should -Be '*'
        $r.Message | Should -Be 'The ID of this package has changed to SourceGear.sqlite3.'
    }
    It 'SQLitePCLRaw.lib.e_sqlite3 2.1.11 is deprecated for CriticalBugs, with no message or alternative' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Get-TcpkNuGetDeprecation -Id 'SQLitePCLRaw.lib.e_sqlite3' -Version '2.1.11'
        }
        $r.State | Should -Be 'deprecated'
        @($r.Reasons) | Should -Be @('CriticalBugs')
        $r.Message | Should -Be ''
        $r.AlternateId | Should -Be ''
    }
    It 'Newtonsoft.Json 13.0.3 is ok, and a 4-part version with a 0 is looked up normalized' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $a = Get-TcpkNuGetDeprecation -Id 'Newtonsoft.Json' -Version '13.0.3'
            $b = Get-TcpkNuGetDeprecation -Id 'Newtonsoft.Json' -Version '13.0.3.0'
            @{ A = $a; B = $b; Calls = Get-TcpkTestRegCalls }
        }
        $r.A.State | Should -Be 'ok'
        $r.B.State | Should -Be 'ok'
        $r.Calls | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json',
                                'https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json')
    }
    It 'HTTP 404 is not-found, and counts as an answer from the host' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $u = 'https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/99.0.0.json'
            $script:TcpkTestNuGet.Fail[$u] = [Microsoft.PowerShell.Commands.HttpResponseException]::new(
                'Response status code does not indicate success: 404 (Not Found). (test)',
                [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::NotFound))
            $x = Get-TcpkNuGetDeprecation -Id 'Newtonsoft.Json' -Version '99.0.0'
            @{ R = $x; Down = (Get-TcpkCveHostDown -Name 'nuget'); Answered = $script:TcpkCveHostAnswered.ContainsKey('nuget') }
        }
        $r.R.State | Should -Be 'not-found'
        $r.R.Error | Should -Be ''
        $r.Down | Should -Be ''
        $r.Answered | Should -BeTrue
    }
    It 'refuses a catalogEntry that is not an api.nuget.org catalog URL: <Url>' -ForEach @(
        @{ Url = 'https://evil.example/v3/catalog0/data/x.json' }
        @{ Url = 'http://api.nuget.org/v3/catalog0/data/x.json' }
        @{ Url = 'https://api.nuget.org.evil.example/v3/catalog0/data/x.json' }
        @{ Url = 'https://api.nuget.org/v3/catalog0/../registration5-gz-semver2/x.json' }
        @{ Url = 'https://api.nuget.org:8443/v3/catalog0/data/x.json' }
        @{ Url = 'https://user@api.nuget.org/v3/catalog0/data/x.json' }
        @{ Url = 'https://api.nuget.org/v3/catalog0/data/x.json?u=https://evil.example' }
        @{ Url = 'https://api.nuget.org/v3/catalog0/data/%2e%2e/x.json' }
        @{ Url = 'https://api.nuget.org/v3/flatcontainer/x.json' }
        @{ Url = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ u = $Url } {
            param($u)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic registration leaf naming $u.
            $leaf = 'https://api.nuget.org/v3/registration5-gz-semver2/demo.pkg/1.0.0.json'
            $script:TcpkTestNuGet.Docs[$leaf] = ConvertTo-Json -InputObject ([ordered]@{ catalogEntry = $u }) -Compress
            $x = Get-TcpkNuGetDeprecation -Id 'Demo.Pkg' -Version '1.0.0'
            @{ R = $x; Calls = $script:TcpkTestNuGet.Calls.ToArray(); Test = (Test-TcpkNuGetCatalogUrl -Url $u) }
        }
        $r.Test | Should -BeFalse
        $r.R.State | Should -Be 'failed'
        $r.R.Error | Should -Match 'not an api\.nuget\.org catalog URL'
        $r.Calls | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/demo.pkg/1.0.0.json')
    }
    It 'refuses an id or a version it cannot put in a URL, without a request: <Id> <Version>' -ForEach @(
        @{ Id = '../registration5-gz-semver2/x'; Version = '1.0.0' }
        @{ Id = 'Newtonsoft.Json/../x';          Version = '1.0.0' }
        @{ Id = "Newtonsoft.Json`n";             Version = '13.0.3' }
        @{ Id = 'Newtonsoft Json';               Version = '13.0.3' }
        @{ Id = '.hidden';                        Version = '1.0.0' }
        @{ Id = ('a' * 129);                      Version = '1.0.0' }
        @{ Id = 'Newtonsoft.Json';               Version = '13.0.3/../../x' }
        @{ Id = 'Newtonsoft.Json';               Version = '$(Version)' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ i = $Id; v = $Version } {
            param($i, $v)
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $x = Get-TcpkNuGetDeprecation -Id $i -Version $v
            @{ R = $x; Calls = $script:TcpkTestNuGet.Calls.Count }
        }
        $r.R.State | Should -Be 'failed'
        $r.R.Error | Should -Match 'not looked up'
        $r.Calls | Should -Be 0
    }
    It 'cleans hostile registry text: control and bidi characters, a 10 KB message, too many reasons, a bad alternate id' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic record.
            $msg = "line one`r`nline two`t" + [char]0x1B + '[31m' + [char]0x202E + 'txt.exe' + [char]0 + ('A' * 10240)
            $reasons = 'Legacy', ("Crit`nicalBugs" + [char]0x200B), ('R' * 100), 'Other', 'Four', 'Five', 'Six', 'Seven'
            $dep = @{ message = $msg; reasons = $reasons; alternatePackage = @{ id = "evil id`r`nInjected"; range = '*' } }
            $null = Add-TcpkTestNuGetPackage 'Demo.Hostile' '1.0.0' 'https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/demo.hostile.1.0.0.json' $dep
            Get-TcpkNuGetDeprecation -Id 'Demo.Hostile' -Version '1.0.0'
        }
        $r.State | Should -Be 'deprecated'
        $r.Message.Length | Should -BeLessOrEqual 300
        $r.Message | Should -Match '\.\.\.$'
        $r.Message | Should -Not -Match '[\p{Cc}\p{Cf}]'
        $r.Message | Should -Match '^line one line two \[31m txt\.exe AAAA'
        @($r.Reasons).Count | Should -Be 5
        @($r.Reasons | Where-Object { $_.Length -gt 40 -or $_ -match '[\p{Cc}\p{Cf}]' }).Count | Should -Be 0
        @($r.Reasons)[0] | Should -Be 'Legacy'
        @($r.Reasons)[1] | Should -Be 'Crit icalBugs'
        $r.AlternateId | Should -Be ''
        $r.AlternateRange | Should -Be ''
    }
    It 'refuses a catalog entry that is about another package' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic: the registration leaf of Demo.Pkg names the catalog leaf of Newtonsoft.Json 13.0.3.
            $leaf = 'https://api.nuget.org/v3/registration5-gz-semver2/demo.pkg/1.0.0.json'
            $script:TcpkTestNuGet.Docs[$leaf] = ConvertTo-Json -InputObject ([ordered]@{ catalogEntry = 'https://api.nuget.org/v3/catalog0/data/2023.03.08.07.46.17/newtonsoft.json.13.0.3.json' }) -Compress
            Get-TcpkNuGetDeprecation -Id 'Demo.Pkg' -Version '1.0.0'
        }
        $r.State | Should -Be 'failed'
        $r.Error | Should -Match 'catalog entry is for Newtonsoft\.Json 13\.0\.3'
    }
}

Describe 'the run over all packages (Invoke-TcpkNuGetDeprecationCheck)' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'a connection failure marks the host down and the later packages are not requested' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $script:TcpkTestNuGet.FailAll = New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure)
            $comps = @(
                @{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' }
                @{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.10'; File = 'App.deps.json' }
            )
            Invoke-TcpkNuGetDeprecationCheck -Components $comps -WarningAction SilentlyContinue
            @{ Res = Get-TcpkNuGetDeprecationResult; Calls = $script:TcpkTestNuGet.Calls.Count; Down = (Get-TcpkCveHostDown -Name 'nuget')
               Line = Format-TcpkNuGetDeprecationSummary -Result (Get-TcpkNuGetDeprecationResult) }
        }
        $r.Calls | Should -Be 1
        $r.Down | Should -Match 'could not be resolved'
        $r.Res.Ran | Should -BeTrue
        $r.Res.Candidates | Should -Be 3
        $r.Res.Checked | Should -Be 1
        $r.Res.Failed | Should -Be 3
        $r.Res.Capped | Should -Be 0
        @($r.Res.Deprecated).Count | Should -Be 0
        $r.Res.Reason | Should -Match '^api\.nuget\.org unreachable \(.*could not be resolved'
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Match '^NuGet deprecation: checked 1 of 3 package\(s\): 0 deprecated, 0 not on nuget\.org, 3 not answered \(api\.nuget\.org unreachable'
    }
    It 'stops at the cap, checking -First, then manifests, then DLLs, each by id' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic, not deprecated.
            foreach ($p in 'Alpha.Dll', 'Beta.Manifest', 'Gamma.First', 'Delta.Manifest', 'Epsilon.Dll') {
                $null = Add-TcpkTestNuGetPackage $p '1.0.0' "https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/$($p.ToLowerInvariant()).1.0.0.json" $null
            }
            $comps = @(
                @{ Name = 'Alpha.Dll';      Version = '1.0.0'; File = 'Alpha.Dll.dll' }
                @{ Name = 'Epsilon.Dll';    Version = '1.0.0'; File = 'Epsilon.Dll.dll [single-file bundle of App.exe]' }
                @{ Name = 'Delta.Manifest'; Version = '1.0.0'; File = 'App.deps.json' }
                @{ Name = 'Gamma.First';    Version = '1.0.0'; File = 'Gamma.First.dll' }
                @{ Name = 'Beta.Manifest';  Version = '1.0.0'; File = 'packages.config' }
            )
            Invoke-TcpkNuGetDeprecationCheck -Components $comps -First @('gamma.first|1.0.0') -MaxChecks 3
            @{ Res = Get-TcpkNuGetDeprecationResult; Calls = Get-TcpkTestRegCalls
               Line = Format-TcpkNuGetDeprecationSummary -Result (Get-TcpkNuGetDeprecationResult) }
        }
        $r.Calls | Should -Be @(
            'https://api.nuget.org/v3/registration5-gz-semver2/gamma.first/1.0.0.json'
            'https://api.nuget.org/v3/registration5-gz-semver2/beta.manifest/1.0.0.json'
            'https://api.nuget.org/v3/registration5-gz-semver2/delta.manifest/1.0.0.json')
        $r.Res.Candidates | Should -Be 5
        $r.Res.Checked | Should -Be 3
        $r.Res.Capped | Should -Be 2
        $r.Res.Failed | Should -Be 0
        $r.Res.MaxChecks | Should -Be 3
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Be 'NuGet deprecation: checked 3 of 5 package(s): 0 deprecated, 0 not on nuget.org, 0 not answered, 2 not checked (cap 3)'
    }
    It 'dedupes on id and normalized version, prefers the manifest File, and skips what it cannot send' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $comps = @(
                @{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2.0'; File = 'Microsoft.IdentityModel.JsonWebTokens.dll' }
                @{ Name = 'microsoft.identitymodel.jsonwebtokens'; Version = '7.1.2'; File = 'App.deps.json' }
                @{ Name = 'Bad Id'; Version = '1.0.0'; File = 'App.deps.json' }
                @{ Name = 'Some.Pkg'; Version = '[1.0,2.0)'; File = 'App.csproj' }
            )
            Invoke-TcpkNuGetDeprecationCheck -Components $comps
            @{ Res = Get-TcpkNuGetDeprecationResult; Calls = Get-TcpkTestRegCalls
               Line = Format-TcpkNuGetDeprecationSummary -Result (Get-TcpkNuGetDeprecationResult) }
        }
        $r.Calls.Count | Should -Be 1
        $r.Res.Candidates | Should -Be 1
        $r.Res.Unusable | Should -Be 2
        @($r.Res.Deprecated).Count | Should -Be 1
        $d = @($r.Res.Deprecated)[0]
        $d.Version | Should -Be '7.1.2'
        $d.File | Should -Be 'App.deps.json'
        $d.Inferred | Should -BeFalse
        $r.Line.Level | Should -Be 'INFO'
        $r.Line.Text | Should -Be 'NuGet deprecation: checked 1 of 1 package(s): 1 deprecated, 0 not on nuget.org, 0 not answered, 0 not checked (cap 60), 2 skipped (no NuGet id or version to send)'
    }
    It 'a cached catalog entry skips the catalog fetch, never the registration fetch' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $comps = @(@{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; File = 'App.deps.json' })
            Invoke-TcpkNuGetDeprecationCheck -Components $comps
            $first = $script:TcpkTestNuGet.Calls.ToArray()
            $script:TcpkTestNuGet.Calls.Clear()
            Invoke-TcpkNuGetDeprecationCheck -Components $comps
            $second = $script:TcpkTestNuGet.Calls.ToArray()
            $path = Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'nuget-catalog-cache.json'
            @{ First = $first; Second = $second; Res = Get-TcpkNuGetDeprecationResult; Path = $path
               Under = $path.StartsWith((Get-TcpkWorkDir -Kind 'vulndb'), [StringComparison]::Ordinal)
               Cache = ([IO.File]::ReadAllText($path) | ConvertFrom-Json) }
        }
        $cat = 'https://api.nuget.org/v3/catalog0/data/2025.05.09.21.37.26/microsoft.identitymodel.jsonwebtokens.7.1.2.json'
        $r.First | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/microsoft.identitymodel.jsonwebtokens/7.1.2.json', $cat)
        $r.Second | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/microsoft.identitymodel.jsonwebtokens/7.1.2.json')
        @($r.Res.Deprecated).Count | Should -Be 1
        @(@($r.Res.Deprecated)[0].Reasons) | Should -Be @('Legacy')
        @($r.Res.Deprecated)[0].Message | Should -Be 'Move to latest https://aka.ms/IdentityModel/LTS'
        $r.Under | Should -BeTrue
        $r.Cache.schema | Should -Be 2
        $r.Cache.entries.$cat.deprecated | Should -BeTrue
        $r.Cache.entries.$cat.id | Should -Be 'Microsoft.IdentityModel.JsonWebTokens'
        $r.Cache.entries.$cat.version | Should -Be '7.1.2'
        @($r.Cache.entries.$cat.reasons) | Should -Be @('Legacy')
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $r.Path) -Filter '*.tmp' -Force).Count | Should -Be 0
    }
    It 'a corrupt cache file gives one warning, a fresh lookup and a rebuilt file' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $path = Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'nuget-catalog-cache.json'
            [IO.File]::WriteAllText($path, '{"schema":1,"entries":{ not json')
            $comps = @(@{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.11'; File = 'App.deps.json' })
            $w = @(Invoke-TcpkNuGetDeprecationCheck -Components $comps 3>&1)
            @{ Warn = @($w | ForEach-Object { "$_" }); Calls = $script:TcpkTestNuGet.Calls.ToArray(); Res = Get-TcpkNuGetDeprecationResult
               Cache = ([IO.File]::ReadAllText($path) | ConvertFrom-Json) }
        }
        $r.Warn.Count | Should -Be 1
        $r.Warn[0] | Should -Match 'could not be read .*ignored and rebuilt'
        $r.Calls | Should -Contain 'https://api.nuget.org/v3/catalog0/data/2026.07.07.15.56.11/sqlitepclraw.lib.e_sqlite3.2.1.11.json'
        @(@($r.Res.Deprecated)[0].Reasons) | Should -Be @('CriticalBugs')
        $r.Cache.entries.'https://api.nuget.org/v3/catalog0/data/2026.07.07.15.56.11/sqlitepclraw.lib.e_sqlite3.2.1.11.json'.deprecated | Should -BeTrue
    }
    It 'a cache entry under a URL that is not a catalog URL is not used' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $path = Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'nuget-catalog-cache.json'
            $c = Read-TcpkNuGetCatalogCache
            $c.Entries['https://evil.example/x.json'] = Get-TcpkNuGetCleanEntry -Deprecated $true -Reasons 'Legacy' -PackageId 'Demo.Pkg' -PackageVersion '1.0.0'
            $c.Dirty = $true
            Save-TcpkNuGetCatalogCache -Cache $c
            (Read-TcpkNuGetCatalogCache).Entries.Count
        }
        $r | Should -Be 0
    }
    It 'keeps at most the cap of cache entries, the most recently used' {
        $r = InModuleScope TCPK {
            $keep = $script:TcpkNuGetCacheMax
            $script:TcpkNuGetCacheMax = 2
            try {
                $c = Read-TcpkNuGetCatalogCache
                $now = [DateTimeOffset]::UtcNow
                foreach ($i in 1..4) {
                    $e = Get-TcpkNuGetCleanEntry -Deprecated $false -PackageId "Demo.$i" -PackageVersion '1.0.0'
                    $e['usedUtc'] = $now.AddDays(-$i)
                    $c.Entries["https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/demo.$i.1.0.0.json"] = $e
                }
                $c.Dirty = $true
                Save-TcpkNuGetCatalogCache -Cache $c
                @((Read-TcpkNuGetCatalogCache).Entries.Keys | Sort-Object)
            } finally { $script:TcpkNuGetCacheMax = $keep }
        }
        $r | Should -Be @('https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/demo.1.1.0.0.json',
                          'https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/demo.2.1.0.0.json')
    }
}

Describe 'time limits, catalog timeouts, order and cache identity' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'catalog timeouts are counted apart from registration answers and stop catalog requests after the limit' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic packages. Their registration leaves answer; every catalog leaf times out
            # with the exception shape pwsh 7 gives for -TimeoutSec.
            $comps = foreach ($i in 1..5) {
                $cat = "https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/demo.slow$i.1.0.0.json"
                $null = Add-TcpkTestNuGetPackage "Demo.Slow$i" '1.0.0' $cat $null
                $script:TcpkTestNuGet.Fail[$cat] = [System.Threading.Tasks.TaskCanceledException]::new(
                    'The request was canceled due to the configured HttpClient.Timeout of 8 seconds elapsing. (test)',
                    [TimeoutException]::new('The operation was canceled. (test)'))
                @{ Name = "Demo.Slow$i"; Version = '1.0.0'; File = 'App.deps.json' }
            }
            Invoke-TcpkNuGetDeprecationCheck -Components $comps
            $calls = $script:TcpkTestNuGet.Calls.ToArray()
            @{ Res = Get-TcpkNuGetDeprecationResult; Reg = @(Get-TcpkTestRegCalls)
               Cat = @($calls | Where-Object { $_ -like '*/catalog0/*' })
               Down = (Get-TcpkCveHostDown -Name 'nuget'); CatDown = (Get-TcpkCveHostDown -Name 'nugetcat') }
        }
        $r.Reg.Count | Should -Be 5
        # TcpkCveHostTimeoutLimit (3) catalog timeouts, then no more catalog requests.
        $r.Cat.Count | Should -Be 3
        $r.Down | Should -Be ''
        $r.CatDown | Should -Match '3 requests in a row timed out'
        $r.Res.Checked | Should -Be 5
        $r.Res.Failed | Should -Be 5
        $r.Res.Reason | Should -Be 'catalog entry: api.nuget.org request timed out'
    }
    It 'stops at the time limit, counts the rest as TimeLimited and gives no request more than the time left' {
        $before = InModuleScope TCPK { [int](Get-TcpkScanStats).BudgetStoppedCount }
        $r = InModuleScope TCPK {
            $script:TcpkTestTo = New-Object 'System.Collections.Generic.List[int]'
            Mock Invoke-TcpkNuGetJson { $script:TcpkTestTo.Add($TimeoutSec); Start-Sleep -Milliseconds 1100; Invoke-TcpkTestNuGetFake -Uri $Uri }
            $comps = @(
                @{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' }
                @{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.10'; File = 'App.deps.json' }
            )
            Invoke-TcpkNuGetDeprecationCheck -Components $comps -TimeBudgetSec 1
            @{ Res = Get-TcpkNuGetDeprecationResult; To = $script:TcpkTestTo.ToArray(); Reg = @(Get-TcpkTestRegCalls)
               Line = Format-TcpkNuGetDeprecationSummary -Result (Get-TcpkNuGetDeprecationResult)
               Stops = [int](Get-TcpkScanStats).BudgetStoppedCount }
        }
        $r.Reg | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/microsoft.identitymodel.jsonwebtokens/7.1.2.json')
        $r.To | Should -Be @(1, 1)
        $r.Res.Checked | Should -Be 1
        $r.Res.TimeLimited | Should -Be 2
        $r.Res.TimeBudgetSec | Should -Be 1
        @($r.Res.Deprecated).Count | Should -Be 1
        $r.Line.Level | Should -Be 'WARN'
        $r.Line.Text | Should -Be 'NuGet deprecation: checked 1 of 3 package(s): 1 deprecated, 0 not on nuget.org, 0 not answered, 0 not checked (cap 60), 2 not checked (time limit 1 s)'
        # Reported by the audit's gap finding (deps.nuget-deprecation-incomplete), not by the
        # scan coverage counters, which the audit reads before the CVE step.
        $r.Stops | Should -Be $before
    }
    It 'the default time limit is 2 s per lookup to send, at least 120 s' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $c = @(@{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' })
            Invoke-TcpkNuGetDeprecationCheck -Components $c
            $a = (Get-TcpkNuGetDeprecationResult).TimeBudgetSec
            Invoke-TcpkNuGetDeprecationCheck -Components $c -MaxChecks 1000
            $b = (Get-TcpkNuGetDeprecationResult).TimeBudgetSec
            $many = @(1..70 | ForEach-Object { @{ Name = "Budget.Pkg$_"; Version = '1.0.0'; File = 'App.deps.json' } })
            Mock Invoke-TcpkNuGetJson { $null }
            Invoke-TcpkNuGetDeprecationCheck -Components $many -MaxChecks 1000
            @($a, $b, (Get-TcpkNuGetDeprecationResult).TimeBudgetSec)
        }
        $r | Should -Be @(120, 120, 140)
    }
    It 'checks release versions before prerelease ones within a tier' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic, not deprecated.
            $null = Add-TcpkTestNuGetPackage 'Aaa.Pre' '1.0.0-beta' 'https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/aaa.pre.1.0.0-beta.json' $null
            $null = Add-TcpkTestNuGetPackage 'Zzz.Rel' '1.0.0' 'https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/zzz.rel.1.0.0.json' $null
            $comps = @(@{ Name = 'Aaa.Pre'; Version = '1.0.0-beta'; File = 'App.deps.json' }, @{ Name = 'Zzz.Rel'; Version = '1.0.0'; File = 'App.deps.json' })
            Invoke-TcpkNuGetDeprecationCheck -Components $comps -MaxChecks 1
            @{ Reg = @(Get-TcpkTestRegCalls); Res = Get-TcpkNuGetDeprecationResult }
        }
        $r.Reg | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/zzz.rel/1.0.0.json')
        $r.Res.Capped | Should -Be 1
    }
    It 'a package version that only a DLL names is a lead with the default reason, and the Fix says so' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Invoke-TcpkNuGetDeprecationCheck -Components @(@{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.11'; File = 'SQLitePCLRaw.lib.e_sqlite3.dll' })
            $d = @((Get-TcpkNuGetDeprecationResult).Deprecated)[0]
            @{ D = $d; F = New-TcpkNuGetDeprecationFinding -Entry $d }
        }
        $r.D.Inferred | Should -BeTrue
        $r.D.InferredReason | Should -Match 'not shown that this file came from the nuget\.org package SQLitePCLRaw\.lib\.e_sqlite3 2\.1\.11'
        $r.F.Confidence | Should -Be 'Inferred'
        $r.F.Fix | Should -Match '^Only if SQLitePCLRaw\.lib\.e_sqlite3\.dll comes from the nuget\.org package SQLitePCLRaw\.lib\.e_sqlite3 2\.1\.11 \(see the description\): The owner marked'
    }
    It 'a cached catalog entry is used only for the package version it was read for' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            # Synthetic: the registration leaf of Zzz.Victim names the catalog entry of Aaa.Deprecated.
            $aCat = 'https://api.nuget.org/v3/catalog0/data/2026.12.11.00.00.00/aaa.deprecated.2.0.0.json'
            $null = Add-TcpkTestNuGetPackage 'Aaa.Deprecated' '2.0.0' $aCat @{ reasons = , 'CriticalBugs' }
            $script:TcpkTestNuGet.Docs['https://api.nuget.org/v3/registration5-gz-semver2/zzz.victim/1.0.0.json'] =
                ConvertTo-Json -InputObject ([ordered]@{ catalogEntry = $aCat }) -Compress
            $comps = @(@{ Name = 'Aaa.Deprecated'; Version = '2.0.0'; File = 'App.deps.json' }, @{ Name = 'Zzz.Victim'; Version = '1.0.0'; File = 'App.deps.json' })
            $out = foreach ($run in 1, 2) {
                $script:TcpkTestNuGet.Calls.Clear()
                Invoke-TcpkNuGetDeprecationCheck -Components $comps
                $res = Get-TcpkNuGetDeprecationResult
                @{ Dep = @($res.Deprecated | ForEach-Object { $_.Id }); Failed = $res.Failed; Reason = $res.Reason
                   Cat = @($script:TcpkTestNuGet.Calls.ToArray() | Where-Object { $_ -eq $aCat }).Count }
            }
            , @($out)
        }
        foreach ($run in $r) {
            $run.Dep | Should -Be @('Aaa.Deprecated')
            $run.Failed | Should -Be 1
            $run.Reason | Should -Match 'catalog entry is for Aaa\.Deprecated 2\.0\.0, not this package version'
        }
        # Run 1: fetched for Aaa, then for Zzz (the cached copy belongs to Aaa). Run 2: cache hit
        # for Aaa, fetched again for Zzz.
        $r[0].Cat | Should -Be 2
        $r[1].Cat | Should -Be 1
    }
    It 'a cache file of the earlier layout is not read and is written again in the current one, without a warning' {
        $r = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $path = Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'nuget-catalog-cache.json'
            $cat = 'https://api.nuget.org/v3/catalog0/data/2025.05.09.21.37.26/microsoft.identitymodel.jsonwebtokens.7.1.2.json'
            # Schema 1 (no id or version per entry), here claiming the version is not deprecated.
            [IO.File]::WriteAllText($path, '{"schema":1,"entries":{"' + $cat + '":{"deprecated":false,"reasons":[],"message":"","alternateId":"","alternateRange":"","usedUtc":"2026-12-11T00:00:00.0000000+00:00"}}}')
            $w = @(Invoke-TcpkNuGetDeprecationCheck -Components @(@{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; File = 'App.deps.json' }) 3>&1)
            @{ Warn = $w.Count; Res = Get-TcpkNuGetDeprecationResult; Calls = $script:TcpkTestNuGet.Calls.ToArray()
               Cache = ([IO.File]::ReadAllText($path) | ConvertFrom-Json); Cat = $cat }
        }
        $r.Warn | Should -Be 0
        $r.Calls | Should -Contain $r.Cat
        @($r.Res.Deprecated).Count | Should -Be 1
        $r.Cache.schema | Should -Be 2
        $r.Cache.entries.($r.Cat).version | Should -Be '7.1.2'
    }
}

Describe 'Get-TcpkCveMatches' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'returns the same CVE rows with and without the deprecation check, checks OSV matches first, and -SkipDeprecation sends nothing' {
        $d = New-TcpkTestDir 'deps'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        # TEST-OSV-7001 is a synthetic advisory id.
        $hits = @{ 'newtonsoft.json|13.0.3' = @('TEST-OSV-7001') }
        $on = Invoke-TcpkTestCveDep $d $hits
        InModuleScope TCPK { Reset-TcpkTestNuGet; Add-TcpkTestNuGetLive }
        $off = Invoke-TcpkTestCveDep $d $hits -Skip

        $sig = { param($rows) @($rows | ForEach-Object { "$($_.Cve)|$($_.Package)|$($_.ShippedVersion)|$($_.Severity)|$($_.Confidence)|$($_.Title)|$($_.Summary)|$($_.File)" }) }
        @($on.Rows).Count | Should -Be 1
        (& $sig $on.Rows) | Should -Be (& $sig $off.Rows)
        @($on.Rows | Where-Object { "$($_.Title) $($_.Summary)" -match 'deprecat' }).Count | Should -Be 0

        $on.Dep.Ran | Should -BeTrue
        # App/1.0.0 is the deps.json 'project' entry: the app's own code, never sent to api.nuget.org.
        @($on.Calls | Where-Object { $_ -match '/app/' }).Count | Should -Be 0
        $on.Dep.Candidates | Should -Be 3
        $on.Dep.Checked | Should -Be 3
        @($on.Dep.Deprecated | ForEach-Object { "$($_.Id) $($_.Version)" } | Sort-Object) |
            Should -Be @('Microsoft.IdentityModel.JsonWebTokens 7.1.2', 'SQLitePCLRaw.lib.e_sqlite3 2.1.10')
        @($on.Dep.Deprecated | Where-Object { $_.File -ne 'App.deps.json' -or $_.Inferred }).Count | Should -Be 0
        @($on.Calls | Where-Object { $_ -like '*registration5-gz-semver2*' }) | Should -Be @(
            'https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json'
            'https://api.nuget.org/v3/registration5-gz-semver2/microsoft.identitymodel.jsonwebtokens/7.1.2.json'
            'https://api.nuget.org/v3/registration5-gz-semver2/sqlitepclraw.lib.e_sqlite3/2.1.10.json')

        $off.Calls.Count | Should -Be 0
        $off.Dep.Ran | Should -BeFalse
        $off.Dep.Reason | Should -Be '-SkipDeprecation was set'
    }
    It 'passes -MaxDeprecationChecks through' {
        $d = New-TcpkTestDir 'cap'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            Mock Get-TcpkOsvMatches { }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            $null = Get-TcpkCveMatches -Path $dir -MaxDeprecationChecks 1
            Get-TcpkNuGetDeprecationResult
        }
        $r.Checked | Should -Be 1
        $r.Capped | Should -Be 2
        $r.MaxChecks | Should -Be 1
    }
    It 'a package only a DLL names is a lead: the several-ids reason for a shared DLL, the default reason otherwise' {
        $d = New-TcpkTestDir 'merge'
        Set-TcpkTestFile $d 'readme.txt' 'no manifest here (test)'
        $managed = InModuleScope TCPK {
            # What Get-TcpkManagedNugetComponents returns for these two DLLs.
            $out = New-Object 'System.Collections.Generic.List[object]'
            foreach ($id in @(Get-TcpkNugetIdsForAssembly -AssemblyName 'BouncyCastle.Crypto' -FileName 'BouncyCastle.Crypto.dll')) {
                $out.Add([pscustomobject]@{ Name = $id; Version = '1.8.5'; File = 'BouncyCastle.Crypto.dll'; Assembly = 'BouncyCastle.Crypto'; Group = 'nuget-asm|bouncycastle.crypto|1.8.5' })
            }
            $out.Add([pscustomobject]@{ Name = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; File = 'Microsoft.IdentityModel.JsonWebTokens.dll'
                                        Assembly = 'Microsoft.IdentityModel.JsonWebTokens'; Group = 'nuget-asm|microsoft.identitymodel.jsonwebtokens|7.1.2' })
            # Synthetic deprecation: live, none of these is deprecated at 1.8.5 (checked 2026-12-11).
            # The catalog URLs of the first three are the live ones; BouncyCastle.Crypto 1.8.5 is not on nuget.org.
            $c = 'https://api.nuget.org/v3/catalog0/data/'
            $null = Add-TcpkTestNuGetPackage 'Portable.BouncyCastle' '1.8.5' "$($c)2019.02.08.02.06.34/portable.bouncycastle.1.8.5.json" @{ reasons = , 'Legacy'; alternatePackage = @{ id = 'BouncyCastle.Cryptography'; range = '*' } }
            $null = Add-TcpkTestNuGetPackage 'BouncyCastle' '1.8.5' "$($c)2024.05.14.20.22.23/bouncycastle.1.8.5.json" $null
            $null = Add-TcpkTestNuGetPackage 'BouncyCastle.NetCore' '1.8.5' "$($c)2019.03.18.12.00.14/bouncycastle.netcore.1.8.5.json" $null
            $null = Add-TcpkTestNuGetPackage 'BouncyCastle.Crypto' '1.8.5' "$($c)2026.12.11.00.00.00/bouncycastle.crypto.1.8.5.json" $null
            , $out.ToArray()
        }
        @($managed).Count | Should -Be 5
        $r = Invoke-TcpkTestCveDep $d @{} -Managed $managed
        $r.Dep.Candidates | Should -Be 5
        $dep = @($r.Dep.Deprecated | Sort-Object Id)
        $dep.Count | Should -Be 2
        $dep[0].Id | Should -Be 'Microsoft.IdentityModel.JsonWebTokens'
        # No manifest names it: the id is the assembly name, which proves no nuget.org origin.
        $dep[0].Inferred | Should -BeTrue
        $dep[0].InferredReason | Should -Match 'read from Microsoft\.IdentityModel\.JsonWebTokens\.dll .*no manifest of the app'
        $dep[0].File | Should -Be 'Microsoft.IdentityModel.JsonWebTokens.dll'
        $dep[1].Id | Should -Be 'Portable.BouncyCastle'
        $dep[1].Inferred | Should -BeTrue
        $dep[1].InferredReason | Should -Match 'inferred from BouncyCastle\.Crypto\.dll'
        foreach ($id in 'BouncyCastle', 'Portable.BouncyCastle', 'BouncyCastle.NetCore', 'BouncyCastle.Crypto') { $dep[1].InferredReason | Should -Match ([regex]::Escape($id)) }
        $f = InModuleScope TCPK -Parameters @{ e = $dep[1] } { param($e) New-TcpkNuGetDeprecationFinding -Entry $e }
        $f.Confidence | Should -Be 'Inferred'
        $f.Description | Should -Match 'This is a lead: the package id was inferred from BouncyCastle\.Crypto\.dll'
        $f.Fix | Should -Match '^Only if BouncyCastle\.Crypto\.dll comes from the nuget\.org package Portable\.BouncyCastle 1\.8\.5'
        $f0 = InModuleScope TCPK -Parameters @{ e = $dep[0] } { param($e) New-TcpkNuGetDeprecationFinding -Entry $e }
        $f0.Confidence | Should -Be 'Inferred'
    }
    It 'a package a manifest names is not a lead, and the other ids of its DLL are not looked up' {
        $d = New-TcpkTestDir 'mergemanifest'
        Set-TcpkTestFile $d 'App.deps.json' ('{"libraries":{"Portable.BouncyCastle/1.8.5":{"type":"package"}}}')
        $managed = InModuleScope TCPK {
            $c = 'https://api.nuget.org/v3/catalog0/data/'
            # Synthetic deprecation, as above.
            $null = Add-TcpkTestNuGetPackage 'Portable.BouncyCastle' '1.8.5' "$($c)2019.02.08.02.06.34/portable.bouncycastle.1.8.5.json" @{ reasons = , 'Legacy' }
            $null = Add-TcpkTestNuGetPackage 'BouncyCastle' '1.8.5' "$($c)2024.05.14.20.22.23/bouncycastle.1.8.5.json" $null
            , @(
                [pscustomobject]@{ Name = 'Portable.BouncyCastle'; Version = '1.8.5'; File = 'BouncyCastle.Crypto.dll'; Assembly = 'BouncyCastle.Crypto'; Group = 'nuget-asm|bouncycastle.crypto|1.8.5' }
                [pscustomobject]@{ Name = 'BouncyCastle'; Version = '1.8.5'; File = 'BouncyCastle.Crypto.dll'; Assembly = 'BouncyCastle.Crypto'; Group = 'nuget-asm|bouncycastle.crypto|1.8.5' }
            )
        }
        $r = Invoke-TcpkTestCveDep $d @{} -Managed $managed
        $dep = @($r.Dep.Deprecated)
        $dep.Count | Should -Be 1
        $dep[0].Id | Should -Be 'Portable.BouncyCastle'
        $dep[0].File | Should -Be 'App.deps.json'
        $dep[0].Inferred | Should -BeFalse
        # The manifest says which package the DLL came from: BouncyCastle (DLL only) is not sent.
        $r.Dep.Candidates | Should -Be 1
        @($r.Calls | Where-Object { $_ -like '*/bouncycastle/*' }).Count | Should -Be 0
    }
    It 'the app''s own project is not sent when its DLL carries a shorter version than deps.json' {
        $d = New-TcpkTestDir 'project'
        # Synthetic app: deps.json names it as a project with a 4-part labelled version; the DLL
        # reader keeps 3 numeric parts (_ManagedCve.ps1), so the DLL gives Contoso.App 8.0.27.
        Set-TcpkTestFile $d 'Contoso.App.deps.json' ('{"libraries":{"Contoso.App/8.0.27-servicing.1":{"type":"project"},' +
            '"Newtonsoft.Json/13.0.3":{"type":"package"}}}')
        $managed = @([pscustomobject]@{ Name = 'Contoso.App'; Version = '8.0.27'; File = 'Contoso.App.dll'; Assembly = 'Contoso.App'; Group = 'nuget-asm|contoso.app|8.0.27' })
        $r = Invoke-TcpkTestCveDep $d @{} -Managed $managed
        @($r.Calls | Where-Object { $_ -match 'contoso' }).Count | Should -Be 0
        $r.Dep.Candidates | Should -Be 1
        @($r.Calls | Where-Object { $_ -like '*registration5-gz-semver2*' }) | Should -Be @('https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json')
    }
    It 'maps e_sqlite3.dll to SQLitePCLRaw.lib.e_sqlite3 only where its NuGet package folder names the version, as a lead, OSV included' {
        $d = New-TcpkTestDir 'esqlite'
        # Global packages folder with its .nuspec, and a packages.config folder with its .nupkg.
        New-TcpkTestNativeDll $d 'packages/sqlitepclraw.lib.e_sqlite3/2.1.10/runtimes/win-x64/native/e_sqlite3.dll'
        Set-TcpkTestFile (Join-Path $d 'packages/sqlitepclraw.lib.e_sqlite3/2.1.10') 'sqlitepclraw.lib.e_sqlite3.nuspec' (Get-TcpkTestNuspec 'SQLitePCLRaw.lib.e_sqlite3' '2.1.10')
        New-TcpkTestNativeDll $d 'pkgs/SQLitePCLRaw.lib.e_sqlite3.2.1.11/runtimes/win-x86/native/e_sqlite3.dll'
        Set-TcpkTestFile (Join-Path $d 'pkgs/SQLitePCLRaw.lib.e_sqlite3.2.1.11') 'SQLitePCLRaw.lib.e_sqlite3.2.1.11.nupkg' 'PK'
        # A published app: no version folder, nothing to map.
        New-TcpkTestNativeDll $d 'e_sqlite3.dll'
        New-TcpkTestNativeDll $d 'runtimes/win-x64/native/e_sqlite3.dll'
        # TEST-OSV-7002 is a synthetic advisory id.
        $r = Invoke-TcpkTestCveDep $d @{ 'sqlitepclraw.lib.e_sqlite3|2.1.10' = @('TEST-OSV-7002') }
        $r.Dep.Candidates | Should -Be 2
        $dep = @($r.Dep.Deprecated | Sort-Object Version)
        @($dep | ForEach-Object { "$($_.Id) $($_.Version) $($_.Reasons -join ',')" }) |
            Should -Be @('SQLitePCLRaw.lib.e_sqlite3 2.1.10 Legacy', 'SQLitePCLRaw.lib.e_sqlite3 2.1.11 CriticalBugs')
        @($dep | Where-Object { -not $_.Inferred }).Count | Should -Be 0
        $dep[0].File | Should -Match '^packages[\\/]sqlitepclraw\.lib\.e_sqlite3[\\/]2\.1\.10[\\/]runtimes[\\/]win-x64[\\/]native[\\/]e_sqlite3\.dll$'
        $dep[0].InferredReason | Should -Match 'inferred from the NuGet package folder .*sqlitepclraw\.lib\.e_sqlite3\.nuspec.*carries SQLite''s version'
        $dep[1].InferredReason | Should -Match 'folder SQLitePCLRaw\.lib\.e_sqlite3\.2\.1\.11, SQLitePCLRaw\.lib\.e_sqlite3\.2\.1\.11\.nupkg'
        $rows = @($r.Rows)
        $rows.Count | Should -Be 1
        $rows[0].Cve | Should -Be 'TEST-OSV-7002'
        $rows[0].Confidence | Should -Be 'Inferred'
        $rows[0].Summary | Should -Match 'Version-based lead: the package SQLitePCLRaw\.lib\.e_sqlite3 2\.1\.10 was inferred'
    }
    It 'a manifest that names the package keeps it a manifest component, with no second entry' {
        $d = New-TcpkTestDir 'esqlite-deps'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        New-TcpkTestNativeDll $d 'packages/sqlitepclraw.lib.e_sqlite3/2.1.10/runtimes/win-x64/native/e_sqlite3.dll'
        $r = Invoke-TcpkTestCveDep $d @{}
        $r.Dep.Candidates | Should -Be 3
        $e = @($r.Dep.Deprecated | Where-Object { $_.Id -eq 'SQLitePCLRaw.lib.e_sqlite3' })
        $e.Count | Should -Be 1
        $e[0].File | Should -Be 'App.deps.json'
        $e[0].Inferred | Should -BeFalse
    }
    It 'maps nothing when the package folder does not name the version or its files disagree: <Case>' -ForEach @(
        @{ Case = 'nuspec names another version'; Dll = 'p/sqlitepclraw.lib.e_sqlite3/2.1.10/runtimes/win-x64/native/e_sqlite3.dll'; Spec = 'p/sqlitepclraw.lib.e_sqlite3/2.1.10|SQLitePCLRaw.lib.e_sqlite3|2.1.11' }
        @{ Case = 'nuspec names another package'; Dll = 'p/demo.sqlite/1.0.0/runtimes/win-x64/native/e_sqlite3.dll'; Spec = 'p/demo.sqlite/1.0.0|Demo.Sqlite|1.0.0' }
        @{ Case = 'nuspec not readable'; Dll = 'p/sqlitepclraw.lib.e_sqlite3/2.1.10/runtimes/win-x64/native/e_sqlite3.dll'; Spec = 'p/sqlitepclraw.lib.e_sqlite3/2.1.10|<<|' }
        @{ Case = 'nupkg of another version'; Dll = 'p/SQLitePCLRaw.lib.e_sqlite3.2.1.10/runtimes/win-x64/native/e_sqlite3.dll'; Pkg = 'p/SQLitePCLRaw.lib.e_sqlite3.2.1.10|SQLitePCLRaw.lib.e_sqlite3.2.1.11.nupkg' }
        @{ Case = 'folder of another package'; Dll = 'p/demo.sqlite/1.0.0/runtimes/win-x64/native/e_sqlite3.dll' }
        @{ Case = 'a variant id'; Dll = 'p/SQLitePCLRaw.lib.e_sqlite3.v110_xp.1.1.14/runtimes/win-x64/native/e_sqlite3.dll' }
        @{ Case = 'version folder not under runtimes'; Dll = 'p/sqlitepclraw.lib.e_sqlite3/2.1.10/native/e_sqlite3.dll' }
        @{ Case = 'no version folder'; Dll = 'app/runtimes/win-x64/native/e_sqlite3.dll' }
    ) {
        $d = New-TcpkTestDir 'esqlite-no'
        New-TcpkTestNativeDll $d $Dll
        if ($Spec) {
            $sp = $Spec -split '\|'
            $text = if ($sp[1] -eq '<<') { '<package><metadata><id>' } else { Get-TcpkTestNuspec $sp[1] $sp[2] }
            Set-TcpkTestFile (Join-Path $d $sp[0]) 'x.nuspec' $text
        }
        if ($Pkg) { $pp = $Pkg -split '\|'; Set-TcpkTestFile (Join-Path $d $pp[0]) $pp[1] 'PK' }
        $r = InModuleScope TCPK -Parameters @{ d = $d } { param($d) @(Get-TcpkNativeNugetComponents -Dir $d) }
        @($r).Count | Should -Be 0
    }
    It 'Get-TcpkNativeNugetComponents reads the version from the folder layout or a .nuspec, and gives the canonical id' {
        $d = New-TcpkTestDir 'esqlite-read'
        New-TcpkTestNativeDll $d 'a/sqlitepclraw.lib.e_sqlite3/2.1.10/runtimes/win-arm64/native/e_sqlite3.dll'
        New-TcpkTestNativeDll $d 'b/vendored/runtimes/win-x64/native/e_sqlite3.dll'
        Set-TcpkTestFile (Join-Path $d 'b/vendored') 'SQLitePCLRaw.lib.e_sqlite3.nuspec' (Get-TcpkTestNuspec 'SQLitePCLRaw.lib.e_sqlite3' '2.1.11')
        $r = InModuleScope TCPK -Parameters @{ d = $d } { param($d) @(Get-TcpkNativeNugetComponents -Dir $d | Sort-Object Version) }
        @($r).Count | Should -Be 2
        # The global packages folder spells the id in lower case: the canonical spelling is used.
        "$($r[0].Name) $($r[0].Version)" | Should -BeExactly 'SQLitePCLRaw.lib.e_sqlite3 2.1.10'
        $r[0].Evidence | Should -Match '^folder sqlitepclraw\.lib\.e_sqlite3\\2\.1\.10$'
        "$($r[1].Name) $($r[1].Version)" | Should -BeExactly 'SQLitePCLRaw.lib.e_sqlite3 2.1.11'
        $r[1].Evidence | Should -Be 'SQLitePCLRaw.lib.e_sqlite3.nuspec'
        $r[1].File | Should -Match '^b[\\/]vendored[\\/]runtimes[\\/]win-x64[\\/]native[\\/]e_sqlite3\.dll$'
    }
    It 'never throws when the deprecation step fails' {
        $d = New-TcpkTestDir 'boom'
        Set-TcpkTestFile $d 'App.deps.json' $script:deps
        $r = InModuleScope TCPK -Parameters @{ dir = $d } {
            param($dir)
            Mock Get-TcpkOsvMatches { }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
            Mock Invoke-TcpkNuGetDeprecationCheck { throw 'boom (test)' }
            # -SkipOutdatedCheck: Invoke-TcpkNuGetJson is not mocked here, and the version check
            # would send real requests.
            $w = @(Get-TcpkCveMatches -Path $dir -SkipOutdatedCheck 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
            @{ Warn = @($w | ForEach-Object { "$_" }); Res = Get-TcpkNuGetDeprecationResult }
        }
        ($r.Warn -join ' | ') | Should -Match 'NuGet deprecation check stopped \(boom \(test\)\)'
        $r.Res.Ran | Should -BeFalse
        $r.Res.Reason | Should -Be 'the check stopped: boom (test)'
        (InModuleScope TCPK -Parameters @{ x = $r.Res } { param($x) Format-TcpkNuGetDeprecationSummary -Result $x }).Text |
            Should -Be 'NuGet deprecation: not checked (the check stopped: boom (test))'
    }
}

Describe 'the finding and its verify hint' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'builds the INFO finding for the alternative, CriticalBugs and message cases' {
        $r = InModuleScope TCPK {
            $alt = New-TcpkNuGetDeprecationFinding -Entry ([pscustomobject]@{ Id = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.10'; Reasons = [string[]]'Legacy'
                    Message = 'The ID of this package has changed to SourceGear.sqlite3.'; AlternateId = 'SourceGear.sqlite3'; AlternateRange = '*'
                    File = 'App.deps.json'; Inferred = $false; InferredReason = '' })
            $crit = New-TcpkNuGetDeprecationFinding -Entry ([pscustomobject]@{ Id = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.11'; Reasons = [string[]]'CriticalBugs'
                    Message = ''; AlternateId = ''; AlternateRange = ''; File = 'App.deps.json'; Inferred = $false; InferredReason = '' })
            $msg = New-TcpkNuGetDeprecationFinding -Entry ([pscustomobject]@{ Id = 'Microsoft.IdentityModel.JsonWebTokens'; Version = '7.1.2'; Reasons = [string[]]'Legacy'
                    Message = 'Move to latest https://aka.ms/IdentityModel/LTS'; AlternateId = ''; AlternateRange = ''; File = 'App.deps.json'; Inferred = $false; InferredReason = '' })
            @{ Alt = $alt; Crit = $crit; Msg = $msg }
        }
        $r.Alt.RuleId | Should -Be 'deps.nuget-deprecated'
        $r.Alt.Severity | Should -Be 'INFO'
        $r.Alt.Confidence | Should -Be 'Confirmed'
        $r.Alt.Title | Should -Be 'SQLitePCLRaw.lib.e_sqlite3 2.1.10 is deprecated on NuGet (Legacy)'
        $r.Alt.Evidence | Should -Be "nuget.org: SQLitePCLRaw.lib.e_sqlite3 2.1.10 deprecated; reasons: Legacy; message: 'The ID of this package has changed to SourceGear.sqlite3.'; alternative: SourceGear.sqlite3 (any version)"
        $r.Alt.Fix | Should -Match '^Replace SQLitePCLRaw\.lib\.e_sqlite3 with SourceGear\.sqlite3 \(any version\)'
        @($r.Alt.Cwe) | Should -Be @('CWE-1104')
        $r.Alt.Description | Should -Match 'not a CVE'
        $r.Alt.Description | Should -Match 'Legacy: the package is no longer maintained'
        $r.Crit.Title | Should -Be 'SQLitePCLRaw.lib.e_sqlite3 2.1.11 is deprecated on NuGet (CriticalBugs)'
        $r.Crit.Evidence | Should -Be 'nuget.org: SQLitePCLRaw.lib.e_sqlite3 2.1.11 deprecated; reasons: CriticalBugs'
        $r.Crit.Fix | Should -Match '^The owner marked SQLitePCLRaw\.lib\.e_sqlite3 2\.1\.11 as having critical bugs'
        @($r.Crit.Cwe).Count | Should -Be 0
        $r.Msg.Fix | Should -Match "^Move to a supported version of Microsoft\.IdentityModel\.JsonWebTokens.*Registry message: 'Move to latest https://aka\.ms/IdentityModel/LTS'"
    }
    It 'maps both rules to the Dependencies area and to no known-vulnerability class: <Id>' -ForEach @(
        @{ Id = 'deps.nuget-deprecated' }
        @{ Id = 'deps.nuget-deprecation-incomplete' }
    ) {
        $c = @(InModuleScope TCPK -Parameters @{ id = $Id } { param($id) Get-TcpkCategoryList -RuleId $id })
        $c | Should -Be @('Dependencies')
        # The CVE rules keep theirs.
        @(InModuleScope TCPK { Get-TcpkCategoryList -RuleId 'deps.cve' }) | Should -Contain 'DA9 Using Components with Known Vulnerabilities'
    }
    It 'the gap finding names what was not checked, and is absent when the check reached every package' {
        $r = InModuleScope TCPK {
            $o = @{}
            $full = New-TcpkNuGetDeprecationResultObject
            $full.Ran = $true; $full.Candidates = 3; $full.Checked = 3; $full.MaxChecks = 60; $full.TimeBudgetSec = 120
            $o.Full = New-TcpkNuGetDeprecationGapFinding -Result $full
            $o.None = New-TcpkNuGetDeprecationGapFinding -Result (New-TcpkNuGetDeprecationResultObject)
            $o.Skip = New-TcpkNuGetDeprecationGapFinding -Result (New-TcpkNuGetDeprecationResultObject -Reason '-SkipDeprecation was set')
            $part = New-TcpkNuGetDeprecationResultObject -Reason 'api.nuget.org unreachable (connection refused)'
            $part.Ran = $true; $part.Candidates = 70; $part.Checked = 52; $part.Failed = 2; $part.Capped = 10; $part.TimeLimited = 6
            $part.MaxChecks = 60; $part.TimeBudgetSec = 120
            $o.Part = New-TcpkNuGetDeprecationGapFinding -Result $part
            $o.Stop = New-TcpkNuGetDeprecationGapFinding -Result (New-TcpkNuGetDeprecationResultObject -Reason 'the check stopped: boom (test)')
            $o
        }
        $r.Full | Should -BeNullOrEmpty
        $r.None | Should -BeNullOrEmpty
        $r.Skip | Should -BeNullOrEmpty
        $r.Part.RuleId | Should -Be 'deps.nuget-deprecation-incomplete'
        $r.Part.Severity | Should -Be 'INFO'
        $r.Part.Confidence | Should -Be 'Confirmed'
        $r.Part.File | Should -Be '(NuGet deprecation check)'
        $r.Part.Title | Should -Be 'NuGet deprecation check incomplete: 18 of 70 package version(s) not checked'
        $r.Part.Evidence | Should -Be 'NuGet deprecation: checked 52 of 70 package(s): 0 deprecated, 0 not on nuget.org, 2 not answered (api.nuget.org unreachable (connection refused)), 10 not checked (cap 60), 6 not checked (time limit 120 s)'
        $r.Part.Description | Should -Match ([regex]::Escape('In this run 2 not answered by api.nuget.org (api.nuget.org unreachable (connection refused)), 10 over the cap of 60 lookup(s), 6 after the time limit of 120 s.'))
        $r.Part.Description | Should -Match 'not a clean result'
        $r.Part.Fix | Should -Match ([regex]::Escape('Re-run with network access to api.nuget.org.'))
        $r.Part.Fix | Should -Match ([regex]::Escape('-MaxDeprecationChecks 70'))
        $r.Part.Fix | Should -Match 'time limit'
        $r.Stop.Title | Should -Be 'NuGet deprecation check did not run'
        $r.Stop.Description | Should -Match ([regex]::Escape('The check stopped before it gave a result: the check stopped: boom (test).'))
    }
    It 'the verify hint reads the plain registration hive with id and version from the Evidence' {
        $h = InModuleScope TCPK {
            Get-TcpkVerifyHint -RuleId 'deps.nuget-deprecated' -File 'App.deps.json' `
                -Evidence "nuget.org: SQLitePCLRaw.lib.e_sqlite3 2.1.10 deprecated; reasons: Legacy; alternative: SourceGear.sqlite3 (any version)"
        }
        $h | Should -Match ([regex]::Escape("Invoke-RestMethod -Uri 'https://api.nuget.org/v3/registration5-semver1/sqlitepclraw.lib.e_sqlite3/2.1.10.json'"))
        $h | Should -Match ([regex]::Escape('$dep = (Invoke-RestMethod -Uri $leaf.catalogEntry).deprecation; if ($dep) { $dep | ConvertTo-Json -Depth 4 } else { ''not deprecated'' }'))
        # The Info text names what a version that is not deprecated prints, on 5.1 and 7 alike.
        $h | Should -Match ([regex]::Escape("'not deprecated': the version is not deprecated"))
        $h | Should -Not -Match 'No output'
        $h | Should -Match ([regex]::Escape('https://www.nuget.org/packages/SQLitePCLRaw.lib.e_sqlite3/2.1.10'))
        $code = @(($h -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' })
        $code.Count | Should -Be 1
        $err = $null; $tok = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($h, [ref]$tok, [ref]$err)
        @($err).Count | Should -Be 0
    }
    It 'a SemVer 2.0.0 only version gets the package page, not the SemVer 1.0 hive' {
        $h = InModuleScope TCPK { Get-TcpkVerifyHint -RuleId 'deps.nuget-deprecated' -File 'x' -Evidence 'nuget.org: Demo.Pkg 1.0.0-beta.1 deprecated; reasons: Other' }
        $h | Should -Not -Match 'Invoke-RestMethod'
        $h | Should -Match ([regex]::Escape('https://www.nuget.org/packages/Demo.Pkg/1.0.0-beta.1'))
        $h | Should -Match 'DO THIS MANUALLY'
        $h | Should -Match 'No banner: the version is not deprecated'
        $h | Should -Not -Match "'reasons' listed"
    }
    It 'Evidence that does not pass the id and version rules leaves placeholders and adds no command: <Name>' -ForEach @(
        @{ Name = 'quote in id';      Ev = "nuget.org: x';Invoke-TcpkHintMarker;'x 1.0.0 deprecated" }
        @{ Name = 'subexpression';    Ev = 'nuget.org: $(Invoke-TcpkHintMarker) 1.0.0 deprecated' }
        @{ Name = 'quote in version'; Ev = "nuget.org: Demo.Pkg 1.0.0';Invoke-TcpkHintMarker;' deprecated" }
        @{ Name = 'line feed';        Ev = "nuget.org: Demo.Pkg 1.0.0`nInvoke-TcpkHintMarker deprecated" }
        @{ Name = 'curly quote';      Ev = 'nuget.org: x' + [char]0x2019 + ';Invoke-TcpkHintMarker;' + [char]0x2018 + 'x 1.0.0 deprecated' }
    ) {
        $h = InModuleScope TCPK -Parameters @{ ev = $Ev } { param($ev) Get-TcpkVerifyHint -RuleId 'deps.nuget-deprecated' -File 'App.deps.json' -Evidence $ev }
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($h, [ref]$tok, [ref]$err)
        @($err).Count | Should -Be 0
        $cmds = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $cmds | Should -Not -Contain 'Invoke-TcpkHintMarker'
        @(($h -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' }).Count | Should -BeLessOrEqual 1
        $h | Should -Not -Match 'Invoke-TcpkHintMarker'
    }
}

Describe 'end to end through Invoke-TcpkAudit' {
    BeforeEach { Initialize-TcpkTestCase }

    It 'adds one INFO deps.nuget-deprecated finding, or one gap finding for a capped check, and leaves the CVE line and lookup state unchanged' {
        $dir = New-TcpkTestDir 'audit'
        $tgt = Join-Path $dir 'tgt'; $out1 = Join-Path $dir 'out1'; $out2 = Join-Path $dir 'out2'
        New-Item -ItemType Directory -Path $tgt, $out1, $out2 -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        # The deprecation result the e_sqlite3 2.1.10 record gives, from the fake.
        $depRes = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Invoke-TcpkNuGetDeprecationCheck -Components @(@{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.10'; File = 'App.deps.json' })
            Get-TcpkNuGetDeprecationResult
        }
        @($depRes.Deprecated).Count | Should -Be 1
        # A run cut short by the cap: Newtonsoft.Json 13.0.3 is looked up, e_sqlite3 2.1.10 is not.
        $gapRes = InModuleScope TCPK {
            Mock Invoke-TcpkNuGetJson { Invoke-TcpkTestNuGetFake -Uri $Uri }
            Invoke-TcpkNuGetDeprecationCheck -MaxChecks 1 -Components @(
                @{ Name = 'SQLitePCLRaw.lib.e_sqlite3'; Version = '2.1.10'; File = 'App.deps.json' }
                @{ Name = 'Newtonsoft.Json'; Version = '13.0.3'; File = 'App.deps.json' })
            Get-TcpkNuGetDeprecationResult
        }
        $gapRes.Capped | Should -Be 1
        $out3 = Join-Path $dir 'out3'
        New-Item -ItemType Directory -Path $out3 -Force | Out-Null
        # TEST-OSV-7002 is a synthetic advisory.
        $row = [pscustomobject]@{
            Cve = 'TEST-OSV-7002'; CveAlias = ''; Aliases = , 'TEST-OSV-7002'
            Package = 'Newtonsoft.Json'; ShippedVersion = '13.0.3'; FixedVersion = '99.0.0'
            Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = 'HIGH'; Area = 'Dependency (OSV)'
            Cwe = @(); Title = 'synthetic advisory (test)'; Summary = 'synthetic advisory (test)'
            Kev = $false; References = , 'https://osv.dev/vulnerability/TEST-OSV-7002'; Exploit = $null; File = 'App.deps.json'; Source = 'osv.dev'
        }
        $runs = foreach ($case in @(@{ Out = $out1; Dep = $null }, @{ Out = $out2; Dep = $depRes }, @{ Out = $out3; Dep = $gapRes })) {
            InModuleScope TCPK -Parameters @{ tgt = $tgt; out = $case.Out; dep = $case.Dep; row = $row } {
                param($tgt, $out, $dep, $row)
                $script:TcpkTestDep = $dep
                $script:TcpkTestRow = $row
                Mock Get-TcpkCveMatches {
                    $s = Get-TcpkOsvSession; $s.Inventory = 3; $s.Attempted = $true
                    Reset-TcpkNuGetDeprecationResult
                    if ($null -ne $script:TcpkTestDep) { $script:TcpkNuGetDeprecationResult = $script:TcpkTestDep }
                    $script:TcpkTestRow
                }
                Mock Get-TcpkLibraryCurrency { }
                Mock Invoke-RestMethod { throw 'network must not be used (test)' }
                Mock Invoke-WebRequest { throw 'network must not be used (test)' }
                $txt = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick 6>&1 3>&1 2>$null | Out-String
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{
                    Cve      = @(($txt -split "`r?`n") | Where-Object { $_ -match '^\s*Online CVE:' })
                    Dep      = @(($txt -split "`r?`n") | Where-Object { $_ -match '^\s*NuGet deprecation:' })
                    State    = "$($lk.State)|$($lk.Inventory)|$(@($lk.Reasons) -join ';')"
                    Skips    = [int](Get-TcpkScanStats).CveLookupFailedCount
                    Findings = @((Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
                }
            }
        }
        $base = $runs[0]; $with = $runs[1]
        $base.Cve.Count | Should -Be 1
        $with.Cve | Should -Be $base.Cve
        $with.State | Should -Be $base.State
        $with.Skips | Should -Be $base.Skips
        $base.Dep.Count | Should -Be 0
        $with.Dep.Count | Should -Be 1
        $with.Dep[0].Trim() | Should -Be 'NuGet deprecation: checked 1 of 1 package(s): 1 deprecated, 0 not on nuget.org, 0 not answered, 0 not checked (cap 60)'
        @($base.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-deprecated' }).Count | Should -Be 0
        @($with.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count | Should -Be @($base.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count

        $f = @($with.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-deprecated' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be 'App.deps.json'
        $f[0].Title | Should -Be 'SQLitePCLRaw.lib.e_sqlite3 2.1.10 is deprecated on NuGet (Legacy)'
        $f[0].Evidence | Should -Match '^nuget\.org: SQLitePCLRaw\.lib\.e_sqlite3 2\.1\.10 deprecated; reasons: Legacy; '
        $f[0].Evidence | Should -Match 'alternative: SourceGear\.sqlite3 \(any version\)$'
        $f[0].Fix | Should -Match '^Replace SQLitePCLRaw\.lib\.e_sqlite3 with SourceGear\.sqlite3'
        $cat = InModuleScope TCPK -Parameters @{ id = $f[0].RuleId } { param($id) Get-TcpkCategoryList -RuleId $id }
        $cat | Should -Contain 'Dependencies'
        $hint = InModuleScope TCPK -Parameters @{ f = $f[0] } { param($f) Get-TcpkVerifyHint -RuleId $f.RuleId -File $f.File -Evidence $f.Evidence }
        "$hint" | Should -Match ([regex]::Escape('registration5-semver1/sqlitepclraw.lib.e_sqlite3/2.1.10.json'))
        # A complete check adds no gap finding.
        @($base.Findings + $with.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-deprecation-incomplete' }).Count | Should -Be 0

        # The capped run: one gap finding, no deprecation finding, CVE line and state unchanged.
        $gap = $runs[2]
        $gap.Cve | Should -Be $base.Cve
        $gap.State | Should -Be $base.State
        $gap.Skips | Should -Be $base.Skips
        $gap.Dep.Count | Should -Be 1
        $gap.Dep[0].Trim() | Should -Be 'NuGet deprecation: checked 1 of 2 package(s): 0 deprecated, 0 not on nuget.org, 0 not answered, 1 not checked (cap 1)'
        @($gap.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-deprecated' }).Count | Should -Be 0
        $g = @($gap.Findings | Where-Object { $_.RuleId -eq 'deps.nuget-deprecation-incomplete' })
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'INFO'
        $g[0].Title | Should -Be 'NuGet deprecation check incomplete: 1 of 2 package version(s) not checked'
        $g[0].Evidence | Should -Be $gap.Dep[0].Trim()
        $g[0].Fix | Should -Match ([regex]::Escape('-MaxDeprecationChecks 2'))
        @($gap.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count | Should -Be @($base.Findings | Where-Object { $_.RuleId -like 'cve.*' }).Count
    }
}

Describe 'labels and the hosts each front end declares' {

    It 'a deprecation and its gap finding carry no known-vulnerability label' {
        $r = InModuleScope TCPK {
            [pscustomobject]@{ Dep = (Get-TcpkOwaspDa -RuleId 'deps.nuget-deprecated'); Gap = (Get-TcpkOwaspDa -RuleId 'deps.nuget-deprecation-incomplete')
                               Cve = (Get-TcpkOwaspDa -RuleId 'cve.osv') }
        }
        $r.Dep | Should -Be ''
        $r.Gap | Should -Be ''
        $r.Cve | Should -Match '^DA9 ' -Because 'a CVE match keeps its label'
    }

    It 'the MCP CVE tool skips the check, and the MCP audit tool names api.nuget.org' {
        $mcp = Get-Content -Raw -LiteralPath (Join-Path (Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent) 'Start-TcpkMcpServer.ps1')
        $i = $mcp.IndexOf("'tcpk_cve_match' = {"); $j = $mcp.IndexOf("'tcpk_list_modules' = {")
        $i | Should -BeGreaterThan 0
        $body = $mcp.Substring($i, $j - $i)
        $calls = @($body -split "`n" | Where-Object { $_ -match '^[^#]*Get-TcpkCveMatches -Path' })
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) { $c | Should -Match '-SkipDeprecation\b' }
        $mcp | Should -Match "name = 'tcpk_audit'; description = '[^']*api\.nuget\.org"
    }

    It 'the desktop GUI tooltip names api.nuget.org' {
        $gui = Get-Content -Raw -LiteralPath (Join-Path (Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent) 'Start-TCPKGui.ps1')
        $gui | Should -Match 'SetToolTip\(\$chkOnlineCve, "[^"]*api\.nuget\.org'
    }
}
