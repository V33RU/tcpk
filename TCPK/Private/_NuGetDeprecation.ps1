#requires -Version 5.1
# NuGet deprecation check for the NuGet packages Get-TcpkCveMatches found.
#
# The owner of a package can mark a version deprecated on nuget.org, with one or more reasons
# (Legacy: no longer maintained, CriticalBugs: bugs that make it unsuitable for use, Other),
# an optional message and an optional alternate package. That is not a CVE and OSV does not
# carry it, so an empty CVE result says nothing about it. This is the NuGet side of the npm
# check (Get-TcpkNpmDeprecation in _EcosystemCve.ps1).
#
# Where the deprecation lives (measured 2026-12-11):
#   registration leaf  https://api.nuget.org/v3/registration5-gz-semver2/<id lower>/<version>.json
#                      about 350 bytes gzip. Its catalogEntry is the URL of the catalog leaf.
#   catalog leaf       https://api.nuget.org/v3/catalog0/data/<date>/<id>.<version>.json
#                      15-18 KB, not gzip. Holds 'deprecation' when the version is deprecated.
# The package's registration index.json carries the same data for every version, but it is up
# to about 900 KB of JSON (126 versions of Microsoft.IdentityModel.JsonWebTokens), and its
# pages are not always inline, which costs another fetch. Two small documents per package are
# much cheaper to fetch and to parse on Windows PowerShell 5.1, so the leaf is used.
#
# Catalog leaves never change: a metadata change such as a new deprecation writes a new leaf
# with a new dated URL, and the registration leaf then points at it. So the fields read from a
# catalog leaf are cached by its URL, and the registration leaf is fetched live on every run.
#
# Every response of a '-gz-' hive is gzip, whatever the request asked for. The HTTP call below
# never unpacks anything, so the body is checked for the gzip magic bytes and unpacked here.
#
# Only the package id and version go to api.nuget.org. An id read from a DLL is its assembly
# name, which can be the vendor's own. Registry text is untrusted: it is stripped of control
# and format characters and capped before it reaches a finding.
#
# Time: each request has its own deadline for headers and body together (8 s by default),
# registration and catalog requests are tracked as two hosts ('nuget' and 'nugetcat') so an
# answer from one does not hide timeouts of the other, and the whole run has a wall-clock limit
# (Invoke-TcpkNuGetDeprecationCheck -TimeBudgetSec).

$script:TcpkNuGetRegBase = 'https://api.nuget.org/v3/registration5-gz-semver2/'
# A package id TCPK builds a URL from. \z, not $: '$' also matches before a final line feed.
$script:TcpkNuGetIdRx = '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z'
# 2: each entry also holds the package id and version it was read for.
$script:TcpkNuGetCacheSchema = 2
$script:TcpkNuGetCacheMax = 20000
# Largest body read, as received and again after unpacking. A catalog leaf is under 20 KB.
$script:TcpkNuGetBodyMax = 8388608
$script:TcpkNuGetDeprecationResult = $null

# $true when $Id is a NuGet package id TCPK will put in a URL.
function Test-TcpkNuGetId {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Id)
    if (-not $Id) { return $false }
    return [bool]($Id -cmatch $script:TcpkNuGetIdRx)
}

# NuGet's normalized version, as used in registration URLs, or '' when $Version is not a NuGet
# version. Build metadata ('+abc') is dropped, numeric parts lose their leading zeros, a
# missing minor or patch part becomes 0, a fourth part that is 0 is dropped, a prerelease label
# is kept, and the result is lower-case. 13.0.4+abc123 -> 13.0.4, 1.0 -> 1.0.0,
# 1.2.3.0 -> 1.2.3, 1.2.3.4 stays, 01.02.03 -> 1.2.3, 1.0.0-Beta.1 -> 1.0.0-beta.1.
function ConvertTo-TcpkNuGetVersion {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Version)
    if (-not $Version) { return '' }
    $v = $Version.Trim()
    $plus = $v.IndexOf('+')
    if ($plus -ge 0) { $v = $v.Substring(0, $plus) }
    $m = [regex]::Match($v, '^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\z')
    if (-not $m.Success) { return '' }
    $nums = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 1; $i -le 4; $i++) {
        $g = $m.Groups[$i]
        if (-not $g.Success) {
            if ($i -le 3) { $nums.Add('0') }
            continue
        }
        $n = 0
        if (-not [int]::TryParse($g.Value, [ref]$n)) { return '' }
        $nums.Add("$n")
    }
    $out = "$($nums[0]).$($nums[1]).$($nums[2])"
    if ($nums.Count -eq 4 -and $nums[3] -ne '0') { $out += ".$($nums[3])" }
    if ($m.Groups[5].Success) { $out += '-' + $m.Groups[5].Value }
    return $out.ToLowerInvariant()
}

# One line of registry text, safe to put in a finding: control, format (bidi and zero-width),
# surrogate and line or paragraph separator characters become spaces, runs of white space
# become one, and the result is cut to $Max characters ('...' marks a cut).
function ConvertTo-TcpkNuGetText {
    [CmdletBinding()] param([AllowNull()]$Value, [int]$Max = 300)
    if ($null -eq $Value) { return '' }
    $s = "$Value"
    if ($s.Length -gt 65536) { $s = $s.Substring(0, 65536) }
    $s = [regex]::Replace($s, '[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]', ' ')
    $s = [regex]::Replace($s, '\s+', ' ').Trim()
    if ($Max -gt 3 -and $s.Length -gt $Max) { $s = $s.Substring(0, $Max - 3).TrimEnd() + '...' }
    return $s
}

# $true when $Url is a catalog leaf on api.nuget.org. A registration leaf names the catalog
# leaf to fetch next, and nothing else may be fetched on its say-so: a hostile or broken
# response must not make TCPK request an arbitrary URL.
function Test-TcpkNuGetCatalogUrl {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Url)
    if (-not $Url -or $Url.Length -gt 1024) { return $false }
    if ($Url -cnotmatch '^https://api\.nuget\.org/v3/catalog0/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.json\z') { return $false }
    if ($Url -match '/\.{1,2}(?:/|\z)') { return $false }
    $u = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return $false }
    if ($u.Scheme -ne 'https' -or $u.Host -ne 'api.nuget.org' -or -not $u.IsDefaultPort) { return $false }
    return $u.AbsolutePath.StartsWith('/v3/catalog0/', [StringComparison]::Ordinal)
}

# $true when a component's File label names a DLL or EXE (an identity read from a binary),
# $false for a manifest such as App.deps.json or packages.config. A label can end with the
# bundle it came from: 'Foo.dll [single-file bundle of App.exe]'.
function Test-TcpkNuGetBinaryLabel {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$File)
    return [bool]("$File" -match '(?i)\.(?:dll|exe)(?:\s+\[[^\]]*\])?\s*\z')
}

# The fields TCPK keeps from a deprecation, cleaned. Used for registry data and for cache
# entries alike, so a tampered cache file gets the same treatment as the registry.
# -PackageId / -PackageVersion: the package version the catalog entry was checked to be about
# ('' when not a valid id or version). A cache hit is used only for that same package version.
function Get-TcpkNuGetCleanEntry {
    [CmdletBinding()]
    param([bool]$Deprecated, [AllowNull()]$Reasons, [AllowNull()]$Message,
          [AllowNull()]$AlternateId, [AllowNull()]$AlternateRange,
          [AllowNull()]$PackageId, [AllowNull()]$PackageVersion)
    $pkgId = "$PackageId"
    if (-not (Test-TcpkNuGetId -Id $pkgId)) { $pkgId = '' }
    $pver = ConvertTo-TcpkNuGetVersion -Version "$PackageVersion"
    $rs = New-Object 'System.Collections.Generic.List[string]'
    $msg = ''; $alt = ''; $range = ''
    if ($Deprecated) {
        foreach ($r in @($Reasons)) {
            if ($rs.Count -ge 5) { break }
            $t = ConvertTo-TcpkNuGetText -Value $r -Max 40
            if ($t -and -not $rs.Contains($t)) { $rs.Add($t) }
        }
        $msg = ConvertTo-TcpkNuGetText -Value $Message -Max 300
        $a = "$AlternateId"
        if (Test-TcpkNuGetId -Id $a) {
            $alt = $a
            $range = ConvertTo-TcpkNuGetText -Value $AlternateRange -Max 60
        }
    }
    return @{ deprecated = $Deprecated; reasons = $rs.ToArray(); message = $msg
              alternateId = $alt; alternateRange = $range; id = $pkgId; version = $pver
              usedUtc = [DateTimeOffset]::UtcNow }
}

# Bytes of a response body -> the parsed JSON object. Gzip is unpacked when the body starts
# with 1F 8B, with a cap on the unpacked size. Throws when the body is not a JSON object.
function ConvertFrom-TcpkNuGetBody {
    [CmdletBinding()] param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { throw 'api.nuget.org sent an empty body' }
    $data = $Bytes
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0x1F -and $Bytes[1] -eq 0x8B) {
        $in = [System.IO.MemoryStream]::new($Bytes)
        $gz = [System.IO.Compression.GZipStream]::new($in, [System.IO.Compression.CompressionMode]::Decompress)
        $buf = [System.IO.MemoryStream]::new()
        try {
            $chunk = New-Object byte[] 65536
            while ($true) {
                $n = $gz.Read($chunk, 0, $chunk.Length)
                if ($n -le 0) { break }
                $buf.Write($chunk, 0, $n)
                if ($buf.Length -gt $script:TcpkNuGetBodyMax) { throw "api.nuget.org body unpacks to more than $script:TcpkNuGetBodyMax bytes; not read" }
            }
            $data = $buf.ToArray()
        } finally {
            $gz.Dispose(); $in.Dispose(); $buf.Dispose()
        }
    }
    if ($data.Length -gt $script:TcpkNuGetBodyMax) { throw "api.nuget.org body is larger than $script:TcpkNuGetBodyMax bytes; not read" }
    $text = (New-Object System.Text.UTF8Encoding($false)).GetString($data)
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    $obj = $text | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $obj -or $obj -is [string] -or $obj -is [ValueType] -or $obj -is [array]) { throw 'api.nuget.org sent a body that is not a JSON object' }
    return $obj
}

# $true when $Task finished (or failed) before $Clock reached $LimitMs milliseconds. Waits in
# slices of at most 200 ms: PowerShell sees a stop (Ctrl+C, PowerShell.Stop()) only between
# statements, and the caller's finally block then aborts the request.
function Wait-TcpkNuGetTask {
    [CmdletBinding()] param([Parameter(Mandatory)]$Task, [Parameter(Mandatory)]$Clock, [long]$LimitMs)
    while (-not $Task.IsCompleted) {
        $left = $LimitMs - $Clock.ElapsedMilliseconds
        if ($left -le 0) { return $false }
        if ($left -gt 200) { $left = 200 }
        $null = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]]@($Task), [int]$left)
    }
    return $true
}

function New-TcpkNuGetTimeout {
    [CmdletBinding()] param([string]$Uri, [int]$TimeoutSec)
    New-Object System.TimeoutException ("api.nuget.org did not send the whole answer within $TimeoutSec s; request stopped: " +
                                         (ConvertTo-TcpkNuGetText -Value $Uri -Max 200))
}

# Reads $Stream to its end, at most $Max bytes and only until $Clock reaches $LimitMs. Returns
# the bytes. Throws when there are more than $Max bytes, and a TimeoutException when time runs
# out (the caller then aborts the request, which ends the pending read).
function Read-TcpkNuGetStream {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Stream, [long]$Max, [Parameter(Mandatory)]$Clock, [long]$LimitMs, [string]$Uri, [int]$TimeoutSec)
    $buf = New-Object byte[] 65536
    $ms = New-Object System.IO.MemoryStream
    try {
        while ($true) {
            $rt = $Stream.ReadAsync($buf, 0, $buf.Length)
            if (-not (Wait-TcpkNuGetTask -Task $rt -Clock $Clock -LimitMs $LimitMs)) { throw (New-TcpkNuGetTimeout -Uri $Uri -TimeoutSec $TimeoutSec) }
            if ($rt.IsFaulted) { throw $rt.Exception.InnerException }
            if ($rt.IsCanceled) { throw (New-TcpkNuGetTimeout -Uri $Uri -TimeoutSec $TimeoutSec) }
            $n = [int]$rt.Result
            if ($n -le 0) { break }
            if ($ms.Length + $n -gt $Max) { throw "api.nuget.org body is larger than $Max bytes; not read" }
            $ms.Write($buf, 0, $n)
        }
        return , $ms.ToArray()
    } finally {
        $ms.Dispose()
    }
}

# The only network call of this file and of _NuGetMeta.ps1: GET $Uri and return the body of an
# HTTP 200 answer as bytes, gzip not unpacked. Throws on any failure; the callers classify it
# with Register-TcpkCveHostFailure, Get-TcpkConnectionFailureKind and Get-TcpkHttpStatusCode
# (_Osv.ps1). Windows PowerShell 5.1 and pwsh 7 run the same code:
#   HttpWebRequest, not Invoke-WebRequest. pwsh 7's Invoke-WebRequest unpacks gzip and reads the
#     whole body into memory before TCPK sees it (measured on 7.7.1: a 261 KB gzip body that
#     unpacks to 256 MB took the process from 332 to 3722 MB). Here nothing is unpacked, a
#     Content-Length over TcpkNuGetBodyMax is refused unread, and the body is read in 64 KB
#     steps up to that cap.
#   -TimeoutSec is one deadline for headers and body together (8 s when 0 or less). Each wait
#     gets only the time left, then the request is aborted. Invoke-WebRequest on 5.1 has no
#     -OperationTimeoutSeconds, and HttpWebRequest.ReadWriteTimeout does not apply to the
#     asynchronous reads used here, so this deadline is what bounds a stalled body on both.
#   User-Agent TCPK/<module version>, as for the LLM providers; HttpWebRequest sends none of its own.
#   No redirects. The proxy is the default one (WebRequest.DefaultWebProxy: system settings,
#     or the http_proxy / https_proxy variables on pwsh 7), as for Invoke-WebRequest. TLS 1.2
#     is added to the allowed protocols when missing.
#   Any status other than 200 (404, 500, a 3xx) throws a WebException (ProtocolError) with the
#     response left open: a disposed response reads as status 0 (seen on pwsh 7.7.1), and
#     Get-TcpkHttpStatusCode needs the status. Its body is read first, up to 64 KB, so the
#     connection is released.
#   A pipeline stop (Ctrl+C) is seen within 200 ms (Wait-TcpkNuGetTask) and aborts the request.
function Invoke-TcpkNuGetHttpGet {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [int]$TimeoutSec = 8)
    if ($TimeoutSec -le 0) { $TimeoutSec = 8 }
    $u = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$u) -or ($u.Scheme -ne 'https' -and $u.Scheme -ne 'http')) {
        throw "not an http or https URL, not requested: $(ConvertTo-TcpkNuGetText -Value $Uri -Max 200)"
    }
    # api.nuget.org needs TLS 1.2. Windows PowerShell 5.1 on an older .NET Framework may not
    # offer it, so it is added to what is already allowed. The value is never replaced, and a
    # value of 0 (SystemDefault: the OS decides, TLS 1.3 included) is left alone.
    try {
        $sp = [Net.ServicePointManager]::SecurityProtocol
        if ([int]$sp -ne 0 -and ([int]($sp -band [Net.SecurityProtocolType]::Tls12)) -eq 0) {
            [Net.ServicePointManager]::SecurityProtocol = $sp -bor [Net.SecurityProtocolType]::Tls12
        }
    } catch {
        Write-Verbose "TLS 1.2 could not be added to the allowed protocols: $($_.Exception.Message)"
    }
    $limit = [long]$TimeoutSec * 1000
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $req = [System.Net.WebRequest]::CreateHttp($u)
    $req.Method = 'GET'
    $req.AllowAutoRedirect = $false
    $req.AutomaticDecompression = [System.Net.DecompressionMethods]::None
    $req.Timeout = [int]$limit
    $req.ReadWriteTimeout = [int]$limit
    $ua = 'TCPK'
    try { $mv = "$(Get-TcpkModuleVersion)"; if ($mv -and $mv -ne 'unknown') { $ua = "TCPK/$mv" } } catch { Write-Verbose "module version not read: $($_.Exception.Message)" }
    $req.UserAgent = $ua
    $resp = $null; $stream = $null; $whole = $false
    try {
        $t = $req.GetResponseAsync()
        if (-not (Wait-TcpkNuGetTask -Task $t -Clock $clock -LimitMs $limit)) { throw (New-TcpkNuGetTimeout -Uri $Uri -TimeoutSec $TimeoutSec) }
        if ($t.IsCanceled) { throw (New-TcpkNuGetTimeout -Uri $Uri -TimeoutSec $TimeoutSec) }
        if ($t.IsFaulted) {
            $e = $t.Exception.InnerException
            # HttpWebRequest can time out just before our deadline wait returns.
            # Preserve HTTP responses and unrelated transport failures.
            if ($e -is [System.Net.WebException] -and $null -eq $e.Response -and
                ($e.Status -eq [System.Net.WebExceptionStatus]::Timeout -or
                 ($e.Status -eq [System.Net.WebExceptionStatus]::RequestCanceled -and $clock.ElapsedMilliseconds -ge $limit))) {
                throw (New-TcpkNuGetTimeout -Uri $Uri -TimeoutSec $TimeoutSec)
            }
            if ($e -is [System.Net.WebException] -and $null -ne $e.Response) {
                $es = $null
                try {
                    $es = $e.Response.GetResponseStream()
                    $null = Read-TcpkNuGetStream -Stream $es -Max 65536 -Clock $clock -LimitMs $limit -Uri $Uri -TimeoutSec $TimeoutSec
                    $whole = $true
                } catch {
                    Write-Verbose "error body of $Uri not read: $($_.Exception.Message)"
                } finally {
                    if ($null -ne $es) { try { $es.Dispose() } catch { Write-Verbose "error body not closed: $($_.Exception.Message)" } }
                }
            }
            throw $e
        }
        $resp = $t.Result
        $code = 0
        try { $code = [int]$resp.StatusCode } catch { $code = 0 }
        if ($code -ne 200) {
            # Any other status (a 3xx: redirects are not followed) is an HTTP answer as well, so
            # it throws the same WebException shape as a 404, with the response left open.
            $stream = $resp.GetResponseStream()
            try {
                $null = Read-TcpkNuGetStream -Stream $stream -Max 65536 -Clock $clock -LimitMs $limit -Uri $Uri -TimeoutSec $TimeoutSec
                $whole = $true
            } catch {
                Write-Verbose "body of HTTP $code from $Uri not read: $($_.Exception.Message)"
            }
            $open = $resp; $resp = $null
            throw (New-Object System.Net.WebException ("api.nuget.org answered HTTP $code instead of 200 for $Uri", $null,
                                                       [System.Net.WebExceptionStatus]::ProtocolError, $open))
        }
        if ($resp.ContentLength -gt $script:TcpkNuGetBodyMax) { throw "api.nuget.org body is larger than $script:TcpkNuGetBodyMax bytes; not read" }
        $stream = $resp.GetResponseStream()
        $bytes = Read-TcpkNuGetStream -Stream $stream -Max $script:TcpkNuGetBodyMax -Clock $clock -LimitMs $limit -Uri $Uri -TimeoutSec $TimeoutSec
        $whole = $true
        return , $bytes
    } finally {
        # A body not read to its end: abort first, so closing the response does not wait to
        # drain it and the connection is not reused.
        if (-not $whole) { try { $req.Abort() } catch { Write-Verbose "request not aborted: $($_.Exception.Message)" } }
        if ($null -ne $stream) { try { $stream.Dispose() } catch { Write-Verbose "body not closed: $($_.Exception.Message)" } }
        if ($null -ne $resp) { try { $resp.Dispose() } catch { Write-Verbose "response not closed: $($_.Exception.Message)" } }
    }
}

# GET $Uri on api.nuget.org (Invoke-TcpkNuGetHttpGet) and return the parsed JSON object. Throws
# on any failure, as Invoke-TcpkNuGetHttpGet and ConvertFrom-TcpkNuGetBody do.
function Invoke-TcpkNuGetJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [int]$TimeoutSec = 8)
    $bytes = Invoke-TcpkNuGetHttpGet -Uri $Uri -TimeoutSec $TimeoutSec
    return (ConvertFrom-TcpkNuGetBody -Bytes $bytes)
}

# Why a request to api.nuget.org failed, in the words the report uses. $Kind is what
# Register-TcpkCveHostFailure returned for it, so call this after that. -HostKey is the host
# state name the request was registered under ('nuget' or 'nugetcat').
function Get-TcpkNuGetFailureCause {
    [CmdletBinding()] param([string]$Kind, $Failure, [string]$HostKey = 'nuget')
    if ($Kind -eq 'http') {
        $code = Get-TcpkHttpStatusCode $Failure
        if ($code -gt 0) { return "api.nuget.org returned an error (HTTP $code)" }
        return 'api.nuget.org returned an HTTP error'
    }
    $down = ''
    if ($Kind -eq 'connect' -or $Kind -eq 'timeout') { $down = Get-TcpkCveHostDown -Name $HostKey }
    if ($down) { return "api.nuget.org unreachable ($down)" }
    if ($Kind -eq 'timeout') { return 'api.nuget.org request timed out' }
    $e = $Failure
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    $msg = ''
    if ($null -ne $e) { try { $msg = ConvertTo-TcpkNuGetText -Value $e.Message -Max 160 } catch { $msg = '' } }
    if ($msg) { return "api.nuget.org request failed ($msg)" }
    return 'api.nuget.org request failed'
}

# ----- catalog leaf cache -----
# One file, <tool folder>\work\vulndb\nuget-catalog-cache.json, never a profile or temp path:
#   { schema, entries: { <catalog leaf URL>: { id, version, deprecated, reasons, message,
#                                              alternateId, alternateRange, usedUtc } } }
# id and version are the package version the leaf was checked to be about when it was fetched.
# Read once per run and written once at the end through a temp file in the same folder. At
# most TcpkNuGetCacheMax entries are kept, the most recently used ones.

function Get-TcpkNuGetCatalogCachePath {
    [CmdletBinding()] param()
    Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'nuget-catalog-cache.json'
}

# @{ Entries = @{ url -> entry }; Dirty; Path }. Never throws. An unreadable or corrupt file
# gives one warning and an empty cache that is written again at the end of the run.
function Read-TcpkNuGetCatalogCache {
    [CmdletBinding()] param()
    $c = @{ Entries = @{}; Dirty = $false; Path = '' }
    try { $c.Path = Get-TcpkNuGetCatalogCachePath }
    catch {
        Write-Warning "NuGet catalog cache not used, the work folder is not available ($($_.Exception.Message)). Every catalog entry is fetched."
        return $c
    }
    try {
        if (-not [IO.File]::Exists($c.Path)) { return $c }
        $j = [IO.File]::ReadAllText($c.Path) | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $j -or $null -eq $j.PSObject.Properties['schema']) { throw 'not a TCPK NuGet catalog cache' }
        if ("$($j.schema)" -ne "$script:TcpkNuGetCacheSchema") {
            # Another layout: nothing in it is read, and the file is written again.
            $c.Dirty = $true
            return $c
        }
        if ($null -ne $j.entries) {
            foreach ($p in $j.entries.PSObject.Properties) {
                $v = $p.Value
                if ($null -eq $v -or -not (Test-TcpkNuGetCatalogUrl -Url $p.Name)) { continue }
                $e = Get-TcpkNuGetCleanEntry -Deprecated ($v.deprecated -eq $true) -Reasons $v.reasons -Message $v.message `
                        -AlternateId $v.alternateId -AlternateRange $v.alternateRange -PackageId $v.id -PackageVersion $v.version
                # An entry that does not say which package version it is about is never used.
                if (-not $e.id -or -not $e.version) { $c.Dirty = $true; continue }
                $when = ConvertTo-TcpkUtcDate $v.usedUtc
                if ($null -eq $when) { $when = [DateTimeOffset]::MinValue }
                $e['usedUtc'] = $when
                $c.Entries[$p.Name] = $e
            }
        }
    } catch {
        Write-Warning "NuGet catalog cache '$($c.Path)' could not be read ($($_.Exception.Message)); it is ignored and rebuilt."
        $c.Entries = @{}
        $c.Dirty = $true
    }
    return $c
}

# Writes the cache when it changed. Never throws: a failed write is a warning.
function Save-TcpkNuGetCatalogCache {
    [CmdletBinding()] param([AllowNull()]$Cache)
    if ($null -eq $Cache -or -not $Cache.Dirty -or -not $Cache.Path) { return }
    try {
        $keys = @($Cache.Entries.Keys | ForEach-Object { "$_" })
        if ($keys.Count -gt $script:TcpkNuGetCacheMax) {
            $keys = @($keys | Sort-Object -Property @{ Expression = { $Cache.Entries[$_].usedUtc }; Descending = $true } |
                      Select-Object -First $script:TcpkNuGetCacheMax)
        }
        $entries = [ordered]@{}
        foreach ($k in ($keys | Sort-Object)) {
            $e = $Cache.Entries[$k]
            $when = $e.usedUtc
            if ($when -isnot [DateTimeOffset]) { $when = [DateTimeOffset]::UtcNow }
            $entries[$k] = [ordered]@{
                id             = "$($e.id)"
                version        = "$($e.version)"
                deprecated     = [bool]$e.deprecated
                reasons        = [string[]]$e.reasons
                message        = "$($e.message)"
                alternateId    = "$($e.alternateId)"
                alternateRange = "$($e.alternateRange)"
                usedUtc        = $when.ToString('o')
            }
        }
        $doc = [ordered]@{ schema = $script:TcpkNuGetCacheSchema; entries = $entries }
        $json = ConvertTo-Json -InputObject $doc -Depth 6 -Compress
        Write-TcpkOsvCacheFile -Path $Cache.Path -Text $json
        $Cache.Dirty = $false
    } catch {
        Write-Warning "NuGet catalog cache not saved ($($_.Exception.Message)); the next run fetches those catalog entries again."
    }
}

# ----- one package version -----

# Deprecation of one package version on nuget.org. Never throws. Returns
#   Id, Version (normalized), State, Reasons, Message, AlternateId, AlternateRange, Error
# State: 'deprecated', 'ok' (not deprecated), 'not-found' (nuget.org has no such package
# version: HTTP 404), 'failed' (Error says why; nothing is known about the package).
# -Cache is a Read-TcpkNuGetCatalogCache result; without it every catalog leaf is fetched.
# Each request checks its host state first and records its outcome there: 'nuget' for the
# registration leaf, 'nugetcat' for the catalog leaf. Two names, so that registration answers
# do not reset the count of catalog timeouts in a row (and the reverse).
function Get-TcpkNuGetDeprecation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Id,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Version,
        [AllowNull()][hashtable]$Cache,
        [int]$TimeoutSec = 8
    )
    $norm = ConvertTo-TcpkNuGetVersion -Version $Version
    $shownVer = $norm
    if (-not $shownVer) { $shownVer = ConvertTo-TcpkNuGetText -Value $Version -Max 60 }
    $res = [pscustomobject]@{
        Id = (ConvertTo-TcpkNuGetText -Value $Id -Max 128); Version = $shownVer; State = 'failed'
        Reasons = [string[]]@(); Message = ''; AlternateId = ''; AlternateRange = ''; Error = ''
    }
    if (-not (Test-TcpkNuGetId -Id $Id)) { $res.Error = 'not a NuGet package id; not looked up'; return $res }
    if (-not $norm) { $res.Error = 'not a NuGet version; not looked up'; return $res }

    # Registration leaf: fetched live, it is what changes when a deprecation is added.
    $down = Get-TcpkCveHostDown -Name 'nuget'
    if ($down) { $res.Error = "not requested: api.nuget.org did not answer earlier in this run ($down)"; return $res }
    $leafUrl = "$script:TcpkNuGetRegBase$($Id.ToLowerInvariant())/$norm.json"
    $leaf = $null
    try {
        $leaf = Invoke-TcpkNuGetJson -Uri $leafUrl -TimeoutSec $TimeoutSec
        Set-TcpkCveHostAnswered -Name 'nuget'
    } catch {
        $why = ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160
        $kind = Register-TcpkCveHostFailure -Name 'nuget' -Failure $_ -Reason $why
        if ((Get-TcpkHttpStatusCode $_) -eq 404) { $res.State = 'not-found'; return $res }
        $res.Error = Get-TcpkNuGetFailureCause -Kind $kind -Failure $_
        return $res
    }
    $ce = $null
    if ($null -ne $leaf -and $null -ne $leaf.PSObject.Properties['catalogEntry']) { $ce = $leaf.catalogEntry }
    if ($null -ne $ce -and $ce -isnot [string] -and $null -ne $ce.PSObject.Properties['@id']) { $ce = $ce.'@id' }
    $ce = "$ce"
    if (-not (Test-TcpkNuGetCatalogUrl -Url $ce)) {
        $shown = ConvertTo-TcpkNuGetText -Value $ce -Max 120
        if (-not $shown) { $shown = '(none)' }
        $res.Error = "the registration entry names a catalog entry that is not an api.nuget.org catalog URL ($shown); not followed"
        return $res
    }

    # Catalog leaf: never changes, so a cached copy is as good as a fetch. A cached copy is used
    # only for the package version it was checked against when it was fetched: a registration
    # entry that names the catalog entry of another package must not get that package's data.
    $entry = $null
    $hasCache = ($null -ne $Cache -and $Cache.Entries -is [hashtable])
    if ($hasCache -and $Cache.Entries.ContainsKey($ce)) {
        $hit = $Cache.Entries[$ce]
        if ("$($hit.id)" -ieq $Id -and "$($hit.version)" -eq $norm) {
            $entry = $hit
            $entry['usedUtc'] = [DateTimeOffset]::UtcNow
            $Cache.Dirty = $true
        }
    }
    if ($null -eq $entry) {
        $down = Get-TcpkCveHostDown -Name 'nugetcat'
        if ($down) { $res.Error = "catalog entry not requested: api.nuget.org did not answer earlier in this run ($down)"; return $res }
        $cat = $null
        try {
            $cat = Invoke-TcpkNuGetJson -Uri $ce -TimeoutSec $TimeoutSec
            Set-TcpkCveHostAnswered -Name 'nugetcat'
        } catch {
            $why = ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160
            # The registration leaf just answered, so the host is up: like the OSV list chunks,
            # one slow catalog entry does not stop the others before TcpkCveHostTimeoutLimit.
            $kind = Register-TcpkCveHostFailure -Name 'nugetcat' -Failure $_ -Reason $why -TimeoutsBeforeAnswer $script:TcpkCveHostTimeoutLimit
            $res.Error = "catalog entry: $(Get-TcpkNuGetFailureCause -Kind $kind -Failure $_ -HostKey 'nugetcat')"
            return $res
        }
        # The catalog entry must be about the package asked for.
        $catId = ''; $catVer = ''
        if ($null -ne $cat.PSObject.Properties['id']) { $catId = "$($cat.id)" }
        if ($null -ne $cat.PSObject.Properties['version']) { $catVer = "$($cat.version)" }
        if (($catId -and $catId -ine $Id) -or ($catVer -and (ConvertTo-TcpkNuGetVersion -Version $catVer) -ne $norm)) {
            $res.Error = "the catalog entry is for $(ConvertTo-TcpkNuGetText -Value $catId -Max 128) $(ConvertTo-TcpkNuGetText -Value $catVer -Max 60), not this package version"
            return $res
        }
        $dep = $null
        if ($null -ne $cat.PSObject.Properties['deprecation']) { $dep = $cat.deprecation }
        if ($null -ne $dep -and $dep -isnot [string] -and $dep -isnot [ValueType]) {
            $alt = $null; $range = $null
            if ($null -ne $dep.PSObject.Properties['alternatePackage'] -and $null -ne $dep.alternatePackage) {
                $ap = $dep.alternatePackage
                if ($null -ne $ap.PSObject.Properties['id']) { $alt = $ap.id }
                if ($null -ne $ap.PSObject.Properties['range']) { $range = $ap.range }
            }
            $reasons = $null; $message = $null
            if ($null -ne $dep.PSObject.Properties['reasons']) { $reasons = $dep.reasons }
            if ($null -ne $dep.PSObject.Properties['message']) { $message = $dep.message }
            $entry = Get-TcpkNuGetCleanEntry -Deprecated $true -Reasons $reasons -Message $message -AlternateId $alt -AlternateRange $range `
                        -PackageId $Id -PackageVersion $norm
        } else {
            $entry = Get-TcpkNuGetCleanEntry -Deprecated $false -PackageId $Id -PackageVersion $norm
        }
        if ($hasCache) {
            $Cache.Entries[$ce] = $entry
            $Cache.Dirty = $true
        }
    }

    if ($entry.deprecated) {
        $res.State = 'deprecated'
        $res.Reasons = [string[]]$entry.reasons
        $res.Message = "$($entry.message)"
        $res.AlternateId = "$($entry.alternateId)"
        $res.AlternateRange = "$($entry.alternateRange)"
    } else {
        $res.State = 'ok'
    }
    return $res
}

# ----- the run over all NuGet packages -----

function New-TcpkNuGetDeprecationResultObject {
    [CmdletBinding()] param([string]$Reason = '')
    [pscustomobject]@{
        Ran = $false; Candidates = 0; Checked = 0; Deprecated = [object[]]@(); NotFound = 0; Failed = 0
        Capped = 0; TimeLimited = 0; Unusable = 0; MaxChecks = 0; TimeBudgetSec = 0; Reason = "$Reason"
    }
}

# Clears the stored result. -Reason says why no check ran (shown by the audit).
function Reset-TcpkNuGetDeprecationResult {
    [CmdletBinding()] param([string]$Reason = '')
    $script:TcpkNuGetDeprecationResult = New-TcpkNuGetDeprecationResultObject -Reason $Reason
}

# The result of the last Invoke-TcpkNuGetDeprecationCheck in this session:
#   Ran           the check ran (Get-TcpkCveMatches had NuGet packages and no -SkipDeprecation)
#   Candidates    distinct package versions that could be looked up (id|normalized version)
#   Checked       registration lookups sent (each counts against MaxChecks)
#   Deprecated    { Id; Version; Reasons; Message; AlternateId; AlternateRange; File; Inferred; InferredReason }
#   NotFound      nuget.org has no such package version (HTTP 404)
#   Failed        not answered (Reason says why), including those not sent after the host failed
#   Capped        not checked because MaxChecks was reached
#   TimeLimited   not checked because the run reached TimeBudgetSec
#   Unusable      components with no NuGet id or version to send
#   MaxChecks     the cap used
#   TimeBudgetSec the wall-clock limit used, in seconds
#   Reason        why lookups failed, or why no check ran
function Get-TcpkNuGetDeprecationResult {
    [CmdletBinding()] param()
    if ($null -eq $script:TcpkNuGetDeprecationResult) { return (New-TcpkNuGetDeprecationResultObject) }
    return $script:TcpkNuGetDeprecationResult
}

# Checks the deprecation of each NuGet component on nuget.org and stores the result
# (Get-TcpkNuGetDeprecationResult). Outputs nothing and never throws for one package.
#   -Components    objects with Name, Version, File (the NuGet bag of Get-TcpkCveMatches)
#   -First         bag keys ('<name lower>|<version>') checked first: packages with an OSV match
#   -Inferred      bag key -> reason, for a component read from a DLL whose package id is not
#                  known (one DLL looked up under several ids). It replaces the default reason.
#   -MaxChecks     most registration lookups sent; the rest are counted as Capped
#   -TimeBudgetSec wall-clock limit for the whole run; the packages not reached by then are
#                  counted as TimeLimited. 0 (default): 2 s per lookup allowed by -MaxChecks,
#                  at least 120 s. Each request also gets at most the time that is left.
#   -TimeoutSec    per-request timeout (Invoke-TcpkNuGetJson)
# Package versions are deduplicated on id and normalized version. A package version that no
# manifest names (it was read from a DLL or EXE only) is a lead: the id is the assembly name
# and the version its informational version, and nothing shows the file came from the
# nuget.org package of that name (a vendor's own Logger.dll is not the 'Logger' package).
# Order: -First, then components read from a manifest, then those read from a DLL or EXE;
# within each, release versions before prerelease ones (an internal build's prerelease is
# often not on nuget.org at all), then by id. Once api.nuget.org fails at connection level the
# rest are Failed with no request.
function Invoke-TcpkNuGetDeprecationCheck {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Components,
        [AllowNull()][AllowEmptyCollection()][string[]]$First,
        [AllowNull()][hashtable]$Inferred,
        [int]$MaxChecks = 60,
        [int]$TimeBudgetSec = 0,
        [int]$TimeoutSec = 8
    )
    if ($MaxChecks -lt 0) { $MaxChecks = 0 }
    if ($TimeBudgetSec -le 0) { $TimeBudgetSec = [Math]::Max(120, 2 * $MaxChecks) }
    $firstSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($fk in @($First)) { if ($fk) { [void]$firstSet.Add("$fk") } }

    $byKey = [ordered]@{}
    $unusable = 0
    foreach ($c in @($Components)) {
        if ($null -eq $c) { continue }
        $name = "$($c.Name)"; $ver = "$($c.Version)"; $file = "$($c.File)"
        $norm = ConvertTo-TcpkNuGetVersion -Version $ver
        if (-not (Test-TcpkNuGetId -Id $name) -or -not $norm) { $unusable++; continue }
        $bag = "$($name.ToLowerInvariant())|$ver"
        $key = "$($name.ToLowerInvariant())|$norm"
        $isBin = Test-TcpkNuGetBinaryLabel -File $file
        $inf = ''
        if ($isBin -and $null -ne $Inferred -and $Inferred.ContainsKey($bag)) { $inf = "$($Inferred[$bag])" }
        if (-not $byKey.Contains($key)) {
            $byKey[$key] = [pscustomobject]@{ Id = $name; Version = $norm; File = $file; First = $false
                                              Manifest = (-not $isBin); InferredReason = $inf }
        } else {
            $e = $byKey[$key]
            # A manifest names the package itself: its File is shown, and the package is not a lead.
            if (-not $isBin -and -not $e.Manifest) { $e.Manifest = $true; $e.File = $file }
            if ($inf -and -not $e.InferredReason) { $e.InferredReason = $inf }
        }
        if ($firstSet.Contains($bag)) { $byKey[$key].First = $true }
    }
    foreach ($e in @($byKey.Values)) {
        $isLead = -not $e.Manifest
        $why = ''
        if ($isLead) {
            $why = "$($e.InferredReason)"
            if (-not $why) {
                $why = ("the package id and version were read from $($e.File) (its assembly name and version), and no manifest of the app " +
                        "(deps.json, packages.config or a project file) names the package, so it is not shown that this file came from " +
                        "the nuget.org package $($e.Id) $($e.Version).")
            }
        }
        $e | Add-Member -NotePropertyName Inferred -NotePropertyValue $isLead -Force
        $e.InferredReason = $why
    }
    $todo = @($byKey.Values | Sort-Object -Property @{ Expression = { if ($_.First) { 0 } elseif ($_.Manifest) { 1 } else { 2 } } },
                                                    @{ Expression = { if ($_.Version.Contains('-')) { 1 } else { 0 } } },
                                                    @{ Expression = { $_.Id.ToLowerInvariant() } },
                                                    @{ Expression = { $_.Version } })

    $deprecated = New-Object 'System.Collections.Generic.List[object]'
    $checked = 0; $notFound = 0; $failed = 0; $capped = 0; $timeLimited = 0
    $reason = ''
    $cache = $null
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if ($todo.Count) { $cache = Read-TcpkNuGetCatalogCache }
        foreach ($t in $todo) {
            $down = Get-TcpkCveHostDown -Name 'nuget'
            if ($down) {
                $failed++
                if (-not $reason) { $reason = "api.nuget.org unreachable ($down)" }
                continue
            }
            if ($checked -ge $MaxChecks) { $capped++; continue }
            $left = [int][Math]::Ceiling($TimeBudgetSec - $clock.Elapsed.TotalSeconds)
            if ($left -le 0) { $timeLimited++; continue }
            $to = $TimeoutSec
            if ($to -le 0 -or $to -gt $left) { $to = $left }
            $checked++
            $r = $null
            try { $r = Get-TcpkNuGetDeprecation -Id $t.Id -Version $t.Version -Cache $cache -TimeoutSec $to }
            catch { $r = [pscustomobject]@{ State = 'failed'; Error = "lookup error: $(ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160)" } }
            switch ("$($r.State)") {
                'deprecated' {
                    $deprecated.Add([pscustomobject]@{
                        Id = $t.Id; Version = $t.Version; Reasons = [string[]]$r.Reasons; Message = "$($r.Message)"
                        AlternateId = "$($r.AlternateId)"; AlternateRange = "$($r.AlternateRange)"; File = $t.File
                        Inferred = [bool]$t.Inferred; InferredReason = "$($t.InferredReason)"
                    })
                }
                'ok' { }
                'not-found' { $notFound++ }
                default {
                    $failed++
                    if (-not $reason) { $reason = "$($r.Error)" }
                }
            }
        }
    } finally {
        Save-TcpkNuGetCatalogCache -Cache $cache
        # Packages not reached (cap, time limit, no answer) are reported by the audit through
        # New-TcpkNuGetDeprecationGapFinding, not through the scan coverage counters: the
        # coverage finding is built before the CVE step and would not show them.
        $res = New-TcpkNuGetDeprecationResultObject -Reason $reason
        $res.Ran = $true
        $res.Candidates = $todo.Count
        $res.Checked = $checked
        $res.Deprecated = $deprecated.ToArray()
        $res.NotFound = $notFound
        $res.Failed = $failed
        $res.Capped = $capped
        $res.TimeLimited = $timeLimited
        $res.Unusable = $unusable
        $res.MaxChecks = $MaxChecks
        $res.TimeBudgetSec = $TimeBudgetSec
        $script:TcpkNuGetDeprecationResult = $res
    }
}

# ----- reporting -----

# One INFO finding for one entry of Get-TcpkNuGetDeprecationResult's Deprecated list.
function New-TcpkNuGetDeprecationFinding {
    [CmdletBinding()] param([Parameter(Mandatory)]$Entry)
    $id = "$($Entry.Id)"; $ver = "$($Entry.Version)"
    $reasons = @(@($Entry.Reasons) | ForEach-Object { "$_" } | Where-Object { $_ })
    $rText = 'no reason given'
    if ($reasons.Count) { $rText = $reasons -join ', ' }
    $msg = "$($Entry.Message)"; $alt = "$($Entry.AlternateId)"; $range = "$($Entry.AlternateRange)"
    $altVer = 'any version'
    if ($range -and $range -ne '*') { $altVer = "versions $range" }
    $legacy = $reasons -contains 'Legacy'
    $critical = $reasons -contains 'CriticalBugs'
    $other = $reasons -contains 'Other'

    $ev = "nuget.org: $id $ver deprecated; reasons: $rText"
    if ($msg) { $ev += "; message: '$msg'" }
    if ($alt) { $ev += "; alternative: $alt ($altVer)" }

    if ($alt) {
        $fix = "Replace $id with $alt ($altVer), the package the owner names as its alternative."
        if ($critical) { $fix += " The owner also marked $ver as having critical bugs." }
    } elseif ($critical) {
        $fix = "The owner marked $id $ver as having critical bugs: move to a version of $id that is not deprecated, or to a supported package that replaces it."
    } else {
        $fix = "Move to a supported version of $id, or to a supported package that replaces it."
    }
    if ($msg) { $fix += " Registry message: '$msg'." }
    $fix += " Package page: https://www.nuget.org/packages/$id/$ver"

    $means = New-Object 'System.Collections.Generic.List[string]'
    if ($legacy) { $means.Add('Legacy: the package is no longer maintained') }
    if ($critical) { $means.Add('CriticalBugs: the owner found bugs that make this version unsuitable for use') }
    if ($other) { $means.Add('Other: the owner gave another reason, see the message') }
    $desc = "The owner of $id marked version $ver as deprecated on nuget.org (reasons: $rText)."
    if ($means.Count) { $desc += " $($means.ToArray() -join '; ')." }
    $desc += ' A deprecation is not a CVE and claims no vulnerability. It does mean the package may get no further fixes, security fixes included, so a vulnerability found later may stay unfixed in this version.'
    $conf = 'Confirmed'
    if ($Entry.Inferred) {
        $conf = 'Inferred'
        $desc += " This is a lead: $($Entry.InferredReason)"
        $fix = "Only if $($Entry.File) comes from the nuget.org package $id $ver (see the description): $fix"
    }
    $cwe = [string[]]@()
    if ($legacy) { $cwe = [string[]]@('CWE-1104') }
    New-TcpkFinding -Module 'static' -RuleId 'deps.nuget-deprecated' -Severity INFO -Confidence $conf `
        -Title "$id $ver is deprecated on NuGet ($rText)" -File "$($Entry.File)" -Evidence $ev `
        -Cwe $cwe -Description $desc -Fix $fix
}

# The audit's console and log line for a Get-TcpkNuGetDeprecationResult, as
# @{ Text; Level }, or $null when there is nothing to say (no NuGet packages).
function Format-TcpkNuGetDeprecationSummary {
    [CmdletBinding()] param([AllowNull()]$Result)
    if ($null -eq $Result) { return $null }
    if ($Result.Ran) {
        $t = "NuGet deprecation: checked $($Result.Checked) of $($Result.Candidates) package(s): $(@($Result.Deprecated).Count) deprecated, " +
             "$($Result.NotFound) not on nuget.org, $($Result.Failed) not answered"
        if ($Result.Failed -gt 0 -and "$($Result.Reason)") { $t += " ($($Result.Reason))" }
        $t += ", $($Result.Capped) not checked (cap $($Result.MaxChecks))"
        if ($Result.TimeLimited -gt 0) { $t += ", $($Result.TimeLimited) not checked (time limit $($Result.TimeBudgetSec) s)" }
        if ($Result.Unusable -gt 0) { $t += ", $($Result.Unusable) skipped (no NuGet id or version to send)" }
        $lvl = 'INFO'
        if ($Result.Failed -gt 0 -or $Result.Capped -gt 0 -or $Result.TimeLimited -gt 0) { $lvl = 'WARN' }
        return [pscustomobject]@{ Text = $t; Level = $lvl }
    }
    if ("$($Result.Reason)") {
        $lvl = 'WARN'
        if ("$($Result.Reason)" -like '-SkipDeprecation*') { $lvl = 'INFO' }
        return [pscustomobject]@{ Text = "NuGet deprecation: not checked ($($Result.Reason))"; Level = $lvl }
    }
    return $null
}

# One INFO finding (deps.nuget-deprecation-incomplete) when the check did not reach every
# package version: not answered, over the cap, after the time limit, or stopped by an error.
# $null when it reached them all, when there was nothing to check, or with -SkipDeprecation.
# Without it a cut-short check leaves findings.json, HTML, SARIF and Excel with no deprecation
# finding, which reads the same as an app with no deprecated NuGet package. It is a statement
# about the audit: it changes no CVE count, CVE state line or CVE lookup state.
function New-TcpkNuGetDeprecationGapFinding {
    [CmdletBinding()] param([AllowNull()]$Result)
    if ($null -eq $Result) { return $null }
    $line = Format-TcpkNuGetDeprecationSummary -Result $Result
    if ($null -eq $line) { return $null }
    $fix = New-Object 'System.Collections.Generic.List[string]'
    if ($Result.Ran) {
        $failed = [int]$Result.Failed; $capped = [int]$Result.Capped; $late = [int]$Result.TimeLimited
        $open = $failed + $capped + $late
        if ($open -le 0) { return $null }
        $title = "NuGet deprecation check incomplete: $open of $($Result.Candidates) package version(s) not checked"
        $parts = New-Object 'System.Collections.Generic.List[string]'
        if ($failed -gt 0) {
            $p = "$failed not answered by api.nuget.org"
            if ("$($Result.Reason)") { $p += " ($($Result.Reason))" }
            $parts.Add($p)
            $fix.Add('Re-run with network access to api.nuget.org.')
        }
        if ($capped -gt 0) {
            $parts.Add("$capped over the cap of $($Result.MaxChecks) lookup(s)")
            $fix.Add("Re-run with -MaxDeprecationChecks $($Result.Candidates) (Invoke-TcpkAudit or Get-TcpkCveMatches) to look up every package version.")
        }
        if ($late -gt 0) {
            $parts.Add("$late after the time limit of $($Result.TimeBudgetSec) s")
            $fix.Add('Re-run when api.nuget.org answers faster; the time limit is 2 s per lookup allowed by -MaxDeprecationChecks, at least 120 s.')
        }
        $what = "In this run $($parts.ToArray() -join ', ')."
    } else {
        if ("$($Result.Reason)" -like '-SkipDeprecation*') { return $null }
        $title = 'NuGet deprecation check did not run'
        $what = "The check stopped before it gave a result: $($Result.Reason)."
        $fix.Add('Re-run the audit; if the check stops again, the run log (component nuget.deprecation) has the error.')
    }
    $desc = ('TCPK looks up each NuGet package version the app ships on api.nuget.org for a deprecation its owner recorded ' +
             "(rule deps.nuget-deprecated). $what A package version that was not looked up gets no deps.nuget-deprecated " +
             'finding whether it is deprecated or not, so no such finding for it is not a clean result. This is a statement ' +
             'about the audit, not about the application, and not a CVE result: the CVE lookup state is reported apart.')
    New-TcpkFinding -Module 'static' -RuleId 'deps.nuget-deprecation-incomplete' -Severity INFO -Confidence 'Confirmed' `
        -Title $title -File '(NuGet deprecation check)' -Evidence $line.Text -Description $desc -Fix ($fix.ToArray() -join ' ')
}
