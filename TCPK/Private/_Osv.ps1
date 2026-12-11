#requires -Version 5.1
# OSV (osv.dev) ONLINE CVE enrichment for package ecosystems. It is one of three networked CVE
# sources: NVD by CPE for native libraries and runtimes (_Nvd.ps1) and the CISA KEV feed
# (_Kev.ps1) are the others. Get-TcpkCveMatches always queries live; Invoke-TcpkAudit runs it
# by default and skips it only with -Offline. This sends ONLY public component
# identifiers (package name + version + ecosystem) to https://api.osv.dev -- never findings,
# secrets, file contents, or the target name.
#
# Every run sends the advisory-list query (querybatch) for every component. No TTL skips it,
# so an advisory published yesterday is listed today even for a component seen before. The
# cache under <tool folder>\work\vulndb (Get-TcpkWorkDir -Kind 'vulndb') holds two things:
#   details  the raw OSV record per advisory id with its 'modified' value. Reused only when
#            this run's list reports the same 'modified', else fetched again. Matches are built
#            from the raw record on every run, so a mapper change needs no cache bump.
#   lists    the last fully answered list [{id, modified}] per component, with its date. Read
#            only when the list request fails; such a run is reported incomplete, never complete.
#
# A failed query is not silent: TCPK ships NO offline CVE data, so a failed query means the
# component was never checked against any source, and zero CVE findings then looks exactly like
# an app with no vulnerable dependencies. The gap is registered via
# Add-TcpkScanSkip 'CveLookupFailed'. Invoke-TcpkAudit runs Test-TcpkScanCoverage again after
# the CVE step when that count grew, so the coverage finding states it in the report.

$script:TcpkOsvBatchUri = 'https://api.osv.dev/v1/querybatch'
$script:TcpkOsvVulnUri  = 'https://api.osv.dev/v1/vulns'
# Components per querybatch request. OSV accepts up to 1000, but one request with 179 NuGet
# components timed out at 20 s in a real scan and took every one of them to the saved list,
# so SSH.NET and IdentityModel advisories newer than that list were missed. With 50 a slow
# request loses only its own 50; the others are still answered live.
$script:TcpkOsvBatchMax = 50
# next_page_token rounds per call. A guard against a server that never stops paging, not an
# expected limit; reaching it is warned about and leaves the affected components unanswered.
$script:TcpkOsvMaxPages = 50

# PURE: map one OSV vulnerability record to a match object matching Get-TcpkCveMatches' shape.
# Kept side-effect-free so it can be unit-tested without the network. Helpers in _OsvMatch.ps1.
# $Ecosystem and $File come from the collector that found the component.
function ConvertFrom-TcpkOsvVuln {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Vuln, [string]$Package, [string]$ShippedVersion,
          [string]$Ecosystem, [string]$File)

    # Prefer a CVE alias as the displayed id; fall back to the native OSV id (e.g. GHSA-...).
    $id = "$($Vuln.id)"
    $cve = @($Vuln.aliases) | Where-Object { "$_" -match '^(?i)CVE-\d' } | Select-Object -First 1
    if ($cve) { $id = "$cve" }
    # CVE id for KEV and dedup. Same as $id when aliases had one, else taken from summary/details.
    $cveAlias = Get-TcpkOsvCveAlias -Vuln $Vuln
    $aliases = @(@($Vuln.id) + @($Vuln.aliases) | ForEach-Object { "$_" } | Where-Object { $_ })

    # Fixed version of the range that holds the shipped version, for this package only.
    $fixed = Select-TcpkOsvFixedVersion -Vuln $Vuln -Package $Package -Ecosystem $Ecosystem -ShippedVersion $ShippedVersion
    $fixNote = ''
    if ($null -eq $fixed) { $fixNote = " TCPK could not place $ShippedVersion in any OSV range for $Package, so no fixed version is shown." }
    elseif (-not $fixed)  { $fixNote = ' OSV lists no fixed version for this release line.' }

    # Severity band: GHSA records carry database_specific.severity (CRITICAL/HIGH/MODERATE/LOW).
    # MODERATE is GitHub's name for the 4.0-6.9 band, so it is read as MEDIUM. CVSS vectors are
    # present too but we do not recompute a score here -> leave UNKNOWN if absent.
    $sev = 'UNKNOWN'
    if ($Vuln.database_specific -and $Vuln.database_specific.severity) {
        $sev = ("$($Vuln.database_specific.severity)").Trim().ToUpperInvariant()
        if ($sev -eq 'MODERATE') { $sev = 'MEDIUM' }
    }
    if ($sev -notin 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW') { $sev = 'UNKNOWN' }

    $summary = "$($Vuln.summary)"; if (-not $summary) { $summary = "$($Vuln.details)" }
    if ($summary.Length -gt 300) { $summary = $summary.Substring(0, 297) + '...' }
    $summary = "$summary$fixNote"

    $refs = @(@($Vuln.references) | ForEach-Object { "$($_.url)" } | Where-Object { $_ } | Select-Object -First 4)
    if (-not $refs.Count) { $refs = @("https://osv.dev/vulnerability/$($Vuln.id)") }

    # The file the collector read (deps.json, METADATA, a jar, a PE). No file: say only OSV.
    $src = $File
    if (-not $src) { $src = '(OSV)' }

    [pscustomobject]@{
        Cve = $id; CveAlias = $cveAlias; Aliases = $aliases
        Package = $Package; ShippedVersion = $ShippedVersion; FixedVersion = $fixed
        Status = 'Vulnerable'; Confidence = 'Confirmed (OSV)'; Severity = $sev
        Area = 'Dependency (OSV)'; Cwe = @(); Title = "$($Vuln.summary)"; Summary = $summary
        Kev = $false; References = $refs; Exploit = $null; File = $src; Source = 'osv.dev'
    }
}

# QUERY STATUS. A component may only be cached as "checked, none" when OSV actually
# ANSWERED for it. Without this, any failure wrote every queried component back as clean
# with a fresh timestamp, and for the next 7 days the freshness test skipped the network
# entirely -- not even printing the warning again. The report then stated the components
# "were matched live against OSV", and Export-TcpkSbom wrote an empty vulnerabilities[]
# into the CycloneDX BOM. A silent, self-perpetuating false negative on the only CVE path
# for package ecosystems, in a machine-readable artifact a client's pipeline ingests as truth.
#
# Two of the three ways to get there need no network failure at all: the MaxDetail cap and
# a single per-vuln detail fetch that 404s or times out both used to leave the affected
# component looking clean on a fully successful HTTP 200 run.
$script:TcpkOsvLastQuery = $null
$script:TcpkOsvSession   = $null

function Reset-TcpkOsvQueryStatus {
    [CmdletBinding()] param()
    $script:TcpkOsvLastQuery = [pscustomobject]@{
        Ok        = $false    # every list request was answered (no failed or skipped request)
        Reason    = ''
        Truncated = $false    # an explicit -MaxDetail cap was reached
        Queried   = 0
        # Cache keys OSV gave a complete answer for: full list and every advisory record.
        # ONLY these may be saved as the component's last good list.
        Answered  = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
        # Cache keys whose list request failed or was not sent. The caller may answer these
        # from the saved list.
        ListFailed = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
        # Cache keys that still had more pages when the page cap was reached.
        PageCapped = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
        PageCapNote = ''
        Lists      = @{}      # answered key -> @([pscustomobject]@{ id; modified })
        PartialIds = @{}      # list-failed key -> advisory ids from pages that did arrive
        Records    = @{}      # advisory id -> raw OSV record mapped this call
        Fetched    = @{}      # advisory id -> new cache entry for a record fetched this call
        CacheHits  = 0        # records reused from the cache because 'modified' matched
        StaleDetails = 0      # records not fetched this call, mapped from an older cached copy
        Requests   = 0        # querybatch requests sent
        Unreachable = $false  # OSV marked down in this call (Get-TcpkCveHostDown): no answer
        # list-failed key -> why its list request failed, in report words (Get-TcpkOsvFailureCause)
        ListCause  = @{}
        # 'advisory id: message' for each record GET that was sent and failed
        RecordFailed = (New-Object 'System.Collections.Generic.List[string]')
        RecordNote = ''       # one line naming those records, for the session reasons
    }
}

function Get-TcpkOsvQueryStatus {
    [CmdletBinding()] param()
    if (-not $script:TcpkOsvLastQuery) { Reset-TcpkOsvQueryStatus }
    $script:TcpkOsvLastQuery
}

# Audit-wide roll-up across every ecosystem queried in one run, plus the NVD and KEV
# counters. Invoke-TcpkAudit reads it through Get-TcpkCveLookupSummary to decide what the
# report may say about the CVE step.
function Reset-TcpkOsvSession {
    [CmdletBinding()] param()
    $script:TcpkOsvSession = [pscustomobject]@{
        Attempted  = $false
        Failures   = 0
        Truncated  = $false
        Incomplete = 0        # components queried but not definitively answered
        Reasons    = (New-Object 'System.Collections.Generic.List[string]')
        # Whole CVE step, not just OSV. Inventory counts components handed to OSV or NVD,
        # cache hits included. Zero means nothing CVE-addressable was identified, which is a
        # different fact from a lookup that failed.
        Inventory    = 0
        # Advisory records reused from the cache after this run's live list showed the same
        # 'modified'. The list itself is always fetched live.
        OsvCached    = 0
        # Components answered from the saved list because the live list request failed. Such
        # a run is incomplete: advisories newer than the list date are missing.
        OsvStaleServed = 0
        OsvStaleOldest = $null    # oldest saved-list date served (UTC DateTimeOffset)
        OsvStaleNewest = $null
        NvdQueried   = 0
        NvdFailures  = 0
        KevFailed    = $false     # CISA KEV list could not be read; Kev=false means unknown
        KevFailures  = 0          # KEV read failures, each also one CveLookupFailed scan skip
        EngineFailed = $false     # Get-TcpkCveMatches itself threw
        RuntimeReadFailed = $false  # the Electron/Node version inside the main exe could not be read (local, not network)
    }
    # A new run tries every host again.
    Reset-TcpkCveHostState
}

# ----- hosts that failed at connection level -----
# A host that fails at connection level is skipped for the rest of the run with a recorded
# reason instead of waiting out one timeout per request, so an audit at a site with no internet
# does not stall. Name not resolved, refused or no route marks the host at once. A timeout
# marks it at once only while the host has not answered in this run (a caller can allow more,
# see -TimeoutsBeforeAnswer). Once it has answered, a timeout loses only that one request, and
# the host is marked after TcpkCveHostTimeoutLimit timeouts in a row with no answer between
# them: one slow answer from a host that is up must not drop every later request. An HTTP 4xx/5xx is an answer from the host and does not mark
# it. The state is cleared by Reset-TcpkOsvSession (start of an audit) and by
# Reset-TcpkCveHostState (start of Get-TcpkCveMatches and of Get-TcpkAsarNpmAudit), and a mark
# lapses after TcpkCveHostDownMinutes so a long-lived session such as the GUI tries again later.
$script:TcpkCveHostDown = @{}
$script:TcpkCveHostDownMinutes = 10
# Host name -> timeouts in a row since its last answer. A key is present once the host answered.
$script:TcpkCveHostAnswered = @{}
$script:TcpkCveHostTimeoutLimit = 3
# Host name -> timeouts in a row before its first answer (see -TimeoutsBeforeAnswer).
$script:TcpkCveHostEarlyTimeouts = @{}

function Reset-TcpkCveHostState {
    [CmdletBinding()] param()
    $script:TcpkCveHostDown = @{}
    $script:TcpkCveHostAnswered = @{}
    $script:TcpkCveHostEarlyTimeouts = @{}
}

function Set-TcpkCveHostDown {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name, [string]$Reason)
    if ($null -eq $script:TcpkCveHostDown) { $script:TcpkCveHostDown = @{} }
    $script:TcpkCveHostDown[$Name] = [pscustomobject]@{ Reason = "$Reason"; At = [DateTimeOffset]::UtcNow }
}

# The host sent an HTTP answer (a response, or an HTTP error status) in this run.
function Set-TcpkCveHostAnswered {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name)
    if ($null -eq $script:TcpkCveHostAnswered) { $script:TcpkCveHostAnswered = @{} }
    $script:TcpkCveHostAnswered[$Name] = 0
}

# Called from the catch block of a request to $Name ('osv', 'nvd', 'kev'). Records an HTTP
# answer, or marks the host down as described above. Returns the kind from
# Get-TcpkConnectionFailureKind: 'http', 'connect', 'timeout' or ''.
# -TimeoutsBeforeAnswer: timeouts in a row that mark a host down before it has answered in this
# run. 1 (the default) marks it on the first one. The OSV list query passes
# TcpkCveHostTimeoutLimit: its requests are independent chunks, and the first one being slow
# must not keep the others from being sent.
function Register-TcpkCveHostFailure {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name, $Failure, [string]$Reason, [int]$TimeoutsBeforeAnswer = 1)
    $kind = Get-TcpkConnectionFailureKind $Failure
    if ($null -eq $script:TcpkCveHostAnswered) { $script:TcpkCveHostAnswered = @{} }
    if ($null -eq $script:TcpkCveHostEarlyTimeouts) { $script:TcpkCveHostEarlyTimeouts = @{} }
    if ($kind -eq 'http') {
        Set-TcpkCveHostAnswered -Name $Name
    } elseif ($kind -eq 'connect') {
        Set-TcpkCveHostDown -Name $Name -Reason $Reason
    } elseif ($kind -eq 'timeout') {
        if ($script:TcpkCveHostAnswered.ContainsKey($Name)) {
            $n = [int]$script:TcpkCveHostAnswered[$Name] + 1
            $script:TcpkCveHostAnswered[$Name] = $n
            if ($n -ge $script:TcpkCveHostTimeoutLimit) {
                Set-TcpkCveHostDown -Name $Name -Reason "$n requests in a row timed out after earlier answers; last: $Reason"
            }
        } else {
            $n = 1
            if ($script:TcpkCveHostEarlyTimeouts.ContainsKey($Name)) { $n = [int]$script:TcpkCveHostEarlyTimeouts[$Name] + 1 }
            $script:TcpkCveHostEarlyTimeouts[$Name] = $n
            if ($n -ge [Math]::Max(1, $TimeoutsBeforeAnswer)) {
                $r = $Reason
                if ($n -gt 1) { $r = "$n requests in a row timed out before any answer; last: $Reason" }
                Set-TcpkCveHostDown -Name $Name -Reason $r
            }
        }
    }
    $kind
}

# The recorded reason when $Name ('osv', 'nvd', 'kev') failed at connection level in this run,
# else ''.
function Get-TcpkCveHostDown {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name)
    if (-not $script:TcpkCveHostDown -or -not $script:TcpkCveHostDown.ContainsKey($Name)) { return '' }
    $e = $script:TcpkCveHostDown[$Name]
    if (([DateTimeOffset]::UtcNow - $e.At).TotalMinutes -ge $script:TcpkCveHostDownMinutes) {
        $script:TcpkCveHostDown.Remove($Name)
        return ''
    }
    $r = "$($e.Reason)"
    if (-not $r) { $r = 'connection failed' }
    $r
}

# What a failed web request says about the host. Walks the inner exceptions. Windows
# PowerShell 5.1 throws WebException with a Status. pwsh 7 throws HttpRequestException over a
# SocketException, or TaskCanceledException over a TimeoutException for -TimeoutSec (both seen
# on pwsh 7.7).
#   'http'     an HTTP status came back (HttpResponseException, or a WebException that carries
#              a Response): the host answered
#   'connect'  no answer: name not resolved, connection refused, host or network unreachable
#   'timeout'  no answer in time
#   ''         anything else, such as a TLS or reset error
function Get-TcpkConnectionFailureKind {
    [CmdletBinding()] param($Failure)
    $e = $Failure
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    $sock = 'HostNotFound', 'TryAgain', 'NoData', 'ConnectionRefused', 'NetworkUnreachable',
            'HostUnreachable', 'NetworkDown', 'HostDown', 'AddressNotAvailable'
    $web  = 'NameResolutionFailure', 'ProxyNameResolutionFailure', 'ConnectFailure'
    $depth = 0
    while ($null -ne $e -and $depth -lt 10) {
        $depth++
        if ($e.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') { return 'http' }
        if ($e -is [System.Net.WebException]) {
            if ($null -ne $e.Response) { return 'http' }
            if ("$($e.Status)" -in $web) { return 'connect' }
            if ("$($e.Status)" -eq 'Timeout') { return 'timeout' }
        }
        if ($e -is [System.Net.Sockets.SocketException]) {
            if ("$($e.SocketErrorCode)" -in $sock) { return 'connect' }
            if ("$($e.SocketErrorCode)" -eq 'TimedOut') { return 'timeout' }
            return ''
        }
        if ($e -is [System.TimeoutException]) { return 'timeout' }
        if ($e -is [System.OperationCanceledException]) { return 'timeout' }
        $e = $e.InnerException
    }
    return ''
}

# $true when a web request failed before any HTTP answer: 'connect' or 'timeout' above.
function Test-TcpkConnectionFailure {
    [CmdletBinding()] param($Failure)
    return ((Get-TcpkConnectionFailureKind $Failure) -in 'connect', 'timeout')
}

# Windows PowerShell 5.1 sends Invoke-RestMethod over [Net.ServicePointManager]::SecurityProtocol,
# which on a .NET Framework install without the strong-crypto setting is Ssl3, Tls: no TLS 1.2.
# NVD and the CISA KEV feed refuse TLS 1.0 and 1.1 (protocol_version alert, checked 2026-12-11)
# while api.osv.dev still accepts TLS 1.0, so OSV answers and NVD fails in the same run. TLS 1.2
# is added to what is allowed. The value is never replaced, and 0 (SystemDefault: the OS
# decides, TLS 1.3 included) is left alone. pwsh 7 does not read ServicePointManager for
# Invoke-RestMethod (it negotiates TLS 1.2 or 1.3 itself), so there this changes nothing.
function Add-TcpkTls12Protocol {
    [CmdletBinding()] param()
    try {
        $sp  = [Net.ServicePointManager]::SecurityProtocol
        $t12 = [Net.SecurityProtocolType]::Tls12
        if ([int]$sp -ne 0 -and ([int]$sp -band [int]$t12) -eq 0) {
            [Net.ServicePointManager]::SecurityProtocol = $sp -bor $t12
        }
    } catch {
        Write-Verbose "TLS 1.2 could not be added to the allowed protocols: $($_.Exception.Message)"
    }
}

# The HTTP status code a failed web request carries (pwsh 7 HttpResponseException, Windows
# PowerShell 5.1 WebException with a Response), or 0 when there is none.
function Get-TcpkHttpStatusCode {
    [CmdletBinding()] param($Failure)
    $e = $Failure
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    $depth = 0
    while ($null -ne $e -and $depth -lt 10) {
        $depth++
        $resp = $null
        if ($e.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException' -or $e -is [System.Net.WebException]) {
            try { $resp = $e.Response } catch { $resp = $null }
        }
        if ($null -ne $resp) {
            $code = 0
            try { $code = [int]$resp.StatusCode } catch { $code = 0 }
            if ($code -gt 0) { return $code }
        }
        $e = $e.InnerException
    }
    return 0
}

# Why an OSV request failed, in the words the report uses. $Kind is what
# Register-TcpkCveHostFailure returned for it, so call this after that.
#   OSV unreachable                  no answer, and OSV is now marked down for this run
#   OSV returned an error (HTTP n)   OSV answered with an error status (429, 500 ...)
#   OSV list query timed out         one request ran out of time after OSV had answered
#   OSV list query failed            anything else (TLS, reset, a body that did not parse)
function Get-TcpkOsvFailureCause {
    [CmdletBinding()] param([string]$Kind, $Failure)
    if ($Kind -eq 'http') {
        $code = Get-TcpkHttpStatusCode $Failure
        if ($code -gt 0) { return "OSV returned an error (HTTP $code)" }
        return 'OSV returned an HTTP error'
    }
    if (($Kind -eq 'connect' -or $Kind -eq 'timeout') -and (Get-TcpkCveHostDown -Name 'osv')) { return 'OSV unreachable' }
    if ($Kind -eq 'timeout') { return 'OSV list query timed out' }
    return 'OSV list query failed'
}

# A date from OSV or the cache as a UTC DateTimeOffset, or $null. pwsh 7 turns ISO strings into
# DateTime while reading JSON (Invoke-RestMethod and ConvertFrom-Json); Windows PowerShell 5.1
# leaves them strings. Both shapes are read here.
function ConvertTo-TcpkUtcDate {
    [CmdletBinding()] param($Value)
    if ($null -eq $Value) { return $null }
    try {
        if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
        if ($Value -is [DateTime]) { return ([DateTimeOffset]::new($Value)).ToUniversalTime() }
        $s = "$Value".Trim()
        if (-not $s) { return $null }
        return [DateTimeOffset]::Parse($s, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    } catch { return $null }
}

# An OSV 'modified' value as one comparable string (UTC, 100 ns), or the trimmed text when it
# is not a date. '' when absent.
function ConvertTo-TcpkOsvModifiedKey {
    [CmdletBinding()] param($Value)
    if ($null -eq $Value) { return '' }
    $d = ConvertTo-TcpkUtcDate $Value
    if ($null -ne $d) { return $d.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [Globalization.CultureInfo]::InvariantCulture) }
    return "$Value".Trim()
}

# Saved-list date(s) for the report: '2026-11-30 14:05 UTC', or a range when they differ.
function Format-TcpkOsvStaleDate {
    [CmdletBinding()] param($Oldest, $Newest)
    if ($null -eq $Oldest) { return '' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $a = $Oldest.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', $inv) + ' UTC'
    if ($null -eq $Newest) { return $a }
    $b = $Newest.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', $inv) + ' UTC'
    if ($a -eq $b) { return $a }
    "$a to $b"
}

# NVD side of the roll-up. Get-TcpkNvdMatches calls this once per CPE it sends.
function Add-TcpkNvdSessionQuery {
    [CmdletBinding()] param([switch]$Failed, [string]$Reason)
    $s = Get-TcpkOsvSession
    $s.Inventory++
    $s.NvdQueried++
    if ($Failed) {
        $s.NvdFailures++
        if ($Reason) { $s.Reasons.Add("NVD: $Reason") }
    }
}

# A CVE step that failed outside the OSV and NVD queries: the KEV list, or the whole engine.
function Register-TcpkCveSessionFailure {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Kev', 'Engine')][string]$Part, [string]$Reason)
    $s = Get-TcpkOsvSession
    if ($Part -eq 'Kev') { $s.KevFailed = $true; $s.KevFailures++ } else { $s.EngineFailed = $true }
    if ($Reason) { $s.Reasons.Add("${Part}: $Reason") }
}

# One state for the report and the console. -Requested is false when the audit ran with -Offline.
#   not-run        no lookup was asked for (-Offline)
#   incomplete     an OSV or NVD query failed, was truncated or went unanswered, OSV was answered
#                  from the saved list, or the engine threw
#   no-components  asked, but nothing TCPK can look up was found, so nothing was sent
#   complete       every identified component got an answer (inventory > 0)
# A KEV failure does not change the state: matching finished, only the KEV flag is unknown.
function Get-TcpkCveLookupSummary {
    [CmdletBinding()] param([bool]$Requested = $true)
    $s = Get-TcpkOsvSession
    $state = 'complete'
    if (-not $Requested) { $state = 'not-run' }
    elseif ($s.EngineFailed -or $s.RuntimeReadFailed -or $s.Failures -gt 0 -or $s.Truncated -or $s.Incomplete -gt 0 -or $s.NvdFailures -gt 0 -or $s.OsvStaleServed -gt 0) { $state = 'incomplete' }
    elseif ($s.Inventory -le 0) { $state = 'no-components' }
    $staleDate = ''
    if ($s.OsvStaleServed -gt 0) { $staleDate = Format-TcpkOsvStaleDate -Oldest $s.OsvStaleOldest -Newest $s.OsvStaleNewest }
    [pscustomobject]@{
        State         = $state
        Inventory     = [int]$s.Inventory
        OsvComponents = [int]$s.Inventory - [int]$s.NvdQueried
        OsvCached     = [int]$s.OsvCached
        OsvStaleServed   = [int]$s.OsvStaleServed
        OsvStaleListDate = $staleDate
        OsvFailures   = [int]$s.Failures
        OsvIncomplete = [int]$s.Incomplete
        OsvTruncated  = [bool]$s.Truncated
        NvdQueried    = [int]$s.NvdQueried
        NvdFailures   = [int]$s.NvdFailures
        KevFailed     = [bool]$s.KevFailed
        EngineFailed  = [bool]$s.EngineFailed
        RuntimeReadFailed = [bool]$s.RuntimeReadFailed
        Reasons       = @($s.Reasons.ToArray())
    }
}

# Plain-text list of what did not complete, for the report and the console. '' when nothing.
function Format-TcpkCveLookupGaps {
    [CmdletBinding()] param([Parameter(Mandatory)]$Summary)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    if ($Summary.EngineFailed)       { $parts.Add('the CVE engine stopped with an error') }
    if ($Summary.RuntimeReadFailed)  { $parts.Add('the bundled Electron/Node version could not be read from the main executable, so that runtime was not looked up') }
    if ($Summary.OsvFailures -gt 0)  { $parts.Add("OSV: $($Summary.OsvFailures) query batch(es) failed") }
    if ($Summary.OsvStaleServed -gt 0) {
        $dt = "$($Summary.OsvStaleListDate)"
        if (-not $dt) { $dt = 'unknown' }
        # Any failed list request, an HTTP error included, so the wording claims no connection failure.
        $parts.Add("OSV list query failed: $($Summary.OsvStaleServed) component(s) answered from the saved list dated $dt, newer advisories are not included")
    }
    if ($Summary.OsvIncomplete -gt 0) { $parts.Add("OSV: $($Summary.OsvIncomplete) component(s) not fully answered") }
    if ($Summary.OsvTruncated)       { $parts.Add('OSV: the per-run advisory-detail cap was reached') }
    if ($Summary.NvdFailures -gt 0)  { $parts.Add("NVD: $($Summary.NvdFailures) of $($Summary.NvdQueried) CPE query(ies) failed") }
    $parts -join '; '
}

function Get-TcpkOsvSession {
    [CmdletBinding()] param()
    if (-not $script:TcpkOsvSession) { Reset-TcpkOsvSession }
    $script:TcpkOsvSession
}

# $true only when every OSV component this run got an answer: no failed batch, no detail cap,
# none unanswered, none answered from the saved list, and at least one OSV component. Advisory
# records reused from the cache count (the live list confirmed them); Attempted only says the
# network was used.
# OSV only: it gates the Electron runtime text. The HTML report and the SBOM use
# Get-TcpkCveLookupSummary, which also counts NVD failures and the inventory.
function Test-TcpkOsvRunComplete {
    [CmdletBinding()] param()
    $s = Get-TcpkOsvSession
    # EngineFailed too: OSV may have answered and the engine then threw, so the matches were lost.
    if ($s.EngineFailed -or $s.Failures -ne 0 -or $s.Truncated -or $s.Incomplete -ne 0 -or $s.OsvStaleServed -gt 0) { return $false }
    $osvInventory = [int]$s.Inventory - [int]$s.NvdQueried
    return ([bool]$s.Attempted -or $osvInventory -gt 0)
}

# Register an OSV gap so Test-TcpkScanCoverage states it as a coverage fact. A console warning
# does not reach the HTML/Excel report, and with no CVE findings emitted that report is
# identical to one for an app with no vulnerable packages.
function Add-TcpkOsvGap {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Text)
    try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath $Text }
    catch { Write-Warning "Could not record the OSV gap in the scan coverage: $($_.Exception.Message)" }
}

# NETWORK (opt-in). The raw network core; callers normally use Get-TcpkOsvMatches below.
#   1. Advisory lists: querybatch for every component, at most TcpkOsvBatchMax queries per
#      request, following next_page_token until OSV stops sending one.
#   2. Advisory records: reused from -DetailCache (advisory id -> @{ modified; record }) when
#      the list reports the same 'modified' and -RefreshCve is not set, else fetched from
#      /v1/vulns/{id}. A record that could not be fetched is mapped from an older cached copy
#      when there is one, and its components are not marked answered.
#   3. Matches: ConvertFrom-TcpkOsvVuln over the raw records, one per component listed.
# $Components = @( @{ Name=..; Version=..; File=.. } ). -MaxDetail caps record fetches over the
# network (0 = no cap); cached records do not count. Returns the matches; the query status
# (Get-TcpkOsvQueryStatus) says what was answered, fetched and failed.
function Get-TcpkOsvQueryNet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Components,
        [string]$Ecosystem = 'NuGet',
        [int]$MaxDetail = 0,
        [int]$TimeoutSec = 20,
        $DetailCache = $null,
        [switch]$RefreshCve
    )
    Reset-TcpkOsvQueryStatus
    $st = Get-TcpkOsvQueryStatus
    if (-not ($DetailCache -is [System.Collections.IDictionary])) { $DetailCache = @{} }

    $comp = @($Components | Where-Object { "$($_.Name)" -and "$($_.Version)" })
    if (-not $comp.Count) { $st.Ok = $true; return }
    $st.Queried = $comp.Count
    $n = $comp.Count

    $keys = New-Object 'string[]' $n
    $ids  = New-Object 'object[]' $n     # index -> List[string], advisory ids in OSV order
    $seen = New-Object 'object[]' $n     # index -> HashSet[string], so a repeated page adds nothing
    for ($i = 0; $i -lt $n; $i++) {
        $keys[$i] = Get-TcpkOsvCacheKey -Ecosystem $Ecosystem -Name "$($comp[$i].Name)" -Version "$($comp[$i].Version)"
        $ids[$i]  = New-Object 'System.Collections.Generic.List[string]'
        $seen[$i] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    }
    $mod      = @{}   # advisory id -> 'modified' from the list, comparable form
    $listFail = New-Object 'System.Collections.Generic.HashSet[int]'
    $failWhy  = @{}   # list-failed index -> Get-TcpkOsvFailureCause text
    $short    = New-Object 'System.Collections.Generic.HashSet[int]'
    $capped   = New-Object 'System.Collections.Generic.HashSet[int]'

    # ----- 1. advisory lists -----
    # results[] aligns by index to queries[]. A short response leaves the missing components
    # unanswered. A failed request leaves its components list-failed, which the caller may
    # answer from the saved list.
    $pending = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $n; $i++) { $pending.Add([pscustomobject]@{ Index = $i; Token = '' }) }
    $round = 0
    $notSent = 0; $notSentWhy = ''
    while ($pending.Count -gt 0) {
        if ($round -ge $script:TcpkOsvMaxPages) {
            foreach ($p in $pending) { [void]$capped.Add([int]$p.Index) }
            $st.PageCapNote = "$($pending.Count) component(s) still had more advisory pages after $($script:TcpkOsvMaxPages) page request(s)"
            Write-Warning "OSV: $($st.PageCapNote). Their later pages were not read, so they are not marked answered."
            break
        }
        $round++
        $next = New-Object 'System.Collections.Generic.List[object]'
        # Each request is on its own: a failed one leaves only its components to the saved list.
        $chunks = [int][Math]::Ceiling($pending.Count / [double]$script:TcpkOsvBatchMax)
        for ($s = 0; $s -lt $pending.Count; $s += $script:TcpkOsvBatchMax) {
            $slice = $pending.GetRange($s, [Math]::Min($script:TcpkOsvBatchMax, $pending.Count - $s)).ToArray()
            $chunkNo = [int]($s / $script:TcpkOsvBatchMax) + 1
            $down = Get-TcpkCveHostDown -Name 'osv'
            if ($down) {
                # A connection-level failure earlier in this run: do not wait out another timeout.
                foreach ($p in $slice) {
                    [void]$listFail.Add([int]$p.Index)
                    if (-not $failWhy.ContainsKey([int]$p.Index)) { $failWhy[[int]$p.Index] = 'OSV unreachable' }
                }
                $st.Unreachable = $true
                $why = "not sent after an OSV connection failure or timeout earlier in this run ($down)"
                if (-not $st.Reason) { $st.Reason = $why }
                $notSent += $slice.Count; $notSentWhy = $down
                Add-TcpkOsvGap -Text "OSV querybatch ($($slice.Count) component(s)): $why"
                continue
            }
            $queries = @(foreach ($p in $slice) {
                $c = $comp[[int]$p.Index]
                $q = [ordered]@{ package = [ordered]@{ name = "$($c.Name)"; ecosystem = $Ecosystem }; version = "$($c.Version)" }
                if ($p.Token) { $q['page_token'] = "$($p.Token)" }
                $q
            })
            $body = @{ queries = $queries } | ConvertTo-Json -Depth 6
            $st.Requests++
            $resp = $null
            try {
                $resp = Invoke-RestMethod -Uri $script:TcpkOsvBatchUri -Method Post -Body $body `
                    -ContentType 'application/json' -TimeoutSec $TimeoutSec -ErrorAction Stop
                Set-TcpkCveHostAnswered -Name 'osv'
            } catch {
                $why = "$($_.Exception.Message)"
                $kind = Register-TcpkCveHostFailure -Name 'osv' -Failure $_ -Reason $why -TimeoutsBeforeAnswer $script:TcpkCveHostTimeoutLimit
                # 'unreachable' only when OSV gave no answer and is now marked down. An HTTP 429
                # or 500 is OSV answering, and one timeout after OSV answered loses this request only.
                $cause = Get-TcpkOsvFailureCause -Kind $kind -Failure $_
                if (Get-TcpkCveHostDown -Name 'osv') { $st.Unreachable = $true }
                if (-not $st.Reason) { $st.Reason = $why }
                foreach ($p in $slice) {
                    [void]$listFail.Add([int]$p.Index)
                    if (-not $failWhy.ContainsKey([int]$p.Index)) { $failWhy[[int]$p.Index] = $cause }
                }
                Add-TcpkOsvGap -Text "OSV querybatch ($($slice.Count) component(s)): $why"
                $which = 'that request'
                if ($chunks -gt 1) { $which = "request $chunkNo of $chunks" }
                Write-Warning "OSV online query failed ($why). The $($slice.Count) component(s) in $which were not answered live: UNTESTED for this run, not clean."
                continue
            }
            $results = @($resp.results)
            for ($j = 0; $j -lt $slice.Count; $j++) {
                $ix = [int]$slice[$j].Index
                if ($j -ge $results.Count -or $null -eq $results[$j]) { [void]$short.Add($ix); continue }
                foreach ($v in @($results[$j].vulns)) {
                    if ($null -eq $v) { continue }
                    $vid = "$($v.id)"
                    if (-not $vid) { continue }
                    if ($seen[$ix].Add($vid)) { $ids[$ix].Add($vid) }
                    if (-not $mod.ContainsKey($vid)) {
                        $mk = ConvertTo-TcpkOsvModifiedKey $v.modified
                        if ($mk) { $mod[$vid] = $mk }
                    }
                }
                $tok = "$($results[$j].next_page_token)"
                if ($tok) { $next.Add([pscustomobject]@{ Index = $ix; Token = $tok }) }
            }
        }
        $pending = $next
    }
    if ($notSent -gt 0) {
        Write-Warning "OSV had a connection failure or timeout earlier in this run ($notSentWhy); $notSent $Ecosystem component(s) were not sent and were not answered live: UNTESTED for this run, not clean."
    }

    # Unique advisory id -> EVERY component OSV listed it for. One advisory often covers several
    # queried packages (GHSA-cvvh-rhrc-wg4q lists System.Security.Cryptography.Xml and
    # Microsoft.NetCore.App.Runtime.linux-x64). Keeping only the first component gave the others
    # no row while still marking them answered. Ordered, so fetches and the cap follow query order.
    # Ids from the pages that arrived for a list-failed component are included: they are real.
    $idToComp = [ordered]@{}
    for ($i = 0; $i -lt $n; $i++) {
        foreach ($vid in $ids[$i]) {
            if (-not $idToComp.Contains($vid)) { $idToComp[$vid] = New-Object 'System.Collections.Generic.List[int]' }
            if (-not $idToComp[$vid].Contains($i)) { $idToComp[$vid].Add($i) }
        }
    }

    # ----- 2. advisory records, 3. matches -----
    # An id with no record from this run (cap, failed fetch, host down) is recorded as failed,
    # because its components can no longer be called answered.
    $failed = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $netFetches = 0
    $warnedCap = $false
    $skippedDown = 0
    foreach ($vid in @($idToComp.Keys)) {
        $want = ''
        if ($mod.ContainsKey($vid)) { $want = "$($mod[$vid])" }
        $cached = $null
        if ($DetailCache.Contains($vid)) { $cached = $DetailCache[$vid] }
        $rec = $null
        # Reuse only on a known, equal 'modified'. A list entry with no 'modified' is fetched.
        if (-not $RefreshCve -and $want -and $null -ne $cached -and $null -ne $cached.record -and
            (ConvertTo-TcpkOsvModifiedKey $cached.modified) -eq $want) {
            $rec = $cached.record
            $st.CacheHits++
        }
        if ($null -eq $rec) {
            $got = $false
            if ($MaxDetail -gt 0 -and $netFetches -ge $MaxDetail) {
                if (-not $warnedCap) {
                    $warnedCap = $true
                    $st.Truncated = $true
                    Write-Warning "OSV: reached the -MaxDetail $MaxDetail advisory-detail cap; the affected components are not marked answered."
                }
            } elseif (Get-TcpkCveHostDown -Name 'osv') {
                $skippedDown++
                # Counted with the failed records, so the reason and the scan skip give the full number.
                $st.RecordFailed.Add("${vid}: not sent after an OSV connection failure earlier in this run")
            } else {
                $netFetches++
                $recThrew = $false
                try {
                    $rec = Invoke-RestMethod -Uri "$script:TcpkOsvVulnUri/$vid" -TimeoutSec $TimeoutSec -ErrorAction Stop
                    Set-TcpkCveHostAnswered -Name 'osv'
                } catch {
                    $rec = $null
                    $recThrew = $true
                    # A timeout after OSV answered loses this record only (Register-TcpkCveHostFailure).
                    $rwhy = "$($_.Exception.Message)"
                    $null = Register-TcpkCveHostFailure -Name 'osv' -Failure $_ -Reason $rwhy
                    if (Get-TcpkCveHostDown -Name 'osv') { $st.Unreachable = $true }
                    # Named after the loop: warning, status reason and CveLookupFailed scan skip.
                    $st.RecordFailed.Add("${vid}: $rwhy")
                }
                if ($rec) {
                    $got = $true
                    $rm = ConvertTo-TcpkOsvModifiedKey $rec.modified
                    if (-not $rm) { $rm = $want }
                    $st.Fetched[$vid] = [pscustomobject]@{ modified = $rm; fetchedUtc = [DateTimeOffset]::UtcNow.ToString('o'); record = $rec }
                } else {
                    if (-not $recThrew) { $st.RecordFailed.Add("${vid}: OSV answered with no record") }
                    $rec = $null
                }
            }
            if (-not $got) {
                [void]$failed.Add($vid)
                # An older cached copy still names a real advisory for these components. Show it;
                # the components stay unanswered, so the run reads incomplete.
                if ($null -ne $cached -and $null -ne $cached.record) { $rec = $cached.record; $st.StaleDetails++ }
            }
        }
        if ($null -eq $rec) { continue }
        $st.Records[$vid] = $rec
        # One record, one match per component. The mapper picks each package's own range.
        foreach ($ci in $idToComp[$vid]) {
            $cmp = $comp[$ci]
            $out.Add( (ConvertFrom-TcpkOsvVuln -Vuln $rec -Package "$($cmp.Name)" -ShippedVersion "$($cmp.Version)" -Ecosystem $Ecosystem -File "$($cmp.File)") )
        }
    }
    if ($skippedDown -gt 0) {
        Write-Warning "OSV had a connection failure or timeout during advisory lookups; $skippedDown advisory record(s) were not fetched, so their components are not marked answered."
    }
    if ($st.RecordFailed.Count -gt 0) {
        # A record that was asked for and not read leaves its components unanswered, but the list
        # request succeeded, so nothing else names the gap: one warning, one reason, one scan
        # skip per call, with the advisory ids.
        $shown = New-Object 'System.Collections.Generic.List[string]'
        foreach ($rf in $st.RecordFailed) { if ($shown.Count -ge 5) { break }; $shown.Add($rf) }
        $more = ''
        if ($st.RecordFailed.Count -gt $shown.Count) { $more = "; $($st.RecordFailed.Count - $shown.Count) more" }
        $st.RecordNote = "$($st.RecordFailed.Count) advisory record(s) could not be fetched ($(($shown.ToArray()) -join '; ')$more); the components that list them are not marked answered"
        if (-not $st.Reason) { $st.Reason = $st.RecordNote }
        Add-TcpkOsvGap -Text "OSV advisory records ($Ecosystem): $($st.RecordNote)"
        Write-Warning "OSV ${Ecosystem}: $($st.RecordNote). Those components are UNTESTED for this run, not clean."
    }

    # A component is ANSWERED when its whole list arrived and every advisory on it has a record
    # from this run. Zero advisories with a result slot is a genuine "checked, none".
    for ($i = 0; $i -lt $n; $i++) {
        $k = $keys[$i]
        if ($listFail.Contains($i)) {
            [void]$st.ListFailed.Add($k)
            $st.PartialIds[$k] = $ids[$i].ToArray()
            if ($failWhy.ContainsKey($i)) { $st.ListCause[$k] = "$($failWhy[$i])" }
            continue
        }
        if ($short.Contains($i)) { continue }
        if ($capped.Contains($i)) { [void]$st.PageCapped.Add($k); continue }
        $anyFailed = $false
        foreach ($vid in $ids[$i]) { if ($failed.Contains($vid)) { $anyFailed = $true; break } }
        if ($anyFailed) { continue }
        [void]$st.Answered.Add($k)
        $st.Lists[$k] = @(foreach ($vid in $ids[$i]) {
            $m = ''
            if ($mod.ContainsKey($vid)) { $m = "$($mod[$vid])" }
            [pscustomobject]@{ id = $vid; modified = $m }
        })
    }
    $st.Ok = ($listFail.Count -eq 0)
    $out
}

# ----- local cache -----
# One file, <tool folder>\work\vulndb\osv-cache.json, never a profile or temp path:
#   { schema, details: { <advisory id>: { schema, modified, fetchedUtc, record } },
#             lists:   { <eco|name|version>: { schema, fetchedUtc, vulns: [ { id, modified } ] } } }
# 'record' is the raw OSV record. Entries with another schema number are dropped on load,
# which retires every entry of the old per-component match cache (schema 2 and earlier, stored
# under %LOCALAPPDATA%\TCPK\cve-cache.json; that file is neither read nor removed). Bump the
# number only when the stored shape changes; mapper changes need no bump, because matches are
# rebuilt from the raw record on every run. Reads and writes fail open: a broken, locked or
# unwritable cache is treated as empty, with a Write-Verbose.
$script:TcpkOsvCacheSchema = 3
# A cached record that no saved list refers to is kept this long after its fetch, then dropped
# on the next save, so the file does not grow without bound.
$script:TcpkOsvDetailKeepDays = 30

function Get-TcpkOsvCachePath {
    [CmdletBinding()] param()
    Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'osv-cache.json'
}

# @{ Details = @{ id -> entry }; Lists = @{ key -> entry } }. Never throws.
function Get-TcpkOsvCache {
    [CmdletBinding()] param()
    $h = @{ Details = @{}; Lists = @{} }
    $p = ''
    try {
        $p = Get-TcpkOsvCachePath
        if ([IO.File]::Exists($p)) {
            $j = [IO.File]::ReadAllText($p) | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $j -and "$($j.schema)" -eq "$script:TcpkOsvCacheSchema") {
                if ($null -ne $j.details) {
                    foreach ($prop in $j.details.PSObject.Properties) {
                        $v = $prop.Value
                        if ($null -eq $v -or "$($v.schema)" -ne "$script:TcpkOsvCacheSchema" -or $null -eq $v.record) { continue }
                        $h.Details[$prop.Name] = $v
                    }
                }
                if ($null -ne $j.lists) {
                    foreach ($prop in $j.lists.PSObject.Properties) {
                        $v = $prop.Value
                        if ($null -eq $v -or "$($v.schema)" -ne "$script:TcpkOsvCacheSchema") { continue }
                        $h.Lists[$prop.Name] = $v
                    }
                }
            }
            # Anything else, including the old flat { 'eco|name|ver': { matches, schema 2 } }
            # shape, holds no usable entry and is dropped. The next save rewrites the file.
        }
    } catch {
        Write-Verbose "OSV cache '$p' could not be read ($($_.Exception.Message)); treated as empty."
        $h = @{ Details = @{}; Lists = @{} }
    }
    $h
}

# Write text through a temp file in the same folder, then swap it in, so a reader never sees
# a half-written cache. Throws on failure; the caller decides how loud to be.
function Write-TcpkOsvCacheFile {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    $dir = Split-Path -Parent $Path
    $tmp = Join-Path $dir ('.' + [IO.Path]::GetFileName($Path) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($tmp, $Text, (New-Object System.Text.UTF8Encoding($false)))
        if ([IO.File]::Exists($Path)) {
            # [NullString]: a plain $null becomes '' for a string argument, and Replace rejects ''.
            try { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
            catch {
                # Some file systems do not support Replace. A reader in the gap finds no file,
                # which reads as an empty cache, never a torn one.
                [IO.File]::Delete($Path)
                [IO.File]::Move($tmp, $Path)
            }
        } else {
            [IO.File]::Move($tmp, $Path)
        }
    } finally {
        if ([IO.File]::Exists($tmp)) { try { [IO.File]::Delete($tmp) } catch { } }
    }
}

# Stamps every entry with the current schema. $Cache is the Get-TcpkOsvCache shape. Never throws.
function Save-TcpkOsvCache {
    [CmdletBinding()] param([Parameter(Mandatory)]$Cache)
    try {
        $p = Get-TcpkOsvCachePath
        $details = @{}; $lists = @{}
        if ($Cache -is [System.Collections.IDictionary]) {
            if ($Cache['Details'] -is [System.Collections.IDictionary]) { $details = $Cache['Details'] }
            if ($Cache['Lists'] -is [System.Collections.IDictionary]) { $lists = $Cache['Lists'] }
        }
        $now = [DateTimeOffset]::UtcNow
        $used = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $outL = [ordered]@{}
        foreach ($k in @(@($lists.Keys) | ForEach-Object { "$_" } | Sort-Object)) {
            $e = $lists[$k]
            if ($null -eq $e) { continue }
            # A list with no readable date cannot be labelled honestly when served, so it is not kept.
            $when = ConvertTo-TcpkUtcDate $e.fetchedUtc
            if ($null -eq $when) { continue }
            $vs = @(foreach ($v in @($e.vulns)) {
                if ($null -eq $v -or -not "$($v.id)") { continue }
                [void]$used.Add("$($v.id)")
                [ordered]@{ id = "$($v.id)"; modified = (ConvertTo-TcpkOsvModifiedKey $v.modified) }
            })
            $outL[$k] = [ordered]@{ schema = $script:TcpkOsvCacheSchema; fetchedUtc = $when.ToString('o'); vulns = $vs }
        }
        $outD = [ordered]@{}
        foreach ($id in @(@($details.Keys) | ForEach-Object { "$_" } | Sort-Object)) {
            $e = $details[$id]
            if ($null -eq $e -or $null -eq $e.record) { continue }
            $when = ConvertTo-TcpkUtcDate $e.fetchedUtc
            if (-not $used.Contains($id) -and ($null -eq $when -or ($now - $when).TotalDays -gt $script:TcpkOsvDetailKeepDays)) { continue }
            $ws = ''
            if ($null -ne $when) { $ws = $when.ToString('o') }
            $outD[$id] = [ordered]@{ schema = $script:TcpkOsvCacheSchema; modified = (ConvertTo-TcpkOsvModifiedKey $e.modified); fetchedUtc = $ws; record = $e.record }
        }
        $doc = [ordered]@{ schema = $script:TcpkOsvCacheSchema; details = $outD; lists = $outL }
        $json = ConvertTo-Json -InputObject $doc -Depth 32 -Compress
        Write-TcpkOsvCacheFile -Path $p -Text $json
    } catch {
        Write-Verbose "OSV cache not saved: $($_.Exception.Message)"
    }
}

function Get-TcpkOsvCacheKey { param([string]$Ecosystem, [string]$Name, [string]$Version)
    "$Ecosystem|$("$Name".ToLowerInvariant())|$Version"
}

# CACHED front (the normal entry point). Sends the list query for EVERY component on every run,
# reuses cached advisory records whose 'modified' did not change, and saves each fully answered
# component's list. When a list request fails, a component with a saved list is answered from
# that list and the cached records, counted in OsvStaleServed with the list date, so the run
# reads incomplete. A component with no saved list stays unanswered.
# -RefreshCve ignores the cached records and fetches every advisory again; the cache is still
# written. -NoCache is kept as an alias of it.
function Get-TcpkOsvMatches {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Components,
        [string]$Ecosystem = 'NuGet',
        # Optional cap on advisory-record fetches over the network. 0 (the default) fetches every
        # advisory needed; cached records cost nothing. Reaching a cap marks the run truncated.
        [int]$MaxDetail = 0,
        [int]$TimeoutSec = 20,
        [Alias('NoCache')][switch]$RefreshCve
    )
    $comp = @($Components | Where-Object { "$($_.Name)" -and "$($_.Version)" })
    if (-not $comp.Count) { return }
    $sess = Get-TcpkOsvSession
    # Counted before the query: a component answered from the saved list was still identified.
    $sess.Inventory += $comp.Count
    $sess.Attempted = $true

    $cache = $null
    try { $cache = Get-TcpkOsvCache }
    catch { Write-Verbose "OSV cache could not be read ($($_.Exception.Message)); treated as empty."; $cache = $null }
    if (-not ($cache -is [System.Collections.IDictionary])) { $cache = @{} }
    if (-not ($cache['Details'] -is [System.Collections.IDictionary])) { $cache['Details'] = @{} }
    if (-not ($cache['Lists'] -is [System.Collections.IDictionary])) { $cache['Lists'] = @{} }
    $details = $cache['Details']
    $lists   = $cache['Lists']

    # Fresh status first, so a query core that returns without touching it is read as unanswered.
    Reset-TcpkOsvQueryStatus
    $live = @(Get-TcpkOsvQueryNet -Components $comp -Ecosystem $Ecosystem -MaxDetail $MaxDetail `
        -TimeoutSec $TimeoutSec -DetailCache $details -RefreshCve:$RefreshCve)
    $st = Get-TcpkOsvQueryStatus

    $sess.OsvCached += [int]$st.CacheHits
    if ($st.Truncated) { $sess.Truncated = $true }
    if (-not $st.Ok) {
        $sess.Failures++
        if ($st.Reason) { $sess.Reasons.Add("$Ecosystem`: $($st.Reason)") }
    }
    if ($st.PageCapNote) { $sess.Reasons.Add("$Ecosystem`: $($st.PageCapNote)") }
    # Records not fetched: their components are counted in Incomplete below; this names them.
    if ($st.RecordNote -and ($st.Ok -or "$($st.Reason)" -ne "$($st.RecordNote)")) { $sess.Reasons.Add("$Ecosystem`: $($st.RecordNote)") }

    $dirty = $false
    foreach ($id in @($st.Fetched.Keys)) { $details[$id] = $st.Fetched[$id]; $dirty = $true }

    $stamp = [DateTimeOffset]::UtcNow.ToString('o')
    $staleOut = New-Object 'System.Collections.Generic.List[object]'
    $staleN = 0
    $oldest = $null; $newest = $null
    $staleWhy = New-Object 'System.Collections.Generic.List[string]'   # causes, in first-seen order
    foreach ($c in $comp) {
        $key = Get-TcpkOsvCacheKey -Ecosystem $Ecosystem -Name "$($c.Name)" -Version "$($c.Version)"
        if ($st.Answered.Contains($key)) {
            $lists[$key] = [pscustomobject]@{ fetchedUtc = $stamp; vulns = @($st.Lists[$key]) }
            $dirty = $true
            continue
        }
        # Answered live in part (short response, page cap, a record not fetched): incomplete.
        if (-not $st.ListFailed.Contains($key)) { $sess.Incomplete++; continue }

        # The list request failed. Answer from the last good list, if there is one, and say so.
        $saved = $null
        if ($lists.Contains($key)) { $saved = $lists[$key] }
        $when = $null
        if ($null -ne $saved) { $when = ConvertTo-TcpkUtcDate $saved.fetchedUtc }
        if ($null -eq $when) { continue }   # no saved list: unanswered, counted with the failed request
        $staleN++
        $cz = 'OSV list query failed'
        if ($st.ListCause.Contains($key)) { $cz = "$($st.ListCause[$key])" }
        if (-not $staleWhy.Contains($cz)) { $staleWhy.Add($cz) }
        if ($null -eq $oldest -or $when -lt $oldest) { $oldest = $when }
        if ($null -eq $newest -or $when -gt $newest) { $newest = $when }
        $partial = @()
        if ($st.PartialIds.Contains($key)) { $partial = @($st.PartialIds[$key]) }
        $missing = $false
        foreach ($sv in @($saved.vulns)) {
            if ($null -eq $sv) { continue }
            $vid = "$($sv.id)"
            if (-not $vid) { continue }
            # Listed by a page that did arrive this run: already mapped by the query core.
            if ($partial -contains $vid) {
                if (-not $st.Records.Contains($vid)) { $missing = $true }
                continue
            }
            $d = $null
            if ($details.Contains($vid)) { $d = $details[$vid] }
            if ($null -eq $d -or $null -eq $d.record) { $missing = $true; continue }
            $staleOut.Add( (ConvertFrom-TcpkOsvVuln -Vuln $d.record -Package "$($c.Name)" -ShippedVersion "$($c.Version)" -Ecosystem $Ecosystem -File "$($c.File)") )
        }
        if ($missing) { $sess.Incomplete++ }
    }
    if ($staleN -gt 0) {
        $sess.OsvStaleServed += $staleN
        if ($null -eq $sess.OsvStaleOldest -or $oldest -lt $sess.OsvStaleOldest) { $sess.OsvStaleOldest = $oldest }
        if ($null -eq $sess.OsvStaleNewest -or $newest -gt $sess.OsvStaleNewest) { $sess.OsvStaleNewest = $newest }
        $dt = Format-TcpkOsvStaleDate -Oldest $oldest -Newest $newest
        # Worded by cause (Get-TcpkOsvFailureCause): 'OSV unreachable' only when OSV gave no
        # answer and is marked down; an HTTP 429 or 500 is OSV answering with an error.
        $what = ($staleWhy.ToArray()) -join '; '
        if (-not $what) { $what = 'OSV list query failed' }
        $sess.Reasons.Add("$Ecosystem`: $what, $staleN component(s) answered from the saved list dated $dt")
        Write-Warning "${what}: $staleN $Ecosystem component(s) answered from the saved list dated $dt. Advisories published after that date are not included."
    }

    if ($dirty) { Save-TcpkOsvCache -Cache $cache }
    # .ToArray(), not @($list): @() on a generic List throws "Argument types do not match" (PS 5.1).
    $live + $staleOut.ToArray()
}

# Rewrite the electron.outdated-runtime finding text to reflect what the OSV check ACTUALLY did,
# instead of the static "Run the audit without -Offline to list..." hint Test-TcpkElectron writes.
# -OnlineCve here means the lookup ran, i.e. the audit was not run with -Offline. Four states:
#   (a) lookup ran + OSV returned electron advisories -> list the concrete CVE/GHSA IDs
#   (b) lookup ran and completed, nothing for this version -> say "queried, none" (do NOT tell
#       the user to run a lookup that already ran -- this was the mis-report)
#   (b2) lookup ran but did not complete -> say the advisory status is unknown
#   (c) -Offline -> say the lookup was skipped because -Offline was set, and how to run it.
# Pure logic (no network); mutates and returns the finding so it is unit-testable. The hint is the
# trailing sentence, so the regex runs to end-of-line (the old [^.]*\. wrongly stopped at the dot
# inside "electron@41.2.0").
function Update-TcpkRuntimeCveText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        $CveMatches = @(),
        [bool]$OnlineCve = $false
    )
    if (-not $Finding) { return $Finding }
    $hintRx = 'Run the audit without -Offline.*'
    $eCves = @($CveMatches | Where-Object { "$($_.Package)".ToLowerInvariant() -eq 'electron' -and "$($_.Cve)" -match '^(?i)(CVE|GHSA)' })
    if ($eCves.Count) {
        $ids = @($eCves | ForEach-Object { "$($_.Cve)" } | Select-Object -Unique)
        $idList = ($ids -join ', ')
        try { $Finding.Evidence = "$($Finding.Evidence) | OSV advisories ($($ids.Count)): $idList" } catch { }
        try { $Finding.Description = [regex]::Replace("$($Finding.Description)", $hintRx, "Matching OSV advisories ($($ids.Count)): $idList.") } catch { }
    }
    elseif ($OnlineCve) {
        # Only claim "queried, none" when the lookup actually COMPLETED. -OnlineCve means the
        # lookup was attempted, not that it succeeded; saying "returned no advisories"
        # after a failed or truncated run is a positive claim about something that never ran.
        $complete = $true
        try { $complete = [bool](Test-TcpkOsvRunComplete) } catch { $complete = $true }
        if ($complete) {
            try { $Finding.Evidence = "$($Finding.Evidence) | OSV: queried, no advisories returned for this version" } catch { }
            try { $Finding.Description = [regex]::Replace("$($Finding.Description)", $hintRx, "OSV was queried for this runtime version and returned no advisories (the bundled version may be newer than OSV's data); the version-gap finding stands on its own -- verify against electronjs.org/releases.") } catch { }
        } else {
            try { $Finding.Evidence = "$($Finding.Evidence) | OSV: lookup did NOT complete -- advisory status unknown" } catch { }
            try { $Finding.Description = [regex]::Replace("$($Finding.Description)", $hintRx, "The OSV lookup did NOT complete this run (network failure, or the per-run detail cap was reached), so the advisory status of this runtime version is UNKNOWN rather than clean. Re-run with network access, or check electronjs.org/releases directly.") } catch { }
        }
    }
    else {
        # -Offline: the audit never asked OSV. Say so, instead of a hint that reads as if the
        # user had forgotten a switch.
        try { $Finding.Evidence = "$($Finding.Evidence) | CVE lookup: skipped because -Offline was set" } catch { }
        try { $Finding.Description = [regex]::Replace("$($Finding.Description)", $hintRx, "The CVE lookup was skipped because -Offline was set, so the specific advisories were not listed. Re-run without -Offline to list them, or check electronjs.org/releases.") } catch { }
    }
    $Finding
}
