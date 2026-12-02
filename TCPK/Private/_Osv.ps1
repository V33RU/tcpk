#requires -Version 5.1
# OSV (osv.dev) ONLINE CVE enrichment for package ecosystems. It is one of three networked CVE
# sources: NVD by CPE for native libraries and runtimes (_Nvd.ps1) and the CISA KEV feed
# (_Kev.ps1) are the others. Get-TcpkCveMatches always queries live; Invoke-TcpkAudit runs it
# only with -OnlineCve, so a default audit is offline. This sends ONLY public component
# identifiers (package name + version + ecosystem) to https://api.osv.dev -- never findings,
# secrets, file contents, or the target name. It fails CLOSED: any network or parse error
# returns nothing and caches nothing, so the next run retries rather than reading back a
# fabricated clean entry. Failing closed is correct,
# but it is not silent by itself: TCPK ships NO offline CVE data, so a failed query means the
# component was never checked against any source, and zero CVE findings then looks exactly like
# an app with no vulnerable dependencies. The gap is registered via
# Add-TcpkScanSkip 'CveLookupFailed'. Invoke-TcpkAudit runs Test-TcpkScanCoverage again after
# the CVE step when that count grew, so the coverage finding states it in the report.

$script:TcpkOsvBatchUri = 'https://api.osv.dev/v1/querybatch'
$script:TcpkOsvVulnUri  = 'https://api.osv.dev/v1/vulns'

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

    # Severity band: GHSA records carry database_specific.severity (CRITICAL/HIGH/...). CVSS
    # vectors are present too but we do not recompute a v3 score here -> leave UNKNOWN if absent.
    $sev = 'UNKNOWN'
    if ($Vuln.database_specific -and $Vuln.database_specific.severity) {
        $sev = ("$($Vuln.database_specific.severity)").ToUpperInvariant()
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
        Ok        = $false
        Reason    = ''
        Truncated = $false
        Queried   = 0
        # Cache keys OSV gave a complete answer for. ONLY these may be written back.
        Answered  = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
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
        OsvCached    = 0          # OSV components answered from a fresh cache entry, no network
        NvdQueried   = 0
        NvdFailures  = 0
        KevFailed    = $false     # CISA KEV list could not be read; Kev=false means unknown
        KevFailures  = 0          # KEV read failures, each also one CveLookupFailed scan skip
        EngineFailed = $false     # Get-TcpkCveMatches itself threw
        RuntimeReadFailed = $false  # the Electron/Node version inside the main exe could not be read (local, not network)
    }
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

# One state for the report and the console. -Requested is whether -OnlineCve was set.
#   not-run        no lookup was asked for
#   incomplete     an OSV or NVD query failed, was truncated or went unanswered, or the engine threw
#   no-components  asked, but nothing TCPK can look up was found, so nothing was sent
#   complete       every identified component got an answer (inventory > 0)
# A KEV failure does not change the state: matching finished, only the KEV flag is unknown.
function Get-TcpkCveLookupSummary {
    [CmdletBinding()] param([bool]$Requested = $true)
    $s = Get-TcpkOsvSession
    $state = 'complete'
    if (-not $Requested) { $state = 'not-run' }
    elseif ($s.EngineFailed -or $s.RuntimeReadFailed -or $s.Failures -gt 0 -or $s.Truncated -or $s.Incomplete -gt 0 -or $s.NvdFailures -gt 0) { $state = 'incomplete' }
    elseif ($s.Inventory -le 0) { $state = 'no-components' }
    [pscustomobject]@{
        State         = $state
        Inventory     = [int]$s.Inventory
        OsvComponents = [int]$s.Inventory - [int]$s.NvdQueried
        OsvCached     = [int]$s.OsvCached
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
# none unanswered, and at least one OSV component. A component answered from a fresh cache
# entry counts; Attempted only says the network was used.
# OSV only: it gates the Electron runtime text. The HTML report and the SBOM use
# Get-TcpkCveLookupSummary, which also counts NVD failures and the inventory.
function Test-TcpkOsvRunComplete {
    [CmdletBinding()] param()
    $s = Get-TcpkOsvSession
    # EngineFailed too: OSV may have answered and the engine then threw, so the matches were lost.
    if ($s.EngineFailed -or $s.Failures -ne 0 -or $s.Truncated -or $s.Incomplete -ne 0) { return $false }
    $osvInventory = [int]$s.Inventory - [int]$s.NvdQueried
    return ([bool]$s.Attempted -or $osvInventory -gt 0)
}

# NETWORK (opt-in). Batch-query OSV for the given components, then fetch per-vuln detail and
# map. $Components = @( @{ Name=..; Version=..; File=.. } ). Returns mapped match objects, or
# nothing on any failure (fail-closed). This is the raw network core; callers normally use the
# cached front Get-TcpkOsvMatches below.
function Get-TcpkOsvQueryNet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Components,
        [string]$Ecosystem = 'NuGet',
        [int]$MaxDetail = 60,
        [int]$TimeoutSec = 20
    )
    Reset-TcpkOsvQueryStatus
    $st = Get-TcpkOsvQueryStatus

    $comp = @($Components | Where-Object { "$($_.Name)" -and "$($_.Version)" })
    if (-not $comp.Count) { $st.Ok = $true; return }
    $st.Queried = $comp.Count

    $queries = @($comp | ForEach-Object { @{ package = @{ name = "$($_.Name)"; ecosystem = $Ecosystem }; version = "$($_.Version)" } })
    $body = @{ queries = $queries } | ConvertTo-Json -Depth 6
    $resp = $null
    try {
        $resp = Invoke-RestMethod -Uri $script:TcpkOsvBatchUri -Method Post -Body $body `
            -ContentType 'application/json' -TimeoutSec $TimeoutSec -ErrorAction Stop
    } catch {
        # Ok stays $false, Answered stays empty -> the caller caches NOTHING and the next
        # run retries instead of reading a fabricated clean entry.
        $st.Reason = "$($_.Exception.Message)"
        # A warning on the console is not enough. It does not reach the HTML/Excel report,
        # and the report is where someone decides the dependencies are fine. With no CVE
        # findings emitted, that report is identical to one for an app with no vulnerable
        # packages. Register the gap so Test-TcpkScanCoverage states it as a coverage fact.
        try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "OSV querybatch ($($queries.Count) component(s)): $($st.Reason)" }
        catch { Write-Warning "Could not record the OSV gap in the scan coverage: $($_.Exception.Message)" }
        Write-Warning "OSV online query failed ($($st.Reason)); nothing will be cached, so the next run retries. The dependency surface is UNTESTED for this run, not clean."
        return
    }

    # results[] aligns by index to queries[]; collect unique vuln id -> EVERY component OSV listed
    # it for, and remember which vuln ids belong to which component so a component can be marked
    # answered only when every one of ITS vulns was successfully enriched.
    # One advisory often covers several queried packages (GHSA-cvvh-rhrc-wg4q lists
    # System.Security.Cryptography.Xml and Microsoft.NetCore.App.Runtime.linux-x64). Keeping only
    # the first component gave the others no row while still marking them answered, so they were
    # cached as "checked, none". Ordered, so detail fetches and the cap follow query order.
    $results  = @($resp.results)
    $idToComp = [ordered]@{}
    $compIds  = @{}
    for ($i = 0; $i -lt $comp.Count; $i++) {
        $compIds[$i] = New-Object 'System.Collections.Generic.List[string]'
        if ($i -ge $results.Count) { continue }   # short response -> this component was not answered
        foreach ($v in @($results[$i].vulns)) {
            $vid = "$($v.id)"; if (-not $vid) { continue }
            $compIds[$i].Add($vid)
            if (-not $idToComp.Contains($vid)) { $idToComp[$vid] = New-Object 'System.Collections.Generic.List[int]' }
            if (-not $idToComp[$vid].Contains($i)) { $idToComp[$vid].Add($i) }
        }
    }

    # Enrich. A vuln that is skipped -- by the cap or by a failed detail fetch -- is recorded,
    # because its component can no longer be called clean.
    $failed = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $n = 0
    $warnedCap = $false
    foreach ($vid in @($idToComp.Keys)) {
        if ($n -ge $MaxDetail) {
            # continue, not break: every remaining id must still be marked unenriched so its
            # component is excluded from the cache. Costs no network.
            if (-not $warnedCap) {
                $warnedCap = $true
                $st.Truncated = $true
                Write-Warning "OSV: reached the $MaxDetail detail-lookup cap; the affected components will NOT be cached as clean."
            }
            [void]$failed.Add($vid)
            continue
        }
        $n++
        $detail = $null
        try { $detail = Invoke-RestMethod -Uri "$script:TcpkOsvVulnUri/$vid" -TimeoutSec $TimeoutSec -ErrorAction Stop }
        catch { [void]$failed.Add($vid); continue }
        if (-not $detail) { [void]$failed.Add($vid); continue }
        # One detail fetch, one match per component. The mapper picks each package's own range.
        foreach ($ci in $idToComp[$vid]) {
            $cmp = $comp[$ci]
            $out.Add( (ConvertFrom-TcpkOsvVuln -Vuln $detail -Package "$($cmp.Name)" -ShippedVersion "$($cmp.Version)" -Ecosystem $Ecosystem -File "$($cmp.File)") )
        }
    }

    # A component is ANSWERED when OSV returned a result slot for it and none of its vulns
    # was dropped. Zero vulns with a result slot is a genuine "checked, none" and caches.
    for ($i = 0; $i -lt $comp.Count; $i++) {
        if ($i -ge $results.Count) { continue }
        $anyFailed = $false
        foreach ($vid in $compIds[$i]) { if ($failed.Contains($vid)) { $anyFailed = $true; break } }
        if ($anyFailed) { continue }
        [void]$st.Answered.Add((Get-TcpkOsvCacheKey -Ecosystem $Ecosystem -Name "$($comp[$i].Name)" -Version "$($comp[$i].Version)"))
    }
    $st.Ok = $true
    $out
}

# ----- local cache (so repeat -OnlineCve runs are fast and work offline once warmed) -----
# Stored at %LOCALAPPDATA%\TCPK\cve-cache.json, keyed by ecosystem|name|version. Entries carry
# a fetchedUtc timestamp; reads past the TTL are treated as a miss. Cache IO fails open (a
# broken/locked cache never blocks a query).
$script:TcpkOsvCacheTtlDays = 7

# Entries hold matches ConvertFrom-TcpkOsvVuln already built, so a change to what a match holds
# must retire the old entries, or they are served for the whole TTL. Entries with no schema field
# were written before per-package fixed versions, CveAlias and one match per component sharing an
# advisory: the wrong fix, no KEV link, and "checked, none" for a component that lost its row.
# Save-TcpkOsvCache stamps every entry; Get-TcpkOsvCache drops any entry whose stamp differs, and
# the next save leaves it out. Bump this when the stored match changes.
$script:TcpkOsvCacheSchema = 2

function Get-TcpkOsvCachePath {
    $base = $env:LOCALAPPDATA
    if (-not $base) { $base = Get-TcpkWorkDir -Kind 'vulndb' }
    $dir = Join-Path $base 'TCPK'
    if (-not (Test-Path -LiteralPath $dir)) {
        try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch { }
    }
    Join-Path $dir 'cve-cache.json'
}

function Get-TcpkOsvCache {
    $p = Get-TcpkOsvCachePath
    $h = @{}
    if (Test-Path -LiteralPath $p) {
        try {
            $j = Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json
            foreach ($prop in $j.PSObject.Properties) {
                # Written by an older mapper (or no stamp at all): not served, see TcpkOsvCacheSchema.
                if ($null -eq $prop.Value -or "$($prop.Value.schema)" -ne "$script:TcpkOsvCacheSchema") { continue }
                $h[$prop.Name] = $prop.Value
            }
        } catch { $h = @{} }
    }
    $h
}

# Every entry is stamped with the current schema. Callers pass only entries this version built
# (Get-TcpkOsvMatches) or loaded, and the loader already dropped other stamps.
function Save-TcpkOsvCache {
    [CmdletBinding()] param([Parameter(Mandatory)]$Cache)
    $p = Get-TcpkOsvCachePath
    $outC = [ordered]@{}
    foreach ($k in @($Cache.Keys)) {
        $e = $Cache[$k]
        if ($null -eq $e) { continue }
        $o = [ordered]@{}
        if ($e -is [System.Collections.IDictionary]) { foreach ($n in @($e.Keys)) { $o["$n"] = $e[$n] } }
        else { foreach ($pr in $e.PSObject.Properties) { $o[$pr.Name] = $pr.Value } }
        $o['schema'] = $script:TcpkOsvCacheSchema
        $outC["$k"] = [pscustomobject]$o
    }
    try { Save-TcpkJson -Value ([pscustomobject]$outC) -Path $p -Depth 8 } catch { }
}

function Get-TcpkOsvCacheKey { param([string]$Ecosystem, [string]$Name, [string]$Version)
    "$Ecosystem|$("$Name".ToLowerInvariant())|$Version"
}

# CACHED front (the normal entry point). Serves fresh-enough components from the local cache and
# only hits the network (Get-TcpkOsvQueryNet) for the misses, then writes the misses back.
# -NoCache forces a live query (still updates the cache).
function Get-TcpkOsvMatches {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Components,
        [string]$Ecosystem = 'NuGet',
        [int]$MaxDetail = 60,
        [int]$TimeoutSec = 20,
        [switch]$NoCache
    )
    $comp = @($Components | Where-Object { "$($_.Name)" -and "$($_.Version)" })
    if (-not $comp.Count) { return }
    # Counted before the cache split: a component answered from the cache was still identified.
    (Get-TcpkOsvSession).Inventory += $comp.Count

    $cache = @{}
    if (-not $NoCache) { try { $cache = Get-TcpkOsvCache } catch { $cache = @{} } }

    $cachedOut = New-Object 'System.Collections.Generic.List[object]'
    $toQuery   = New-Object 'System.Collections.Generic.List[object]'
    foreach ($c in $comp) {
        $key = Get-TcpkOsvCacheKey -Ecosystem $Ecosystem -Name "$($c.Name)" -Version "$($c.Version)"
        $entry = $null
        if (-not $NoCache -and $cache.ContainsKey($key)) { $entry = $cache[$key] }
        $fresh = $false
        if ($entry -and $entry.fetchedUtc) {
            try { $fresh = (([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse("$($entry.fetchedUtc)")).TotalDays -lt $script:TcpkOsvCacheTtlDays) } catch { $fresh = $false }
        }
        if ($fresh) {
            (Get-TcpkOsvSession).OsvCached++
            foreach ($m in @($entry.matches)) { if ($m) { $cachedOut.Add($m) } }
        } else {
            $toQuery.Add($c)
        }
    }

    $freshOut = @()
    if ($toQuery.Count) {
        $sess = Get-TcpkOsvSession
        $sess.Attempted = $true
        $freshOut = @(Get-TcpkOsvQueryNet -Components @($toQuery.ToArray()) -Ecosystem $Ecosystem -MaxDetail $MaxDetail -TimeoutSec $TimeoutSec)
        $st = Get-TcpkOsvQueryStatus

        if (-not $st.Ok) {
            $sess.Failures++
            if ($st.Reason) { $sess.Reasons.Add("$Ecosystem`: $($st.Reason)") }
        } else {
            if ($st.Truncated) { $sess.Truncated = $true }
            # Write back ONLY components OSV definitively answered for. An unanswered one is
            # left absent from the cache so the next run queries it again, instead of being
            # stamped clean and skipped for the whole TTL.
            $stamp = [DateTimeOffset]::UtcNow.ToString('o')
            $wrote = 0
            foreach ($c in $toQuery) {
                $key = Get-TcpkOsvCacheKey -Ecosystem $Ecosystem -Name "$($c.Name)" -Version "$($c.Version)"
                if (-not $st.Answered.Contains($key)) { $sess.Incomplete++; continue }
                $cm = @($freshOut | Where-Object { "$($_.Package)".ToLowerInvariant() -eq "$($c.Name)".ToLowerInvariant() -and "$($_.ShippedVersion)" -eq "$($c.Version)" })
                $cache[$key] = [pscustomobject]@{ fetchedUtc = $stamp; matches = $cm }
                $wrote++
            }
            if ($wrote -gt 0 -and -not $NoCache) { Save-TcpkOsvCache -Cache $cache }
        }
    }

    # .ToArray() not @($list) -- @() on a generic List throws "Argument types do not match" (PS 5.1).
    $cachedOut.ToArray() + @($freshOut)
}

# Rewrite the electron.outdated-runtime finding text to reflect what the OSV check ACTUALLY did,
# instead of always showing the static "Run with -OnlineCve to enumerate..." hint. Three states:
#   (a) OnlineCve ran + OSV returned electron advisories -> list the concrete CVE/GHSA IDs
#   (b) OnlineCve ran + OSV returned nothing for this version -> say "queried, none" (do NOT tell
#       the user to run a flag they already ran -- this was the mis-report)
#   (c) offline (no OnlineCve) -> leave the hint; it is the correct next step.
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
    $hintRx = 'Run with -OnlineCve.*'
    $eCves = @($CveMatches | Where-Object { "$($_.Package)".ToLowerInvariant() -eq 'electron' -and "$($_.Cve)" -match '^(?i)(CVE|GHSA)' })
    if ($eCves.Count) {
        $ids = @($eCves | ForEach-Object { "$($_.Cve)" } | Select-Object -Unique)
        $idList = ($ids -join ', ')
        try { $Finding.Evidence = "$($Finding.Evidence) | OSV advisories ($($ids.Count)): $idList" } catch { }
        try { $Finding.Description = [regex]::Replace("$($Finding.Description)", $hintRx, "Matching OSV advisories ($($ids.Count)): $idList.") } catch { }
    }
    elseif ($OnlineCve) {
        # Only claim "queried, none" when the lookup actually COMPLETED. -OnlineCve means the
        # user asked for a query, not that one succeeded; saying "returned no advisories"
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
    # else: offline -- keep the "Run with -OnlineCve" hint as-is.
    $Finding
}
