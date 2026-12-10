# CISA Known Exploited Vulnerabilities (KEV) -- the authoritative "actively exploited in the
# wild" catalog, and the single strongest CVE prioritization signal. One pull per CVE run
# (Get-TcpkCveMatches clears the copy at its start); FAILS CLOSED (returns an empty set with no network) so it never blocks an audit or
# turns a real match into a false-clean. Consumed by Get-TcpkCveMatches (sets match.Kev), which
# the HTML report (KEV badge) and exploit plan already render.
#
# A failed read is not quiet and not cached. It used to log at Verbose only and store the
# empty set, and an empty HashSet is truthy, so every later call in the session got the empty
# set back with no retry and no message: every match showed Kev=false and nothing said why.

$script:TcpkKevCache = $null
$script:TcpkKevUri   = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

# Drop the copy read earlier, so the next Get-TcpkKevSet downloads the list again. Called at the
# start of every CVE run: the MCP server and a console session stay up for days, and CISA adds
# entries several times a week, so a copy kept for the whole session left new KEV entries unflagged.
function Clear-TcpkKevCache {
    [CmdletBinding()] param()
    $script:TcpkKevCache = $null
}

function Get-TcpkKevSet {
    [CmdletBinding()]
    param([switch]$Force)
    # Only a non-empty set counts as cached.
    if (-not $Force -and $null -ne $script:TcpkKevCache -and $script:TcpkKevCache.Count -gt 0) { return , $script:TcpkKevCache }
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    # The KEV host failed at connection level earlier in this run (Get-TcpkCveHostDown,
    # _Osv.ps1): record the gap without waiting out another timeout.
    $down = Get-TcpkCveHostDown -Name 'kev'
    if ($down) {
        Register-TcpkKevFailure -Reason "not fetched after a CISA KEV connection failure or timeout earlier in this run ($down)"
        return , $set
    }
    $why = ''
    Add-TcpkTls12Protocol   # www.cisa.gov refuses TLS 1.0 and 1.1 (_Osv.ps1)
    try {
        $old = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try {
            $resp = Invoke-RestMethod -Uri $script:TcpkKevUri -TimeoutSec 25 -ErrorAction Stop
            Set-TcpkCveHostAnswered -Name 'kev'
        }
        finally { $ProgressPreference = $old }
        foreach ($v in @($resp.vulnerabilities)) { if ($v.cveID) { [void]$set.Add("$($v.cveID)".Trim()) } }
        # HTTP 200 with no rows is a proxy page or a changed feed, not an empty catalog.
        if ($set.Count -eq 0) { $why = 'the feed returned no CVE entries' }
    } catch {
        $why = "$($_.Exception.Message)"
        $null = Register-TcpkCveHostFailure -Name 'kev' -Failure $_ -Reason $why
    }
    if ($why) {
        Register-TcpkKevFailure -Reason $why
        return , $set   # empty and NOT cached, so the next call retries
    }
    $script:TcpkKevCache = $set
    return , $set   # comma: prevent PS from unrolling the HashSet into an Object[] (drops the comparer)
}

# Warn, count it as a CveLookupFailed scan skip, and mark the CVE session (KevFailed).
# In an audit the KEV gap is stated from the session: a KEV note in the evidence of each CVE
# finding, a note in the HTML CVE section, and tcpk:kev-lookup = failed in the SBOM.
# The CveLookupFailed coverage text says OSV/NVD could not be reached, which is false when only
# KEV failed (matching ran). So Invoke-TcpkAudit does not rebuild the coverage finding for a
# KEV-only failure, and a standalone Test-TcpkScanCoverage still shows that text. A KEV skip
# kind of its own needs _Reparse.ps1 and Test-TcpkScanCoverage.
function Register-TcpkKevFailure {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Reason)
    Write-Warning "CISA KEV list could not be read ($Reason); no CVE match was checked against it this run, so a missing KEV flag means unknown, not 'not exploited'."
    try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "CISA KEV list: $Reason" }
    catch { Write-Warning "Could not record the KEV gap in the scan coverage: $($_.Exception.Message)" }
    Register-TcpkCveSessionFailure -Part 'Kev' -Reason $Reason
}
