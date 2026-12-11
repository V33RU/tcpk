# New-TcpkFinding - factory for [TCPK.Finding].
# Private. Used by every check cmdlet.

$script:TcpkSeverityRank = @{
    INFO     = 0
    LOW      = 1
    MEDIUM   = 2
    HIGH     = 3
    CRITICAL = 4
}

# Base confidence labels (deterministic checks) + the LLM-verifier labels.
# Invoke-TcpkLlmCodeJudgment writes the '(LLM)' variants, and findings round-trip
# through New-TcpkFinding when the GUI/report layer rebuilds them, so the factory
# must accept these too.
$script:TcpkValidConfidence = @('Confirmed','Confirmed (IL)','Confirmed (dynamic)','Confirmed (exploit)','Confirmed (OSV)','Confirmed (NVD)','Inferred','Unverified','Skipped','Confirmed (LLM)','Likely-FP (IL)','Likely-FP (LLM)','Uncertain (LLM)')

# Load a findings.json into a FLAT array of raw deserialized rows.
#
# WHY THIS IS NOT JUST ConvertFrom-Json. Windows PowerShell 5.1 writes the
# deserialized array to the pipeline as ONE object instead of enumerating it, so
#
#     $raw = @(Get-Content $p -Raw | ConvertFrom-Json)
#
# yields a NESTED array: a single element which is the real array. Piping that to
# ForEach-Object then runs exactly one iteration with $_ bound to the whole array,
# and $_.Severity member-enumerates into "MEDIUM MEDIUM INFO INFO HIGH ..." -- which
# any ValidateSet downstream rejects with "Cannot validate argument on parameter
# 'Severity'". Three call sites had this shape and all three were broken: both GUIs'
# attack-path graph and the elevated-relaunch return in Invoke-TcpkAudit.
#
# Assign FIRST, then wrap. Assignment binds the emitted array directly, and @() over
# an existing array is flat. A single-finding file deserializes to one object and
# still comes back as a one-element array.
function Read-TcpkFindingsJson {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $parsed = $null
    try { $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return @() }
    if ($null -eq $parsed) { return @() }
    return @($parsed)
}

# Rebuild [TcpkFinding] objects from raw findings.json rows.
#
# A row whose Severity or Confidence is outside the allowed set is SKIPPED rather
# than thrown on: one corrupt row should not take out the whole graph, which is
# exactly what happened before. Callers can compare the returned count against the
# input count to see whether anything was dropped.
function ConvertTo-TcpkFindingObject {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Raw)

    $okSev = @('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $Raw) {
        if (-not $o) { continue }
        $sev = "$($o.Severity)"
        if ($okSev -notcontains $sev) { continue }
        $con = "$($o.Confidence)"
        if (-not $con) { $con = 'Inferred' }
        try {
            $f = New-TcpkFinding -Module "$($o.Module)" -RuleId "$($o.RuleId)" `
                 -Severity $sev -Confidence $con -Title "$($o.Title)"
        } catch { continue }
        if ($o.File)     { $f.File     = "$($o.File)" }
        if ($o.Evidence) { $f.Evidence = "$($o.Evidence)" }
        if ($o.PSObject.Properties['Origin'] -and $o.Origin) { $f.Origin = "$($o.Origin)" }
        # Kept so a reloaded third-party lead ('3P:' entry) is still held by the promoters.
        if ($o.PSObject.Properties['AdjustmentLog'] -and $o.AdjustmentLog) { $f.AdjustmentLog = [string[]]@($o.AdjustmentLog) }
        if ($o.Cwe)      { $f.Cwe      = @($o.Cwe) }
        # Subject is the identity the attack graph joins on (image path, '<importer>|<dll>').
        if ($o.PSObject.Properties['Subject'] -and $o.Subject) { $f.Subject = "$($o.Subject)" }
        $out.Add($f)
    }
    return @($out.ToArray())
}

# The location label Resolve-TcpkFindings aggregates on (_TcpkLocLabel there; keep the two in
# step): the Title detail after ': ', else File, else the start of Evidence.
function Get-TcpkAggregateLocLabel {
    param($f)
    $t = "$($f.Title)"
    $ci = $t.IndexOf(': ')
    if ($ci -ge 0) { $d = $t.Substring($ci + 2).Trim(); if ($d) { return $d } }
    if ("$($f.File)") { return "$($f.File)" }
    $ev = "$($f.Evidence)"
    if ($ev.Length -gt 80) { $ev = $ev.Substring(0, 80) + '...' }
    if ($ev) { return $ev }
    return '(unspecified)'
}

# Rows for consumers that join findings by path (the attack graph). findings.json holds the
# aggregated view: a rule raised on many files is one row with File "N files", which no path
# join can use. findings-full.json, written beside it, holds every occurrence as it stood
# before aggregation. findings.json stays authoritative: a row the later stages dropped stays
# dropped, and an aggregated row is replaced by its members from the sidecar, each taking the
# row's final Confidence so a post-aggregation demotion still applies. Without the sidecar
# (older output) the aggregated rows are returned unchanged.
function Read-TcpkGraphFindingRows {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutDir)

    $jsonPath = Join-Path $OutDir 'findings.json'
    $rows = @(Read-TcpkFindingsJson -Path $jsonPath)
    $fullPath = Join-Path $OutDir 'findings-full.json'
    if (-not (Test-Path -LiteralPath $fullPath)) { return $rows }
    $full = @()
    try { $full = @(Read-TcpkFindingsJson -Path $fullPath) } catch { return $rows }
    if (-not $full.Count) { return $rows }

    $byKey = @{}
    foreach ($m in $full) {
        if (-not $m) { continue }
        $k = "$($m.RuleId)|$($m.Severity)|$($m.Origin)"
        if (-not $byKey.ContainsKey($k)) { $byKey[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $byKey[$k].Add($m)
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $rows) {
        if (-not $r) { continue }
        $aff = @()
        if ($r.PSObject.Properties['Affected'] -and $r.Affected) { $aff = @($r.Affected) }
        $k = "$($r.RuleId)|$($r.Severity)|$($r.Origin)"
        $cand = @()
        if ($byKey.ContainsKey($k)) { $cand = @($byKey[$k].ToArray()) }
        if ($aff.Count -le 1) {
            # Not aggregated, or a near-duplicate collapse: aggregation keeps one row when every
            # member has the same location label, even when the members differ (svc.exe under
            # x64\ and x86\ with one Title detail; two PIDs probing one path, whose Titles have
            # no detail and share the File). Recover the members that carry the row's label.
            $lbl = Get-TcpkAggregateLocLabel $r
            $same = @($cand | Where-Object { "$($_.Confidence)" -eq "$($r.Confidence)" -and (Get-TcpkAggregateLocLabel $_) -eq $lbl })
            $ids = @($same | ForEach-Object { "$($_.Title)|$($_.File)" } | Select-Object -Unique)
            if ($same.Count -le 1 -or $ids.Count -le 1) { $out.Add($r); continue }
            foreach ($m in $same) { $out.Add($m) }
            continue
        }
        # Members of THIS row: same confidence as the row when the row was not re-scored after
        # aggregation; otherwise every member of the rule (the graph dedupes repeats).
        $mem = @($cand | Where-Object { "$($_.Confidence)" -eq "$($r.Confidence)" })
        if (-not $mem.Count) { $mem = $cand }
        if (-not $mem.Count) { $out.Add($r); continue }
        foreach ($m in $mem) {
            $c = $m.PSObject.Copy()
            if ($c.PSObject.Properties['Confidence']) { $c.Confidence = "$($r.Confidence)" }
            else { $c | Add-Member -NotePropertyName Confidence -NotePropertyValue "$($r.Confidence)" }
            $out.Add($c)
        }
    }
    return @($out.ToArray())
}

function New-TcpkFinding {
    [CmdletBinding()]
    [OutputType([TcpkFinding])]
    param(
        [Parameter(Mandatory)][string] $Module,
        [Parameter(Mandatory)][string] $RuleId,
        [Parameter(Mandatory)]
        [ValidateSet('INFO','LOW','MEDIUM','HIGH','CRITICAL')]
        [string] $Severity,
        [Parameter(Mandatory)][string] $Title,

        [ValidateSet('Confirmed','Inferred','Unverified','Skipped','Confirmed (LLM)','Likely-FP (LLM)','Uncertain (LLM)','Confirmed (IL)','Likely-FP (IL)','Confirmed (dynamic)','Confirmed (exploit)','Confirmed (OSV)','Confirmed (NVD)')]
        [string] $Confidence = 'Confirmed',

        [string]   $Description,
        [string]   $File,
        [string]   $Evidence,
        [string[]] $Cwe = @(),
        [string]   $Impact,
        [string]   $Cvss,
        [string]   $Fix,

        # C8 - Attribution.
        # Establishes that the TARGET (not the OS/environment) created this condition.
        # 'established-code'          - target code/installer can create this condition
        # 'established-footprint'     - artifact is inside the target's install/data footprint
        # 'established-baseline-diff' - condition differs from the host baseline
        # 'name-match-only'           - only evidence is a name/string match (NOT attribution)
        # 'unproven'                  - no attribution evidence; Invoke-TcpkAttributionFilter demotes
        # ''                          - un-migrated rule; filter warns on ambient surfaces only
        [ValidateSet('','established-code','established-footprint','established-baseline-diff','name-match-only','unproven')]
        [string]   $AttributionBasis = '',

        # SDVB observation contract.
        # Rules that set these fields enable the redundancy classifier.
        # Rules that omit them remain fully functional; their findings
        # cannot be correlated and are treated as INDEPENDENT by construction.
        [string]   $Subject    = '',     # normalized canonical identity of what was examined
        [string]   $Dimension  = '',     # the QUESTION asked (not the rule that asked it)
        [string]   $ObsValue   = '',     # measured result as JSON: set, count, enum, bitfield
        [ValidateSet('','Measured','Inferred','Composed')]
        [string]   $Basis      = '',
        [string[]] $BasisInputs = @(),   # Composed only: RuleIds of input findings

        # The third-party package the File belongs to. Computed from -File when not given;
        # pass it explicitly when cloning a finding whose File no longer names the package.
        [AllowNull()][AllowEmptyString()][string] $Origin
    )

    $f = [TcpkFinding]::new()
    $f.Module      = $Module
    $f.RuleId      = $RuleId
    $f.Severity    = $Severity
    $f.Confidence  = $Confidence
    $f.Title       = $Title
    $f.Description = $Description
    $f.File        = $File
    $f.Evidence    = $Evidence
    $f.Cwe         = $Cwe
    $f.Impact      = $Impact
    $f.Cvss        = $Cvss
    $f.Fix         = $Fix
    $f.AttributionBasis = $AttributionBasis
    $f.Subject     = $Subject
    $f.Dimension   = $Dimension
    $f.ObsValue    = $ObsValue
    $f.Basis       = $Basis
    $f.BasisInputs = $BasisInputs
    $f.Origin      = if ($PSBoundParameters.ContainsKey('Origin')) { "$Origin" } else { Get-TcpkCodeOrigin $File }
    # In an -IncludeThirdParty run, say in the finding itself that the code is the package's
    # and that reachability from the application was not checked. Default runs are unchanged.
    if ($f.Origin -and $script:TcpkIncludeThirdParty) {
        $tag = "(third-party package $($f.Origin))"
        if (-not "$($f.Title)".Contains($tag)) { $f.Title = "$($f.Title) $tag" }
        $note = "This is code in the third-party package $($f.Origin), scanned because -IncludeThirdParty was set. TCPK did not check whether the application's own code reaches this code path."
        if (-not "$($f.Description)".Contains('scanned because -IncludeThirdParty was set')) { $f.Description = ("$($f.Description) $note").Trim() }
    }
    $f.Timestamp   = (Get-Date).ToUniversalTime().ToString('o')
    return $f
}

# Rules that report a plain 'Confirmed' from a proof read out of the code (IL or decompiled
# text): the accept-all TLS callback, a literal IV equal to the key, and the call sites
# Confirm-TcpkCallsites / Confirm-TcpkDeserialization find. In package code they have the same
# gap as 'Confirmed (IL)'. deser.idunno-anticsrf-* is left out: its 'Confirmed' is a match on
# the published hashes of the vulnerable build, an advisory identity like a CVE match.
$script:TcpkCodeProofConfirmedRx = '^(tls-bypass\.|callsites\.|crypto\.iv-equals-key$|deser\.(?!idunno-anticsrf-))'

# In an -IncludeThirdParty run the code checks also read package code. There a proof read from
# the code ('Confirmed (IL)', or 'Confirmed' for the rules above) shows the package contains
# the construct, not that the application ever runs it with data that matters, so the finding
# is a lead: Confidence becomes Inferred (the CVSS gate leaves it unscored and the proven
# totals leave it out), the description says what the code showed, and AdjustmentLog records
# the change with a '3P:' entry. Invoke-TcpkAudit runs this after the IL verify and LLM passes.
# The '3P:' entry is what keeps the lead a lead after the audit, when the switch is off again:
# every static promoter (Confirm-TcpkCallsiteUsage, Confirm-TcpkCallsites,
# Confirm-TcpkDeserialization, Confirm-TcpkTlsBypass, Confirm-TcpkAuthFlags,
# Invoke-TcpkLlmCodeJudgment) returns such a finding unchanged (Test-TcpkThirdPartyLead), so
# piping audit output to Invoke-TcpkTriageAgent holds it. Runs without the switch, and the
# vendor's own files (no Origin), pass through untouched.
function ConvertTo-TcpkThirdPartyLead {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][AllowNull()]$Finding)
    process {
        if ($null -eq $Finding) { return }
        $conf = "$($Finding.Confidence)"
        $codeProof = ($conf -eq 'Confirmed (IL)') -or ($conf -eq 'Confirmed' -and "$($Finding.RuleId)" -match $script:TcpkCodeProofConfirmedRx)
        if ($script:TcpkIncludeThirdParty -and "$($Finding.Origin)" -and $codeProof) {
            $Finding.Confidence = 'Inferred'
            $note = "[TCPK third-party: IL analysis shows this construct in the package's code. It is counted as a lead, not a proven finding, until a path from the application's own code to it is shown.]"
            if (-not "$($Finding.Description)".Contains($note)) { $Finding.Description = ("$($Finding.Description) $note").Trim() }
            $Finding.AdjustmentLog = @($Finding.AdjustmentLog) + @("3P: $conf->Inferred; code in third-party package $($Finding.Origin), application reachability not proven")
        }
        $Finding
    }
}

# True when ConvertTo-TcpkThirdPartyLead demoted this finding. The static promoters return such
# a finding unchanged: the IL they would read is the IL that was already discounted.
function Test-TcpkThirdPartyLead {
    param([AllowNull()]$Finding)
    if ($null -eq $Finding) { return $false }
    $log = $null
    try { $log = $Finding.AdjustmentLog } catch { return $false }
    return (@(@($log) -match '^3P: ').Count -gt 0)
}

function Get-TcpkSeverityRank {
    param([Parameter(Mandatory)][string]$Severity)
    if ($script:TcpkSeverityRank.ContainsKey($Severity)) {
        return $script:TcpkSeverityRank[$Severity]
    }
    return -1
}

# --- CVSS v4.0 (per-finding, attack-archetype based) ---------------------------
# IMPORTANT (honesty): we do NOT print a fabricated decimal base score. A CVSS v4.0
# base score is derived from an official macrovector lookup table (not a closed-form
# formula), so a hand-typed number would be a guess. Instead each finding carries an
# accurate v4.0 VECTOR chosen by its attack archetype; the analyst (or the FIRST.org
# calculator) derives the exact number from that vector. This fixes the old per-
# severity band, which mislabelled every CRITICAL as AV:N even when the issue is local
# (weak ACL, DLL hijack, on-disk secret, etc.). TCPK standardized on CVSS v4.0 only.
#
# Vectors per attack archetype (all 11 base metrics; SC/SI/SA kept N = no proven
# cross-system pivot, raise per finding if one exists).
$script:TcpkCvssArchetypes = [ordered]@{
    'net-mitm'        = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'  # transport interception / cert + hostname bypass
    'net-rce'         = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'  # remote code delivery / unsafe deserialization / poisoned update
    'untrusted-parse' = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N'  # XXE / zip-slip on attacker-supplied input
    'web-bridge'      = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'  # embedded web content -> native bridge (needs a navigation)
    'local-privesc'   = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'  # writable ACL / hijack / service -> elevation (LOCAL)
    'shipped-secret'  = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'  # secret baked into the distributed artifact (any holder reads it)
    'embedded-key'    = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'  # private key / unprotected keystore in the artifact: identity compromised (confidentiality + integrity) -> 8.5 High
    'live-credential' = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'  # network-service credential (cloud / API / source-control / SSH): full read+write reachable over the network -> 9.3 Critical
    'low-secret'      = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'  # low-value secret (analytics / app id): minor confidentiality, effort to abuse -> 2.1 Low
    'local-at-rest'   = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'  # sensitive data on the victim host (needs local access)
    'client-bypass'   = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N'  # client-side licensing / auth decision flipped locally
    'weak-crypto'     = 'CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N'  # cryptographic weakness (conditions / effort required)
    'hardening'       = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'  # missing mitigation / posture gap (contributory)
    'cleartext-net'   = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N'  # cleartext transport / DNS leak: on-path attacker can read/tamper (AT:P) -> 6.3 Medium
    'local-tempfile'  = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N'  # predictable / world-readable temp file: a local user races/hijacks it (integrity-only, high effort) -> ~2.1 Low
}

# SEVERITY-ANCHORED vectors: the computed CVSS RATING must match the finding's severity
# badge (a LOW never shows a Medium number; a HIGH never shows a Medium number). The vector
# is chosen by (FLAVOR, SEVERITY): the flavor keeps the Attack Vector honest for a thick
# client -- 'local' (the DEFAULT: on-disk secret, DLL hijack, weak ACL, memory, client-side
# bypass; the attacker already has local access), 'network' (genuinely remote-triggered: a
# server-response RCE, poisoned update, cleartext transport), 'adjacent' (on-path / MITM,
# e.g. a TLS cert-validation bypass) -- while the severity pins the score into its band.
# Each vector below was calibrated against the FIRST.org v4.0 engine (Get-TcpkCvss40Score):
#   local:    CRITICAL 9.3  HIGH 8.5  MEDIUM 6.8  LOW 2.0
#   network:  CRITICAL 9.3  HIGH 8.5  MEDIUM 6.3  LOW 2.0
#   adjacent: CRITICAL 9.4  HIGH 7.6  MEDIUM 6.0  LOW 2.0
# NOTE a purely-LOCAL bug reaches CRITICAL only when it yields full system compromise
# (subsequent-system impact SC/SI/SA:H, e.g. a local privesc to SYSTEM); otherwise local
# tops out at High -- which is CVSS v4.0 correctly rating local a notch below remote.
$script:TcpkCvssBandVector = @{
    'local' = @{
        CRITICAL = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'
        HIGH     = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
        MEDIUM   = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
        LOW      = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'
    }
    'network' = @{
        CRITICAL = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
        HIGH     = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'
        MEDIUM   = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N'
        LOW      = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'
    }
    'adjacent' = @{
        CRITICAL = 'CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'
        HIGH     = 'CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N'
        MEDIUM   = 'CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
        LOW      = 'CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'
    }
}

# Archetype -> attack flavor. Anything not listed (or a rule that matches no archetype)
# defaults to 'local' -- the correct thick-client assumption (the attacker has local access).
$script:TcpkCvssArchetypeFlavor = @{
    'net-mitm'        = 'adjacent'
    'net-rce'         = 'network'
    'untrusted-parse' = 'local'
    'web-bridge'      = 'network'
    'local-privesc'   = 'local'
    'shipped-secret'  = 'local'
    'embedded-key'    = 'local'
    'live-credential' = 'network'
    'low-secret'      = 'local'
    'local-at-rest'   = 'local'
    'client-bypass'   = 'local'
    'weak-crypto'     = 'local'
    'hardening'       = 'local'
    'cleartext-net'   = 'network'
    'network-at-rest' = 'network'
    'local-tempfile'  = 'local'
}

# Rule-family -> archetype. First match wins; families are matched on the RuleId prefix.
# A rule that matches no line here (the rest of callsites.* and registry.*, raw endpoints)
# takes the 'local' default flavor, so it is anchored on the local band for its severity.
# The 'per-finding' note is reached only for an empty or unknown severity, which no band has.
# A few callsites.* subrules ARE single-archetype (e.g. insecure-temp is always a local
# temp-file race), so they are listed here for a tier-matched vector of their own.
$script:TcpkCvssRuleArchetype = @(
    @{ Rx = '^exploit\.secret-recovered';                                                                                                                            A = 'live-credential' }
    @{ Rx = '^exploit\.credential-live';                                                                                                                             A = 'live-credential' }
    @{ Rx = '^exploit\.check-bypassed';                                                                                                                              A = 'client-bypass' }
    @{ Rx = '^exploit\.stored-credential';                                                                                                                           A = 'local-at-rest' }
    @{ Rx = '^intercept\.cleartext-credential';                                                                                                                      A = 'live-credential' }
    @{ Rx = '^intercept\.(weak-transport|session-token)';                                                                                                            A = 'cleartext-net' }
    @{ Rx = '^callsites\.dotnet-dcom-client';                                                                                                                       A = 'net-rce' }
    @{ Rx = '^callsites\.signedxml-xxe';                                                                                                                            A = 'untrusted-parse' }
    @{ Rx = '^callsites\.typelib-moniker-fallback';                                                                                                                 A = 'local-privesc' }
    @{ Rx = '^callsites\.pipe-client-pid-auth';                                                                                                                     A = 'local-privesc' }
    @{ Rx = '^callsites\.insecure-temp';                                                                                                                            A = 'local-tempfile' }
    # A certificate-validation callback only matters to an on-path TLS interceptor: the same
    # position as the tls-bypass.* line below. Resolve-TcpkFindings demotes an unconfirmed
    # tls-bypass.* hit on the same file in favour of this rule.
    @{ Rx = '^callsites\.disabled-cert-validation$';                                                                                                                A = 'net-mitm' }
    @{ Rx = '^(tls-bypass|tls-handshake|wcf|truststore)\.|^electron\.cert';                                                                                                         A = 'net-mitm' }
    @{ Rx = '^(scheme|dns|tls)\.';                                                                                                                                   A = 'cleartext-net' }
    @{ Rx = '^(deser|update)\.';                                                                                                                                    A = 'net-rce' }
    # Dependency confusion: a higher-versioned package published to the public registry is
    # pulled by restore / install. Remote code delivery, the same class as update.*.
    @{ Rx = '^(nuget|npm|pip)\.dep-confusion\.';                                                                                                                    A = 'net-rce' }
    # Packet capture rules. BLE and 802.15.4 / Zigbee frames are read over the air by a
    # receiver in radio range: an adjacent position. The IP-layer rules are on-path network
    # observations. pcap.arp-spoof is deliberately not listed and keeps the local default;
    # the INFO records short-circuit before this table.
    @{ Rx = '^pcap\.(bt|zigbee)-';                                                                                                                                  A = 'net-mitm' }
    @{ Rx = '^pcap\.(http-basic-cleartext|cleartext-http|weak-tls|ftp-cleartext-cred|weak-cipher|secret-in-url|insecure-cookie|smtp-cleartext-auth|telnet-cleartext|mqtt-cleartext|form-cred-cleartext|ldap-cleartext|snmp-community|dns-exfil|ntlm-http|sensitive-path|jwt-cleartext|vnc-cleartext)$'; A = 'cleartext-net' }
    # Local LLM inference servers (Ollama/LM Studio/Jan/GPT4All/AnythingLLM): an HTTP model API
    # that ships with no auth. Scored as a network service (INFO variants short-circuit above).
    # aiserver.local-server is the static lead with NO all-interfaces bind found: it is rated
    # as a loopback-class listener, so it takes a local-flavor archetype (same flavor the
    # selfhost.* sibling resolves to). Listed first; this table is first-match-wins.
    @{ Rx = '^aiserver\.local-server$';                                                                                                                             A = 'hardening' }
    @{ Rx = '^aiserver\.';                                                                                                                                          A = 'net-rce' }
    # MCP host config: a server entry the AI client launches. Code that arrives over the network
    # at launch (download-and-execute, an unpinned registry package) is remote code delivery. A
    # launch target in a profile or temp folder needs a LOCAL writer, so it scores as local
    # escalation like every other writable-path rule. A credential in the file is a shipped
    # secret; cleartext is transport; the rest (inline script, filesystem scope) is hardening.
    # INFO variants (inventory, unparsed) short-circuit before this table.
    @{ Rx = '^mcp\.(inline-download-exec|unpinned-package)';                                                                                                         A = 'net-rce' }
    @{ Rx = '^mcp\.user-writable-launch';                                                                                                                            A = 'local-privesc' }
    @{ Rx = '^mcp\.secret-in-config';                                                                                                                                A = 'shipped-secret' }
    @{ Rx = '^mcp\.cleartext-endpoint';                                                                                                                              A = 'cleartext-net' }
    @{ Rx = '^mcp\.';                                                                                                                                                A = 'hardening' }
    # electron.* renderer-config flaws are RCE-class -- EXCEPT electron.outdated-runtime, whose
    # exact CVSS depends on which Chromium/Node CVEs apply (the OSV electron@ver list carries
    # per-CVE scores), so it deliberately falls through to the 'assign per finding' note rather
    # than inheriting a misleading net-rce 9.x next to its version-age severity.
    @{ Rx = '^electron\.(wdac-bypass)';                                                                                                                             A = 'local-privesc' }
    @{ Rx = '^electron\.(squirrel-updater)';                                                                                                                        A = 'hardening' }
    @{ Rx = '^electron\.(?!outdated-runtime)';                                                                                                                      A = 'net-rce' }
    @{ Rx = '^electronjs\.(exec-sink|open-external|nav-injection|webview-tag|execute-js)';                                                                           A = 'net-rce' }
    @{ Rx = '^electronjs\.resource-path-traversal';                                                                                                                 A = 'untrusted-parse' }
    @{ Rx = '^electronjs\.';                                                                                                                                         A = 'web-bridge' }
    @{ Rx = '^fuses\.cookie';                                                                                                                                       A = 'local-at-rest' }
    @{ Rx = '^fuses\.';                                                                                                                                             A = 'local-privesc' }
    @{ Rx = '^(xxe|zipslip)\.';                                                                                                                                     A = 'untrusted-parse' }
    # Two webview2.* rules need a local position, not a navigation: the Edge profile store is
    # a DPAPI file readable by any process of the same user, and DevTools is opened from the
    # local UI. Listed BEFORE the family line; this table is first-match-wins.
    @{ Rx = '^webview2\.profile-cred-store$';                                                                                                                       A = 'local-at-rest' }
    @{ Rx = '^webview2\.devtools-enabled$';                                                                                                                         A = 'hardening' }
    @{ Rx = '^(webview2)\.';                                                                                                                                        A = 'web-bridge' }
    # OAuth CSRF: a remote attacker sends the victim a crafted authorization or callback URL.
    @{ Rx = '^oauth\.(missing-state|callback-no-state-check|oidc-state-disabled)$';                                                                                 A = 'web-bridge' }
    # Coverage/skip records first: "we ran out of budget" is not a privilege-escalation
    # primitive, and this table is first-match-wins.
    @{ Rx = '^driver\.budget-exhausted';                                                                                                                            A = 'hardening' }
    @{ Rx = '^shim\.unread$';                                                                                                                                        A = 'hardening' }
    @{ Rx = '^(service\.payload-|scheduled-task\.dll-|app-paths\.)not-evaluated$';                                                                                  A = 'hardening' }
    @{ Rx = '^acl\.(programdata-)?not-evaluated$';                                                                                                                  A = 'hardening' }
    @{ Rx = '^dll-search\.(probe-dirs-closed|not-evaluated)$';                                                                                                     A = 'hardening' }
    @{ Rx = '^redirect\.(write-dirs-closed|not-evaluated)$';                                                                                                        A = 'hardening' }
    @{ Rx = '^redirect\.privileged-write-user-dir$';                                                                                                               A = 'local-privesc' }
    @{ Rx = '^acl\.updater-staging-not-evaluated$';                                                                                                                 A = 'hardening' }
    @{ Rx = '^avexclusion\.not-evaluated$';                                                                                                                         A = 'hardening' }
    @{ Rx = '^(install-dir|acl|service|driver|ifeo|scheduled-task|app-paths|autostart|com|named-object|pipe-dacl|dll-search|shim|avexclusion|firewall|wmi|uac|window|sharedmem)\.'; A = 'local-privesc' }
    # active traffic-to-attack findings score as network credential/authz bypass (more specific,
    # so they sit ABOVE the generic jwt line below). Offline jwt.weak-secret / jwt.embedded-token
    # / jwt.alg-none-issued keep the shipped-secret (local) mapping.
    @{ Rx = '^jwt\.[a-z0-9-]*-accepted';                                                                                                                            A = 'live-credential' }
    @{ Rx = '^(replay|idor)\.';                                                                                                                                     A = 'live-credential' }
    # secrets.* had NO entry here at all: all 49 rules, 37 of them HIGH/CRITICAL, fell
    # through to the generic severity band instead of the shipped-secret vector. The
    # coverage/skip subrules are listed first so an INFO "this file timed out" record
    # cannot inherit a credential-exposure score.
    @{ Rx = '^secrets\.(rule-timeout|file-error|budget-exhausted)';                                                                                                 A = 'hardening' }
    @{ Rx = '^secrets\.';                                                                                                                                           A = 'shipped-secret' }
    @{ Rx = '^(entropy|jwt|config|app-config)\.';                                                                                                                   A = 'shipped-secret' }
    @{ Rx = '^(dpapi|token-cache|credman|localdb|env|memory|memsecret|pii|log|clipboard)\.';                                                                         A = 'local-at-rest' }
    @{ Rx = '^(authflags|guiunlock|flagflip)\.';                                                                                                                    A = 'client-bypass' }
    @{ Rx = '^(crypto)\.';                                                                                                                                          A = 'weak-crypto' }
    # debugflags.security-off / .backdoor disable a security control or hide a backdoor --
    # a locally-flipped integrity compromise, NOT a posture gap. Matched BEFORE 'hardening'
    # (which also lists debugflags) so the HIGH badge agrees with the computed CVSS instead
    # of showing HIGH next to a 2.0-Low 'hardening' score.
    @{ Rx = '^debugflags\.(security-off|backdoor)';                                                                                                                 A = 'client-bypass' }
    @{ Rx = '^pinvoke\.(bare-name|dynamic-load-bare-name|dynamic-load-path-writable|sqlite-preload-plantable)$';                                                      A = 'local-privesc' }
    @{ Rx = '^(pe|pe-imports|pe-exports|strongname|authenticode|codeintegrity|packer|obfuscation|antidebug|antiinjection|timing|integrity|debugflags|devartifact|native|pinvoke|interop|reflection|sxs|mem|pagefile|wer)\.'; A = 'hardening' }
    # Records of the .NET loader checks that are no weakness come before the family lines. A codeBase
    # or a ClickOnce deployment on a share or over HTTP is decided on the network, not on this host.
    @{ Rx = '^appdomain\.(unread|env-manager)$';                                                                                                                    A = 'hardening' }
    @{ Rx = '^dotnet\.config-unread$';                                                                                                                              A = 'hardening' }
    @{ Rx = '^dotnet\.probing-path-escape$';                                                                                                                        A = 'hardening' }
    @{ Rx = '^dotnet\.codebase-remote$';                                                                                                                            A = 'net-mitm' }
    @{ Rx = '^dotnet\.devpath-probing$';                                                                                                                            A = 'local-privesc' }
    @{ Rx = '^clickonce\.(unhashed-file|manifest-unread)$';                                                                                                         A = 'hardening' }
    @{ Rx = '^clickonce\.unc-deployment$';                                                                                                                          A = 'net-mitm' }
    @{ Rx = '^appdomain\.';                                                                                                                                         A = 'local-privesc' }
    @{ Rx = '^clickonce\.(http-deployment|manifest-http)';                                                                                                          A = 'net-rce' }
    @{ Rx = '^clickonce\.';                                                                                                                                         A = 'local-privesc' }
    # An http:// Uri in a shipped .appinstaller is fetched over the network: an on-path
    # attacker substitutes it. Same position as clickonce.http-deployment above.
    @{ Rx = '^msix\.appinstaller\.plaintext-uri$';                                                                                                                  A = 'cleartext-net' }
    @{ Rx = '^msix\.vfs-system-code';                                                                                                                               A = 'local-privesc' }
    @{ Rx = '^msix\.vfs-redirection';                                                                                                                               A = 'hardening' }
    @{ Rx = '^msix\.psf-(full-trust|script-dangerous|startScript|endScript)';                                                                                       A = 'local-privesc' }
    @{ Rx = '^msix\.psf';                                                                                                                                           A = 'hardening' }
    @{ Rx = '^dllsearch\.(phantom-dll|delayload-phantom|sideload-candidate)';                                                                                        A = 'local-privesc' }
    @{ Rx = '^dllredirect\.dotlocal-plantable$';                                                                                                                     A = 'local-privesc' }
    @{ Rx = '^dllredirect\.';                                                                                                                                        A = 'hardening' }
    @{ Rx = '^dllload\.managed-load-unread$';                                                                                                                       A = 'hardening' }
    @{ Rx = '^dllload\.';                                                                                                                                          A = 'local-privesc' }
    @{ Rx = '^dllsearch\.(cwd-plant|task-cwd-writable|document-dir-plant)$';                                                                                         A = 'local-privesc' }
    @{ Rx = '^dllsearch\.cwd-(policy|not-evaluated)$';                                                                                                               A = 'hardening' }
    @{ Rx = '^dllsearch\.openssl-(conf|modules)-plantable$';                                                                                                       A = 'local-privesc' }
    @{ Rx = '^dllsearch\.openssl-not-evaluated$';                                                                                                                  A = 'hardening' }
    @{ Rx = '^dllsearch\.(python-path|pyinstaller-extract)-plantable$';                                                                                        A = 'local-privesc' }
    @{ Rx = '^dllsearch\.(python-path-(ambient|not-evaluated)|pyinstaller-(extract-base|not-evaluated))$';                                                       A = 'hardening' }
    @{ Rx = '^(pwsh\.module-(path-plant|file-replaceable)|dllconfig\.(path-plantable|assemblyfile-writable)|interp\.native-path-plant)$';                                A = 'local-privesc' }
    @{ Rx = '^(pwsh\.module-|dllconfig\.|interp\.)not-evaluated$';                                                                                          A = 'hardening' }
    @{ Rx = '^comhost\.(wmi-provider|complus|snapin)-plantable$';                                                                                                    A = 'local-privesc' }
    @{ Rx = '^comhost\.not-evaluated$';                                                                                                                              A = 'hardening' }
    @{ Rx = '^logon\.(target-plantable|startin-plant)$';                                                                                                             A = 'local-privesc' }
    @{ Rx = '^logon\.not-evaluated$';                                                                                                                                A = 'hardening' }
    @{ Rx = '^msi\.(custom-action\.system-elevation|custom-action-dll-phantom)$';                                                                                   A = 'local-privesc' }
    @{ Rx = '^msi\.repair-(elevated-writable-binary|workdir-plant|action-property|source-writable)$';                                                               A = 'local-privesc' }
    @{ Rx = '^msi\.(custom-action\.(system-list|not-evaluated)|repair-not-evaluated)$';                                                                             A = 'hardening' }
    @{ Rx = '^com\.appid\.(launch-perm-weak|access-perm-weak|auto-elevation)';                                                                                       A = 'local-privesc' }
    @{ Rx = '^comhijack\.managed-assembly-plantable';                                                                                                                A = 'local-privesc' }
    @{ Rx = '^comhijack\.server-missing-plantable';                                                                                                                  A = 'local-privesc' }
    @{ Rx = '^comhijack\.server-writable';                                                                                                                           A = 'local-privesc' }
    @{ Rx = '^comhijack\.(key-writable|search-path-plantable)';                                                                                                      A = 'local-privesc' }
    @{ Rx = '^comhijack\.(treatas|progid)-server-plantable';                                                                                                         A = 'local-privesc' }
    @{ Rx = '^comhijack\.typelib-(key-writable|file-plantable|moniker)';                                                                                             A = 'local-privesc' }
    @{ Rx = '^appcontainer\.loopback-exempt';                                                                                                                        A = 'hardening' }
    @{ Rx = '^comhijack\.';                                                                                                                                          A = 'hardening' }
    @{ Rx = '^wer\.dump-folder-readable';                                                                                                                            A = 'local-at-rest' }
    @{ Rx = '^crashreporter\.(dumps-present|db-user-writable)';                                                                                                      A = 'local-at-rest' }
    # Inventory and skip records, listed BEFORE the family line; this table is first-match-wins.
    @{ Rx = '^dotnethost\.(not-evaluated|runtimeconfig-dev-shipped|bundle-extract-base|[a-z-]+-configured)$';                                                       A = 'hardening' }
    @{ Rx = '^dotnethost\.';                                                                                                                                         A = 'local-privesc' }
    @{ Rx = '^scan\.';                                                                                                                                               A = 'hardening' }
    @{ Rx = '^electron\.v8-bytecode';                                                                                                                                A = 'hardening' }
    @{ Rx = '^memregion\.';                                                                                                                                          A = 'hardening' }
    @{ Rx = '^(thread\.dacl-hijackable|token\.dacl-weak)';                                                                                                          A = 'local-privesc' }
    @{ Rx = '^(thread|token|virtualization)\.';                                                                                                                      A = 'hardening' }
    @{ Rx = '^handle\.';                                                                                                                                             A = 'hardening' }
    @{ Rx = '^crashreporter\.';                                                                                                                                      A = 'hardening' }
    @{ Rx = '^wer\.';                                                                                                                                                A = 'hardening' }
    @{ Rx = '^path\.writable';                                                                                                                                       A = 'local-privesc' }
    @{ Rx = '^path\.(network-entry|drive-missing)$';                                                                                                                 A = 'local-privesc' }
    @{ Rx = '^path\.not-evaluated$';                                                                                                                                 A = 'hardening' }
    @{ Rx = '^dllsearch\.bundled-replaceable$';                                                                                                                      A = 'local-privesc' }
    @{ Rx = '^dllsearch\.(bundled|packaged)-not-evaluated$';                                                                                                         A = 'hardening' }
    @{ Rx = '^dllsearch\.loadlibrary-plantable$';                                                                                                                    A = 'local-privesc' }
    @{ Rx = '^dllsearch\.loadlibrary-(unresolved|not-evaluated)$';                                                                                                   A = 'hardening' }
    @{ Rx = '^dllsearch\.forwarder-phantom$';                                                                                                                       A = 'local-privesc' }
    @{ Rx = '^dllsearch\.forwarder-not-evaluated$';                                                                                                                 A = 'hardening' }
    # The '^(install-dir|acl|service|...)\.' line above needs a literal "service." and so does
    # NOT reach servicedll.* -- these are the explicit entries. Coverage/skip subrules fall to
    # 'hardening' so an INFO census cannot inherit a privesc vector.
    @{ Rx = '^servicedll\.(writable|key-writable)';                                                                                                                  A = 'local-privesc' }
    @{ Rx = '^servicedll\.missing-plantable';                                                                                                                        A = 'local-privesc' }
    @{ Rx = '^servicedll\.';                                                                                                                                         A = 'hardening' }
    @{ Rx = '^appinit\.(dll-writable|app-registers-dll)';                                                                                                            A = 'local-privesc' }
    @{ Rx = '^(appinit|appcert)\.';                                                                                                                                  A = 'hardening' }
    @{ Rx = '^installer\.(plantable-import|searchorder-import)';                                                                    A = 'local-privesc' }
    @{ Rx = '^installer\.dynamic-load-name$';                                                                                      A = 'local-privesc' }
    @{ Rx = '^installer\.uninstall-(string-hijack|image-writable|dll-writable)$';                                                  A = 'local-privesc' }
    @{ Rx = '^installer\.';                                                                                                         A = 'hardening' }
    # First match wins here, so the coverage/skip records are listed BEFORE the real ones.
    @{ Rx = '^strings\.(budget-exhausted|partial-scan|deduped-scan)';                                                                                    A = 'hardening' }
    @{ Rx = '^strings\.';                                                                                                                               A = 'hardening' }
    @{ Rx = '^loaded\.(network-path|cwd-network|module-list-incomplete|signature-unread|acl-unreadable)$';                          A = 'hardening' }
    @{ Rx = '^loaded\.(non-system-path-checked|budget-exhausted)';                                                                  A = 'hardening' }
    @{ Rx = '^loaded\.non-system-path';                                                                                             A = 'local-privesc' }
    @{ Rx = '^gui\.(no-automation-peers|uia-unavailable|password-field)';                                                            A = 'hardening' }
    @{ Rx = '^gui\.';                                                                                                               A = 'client-bypass' }
    @{ Rx = '^loadpoint\.(writable|app-registered)';                                                                                                                 A = 'local-privesc' }
    @{ Rx = '^loadpoint\.key-writable$';                                                                                                                          A = 'local-privesc' }
    @{ Rx = '^loadpoint\.(winsock-provider|office-addin)-writable$';                                                                                                 A = 'local-privesc' }
    @{ Rx = '^loadpoint\.(amsi-provider|sip-provider|trust-provider|crypto-provider|scard-minidriver|network-provider|perf-library|gp-cse|odbc-driver)-writable$'; A = 'local-privesc' }
    @{ Rx = '^loadpoint\.';                                                                                                                                          A = 'hardening' }
    @{ Rx = '^jni\.(library-path-writable|manifest-classpath-writable)';                                                                                             A = 'local-privesc' }
    @{ Rx = '^jni\.(library-path-creatable|agent-plantable|manifest-classpath-plantable)';                                                                           A = 'local-privesc' }
    @{ Rx = '^jni\.(loadlibrary-path-plant|jvm-plantable)$';                                                                                                         A = 'local-privesc' }
    @{ Rx = '^jni\.';                                                                                                                                                A = 'hardening' }
    @{ Rx = '^diag\.verbose-level';                                                                                                                                  A = 'local-at-rest' }
    @{ Rx = '^diag\.insecure-log-path';                                                                                                                              A = 'local-at-rest' }
    @{ Rx = '^diag\.';                                                                                                                                               A = 'hardening' }
    @{ Rx = '^grpc\.reflection';                                                                                                                                    A = 'network-at-rest' }
    @{ Rx = '^grpc\.';                                                                                                                                              A = 'hardening' }
    @{ Rx = '^wv2\.(sideload-surface|fixed-version-writable)';                                                                                                      A = 'local-privesc' }
    @{ Rx = '^wv2\.user-data-writable';                                                                                                                             A = 'local-at-rest' }
    @{ Rx = '^wv2\.runtime-redirect-plantable$';                                                                                                                  A = 'local-privesc' }
    @{ Rx = '^wv2\.(runtime-env-redirect|not-evaluated)$';                                                                                                        A = 'hardening' }
    @{ Rx = '^amsi\.scan-buffer';                                                                                                                                   A = 'local-at-rest' }
    @{ Rx = '^amsi\.';                                                                                                                                              A = 'hardening' }
    @{ Rx = '^injection\.(hollowing|dll-inject|apc-inject)';                                                                                                        A = 'local-privesc' }
    @{ Rx = '^injection\.';                                                                                                                                         A = 'hardening' }
)

# Resolve the CVSS v4.0 result for a finding. Returns
#   @{ Vector; Score; Rating; Display; Source; IfConfirmedScore; IfConfirmedRating; IfConfirmedVector; Assurance }
#   override     -> the finding's explicit .Cvss (e.g. a real NVD vector)
#   anchored:*   -> a (flavor, severity) vector so the rating matches the badge
#   nvd          -> a CVE/dependency finding: use the linked advisory's official vector
#   per-finding  -> empty or unknown severity (no band for it): analyst assigns the exact vector
#   info         -> INFO severity: not a vulnerability, N/A
#   unscored     -> NOT a proven finding (see below): no score, no vector
#   none         -> no finding at all
#
# PROOF GATE. A CVSS score without proof is not a valid finding, so only a PROVEN finding
# (Confidence like 'Confirmed*', the same test Get-TcpkAssuranceSplit uses) gets a score.
# Every other tier is unscored: Inferred / Unverified / empty is an unverified lead,
# Likely-FP is a likely false positive, Uncertain (LLM) is unresolved by triage, Skipped
# was not evaluated. The would-be result is still computed exactly as for a proven finding
# (the explicit .Cvss override included) and is kept in IfConfirmedScore / IfConfirmedRating
# / IfConfirmedVector, so the analyst sees what confirming it would mean. An unscored
# Display starts with "Not scored", never with a digit: dashboards read a leading number
# as a score. Scored results carry Assurance 'proven' and empty IfConfirmed* fields.
function Get-TcpkCvssVector {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$Finding)
    if ($null -eq $Finding) {
        return [pscustomobject]@{ Vector = ''; Score = $null; Rating = ''; Display = ''; Source = 'none'; IfConfirmedScore = $null; IfConfirmedRating = ''; IfConfirmedVector = ''; Assurance = '' }
    }

    $tier = Get-TcpkCvssAssurance -Finding $Finding
    $sev = "$($Finding.Severity)".ToUpperInvariant()
    if ($sev -eq 'INFO') {
        return [pscustomobject]@{ Vector = ''; Score = $null; Rating = 'None'; Display = 'N/A (informational)'; Source = 'info'; IfConfirmedScore = $null; IfConfirmedRating = ''; IfConfirmedVector = ''; Assurance = $tier.Assurance }
    }

    $would = Get-TcpkCvssWouldBe -Finding $Finding -Severity $sev
    if ($tier.Assurance -eq 'proven') {
        return [pscustomobject]@{
            Vector = $would.Vector; Score = $would.Score; Rating = $would.Rating; Display = $would.Display; Source = $would.Source
            IfConfirmedScore = $null; IfConfirmedRating = ''; IfConfirmedVector = ''; Assurance = 'proven'
        }
    }
    return (ConvertTo-TcpkCvssUnscored -Result $would -Assurance $tier.Assurance -Reason $tier.Reason)
}

# The assurance tier of a finding, for the CVSS proof gate. Returns @{ Assurance; Reason }.
# 'proven' is exactly the Get-TcpkAssuranceSplit test (Confidence like 'Confirmed*'), which
# keeps Confirmed (LLM): the owner opted in to it with -EnableLlm. Anything that is not
# proven and not one of the named tiers (Inferred, Unverified, empty, an unknown label)
# is an unverified lead.
function Get-TcpkCvssAssurance {
    param([AllowNull()]$Finding)
    $c = ''
    if ($null -ne $Finding) { try { $c = "$($Finding.Confidence)" } catch { $c = '' } }
    if ($c -like 'Confirmed*') { return [pscustomobject]@{ Assurance = 'proven';        Reason = '' } }
    if ($c -like 'Likely-FP*') { return [pscustomobject]@{ Assurance = 'likely-fp';     Reason = 'likely false positive' } }
    if ($c -like 'Uncertain*') { return [pscustomobject]@{ Assurance = 'uncertain';     Reason = 'unresolved by triage' } }
    if ($c -eq 'Skipped')      { return [pscustomobject]@{ Assurance = 'not-evaluated'; Reason = 'not evaluated' } }
    return [pscustomobject]@{ Assurance = 'lead'; Reason = 'unverified lead' }
}

# Turn the would-be result of a finding that is NOT proven into an unscored one. Vector,
# Score and Rating are cleared so no consumer can rank or chart it; the would-be values move
# to IfConfirmed*. Display says why it has no score and, when there is one, what it would be.
function ConvertTo-TcpkCvssUnscored {
    param(
        [Parameter(Mandatory)]$Result,
        [Parameter(Mandatory)][string]$Assurance,
        [Parameter(Mandatory)][string]$Reason
    )
    $head = "Not scored ($Reason)."
    $vec  = "$($Result.Vector)"
    $orig = "$($Result.Display)"
    if ($null -ne $Result.Score) {
        $disp = "$head If confirmed: $('{0:0.0}' -f $Result.Score) ($($Result.Rating)) $vec"
    } elseif ($vec) {
        # A vector the engine could not score (e.g. an unparseable override): show the vector.
        $disp = "$head If confirmed: $vec"
    } elseif ($orig) {
        # nvd / per-finding: there was no would-be score, keep the original note.
        $disp = "$head $orig"
    } else {
        $disp = $head
    }
    return [pscustomobject]@{
        Vector = ''; Score = $null; Rating = ''; Display = $disp; Source = 'unscored'
        IfConfirmedScore = $Result.Score; IfConfirmedRating = "$($Result.Rating)"; IfConfirmedVector = $vec; Assurance = $Assurance
    }
}

# The CVSS result a finding WOULD get if it were proven: override, nvd, anchored or
# per-finding, computed exactly as before the proof gate. Called by Get-TcpkCvssVector only
# after the null and INFO short-circuits; $Severity is already upper-cased.
function Get-TcpkCvssWouldBe {
    # $Severity is not Mandatory: a finding with no severity must still fall through to
    # per-finding, and a Mandatory [string] would refuse the empty string.
    param([Parameter(Mandatory)]$Finding, [string]$Severity = '')
    $sev = $Severity

    $ov = $null; try { $ov = $Finding.Cvss } catch { }
    if ($ov) { return (New-TcpkCvssResult -Vector $ov -Source 'override') }

    $rid = "$($Finding.RuleId)"

    # CVE / dependency findings carry a REAL published advisory score -- defer to it.
    # electron.outdated-runtime is the same case: its true risk is the specific Chromium /
    # Node CVEs that apply (the OSV electron@ver list carries per-CVE scores), so it must NOT
    # inherit a fabricated anchor -- defer to the per-CVE advisory instead.
    # aiserver.ollama-probllama-version is a live version match against one published CVE,
    # emitted only after product identity and version are both proven, so it defers too.
    if ($rid -match '^(cve|deps|pkgmanifest)\.' -or $rid -eq 'electron.outdated-runtime' -or $rid -eq 'aiserver.ollama-probllama-version') {
        return [pscustomobject]@{ Vector = ''; Score = $null; Rating = ''; Display = 'See the linked NVD / GHSA advisory for the official CVSS v4.0 score'; Source = 'nvd' }
    }

    # Severity-anchored scoring: resolve the attack FLAVOR (local / network / adjacent),
    # then pick the (flavor, severity) vector so the computed rating ALWAYS matches the
    # badge. Flavor keeps the Attack Vector honest for a thick client; severity pins the
    # band. Default flavor is 'local' -- the correct thick-client assumption.
    $flavor = 'local'
    if ($rid -match '^(secrets|keymaterial)\.') {
        # A live network credential (badged CRITICAL) is reachable over the network; lower-
        # value secrets are read from the local artifact. Either way the rating tracks the badge.
        $flavor = if ($sev -eq 'CRITICAL') { 'network' } else { 'local' }
    } else {
        foreach ($m in $script:TcpkCvssRuleArchetype) {
            if ($rid -match $m.Rx) {
                $f = $script:TcpkCvssArchetypeFlavor["$($m.A)"]
                if ($f) { $flavor = $f }
                break
            }
        }
    }

    $band = $script:TcpkCvssBandVector[$flavor]
    if ($band -and $band.ContainsKey($sev)) {
        return (New-TcpkCvssResult -Vector $band[$sev] -Source ("anchored:" + $flavor))
    }
    return [pscustomobject]@{ Vector = ''; Score = $null; Rating = ''; Display = 'Not auto-scored -- assign per finding'; Source = 'per-finding' }
}

# Build a CVSS result for a known vector: compute the REAL v4.0 base score from the
# vector (faithful FIRST.org engine in _Cvss40.ps1). Display is "score (Rating) vector".
# Degrades to the bare vector if the scoring table is unavailable / vector unparseable.
function New-TcpkCvssResult {
    param([Parameter(Mandatory)][string]$Vector, [Parameter(Mandatory)][string]$Source)
    $scored = $null
    try { $scored = Get-TcpkCvss40Score -Vector $Vector } catch { }
    if ($scored) {
        $num = '{0:0.0}' -f $scored.Score
        return [pscustomobject]@{ Vector = $Vector; Score = $scored.Score; Rating = $scored.Rating; Display = "$num ($($scored.Rating)) $Vector"; Source = $Source }
    }
    return [pscustomobject]@{ Vector = $Vector; Score = $null; Rating = ''; Display = $Vector; Source = $Source }
}

# Legacy: representative vector per severity band. Retained for callers that only have
# a severity (no RuleId). Prefer Get-TcpkCvssVector, which is attack-aware. Kept on
# CVSS v4.0 only (v3.1 dropped).
$script:TcpkCvssBand = @{
    CRITICAL = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N (indicative; assign per finding)'
    HIGH     = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N (indicative; assign per finding)'
    MEDIUM   = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N (indicative; assign per finding)'
    LOW      = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (indicative; assign per finding)'
    INFO     = 'N/A (Info)'
}
function Get-TcpkCvssBand {
    param([Parameter(Mandatory)][string]$Severity)
    if ($script:TcpkCvssBand.ContainsKey($Severity)) { return $script:TcpkCvssBand[$Severity] }
    return ''
}

# Per-finding impact: use the finding's explicit Impact if set, else a concise
# severity-derived default so every reported finding carries an impact statement.
$script:TcpkImpactBand = @{
    CRITICAL = 'Direct compromise: code execution, privilege escalation, or exposure of live credentials with little/no precondition.'
    HIGH     = 'Serious exposure: an attacker meeting a modest precondition can steal secrets, escalate, or bypass a security control.'
    MEDIUM   = 'Meaningful weakness that aids an attack chain or leaks sensitive information under some conditions.'
    LOW      = 'Minor hardening gap / information useful to an attacker; low standalone risk.'
    INFO     = 'Informational - triage context, not a vulnerability on its own.'
}
function Get-TcpkImpactText {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$Finding)
    if ($Finding.Impact) { return $Finding.Impact }
    if ($Finding.Severity -and $script:TcpkImpactBand.ContainsKey($Finding.Severity)) { return $script:TcpkImpactBand[$Finding.Severity] }
    return ''
}

# Partition findings by ASSURANCE -- the precision view. 'proven' = a Confirmed* tier
# (Confirmed / IL / dynamic / exploit / LLM), verified enough to act on. 'lead' = Inferred /
# Unverified: a pattern match that has NOT been verified and is a candidate to triage (AI via
# -EnableLlm, the IL prover, or manually), NOT a confirmed bug. Likely-FP / Skipped / INFO
# recon-summaries are neither. A report should LEAD with proven and keep leads separate so an
# unverified hit is never mistaken for a proven finding.
function Get-TcpkAssuranceSplit {
    [CmdletBinding()]
    param([object[]]$Findings)
    $proven = New-Object 'System.Collections.Generic.List[object]'
    $leads  = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in @($Findings)) {
        $c = "$($f.Confidence)"
        if ($c -like 'Confirmed*') { $proven.Add($f) }
        elseif ($c -eq 'Inferred' -or $c -eq 'Unverified') { $leads.Add($f) }
    }
    return [pscustomobject]@{
        Proven      = $proven.ToArray()
        Leads       = $leads.ToArray()
        ProvenCount = $proven.Count
        LeadCount   = $leads.Count
    }
}

# A one-line CONTEXTUAL risk verdict -- the sibling of Get-TcpkReadinessLine (which verdicts
# COVERAGE). The complaint it answers: raw "CRITICAL n / HIGH n" counts read as the headline even
# when they are unverified leads on a signed, non-writable app. This states how much of the HIGH+
# mass is actually PROVEN vs still a lead, and ALWAYS reports the raw HIGH+ total too -- it
# summarizes, it must never hide a finding.
function Get-TcpkRiskLine {
    [CmdletBinding()]
    param([object[]]$Findings)
    $all    = @($Findings)
    $split  = Get-TcpkAssuranceSplit -Findings $all
    $hiRank = Get-TcpkSeverityRank 'HIGH'
    $provenHigh = @($split.Proven | Where-Object { (Get-TcpkSeverityRank "$($_.Severity)") -ge $hiRank }).Count
    $rawHigh    = @($all          | Where-Object { (Get-TcpkSeverityRank "$($_.Severity)") -ge $hiRank }).Count
    if ($provenHigh -gt 0) {
        $state = 'act'
        $text  = "Risk: $provenHigh proven HIGH+ to act on"
        $text += if ($rawHigh -gt $provenHigh) { " ($rawHigh HIGH+ total; the other $($rawHigh - $provenHigh) are unverified leads)." } else { " ($rawHigh HIGH+ total)." }
    } elseif ($rawHigh -gt 0) {
        $state = 'leads-only'
        $text  = "Risk: 0 proven HIGH+; $rawHigh HIGH+ are unverified leads to triage, not confirmed bugs."
    } else {
        $state = 'low'
        $text  = "Risk: no HIGH+ findings ($($split.ProvenCount) proven, $($split.LeadCount) leads)."
    }
    return [pscustomobject]@{ State = $state; Text = $text; ProvenHigh = [int]$provenHigh; RawHigh = [int]$rawHigh }
}
