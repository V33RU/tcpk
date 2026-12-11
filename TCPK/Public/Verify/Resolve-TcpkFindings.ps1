function Resolve-TcpkFindings {
<#
.SYNOPSIS
    Triage pipeline: dedupe + false-positive killers + confidence refinement.

.DESCRIPTION
    Takes a stream of [TcpkFinding] objects and returns a refined stream:
      - Deduplicates by RuleId + File + Title
      - Demotes well-known false-positive patterns (e.g. BinaryFormatter
        substring in *.runtimeconfig.json)
      - Promotes confidence based on cross-cmdlet correlation (e.g. if
        Test-TcpkSecrets found a credential AND Test-TcpkUpdateFlow flagged
        no signature verification, the supply-chain inference is reinforced)

    Use after Invoke-TcpkAudit to clean up the findings before report
    generation. The default audit calls this automatically; this cmdlet is
    also exposed so operators can re-triage existing JSON output.

.PARAMETER Findings
    Pipeline of [TcpkFinding] objects.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][TcpkFinding[]]$Findings,
        # By default, multiple occurrences of the SAME rule (same RuleId + Severity +
        # Confidence) are collapsed into ONE finding with an Affected list (e.g. 6
        # cleartext-http endpoints -> 1 finding affecting 6 URLs). -NoAggregate keeps
        # every occurrence as its own finding.
        [switch]$NoAggregate,
        # Internal: skip dedupe/demote/correlate and ONLY aggregate (the caller already
        # triaged). Invoke-TcpkAudit uses this so the LLM pass can judge each occurrence's
        # IL on its own file BEFORE identical findings are collapsed into one.
        [switch]$AggregateOnly,
        # Skip the redundancy correlation pass (Invoke-TcpkRedundancyCorrelation).
        # Use this to reproduce a past report exactly, or when piping into a tool that
        # expects the raw (pre-collapse) stream.
        [switch]$NoCollapse
    )

    # List[object]: see the note on $all in Invoke-TcpkAudit.ps1. -Findings is already typed.
    begin { $all = [System.Collections.Generic.List[object]]::new() }
    process { foreach ($f in $Findings) { $all.Add($f) } }
    end {
        # Get-TcpkAggregateLocLabel (_Finding.ps1) reproduces this for the attack graph's
        # recovery of collapsed rows; keep the two in step.
        function _TcpkLocLabel {
            param([TcpkFinding]$f)
            $detail = ''
            $t = "$($f.Title)"
            $ci = $t.IndexOf(': ')
            if ($ci -ge 0) { $detail = $t.Substring($ci + 2).Trim() }
            # Title-detail wins (so endpoint/URL findings keep the URL). Otherwise use the
            # FULL file path, not just the leaf -- a pentester needs the exact location, and
            # the leaf alone made the affected list (and the Verify command) ambiguous.
            if ($detail)  { return $detail }
            if ($f.File)  { return "$($f.File)" }
            $ev = "$($f.Evidence)"; if ($ev.Length -gt 80) { $ev = $ev.Substring(0, 80) + '...' }
            if ($ev) { return $ev }
            return '(unspecified)'
        }
        function _TcpkAggregate {
            param([System.Collections.Generic.List[object]]$list)
            # deser.idunno-anticsrf-* descriptions state per-copy measurements (DLL, IL site,
            # application root, registration level and pipeline section) that no title carries,
            # so each such finding (one per DLL or config file) is kept on its own.
            # Origin keeps a third-party package's occurrence from merging with the vendor's own.
            # A demoted third-party lead ('3P:' log entry) stays apart from a plain lead of the same
            # rule: the clone carries one member's log and description, and losing the 3P entry
            # would also let the promoters re-read the IL that was discounted.
            # loadpoint.app-registered is INFO in every family, so the grade no longer keeps host
            # processes apart: rows merge only when the family in the title and the description
            # (host process, load state) are the same, since the clone keeps the first member's.
            $groups = $list | Group-Object { "$($_.RuleId)|$($_.Severity)|$($_.Confidence)|$($_.Origin)" + $(if ("$($_.RuleId)" -like 'deser.idunno-anticsrf-*') { "|$($_.File)" } else { '' }) + $(if ("$($_.RuleId)" -eq 'loadpoint.app-registered') { '|' + ("$($_.Title)" -split ': ', 2)[0] + '|' + "$($_.Description)" } else { '' }) + $(if (Test-TcpkThirdPartyLead $_) { '|3P' } else { '' }) }
            foreach ($g in $groups) {
                $members = @($g.Group)
                if ($members.Count -eq 1) { $members[0]; continue }
                $rep  = $members[0]
                $locs = @($members | ForEach-Object { _TcpkLocLabel $_ } | Where-Object { $_ } | Select-Object -Unique)
                if ($locs.Count -le 1) { $rep; continue }   # near-duplicates -> single finding, no list
                $n = $locs.Count
                $t = "$($rep.Title)"
                $ci = $t.IndexOf(': ')
                $newTitle = if ($ci -ge 0) { $t.Substring(0, $ci) + " ($n affected)" } else { "$t (+$($n - 1) more affected)" }
                $files = @($members | ForEach-Object { $_.File } | Where-Object { $_ } | Select-Object -Unique)
                $newFile = if ($files.Count -gt 1) { "$($files.Count) files" } else { "$($rep.File)" }
                $shown = ($locs | Select-Object -First 25) -join '; '
                if ($n -gt 25) { $shown += " ...(+$($n - 25) more)" }
                # Evidence: for most rules the collapsed "$n affected: <locations>" summary is
                # enough. But for secrets / entropy findings the matched VALUE (the hardcoded
                # key / password / token) IS the finding, so preserve the distinct value(s) --
                # otherwise aggregating the same secret across e.g. app.exe.config +
                # app.vshost.exe.config would hide it behind a file list. The DLL-planting
                # families (pinvoke / interop / pe-imports / dllsearch) are kept the same way:
                # their Evidence names the imported module and the resolver verdict, which a
                # file list alone would drop. deser.idunno-anticsrf-* keeps the hash, IL and
                # registration proof of each site the same way.
                $aggEvidence = "$n affected: $shown"
                if ($rep.RuleId -match '^(secrets|entropy|authenticode|truststore|strongname|aiserver|mcp|pinvoke|interop|pe-imports|dllsearch)\.|^deser\.idunno-anticsrf-') {
                    $vals = @($members | ForEach-Object { "$($_.Evidence)" } | Where-Object { $_ } | Select-Object -Unique)
                    if ($vals.Count) {
                        $vShown = ($vals | Select-Object -First 5) -join ' | '
                        if ($vals.Count -gt 5) { $vShown += " ...(+$($vals.Count - 5) more)" }
                        $aggEvidence = "$vShown  [$n affected: $shown]"
                    }
                }
                # Emit a CLONE -- never mutate the original finding objects, because the
                # same objects feed the recon profile / attack-surface / exploit-plan
                # (which need the per-occurrence detail, not the collapsed view).
                # Join rather than interpolate. Roughly 1 emit site in 9 passes no
                # -Description at all, and "$($rep.Description) [TCPK: ...]" on an empty base
                # produced a Description consisting of a leading space and the bookkeeping
                # note, so the finding appeared to explain itself with an internal aggregation
                # message. The note is an ADDITION to a description, never a substitute for
                # one; where the base is missing that is a content gap at the emit site, and
                # this must not disguise it as prose.
                $aggNote = "[TCPK: $n occurrences of this rule aggregated into one finding; see the affected list.]"
                $baseDesc = "$($rep.Description)".Trim()
                $newDesc = $aggNote
                if ($baseDesc) { $newDesc = $baseDesc + ' ' + $aggNote }
                # The aggregate clone MUST carry the representative's attribution + SDVB fields.
                # Omitting -AttributionBasis/-Subject reset them to '', so an 'unproven' HIGH
                # (e.g. com.machine-default-perms-weak, creds.aws-sso-cache) slipped past
                # Invoke-TcpkAttributionFilter and shipped as a target finding. Members share one
                # RuleId|Severity|Confidence group, so the representative's basis is the group's.
                $clone = New-TcpkFinding -Module $rep.Module -RuleId $rep.RuleId -Severity $rep.Severity `
                    -Confidence $rep.Confidence -Title $newTitle -File $newFile -Evidence $aggEvidence `
                    -Description $newDesc `
                    -Cwe ([string[]]@($rep.Cwe)) -Impact "$($rep.Impact)" -Cvss "$($rep.Cvss)" -Fix "$($rep.Fix)" `
                    -AttributionBasis "$($rep.AttributionBasis)" -Subject "$($rep.Subject)" `
                    -Dimension "$($rep.Dimension)" -ObsValue "$($rep.ObsValue)" `
                    -Basis "$($rep.Basis)" -BasisInputs ([string[]]@($rep.BasisInputs)) -Origin "$($rep.Origin)"
                $clone.Affected = [string[]]$locs
                $clone.AdjustmentLog = [string[]]@($rep.AdjustmentLog)
                $clone
            }
        }

        # AggregateOnly: input is already deduped/triaged (Invoke-TcpkAudit runs the LLM
        # pass between triage and aggregation) -- just collapse identical findings.
        if ($AggregateOnly) { _TcpkAggregate $all; return }

        # 1) Dedupe by (RuleId, File, Title)
        $seen = @{}
        $uniq = [System.Collections.Generic.List[object]]::new()
        foreach ($f in $all) {
            $key = "$($f.RuleId)::$($f.File)::$($f.Title)"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $uniq.Add($f)
        }

        # 2) Known false-positive demoters
        foreach ($f in $uniq) {
            # BinaryFormatter substring inside a runtimeconfig.json is a switch name,
            # not a Deserialize() call site.
            if ($f.RuleId -like 'deser.binaryformatter' -and
                $f.File -match '\.runtimeconfig\.json$') {
                $f.Severity = 'INFO'
                $f.Confidence = 'Unverified'
                $f.Description = "$($f.Description) [TCPK auto-demoted: substring is the EnableUnsafeBinaryFormatterSerialization feature-switch name, not a call site.]"
            }
            # ServerCertificateValidationCallback in a managed framework lib is noise.
            if ($f.RuleId -like 'callsites.disabled-cert-validation' -and
                (Split-Path $f.File -Leaf) -match '^System\.' ) {
                $f.Severity = 'INFO'
                $f.Confidence = 'Unverified'
            }
            # tls-bypass.* rules can fire on the same callback the callsites.* rules
            # already catch -- demote tls-bypass.ServerCertificateCustomValidationCallback
            # to INFO when callsites.disabled-cert-validation fires on the same file.
            # (handled below in correlation pass, since we need to check across uniq)
        }

        # 2b) Cross-rule dedupe within the same file
        $callsiteByFile = @{}
        foreach ($f in $uniq) {
            if ($f.RuleId -eq 'callsites.disabled-cert-validation') {
                $callsiteByFile[$f.File] = $true
            }
        }
        $connstrByFile = @{}
        foreach ($f in $uniq) {
            if ($f.RuleId -eq 'secrets.azure-storage-connection-string') {
                $connstrByFile[$f.File] = $true
            }
        }
        # Files where the deterministic IL prover CONFIRMED an accept-all cert callback.
        # This verdict is the strongest evidence we have and must never be demoted.
        $provenTlsByFile = @{}
        foreach ($f in $uniq) {
            if ($f.RuleId -eq 'tls-bypass.cert-callback-accepts-all') { $provenTlsByFile[$f.File] = $true }
        }
        foreach ($f in $uniq) {
            # A WEAK (regex / Inferred) tls-bypass hit on a file the callsites.* rule
            # already CRITICAL'd is a duplicate -> demote. NEVER demote the IL-proven
            # verdict (tls-bypass.cert-callback-accepts-all, Confirmed): it is the
            # authoritative finding, not the noise.
            if ($f.RuleId -like 'tls-bypass.*' -and
                $f.RuleId -ne 'tls-bypass.cert-callback-accepts-all' -and
                "$($f.Confidence)" -notmatch 'Confirmed' -and
                $callsiteByFile.ContainsKey($f.File)) {
                $f.Severity = 'INFO'
                $f.Confidence = 'Unverified'
                $f.Description = "$($f.Description) [TCPK dedupe: same callback covered by callsites.disabled-cert-validation on this file.]"
            }
            # Conversely, the Inferred callsites.disabled-cert-validation is SUPERSEDED
            # when the IL prover confirmed the same file's callback accepts all certs.
            if ($f.RuleId -eq 'callsites.disabled-cert-validation' -and
                $provenTlsByFile.ContainsKey($f.File)) {
                $f.Severity = 'INFO'
                $f.Confidence = 'Unverified'
                $f.Description = "$($f.Description) [TCPK dedupe: superseded by IL-proven tls-bypass.cert-callback-accepts-all (Confirmed) on this file.]"
            }
            # azure-storage-account-key-bare is the key portion of the connection string
            # already CRITICAL'd via secrets.azure-storage-connection-string
            if ($f.RuleId -eq 'secrets.azure-storage-account-key-bare' -and
                $connstrByFile.ContainsKey($f.File)) {
                $f.Severity = 'INFO'
                $f.Confidence = 'Unverified'
                $f.Description = "$($f.Description) [TCPK dedupe: the same key bytes are covered by secrets.azure-storage-connection-string CRITICAL on this file.]"
            }
        }

        # 3) Cross-cmdlet correlation: secrets + no-sig-verify update flow = supply-chain
        $hasSecret = $uniq | Where-Object { $_.RuleId -like 'secrets.*' -and $_.Severity -in 'CRITICAL','HIGH' }
        $noSig    = $uniq | Where-Object { $_.RuleId -eq 'update.no-signature-verification' }
        if ($hasSecret -and $noSig) {
            foreach ($f in $noSig) {
                $f.Description = "$($f.Description) [TCPK correlation: a CRITICAL/HIGH secret was also found in this audit -- combining a leaked credential with an unverified update flow is a supply-chain primitive against all customers.]"
            }
        }

        # 4) Aggregate identical findings (unless disabled): collapse same RuleId +
        # Severity + Confidence into ONE finding whose Affected[] lists every occurrence.
        # 5) Redundancy correlation: fold IDENTICAL/CONTAINED/REFINED/DERIVED/COMPOSED
        #    findings (same subject, same dimension). Skipped when -NoCollapse.
        if ($NoAggregate) { foreach ($f in $uniq) { $f }; return }
        _TcpkAggregate $uniq | Invoke-TcpkRedundancyCorrelation -NoCollapse:$NoCollapse | Invoke-TcpkConsistencyCheck | Invoke-TcpkAttributionFilter
    }
}
