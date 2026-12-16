function Invoke-TcpkLlmNarrative {
<#
.SYNOPSIS
    Generate a pentest-report-style attack narrative from a finding using the configured LLM.

.DESCRIPTION
    Takes a TcpkFinding (especially exploit-chain or high-severity findings) and
    generates a step-by-step attack narrative suitable for a pentest report. The
    narrative walks through how an attacker would discover and exploit the weakness,
    grounded in the specific evidence (file paths, conditions, contributing findings).

.PARAMETER Finding
    A single TcpkFinding object (or ordered dictionary with the same keys).

.OUTPUTS
    [string] The LLM-generated attack narrative, or $null on failure.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Finding
    )

    $cfg = Get-TcpkLlmConfig
    if (-not $cfg.enabled) { throw 'LLM is not enabled. Turn it on in the AI panel.' }
    if (-not (Test-TcpkLlmAvailable)) { throw 'LLM backend is not reachable.' }

    $system = @'
You are a senior penetration tester writing the attack narrative section of a
thick-client pentest report. Write a step-by-step scenario showing how an attacker
would discover and exploit this weakness. Ground every step in the evidence provided.
Use numbered steps (1. 2. 3. ...). Include the specific file paths and conditions
from the evidence. End with the concrete impact achieved. Keep it under 200 words.
No markdown headings, no bullet points. Plain numbered steps only.
'@

    $parts = @("Finding: $($Finding.Title)", "Severity: $($Finding.Severity)")
    if ($Finding.RuleId)      { $parts += "Rule: $($Finding.RuleId)" }
    if ($Finding.Confidence)  { $parts += "Confidence: $($Finding.Confidence)" }
    if ($Finding.File)        { $parts += "File: $($Finding.File)" }
    if ($Finding.Description) { $parts += "Description: $(($Finding.Description).Substring(0, [Math]::Min(2000, $Finding.Description.Length)))" }
    if ($Finding.Evidence)    { $parts += "Evidence: $(($Finding.Evidence).Substring(0, [Math]::Min(1500, $Finding.Evidence.Length)))" }
    $cwe = if ($Finding.Cwe -is [array]) { $Finding.Cwe -join ', ' } else { "$($Finding.Cwe)" }
    if ($cwe) { $parts += "CWE: $cwe" }
    if ($Finding.Impact)   { $parts += "Impact: $($Finding.Impact)" }
    if ($Finding.Fix)      { $parts += "Fix: $($Finding.Fix)" }
    $affected = if ($Finding.Affected -is [array] -and $Finding.Affected.Count -gt 0) {
        ($Finding.Affected | Select-Object -First 10) -join '; '
    } else { '' }
    if ($affected) { $parts += "Affected: $affected" }

    $user = $parts -join "`n"

    if ($cfg.redactSecrets) {
        $user = $user -replace '(?i)(password|secret|key|token|apikey)\s*[:=]\s*\S+', '$1=<REDACTED>'
    }

    return Invoke-TcpkLlm -System $system -User $user
}
