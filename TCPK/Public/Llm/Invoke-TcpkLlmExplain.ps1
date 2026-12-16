function Invoke-TcpkLlmExplain {
<#
.SYNOPSIS
    Generate a plain-English explanation of a finding using the configured LLM.

.DESCRIPTION
    Takes a TcpkFinding and builds a prompt from its title, description, evidence,
    severity, CWE, impact and fix fields. The LLM returns a concise explanation of
    why this finding matters and how an attacker could exploit it, written for a
    security researcher audience. The finding itself is never modified.

.PARAMETER Finding
    A single TcpkFinding object (or ordered dictionary with the same keys).

.OUTPUTS
    [string] The LLM-generated explanation, or $null on failure.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Finding
    )

    $cfg = Get-TcpkLlmConfig
    if (-not $cfg.enabled) { throw 'LLM is not enabled. Turn it on in the AI panel.' }
    if (-not (Test-TcpkLlmAvailable)) { throw 'LLM backend is not reachable.' }

    $system = @'
You are a senior application-security researcher writing a brief explanation of a
static-analysis finding for another security professional. Be direct and technical.
Explain: (1) what the weakness is, (2) how an attacker could exploit it in a thick
client context, (3) what the real-world impact would be. Keep it under 150 words.
No markdown, no bullet points, no headings. Plain text only.
'@

    $parts = @("Finding: $($Finding.Title)")
    if ($Finding.Severity)    { $parts += "Severity: $($Finding.Severity)" }
    if ($Finding.RuleId)      { $parts += "Rule: $($Finding.RuleId)" }
    if ($Finding.Description) { $parts += "Description: $(($Finding.Description).Substring(0, [Math]::Min(1500, $Finding.Description.Length)))" }
    $cwe = if ($Finding.Cwe -is [array]) { $Finding.Cwe -join ', ' } else { "$($Finding.Cwe)" }
    if ($cwe) { $parts += "CWE: $cwe" }
    if ($Finding.Impact)   { $parts += "Impact: $($Finding.Impact)" }
    if ($Finding.Evidence) { $parts += "Evidence: $(($Finding.Evidence).Substring(0, [Math]::Min(1000, $Finding.Evidence.Length)))" }
    if ($Finding.File)     { $parts += "File: $($Finding.File)" }
    if ($Finding.Fix)      { $parts += "Fix: $($Finding.Fix)" }

    $user = $parts -join "`n"

    if ($cfg.redactSecrets) {
        $user = $user -replace '(?i)(password|secret|key|token|apikey)\s*[:=]\s*\S+', '$1=<REDACTED>'
    }

    return Invoke-TcpkLlm -System $system -User $user
}
