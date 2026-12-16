function Invoke-TcpkLlmQuery {
<#
.SYNOPSIS
    Answer a natural-language question about scan findings using the configured LLM.

.PARAMETER Question
    The user's question in plain English.

.PARAMETER Findings
    Array of TcpkFinding objects (or ordered dictionaries) from a scan run.

.OUTPUTS
    [string] The LLM answer.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Question,
        [Parameter(Mandatory)][object[]]$Findings
    )

    $cfg = Get-TcpkLlmConfig
    if (-not $cfg.enabled) { throw 'LLM is not enabled. Turn it on in the AI panel.' }
    if (-not (Test-TcpkLlmAvailable)) { throw 'LLM backend is not reachable.' }

    $system = @'
You are a security analyst assistant. You have been given the complete list of
findings from a thick-client security audit. Answer the user's question based
only on these findings. Be concise and specific: cite rule IDs, file paths, and
severity where relevant. If the answer is not in the findings, say so.
No markdown headings. Plain text, short paragraphs or numbered lists only.
Keep it under 300 words.
'@

    $rows = New-Object System.Collections.Generic.List[string]
    $budget = 12000
    $used = 0
    foreach ($f in $Findings) {
        $line = "[$($f.Severity)] $($f.RuleId) | $($f.Title)"
        if ($f.File) { $line += " | $($f.File)" }
        if ($f.Confidence) { $line += " | $($f.Confidence)" }
        if ($line.Length + $used -gt $budget) { break }
        $rows.Add($line)
        $used += $line.Length + 1
    }

    $context = "FINDINGS ($($Findings.Count) total):`n" + ($rows -join "`n")
    $user = "$context`n`nQUESTION: $Question"

    if ($cfg.redactSecrets) {
        $user = $user -replace '(?i)(password|secret|key|token|apikey)\s*[:=]\s*\S+', '$1=<REDACTED>'
    }

    return Invoke-TcpkLlm -System $system -User $user
}
