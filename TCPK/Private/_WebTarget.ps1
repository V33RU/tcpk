# Resolve a target/path string from the agent + web-workbench layer (the /api/agent/*
# endpoints and the agent loops) to a usable filesystem path. _Agent.ps1 and _Agentic.ps1
# call this ~15 times but nothing defined it: the agent family only worked when a host script
# happened to inject a definition, and threw "not recognized" anywhere else. This grounds it
# in the module so the agent loops and the interactive Agent tab work standalone.
#
# Returns $null for an empty, missing, or unresolvable target (callers treat $null as "no
# target"). A sealed container (MSIX/AppX, single-file bundle, archive) is unwrapped the same
# way Invoke-TcpkAudit unwraps it, via Expand-TcpkTarget.
function Resolve-TcpkWebTarget {
    [CmdletBinding()]
    param([Parameter(Position = 0)][AllowEmptyString()][AllowNull()][string]$Target)
    if ([string]::IsNullOrWhiteSpace($Target)) { return $null }
    $t = $Target.Trim().Trim('"').Trim()
    if ([string]::IsNullOrWhiteSpace($t) -or -not (Test-Path -LiteralPath $t)) { return $null }
    try { $x = Expand-TcpkTarget -Path $t; if ($x) { return $x } } catch { }
    try { return (Resolve-Path -LiteralPath $t -ErrorAction Stop).Path } catch { return $t }
}
