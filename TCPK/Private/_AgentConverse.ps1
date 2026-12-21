# Interactive agent (the Agent chat tab) -- tool registry + dispatch, split from the
# autonomous loop in _Agent.ps1. READ tools reuse the autonomous agent's analysis tools and
# add finding lookup over the loaded run. ACTION tools wrap cmdlets that probe or change a
# target; the loop in Invoke-TcpkAgentConverse only ever calls Invoke-TcpkAgentChatTool with
# -Confirmed for those, after the analyst approves.

# Compact a tool observation for the transcript / the model (cap length).
function Compress-TcpkObs {
    param($Obs)
    $j = ($Obs | ConvertTo-Json -Depth 6 -Compress)
    if ($j.Length -gt 1500) { $j = $j.Substring(0, 1500) + '...' }
    $j
}

# Action tools: each wraps an existing TCPK cmdlet behind a fixed arg schema. class='action'
# so the loop gates it. The run block executes only after the analyst confirms. Params are
# taken from the wrapped cmdlet verbatim -- never invented. Start deliberately small; more
# active cmdlets are added here as each one's parameters are verified.
function Get-TcpkAgentActionTools {
    @(
        @{
            name='dynamic_confirm'; class='action'
            desc='Launch the target executable and dynamically observe whether it connects to a CLI-supplied host (Invoke-TcpkDynamicConfirm -ConfirmDynamic). args: {"target":"<exe to launch>"}. Active: starts a process.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkDynamicConfirm -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkDynamicConfirm not available' } }
                $t = if ($ToolArgs.target) { "$($ToolArgs.target)" } else { "$($Ctx.Target)" }
                try { return (Invoke-TcpkDynamicConfirm -Target $t -ConfirmDynamic) }
                catch { return @{ error=$_.Exception.Message } }
            }
        }
    )
}

# The full interactive tool registry: read-only analysis + finding lookup + action tools.
function Get-TcpkAgentChatTools {
    $read = @(
        @{ name='list_sink_methods'; class='read'; desc='List candidate sink-bearing methods across the target modules. No args.' }
        @{ name='inspect_method';    class='read'; desc='Decompile ONE method to IL with its reachability + sinks. args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_taint_trace';   class='read'; desc='Deterministic source->sink taint verdict for a method from the IL prover. args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_callers';       class='read'; desc='Methods that CALL this one (walk UP toward an entry point). args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_callees';       class='read'; desc='Methods this one calls, sinks flagged (drill DOWN). args: {"method":"Namespace.Type::Method"}' }
        @{ name='list_findings';     class='read'; desc='List the loaded run findings: index, ruleId, severity, confidence, title, file. No args.' }
        @{ name='get_finding';       class='read'; desc='Full detail of one finding (evidence, file, description, fix) so you can locate its method/file. args: {"index":<n>}' }
    )
    @($read + (Get-TcpkAgentActionTools))
}

# Dispatch one interactive tool. Read tools run directly; analysis tools delegate to the
# autonomous agent's Invoke-TcpkAgentTool. Action tools run ONLY with -Confirmed (the loop
# never passes an action here otherwise).
function Invoke-TcpkAgentChatTool {
    [CmdletBinding()] param([string]$Name, $ToolArgs, $Ctx, [switch]$Confirmed)

    switch ($Name) {
        'list_findings' {
            $i = -1
            $rows = @($Ctx.RunFindings | Select-Object -First 60 | ForEach-Object {
                $i++
                [ordered]@{ index=$i; ruleId="$($_.RuleId)"; severity="$($_.Severity)"; confidence="$($_.Confidence)"; title="$($_.Title)"; file="$($_.File)" } })
            return @{ count=@($Ctx.RunFindings).Count; shown=$rows.Count; findings=$rows }
        }
        'get_finding' {
            $idx = -1; try { $idx = [int]$ToolArgs.index } catch { return @{ error='index arg (integer) required' } }
            $all = @($Ctx.RunFindings)
            if ($idx -lt 0 -or $idx -ge $all.Count) { return @{ error="index out of range (0..$($all.Count-1))" } }
            $f = $all[$idx]
            return [ordered]@{
                index=$idx; ruleId="$($f.RuleId)"; severity="$($f.Severity)"; confidence="$($f.Confidence)"
                title="$($f.Title)"; file="$($f.File)"; evidence="$($f.Evidence)"; cwe=@($f.Cwe)
                description="$($f.Description)"; fix="$($f.Fix)"
            }
        }
        default {
            # Analysis tools delegate to the autonomous agent's dispatcher.
            if ($Name -in @('list_sink_methods','inspect_method','get_taint_trace','get_callers','get_callees')) {
                return (Invoke-TcpkAgentTool -Name $Name -ToolArgs $ToolArgs -Ctx $Ctx)
            }
            # Action tool: execute only when confirmed.
            $def = @(Get-TcpkAgentActionTools | Where-Object { $_.name -eq $Name })[0]
            if ($def) {
                if (-not $Confirmed) { return @{ error='action not confirmed'; needsConfirmation=$true } }
                return (& $def.run $ToolArgs $Ctx)
            }
            return @{ error="unknown tool: $Name" }
        }
    }
}
