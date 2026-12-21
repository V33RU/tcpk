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
# taken from the wrapped cmdlet verbatim -- never invented. The exploit-bucket cmdlets are
# session-gated (Assert-TcpkExploitEnabled), so the confirmed run block flips the gate on
# first with Enable-TcpkExploit -- the analyst has already approved the action by that point.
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
        @{
            name='pipe_probe'; class='action'
            desc='Connect to a named pipe and send a payload, reporting the response or an ACL rejection (Invoke-TcpkPipeProbe). args: {"pipe":"<name or \\.\pipe\name>","payload":"<text, optional>","payloadHex":"<hex, optional>"}. Active: opens an IPC connection.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkPipeProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkPipeProbe not available' } }
                if (-not $ToolArgs.pipe) { return @{ error='pipe arg (pipe name) required' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{ PipeName = "$($ToolArgs.pipe)" }
                if ($ToolArgs.payload)    { $p.Payload    = "$($ToolArgs.payload)" }
                if ($ToolArgs.payloadHex) { $p.PayloadHex = "$($ToolArgs.payloadHex)" }
                try { return @(Invoke-TcpkPipeProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='rpc_probe'; class='action'
            desc='Enumerate local RPC endpoints, optionally filtered to one interface UUID (Invoke-TcpkRpcProbe). Windows only. args: {"uuid":"<interface uuid, optional>","localOnly":true|false}. Active: queries the RPC endpoint mapper.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkRpcProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkRpcProbe not available' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{}
                if ($ToolArgs.uuid)      { $p.Uuid = "$($ToolArgs.uuid)" }
                if ($ToolArgs.localOnly) { $p.LocalOnly = $true }
                try { return @(Invoke-TcpkRpcProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='com_probe'; class='action'
            desc='Instantiate a COM server and enumerate its callable members (Invoke-TcpkComProbe). Windows only. args: {"clsid":"<CLSID, optional>","progid":"<ProgId, optional>"} -- supply one. Active: creates a COM instance.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkComProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkComProbe not available' } }
                if (-not $ToolArgs.clsid -and -not $ToolArgs.progid) { return @{ error='clsid or progid required' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{}
                if ($ToolArgs.clsid)  { $p.Clsid  = "$($ToolArgs.clsid)" }
                if ($ToolArgs.progid) { $p.ProgId = "$($ToolArgs.progid)" }
                try { return @(Invoke-TcpkComProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='replay_request'; class='action'
            desc='Replay a captured HTTP request against its live host and compare the response (Invoke-TcpkReplay -ConfirmActive). args: {"request":"<raw HTTP request text>","target":"<host or URL to allow>"} OR {"url":"<url>","method":"GET","target":"<host>"}. Active: sends a REAL request. target is required for the host allowlist.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkReplay -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkReplay not available' } }
                $p = @{ ConfirmActive = $true }
                if ($ToolArgs.request)  { $p.RequestText = "$($ToolArgs.request)" }
                elseif ($ToolArgs.url)  { $p.Url = "$($ToolArgs.url)"; if ($ToolArgs.method) { $p.Method = "$($ToolArgs.method)" } }
                else { return @{ error='request (raw HTTP) or url required' } }
                if ($ToolArgs.target)    { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.allowHost) { $p.AllowHost = @($ToolArgs.allowHost) }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkReplay @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='idor_probe'; class='action'
            desc='Swap an object id in a captured request and check whether another identity''s data comes back (Invoke-TcpkIdorProbe -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","swapId":"<replacement id, optional>","autoMutate":true|false}. Active: sends REAL requests. target is required.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkIdorProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkIdorProbe not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.target)     { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.swapId)     { $p.SwapId = "$($ToolArgs.swapId)" }
                if ($ToolArgs.autoMutate) { $p.AutoMutate = $true }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkIdorProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='param_tamper'; class='action'
            desc='Tamper one parameter in a captured request and check whether the backend accepts the change (Invoke-TcpkParamTamper -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","location":"<param name, optional>","value":"<new value, optional>"}. Active: sends REAL requests. target is required.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkParamTamper -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkParamTamper not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.target)   { $p.Target   = "$($ToolArgs.target)" }
                if ($ToolArgs.location) { $p.Location = "$($ToolArgs.location)" }
                if ($ToolArgs.PSObject.Properties['value']) { $p.Value = "$($ToolArgs.value)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkParamTamper @p) } catch { return @{ error=$_.Exception.Message } }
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
