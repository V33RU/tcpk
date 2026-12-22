function Invoke-TcpkAgentConverse {
<#
.SYNOPSIS
    One turn of the INTERACTIVE TCPK agent -- the brain behind the Agent chat tab in both
    GUIs. The analyst asks a question or gives an instruction; the agent calls tools to
    gather evidence and replies, grounded in what the tools return. Unlike
    Invoke-TcpkAgentLoop (autonomous, runs to finish on its own), this pauses and hands the
    turn back to the analyst as soon as it has a reply.

.DESCRIPTION
    State lives with the caller (the GUI), not here: pass the prior conversation as -History
    (the JSON this cmdlet returned last turn) plus the new -Message. The cmdlet rebuilds the
    system prompt, runs the reason -> call tool -> observe loop up to -MaxSteps tool calls,
    and stops at the first {"reply":...} the model emits, returning the updated history for
    the next turn.

    Tools are classed. READ tools (analysis + finding lookup) run freely. ACTION tools (that
    probe or change a target) are gated: when the model calls one, the loop does NOT run it;
    it emits a 'confirm' event and returns a Pending action. The GUI shows the exact command
    and, only if the analyst approves, re-invokes with -ConfirmAction to execute it. This is
    an authorization checkpoint, not a capability limit -- every tool is reachable, and the
    gate also stops a prompt-injection in decompiled/finding text from silently triggering an
    action. Read-only investigation needs no confirmation.

    The no-hallucination contract from the autonomous agent holds here too: evidence and
    verdicts come from the deterministic tools (IL prover, decompiler); the model gathers,
    reasons, and narrates, and must not assert exploitability a tool did not show.

.PARAMETER Target
    Install dir, EXE, or DLL the agent investigates.

.PARAMETER Message
    The analyst's new instruction / question for this turn.

.PARAMETER History
    The conversation so far: the JSON string this cmdlet returned last turn (its .History),
    or empty to start a new conversation. Never includes the system prompt.

.PARAMETER FindingsPath
    Optional path to a findings.json from a prior run, so the agent can resolve "that
    finding" / "which file" by lookup. Without it the finding tools report an empty set.

.PARAMETER Model
    Model tag for the transport (default qwen2.5-coder:7b). A 7b+ code model drives the
    tool protocol reliably; smaller models are unreliable.

.PARAMETER MaxSteps
    Tool calls allowed in THIS turn before the agent is forced to reply (default 12).

.PARAMETER ConfirmAction
    Resume a gated action the analyst approved: the JSON of the Pending action this cmdlet
    returned. The loop runs that one action, feeds its result back, and continues the turn.

.PARAMETER StreamTagged
    Emit AGS<tab>json per step and AGR<tab>json for the final reply (the web/Classic tab's
    background job streams these live), instead of only returning the result object.

.PARAMETER BaseUrl
    Transport base URL (default http://localhost:11434, the local Ollama endpoint).

.OUTPUTS
    [hashtable] Reply, Steps, History (JSON for the next turn), Pending (a gated action
    awaiting confirmation, or $null), Target, Model.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Message,
        [string]$History = '',
        [string]$FindingsPath,
        [string]$Model = 'qwen2.5-coder:7b',
        [int]$MaxSteps = 12,
        [string]$ConfirmAction,
        [switch]$StreamTagged,
        [string]$BaseUrl = 'http://localhost:11434'
    )

    $emit = if ($StreamTagged) {
        { param($o) $tag = if ($o.type -eq 'final') { 'AGR' } else { 'AGS' }; Write-Output ($tag + "`t" + ($o | ConvertTo-Json -Depth 8 -Compress)) }
    } else { $null }

    $p = Resolve-TcpkWebTarget $Target
    if (-not $p) { if ($emit) { & $emit @{ type='error'; text='target not found' } }; return @{ error='target not found' } }
    $primary = $p
    if (Test-Path -LiteralPath $p -PathType Container) { $mods = Get-TcpkAgentModules -Target $p; if ($mods.Count) { $primary = $mods[0].path } }

    # Loaded run, so the agent can resolve "that finding" / "which file".
    $runFindings = @()
    if ($FindingsPath -and (Test-Path -LiteralPath $FindingsPath)) {
        try {
            $raw = Get-Content -LiteralPath $FindingsPath -Raw | ConvertFrom-Json
            $runFindings = @(if ($raw.findings) { $raw.findings } else { $raw })
        } catch { if ($emit) { & $emit @{ type='warn'; text="findings file not read: $($_.Exception.Message)" } } }
    }

    $ctx = @{
        Target = $p; PrimaryDll = $primary; SinkCache = $null
        Inspected = (New-Object 'System.Collections.Generic.HashSet[string]')
        Submitted = (New-Object 'System.Collections.Generic.HashSet[string]')
        Findings  = (New-Object 'System.Collections.Generic.List[object]')   # unused here; kept for tool compat
        RunFindings = $runFindings
    }

    $tools = Get-TcpkAgentChatTools
    $toolDesc = (@($tools | ForEach-Object { "- $($_.name) [$($_.class)]: $($_.desc)" }) -join "`n")
    $sys = @(
        'You are an interactive application-security assistant helping an analyst investigate a loaded TCPK run.',
        'You gather evidence by calling tools and answer the analyst, grounded ONLY in what the tools return.',
        'Reply with EXACTLY ONE JSON object and nothing else -- a tool call or a reply to the analyst:',
        '  {"thought":"brief reasoning","tool":"<name>","args":{...}}',
        '  {"thought":"brief reasoning","reply":"your answer to the analyst"}',
        'Tools (class read = runs immediately; class action = pauses for the analyst to confirm before it runs):',
        $toolDesc,
        'Ground every claim in tool output. Never assert that something is exploitable unless a tool (the IL prover / taint trace) showed it. When the analyst asks about a finding, use list_findings / get_finding to resolve exactly which method and file it is, then inspect it. When you have enough to answer, use reply. Keep replies concise and specific; cite the method, file, or verdict you relied on.'
    ) -join "`n"

    $messages = New-Object 'System.Collections.Generic.List[object]'
    [void]$messages.Add(@{ role='system'; content=$sys })
    if ($History) {
        try { foreach ($m in @($History | ConvertFrom-Json)) { [void]$messages.Add(@{ role="$($m.role)"; content="$($m.content)" }) } } catch { }
    }
    [void]$messages.Add(@{ role='user'; content=$Message })

    $steps = New-Object 'System.Collections.Generic.List[object]'
    $reply = $null
    $pending = $null

    # Resume an approved action first, if the GUI sent one back.
    if ($ConfirmAction) {
        $act = $null; try { $act = $ConfirmAction | ConvertFrom-Json } catch { }
        if ($act -and $act.tool) {
            $obs = Invoke-TcpkAgentChatTool -Name "$($act.tool)" -ToolArgs $act.args -Ctx $ctx -Confirmed
            $obsJson = Compress-TcpkObs $obs
            if ($emit) { & $emit @{ type='observation'; tool="$($act.tool)"; text=$obsJson } }
            $steps.Add([ordered]@{ tool="$($act.tool)"; confirmed=$true; observation=$obs })
            [void]$messages.Add(@{ role='assistant'; content=($act | ConvertTo-Json -Depth 8 -Compress) })
            [void]$messages.Add(@{ role='user'; content="Observation: $obsJson" })
        }
    }

    for ($i = 1; $i -le $MaxSteps -and -not $reply -and -not $pending; $i++) {
        $content = $null
        try { $content = Invoke-TcpkAgentChat -Messages @($messages.ToArray()) -Model $Model -BaseUrl $BaseUrl }
        catch { if ($emit) { & $emit @{ step=$i; type='error'; text="LLM call failed: $($_.Exception.Message)" } }; break }

        $act = ConvertFrom-TcpkAgentAction $content
        if (-not $act) {
            # The model answered but not as parseable JSON. If it looks like a botched tool call,
            # ask once for clean JSON. Otherwise treat the text as a plain-English reply so a
            # conversational or long answer is shown, instead of nagging to the step limit.
            if ("$content" -match '"tool"\s*:') {
                [void]$messages.Add(@{ role='assistant'; content=$content })
                [void]$messages.Add(@{ role='user'; content='Reply with ONLY one JSON object: a tool call or {"reply":".."}.' })
                continue
            }
            $reply = "$content".Trim()
            # Recover the text from a reply JSON that failed to parse (e.g. an unescaped newline
            # or a mid-string truncation) so the analyst sees the answer, not the raw braces.
            $mr = [regex]::Match($reply, '(?s)"reply"\s*:\s*"(.*)')
            if ($mr.Success) { $reply = ($mr.Groups[1].Value -replace '"\s*\}\s*$','') -replace '\\n',"`n" -replace '\\"','"' }
            if ($emit) { & $emit @{ step=$i; type='final'; text=$reply } }
            [void]$messages.Add(@{ role='assistant'; content=$content })
            break
        }
        $thought = "$($act.thought)"
        if ($null -ne $act.reply -and "$($act.reply)" -ne '') {
            $reply = "$($act.reply)"
            if ($emit) { & $emit @{ step=$i; type='final'; thought=$thought; text=$reply } }
            [void]$messages.Add(@{ role='assistant'; content=$content })
            break
        }
        $tool = "$($act.tool)"
        $def = @($tools | Where-Object { $_.name -eq $tool })[0]
        if (-not $def) {
            if ($emit) { & $emit @{ step=$i; type='observation'; tool=$tool; text='{"error":"unknown tool"}' } }
            [void]$messages.Add(@{ role='assistant'; content=$content })
            [void]$messages.Add(@{ role='user'; content="Observation: {`"error`":`"unknown tool: $tool`"}" })
            continue
        }
        if ($emit) { & $emit @{ step=$i; type='tool'; tool=$tool; class=$def.class; thought=$thought; args=$act.args } }

        if ($def.class -eq 'action') {
            # Gate: do not run. Hand the exact command back for the analyst to approve.
            $pending = [ordered]@{ tool=$tool; args=$act.args; preview="$($def.name) $((@($act.args.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' '))" }
            if ($emit) { & $emit @{ step=$i; type='confirm'; tool=$tool; args=$act.args; preview=$pending.preview } }
            [void]$messages.Add(@{ role='assistant'; content=$content })
            break
        }

        $obs = Invoke-TcpkAgentChatTool -Name $tool -ToolArgs $act.args -Ctx $ctx
        $obsJson = Compress-TcpkObs $obs
        if ($emit) { & $emit @{ step=$i; type='observation'; tool=$tool; text=$obsJson } }
        $steps.Add([ordered]@{ step=$i; thought=$thought; tool=$tool; observation=$obs })
        [void]$messages.Add(@{ role='assistant'; content=$content })
        [void]$messages.Add(@{ role='user'; content="Observation: $obsJson" })
    }

    if (-not $reply -and -not $pending) {
        $reply = 'I reached the step limit for this turn without a final answer. Ask me to continue, or narrow the question.'
        if ($emit) { & $emit @{ type='final'; text=$reply } }
    }

    # History for the next turn: the user/assistant turns only (system is rebuilt each time).
    $hist = @($messages.ToArray() | Where-Object { $_.role -ne 'system' })
    @{
        Reply   = $reply
        Steps   = @($steps.ToArray())
        History = ($hist | ConvertTo-Json -Depth 8 -Compress)
        Pending = $pending
        Target  = (Split-Path $primary -Leaf)
        Model   = $Model
    }
}
