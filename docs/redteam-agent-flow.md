# Red-team agent flow

How the interactive agent drives TCPK's active arsenal. The analyst talks to the agent in the
Agent tab (both GUIs). Read-only analysis runs on its own. Anything that touches a target pauses
for the analyst to approve, then clears the session exploit gate before it runs.

```mermaid
flowchart TD
    OP[Analyst - GUI Agent tab<br/>Classic + Hybrid] -->|message + history| CV[Invoke-TcpkAgentConverse<br/>one turn, MaxSteps 12]
    CV --> TX[Invoke-TcpkAgentChat]
    TX --> RB[Resolve-TcpkLlmBackend]
    RB --> PR{dialect}
    PR -->|anthropic| AN[/v1/messages/]
    PR -->|openai| OA[/chat/completions/]
    AN --> MODEL[configured model]
    OA --> MODEL
    MODEL -->|one JSON action| DECIDE{class?}

    DECIDE -->|read: runs now| READ[list_findings · get_finding<br/>list_sink_methods · inspect_method<br/>get_taint_trace · get_callers · get_callees]
    READ --> OBS[observation] --> MODEL

    DECIDE -->|action: pauses| GATE[[CONFIRM GATE<br/>Pending preview -> analyst approves<br/>-ConfirmAction]]
    GATE -->|approved| EG[[EXPLOIT GATE<br/>Enable-TcpkExploit -Acknowledge<br/>Assert-TcpkExploitEnabled]]

    EG --> PROBE[Active probers<br/>pipe_probe · rpc_probe · com_probe<br/>replay_request · idor_probe · param_tamper<br/>jwt_attack · auth_matrix · logout_probe · expiry_probe<br/>tls_handshake · pipe_tamper · firmware_plant · dynamic_confirm]
    EG --> GEN[PoC generators<br/>proxy_dll · com_hijack · registry_hijack<br/>il_patch · poisoned_update]

    PROBE -->|-ConfirmActive, host allowlist| TGT[(Authorized target<br/>live service / IPC / updater)]
    GEN -->|writes under Get-TcpkWorkDir out/agent-poc| ART[(PoC artifacts)]

    TGT --> RES[observation / evidence] --> MODEL
    ART --> RES
    MODEL -->|reply| OP
```

## Legend

- **Transport** - `Invoke-TcpkAgentChat` resolves the provider the operator configured
  (`Resolve-TcpkLlmBackend`) and speaks the right dialect: anthropic `/v1/messages` or
  OpenAI-compatible `/chat/completions`. Any provider works.
- **Read tools** run immediately and never touch a target: finding lookup plus the Cecil/IL
  analysis tools (sink listing, method inspection, taint trace, call graph).
- **Confirm gate** - every `class=action` tool pauses. The loop hands back a Pending preview of
  the exact call; nothing runs until the analyst approves and the turn resumes with
  `-ConfirmAction`.
- **Exploit gate** - on approval the tool acknowledges the session exploit gate
  (`Enable-TcpkExploit -Acknowledge`, enforced by `Assert-TcpkExploitEnabled`) before any
  cmdlet runs.
- **Active probers** send real traffic only with `-ConfirmActive` and a host allowlist
  (`Resolve-TcpkRequestSpec` + `Assert-TcpkReplayHostAllowed` for the web probers).
- **PoC generators** write their artifacts under the tool work folder
  (`Get-TcpkWorkDir -Kind out -Leaf agent-poc`), never outside it.

Use these only against authorized, lab targets.
