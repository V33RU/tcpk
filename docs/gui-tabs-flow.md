# GUI tabs and features

TCPK ships two GUIs over the same engine. The Classic GUI (`Start-TCPKGui.ps1`) is a WinForms
workbench with a tab strip. The Hybrid GUI (`GUI-Hybrid`) is a WebView2 front end with a grouped
side nav. Both drive the same audit, triage, reporting and active cmdlets.

A block diagram for how each individual tab works is in
[gui-feature-flows.md](gui-feature-flows.md). See also the overall pipeline in the
[README](../README.md#how-it-works) and the red-team agent path in
[redteam-agent-flow.md](redteam-agent-flow.md).

## Classic GUI tabs

```mermaid
flowchart LR
    APP[Classic GUI<br/>Start-TCPKGui] --> OV
    APP --> INV
    APP --> STAT
    APP --> CFG
    APP --> DYN
    APP --> NET
    APP --> OFF

    subgraph OV[Overview and scan]
        Dashboard --> Audit --> Recon
    end
    subgraph INV[Inventory]
        SBOM
        Dependencies
    end
    subgraph STAT[Static analysis]
        Decompiler
        Hex
        Asar
        Graph
    end
    subgraph CFG[Config and hardening]
        Hardening
        Signing
    end
    subgraph DYN[Runtime and dynamic]
        Runtime
        ProcMon
        Logs
        LiveEdit[Live Edit]
    end
    subgraph NET[Network and capture]
        Intercept
        Pcap
        Creds
    end
    subgraph OFF[Offensive]
        Exploits
        Agent
        Toolbox
    end
```

The **Pcap** tab has its own sub-tabs: Findings, Conversations, TLS Handshakes, Search Results,
BT / Zigbee, Network Graph, Vulnerabilities.

## Hybrid GUI nav (grouped as shipped)

```mermaid
flowchart LR
    APP[Hybrid GUI<br/>HybridScan] --> WS
    APP --> AN
    APP --> TL

    subgraph WS[Workspace]
        Dashboard2[Dashboard]
        Target
        LiveScan[Live scan]
        Triage
        Prove
        Reports
        Logs2[Logs]
    end
    subgraph AN[Analysis]
        Agent2[Agent]
        Recon2[Recon]
        SBOM2[SBOM]
        Hardening2[Hardening]
        Signing2[Signing]
        Runtime2[Runtime]
        Graph2[Graph]
        Dependencies2[Dependencies]
        Outdated
        Exploits2[Exploits]
        ProcMon2[ProcMon]
    end
    subgraph TL[Tools]
        Hex2[Hex viewer]
        Asar2[ASAR]
        Pcap2[PCAP]
        Edit[JSON editor]
        Decompiler2[Decompiler]
        Toolbox2[Toolbox]
    end
```

## What each feature does

- **Dashboard** - findings overview with severity and confidence.
- **Target / Audit / Live scan** - pick a target and run the audit; watch progress by bucket.
- **Recon** - application identity profile: native, .NET, Electron or WebView2.
- **Triage / Prove** - IL prover confirms leads; optional LLM skeptic vote.
- **Reports** - export JSON, HTML, Markdown, Excel, SARIF and the intel report.
- **SBOM / Dependencies / Outdated** - component inventory, dependency tree, CVE and version state.
- **Hardening / Signing** - binary hardening matrix and signature checks.
- **Decompiler** - in-process C# / IL decompile with code search and AI analysis.
- **Hex / ASAR / JSON editor** - raw byte view, Electron ASAR browse, config edit in place.
- **Graph** - attack-path and relational graph.
- **Runtime / ProcMon / Logs** - live-process checks, process monitor traces, run logs.
- **Intercept / Pcap / Creds** - request interception, packet-capture analysis, stored-secret surfaces.
- **Exploits** - active probers behind the session exploit gate.
- **Agent** - the interactive AI assistant; read-only analysis runs on its own, active tools ask first.
- **Toolbox** - offline standalone tools (JWT, hashing, encoding, certificate inspection).
