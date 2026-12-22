<p align="center">
  <img src="assets/tcpk-mark.png" alt="TCPK" width="88">
</p>

<p align="center">
  <strong>TCPK · Thick Client Pentest Kit</strong><br>
  Security audits for Windows desktop applications
</p>

<p align="center">
  <a href="#arsenal"><img src="https://img.shields.io/badge/Black%20Hat%20Arsenal%20%7C%20India%202026%20%7C%20Asia%202027-111827" alt="Black Hat Arsenal | India 2026 | Asia 2027" height="20"></a><br>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT" height="20"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078d6" alt="Platform" height="20">
  <img src="https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE" alt="PowerShell" height="20">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#interfaces">Interfaces</a> ·
  <a href="#coverage">Coverage</a> ·
  <a href="docs/samples/dvta/report.md">Sample report</a> ·
  <a href="https://v33ru.github.io/tcpk/">Documentation</a>
</p>

---

TCPK inspects Windows applications and packages, collects evidence, and produces reports for security reviewers and developers. It covers native Windows binaries, .NET, Electron, and WebView2 applications.

[![TCPK desktop dashboard showing audit findings and severity](assets/tcpk-gui.png)](docs/GUI-WORKBENCH.md)

<a id="quick-start"></a>

**Quick start**

Use TCPK only on software you own or have explicit permission to test. The standard static audit requires Windows and PowerShell. Some runtime checks require administrator access.

~~~powershell
git clone https://github.com/V33RU/tcpk.git
cd tcpk
.\TCPK.bat
~~~

1. Keep the downloaded folder intact and accept the authorized-use prompt.
2. Select an application folder, executable, or package.
3. Choose **Run Audit**, then open the dashboard to review findings and supporting evidence.

**Online lookups** are enabled by default. TCPK sends component identifiers and versions to advisory services. An identifier can include a private assembly name. Use `-Offline` in PowerShell to skip CVE, deprecation, and version lookups.

<details>
<summary><strong>Run from PowerShell</strong></summary>

~~~powershell
Import-Module .\TCPK\TCPK.psd1 -Force
Invoke-TcpkAudit -Target 'C:\Path\To\App' -Acknowledge
~~~

Add `-Offline` to skip online component lookups or `-EnableLlm` for optional AI review. Local review requires [Ollama](https://ollama.com) and a downloaded model. Cloud review requires explicit opt-in.

</details>

---

<a id="how-it-works"></a>

**How it works**

One target flows from recon through the audit buckets to triage, then out as reports or into the active red-team surface. The same engine backs both GUIs and the PowerShell module.

```mermaid
flowchart TD
    subgraph RUN[Run it]
        CLI[PowerShell<br/>Invoke-TcpkAudit]
        G1[Classic GUI]
        G2[Hybrid GUI]
    end
    RUN --> TGT[Target<br/>file · folder · installed app · process]
    TGT --> REC[Recon<br/>Get-TcpkAppIdentity<br/>native · .NET · Electron · WebView2]
    REC --> AUD[Audit buckets A-J<br/>static binary + IL · MSIX · OS integration · credentials<br/>runtime · network · WebView2 · logging · memory · anti-debug]
    REC --> SBOM[SBOM + CVE lookup]
    AUD --> TRI[Triage<br/>Cecil / IL prover confirms · optional LLM skeptic]
    SBOM --> TRI
    TRI --> FIND[Confirmed findings vs leads]
    FIND --> REP[Reports<br/>JSON · HTML · Markdown · Excel · SARIF · Intel]
    FIND --> ACT[Active / red-team<br/>exploit gate, then probers + PoC generators]
    ACT <--> AGENT[Agent<br/>interactive + autonomous]
    REP --> DISC[(Review / disclosure)]
```

The GUI tabs and features are mapped in [docs/gui-tabs-flow.md](docs/gui-tabs-flow.md); the red-team agent path is in [docs/redteam-agent-flow.md](docs/redteam-agent-flow.md).

---

<a id="interfaces"></a>

**Interfaces**

Each interface uses the same PowerShell audit engine.

| Interface | Entry point | Guide |
| --- | --- | --- |
| Classic desktop | `TCPK.bat` | [WinForms workbench](docs/GUI-WORKBENCH.md) |
| Hybrid desktop · Preview | `TCPK-Hybrid.bat` | [WebView2 setup](GUI-Hybrid/README.md) |
| PowerShell | `TCPK/TCPK.psd1` | [Command manual](README.txt) |
| MCP server | `Start-TcpkMcpServer.ps1` | [Client configuration](docs/MCP-USAGE.md) |

<details>
<summary><strong>Desktop tabs and availability</strong></summary>

| Status | Tabs |
| --- | --- |
| Available · Audit | Dashboard, Audit, Recon, Logs |
| Available · Components | SBOM, Hardening, Signing |
| Available · Inspection | Asar, Hex, Decompiler, ProcMon |
| Available · Restricted | Exploits |
| In development | Intercept, Pcap, Replay, Creds, Runtime, Graph, Dependencies, Live Edit |

The [installation guide](docs/INSTALL.md) lists optional tools for individual tabs.

</details>

<details>
<summary><strong>Hybrid desktop requirements</strong></summary>

The preview requires 64-bit PowerShell and the Microsoft Edge WebView2 Runtime. Run `TCPK-Hybrid.bat 7` to use PowerShell 7. The interface loads local files without opening a web server. If the runtime is missing, the launcher offers the classic desktop interface.

</details>

---

<a id="coverage"></a>

**Coverage**

Choose an installed or extracted application folder, a portable `.exe`, or an MSIX, AppX, MSIX bundle, or ZIP package. TCPK skips manifest checks when the target has no manifest. For thin clients, the assessment covers the local application. Remote services require a separate scope.

| Area | What TCPK reviews |
| --- | --- |
| Application files | Binary hardening, code signing, configuration, and embedded resources |
| Windows integration | Package permissions, file access, and operating system integration |
| Data handling | Credential storage, logging, and sensitive data exposure |
| Runtime | Process activity, memory, and application protections |
| Communications | Network settings, certificate validation, and WebView2 |
| Dependencies | Component inventory, versions, and published advisories |

[Check catalogue](docs/CHECKS.md) · [Assessment methodology](docs/methodology.md) · [Custom JSON rules](docs/EXTENDING.md)

<details>
<summary><strong>Architecture and audit pipeline</strong></summary>

![TCPK architecture and audit pipeline](assets/tcpk-architecture.png)

</details>

---

<a id="reports"></a>

**Reading a report**

Severity describes potential impact. Confidence describes the evidence behind a finding. Review both before prioritizing a fix. TCPK can verify some .NET findings through intermediate language analysis. Other findings need manual confirmation.

The [DVTA sample report](docs/samples/dvta/report.md) contains 35 findings. Its critical finding is marked **Inferred**, while three findings have direct proof. TCPK displays a computed CVSS v4.0 score for proven findings and identifies provisional scores for unverified leads.

By default, reports are saved under `work\out\<target>_<timestamp>\`.

| File | Contents |
| --- | --- |
| `index.html` | Findings, evidence, and remediation guidance |
| `report.xlsx` | Review workbook with a 55-case checklist, hardening, and signing results |
| `findings.json` | Structured findings for automation |
| `report.sarif` | Results for compatible code analysis tools |
| `sbom.cdx.json` | CycloneDX software bill of materials |
| `intel.html` | Standalone analysis dashboard |

---

**Project resources**

[Release notes](CHANGELOG.md) · [Installation](docs/INSTALL.md) · [Requirements](docs/REQUIREMENTS.md) · [Full manual](README.txt) · [Thick client security resources](https://github.com/V33RU/Awesome-Thick-Client-Pentesting) · [Thick Client Application Security Verification Standard](https://owasp.org/projects/thick-client-application-security-verification-standard)

<p id="arsenal">Arsenal schedules · <a href="https://www.blackhat-india.com/arsenal-schedule">India 2026</a> | <a href="https://blackhat.com/asia/arsenal/schedule/?track%5B%5D=vulnerability-assessment#tcpk-evidence-based-vulnerability-assessment-for-windows-thick-client-applications-57826">Asia 2027</a></p>

Thanks to Srinivas for [Damn Vulnerable Thick Client Application](https://github.com/srini0x00/dvta), the application used in the sample report.

TCPK is provided as is, without warranty. See the [disclaimer](DISCLAIMER.txt), [license](LICENSE), and [third-party notices](NOTICE).
