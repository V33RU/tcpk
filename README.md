<div align="center">
  <img src="assets/tcpk-logo.png" alt="TCPK" width="200"/>

  # TCPK -- Thick Client Pentest Kit

  Portable Windows thick-client / MSIX security audit tool.
  **Find. Verify. Report.**

  PowerShell engine, WinForms GUI, an agentic AI workbench (loopback browser UI), and a native MCP server.
  Authorized testing only.

  [![Black Hat Arsenal India 2026](https://img.shields.io/badge/Black%20Hat%20Arsenal-India%202026-black)](https://www.blackhat-india.com/arsenal-schedule)
  [![Black Hat Arsenal Asia 2027](https://img.shields.io/badge/Black%20Hat%20Arsenal-Asia%202027-black)](https://blackhat.com/asia/arsenal/schedule/?track%5B%5D=vulnerability-assessment#tcpk-evidence-based-vulnerability-assessment-for-windows-thick-client-applications-57826)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
  ![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d6)
  ![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE)

  [Docs](https://v33ru.github.io/tcpk/) - [Real audit report (DVTA)](docs/samples/dvta/report.md) - [Check catalogue](docs/CHECKS.md)
</div>

---

Desktop apps ship secrets in config files, disable TLS certificate validation, and load DLLs
from writable paths. Web scanners never see any of it. TCPK audits the binaries themselves
(MSIX, .NET, Electron, native EXE), proves the real bugs by decompiling the IL, and writes the
client-ready report.

## Quick start

```powershell
git clone https://github.com/V33RU/tcpk.git
cd tcpk
.\TCPK.bat
```

That opens the GUI (keep the whole folder together). Accept the authorized-use prompt, pick a
target, click **Run Audit**. Or drive the same engine from PowerShell:

```powershell
Import-Module .\TCPK\TCPK.psd1 -Force
Invoke-TcpkAudit -Target 'C:\Path\To\App' -Acknowledge              # static + OS + network ...
Invoke-TcpkAudit -Target 'C:\Path\To\App' -Acknowledge -EnableLlm   # + local AI triage
```

Reports land in `.\out\<target>_<date>\`: `index.html`, `report.xlsx`, `findings.json`,
`sbom.cdx.json`, `report.sarif`, `intel.html`.

Want to see the output before installing anything? Read
[the full DVTA audit](docs/samples/dvta/report.md): 35 findings, 1 CRITICAL / 3 HIGH / 8 MEDIUM,
with the evidence grade for every one. Nothing in it is fabricated.

## The tool

![TCPK GUI](assets/tcpk-gui.png)

Point it at an MSIX package, an installed folder, or a single `.exe`, click **Run Audit**, and
TCPK runs 239 checks (340 cmdlets across 19 categories, 228 of them detection scanners), streams findings live, and writes HTML + Excel
reports. Every finding carries a confidence label, CWE, MITRE ATT&CK, and a security-category
mapping. A proven finding also carries a **computed CVSS v4.0** base score; an unverified lead is
not scored and shows the score it would get if confirmed. The same engine drives the CLI, a native **MCP
server**, and an **agentic AI workbench** (`TCPK-Agentic.bat` -- loopback, token-gated,
discovery-only) with decompile, local AI review, and an autonomous agent.

MCP setup (Claude Code, Claude Desktop, Cursor): [`docs/MCP-USAGE.md`](docs/MCP-USAGE.md).

![TCPK agentic AI workbench](assets/tcpk-agenticai.png)

## What makes it different

- **Evidence over guessing.** Regex hits are `Inferred`; a Mono.Cecil IL bridge then *proves*
  the high-value ones (e.g. an accept-all TLS callback decompiled and proven to `return true`)
  and promotes them to `Confirmed (IL)` via a bounded source-to-sink taint check -- deterministic,
  no model.
- **Real CVSS v4.0.** A faithful port of the FIRST.org algorithm scores each proven finding from its
  own vector, so a local issue is never mislabelled as network-reachable. A lead that nothing has
  verified gets no score, only the score it would carry if confirmed.
- **Supply-chain CVEs.** Shipped components matched against live OSV (NuGet/npm/Maven) + NVD-by-CPE
  (native libs), version-accurate, embedded in a CycloneDX SBOM. Online-only, fails closed.
- **Local-first AI triage (optional).** `-EnableLlm` pipes findings through a local Ollama model;
  cloud is gated behind an explicit opt-in (decompiled IL never leaves the box by default).
- **Engagement-ready reports.** HTML (confidence-segregated) + multi-sheet Excel with a 55-case
  Checklist, DLL Hardening + Signing matrices, plus JSON, SARIF, a CycloneDX SBOM, and a
  self-contained `intel.html` dashboard.
- **Live-process tooling.** A Runtime/Live tab of read-only process checks and a Process Monitor
  (live watch + activity capture), plus a Hex view with a data inspector, strings, and byte
  colouring -- in both the desktop GUI and the agentic workbench.
- **Honest about scope.** It automates *detection*; dynamic confirmation (Burp, mimikatz,
  modify-and-relaunch) stays manual -- and the tool says so.

## Coverage

`A` Static binary - `B` MSIX manifest - `C` OS integration - `D` Credentials - `E` Runtime/live -
`F` Network - `G` WebView2 - `H` Logging - `I` Memory - `J` Anti-debug - `K` Exploit (gated) --
plus Recon / Report.

![TCPK architecture and audit pipeline](assets/tcpk-architecture.png)

Full check catalogue in [`docs/CHECKS.md`](docs/CHECKS.md); the 55-case thick-client test plan is
auto-correlated in the Excel **Checklist** sheet (31 of 55 fully automated, 23 partial, 1 gap). Full technical write-up at
[v33ru.github.io/tcpk](https://v33ru.github.io/tcpk/).

## GUI tabs

Status: ✅ shipped &nbsp;|&nbsp; 🚧 in development &nbsp;|&nbsp; 📋 planned

| Tab | Function | Status |
|---|---|:---:|
| Dashboard | Posture, proven-vs-leads split, severity + CVSS charts | ✅ |
| Audit | Run the full audit over a target | ✅ |
| Recon | Target profile, runtime, UI, attack-surface map | ✅ |
| Exploits | Gated, generate-only PoC builders | ✅ |
| SBOM | CycloneDX component inventory + hashes | ✅ |
| Hardening | PE mitigations (ASLR/DEP/CFG/GS/...) | ✅ |
| Signing | Authenticode signer/trust matrix | ✅ |
| Logs | Run log / console stream | ✅ |
| Intercept | Proxy + Frida capture review, tamper | 🚧 |
| Pcap | Wireshark/tshark pcap analysis | 🚧 |
| Replay | HTTP replay / IDOR / JWT crack + attack | 🚧 |
| Creds | Stored credentials, DPAPI, vault | 🚧 |
| Runtime | Live read-only process checks | 🚧 |
| Asar | Electron `app.asar` unpack + browse | ✅ |
| Hex | Byte/hex view + string extraction | ✅ |
| Decompiler | IL (Mono.Cecil) + C# (ILSpy engine) | ✅ |
| ProcMon | Live process watch + activity capture | ✅ |
| Graph | Attack-path graph | 🚧 |
| Dependencies | Dependency tree | 🚧 |
| Live Edit | In-tool config / rule edit | 🚧 |

## Hybrid GUI (preview)

A second desktop GUI that draws its screens with WebView2 instead of WinForms. It sits beside
the classic GUI, which is unchanged and is still what `TCPK.bat` opens.

```powershell
.\TCPK-Hybrid.bat        # Windows PowerShell 5.1
.\TCPK-Hybrid.bat 7      # PowerShell 7
```

It needs a 64-bit PowerShell and the Microsoft Edge WebView2 Runtime (Windows 11 ships it; on
Windows 10 it may need installing). Without the runtime it says so and offers the classic GUI.
A scan runs the same engine call as the classic GUI and writes to the same `work\out\` folder,
so both show the same results. The pages load from the tool folder through a fixed list of
host commands: no web server, no open port. Setup, the pinned WebView2 SDK version and file
hashes are in [GUI-Hybrid/README.md](GUI-Hybrid/README.md).

## Supported targets

Path-based: MSIX / AppX / `.msixbundle` / `.zip`, an installed or extracted folder, or a single
portable `.exe` -- MSIX, MSI, ClickOnce, Squirrel, and portable apps alike (manifest checks
auto-skip when absent). For thin clients it audits the client-side binaries; the remote API is a
separate engagement.

## Requirements

Windows 10/11, PowerShell 5.1 or 7+. Admin only for some deep runtime checks. Optional local AI
needs [Ollama](https://ollama.com) + a pulled model (e.g. `qwen2.5-coder:7b`).
Optional tools per tab (Wireshark for pcap, mitmproxy for intercept, frida for runtime
hooks) install separately: see [docs/INSTALL.md](docs/INSTALL.md). The static audit needs none of them.

## Extending

Add a detection without writing PowerShell: drop a JSON rule into `TCPK/Data/rules/`. See [docs/EXTENDING.md](docs/EXTENDING.md) for the schema and worked examples.

## Resources

- [Awesome Thick Client Pentesting](https://github.com/V33RU/Awesome-Thick-Client-Pentesting) - curated tooling, writeups and labs for this problem space.

## Acknowledgements

**Srinivas ([DVTA](https://github.com/srini0x00/dvta))** - Damn Vulnerable Thick Client Application.

## Authorized use only

For security testing of software you own or are explicitly authorized to test. Provided **AS IS**,
no warranty. See `DISCLAIMER.txt`. TCPK is MIT licensed; redistributed third-party components and
their licences are listed in `NOTICE`.

---

TCPK v2.11.0 - see [`README.txt`](README.txt) for the full manual and `docs/` for methodology.
