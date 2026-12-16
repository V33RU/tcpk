# TCPK MCP Server - Usage Guide

TCPK can act as a **Model Context Protocol (MCP) server**, exposing its
audit / recon / CVE / exploit capabilities as tools that any MCP client
(Claude Code, Claude Desktop, Cursor, or any MCP host) can call.

This lets an LLM **drive TCPK conversationally** and **compose it with any other
MCP server you have connected** (filesystem, Burp, ticketing, etc.) - e.g.
*"profile this app, match CVEs, then open a ticket for each CRITICAL."*

> **Additive & safe:** the MCP server is a standalone script
> (`Start-TcpkMcpServer.ps1`) that only *imports* the TCPK module and calls its
> existing cmdlets. It changes nothing in the module or the GUI. If you never
> launch it, TCPK behaves exactly as before.

---

## 1. Requirements

- Windows **PowerShell 5.1** (`powershell.exe`) - already used by TCPK.
- The `TCPK\` module folder next to `Start-TcpkMcpServer.ps1` (default layout).
- An MCP client (Claude Code / Claude Desktop / etc.).
- **No internet required** - transport is local stdio. (Only the optional cloud
  LLM features of TCPK would need network, and they are off by default.)

The server speaks **newline-delimited JSON-RPC 2.0 over stdio**. `stdout` carries
only protocol messages; TCPK's own output is suppressed so the channel stays
clean. Diagnostics go to `stderr`.

Labelled secrets and known token formats in replies are sent as `<REDACTED>`, because the
client is usually a cloud model. The report files keep the real values. A secret with no
label, host names and user names are not masked. Set `redactSecrets` to `false` in
`TCPK/Data/llm-config.json` to turn masking off.

---

## 2. Add it to your MCP client

### Claude Code (CLI)

One-liner:

```bash
claude mcp add tcpk -- powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\path\to\TCPK\Start-TcpkMcpServer.ps1"
```

...or drop a `.mcp.json` in your project root:

```json
{
  "mcpServers": {
    "tcpk": {
      "command": "powershell.exe",
      "args": [
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "C:\\path\\to\\TCPK\\Start-TcpkMcpServer.ps1"
      ]
    }
  }
}
```

### Optional: auto-approve the read-only tools (Claude Code)

By default Claude Code prompts before each MCP tool call. To run the read-only
TCPK tools without a prompt, add them to the `permissions.allow` array in your
own Claude Code settings (`~/.claude/settings.json`). This is YOUR config and is
opt-in per machine -- TCPK never changes your Claude settings for you.

```json
{
  "permissions": {
    "allow": [
      "mcp__tcpk__tcpk_info",
      "mcp__tcpk__tcpk_recon_profile",
      "mcp__tcpk__tcpk_strings",
      "mcp__tcpk__tcpk_cve_match",
      "mcp__tcpk__tcpk_list_modules",
      "mcp__tcpk__tcpk_decompile",
      "mcp__tcpk__tcpk_audit",
      "mcp__tcpk__tcpk_get_findings",
      "mcp__tcpk__tcpk_exploit_plan"
    ]
  }
}
```

- It must be STRICT JSON -- no `//` comments and no trailing commas, or Claude
  Code silently ignores the ENTIRE settings file.
- Merge into any existing `allow` array; do not replace it.
- Leave `mcp__tcpk__tcpk_generate_poc` OUT so the gated PoC tool still prompts --
  it is authorization-gated by design.

### Claude Desktop

Edit `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "tcpk": {
      "command": "powershell.exe",
      "args": [
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "C:\\path\\to\\TCPK\\Start-TcpkMcpServer.ps1"
      ]
    }
  }
}
```

Restart the client. You should see **10 `tcpk_*` tools** become available.

> Adjust the path if you moved the tool. Use double backslashes in JSON.

---

## 3. Tools exposed

| Tool | What it does | Key arguments |
|------|--------------|---------------|
| `tcpk_info` | TCPK version + implemented bucket counts | *(none)* |
| `tcpk_recon_profile` | Fingerprint the target (type, version, publisher, runtime, UI frameworks, SDKs, signing, attack-surface counts) - no full audit | `target` |
| `tcpk_strings` | Extract categorized literals (URLs, paths, registry keys, IPs, emails, command refs, secret-ish) | `target` |
| `tcpk_cve_match` | Match shipped components vs live CVE data (ONLINE-ONLY): OSV (NuGet/npm/Maven) + NVD (native libs by CPE); no offline catalog | `target`, `includePatched?` |
| `tcpk_list_modules` | List the target's own modules: managed .NET assemblies (decompilable, with type/method counts) + native PE binaries; framework files filtered out | `target` |
| `tcpk_decompile` | Decompile a .NET module with Mono.Cecil. No `method` -> the module's **sink-bearing methods** (same sink map the IL verifier uses). With `method` (`Namespace.Type::Method`) -> its **IL**, each instruction flagged when it calls a sink. This is the evidence behind `Confirmed (IL)` | `dll`, `method?` |
| `tcpk_byte_search` | Every offset matching a query. Kinds: `auto` (UTF-8 **and** UTF-16LE, the default), `ascii`, `utf16le`, `hex`, `regex`. Prefer `auto` on a Windows binary: literals are stored UTF-16LE there, so an ASCII-only search reports nothing for text the file demonstrably contains | `target`, `query`, `kind?`, `maxMatches?` |
| `tcpk_embedded_blobs` | Signature-scan for formats embedded at arbitrary offsets (PE, SQLite, archive, private key) that never appear in a directory listing. Every hit is structurally validated; failed candidates are counted, not reported | `target` |
| `tcpk_file_structure` | Parse a header into named decoded fields with a byte pattern. Omit `pattern` to list the shipped set. `baseOffset` parses a structure located by `tcpk_embedded_blobs`. A field that does not fit returns status `out-of-range`, never a value read from the following bytes | `target?`, `pattern?`, `baseOffset?` |
| `tcpk_file_diff` | How many bytes two files differ by, where the first difference is, and any length delta. A size mismatch is reported as `lengthDelta`, not counted as differing bytes | `target`, `compareTo` |
| `tcpk_audit` | **Full audit** - writes HTML/JSON/MD reports + sidecars; returns a summary with `outDir` (takes ~1-3 min). An `.msi` target additionally needs `runInstaller=true`, because TCPK unpacks one by RUNNING it (`msiexec /a`), which executes the installer's own custom actions. `outDir` must resolve inside the tool folder; UNC paths are refused | `target`, `packageName?`, `processName?`, `outDir?`, `runInstaller?` |
| `tcpk_get_findings` | Read findings from a completed audit, **enriched** with computed CVSS v4.0, CWE, ATT&CK, security category and a how-to-verify hint; filter by severity / ruleId | `outDir`, `severity?`, `ruleId?`, `limit?`, `verbose?` |
| `tcpk_exploit_plan` | Read the actionable CVE + exploitable-finding plan | `outDir` |
| `tcpk_generate_poc` | **GATED** - generate a PoC artifact (Frida / proxy DLL / poisoned manifest / COM-hijack). Generates files only; never attacks | `module`, `authorized=true`, ... |

---

## 4. Example workflows

**Quick recon (no full audit):**
> "Use tcpk_recon_profile on `C:\Program Files\WindowsApps\YourApp_1.2.3.0_x64__xxxxxxxxxxxxx` and summarize the tech stack and signing."

**Full audit + triage:**
> "Run tcpk_audit on that path with packageName `YourApp`. Then tcpk_get_findings for severity CRITICAL and HIGH, and explain each."

**Supply-chain check:**
> "tcpk_cve_match the target with includePatched true - list which bundled libraries are vulnerable vs already patched."

**Authorized PoC (gated):**
> "I'm authorized. Use tcpk_generate_poc with module New-TcpkFridaTlsBypass, authorized true, targetExe 'YourApp.exe' - then tell me how to run it."

**Compose with other MCP servers:**
> "Run tcpk_audit, then for every CRITICAL finding create an issue via my Jira MCP server."

For a full library of ready-to-use workflow prompts (full assessment, lead triage, secret
hunt, decompile review, CVE report, attack path, PoC, demo), see
[MCP-PROMPTS.md](MCP-PROMPTS.md).

---

## 5. Authorization & safety

- TCPK is for **authorized testing only**. The `tcpk_generate_poc` tool is gated:
  it refuses unless you pass `authorized: true`, which asserts you have written
  authorization to test the target.
- PoC tools **generate artifacts** (scripts, DLL scaffolds, manifests). They do
  **not** deploy or attack anything by themselves.
- The author(s) and community accept **no liability** for misuse. See
  `DISCLAIMER.txt`.

---

## 6. Troubleshooting

- **No tools appear:** confirm the path in the config, and that
  `powershell.exe` (not `pwsh`) is used. Check the client's MCP logs.
- **Module not found:** the server looks for `TCPK\TCPK.psd1` next to the
  script. Keep `Start-TcpkMcpServer.ps1` beside the `TCPK\` folder.
- **`tcpk_audit` seems to hang:** a full audit takes ~1-3 minutes; the client is
  just waiting. Use `tcpk_recon_profile` / `tcpk_cve_match` for quick answers.
- **Manual smoke test** (PowerShell):
  ```powershell
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' |
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-TcpkMcpServer.ps1
  ```
  You should get one JSON line back with `protocolVersion` and `serverInfo`.
