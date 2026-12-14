# TCPK Hybrid GUI (preview)

A second front end for TCPK: a WinForms window that hosts a local HTML page in Microsoft
Edge WebView2. It sits alongside the classic GUI (`TCPK.bat`, `Start-TCPKGui.ps1`), which is
unchanged and remains the reference front end. Both run the same engine and read the same
`findings.json`, so a run gives the same results in either.

This is a preview. It covers target selection, scan with live progress, triage, the manual
verification steps per finding and report export. It has no AI options and no exploit
options.

Alt+1 through Alt+5 open Target, Scan, Triage, Prove and Report. Alt+6 opens
Dashboard for the current scan and loaded results. Alt+7 opens Logs for
the latest scan in this window. Font, size and theme are saved locally when
storage is available. Target search remembers up to 20 paths in this window only.

Auto-detect suggests names from the target path. Check the package and process
fields before starting a scan. Open Recon for identity data recorded during a run.

Use the scrollable sidebar to review a loaded run. SBOM, Hardening and Signing
show searchable tables. Runtime shows recorded coverage. Graph groups findings
by severity. Dependencies shows links from the SBOM when available and explains
when only a component list is available.

Hex reads a local file in a scrolling window of up to 128 rows. The grid fits
16, 8 or 4 bytes per row based on the available width and font. Click a byte in
either column to select it. Use Shift with a click or the arrow keys to extend
the selection. Enter a decimal offset or a hexadecimal offset prefixed with
`0x`. Find next searches for hex pairs or exact UTF-8 text from the cursor and
wraps at the end of the file. Stop cancels a search. The slider moves the cursor
across the file, and the lower edge of the grid adjusts its height.

Asar lists archive entries and
Pcap reads the capture header. Live Edit validates and formats a JSON draft in
memory. These tools do not write files or attach to running applications.

## Starting it

| Command | Runs with |
|---|---|
| `TCPK-Hybrid.bat` | Windows PowerShell 5.1 (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) |
| `TCPK-Hybrid.bat 7` | PowerShell 7 (`%ProgramFiles%\PowerShell\7\pwsh.exe`) |
| `TCPK-Hybrid.bat -Dev` or `TCPK-Hybrid.bat 7 -Dev` | as above, plus DevTools on F12, the default context menu and bridge traffic in the log |

The launcher starts PowerShell by absolute path with `-NoProfile -ExecutionPolicy Bypass
-STA`; it never looks PowerShell up through `PATH` or the current folder. When it is started
from a 32-bit program (its `cmd.exe` then runs under WOW64), it uses
`%SystemRoot%\Sysnative\...\powershell.exe` and `%ProgramW6432%\PowerShell\7\pwsh.exe`, so the
host still gets 64-bit PowerShell.

Host log: `work\run\hybrid-<yyyy-MM-dd>.log` (one line per event, control characters
removed, each line cut to 500 characters). Scan output: `work\out\<target>_<timestamp>\`,
the same place the classic GUI writes to. Characters outside `A-Z a-z 0-9 . _ - space` in
the target name become `_` in the folder name.

## Requirements

- Windows, 64-bit PowerShell (the shipped loader is x64).
- Microsoft Edge WebView2 Runtime (Evergreen). Most Windows 10 and 11 machines have it. If it
  is missing the GUI says so, links to https://developer.microsoft.com/microsoft-edge/webview2/
  and offers to open the classic GUI instead.
- If the TCPK folder came from a downloaded zip, run `Unblock-File` on `GUI-Hybrid\lib\*`
  (recursively) first; Windows PowerShell 5.1 refuses to load blocked assemblies.

## WebView2 SDK (pinned)

The DLLs under `lib\` are from the NuGet package Microsoft.Web.WebView2 **1.0.4370.26**:

- Package page: https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4370.26
- Download: https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4370.26/microsoft.web.webview2.1.0.4370.26.nupkg
- Package SHA512 (base64, matches the nuget.org catalog):
  `6y+vmgBDP/1YeSZiQt9JRSj3w5ffdiL/uu/SwIQ3hSgyvqcnRGunhOvwGGG5WOrDp150G6MP8JjRG8AtW5FZ5w==`,
  size 9829410 bytes.
- `lib\net462\` comes from the package's `lib/net462/` (used by Windows PowerShell 5.1),
  `lib\netcoreapp3.0\` from `lib_manual/netcoreapp3.0/` (used by PowerShell 7; this version has
  no `lib/netcoreapp3.0`), `lib\win-x64\WebView2Loader.dll` from `runtimes/win-x64/native/`.
  The Core DLL is byte-identical in both folders.

SHA256 of each shipped file:

```
0af8f1b807512aae39c2ac1aa4d0cae65cabecb6fd554b8439a5162a0d6eca55  lib/LICENSE-WebView2.txt
43319abb99f77a74cc7e05c987e8e3dc9029bfd95bb2bbb9eef61c4976998313  lib/net462/Microsoft.Web.WebView2.Core.dll
ad7fa76950f997368c17e8cc83cbaa2e75f8f9b4e66ad793ced7db82cb66caec  lib/net462/Microsoft.Web.WebView2.WinForms.dll
43319abb99f77a74cc7e05c987e8e3dc9029bfd95bb2bbb9eef61c4976998313  lib/netcoreapp3.0/Microsoft.Web.WebView2.Core.dll
8419329e63a8f20c3ebd7acb45895779d252c06c47a325eb5d21a00c78441fb5  lib/netcoreapp3.0/Microsoft.Web.WebView2.WinForms.dll
106423785c5b7eba0a8e61d1837f2132e9c828e20ad530f565d981c1df60dd90  lib/NOTICE-WebView2.txt
37996d81f0f3a13e93549f74f722fce25d70b00e93e4a470c34b75d7231bfd1d  lib/win-x64/WebView2Loader.dll
```

Check them with `Get-FileHash -Algorithm SHA256 -LiteralPath <file>`. License terms:
`lib\LICENSE-WebView2.txt` and `lib\NOTICE-WebView2.txt`.

## How it fits together

| File | Role |
|---|---|
| `Start-TcpkHybrid.ps1` | host: startup checks, window, WebView2 set-up, dialogs, timer |
| `HybridBridge.ps1` | message parsing and validation, command allowlist, JSON out (no UI code) |
| `HybridScan.ps1` | worker job, output parser, progress, findings and reports (no UI code) |
| `web\` | the page: plain HTML, CSS and JavaScript, no build step, no framework, no CDN |
| `tests\` | Pester and node tests |

The audit runs in a separate worker process (`Start-Job`), the same way both existing GUIs
run it, not in a runspace inside the GUI process. A runspace cannot be stopped while a check
is inside a long .NET call, and an engine crash would take the GUI down with it. Cancel
kills the worker by the process ID it reports (`Stop-Job` can wait as long as the .NET call
runs), and the next timer tick reports the scan as cancelled.

The host polls the worker from a 250 ms WinForms timer on the UI thread: it reads the newest
progress record (current check), takes the worker output without waiting, turns it into
events and posts them to the page. Pause writes `work\run\hybrid-pause-<PID>.flag`; the audit
holds at the next check boundary while that file exists.

### Bridge commands

The page sends `{ id, cmd, args }` with `window.chrome.webview.postMessage`; the host answers
`{ id, type: "result"|"error", data }` and pushes events `{ id: null, type, data }` (`state`,
`progress`, `finding`, `log`, `slow`, `done`).

| cmd | args | result |
|---|---|---|
| `pickTarget` | `kind`: `folder` or `file` | `{ path }` (null when cancelled) |
| `startScan` | `target`, `profile` (Quick/Standard/Full), `onlineCve` (bool), optional `processName` and `packageName` | `{ run, outDir, total }` |
| `getRunData` | `run`, `section` (recon, sbom, hardening, signing, runtime) | Saved report data, up to 8 MiB per file |
| `pauseScan` | `paused` (bool) | `{ paused }`; a pause is refused once the checks are done |
| `cancelScan` | none | `{ cancelled: true }` |
| `getFindings` | `run` (optional) | `{ run, outDir, complete, findings, recentRuns, reports }` |
| `getFinding` | `index`, `run` (optional) | `{ finding }` |
| `openOutputFolder` | `run` (optional) | `{ opened: true }` |
| `exportReport` | `format`: html/intel/markdown/excel/sarif/json, `run` (optional) | `{ saved }` (null when cancelled) |

`reports` in the `getFindings` result maps each export format to true or false (is the file
in the run folder).

Each entry of `findings` is a summary row: `{ index, severity, confidence, ruleId, title,
file, evidence, category, cvss, origin }`. `index` is the position in `findings.json`;
`evidence` is cut to 4000 characters (the Triage search covers it); `getFinding` returns the
full text.

## Security model

- The page is local files only, served from `GUI-Hybrid\web` through the virtual host
  `https://tcpk.local/`, with other origins denied access to it. A strict CSP forbids inline
  script, inline style and any remote load.
- Navigation and frame navigation outside `https://tcpk.local/` are cancelled; new windows,
  downloads, external URI schemes and permission requests are refused; any other web request
  is answered with 403 by the host. Host objects are off, script dialogs are off, DevTools and
  the context menu are off unless `-Dev`.
- Messages from any other source are dropped. Each message is capped at 65536 characters,
  must be a JSON object with a valid `id`, an allowlisted `cmd` and only known, type-checked
  arguments. Error replies never echo the message back.
- Target paths: no UNC or device paths (anything starting with two slashes or backslashes,
  because touching `\\host\share` sends this machine's credentials to that host), no
  alternate data streams, no wildcard or quote characters, must be a full local path that
  exists. Run names are confined to folders directly inside `work\out`.
- No `Invoke-Expression`, no command line built from page data. Explorer and PowerShell are
  started by absolute path with the arguments as an array.
- The WebView2 loader is pinned with `SetLoaderDllFolderPath` to `lib\win-x64`, so it is
  never found through the DLL search order (the class of bug this tool looks for).
- The browser runs with background networking, component updates, sync, pings, SmartScreen
  and autofill server calls switched off by command-line flags. The WebView2 Runtime's own
  diagnostic data follows the machine's Edge policy and cannot be switched off from here.

The WebView2 profile (cache, local storage) lives in `GUI-Hybrid\.webview2-data\`; deleting
that folder resets it.

## Known limits

- x64 only.
- No AI or LLM options and no exploit options in the preview; use the classic GUI for those.
- WebView2 Runtime diagnostic data: see above.
- The window is not DPI-aware under Windows PowerShell 5.1, so on a scaled display Windows
  may stretch it.
- Loading a very large `findings.json` the first time (enrichment with category and CVSS per
  finding) runs on the UI thread; the window does not respond until it is done (about 7 s per
  1000 findings measured on PowerShell 7) and the result is cached per run. The page waits up
  to 10 minutes for `getFindings` and `getFinding`, 60 s for the other non-dialog commands.
- The audit can only pause at a check boundary. A pause that is still pending when the last
  check ends is withdrawn (the log says so), and Pause is off while the reports are written.
- If the worker was killed on cancel and the job object has not noticed yet when the window
  closes, the host ends its own process instead of waiting for it.

## Tests

```
# Pester (bridge, parser, handlers, a real worker against a fake engine module)
Invoke-Pester -Path GUI-Hybrid\tests\HybridBridge.Tests.ps1
# Page: static checks and the node render test
Invoke-Pester -Path GUI-Hybrid\tests\WebUi.Tests.ps1
```

## Manual test checklist

1. Launch on Windows PowerShell 5.1 (`TCPK-Hybrid.bat`) and on PowerShell 7
   (`TCPK-Hybrid.bat 7`). The window opens, the page loads, no error box.
2. Scan a sample app folder (Quick profile). Progress, current check, slow-file notices,
   streamed findings and the log update while it runs; Triage shows the findings when done.
3. Pause during a scan: the button reads "Pausing..." until the audit reaches a check
   boundary, then the state is paused. Resume continues it. Once the progress shows
   "(reports)", Pause is greyed out.
4. Cancel during a long check: the scan ends as cancelled within a few seconds and no
   `powershell.exe` / `pwsh.exe` worker is left in Task Manager.
5. Missing runtime fallback: on a machine or VM without the WebView2 Runtime, the GUI names
   the runtime, gives the download link and offers the classic GUI; Yes opens it, No exits.
6. The classic GUI still works unchanged: `TCPK.bat`.
7. `TCPK-Hybrid.bat -Dev` gives DevTools on F12 and a context menu; without `-Dev` neither is
   there.
8. Export each report format and open the output folder from the Report view.
9. On Windows, check the five DLLs:
   `Get-ChildItem GUI-Hybrid\lib -Recurse -Filter *.dll | Get-AuthenticodeSignature` shows
   Microsoft Corporation and Valid for each.
10. Start the launcher from a 32-bit shell
    (`%SystemRoot%\SysWOW64\cmd.exe /c TCPK-Hybrid.bat`, and again with `7`): the GUI opens,
    with no "needs 64-bit PowerShell" box.
