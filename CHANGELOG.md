# Changelog

Release history for TCPK. Newest first.

## Unreleased

Removed the agentic web UI (`Start-TcpkAgentic` / `TCPK-Agentic.bat` and the `_WebUi` loopback server). The ReAct agent engine (`Invoke-TcpkAgentAudit` and the triage agent) stays. The classic and hybrid desktop GUIs are unchanged.

Hybrid GUI: the page recovers after a browser crash while the scan keeps running, a pending pause can
be undone, and an unfinished run shows partial counts. Cleaner header, menu, run list and triage table. A new
Outdated tab lists old and deprecated packages. Scans now check up to 1000 NuGet packages for both
(was 30 and 60). The hybrid GUI can AI-verify findings. Target search finds installed apps by app or exe name.
Each window starts empty; saved runs open only when picked.

Labelled secrets are masked in everything sent to an AI model, including decompiled code and MCP replies.

Auto-detect in both GUIs picks the running process, else the main exe, including in subfolders.

CVE matching now finds SQLite in an `e_sqlite3.dll` with no file version, and NuGet advisories
published only on the package's GitHub repository (`-SkipRepoAdvisories` turns that off). A native
library with no readable version is a warning, not a silent skip. The .NET runtime lead lists every
advisory.

CVSS scores only proven findings. The score used to come from the severity badge alone, so an
unverified pattern match badged HIGH printed "8.5 (High)" exactly like a proven bug, and so did
a hit the IL prover had already marked a likely false positive. Now only a finding whose
confidence is a Confirmed tier (Confirmed, Confirmed (IL), (dynamic), (exploit), (OSV), (NVD),
(LLM)) gets a score. Any other finding shows "Not scored" with the reason (unverified lead,
likely false positive, unresolved by triage, not evaluated) and the score it would get if
confirmed. SARIF omits `security-severity` for an unscored result and adds `tcpk-assurance` and
`cvss-if-confirmed`; the Markdown report prints the Not scored line; the GUI dashboard's max-CVSS
tile and CVSS chart leave leads out. Proven findings score as before, except that eight rule
groups now take their real attack position: on-path packet-capture rules, plaintext
`.appinstaller` URIs, dependency confusion and the OAuth state rules score as network; BLE and
Zigbee capture and disabled certificate validation as adjacent; the WebView2 profile credential
store and DevTools as local (both were network). Guard: `CvssLeadUnscored.Tests.ps1`.

Shared DLL-plantability resolver for every DLL-search check. `Test-TcpkPhantomDlls`,
`Test-TcpkPeImports`, `Test-TcpkDllSideload`, `Test-TcpkInstallerPlanting`,
`Test-TcpkPInvokeSurface` and `Test-TcpkPInvokeImportMap` now decide whether an imported name
is plantable through one resolver (`Resolve-TcpkDllPlantability`) instead of each keeping its
own allowlist, API-set regex, KnownDLLs read and System32 probe, so two checks given the same
importer and name return the same verdict. A KnownDLL resolves from System32 ahead of the
application folder, so it is not plantable; a non-KnownDLL system name is not pinned to
System32, and the application folder is searched first.

Fewer false positives:
- Kernel-mode driver imports (`wdfldr.sys`, `usbd.sys`, `wmilib.sys`, `ntoskrnl.exe`) are no
  longer reported as plantable user-mode DLLs. The user-mode search order never applies to a
  kernel image.
- `node.exe` delay imports from a `.node` addon are host-resolved, not phantom.
- Side-by-side CRT / MFC names (`msvcr90.dll`, `msvcp90.dll`, `mfc90u.dll`) that the importer
  declares through an assembly dependency are host-resolved.
- KnownDLLs are not-plantable wherever they were flagged before: `shcore.dll` in
  `Test-TcpkDllSideload`, `kernel32` / `user32` in `installer.searchorder-import`, and the
  KnownDLL set in both P/Invoke checks. `[DllImport("kernel32")]` and `[DllImport("user32")]`
  with no extension are now recognised as KnownDLLs.
- API set contracts (`api-ms-win-*`, `ext-ms-*`, and the broader `api-` / `ext-` prefixes) are
  host-resolved rather than reported as missing modules.
- A P/Invoke carrying `DefaultDllImportSearchPaths(System32)` with no AssemblyDirectory bit is
  not-plantable, because the runtime searches only System32 for it.

New leads (names that were wrongly suppressed before):
- Non-KnownDLL system names (`version.dll`, `dwmapi.dll`, `uxtheme.dll`, `dbghelp.dll`,
  `winhttp.dll`, `userenv.dll` and the like) are not pinned to System32. The application
  folder is searched first, so a copy present in System32 is an application-directory lead now,
  not a suppression.
- Debug-CRT and VC-redistributable names (`vcruntime140d.dll`, `ucrtbased.dll`,
  `msvcp140d.dll`, `msvcp140.dll`) are no longer blanket-allowed. When they ship nowhere they
  are reported.

`interop.pinvoke-unqualified-module` is retired and no longer emitted; the plantable-module
lead now flows through `pinvoke.bare-name`, keyed one per module. TC10 stays covered by
`pinvoke.bare-name` and `interop.pinvoke-unsafe-native`. The rule id is kept in the mapping
tables only. The retired rule was a proven finding (Confirmed IL); `pinvoke.bare-name` is an
Inferred lead, so a bare-name non-system P/Invoke module now counts toward the leads total
rather than the proven total.

Consumers widened so a phantom DLL counts as a hijack primitive whichever check found it. The
attack-graph `prim.hijackname` primitive, checklist TC24, the `New-TcpkProxyDll` exploit-map
entry and the dumpbin verify hint now recognise `dllsearch.phantom-dll` and
`dllsearch.delayload-phantom` alongside `pe-imports.phantom`. The exploit plan lists one
proxy-DLL item per importer, so the same import is not listed twice when both rule ids are
present. Guard: `DllPlantConsumers.Tests.ps1`.

`Test-TcpkInstallerPlanting` severity now follows what the installer runs as. Both of its rules
are HIGH only when the installer's process manifest requests `requireAdministrator` or
`highestAvailable`, and MEDIUM otherwise. Before, a phantom name was always HIGH and Confirmed
while the disclosed `dwmapi.dll`-from-Downloads case, a System32 name, was MEDIUM, although one
file dropped beside the installer satisfies both. Both rules are Inferred now, since the
installer is never run. The DependentLoadFlags 0x800 cap applies to static imports only; a
delay import of the same installer is not capped. New reader: `Get-TcpkPeExecutionLevel`.
Guard: `DllPlantInstaller.Tests.ps1`.

Fix: five checks read PE imports in a shape the reader never returned, so they found nothing.
`Get-TcpkPeFunctionImports` threw on its own ordinal-flag literal and returned nothing for any
PE with an import table, which left `Test-TcpkHollowingApis` unable to tell an imported API
from a string reference (its HIGH rules could not fire). `Test-TcpkVendorDriverAcl`,
`Test-TcpkPacker` (`packer.licensing-drm`), `Get-TcpkDependencyTree` and the agent's native-PE
summary read a `.Module` / `.DllName` property off what is a plain DLL name string. All five
now read the names the reader returns. The function-import reader also keeps the names of
every descriptor that names the same DLL, reads tables that only have FirstThunk, and has a
total work bound. `Get-TcpkDependencyTree` reports API set contracts as `API-SET` instead of
missing and resolves KnownDLLs from the system directory. Expect findings these checks never
produced before. Guard: `PeImportContract.Tests.ps1`.

The shared PE enumerator (`Get-TcpkPeFiles`) now also returns PE images that ship under
another extension: `.ocx`, `.bpl`, `.cpl`, `.scr`, `.drv`, `.ax`, `.xll`, `.acm`, `.com`,
`.ime`, `.vst3`, `.arx`, and ClickOnce `.deploy` files whose inner extension is one of the PE
types (`app.exe.deploy`). Before, only `.exe`, `.dll`, `.sys`, `.node` and `.pyd` were walked,
so the signature, hardening, import, side-load and packer checks never opened an ActiveX
control or a Delphi package. `Test-TcpkDllSideload` had its own narrower list on top of
that and now takes every user-mode image the enumerator returns.

`Test-TcpkHollowingApis` can now see imported APIs, which made its APC rule reachable. That
rule had no Chromium runtime gate while the hollowing and DLL-inject rules did, so a
Chromium binary with the two-API APC pair would have been rated HIGH. It now gets the same
INFO treatment as the other two.

Fix: seven places where a scan silently skipped files or lost its result. Guard:
`ScanBlindSpots.Tests.ps1`.
- Three places decoded bytes with `[Text.Encoding]::Latin1`, a property that exists only from
  .NET 5. On Windows PowerShell 5.1 it is null and the call throws.
  `Test-TcpkChromiumCleartextStores` then skipped every store file. In
  `Test-TcpkMemoryRegions` the statically linked V8 marker was never found, so on Electron
  targets the RWX-region findings were rated HIGH and MEDIUM instead of INFO. The GUI raw
  editor could not load or save. All three now use code page 28591.
- `Test-TcpkMsiCustomActions` threw from its own error handler (wrong parameters to the
  scan-skip recorder) whenever an MSI could not be opened or had no CustomAction table, and
  the audit then discarded all of the check's findings. A single file is opened only when it
  is an `.msi` or a merge module (`.msm`), which is now also read in a folder walk.
- The signature check was given the package, so binaries extracted from an `.msi` or `.zip`
  target never got a signature finding. The extracted tree now gets its own pass.
- The framework-name filter also hid `NLog.config`, `log4net.config`, `Serilog.json` and
  `system.ini` from the secret, entropy and key-literal scans. A file named after a library
  with only a config extension is the vendor's settings file and is scanned.
- The licence-text filter matched any name beginning with license, notice or credits. It now
  needs a document extension (or none), so `LicenseServer.exe.config`, `license.lic` and
  `LicenseManager.dll` are scanned.
- New rule `secrets.db-connection-string-password-first`: a connection string with the
  password before the server, the order Windows writes into `.udl` and `.odc` files. The
  existing rules only matched server first. All three connection-string rules now need a
  separator before `password` / `pwd` and ignore a boolean or numeric value, so
  `SavePassword=True` or `RememberPwd=1` is no longer reported as an embedded password.
- `cert.expired` / `cert.expiring-soon` could not parse the date openssl prints and never
  fired.

Seven LLM provider API-key rules added to the secret scanner (`Test-TcpkSecrets`):
Hugging Face (`hf_`), Groq (`gsk_`), xAI (`xai-`), OpenRouter (`sk-or-v1-`), Replicate
(`r8_`), Perplexity (`pplx-`) and NVIDIA (`nvapi-`). Each rule is anchored to the
provider's distinctive token prefix and the documented body length, so it does not fire
on an env-var name (HF_HOME), a base URL or a placeholder. Providers whose keys have no
distinctive shape (Mistral, Cohere, bare Azure OpenAI, DeepSeek) are deliberately not
added: a prefixless rule would be a false-positive generator. Each rule has a loss-free
prefilter and a SecretPrefilter regression case.

`aiserver.bind-all-interfaces` (HIGH), `aiserver.local-server` (MEDIUM). Test-TcpkAiInferenceServer
reports a local LLM inference server that the target ships (an engine server binary such as
ollama.exe or llama-server.exe, or script and compiled code that registers model API routes)
and how it is bound. Only a setting counts as a bind: the engine's host variable or host flag
in a launcher or configuration file, structured code next to that engine's server binary, or
the listen call of the code that registers the routes. The same text inside a string literal,
a locale file or a help screen is shown and never rated. One finding per scan root, not one
per file; engine libraries and a client of a separately installed server are INFO only.
Electron and Tauri products are read from their script and configuration files.

`aiserver.unauth-reachable`, `aiserver.origin-unchecked`, `aiserver.ollama-probllama-version`.
Confirm-TcpkAiInferenceServer is the gated live probe for the above. It sends read-only GET
requests with no credential, follows no redirect and uses no proxy. A model API counts as
unauthenticated only when a JSON model list comes back and no probed route asks for a
credential. Reachability from a web page is observed with a foreign Origin and a foreign Host
header, not assumed. The CVE-2024-37032 finding needs proven Ollama identity and a version
below 0.1.34; the exploit is not run. In a sweep of the default ports a listener is reported
at its severity only when its owning image is under -Path, so the operator's own Ollama is
not attributed to the target.

`mcp.inline-download-exec` (HIGH), `mcp.secret-in-config`, `mcp.unpinned-package`,
`mcp.user-writable-launch`, `mcp.broad-filesystem-scope`, `mcp.cleartext-endpoint`.
Test-TcpkMcpHostConfig audits the MCP host config files a target ships or a project commits.
The documented Windows wrapper (cmd /c npx ...) is unwrapped and is not a finding by itself;
shell characters are only read inside a script string. Comments, trailing commas and keys
that differ only by case are handled so a config cannot hide from the parser on Windows
PowerShell 5.1. Evidence is default deny: of a command line only the program, option names,
paths, package references and URLs reduced to host and path are printed, and a script string
is replaced by its length. An example file or a config inside a bundled dependency is
inventoried and not rated as live.

`appcontainer.loopback-exempt` (MEDIUM). A packaged app registering a loopback exemption
(CheckNetIsolation LoopbackExempt, or NetworkIsolationSetAppContainerConfig) turns off the
network isolation that stops a sandboxed app reaching 127.0.0.1. The nine Project Zero
AppContainer bugs are Windows enforcement bugs, not vendor bugs; this flags the vendor
removing the boundary itself, usually a developer shortcut left in a shipping build. Static
scan of shipped scripts and binaries. The capability-declaration side was already covered by
msix.capability.*, which grades enterpriseAuthentication, runFullTrust and the rest.

`attackgraph.privileged-writable-image` (CRITICAL). A process running as SYSTEM whose image
sits inside a user-writable directory: replace the binary, run as SYSTEM. This is the sound
half of the arbitrary-file-write class. It is a RELATIONAL join, not a presence recipe: the
link is proven by path containment, so a SYSTEM service plus an unrelated writable ProgramData
folder (co-presence, no containment) does not fire. The privileged finding now carries its
image path in Subject so the graph can test it.

`callsites.creates-filesystem-link` (MEDIUM, CWE-59). The app creating a symlink, hard link or
reparse point is a redirection primitive; a privileged component creating one under a
user-writable path is local privilege escalation. The twelve Project Zero symlink/reparse CVEs
are Windows-kernel bugs, not vendor bugs, so this flags only the vendor-owned half (the API
the app calls), not an absence of reparse guards.

Two fixes. `network-at-rest` was referenced by the gRPC reflection rule but defined in no
archetype map, so it fell back to the local attack flavor and scored a network finding with
AV:Local. Added to the flavor map as network.

`Test-TcpkSecrets` scanned any `.dmp` in the target tree, attributing another product's crash
dump to the audit target and reading an unbounded file. Dumps are now skipped on a directory
walk; the deliberate single-file scan from `Test-TcpkMemoryDump` still runs.

**GLM (Zhipu AI) added as an LLM provider.**

OpenAI-compatible surface, so it uses the existing `openai` dialect and the GUI's Test AI
button can load the live model list like the others. `cloud=$true`, which is not optional: it
is a hosted endpoint, decompiled IL leaves the machine, and the confidentiality gate has to
apply. The gate is generic (`if ($preset.cloud)`), so nothing extra was wired for it.

The preset carries the international endpoint. The mainland-China endpoint differs, and
`llm-config.json`'s `baseUrl` already overrides the preset, so that is a config change rather
than a second provider entry.

Adding a provider means touching three files, and one of them is always the one you forget.
There is now a test that walks the provider table and asserts every entry appears in BOTH the
WinForms dropdown and the agentic workbench dropdown, plus one that every provider has a
dialect, a baseUrl and a default model.

**Eleven MSIX cmdlets, and none of them opened the VFS folder.**

A Desktop Bridge package can ship a `VFS` directory whose subfolders name the system
locations it overlays. At run time a kernel filter rewrites paths, so a file the application
opens at `C:\Windows\System32\foo.dll` is served from the package instead. It is the most
target-shaped artifact in the whole packaging format: static, vendor-chosen, vendor-fixable.
TCPK had twenty-four `msix.*` rules and never looked at it.

`msix.vfs-redirection` reports which locations are overlaid and how much executable content
sits under each. `msix.vfs-system-code` (MEDIUM, local-privesc) is raised separately when
executable files sit under a mapping covering a Windows system tree, because that is the part
a loader consumes.

Severity distinguishes what is ordinary from what is not: overlaying ProgramFiles or AppData
is the normal shape for a converted Win32 application and grades LOW; overlaying System32,
Windows or Fonts grades MEDIUM. A VFS folder name outside the documented set is treated as
system-tier rather than ignored, since that set has grown over time and an unfamiliar name is
more interesting, not less.

The point for a reviewer is that a path which looks trusted in the application's source is not
necessarily read from where it appears. Paired with the existing install-tree ACL findings, a
redirection over a system path plus a user-writable install directory means a standard user
can place content at what the application treats as a system location. Presence of a VFS
folder is not by itself a defect and the description says so.

Context: this is the vendor-side residue of CVE-2018-0877. The VFS reparse bug itself was
Microsoft's and is fixed; the declaration is the vendor's and still tells a reviewer which
system paths this application does not actually read from disk.

**Three rules recovered from the bucket a keyword classifier had thrown away.**

The Project Zero Windows logic bugs were grouped into nine classes by matching keywords
against titles. Fifty-one landed in "other logic", the largest single bucket, and reading it
properly found four entries that were vendor-actionable and buried. Three became rules; the
fourth did not survive, which is the useful part.

`callsites.dotnet-dcom-client` (HIGH, net-rce). A .NET DCOM client is forced to deserialize a
BinaryFormatter stream chosen by the SERVER, because creating the RCW queries `IManagedObject`.
The application never names BinaryFormatter, so the existing `deser.*` token rules cannot see
it. The direction is what makes it worth having: the risk is to the CLIENT, so a management
tool that queries other machines is compromised by the machines it queries, usually while
holding wider credentials than they do. The documented fix is the CIM classes, and a test
asserts those stay silent.

`callsites.signedxml-xxe` (HIGH, untrusted-parse). `SignedXml.CheckSignature` reparses the
data it is verifying with `DtdProcessing.Parse` and a non-null resolver, so verification is an
XXE sink that runs BEFORE the signature is known to be good.

`callsites.typelib-moniker-fallback` (MEDIUM, local-privesc). `LoadTypeLib` does not fail when
the path cannot be parsed; it falls back to moniker binding, so a Running Object Table entry
returns somebody else's `ITypeLib` in place of the file on disk.

NOT built: the fourth candidate, `ROTFLAGS_ALLOWANYCLIENT`. It looked like the cheapest rule
on the list until the report was read, at which point the finder's own note said "it's pretty
much all by design". The bug is that ANY process can register a global ROT entry, which is
Windows behaviour and not a vendor's to fix. The vendor-side residue is the victim of that
trick, which is what `typelib-moniker-fallback` covers.

**Runtime actions left nothing behind.**

Every Runtime / Intercept / Creds button rendered into a textbox and stopped there. The pane
scrolls, it is not searchable, and it dies with the window, so the output of a live check was
gone the moment you moved on. Each action now also appends a plain-text transcript.

Location follows the engagement: `actions\` inside the audit's own output folder, beside
`poc\`. If no audit has run there is nowhere to put it, so a standalone
`work\out\actions_<stamp>\` is created once per session and reused; run an audit later and
subsequent actions follow it into the new folder.

One file per action, appended. An analyst looks for "the Env Secrets output", not "the Env
Secrets output from 14:03:11". Titles are cut at the first colon and the first parameter, so
`Test-TcpkProcessToken -ProcessName msedge` and the same check against another process share
one file and the process name sits in the per-run header where it belongs. Without that cut
every target would spawn its own file.

The transcript is deliberately fuller than the pane, which was the actual complaint. The pane
prints six fields. A `TcpkFinding` carries 22, and the ones it dropped -- Description, Cvss,
Attack, Standards, AdjustmentLog, Affected -- are exactly what turns a line into a report. All
populated fields are written. A run that errored records the error, and a run that returned
nothing is still recorded, because "checked, found nothing" and "never ran" are different
answers.

Writing is best-effort and never throws: a failed write is reported in the pane and the action
carries on.

**`process.dacl-injectable` graded the rights but not the boundary.**

A weak process DACL is only an escalation if the target sits above the principal being
granted the rights. Everything in `$TcpkLowPrivSids` runs at Medium, so injecting into
another Medium process is code execution in a context the caller already has, not a
privilege gain. The check emitted HIGH either way and passed the question to the reader in
its own Description: "If this process is elevated/SYSTEM, an unprivileged local user can
escalate by injecting into it." That was the one thing it was in a position to measure.

It measures it now. `Get-TcpkProcessIntegrityRid` already existed in `_TokenInfo.ps1` and was
only consumed by `Test-TcpkProcessToken`, so this is wiring, not new capability. High or
System rates HIGH, Medium rates MEDIUM, Low or Untrusted rates LOW, and an integrity level
that cannot be read stays HIGH because an unmeasured boundary must not read as an absent one.
The measured level appears in the title and the evidence, and the description states which of
the three cases applies rather than listing all of them.

**One thing deliberately NOT built, recorded in the code rather than left as an oversight.**

The Project Zero arbitrary-file-write class (five posts between 2015 and 2025) is "a
privileged writer meets a destination a standard user controls". Both halves already exist
as attack-graph primitives, `prim.priv` and `prim.loaddir`, and adding
`@('prim.priv', 'prim.loaddir')` to the `goal.system` recipes is a one-line change.

It is not added. The recipe engine takes the FIRST finding per category, so `prim.priv` can
match a finding about one process while `prim.loaddir` matches a directory that process never
loads from. The pair would raise CRITICAL "local privilege escalation to SYSTEM" on any target
that has a service and a writable ProgramData folder, whether or not they are connected. The
honest version needs the writable directory to be on that process's own load path, which is
exactly what `prim.hijackname` supplies in the existing three-part recipe. The reasoning is
now a comment at the recipe list so the next person sees a decision rather than a gap.

**Managed COM servers are no longer a documented blind spot.**

`regasm` registers `mscoree.dll` as the in-process server and puts the real .NET assembly in
versioned subkeys. `mscoree.dll` always exists, so the dangling-registration rule could never
fire on one and a managed server with a missing or plantable assembly was invisible. The
`CodeBase` value is now followed and graded exactly like a native server:
`comhijack.managed-assembly-plantable` (HIGH), same scope gate, same plant-grant test.

`CodeBase` is a URL, so only `file://` local paths are graded. An `http` or UNC CodeBase is
not a local planting primitive and goes to the census, as does a server resolved purely from
the GAC, which has no CodeBase and therefore nothing to plant.

Severity matches the native case because the planting primitive is identical. The description
says what is not evaluated: the CLR applies its own binding policy and strong-name checks,
and this does not model them.

**Five copies of "who counts as low privilege", and the shared one was the narrowest.**

`$script:TcpkLowPrivSids` is consumed by seven cmdlets through `Get-TcpkSddlLowPrivGrants`.
Four other files carried their own literal: `Test-TcpkProcessDacl`, `Test-TcpkPersistenceLoadPoints`,
`Test-TcpkUninstallStringHijack`, `Test-TcpkVendorDriverAcl` and `Test-TcpkPwshProfileAcl`.
They did not agree. The four local lists carried `S-1-5-32-547` (Power Users) and the shared
one did not, so every consumer of the shared list was blind to a Power Users write grant.
That is the cost of a duplicate: the copy that drifts is the one still being used.

There is now one list, a superset, and a test that fails if a second literal appears.

It also gains `S-1-15-2-1` (ALL APPLICATION PACKAGES) and `S-1-15-2-2` (ALL RESTRICTED
APPLICATION PACKAGES). TCPK audits MSIX targets, so for a packaged application the principal
on the other side of the boundary IS the AppContainer, and a directory any sandboxed package
could write previously read as clean. Every rights map consuming this list is write-only, so
the read grants Windows hands ALL APPLICATION PACKAGES across the filesystem do not match; a
write grant does. Per-package SIDs are deliberately excluded, since they identify one package
rather than "any sandboxed code".

`Test-TcpkNamedPipeDacl` grades by display name rather than SID, so its identity regex was
extended separately.

**TCPK was recommending the weakness.**

The `named-pipe-server` advice told the analyst to "Check: GetNamedPipeClientProcessId +
VerifyProcess". Resolving a caller to a process ID is not identity: a PID is reusable, it can
be recycled onto a different process between the lookup and the decision, and a caller can
arrange for the PID the server sees to belong to a binary the caller did not write. Any check
that maps that PID to an image path, publisher or Authenticode signature is spoofable. The
advice is corrected and now points at the token instead.

New rule `callsites.pipe-client-pid-auth` (HIGH) flags the pattern:
`GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`, `GetNamedPipeClientSessionId`.
This is the commonest authorisation shape in thick-client helper services, where a privileged
service exposes a pipe, resolves the client PID, confirms the image is the vendor's own signed
GUI and trusts the request. The description says plainly that a PID feeding only a log line is
not a finding, and that the fix is to authorise on the impersonated token.

**The DCOM permission check was backwards, and graded half the surface.**

`Test-TcpkComPrivilegeEscalation` asked only whether `LaunchPermission` was ABSENT. An AppID
that set one and opened it to Everyone produced no finding at all, while the safer case of
leaving it unset did. `AccessPermission` was read from the registry and then never looked at,
so calls into an already-running privileged instance were never graded. Both halves are fixed:
each descriptor is now reported when absent and when explicitly permissive.

New rules: `com.appid.launch-perm-weak` (HIGH), `com.appid.access-perm-weak` (HIGH),
`com.appid.no-access-perm` (MEDIUM), `com.appid.perm-unparsed` (INFO/Skipped, so an
unreadable descriptor is never reported as clean). An explicit permissive descriptor outranks
an absent one because it is a deliberate setting rather than an inherited default.

These descriptors are binary self-relative security descriptors, not SDDL text, so they
cannot go through `Get-TcpkSddlLowPrivGrants`. `Get-TcpkComSdLowPrivAces` is new in
`_ObjSecurity.ps1` and is now shared with `Test-TcpkComMachineDefaults`, which had the only
copy of that trustee test. One implementation on purpose: two copies drift, and the half that
drifts stops finding what it exists to find. Trustees match by SDDL alias and by raw SID,
because `GetSddlForm` emits an alias for well-known accounts and a raw SID for everything
else, and an alias-only matcher misses the rest.

`com.appid.*` also had no CVSS archetype and no ATT&CK technique, so a DCOM privilege
escalation scored with a generic hardening vector. Now `local-privesc` and T1559.001.

Scope is unchanged and inherited: candidate CLSIDs are already filtered by identity terms and
`Test-TcpkPathUnderTarget`, so this grades servers the target registers, not the machine.

**The legacy Windows script engines were a blind spot: seven WebView2 cmdlets, and nothing
for the engines WebView2 replaced.**

A thick client that embeds MSHTML, hosts Active Scripting, or runs MSXML XSLT inherits a
surface most operators believe is switched off. The VBScript execution policy that disables
VBScript for the Internet Zone never covered MSXML stylesheets (CVE-2018-8619) and did not
cover MSHTML on every path (CVE-2019-0768). Those are Microsoft's bugs and not a vendor's to
fix, but EMBEDDING the engine is the vendor's decision, which is what puts it in scope.

Three new `callsite_patterns` in `secrets.json`, so they run through the existing
`Test-TcpkCallsites` engine with no new cmdlet and no new wiring:
`callsites.legacy-html-control` (MEDIUM), `callsites.legacy-script-engine-host` (MEDIUM) and
`callsites.msxml-xslt-transform` (HIGH).

The pattern choice is the whole design. msxml6 is how Windows applications parse XML, so a
rule that fired on the parser would put a finding on nearly every target and mean nothing.
These key on XSLT-specific symbols and on the two properties that re-enable the dangerous
behaviour: `AllowXsltScript` restores `msxsl:script`, and `AllowDocumentFunction` restores
`document()`. Both default to off in MSXML6, so an application carrying them has turned a
protection off deliberately. `LegacyScriptHost.Tests.ps1` asserts plain MSXML parsing and a
WebView2 host both stay silent, and that the native rule does not claim the managed
`XslCompiledTransform` call that `callsites.xslt-injection` already owns.

`Test-TcpkCallsites` also stops describing itself as a .NET-only scan. It reads raw string
views, so its patterns match native COM interface names too, which is how a native MSHTML
host gets matched at all.

**Secret rules ran ungated everywhere except the static scanner, and the Runtime tab paid for
it.**

47 of the 49 rules in `secrets.json` carry a literal prefix or a `prefilter` needle set that
is mandatory for the pattern to mean anything. `particle-io-access-token` is `[0-9a-f]{40}` at
HIGH, gated on `api.particle.io`. Both gates were built inline inside `Test-TcpkSecrets`, so
only that one check had them. Eight other cmdlets pulled the rules from
`Get-TcpkSecretRegexRules` and ran all 49 regexes raw: the live-memory scan, the clipboard
scan, the environment-block scan, the window-title scan, the Java bundle scan and the asar /
PyInstaller / single-file extractors. Four of those sit on the GUI's Runtime tab.

Against a process heap that unanchored hex rule matches every SHA-1, every certificate
thumbprint and every hex blob in the address space, and reports each one HIGH. Measured on a
synthetic heap holding 400 SHA-1 hashes, that single rule produced 401 of 486 total hits. With
the gates applied, output drops 83% and every planted real secret is still found, including
the Particle token when it appears next to its own URL.

There was a second bug underneath. `Get-TcpkData` caches the rule objects, and two builders
mutated the same objects behind an "if the property is absent" guard, so whichever check ran
first in a session decided the behaviour of every check after it. They disagreed about three
things: the 5-second match timeout that `Test-TcpkSecrets` documents as MANDATORY and this one
did not set, the `Multiline` flag, and the gates. A live-memory scan running first silently
removed the static scanner's only protection against a rule that backtracks forever.

There is now one builder, in `Private\_MemRead.ps1`, and one gate predicate,
`Test-TcpkSecretRuleApplies`. `Test-TcpkSecrets` calls both rather than rolling its own.
`SecretRuleGating.Tests.ps1` fails if a second builder appears, if the timeout is dropped, or
if any consumer of the rule set does not call the gate, including one added later.

**COM: a registration whose server binary is missing is now a finding.**

`Test-TcpkComHijack` already read `InprocServer32`/`LocalServer32` and already checked whether
the server image was user-writable, but the whole ACL block sat behind `Test-Path` on that
image. A registration pointing at a file that is not there fell straight through and emitted
nothing, which is the stronger of the two primitives: there is no incumbent to displace and no
registry write to make, because the entry doing the work is the vendor's own, already in HKLM
and already trusted by every process that asks for the class.

New rules. `comhijack.server-missing-plantable` (HIGH) fires when the image is absent and the
path it names is one a low-privilege principal can create. `comhijack.server-missing` (INFO)
records the case where that question could not be answered because the ACL was unreadable,
rather than letting it pass as clean.

Which right counts depends on what is missing. If the leaf directory exists the primitive is
FILE_ADD_FILE; if it does not, it is FILE_ADD_SUBDIRECTORY on the nearest existing ancestor,
because creating that directory makes the attacker its owner.
`Test-TcpkRegistryLoadPoints` excludes FILE_ADD_SUBDIRECTORY on purpose and is right to: there
the image exists and has to be replaced, and every drive root grants that bit to
`BUILTIN\Users`. Neither argument reaches the branch that uses it here, and there is a test
pinning the distinction so it does not get "fixed" later.

`Get-TcpkPlantGrants` and `Resolve-TcpkComServerImage` are new in `Private\_ObjSecurity.ps1`.
The codebase had nine local writability helpers and not one could answer "can a non-admin
create this path", because all of them bail when the path is absent. The resolver exists
because the old single-regex strip cut an unquoted value at the first ` -`, turning a real
path into a missing one.

Scope. Two gates, not one. The candidate CLSIDs are only those appearing in the target's own
binaries and config files, so this is not a machine-wide registry sweep. But that is a
textual GUID match, and the registration it finds can name a path anywhere on the machine,
so a dangling entry is only a FINDING when that path is under the audited tree. Everything
else is counted in `comhijack.server-missing-census`. Without the second gate a leftover
registration from an unrelated product becomes a HIGH about this application, which is the
scan-host defect rather than a detection. The published CrossDevice case lands in the census
for a third-party target, and that is the correct outcome.

The gate is structural on purpose. `Invoke-TcpkAttributionFilter` cannot do this job:
aggregation runs first (`Invoke-TcpkAudit.ps1:898` before `:939`), groups on
`RuleId|Severity|Confidence`, and the clone in `Resolve-TcpkFindings` does not carry
`AttributionBasis` or `Subject` forward, so a basis set at the emit site is erased the moment
two of these findings merge.

Severity splits by server kind. `InprocServer32` loads the planted image into the activating
process and stays HIGH; `LocalServer32` makes COM launch it as the activating user, which is
materially weaker, so it is MEDIUM.

Reported severity is the planting primitive, not a proven privilege escalation: a planted
image runs in whatever process activates the class, and nothing here establishes that a
higher-privileged one does.

## v2.11.0

**Console and finding output rewritten, three evidence defects fixed, and the secret-recovery
module finally connected to the audit that shipped it.**

Terminal output. Each check used to print up to four lines for one fact: the human result
line, a tab-separated copy of it, a "start" line, and a heartbeat that fired on the first file
of every check reading "0s, item 1". Both GUI hosts discard the tab-separated copy on sight
and the Logs tab is built from `run.jsonl` on disk, so those lines only ever reached the
operator's terminal. Dropping the forced `InformationAction` leaves the record in the stream
for `6>&1` and takes it off the console; WARN and ERROR keep a readable line, because for a
long tail of swallowed failures `Write-TcpkLog` is the only terminal surface there is.
`Reset-TcpkHeartbeat` now baselines its clock instead of clearing it, so a heartbeat means a
genuine stall. The per-check line carries a severity tally and a real duration.

Findings. A `[TcpkFinding]` has 22 properties and a healthy one fills about half, so
`Format-List` printed ten blank rows on a perfectly good finding. A format file loaded through
`Update-FormatData` shows only populated fields; `Format-List *` still shows all 22.
`Show-TcpkFinding` renders the same thing coloured by severity. Colour is `Write-Host`, not
ANSI: 5.1 never enables virtual terminal processing on the console host, so the same escape
sequence that is red in Windows Terminal is literal text in conhost.

Evidence. `Test-TcpkUpdateFlow` built its Evidence by joining the rule's candidate keyword
list, making the string byte-identical for every target ever scanned and asserting that all
eight keywords were observed when one may have matched. `Test-TcpkRpcChannels` and
`Test-TcpkGrpcSurface` had the same shape against an OR guard. All three now report what
actually matched. This had reached the committed sample reports.

Provenance. `TcpkFrameworkPrefixes` is the sole filter at 84 call sites and had 29 entries,
none of them EntityFramework, so a third-party assembly's crypto, deserialization and
P/Invoke surface was attributed to the vendor. 32 entries added, seven candidates rejected
and the reasons recorded in the file, because a missing prefix produces noise while an
over-broad one produces silence at all 84 sites.

SQL injection. The source rule required the command object and the concatenation on the same
line, so it caught only the inline form. Measured against an application with five injection
sinks it reported one; the four it missed, including the DELETE, used the ordinary two-line
shape. One level of reaching definition now tracks the variable from assignment to sink.

Secret recovery. `Invoke-TcpkSecretRecovery` shipped, four files referenced it in their
documentation, and nothing ever called it. `exploit-map.json` carried an entry that consumes
`exploit.secret-recovered` and none that produces it, so the chain was broken at its source.
On an application shipping an AES key, an IV and the ciphertext in one config file, the audit
reported three separate findings and never performed the one-step recovery. It is now run
before the verify layer, and it is the only route to a CRITICAL on a target of that shape,
because `Resolve-TcpkImpact` refuses CRITICAL without a measured impact fact.

Fixed: a failed check never advanced the desktop progress bar, because the pattern expected
`FAILED (` and the emitter writes `FAILED after 3s  (`; Quick-profile skips were not counted
either; 51 rules across `callsites.`, `deser.`, `xxe.` and `webview2.` shared one branch whose
guidance was written for the TLS case, so a SQL injection finding advised checking certificate
validation; an aborted run left no `run.jsonl` at all.

Added: `Show-TcpkFinding`, `Test-TcpkCredentialLiterals`, `Test-TcpkComOrphanedClsid`, and
guard tests for the console contract, the provenance filter and finding explanations.

Known issue: on a test scan, four of seven HIGH findings described the scan host rather than
the target, including the operator's own credential store. Scoping fix is not in this release.

## v2.10.0

**11 new detectors, crash minimizer, sink neutralizer analysis.**

Managed metadata: `Test-TcpkUnsafeIl` reads unsafe IL opcodes and CLR CorFlags from the
shipping assembly, covering what `Test-TcpkNativeInterop` cannot because its C#-source
needles (`stackalloc`, `Marshal.Copy`) do not survive compilation.
`Test-TcpkPInvokeImportMap` reads the real native import surface from ImplMap, which a
PE-import scan never sees because the CLR resolves a `[DllImport]` lazily.
`Test-TcpkDeserBinder` answers whether a formatter sink has a `SerializationBinder` at all,
which is what decides exploitability. `Test-TcpkComInterop` reads client-side COM
consumption. `Test-TcpkAssemblyBindingTrust` covers `<codeBase>` to remote/UNC,
`loadFromRemoteSources`, legacy CAS policy and probing-path escape.

Live memory: `Invoke-TcpkManagedCarve` carves a managed assembly out of private memory and
proves it by parsing it, closing the fileless `Assembly.Load(byte[])` case that disk-based
decompilers cannot reach. `Save-TcpkMemoryRegion` turns a flagged address into an artifact.
`Test-TcpkMemoryRegions` gains an entropy pass: machine code sits near 6 bits/byte and
packed content near 8, a discriminator the JIT-module check cannot provide.

Fuzzing: `Invoke-TcpkCrashMinimize` delta-debugs a crash to a minimal trigger while holding
the exit code constant, after first checking the crash reproduces at all. A crash that does
not replay is now reported as such instead of being carried forward as confirmed.

Sink neutralizer analysis: `Get-TcpkIlNeutralizer` answers whether a guard stands between a
tainted source and a command sink. Only `ProcessStartInfo.ArgumentList` and an anchored
regex that branches around the sink count as neutralization; deny-lists, unanchored
patterns and URL encoders are recorded without demoting, because a wrong neutralized
verdict caps a real injection at INFO.

Also: `Test-TcpkLogConfigPosture`, `Test-TcpkSqliteWalResidue`, `Test-TcpkCertBundle`,
`Test-TcpkElectronUpdaterFeed`, `Test-TcpkPythonCallsites`, `Test-TcpkMsixIntegrity`,
`Test-TcpkComMachineDefaults`, `Test-TcpkMailslotDacl`.

**Fixes.** Preconditions defaulted `SevCap` to HIGH, so a CRITICAL candidate with every
precondition established was silently capped to HIGH; the existing test asserting otherwise
was failing. Crash findings hardcoded CWE-787 (out-of-bounds write) on every fault
including divide-by-zero and near-NULL reads, now reduced to CWE-20. `Invoke-TcpkInputFuzz`
knew 3 of 8 fault codes, so heap corruption and stack overflow were recorded as clean
exits. `Test-TcpkDeserialization` now gates on the BSJB marker (46 fewer false positives on
a real tree), `Test-TcpkPdbPathLeak` aggregates by directory (was 771 findings on one
target), and `Test-TcpkPeMitigations` only requires CFG where the toolchain can emit it.

**Docs.** Cmdlet counts in README, REQUIREMENTS and CHECKS.md were stale in four places
(280 / 260 / 235-of-260 / 245-of-280) and are now 316 with 219 detectors. The checklist
claim read "53 of 55 automated"; the file measures 31 AUTO, 23 PARTIAL, 1 GAP.

**Test-TcpkNugetConfigCreds (A62) - shipped nuget.config credential leak.** New Discovery
cmdlet that parses every `nuget.config` in the install tree and fires three rules.
`supply.nuget.cleartext-password` CRITICAL when a `<packageSourceCredentials>` block
carries `<add key="ClearTextPassword" value="..."/>` — anyone with the installer holds a
live credential to a private NuGet feed, cannot be rotated without breaking every install.
`supply.nuget.dpapi-password` HIGH when the DPAPI-encrypted `Password` variant is
shipped — only reversible on the origin machine + user context, but any tester with
execution in that context does the unprotect and gets the plaintext. `supply.nuget.private-feed`
LOW inventory rule for every `<packageSources>` entry pointing outside `api.nuget.org`
(scope information about the supply chain). Placeholder values (`${env:X}`, `changeme`,
`YOUR_PASSWORD`) are skipped.

**Test-TcpkJsSourceMap (A61) - shipped JavaScript source-map exposure.** New Discovery
cmdlet with three rules. `js.sourcemap.shipped` MEDIUM when a `.js.map` sibling ships
next to a shipped `.js` (DevTools reconstructs original TS/JSX including comments,
private class names and inline endpoints). `js.sourcemap.comment-inline` MEDIUM when a
shipped `.js` has a `//# sourceMappingURL=` comment. `js.sourcemap.datauri` HIGH when the
sourceMappingURL is `data:application/json;base64,...` (pre-bundle source embedded
verbatim; the exposure is inescapable). Skips known third-party paths (node_modules
sub-trees for react / @babel / @types / typescript / electron, site-packages/,
resources/electron/, vendor/) so first-party signal is not drowned in vendor noise. For
`.js` above 2 MB the sourceMappingURL scan tails the last 64 KB (that comment is the
last thing every bundler emits).

**crypto.iv-equals-key - Test-TcpkCryptoMisuse extension.** Two regex-driven flavours
that fire HIGH Confirmed when the same identifier (`.Key = key; .IV = key`) or the same
byte-array literal (`.Key = new byte[]{1..16}; .IV = new byte[]{1..16}`) is assigned to
both the Key and IV of a symmetric cipher within a 512-char window in the source text.
Under AES-GCM this is nonce reuse and the catastrophic failure mode - the authentication
key is recoverable from two ciphertexts encrypted under the same (Key, IV). Under CBC it
collapses to a deterministic-encryption oracle. The IL prover in Get-TcpkCryptoVerdicts
remains authoritative for compiled binaries.

**Test-TcpkDotenvSecrets (A60) - shipped .env file secret-name scanner.** New Discovery
cmdlet that parses shipped `.env` / `.env.local` / `.env.production` as `KEY=VALUE` and
flags credentials by KEY NAME (closes the low-entropy blind spot Test-TcpkEntropySecrets
leaves open). `cfg.dotenv-secret-name` HIGH per line whose key matches a curated pattern
(`*_PASSWORD`, `*_SECRET`, `*_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `STRIPE_SECRET_KEY`,
`JWT_SECRET`, `GITHUB_TOKEN`, `SMTP_PASSWORD`, `MQTT_PASSWORD`, ...) with a non-placeholder
value. `cfg.dotenv-secret-url-embedded` CRITICAL when a value is a URL that carries
`user:pass@` in the authority. `cfg.dotenv-shipped-in-release` LOW inventory for every
`.env` under the tree, downgraded to note for `.env.example` / `.env.sample` /
`.env.template`. Values masked in evidence.

**Test-TcpkHostNameResolution (C21) - LLMNR / NBT-NS host posture + shipped bare-hostname
config surface.** New OsIntegration cmdlet. `host.llmnr-enabled` MEDIUM reads
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast` and fires when it
is not `0` (default Windows). `host.nbtns-enabled` MEDIUM walks every interface under
`HKLM\...\NetBT\Parameters\Interfaces` and fires when any `NetbiosOptions` is not `2`.
`host.mdns-enabled` LOW checks `Dnscache\Parameters\EnableMDNS` (Win10 2004+).
`cfg.bare-hostname-endpoint` MEDIUM per shipped config that names a backend by bare
hostname via URI (`mqtt://broker`) or key form (`"Host": "db01"`); skips localhost,
loopback aliases, numeric IPs and any FQDN. Combined the host + config rules describe
the classical thick-client-on-hostile-LAN NTLM-capture chain.

**fuses.node-options-env-enabled - Test-TcpkElectronFuses extension.** New HIGH rule that
emits when Fuse[2] `EnableNodeOptionsEnvironmentVariable` is on. The signed Electron app
will read `NODE_OPTIONS` from the environment on the next launch, so any local code
running as the user sets `NODE_OPTIONS=--require ./x.js` and gets arbitrary JavaScript
under the signed app identity - no need to spawn the binary with special args. Combined
with a user-writable install directory (Squirrel's default `%LOCALAPPDATA%` layout) this
is a straightforward LPE / persistence primitive. Previous coverage flagged fuses 0, 1,
3, 4 only; the fuse table description at the top of the cmdlet is updated to list [2].

**Test-TcpkMsixAppInstallerFile (B10) - `.appinstaller` XML parser.** New Manifest cmdlet
that parses shipped `.appinstaller` XML files (distinct from B05 Test-TcpkMsixAppInstaller
which only reads the `uap5:Extension` pointer inside AppxManifest.xml). Emits 6 rules
including `msix.appinstaller.plaintext-uri` HIGH per plaintext URI, `msix.appinstaller.hotpath-uri`
HIGH for HotPath / HotSource / SharedContentPath / RepairPackage / OptionalPackage /
ContentGroupMap (live-file patch into the installed dir under the signed package identity),
`msix.appinstaller.force-update-any-version` HIGH (downgrade attack), `msix.appinstaller.silent-update`
MEDIUM (no user prompt on launch update), `msix.appinstaller.dependency-cross-domain` MEDIUM
(third-party dependency host), `msix.appinstaller.self-uri-mismatch` MEDIUM (root Uri host
differs from MainPackage host).

**packer.licensing-drm - Test-TcpkPacker extension.** New MEDIUM rule that fires when the
PE links against a commercial licensing / DRM runtime: Wibu Systems CodeMeter
(`WibuCm32/64.dll`, `WibuCmLIF.dll`, `WibuCmPKCS11.dll`), Thales Sentinel LDK
(`hasp_windows*.dll`, `hasp_net_windows.dll`, `haspds_windows*.dll`,
`sntl_adminapi_*.dll`), SafeNet legacy HASP HL (`hasp4_32/64.dll`, `aksclt32/64.dll`,
`aksfridge.dll`), Flexera / Revenera FlexNet Publisher (`lmgr9/11.dll`, `flexnet.dll`)
and SoftwareShield SmartLicense (`ssuiwzd.dll`). These wrappers dominate real enterprise
thick clients (industrial machine control, engineering seats, medical devices,
node-locked SDKs) but the current RE-scene packer map (Themida / VMProtect / UPX etc.)
misses them because their section names drift across product versions; import-DLL basename
is the stable fingerprint. Marks the PE `PackedOpaque` so downstream string / callsite
/ entropy checks are graded UNRELIABLE rather than clean.

**Test-TcpkPdbPathLeak (A59) - PE debug-directory PDB path leakage.** New Discovery cmdlet
that scans every shipped PE for the CodeView RSDS marker (`52 53 44 53`), skips the fixed
20-byte GUID + Age header, and reads the null-terminated ASCII PdbPath. Present in every
unstripped MSVC / clang release even when the .pdb file is not shipped, so this closes the
gap that Test-TcpkDevArtifacts leaves open. Rules: `pe.debug.pdb-path-userprofile` MEDIUM
when the path lives under `C:\Users\<name>\` (developer account leak),
`pe.debug.pdb-path-unc` MEDIUM when it is a UNC path (build-server hostname leak),
`pe.debug.pdb-path-repo` LOW when it names a `\src\` / `\repo\` / `\projects\` segment,
and `pe.debug.pdb-path-leak` LOW otherwise. Scan capped at 32 MB per PE (RSDS lives in
.rdata, first few MB of any real binary) so a 300 MB installer does not page.

**pipe-dacl.null - Test-TcpkNamedPipeDacl extension.** New HIGH rule that fires when a
pipe's SDDL contains `D:NO_ACCESS_CONTROL` — the pipe was created with
`lpSecurityAttributes=NULL` (or with a security descriptor whose DACL is not present).
Windows treats that as "grant everything to everyone", so any process on the box can
connect, write, and modify the ACL of the IPC endpoint. Distinct from the existing
`pipe-dacl.weak` rule: this one names the primitive (NULL DACL) rather than an explicit
ACE. Historically dominant thick-client-service LPE shape (KB4014981-class).

**creds.securestring-reversible - Test-TcpkSecureStringUsage extension.** The Memory cmdlet
now scans every shipped .ps1/.psm1 for three reversible-SecureString shapes:
`ConvertTo-SecureString "<literal>" -AsPlainText -Force` (SecureString wrapped around a
hardcoded plaintext credential), `ConvertFrom-SecureString -Key @(<literal bytes>)`
(serialised ciphertext with the exact literal key needed to reverse it in the same file),
and `ConvertTo-SecureString "<b64>" -Key @(<literal bytes>)` (encrypted blob plus its
literal key in one statement). Emits HIGH Confirmed. Variable-arg forms (`$key`,
`$plaintext`, `Read-Host -AsSecureString`) are skipped so false positives stay at zero;
the trade-off is documented in the cmdlet's DESCRIPTION.

**Test-TcpkPwshProfileAcl (C20) - PowerShell profile auto-load ACL check.** New OsIntegration
cmdlet that inspects the six canonical PowerShell profile paths (5.1 x64, 5.1 x86 SysWOW64,
7.x AllUsers, plus the CurrentUser 5.1 and 7.x paths under `%USERPROFILE%\Documents`) and
flags any of them whose DACL — or, if the file does not exist yet, the containing directory —
grants a non-admin principal (Users / Authenticated Users / Everyone / INTERACTIVE) a right
that permits code injection. Emits `loadpoint.pwsh-profile.file-writable` (HIGH),
`loadpoint.pwsh-profile.dir-writable` (HIGH), and `loadpoint.pwsh-profile.hijack-source`
(MEDIUM) for existing profiles that dot-source or Import-Module a path that lives in a
user-writable folder or that does not exist. ATT&CK T1546.013.

**Test-TcpkMqttSurface (A57) - MQTT client surface, static.** New Discovery cmdlet covering
MQTTnet, uPLibrary.Networking.M2Mqtt, System.Net.Mqtt (archived Xamarin), paho.mqtt (Python),
Eclipse Paho C (native), and esp-mqtt (companion firmware). Emits 13 rules including
`mqtt.hardcoded-credentials` (CRITICAL, `WithCredentials("user","pass")` literal pair),
`mqtt.cleartext-uri` (HIGH, `mqtt://` or `tcp://host:1883`), `mqtt.tls-explicit-disable`
(HIGH, `UseTls=false`), `mqtt.mqttnet-tls-absent` (HIGH, `WithTcpServer` present with no
`WithTls` / `MqttClientTlsOptions` reference), `mqtt.paho-python-tls-absent` (HIGH,
`.connect()` without `.tls_set()` in the same .py), `mqtt.tls-verify-off` (HIGH,
`WithAllowUntrustedCertificates(true)` / `WithIgnoreCertificateChainErrors(true)` /
`tls_insecure_set(True)`), `mqtt.static-clientid` (HIGH, `WithClientId("literal")` with no
Guid/uuid/random neighbour, session-hijack primitive on the broker), `mqtt.root-wildcard-subscribe`
(HIGH for root `#`/`+`, MEDIUM for scoped wildcards), `mqtt.esp-transport-tcp` (HIGH,
esp-mqtt `MQTT_TRANSPORT_OVER_TCP` with no `OVER_SSL` sibling), `mqtt.paho-c-nontls-build`
(HIGH, `paho-mqtt3c.dll` present without the `paho-mqtt3cs.dll` TLS sibling), and
`mqtt.systemnetmqtt-unmaintained` (MEDIUM, archived Xamarin client). Every rule gated on
a per-file MQTT-library anchor to keep noise off unrelated files.

**Test-TcpkProvisioningPoP (A58) - IoT provisioning PoP, static.** New Discovery cmdlet
that surfaces shipped commissioning secrets across the six provisioning stacks a Windows
companion app talks to: ESP-IDF Wi-Fi provisioning (`prov.esp.security0` HIGH,
`prov.esp.pop-hardcoded` HIGH, `prov.esp.default-pop-sentinel` HIGH for `abcd1234`,
`prov.esp.security2-creds-hardcoded` HIGH), AWS IoT Fleet Provisioning (a `claim.crt` +
`claim.key` pair alongside a `$aws/certificates/create` topic anchor is
`prov.aws.claim-cert-shipped` HIGH), Azure DPS symmetric-key attestation
(`prov.azure.dps-symkey-hardcoded` HIGH, `SecurityProviderSymmetricKey` + a 32/64-byte
base64 literal), Matter/CHIP (`prov.matter.passcode-hardcoded` HIGH,
`prov.matter.sample-pin` HIGH for CHIP SDK 20202021 / 12345678, `prov.matter.qr-shipped`
MEDIUM), Zigbee (`prov.zigbee.default-tclk` CRITICAL for `ZigBeeAlliance09`,
`prov.zigbee.install-code-hardcoded` HIGH), and BLE SMP Just-Works fallback
(`prov.ble.just-works-fallback` MEDIUM). Every rule gated on a per-file family anchor
except `prov.aws.claim-cert-shipped` which is directory-scoped.

**Test-TcpkBlePairing (A56) - BLE pairing model, static.** New Discovery cmdlet that extends
A50 Test-TcpkDeviceComm from "the app speaks BLE" to "here is the pairing ceremony it does
and here is why it is weak". Reports 12 conditions across the WinRT stack (`DevicePairingProtectionLevel.None`,
`Encryption` without `EncryptionAndAuthentication`, `PairAsync` with no protection literal,
`ConfirmOnly`-only DevicePairingKinds, auto-accept via zero-arg `Accept()`, hardcoded 4/6-digit
passkey near call site, 32-hex-character LTK/IRK near key-material anchor), 32feet.NET
(hardcoded PIN near BluetoothSecurity, `Confirm=true` with no address check), Qt
(`pairingConfirmation(true)`), native Win32 Bluetooth (`BLUETOOTH_MITM_PROTECTION_NOT_REQUIRED`),
and firmware SDK markers (Nordic `.lesc=0`/`.mitm=0`, TI `GAPBOND_SECURE_CONNECTION_NONE`,
Silabs BGAPI `noinputnooutput`). Gated on a BLE anchor in the same file so unrelated
`DevicePairingProtectionLevel` usage (Wi-Fi Direct, Miracast, USB pickers) cannot fire. All
findings Inferred except the shape gate itself; a live BT-HCI capture or Frida hook promotes
each to Confirmed.

**Test-TcpkVendorDriverAcl (C19) - vendor kernel driver attack surface.** New OsIntegration
cmdlet that combines what C14 (Test-TcpkKernelDrivers), C05 (Test-TcpkInstallDirAcl) and C18
(Test-TcpkServiceBinaryAcl) look at separately, so a .sys that is a real kernel PE AND sitting
on a user-writable file/folder AND registered as a Type 1/2 service becomes a single visible
LPE primitive. Every rule is gated on `driver.kernel-pe-confirmed` (MZ/PE + IMAGE_SUBSYSTEM_NATIVE
+ at least one import from ntoskrnl / hal / wdfldr / storport / netio / ndis / fltmgr / ksecdd)
so a .sys extension alone cannot fire it. Rules include `driver.sys-file-dacl-writable`,
`driver.sys-folder-dacl-writable`, `driver.service-regkey-dacl-writable`,
`driver.imagepath-outside-system32`, `driver.inf-registers-kernel-service`,
`driver.inf-missing-catalog`, `driver.installer-disables-dse` (bcdedit /set testsigning on in
a shipped script), `driver.vendor-known-package` (Silabs / WCH / FTDI / ST / Segger / Nordic /
Microchip / Razer / ASUS / Gigabyte / MSI dictionary), and `driver.jungo-windriver-shipped`
(windrvr6.sys - BYOVD staple).

**Test-TcpkFirmwareManifest (A55) - static firmware-manifest parser.** New Discovery cmdlet that
reads JSON firmware manifests (files carrying both a version-like and a URL-like field) and reports
five conditions the vendor updater would trust the manifest for: `firmware.manifest.plaintext-url`
(HIGH, http:// artifact URL, MITM substitution), `firmware.manifest.no-signature` (HIGH, no
signature field of any recognised alias), `firmware.manifest.hash-only` (MEDIUM, integrity without
authenticity), `firmware.manifest.weak-hash` (HIGH, MD5/SHA1/CRC32/xxhash), `firmware.manifest.no-rollback-guard`
(LOW, no minVersion/previousVersion). The shape gate (version-like AND url-like) keeps unrelated
JSON out of the report. Static complement to `Invoke-TcpkFirmwarePlantProbe` (K25).

**Attribution debt paid: `cef.js-bridge-registered` and `firmware.image-shipped` downgraded from
Confirmed to Inferred.** Both rules emitted `Confirmed` on evidence that was pattern-based, not
proof-based:

- `cef.js-bridge-registered` fires when the literal string `RegisterJsObject` or
  `JavascriptObjectRepository` appears in a PE. That proves the assembly references the type;
  it does not prove the call is reached. Confidence is now Inferred. Promotion to Confirmed
  requires an IL call-graph trace (`Invoke-TcpkDecompile` or the AI-verify layer).
- `firmware.image-shipped` fires when a file with a firmware extension has the right magic
  bytes. That proves the file exists in that shape; it does not prove the vendor updater loads
  it, or that it is flashed without a signature check. Confidence is now Inferred.
  `Invoke-TcpkFirmwarePlantProbe` (K25) promotes to Confirmed (dynamic) when the read is
  observed.
- `firmware.image-writable` STAYS Confirmed because both facts it rests on (file exists,
  DACL grants non-admin write) are directly observed here. Description tightened so the
  boundary between what is proven (writable primitive) and what is inference (unsigned flash
  outcome) is on the page.

Attribution ladder discipline: `Confirmed` is reserved for facts the rule directly observes,
not for downstream framing the description implies. Two Pester tests updated to pin the new
labels.

**Test-TcpkUserRules (A54) - user-authored check format, phase 1.**

Anyone can now add a detection without touching PowerShell. Drop a JSON rule into
`TCPK/Data/rules/` (or pass `-ExtraPath` a directory of engagement-specific rules) and
TCPK runs it alongside the built-in checks. The full schema and worked examples live in
`docs/EXTENDING.md`. `README.md` gains a top-level `## Extending` section pointing at it.

Phase 1 supports one check type: `file-regex`, which is glob + regex over file contents.
That shape covers roughly the same ground as `secrets.json`: hardcoded credentials in
resources, dangerous config values, embedded URLs. Future phases will add registry,
PE-import and .NET IL call-site check types under the same schema.

Sandboxed by construction. A rule can match. A rule cannot execute anything, load a
DLL, spawn a process or reach the network. That property is enforced by the loader
refusing every field it does not recognise, so an accidental (or malicious) `"run":
"powershell.exe"` line fails at load time rather than being silently ignored. Malformed
rules surface as Skipped `rules.malformed` findings; a duplicate rule id is refused
with a Skipped finding naming the duplicate.

JSON, not YAML. PowerShell 5.1 has `ConvertFrom-Json` built in; YAML would need
vendoring YamlDotNet, which is a non-system DLL inside a tool that flags non-system
DLLs.

`Read-TcpkUserRule`, `Get-TcpkUserRules` and `Convert-TcpkGlobToRegex` are the three
private helpers, in `TCPK/Private/_UserRules.ps1`. 17 Pester cases in
`UserRules.Tests.ps1` cover schema refusals (unknown field, unknown severity, bad
regex, duplicate id, malformed JSON), glob semantics (`**` any depth, `*` single
segment, `\` normalised to `/`), and end-to-end matching against synthetic files.

**Manifest: FunctionsToExport is an explicit list of 279 names, ProjectUri filled in.**
Was @('*') + empty. Under Install-Module (or any consumer that reads the psd1 without
loading the module) a cmdlet not listed here is effectively invisible. New Pester test
`ManifestExports.Tests.ps1` diffs the list against `TCPK/Public/**/*.ps1` on every run and
fails loudly with which cmdlet is missing or extra. Description bumped to reflect the true
cmdlet count.

**.github/SECURITY.md + issue templates.** The `.github/` folder had only `ci.yml`, so
anyone hitting a bug on Windows had nowhere to file it. Adds:
- SECURITY.md with the coordinated-disclosure route (private security advisory or email)
  and a specific in-scope vs out-of-scope list, so ordinary "TCPK found a bug in an app"
  reports do not clog the security channel
- ISSUE_TEMPLATE/bug_report.yml as a form asking for TCPK version, PowerShell version,
  Windows edition, target type (MSIX / MSI / folder / .exe), the cmdlet involved, and
  optional runtime.log paste. Authorization checkbox is required
- ISSUE_TEMPLATE/feature_request.yml for detector or cmdlet proposals with bucket picker
- config.yml turning off blank issues and routing security reports to the private advisory

**Mono.Cecil now ships inside the module** at `TCPK/lib/Cecil/`, not in a repo-root sibling.
`Install-Module` packages the `TCPK/` folder only, so the old sibling at
`tools/ILSpy/Mono.Cecil.dll` disappeared under any published install and every IL-based
verdict silently degraded to `null`. Moved the four DLLs (Cecil, Rocks, Pdb, Mdb) into
the module. Resolver in `_Decompile.ps1` now checks the in-module path FIRST, keeps the
legacy sibling as a fallback, and the two ILSpy install paths after that.

Silent degradation ended: `Initialize-TcpkCecil` failure now emits
`Add-TcpkScanSkip -Kind CecilMissing` once per audit. Test-TcpkScanCoverage reports it as
MEDIUM `scan.incomplete-coverage` with a title that names the missing capability
("IL prover was NOT LOADED"), so the report cannot be mistaken for a clean managed target.

NOTICE, REQUIREMENTS, docs/INSTALL, docs/index.html and the GUI Decompiler status line all
point at the new path. Old sibling reference kept in the resolver and one test to protect
existing checkouts.

**Invoke-TcpkFirmwarePlantProbe (K25).** Dynamic sibling to Test-TcpkFirmwareImages (A49).
Backs up a shipped firmware image, optionally appends 4 sentinel bytes ('TCPK') so any
signature check fails, launches the vendor updater, and observes via the shared ETW
kernel-file trace whether the updater's process tree reads the file at flash time.
Restores from backup in the finally block before returning, verified byte-for-byte
against the pre-tamper hash.

Three gates layered so no single missed check can touch the file:
- Enable-TcpkExploit -Acknowledge (session)
- -ConfirmActive (per-invocation)
- -AllowDevicePresent (required only in AppendMarker mode; operator assertion that no
  real device is connected which could accept a tampered image if the updater ignores
  the marker)

Verdicts:
- firmware.plant.read-confirmed        HIGH Confirmed (dynamic), read observed
- firmware.plant.tampered-read         CRITICAL Confirmed (dynamic), AppendMarker + read
- firmware.plant.not-read              INFO, no read in the window
- firmware.plant.no-admin / .no-image / .no-updater / .etw-start-failed / .launch-failed / .exception  Skipped

Six Pester cases pin the safety gates and confirm the firmware file stays byte-identical
when a gate rejects the call. The observation half needs Windows admin and a live
updater, so it stays out of CI.

**Fix the BOM-migration regex that ate the previous line at 8 sites.** The migration in
`d391aa6` used a regex with `[\s\S]{0,50}?` in the value capture. That allowed the match
to cross a newline, so at 8 sites the rewriter consumed the assignment line before each
`ConvertTo-Json` pipeline and produced two garbled lines like `Save-TcpkJson -Value $path
= Join-Path $Dir 'coverage.json'` and `$obj -Path $path -Depth 6`. The audit died with
parse errors on the first affected file loaded (`_Coverage.ps1`, `_Llm.ps1`, `_Osv.ps1`,
`Invoke-TcpkAudit.ps1`, `Save-TcpkFileSnapshot.ps1`, `Save-TcpkRegistrySnapshot.ps1`).
The brace balance checker did not catch it because the braces still balanced.

Every corrupted site restored to a proper `Save-TcpkJson -Value $x -Path $p -Depth n`
call on its own line.

**Fix a bad regex in the pre-flight guard that aborted the whole audit on any Windows
target.** The guard used `-match '(?i)\Program Files\WindowsApps\'`. .NET regex parses
`\P` as an invalid Unicode-property escape and throws on compile, before the check loop
ran. The user saw "audit complete -- 0 findings" and no findings.json, which read as
"target was empty" but was actually the audit dying at line 218. Switched to `-like` (no
regex, backslashes are literal) and wrapped the whole pre-flight in try/catch, so any
future mistake here degrades to "assume readable, run everything" instead of taking the
audit down.

**Version rolled back to 2.7.1 to match the last actual release.** The manifest ran ahead
of the last tag ever since it was bumped to 2.9.0 without a release cut. The banner said
2.9.0 while the Latest release on GitHub said 2.7.1. The rule going forward is the one
already written down: never bump ModuleVersion without a tag in the same commit.

**Audit refuses an unreadable target instead of reporting 0 findings.** A real run against
C:\Program Files\WindowsApps\ConfigurePro_* printed "audit complete -- 0 findings" and
produced no findings.json, because the WindowsApps ACL grants read only to TrustedInstaller
and SYSTEM; an elevated Administrator still gets Access Denied on the recursive walk. New
HIGH scan.target-unreadable finding fires when Get-ChildItem returns zero files, with a
specific WindowsApps message. Guarded by TargetReadable.Tests.ps1.

**Test-TcpkUpdateChannel (A53).** Firmware-updater desktop apps ship the same three
under-tested surfaces every time: a release-channel selector (release/beta/dev/nightly),
an update endpoint held in a config file, and a locally persisted "current version" the
client uses in its comparison. Test-TcpkUpdateFlow (F02) already covers signature
verification. This one covers the config-side attack surface. Five rules:

- update.channel-selectable        MEDIUM when the config file is user-writable, INFO otherwise
- update.endpoint-in-writable-config  HIGH when a discovered update URL sits in a Users-writable file
- update.endpoint-plaintext        HIGH for any http:// update URL in config
- update.endpoint-in-config        MEDIUM when neither of the above but a URL is present
- update.state-in-writable-path    MEDIUM when the client persists its own "current version"
- update.device-fanout             INFO scope only, when the binaries reference connected-device
                                    updates alongside app updates

**Test-TcpkCefSharp (A52).** CefSharp is the .NET Chromium embedding used across
industrial and engineering software, and its JavaScript-to-native bridge is the same
class as Android's addJavascriptInterface. Detects four things: RegisterJsObject /
JavascriptObjectRepository (HIGH Confirmed), CefSettings.RemoteDebuggingPort (HIGH),
WebSecurityDisabled and --disable-web-security (HIGH), and file-scheme cross-access
(MEDIUM). Also emits a scope-only INFO when the assembly embeds CefSharp but nothing
higher fires. Text-based; first-party CefSharp assemblies are skipped by name.

**Cheap correctness pass.**

Every findings.json, sbom.cdx.json, report.sarif and coverage.json shipped so far started
EF BB BF. Set-Content -Encoding UTF8 emits utf-8-BOM on PowerShell 5.1, and Node's JSON.parse
plus Python's strict json.load both reject it. No test suite ever caught it because every
internal reader uses ConvertFrom-Json, which strips the BOM. A shared Save-TcpkJson helper in
_JsonOut.ps1 now routes every writer through IO.File.WriteAllText with UTF8Encoding(false),
and the shipped DVTA sample artifacts were stripped in place.

Also fixed:

- SARIF informationUri, which was 'https://github.com/' as a placeholder, now points at the
  Pages site.
- Tool version was hardcoded as '2.7.1' in the SARIF exporter, the SBOM exporter, the intel
  dashboard and the agentic launcher, all of which drifted from the actual ModuleVersion.
  Get-TcpkModuleVersion resolves it at runtime.
- exploit-map.json routed on strongname\.absent; the emitted RuleId is strongname.unsigned.
  Dead route until now.
- TC18's checklist rule was the empty string, so it was pinned to MANUAL-ONLY regardless of
  any error probe. Now matches ^(error|log\.stack-trace)\., coverage moved from GAP to PARTIAL.
- TC02/TC03/TC08/TC23/TC25 widened to catch the exploit RuleIds the tool actually emits:
  tamper, expiry, logout, authmatrix, fixation, exploit.stored-credential, com.auto-elevates,
  flagflip. Before, 71 of 94 exploit RuleIds reached no checklist row.

Two suites cover both halves: ExploitToChecklist.Tests.ps1 pins the widened regexes and
IoTCompanion.Tests.ps1 already has a BOM assertion via the writer.

---

**Phase 1 IoT companion coverage.** Four new detectors and eight new credential rules,
targeting the seam TCPK is uniquely placed to see: Windows desktop apps that provision,
configure and update a physical connected device.

- **Test-TcpkFirmwareImages** (A49). Reports device firmware shipped inside the install
  tree: UF2, DFU suffix, ELF, Intel HEX, Motorola SREC, raw .bin and ZIP flash bundles.
  Reads header magic where a single value settles the format so a .bin with the wrong
  content is not miscalled. Escalates to HIGH when the resting DACL grants write to a
  non-admin group.
- **Test-TcpkDeviceComm** (A50). Enumerates the device-communication channels a binary
  references: serial (System.IO.Ports and native SetupComm), USB HID, WinUSB, libusb,
  BLE central role, classic Bluetooth SPP, and DeviceIoControl to a vendor driver. Reads
  .NET IL and native PE imports. Inferred; a runtime trace closes it.
- **Test-TcpkDiscoveryProtocols** (A51). mDNS/Bonjour, SSDP/UPnP, WS-Discovery, ONVIF,
  LLMNR/NetBIOS, and generic UDP broadcast usage in the client. Names the surface a LAN
  tester can respond to.
- **Test-TcpkShippedTooling** (D09). Signed vendor programming CLIs bundled next to the
  GUI: esptool, espefuse, ST-LINK_CLI, JLink, OpenOCD, dfu-util, avrdude, nrfjprog and
  more. Fuse and secure-boot writers grade HIGH because they are permanent operations.
- **secrets.json** gains eight IoT / cloud credential rules: AWS IoT and ATS endpoints,
  Azure IoT Hub connection strings and SAS tokens, GCP IoT registries, MQTT URLs with
  embedded credentials, Particle.io tokens, and Espressif provisioning PoP strings.

All four cmdlets run inside `Invoke-TcpkAudit` next to the existing static detectors.
Eight Pester cases in `IoTCompanion.Tests.ps1` use synthetic firmware and fake vendor
binaries, so they run without Windows.


**Invoke-TcpkParamTamper (K24)** and the response body it needed.

`New-TcpkHttpSnapshot` returned Status, Len, Hash, a 256-char BodyHead, Redirect,
ServerDate and ElapsedMs, so everything downstream decided by hash equality and
status code. That cannot answer verbose-error disclosure, session fixation or
parameter tampering. It now also returns `BodyText`, `BodyBytes` and `Headers`,
with `-MaxBodyBytes` and `-RetainSensitive`. Additive; both existing callers are
untouched.

The tamper probe sends three requests per parameter: baseline, tampered, and a
bogus control no correct server should accept. The control is what makes the
verdict defensible. Without it an endpoint that returns 200 to anything reads as
"tampering accepted" on every parameter it has, so that case reports NOT
CONCLUSIVE instead. Classes covered are price, quantity, boolean entitlement
flags, role and page limit, across query parameters, JSON body leaves and form
fields. Path segments, cookies and headers are excluded on purpose: a tampered
cookie is indistinguishable from a broken session.


ProcMon-equivalent rework. The three ETW checks were one piece of code copied three
times, and the duplication was the defect: a rule fixed in one was silently not fixed
in the other two.

**New cmdlets (260 -> 261)**

- **Invoke-TcpkActivityTrace** (E24) -- one ETW capture window, analysed three ways.
  Starts a single logman session carrying both the kernel file and kernel registry
  providers, then runs the DLL-probe, file-write and registry-write analysers over the
  same capture. `-Include` / `-Exclude` regex filters, `-IncludeChildren`, `-KeepEtl`,
  and `-Check` to pick analysers. Emits an `activity-trace.window` scope line stating
  the event count, the PIDs covered and any provider that failed to attach.

**Fixed**

- **The audit made you exercise the app three times.** `Test-TcpkDllSearchTrace`,
  `Test-TcpkRegistryWrites` and `Test-TcpkFileActivity` each opened their own 30 second
  session and ran in sequence. The first two subscribe to the SAME provider, so a DLL
  probe and the write that followed it came from different windows and could never be
  correlated. The audit now runs one window.
- **Child process activity was discarded.** Every check filtered on the exact target
  PID, so a thick client that spawns a helper, updater or renderer had all of that
  child's file and registry activity dropped. `-IncludeChildren` covers the process
  tree, and the audit passes it. The limit is stated rather than hidden: a child that
  both starts and exits inside the window is still missed.
- **The capture was deleted even when parsing failed.** That is the one case where the
  operator wants the .etl, since re-recording costs another full exercise cycle. It is
  now retained on a parse failure regardless of `-KeepEtl`, and its path is named in the
  finding.
- **No way to narrow or silence.** Filters were hardcoded regexes. `-Include` and
  `-Exclude` apply on top of each check's own rules. Exclude beats Include, and an
  invalid pattern keeps the event rather than manufacturing a clean result.
- Evidence now names the PID that actually raised the event, which may be a child,
  rather than always naming the target.

**Internal**

- New `_Etw.ps1` (capture: session, process tree, one-pass ETL parse, operator filter)
  and `_EtwRules.ps1` (the three analysers as pure functions over parsed records).
  Rule ids, severities, CWEs and finding text are carried over unchanged.
- The three cmdlets are now thin wrappers over that engine, 298 lines lighter.
- **These checks now have a test suite, and could not have had one before.** Capture and
  analysis were the same function, so testing meant admin rights, a live ETW session and
  a 30 second sleep. 23 cases in `EtwActivity.Tests.ps1` feed synthetic records instead.

## v2.9.0

Proof and honesty release. Two themes. Three new active probes prove a server-side
control is missing rather than inferring it, and a run of "clean-looking" views
turned out to be hiding how much they had dropped.

**New cmdlets (254 -> 260)**

- **Invoke-TcpkAuthMatrix** (K19) -- vertical authorization matrix. Replays one
  captured request once per role with only the credential swapped. The first role is
  the baseline and must be accepted, otherwise the capture is stale and every
  comparison below it is a false pass, so the run stops and says so.
- **Invoke-TcpkExpiryProbe** (K22) -- proves a server honours a token past the expiry
  it issued. Both times come from the server: the deadline is the signed `exp`, the
  current time is the response `Date` header. No local clock is consulted, which
  removes "your clock was wrong" as a rebuttal. Does not wait out the window.
- **Invoke-TcpkLogoutProbe** (K23) -- replays an authenticated request after the app's
  own logout succeeds. The verdict depends on `-SessionModel`, because a stateless JWT
  surviving logout is a documented trade-off while a server-side session surviving it
  is a defect. A JWT with no usable `exp` that also survives is HIGH regardless: nothing
  expires it and nothing revokes it.
- **Test-TcpkEmbeddedBlobs** (A48) -- finds formats embedded at arbitrary offsets (PE,
  SQLite, archive, private key). Structural validation is the whole check: the shipped
  Mono.Cecil.dll alone contains four bare `MZ` sequences, so a match-only scan reports
  three phantom executables in TCPK's own tools directory. Rejected candidates are
  counted and surfaced.
- **Invoke-TcpkJavaDecompile** -- real Java decompilation via CFR, the counterpart to
  Invoke-TcpkDecompile. CFR and a JRE are resolved, never redistributed. "Not installed"
  and "installed but produced nothing" are separate warnings.
- **Get-TcpkFileStructure** -- applies a byte pattern (a flat table of name/offset/size/
  type) and returns a header as decoded fields. Deliberately not a pattern language.
  Ships patterns for SQLite, ZIP local header, PE DOS header and WAV, each verified
  against a real file. `-BaseOffset` parses a structure located by Test-TcpkEmbeddedBlobs.

**Fixed: views that hid how much they dropped**

- Dashboard "Top findings" capped at 14 rows and never said so, so 14-of-14 and
  14-of-212 rendered identically. The heading now carries the count.
- The Hex entropy strip read only the first 10 MB while its caller had sized blocks to
  span the whole file, so on any target over 10 MB the colours described one range and
  the click handler jumped to another. Streaming removed the cap; peak memory dropped
  from 10 MB to one block.
- Pcap Conversations hid the real column header and hand-drew a substitute that could
  not scroll. With 1200px of columns, scrolling right desynchronised every heading from
  its data permanently.
- Hex search offered ascii and hex only. Windows stores string literals as UTF-16LE, so
  searching a binary for a string it demonstrably contains returned nothing. Kinds are
  now auto (the default, both encodings), ascii, utf16le, hex, regex. The agentic UI
  carried a second copy of the same matcher and had the identical defect.
- The Dashboard gained a readiness verdict: complete / degraded / unreliable. The case
  it exists for is a packed binary, where every check runs, the coverage totals read
  100%, and the report is short and tidy because the scanners could see nothing.

**Fixed: MCP security**

- `tcpk_audit` executed an attacker-supplied MSI's custom actions. Expand-TcpkTarget
  routes `.msi` to `msiexec /a`, an administrative install runs the package's own code,
  and this handler removed both CLI safeguards by hardcoding `Acknowledge` and piping
  through `*>$null`. Now requires `runInstaller=true`, decided by asking Get-Item for
  the extension exactly as the dispatcher does.
- `outDir` refused for UNC and device paths on every tool (opening `\host\share`
  performs SMB session setup and leaks Net-NTLMv2 before the file-exists check returns),
  and confined to the tool folder for the two tools that create things.
- One boolean parser replaces four. `[bool]` on the string "false" is `$true` in
  PowerShell; that was handled correctly once for `authorized` and then not reused.
- `processName` rejects wildcards, which would attach live-process checks to unrelated
  processes.

**Fixed: Copilot never connected**

The GUI enabled the cloud consent with `if ($needsKey)`. needsKey asks whether the
operator types a credential; cloud asks whether the target's code leaves the machine.
Every other cloud provider answers yes to both, so the conflation was invisible until
copilot, which needs no key but is cloud. The gate never got set, the backend resolver
threw before opening a socket, and the proxy log stayed empty. Test-TcpkLlm reported
the reason on the warning stream, which the GUI does not display, so every failure
looked like a bare "Reachable=False"; it now returns the reason and reads the HTTP
response body, where a SAML SSO refusal actually names itself.

**Hex tab**

Data inspector gained GUID, FILETIME and int64 BE. New modes: Byte Pattern and Byte
Map (one pixel per byte, blocks averaged rather than sampled because aliasing invents
structure that is not there). Diff gained a whole-file summary and Prev/Next
navigation, with a size mismatch reported as a length delta rather than counted as
thousands of differing bytes.

**Surfaces**

MCP gained tcpk_byte_search, tcpk_embedded_blobs, tcpk_file_structure and
tcpk_file_diff. The agentic UI gained /api/agent/structure, /embedded and /filediff.
Byte Map is deliberately not exposed to MCP: it is a picture and a model cannot use one.

**Other**

Log-file tampering ACLs (`log.tamperable-file`, `log.tamperable-directory`). The eight
new active-probe findings mapped to TASVS by exact rule id, not prefix, because the
other 17 rules those cmdlets emit are refusals and clean results that must stay
untagged. DVTA credited. Nine new test suites.

## v2.8.0

Coverage and honesty release. The theme is that a check which cannot run must say
so, rather than returning nothing and looking like a clean result.

**New cmdlets (250 -> 254)**

- **Test-TcpkJavaSigning** -- unsigned JARs (severity raised when the containing
  directory is writable), mixed-signature archives where content entries are covered
  by no `.SF` or `MANIFEST.MF` entry, and MD5/SHA1 digests. Structural reading only;
  no signature is cryptographically verified and every finding says so.
- **Expand-TcpkPyInstaller** -- carves the PyInstaller CArchive and cx_Freeze /
  py2exe `library.zip`, so a Python thick client's code surface is readable. Recovers
  `.pyc`; it does not decompile it. Refuses entries that resolve outside the output
  directory.
- **Test-TcpkGoRustDeps** -- recovers Go build-info modules and Rust crate versions
  from statically linked binaries and feeds them to the existing OSV matching, so Go
  and Rust targets get supply-chain coverage for the first time.
- **Test-TcpkQtSurface** -- QSettings credential storage (value masked), the QProcess
  single-string API family reported as surface rather than proven injection, bundled
  Qt WebEngine, QML dynamic construction, and a `.rcc` inventory.

**Coverage honesty**

`Test-TcpkScanCoverage` now also reports four conditions where every check ran to
completion and the results still are not evidence: a **packed** binary (the text rules
read the stub), a **single-file bundle above the extractor ceiling** (its assemblies
were never carved), a **non-managed target** (the IL provers had nothing to parse), and
a **failed CVE lookup** (TCPK ships no offline CVE data, so the dependency surface was
not tested). The first three and the CVE case raise the finding to MEDIUM and rewrite
the title to say UNRELIABLE, INCOMPLETE or NOT TESTED.

**Everything TCPK creates now lives inside the tool folder**

Reports, extractions, captures, memory dumps and traces moved from `%TEMP%` and from
CWD into `work\` under the tool folder (`out`, `extract`, `capture`, `dump`, `trace`,
`vulndb`, `run`). Windows does not clear `%TEMP%` on reboot, so engagement data used to
outlive the engagement and survive deleting TCPK. There is deliberately no fallback to a
temp or profile path; `Set-TcpkWorkRoot` is the explicit override. `work/` is gitignored.

**Fixes**

- `Invoke-TcpkOnFileText -Utf8Only` built its view list in a way PowerShell unrolled on
  assignment, so every caller received a one-character string. Nothing errored and the
  checks simply matched nothing. This had silently disabled cert-validation bypass, IPC
  handler-to-sink correlation, contextBridge analysis, deep-link surface and zip-slip
  detection on Electron targets. Restores 26 detection tests and the benchmark's
  `recall = 1.0` assertion.
- `Test-TcpkMemoryDump` and `Invoke-TcpkDecompile` built their bundled-tool path with
  `'..\..\'` from the module root, which resolved to a sibling of the tool folder, so a
  bundled `procdump.exe` or `ilspycmd.exe` could never be found.
- `Test-TcpkMemoryDump` deleted an operator-supplied `-DumpPath` it had not created.
- The JIT allowlist in `Test-TcpkMemoryRegions` listed `vulkan-1.dll` and
  `d3dcompiler_47.dll`, which ship in System32. Any Vulkan or D3D app tripped the JIT
  gate and had a genuine RWX finding downgraded from HIGH to INFO.
- The GUI called Pester's `InModuleScope`, undefined on a machine without Pester, so
  AI-verify threw on a stock Windows box. It resolved `tshark` by PATH only, and
  Wireshark does not add itself to PATH, so the Pcap tab silently did nothing on a
  normal install.
- Removed five strings promising an offline CVE catalogue that does not exist.

**Documentation**

- New `docs/INSTALL.md`: the eight optional tools, what each unlocks, and the two ways
  TCPK finds them (a `tools\<name>\` folder checked before PATH, or a normal install).
- `NOTICE` added, reproducing the Mono.Cecil MIT and CVSS v4.0 BSD-2-Clause notices with
  the SHA256 of each shipped assembly.
- Reconciled the check counts, which previously disagreed across seven documents.

## v2.7.1

Scoping and GUI quality-of-life patch.

**Target-scoping fixes** -- five scanners that reported machine-wide state unrelated to the audit target now correctly scope findings to the target directory:

- **Test-TcpkWritablePath** -- only reports PATH directories that are parents, children, or equal to the target install directory (was: every writable PATH entry system-wide).
- **Test-TcpkAvExclusions** -- no longer reports every non-matching Defender exclusion as INFO.
- **Test-TcpkWerExposure** -- removed default WER path scan and global WER policy finding; only per-app WER settings for the target remain.
- **Test-TcpkTokenCaches** -- removed hardcoded well-known Azure/MSAL path scan; only the target directory is scanned.
- **Test-TcpkWerPolicy** -- removed global WER default/global policy findings; only per-app WER policy for the target exe remains.

**GUI live findings feed** -- findings now stream into the Findings table in real-time during the audit, not just after completion:

- Job pipeline detects TCPKFND information records and emits them as FND lines (was: wrapped as LOG lines, so they appeared in the log pane but never reached the findings table).
- Drain loop after job completion now also parses FND lines so no findings are lost in the final batch.
- ListView is cleared before the JSON reload phase to prevent doubling streamed findings with CVSS-enriched ones.

## v2.7.0

The biggest detection release yet: 19 new public cmdlets (184 -> 203) covering attack surfaces, DLL hijack paths, IPC channels, and exploit tooling. Full agentic workbench documentation with screenshots of all 13 tabs.

**New static analysis scanners.**

- **Test-TcpkGrpcSurface** -- detects shipped `.proto` files, gRPC service definitions, and reflection-enabled configs. Maps to T1046 Network Service Discovery. (jsmon.sh 2025)
- **Test-TcpkWv2Sideload** -- flags WebView2 apps vulnerable to `WebView2Loader.dll` sideloading via missing fixed-version runtime. Maps to T1574.002 DLL Side-Loading. (Black Hills InfoSec 2025)
- **Test-TcpkAmsiSurface** -- identifies AMSI integration points (AmsiInitialize/AmsiScanBuffer) in first-party PEs, flagging the evasion surface. Maps to T1562.001 Disable or Modify Tools. (CrowdStrike VEH2 2025)
- **Test-TcpkHollowingApis** -- detects process hollowing, DLL injection, and APC injection API sequences (NtUnmapViewOfSection + WriteProcessMemory + SetThreadContext, VirtualAllocEx + CreateRemoteThread, QueueUserAPC). Sequence correlation elevates from MEDIUM (individual API) to HIGH (complete injection chain). Maps to T1055.012 Process Hollowing. (Google Cloud / hasherezade 2025)
- **Test-TcpkAppDomainHijack** -- scans for AppDomainManager injection surface via `.config` files or registry keys that redirect the CLR's domain manager. Maps to T1574.
- **Test-TcpkAotBinary** -- detects .NET AOT/NativeAOT/ReadyToRun binaries and gates the IL pipeline (Mono.Cecil cannot decompile AOT-compiled code). Prevents false negatives from silent IL parse failures.
- **Test-TcpkClickOnce** -- scans ClickOnce deployment manifests (`.application`, `.manifest`) for full-trust permission sets, unsafe file associations, and update-URL hijack surface.
- **Test-TcpkMsixPsf** -- extracts and analyses MSIX Package Support Framework (PSF) `config.json` scripts. Flags script injection, DLL fixups, and writable VFS redirections.
- **Test-TcpkPhantomDlls** -- identifies phantom DLL planting opportunities: known DLL names that the target imports but does not ship, which an attacker can plant in the application directory.
- **Test-TcpkDiagConfig** -- scans for diagnostic configuration exposure: `.diagcfg`, ETW trace configs, WCF diagnostics, and Application Insights keys that leak telemetry endpoints or enable verbose logging.
- **Test-TcpkDllSideload** -- identifies DLL sideloading candidates by cross-referencing the target's imports against its shipped DLLs, flagging any first-party EXE that loads a DLL it does not bundle.

**New OS / runtime scanners.**

- **Test-TcpkComHijack** -- scans for COM per-user CLSID hijack opportunities: CLSIDs registered under HKLM that an unprivileged user can shadow by writing to HKCU, redirecting COM activation to attacker-controlled code.
- **Test-TcpkWerExposure** -- checks Windows Error Reporting (WER) crash dump settings for the target process. Flags LocalDumps configurations that write full memory dumps to world-readable directories.
- **Test-TcpkWritablePath** -- scans the system PATH for directories writable by the current user. Any writable PATH directory is a DLL planting / binary hijack vector.
- **Test-TcpkSharedMemoryDacl** -- audits shared memory (memory-mapped file) DACLs for open sections that allow cross-process read/write, an IPC tampering vector.
- **Test-TcpkWindowMessages** -- detects the window message attack surface: registered window classes, message-only windows, clipboard listeners, and WM_COPYDATA handlers.
- **Test-TcpkClipboardSecrets** -- monitors the clipboard for secrets (API keys, tokens, passwords) placed by the target application. Point-in-time capture; read-only.

**New exploit / PoC tooling.**

- **New-TcpkIlPatch** -- deterministic IL binary patching via Mono.Cecil. Patches a method body in a .NET assembly (NOP a branch, force a return value) and writes the modified binary. Gated behind Enable-TcpkExploit.
- **New-TcpkRegistryHijackTemplate** -- generates IFEO (Image File Execution Options) and AppInit_DLLs registry persistence PoC `.reg` files for a target executable. Gated behind Enable-TcpkExploit.

**Enhanced existing scanners.**

- **Test-TcpkElectron** -- added electron-updater signature bypass detection and Squirrel.Windows update hijack scanning.
- **Test-TcpkDebugFlags** -- WDAC bypass detection via signed Electron resource directories.
- **Test-TcpkSignature** -- NuGet package vulnerability scanning wired into the CVE matching pipeline.
- Severity re-baseline: downgraded 10 over-rated rules to accurate severity levels.
- exploit-map.json linkage fixed for 7 existing exploit tools.

**Hex workbench enhancements.**

- PE structure overlay with section-colored hex regions.
- Entropy heatmap strip alongside the hex view.
- XOR/decode toolkit in the toolbar.
- Binary diff (side-by-side compare two files).

**Agentic workbench.**

- Hash-based tab routing (`#tab=N` URL fragment) for direct tab navigation.
- Full documentation with screenshots of all 13 tabs (`docs/AGENTIC-WORKBENCH.md`).

**Testing.** 5 new test files: AttackSurface2.Tests.ps1, AttackSurface3.Tests.ps1, AdvancedDetection.Tests.ps1, ExploitMapAndRegistry.Tests.ps1, NewSecurityFeatures.Tests.ps1. All ATT&CK, TASVS, and CVSS mappings covered.

## v2.6.1

An Asar-tab supply-chain audit plus a GUI alignment fix. Cmdlet count unchanged (184; the new helpers are private).

**Asar tab: npm supply-chain audit.**

- New **npm audit** action on the Asar tab. Point it at an Electron `app.asar` (or the install folder) and it inventories every bundled npm package (walking the packed `node_modules` tree), matches them for known CVEs against **OSV / GHSA** (reusing the existing OSV engine, `-Ecosystem 'npm'`), and -- the signal a plain CVE feed misses -- flags packages the **npm registry marks deprecated / unmaintained**. The result prints as an npm-audit-style report (severity-sorted vulnerabilities with fix versions, then deprecated packages) into the source pane. Read-only; the deprecation check is capped and the whole path fails closed offline.
- Backend is three private helpers in `_EcosystemCve.ps1` (`Get-TcpkAsarNpmAudit`, `Get-TcpkNpmDeprecation`, `Format-TcpkNpmAuditReport`); the formatter is pure so it is unit-tested (`NpmAudit.Tests.ps1`). Verified end-to-end against a real 205-package Electron app.

**Fixes.**

- **Asar "filter files" alignment**: the filter textbox was anchored Left+Right inside the fixed-width left panel and stretched past it (to ~646px in a 430px panel), spilling into the source viewer. It is now a contained fixed width.
- `Split-Path -LiteralPath ... -Parent` is an ambiguous parameter set on PowerShell 5.1; the npm-audit path now uses `[IO.Path]::GetDirectoryName` instead.
- Report output stays pure ASCII even when an npm registry / advisory string carries emoji or other non-ASCII characters (folded to spaces).

## v2.6.0

Finalises the 2.6.0 line: the detection uplift shipped in `v2.6.0-rc1` plus an accuracy pass, a UI pass, and an MCP pass. Cmdlet count unchanged (184; every new helper is private).

**Accuracy (the false-positive pass).**

- Severity-anchored **CVSS v4.0**: the computed score is now derived from a per-severity, per-attack-vector band (`$script:TcpkCvssBandVector`) instead of a generic archetype, so a LOW finding scores LOW and a HIGH scores HIGH -- the report's number matches its badge rather than inflating it. A purely local bug can only reach CRITICAL with genuine subsequent-system impact. CVE / dependency findings defer to the advisory score.
- **Electron-aware provenance gate** (`Test-TcpkIsFirstParty`): the single largest false-positive source on Electron apps was a secret / import / endpoint matched *inside a bundled file* (the Electron main exe, a Chromium DLL, an NSIS uninstaller, a `LICENSES.*` blob) being attributed to first-party code. The gate classifies those as not-first-party -- by name, by size, and structurally (a loose PE beside `resources\app.asar`) -- and is wired into the noisy scanners (secrets, entropy, endpoints, callsites, native APIs, self-hosted server, update flow, ETW). Genuine app code (`app.asar` JS, the vendor's own DLLs) is still scanned.
- Secret-scan guards for natural-language values (a `WRONG_PASSWORD: "Wrong Password"` UI string is a label, not a credential) and for the canonical `user:pass@host` doc placeholder. Loopback endpoints (`127.0.0.1` / `localhost`) are now INFO `endpoints.loopback` instead of a non-production HIGH.

**Detection (beyond rc1).** Crypto-constant, `TypeNameHandling` and cross-assembly taint IL verdicts; token-privilege / integrity-level checks; CVE native-banner scan; intercept response-body mining + tamper differential; HKCR URI-activation scoping; Windows TLS hooks (schannel / winhttp / wininet); a gated launch-and-observe harness; credential-store decryption (DPAPI + BCrypt-GCM); and three new exploit chains.

**UI.** The desktop GUI gains a **Dashboard** landing tab (severity tiles, max CVSS, an assurance donut of proven vs leads vs likely-FP, and a top-findings table) and a **DLL Decompiler** tab (Mono.Cecil type / method browser with IL, optional `ilspycmd` C#, wrap toggle and hover tooltips), on a refreshed teal palette. The agentic workbench gets the matching Dashboard. `Invoke-TcpkGuiUnlock` now also detects and unlocks read-only (`ES_READONLY`) fields alongside disabled controls and masked password fields.

**MCP.** The server exposes the decompiler -- `tcpk_list_modules` and `tcpk_decompile` (a module's sink-bearing methods, and per-instruction IL with sink flags: the evidence behind `Confirmed (IL)`). `tcpk_get_findings` now returns findings enriched through the same intel model the reports use (computed CVSS, CWE, ATT&CK, TASVS, how-to-verify). Tools carry read-only / destructive / network annotations so a client can auto-approve the safe ones and still prompt on the gated PoC generator. First MCP test coverage (`McpServer.Tests.ps1`).

---

Detection uplift (as shipped in `v2.6.0-rc1`) -- a recall + IL-proof pass on the detection engine (grounded in a code-level capability review).

- Secrets: +17 modern provider rules -- OpenAI, OpenAI-project, Anthropic, GitLab, Google OAuth, Slack webhook + app token, SendGrid, npm, PyPI, HashiCorp Vault, DigitalOcean, Databricks, Postman, Shopify, credentials-in-URL, and hardcoded HTTP Basic auth header. All loss-free (explicit prefilters), so recall rises across the static, live-memory, and env scans at once.
- IL prover reach: added the base `System.Data.Common.DbCommand` / `IDbCommand` / `DbDataAdapter` types (Dapper / EF-raw / DbProviderFactory) and `System.Net.Http.HttpMessageInvoker` to the injection sink map, so SQL / SSRF through the abstraction layer is now invocation- and taint-checked instead of invisible. Routed `reflection.dynamic-load` through `Confirm-TcpkCallsiteUsage` (new `reflection-load` sink family) so a tainted `Assembly.LoadFrom(path)` reaches `Confirmed (IL)`.
- IL taint sources broadened to the input channels desktop apps actually use: `OpenFileDialog`/`SaveFileDialog`, drag-drop (`DataObject` / `DragEventArgs`), `Clipboard`, and deserialized-object results.
- Electron insecure-by-default: correlates the extracted Electron major with an *omitted* hardening key -- `nodeIntegration` defaults ON before v5 (CRITICAL), `contextIsolation` OFF before v12 (HIGH), sandbox OFF before v20 (MEDIUM). This is the common real misconfig the explicit-value checks missed.
- CVE triage: CISA KEV enrichment (`Get-TcpkKevSet`, cacheable + fails closed) flags every CVE match on the actively-exploited list -- the HTML report + exploit plan already render the badge.
- Named-pipe DACL now probes In -> Out -> Duplex, so write-accepting pipe servers (the cross-user injection primitive) are read instead of reported unreadable.
- Frida hook-mode capture parser now scans JSON REST bodies for secrets (parity with proxy mode).
- New `DetectionUplift.Tests.ps1` (17): each new secret rule detects a real positive; the sink-map / taint / reflection additions are present and a reflection finding is IL-processed; Electron insecure-by-default fires on an old runtime and not a modern one; KEV returns a HashSet and matches case-insensitively.

## v2.5.0-rc1

Release candidate for 2.5.0 -- a GUI + agentic-workbench pass on top of the workbench file tooling in v2.5.0-dev below.

- Hex view (desktop GUI + agentic workbench): a Data Inspector that decodes the bytes at an offset as typed values (int/uint 8/16/32/64 LE+BE, float/double, ASCII, UTF-16, u32 epoch); go-to-offset plus hex/ASCII find with row highlighting; a strings extractor (printable ASCII + UTF-16 "wide" strings with byte offsets, filterable, click a row to jump); and ImHex-style per-byte colouring (nulls dim, printable ASCII green, whitespace blue, control orange, high/extended purple) across both the hex and ASCII columns.
- Process Monitor tab (desktop GUI): one tab, two clickable modes sharing a process picker + console. Live watch re-renders a target's full state on an interval -- identity, version/company/owner/command line, memory counters, the COMPLETE loaded-module list with paths, TCP connections, child processes -- colour-coded into sections, with a module filter and Save-to-file. Activity capture baselines the target then logs NEW module loads / TCP connections / child processes with timestamps over a window (duration 0 = run until Stop, or until the process exits). Read-only and poll-based (driver-free -- not a kernel Procmon).
- Agentic workbench: Live watch ported to a new Process pane (loopback /api/agent/procmon, browser-polled). Read-only / discovery-only.
- Desktop GUI layout: Runtime / Live reflowed to an 8-column button grid with a Clear-output button; the Live Exploit / Creds group boxes go side-by-side and full-width with a draggable splitter between the controls and the output console; the Hex strings controls fold into the find row.

## v2.5.0-dev

Workbench + GUI file-analysis tooling, on top of the 2.4.5-dev precision work below.

- Desktop GUI: consolidated every process-based dynamic tool into a single Runtime / Live tab -- the read-only checks (loaded modules, ports, token, mitigations, DACL, env, memory, handles, windows, DLL-hijack ETW trace, named pipes/ALPC, COM/named-objects/RPC) plus the gated active tools (GUI unlock, pipe probe, flag-flip, input fuzz) moved out of the Exploit tab, which is now just CVE matches + PoC generation. Split the old Interception tab into Interception (mitmproxy proxy/tamper) and Live Exploit / Creds (Frida hook, Credential Manager dump, credential-liveness replay).
- Desktop GUI: two new file tabs -- Asar (unpack an Electron app.asar and read its JavaScript source in a dark-themed file browser) and Hex View (paged hex + ASCII of any file). Fixed the Exploit tab's clipped bottom row (the tab control overlapped the disclaimer strip).
- Agentic workbench: matching Runtime, Asar and Hex panels. The Decompile "Audit selected" now runs a FOCUSED per-binary audit (file-scoped PE / IL / secret / signing checks on the one module) instead of re-auditing the whole app, so each DLL gets its own findings instead of the same app.asar results repeated for every binary. The module list leads with decompilable .NET modules (native binaries behind a toggle); removed the confidence-ladder / severity legend from the rail.
- HTML report: dropped the redundant "Reading this table" explainer under the CVE section.

## v2.4.5-dev

PRECISION pass -- directly addresses the false-positive / low-assurance complaint. Root cause: TCPK was built breadth-first (~150 pattern detectors), and the deterministic IL prover only verifies callsites.* and deser.*, so most rules can only emit Inferred. The default output showed those unverified pattern hits next to the handful of proven bugs, which reads as noise (on DVTA: 10 proven vs 18 leads of 30 findings).

The audit now separates findings by ASSURANCE. NEW Get-TcpkAssuranceSplit partitions findings into PROVEN (a Confirmed* tier -- IL / dynamic / exploit / LLM / plain Confirmed, verified, act on these first) and LEADS (Inferred / Unverified -- pattern matches to triage, not confirmed bugs). The audit summary and console now lead with "N proven, M leads" and point the leads at AI triage (-EnableLlm) -- the agentic AI's real job is precision: verify a lead and promote it to Confirmed (LLM) or demote it, not add more noise. NEW Invoke-TcpkAudit -ConfirmedOnly returns PROVEN findings only (the reports still contain the leads, segregated by confidence), so a CI / scripted run acts on verified bugs.

Verified on DVTA via userspace pwsh: the summary reframes to "10 proven + 18 leads"; -ConfirmedOnly returns the 10 proven (all Confirmed*). Pure PowerShell, no Windows-runtime dependency. Follow-ups: default the HTML report view to proven-first with leads collapsed, and gate per-rule precision (false-positive rate) in bench/.

DETERMINISTIC XXE proof (converts a lead class into proven findings). The old xxe.* rules regex the assembly's raw text for source expressions like "DtdProcessing = DtdProcessing.Parse", which do NOT survive C# compilation (they become ldc.i4.2 + set_DtdProcessing), so XXE went effectively undetected in compiled thick clients. NEW Get-TcpkXxeVerdicts (Mono.Cecil, modelled on the proven Get-TcpkTlsCallbackVerdicts) reads the CONSTANT fed to each System.Xml setter, so it tells DtdProcessing.Parse (unsafe, ldc.i4.2) apart from Prohibit/Ignore (safe) and a real XmlResolver from the null-resolver mitigation -- a distinction a text scan cannot make. Test-TcpkXxe now emits xxe.dtd-processing-parse / xxe.external-xml-resolver / xxe.prohibitdtd-false at Confidence 'Confirmed (IL)'; a method that both enables DTD and assigns a non-null resolver (full external-entity read primitive) is escalated to CRITICAL, either alone is HIGH. Verified with a compiled fixture (TCPK/Tests/Xxe.Tests.ps1, 6 assertions): the four vulnerable methods are flagged, all four safe variants (Prohibit, Ignore, null resolver, default) are not.

LLM SKEPTIC-REFUTE lead triage (the agentic precision engine). The audit's -EnableLlm pass was single-shot and default-benign (promote if the model says "real"), which trusts one possibly-hallucinated verdict. It is now an ADVERSARIAL N-vote skeptic. NEW Invoke-TcpkLlmSkepticVote runs the refute prompt up to N times (default 3, early-stop at a majority, so ~2 calls per lead) and requires a MAJORITY of "real" verdicts to promote; a model throw, an unparseable reply, or an "uncertain" verdict is an abstain that can never create a "real" majority (default-refuted-if-uncertain). Invoke-TcpkLlmCodeJudgment now triages LEADS ONLY (Inferred / Unverified) and NEVER second-guesses a deterministic tier -- a local model can no longer override a Confirmed (IL) proof. A real majority promotes the lead to Confirmed (LLM) (it moves into PROVEN); a not-real majority demotes it to Likely-FP (LLM); anything unresolved stays the lead it was. The system prompt is reframed as an adversarial reviewer that defaults to not-real. Deterministic unit tests (TCPK/Tests/LlmSkeptic.Tests.ps1, Invoke-TcpkLlm mocked) prove the aggregation, early-stop, abstain-on-error, and the leads-only guard; verified end to end against a live local ollama (Inferred lead -> a parsed verdict -> confidence rewritten). Caveat surfaced by that run: the verdict is only as good as the backend model (a weak local 8B misjudged), which is exactly why the default is 3 votes and why deterministic proofs are never handed to the model. Use a capable model (qwen2.5-coder or a cloud provider, cloud-gated) for real triage.

## v2.4.4

Stable release of the 2.4.x line. It consolidates the interception + exploitation work in the v2.4.1-dev through v2.4.4-dev entries below, and adds a review pass on the LLM and MCP subsystems:

- SECURITY: Data/llm-config.json (which stores a cloud API key in plaintext once the operator configures one) is no longer tracked in git. The .gitignore rule for it was already present, but the file had been committed, so a tracked file bypasses the ignore and a key-write could have been staged; it is now untracked (the committed copy held an empty key, so nothing leaked). The module falls back to a built-in default when the file is absent, so a fresh clone is unaffected.
- MCP server: serverInfo.version is now read live from the module (was a hardcoded, stale 2.1.0); the tcpk_cve_match tool description now states LIVE online CVE (OSV + NVD, network required) instead of the removed offline catalog; and the tcpk_audit summary points at report.md (was a non-existent findings.md).
- LLM: the default Claude model is refreshed to claude-sonnet-5 (the previous id was stale); the model field is still free-text so any provider model can be typed.
- Desktop GUI: Start-TCPKGui.ps1 gains an Interception / Live Exploit tab surfacing the active 2.4.x cmdlets that were previously CLI-only (Invoke-TcpkIntercept proxy/hook/tamper, Invoke-TcpkHookBypass, Get-TcpkStoredCredentials, Test-TcpkCredentialLiveness), each behind the exploit gate.
- The standalone web control panel (Start-TcpkWebUi / TCPK-WebUI.bat) was removed. The agentic workbench (Start-TcpkAgentic / TCPK-Agentic.bat) provides the loopback browser surface and reuses the same web API engine, so there is one source of truth.
- Windows-verify fixes found while testing the active layer on Windows: Invoke-TcpkIntercept no longer fails to launch a target with no extra args; the http credential-liveness probe loads System.Net.Http on Windows PowerShell 5.1; and the verify-hint helper no longer throws when a finding's file field is a .NET type name rather than a path.

Verified on Linux: the MCP server answers a real JSON-RPC handshake (initialize / tools/list / ping) and a live tcpk_info tool call; the module imports and the LLM backend resolves (ollama, cloud-gated). Windows-runtime paths were verified on Windows earlier in this line.

## v2.4.4-dev

Adds the remaining thick-client exploitation primitives (the last specializations on top of the existing K01-K10 Exploit bucket).

NEW Invoke-TcpkHookBypass (Exploit bucket, GATED) -- the runtime-manipulation MANIPULATE leap. Injects a Frida hook that FORCES the return value of a named native export, so a client-side auth / license / integrity check the app trusts can be flipped by code running in its process. Reports exploit.check-bypassed as Confirmed (exploit) when the forced return actually executes. Targets native exports by name (a managed .NET method needs the frida-clr bridge, out of scope). Verified end to end on Linux with real Frida: a generated bypass forced libc atoi("7") to return 999 inside a live process, and TCPK parsed it to Confirmed (exploit).

NEW Get-TcpkStoredCredentials (Exploit bucket, GATED, Windows) -- the stored-credential extraction primitive. Enumerates and decrypts the current user's Windows Credential Manager via CredEnumerate (advapi32) and reports each recoverable secret as exploit.stored-credential (masked unless -Reveal). Win32-only; parse-checked here and degrades to a Skipped note off Windows -- verify on Windows.

Both gated behind Enable-TcpkExploit plus a -ConfirmDynamic / -Confirm acknowledgement; authorized targets only. Still open (the last two niche items, to build and verify on a live/Windows target): SQL-injection execution for a Confirmed (IL) sink, and deep-link / protocol-handler active exploitation.

Agentic workbench cleanup (keep-what-is-real pass): removed the decorative dashboard risk-gauge and severity donut, a dead unused CSS block, and a stale "building next" comment. The real severity counters, the findings triage table, and all eight functional tabs (Connect / Target / Audit / Decompile / AI review / Report / Autonomous agent / Interception) are unchanged.

## v2.4.3-dev

Closes the last two genuine thick-client pentest gaps. (The rest of the exploitation surface was already the K01-K10 Exploit bucket: DPAPI decrypt, memory flag-flip, GUI unlock, Frida TLS-bypass generator, pipe MITM, DLL/COM hijack scaffolds -- so this adds only what was actually missing, not duplicates.)

NEW Test-TcpkCredentialLiveness (Exploit bucket, GATED). Replays a credential recovered by Invoke-TcpkSecretRecovery or observed by Invoke-TcpkIntercept against a live service (http / sql / ftp) and reports exploit.credential-live as Confirmed (exploit) CRITICAL if the service accepts it -- turning an exposed secret into demonstrated impact. HTTP uses a with-credential vs without-credential comparison so an unprotected URL cannot false-positive (confirmed only when anonymous is rejected and authenticated is accepted); SQL uses whichever .NET SqlClient the host has; FTP attempts a listing. Gated behind Enable-TcpkExploit + -ConfirmActive; authorized targets only.

NEW Invoke-TcpkIntercept -Mode Tamper. mitmproxy MODIFIES matching traffic in flight (literal find=>replace rules via -TamperRules and the bundled tcpk_tamper.py addon), so you can probe whether the backend re-validates client-supplied values (role / authorization / price / injection) server-side or trusts the client. Each change is reported as intercept.tamper-applied (Confirmed dynamic). Complements the observe-only proxy/hook modes.

Verified on Linux: credential liveness passes 4/4 against a local HTTP listener (valid credential -> Confirmed exploit, wrong credential rejected, gate + -ConfirmActive enforced); the tamper addon is proven with a REAL mitmproxy round-trip -- a request body role=user was rewritten to role=admin before it reached the upstream, which echoed the modified value. Windows-pending: launching a real Windows target through tamper/proxy mode, and SQL/FTP liveness against a live backend.

## v2.4.2-dev

NEW Interception tab in the agentic workbench (Start-TcpkAgentic). Load a captured traffic session -- a mitmproxy flows.jsonl (proxy) or a Frida hook.log (hook) written by Invoke-TcpkIntercept -- and it renders the intercept.* findings in the workbench, colour-coded by severity and confidence. DISCOVERY-SAFE by design: the tab only PARSES a local capture via the ungated -FlowFile / -HookFile path (a new /api/agent/intercept endpoint backed by Get-TcpkAgentInterceptReview); it never launches or injects, so the gated active capture stays a CLI operation and off the loopback browser -- preserving the workbench's discovery-only invariant. Verified on Linux: the backend endpoint returns findings from real captures and errors gracefully on a missing file; the workbench HTML + JS is intact and JavaScript-syntax-valid; the full 71-file test suite shows ZERO regressions from the change (identical pass/fail with and without it). Windows/browser-pending: the interactive click-through in a real browser.

## v2.4.1-dev

NEW Invoke-TcpkIntercept (Verify bucket) -- thick-client traffic interception, the phase-3 gap in the pentest workflow. TCPK does not reimplement a proxy: it orchestrates mitmproxy (mitmdump) with a bundled capture addon (Data/tcpk_capture.py) and parses the captured flows into intercept.* findings -- backend endpoints confirmed on the wire (Confirmed dynamic, upgrading the static backend-endpoint inference), HTTP Basic and bearer/session credentials, credential/secret parameters in the query or body, and cleartext-http transport (CWE-319/522). Two modes: a cross-platform, ungated PARSE mode (-FlowFile parses an existing mitmproxy capture into findings) and a GATED active mode (-Target launches the app through a local mitmdump and observes its traffic; needs Enable-TcpkExploit + -ConfirmDynamic, Windows, and the app to trust the mitmproxy CA and honour the system proxy -- TCPK's static tls.pinning-absent finding says in advance whether that will work). Read-only observation: the addon never modifies a flow. mitmdump is NOT bundled -- drop the portable binary in tools/mitmproxy/ or on PATH. New test Intercept.Tests.ps1 feeds a synthetic capture and asserts the findings (runs without mitmproxy). Dev build: the flow parser is verified end to end on Linux (real mitmproxy round-trip); the active app-launch path is Windows-verified-pending.

NEW hook mode (-Mode Hook) -- inline API hooking via Frida, the Echo Mirage approach, for the proxy-ignoring / certificate-pinned / non-HTTP thick clients that proxy mode cannot reach. TCPK orchestrates Frida with a bundled hook script (Data/tcpk_hook.js) that hooks the socket and TLS functions (Winsock send/recv, OpenSSL SSL_write/SSL_read, libc send/recv) and reads plaintext AT the API, so it works regardless of proxy routing, CA trust, certificate pinning or protocol. It emits the same intercept.* findings plus intercept.api-hook-plaintext when TLS plaintext is recovered. The static recon network-stack fingerprint tells you which functions the app uses. A new ungated cross-platform -HookFile mode parses an existing hook capture. Frida is not bundled (pip install frida-tools, or drop the binary in tools/frida/ or PATH). Verified end to end on Linux with real Frida 17: the hook injects into a live process, captures the plaintext socket buffer, and TCPK recovers the credential -- a real run that also surfaced and fixed a resolver bug (Module.getExportByName was removed in Frida 17, so the first script silently hooked nothing). Windows-pending: injection into a real Windows thick client. Parser has its own tests in Intercept.Tests.ps1.

## v2.3.0

Autonomous agent -- call-graph + taint investigation tools, deepening "agent proposes, IL prover disposes". Beyond the original list / inspect / submit / finish, the agent gains three READ-ONLY tools: get_taint_trace returns the deterministic source->sink verdict for a method straight from the audit's IL prover (Get-TcpkCallsiteUsage) -- tainted-reachable (external input reaches a reachable sink), constant-only (not injectable), reachable-nonconstant-no-source, or no-sink; get_callers walks the call graph UP (each caller carrying its own reachability) toward an entry point / event handler to establish attacker reachability; get_callees drills DOWN into what a method invokes, with sinks flagged. submit_finding now records the prover's taint_verdict on every finding, and the system prompt directs the model to ground a candidate with get_taint_trace before submitting. The step budget is raised 14 -> 20 for the richer inspect -> taint -> callers -> submit flow. All helpers are private and read-only; the exploit bucket is never exposed to the agent. New test AgentTools.Tests.ps1 compiles a C# fixture and asserts the tool verdicts mirror the IL prover (public parameter -> Process.Start is tainted-reachable; a constant argument is constant-only). A deterministic verification gate (Resolve-TcpkAgentFindings) then runs at the end of the loop and partitions the agent's submitted findings by their recorded taint verdict into confirmed (tainted-reachable) / review (reachable, source unproven) / refuted (constant-only, no-sink), annotates each with verdict_class, and returns the partition + counts on the loop result (surfaced live as a "prover gate" line) -- so the agent's claims are honestly triaged, not taken at face value.

NEW Invoke-TcpkSecretRecovery (Verify bucket) and a new Confirmed (exploit) evidence tier -- the first capability that turns a finding into a demonstrated effect, not just a detection. When an app ships a symmetric key, IV and ciphertext together (the classic thick-client anti-pattern), it decrypts the ciphertext with the shipped key/IV (AES / TripleDES / DES x CBC / ECB x PKCS7) and recovers the plaintext, collapsing three Inferred secret findings into one DEMONSTRATED recovery (exploit.secret-recovered, CRITICAL, CWE-321/798/312). Lab-safe by construction: it reads local artifacts and does arithmetic -- it launches nothing, makes no network call, writes nothing to the target. The recovered secret is masked in the evidence unless -Reveal is passed. Verified end to end against the DVTA testbed: it recovers the AES-256-CBC encrypted sa password from DVTA.exe.config. The HTML report's confidence ladder, colour map and sort order now carry the Confirmed (exploit) tier. New test SecretRecovery.Tests.ps1 builds the ciphertext at runtime with .NET AES, so it runs without a C# compiler (5/5 on Linux PowerShell).

## v2.2.0

CVE and SBOM are now ONLINE-ONLY. The bundled offline CVE catalog (Data/cve/catalog.json) and both offline CVE cmdlets (Test-TcpkDependencyCves and Test-TcpkPackageManifests, plus the secrets.json cve_packages list) are REMOVED. All CVE data is queried live through one engine, Get-TcpkCveMatches: OSV for NuGet (deps.json / packages.config / .csproj), npm (package.json / lockfile + the bundled Electron runtime) and Maven (pom.xml); and NVD by CPE for native C libraries (Get-TcpkNvdMatches, private) -- the version-accurate path OSV cannot provide for native code. The SBOM stays CycloneDX with its vulnerabilities[] built purely from these live results. CVE matching runs only with -OnlineCve (it needs network) and there is no offline fallback -- with no network the report states CVE data unavailable rather than a false clean, and the GUI / web / agentic UIs default the online-CVE toggle ON. OSV is the wrong source for native libs because it keys native results to distro packages (Alpine / Debian / RHEL advisories) versioned per distro rather than to the upstream library -- a mis-versioned false-positive firehose (a plain zlib query returns 100+ distro advisories). NVD is CPE-based and version-accurate: for each mapped native library the audit builds cpe:2.3:a:vendor:product:version and keeps ONLY the CVEs whose CPE match range actually BOUNDS the shipped version, dropping the unbounded / wildcard matches (old CVEs with no versionEnd) that otherwise flag a current, patched library. So a patched OpenSSL 3.0.21 returns ZERO native CVEs (no false positive) while a genuinely old OpenSSL 3.0.0 returns its real bounded CVEs (including CVE-2023-0286, fixed in 3.0.8). It sends only the public vendor:product:version (never findings, secrets, file contents, or the target name), and an optional NVD_API_KEY environment variable raises the NVD rate limit. The numeric version comparison (Test-TcpkSemVerLt) means a lexical string compare no longer mis-orders native versions -- 3.0.21 is correctly newer than 3.0.8 -- so a current library is never falsely flagged. REPORT CLARITY: the CVE table Fixed column is renamed Fixed in and rendered as a floor (>= 3.0.8), because the fixed-in version is where the fix FIRST landed, not an older version to downgrade to -- a bare Fixed: 3.0.8 next to Shipped: 3.0.21 read backwards; the HTML report also gains a reading-guide note that matches are queried live (OSV + NVD) and that Fixed in is a floor, not a downgrade. Applied to both the HTML and Excel CVE tables. NEW library version-currency / end-of-life awareness (online, Get-TcpkLibraryCurrency + Get-TcpkLibLifecycle, private): zero known CVEs is NOT the same as up to date, so the audit now tells you WHICH library, its shipped version, and the LATEST supported release + current LTS + branch end-of-life date (sourced from endoflife.date), and flags a library that is on an END-OF-LIFE branch (MEDIUM), nears end-of-life (LOW), or is simply behind the latest release (INFO). The remediation points at the latest supported version and the LTS -- never at an old CVE fix-in version -- e.g. OpenSSL 3.0.21 reports 0 open CVEs yet is flagged LOW because branch 3.0 reaches EOL 2026-09-07 while 4.0.1 / 3.5-LTS are current. Covers the libraries endoflife.date tracks (OpenSSL, SQLite); runs only on the online path; all helpers are private so the public cmdlet count is unchanged. UI: the online-CVE toggle now sits on the MAIN scan-options row of the desktop GUI (it was previously buried on the SBOM tab and only visible there), is CHECKED by default in the desktop GUI, the web control panel and the agentic workbench, and is relabelled online CVE (OSV + NVD) -- so an interactive run gets live CVE for NuGet, Electron AND native libraries by default; uncheck it for an offline / air-gapped run. The command-line CVE step is opt-in (add -OnlineCve, needs network) so scripted / CI runs stay deterministic, while the GUI / web / agentic UIs default it ON. New online helpers (NVD, endoflife, version) are all private; two offline CVE cmdlets were removed. NEW pre-audit application identity (Get-TcpkAppIdentity): a fast "what kind of application is this" fingerprint -- app type, runtime / language, UI framework, architecture, publisher and code-signing -- shown in the desktop GUI, the web control panel AND the agentic workbench the moment you Identify / Auto-Detect a target, BEFORE the audit runs, so the operator sees whether they are about to scan a native C/C++ Win32 app, a .NET desktop app, Electron, Java, Python, Go/Rust or MSIX. It reuses the recon profiler (Get-TcpkTargetProfile) and emits no findings. NATIVE-APP PROFILING: the recon profiler is no longer managed-.NET-centric -- it now reads the NATIVE import union across the app binaries (the main exe is often a thin launcher, so the real UI/networking lives in sibling DLLs), so a native C/C++ app reports its real UI (Win32 user32/gdi32, Direct2D / Direct3D) and network stack (Winsock, WinHTTP, WinINet, SChannel/SSPI, bundled OpenSSL) instead of "unknown / not determined", and a sibling updater binary is detected. Fixes a case where the identity header read "Network: not determined" even though the audit itself found backend hosts and a TLS accept-all-certificates bug. CVE COVERAGE (closing the bare-DLL and native gaps): the online CVE engine now (a) reads a bare managed .NET DLL OWN assembly identity via Mono.Cecil -- assembly name + AssemblyInformationalVersion (the true NuGet version, never the frozen AssemblyVersion) -- and OSV-checks it, so a shipped Newtonsoft.Json.dll (etc.) is covered even with NO deps.json / packages.config manifest (Get-TcpkManagedNugetComponents); (b) expands the native NVD/CPE map from 7 to about 28 libraries (curl, libpng, libtiff, ffmpeg, openjpeg, libssh / libssh2, gnutls, mbedtls, wolfssl, nettle, harfbuzz, zstd, xz, brotli, nghttp2, c-ares, protobuf, libxslt, libvpx, jpeg-turbo, bzip2, lz4, jansson, ...), each CPE VERIFIED live against NVD (curl is haxx:curl not curl:curl; four CPEs that did not resolve were dropped rather than left as false confidence), with ABI-suffix handling (libpng16 -> libpng, libssl-3 -> libssl) that does NOT collapse distinct products (pcre2 / nghttp2 / libxml2 stay themselves); and (c) falls back to a native library embedded version banner (the "OpenSSL 3.0.21" string) when its DLL exposes no usable FileVersion. On a mixed native + .NET sample this lifts CVE coverage from a couple of binaries to every identifiable third-party component (the rest are the vendor own proprietary code, which has no CVE identity anywhere). All new helpers are private -- no cmdlet-count change. MULTI-ECOSYSTEM CVE: the online engine now also covers Java (Maven coordinates from each shipped JAR META-INF/maven/pom.properties -> OSV Maven), Python (requirements.txt pins + dist-info / egg-info METADATA -> OSV PyPI), Rust (Cargo.lock -> OSV crates.io), Go (the runtime/debug build-info dep list embedded in a Go binary -> OSV Go) and an Electron app OWN bundled npm dependencies (every package.json extracted from app.asar via a minimal asar reader -> OSV npm) -- so a mixed app is CVE-checked across ALL its component ecosystems (NuGet + npm + Maven + PyPI + Go + crates.io + native CPE), not just NuGet and native. All collectors are private and guarded (a malformed input yields nothing, never an error): Get-TcpkJarMavenComponents / Get-TcpkPythonComponents / Get-TcpkRustComponents / Get-TcpkGoComponents / Get-TcpkAsarNpmComponents. REPORT: the Known-vulnerability (CVE) section now ALWAYS renders -- at zero matches it states "No known vulnerabilities" and names what was actually checked (the shipped components matched live against OSV + NVD) instead of the section vanishing, so a clean result is visible proof-of-coverage rather than silence that reads as "CVE was not run"; a run with online CVE disabled says "not checked" (Export-TcpkReportHtml -CveChecked, passed from -OnlineCve).

## v2.1.0

Detection additions + agentic-workbench UX. NEW Test-TcpkRegistryCredentialStore (static: first-party code that writes to the registry AND references a credential field -- the insecure-local-storage anti-pattern -- as a LOW / Inferred review pointer, complementing the runtime Test-TcpkRegistryValues). NEW config-secret rules (Data/secrets.json): hardcoded .NET appSettings password (config-hardcoded-secret), crypto key (config-hardcoded-crypto-key), IV (config-hardcoded-iv) and a database connection string with an embedded password (config-connection-string-password) -- a hardcoded key + IV + ciphertext together is a decryptable credential. NEW cleartext ftp:// detection in Test-TcpkInsecureSchemes (scheme.cleartext-ftp; IPv4 hosts allowed, an embedded user:pass@host raises severity). FALSE-POSITIVE FIX: the runtime loaded-module checks (Test-TcpkLoadedModulePaths / Test-TcpkLoadedModuleSignatures) now EXCLUDE the process own main .exe -- the main module always sits in the app dir and is not a DLL-search-order hijack candidate, so it no longer generates a guaranteed false positive on every per-user-installed app; dependency DLLs stay in scope. AGENTIC WORKBENCH: the Decompile step now scans the whole target folder and lists every module -- managed .NET modules decompile to IL (as before) while native / non-.NET modules show a PE view (ASLR / DEP / CFG hardening, Authenticode signing, high-risk imported APIs) instead of a dead end; typing a target path (not only Auto-Detect) now loads modules; modules can be ticked to run a focused per-binary audit from the Decompile step; and findings stream live into the triage counters during a run. 9 new tests plus a published docs sample (a genuine, unedited audit of a public vulnerable-thick-client testbed under docs/samples). REPORT FIDELITY: finding aggregation now PRESERVES the matched value for secrets / entropy / authenticode / trust-store / strong-name findings -- a hardcoded key / password or a signer certificate that appears in two files (e.g. app.exe.config + app.vshost.exe.config) is no longer hidden behind a file list; Authenticode findings now carry the FULL decoded signer certificate (Subject / Issuer / Serial / Thumbprint / Algorithm / KeySize / EKU / validity), not just the signer common name; and the HTML report collapses long evidence (a certificate, a large value) behind a show-full toggle so the finding card stays compact.

## v2.0.0

Agentic workbench + autonomous AI security agent. NEW TCPK-Agentic (Start-TcpkAgentic, launched by TCPK-Agentic.bat) -- a loopback-only, discovery-only browser workbench that takes a target from audit to decompiled source to AI review in one phased UI, reusing the proven web-control-panel API (target discovery, identity, async audit, live log, report download) so the two never drift. Two engines sit on top: (1) REAL .NET decompilation via Mono.Cecil (now bundled under tools\ILSpy) -- a module / method browser that lists sink-bearing methods (matched against the SHARED callsite sink map, so the viewer shows exactly what the IL verifier proves) and dumps a method's IL with the sink calls highlighted; and (2) a per-method AI review (Get-TcpkAgentReview) where the selected agent judges exploitability from the IL while the deterministic reachability is shown beside it -- advisory only, it never overrides the evidence. CAPSTONE: a genuine autonomous agent (Invoke-TcpkAgentAudit / the loop in _Agent.ps1, surfaced as the workbench Agent tab) -- given a plain-English goal the model DRIVES a reason -> call-tool -> observe loop, choosing which read-only tool to call (list_sink_methods / inspect_method / submit_finding / finish); it is not a scripted pipeline. Bounded by design: the toolset is read / analyze ONLY (the exploit bucket is never exposed), a step budget caps the loop, submissions are de-duplicated, and every finding the agent submits is re-checked against the deterministic IL reachability engine -- agent proposes, IL prover disposes. Local-first: it talks to ollama via a portable JSON-action protocol (no native tool-calling required) streamed live into the workbench transcript and console; a capable code model (qwen2.5-coder:7b) is recommended for reliable multi-step behaviour, and the Connect step lists locally-installed ollama models and hints a pull when ollama is empty. FALSE-POSITIVE FIXES (surfaced by dogfooding the new decompile view): callsites.ldap-query matched the bare type name DirectoryEntry and so fired on any class so named (e.g. a library's own CompoundDocumentFormat.DirectoryEntry) -- both the string rule (Data/secrets.json) and the IL sink map (_Decompile.ps1) now require the System.DirectoryServices namespace; the clipboard-access sink was likewise namespace-qualified to System.Windows / System.Windows.Forms Clipboard. UI: the workbench uses the dark console theme (risk gauge + severity donut + findings triage + confidence-ladder legend), the phase rail is grouped into WORKFLOW (1-6) and AUTONOMOUS (7), and a theme bug where bare <input> fields rendered white is fixed.

## v1.8.2

Report redesign + secrets-scan performance + live progress. REPORT: Export-TcpkReportHtml is redesigned to a modern dark console theme -- a computed risk-index gauge and a severity donut lead the dashboard; finding cards now use a terminal-style Verify block that separates the paste-and-run command (highlighted) from the explanation (muted) and adds a one-click Copy that copies just the command (base64-encoded so quoting survives, with a file:// clipboard fallback); the monospace font is Cascadia Code (Fira Code / Consolas fallback, still no CDN / fully offline); and the body fonts are larger. Two NEW sections are built from data the report already has: a Remediation plan (prioritized, de-duplicated -- one row per fix, P1/P2/P3 by severity, with the affected-finding count) and a Standards-coverage matrix (the OWASP Desktop App Top 10 as a heatmap -- green = clear, colored by worst severity -- plus a by-MITRE-ATT&CK-technique breakdown). The scope footer no longer prints Buckets or Coverage-gaps. PERF (fixes a no-size-cap slowdown on large single-file Electron apps): ten secret rules whose regex had no cheap literal gate (Azure SAS, AWS access-key-id, AWS secret-key context, GCP service-account key, JWT, GitHub classic PAT, Slack, Stripe, DB connection-string-with-password, RSA-private-key-in-XML) now carry a loss-free prefilter keyword, so the heavy / backtracking regex only runs on a file view that actually contains the trigger word -- a 200 MB packed exe scanned in three encodings no longer grinds the password / connection-string regex over hundreds of MB that could never match. Coverage is unchanged: every file, byte and encoding is still scanned; only work that cannot produce a finding is avoided. VISIBILITY: a live progress heartbeat (Write-TcpkProgress) shows the currently-running check -- so a slow check is visibly working, not frozen -- plus a per-file scanning <file> [i/n] line inside the secrets scanner; a host hook lets the web panel and GUI surface the same. New helpers are private, so the public cmdlet count is unchanged. A QA pass (adversarial review) also fixed two latent false-negatives: Test-TcpkJwt no longer throws on a non-numeric or out-of-range exp claim (it coerces with -as [int64] and guards the conversion), and the private-key-in-XML rule is now exempt from the placeholder guard whose generic <tag> pattern matched the key elements (<RSAKeyValue>/<Modulus>) and was silently suppressing every hit.

## v1.8.1

Audit-coverage-gap closeouts + honest CVE reporting. NEW auto-attach -- when -ProcessName is not supplied, the audit finds the target's own running process (an install-dir exe intersected with the running-process list) and runs the 11 live-process checks automatically; previously they were silently gated and never ran. -NoAutoProcess opts out; an explicit -ProcessName still wins. NEW coverage manifest -- every check now records Ran / SkippedQuickProfile / GatedNoProcess / NeedsElevation / NotImplemented / Failed into coverage.json, with a Coverage section in the HTML (scope footer + gap list) and Excel reports and a one-line console summary, so a less-than-complete run is VISIBLE instead of implied: the gated live-process and elevation-only checks are listed, not hidden. NEW self-elevation -- -Elevate relaunches the audit as admin via UAC so elevation-gated checks (Defender exclusions, deeper ACLs) actually run; on a declined UAC it continues non-elevated and the manifest shows the NeedsElevation rows. NEW ALPC enumeration -- Test-TcpkMailslotsAlpc now enumerates \RPC Control via a compile-guarded NtQueryDirectoryObject P/Invoke and reports app-attributed ALPC ports (alpc.port), falling back to the honest not-enumerated stub on any failure. CVE -- the OSV online path now CACHES results to %LOCALAPPDATA%\TCPK\cve-cache.json (7-day TTL, fail-open) so repeat -OnlineCve runs are fast and work offline once warmed; and the electron.outdated-runtime finding now reports WHAT THE CHECK ACTUALLY DID -- it lists the concrete CVE / GHSA IDs when OSV returns them, states that it queried and found none when OSV has no data for the bundled version (instead of the misleading run-with-OnlineCve hint after the flag was already used), and keeps the hint only when run offline. New helpers are all private, so the public cmdlet count is unchanged.

## v1.8.0

Electron/JS proof + report excellence. NEW Electron certificate-validation bypass detection -- the biggest known proof gap for Electron, which has no IL to verify: Test-TcpkElectron now reads the bundled JS and flags the accept-all TLS shapes -- a session.setCertificateVerifyProc whose callback has NO callback(-2) reject path (the trust-on-first-use-that-never-rejects shape, so ANY server certificate is trusted), an explicit rejectUnauthorized:false, NODE_TLS_REJECT_UNAUTHORIZED=0, and an unconditional certificate-error handler (electron.cert-validation-bypass / electron.cert-error-accept-all). The new rules are mapped to a transport-MITM CVSS v4.0 archetype, OWASP DA7 Insecure Communication, and MITRE T1557 Adversary-in-the-Middle, so the score and standards tags read as MITM rather than generic RCE. REPORTS: a new plain-text Markdown deliverable (Export-TcpkReportMarkdown -> report.md, written in every audit alongside HTML/Excel/SARIF/intel) with an executive summary and severity-grouped findings carrying the full CVSS / CWE / ATT&CK / TASVS / Desktop-Top-10 mapping; delta / re-test reports (Compare-TcpkAudit) that diff two audits into NEW / FIXED / REGRESSED / unchanged at rule-plus-location granularity and write a delta.md; and an always-on executive-summary narrative at the top of the HTML report (what was audited, the severity shape, how much is proven vs needs manual verification, the correlated attack paths, and the few findings that matter most). report.md is exposed in the web control panel downloads and the desktop GUI. NEW detection benchmark (bench/): a curated corpus of planted-vulnerability and clean fixtures with a verified expectations manifest, scored into precision / recall and gated by the test suite so detection quality cannot silently regress (Invoke-TcpkBenchmark -> SCORECARD.md). FIXES (surfaced by a live-app audit): the secret scanner now reads files a RUNNING target holds open -- Read-TcpkStringViews opens with FileShare.ReadWrite|Delete so Chromium cache block files, logs, and SQLite WAL/journal the app has open for write are no longer silently skipped; and the scanner no longer skips ANY file by size -- files over 64MB are streamed in bounded overlapping chunks instead of being capped, so nothing is dropped for being big and a multi-GB file cannot exhaust memory. The same no-size-skip policy was swept across the other content scanners (entropy, endpoints, JWT, crypto-misuse, DPAPI, plaintext-config, PII-in-logs, RPC, CSV, Java/asar): their per-cmdlet size caps were removed, so file size never decides whether a file is analyzed. NEW secrets.cleartext-credential rule (CWE-256/522/798) flags plaintext password / credential literals (password=value, JSON password:value, single-quoted, userPassword/dbPassword) in config, source, or cached HTTP bodies -- the previous rule set only matched API-key / token / connection-string formats, so a cached username+password pair was missed; and a companion secrets.credential-encoded rule (MEDIUM, CWE-522/916) surfaces hashed / encrypted credential material too -- bcrypt / argon2 / sha-crypt and LDAP {SSHA}/{SHA}/{MD5} hashes -- so non-plaintext stored passwords are reported rather than ignored. COVERAGE: Test-TcpkAppStack now also fingerprints bundled native C libraries (OpenSSL / zlib / SQLite / libpng / libcurl / FreeType) by their embedded version string and reports each as recon (INFO) with its version -- native deps are a common CVE source the managed-IL analysis does not reach; cross-check with -OnlineCve / OSV. NEW Test-TcpkElectronJs (A41): a data-driven Electron/JS vulnerable-code-pattern scan covering the published XSS-to-RCE attack-chain surface -- it flags dangerous sinks in the bundled JS as Inferred leads: code/command execution (child_process / eval / new Function / vm.runInThisContext), shell.openExternal/openPath with file:// or a non-literal target (file-exec / download-and-execute), DOM XSS sinks (innerHTML / document.write / dangerouslySetInnerHTML / v-html / srcdoc), markdown rendered without a sanitizer, a custom resource protocol without path containment (local-file-leak), a missing will-navigate / setWindowOpenHandler guard, and prototype-pollution sinks (electronjs.*); patterns live in Data/electron-js-sinks.json so they can be tuned without code changes. A second research-informed round (the NDSS DOM-tree-type study) extended the same electronjs.* family with navigation-injection (location.href / window.open / javascript:), CSS-injection (scriptless), weak-CSP (unsafe-inline / unsafe-eval / hardcoded nonce), and string-argument setTimeout/setInterval rules. A third round (the SK Shieldus EQST methodology report) added the nodeIntegrationInSubFrames / experimentalFeatures / enableBlinkFeatures BrowserWindow flags (Test-TcpkElectron) plus unsafe-<webview>-tag and wildcard-postMessage rules (electronjs.*). A fourth round (the USENIX Inspectron study) added the nodeIntegrationInWorkers / webviewTag / webSQL flags plus dangerous-command-line-switch and dynamic-executeJavaScript rules. This is the static counterpart the talk authors called for as future work -- TCPK still cannot PROVE a JS bug (no JS taint/AST engine), so these are leads, not confirmations. NEW Test-TcpkElectronFuses (A42): parses the @electron/fuses wire from the app binary (sentinel + version + state bytes) and reports insecure fuse states as CONFIRMED facts -- EnableCookieEncryption off (plaintext cookies), RunAsNode / EnableNodeCliInspectArguments on (node-exec / --inspect LOLBins), EnableEmbeddedAsarIntegrityValidation off (tamperable app.asar) -- the binary-hardening gap the Inspectron and SK-Shieldus studies flag, and one of the few Electron checks TCPK can PROVE rather than infer. A fifth round (the original Electronegativity checklist + the Altpeter thesis) added experimentalCanvasFeatures, insertCSS, --debug/--debug-brk switches, <webview blinkfeatures>, and an always-allow-permission-handler rule -- closing the last gaps from the foundational static-analysis references.

## v1.7.0

Report redesign + Electron/Chromium/Node bundled-runtime CVE detection + OWASP Desktop Top 10 mapping + machine-wide-attribution scoping + reliability fixes. Reports now LEAD with the risk: a correlated attack-path callout (from the exploit-chain engine), a confidence rollup, and finding cards rebuilt to put proof first -- CWE / ATT&CK / TASVS as compact tags, a computed CVSS v4.0 score + vector (no redundant severity word), distinct What / Impact / Why-here lines, the FULL path of every aggregated occurrence (not just the file name), a fixed Verify command for aggregated findings, and a demoted Audit-notes footer that keeps internal [TCPK]/[LLM] process notes out of the finding text. NEW bundled-runtime detection: an Electron app's embedded Electron / Chromium / Node version (a string in the main exe, invisible to deps.json) is now extracted and recorded (electron.runtime-version) and flagged electron.outdated-runtime when the embedded Chromium is majors behind the shipped baseline -- closing the biggest known-CVE blind spot for Electron / thick-client apps; with -OnlineCve the audit also queries OSV's npm ecosystem for electron@<version> and merges the advisories. FIXES: Get-AuthenticodeSignature (Microsoft.PowerShell.Security) is imported eagerly at module load so the signing / integrity checks no longer fail in the web-UI background-job runspace (and Test-TcpkLoadedModuleSignatures degrades to an honest Skipped finding if the host truly cannot load it); Test-TcpkCallsites now skips bundled native runtimes (libGLESv2 / ffmpeg / d3dcompiler / ...), removing a Chromium false-positive class -- and the SAME gating now covers the telemetry / cleartext-scheme / backend-endpoint scanners, so a domain baked into the bundled Chromium (e.g. google-analytics.com) or a stock helper-binary homepage (nsis.sf.net from the NSIS stub, int3.de from the stock elevate.exe) is no longer reported as the audited app's; the entropy scanner skips cert-pin / trust stores (cert-pins.json holds PUBLIC cert fingerprints, not secrets); callsites.insecure-temp gets a real CVSS v4.0 vector instead of the per-finding placeholder. NEW machine-wide-attribution scoping: OS / creds findings (firewall allow-rules, COM servers) are now path-anchored to the target's install dir via Test-TcpkPathUnderTarget plus a generic-token stopword list, so a thin updater folder no longer inherits unrelated Windows system entries (DesktopAppInstaller, SurfaceCaptureAPO, ...) as target findings. NEW OWASP Desktop Application Top 10 (2021) mapping: every finding carries a single best-fit DA category (Get-TcpkOwaspDa) shown in the HTML / Excel / SARIF / intel reports, and the older coarse DA items were de-duplicated out of the TASVS tags so the two no longer disagree on a card (an argv/session override is DA2 Broken Authentication, a disabled sandbox is DA6 Security Misconfiguration).

## v1.6.0

Live CVE option + confidence-segregated reports + secret-scan recall fixes. NEW opt-in -OnlineCve (Get-TcpkCveMatches / Invoke-TcpkAudit; off by default) queries the OSV API (api.osv.dev) for the shipped NuGet components on top of the offline catalog and merges the hits into the CycloneDX vulnerabilities[] -- sends only public package name + version, fails closed with no network. Exposed as an "online CVE (OSV)" checkbox in BOTH the desktop GUI (SBOM tab) and the web control panel (off by default; one tick covers the session). HTML reports now SEGREGATE by confidence: IL/dynamic-proven findings sort first, with an evidence-tier summary line and a "Confirmed only" filter, and the flagship Confirmed (IL) tier now has its own colour (it previously rendered grey like INFO). Secret-scan recall fixed: the binary/string scanner now also reads odd-byte-aligned UTF-16 strings (the odd view was decoded but never scanned), and a quick-literal pre-filter bug that silently skipped the AWS / GitHub fine-grained PAT / Stripe / Aptabase rules (it extracted regex syntax as the literal) is corrected -- those high-value key types are detected in files again. Plus false-positive hardening on the config / log / PII scanners (placeholder guards + IPv4 octet/range validation), a web-panel installed-app Find / Auto-Detect fix, and repo hygiene (a .gitattributes pinning LF).

## v1.5.0

Program-intelligence report + a local web control panel. NEW Export-TcpkReportIntel writes a self-contained, OFFLINE intel.html alongside the HTML/Excel/SARIF reports in every audit -- a dark dashboard that EXPLAINS the findings: a severity + confidence breakdown with the evidence ladder spelled out (Inferred = pattern match, Confirmed = verifiable fact, Confirmed (IL) = bytecode proof, Confirmed (dynamic) = observed at runtime), a classified recon endpoint map, and filterable per-finding cards (what/why, evidence, affected list, how-to-verify, fix, CWE / ATT&CK / TASVS / computed CVSS). No server, no CDN, no external assets -- one file you double-click. NEW Start-TcpkWebUi: a loopback-only web control panel that drives a DISCOVERY audit from the browser. Safe by construction -- it binds 127.0.0.1 only; every API call needs a per-session X-TCPK-Token custom header (a web page you visit cannot set it on a cross-origin request, so there is no localhost CSRF / DNS-rebind); the Host header is validated; and the gated exploit bucket is never reachable from the browser. It runs the audit as a background job with live progress, a streaming per-check log, and Pause / Resume / Cancel, then shows result tabs (Findings, Recon, SBOM, DLL Mitigation matrix, DLL Signing, Logs) and lets you download the HTML / Excel / SARIF / SBOM / intel reports (whitelisted, path-traversal-guarded). The AI-verify panel writes the chosen provider / model / key through to the audit (Set-TcpkLlmConfig) and has a Test AI button; an installed-app auto-detect picker fills the target. Launch it with the new TCPK-WebUI.bat (it prints the URL + token and stays open; Ctrl+C to stop) or Start-TcpkWebUi (optional -Token pins a stable URL).

## v1.4.0

Interprocedural taint + full-certificate reporting. The deterministic IL verifier (Confirm-TcpkCallsiteUsage) now follows source-to-sink taint ACROSS method boundaries, not just within the sink method itself: a helper that reads external input and returns it taints its caller, whether passed inline (Process.Start(ReadConfig())) or through a local (var x = ReadConfig(); Process.Start(x)); and a tainted FIELD is tracked cross-method -- input stashed in a field in one method (Configure) and read into a sink in another (Run) is marked Confirmed (IL). The cross-method signal is a cached fixpoint over the call graph plus per-method tainted-local and tainted-field dataflow, kept precise (direct assignment from a known source only) so the added recall does not re-introduce false positives. NEW: the code-signing matrix (Get-TcpkSigningMatrix) and its HTML / Excel / signing.json outputs now carry the FULL signer certificate -- Subject, Issuer, serial number, thumbprint, key size and EKU -- not just the common name. FIX: the embedded-PEM-key detector (secrets.pem-private-key and Test-TcpkKeyMaterial) now matches legacy ENCRYPTED PKCS#1 keys whose RFC1421 Proc-Type / DEK-Info header lines previously broke the body scan and hid the key. The optional LLM judge now locates the method behind a generic callsite finding by the sink API it invokes (via a shared sink map kept in lock-step with the deterministic verifier), so it annotates findings whose method name says nothing about the weakness.

## v1.4.1

Multi-target sweep + a full Electron/JS coverage round + dynamic confirmation + classified recon + broader target formats. NEW Invoke-TcpkSweep audits an app that is installed across several folders in ONE call: pass an explicit -Target list and/or -AppName to auto-discover every install location (Programs / Local / Roaming / Program Files / ProgramData), run the full audit per location into its own subfolder, and get a merged sweep-summary.html + sweep-summary.json + sweep-findings.json across all of them, with a -FailOn gate spanning the whole sweep. The single-target Invoke-TcpkAudit is unchanged -- the sweep is a thin orchestration layer on top, so the proven audit path stays simple. Electron config detection is now COMMENT-AWARE: a renderer-security flag (webSecurity / sandbox / nodeIntegration / contextIsolation) that only appears in a JS comment no longer fires, and a match is marked Confirmed only inside a webPreferences / BrowserWindow context (Inferred otherwise) -- removing a false-positive class. Electron preload analysis now inventories the contextBridge surface (exposeInMainWorld) and flags over-broad exposure -- raw ipcRenderer, a caller-supplied channel passthrough, or a Node/Electron primitive handed to the renderer (electron.bridge-*). It also maps the deep-link / file-association / command-line surface -- a registered custom URI scheme, a file-type open-command handler, and command-line session/credential overrides (--host / --token / ...) reachable via a crafted shortcut, deep link, or forwarded second-instance argument (electron.custom-protocol / file-assoc-handler / argv-session-override). It inventories the main-process IPC handler surface (ipcMain.handle/on) and flags handlers with no event.senderFrame / sender-origin validation (electron.ipc-surface / electron.ipc-no-sender-validation). It flags the app's own unsafe archive extraction when no path-containment guard is present (electron.archive-zip-slip) and an embedded HTTP server bound to all interfaces / with permissive CORS (electron.local-server-exposed). And Test-TcpkSignature now cross-checks signing: binaries that are unsigned DESPITE a code-signing / notarization pipeline reference in the bundle are flagged (authenticode.unsigned-despite-pipeline). The dev-artifact scan now also flags INTERNAL spec / threat / QE docs leaked into a shipped bundle (Gherkin acceptance criteria, user-story IDs, source-tree paths, CI/build references) via devartifact.internal-docs, scanning shipped markdown / text and inside the asar. NEW (GATED) dynamic confirmation: Invoke-TcpkDynamicConfirm (Verify bucket, behind Enable-TcpkExploit -Acknowledge + -ConfirmDynamic) launches the target with a command-line host/token override pointed at a TCPK loopback listener and OBSERVES whether the app connects -- upgrading the inferred argv-override finding to Confirmed (dynamic). Benign by design (a loopback connection + a random sentinel, no code execution); the target is launched minimized and killed when the probe ends. This is the first slice of a dynamic-evidence harness that turns inferred Electron/JS findings into demonstrated ones. RECON: the target-profile network endpoints are now normalized and CLASSIFIED (first-party / telemetry / cloud-storage / cdn / auth / update) with risk flags (cleartext, raw-ip, private-ip, internal, non-prod) and deduped into an EndpointMap, so the recon section shows WHO the app talks to and HOW. INPUT FORMATS: the audit now unwraps more target types automatically -- an MSI (msiexec /a administrative install, no system changes), a ZIP (safe, zip-slip-guarded extraction), and (as before) MSIX/AppX -- so you can point -Target straight at an installer/archive instead of extracting it first; a directory or single EXE is scanned as-is, and any unwrap failure degrades to scanning the file.

## v1.3.0

Reporting clarity. NEW DLL Signing matrix (Get-TcpkSigningMatrix): an information-only per-DLL view of code-signing status (SIGNED / CATALOG / UNSIGNED / TAMPERED / UNTRUSTED + signer), surfaced as a new GUI "DLL Signing" tab, an HTML signing table, an Excel "DLL Signing" sheet, and a signing.json sidecar -- the signing counterpart to the DLL hardening matrix. NEW finding aggregation: multiple occurrences of the SAME rule (same RuleId + Severity + Confidence) are now collapsed into ONE finding whose Affected[] lists every occurrence (e.g. six cleartext http:// endpoints become one finding affecting six URLs), so the report shows distinct vulnerabilities instead of one row per file/URL (use Resolve-TcpkFindings -NoAggregate to keep them separate). NEW deterministic IL verification (Confirm-TcpkCallsiteUsage): for callsites.* AND deser.* findings it reads the IL with Mono.Cecil and applies a bounded source-to-sink taint check across both managed and P/Invoke (native) sinks -- it marks a finding Confirmed (IL) when external input (a file / registry / network / IPC / HTTP-request source in the method, or a caller parameter) reaches the sink, Likely-FP (IL) when the API is never actually invoked (string-only match) or is called only with constant arguments, and leaves a reachable-but-unproven dynamic call at its original confidence with a review note rather than over-claiming. Deserialization is confirmed when an unsafe-formatter Deserialize/ReadObject is actually invoked; P/Invoke command execution (CreateProcess / WinExec / ShellExecute) and capability APIs (keyboard hook / screen capture / token impersonation) are matched by method name, so a declared-but-never-called native capability is demoted to INFO. Separates real bugs from false positives, no model required, and runs before the LLM so reports inherit the verdict. CHANGE: missing binary hardening (ASLR/DEP/CFG/HighEntropyVA) is now reported as POSTURE in the DLL Mitigation Matrix only, NOT as per-DLL findings -- a missing mitigation is defense-in-depth, not an exploitable bug, and per-DLL findings inflated severity; run Test-TcpkPeMitigations directly if you need them as findings. GUI: the "AI-verify findings" pass now runs INLINE inside the audit (single AI-aware report generation, no write-then-rewrite); fixed -AllowCloudLlm so it actually opens the cloud gate for a cloud provider. Also in v1.3.0 -- coverage-gap features from a thick-client methodology gap-analysis. NEW single-file (.NET PublishSingleFile) bundle extraction: the audit detects a single-file apphost, extracts the managed assemblies bundled inside the .exe (decompressing where needed), and re-runs the managed static checks against them, so secret / callsite / TLS-bypass / deserialization / CVE scanning is no longer blind on single-file apps (Expand-TcpkSingleFile is also available standalone). NEW Test-TcpkUiLeakSurface (A37): flags missing screen-capture protection (SetWindowDisplayAffinity) on sensitive-input UIs, and clipboard writes with no Windows Clipboard History / Cloud Clipboard exclusion. NEW Test-TcpkBrowserTokenStore (D08): finds the Chromium / Electron / NW.js cookie + token store and reports whether its key is App-Bound Encrypted (Chrome 127+) or plain DPAPI (the infostealer primitive). NEW Test-TcpkTauriConfig (A38): audits tauri.conf.json (v1 + v2) for missing CSP, allowlist.all, shell / fs access, remote IPC, and unsigned / cleartext updater. NEW Test-TcpkRpcChannels (F10): flags insecure gRPC credentials and cleartext SignalR hubs / gRPC targets. NEW Test-TcpkCsvInjection (A39, CWE-1236): flags CSV / Excel export sinks (CsvHelper / ClosedXML / EPPlus / NPOI / Office Interop / json2csv) that ship with no formula-character neutralization, so an exported field starting with = + - @ could run as a spreadsheet formula. Native coverage: the unsafe-CRT scan (Test-TcpkUnsafeNativeApis) now also catches the SDL-banned A/W-decorated Win32 helpers (lstrcpyW / StrCpyW / StrCatW / wsprintfW / wvsprintfW) and the no-null-terminate printf family (_snprintf / _vsnprintf / _snwprintf / _vsnwprintf) that the old word-boundary pattern missed; and the DLL hardening matrix gains a GS column (/GS stack cookie, read from the load-config SecurityCookie) across the GUI, HTML and Excel. The thick-client checklist grows to 55 cases (TC55 = CSV / formula injection). Recon now fingerprints Tauri and Flutter desktop apps. NEW Test-TcpkAppStack (A40): fingerprints the application technology stack (Python PyInstaller / Nuitka, Go, Rust-native, .NET MAUI / Avalonia / WinUI 3, Qt, NW.js) and states per stack what the managed-IL analysis can and cannot reach, so a Python or Go app no longer reads as clean merely because nothing was decompiled. NEW SARIF 2.1.0 export (Export-TcpkReportSarif -> report.sarif): an audit now ingests into GitHub Advanced Security / Azure DevOps code scanning, ranked by the computed CVSS v4.0 score. PERF: the IL verifier caches the parsed Mono.Cecil assembly per file, so a multi-sink rule no longer re-reads the same DLL once per sink. Also in v1.3.0 -- model-agnostic AI. The AI backend now supports any provider and any model: added Google Gemini and xAI Grok alongside Ollama (local), Claude, OpenAI and DeepSeek, plus a custom option for any other OpenAI-compatible endpoint. The model field is free-text -- the hardcoded model dropdown lists were removed, so you type any model the provider exposes, or click Test AI to load the live list from your key. Gemini and Grok use the OpenAI chat-completions dialect with Bearer auth, so they need no special handling. GUI fix: disabled buttons (Open HTML report, Open Excel report, Open output folder, Pause) rendered with near-invisible grey text on the dark theme and are now owner-drawn with a legible muted label. Also new in this line: Pause/Resume audit control (the audit holds at the next check boundary so you can make changes on the target, then resume).

## v1.2.0

Computed CVSS v4.0 base scores -- a faithful port of the FIRST.org reference algorithm + macrovector lookup table assigns a real, derived score (not an estimate) per finding via attack-archetype vectors, so a LOCAL issue is no longer mislabelled with a network attack vector. TLS cert-validation-bypass findings now carry the exact location (assembly / namespace / type / method signature / metadata token / call site / IL proof) for direct ILSpy/dnSpy navigation. Optional inline LLM triage in Invoke-TcpkAudit via -EnableLlm (local-only by default; -AllowCloudLlm to permit a cloud backend); the GUI AI pass warns before sending decompiled IL to a cloud provider. New: an Excel "Checklist" sheet auto-correlates findings to a 54-case thick-client test plan (honest auto-status; the tester sets the final PASS/FAIL). New detections (data-driven callsite rules): dynamic XAML / ObjectDataProvider RCE gadget (CWE-502/94), UAC-bypass registry hijack keys (Fodhelper / sdclt / eventvwr class, CWE-250/269), and the COM elevation moniker. Fix: triage no longer demotes an IL-proven CRITICAL cert-bypass when a weaker callsite rule fires on the same file (the proven verdict wins). Reliability fix: the UTF-16 string scan now decodes both byte alignments, so wide string literals at odd file offsets are no longer missed (improves secrets / endpoints / callsites across the board). CVE fix: the native/embedded matcher no longer mis-attributes statically-linked CVEs (zlib / libwebp) to asset files -- the DLL inventory is filtered to real binaries (the Get-ChildItem -Include + -LiteralPath gotcha) and the embedding-host names are anchored (a bare "nw" no longer matches "appicoNWideTile.png"). SBOM is now CVE-aware: managed components carry the true NuGet package id + version from deps.json (accurate pkg:nuget purls, so sbom.cdx.json is consumable by Dependency-Track / Grype / OSV), and the CycloneDX output embeds a vulnerabilities[] array linking the CVE matches to the affected component bom-ref. GUI: two new tabs, SBOM (every shipped component with its purl, SHA-256 and matched CVEs) and DLL Mitigation Matrix (per-DLL ASLR / DEP / CFG / HighEntropyVA / SafeSEH / ForceIntegrity, colour-coded), populated from the sbom.cdx.json and a new hardening.json sidecar. Launcher: hardened module-path resolution (probes the exe/working dir, not just PSScriptRoot); TCPK.bat is the recommended launcher. Docs: new README.md with a GUI screenshot + the 54-case coverage table; supported targets clarified (MSIX / MSI / ClickOnce / portable; thin-client = client-side binaries).

## v1.0.0

First stable release. across buckets A-L. Application-aware registry/OS search (multi-term identity derivation), Confirm- bucket (Mono.Cecil IL-proof of TLS-bypass/deserialization/callsites), session-handling, package-manifest CVEs, Java-archive and Electron-asar unpacking, dev-artifact detection, file-system snapshot/diff, and a gated live TLS-handshake probe. Reporting is CVSS v4.0 with MITRE ATT&CK and OWASP TASVS / Desktop App Top 10 mapping (Get-TcpkTasvsMap). Coverage aligned to OWASP TASVS v1.8. See docs\CHECKS.md.
