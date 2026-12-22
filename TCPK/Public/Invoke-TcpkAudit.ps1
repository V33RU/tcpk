function Invoke-TcpkAudit {
<#
.SYNOPSIS
    Run every TCPK check against a target and write reports.

.DESCRIPTION
    The top-level audit driver. Dispatches every Discovery cmdlet against
    the supplied path, collects findings, prints a per-check progress line,
    and writes HTML + JSON + Markdown reports to the output directory.

    Checks that throw produce a single 'meta.cmdlet-failed' finding rather
    than aborting the audit.

.PARAMETER Target
    What to audit. Accepts: an install / extracted directory; a single EXE/DLL; or a
    sealed container that TCPK unwraps automatically -- MSIX/AppX (Expand-TcpkMsix),
    MSI (msiexec /a administrative install), or ZIP (safe, zip-slip-guarded extraction).
    NSIS / Inno / other installers are not auto-unwrapped: extract them first, then point
    -Target at the folder.

.PARAMETER ProcessName
    Optional. If supplied, runtime checks (Phase 5+) will target the
    running process. Currently no-op until Phase 5 cmdlets land.

.PARAMETER PackageName
    Optional. Used by Test-TcpkInstalledPackage (Phase 3) when present.

.PARAMETER OutDir
    Directory to write reports into. Created if missing.

.PARAMETER Acknowledge
    Skip the interactive authorization prompt. Equivalent to typing 'yes'.

.PARAMETER FailOn
    INFO/LOW/MEDIUM/HIGH/CRITICAL -- throws at the end if any finding meets
    or exceeds the threshold (useful in CI).

.PARAMETER EnableLlm
    Run the optional LLM Stage-2 (Invoke-TcpkLlmCodeJudgment) inline after triage.
    It annotates the Confidence of code-construct findings (callsites / tls-bypass /
    deser / xxe / webview2) with an '(LLM)' verdict; it never changes Severity.
    Local-only by default: if the configured provider is a CLOUD backend it is
    skipped (the decompiled IL would leave the machine) unless -AllowCloudLlm is
    also supplied. No-op with a warning if no backend is reachable.

.PARAMETER AllowCloudLlm
    Permit -EnableLlm to use a CLOUD LLM provider, sending decompiled IL off-box.
    Only use this when the engagement allows the target's code to leave the machine.

.PARAMETER Offline
    Skip the online CVE lookup. By default the audit matches the shipped components against
    OSV (package ecosystems), NVD (native libraries and runtimes, by CPE) and the CISA KEV
    list, reads advisories from the GitHub repositories of third-party NuGet packages (the public
    owner/repo name goes to api.github.com), and checks NuGet packages on api.nuget.org for an owner deprecation and against their
    latest stable version, sending only package and CPE identifiers (name + version; the
    version check sends the NuGet id alone), never findings, secrets, file contents or the
    target name. A NuGet id read from a DLL with no manifest is its assembly name, which can be
    the vendor's own. Use -Offline on a host without internet access. TCPK ships no offline CVE
    data, so an -Offline run performs no CVE matching, no deprecation check and no version
    check at all, and the console, the HTML report and the SBOM say it was skipped because
    -Offline was set.

.PARAMETER OnlineCve
    Accepted for scripts written before CVE matching became the default. -OnlineCve (true)
    has no effect: the lookup runs unless -Offline is set. An explicit -OnlineCve:$false is
    the old way to keep CVE matching off and is still honoured: the lookup is skipped as with
    -Offline, and a warning says to use -Offline instead. When -OnlineCve and -Offline are
    both passed, -Offline wins and a warning says so.

.PARAMETER RefreshCve
    Fetch every OSV advisory record again instead of reusing a cached record whose
    'modified' date the live advisory list confirmed. Passed to Get-TcpkCveMatches
    -RefreshCve. No effect with -Offline.

.PARAMETER MaxDeprecationChecks
    Most NuGet package versions checked for a deprecation on api.nuget.org (default 1000).
    Passed to Get-TcpkCveMatches -MaxDeprecationChecks. The console line 'NuGet deprecation:'
    and an INFO deps.nuget-deprecation-incomplete finding say how many were not checked;
    raise this for an app with more NuGet packages. No effect with -Offline.

.PARAMETER MaxOutdatedChecks
    Most NuGet package ids looked up on api.nuget.org for their latest stable version (default
    1000, one request per id, only the id is sent). Passed to Get-TcpkCveMatches
    -MaxOutdatedChecks, whose help has the rules. A package version behind the latest stable is
    an INFO deps.nuget-outdated finding: a security package (Cryptography, Security, Identity,
    Auth, Ssl, Tls or WebView in the id) one major or more behind, any other package two or
    more. Security packages whose major follows the .NET release (a heuristic) are reported two
    majors behind or when behind the newest release of their own major. The console line
    'NuGet version check:' says how many ids were not checked and why; raise this for an app
    with more NuGet packages. No effect with -Offline.

.EXAMPLE
    Invoke-TcpkAudit -Target 'C:\Path\To\App.msix' -OutDir .\out\App -Acknowledge

.EXAMPLE
    # audit + local AI triage in one run (Ollama):
    Invoke-TcpkAudit -Target 'C:\App' -Acknowledge -EnableLlm

.OUTPUTS
    [TcpkFinding[]] -- the full collected pipeline, after writing reports.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [string]$ProcessName,
        [string]$PackageName,
        [string]$PackageFamilyName,
        [string]$OutDir,
        [switch]$Acknowledge,
        [switch]$EnableDeepRuntime,
        [switch]$EnableLlm,
        [switch]$AllowCloudLlm,
        # PRECISION: return only PROVEN findings (a Confirmed* tier). Inferred 'leads' are still
        # written to the reports (which segregate by confidence), but are excluded from the
        # returned pipeline -- so a CI / scripted run acts on verified bugs, not pattern hits.
        [switch]$ConfirmedOnly,
        [string]$PauseSignalPath,
        [ValidateSet('INFO','LOW','MEDIUM','HIGH','CRITICAL')][string]$FailOn,
        # Scan profile. Full/Standard run every check; Quick skips the slow, whole-machine
        # OS-integration / persistence enumeration to focus on the target app (named
        # -ScanProfile, not -Profile, to avoid shadowing the automatic $Profile variable).
        [ValidateSet('Quick','Standard','Full')][string]$ScanProfile = 'Full',
        # Wall-clock ceiling for any ONE check, in seconds. Checks with per-file loops stop
        # cleanly at the deadline and report what they did not reach; they keep the findings
        # already produced. 0 disables the budget, which is the old unbounded behaviour and
        # is only sensible when you know the target is small.
        [ValidateRange(0, 86400)][int]$CheckBudgetSec = 300,
        # Online CVE matching runs by default: shipped package identifiers (name+version) go to
        # OSV (api.osv.dev), native libraries and runtimes go to NVD by CPE, and matches are
        # checked against the CISA KEV list. No findings/secrets/target name leave the box,
        # only public identifiers. -Offline skips the step, and then NO CVE matching runs at
        # all: TCPK ships no offline CVE data, and the report and console say so.
        [switch]$Offline,
        # The old opt-in switch, kept so existing scripts still bind. True has no effect and
        # -Offline wins over it; an explicit -OnlineCve:$false still turns the lookup off.
        [switch]$OnlineCve,
        # Re-fetch every OSV advisory record instead of reusing a cached one (Get-TcpkCveMatches).
        [switch]$RefreshCve,
        # Most NuGet package versions checked for a deprecation on api.nuget.org (Get-TcpkCveMatches).
        [ValidateRange(0, 100000)][int]$MaxDeprecationChecks = 1000,
        # Most NuGet package ids looked up on api.nuget.org for their latest stable version (Get-TcpkCveMatches).
        [ValidateRange(0, 100000)][int]$MaxOutdatedChecks = 1000,
        # Auto-attach: when -ProcessName is NOT supplied, TCPK tries to find the target's own
        # running process (install-dir exe intersected with the running process list, kept only
        # when the process image is under the target) so the
        # live-process (Bucket E) checks fire automatically. -NoAutoProcess disables that; an
        # explicit -ProcessName always wins.
        [switch]$NoAutoProcess,
        # Self-elevation: if set AND the current session is not elevated, relaunch the same
        # audit as admin via UAC (Start-Process -Verb RunAs) so the elevation-gated checks
        # (Defender exclusions, deeper ACLs) actually run. Never auto-elevates without this.
        [switch]$Elevate,
        # Launch-and-observe: when the target is NOT already running, EXECUTE its main exe
        # (minimized) so the bucket-E live-process checks have something to observe, then stop
        # it at the end. Requires -Acknowledge (it runs the target binary); authorized/lab use
        # only. An already-running instance or an explicit -ProcessName is observed instead.
        [switch]$LaunchTarget,
        # Skip the redundancy correlation pass after aggregation.
        # Use this to reproduce a past report exactly.
        [switch]$NoCollapse,
        # Scan the code of bundled third-party packages too (NuGet DLLs such as Newtonsoft,
        # log4net or BouncyCastle, native packages such as libcrypto or libsodium, Python
        # site-packages and node_modules JS), not only their versions for known CVEs. The .NET
        # runtime / Windows platform assemblies and the browser and C runtimes stay excluded.
        # Each finding in package code names the package in its title; TCPK does not check
        # whether the application reaches that code. Off by default.
        [switch]$IncludeThirdParty
    )

    # --- preflight ---
    if (-not (Test-Path -LiteralPath $Target)) {
        throw "Target not found: $Target"
    }

    # CVE matching runs unless -Offline is set. Everything below reads $cveOnline, never the
    # two switches. -OnlineCve is accepted for old scripts: true changes nothing, and an
    # explicit -OnlineCve:$false (as in -OnlineCve:$useNet) was the opt-out before the lookup
    # became the default, so it still keeps identifiers on the box.
    $cveOnline = -not $Offline
    if ($Offline -and $OnlineCve) {
        Write-Warning '-OnlineCve and -Offline were both set: -Offline wins, CVE matching is skipped.'
    } elseif (-not $Offline -and $PSBoundParameters.ContainsKey('OnlineCve') -and -not $OnlineCve) {
        Write-Warning '-OnlineCve:$false is read as -Offline: CVE matching is skipped and nothing is sent to OSV, NVD or CISA KEV. Use -Offline instead; -OnlineCve is deprecated.'
        $cveOnline = $false
    }

    # Authorization gate
    if (-not $Acknowledge) {
        Write-TcpkBanner -Target $Target
        $resp = Read-Host "Are you authorized to test this target? [y/N]"
        if ($resp -notmatch '^(y|yes)$') {
            Write-TcpkInfo "Aborted by operator."
            return
        }
    } else {
        Write-TcpkBanner -Target $Target
        Write-TcpkInfo "Authorization acknowledged via -Acknowledge."
    }

    # Default OutDir under <tool folder>\work\out\<target-leaf>_<date>.
    # It used to be CWD-relative, so reports landed wherever the operator's prompt happened
    # to be standing and did not travel with the tool. A report can contain real recovered
    # secrets, so it belongs with everything else TCPK produces, under one removable folder.
    if (-not $OutDir) {
        $leaf = Split-Path -Leaf $Target
        $stamp = (Get-Date).ToString('yyyy-MM-dd')
        $OutDir = Get-TcpkWorkDir -Kind 'out' -Leaf "${leaf}_${stamp}" -NoCreate
    }
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

    # --- self-elevation (opt-in via -Elevate): relaunch as admin so elevation-gated checks
    # (Defender exclusions, deeper ACLs) actually run. Never auto-elevates without the flag.
    # On a successful relaunch the parent waits, then returns the elevated child's findings.
    # On UAC decline / failure it falls through and continues NON-elevated (coverage.json will
    # show the NeedsElevation rows). ---
    $isElevated = $false
    try {
        $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    } catch { }
    if ($Elevate -and -not $isElevated) {
        Write-TcpkInfo "Self-elevation requested (-Elevate); session is not elevated. Relaunching as admin via UAC..."
        $fwd = @{}
        foreach ($k in $PSBoundParameters.Keys) { if ($k -ne 'Elevate') { $fwd[$k] = $PSBoundParameters[$k] } }
        $fwd['OutDir'] = $OutDir
        $fwd['Acknowledge'] = $true
        # Forward the CVE decision as -Offline. Only present switches are written below, so an
        # -OnlineCve:$false would be dropped and the elevated child would run the lookup.
        if (-not $cveOnline) { $fwd['Offline'] = $true; $fwd.Remove('OnlineCve') }
        $manifest = Join-Path $script:TcpkRoot 'TCPK.psd1'
        # Build a self-contained launcher (.ps1) -- avoids all -Command quoting pitfalls. A value
        # goes inside '...': PowerShell also ends that at U+2018-U+201B, which a folder name can
        # hold, so every single-quote character is doubled, not only '.
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('$p = @{')
        foreach ($k in $fwd.Keys) {
            $v = $fwd[$k]
            if ($v -is [switch]) { if ($v.IsPresent) { [void]$sb.AppendLine("  $k = `$true") } }
            elseif ($v -is [bool]) { [void]$sb.AppendLine("  $k = `$" + $v.ToString().ToLowerInvariant()) }
            else { [void]$sb.AppendLine("  $k = '" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent("$v") + "'") }
        }
        [void]$sb.AppendLine('}')
        [void]$sb.AppendLine("Import-Module '" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($manifest) + "' -Force")
        [void]$sb.AppendLine('Invoke-TcpkAudit @p')
        $launcher = Join-Path $OutDir '_tcpk-elevated-launch.ps1'
        # With a BOM: powershell.exe reads a script without one in the ANSI code page, where the
        # bytes of a UTF-8 letter can turn into a single quote. PowerShell 6+ writes UTF8 without.
        $enc = 'UTF8'
        if ($PSVersionTable.PSVersion.Major -ge 6) { $enc = 'utf8BOM' }
        Set-Content -LiteralPath $launcher -Value $sb.ToString() -Encoding $enc
        $relaunched = $false
        try {
            $proc = Start-Process powershell.exe -Verb RunAs -PassThru -Wait `
                -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $launcher -ErrorAction Stop
            $relaunched = $true
            Write-TcpkInfo "Elevated audit finished (exit $($proc.ExitCode)). Reading its reports from $OutDir."
        } catch {
            Write-TcpkInfo "Elevation declined or failed ($($_.Exception.Message)); continuing NON-elevated. Elevation-gated checks will be flagged in coverage.json."
        }
        if ($relaunched) {
            $jf = Join-Path $OutDir 'findings.json'
            if (Test-Path -LiteralPath $jf) {
                # , (@(...)) around a PS 5.1 ConvertFrom-Json double-nested the result:
                # @() wrapped the non-enumerated array once, the unary comma again. The
                # caller got an array containing an array containing the findings.
                try { return , (Read-TcpkFindingsJson -Path $jf) } catch { return }
            }
            return
        }
    }

    # Unwrap a sealed container target (MSIX / MSI / ZIP) to a folder to scan; a directory,
    # a single exe, or anything else is scanned as-is. Degrades to $Target on any failure.
    $expanded = try { Expand-TcpkTarget -Path $Target } catch { $Target }

    # --- application-identity search terms (drives the OS / registry bucket) ---
    # Apps store data under product codes, CLSIDs, ProgIDs and brand names that
    # differ from the package name, so we search for a SET of terms derived from
    # the app's own identity (manifest + main exe), not just a hand-typed -PackageName.
    $idTerms = @(Get-TcpkIdentityTerms -Path $expanded -Extra $PackageName)

    # --- collected findings ---
    # List[object], not List[TcpkFinding]. After PowerShell drops its cache of compiled scripts (about
    # 1000 other scripts), Import-Module -Force makes a new TcpkFinding class, while the generic type
    # still resolves to a list of the old one and every Add throws. The cast at each Add keeps
    # anything that is not a finding out of the list.
    $all = [System.Collections.Generic.List[object]]::new()

    # Pre-flight: can we actually READ the target? Program Files\WindowsApps grants read to
    # TrustedInstaller and SYSTEM only, so an admin PowerShell still gets Access Denied on the
    # recursive walk. Every downstream check would then see zero files and the audit would
    # print "audit complete -- 0 findings" without ever having read a byte. That is exactly
    # the false-clean the tool exists to prevent.
    #
    # The whole block is wrapped in try/catch as defense in depth: an earlier revision used
    # -match with a path containing '\Program', which .NET regex parses as an invalid \P
    # escape and throws on compile. That killed the entire audit before any check ran. A guard
    # that can abort the run it exists to protect is worse than no guard, so any failure here
    # degrades to "assume readable, run everything, and trust the coverage summary" instead.
    $sawAny = $true                # default: run checks; only the guard downgrades this
    try {
        $sawAny = $false
        if (Test-Path -LiteralPath $expanded -PathType Container) {
            try {
                $sawAny = [bool](Get-ChildItem -LiteralPath $expanded -File -Recurse -ErrorAction SilentlyContinue |
                    Select-Object -First 1)
            } catch { $sawAny = $false }
        } elseif (Test-Path -LiteralPath $expanded -PathType Leaf) {
            $sawAny = $true
        }
    } catch {
        # If the guard itself fails, keep going. The coverage line will still say what ran.
        Write-TcpkInfo "Target-readable pre-flight errored ($($_.Exception.Message)); continuing with the audit."
        $sawAny = $true
    }
    if (-not $sawAny) {
        # -like, not -match: the path contains literal backslashes, and -match would
        # need every one escaped ('\Program' would parse as an invalid \P escape and
        # throw ArgumentException during regex compile, aborting the whole audit).
        $isWinApps = ("$expanded" -like '*\Program Files\WindowsApps\*')
        $reason = if ($isWinApps) {
            'Target is under Program Files\WindowsApps, which grants read only to TrustedInstaller and SYSTEM. An elevated Administrator PowerShell still gets Access Denied. Copy the folder to a readable location and re-target, or supply the .msix package before install and let Expand-TcpkTarget unpack it.'
        } else {
            'The target directory returned zero files to Get-ChildItem. Either the path is empty, or the ACL blocks reading. Nothing was scanned.'
        }
        $all.Add((New-TcpkFinding -Module 'meta' -RuleId 'scan.target-unreadable' `
            -Severity 'HIGH' -Confidence 'Confirmed' `
            -Title "Target unreadable, no analysis was performed" `
            -File $expanded -Evidence "path=$expanded winapps=$isWinApps" `
            -Description $reason `
            -Fix 'Re-run against a readable copy. See the finding description for the specific reason.'))
        Write-TcpkInfo "Target $expanded returned zero files. Emitting scan.target-unreadable and stopping. See the finding for the fix."
        # Fall through to reporting so the finding lands in HTML / JSON / SARIF instead of being lost.
    }

    # Quick profile: skip the slow, whole-machine OS-integration / persistence enumeration
    # (these scan the SYSTEM, not the target) so a fast pass focuses on the app itself.
    # Full/Standard leave this empty -> every check runs (unchanged default behavior).
    $quickSkip = @(
        'Test-TcpkRegistryFootprint','Test-TcpkRegistryAcl','Test-TcpkRegistryValues',
        'Test-TcpkFirewallRules','Test-TcpkAvExclusions','Test-TcpkServiceBinaryAcl',
        'Test-TcpkServicePermissions','Test-TcpkUnquotedServicePath','Test-TcpkAutoStart',
        'Test-TcpkProgramDataAcls','Test-TcpkScheduledTaskAcl','Test-TcpkWmiPersistence',
        'Test-TcpkProtocolHandlers','Test-TcpkShimCache','Test-TcpkAppPaths',
        'Test-TcpkIfeoHijack','Test-TcpkComObjects','Test-TcpkKernelDrivers',
        'Test-TcpkCwdDllHijack',
        'Test-TcpkBundledDllReplace',
        'Test-TcpkComHostContext',
        'Test-TcpkServicePayload',
        'Test-TcpkTaskDllTargets',
        'Test-TcpkUpdaterStaging',
        'Test-TcpkLogonLaunchers',
        'Test-TcpkMsiRepairSurface',
        'Test-TcpkTrustStore','Test-TcpkNamedPipes','Test-TcpkNamedPipeDacl'
    )

    # --- post-check stage runner ---
    # The budget is armed inside _RunCheck and cleared on BOTH its exit paths, and
    # Test-TcpkCheckBudgetExpired returns $false on a null deadline. So once the check loop
    # ends, every downstream guard is a no-op -- including the central one in Get-TcpkPeFiles
    # that ~69 checks rely on. The report-building stages that run after the loop (SBOM
    # hashing, PE hardening, the signing matrix) are exactly the PE-heavy, Authenticode-heavy
    # work the budget exists to bound, and they were running unbounded and silent.
    #
    # This arms the same cooperative budget per stage, so a stall in one stage cannot eat the
    # others' time, and resets the heartbeat so a slow stage still describes itself.
    function _RunStage([string]$Name, [scriptblock]$Block) {
        if ($CheckBudgetSec -gt 0) { Start-TcpkCheckBudget -Seconds $CheckBudgetSec } else { Clear-TcpkCheckBudget }
        Reset-TcpkHeartbeat
        Write-TcpkProgress -Id 1 -Activity 'TCPK audit' -Status ("building {0} ..." -f $Name)
        try   { & $Block }
        finally {
            if (Test-TcpkCheckBudgetExpired) {
                Write-Information -MessageData ("  {0,-36}  stopped at the {1}s budget (partial)" -f $Name, $CheckBudgetSec) -InformationAction Continue
                Write-TcpkLog -Level WARN -Component $Name -Message "stopped at the ${CheckBudgetSec}s budget; result is partial" | Out-Null
                try { Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Name (post-check stage, ${CheckBudgetSec}s budget)" } catch { }
            }
            Clear-TcpkCheckBudget
        }
    }

    # --- per-check runner ---
    function _RunCheck([string]$Name, [scriptblock]$Block) {
        # Quick profile: skip the slow whole-machine OS-integration checks above.
        if ($ScanProfile -eq 'Quick' -and ($quickSkip -contains $Name)) {
            Write-Information -MessageData ("  {0,-36}  skipped (Quick profile)" -f $Name) -InformationAction Continue
            Write-TcpkLog -Level INFO -Component $Name -Message 'skipped (Quick profile)' | Out-Null
            Add-TcpkCoverage -Name $Name -Status 'SkippedQuickProfile'
            return
        }
        # Cooperative pause: while the GUI's pause-signal file exists, hold here at the
        # check boundary (capped at 30 min so a stale flag can't hang the audit forever).
        # No PauseSignalPath (CLI default) -> never pauses.
        if ($PauseSignalPath -and (Test-Path -LiteralPath $PauseSignalPath)) {
            Write-Information -MessageData "  [PAUSED] audit held before '$Name' -- make your changes, then click Resume." -InformationAction Continue
            $psw = [System.Diagnostics.Stopwatch]::StartNew()
            while ((Test-Path -LiteralPath $PauseSignalPath) -and $psw.Elapsed.TotalMinutes -lt 30) { Start-Sleep -Milliseconds 400 }
            Write-Information -MessageData "  [RESUMED] continuing audit." -InformationAction Continue
        }
        Write-TcpkLog -Level DEBUG -Component $Name -Message 'start' | Out-Null
        # Live "current check" indicator (parent bar) -- so a slow check shows it is RUNNING,
        # not frozen. The result line still prints on completion below.
        Write-TcpkProgress -Id 1 -Activity 'TCPK audit' -Status ("running {0} ..." -f $Name)
        try {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            # Arm the cooperative budget for this check. Checks with per-file loops consult
            # it and stop cleanly, keeping what they already found; checks that ignore it are
            # unaffected. See Start-TcpkCheckBudget for why this is not a hard timeout.
            if ($CheckBudgetSec -gt 0) { Start-TcpkCheckBudget -Seconds $CheckBudgetSec } else { Clear-TcpkCheckBudget }
            Reset-TcpkHeartbeat
            $r = & $Block
            $sw.Stop()
            $count = if ($r) { @($r).Count } else { 0 }
            if ($r) { foreach ($f in @($r)) { $all.Add([TcpkFinding]$f)
                # Live-stream each finding on the information stream: the web workbench /
                # control-panel job captures it via `6>&1`, while the CLI (default silent
                # InformationPreference) does not print it. Reports + return value unchanged.
                try { Write-Information -MessageData ("TCPKFND`t{0}`t{1}`t{2}`t{3}" -f "$($f.Severity)","$($f.Confidence)","$($f.RuleId)",(("$($f.Title)") -replace "[`t`r`n]+",' ')) } catch { }
            } }
            # One line per check, and it has to carry enough to triage from.
            # The severity tally is the addition that matters: "47 findings" and "1 finding"
            # read identically in a count column even when the 47 are all INFO and the 1 is a
            # CRITICAL. Hosts parse this line -- see Step-ProgressFromLog in Start-TCPKGui.ps1
            # -- so the shape "<name> <n> findings"
            # is a contract, not just layout. Width 36 fits the longest registered check name
            # ("Test-TcpkReflectionLoading (bundle)", 35) without pushing the columns out.
            $msg = "  {0,-36} {1,4} findings   {2,-20} {3,8}" -f `
                   $Name, $count, (Get-TcpkSeverityTally -Findings @($r)), (Format-TcpkElapsed $sw.Elapsed)
            Write-Information -MessageData $msg -InformationAction Continue
            $lvl = if ($count -gt 0) { 'SUCCESS' } else { 'INFO' }
            Write-TcpkLog -Level $lvl -Component $Name -Message "$count findings" -DurationMs ([int]$sw.Elapsed.TotalMilliseconds) | Out-Null
            # Coverage: Ran, unless the check emitted only a self-skip stub (needs-elevation /
            # not-implemented) -- classify so coverage.json reflects what truly executed.
            $covStatus = Get-TcpkCoverageStatusFromFindings -Findings $r
            Add-TcpkCoverage -Name $Name -Status $covStatus -Count $count -DurationMs ([int]$sw.Elapsed.TotalMilliseconds)
            Clear-TcpkCheckBudget
        } catch {
            $sw.Stop()
            # Mono.Cecil (the IL engine, bundled with ILSpy) not loadable is an operator-controllable
            # SETUP gap, not a broken check: without it NO finding can be promoted to 'Confirmed (IL)',
            # so the audit is degraded, not wrong. Mark it GatedNoCecil (a gated, not failed, status)
            # and keep the per-check line quiet, but print one clear banner the first time so the
            # operator knows the whole IL-verification layer is off and how to turn it on. This turns
            # a wall of 12 scary "Unable to find type [Mono.Cecil...]" FAILED lines into one message.
            # Match the specific TYPE-NOT-LOADED signature ("Unable to find type [Mono.Cecil...]"),
            # not any Mono.Cecil error -- a Cecil that IS loaded but throws on a bad image is a real
            # failure and should still report as Failed.
            if ("$($_.Exception.Message)" -match 'Unable to find type \[Mono\.Cecil') {
                if (-not $script:TcpkCecilBannerShown) {
                    $script:TcpkCecilBannerShown = $true
                    Write-Information -MessageData "" -InformationAction Continue
                    Write-Information -MessageData "  [IL ENGINE OFF] Mono.Cecil (ships with ILSpy) is not loaded. IL-dependent checks" -InformationAction Continue
                    Write-Information -MessageData "  are skipped and NO finding can be promoted to 'Confirmed (IL)'. Install ILSpy to" -InformationAction Continue
                    Write-Information -MessageData "  enable the deterministic IL verification layer, then re-run." -InformationAction Continue
                    Write-Information -MessageData "" -InformationAction Continue
                    Write-TcpkLog -Level WARN -Component 'il' -Message 'Mono.Cecil not loaded; IL verification layer unavailable; install ILSpy' | Out-Null
                }
                Write-Information -MessageData ("  {0,-36}  skipped (IL engine unavailable)" -f $Name) -InformationAction Continue
                Add-TcpkCoverage -Name $Name -Status 'GatedNoCecil' -DurationMs ([int]$sw.Elapsed.TotalMilliseconds)
                Clear-TcpkCheckBudget
                return
            }
            # Elapsed on the failure line too: a check that dies instantly is a different
            # problem from one that dies after 40 minutes, and without the number they
            # read identically in the log.
            # Uppercase FAILED is load-bearing: the hosts match this branch case-sensitively
            # so it cannot collide with ordinary log text like "extract failed after 12s".
            $msg = "  {0,-36}  FAILED after {1}  ({2})" -f $Name, (Format-TcpkElapsed $sw.Elapsed), $_.Exception.Message
            Write-Information -MessageData $msg -InformationAction Continue
            Write-TcpkLog -Level ERROR -Component $Name -Message $_.Exception.Message -DurationMs ([int]$sw.Elapsed.TotalMilliseconds) | Out-Null
            Add-TcpkCoverage -Name $Name -Status 'Failed' -DurationMs ([int]$sw.Elapsed.TotalMilliseconds)
            Clear-TcpkCheckBudget
            $all.Add( (New-TcpkFinding -Module 'meta' -RuleId 'meta.cmdlet-failed' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "Check '$Name' did not complete" `
                -File $Target -Evidence $_.Exception.Message `
                -Description "The audit continued; this check produced no findings.") )
        }
    }

    Write-Information -MessageData "" -InformationAction Continue
    Write-Information -MessageData "Running checks..." -InformationAction Continue

    # Reset structured run-log + per-audit file-text cache + IL assembly cache + coverage manifest
    Clear-TcpkRunLog
    Clear-TcpkLoaderContextCache -IncludeHost   # services, tasks and COM registrations of an earlier audit
    Clear-TcpkJavaLaunchCache                   # service and task commands of an earlier audit
    Clear-TcpkTextCache
    Clear-TcpkCecilCache
    Clear-TcpkDllResolveCache
    Clear-TcpkComTargetCache
    Clear-TcpkBundleInfoCache
    Clear-TcpkCoverage
    $script:TcpkCecilBannerShown = $false   # one-time "IL engine unavailable" banner, per audit
    $script:TcpkAutoProcess = $null
    $script:TcpkIncludeThirdParty = [bool]$IncludeThirdParty
    if ($IncludeThirdParty) {
        Write-Information -MessageData '  Third-party package code: INCLUDED (-IncludeThirdParty). Findings in package code name the package; reachability from the app is not checked.' -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'audit' -Message 'third-party package code included' | Out-Null
    }
    Write-TcpkLog -Level INFO -Component 'audit' -Message "Audit start: $Target" | Out-Null
    if ($idTerms.Count) {
        Write-Information -MessageData ("Identity search terms ({0}): {1}" -f $idTerms.Count, ($idTerms -join ', ')) -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'audit.identity' -Message ("terms: " + ($idTerms -join ', ')) | Out-Null
    }

    # Stopwatch for scan timing (recorded into the report scope footer)
    $auditSw = [System.Diagnostics.Stopwatch]::StartNew()

    # Zero the walker's coverage counters so Test-TcpkScanCoverage at the end of this run
    # reports what THIS audit could not read, not what a previous one in the same session
    # could not.
    Reset-TcpkScanStats
    # Same reasoning for the CVE roll-up: whether THIS run's CVE lookups completed, not a
    # previous run's in the same session. Read back via Get-TcpkCveLookupSummary to decide
    # what the report may claim about the CVE step.
    Reset-TcpkOsvSession

    # ----- Bucket A (static binary analysis, 93 cmdlets) -----
    _RunCheck 'Test-TcpkSignature'           {
        Test-TcpkSignature -Path $Target
        # A package target (.msi, .zip) is verified above as ONE file. The binaries extracted
        # from it are a separate question and used to get no signature finding at all, so they
        # get their own pass. MSIX-family packages are left out: their binaries are covered by
        # the package catalog (Test-TcpkCodeIntegrity).
        if ($expanded -and ("$expanded" -ne "$Target") -and (Test-Path -LiteralPath $expanded -PathType Container) -and
            ([System.IO.Path]::GetExtension("$Target").ToLowerInvariant() -notin '.msix', '.appx', '.msixbundle', '.appxbundle')) {
            Test-TcpkSignature -Path $expanded
        }
    }
    # Missing binary-hardening (ASLR/DEP/CFG/HighEntropyVA) is reported as POSTURE in
    # the GUI Hardening tab (Get-TcpkPeHardening -> hardening.json, below), NOT as
    # findings: a missing mitigation is defense-in-depth, not an exploitable bug on its
    # own, and a per-DLL HIGH/MEDIUM finding per module would drown the real issues.
    # Run Test-TcpkPeMitigations manually if an engagement specifically needs them as
    # findings (e.g. an SDL / CIS compliance line item).
    _RunCheck 'Test-TcpkPeImports'           { Test-TcpkPeImports           -Path $expanded }
    _RunCheck 'Test-TcpkPeExports'           { Test-TcpkPeExports           -Path $expanded }
    _RunCheck 'Test-TcpkStrongName'          { Test-TcpkStrongName          -Path $expanded }
    _RunCheck 'Test-TcpkStrings'             { Test-TcpkStrings             -Path $expanded -FirstParty }
    _RunCheck 'Test-TcpkResources'           { Test-TcpkResources           -Path $expanded }
    _RunCheck 'Test-TcpkSecrets'             { Test-TcpkSecrets             -Path $expanded }
    _RunCheck 'Test-TcpkRegistryCredentialStore' { Test-TcpkRegistryCredentialStore -Path $expanded }
    _RunCheck 'Test-TcpkEndpoints'           { Test-TcpkEndpoints           -Path $expanded }
    _RunCheck 'Test-TcpkDeserialization'     { Test-TcpkDeserialization     -Path $expanded }
    _RunCheck 'Test-TcpkDataSetGadget'       { Test-TcpkDataSetGadget       -Path $expanded }
    _RunCheck 'Test-TcpkDeserBinder'         { Test-TcpkDeserBinder         -Path $expanded }
    _RunCheck 'Test-TcpkComInterop'          { Test-TcpkComInterop          -Path $expanded }
    _RunCheck 'Test-TcpkAssemblyBindingTrust' { Test-TcpkAssemblyBindingTrust -Path $expanded }
    _RunCheck 'Test-TcpkCallsites'           { Test-TcpkCallsites           -Path $expanded }
    _RunCheck 'Test-TcpkSqlInjection'       { Test-TcpkSqlInjection        -Path $expanded }
    _RunCheck 'Test-TcpkTlsBypass'           { Test-TcpkTlsBypass           -Path $expanded }
    _RunCheck 'Test-TcpkNativeCertFlags'     { Test-TcpkNativeCertFlags     -Path $expanded }
    _RunCheck 'Test-TcpkXxe'                 { Test-TcpkXxe                 -Path $expanded }
    _RunCheck 'Test-TcpkImpersonationBalance' { Test-TcpkImpersonationBalance -Path $expanded }
    _RunCheck 'Test-TcpkHandleInheritance'   { Test-TcpkHandleInheritance   -Path $expanded }
    _RunCheck 'Test-TcpkNamedPipeHardening'  { Test-TcpkNamedPipeHardening  -Path $expanded }
    _RunCheck 'Test-TcpkWcfConfig'           { Test-TcpkWcfConfig           -Path $expanded }
    _RunCheck 'Test-TcpkTlsConfigDowngrade'  { Test-TcpkTlsConfigDowngrade  -Path $expanded }
    _RunCheck 'Test-TcpkCodeIntegrity'       { Test-TcpkCodeIntegrity       -Path $Target   }
    # Whole-file embedded-format scan on the ORIGINAL artifact (installer / single exe),
    # where a PE / archive / database / private key is carried at an undeclared offset.
    # Scanned against $Target, not the expanded tree, to keep it to the primary artifact.
    _RunCheck 'Test-TcpkEmbeddedBlobs'       { Test-TcpkEmbeddedBlobs       -Path $Target   }
    _RunCheck 'Test-TcpkReflectionLoading'   { Test-TcpkReflectionLoading   -Path $expanded }
    _RunCheck 'Test-TcpkPInvokeSurface'      { Test-TcpkPInvokeSurface      -Path $expanded }
    _RunCheck 'Test-TcpkManagedNativeLoad'   { Test-TcpkManagedNativeLoad   -Path $expanded }
    _RunCheck 'Test-TcpkDotLocalRedirection' { Test-TcpkDotLocalRedirection -Path $expanded }
    _RunCheck 'Test-TcpkHollowingApis'     { Test-TcpkHollowingApis       -Path $expanded }
    _RunCheck 'Test-TcpkAmsiSurface'       { Test-TcpkAmsiSurface         -Path $expanded }
    _RunCheck 'Test-TcpkNativeInterop'       { Test-TcpkNativeInterop       -Path $expanded }
    _RunCheck 'Test-TcpkUnsafeIl'            { Test-TcpkUnsafeIl            -Path $expanded }
    _RunCheck 'Test-TcpkPInvokeImportMap'    { Test-TcpkPInvokeImportMap    -Path $expanded }
    _RunCheck 'Test-TcpkJavaBundle'          { Test-TcpkJavaBundle          -Path $expanded }
    _RunCheck 'Test-TcpkJavaSigning'         { Test-TcpkJavaSigning         -Path $expanded }
    _RunCheck 'Test-TcpkDevArtifacts'        { Test-TcpkDevArtifacts        -Path $expanded }
    _RunCheck 'Test-TcpkPdbPathLeak'         { Test-TcpkPdbPathLeak         -Path $expanded }
    _RunCheck 'Test-TcpkMsixAppInstallerFile'{ Test-TcpkMsixAppInstallerFile -Path $expanded }
    _RunCheck 'Test-TcpkMsixIntegrity'       { Test-TcpkMsixIntegrity       -Path $expanded }
    _RunCheck 'Test-TcpkElectronUpdaterFeed' { Test-TcpkElectronUpdaterFeed -Path $expanded }
    _RunCheck 'Test-TcpkSqliteWalResidue'    { Test-TcpkSqliteWalResidue    -Path $expanded }
    _RunCheck 'Test-TcpkDotenvSecrets'       { Test-TcpkDotenvSecrets       -Path $expanded }
    _RunCheck 'Test-TcpkJsSourceMap'         { Test-TcpkJsSourceMap         -Path $expanded }
    _RunCheck 'Test-TcpkNugetConfigCreds'    { Test-TcpkNugetConfigCreds    -Path $expanded }
    _RunCheck 'Test-TcpkMsBuildExec'         { Test-TcpkMsBuildExec         -Path $expanded }
    _RunCheck 'Test-TcpkPythonCallsites'     { Test-TcpkPythonCallsites     -Path $expanded }
    _RunCheck 'Test-TcpkPythonLoadPath'      { Test-TcpkPythonLoadPath      -Path $expanded }
    _RunCheck 'Test-TcpkPyInstallerExtract'  { Test-TcpkPyInstallerExtract  -Path $expanded }
    _RunCheck 'Test-TcpkCertBundle'          { Test-TcpkCertBundle          -Path $expanded }
    _RunCheck 'Test-TcpkDependencyConfusion' { Test-TcpkDependencyConfusion  -Path $expanded }
    _RunCheck 'Test-TcpkDependencyPinning'   { Test-TcpkDependencyPinning    -Path $expanded }
    _RunCheck 'Test-TcpkGoRustDeps'          { Test-TcpkGoRustDeps          -Path $expanded }
    _RunCheck 'Test-TcpkEmbeddedScripts'     { Test-TcpkEmbeddedScripts     -Path $expanded }
    _RunCheck 'Test-TcpkWebViewNavTargets'   { Test-TcpkWebViewNavTargets   -Path $expanded }
    _RunCheck 'Test-TcpkNamedObjects'        { Test-TcpkNamedObjects        -Path $expanded }
    _RunCheck 'Test-TcpkReparseLoops'        { Test-TcpkReparseLoops        -Path $expanded }
    _RunCheck 'Test-TcpkTempFileToctou'     { Test-TcpkTempFileToctou      -Path $expanded }
    _RunCheck 'Test-TcpkPacker'              { Test-TcpkPacker              -Path $expanded }
    _RunCheck 'Test-TcpkAuthFlags'           { Test-TcpkAuthFlags           -Path $expanded }
    _RunCheck 'Test-TcpkPasswordPolicy'   { Test-TcpkPasswordPolicy -Path $expanded }
    _RunCheck 'Test-TcpkPlatformAuth'     { Test-TcpkPlatformAuth -Path $expanded }
    _RunCheck 'Test-TcpkOAuthState'         { Test-TcpkOAuthState          -Path $expanded }
    _RunCheck 'Test-TcpkElectron'            { Test-TcpkElectron            -Path $expanded }
    _RunCheck 'Test-TcpkElectronJs'          { Test-TcpkElectronJs          -Path $expanded }
    _RunCheck 'Test-TcpkElectronFuses'       { Test-TcpkElectronFuses       -Path $expanded }
    _RunCheck 'Test-TcpkElectronV8Snapshot'  { Test-TcpkElectronV8Snapshot  -Path $expanded }
    _RunCheck 'Test-TcpkV8Bytecode'          { Test-TcpkV8Bytecode          -Path $expanded }
    _RunCheck 'Test-TcpkJavaNativeLoad'      { Test-TcpkJavaNativeLoad      -Path $expanded }
    _RunCheck 'Test-TcpkJavaLoadLibraryNames' { Test-TcpkJavaLoadLibraryNames -Path $expanded }
    _RunCheck 'Test-TcpkJvmSelection'        { Test-TcpkJvmSelection        -Path $expanded }
    _RunCheck 'Test-TcpkCrashReporter'       { Test-TcpkCrashReporter       -Path $expanded }
    _RunCheck 'Test-TcpkDotnetHostHijack'    { Test-TcpkDotnetHostHijack    -Path $expanded }
    _RunCheck 'Test-TcpkAppDomainHijack'     { Test-TcpkAppDomainHijack     -Path $expanded }
    _RunCheck 'Test-TcpkAotBinary'           { Test-TcpkAotBinary           -Path $expanded }
    _RunCheck 'Test-TcpkClickOnce'           { Test-TcpkClickOnce           -Path $expanded }
    _RunCheck 'Test-TcpkMsixPsf'             { Test-TcpkMsixPsf             -Path $expanded }
    _RunCheck 'Test-TcpkPhantomDlls'         { Test-TcpkPhantomDlls         -Path $expanded }
    _RunCheck 'Test-TcpkExportForwarders'    { Test-TcpkExportForwarders    -Path $expanded }
    _RunCheck 'Test-TcpkDllSideload'         { Test-TcpkDllSideload         -Path $expanded }
    _RunCheck 'Test-TcpkBundledDllReplace'   { Test-TcpkBundledDllReplace   -Path $expanded }
    _RunCheck 'Test-TcpkCwdDllHijack'        { Test-TcpkCwdDllHijack        -Path $expanded }
    _RunCheck 'Test-TcpkNativeLoadLibrary'   { Test-TcpkNativeLoadLibrary   -Path $expanded }
    _RunCheck 'Test-TcpkOpenSslPaths'        { Test-TcpkOpenSslPaths        -Path $expanded }
    _RunCheck 'Test-TcpkInterpreterNativePaths' { Test-TcpkInterpreterNativePaths -Path $expanded }
    _RunCheck 'Test-TcpkConfigDllPaths'      { Test-TcpkConfigDllPaths      -Path $expanded }
    _RunCheck 'Test-TcpkDiagConfig'          { Test-TcpkDiagConfig          -Path $expanded }
    _RunCheck 'Test-TcpkUnsafeNativeApis'    { Test-TcpkUnsafeNativeApis    -Path $expanded }
    _RunCheck 'Test-TcpkRpcSurface'          { Test-TcpkRpcSurface          -Path $expanded }
    _RunCheck 'Test-TcpkEntropySecrets'      { Test-TcpkEntropySecrets      -Path $expanded }
    _RunCheck 'Test-TcpkCryptoMisuse'        { Test-TcpkCryptoMisuse        -Path $expanded }
    _RunCheck 'Test-TcpkRwxMemory'           { Test-TcpkRwxMemory           -Path $expanded }
    _RunCheck 'Test-TcpkJwt'                 { Test-TcpkJwt                 -Path $expanded }
    _RunCheck 'Test-TcpkSessionHandling'     { Test-TcpkSessionHandling     -Path $expanded }
    _RunCheck 'Test-TcpkZipSlip'             { Test-TcpkZipSlip             -Path $expanded }
    _RunCheck 'Test-TcpkMarkOfTheWeb'     { Test-TcpkMarkOfTheWeb -Path $expanded }
    _RunCheck 'Test-TcpkArchiveExpansion' { Test-TcpkArchiveExpansion -Path $expanded }
    _RunCheck 'Test-TcpkDebugFlags'          { Test-TcpkDebugFlags          -Path $expanded }
    _RunCheck 'Test-TcpkUiLeakSurface'       { Test-TcpkUiLeakSurface       -Path $expanded }
    _RunCheck 'Test-TcpkTauriConfig'         { Test-TcpkTauriConfig         -Path $expanded }
    _RunCheck 'Test-TcpkCsvInjection'        { Test-TcpkCsvInjection        -Path $expanded }
    _RunCheck 'Test-TcpkAppStack'            { Test-TcpkAppStack            -Path $expanded }
    _RunCheck 'Test-TcpkQtSurface'           { Test-TcpkQtSurface           -Path $expanded }
    _RunCheck 'Test-TcpkDeviceComm'          { Test-TcpkDeviceComm          -Path $expanded }
    _RunCheck 'Test-TcpkBlePairing'          { Test-TcpkBlePairing          -Path $expanded }
    _RunCheck 'Test-TcpkMqttSurface'         { Test-TcpkMqttSurface         -Path $expanded }
    _RunCheck 'Test-TcpkProvisioningPoP'     { Test-TcpkProvisioningPoP     -Path $expanded }
    _RunCheck 'Test-TcpkIotCloudCreds'       { Test-TcpkIotCloudCreds       -Path $expanded }
    _RunCheck 'Test-TcpkDiscoveryProtocols'  { Test-TcpkDiscoveryProtocols  -Path $expanded }
    _RunCheck 'Test-TcpkFirmwareImages'      { Test-TcpkFirmwareImages      -Path $expanded }
    _RunCheck 'Test-TcpkFirmwareManifest'    { Test-TcpkFirmwareManifest    -Path $expanded }
    _RunCheck 'Test-TcpkShippedTooling'      { Test-TcpkShippedTooling      -Path $expanded }
    _RunCheck 'Test-TcpkCefSharp'            { Test-TcpkCefSharp            -Path $expanded }
    _RunCheck 'Test-TcpkUpdateChannel'       { Test-TcpkUpdateChannel       -Path $expanded }
    _RunCheck 'Test-TcpkUserRules'           { Test-TcpkUserRules           -Path $expanded }

    # ----- Single-file (.NET PublishSingleFile): extract bundled assemblies + re-scan -----
    # A single-file apphost embeds all managed assemblies inside the .exe, so the
    # checks above see nothing on disk. Extract them and re-run the managed static
    # checks against the recovered assemblies (temp folder, so ACL/dev-artifact
    # checks are not re-run against them).
    $sfRoot = $null
    # These carves are not _RunCheck steps (they return a path, not findings), so they
    # used to emit nothing at all. On a 212 MB target the pair took ~25s of total silence,
    # which reads exactly like the hang this tool keeps trying to make impossible.
    $sfSw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Information -MessageData "  [carve] scanning for a .NET single-file bundle ..." -InformationAction Continue
    try { $sfRoot = Expand-TcpkSingleFileForScan -Path $expanded } catch { $sfRoot = $null }
    $sfSw.Stop()
    Write-TcpkLog -Level INFO -Component 'carve.singlefile' `
        -Message $(if ($sfRoot) { "bundle extracted to $sfRoot" } else { 'no single-file bundle found' }) `
        -DurationMs ([int]$sfSw.Elapsed.TotalMilliseconds) | Out-Null
    if ($sfSw.Elapsed.TotalSeconds -ge 3) {
        Write-Information -MessageData ("  [carve] single-file scan took {0}s" -f [math]::Round($sfSw.Elapsed.TotalSeconds,1)) -InformationAction Continue
    }
    if ($sfRoot) {
        _RunCheck 'Single-file bundle detected' { New-TcpkFinding -Module 'static' -RuleId 'singlefile.bundle-detected' -Severity 'LOW' -Confidence 'Confirmed' -Title 'Single-file (.NET PublishSingleFile) bundle detected' -File $expanded -Evidence "managed assemblies extracted to $sfRoot" -Description 'Managed assemblies are bundled inside the apphost .exe; on-disk static checks would otherwise miss them. TCPK extracted the bundle and re-ran the managed checks against the recovered assemblies. Single-file packaging is not a security boundary.' -Fix 'Treat all bundled code and strings as recoverable.' }
        _RunCheck 'Test-TcpkSecrets (bundle)'          { Test-TcpkSecrets          -Path $sfRoot }
        _RunCheck 'Test-TcpkEndpoints (bundle)'        { Test-TcpkEndpoints        -Path $sfRoot }
        _RunCheck 'Test-TcpkDeserialization (bundle)'  { Test-TcpkDeserialization  -Path $sfRoot }
        _RunCheck 'Test-TcpkCallsites (bundle)'        { Test-TcpkCallsites        -Path $sfRoot }
        _RunCheck 'Test-TcpkTlsBypass (bundle)'        { Test-TcpkTlsBypass        -Path $sfRoot }
        _RunCheck 'Test-TcpkCryptoMisuse (bundle)'     { Test-TcpkCryptoMisuse     -Path $sfRoot }
        _RunCheck 'Test-TcpkJwt (bundle)'              { Test-TcpkJwt              -Path $sfRoot }
        _RunCheck 'Test-TcpkReflectionLoading (bundle)' { Test-TcpkReflectionLoading -Path $sfRoot }
        _RunCheck 'Test-TcpkEntropySecrets (bundle)'   { Test-TcpkEntropySecrets   -Path $sfRoot }
        _RunCheck 'Test-TcpkAuthFlags (bundle)'        { Test-TcpkAuthFlags        -Path $sfRoot }
        _RunCheck 'Test-TcpkSessionHandling (bundle)'  { Test-TcpkSessionHandling  -Path $sfRoot }
        _RunCheck 'Test-TcpkPInvokeSurface (bundle)'    { Test-TcpkPInvokeSurface    -Path $sfRoot -BundleSource $expanded }
        _RunCheck 'Test-TcpkManagedNativeLoad (bundle)' { Test-TcpkManagedNativeLoad -Path $sfRoot -BundleSource $expanded }
    }

    # ----- Python-frozen (PyInstaller / cx_Freeze / py2exe): carve + re-scan -----
    # A frozen .exe holds the whole app inside a CArchive (or a sibling library.zip),
    # so the on-disk checks above see only the bootloader. Carve it out and re-run the
    # text-level static checks against the recovered sources and data files. Extraction
    # goes to a temp folder, so the ACL / dev-artifact checks are deliberately not re-run.
    $pyRoot = $null
    $pySw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Information -MessageData "  [carve] scanning for a PyInstaller / cx_Freeze archive ..." -InformationAction Continue
    try { $pyRoot = @(Expand-TcpkPyInstaller -Path $expanded -PassThru | Where-Object { $_ -is [string] })[-1] } catch { $pyRoot = $null }
    $pySw.Stop()
    Write-TcpkLog -Level INFO -Component 'carve.python' `
        -Message $(if ($pyRoot) { "archive extracted to $pyRoot" } else { 'no Python-frozen archive found' }) `
        -DurationMs ([int]$pySw.Elapsed.TotalMilliseconds) | Out-Null
    if ($pySw.Elapsed.TotalSeconds -ge 3) {
        Write-Information -MessageData ("  [carve] Python archive scan took {0}s" -f [math]::Round($pySw.Elapsed.TotalSeconds,1)) -InformationAction Continue
    }
    if ($pyRoot -and (Test-Path -LiteralPath $pyRoot)) {
        _RunCheck 'Test-TcpkSecrets (python)'          { Test-TcpkSecrets          -Path $pyRoot }
        _RunCheck 'Test-TcpkEndpoints (python)'        { Test-TcpkEndpoints        -Path $pyRoot }
        _RunCheck 'Test-TcpkEntropySecrets (python)'   { Test-TcpkEntropySecrets   -Path $pyRoot }
        _RunCheck 'Test-TcpkCallsites (python)'        { Test-TcpkCallsites        -Path $pyRoot }
        _RunCheck 'Test-TcpkJwt (python)'              { Test-TcpkJwt              -Path $pyRoot }
    }

    # ----- Bucket B (MSIX manifest, 9 cmdlets) -----
    _RunCheck 'Test-TcpkMsixCapabilities'    { Test-TcpkMsixCapabilities    -Path $Target   }
    _RunCheck 'Test-TcpkMsixFrameworkDeps'   { Test-TcpkMsixFrameworkDeps   -Path $Target   }
    _RunCheck 'Test-TcpkMsixProtocols'       { Test-TcpkMsixProtocols       -Path $Target   }
    _RunCheck 'Test-TcpkMsixFileAssocs'      { Test-TcpkMsixFileAssocs      -Path $Target   }
    _RunCheck 'Test-TcpkMsixAppInstaller'    { Test-TcpkMsixAppInstaller    -Path $Target   }
    _RunCheck 'Test-TcpkMsixComServers'      { Test-TcpkMsixComServers      -Path $Target   }
    _RunCheck 'Test-TcpkMsixExtensions'      { Test-TcpkMsixExtensions      -Path $Target   }
    _RunCheck 'Test-TcpkMsixVfs'             { Test-TcpkMsixVfs             -Path $Target   }
    _RunCheck 'Test-TcpkMsixDeclaredVsUsed'  { Test-TcpkMsixDeclaredVsUsed  -Path $Target   }
    _RunCheck 'Test-TcpkUacManifest'         { Test-TcpkUacManifest         -Path $expanded }

    # ----- Bucket C (OS integration, 39 cmdlets) -----
    # Path-targeted
    _RunCheck 'Test-TcpkInstallDirAcl'       { Test-TcpkInstallDirAcl       -Path $expanded }
    _RunCheck 'Test-TcpkFolderAcls'          { Test-TcpkFolderAcls          -Path $expanded }
    _RunCheck 'Test-TcpkWritablePath'        { Test-TcpkWritablePath        -Path $expanded }
    _RunCheck 'Test-TcpkWerExposure'         { Test-TcpkWerExposure         -Path $expanded }
    _RunCheck 'Test-TcpkComHijack'           { Test-TcpkComHijack           -Path $expanded -NameLike $idTerms }
    _RunCheck 'Test-TcpkComOrphanedClsid'  { Test-TcpkComOrphanedClsid  -Path $expanded }
    _RunCheck 'Test-TcpkComRedirection'      { Test-TcpkComRedirection      -Path $expanded }
    _RunCheck 'Test-TcpkTypeLibHijack'       { Test-TcpkTypeLibHijack       -Path $expanded }
    _RunCheck 'Test-TcpkSxsManifests'        { Test-TcpkSxsManifests        -Path $expanded }
    # Registry-driven DLL load points. All three are scoped by -Path so they report the
    # audited install tree rather than every load point on the machine.
    _RunCheck 'Test-TcpkServiceDll'          { Test-TcpkServiceDll          -Path $expanded }
    _RunCheck 'Test-TcpkComHostContext'      { Test-TcpkComHostContext      -Path $expanded }
    _RunCheck 'Test-TcpkServicePayload'      { Test-TcpkServicePayload      -Path $expanded }
    _RunCheck 'Test-TcpkTaskDllTargets'      { Test-TcpkTaskDllTargets      -Path $expanded }
    _RunCheck 'Test-TcpkLogonLaunchers'      { Test-TcpkLogonLaunchers      -Path $expanded }
    _RunCheck 'Test-TcpkUpdaterStaging'      { Test-TcpkUpdaterStaging      -Path $expanded -NameLike $idTerms }
    _RunCheck 'Test-TcpkAppInitDlls'         { Test-TcpkAppInitDlls         -Path $expanded -NameLike $idTerms }
    _RunCheck 'Test-TcpkRegistryLoadPoints'  { Test-TcpkRegistryLoadPoints  -Path $expanded }
    _RunCheck 'Test-TcpkWinsockCatalog'      { Test-TcpkWinsockCatalog      -Path $expanded }
    _RunCheck 'Test-TcpkSecurityProviderLoadPoints' { Test-TcpkSecurityProviderLoadPoints -Path $expanded }
    _RunCheck 'Test-TcpkSystemProviderLoadPoints'   { Test-TcpkSystemProviderLoadPoints   -Path $expanded }
    _RunCheck 'Test-TcpkOfficeAddins'        { Test-TcpkOfficeAddins        -Path $expanded }
    _RunCheck 'Test-TcpkInstallerPlanting'   { Test-TcpkInstallerPlanting   -Path $expanded }
    _RunCheck 'Test-TcpkInstallerHostsWrite' { Test-TcpkInstallerHostsWrite -Path $expanded }
    _RunCheck 'Test-TcpkLoopbackExempt'      { Test-TcpkLoopbackExempt      -Path $expanded }
    _RunCheck 'Test-TcpkMcpHostConfig'       { Test-TcpkMcpHostConfig       -Path $expanded }
    _RunCheck 'Test-TcpkMsiCustomActions'   { Test-TcpkMsiCustomActions    -Path $expanded }
    _RunCheck 'Test-TcpkMsiLaunchConditions' { Test-TcpkMsiLaunchConditions -Path $expanded }
    _RunCheck 'Test-TcpkKernelDrivers'       { Test-TcpkKernelDrivers       -Path $expanded -NameLike $idTerms }
    _RunCheck 'Test-TcpkVendorDriverAcl'     { Test-TcpkVendorDriverAcl     -Path $expanded -NameLike $idTerms }
    _RunCheck 'Test-TcpkPwshProfileAcl'      { Test-TcpkPwshProfileAcl      -Path $expanded }
    _RunCheck 'Test-TcpkPwshModulePath'      { Test-TcpkPwshModulePath      -Path $expanded }
    _RunCheck 'Test-TcpkHostNameResolution'  { Test-TcpkHostNameResolution -Path $expanded }
    _RunCheck 'Test-TcpkPersistenceLoadPoints' { Test-TcpkPersistenceLoadPoints -Path $expanded }
    _RunCheck 'Test-TcpkComMachineDefaults'  { Test-TcpkComMachineDefaults }
    _RunCheck 'Test-TcpkTrustStore'          { Test-TcpkTrustStore          -NameLike $idTerms -Path $expanded }
    # All name-targeted checks are app-aware: they take the FULL derived term set so
    # they find data keyed by product code / CLSID / brand name / vendor, not just one
    # hand-typed package name. They run whenever any term was derived (or supplied).
    # When NO identity term was derived, these three blocks are skipped. Record them as
    # GatedNoTerms so coverage.json shows them as deliberately not run (the same honesty as
    # GatedNoProcess for the live-process bucket), rather than silently omitting them. One
    # list, recorded once, because all three blocks share the $idTerms.Count condition.
    $nameGatedChecks = @(
        'Test-TcpkRegistryFootprint','Test-TcpkRegistryAcl','Test-TcpkRegistryValues',
        'Test-TcpkFirewallRules','Test-TcpkAvExclusions','Test-TcpkServiceBinaryAcl',
        'Test-TcpkMailslotDacl','Test-TcpkServicePermissions','Test-TcpkUnquotedServicePath',
        'Test-TcpkUninstallStringHijack','Test-TcpkAutoStart','Test-TcpkProgramDataAcls',
        'Test-TcpkScheduledTaskAcl','Test-TcpkWmiPersistence','Test-TcpkProtocolHandlers',
        'Test-TcpkShimCache','Test-TcpkAppPaths','Test-TcpkIfeoHijack',
        'Test-TcpkCredentialManager','Test-TcpkBrowserTokenStore','Test-TcpkChromiumCleartextStores',
        'Test-TcpkNamedPipes','Test-TcpkNamedPipeDacl','Test-TcpkComObjects',
        'Test-TcpkMsiRepairSurface',
        'Test-TcpkMailslotsAlpc'
    )
    if (-not $idTerms.Count) {
        foreach ($n in $nameGatedChecks) { Add-TcpkCoverage -Name $n -Status 'GatedNoTerms' }
    }
    if ($idTerms.Count) {
        _RunCheck 'Test-TcpkRegistryFootprint'   { Test-TcpkRegistryFootprint   -NameLike $idTerms }
        _RunCheck 'Test-TcpkRegistryAcl'         { Test-TcpkRegistryAcl         -NameLike $idTerms }
        _RunCheck 'Test-TcpkRegistryValues'      { Test-TcpkRegistryValues      -NameLike $idTerms }
        _RunCheck 'Test-TcpkFirewallRules'       { Test-TcpkFirewallRules       -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkAvExclusions'        { Test-TcpkAvExclusions        -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkServiceBinaryAcl'    { Test-TcpkServiceBinaryAcl    -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkMailslotDacl'        { Test-TcpkMailslotDacl        -NameLike $idTerms }
        _RunCheck 'Test-TcpkServicePermissions'  { Test-TcpkServicePermissions  -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkUnquotedServicePath' { Test-TcpkUnquotedServicePath -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkUninstallStringHijack' { Test-TcpkUninstallStringHijack -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkMsiRepairSurface'    { Test-TcpkMsiRepairSurface    -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkAutoStart'           { Test-TcpkAutoStart           -NameLike $idTerms }
        _RunCheck 'Test-TcpkProgramDataAcls'     { Test-TcpkProgramDataAcls     -NameLike $idTerms }
        _RunCheck 'Test-TcpkScheduledTaskAcl'    { Test-TcpkScheduledTaskAcl    -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkWmiPersistence'      { Test-TcpkWmiPersistence      -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkProtocolHandlers'    { Test-TcpkProtocolHandlers    -NameLike $idTerms -TargetPath $expanded }
        _RunCheck 'Test-TcpkShimCache'           { Test-TcpkShimCache           -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkAppPaths'            { Test-TcpkAppPaths            -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkIfeoHijack'          { Test-TcpkIfeoHijack          -NameLike $idTerms -Path $expanded }
    }

    # ----- Bucket D (credential storage, 9 cmdlets) -----
    _RunCheck 'Test-TcpkDpapiBlobs'          { Test-TcpkDpapiBlobs          -Path $expanded }
    _RunCheck 'Test-TcpkPlaintextConfigs'    { Test-TcpkPlaintextConfigs    -Path $expanded }
    _RunCheck 'Test-TcpkAppConfigSecrets'    { Test-TcpkAppConfigSecrets    -Path $expanded }
    # Sits beside the config-secret checks on purpose: it covers the case they structurally
    # cannot, a credential passed positionally in code where there is no key name to match
    # and a weak password scores too low for the entropy check to fire.
    _RunCheck 'Test-TcpkCredentialLiterals'  { Test-TcpkCredentialLiterals  -Path $expanded }
    _RunCheck 'Test-TcpkTokenCaches'         { Test-TcpkTokenCaches         -Path $expanded }
    _RunCheck 'Test-TcpkKeyMaterial'         { Test-TcpkKeyMaterial         -Path $expanded }
    _RunCheck 'Test-TcpkLocalDb'             { Test-TcpkLocalDb             -Path $expanded -NameLike $idTerms }
    if ($idTerms.Count) {
        _RunCheck 'Test-TcpkCredentialManager'  { Test-TcpkCredentialManager  -NameLike $idTerms }
        # WebView2 creds need a PackageFamilyName: the cred store lives under
        # %LOCALAPPDATA%\Packages\<PFN>\AC\... . Use the operator-supplied PFN, else derive it
        # from a WindowsApps install path (the only place it reads reliably without querying the
        # operator's installed packages). If neither yields one, record the check as GatedNoPfn
        # so coverage.json shows it was deliberately not run rather than silently absent.
        $wvPfn = if ($PSBoundParameters.ContainsKey('PackageFamilyName')) { $PackageFamilyName } else { '' }
        if (-not $wvPfn) { $wvPfn = Get-TcpkPackageFamilyFromPath -Path $Target }
        if (-not $wvPfn) { $wvPfn = Get-TcpkPackageFamilyFromPath -Path $expanded }
        if ($wvPfn) {
            _RunCheck 'Test-TcpkWebViewCreds'   { Test-TcpkWebViewCreds       -PackageFamilyName $wvPfn }
        } else {
            Add-TcpkCoverage -Name 'Test-TcpkWebViewCreds' -Status 'GatedNoPfn'
        }
        _RunCheck 'Test-TcpkBrowserTokenStore'  { Test-TcpkBrowserTokenStore  -NameLike $idTerms }
        _RunCheck 'Test-TcpkChromiumCleartextStores' { Test-TcpkChromiumCleartextStores -NameLike $idTerms }
    }

    # ----- Bucket E (runtime / live process, 29 cmdlets) -----
    # Launch-and-observe (gated): when nothing is running yet, execute the target's main exe
    # minimized so the live-process checks have a process. Stopped again after bucket E.
    $script:TcpkLaunchedProc = $null
    if ($LaunchTarget) {
        if (-not $Acknowledge) {
            Write-Warning "[TCPK] -LaunchTarget requires -Acknowledge (it EXECUTES the target binary). Skipping launch; run only software you are authorized to."
        } elseif ($ProcessName -and (Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)) {
            Write-Information "  [launch-target] '$ProcessName' is already running; observing the existing instance." -InformationAction Continue
        } else {
            $mainExe = $null; try { $mainExe = Get-TcpkMainExePath -Dir $expanded } catch { }
            if ($mainExe) {
                Write-Information ("  [launch-target] launching '{0}' minimized for live-process checks (stopped at the end)." -f (Split-Path -Leaf $mainExe)) -InformationAction Continue
                $script:TcpkLaunchedProc = Start-TcpkTargetProcess -ExePath $mainExe -WaitSec 6
                if ($script:TcpkLaunchedProc) {
                    $ProcessName = [IO.Path]::GetFileNameWithoutExtension($mainExe)
                    Write-TcpkLog -Level INFO -Component 'audit.launch' -Message "launched $ProcessName (PID $($script:TcpkLaunchedProc.Id))" | Out-Null
                } else {
                    Write-Warning "[TCPK] -LaunchTarget: the target did not start or exited immediately; live-process checks stay gated."
                }
            } else {
                Write-Warning "[TCPK] -LaunchTarget: could not resolve a main .exe under the target; skipping launch."
            }
        }
    }
    # Auto-attach: if the caller did not name a process (and did not opt out), find the
    # target's own running process so these checks fire without -ProcessName. Read-only.
    if (-not $ProcessName -and -not $NoAutoProcess) {
        $auto = $null
        try { $auto = Resolve-TcpkTargetProcess -Path $expanded -IdTerms $idTerms } catch { }
        if ($auto -and $auto.Name) {
            $ProcessName = $auto.Name
            $script:TcpkAutoProcess = $auto
            Write-Information -MessageData ("  [auto-process] attached to '{0}' (PID {1}); live-process checks enabled. -NoAutoProcess to disable." -f $auto.Name, $auto.ProcId) -InformationAction Continue
            Write-TcpkLog -Level INFO -Component 'audit.autoprocess' -Message "attached to $($auto.Name) (PID $($auto.ProcId))" | Out-Null
        }
    }
    # By name unless a same-named process from outside the target is running. Then each check
    # runs once per verified instance by PID, so that process's state is not reported as the
    # target's and no instance of a multi-process app is dropped.
    $livePlan = Get-TcpkLiveProcessPlan -ProcessName $ProcessName -Path $expanded `
        -AutoProcess $script:TcpkAutoProcess -LaunchedProc $script:TcpkLaunchedProc
    $liveById = [bool]$livePlan.ById
    $liveEach = @($livePlan.Each)
    $liveRoot = $livePlan.Root
    if ($liveById) {
        # Helper processes come and go; a check handed a PID that has exited only reports a skip.
        $liveEach = @($liveEach | Where-Object { Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue })
        if ($liveEach.Count -and -not (Get-Process -Id $liveRoot.ProcessId -ErrorAction SilentlyContinue)) { $liveRoot = $liveEach[0] }
        $livePids = (@($liveEach | ForEach-Object { $_.ProcessId }) -join ', ')
        Write-Information -MessageData ("  [live-process] another '{0}' runs from outside the target; live checks scoped to PID {1}." -f $ProcessName, $livePids) -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'audit.autoprocess' -Message "name '$ProcessName' shared with an outside process; scoped to PID $livePids" | Out-Null
    }
    $liveProcChecks = @(
        'Test-TcpkProcessMitigations','Test-TcpkLoadedModuleSignatures','Test-TcpkListeningPorts',
        'Test-TcpkLoadedModulePaths','Test-TcpkHandleEnumeration','Test-TcpkWindowEnumeration',
        'Test-TcpkGuiInspector','Test-TcpkProcessToken','Test-TcpkChildProcesses',
        'Test-TcpkProcessDacl','Test-TcpkProcessEnvSecrets',
        'Test-TcpkWindowMessages','Test-TcpkSharedMemoryDacl','Test-TcpkMemoryRegions',
        'Test-TcpkThreadDacl','Test-TcpkTokenDacl','Test-TcpkProcessVirtualization',
        'Test-TcpkHandleDacl','Test-TcpkThreadStart'
    )
    $liveProcOn = $false
    if ($liveById) { $liveProcOn = [bool]$liveEach.Count }
    elseif ($ProcessName) { $liveProcOn = [bool](Get-Process -Name $ProcessName -ErrorAction SilentlyContinue) }
    if ($liveProcOn) {
        _RunCheck 'Test-TcpkProcessMitigations'      { foreach ($lp in $liveEach) { Test-TcpkProcessMitigations @lp } }
        _RunCheck 'Test-TcpkLoadedModuleSignatures'  { foreach ($lp in $liveEach) { Test-TcpkLoadedModuleSignatures @lp } }
        _RunCheck 'Test-TcpkListeningPorts'          { foreach ($lp in $liveEach) { Test-TcpkListeningPorts @lp } }
        _RunCheck 'Test-TcpkLoadedModulePaths'       { foreach ($lp in $liveEach) { Test-TcpkLoadedModulePaths @lp } }
        _RunCheck 'Test-TcpkHandleEnumeration'       { foreach ($lp in $liveEach) { Test-TcpkHandleEnumeration @lp } }
        _RunCheck 'Test-TcpkWindowEnumeration'       { foreach ($lp in $liveEach) { Test-TcpkWindowEnumeration @lp } }
        # The window-title half of Test-TcpkUiDataExposure and all of Test-TcpkGuiInspector take
        # only a name, which would also match the outside process. The capture-API half reads
        # -Path alone, so it still runs.
        if ($liveById) {
            _RunCheck 'Test-TcpkUiDataExposure'      { Test-TcpkUiDataExposure      -Path $expanded }
            Add-TcpkCoverage -Name 'Test-TcpkGuiInspector' -Status 'GatedNoProcess'
        } else {
            _RunCheck 'Test-TcpkUiDataExposure'      { Test-TcpkUiDataExposure      -ProcessName $ProcessName -Path $expanded }
            _RunCheck 'Test-TcpkGuiInspector'        { Test-TcpkGuiInspector        -ProcessName $ProcessName }
        }
        _RunCheck 'Test-TcpkProcessToken'            { foreach ($lp in $liveEach) { Test-TcpkProcessToken @lp } }
        _RunCheck 'Test-TcpkChildProcesses'          { foreach ($lp in $liveEach) { Test-TcpkChildProcesses @lp } }
        _RunCheck 'Test-TcpkProcessDacl'             { foreach ($lp in $liveEach) { Test-TcpkProcessDacl @lp } }
        _RunCheck 'Test-TcpkProcessEnvSecrets'       { foreach ($lp in $liveEach) { Test-TcpkProcessEnvSecrets @lp } }
        _RunCheck 'Test-TcpkWindowMessages'          { foreach ($lp in $liveEach) { Test-TcpkWindowMessages @lp } }
        _RunCheck 'Test-TcpkSharedMemoryDacl'        { foreach ($lp in $liveEach) { Test-TcpkSharedMemoryDacl @lp } }
        _RunCheck 'Test-TcpkMemoryRegions'           { foreach ($lp in $liveEach) { Test-TcpkMemoryRegions @lp } }
        _RunCheck 'Test-TcpkThreadDacl'              { foreach ($lp in $liveEach) { Test-TcpkThreadDacl @lp } }
        _RunCheck 'Test-TcpkTokenDacl'               { foreach ($lp in $liveEach) { Test-TcpkTokenDacl @lp } }
        _RunCheck 'Test-TcpkProcessVirtualization'   { foreach ($lp in $liveEach) { Test-TcpkProcessVirtualization @lp } }
        _RunCheck 'Test-TcpkHandleDacl'              { foreach ($lp in $liveEach) { Test-TcpkHandleDacl @lp } }
        _RunCheck 'Test-TcpkThreadStart'             { foreach ($lp in $liveEach) { Test-TcpkThreadStart @lp } }
    } else {
        # No live process resolved -> record the gated live-process checks so coverage.json
        # shows them as GatedNoProcess instead of silently omitting them.
        foreach ($n in $liveProcChecks) { Add-TcpkCoverage -Name $n -Status 'GatedNoProcess' }
    }
    if ($idTerms.Count) {
        _RunCheck 'Test-TcpkNamedPipes'              { Test-TcpkNamedPipes              -NameLike $idTerms }
        _RunCheck 'Test-TcpkNamedPipeDacl'           { Test-TcpkNamedPipeDacl           -NameLike $idTerms }
        _RunCheck 'Test-TcpkComObjects'              { Test-TcpkComObjects              -NameLike $idTerms -Path $expanded }
        _RunCheck 'Test-TcpkMailslotsAlpc'           { Test-TcpkMailslotsAlpc           -NameLike $idTerms }
    }
    # Not name-gated: it finds the classes of the target by the path of their server.
    _RunCheck 'Test-TcpkComPrivilegeEscalation'  { Test-TcpkComPrivilegeEscalation  -NameLike $idTerms -Path $expanded }
    # ETW and memory dump only when explicitly requested via -EnableDeepRuntime
    if ($EnableDeepRuntime -and $ProcessName -and (-not $liveById -or $liveEach.Count)) {
        # ONE capture window across both providers, dispatched to all three analysers. This was
        # three sequential 30s captures, which cost the operator three separate exercise cycles
        # for one question, and because the DLL-probe and file-write checks read the SAME
        # provider from DIFFERENT windows, a probe and the write that followed it could never be
        # correlated. -IncludeChildren because a thick client that spawns a helper does most of
        # the interesting work in the child, and exact-PID filtering discarded all of it.
        # One capture on the root instance; -IncludeChildren already follows its helpers.
        _RunCheck 'Invoke-TcpkActivityTrace'         { Invoke-TcpkActivityTrace         @liveRoot -Seconds 30 -IncludeChildren }
        # Name-only, same reason as Test-TcpkGuiInspector above.
        if ($liveById) { Add-TcpkCoverage -Name 'Test-TcpkMemoryDump' -Status 'GatedNoProcess' }
        else { _RunCheck 'Test-TcpkMemoryDump'       { Test-TcpkMemoryDump              -ProcessName $ProcessName } }
        _RunCheck 'Test-TcpkMemorySecrets'           { foreach ($lp in $liveEach) { Test-TcpkMemorySecrets @lp } }
        _RunCheck 'Invoke-TcpkManagedCarve'          { foreach ($lp in $liveEach) { Invoke-TcpkManagedCarve @lp } }
    }

    # Stop the instance TCPK launched (-LaunchTarget); the live checks that needed it are done.
    if ($script:TcpkLaunchedProc) {
        Write-Information ("  [launch-target] stopping the launched instance (PID {0})." -f $script:TcpkLaunchedProc.Id) -InformationAction Continue
        try { Stop-TcpkTargetProcess -Proc $script:TcpkLaunchedProc } catch { }
        $script:TcpkLaunchedProc = $null
    }

    # ----- Bucket F (network, 11 cmdlets) -----
    _RunCheck 'Test-TcpkTlsPinning'        { Test-TcpkTlsPinning        -Path $expanded }
    _RunCheck 'Test-TcpkUpdateFlow'        { Test-TcpkUpdateFlow        -Path $expanded }
    _RunCheck 'Test-TcpkBackendEndpoints'  { Test-TcpkBackendEndpoints  -Path $expanded }
    _RunCheck 'Test-TcpkTlsProtocols'      { Test-TcpkTlsProtocols      -Path $expanded }
    _RunCheck 'Test-TcpkDnsLeakage'        { Test-TcpkDnsLeakage        -Path $expanded }
    _RunCheck 'Test-TcpkCrlOcsp'           { Test-TcpkCrlOcsp           -Path $expanded }
    _RunCheck 'Test-TcpkInsecureSchemes'   { Test-TcpkInsecureSchemes   -Path $expanded }
    _RunCheck 'Test-TcpkSelfHostedServer'  { Test-TcpkSelfHostedServer  -Path $expanded }
    _RunCheck 'Test-TcpkWebSocketServer'   { Test-TcpkWebSocketServer   -Path $expanded }
    _RunCheck 'Test-TcpkAiInferenceServer' { Test-TcpkAiInferenceServer -Path $expanded }
    _RunCheck 'Test-TcpkRpcChannels'       { Test-TcpkRpcChannels       -Path $expanded }
    _RunCheck 'Test-TcpkGrpcSurface'      { Test-TcpkGrpcSurface       -Path $expanded }

    # ----- Bucket G (WebView2, 7 new cmdlets; G03 already in Discovery as WebViewNavTargets) -----
    _RunCheck 'Test-TcpkWv2HostObjects'    { Test-TcpkWv2HostObjects    -Path $expanded }
    _RunCheck 'Test-TcpkWv2WebMessage'     { Test-TcpkWv2WebMessage     -Path $expanded }
    _RunCheck 'Test-TcpkWv2VirtualHost'    { Test-TcpkWv2VirtualHost    -Path $expanded }
    _RunCheck 'Test-TcpkWv2DevTools'       { Test-TcpkWv2DevTools       -Path $expanded }
    _RunCheck 'Test-TcpkWv2ScriptInjection'{ Test-TcpkWv2ScriptInjection -Path $expanded }
    _RunCheck 'Test-TcpkWv2ResourcePolicy' { Test-TcpkWv2ResourcePolicy -Path $expanded }
    _RunCheck 'Test-TcpkWv2Sideload'     { Test-TcpkWv2Sideload      -Path $expanded }

    # ----- Bucket H (logging / telemetry, 7 cmdlets) -----
    _RunCheck 'Test-TcpkLogFiles'              { Test-TcpkLogFiles              -Path $expanded }
    _RunCheck 'Test-TcpkLogInjection'          { Test-TcpkLogInjection          -Path $expanded }
    _RunCheck 'Test-TcpkLogConfigPosture'      { Test-TcpkLogConfigPosture      -Path $expanded }
    _RunCheck 'Test-TcpkSecurityEventLogging'  { Test-TcpkSecurityEventLogging  -Path $expanded }
    _RunCheck 'Test-TcpkTelemetrySdks'     { Test-TcpkTelemetrySdks     -Path $expanded }
    _RunCheck 'Test-TcpkPiiInLogs'         { Test-TcpkPiiInLogs         -Path $expanded }
    _RunCheck 'Test-TcpkEtwProviders'      { Test-TcpkEtwProviders      -Path $expanded }

    # ----- Bucket I (memory hygiene, 3 cmdlets) -----
    $exeName = if ($ProcessName) { "$ProcessName.exe" } else { '' }
    _RunCheck 'Test-TcpkWerPolicy'         { Test-TcpkWerPolicy         -ExeName $exeName }
    _RunCheck 'Test-TcpkPageFile'          { Test-TcpkPageFile }
    _RunCheck 'Test-TcpkSecureStringUsage' { Test-TcpkSecureStringUsage -Path $expanded }

    # ----- Bucket J (anti-debug, 5 cmdlets) -----
    _RunCheck 'Test-TcpkAntiDebugRefs'       { Test-TcpkAntiDebugRefs       -Path $expanded }
    _RunCheck 'Test-TcpkSelfIntegrityCheck'  { Test-TcpkSelfIntegrityCheck  -Path $expanded }
    _RunCheck 'Test-TcpkAntiInjection'       { Test-TcpkAntiInjection       -Path $expanded }
    _RunCheck 'Test-TcpkTimingAntiDebug'     { Test-TcpkTimingAntiDebug     -Path $expanded }

    # LAST: report what the walker could not read during everything above. Must run after
    # all other checks so the counters cover the whole audit.
    _RunCheck 'Test-TcpkScanCoverage'        { Test-TcpkScanCoverage }

    # Checkpoint the run log now that every check has reported.
    #
    # Save-TcpkRunLog otherwise runs exactly once, near the very end of this function, with
    # no try/finally around it. Everything below -- triage, IL verify, the optional LLM pass,
    # SBOM hashing, the report writers -- is minutes of work during which a Ctrl-C or an
    # unhandled throw used to leave no run.jsonl at all, so the GUI's Logs/Runtime tab showed
    # "No run.jsonl produced for this audit." and the entire timed trace was gone.
    # That mattered less when the console echoed the same trace live; it is now the only
    # copy, so write an interim one here. The final save overwrites this with the full log.
    try { Save-TcpkRunLog -Dir $OutDir } catch { }

    # --- Static secret recovery ------------------------------------------------
    #
    # Invoke-TcpkSecretRecovery pools the values behind every secret / crypto-key / IV /
    # entropy finding and tries AES, 3DES and DES across CBC and ECB over every
    # (key, IV, ciphertext) triple drawn from that pool. When one decrypts, the app's own
    # shipped key has defeated the app's own encryption and the result is
    # exploit.secret-recovered at CRITICAL / Confirmed (exploit): an observed effect, not
    # an inference.
    #
    # IT WAS NEVER CALLED. The cmdlet shipped, four other files referenced it in their
    # docs, and nothing in the audit ever ran it. exploit-map.json has an entry that
    # CONSUMES exploit.secret-recovered (routing it to Test-TcpkCredentialLiveness) and no
    # entry that produces it, so the chain was broken at its source. On an application that
    # ships an AES key, an IV and the ciphertext in one config file, TCPK reported the three
    # values as three separate HIGH findings and never performed the one-step recovery that
    # turns them into a single proven compromise. A manual reviewer did it in six lines.
    #
    # This is the only route to a CRITICAL on a target of that shape, because
    # Resolve-TcpkImpact refuses CRITICAL without a measured impact fact and no other check
    # produces one.
    #
    # DISCOVERY-SAFE. It decrypts values already present in the artifact using keys already
    # present in the artifact, which is exactly what the application does at startup. It
    # touches nothing outside the target and is deliberately NOT behind the exploit switch.
    # -Reveal is not passed, so the recovered value is masked in the finding; the operator
    # can re-run the cmdlet with -Reveal when they need the plaintext.
    try {
        $recovered = @($all | Invoke-TcpkSecretRecovery -Target $expanded)
        foreach ($rf in $recovered) { if ($rf) { $all.Add([TcpkFinding]$rf) } }
        if ($recovered.Count -gt 0) {
            Write-Information -MessageData ("  secret recovery: {0} shipped key(s) decrypted a shipped ciphertext" -f $recovered.Count) -InformationAction Continue
            Write-TcpkLog -Level SUCCESS -Component 'secret-recovery' -Message "$($recovered.Count) recovered" | Out-Null
        }
    } catch {
        Write-TcpkLog -Level ERROR -Component 'secret-recovery' -Message $_.Exception.Message | Out-Null
    }

    # --- Verify layer: dedupe + false-positive killers + correlation ---
    Write-Information -MessageData "" -InformationAction Continue
    Write-Information -MessageData "Triaging via Resolve-TcpkFindings..." -InformationAction Continue
    $before = $all.Count
    # Triage only (dedupe + false-positive killers + correlation). Aggregation is
    # deferred until AFTER the optional LLM pass, so the LLM can read each occurrence's
    # method IL on its own file before identical findings are collapsed.
    $resolved = $all | Resolve-TcpkFindings -NoAggregate
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $resolved) { $all.Add([TcpkFinding]$f) }
    Write-Information -MessageData "  $before -> $($all.Count) findings after dedupe + triage" -InformationAction Continue
    Write-TcpkLog -Level INFO -Component 'triage' -Message "$before -> $($all.Count) findings after dedupe + triage" | Out-Null

    # --- deterministic IL verification (real-vs-FP) for callsites.* findings ---
    # Reads the IL with Cecil: is the flagged API actually invoked, reachable, and fed
    # by external input? Refines Confidence to 'Confirmed (IL)' / 'Likely-FP (IL)'.
    # Runs BEFORE the LLM so the model + reports inherit the proven verdicts. No model.
    try {
        $ilRefined = $all | Confirm-TcpkCallsiteUsage
        $all = [System.Collections.Generic.List[object]]::new()
        foreach ($f in $ilRefined) { $all.Add([TcpkFinding]$f) }
        $ilOk = @($all | Where-Object { "$($_.Confidence)" -eq 'Confirmed (IL)' }).Count
        $ilFp = @($all | Where-Object { "$($_.Confidence)" -eq 'Likely-FP (IL)' }).Count
        if ($ilOk -or $ilFp) {
            Write-Information -MessageData "  IL verify: $ilOk confirmed, $ilFp likely-FP (callsite reachability + argument analysis)" -InformationAction Continue
            Write-TcpkLog -Level INFO -Component 'il-verify' -Message "$ilOk confirmed, $ilFp likely-FP" | Out-Null
        }
    } catch {
        Write-TcpkLog -Level WARN -Component 'il-verify' -Message $_.Exception.Message | Out-Null
    }

    # --- optional LLM Stage-2 (opt-in): annotate code-construct findings ---
    # Advisory only: updates Confidence to a '(LLM)' verdict + appends reasoning,
    # never changes Severity. Local-only unless -AllowCloudLlm (cloud would send the
    # decompiled IL off-box). Degrades to a no-op + warning if no backend / Cecil.
    $llmRan = $false
    if ($EnableLlm) {
        $llmCloud = $false
        try { $llmCloud = Test-TcpkLlmIsCloud } catch { }
        if ($llmCloud -and -not $AllowCloudLlm) {
            $pn = (Get-TcpkLlmConfig).provider
            Write-Information -MessageData "  LLM: provider '$pn' is a CLOUD backend; SKIPPED to protect target confidentiality (decompiled IL would leave this machine). Re-run with -AllowCloudLlm to send it, or switch to a local provider (ollama)." -InformationAction Continue
            Write-TcpkLog -Level WARN -Component 'llm' -Message "cloud provider '$pn' skipped (no -AllowCloudLlm)" | Out-Null
        } else {
            # -AllowCloudLlm confirmed (or a local provider): open the cloud gate for
            # this run so Resolve-TcpkLlmBackend permits a cloud backend. Without this,
            # a cloud provider throws "Run Enable-TcpkLlmCloud" inside the judgment call.
            if ($llmCloud) { $script:TcpkLlmCloudEnabled = $true }
            Write-Information -MessageData "" -InformationAction Continue
            Write-Information -MessageData "LLM Stage-2 (code-construct judgment)..." -InformationAction Continue
            try {
                $judged = $all.ToArray() | Invoke-TcpkLlmCodeJudgment
                $all = [System.Collections.Generic.List[object]]::new()
                foreach ($f in $judged) { $all.Add([TcpkFinding]$f) }
                $llmCount = @($all | Where-Object { "$($_.Confidence)" -match '\(LLM\)' }).Count
                Write-Information -MessageData "  LLM annotated $llmCount code-construct finding(s)" -InformationAction Continue
                Write-TcpkLog -Level SUCCESS -Component 'llm' -Message "$llmCount finding(s) annotated" | Out-Null
                $llmRan = $true
            } catch {
                Write-Information -MessageData "  LLM Stage-2 failed: $($_.Exception.Message)" -InformationAction Continue
                Write-TcpkLog -Level ERROR -Component 'llm' -Message $_.Exception.Message | Out-Null
            }
        }
    }

    # --- -IncludeThirdParty: IL proof inside package code is a lead, not a finding ---
    # Runs after the IL verify and LLM passes so neither can promote it back.
    if ($script:TcpkIncludeThirdParty) {
        $leads = @($all.ToArray() | ConvertTo-TcpkThirdPartyLead)
        $all = [System.Collections.Generic.List[object]]::new()
        foreach ($f in $leads) { $all.Add([TcpkFinding]$f) }
        $pkgLeads = @($all | Where-Object { @($_.AdjustmentLog) -match '^3P: ' }).Count
        if ($pkgLeads -gt 0) {
            Write-Information -MessageData "  third-party: $pkgLeads IL-proven finding(s) in package code counted as leads (application reachability not proven)" -InformationAction Continue
            Write-TcpkLog -Level INFO -Component 'third-party' -Message "$pkgLeads IL-proven finding(s) in package code -> Inferred" | Out-Null
        }
    }

    # Snapshot the FULL (un-aggregated) findings BEFORE collapsing. The recon profile,
    # attack-surface map and exploit plan are per-occurrence inventories -- they must
    # see every endpoint/port/host individually, not the aggregated "(N affected)" view.
    $findingsFull = $all.ToArray()

    # --- aggregate identical findings (now that the LLM has judged per-file) ---
    # Collapse same RuleId + Severity + Confidence into one finding with an Affected
    # list. Done after the LLM pass so files sharing a verdict merge, while files with
    # different verdicts (e.g. Confirmed (LLM) vs Likely-FP (LLM)) stay separate.
    $beforeAgg = $all.Count
    $aggregated = $all | Resolve-TcpkFindings -AggregateOnly
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $aggregated) { $all.Add([TcpkFinding]$f) }
    if ($all.Count -ne $beforeAgg) {
        Write-Information -MessageData "  $beforeAgg -> $($all.Count) findings after aggregating identical rules" -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'aggregate' -Message "$beforeAgg -> $($all.Count) after aggregation" | Out-Null
    }

    # --- Redundancy correlation: fold IDENTICAL/CONTAINED/REFINED/DERIVED/COMPOSED ---
    # Run once, over the full aggregated finding set. Skipped with -NoCollapse so past
    # reports stay reproducible. Raw vs distinct counts are logged for transparency.
    if (-not $NoCollapse) {
        $beforeCorr = $all.Count
        $correlated = @($all | Invoke-TcpkRedundancyCorrelation)
        $all = [System.Collections.Generic.List[object]]::new()
        foreach ($f in $correlated) { $all.Add([TcpkFinding]$f) }
        if ($all.Count -ne $beforeCorr) {
            Write-Information -MessageData "  $beforeCorr -> $($all.Count) distinct findings after redundancy correlation" -InformationAction Continue
            Write-TcpkLog -Level INFO -Component 'redundancy' -Message "$beforeCorr -> $($all.Count) after correlation" | Out-Null
        }
    }

    # --- Consistency check: suppress contradictory findings (CAP7) ---
    # Detects pairs of findings whose claims cannot both hold (e.g. encryption
    # is disabled but a finding claims DPAPI-encrypted exposure; or two rules
    # disagree on signature status for the same binary). The finding with the
    # stronger Basis survives; the weaker is suppressed and logged.
    $beforeConsist = $all.Count
    $consistent = @($all | Invoke-TcpkConsistencyCheck)
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $consistent) { $all.Add([TcpkFinding]$f) }
    if ($all.Count -ne $beforeConsist) {
        Write-Information -MessageData "  $beforeConsist -> $($all.Count) findings after consistency check" -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'consistency' -Message "$beforeConsist -> $($all.Count) after consistency check" | Out-Null
    }

    # --- Attribution filter (C8): demote findings with unproven attribution ---
    # name-match-only or unproven -> INFO/Unverified + "AMBIENT:" prefix.
    # Un-migrated rules (empty AttributionBasis) get a warning only if their subject
    # is a known ambient OS surface. Counts are reported only when demotion occurs.
    $beforeAttrib = $all.Count
    $attributed = @($all | Invoke-TcpkAttributionFilter)
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $attributed) { $all.Add([TcpkFinding]$f) }
    $demoted = @($all | Where-Object { "$($_.AdjustmentLog)" -match 'CAP8:.*->INFO' }).Count
    if ($demoted -gt 0) {
        Write-Information -MessageData "  C8 attribution: $demoted finding(s) demoted to INFO (unproven attribution; marked AMBIENT)" -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'attribution' -Message "$demoted demoted to INFO by attribution filter" | Out-Null
    }

    # --- CVE exposure: LIVE online lookup (OSV for package ecosystems, NVD for native libraries
    #     and runtimes, CISA KEV). It runs by default and needs network. TCPK ships no CVE data,
    #     so with -Offline the step is skipped and the report states CVE data was not collected
    #     (never a false "clean"). ---
    $cveMatches = @()
    $cveLookup = $null
    # Test-TcpkScanCoverage already ran. CVE gaps registered from here on are compared to this.
    $cveSkipsBefore = 0; $kevFailsBefore = 0
    try { $cveSkipsBefore = [int](Get-TcpkScanStats).CveLookupFailedCount } catch { }
    try { $kevFailsBefore = [int](Get-TcpkOsvSession).KevFailures } catch { }
    if ($cveOnline) {
        $vulnCount = 0
        $leadCount = 0
        $cveDropped = 0
        try {
            $cveArgs = @{ Path = $expanded; MaxDeprecationChecks = $MaxDeprecationChecks; MaxOutdatedChecks = $MaxOutdatedChecks }
            # No NuGet version result of an earlier run in this session is reported for this one.
            try { Reset-TcpkNuGetOutdatedResult } catch { }
            if ($RefreshCve) { $cveArgs['RefreshCve'] = $true }
            # The bundles carved above hold components the install folder does not show (a
            # single-file app's deps.json and runtime pack, a frozen app's python3NN.dll). Hand
            # the carves over so they are looked up without being carved a second time.
            $cveArgs['SingleFileRoot'] = "$sfRoot"
            $pyCarve = ''
            if ($pyRoot -and (Test-Path -LiteralPath $pyRoot)) { $pyCarve = Split-Path -Parent $pyRoot }
            $cveArgs['FrozenPythonRoot'] = $pyCarve
            $cveMatches = @(Get-TcpkCveMatches @cveArgs)
            # KEV read failed: a match without the KEV flag has an unknown KEV status.
            $kevUnknown = $false
            try { $kevUnknown = [bool](Get-TcpkOsvSession).KevFailed } catch { }
            foreach ($m in $cveMatches) {
                if ($m.Status -ne 'Vulnerable') { continue }   # only emit Vulnerable as findings; Inferred ones are leads

                # A match carries whatever band its advisory published. OSV records frequently
                # have none -- RustSec and many GHSA entries ship a CVSS vector instead of a
                # band -- and ConvertFrom-TcpkOsvVuln returns the string 'UNKNOWN' for those.
                # New-TcpkFinding's ValidateSet rejects it, so passing it straight through threw
                # and, because the whole loop sat in ONE try, the first such record aborted the
                # entire batch: an audit of 127 crates emitted zero CVE findings and the report
                # read as a clean supply chain.
                #
                # An advisory with no published band is still a version-matched hit, which is a
                # measured fact, so it becomes MEDIUM and the description says the band was not
                # published rather than implying one was assessed.
                $sev = "$($m.Severity)".ToUpperInvariant()
                $sevNote = ''
                if ($sev -notin @('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')) {
                    $sevNote = " The advisory published no severity band$(if ($sev) { " (source reported '$sev')" }); " +
                               "recorded as MEDIUM because the version match itself is confirmed. Rate it from the advisory's CVSS vector."
                    $sev = 'MEDIUM'
                }

                # Status Vulnerable with Confidence Inferred is a version-based lead: the version was
                # read from a string, not from the component (Node.js inside an Electron exe). It is
                # still emitted, but the fix and the counts must not state it as a fact.
                $isLead = "$($m.Confidence)" -like 'Inferred*'
                $ref = "$(@($m.References)[0])"
                # An exact-version or versionEndIncluding NVD entry, or an OSV range with no fix
                # event, names no fixed version; the text says so instead of "to  or later".
                $fixedV = "$($m.FixedVersion)".Trim()
                $noFix = 'the advisory names no fixed version'
                if ("$($m.Source)" -eq 'NVD') { $noFix = 'NVD names no fixed release for this version' }
                $upTo = "the latest supported release ($noFix)"
                if ($fixedV) { $upTo = "$fixedV or later (ideally the latest supported release)" }
                $fix = "Upgrade $($m.Package) to $upTo. Ref: $ref"
                if ($isLead -and "$($m.Package)" -ieq 'chrome' -and "$($m.Title)" -match '^Chromium ') {
                    # Chromium inside Electron or CEF: one lead row for all of its NVD CVEs.
                    $rt = 'Chromium-based runtime'
                    if ("$($m.Title)" -match '\(in Electron') { $rt = 'Electron' }
                    elseif ("$($m.Title)" -match '\(in CEF\)') { $rt = 'CEF' }
                    $onto = "its latest release ($noFix)"
                    if ($fixedV) { $onto = "a release built on Chromium $fixedV or later" }
                    $fix = "Upgrade the bundled $rt to $onto. " +
                           "The Chromium version string is a lead: the $rt release can backport Chromium fixes without changing it, " +
                           "so check the release notes of the shipped $rt release before treating these CVEs as affected. Ref: $ref"
                } elseif ($isLead -and "$($m.Package)" -match '^(?i)node(\.js)?$') {
                    # Node.js bundled in a runtime cannot be upgraded on its own.
                    $rt = 'Chromium-based runtime'
                    if ("$($m.Title)" -match '\(in Electron\)') { $rt = 'Electron' }
                    $onto = "its latest release ($noFix)"
                    if ($fixedV) { $onto = "a release that ships Node.js $fixedV or later" }
                    $fix = "Upgrade the bundled $rt to $onto. " +
                           "The Node.js version string is a lead: the $rt release can backport Node.js fixes without changing it, " +
                           "so check the release notes of the shipped $rt release for $($m.Cve) before treating it as affected. Ref: $ref"
                } elseif ($isLead -and "$($m.Title)" -match '^(\S+) \S+ \(framework-dependent\): ') {
                    # The .NET runtime a framework-dependent app runs on (runtimeconfig.json): one
                    # lead for all of its OSV advisories. The app does not ship it; the machine does.
                    $fw = $matches[1]
                    $rtLine = (("$($m.ShippedVersion)" -split '\.') | Select-Object -First 2) -join '.'
                    $onto = "its latest $rtLine patch ($noFix)"
                    if ($fixedV) { $onto = "$fixedV or later" }
                    $fix = "Update the $fw $rtLine runtime on every machine that runs this app to $onto ('dotnet --list-runtimes' shows the installed ones). " +
                           "The app does not ship this runtime: the vendor can only raise the lowest version it accepts (RuntimeFrameworkVersion, written to runtimeconfig.json) or publish the app self-contained. Ref: $ref"
                } elseif ($isLead) {
                    $fix = "Version-based lead: confirm the shipped $($m.Package) version first. If it is affected, upgrade $($m.Package) to $upTo. Ref: $ref"
                }
                $ev = "shipped $($m.ShippedVersion); $noFix"
                if ($fixedV) { $ev = "shipped $($m.ShippedVersion); fixed in $fixedV" }
                if ($isLead) {
                    $ev += '; version-based lead'
                    # Get-TcpkVerifyHint keys its recipe on this: the host exe's FileVersion says nothing about the Node.js inside.
                    if ("$($m.Package)" -match '^(?i)node(\.js)?$') { $ev += ' (Node.js version string read from the runtime executable)' }
                    elseif ("$($m.Package)" -ieq 'chrome' -and "$($m.Title)" -match '^Chromium ') { $ev += " (Chromium version string read from the runtime binary; $(@($m.Aliases).Count) NVD CVE(s) grouped in this lead)" }
                    elseif ("$($m.Title)" -match ' \(framework-dependent\): ') {
                        # Not shipped: the version is the lowest the app accepts, not one on disk.
                        $ev = ($ev -replace '^shipped (\S+);', 'asks for $1 or later;') + " (framework-dependent .NET runtime, not shipped with the app; $($m.GroupCount) OSV advisories grouped in this lead)"
                    }
                }
                if ($kevUnknown -and -not $m.Kev) { $ev += '; CISA KEV: unknown (the KEV list could not be read this run)' }

                $advTxt = ''
                if ($m.PSObject.Properties['Advisories'] -and @($m.Advisories).Count) {
                    $advs = @(foreach ($a in @($m.Advisories)) {
                        $s = "$($a.Id) ($($a.Severity)"
                        if ($a.FixedVersion) { $s += ", fixed in $($a.FixedVersion)" }
                        $s += ')'
                        if ($a.Note) { $s += " [$("$($a.Note)".TrimEnd('.'))]" }
                        $s
                    })
                    $advTxt = " All advisories: $($advs -join '; ')."
                }

                # Per-match isolation: one malformed advisory must not discard the others.
                try {
                    $all.Add( (New-TcpkFinding -Module 'static' -RuleId "cve.$($m.Cve)" `
                        -Severity $sev -Confidence $m.Confidence `
                        -Title "$($m.Package) $($m.ShippedVersion) -- $($m.Cve): $($m.Title)" `
                        -File $m.File -Evidence $ev `
                        -Cwe ([string[]]@($m.Cwe)) -Description ("$($m.Summary)$sevNote$advTxt") `
                        -Fix $fix) )
                    if ($isLead) { $leadCount++ } else { $vulnCount++ }
                } catch {
                    $cveDropped++
                    Write-TcpkLog -Level WARN -Component 'cve.match' -Message ("dropped $($m.Cve) for $($m.Package): $($_.Exception.Message)") | Out-Null
                }
            }
            if ($cveDropped -gt 0) {
                # Never silent: a dropped advisory is a gap in the supply-chain result.
                try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "$cveDropped advisory record(s) could not be turned into findings" } catch { }
                Write-Information -MessageData "  Online CVE: $cveDropped advisory record(s) could not be recorded (see log)" -InformationAction Continue
            }
        } catch {
            $cveWhy = "$($_.Exception.Message)"
            Write-Information -MessageData "  Online CVE lookup failed: $cveWhy" -InformationAction Continue
            Write-TcpkLog -Level ERROR -Component 'cve.match' -Message $cveWhy | Out-Null
            # Without this the session can read 0 components and the report says "none identified".
            Register-TcpkCveSessionFailure -Part 'Engine' -Reason $cveWhy
            try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "CVE engine (Get-TcpkCveMatches): $cveWhy" }
            catch { Write-Warning "Could not record the CVE engine failure in the scan coverage: $($_.Exception.Message)" }
        }
        # One state line, from the same summary the HTML report and the SBOM get.
        $cveCounts = "$(@($cveMatches).Count) match(es): $vulnCount confirmed-vulnerable, $leadCount version-based lead(s) -> findings"
        try {
            $cveLookup = Get-TcpkCveLookupSummary -Requested $true
            switch ($cveLookup.State) {
                'no-components' {
                    Write-Information -MessageData '  Online CVE: no components TCPK can look up were identified; nothing was sent to OSV or NVD. Not a clean result, not a network failure.' -InformationAction Continue
                    Write-TcpkLog -Level INFO -Component 'cve.match' -Message 'no components identified; nothing sent' | Out-Null
                }
                'incomplete' {
                    Write-Information -MessageData "  Online CVE: lookup INCOMPLETE ($(Format-TcpkCveLookupGaps -Summary $cveLookup)). From the part that was answered, $cveCounts. Unchecked components are unknown, not clean." -InformationAction Continue
                    Write-TcpkLog -Level WARN -Component 'cve.match' -Message "lookup incomplete; $cveCounts; $cveDropped dropped" | Out-Null
                }
                default {
                    # OsvCached counts advisory RECORDS reused after this run's live list showed
                    # them unchanged, not components: every OSV list was queried live.
                    $cached = ''
                    if ($cveLookup.OsvCached -gt 0) { $cached = " OSV lists queried live for every component; $($cveLookup.OsvCached) advisory record(s) reused from the CVE cache (unchanged since the last fetch)." }
                    Write-Information -MessageData "  Online CVE: lookup complete ($($cveLookup.Inventory) component(s): $($cveLookup.OsvComponents) OSV, $($cveLookup.NvdQueried) NVD).$cached $cveCounts" -InformationAction Continue
                    Write-TcpkLog -Level SUCCESS -Component 'cve.match' -Message "lookup complete; $cveCounts; $cveDropped dropped" | Out-Null
                }
            }
            Write-TcpkLog -Level INFO -Component 'cve.state' -Message "state=$($cveLookup.State) inventory=$($cveLookup.Inventory) osvCached=$($cveLookup.OsvCached) osvFailures=$($cveLookup.OsvFailures) nvdQueried=$($cveLookup.NvdQueried) nvdFailures=$($cveLookup.NvdFailures) kevFailed=$($cveLookup.KevFailed)" | Out-Null
        } catch {
            Write-Warning "Could not read the CVE lookup state: $($_.Exception.Message)"
            Write-Information -MessageData "  Online CVE: $cveCounts (lookup state unknown)" -InformationAction Continue
        }

        # NuGet deprecation: Get-TcpkCveMatches checked the NuGet packages on api.nuget.org. One
        # INFO finding per deprecated package version. Not a CVE: no CVE count, CVE state line or
        # CVE lookup state reads it, and a gap here is not a CVE lookup gap.
        try {
            $nugetDep = Get-TcpkNuGetDeprecationResult
            if ($nugetDep.Ran) {
                foreach ($nd in @($nugetDep.Deprecated)) {
                    try { $all.Add((New-TcpkNuGetDeprecationFinding -Entry $nd)) }
                    catch { Write-TcpkLog -Level WARN -Component 'nuget.deprecation' -Message "dropped $($nd.Id) $($nd.Version): $($_.Exception.Message)" | Out-Null }
                }
            }
            $depLine = Format-TcpkNuGetDeprecationSummary -Result $nugetDep
            if ($depLine) {
                Write-Information -MessageData "  $($depLine.Text)" -InformationAction Continue
                Write-TcpkLog -Level $depLine.Level -Component 'nuget.deprecation' -Message $depLine.Text | Out-Null
            }
            # Packages the check did not reach (no answer, cap, time limit, error): one INFO
            # finding, so the reports do not read as 'no deprecated package' for them.
            $depGap = New-TcpkNuGetDeprecationGapFinding -Result $nugetDep
            if ($null -ne $depGap) { $all.Add($depGap) }
        } catch {
            Write-Warning "Could not report the NuGet deprecation check: $($_.Exception.Message)"
            Write-TcpkLog -Level WARN -Component 'nuget.deprecation' -Message "not reported: $($_.Exception.Message)" | Out-Null
        }

        # NuGet version check: Get-TcpkCveMatches compared the NuGet packages with their latest
        # stable version on api.nuget.org. One INFO finding per reported package version, and one
        # console and log line that names the ids not checked (cap, no answer). Not a CVE: no CVE
        # count, CVE state line or CVE lookup state reads it.
        try {
            $nugetOld = Get-TcpkNuGetOutdatedResult
            if ($nugetOld.Ran) {
                foreach ($no in @($nugetOld.Outdated)) {
                    try { $all.Add((New-TcpkNuGetOutdatedFinding -Entry $no)) }
                    catch { Write-TcpkLog -Level WARN -Component 'nuget.outdated' -Message "dropped $($no.Id) $($no.Version): $($_.Exception.Message)" | Out-Null }
                }
            }
            $oldLine = Format-TcpkNuGetOutdatedSummary -Result $nugetOld
            if ($oldLine) {
                Write-Information -MessageData "  $($oldLine.Text)" -InformationAction Continue
                Write-TcpkLog -Level $oldLine.Level -Component 'nuget.outdated' -Message $oldLine.Text | Out-Null
            }
        } catch {
            Write-Warning "Could not report the NuGet version check: $($_.Exception.Message)"
            Write-TcpkLog -Level WARN -Component 'nuget.outdated' -Message "not reported: $($_.Exception.Message)" | Out-Null
        }

        # Test-TcpkScanCoverage ran before this step, so a CVE gap registered here (OSV batch,
        # NVD query, engine error, dropped advisory) never reached the coverage finding. Run it
        # again and replace the earlier one, so findings.json, SARIF, Excel and the HTML state it.
        # Not for a KEV-only failure: the coverage text would say OSV/NVD could not be reached,
        # which is false. That gap is stated on the CVE findings, in the HTML and in the SBOM.
        try {
            $cveSkipsAfter = [int](Get-TcpkScanStats).CveLookupFailedCount
            $kevFails = [int](Get-TcpkOsvSession).KevFailures - $kevFailsBefore
            if (($cveSkipsAfter - $cveSkipsBefore) -gt $kevFails) {
                $covNew = @(Test-TcpkScanCoverage)
                if ($covNew.Count) {
                    $covOld = @($all | Where-Object { "$($_.RuleId)" -eq 'scan.incomplete-coverage' -and "$($_.File)" -eq '(scan coverage)' })
                    foreach ($o in $covOld) { [void]$all.Remove($o) }
                    foreach ($n in $covNew) { $all.Add([TcpkFinding]$n) }
                    Write-TcpkLog -Level INFO -Component 'cve.coverage' -Message "coverage finding rebuilt after the CVE step ($($cveSkipsAfter - $cveSkipsBefore - $kevFails) OSV/NVD/engine gap(s), $kevFails KEV)" | Out-Null
                }
            }
        } catch { Write-Warning "Could not add the CVE lookup gaps to the scan coverage finding: $($_.Exception.Message)" }

        # --- library version-currency / EOL (online): "0 CVEs" is not "up to date". Tell them the
        #     LATEST supported version + branch EOL, rather than an old CVE's fix-in version. ---
        try {
            $curFindings = @(Get-TcpkLibraryCurrency -Path $expanded)
            foreach ($cf in $curFindings) { $all.Add([TcpkFinding]$cf) }
            if ($curFindings.Count) {
                Write-Information -MessageData "  Library currency: $($curFindings.Count) native lib(s) not on the latest supported release" -InformationAction Continue
                Write-TcpkLog -Level SUCCESS -Component 'nativelib.currency' -Message "$($curFindings.Count) currency finding(s)" | Out-Null
            }
        } catch {
            Write-TcpkLog -Level ERROR -Component 'nativelib.currency' -Message $_.Exception.Message | Out-Null
        }
    } else {
        Write-Information -MessageData '  CVE matching: NOT run, skipped because -Offline was set. No shipped component was matched against any CVE source, so zero CVE findings is not a clean result. Re-run without -Offline (needs network).' -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'cve.match' -Message 'CVE lookup skipped because -Offline was set (TCPK ships no offline CVE data)' | Out-Null
        try { $cveLookup = Get-TcpkCveLookupSummary -Requested $false } catch { $cveLookup = $null }
    }

    # Make the electron.outdated-runtime finding REPORT WHAT THE OSV CHECK ACTUALLY DID (advisories
    # found / queried-but-empty / incomplete / skipped by -Offline) instead of the static hint
    # Test-TcpkElectron writes -- see Update-TcpkRuntimeCveText. Best-effort; never breaks the audit.
    try {
        $ort = $all | Where-Object { "$($_.RuleId)" -eq 'electron.outdated-runtime' } | Select-Object -First 1
        if ($ort) {
            Update-TcpkRuntimeCveText -Finding $ort -CveMatches $cveMatches -OnlineCve $cveOnline | Out-Null
            Write-TcpkLog -Level INFO -Component 'cve.electron-wire' -Message "outdated-runtime text reconciled with OSV result (online=$cveOnline)" | Out-Null
        }
    } catch { }

    # --- correlate findings into exploit chains (raises co-occurring conditions
    #     to their true, combined severity; appended so reports + summary see them) ---
    try {
        $chains = @($all.ToArray() | Get-TcpkExploitChains)
        foreach ($c in $chains) { $all.Add([TcpkFinding]$c) }
        if ($chains.Count) {
            Write-Information -MessageData "  exploit chains: $($chains.Count) correlated (see CRITICAL/HIGH 'chain.*' findings)" -InformationAction Continue
            Write-TcpkLog -Level SUCCESS -Component 'chains' -Message "$($chains.Count) correlated chain(s)" | Out-Null
        }
    } catch {
        Write-Information -MessageData "  chain correlation failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'chains' -Message $_.Exception.Message | Out-Null
    }

    # --- summary ---
    Write-Information -MessageData "" -InformationAction Continue
    # Lead with the proof-weighted verdict, not raw counts: a wall of CRITICAL/HIGH that is mostly
    # unverified leads reads as scarier than the target is. Get-TcpkRiskLine always reports the raw
    # HIGH+ total too, and the full severity breakdown still follows, so this prioritizes without
    # hiding anything.
    $riskLine = Get-TcpkRiskLine -Findings $all
    Write-Information -MessageData $riskLine.Text -InformationAction Continue
    $provenSplit = Get-TcpkAssuranceSplit -Findings $all
    if ($provenSplit.ProvenCount -gt 0) {
        $topProven = @($provenSplit.Proven | Sort-Object @{ E = { Get-TcpkSeverityRank $_.Severity }; Descending = $true } | Select-Object -First 3)
        foreach ($p in $topProven) {
            Write-Information -MessageData ("  proven: [{0}] {1}" -f $p.Severity, $p.Title) -InformationAction Continue
        }
    }
    Write-Information -MessageData "" -InformationAction Continue
    Write-Information -MessageData "Severity breakdown:" -InformationAction Continue
    foreach ($sev in 'CRITICAL','HIGH','MEDIUM','LOW','INFO') {
        $count = ($all | Where-Object Severity -eq $sev).Count
        if ($count -gt 0) {
            Write-Information -MessageData ("  {0,-9} {1,4}" -f $sev, $count) -InformationAction Continue
        }
    }
    Write-Information -MessageData "" -InformationAction Continue

    $auditSw.Stop()

    # --- recon / target profile (drives the report header card) ---
    Write-Information -MessageData "Building target profile (recon)..." -InformationAction Continue
    $targetProfile = $null
    try {
        $psw = [System.Diagnostics.Stopwatch]::StartNew()
        $targetProfile = Get-TcpkTargetProfile -Path $expanded -Findings $findingsFull
        $psw.Stop()
        Write-TcpkLog -Level SUCCESS -Component 'recon.profile' -Message "built ($($targetProfile.Name) $($targetProfile.Version))" -DurationMs ([int]$psw.Elapsed.TotalMilliseconds) | Out-Null
    } catch {
        Write-Information -MessageData "  profile failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'recon.profile' -Message $_.Exception.Message | Out-Null
    }

    # Interesting-strings extraction (recon-tab only; written as a sidecar, NOT in reports).
    # Announced BEFORE it runs: it re-reads the whole target, so on a large app it is one of
    # the longest single steps in the audit (47s on a 212 MB Electron target) and only logged
    # on completion, leaving the tail of the run looking stalled.
    Write-Information -MessageData "  Extracting interesting strings (recon)..." -InformationAction Continue
    $rsSw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $reconStrings = Get-TcpkReconStrings -Path $expanded
        Save-TcpkJson -Value $reconStrings -Path (Join-Path $OutDir 'strings.json') -Depth 4
        Write-Information -MessageData ("  strings.json: {0} URLs, {1} paths, {2} reg keys, {3} IPs, {4} emails, {5} cmd refs" -f `
            @($reconStrings.Urls).Count, @($reconStrings.FilePaths).Count, @($reconStrings.RegistryKeys).Count, `
            @($reconStrings.IpAddresses).Count, @($reconStrings.Emails).Count, @($reconStrings.Commands).Count) -InformationAction Continue
        $rsSw.Stop()
        Write-TcpkLog -Level SUCCESS -Component 'recon.strings' -Message "$(@($reconStrings.Urls).Count) URLs, $(@($reconStrings.IpAddresses).Count) IPs, $(@($reconStrings.Interesting).Count) secret-ish" -DurationMs ([int]$rsSw.Elapsed.TotalMilliseconds) | Out-Null
    } catch {
        Write-Information -MessageData "  strings extraction failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'recon.strings' -Message $_.Exception.Message | Out-Null
    }

    # --- attack-surface map (synthesized entry-point view; Batch C deliverable) ---
    try {
        $surface = $findingsFull | Get-TcpkAttackSurface
        Save-TcpkJson -Value $surface -Path (Join-Path $OutDir 'attack-surface.json') -Depth 6
        $catSummary = (@($surface.Categories) | ForEach-Object { "$($_.Label)=$($_.Count)" }) -join '; '
        $all.Add( (New-TcpkFinding -Module 'recon' -RuleId 'attacksurface.summary' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "Attack surface: $($surface.TotalEntryPoints) entry point(s) across $($surface.CategoryCount) categories" `
            -File $Target -Evidence $catSummary `
            -Description 'Synthesized map of how the app can be reached (protocols, IPC, listeners, exports, web bridges). See attack-surface.json.') )
        Write-Information -MessageData "  attack-surface.json: $($surface.TotalEntryPoints) entry points, $($surface.CategoryCount) categories" -InformationAction Continue
        Write-TcpkLog -Level SUCCESS -Component 'recon.attacksurface' -Message "$($surface.TotalEntryPoints) entry points, $($surface.CategoryCount) categories" | Out-Null
    } catch {
        Write-Information -MessageData "  attack-surface build failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'recon.attacksurface' -Message $_.Exception.Message | Out-Null
    }

    # --- SBOM (CycloneDX; Batch C deliverable) ---
    # Inventory once (SHA-256 hashing is the expensive part) and reuse the same
    # component list for the .cdx.json AND the HTML/Excel SBOM sections.
    $sbom = @(_RunStage 'sbom.inventory' {
        try { Get-TcpkSbomComponents -Path $expanded }
        catch { Write-TcpkLog -Level ERROR -Component 'sbom.inventory' -Message $_.Exception.Message | Out-Null }
    })
    try {
        $sbomPath = Join-Path $OutDir 'sbom.cdx.json'
        # Same CVE lookup summary as the HTML report, so tcpk:cve-lookup matches what it says.
        if ($sbom.Count) { Export-TcpkSbom -Components $sbom -OutFile $sbomPath -Profile $targetProfile -CveMatches $cveMatches -CveLookup $cveLookup -ProcessName $ProcessName | Out-Null }
        else             { Export-TcpkSbom -Path $expanded  -OutFile $sbomPath -Profile $targetProfile -CveMatches $cveMatches -CveLookup $cveLookup -ProcessName $ProcessName | Out-Null }
        Write-TcpkLog -Level SUCCESS -Component 'sbom' -Message "SBOM written ($($sbom.Count) components)" | Out-Null
    } catch {
        Write-Information -MessageData "  SBOM build failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'sbom' -Message $_.Exception.Message | Out-Null
    }

    # --- exploit plan (CVE matches + exploitable findings -> actionable items) ---
    try {
        $plan = @(Get-TcpkExploitPlan -Findings $findingsFull -CveMatches $cveMatches -Path $expanded)
        Save-TcpkJson -Value $plan -Path (Join-Path $OutDir 'exploits.json') -Depth 5
        $expModules = @($plan | Where-Object { $_.Module }).Count
        Write-Information -MessageData "  exploits.json: $(@($plan).Count) actionable items ($expModules with a framework exploit module)" -InformationAction Continue
        Write-TcpkLog -Level SUCCESS -Component 'exploit.plan' -Message "$(@($plan).Count) items, $expModules with a module" | Out-Null
    } catch {
        Write-Information -MessageData "  exploit-plan build failed: $($_.Exception.Message)" -InformationAction Continue
        Write-TcpkLog -Level ERROR -Component 'exploit.plan' -Message $_.Exception.Message | Out-Null
    }

    # --- audit scope (buckets run, LLM, timing) ---
    $bucketsRun = 'A Static, B Manifest, C OS, D Creds, E Runtime, F Network, G WebView2, H Logging, I Memory, J AntiDebug'
    if ($ProcessName) { $bucketsRun += ' (live-process E on)' }
    $llmInfo = 'disabled'
    try {
        $lc = Get-TcpkLlmConfig
        if ($llmRan) { $llmInfo = "$($lc.provider) / $($lc.model) (ran inline; code-construct findings annotated)" }
        elseif ($lc -and $lc.enabled) { $llmInfo = "$($lc.provider) / $($lc.model) (available; pass -EnableLlm or pipe to Invoke-TcpkLlmCodeJudgment)" }
    } catch { }
    # Coverage summary + the non-Ran checks (gated / needs-elevation / skipped / failed), so the
    # report itself answers "was this 100%?" -- full per-check detail lives in coverage.json.
    $covLine = ''; $covGaps = ''
    try { $covLine = Get-TcpkCoverageSummaryLine } catch { }
    try {
        # Assign first: Get-TcpkCoverage comma-returns, and a comma-protected array is not
        # unrolled by the pipeline, so piping the CALL gave Where-Object the whole array as
        # one object and this line collapsed every gap into a single joined blob.
        $cov = Get-TcpkCoverage
        $gapNames = @($cov | Where-Object { $_.status -ne 'Ran' } | ForEach-Object { "$($_.name) [$($_.status)]" })
        if ($gapNames.Count) { $covGaps = ($gapNames -join ', ') }
    } catch { }
    $scope = [pscustomobject]@{
        Buckets      = $bucketsRun
        Llm          = $llmInfo
        Timing       = "scan $([int]$auditSw.Elapsed.TotalSeconds)s"
        Coverage     = $covLine
        CoverageGaps = $covGaps
    }

    # --- write reports ---
    # Deliverables: HTML + Markdown + Excel (+ SARIF + intel). findings.json stays as the
    # INTERNAL data file the GUI tabs (Recon/Exploit/Logs) and the MCP server read -- it is
    # not a "report".
    $jsonPath = Join-Path $OutDir 'findings.json'
    $htmlPath = Join-Path $OutDir 'index.html'
    $xlsxPath = Join-Path $OutDir 'report.xlsx'

    $all | Export-TcpkReportJson -OutFile $jsonPath -Profile $targetProfile
    # Every occurrence before aggregation, for consumers that join findings by path (the
    # attack graph in the GUI and the agent). Read through Read-TcpkGraphFindingRows, which
    # keeps findings.json authoritative for what was dropped or re-scored afterwards.
    try { Save-TcpkJson -Value @($findingsFull) -Path (Join-Path $OutDir 'findings-full.json') -Depth 8 }
    catch { Write-TcpkLog -Level ERROR -Component 'findings-full.json' -Message $_.Exception.Message | Out-Null }

    # Per-DLL hardening matrix (ASLR/DEP/CFG/HighEntropyVA/...) for the Excel sheet
    # AND as a JSON sidecar the GUI's "Hardening" tab reads.
    $hardening = @()
    $hardening = @(_RunStage 'hardening' {
        try { Get-TcpkPeHardening -Path $expanded }
        catch { Write-TcpkLog -Level ERROR -Component 'hardening' -Message $_.Exception.Message | Out-Null }
    })
    try { Save-TcpkJson -Value $hardening -Path (Join-Path $OutDir 'hardening.json') -Depth 5 }
    catch { Write-TcpkLog -Level ERROR -Component 'hardening.json' -Message $_.Exception.Message | Out-Null }

    # Per-DLL signing matrix (signed / not signed -- information only) for the Excel
    # 'DLL Signing' sheet, the HTML signing table, and the GUI 'DLL Signing' tab.
    $signing = @(_RunStage 'signing' {
        try { Get-TcpkSigningMatrix -Path $expanded }
        catch { Write-TcpkLog -Level ERROR -Component 'signing' -Message $_.Exception.Message | Out-Null }
    })
    try { Save-TcpkJson -Value $signing -Path (Join-Path $OutDir 'signing.json') -Depth 5 }
    catch { Write-TcpkLog -Level ERROR -Component 'signing.json' -Message $_.Exception.Message | Out-Null }

    # Cryptographic bill-of-materials (which crypto primitives each managed binary references,
    # read from the metadata TypeRef table) as a JSON sidecar. Enumeration only, not findings.
    $cryptoInv = @(_RunStage 'crypto-inventory' {
        try { Get-TcpkCryptoInventory -Path $expanded }
        catch { Write-TcpkLog -Level ERROR -Component 'crypto-inventory' -Message $_.Exception.Message | Out-Null }
    })
    try { Save-TcpkJson -Value $cryptoInv -Path (Join-Path $OutDir 'crypto-inventory.json') -Depth 5 }
    catch { Write-TcpkLog -Level ERROR -Component 'crypto-inventory.json' -Message $_.Exception.Message | Out-Null }

    # CveChecked gates the report's "matched live against OSV" wording. It must reflect whether
    # the lookup SUCCEEDED, not whether it was attempted: $cveOnline only says it was not skipped.
    # Complete means OSV answered, NVD had no failures and at least one component was identified;
    # zero components gets its own state instead of reading as a network failure.
    # $cveLookup was taken right after the CVE step and also went to the SBOM.
    $cveComplete = $false
    try {
        if (-not $cveLookup) { $cveLookup = Get-TcpkCveLookupSummary -Requested $cveOnline }
        $cveComplete = ($cveLookup.State -eq 'complete')
    } catch {
        # The report then falls back to "incomplete" (or "not run" with -Offline).
        Write-Warning "Could not read the CVE lookup state ($($_.Exception.Message)); the report will not claim a completed lookup."
    }
    $all | Export-TcpkReportHtml -OutFile $htmlPath -Target $Target -Profile $targetProfile -Scope $scope -CveMatches $cveMatches -Hardening $hardening -Signing $signing -Sbom $sbom -CveChecked $cveComplete -CveAttempted $cveOnline -CveLookup $cveLookup
    # Markdown deliverable (plain-text, client-facing) alongside the HTML.
    try {
        $all | Export-TcpkReportMarkdown -OutFile (Join-Path $OutDir 'report.md') -Target $Target -Profile $targetProfile | Out-Null
    } catch { Write-TcpkLog -Level ERROR -Component 'report.md' -Message $_.Exception.Message | Out-Null }
    try {
        $all | Export-TcpkReportExcel -OutFile $xlsxPath -Hardening $hardening -Signing $signing -Profile $targetProfile -CveMatches $cveMatches -Sbom $sbom -Target $Target
    } catch { Write-TcpkLog -Level ERROR -Component 'report.excel' -Message $_.Exception.Message | Out-Null }
    # SARIF 2.1.0 sidecar for CI code-scanning ingest (GitHub Advanced Security / Azure DevOps).
    try {
        $all | Export-TcpkReportSarif -OutFile (Join-Path $OutDir 'report.sarif') -Target $Target
    } catch { Write-TcpkLog -Level ERROR -Component 'report.sarif' -Message $_.Exception.Message | Out-Null }
    # Self-contained offline "program intelligence" dashboard (severity/confidence + evidence
    # ladder, recon endpoint map, filterable finding cards). One file, no server, no CDN.
    try {
        $all | Export-TcpkReportIntel -OutFile (Join-Path $OutDir 'intel.html') -Target $Target -Profile $targetProfile
    } catch { Write-TcpkLog -Level ERROR -Component 'report.intel' -Message $_.Exception.Message | Out-Null }
    Write-TcpkLog -Level SUCCESS -Component 'report' -Message "HTML + Markdown + Excel + SARIF + intel written ($($all.Count) findings, $(@($hardening).Count) DLLs)" | Out-Null

    # --- finalize structured run-log (drives the Logs / Runtime tab) ---
    foreach ($sev in 'CRITICAL','HIGH','MEDIUM','LOW','INFO') {
        $sc = ($all | Where-Object Severity -eq $sev).Count
        if ($sc -gt 0) { Write-TcpkLog -Level INFO -Component 'summary' -Message "${sev}: $sc" | Out-Null }
    }
    $errCount = @(Get-TcpkRunLog | Where-Object { $_.level -eq 'ERROR' }).Count
    $asr = Get-TcpkAssuranceSplit -Findings $all
    Write-TcpkLog -Level $(if ($errCount) { 'WARN' } else { 'SUCCESS' }) -Component 'audit' `
        -Message "Audit complete in $([int]$auditSw.Elapsed.TotalSeconds)s -- $($asr.ProvenCount) proven + $($asr.LeadCount) leads (of $($all.Count) findings), $errCount check error(s)" `
        -DurationMs ([int]$auditSw.Elapsed.TotalMilliseconds) | Out-Null
    Write-TcpkLog -Level INFO -Component 'assurance' -Message "PROVEN: $($asr.ProvenCount) (Confirmed / IL / dynamic / exploit -- verified, act on these first)" | Out-Null
    Write-TcpkLog -Level INFO -Component 'assurance' -Message "LEADS: $($asr.LeadCount) (Inferred -- unverified pattern matches; AI-triage with -EnableLlm, or review manually)" | Out-Null
    try { Save-TcpkRunLog -Dir $OutDir } catch { }

    # --- coverage manifest (which checks ran / were gated / skipped / failed) ---
    try {
        $attachedPid = $null
        if ($liveById) { $attachedPid = $liveRoot.ProcessId }
        elseif ($script:TcpkAutoProcess -and $script:TcpkAutoProcess.ProcId) { $attachedPid = $script:TcpkAutoProcess.ProcId }
        elseif ($ProcessName) { try { $attachedPid = (Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Select-Object -First 1).Id } catch { } }
        Save-TcpkCoverage -Dir $OutDir -Elevated $isElevated -ProcessAttached "$ProcessName" `
            -AttachedPid $attachedPid -OnlineCve $cveOnline -ScanProfile $ScanProfile `
            -GeneratedAt ((Get-Date).ToString('o')) | Out-Null
        Write-Information -MessageData ("  " + (Get-TcpkCoverageSummaryLine)) -InformationAction Continue
        Write-TcpkLog -Level INFO -Component 'coverage' -Message (Get-TcpkCoverageSummaryLine) | Out-Null
    } catch {
        Write-TcpkLog -Level ERROR -Component 'coverage' -Message $_.Exception.Message | Out-Null
    }

    Clear-TcpkCecilCache   # release the cached IL assemblies (file handles) now the audit is done
    Clear-TcpkDllResolveCache   # drop the per-audit ACL and manifest caches from the shared resolver
    $script:TcpkIncludeThirdParty = $false   # the switch is per audit; standalone cmdlets run without it

    Write-Information -MessageData ("Assurance: $($asr.ProvenCount) proven finding(s) to act on, $($asr.LeadCount) lead(s) to triage (run -EnableLlm to AI-verify the leads).") -InformationAction Continue
    Write-Information -MessageData ("Reports written to: " + $OutDir) -InformationAction Continue

    # --- FailOn gate ---
    if ($FailOn) {
        $worst = ($all | ForEach-Object { Get-TcpkSeverityRank $_.Severity } | Measure-Object -Maximum).Maximum
        $threshold = Get-TcpkSeverityRank $FailOn
        if ($worst -ge $threshold) {
            throw "TCPK audit threshold reached: max severity >= $FailOn"
        }
    }

    # Return findings (comma operator prevents single-element unwrap). -ConfirmedOnly returns
    # PROVEN findings only; the written reports still contain the leads, segregated by confidence.
    if ($ConfirmedOnly) { , @($asr.Proven) } else { , $all.ToArray() }
}
