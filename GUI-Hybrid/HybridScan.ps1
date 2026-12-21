#requires -Version 5.1
# HybridScan.ps1 - runs the TCPK audit in a worker process and turns its output into page
# events, and reads finished runs back from findings.json.
#
# Dot-sourced after HybridBridge.ps1. No WebView2 or WinForms in here: the host injects the
# dialogs and the event sink through a context hashtable, so the handlers and the parser can
# be tested without either.
#
# Why a worker process (Start-Job) and not a runspace in the GUI process: a runspace cannot
# be stopped while a check sits inside a long .NET call, and an engine crash would take the
# GUI down with it. Both existing GUIs run the audit the same way.
#
# Category and CVSS per finding (enrichment) are different: plain PowerShell calls into the
# engine, seconds per thousand findings. They run in a background runspace (see "background
# enrichment" below), so the UI thread never waits for them.

# --- layout -------------------------------------------------------------------------------

function Get-HybridLayout {
    param([Parameter(Mandatory)][string]$Root)
    $r = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    return @{
        Root      = $r
        Module    = [IO.Path]::Combine($r, 'TCPK', 'TCPK.psd1')
        AuditFile = [IO.Path]::Combine($r, 'TCPK', 'Public', 'Invoke-TcpkAudit.ps1')
        OutRoot   = [IO.Path]::Combine($r, 'work', 'out')
        RunDir    = [IO.Path]::Combine($r, 'work', 'run')
        WebDir    = [IO.Path]::Combine($r, 'GUI-Hybrid', 'web')
        LibDir    = [IO.Path]::Combine($r, 'GUI-Hybrid', 'lib')
        DataDir   = [IO.Path]::Combine($r, 'GUI-Hybrid', '.webview2-data')
        Classic   = [IO.Path]::Combine($r, 'Start-TCPKGui.ps1')
    }
}

# Report formats the page can export, and the file each one maps to in the run folder.
function Get-HybridReportFileName {
    param([Parameter(Mandatory)][string]$Format)
    $map = @{ html = 'index.html'; intel = 'intel.html'; markdown = 'report.md'; excel = 'report.xlsx'; sarif = 'report.sarif'; json = 'findings.json' }
    foreach ($k in @($map.Keys)) { if ($k -ceq $Format) { return $map[$k] } }
    throw 'unknown report format'
}

function Get-HybridReportAvailability {
    param([Parameter(Mandatory)][string]$RunDir)
    $r = [ordered]@{}
    foreach ($f in @('html', 'intel', 'markdown', 'excel', 'sarif', 'json')) {
        $r[$f] = [IO.File]::Exists([IO.Path]::Combine($RunDir, (Get-HybridReportFileName $f)))
    }
    return $r
}

# --- check total --------------------------------------------------------------------------

# Same source scan both GUIs use: count the audit's _RunCheck lines; the runtime bucket is
# gated on -ProcessName, so those are subtracted when no process is given.
function Get-HybridCheckTotal {
    param([AllowNull()][AllowEmptyString()][string]$AuditFile, [bool]$HasProcessName = $false)
    $total = 110
    try {
        if ($AuditFile -and [IO.File]::Exists($AuditFile)) {
            $lines = Get-Content -LiteralPath $AuditFile -ErrorAction Stop
            $raw = @($lines | Select-String -Pattern "^\s*_RunCheck '").Count
            $rt  = @($lines | Select-String -Pattern '_RunCheck.*-ProcessName \$ProcessName').Count
            if ($raw -gt 0) {
                if ($HasProcessName) { $total = $raw } else { $total = [Math]::Max(1, $raw - $rt) }
            }
        }
    } catch { }
    return $total
}

# --- small helpers ------------------------------------------------------------------------

function Get-HybridShortText {
    param([AllowNull()][AllowEmptyString()]$Text, [int]$Max = 4000)
    if ($null -eq $Text) { return '' }
    $t = [string]$Text
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + ' ...' }
    return $t
}

function Get-HybridField {
    param($Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return , $Object[$Name] }
        return $null
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return , $p.Value }
    return $null
}

function ConvertTo-HybridText {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return [string]$Value }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [System.Collections.IDictionary])) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($x in $Value) { if ($null -ne $x) { $parts.Add([string]$x) } }
        return ($parts.ToArray() -join "`n")
    }
    return [string]$Value
}

function ConvertTo-HybridStringList {
    param($Value)
    $list = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Value) {
        if ($Value -is [string]) { if ($Value.Length -gt 0) { $list.Add($Value) } }
        elseif ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [System.Collections.IDictionary])) {
            foreach ($x in $Value) { if ($null -ne $x -and ([string]$x).Length -gt 0) { $list.Add([string]$x) } }
        } else { $list.Add([string]$Value) }
    }
    return , ([object[]]$list.ToArray())
}

# A folder-name-safe leaf for the run folder. The run name has to pass the bridge's run
# pattern later (the page sends it back to reopen a run), so anything else becomes '_'.
function Get-HybridRunLeaf {
    param([AllowNull()][AllowEmptyString()][string]$Target)
    $t = ([string]$Target).TrimEnd('\', '/')
    $leaf = ''
    try { $leaf = [IO.Path]::GetFileName($t) } catch { $leaf = '' }
    if ($null -eq $leaf) { $leaf = '' }
    $leaf = $leaf -replace '[^A-Za-z0-9._ -]', '_'
    $leaf = $leaf -replace '\.{2,}', '.'
    $leaf = $leaf.Trim(' ', '.')
    if ($leaf.Length -gt 100) { $leaf = $leaf.Substring(0, 100).Trim(' ', '.') }
    if (-not $leaf) { $leaf = 'audit' }
    return $leaf
}

function Test-HybridProcessAlive {
    param([int]$Id)
    if ($Id -le 0) { return $false }
    $p = $null
    try { $p = Get-Process -Id $Id -ErrorAction Stop } catch { return $false }
    try { return (-not $p.HasExited) } catch { return $true }
}

# --- scan state ---------------------------------------------------------------------------

function New-HybridScanState {
    param(
        [Parameter(Mandatory)][string]$Run,
        [Parameter(Mandatory)][string]$OutDir,
        [string]$Target = '',
        [int]$Total = 110,
        [datetime]$Now = [datetime]::Now
    )
    $s = @{}
    $s['Run'] = $Run
    $s['OutDir'] = $OutDir
    $s['Target'] = $Target
    $s['Total'] = [Math]::Max(1, $Total)
    $s['PauseFlag'] = $null
    $s['Params'] = $null
    $s['Job'] = $null
    $s['ParkedJob'] = $null
    $s['State'] = 'starting'
    $s['Done'] = 0
    $s['Percent'] = 0
    $s['Phase'] = 'checks'
    $s['CurrentCheck'] = ''
    $s['StartedAt'] = $Now
    $s['PausedAt'] = $null
    $s['PausedSeconds'] = 0.0
    $s['WorkerPid'] = 0
    $s['UsageTick'] = 0L
    foreach ($field in 'UsageSample','CpuPercent','RamMiB','PeakMiB') { $s[$field] = $null }
    $s['KillSent'] = $false
    $s['Counts'] = [ordered]@{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    $s['Streamed'] = 0
    $s['LastSlow'] = $null
    $s['ProgressDirty'] = $false
    $s['LastProgressAt'] = [datetime]::MinValue
    $s['Cancelled'] = $false
    $s['CancelledAt'] = $null
    $s['Finished'] = $false
    $s['Error'] = $null
    return $s
}

function Test-HybridScanActive {
    param($Scan)
    return [bool]($null -ne $Scan -and -not $Scan.Finished)
}

function New-HybridStateEvent {
    param([Parameter(Mandatory)][hashtable]$Scan)
    $d = [ordered]@{ state = $Scan.State; run = $Scan.Run; outDir = $Scan.OutDir; target = $Scan.Target }
    return (New-HybridEvent -Type 'state' -Data $d)
}

# Changes the state and returns a state event, or nothing when the state is unchanged.
# Time spent in 'paused' is tracked so the ETA does not count it.
function Set-HybridScanState {
    param([Parameter(Mandatory)][hashtable]$Scan, [Parameter(Mandatory)][string]$State, [datetime]$Now = [datetime]::Now)
    if ($Scan.State -eq $State) { return }
    if ($Scan.State -eq 'paused' -and $null -ne $Scan.PausedAt) {
        $Scan['PausedSeconds'] = $Scan.PausedSeconds + ($Now - $Scan.PausedAt).TotalSeconds
        $Scan['PausedAt'] = $null
    }
    if ($State -eq 'paused') { $Scan['PausedAt'] = $Now }
    $Scan['State'] = $State
    return (New-HybridStateEvent -Scan $Scan)
}

# Read only the scan worker. Sample at most once a second even when checks
# emit many progress events. Monotonic time keeps CPU independent of clock edits.
function Update-HybridWorkerUsage {
    param([hashtable]$Scan)
    $id = [int]$Scan.WorkerPid
    if ($id -le 0) { return }
    $stamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $previous = $Scan.UsageSample
    $seconds = ($stamp - $Scan.UsageTick) / [double][Diagnostics.Stopwatch]::Frequency
    if ($Scan.UsageTick -and $seconds -lt 1) { return }
    $Scan.UsageTick = $stamp
    $Scan.UsageSample = $null
    $Scan.CpuPercent = $null
    $Scan.RamMiB = $null
    $worker = $null
    try {
        $worker = [Diagnostics.Process]::GetProcessById($id)
        $started = $worker.StartTime
        if ($worker.ProcessName -notin 'pwsh','powershell' -or $started -lt $Scan.StartedAt.AddSeconds(-5)) { return }
        $cpu = $worker.TotalProcessorTime.TotalSeconds
        $ram = [Math]::Round($worker.WorkingSet64 / 1MB, 1)
        if ($previous -and $previous.Id -eq $id -and $previous.Started -eq $started -and $cpu -ge $previous.Cpu) {
            $pct = 100.0 * ($cpu - $previous.Cpu) / $seconds / [Environment]::ProcessorCount
            $Scan.CpuPercent = [Math]::Round([Math]::Min(100.0, $pct), 1)
        }
        $Scan.RamMiB = $ram
        if ($null -eq $Scan.PeakMiB -or $ram -gt $Scan.PeakMiB) { $Scan.PeakMiB = $ram }
        $Scan.UsageSample = @{ Id = $id; Started = $started; Cpu = $cpu }
    } catch {
        # Workers can exit between reads. Missing samples are never reported as zero.
    } finally {
        if ($worker) { $worker.Dispose() }
    }
}

function New-HybridProgressEvent {
    param([Parameter(Mandatory)][hashtable]$Scan, [datetime]$Now = [datetime]::Now)
    $wall = ($Now - $Scan.StartedAt).TotalSeconds
    if ($wall -lt 0) { $wall = 0 }
    $eta = $null
    $paused = [double]$Scan.PausedSeconds
    if ($null -ne $Scan.PausedAt) { $paused += ($Now - $Scan.PausedAt).TotalSeconds }
    $active = [Math]::Max(0.0, $wall - $paused)
    if ($Scan.Phase -eq 'checks' -and $Scan.Done -ge 3) {
        $left = [Math]::Max(0, $Scan.Total - $Scan.Done)
        $eta = [int][Math]::Round($active / $Scan.Done * $left)
    }
    $cur = $null
    if ($Scan.CurrentCheck) { $cur = [string]$Scan.CurrentCheck }
    $d = [ordered]@{
        done         = [int]$Scan.Done
        total        = [int]$Scan.Total
        percent      = [int]$Scan.Percent
        phase        = [string]$Scan.Phase
        currentCheck = $cur
        elapsedSec   = [int][Math]::Floor($wall)
        etaSec       = $eta
        activeSec    = [int][Math]::Floor($active)
        cpuPercent   = $Scan.CpuPercent
        ramMiB       = $Scan.RamMiB
        peakMiB      = $Scan.PeakMiB
    }
    return (New-HybridEvent -Type 'progress' -Data $d)
}

# --- line parser (pure apart from updating the scan hashtable) ----------------------------

# A completed check prints one of three shapes, all indented two spaces (the exact rule both
# GUIs use). FAILED is case-sensitive: ordinary log text contains lower-case "failed after".
function Test-HybridCheckLine {
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if (-not $Message) { return $false }
    return [bool]($Message -match '^\s{2}\S.*\s\d+ findings\s' -or
                  $Message -cmatch '^\s{2}\S.*\sFAILED after ' -or
                  $Message -match '^\s{2}\S.*\s+skipped \(')
}

function Get-HybridMilestone {
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if (-not $Message) { return 0 }
    $best = 0
    $marks = @(
        @('Triaging via Resolve', 90), @('IL verify:', 92), @('LLM Stage-2', 93), @('LLM annotated', 95),
        @('SBOM written', 96), @('written:', 97), @('Recon profile', 98)
    )
    foreach ($m in $marks) {
        if ($Message.IndexOf([string]$m[0], [StringComparison]::OrdinalIgnoreCase) -ge 0 -and [int]$m[1] -gt $best) { $best = [int]$m[1] }
    }
    return $best
}

# "  [heartbeat] Test-TcpkStrings                 120s  412/638  current: xul.dll (130 MB)"
function ConvertFrom-HybridHeartbeat {
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if (-not $Message) { return $null }
    $m = [regex]::Match($Message, '^\s*\[heartbeat\]\s+(\S+)\s+(\d+)s\s+(\S+)(?:\s+current:\s+(.*?))?\s*$')
    if (-not $m.Success) { return $null }
    $file = $null
    if ($m.Groups[4].Success -and $m.Groups[4].Value) { $file = $m.Groups[4].Value }
    $sec = 0
    [void][int]::TryParse($m.Groups[2].Value, [ref]$sec)
    return [ordered]@{ check = $m.Groups[1].Value; seconds = $sec; progress = $m.Groups[3].Value; file = $file }
}

function Get-HybridCheckNameFromStatus {
    param([AllowNull()][AllowEmptyString()][string]$Status)
    if (-not $Status) { return $null }
    $m = [regex]::Match($Status, '^\s*(?:running|building)\s+(.+?)\s*\.\.\.\s*$')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

# Classifies one tagged line from the worker (WPID / LOG / FND) into events and updates the
# progress fields of the scan. Returns the events (log, finding, slow, state, progress).
function Read-HybridLogLine {
    param(
        [AllowNull()][AllowEmptyString()][string]$Line,
        [Parameter(Mandatory)][hashtable]$Scan,
        [datetime]$Now = [datetime]::Now
    )
    $events = New-Object System.Collections.Generic.List[object]
    if (-not $Line) { return $events.ToArray() }

    if ($Line.StartsWith("WPID`t")) {
        $n = 0
        if ([int]::TryParse($Line.Substring(5).Trim(), [ref]$n) -and $n -gt 0) { $Scan['WorkerPid'] = $n }
        if ($Scan.State -eq 'starting') {
            $e = Set-HybridScanState -Scan $Scan -State 'running' -Now $Now
            if ($e) { $events.Add($e) }
        }
        return $events.ToArray()
    }

    if ($Line.StartsWith("FND`t")) {
        $parts = @($Line.Substring(4) -split "`t", 4)
        if ($parts.Count -lt 4) { return $events.ToArray() }
        $sev = $parts[0].Trim().ToUpperInvariant()
        if ($Scan.Counts.Contains($sev)) { $Scan.Counts[$sev] = $Scan.Counts[$sev] + 1 }
        $Scan['Streamed'] = $Scan.Streamed + 1
        $d = [ordered]@{
            severity   = $sev
            confidence = $parts[1].Trim()
            ruleId     = $parts[2].Trim()
            title      = (Get-HybridShortText $parts[3] 1000)
        }
        $events.Add((New-HybridEvent -Type 'finding' -Data $d))
        return $events.ToArray()
    }

    if (-not $Line.StartsWith("LOG`t")) { return $events.ToArray() }
    $msg = $Line.Substring(4)
    $events.Add((New-HybridEvent -Type 'log' -Data ([ordered]@{ line = (Get-HybridShortText $msg 4000) })))

    # Heartbeats first: they end in a file name from the target, and a name such as
    # 'setup 2 findings fix.dll' would otherwise match the completed-check rule below.
    $hb = ConvertFrom-HybridHeartbeat $msg
    if ($hb) {
        $Scan['LastSlow'] = $hb
        $events.Add((New-HybridEvent -Type 'slow' -Data $hb))
        return $events.ToArray()
    }

    if (Test-HybridCheckLine $msg) {
        $Scan['Done'] = $Scan.Done + 1
        $p = [int][Math]::Round(88.0 * $Scan.Done / [Math]::Max(1, $Scan.Total))
        if ($p -gt 88) { $p = 88 }
        if ($p -gt $Scan.Percent) { $Scan['Percent'] = $p }
        $Scan['ProgressDirty'] = $true
        $events.Add((New-HybridProgressEvent -Scan $Scan -Now $Now))
        return $events.ToArray()
    }

    if ($msg -match '^\s*\[PAUSED\]') {
        if (@('starting', 'running', 'pausing') -contains $Scan.State) {
            $e = Set-HybridScanState -Scan $Scan -State 'paused' -Now $Now
            if ($e) { $events.Add($e) }
        }
        return $events.ToArray()
    }
    if ($msg -match '^\s*\[RESUMED\]') {
        if (@('paused', 'pausing') -contains $Scan.State) {
            $e = Set-HybridScanState -Scan $Scan -State 'running' -Now $Now
            if ($e) { $events.Add($e) }
        }
        return $events.ToArray()
    }

    $ms = Get-HybridMilestone $msg
    if ($ms -gt 0) {
        $Scan['Phase'] = 'post'
        if ($ms -gt $Scan.Percent) { $Scan['Percent'] = $ms }
        $Scan['ProgressDirty'] = $true
        $events.Add((New-HybridProgressEvent -Scan $Scan -Now $Now))
    }
    return $events.ToArray()
}

# Parses a batch of worker lines (one timer tick). Log events are capped; the rest is
# summarised in one line. Per-line progress events are folded into ProgressDirty, so the
# tick sends one progress event at most.
function ConvertFrom-HybridJobLines {
    param(
        [Parameter(Mandatory)][hashtable]$Scan,
        [AllowNull()][AllowEmptyCollection()][object[]]$Lines,
        [int]$MaxLogEvents = 400,
        [datetime]$Now = [datetime]::Now
    )
    $out = New-Object System.Collections.Generic.List[object]
    $logs = 0; $dropped = 0
    foreach ($line in @($Lines)) {
        if ($null -eq $line) { continue }
        foreach ($ev in @(Read-HybridLogLine -Line ([string]$line) -Scan $Scan -Now $Now)) {
            $t = $ev['type']
            if ($t -eq 'progress') { $Scan['ProgressDirty'] = $true }
            elseif ($t -eq 'log') {
                if ($logs -lt $MaxLogEvents) { $logs++; $out.Add($ev) } else { $dropped++ }
            }
            else { $out.Add($ev) }
        }
    }
    if ($dropped -gt 0) {
        $out.Add((New-HybridEvent -Type 'log' -Data ([ordered]@{ line = "... $dropped more lines, see run.log" })))
    }
    return $out.ToArray()
}

# --- worker job ---------------------------------------------------------------------------

# Builds the -Target / -OutDir / ... splat for Invoke-TcpkAudit. Discovery only: no exploit
# options. AI settings are added in the worker (Get-HybridJobScript). PackageName is a user-supplied label.
function New-HybridAuditParams {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$OutDir,
        [Parameter(Mandatory)][string]$PauseFlag,
        [ValidateSet('Quick', 'Standard', 'Full')][string]$ScanProfile = 'Standard',
        [bool]$OnlineCve = $true,
        [AllowNull()][AllowEmptyString()][string]$ProcessName,
        [AllowNull()][AllowEmptyString()][string]$PackageName
    )
    $p = @{
        Target            = $Target
        Acknowledge       = $true
        OutDir            = $OutDir
        InformationAction = 'Continue'
        PauseSignalPath   = $PauseFlag
        ScanProfile       = $ScanProfile
    }
    if (-not $OnlineCve) { $p['Offline'] = $true }
    if ($ProcessName) {
        # The picker suggests a filename. Windows PowerShell Get-Process expects the stem.
        $stem = ($ProcessName.Trim() -replace '\.exe$','').Trim()
        if (-not $stem) { throw 'Enter a process name before the .exe extension.' }
        $p['ProcessName'] = $stem
    }
    if ($PackageName) {
        if ($PackageName -notmatch (Get-HybridConstant 'ProcessNamePattern')) { throw 'invalid package name' }
        $p['PackageName'] = $PackageName
    }
    return $p
}

# The worker. Tags its output with FND/LOG/WPID prefixes the host parses:
# TCPKFND records become FND lines, LOGX trace lines are dropped, everything else is LOG.
# WPID goes first, before the module import, so a cancel can find the worker at once.
function Get-HybridJobScript {
    return {
        param($modulePath, $params)
        "WPID`t$PID"
        $module = Import-Module $modulePath -Force -PassThru -ErrorAction Stop | Where-Object Name -eq TCPK | Select-Object -First 1
        if ($params.ContainsKey('_HybridAi')) {
            $config = $params['_HybridAi']
            $params.Remove('_HybridAi')
            & $module { param($c)
                $script:TcpkLlmConfig = [pscustomobject]$c
                $script:TcpkLlmCloudEnabled = [bool]$c.allowCloud
            } $config
            $params['EnableLlm'] = $true
            $params['AllowCloudLlm'] = [bool]$config.allowCloud
        }
        Invoke-TcpkAudit @params 6>&1 | ForEach-Object {
            if ($_ -is [string]) { if ($_.StartsWith("TCPKFND`t")) { "FND`t" + $_.Substring(8) } elseif ($_ -notmatch '^LOGX\t') { "LOG`t$_" } }
            elseif ($_ -is [System.Management.Automation.InformationRecord]) { $t = "$_"; if ($t.StartsWith("TCPKFND`t")) { "FND`t" + $t.Substring(8) } elseif ($t -notmatch '^LOGX\t') { "LOG`t$t" } }
            elseif ($null -ne $_ -and $_.GetType().Name -eq 'TcpkFinding') { "FND`t$($_.Severity)`t$($_.Confidence)`t$($_.RuleId)`t$($_.Title)" }
        }
    }
}

# Installed apps as name, folder and exe names, from uninstall entries, Store packages,
# App Paths and Start menu shortcuts. Reads names only; opens no program.
function Get-HybridInstalledApps {
    $apps = [ordered]@{}
    $skip = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA, $env:USERPROFILE, $env:SystemRoot,
        "$env:ProgramFiles\WindowsApps", "$env:LOCALAPPDATA\Programs") | Where-Object { $_ }
    $ignore = [StringComparison]::OrdinalIgnoreCase
    # -Nested: the folder may sit inside an app that is already listed.
    $add = {
        param([string]$Name, [string]$Path, [string[]]$Exes, [switch]$Nested)
        $Path = [Environment]::ExpandEnvironmentVariables($Path).Trim().Trim('"').Replace('/', '\').TrimEnd('\')
        if ($Path -notmatch '^[A-Za-z]:\\[^\\]' -or $skip -contains $Path) { return }
        if ($Path.StartsWith("$env:SystemRoot\", $ignore)) { return }
        $key = $Path.ToLowerInvariant()
        if ($Nested -and -not $apps.Contains($key)) {
            foreach ($k in $apps.Keys) { if ($key.StartsWith("$k\")) { $key = $k; break } }
        }
        if (-not $apps.Contains($key)) {
            if (-not [IO.Directory]::Exists($Path)) { return }
            $apps[$key] = @{ Name = $Name; Path = $Path; Exes = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
        }
        foreach ($e in $Exes) { if ($e) { [void]$apps[$key].Exes.Add($e) } }
    }
    foreach ($kind in 'Uninstall', 'Store', 'App Paths') {
        if ($kind -eq 'Store') {
            $root = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages')
            if (-not $root) { continue }
            foreach ($id in $root.GetSubKeyNames()) {
                try {
                    $k = $root.OpenSubKey($id)
                    $dir = [string]$k.GetValue('PackageRootFolder'); $name = [string]$k.GetValue('DisplayName'); $k.Dispose()
                    $manifest = [IO.File]::ReadAllText("$dir\AppxManifest.xml")
                    $exes = @([regex]::Matches($manifest, '\bExecutable="([^"]+\.exe)"') | ForEach-Object { [IO.Path]::GetFileName($_.Groups[1].Value) })
                    if (-not $name -or $name -match '^(@|ms-resource:)') { $name = $id.Split('_')[0] }
                    if ($exes.Count) { & $add $name $dir $exes }
                } catch { }
            }
            $root.Dispose()
            continue
        }
        foreach ($src in @(@('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'), @('CurrentUser', 'Registry64'))) {
            $base = $null; $root = $null
            try {
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($src[0], $src[1])
                $root = $base.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\$kind")
                if (-not $root) { continue }
                foreach ($id in $root.GetSubKeyNames()) {
                    try {
                        $k = $root.OpenSubKey($id)
                        $value = if ($kind -eq 'Uninstall') { 'DisplayIcon' } else { '' }
                        $exe = ([string]$k.GetValue($value) -replace ',-?\d+\s*$', '').Trim().Trim('"')
                        $name = [string]$k.GetValue('DisplayName'); $dir = [string]$k.GetValue('InstallLocation')
                        $k.Dispose()
                        if ($exe -notmatch '\.exe$' -or $exe -match '\\Package Cache\\') { $exe = '' }
                        $leaf = if ($exe) { [IO.Path]::GetFileName($exe) } else { '' }
                        if ($exe -and -not $dir) { $dir = [IO.Path]::GetDirectoryName($exe) }
                        if (-not $name) { $name = [IO.Path]::GetFileNameWithoutExtension($leaf) }
                        if ($dir -and $name) { & $add $name $dir @($leaf) -Nested:($kind -ne 'Uninstall') }
                    } catch { }
                }
            } catch { } finally { if ($root) { $root.Dispose() }; if ($base) { $base.Dispose() } }
        }
    }
    try {
        $shell = New-Object -ComObject WScript.Shell
        foreach ($menu in 'CommonPrograms', 'Programs') {
            $links = @()
            try { $links = [IO.Directory]::GetFiles([Environment]::GetFolderPath($menu), '*.lnk', 'AllDirectories') } catch { }
            foreach ($link in $links) {
                try {
                    $exe = $shell.CreateShortcut($link).TargetPath
                    if ($exe -match '\.exe$' -and $exe -notmatch '\\Installer\\\{' -and $link -notmatch '\\Uninstall[^\\]*$') { & $add ([IO.Path]::GetFileNameWithoutExtension($link)) ([IO.Path]::GetDirectoryName($exe)) @([IO.Path]::GetFileName($exe)) -Nested }
                } catch { }
            }
        }
    } catch { }
    foreach ($a in $apps.Values) {
        # The folder itself and one level below it.
        $dirs = @($a.Path)
        try { $dirs += @([IO.Directory]::GetDirectories($a.Path) | Select-Object -First 100) } catch { }
        foreach ($d in $dirs) {
            if ($a.Exes.Count -ge 100) { break }
            try { foreach ($f in [IO.Directory]::GetFiles($d, '*.exe')) { [void]$a.Exes.Add([IO.Path]::GetFileName($f)) } } catch { }
        }
        [ordered]@{ name = $a.Name; path = $a.Path; exes = @($a.Exes | Select-Object -First 100) }
    }
}

# Family name of an installed package, for checks that read its per-user data. An exact name
# wins, then a partial one. Ambiguous names give ''. Read from the registry because
# Get-AppxPackage does not load in every PowerShell 7.
function Get-HybridPackageFamily {
    param([AllowNull()][AllowEmptyString()][string]$PackageName, [string[]]$FullNames)
    if (-not $PackageName) { return '' }
    if (-not $PSBoundParameters.ContainsKey('FullNames')) {
        $FullNames = @()
        try {
            $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages')
            if ($key) { try { $FullNames = $key.GetSubKeyNames() } finally { $key.Dispose() } }
        } catch { }
    }
    $families = @(foreach ($full in $FullNames) {
        $part = $full.Split('_')
        if ($part.Count -eq 5) { $part[0] + '_' + $part[4] }
    }) | Sort-Object -Unique
    $exact = @($families | Where-Object { $_.Split('_')[0] -eq $PackageName })
    if (-not $exact.Count) {
        $exact = @($families | Where-Object { $_.Split('_')[0].IndexOf($PackageName, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    }
    if ($exact.Count -eq 1) { return $exact[0] }
    return ''
}

function Start-HybridScan {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Target,
        [ValidateSet('Quick', 'Standard', 'Full')][string]$ScanProfile = 'Standard',
        [bool]$OnlineCve = $true,
        [AllowNull()][AllowEmptyString()][string]$ProcessName,
        [scriptblock]$JobStarter,
        [datetime]$Now = [datetime]::Now,
        [AllowNull()][AllowEmptyString()][string]$PackageName,
        [hashtable]$AiConfig
    )
    $layout = Get-HybridLayout -Root $Root
    if (-not [IO.File]::Exists($layout.Module)) { throw 'TCPK module not found (TCPK\TCPK.psd1)' }
    if ($ProcessName -and $ProcessName -notmatch (Get-HybridConstant 'ProcessNamePattern')) { throw 'processName has characters that are not allowed' }
    [void][IO.Directory]::CreateDirectory($layout.OutRoot)
    [void][IO.Directory]::CreateDirectory($layout.RunDir)

    $leaf = Get-HybridRunLeaf -Target $Target
    $stamp = $Now.ToString('yyyy-MM-dd_HH-mm-ss', [Globalization.CultureInfo]::InvariantCulture)
    $run = "${leaf}_$stamp"
    $n = 2
    while ([IO.Directory]::Exists([IO.Path]::Combine($layout.OutRoot, $run))) { $run = "${leaf}_${stamp}_$n"; $n++ }
    $outDir = [IO.Path]::Combine($layout.OutRoot, $run)
    [void][IO.Directory]::CreateDirectory($outDir)

    $flag = [IO.Path]::Combine($layout.RunDir, "hybrid-pause-$PID.flag")
    if ([IO.File]::Exists($flag)) { [IO.File]::Delete($flag) }

    $params = New-HybridAuditParams -Target $Target -OutDir $outDir -PauseFlag $flag -ScanProfile $ScanProfile -OnlineCve $OnlineCve -ProcessName $ProcessName -PackageName $PackageName
    $family = Get-HybridPackageFamily $PackageName
    if ($family) { $params['PackageFamilyName'] = $family }
    $total = Get-HybridCheckTotal -AuditFile $layout.AuditFile -HasProcessName ([bool]$ProcessName)
    $scan = New-HybridScanState -Run $run -OutDir $outDir -Target $Target -Total $total -Now $Now
    $scan['Root'] = $layout.Root
    $scan['PauseFlag'] = $flag
    $scan['Params'] = $params
    # A copy, so the key stays out of the scan state.
    if ($AiConfig) { $params = $params.Clone(); $params['_HybridAi'] = $AiConfig }

    $starter = $JobStarter
    if (-not $starter) { $starter = { param($sb, $mp, $pp) Start-Job -ScriptBlock $sb -ArgumentList $mp, $pp } }
    $job = & $starter (Get-HybridJobScript) $layout.Module $params
    if (-not $job) { throw 'the audit worker did not start' }
    $scan['Job'] = $job
    return $scan
}

function Get-HybridJobState {
    param($Job)
    if ($null -eq $Job) { return '' }
    try { return [string]$Job.State } catch { return '' }
}

function Test-HybridJobTerminal {
    param([string]$State)
    return (@('Completed', 'Failed', 'Stopped') -contains $State)
}

function Get-HybridJobFailure {
    param($Job)
    if ($null -eq $Job) { return $null }
    try {
        if ($Job.JobStateInfo -and $Job.JobStateInfo.Reason) { return (Get-HybridSafeText $Job.JobStateInfo.Reason.Message 300) }
        foreach ($c in @($Job.ChildJobs)) {
            if ($c -and $c.JobStateInfo -and $c.JobStateInfo.Reason) { return (Get-HybridSafeText $c.JobStateInfo.Reason.Message 300) }
        }
    } catch { }
    return $null
}

# Reads the newest "running <check> ..." / "building <stage> ..." progress record the
# worker wrote (Write-TcpkProgress), and empties the collection. Must run before
# Receive-Job, which also drains progress records.
function Read-HybridJobProgress {
    param($Job)
    $name = $null
    try {
        $children = @($Job.ChildJobs)
        if ($children.Count -lt 1 -or $null -eq $children[0]) { return $null }
        $col = $children[0].Progress
        if ($null -eq $col -or $col.Count -eq 0) { return $null }
        $recs = @($col.ReadAll())
        for ($i = $recs.Count - 1; $i -ge 0; $i--) {
            $nm = Get-HybridCheckNameFromStatus ([string]$recs[$i].StatusDescription)
            if ($nm) { $name = $nm; break }
        }
    } catch { }
    return $name
}

# Non-blocking read of everything the worker wrote since the last call. Warnings and error
# records become LOG lines without the two-space indent, so they never count as a check.
function Receive-HybridJobOutput {
    param($Job)
    $ProgressPreference = 'SilentlyContinue'
    $lines = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Job) { return $lines.ToArray() }
    $errs = $null; $warns = $null; $data = @()
    try {
        $data = @(Receive-Job -Job $Job -ErrorAction SilentlyContinue -ErrorVariable errs -WarningAction SilentlyContinue -WarningVariable warns -InformationAction SilentlyContinue)
    } catch {
        $lines.Add("LOG`t[job error] " + (Get-HybridSafeText $_.Exception.Message 1000))
    }
    foreach ($o in $data) { if ($null -ne $o) { $lines.Add([string]$o) } }
    foreach ($w in @($warns)) { if ($w) { $lines.Add("LOG`t[warning] " + (Get-HybridSafeText ([string]$w.Message) 1000)) } }
    # A cancelled worker reports errors with no message; those say nothing.
    foreach ($e in @($errs)) { if ($e -and [string]$e -notmatch 'following message: \.\s*$') { $lines.Add("LOG`t[job error] " + (Get-HybridSafeText ([string]$e) 1000)) } }
    return $lines.ToArray()
}

function Remove-HybridPauseFlag {
    param([Parameter(Mandatory)][hashtable]$Scan)
    try { if ($Scan.PauseFlag -and [IO.File]::Exists($Scan.PauseFlag)) { [IO.File]::Delete($Scan.PauseFlag) } } catch { }
}

# Kills the worker process by the PID it reported. Stop-Job and Remove-Job -Force wait for
# the worker to answer, which can be a minute or more while a check is inside a long .NET
# call (measured: 57 s for a 60 s Thread.Sleep). Only a powershell / pwsh process that
# started after the scan is touched, so a reused PID is left alone.
function Stop-HybridWorker {
    param([Parameter(Mandatory)][hashtable]$Scan)
    $id = [int]$Scan.WorkerPid
    if ($id -le 0) { return $false }
    $p = $null
    try { $p = Get-Process -Id $id -ErrorAction Stop } catch { $Scan['KillSent'] = $true; return $true }
    $name = ''
    try { $name = [string]$p.ProcessName } catch { }
    if (@('powershell', 'pwsh') -notcontains $name) { return $false }
    try { if ($p.StartTime -lt $Scan.StartedAt.AddSeconds(-5)) { return $false } } catch { }
    try {
        Stop-Process -Id $id -Force -ErrorAction Stop
        $Scan['KillSent'] = $true
        return $true
    } catch { return $false }
}

# Drops the job. A job that has not reached a final state yet (its worker was killed and
# the job object has not noticed) is parked instead: Remove-Job -Force would block.
function Remove-HybridScanJob {
    param([Parameter(Mandatory)][hashtable]$Scan)
    $job = $Scan.Job
    $Scan['Job'] = $null
    if ($null -ne $job) {
        if (Test-HybridJobTerminal (Get-HybridJobState $job)) {
            try { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } catch { }
        } else {
            $Scan['ParkedJob'] = $job
        }
    }
    Remove-HybridPauseFlag -Scan $Scan
}

# The findings of a findings.json text, nulls dropped. The enrichment runspace parses its own
# copy with this same function, so both sides see the same list in the same order.
function ConvertFrom-HybridFindingsText {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $list = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Text -or -not $Text.Trim()) { return , $list.ToArray() }
    $parsed = ConvertFrom-HybridJsonText -Json $Text
    foreach ($f in $parsed) { if ($null -ne $f) { $list.Add($f) } }
    return , $list.ToArray()
}

function Read-HybridFindingsFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.File]::Exists($Path)) { return , (New-Object object[] 0) }
    return , (ConvertFrom-HybridFindingsText -Text ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)))
}

function Get-HybridSeverityCounts {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Findings)
    $c = [ordered]@{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    foreach ($f in @($Findings)) {
        $s = ([string](Get-HybridField $f 'Severity')).ToUpperInvariant()
        if ($c.Contains($s)) { $c[$s] = $c[$s] + 1 }
    }
    return $c
}

# Final events for a job that ended (or whose worker was killed on cancel).
# The source-based progress estimate includes mutually exclusive checks. Use the
# engine's completed manifest for the final counts, never the number of log lines.
function Get-HybridFinalCoverage {
    param([hashtable]$Scan)
    if (-not $Scan['Root']) { return }
    try {
        $data = Read-HybridRunData -Root $Scan.Root -Run $Scan.Run -Section runtime
        $manifest = ConvertFrom-HybridJsonText -Json $data.text
        $counts = [ordered]@{}
        $sum = 0L
        foreach ($key in 'ran','gated','needsElevation','skippedQuick','notImplemented','failed','total') {
            $n = $manifest.totals.$key
            if (($n -isnot [int] -and $n -isnot [long]) -or $n -lt 0 -or $n -gt [int]::MaxValue) { return }
            $counts[$key] = [int]$n
            if ($key -ne 'total') { $sum += $n }
        }
        if ($sum -eq $counts.total -and $sum -eq @($manifest.checks).Count) { return $counts }
    } catch { return }
}

function Complete-HybridScan {
    param(
        [Parameter(Mandatory)][hashtable]$Scan,
        [string]$JobState,
        [AllowNull()][AllowEmptyString()][string]$Reason,
        [datetime]$Now = [datetime]::Now
    )
    $out = New-Object System.Collections.Generic.List[object]
    $jsonPath = [IO.Path]::Combine($Scan.OutDir, 'findings.json')
    $haveJson = [IO.File]::Exists($jsonPath)
    $final = 'failed'
    $err = $null
    if ($Scan.Cancelled) { $final = 'cancelled' }
    elseif ($JobState -eq 'Completed' -and $haveJson) { $final = 'done' }
    elseif ($JobState -eq 'Completed') { $err = 'the audit ended without writing findings.json' }
    elseif ($Reason) { $err = $Reason }
    else { $err = "the audit worker ended in state '$JobState'" }

    $counts = $null
    $count = 0
    $rows = $null
    if ($haveJson) { try { $rows = Read-HybridFindingsFile -Path $jsonPath } catch { $rows = $null } }
    if ($null -ne $rows) {
        $counts = Get-HybridSeverityCounts -Findings $rows
        $count = $rows.Count
    } else {
        $counts = [ordered]@{}
        foreach ($k in @($Scan.Counts.Keys)) { $counts[$k] = $Scan.Counts[$k] }
        $count = [int]$Scan.Streamed
    }

    if ($final -eq 'done') { $Scan['Percent'] = 100 }
    $Scan['Finished'] = $true
    $Scan['Error'] = $err
    $out.Add((New-HybridProgressEvent -Scan $Scan -Now $Now))
    $e = Set-HybridScanState -Scan $Scan -State $final -Now $Now
    if ($e) { $out.Add($e) }
    $d = [ordered]@{ state = $final; run = $Scan.Run; outDir = $Scan.OutDir; findingsCount = $count }
    $d['counts'] = $counts
    $d['error'] = $err
    if ($final -eq 'done') { $d['coverage'] = Get-HybridFinalCoverage -Scan $Scan }
    $out.Add((New-HybridEvent -Type 'done' -Data $d))
    return $out.ToArray()
}

# One timer tick: progress record, worker output, job state. Never sleeps or pumps messages.
function Step-HybridScan {
    param(
        [Parameter(Mandatory)][hashtable]$Scan,
        [int]$MaxLogEvents = 400,
        [datetime]$Now = [datetime]::Now
    )
    $out = New-Object System.Collections.Generic.List[object]
    if ($Scan.Finished -or $null -eq $Scan.Job) { return $out.ToArray() }
    $job = $Scan.Job

    $cur = Read-HybridJobProgress -Job $job
    if ($cur -and $cur -ne $Scan.CurrentCheck) { $Scan['CurrentCheck'] = $cur; $Scan['ProgressDirty'] = $true }

    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($l in @(Receive-HybridJobOutput -Job $job)) { $lines.Add($l) }
    $jstate = Get-HybridJobState -Job $job
    $terminal = Test-HybridJobTerminal $jstate
    if ($terminal) { foreach ($l in @(Receive-HybridJobOutput -Job $job)) { $lines.Add($l) } }   # final drain
    foreach ($ev in @(ConvertFrom-HybridJobLines -Scan $Scan -Lines $lines.ToArray() -MaxLogEvents $MaxLogEvents -Now $Now)) { $out.Add($ev) }
    foreach ($ev in @(Undo-HybridLatePause -Scan $Scan -Now $Now)) { $out.Add($ev) }

    if (-not $terminal -and $Scan.Cancelled) {
        if ($Scan.WorkerPid -gt 0 -and -not $Scan.KillSent) { [void](Stop-HybridWorker -Scan $Scan) }
        if ($Scan.KillSent -and -not (Test-HybridProcessAlive -Id $Scan.WorkerPid)) {
            $terminal = $true
        } elseif (-not $Scan.KillSent -and $null -ne $Scan.CancelledAt -and ($Now - $Scan.CancelledAt).TotalSeconds -ge 15) {
            # No worker PID to kill (or it could not be verified): fall back to Stop-Job,
            # which can block until the worker answers.
            try { Stop-Job -Job $job -ErrorAction SilentlyContinue } catch { }
            $jstate = Get-HybridJobState -Job $job
            $terminal = $true
        }
        if ($terminal) {
            $more = @(Receive-HybridJobOutput -Job $job)
            foreach ($ev in @(ConvertFrom-HybridJobLines -Scan $Scan -Lines $more -MaxLogEvents 50 -Now $Now)) { $out.Add($ev) }
        }
    }

    if ($terminal) {
        $reason = Get-HybridJobFailure -Job $job
        foreach ($ev in @(Complete-HybridScan -Scan $Scan -JobState $jstate -Reason $reason -Now $Now)) { $out.Add($ev) }
        Remove-HybridScanJob -Scan $Scan
        return $out.ToArray()
    }

    Update-HybridWorkerUsage $Scan
    if ($Scan.ProgressDirty -or ($Now - $Scan.LastProgressAt).TotalSeconds -ge 1) {
        $out.Add((New-HybridProgressEvent -Scan $Scan -Now $Now))
        $Scan['ProgressDirty'] = $false
        $Scan['LastProgressAt'] = $Now
    }
    return $out.ToArray()
}

# The audit reads the pause flag only at a check boundary (_RunCheck). Once the post-check
# phase has started no boundary is left, so a pause that is still pending would show
# 'pausing' until the end. Withdraw it: delete the flag, back to 'running', and say why.
function Undo-HybridLatePause {
    param([Parameter(Mandatory)][hashtable]$Scan, [datetime]$Now = [datetime]::Now)
    $out = New-Object System.Collections.Generic.List[object]
    if ($Scan.Phase -ne 'post' -or $Scan.State -ne 'pausing') { return $out.ToArray() }
    Remove-HybridPauseFlag -Scan $Scan
    $out.Add((New-HybridEvent -Type 'log' -Data ([ordered]@{ line = '[hybrid] pause not taken: the audit is past its last check and runs to the end' })))
    $e = Set-HybridScanState -Scan $Scan -State 'running' -Now $Now
    if ($e) { $out.Add($e) }
    return $out.ToArray()
}

# Pause writes the flag the audit polls at each check boundary; the state is 'pausing' until
# the audit prints [PAUSED]. Resume deletes it. Pause is refused after the last check.
function Set-HybridScanPaused {
    param([Parameter(Mandatory)][hashtable]$Scan, [Parameter(Mandatory)][bool]$Paused, [datetime]$Now = [datetime]::Now)
    if (-not (Test-HybridScanActive $Scan)) { throw 'no scan is running' }
    if ($Scan.Cancelled) { throw 'the scan is being cancelled' }
    if ($Paused -and $Scan.Phase -eq 'post') { throw 'the audit is past its last check and cannot pause now' }
    $out = New-Object System.Collections.Generic.List[object]
    if ($Paused) {
        [IO.File]::WriteAllText($Scan.PauseFlag, 'paused from the hybrid GUI')
        if (@('starting', 'running') -contains $Scan.State) {
            $e = Set-HybridScanState -Scan $Scan -State 'pausing' -Now $Now
            if ($e) { $out.Add($e) }
        }
    } else {
        Remove-HybridPauseFlag -Scan $Scan
        if (@('pausing', 'paused') -contains $Scan.State) {
            $e = Set-HybridScanState -Scan $Scan -State 'running' -Now $Now
            if ($e) { $out.Add($e) }
        }
    }
    return $out.ToArray()
}

# Cancel: the worker is killed by PID; the next tick sees it gone and sends 'done' with
# state 'cancelled'.
function Stop-HybridScan {
    param([Parameter(Mandatory)][hashtable]$Scan, [datetime]$Now = [datetime]::Now)
    if (-not (Test-HybridScanActive $Scan)) { throw 'no scan is running' }
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Scan.Cancelled) {
        $Scan['Cancelled'] = $true
        $Scan['CancelledAt'] = $Now
    }
    $e = Set-HybridScanState -Scan $Scan -State 'cancelling' -Now $Now
    if ($e) { $out.Add($e) }
    Remove-HybridPauseFlag -Scan $Scan
    if ($Scan.WorkerPid -gt 0 -and -not $Scan.KillSent) { [void](Stop-HybridWorker -Scan $Scan) }
    return $out.ToArray()
}

# --- finished runs ------------------------------------------------------------------------


# Category and CVSS for every finding in one call through the engine module's scope (both
# functions are private to the module). Runs in the enrichment runspace only, never on the
# UI thread. Each value has its own try/catch and stays null when its call fails; a failure
# of the call as a whole, or a row count that does not match, throws, so the page can say
# so. The rows hold plain values only: they are read on the UI thread after the runspace
# that made them is gone.
function Get-HybridEnrichment {
    param($Module, [AllowNull()][AllowEmptyCollection()][object[]]$Findings)
    $n = @($Findings).Count
    $result = New-Object object[] $n
    if ($null -eq $Module -or $n -eq 0) { return , $result }
    $rows = @(& $Module {
        param($fs)
        foreach ($f in $fs) {
            $cat = $null; $cv = $null
            try { $cat = @(Get-TcpkCategoryList -RuleId ([string]$f.RuleId)) } catch { $cat = $null }
            try { $cv = Get-TcpkCvssVector $f } catch { $cv = $null }
            [pscustomobject]@{ Category = $cat; Cvss = $cv }
        }
    } $Findings)
    if ($rows.Count -ne $n) { throw ('the engine returned {0} results for {1} findings' -f $rows.Count, $n) }
    for ($i = 0; $i -lt $n; $i++) {
        $cats = New-Object System.Collections.Generic.List[string]
        foreach ($c in @($rows[$i].Category)) { if ($null -ne $c -and ([string]$c).Length -gt 0) { $cats.Add([string]$c) } }
        $cvss = $null
        $cv = $rows[$i].Cvss
        if ($null -ne $cv) {
            $cvss = @{}
            $names = @()
            if ($cv -is [System.Collections.IDictionary]) { $names = @($cv.Keys) } else { $names = @($cv.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($k in $names) {
                $v = $null
                if ($cv -is [System.Collections.IDictionary]) { $v = $cv[$k] } else { $v = $cv.PSObject.Properties[[string]$k].Value }
                if ($null -eq $v -or $v -is [string] -or $v -is [ValueType]) { $cvss[[string]$k] = $v } else { $cvss[[string]$k] = [string]$v }
            }
        }
        $score = $null
        if ($null -ne $cvss -and $cvss.ContainsKey('Score')) { $score = ConvertTo-HybridScore $cvss['Score'] }
        $result[$i] = @{ Category = [object[]]$cats.ToArray(); Cvss = $cvss; Score = $score }
    }
    return , $result
}

# Category and CVSS score of every finding in a compact form for the 'enriched' event. Built
# in the enrichment runspace, so the UI thread only forwards three values instead of turning
# thousands of small lists into JSON. Names: the category names. Cats: per finding the
# indexes into Names joined by ',', findings joined by ';'. Scores: per finding the score
# (invariant culture) or nothing, joined by ';'.
function ConvertTo-HybridEnrichPatch {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Rows)
    $names = New-Object System.Collections.Generic.List[string]
    $index = New-Object 'System.Collections.Generic.Dictionary[string,int]' -ArgumentList ([StringComparer]::Ordinal)
    $cats = New-Object System.Text.StringBuilder
    $scores = New-Object System.Text.StringBuilder
    $n = @($Rows).Count
    for ($i = 0; $i -lt $n; $i++) {
        if ($i -gt 0) { [void]$cats.Append(';'); [void]$scores.Append(';') }
        $row = $Rows[$i]
        if ($null -eq $row) { continue }
        $first = $true
        foreach ($c in @($row.Category)) {
            $k = [string]$c
            if (-not $k) { continue }
            $at = 0
            if (-not $index.TryGetValue($k, [ref]$at)) { $at = $names.Count; $names.Add($k); $index[$k] = $at }
            if (-not $first) { [void]$cats.Append(',') }
            [void]$cats.Append([string]$at)
            $first = $false
        }
        if ($null -ne $row.Score) { [void]$scores.Append(([double]$row.Score).ToString('R', [Globalization.CultureInfo]::InvariantCulture)) }
    }
    return @{ Names = [object[]]$names.ToArray(); Cats = $cats.ToString(); Scores = $scores.ToString() }
}

function Get-HybridVerifyHint {
    param($Module, $Finding)
    if ($null -eq $Module -or $null -eq $Finding) { return $null }
    $rule = ConvertTo-HybridText (Get-HybridField $Finding 'RuleId')
    if (-not $rule) { return $null }
    $file = ConvertTo-HybridText (Get-HybridField $Finding 'File')
    $evid = ConvertTo-HybridText (Get-HybridField $Finding 'Evidence')
    $h = $null
    try { $h = & $Module { param($r, $fi, $ev) Get-TcpkVerifyHint -RuleId $r -File $fi -Evidence $ev } $rule $file $evid } catch { return $null }
    if ($null -eq $h) { return $null }
    $t = ConvertTo-HybridText $h
    if (-not $t) { return $null }
    return $t
}

# findings.json of one run, parsed once and reused until the file changes. Category and
# CVSS are not worked out here: with enrichment on, a new set starts 'pending' and keeps the
# file text until Request-HybridEnrichment hands it to the background runspace. EnrichState
# is off, pending, running, ready or failed. KeepKey is the set of the running enrichment:
# a full cache is emptied but that entry stays, so the result still has a place to go.
function Get-HybridFindingSet {
    param(
        [Parameter(Mandatory)][string]$RunDir,
        [hashtable]$Cache,
        [bool]$EnrichOn = $false,
        [AllowNull()][AllowEmptyString()][string]$KeepKey
    )
    $path = [IO.Path]::Combine($RunDir, 'findings.json')
    if (-not [IO.File]::Exists($path)) { return $null }
    $fi = New-Object IO.FileInfo($path)
    $stamp = '{0}|{1}' -f $fi.LastWriteTimeUtc.Ticks, $fi.Length
    $key = $path.ToLowerInvariant()
    if ($null -ne $Cache -and $Cache.ContainsKey($key) -and $Cache[$key].Stamp -eq $stamp) { return $Cache[$key] }
    $text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
    $raw = ConvertFrom-HybridFindingsText -Text $text
    $set = @{}
    $set['Key'] = $key
    $set['Stamp'] = $stamp
    $set['Raw'] = $raw
    $set['Enrich'] = $null
    $set['EnrichError'] = $null
    $set['Token'] = $null
    $set['Text'] = $null
    if (-not $EnrichOn) {
        $set['EnrichState'] = 'off'
    } elseif ($raw.Count -eq 0) {
        $set['EnrichState'] = 'ready'
        $set['Enrich'] = New-Object object[] 0
    } else {
        $set['EnrichState'] = 'pending'
        $set['Text'] = $text
    }
    if ($null -ne $Cache) {
        if ($Cache.Count -ge 8) {
            foreach ($k in @($Cache.Keys)) { if ($k -ne $KeepKey) { $Cache.Remove($k) } }
        }
        $Cache[$key] = $set
    }
    return $set
}

# The enrichment row of finding $Index, or $null while it is not ready.
function Get-HybridSetEnrich {
    param($Set, [int]$Index)
    if ($null -eq $Set -or $Set.EnrichState -ne 'ready' -or $null -eq $Set.Enrich) { return $null }
    if ($Index -lt 0 -or $Index -ge $Set.Enrich.Count) { return $null }
    return $Set.Enrich[$Index]
}

# The enrichment state a reply carries: pending (waiting or running), ready, failed or off.
# version is the token of the running enrichment; its 'enriched' event carries the same one,
# so the page patches only the findings list it got from this set.
function Get-HybridEnrichStatus {
    param($Set)
    $r = [ordered]@{ state = 'off'; error = $null; version = $null }
    if ($null -eq $Set) { return $r }
    $s = [string]$Set.EnrichState
    if ($s -eq 'running') { $s = 'pending' }
    if (@('pending', 'ready', 'failed', 'off') -notcontains $s) { $s = 'off' }
    $r['state'] = $s
    if ($s -eq 'failed') { $r['error'] = [string]$Set.EnrichError }
    if ($s -eq 'pending' -and $Set.Token) { $r['version'] = [string]$Set.Token }
    return $r
}

function Get-HybridCategoryOf {
    param($Enrich)
    if ($null -eq $Enrich) { return , @() }
    return , (ConvertTo-HybridStringList (Get-HybridField $Enrich 'Category'))
}

# A CVSS score as a double, or $null. Also used in the enrichment runspace.
function ConvertTo-HybridScore {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $d = 0.0
    if ([double]::TryParse([string]$Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    return $null
}

function Get-HybridCvssScore {
    param($Enrich)
    if ($null -eq $Enrich) { return $null }
    $cv = Get-HybridField $Enrich 'Cvss'
    if ($null -eq $cv) { return $null }
    return (ConvertTo-HybridScore (Get-HybridField $cv 'Score'))
}

function New-HybridFindingSummary {
    param($Finding, [int]$Index, $Enrich)
    $o = [ordered]@{}
    $o['index'] = $Index
    $o['severity'] = ConvertTo-HybridText (Get-HybridField $Finding 'Severity')
    $o['confidence'] = ConvertTo-HybridText (Get-HybridField $Finding 'Confidence')
    $o['ruleId'] = ConvertTo-HybridText (Get-HybridField $Finding 'RuleId')
    $o['title'] = ConvertTo-HybridText (Get-HybridField $Finding 'Title')
    $o['file'] = ConvertTo-HybridText (Get-HybridField $Finding 'File')
    # Evidence rides along (capped) so the Triage search covers it without a getFinding
    # round trip per row. The full text is in the detail object.
    $o['evidence'] = Get-HybridShortText (ConvertTo-HybridText (Get-HybridField $Finding 'Evidence')) 4000
    $o['category'] = Get-HybridCategoryOf $Enrich
    $o['cvss'] = Get-HybridCvssScore $Enrich
    $o['origin'] = ConvertTo-HybridText (Get-HybridField $Finding 'Origin')
    return $o
}

function New-HybridFindingDetail {
    param($Finding, [int]$Index, $Enrich, [AllowNull()][AllowEmptyString()][string]$VerifyHint, [string]$EnrichState = 'off')
    $o = [ordered]@{}
    $o['index'] = $Index
    $o['module'] = ConvertTo-HybridText (Get-HybridField $Finding 'Module')
    $o['ruleId'] = ConvertTo-HybridText (Get-HybridField $Finding 'RuleId')
    $o['severity'] = ConvertTo-HybridText (Get-HybridField $Finding 'Severity')
    $o['confidence'] = ConvertTo-HybridText (Get-HybridField $Finding 'Confidence')
    $o['title'] = ConvertTo-HybridText (Get-HybridField $Finding 'Title')
    $o['description'] = ConvertTo-HybridText (Get-HybridField $Finding 'Description')
    $o['file'] = ConvertTo-HybridText (Get-HybridField $Finding 'File')
    $o['evidence'] = ConvertTo-HybridText (Get-HybridField $Finding 'Evidence')
    $o['affected'] = ConvertTo-HybridStringList (Get-HybridField $Finding 'Affected')
    $o['cwe'] = ConvertTo-HybridStringList (Get-HybridField $Finding 'Cwe')
    $o['impact'] = ConvertTo-HybridText (Get-HybridField $Finding 'Impact')
    $o['fix'] = ConvertTo-HybridText (Get-HybridField $Finding 'Fix')
    $o['attributionBasis'] = ConvertTo-HybridText (Get-HybridField $Finding 'AttributionBasis')
    $o['origin'] = ConvertTo-HybridText (Get-HybridField $Finding 'Origin')
    $o['subject'] = ConvertTo-HybridText (Get-HybridField $Finding 'Subject')
    $o['category'] = Get-HybridCategoryOf $Enrich
    $cvss = $null
    $cv = $null
    if ($null -ne $Enrich) { $cv = Get-HybridField $Enrich 'Cvss' }
    if ($null -ne $cv) {
        $cvss = [ordered]@{}
        $cvss['score'] = Get-HybridCvssScore $Enrich
        $cvss['rating'] = ConvertTo-HybridText (Get-HybridField $cv 'Rating')
        $cvss['vector'] = ConvertTo-HybridText (Get-HybridField $cv 'Vector')
        $cvss['display'] = ConvertTo-HybridText (Get-HybridField $cv 'Display')
        $cvss['assurance'] = ConvertTo-HybridText (Get-HybridField $cv 'Assurance')
    }
    $o['cvss'] = $cvss
    if ($VerifyHint) { $o['verifyHint'] = $VerifyHint } else { $o['verifyHint'] = $null }
    # pending: category and CVSS are not known yet (not "none"); failed: they could not be
    # worked out. The page shows that instead of the empty values.
    $o['enrichment'] = $EnrichState
    return $o
}

function Get-HybridFindingSummaries {
    param($Set)
    $list = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Set) { return , $list.ToArray() }
    for ($i = 0; $i -lt $Set.Raw.Count; $i++) {
        $list.Add((New-HybridFindingSummary -Finding $Set.Raw[$i] -Index $i -Enrich (Get-HybridSetEnrich $Set $i)))
    }
    return , $list.ToArray()
}

function Get-HybridFindings {
    param([Parameter(Mandatory)][string]$RunDir, [hashtable]$Cache, [bool]$EnrichOn = $false, [AllowNull()][AllowEmptyString()][string]$KeepKey)
    $set = Get-HybridFindingSet -RunDir $RunDir -Cache $Cache -EnrichOn $EnrichOn -KeepKey $KeepKey
    return , (Get-HybridFindingSummaries -Set $set)
}

# One finding in full. Module is the engine in this session, used for the verification hint
# only (one call, quick); category and CVSS come from the set and may still be pending.
function Get-HybridFindingDetail {
    param(
        [Parameter(Mandatory)][string]$RunDir,
        [Parameter(Mandatory)][int]$Index,
        $Module,
        [hashtable]$Cache,
        [bool]$EnrichOn = $false,
        [AllowNull()][AllowEmptyString()][string]$KeepKey
    )
    $set = Get-HybridFindingSet -RunDir $RunDir -Cache $Cache -EnrichOn $EnrichOn -KeepKey $KeepKey
    if ($null -eq $set) { throw 'findings are not available for this run yet' }
    if ($Index -lt 0 -or $Index -ge $set.Raw.Count) { throw 'no finding at that index' }
    $f = $set.Raw[$Index]
    $hint = Get-HybridVerifyHint -Module $Module -Finding $f
    $status = Get-HybridEnrichStatus $set
    return (New-HybridFindingDetail -Finding $f -Index $Index -Enrich (Get-HybridSetEnrich $set $Index) -VerifyHint $hint -EnrichState $status.state)
}

# --- background enrichment ----------------------------------------------------------------
#
# getFindings answers at once with the findings and enrichment 'pending', and starts one
# runspace (Request-HybridEnrichment). The runspace imports the engine module, parses its own
# copy of the findings.json text and runs Get-HybridEnrichment. The host timer polls it
# (Step-HybridEnrichment, called from Invoke-HybridTick): the result goes into the run's set
# and an 'enriched' event hands the page category and score per finding. One runs at a
# time. Showing another run, starting a scan or closing the window stops it; a stopped or
# replaced enrichment never writes into the cache. Nothing here waits for the runspace: it
# is opened, stopped and disposed without blocking, and parked until it can be disposed.

function Test-HybridEnrichOn {
    param([Parameter(Mandatory)][hashtable]$Context)
    return [bool]$Context.EnrichModulePath
}

function Get-HybridEnrichKey {
    param([Parameter(Mandatory)][hashtable]$Context)
    if ($null -ne $Context.Enrich) { return [string]$Context.Enrich.Key }
    return ''
}

function Write-HybridContextLog {
    param([Parameter(Mandatory)][hashtable]$Context, [AllowNull()][AllowEmptyString()][string]$Text)
    if ($Context.Log -is [scriptblock]) { try { & $Context.Log $Text } catch { } }
}

# The script the enrichment runspace runs. Its functions come from this file (see
# New-HybridEnrichRunner); nothing in it comes from the page.
function Get-HybridEnrichScript {
    return {
        param($modulePath, $text)
        $name = [IO.Path]::GetFileNameWithoutExtension($modulePath)
        # Without the try, -ErrorAction Stop only ends this statement and the script goes on.
        $mods = @()
        try { $mods = @(Import-Module -Name $modulePath -Force -PassThru -ErrorAction Stop) }
        catch { throw ('the engine module did not load: ' + $_.Exception.Message) }
        $engine = $null
        foreach ($m in $mods) { if ($m.Name -eq $name) { $engine = $m; break } }
        if ($null -eq $engine -and $mods.Count -gt 0) { $engine = $mods[0] }
        if ($null -eq $engine) { throw 'the engine module did not load' }
        $findings = ConvertFrom-HybridFindingsText -Text $text
        $rows = Get-HybridEnrichment -Module $engine -Findings $findings
        @{ Rows = $rows; Patch = (ConvertTo-HybridEnrichPatch -Rows $rows) }
    }
}

# Default enrichment starter. Builds the runspace and the pipeline and opens the runspace
# without waiting (Open() can take a noticeable moment on Windows PowerShell 5.1); the
# pipeline starts on a later tick, once the runspace is open. Returns the handle.
function New-HybridEnrichRunner {
    param([Parameter(Mandatory)][string]$ModulePath, [AllowNull()][AllowEmptyString()][string]$Text)
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($name in @('ConvertFrom-HybridJsonText', 'ConvertFrom-HybridFindingsText', 'ConvertTo-HybridScore', 'Get-HybridEnrichment', 'ConvertTo-HybridEnrichPatch')) {
        $def = (Get-Command -Name $name -CommandType Function -ErrorAction Stop).Definition
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($name, $def)))
    }
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $ps = [System.Management.Automation.PowerShell]::Create()
    try {
        [void]$ps.AddScript((Get-HybridEnrichScript).ToString()).AddArgument($ModulePath).AddArgument($Text)
        $rs.OpenAsync()
    } catch {
        try { $ps.Dispose() } catch { }
        try { $rs.Dispose() } catch { }
        throw
    }
    return @{ Runspace = $rs; PowerShell = $ps; Async = $null; Disposed = $false }
}

# Moves a handle on and never waits. Starts the pipeline once the runspace is open. Returns
# $null while the work goes on, else @{ Rows; Patch; Error } with Rows checked against
# $Count (Error is $null on success).
function Receive-HybridEnrichResult {
    param([Parameter(Mandatory)][hashtable]$Handle, [int]$Count)
    if ($null -eq $Handle.Async) {
        $rsState = [string]$Handle.Runspace.RunspaceStateInfo.State
        if ($rsState -eq 'Opened') {
            $Handle.PowerShell.Runspace = $Handle.Runspace
            $Handle['Async'] = $Handle.PowerShell.BeginInvoke()
            return $null
        }
        if (@('Broken', 'Closing', 'Closed') -contains $rsState) {
            $why = 'the runspace did not open'
            $reason = $Handle.Runspace.RunspaceStateInfo.Reason
            if ($null -ne $reason) { $why = $why + ': ' + $reason.Message }
            return @{ Rows = $null; Patch = $null; Error = (Get-HybridSafeText $why 300) }
        }
        return $null
    }
    if (-not $Handle.Async.IsCompleted) { return $null }
    $out = $null
    try {
        $out = $Handle.PowerShell.EndInvoke($Handle.Async)
    } catch {
        $ex = $_.Exception
        if ($ex -is [System.Management.Automation.MethodInvocationException] -and $null -ne $ex.InnerException) { $ex = $ex.InnerException }
        return @{ Rows = $null; Patch = $null; Error = (Get-HybridSafeText $ex.Message 300) }
    }
    $res = $null
    if ($null -ne $out -and $out.Count -gt 0 -and $null -ne $out[$out.Count - 1]) { $res = $out[$out.Count - 1].PSObject.BaseObject }
    if ($res -isnot [hashtable] -or $res['Rows'] -isnot [object[]] -or $res['Patch'] -isnot [hashtable]) {
        return @{ Rows = $null; Patch = $null; Error = 'the enrichment returned no result' }
    }
    $rows = $res['Rows']
    if ($rows.Count -ne $Count) { return @{ Rows = $null; Patch = $null; Error = ('the enrichment returned {0} results for {1} findings' -f $rows.Count, $Count) } }
    return @{ Rows = $rows; Patch = $res['Patch']; Error = $null }
}

# True when nothing runs in the handle any more, so disposing it does not wait.
function Test-HybridEnrichHandleIdle {
    param([Parameter(Mandatory)][hashtable]$Handle)
    try {
        if ($null -eq $Handle.Async) {
            return (@('Opening', 'Connecting') -notcontains [string]$Handle.Runspace.RunspaceStateInfo.State)
        }
        return (@('Completed', 'Failed', 'Stopped') -contains [string]$Handle.PowerShell.InvocationStateInfo.State)
    } catch {
        return $true
    }
}

# Asks the pipeline to stop and returns at once (BeginStop). A runspace that is still
# opening has no pipeline yet; it is disposed once it is open.
function Stop-HybridEnrichHandle {
    param([Parameter(Mandatory)][hashtable]$Handle)
    if ($null -eq $Handle.Async) { return }
    try { [void]$Handle.PowerShell.BeginStop($null, $null) } catch { }
}

# Disposes an idle handle and returns $true; a busy one is left alone and $false returned.
function Remove-HybridEnrichHandle {
    param([Parameter(Mandatory)][hashtable]$Handle)
    if ($Handle.Disposed) { return $true }
    if (-not (Test-HybridEnrichHandleIdle -Handle $Handle)) { return $false }
    try { $Handle.PowerShell.Dispose() } catch { }
    if ($Handle.Runspace) { try { $Handle.Runspace.Dispose() } catch { } }
    $Handle['Disposed'] = $true
    return $true
}

# Disposes the parked handles that have stopped. Returns how many are still parked.
function Remove-HybridParkedEnrichment {
    param([Parameter(Mandatory)][hashtable]$Context)
    $keep = New-Object System.Collections.Generic.List[object]
    foreach ($h in @($Context.EnrichParked.ToArray())) {
        if (-not (Remove-HybridEnrichHandle -Handle $h)) { $keep.Add($h) }
    }
    $Context.EnrichParked.Clear()
    foreach ($h in $keep) { $Context.EnrichParked.Add($h) }
    return $Context.EnrichParked.Count
}

# Stops the running enrichment, if any, without waiting. Its set leaves the cache, so the
# next getFindings for that run reads the file again and starts over; its handle is disposed
# or parked. Posts an 'enriched' event with state 'cancelled' unless NoEvent is given.
function Stop-HybridEnrichment {
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Reason = 'stopped', [switch]$NoEvent)
    $job = $Context.Enrich
    if ($null -eq $job) { return }
    $Context['Enrich'] = $null
    $set = $job.Set
    if ($Context.Cache.ContainsKey($job.Key) -and [object]::ReferenceEquals($Context.Cache[$job.Key], $set)) { $Context.Cache.Remove($job.Key) }
    $set['EnrichState'] = 'pending'
    $set['Token'] = $null
    Stop-HybridEnrichHandle -Handle $job.Handle
    if (-not (Remove-HybridEnrichHandle -Handle $job.Handle)) { $Context.EnrichParked.Add($job.Handle) }
    Write-HybridContextLog $Context ('enrichment stopped for ' + $job.Run + ': ' + $Reason)
    if (-not $NoEvent) {
        $d = [ordered]@{ run = $job.Run; state = 'cancelled'; count = [int]$job.Count; error = $null; version = $job.Token }
        Send-HybridContextEvent -Context $Context -Event (New-HybridEvent -Type 'enriched' -Data $d)
    }
}

# getFindings calls this with the set the page is about to show ($null for a run without
# findings.json). An enrichment for any other set is stopped first. Then, if this set still
# waits for one, it is started. A starter that fails marks the set failed, so the same reply
# carries the error.
function Request-HybridEnrichment {
    param([Parameter(Mandatory)][hashtable]$Context, $Set, [AllowNull()][AllowEmptyString()][string]$Run)
    $job = $Context.Enrich
    if ($null -ne $job -and -not [object]::ReferenceEquals($job.Set, $Set)) {
        Stop-HybridEnrichment -Context $Context -Reason 'another run was opened'
    }
    if ($null -eq $Set -or $Set.EnrichState -ne 'pending') { return }
    if (-not (Test-HybridEnrichOn $Context)) {
        $Set['EnrichState'] = 'off'
        $Set['Text'] = $null
        return
    }
    $starter = $Context.EnrichStarter
    if ($starter -isnot [scriptblock]) { $starter = { param($mp, $tx) New-HybridEnrichRunner -ModulePath $mp -Text $tx } }
    $handle = $null
    $why = $null
    try { $handle = & $starter ([string]$Context.EnrichModulePath) ([string]$Set.Text) } catch { $why = $_.Exception.Message }
    if ($null -eq $why -and $handle -isnot [hashtable]) { $why = 'the starter returned no handle' }
    $Set['Text'] = $null
    if ($null -ne $why) {
        $Set['EnrichState'] = 'failed'
        $Set['EnrichError'] = 'the background work did not start: ' + (Get-HybridSafeText $why 300)
        Write-HybridContextLog $Context ('enrichment did not start for ' + $Run + ': ' + $why)
        return
    }
    $token = [guid]::NewGuid().ToString('N')
    $Set['Token'] = $token
    $Set['EnrichState'] = 'running'
    $j = @{}
    $j['Token'] = $token
    $j['Key'] = [string]$Set.Key
    $j['Run'] = [string]$Run
    $j['Set'] = $Set
    $j['Handle'] = $handle
    $j['Count'] = @($Set.Raw).Count
    $j['StartedAt'] = [datetime]::Now
    $Context['Enrich'] = $j
    Write-HybridContextLog $Context ('enrichment started for ' + $Run + ' (' + $j.Count + ' findings)')
    if ($Context.OnEnrichStarted -is [scriptblock]) { & $Context.OnEnrichStarted $j }
}

# One timer tick for enrichment. A finished result is applied only while its set is still
# the cached one with the same token (by run folder); otherwise it is dropped, started over
# on the set read again, and the page told to read the run again (state 'reread'). Errors
# become state 'failed' with the message. Also disposes parked handles that have stopped.
function Step-HybridEnrichment {
    param([Parameter(Mandatory)][hashtable]$Context, [datetime]$Now = [datetime]::Now)
    $out = New-Object System.Collections.Generic.List[object]
    $job = $Context.Enrich
    if ($null -ne $job) {
        $res = $null
        try { $res = Receive-HybridEnrichResult -Handle $job.Handle -Count $job.Count }
        catch { $res = @{ Rows = $null; Patch = $null; Error = (Get-HybridSafeText $_.Exception.Message 300) } }
        $limit = [double]$Context.EnrichTimeoutSec
        if ($null -eq $res -and $limit -gt 0 -and ($Now - $job.StartedAt).TotalSeconds -ge $limit) {
            Stop-HybridEnrichHandle -Handle $job.Handle
            $res = @{ Rows = $null; Patch = $null; Error = ('did not finish within {0} s' -f [int]$limit) }
        }
        if ($null -ne $res) {
            $Context['Enrich'] = $null
            if (-not (Remove-HybridEnrichHandle -Handle $job.Handle)) { $Context.EnrichParked.Add($job.Handle) }
            $set = $job.Set
            $current = $Context.Cache.ContainsKey($job.Key) -and [object]::ReferenceEquals($Context.Cache[$job.Key], $set) -and ($set.Token -eq $job.Token)
            if (-not $current) {
                Write-HybridContextLog $Context ('enrichment result for ' + $job.Run + ' dropped: the run was read again')
                # findings.json changed and was read again while this ran: start over on the
                # new set, so the page still gets its 'enriched' event for this run.
                $again = $null
                if ($Context.Cache.ContainsKey($job.Key)) { $again = $Context.Cache[$job.Key] }
                if ($null -ne $again -and $again.EnrichState -eq 'pending') { Request-HybridEnrichment -Context $Context -Set $again -Run $job.Run }
                # The page may still wait on this version and never learns the new one: tell
                # it to read the run again (new list, new version or state).
                $d = [ordered]@{ run = $job.Run; state = 'reread'; count = [int]$job.Count; error = $null; version = $job.Token }
                $out.Add((New-HybridEvent -Type 'enriched' -Data $d))
            } else {
                $d = [ordered]@{ run = $job.Run; state = 'ready'; count = [int]$job.Count; error = $null; version = $job.Token }
                if ($res.Error) {
                    $set['EnrichState'] = 'failed'
                    $set['EnrichError'] = [string]$res.Error
                    $d['state'] = 'failed'
                    $d['error'] = [string]$res.Error
                    Write-HybridContextLog $Context ('enrichment failed for ' + $job.Run + ': ' + $res.Error)
                } else {
                    $set['Enrich'] = $res.Rows
                    $set['EnrichState'] = 'ready'
                    # Category and score of every finding, already compact (see
                    # ConvertTo-HybridEnrichPatch): the page patches its list in place.
                    $d['names'] = $res.Patch['Names']
                    $d['cats'] = [string]$res.Patch['Cats']
                    $d['scores'] = [string]$res.Patch['Scores']
                    Write-HybridContextLog $Context ('enrichment done for ' + $job.Run + ' in ' + [int]($Now - $job.StartedAt).TotalSeconds + ' s')
                }
                $out.Add((New-HybridEvent -Type 'enriched' -Data $d))
            }
        }
    }
    [void](Remove-HybridParkedEnrichment -Context $Context)
    return $out.ToArray()
}

# The classic GUI's saved AI settings (llm-config.json). Only the host sees the key.
function Get-HybridSavedAi {
    $engine = Get-Module TCPK | Select-Object -First 1
    if (!$engine) { return $null }
    try { return (& $engine { Get-TcpkLlmConfig -Force }) } catch { return $null }
}

function Get-HybridAiConfig {
    param([hashtable]$Options, $Saved)
    $provider = @(Get-TcpkLlmProvider | Where-Object Provider -eq $Options.aiProvider)[0]
    if (!$provider) { throw 'Choose a supported AI provider.' }
    # Clean anything the user may have pasted (surrounding quotes, stray whitespace, a
    # "Bearer " prefix, a URL missing its scheme) so a correct value is never rejected.
    $clean = {
        param([string]$v)
        $v = "$v".Trim()
        if ($v.Length -ge 2) {
            $a = $v[0]; $b = $v[$v.Length - 1]
            if (($a -eq '"' -and $b -eq '"') -or ($a -eq "'" -and $b -eq "'")) { $v = $v.Substring(1, $v.Length - 2).Trim() }
        }
        $v
    }
    $model = & $clean ([string]$Options.aiModel)
    if (!$model -or $model.Length -gt 200 -or $model -match '[\x00-\x1f]') { throw 'Enter a model name (up to 200 characters).' }
    $url = & $clean ([string]$Options.aiUrl)
    if (!$url) { $url = $provider.BaseUrl }
    elseif ($url -notmatch '^(?i)https?://') { $url = 'https://' + $url }
    $uri = $null
    if (![uri]::TryCreate($url,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -notin 'http','https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
        throw 'Enter an HTTP or HTTPS base URL without credentials, query or fragment.'
    }
    $cloud = $provider.Cloud -or !$uri.IsLoopback
    if ($cloud -and !$Options.aiConsent) { throw 'Allow sending code to this AI service before continuing.' }
    $key = & $clean ([string]$Options.aiKey)
    $key = $key -replace '^(?i)bearer\s+', ''   # a pasted "Bearer <key>" -> just the key
    $key = $key -replace '\s', ''               # API keys never contain whitespace
    # A saved key goes only to the endpoint it was saved for.
    if (!$key -and $Saved -and $Saved.apiKey -and $Saved.provider -eq $provider.Provider) {
        $savedUrl = if ($Saved.baseUrl) { [string]$Saved.baseUrl } else { $provider.BaseUrl }
        if ($savedUrl.TrimEnd('/') -eq $url.TrimEnd('/')) { $key = [string]$Saved.apiKey }
    }
    if ($provider.NeedsKey -and !$key) { throw 'This AI provider requires an API key.' }
    if ($key -and $uri.Scheme -eq 'http' -and !$uri.IsLoopback) { throw 'Use an HTTPS URL when sending an API key.' }
    return @{
        enabled=$true; provider=$provider.Provider; model=$model
        baseUrl=$url.TrimEnd('/'); apiKey=$key; temperature=0.1
        timeoutSeconds=120; redactSecrets=$true; onlyEnrichSeverityAtLeast='MEDIUM'
        allowCloud=[bool]$cloud
    }
}

function Stop-HybridAiTest {
    param($Context)
    $job = $Context.AiTest
    if (!$job) { return }
    $Context.AiTest = $null
    if (!(Remove-HybridEnrichHandle $job)) {
        Stop-HybridEnrichHandle $job
        $Context.EnrichParked.Add($job)
    }
}

function Step-HybridAiTest {
    param($Context)
    $job = $Context.AiTest
    if (!$job) { return }
    $result = @{ticket=$job.Ticket; ok=$false; models=@(); message='AI test failed. Check the endpoint, model and credentials.'}
    try {
        if (([datetime]::UtcNow - $job.Start).TotalSeconds -gt 150) { $result.message='AI test timed out.' }
        elseif (!$job.Async.IsCompleted) { return }
        else {
            $reply = @($job.PowerShell.EndInvoke($job.Async))
            if ($reply.Count -eq 1 -and $reply[0] -is [hashtable]) {
                $result.ok = [bool]$reply[0].ok
                if ($result.ok) { $result.message='AI responded successfully.' }
                elseif ($reply[0].error) {
                    $why = [string]$reply[0].error
                    if ($job.Key) { $why = $why.Replace($job.Key, '[key]') }
                    $result.message = 'AI test failed. ' + (Get-HybridSafeText $why 400)
                }
                $result.models = @($reply[0].models | Where-Object { $_ -is [string] -and $_.Length -le 200 } | Select-Object -First 200)
            }
        }
    } catch { }
    Stop-HybridAiTest $Context
    Send-HybridContextEvent -Context $Context -Event (New-HybridEvent -Type 'aiTest' -Data $result)
}

function Get-HybridAiFinding {
    param($Context, [hashtable]$CmdArgs)
    $t = Resolve-HybridRunTarget -Context $Context -CmdArgs $CmdArgs
    if ($null -eq $t) { throw 'no run is loaded' }
    return (Get-HybridFindingDetail -RunDir $t.Dir -Index ([int]$CmdArgs['index']) -Module $Context.Module -Cache $Context.Cache -EnrichOn (Test-HybridEnrichOn $Context) -KeepKey (Get-HybridEnrichKey $Context))
}

# Runs one engine AI command off the WinForms thread with the page's AI settings.
# Returns a ticket; the text follows in an 'aiReply' event.
# Server-authoritative runtime-check catalog. The page sends only an id; the cmdlet it maps
# to is chosen here, never supplied by the client. Read-only checks only: the gated ACTIVE
# tools (GUI unlock, pipe probe, memory flag-flip, input fuzz) are deliberately not exposed
# on the bridge, so Hybrid stays discovery-only.
function Get-HybridRuntimeMap {
    $m = [ordered]@{}
    $m['loaded-modules']    = @{ Fn = 'Test-TcpkLoadedModulePaths';      Kind = 'proc'; Title = 'Loaded modules' }
    $m['module-signatures'] = @{ Fn = 'Test-TcpkLoadedModuleSignatures'; Kind = 'proc'; Title = 'Module signatures' }
    $m['listening-ports']   = @{ Fn = 'Test-TcpkListeningPorts';         Kind = 'proc'; Title = 'Listening ports' }
    $m['process-token']     = @{ Fn = 'Test-TcpkProcessToken';           Kind = 'proc'; Title = 'Process token' }
    $m['mitigations']       = @{ Fn = 'Test-TcpkProcessMitigations';     Kind = 'proc'; Title = 'Mitigations' }
    $m['process-dacl']      = @{ Fn = 'Test-TcpkProcessDacl';            Kind = 'proc'; Title = 'Process DACL' }
    $m['env-secrets']       = @{ Fn = 'Test-TcpkProcessEnvSecrets';      Kind = 'proc'; Title = 'Env secrets' }
    $m['mem-secrets']       = @{ Fn = 'Test-TcpkMemorySecrets';          Kind = 'mem';  Title = 'Memory secrets' }
    $m['child-procs']       = @{ Fn = 'Test-TcpkChildProcesses';         Kind = 'proc'; Title = 'Child processes' }
    $m['handles']           = @{ Fn = 'Test-TcpkHandleEnumeration';      Kind = 'proc'; Title = 'Handles' }
    $m['windows']           = @{ Fn = 'Test-TcpkWindowEnumeration';      Kind = 'proc'; Title = 'Windows' }
    $m['gui-inspector']     = @{ Fn = 'Test-TcpkGuiInspector';           Kind = 'proc'; Title = 'GUI inspector' }
    $m['memory-dump']       = @{ Fn = 'Test-TcpkMemoryDump';             Kind = 'proc'; Title = 'Memory dump' }
    $m['dll-hijack-trace']  = @{ Fn = 'Test-TcpkDllSearchTrace';         Kind = 'trace'; Title = 'DLL hijack trace' }
    $m['named-pipes']       = @{ Fn = 'Test-TcpkNamedPipes';             Kind = 'sys';  Title = 'Named pipes' }
    $m['pipe-dacls']        = @{ Fn = 'Test-TcpkNamedPipeDacl';          Kind = 'sys';  Title = 'Pipe DACLs' }
    $m['alpc-mailslots']    = @{ Fn = 'Test-TcpkMailslotsAlpc';          Kind = 'sys';  Title = 'ALPC / mailslots' }
    $m['com-objects']       = @{ Fn = 'Test-TcpkComObjects';             Kind = 'path'; Title = 'COM objects' }
    $m['named-objects']     = @{ Fn = 'Test-TcpkNamedObjects';           Kind = 'path'; Title = 'Named objects' }
    $m['rpc-surface']       = @{ Fn = 'Test-TcpkRpcSurface';             Kind = 'path'; Title = 'RPC surface' }
    $m['win-messages']      = @{ Fn = 'Test-TcpkWindowMessages';         Kind = 'proc'; Title = 'Window messages' }
    $m['shared-mem']        = @{ Fn = 'Test-TcpkSharedMemoryDacl';       Kind = 'proc'; Title = 'Shared memory' }
    $m['memory-regions']    = @{ Fn = 'Test-TcpkMemoryRegions';          Kind = 'proc'; Title = 'Memory regions' }
    $m['thread-dacls']      = @{ Fn = 'Test-TcpkThreadDacl';             Kind = 'proc'; Title = 'Thread DACLs' }
    $m['token-dacl']        = @{ Fn = 'Test-TcpkTokenDacl';              Kind = 'proc'; Title = 'Token DACL' }
    $m['virtualization']    = @{ Fn = 'Test-TcpkProcessVirtualization';  Kind = 'proc'; Title = 'Virtualization' }
    $m['handle-dacls']      = @{ Fn = 'Test-TcpkHandleDacl';             Kind = 'proc'; Title = 'Handle DACLs' }
    $m['thread-start']      = @{ Fn = 'Test-TcpkThreadStart';            Kind = 'proc'; Title = 'Thread start' }
    $m['service-dll']       = @{ Fn = 'Test-TcpkServiceDll';             Kind = 'path'; Title = 'Service DLL' }
    $m['appinit-dlls']      = @{ Fn = 'Test-TcpkAppInitDlls';            Kind = 'path'; Title = 'AppInit DLLs' }
    $m['load-points']       = @{ Fn = 'Test-TcpkRegistryLoadPoints';     Kind = 'path'; Title = 'Load points' }
    $m['installer-dll']     = @{ Fn = 'Test-TcpkInstallerPlanting';      Kind = 'path'; Title = 'Installer DLL' }
    $m['jni-native']        = @{ Fn = 'Test-TcpkJavaNativeLoad';         Kind = 'path'; Title = 'JNI native' }
    $m['clipboard']         = @{ Fn = 'Test-TcpkClipboardSecrets';       Kind = 'clipboard'; Title = 'Clipboard' }
    return $m
}
# One runtime check in a background runspace. The trace check needs Enable-TcpkExploit first
# (ETW, admin). Everything else is a single read-only Test-Tcpk* call. Returns findings JSON
# on the aiReply ticket channel, like the other jobs.
function Start-HybridRuntimeJob {
    param($Context, [string]$Fn, [string]$Kind, [string]$Target = '', [int]$Seconds = 30)
    if (!$Context.EnrichModulePath) { throw 'the TCPK engine is not available' }
    if ($Context.AiReplies.Count -ge 3 -or $Context.EnrichParked.Count -ge 3) { throw 'Other requests are still running. Try again shortly.' }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript({
            param($modulePath, $fn, $kind, $target, $seconds)
            Import-Module $modulePath -ErrorAction Stop | Out-Null
            try {
                $findings = & (Get-Module TCPK) {
                    param($fn, $kind, $target, $seconds)
                    if ($kind -eq 'trace') { try { Enable-TcpkExploit -Acknowledge | Out-Null } catch {} }
                    $p = @{}
                    switch ($kind) {
                        'proc'      { $p['ProcessName'] = $target }
                        'mem'       { $p['ProcessName'] = $target; $p['MaxScanMB'] = 48 }
                        'trace'     { $p['ProcessName'] = $target; $p['Seconds'] = $seconds }
                        'clipboard' { $p['DurationSec'] = $seconds; if ($target) { $p['ProcessName'] = $target } }
                        'path'      { $p['Path'] = $target }
                        'sys'       { }
                    }
                    @(& $fn @p)
                } $fn $kind $target $seconds
                $arr = @($findings | Where-Object { $_ } | ForEach-Object { [ordered]@{ Severity = "$($_.Severity)"; RuleId = "$($_.RuleId)"; Title = "$($_.Title)"; Evidence = "$($_.Evidence)"; Fix = "$($_.Fix)" } })
                @{ ok = $true; text = (ConvertTo-Json -InputObject ([ordered]@{ findings = @($arr); count = @($arr).Count }) -Depth 8 -Compress) }
            } catch { @{ ok = $false; text = [string]$_.Exception.Message } }
        }).AddArgument($Context.EnrichModulePath).AddArgument($Fn).AddArgument($Kind).AddArgument($Target).AddArgument($Seconds)
        $async = $ps.BeginInvoke()
    } catch { $ps.Dispose(); throw 'Unable to start the request.' }
    $job = @{ Ticket = [guid]::NewGuid().ToString('N'); Start = [datetime]::UtcNow; PowerShell = $ps; Runspace = $null; Async = $async; Disposed = $false; Key = $null }
    $Context.AiReplies.Add($job)
    if ($Context.OnEnrichStarted -is [scriptblock]) { & $Context.OnEnrichStarted $job }
    return @{ ticket = $job.Ticket }
}

# Bounded breadth walk for PE files (.exe/.dll) under a folder, for the dependency walker.
# Caps files and directories so a huge tree cannot stall the UI thread.
function Get-HybridPeFiles {
    param([string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return [ordered]@{ files = @(); capped = $false; note = 'Not a folder.' } }
    $q = New-Object System.Collections.Generic.Queue[string]
    $q.Enqueue((([IO.Path]::GetFullPath($Dir)).TrimEnd('\', '/')))
    $dirsSeen = 0; $capped = $false
    while ($q.Count -gt 0) {
        if ($out.Count -ge 500 -or $dirsSeen -ge 4000) { $capped = $true; break }
        $cur = $q.Dequeue(); $dirsSeen++
        try {
            foreach ($f in [IO.Directory]::EnumerateFiles($cur)) {
                $ext = [IO.Path]::GetExtension($f).ToLower()
                if ($ext -eq '.exe' -or $ext -eq '.dll') {
                    $out.Add([ordered]@{ path = $f; name = [IO.Path]::GetFileName($f) })
                    if ($out.Count -ge 500) { $capped = $true; break }
                }
            }
        } catch {}
        if ($out.Count -ge 500) { $capped = $true; break }
        try { foreach ($d in [IO.Directory]::EnumerateDirectories($cur)) { $q.Enqueue($d) } } catch {}
    }
    $sorted = @($out.ToArray() | Sort-Object { $_.name })
    return [ordered]@{ files = $sorted; capped = $capped; note = '' }
}

function Start-HybridAiReply {
    param($Context, [hashtable]$CmdArgs, [string]$Command, [hashtable]$Params, [int]$MaxChars = 0, [switch]$AsJson, [switch]$NoAi)
    if (!$Context.EnrichModulePath) { throw 'the TCPK engine is not available' }
    # NoAi runs a deterministic engine command (decompile, code search) off the UI thread and
    # returns on the same channel. It needs no provider, model, key or consent, so the AI
    # config and its model-name check are skipped.
    $config = if ($NoAi) { @{} } else { Get-HybridAiConfig $CmdArgs (Get-HybridSavedAi) }
    if ($Context.AiReplies.Count -ge 3 -or $Context.EnrichParked.Count -ge 3) { throw 'Other requests are still running. Try again shortly.' }
    $ps = [PowerShell]::Create()
    try {
        # MaxChars > 0 bounds the success text before it crosses the bridge (a whole-module
        # decompile can be large). 0 leaves AI replies untouched. AsJson serialises a command
        # that returns objects (code search) to a JSON array the page can parse.
        [void]$ps.AddScript({
            param($modulePath, $config, $command, $params, $maxChars, $asJson)
            $module = Import-Module $modulePath -PassThru -ErrorAction Stop | Where-Object Name -eq TCPK | Select-Object -First 1
            & $module { param($c)
                $script:TcpkLlmConfig = [pscustomobject]$c
                $script:TcpkLlmCloudEnabled = [bool]$c.allowCloud
            } $config
            try {
                if ($asJson) {
                    $text = ConvertTo-Json -InputObject @(& $command @params) -Depth 8 -Compress
                    if ($null -eq $text) { $text = '[]' }
                } else {
                    $text = [string](& $command @params)
                }
                if ($maxChars -gt 0 -and $text.Length -gt $maxChars) {
                    $text = $text.Substring(0, $maxChars) + "`n... (output truncated at $maxChars characters)"
                }
                @{ ok = $true; text = $text }
            }
            catch { @{ ok = $false; text = [string]$_.Exception.Message } }
        }).AddArgument($Context.EnrichModulePath).AddArgument($config).AddArgument($Command).AddArgument($Params).AddArgument($MaxChars).AddArgument([bool]$AsJson)
        $async = $ps.BeginInvoke()
    } catch { $ps.Dispose(); throw 'Unable to start the request.' }
    $job = @{ Ticket = [guid]::NewGuid().ToString('N'); Start = [datetime]::UtcNow; PowerShell = $ps; Runspace = $null; Async = $async; Disposed = $false; Key = $config.apiKey }
    $Context.AiReplies.Add($job)
    if ($Context.OnEnrichStarted -is [scriptblock]) { & $Context.OnEnrichStarted $job }
    return @{ ticket = $job.Ticket }
}

function Start-HybridPcapJob {
    # Runs a capture analysis (or string/regex search) off the UI thread and returns on the same
    # aiReply channel the decompiler and AI use. Reuses the AiReplies lifecycle (Step/Stop, the
    # 3-job cap, the 900s timeout) so there is no new event type and no separate job table. The
    # worker shells out to the operator's installed tshark via the TCPK pcap functions; it is
    # read-only (dissects a capture, launches nothing, needs no admin).
    param($Context, [string]$Mode, [string]$Pcap, [string]$Query = '', [switch]$Regex, [string]$KeylogFile = '', [string]$RsaKeyFile = '', [string]$Protocol = '')
    if (!$Context.EnrichModulePath) { throw 'the TCPK engine is not available' }
    if ($Context.AiReplies.Count -ge 3 -or $Context.EnrichParked.Count -ge 3) { throw 'Other requests are still running. Try again shortly.' }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript({
            param($modulePath, $pcap, $mode, $query, $regex, $keylog, $rsa, $protocol)
            Import-Module $modulePath -ErrorAction Stop | Out-Null
            try {
                if (-not (Test-Path -LiteralPath $pcap -PathType Leaf)) { return @{ ok = $false; text = 'Capture file not found.' } }
                # TLS decryption keys apply to the review, conversations, TLS tree and search;
                # the Bluetooth / Zigbee passes do not take them.
                $dk = @{}
                if ($keylog) { $dk['KeylogFile'] = $keylog }
                if ($rsa) { $dk['RsaKeyFile'] = $rsa }
                if ($mode -eq 'search') {
                    $sp = @{ Path = $pcap; Pattern = $query } + $dk
                    if ($regex) { $sp['Regex'] = $true }
                    if ($protocol) { $sp['Protocol'] = $protocol }
                    $hits = @(Search-TcpkPcapString @sp)
                    $out = [ordered]@{ mode = 'search'; search = @($hits) }
                } else {
                    # Bound the conversation list so a very large capture cannot produce an
                    # unbounded payload; findings / TLS / BT / Zigbee are naturally small.
                    $convs = @(Get-TcpkPcapConversations -Path $pcap @dk) | Select-Object -First 5000
                    $out = [ordered]@{
                        mode          = 'analyze'
                        findings      = @(Invoke-TcpkPcapReview -Path $pcap @dk)
                        conversations = @($convs)
                        tls           = @(Get-TcpkPcapTlsTree -Path $pcap @dk)
                        bt            = @(Get-TcpkPcapBtFindings -Path $pcap)
                        zigbee        = @(Get-TcpkPcapZigbeeFindings -Path $pcap)
                    }
                }
                @{ ok = $true; text = (ConvertTo-Json -InputObject $out -Depth 8 -Compress) }
            } catch { @{ ok = $false; text = [string]$_.Exception.Message } }
        }).AddArgument($Context.EnrichModulePath).AddArgument($Pcap).AddArgument($Mode).AddArgument($Query).AddArgument([bool]$Regex).AddArgument($KeylogFile).AddArgument($RsaKeyFile).AddArgument($Protocol)
        $async = $ps.BeginInvoke()
    } catch { $ps.Dispose(); throw 'Unable to start the request.' }
    $job = @{ Ticket = [guid]::NewGuid().ToString('N'); Start = [datetime]::UtcNow; PowerShell = $ps; Runspace = $null; Async = $async; Disposed = $false; Key = $null }
    $Context.AiReplies.Add($job)
    if ($Context.OnEnrichStarted -is [scriptblock]) { & $Context.OnEnrichStarted $job }
    return @{ ticket = $job.Ticket }
}

function Format-HybridHexDump {
    param([byte[]]$Bytes, [int]$Base = 0)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Bytes.Length; $i += 16) {
        $hex = ''; $asc = ''
        for ($j = 0; $j -lt 16; $j++) {
            if ($i + $j -lt $Bytes.Length) {
                $b = $Bytes[$i + $j]
                $hex += ('{0:x2} ' -f $b)
                $asc += $(if ($b -ge 32 -and $b -le 126) { [char]$b } else { '.' })
            } else { $hex += '   ' }
        }
        [void]$sb.AppendLine(('{0:x8}  {1} {2}' -f ($Base + $i), $hex, $asc))
    }
    return $sb.ToString()
}
# Resolve a relative path inside a registered asar extract dir, fail closed on anything else.
function Resolve-HybridAsarEntry {
    param($Context, [string]$Dir, [string]$Rel)
    if (-not $Context.AsarDirs.ContainsKey($Dir)) { throw 'unknown extract dir -- analyse the archive first' }
    $sep = [IO.Path]::DirectorySeparatorChar
    $root = ([IO.Path]::GetFullPath($Dir)).TrimEnd('\', '/')
    $full = try { [IO.Path]::GetFullPath((Join-Path $Dir ($Rel -replace '/', [string]$sep))) } catch { throw 'bad path' }
    if (-not $full.StartsWith($root + $sep, [StringComparison]::OrdinalIgnoreCase)) { throw 'path is outside the extract dir' }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw 'file not found' }
    return $full
}
function Get-HybridAsarFileText {
    param($Context, [string]$Dir, [string]$Rel)
    $full = Resolve-HybridAsarEntry -Context $Context -Dir $Dir -Rel $Rel
    $max = 262144
    $fi = Get-Item -LiteralPath $full
    $len = [int64]$fi.Length
    $take = [int][Math]::Min($len, $max)
    $bytes = New-Object byte[] $take
    $fs = [IO.File]::OpenRead($full)
    try { [void]$fs.Read($bytes, 0, $take) } finally { $fs.Dispose() }
    # Binary if a NUL byte appears in the sampled window.
    $binary = $false
    for ($i = 0; $i -lt $bytes.Length; $i++) { if ($bytes[$i] -eq 0) { $binary = $true; break } }
    $text = if ($binary) { '' } else { [Text.Encoding]::UTF8.GetString($bytes) }
    return [ordered]@{ rel = $Rel; bytes = $len; truncated = ($len -gt $take); binary = $binary; text = $text }
}
function Get-HybridAsarFileHex {
    param($Context, [string]$Dir, [string]$Rel, [int]$Offset = 0, [int]$Length = 2048)
    $full = Resolve-HybridAsarEntry -Context $Context -Dir $Dir -Rel $Rel
    if ($Offset -lt 0) { $Offset = 0 }
    if ($Length -lt 16) { $Length = 16 }
    if ($Length -gt 8192) { $Length = 8192 }
    $fi = Get-Item -LiteralPath $full
    $total = [int64]$fi.Length
    if ($Offset -ge $total) { return [ordered]@{ rel = $Rel; offset = $Offset; length = 0; total = $total; hex = '' } }
    $take = [int][Math]::Min([int64]$Length, $total - $Offset)
    $bytes = New-Object byte[] $take
    $fs = [IO.File]::OpenRead($full)
    try { [void]$fs.Seek($Offset, [IO.SeekOrigin]::Begin); [void]$fs.Read($bytes, 0, $take) } finally { $fs.Dispose() }
    return [ordered]@{ rel = $Rel; offset = $Offset; length = $take; total = $total; hex = (Format-HybridHexDump -Bytes $bytes -Base $Offset) }
}
function Start-HybridAsarJob {
    # Background worker for the heavier asar operations (extract + security scan, content search,
    # npm/OSV audit). Reuses the aiReply ticket lifecycle, like Start-HybridPcapJob. For 'analyze'
    # the caller pre-creates and registers the extract dir, so a later read/hex/search is bounded
    # to a dir this host chose, never a client-supplied path.
    param($Context, [string]$Mode, [string]$Path, [string]$OutDir = '', [string]$Query = '', [switch]$Regex)
    if (!$Context.EnrichModulePath) { throw 'the TCPK engine is not available' }
    if ($Context.AiReplies.Count -ge 3 -or $Context.EnrichParked.Count -ge 3) { throw 'Other requests are still running. Try again shortly.' }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript({
            param($modulePath, $mode, $path, $outDir, $query, $regex)
            Import-Module $modulePath -ErrorAction Stop | Out-Null
            try {
                if ($mode -eq 'audit') {
                    if (-not (Test-Path -LiteralPath $path)) { return @{ ok = $false; text = 'Path not found.' } }
                    $audit = & (Get-Module TCPK) { param($p) Get-TcpkAsarNpmAudit -Path $p } $path
                    return @{ ok = $true; text = (ConvertTo-Json -InputObject ([ordered]@{ mode = 'audit'; audit = $audit }) -Depth 8 -Compress) }
                }
                if ($mode -eq 'search') {
                    if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { return @{ ok = $false; text = 'Extract dir not found.' } }
                    $hits = New-Object System.Collections.Generic.List[object]
                    $textExt = '.js','.mjs','.cjs','.ts','.json','.html','.htm','.css','.txt','.md','.env','.map','.yml','.yaml','.xml','.svg','.ini','.cfg'
                    $root = ([IO.Path]::GetFullPath($outDir)).TrimEnd('\','/')
                    foreach ($f in (Get-ChildItem -LiteralPath $outDir -Recurse -File -ErrorAction SilentlyContinue)) {
                        if ($hits.Count -ge 500) { break }
                        if ($textExt -notcontains $f.Extension.ToLower()) { continue }
                        if ($f.Length -gt 2097152) { continue }
                        $content = try { [IO.File]::ReadAllText($f.FullName) } catch { '' }
                        if (-not $content) { continue }
                        $rel = $f.FullName.Substring($root.Length).TrimStart('\','/') -replace '\\','/'
                        $lineNo = 0
                        foreach ($line in ($content -split "`n")) {
                            $lineNo++
                            $match = if ($regex) { try { [regex]::IsMatch($line, $query, 'IgnoreCase') } catch { $false } } else { $line.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
                            if ($match) {
                                $hits.Add([ordered]@{ rel = $rel; line = $lineNo; text = ($line.Trim().Substring(0, [Math]::Min(200, $line.Trim().Length))) })
                                if ($hits.Count -ge 500) { break }
                            }
                        }
                    }
                    return @{ ok = $true; text = (ConvertTo-Json -InputObject ([ordered]@{ mode = 'search'; matches = @($hits.ToArray()); capped = ($hits.Count -ge 500) }) -Depth 8 -Compress) }
                }
                # analyze: extract (Expand-TcpkAsar also returns security findings) then index outDir
                if (-not (Test-Path -LiteralPath $path)) { return @{ ok = $false; text = 'Path not found.' } }
                $findings = @(& (Get-Module TCPK) { param($p, $o) Expand-TcpkAsar -Path $p -OutDir $o -WarningAction SilentlyContinue } $path $outDir)
                $files = New-Object System.Collections.Generic.List[object]
                $count = 0; $bytes = [int64]0; $trunc = $false
                if (Test-Path -LiteralPath $outDir -PathType Container) {
                    $root = ([IO.Path]::GetFullPath($outDir)).TrimEnd('\','/')
                    foreach ($f in (Get-ChildItem -LiteralPath $outDir -Recurse -File -ErrorAction SilentlyContinue)) {
                        $count++
                        $bytes += [int64]$f.Length
                        if ($files.Count -lt 20000) {
                            $rel = $f.FullName.Substring($root.Length).TrimStart('\','/') -replace '\\','/'
                            $files.Add([ordered]@{ rel = $rel; size = [int64]$f.Length })
                        } else { $trunc = $true }
                    }
                }
                $fOut = @($findings | Where-Object { $_ } | ForEach-Object { [ordered]@{ Severity = "$($_.Severity)"; RuleId = "$($_.RuleId)"; Title = "$($_.Title)"; Evidence = "$($_.Evidence)"; Fix = "$($_.Fix)" } })
                $out = [ordered]@{ mode = 'analyze'; dir = $outDir; count = $count; bytes = $bytes; truncated = $trunc; files = @($files.ToArray()); findings = @($fOut) }
                @{ ok = $true; text = (ConvertTo-Json -InputObject $out -Depth 8 -Compress) }
            } catch { @{ ok = $false; text = [string]$_.Exception.Message } }
        }).AddArgument($Context.EnrichModulePath).AddArgument($Mode).AddArgument($Path).AddArgument($OutDir).AddArgument($Query).AddArgument([bool]$Regex)
        $async = $ps.BeginInvoke()
    } catch { $ps.Dispose(); throw 'Unable to start the request.' }
    $job = @{ Ticket = [guid]::NewGuid().ToString('N'); Start = [datetime]::UtcNow; PowerShell = $ps; Runspace = $null; Async = $async; Disposed = $false; Key = $null }
    $Context.AiReplies.Add($job)
    if ($Context.OnEnrichStarted -is [scriptblock]) { & $Context.OnEnrichStarted $job }
    return @{ ticket = $job.Ticket }
}

function Stop-HybridAiReply {
    param($Context, [hashtable]$Job)
    [void]$Context.AiReplies.Remove($Job)
    if (!(Remove-HybridEnrichHandle $Job)) {
        Stop-HybridEnrichHandle $Job
        $Context.EnrichParked.Add($Job)
    }
}

function Step-HybridAiReplies {
    param($Context)
    foreach ($job in @($Context.AiReplies.ToArray())) {
        $result = @{ ticket = $job.Ticket; ok = $false; text = 'The AI request failed.' }
        if ($job.Async.IsCompleted) {
            try {
                $reply = @($job.PowerShell.EndInvoke($job.Async))[-1]
                $text = [string]$reply.text
                if ($job.Key) { $text = $text.Replace($job.Key, '[key]') }
                $result.ok = [bool]$reply.ok -and [bool]$text.Trim()
                if ($result.ok) { $result.text = $text }
                elseif ($text.Trim()) { $result.text = Get-HybridSafeText $text 400 }
                elseif ($reply.ok) { $result.text = 'The AI returned no text.' }
            } catch { }
        }
        elseif (([datetime]::UtcNow - $job.Start).TotalSeconds -gt 900) { $result.text = 'The AI request timed out.' }
        else { continue }
        Stop-HybridAiReply $Context $job
        Send-HybridContextEvent -Context $Context -Event (New-HybridEvent -Type 'aiReply' -Data $result)
    }
}

# Run metadata inspection off the WinForms thread. Only the fixed fields below
# cross the bridge. Never expand a package into the scan's working directory.
function Get-HybridIdentityPreview {
    param([string]$ModulePath, [string]$Target)
    $ErrorActionPreference = 'Stop'
    $item = Get-Item -LiteralPath $Target
    $data = @{ name = ''; running = $false; package = ''; note = ''; fields = @{} }
    $fields = $data.fields
    $archive = !$item.PSIsContainer -and $item.Extension -in '.msix','.appx','.msixbundle','.appxbundle','.zip'
    if ($archive -or $item.PSIsContainer) {
        $zip = $stream = $reader = $null
        try {
            if ($archive) {
                $data.note = 'Package metadata only. Select the installed folder for runtime and signature details.'
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $zip = [IO.Compression.ZipFile]::OpenRead($item.FullName)
                $entry = $zip.GetEntry('AppxManifest.xml')
                if (!$entry) { $entry = $zip.GetEntry('AppxMetadata/AppxBundleManifest.xml') }
                if ($entry -and $entry.Length -le 2MB) { $stream = $entry.Open() }
            } else {
                $manifest = Join-Path $item.FullName 'AppxManifest.xml'
                if ([IO.File]::Exists($manifest)) { $stream = [IO.File]::OpenRead($manifest) }
            }
            if ($stream) {
                $settings = New-Object System.Xml.XmlReaderSettings
                $settings.DtdProcessing = 'Prohibit'
                $settings.XmlResolver = $null
                $settings.MaxCharactersInDocument = 2MB
                $reader = [Xml.XmlReader]::Create($stream, $settings)
                $doc = New-Object System.Xml.XmlDocument
                $doc.XmlResolver = $null
                $doc.Load($reader)
                $id = $doc.SelectSingleNode('/*[local-name()="Package" or local-name()="Bundle"]/*[local-name()="Identity"]')
                if ($id) {
                    $data.package = $id.GetAttribute('Name')
                    $fields.Name = $data.package
                    $fields.Version = $id.GetAttribute('Version')
                    $fields.Publisher = $id.GetAttribute('Publisher')
                    $fields.Architecture = $id.GetAttribute('ProcessorArchitecture')
                    $fields.AppType = 'MSIX / AppX ' + $doc.DocumentElement.LocalName
                    $app = $doc.SelectSingleNode('/*/*[local-name()="Applications"]/*[local-name()="Application"]')
                    if ($app) { $fields.MainExecutable = [IO.Path]::GetFileName($app.GetAttribute('Executable')) }
                }
            }
        } catch {
            $data.note = 'Could not read the package manifest.'
        } finally {
            if ($reader) { $reader.Dispose() }
            if ($stream) { $stream.Dispose() }
            if ($zip) { $zip.Dispose() }
        }
        if ($archive) {
            if (!$fields.Count) { $data.note = 'No readable package identity. Select the extracted folder for more details.' }
            return $data
        }
    }
    if (!$item.PSIsContainer -and $item.Extension -notin '.exe','.dll') {
        $data.note = 'Select an application folder, executable or MSIX package for a preview.'
        return $data
    }
    $engine = Import-Module -Name $ModulePath -PassThru -ErrorAction Stop | Where-Object Name -eq TCPK | Select-Object -First 1
    try {
        $guess = & $engine { param($p) Get-TcpkProcessNameGuess -Path $p } $Target
        $data.name = [string]$guess.Name
        $data.running = [bool]$guess.Running
    } catch { $data.note = 'Process detection unavailable.' }
    try {
        if ($item.PSIsContainer) {
            $profile = Get-TcpkAppIdentity -Path $Target
            foreach ($key in 'Name','Version','AppType','Runtime','Architecture','MainExecutable','Publisher','SignatureStatus','Signer') {
                if ($profile.$key) { $fields[$key] = [string]$profile.$key }
            }
            $fields.UiFrameworks = $profile.UiFrameworks -join ', '
            $binary = if ($fields.MainExecutable -and $fields.MainExecutable -eq [IO.Path]::GetFileName($fields.MainExecutable)) {
                Join-Path $Target $fields.MainExecutable
            }
        } else {
            # Directory-wide framework heuristics do not apply to a single file.
            $binary = $item.FullName
            $fields.MainExecutable = $item.Name
            $fields.AppType = if ($item.Extension -eq '.exe') { 'Windows executable' } else { 'Windows library' }
            $fields.Name = $item.BaseName
            $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
            if ($vi.ProductName) { $fields.Name = $vi.ProductName }
            $fields.Version = $vi.ProductVersion
            $fields.Publisher = $vi.CompanyName
            $pe = & $engine { param($p) Read-TcpkPe -Path $p } $binary
            if ($pe) {
                $fields.Architecture = switch ($pe.Machine) {
                    0x8664 { 'x64' }
                    0x14C  { 'x86' }
                    0xAA64 { 'ARM64' }
                    0x1C0  { 'ARM' }
                    0x1C4  { 'ARM' }
                }
            }
            if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) {
                $sig = Get-AuthenticodeSignature -LiteralPath $binary
                $fields.SignatureStatus = [string]$sig.Status
                if ($sig.SignerCertificate) { $fields.Signer = $sig.SignerCertificate.Subject }
            }
        }
        # Read the assembly manifest without loading or executing the target.
        if ($binary -and [IO.File]::Exists($binary)) {
            try {
                $assembly = [Reflection.AssemblyName]::GetAssemblyName($binary)
                if ($assembly -and $fields.Runtime -notmatch '\.NET') { $fields.Runtime = '.NET (managed)' }
            } catch { } # Native binaries have no assembly manifest.
        }
    } catch { $data.note = 'Application details unavailable.' }
    return $data
}

function Stop-HybridPreview {
    param($Context)
    $job = $Context.Preview
    if (!$job) { return }
    $Context.Preview = $null
    if (!(Remove-HybridEnrichHandle $job)) {
        Stop-HybridEnrichHandle $job
        $Context.EnrichParked.Add($job)
    }
}

function Step-HybridPreview {
    param($Context)
    $job = $Context.Preview
    if (!$job) { return }
    $reply = @{ ticket = $job.Ticket; fields = @{}; name = ''; running = $false; package = ''; note = '' }
    try {
        if (([datetime]::UtcNow - $job.Start).TotalSeconds -gt 45) {
            $reply.note = 'Preview timed out. You can still enter names manually.'
        } elseif (!$job.Async.IsCompleted) { return }
        else {
            $result = $job.PowerShell.EndInvoke($job.Async)
            if ($result.Count -ne 1 -or $result[0] -isnot [hashtable]) { throw 'Invalid preview' }
            $data = $result[0]
            foreach ($key in 'name','package') {
                if ($data[$key] -match (Get-HybridConstant 'ProcessNamePattern')) { $reply[$key] = $data[$key] }
            }
            $reply.running = [bool]($reply.name -and $data.running)
            $reply.note = $data.note
            foreach ($key in $data.fields.Keys) {
                $reply.fields[$key] = Get-HybridSafeText $data.fields[$key] 240
            }
        }
    } catch { $reply.note = 'Preview unavailable. Check the target and try again.' }
    Stop-HybridPreview $Context
    Send-HybridContextEvent -Context $Context -Event (New-HybridEvent -Type 'identity' -Data $reply)
}

# --- command handlers ---------------------------------------------------------------------

# The state shared by the handlers and the timer tick. Dialogs, folder opening, the event
# sink and the job starter are injected by the host; the defaults refuse. Enrichment is on
# when EnrichModulePath names the engine module the background runspace imports.
function New-HybridContext {
    param([Parameter(Mandatory)][string]$Root, $Module, [AllowNull()][AllowEmptyString()][string]$EnrichModulePath)
    $ctx = @{}
    $ctx['Root'] = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $ctx['Module'] = $Module
    $ctx['Scan'] = $null
    $ctx['LastRun'] = $null
    $ctx['Cache'] = @{}
    $ctx['Parked'] = New-Object System.Collections.Generic.List[object]
    $ctx['PickPath'] = { param($kind) throw 'file dialogs are not available' }
    $ctx['SaveFile'] = { param($dir, $name, $format) throw 'file dialogs are not available' }
    $ctx['OpenFolder'] = { param($dir) throw 'opening folders is not available' }
    $ctx['Post'] = $null
    $ctx['OnScanStarted'] = $null
    $ctx['JobStarter'] = $null
    $ctx['EnrichModulePath'] = $EnrichModulePath
    $ctx['EnrichStarter'] = $null
    $ctx['EnrichTimeoutSec'] = 900
    $ctx['AiTest'] = $null
    $ctx['AiReplies'] = New-Object System.Collections.Generic.List[object]
    $ctx['Preview'] = $null
    $ctx['Enrich'] = $null
    $ctx['EnrichParked'] = New-Object System.Collections.Generic.List[object]
    $ctx['AsarDirs'] = @{}
    $ctx['OnEnrichStarted'] = $null
    $ctx['Log'] = $null
    return $ctx
}

function Send-HybridContextEvent {
    param([Parameter(Mandatory)][hashtable]$Context, $Event)
    if ($null -eq $Event) { return }
    if ($Context.Post -is [scriptblock]) { & $Context.Post $Event }
}

# Run named in the args, else the current scan, else the last run. $null when there is none.
function Resolve-HybridRunTarget {
    param([Parameter(Mandatory)][hashtable]$Context, [hashtable]$CmdArgs)
    $run = $null
    if ($null -ne $CmdArgs -and $CmdArgs.ContainsKey('run')) { $run = [string]$CmdArgs['run'] }
    elseif ($null -ne $Context.Scan) { $run = [string]$Context.Scan.Run }
    elseif ($Context.LastRun) { $run = [string]$Context.LastRun }
    if (-not $run) { return $null }
    $dir = Resolve-HybridRunDir -Root $Context.Root -Run $run
    return @{ Run = $run; Dir = $dir }
}

# The scanned application's folder on disk, used to contain a typed decompile path.
# The active scan's target wins; otherwise the run's recon profile sidecar is read.
function Get-HybridInstallRoot {
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$RunDir, [AllowNull()][AllowEmptyString()][string]$Run)
    if ($null -ne $Context.Scan -and $Context.Scan.Run -eq $Run -and $Context.Scan.Target) {
        $tp = [string]$Context.Scan.Target
        if ([IO.Directory]::Exists($tp)) { return $tp }
        if ([IO.File]::Exists($tp)) { return [IO.Path]::GetDirectoryName($tp) }
    }
    $pf = [IO.Path]::Combine($RunDir, 'profile.json')
    if (-not [IO.File]::Exists($pf)) { return $null }
    if ([IO.File]::GetAttributes($pf) -band [IO.FileAttributes]::ReparsePoint) { return $null }
    if (([IO.FileInfo]::new($pf)).Length -gt 262144) { return $null }
    try { $obj = ConvertFrom-HybridJsonText -Json ([IO.File]::ReadAllText($pf)) } catch { return $null }
    $ip = [string](Get-HybridField $obj 'InstallPath')
    if ($ip -and [IO.Directory]::Exists($ip)) { return $ip }
    if ($ip -and [IO.File]::Exists($ip)) { return [IO.Path]::GetDirectoryName($ip) }
    return $null
}

# The .dll/.exe recorded in a finding's File field (a trailing :line / :line:col is dropped).
function Get-HybridDllFromFinding {
    param([AllowNull()][AllowEmptyString()][string]$File)
    if (-not $File) { return $null }
    $p = ($File.Trim() -replace ':\d+(:\d+)?$', '')
    $ext = [IO.Path]::GetExtension($p)
    if ($ext -ine '.dll' -and $ext -ine '.exe') { return $null }
    return $p
}

# Resolve-and-contain: the real target of $File must sit inside the real target of $Root.
# Follows junctions/symlinks on Windows (Resolve-HybridFinalPath); fails closed.
function Assert-HybridFileUnderRoot {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$File)
    try {
        $realRoot = (Resolve-HybridFinalPath $Root).TrimEnd('\', '/')
        $realFile = Resolve-HybridFinalPath $File
    } catch { throw 'that assembly was not found or cannot be read' }
    if (-not $realFile.StartsWith($realRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'that assembly is outside the scanned application folder'
    }
    return $realFile
}

function Copy-HybridReport {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    $src = [IO.Path]::GetFullPath($Source)
    $dst = [IO.Path]::GetFullPath($Destination)
    if ([string]::Equals($src, $dst, [StringComparison]::OrdinalIgnoreCase)) { return $dst }
    [IO.File]::Copy($src, $dst, $true)
    return $dst
}

# Report readers accept only known artifacts directly inside a completed run.
# Older runs keep elapsed audit time only in the closing audit event. Read
# a bounded tail and return just the duration and the package check totals.
function Get-HybridAuditNotes {
    param([string]$Directory)
    $notes = @{ durationMs = $null; packageChecks = @() }
    $path = [IO.Path]::Combine($Directory, 'run.jsonl')
    try {
        if (-not [IO.File]::Exists($path) -or ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) { return $notes }
        $stream = [IO.File]::OpenRead($path)
        try {
            if ($stream.Length -gt 65536) { [void]$stream.Seek(-65536, [IO.SeekOrigin]::End) }
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8)
            try { $tail = $reader.ReadToEnd() } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
        foreach ($line in ($tail -split "\n")) {
            $package = $line -match '"component"\s*:\s*"nuget\.(outdated|deprecation)"'
            if (-not $package -and ($line -notmatch '"component"\s*:\s*"audit"' -or $line -notmatch 'Audit complete')) { continue }
            $event = ConvertFrom-HybridJsonText -Json $line
            if ($package) {
                if ($event.message -like 'NuGet *check*' -and $notes.packageChecks.Count -lt 4) {
                    $notes.packageChecks += Get-HybridSafeText $event.message 400
                }
                continue
            }
            if ($event.component -eq 'audit' -and $event.message -like 'Audit complete*' -and
                ($event.durationMs -is [int] -or $event.durationMs -is [long]) -and $event.durationMs -ge 0) {
                $notes.durationMs = $event.durationMs
            }
        }
    } catch { }
    return $notes
}

function Read-HybridRunData {
    param([string]$Root, [string]$Run, [string]$Section)
    $names = @{ recon='profile.json'; sbom='sbom.cdx.json'; signing='signing.json'; hardening='hardening.json'; runtime='coverage.json'; strings='strings.json'; exploits='exploits.json' }
    if (-not $names.ContainsKey($Section)) { throw 'unknown section' }
    $dir = Resolve-HybridRunDir -Root $Root -Run $Run
    $path = [IO.Path]::Combine($dir, $names[$Section])
    if (-not [IO.File]::Exists([IO.Path]::Combine($dir, 'findings.json'))) { throw 'Run is incomplete.' }
    if (-not [IO.File]::Exists($path)) { throw ('No ' + $names[$Section] + ' for this run.') }
    # A junction or symlink is allowed only when its real target stays inside the real output
    # folder. A link that redirects the read out of the tree is refused. Resolve both ends and
    # compare; fail closed if either cannot be resolved. This replaces a blanket reparse-point
    # rejection that also broke a legitimately relocated work folder.
    try {
        $realOut  = (Resolve-HybridFinalPath (Get-HybridOutRoot $Root)).TrimEnd('\', '/')
        $realPath = Resolve-HybridFinalPath $path
    } catch { throw 'Linked report paths are not supported.' }
    if (-not $realPath.StartsWith($realOut + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Linked report paths are not supported.'
    }
    # Send bounded text. JSON parsing and table pagination happen in WebView2.
    $stream = [IO.File]::OpenRead($path)
    try {
        if ($stream.Length -gt 8MB) { throw 'Report exceeds the 8 MB viewer limit. Open the output folder instead.' }
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
        try { $result = [ordered]@{ text = $reader.ReadToEnd() } } finally { $reader.Dispose() }
        if ($Section -eq 'runtime') {
            $notes = Get-HybridAuditNotes $dir
            $result['durationMs'] = $notes.durationMs
            $result['packageChecks'] = @($notes.packageChecks)
        }
        return $result
    } finally { $stream.Dispose() }
}

function Assert-HybridComparison {
    param($Report)
    foreach ($item in @($Report.a, $Report.b)) {
        if (-not (Test-HybridIsJsonObject $item) -or $item.name -isnot [string] -or
            $item.sha256 -isnot [string] -or $item.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
            -not (Test-HybridIsInteger $item.size) -or $item.size -lt 0 -or $item.size -gt 9007199254740991L) {
            throw 'invalid comparison file identity'
        }
    }
    $common = [Math]::Min([long]$Report.a.size, [long]$Report.b.size)
    $length = [Math]::Max([long]$Report.a.size, [long]$Report.b.size)
    foreach ($field in 'equal','changed','onlyA','onlyB','differences','rangeCount') {
        if (-not (Test-HybridIsInteger $Report.$field) -or $Report.$field -lt 0 -or $Report.$field -gt $length) {
            throw 'invalid comparison count'
        }
    }
    if ($Report.changed + $Report.equal -ne $common -or $Report.onlyA -ne $Report.a.size - $common -or
        $Report.onlyB -ne $Report.b.size - $common -or $Report.differences -ne $length - $Report.equal -or
        $Report.rangeCount -gt $Report.differences -or $Report.ranges -isnot [array] -or
        $Report.ranges.Count -ne [Math]::Min(128L, [long]$Report.rangeCount) -or
        $Report.rangesTruncated -isnot [bool] -or $Report.rangesTruncated -ne ($Report.rangeCount -gt 128)) {
        throw 'inconsistent comparison summary'
    }
    if ($Report.differences -eq 0) {
        if ($null -ne $Report.first -or $null -ne $Report.last) { throw 'unexpected difference offsets' }
        return
    }
    if ($Report.ranges.Count -eq 0 -or -not (Test-HybridIsInteger $Report.first) -or
        -not (Test-HybridIsInteger $Report.last) -or $Report.first -ne $Report.ranges[0].start -or
        $Report.last -ge $length) { throw 'invalid difference offsets' }
    $previous = -2L
    $shown = 0L
    foreach ($range in $Report.ranges) {
        if (-not (Test-HybridIsInteger $range.start) -or -not (Test-HybridIsInteger $range.end) -or
            $range.start -le ($previous + 1) -or $range.end -lt $range.start -or $range.end -gt $Report.last) {
            throw 'invalid comparison range'
        }
        $previous = $range.end
        $shown += $range.end - $range.start + 1
    }
    if ($shown -gt $Report.differences -or
        (-not $Report.rangesTruncated -and ($shown -ne $Report.differences -or $previous -ne $Report.last)) -or
        ($Report.rangesTruncated -and ($shown -ge $Report.differences -or $previous -ge $Report.last))) {
        throw 'comparison ranges do not match totals'
    }
}

# --- Toolbox helpers (offline; pure .NET + the TCPK engine for the gated JWT crack) ---
function Get-HybridToolCrc32 {
    param([byte[]]$Bytes)
    $table = New-Object 'System.UInt32[]' 256
    for ($i = 0; $i -lt 256; $i++) {
        $c = [uint32]$i
        for ($k = 0; $k -lt 8; $k++) { if ($c -band 1) { $c = ([uint32]0xEDB88320L -bxor ($c -shr 1)) } else { $c = ($c -shr 1) } }
        $table[$i] = $c
    }
    $crc = [uint32]0xFFFFFFFFL
    foreach ($b in $Bytes) { $crc = ($table[([int](($crc -bxor $b) -band 0xFF))]) -bxor ($crc -shr 8) }
    $crc = $crc -bxor [uint32]0xFFFFFFFFL
    return ('{0:x8}' -f $crc)
}
function Get-HybridToolHashes {
    param([byte[]]$Bytes)
    $md5 = [Security.Cryptography.MD5]::Create(); $s1 = [Security.Cryptography.SHA1]::Create(); $s256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [ordered]@{
            bytes  = $Bytes.Length
            CRC32  = (Get-HybridToolCrc32 -Bytes $Bytes)
            MD5    = (([BitConverter]::ToString($md5.ComputeHash($Bytes))) -replace '-').ToLower()
            SHA1   = (([BitConverter]::ToString($s1.ComputeHash($Bytes))) -replace '-').ToLower()
            SHA256 = (([BitConverter]::ToString($s256.ComputeHash($Bytes))) -replace '-').ToLower()
        }
    } finally { $md5.Dispose(); $s1.Dispose(); $s256.Dispose() }
}
function Convert-HybridToolText {
    param([string]$Text, [string]$Op)
    switch ($Op) {
        'Base64 decode' { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($Text -replace '\s', ''))) }
        'Base64 encode' { return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text)) }
        'Hex decode'    { $c = ($Text -replace '[^0-9a-fA-F]', ''); if ($c.Length % 2) { throw 'odd hex length' }; $b = New-Object byte[] ($c.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($c.Substring($i * 2, 2), 16) }; return [Text.Encoding]::UTF8.GetString($b) }
        'Hex encode'    { return (([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-').ToLower() }
        'URL decode'    { return [Uri]::UnescapeDataString($Text) }
        'URL encode'    { return [Uri]::EscapeDataString($Text) }
        'ROT13'         { $sb = [Text.StringBuilder]::new(); foreach ($ch in $Text.ToCharArray()) { $n = [int][char]$ch; if ($n -ge 65 -and $n -le 90) { $n = (($n - 65 + 13) % 26) + 65 } elseif ($n -ge 97 -and $n -le 122) { $n = (($n - 97 + 13) % 26) + 97 }; [void]$sb.Append([char]$n) }; return $sb.ToString() }
        default         { throw 'unknown operation' }
    }
}
function ConvertFrom-HybridB64Url {
    param([string]$S)
    $t = $S.Replace('-', '+').Replace('_', '/')
    switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } }
    return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t))
}
function Get-HybridToolCertReport {
    param([string]$Path)
    if (-not [IO.File]::Exists($Path)) { return @{ Error = 'file not found' } }
    $cert = $null
    try {
        $raw = [IO.File]::ReadAllText($Path)
        $m = [regex]::Match($raw, '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----')
        if ($m.Success) { $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))) }
        else { $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path) }
    } catch { return @{ Error = "parse failed: $($_.Exception.Message)" } }
    $keyDesc = ''
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        if ($rsa) { $bits = 0; try { $bits = ($rsa.ExportParameters($false).Modulus.Length) * 8 } catch { }; $keyDesc = "RSA $bits-bit"; $rsa.Dispose() }
        else {
            $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert)
            if ($ec) { $cv = ''; try { $cv = "$($ec.ExportParameters($false).Curve.Oid.FriendlyName)" } catch { }; $keyDesc = "ECDSA$(if ($cv) { " ($cv)" })"; $ec.Dispose() }
            else { $keyDesc = "$($cert.PublicKey.Oid.FriendlyName)" }
        }
    } catch { $keyDesc = '(key parse failed)' }
    $sig = "$($cert.SignatureAlgorithm.FriendlyName)"
    $now = [DateTime]::Now; $flags = @()
    if ($sig -match '(?i)sha1|md5|md2') { $flags += "weak signature algorithm: $sig (CWE-328)" }
    if ($cert.NotAfter -lt $now) { $flags += "expired: valid until $($cert.NotAfter)" }
    elseif ($cert.NotAfter -lt $now.AddDays(30)) { $flags += "expiring soon: $($cert.NotAfter)" }
    if ($cert.NotBefore -gt $now) { $flags += "not yet valid: starts $($cert.NotBefore)" }
    if ("$($cert.Subject)" -eq "$($cert.Issuer)") { $flags += "self-signed (Subject == Issuer)" }
    $txt = "Subject   $($cert.Subject)`nIssuer    $($cert.Issuer)`nSerial    $($cert.SerialNumber)`nValid     $($cert.NotBefore) .. $($cert.NotAfter)`nSigAlg    $sig`nKey       $keyDesc`nThumb     $($cert.Thumbprint)"
    return @{ Text = $txt; Flags = $flags }
}

# ------------------------------------------------------------ ProcMon (live process monitor)
# Read-only, poll-based process introspection. The client drives the cadence (a timer in the
# web UI) and asks for one snapshot per tick; capture-mode diffing is done client-side, so the
# bridge stays request/reply with no background job or server-side monitor state to leak.
# Network / pipe / child enumeration is Windows-only; each is guarded so a missing cmdlet just
# yields an empty list. The classic GUI's Authenticode-signature and ACL-writability checks and
# its ETW phantom-DLL trace are deliberately NOT ported here (admin / disk-touching / streaming).
function Get-HybridProcList {
    $out = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue | Sort-Object ProcessName)) {
            $out.Add([ordered]@{ name = "$($p.ProcessName)"; pid = [int]$p.Id })
        }
    } catch {}
    return [ordered]@{ processes = $out.ToArray() }
}
function Get-HybridProcSnapshot {
    param([int]$ProcId, [string]$ModFilter = '')
    $ts = (Get-Date).ToString('HH:mm:ss')
    $p = $null
    try { $p = Get-Process -Id $ProcId -ErrorAction Stop } catch { return [ordered]@{ ts = $ts; exited = $true } }
    # Modules loaded from these user-writable locations are DLL-hijack / injection suspects.
    $wpathRx = '(?i)(\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\[^\\]+\\Downloads\\)'
    $path = '(access denied)'; try { $path = "$($p.MainModule.FileName)" } catch {}
    $desc = ''; $comp = ''; $prod = ''; $fver = ''
    try { $fvi = $p.MainModule.FileVersionInfo; $desc = "$($fvi.FileDescription)"; $comp = "$($fvi.CompanyName)"; $prod = "$($fvi.ProductName)"; $fver = "$($fvi.FileVersion)" } catch {}
    $ppid = ''; $cmd = ''; $owner = ''
    try {
        $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -OperationTimeoutSec 5 -ErrorAction SilentlyContinue
        if ($ci) {
            $ppid = "$($ci.ParentProcessId)"; $cmd = "$($ci.CommandLine)"
            try { $ow = $ci | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue; if ($ow -and $ow.User) { $owner = "$($ow.Domain)\$($ow.User)" } } catch {}
        }
    } catch {}
    $started = '(n/a)'; try { $started = $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss') } catch {}
    $prio = '(n/a)'; try { $prio = "$($p.PriorityClass)" } catch {}
    $sess = '?'; try { $sess = "$($p.SessionId)" } catch {}
    $cpu = 0.0; try { $cpu = [Math]::Round([double]$p.CPU, 1) } catch {}
    $proc = [ordered]@{
        name = "$($p.ProcessName)"; pid = [int]$p.Id; ppid = $ppid; path = $path
        description = $desc; company = $comp; product = $prod; version = $fver
        user = $owner; started = $started; priority = $prio; session = $sess; command = $cmd
    }
    $mem = [ordered]@{
        workingSetMB = [Math]::Round($p.WorkingSet64 / 1MB, 1); privateMB = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        peakWsMB = [Math]::Round($p.PeakWorkingSet64 / 1MB, 1); virtualMB = [Math]::Round($p.VirtualMemorySize64 / 1MB, 1)
        handles = [int]$p.HandleCount; threads = [int]$p.Threads.Count; cpu = $cpu
    }
    $modsAll = @(); try { $modsAll = @($p.Modules) } catch {}
    $modTotal = $modsAll.Count
    $flt = ''; if ($ModFilter) { $flt = $ModFilter.ToLower() }
    $modsOut = New-Object System.Collections.Generic.List[object]
    $cap = 5000; $i = 0
    foreach ($m in $modsAll) {
        $mn = ''; $mf = ''
        try { $mn = "$($m.ModuleName)" } catch {}
        try { $mf = "$($m.FileName)" } catch {}
        if ($flt) { $hay = "$mn $mf".ToLower(); if (-not $hay.Contains($flt)) { continue } }
        if ($i -ge $cap) { break }
        $i++
        $modsOut.Add([ordered]@{ name = $mn; path = $mf; writablePath = [bool]($mf -match $wpathRx) })
    }
    $estab = New-Object System.Collections.Generic.List[object]
    $listen = New-Object System.Collections.Generic.List[object]
    $udp = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($c in (Get-NetTCPConnection -OwningProcess $ProcId -ErrorAction SilentlyContinue)) {
            if ("$($c.State)" -eq 'Listen') { $listen.Add("$($c.LocalAddress):$($c.LocalPort)") }
            else { $estab.Add([ordered]@{ local = "$($c.LocalAddress):$($c.LocalPort)"; remote = "$($c.RemoteAddress):$($c.RemotePort)"; state = "$($c.State)" }) }
        }
    } catch {}
    try { foreach ($u in (Get-NetUDPEndpoint -OwningProcess $ProcId -ErrorAction SilentlyContinue)) { $udp.Add("$($u.LocalAddress):$($u.LocalPort)") } } catch {}
    $pipes = New-Object System.Collections.Generic.List[object]
    try {
        $rx = [regex]::Escape($p.ProcessName)
        foreach ($pp in (@([System.IO.Directory]::GetFiles('\\.\pipe\', '*')) | Where-Object { -not $rx -or $_ -match "(?i)$rx" } | Select-Object -First 50)) { $pipes.Add("$pp") }
    } catch {}
    $kids = New-Object System.Collections.Generic.List[object]
    try { foreach ($k in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$ProcId" -OperationTimeoutSec 5 -ErrorAction SilentlyContinue)) { $kids.Add([ordered]@{ name = "$($k.Name)"; pid = [int]$k.ProcessId }) } } catch {}
    return [ordered]@{
        ts = $ts; exited = $false; process = $proc; memory = $mem
        modules = $modsOut.ToArray(); moduleTotal = $modTotal
        tcpEstablished = $estab.ToArray(); tcpListen = $listen.ToArray(); udp = $udp.ToArray()
        pipes = $pipes.ToArray(); children = $kids.ToArray()
    }
}
function Get-HybridHandlerTable {
    $h = @{}
    $h['pickTarget'] = {
        param($a, $ctx)
        $p = & $ctx.PickPath ([string]$a['kind'])
        $r = [ordered]@{}
        if ($p) { $r['path'] = [string]$p } else { $r['path'] = $null }
        return $r
    }
    # The lookup takes seconds, so it runs in the background and the page asks again.
    $h['getInstalledApps'] = {
        param($a, $ctx)
        $job = $ctx['AppSearch']
        if (-not $job) {
            $ps = [PowerShell]::Create()
            try {
                [void]$ps.AddScript((Get-Command Get-HybridInstalledApps).Definition)
                $ctx['AppSearch'] = @{ PowerShell = $ps; Async = $ps.BeginInvoke() }
            } catch { $ps.Dispose(); throw }
            return @{ pending = $true }
        }
        if (-not $job.Async.IsCompleted) { return @{ pending = $true } }
        $ctx['AppSearch'] = $null
        try { return @{ pending = $false; apps = @($job.PowerShell.EndInvoke($job.Async)) } } finally { $job.PowerShell.Dispose() }
    }
    $h['getAiProviders'] = {
        param($a,$ctx)
        $saved = Get-HybridSavedAi
        $current = @{}
        if ($saved) { $current = @{provider=[string]$saved.provider; model=[string]$saved.model; baseUrl=[string]$saved.baseUrl; hasKey=[bool]$saved.apiKey} }
        return @{saved=$current; providers=@(Get-TcpkLlmProvider | Select-Object Provider,DefaultModel,NeedsKey,Cloud,BaseUrl)}
    }
    $h['testAi'] = {
        param($a,$ctx)
        if (!$ctx.EnrichModulePath) { throw 'the TCPK engine is not available' }
        $config = Get-HybridAiConfig $a (Get-HybridSavedAi)
        if ($ctx.EnrichParked.Count -ge 3) { throw 'Previous requests are stopping. Try again shortly.' }
        Stop-HybridAiTest $ctx
        $ps = [PowerShell]::Create()
        try {
            [void]$ps.AddScript({
                param($modulePath,$config)
                $module = Import-Module $modulePath -PassThru -ErrorAction Stop | Where-Object Name -eq TCPK | Select-Object -First 1
                $config.timeoutSeconds = 60
                & $module { param($c)
                    $script:TcpkLlmConfig=[pscustomobject]$c
                    $script:TcpkLlmCloudEnabled=[bool]$c.allowCloud
                } $config
                $test=Test-TcpkLlm 3>$null 6>$null
                $models=@()
                if($test.ModelResponds){try{$models=@(Get-TcpkLlmModels -ErrorAction Stop)}catch{}}
                @{ok=[bool]$test.ModelResponds;models=$models;error=[string]$test.Error}
            }).AddArgument($ctx.EnrichModulePath).AddArgument($config)
            $async=$ps.BeginInvoke()
        } catch { $ps.Dispose(); throw 'Unable to start the AI test.' }
        $ctx.AiTest=@{Ticket=[guid]::NewGuid().ToString('N');Start=[datetime]::UtcNow;PowerShell=$ps;Runspace=$null;Async=$async;Disposed=$false;Key=$config.apiKey}
        if($ctx.OnEnrichStarted -is [scriptblock]){& $ctx.OnEnrichStarted $ctx.AiTest}
        return @{ticket=$ctx.AiTest.Ticket}
    }
    $h['detectProcess'] = {
        param($a, $ctx)
        $target = Assert-HybridTargetPath $a['target']
        if (!$ctx.EnrichModulePath) { throw 'the TCPK engine is not available' }
        if ($ctx.EnrichParked.Count -ge 3) { throw 'Previous requests are stopping. Try again shortly.' }
        Stop-HybridPreview $ctx
        $ps = [PowerShell]::Create()
        try {
            [void]$ps.AddScript((Get-Command Get-HybridIdentityPreview).Definition).AddArgument($ctx.EnrichModulePath).AddArgument($target)
            $async = $ps.BeginInvoke()
        } catch { $ps.Dispose(); throw }
        $ctx.Preview = @{
            Ticket = [guid]::NewGuid().ToString('N'); Start = [datetime]::UtcNow
            PowerShell = $ps; Runspace = $null; Async = $async; Disposed = $false
        }
        if ($ctx.OnEnrichStarted -is [scriptblock]) { & $ctx.OnEnrichStarted $ctx.Preview }
        return @{ ticket = $ctx.Preview.Ticket }
    }
    $h['getRunData'] = {
        param($a, $ctx)
        Read-HybridRunData -Root $ctx.Root -Run $a['run'] -Section $a['section']
    }
    $h['startScan'] = {
        param($a, $ctx)
        if (Test-HybridScanActive $ctx.Scan) { throw 'a scan is already running' }
        $target = Assert-HybridTargetPath $a['target']
        $pn = ''
        if ($a.ContainsKey('processName')) { $pn = [string]$a['processName'] }
        $ai = if ($a.aiEnabled) { Get-HybridAiConfig $a (Get-HybridSavedAi) } else { $null }
        $scan = Start-HybridScan -AiConfig $ai -Root $ctx.Root -Target $target -ScanProfile ([string]$a['profile']) -OnlineCve ([bool]$a['onlineCve']) -ProcessName $pn -PackageName ([string]$a['packageName']) -JobStarter $ctx.JobStarter
        $ctx['Scan'] = $scan
        $ctx['LastRun'] = $scan.Run
        Send-HybridContextEvent -Context $ctx -Event (New-HybridStateEvent -Scan $scan)
        Stop-HybridEnrichment -Context $ctx -Reason 'a new scan started'
        if ($ctx.OnScanStarted -is [scriptblock]) { & $ctx.OnScanStarted $scan }
        return [ordered]@{ run = $scan.Run; outDir = $scan.OutDir; total = [int]$scan.Total }
    }
    $h['pauseScan'] = {
        param($a, $ctx)
        if (-not (Test-HybridScanActive $ctx.Scan)) { throw 'no scan is running' }
        $want = [bool]$a['paused']
        foreach ($e in @(Set-HybridScanPaused -Scan $ctx.Scan -Paused $want)) { Send-HybridContextEvent -Context $ctx -Event $e }
        return [ordered]@{ paused = $want }
    }
    $h['cancelScan'] = {
        param($a, $ctx)
        if (-not (Test-HybridScanActive $ctx.Scan)) { throw 'no scan is running' }
        foreach ($e in @(Stop-HybridScan -Scan $ctx.Scan)) { Send-HybridContextEvent -Context $ctx -Event $e }
        return [ordered]@{ cancelled = $true }
    }
    # Answers at once: category and CVSS come from the background enrichment, which this
    # starts (or stops, for a run the page no longer shows). enrichment.state tells the
    # page whether they are pending, ready, failed or off.
    $h['getFindings'] = {
        param($a, $ctx)
        # No run given: the page has just loaded, so tell it about a scan that is under way.
        if (-not $a['run'] -and (Test-HybridScanActive $ctx.Scan)) {
            $e = New-HybridStateEvent -Scan $ctx.Scan
            $e['data']['counts'] = $ctx.Scan.Counts
            Send-HybridContextEvent -Context $ctx -Event $e
            Send-HybridContextEvent -Context $ctx -Event (New-HybridProgressEvent -Scan $ctx.Scan)
        }
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $r = [ordered]@{ run = $null; outDir = $null; complete = $false }
        $r['findings'] = @()
        $set = $null
        $run = $null
        if ($null -ne $t) {
            $run = $t.Run
            $r['run'] = $t.Run
            $r['outDir'] = $t.Dir
            $running = (Test-HybridScanActive $ctx.Scan) -and ($ctx.Scan.Run -eq $t.Run)
            $complete = (-not $running) -and [IO.File]::Exists([IO.Path]::Combine($t.Dir, 'findings.json'))
            $r['complete'] = $complete
            if ($complete) {
                $set = Get-HybridFindingSet -RunDir $t.Dir -Cache $ctx.Cache -EnrichOn (Test-HybridEnrichOn $ctx) -KeepKey (Get-HybridEnrichKey $ctx)
                $r['findings'] = Get-HybridFindingSummaries -Set $set
            }
        }
        Request-HybridEnrichment -Context $ctx -Set $set -Run $run
        $r['enrichment'] = Get-HybridEnrichStatus $set
        if ($null -ne $t) { $r['reports'] = Get-HybridReportAvailability -RunDir $t.Dir } else { $r['reports'] = $null }
        return $r
    }
    # Never starts or stops enrichment: only getFindings (the run the page shows) does.
    $h['getFinding'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $d = Get-HybridFindingDetail -RunDir $t.Dir -Index ([int]$a['index']) -Module $ctx.Module -Cache $ctx.Cache -EnrichOn (Test-HybridEnrichOn $ctx) -KeepKey (Get-HybridEnrichKey $ctx)
        return [ordered]@{ finding = $d }
    }
    $h['explainFinding'] = {
        param($a, $ctx)
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmExplain' @{ Finding = (Get-HybridAiFinding $ctx $a) })
    }
    $h['narrateFinding'] = {
        param($a, $ctx)
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmNarrative' @{ Finding = (Get-HybridAiFinding $ctx $a) })
    }
    $h['deobfuscateFinding'] = {
        param($a, $ctx)
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmDeobfuscate' @{ Finding = (Get-HybridAiFinding $ctx $a) })
    }
    $h['remediateFinding'] = {
        param($a, $ctx)
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmRemediate' @{ Finding = (Get-HybridAiFinding $ctx $a) })
    }
    $h['queryFindings'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $set = Get-HybridFindingSet -RunDir $t.Dir -Cache $ctx.Cache -EnrichOn (Test-HybridEnrichOn $ctx) -KeepKey (Get-HybridEnrichKey $ctx)
        if ($null -eq $set -or $set.Raw.Count -eq 0) { throw 'no findings to query' }
        # Plain copies: the cached set stays on this thread.
        $rows = @(foreach ($f in $set.Raw) {
            $o = @{}
            foreach ($n in 'Severity', 'RuleId', 'Title', 'File', 'Confidence') { $o[$n] = ConvertTo-HybridText (Get-HybridField $f $n) }
            $o
        })
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmQuery' @{ Question = [string]$a['question']; Findings = $rows })
    }
    $h['aiSummary'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $set = Get-HybridFindingSet -RunDir $t.Dir -Cache $ctx.Cache -EnrichOn (Test-HybridEnrichOn $ctx) -KeepKey (Get-HybridEnrichKey $ctx)
        if ($null -eq $set -or $set.Raw.Count -eq 0) { throw 'no findings to summarize' }
        # Plain copies: the cached set stays on this thread.
        $rows = @(foreach ($f in $set.Raw) {
            $o = @{}
            foreach ($n in 'Severity', 'RuleId', 'Title', 'File', 'Confidence') { $o[$n] = ConvertTo-HybridText (Get-HybridField $f $n) }
            $o
        })
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkLlmSummary' @{ Findings = $rows })
    }
    # One turn of the interactive Agent tab. Runs Invoke-TcpkAgentConverse off the UI thread on
    # the aiReply channel (as JSON), so the analyst talks to a tool-using agent scoped to the
    # loaded run. The agent reads findings.json for finding questions and the scanned install
    # root for decompile/taint/caller analysis. Action-class tools are returned as a Pending
    # action the page must confirm; the page re-sends the confirmed action in 'confirm'.
    $h['agentConverse'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded -- scan a target first' }
        $target = Get-HybridInstallRoot -Context $ctx -RunDir $t.Dir -Run $t.Run
        if (-not $target) { $target = $t.Dir }
        $params = @{ Target = $target; Message = [string]$a['message']; History = [string]$a['history'] }
        $fj = [IO.Path]::Combine($t.Dir, 'findings.json')
        if ([IO.File]::Exists($fj)) { $params['FindingsPath'] = $fj }
        if ($a['confirm']) { $params['ConfirmAction'] = [string]$a['confirm'] }
        if ($a['aiModel'])  { $params['Model'] = [string]$a['aiModel'] }
        if ($a['aiUrl'])    { $params['BaseUrl'] = [string]$a['aiUrl'] }
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkAgentConverse' $params -AsJson)
    }
    $h['openOutputFolder'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run to open' }
        & $ctx.OpenFolder $t.Dir
        return [ordered]@{ opened = $true }
    }
    $h['exportEvidence'] = {
        param($a, $ctx)
        try { $review = ConvertFrom-HybridJsonText -Json $a['report'] }
        catch { throw 'invalid evidence JSON' }
        if ((Test-HybridIsJsonObject $review) -and $review.schema -ceq 'tcpk.hex.diff.v1') {
            Assert-HybridComparison $review
            $name = 'hex-diff-' + $review.a.sha256.Substring(0,8) + '-' + $review.b.sha256.Substring(0,8) + '.json'
        } else {
            if (-not (Test-HybridIsJsonObject $review) -or $review.schema -cne 'tcpk.hex.v1' -or
                $review.sha256 -isnot [string] -or $review.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
                -not (Test-HybridIsInteger $review.size) -or $review.size -lt 0 -or
                $review.fileName -isnot [string] -or $review.bookmarks -isnot [array] -or
                $review.bookmarks.Count -gt 32) { throw 'invalid evidence record' }
            $ranges = @($review.bookmarks)
            if ($null -ne $review.selection) { $ranges += $review.selection }
            foreach ($range in $ranges) {
                if (-not (Test-HybridIsInteger $range.start) -or -not (Test-HybridIsInteger $range.end) -or
                    $range.start -lt 0 -or $range.end -lt $range.start -or $range.end -ge $review.size) {
                    throw 'invalid evidence range'
                }
            }
            $name = 'hex-review-' + $review.sha256.Substring(0,12) + '.json'
        }
        $dest = & $ctx.SaveFile ([Environment]::GetFolderPath('MyDocuments')) $name 'JSON'
        if (-not $dest) { return [ordered]@{ saved = $null } }
        $dst = [IO.Path]::GetFullPath([string]$dest)
        if ((Test-HybridUncOrDevice $dst) -or [IO.Path]::GetExtension($dst) -ine '.json' -or
            $dst.Substring([IO.Path]::GetPathRoot($dst).Length).Contains(':')) { throw 'Choose a local .json file.' }
        # The browser never supplies a destination. Never overwrite an existing file,
        # including a JSON file currently under review.
        $bytes = [Text.Encoding]::UTF8.GetBytes($a['report'])
        $stream = [IO.File]::Open($dst, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        return [ordered]@{ saved = $dst }
    }
    $h['exportReport'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $name = Get-HybridReportFileName ([string]$a['format'])
        $src = [IO.Path]::Combine($t.Dir, $name)
        if (-not [IO.File]::Exists($src)) { throw 'that report was not generated for this run' }
        $dest = & $ctx.SaveFile $t.Dir $name ([string]$a['format'])
        if (-not $dest) { return [ordered]@{ saved = $null } }
        $saved = Copy-HybridReport -Source $src -Destination ([string]$dest)
        return [ordered]@{ saved = $saved }
    }
    # Decompile a .NET assembly to C# off the UI thread (shares the AI reply runner and the
    # aiReply event; the page correlates by ticket). The assembly is either the one recorded
    # in a finding (index) or a path typed by the page, contained to the scanned app folder.
    $h['decompile'] = {
        param($a, $ctx)
        # A browsed assembly path needs no loaded scan; a finding (index) does. Resolve-HybridAssemblyArg enforces that.
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $search = if ($a.ContainsKey('search')) { ([string]$a['search']).Trim() } else { '' }
        $type   = if ($a.ContainsKey('type'))   { ([string]$a['type']).Trim() }   else { '' }
        $dll = Resolve-HybridAssemblyArg -Context $ctx -CmdArgs $a -RunTarget $t
        # No symbol and no type decompiles the whole assembly; a type decompiles that type;
        # a symbol returns context around the match. Invoke-TcpkDecompile handles each.
        $params = @{ Dll = $dll; Context = 6 }
        if ($search) { $params['Search'] = $search }
        if ($type)   { $params['Type']   = $type }
        return (Start-HybridAiReply $ctx $a 'Invoke-TcpkDecompile' $params -MaxChars 200000 -NoAi)
    }
    # List the managed types in the chosen assembly so the page can show a type picker.
    # Runs in the host (Cecil is fast); Resolve-HybridAssemblyArg rejects native files with a
    # clear message before we get here.
    $h['listTypes'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $dll = Resolve-HybridAssemblyArg -Context $ctx -CmdArgs $a -RunTarget $t
        $types = @(& $ctx.Module { param($p) Get-TcpkDecompileTypeList -Dll $p } $dll)
        return @{ name = [IO.Path]::GetFileName($dll); count = $types.Count; types = $types }
    }
    # Search every method in the same assembly (IL always, C# where the engine is loaded).
    # Runs off the UI thread; the JSON result array comes back on the aiReply channel.
    $h['searchCode'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $pattern = if ($a.ContainsKey('pattern')) { [string]$a['pattern'] } else { '' }
        if (-not $pattern.Trim()) { throw 'enter something to search for' }
        if (-not $a['regex']) { $pattern = [regex]::Escape($pattern) }
        $dll = Resolve-HybridAssemblyArg -Context $ctx -CmdArgs $a -RunTarget $t
        $params = @{ AssemblyPath = $dll; Pattern = $pattern; MaxResults = 200; Source = 'Both' }
        if ($a['caseSensitive']) { $params['CaseSensitive'] = $true }
        return (Start-HybridAiReply $ctx $a 'Search-TcpkDecompiledCode' $params -AsJson -MaxChars 600000 -NoAi)
    }
    # List the managed .NET assemblies under the scanned target folder so the page can pick
    # one to decompile or search, instead of only a finding's DLL or a hand-typed path. Paths
    # come back relative to the install root, which is exactly what decompile/searchCode take.
    $h['listAssemblies'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $root = Get-HybridInstallRoot -Context $ctx -RunDir $t.Dir -Run $t.Run
        if (-not $root) { throw 'this run has no recorded install folder to scan for assemblies' }
        $found = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.dll' -or $_.Extension -eq '.exe' } |
            Select-Object -First 1500)
        $items = New-Object System.Collections.Generic.List[string]
        foreach ($f in $found) {
            if (-not (Test-HybridManagedPe $f.FullName)) { continue }
            $rel = $f.FullName.Substring($root.Length).TrimStart([char]'\', [char]'/')
            [void]$items.Add($rel)
            if ($items.Count -ge 500) { break }
        }
        return @{ root = $root; items = @($items | Sort-Object) }
    }
    # --- Toolbox: standalone offline utilities (no network, no target) ---
    $h['toolJwtDecode'] = {
        param($a, $ctx)
        $tok = [string]$a['token']
        $parts = $tok.Split('.')
        if ($parts.Count -lt 2) { return @{ text = 'Not a 3-segment JWT (opaque or malformed token).' } }
        $sb = [Text.StringBuilder]::new()
        try { $hdr = (ConvertFrom-HybridB64Url $parts[0]) | ConvertFrom-Json } catch { return @{ text = 'JWT header is not valid base64url JSON.' } }
        $alg = [string]$hdr.alg
        [void]$sb.AppendLine("alg: $alg")
        [void]$sb.AppendLine('header:'); [void]$sb.AppendLine(($hdr | ConvertTo-Json -Depth 8))
        $payload = $null
        try { $payload = (ConvertFrom-HybridB64Url $parts[1]) | ConvertFrom-Json; [void]$sb.AppendLine('payload:'); [void]$sb.AppendLine(($payload | ConvertTo-Json -Depth 8)) } catch { [void]$sb.AppendLine('payload: (not valid base64url JSON)') }
        if ($payload) {
            foreach ($tc in 'exp', 'iat', 'nbf') {
                $v = $payload.$tc
                if ($v) { try { [void]$sb.AppendLine("$tc = $([DateTimeOffset]::FromUnixTimeSeconds([int64]$v).LocalDateTime)") } catch { } }
            }
        }
        if ($alg -match '^(?i)none$') { [void]$sb.AppendLine('FLAG: alg=none -- signature is not verified; the token is forgeable (CWE-347).') }
        elseif ($alg -match '^(?i)HS(256|384|512)$') { [void]$sb.AppendLine('FLAG: HMAC alg -- crackable if the secret is weak. Try JWT crack.') }
        if ($payload -and $payload.exp) { try { if ([DateTimeOffset]::FromUnixTimeSeconds([int64]$payload.exp) -lt [DateTimeOffset]::Now) { [void]$sb.AppendLine('FLAG: token is expired.') } } catch { } }
        return @{ text = $sb.ToString().TrimEnd() }
    }
    $h['toolHash'] = {
        param($a, $ctx)
        $path = if ($a.ContainsKey('path')) { [string]$a['path'] } else { '' }
        if ($path) {
            if (-not [IO.File]::Exists($path)) { throw 'file not found' }
            $bytes = [IO.File]::ReadAllBytes($path)
            $head = [IO.Path]::GetFileName($path)
        } else {
            $bytes = [Text.Encoding]::UTF8.GetBytes([string]$a['text'])
            $head = ''
        }
        $hashes = Get-HybridToolHashes -Bytes $bytes
        $lines = foreach ($k in $hashes.Keys) { '{0,-7} {1}' -f $k, $hashes[$k] }
        $text = ($lines -join "`n")
        if ($head) { $text = "$head`n$text" }
        return @{ text = $text }
    }
    $h['toolEncode'] = {
        param($a, $ctx)
        try { $out = Convert-HybridToolText -Text ([string]$a['text']) -Op ([string]$a['op']) }
        catch { return @{ text = "error: $($_.Exception.Message)" } }
        return @{ text = [string]$out }
    }
    $h['toolCert'] = {
        param($a, $ctx)
        $rep = Get-HybridToolCertReport -Path ([string]$a['path'])
        if ($rep.Error) { return @{ text = $rep.Error } }
        $t = $rep.Text
        if ($rep.Flags -and $rep.Flags.Count) { $t += "`n" + (($rep.Flags | ForEach-Object { "FLAG: $_" }) -join "`n") } else { $t += "`nNo weak-hash or expiry flags." }
        return @{ text = $t }
    }
    # JWT crack is exploit-gated. It is a local, offline dictionary test of the token's own
    # HMAC; the module gate is enabled inside the engine scope only. The bridge allowlist still
    # bounds what the page can call, so no other gated cmdlet becomes reachable.
    $h['toolJwtCrack'] = {
        param($a, $ctx)
        $tok = [string]$a['token']
        $findings = @(& $ctx.Module { param($t) try { Enable-TcpkExploit -Acknowledge *> $null } catch { }; Invoke-TcpkJwtCrack -Token $t } $tok)
        if (-not $findings -or $findings.Count -eq 0) { return @{ text = 'No result.' } }
        $lines = foreach ($f in $findings) {
            $line = '[' + [string]$f.Severity + '] ' + [string]$f.Title
            if ($f.Evidence) { $line += "`n    " + [string]$f.Evidence }
            if ($f.Impact) { $line += "`n    impact: " + [string]$f.Impact }
            $line
        }
        return @{ text = ($lines -join "`n") }
    }
    $h['procList'] = {
        param($a, $ctx)
        return (Get-HybridProcList)
    }
    $h['procSnapshot'] = {
        param($a, $ctx)
        $mf = ''
        if ($a.ContainsKey('modFilter')) { $mf = [string]$a['modFilter'] }
        return (Get-HybridProcSnapshot -ProcId ([int]$a['pid']) -ModFilter $mf)
    }
    $h['pcapAnalyze'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        $kl = if ($a.ContainsKey('keylog') -and [string]$a['keylog']) { Assert-HybridTargetPath $a['keylog'] } else { '' }
        $rk = if ($a.ContainsKey('rsa') -and [string]$a['rsa']) { Assert-HybridTargetPath $a['rsa'] } else { '' }
        return (Start-HybridPcapJob -Context $ctx -Mode 'analyze' -Pcap $p -KeylogFile $kl -RsaKeyFile $rk)
    }
    $h['pcapSearch'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        $kl = if ($a.ContainsKey('keylog') -and [string]$a['keylog']) { Assert-HybridTargetPath $a['keylog'] } else { '' }
        $rk = if ($a.ContainsKey('rsa') -and [string]$a['rsa']) { Assert-HybridTargetPath $a['rsa'] } else { '' }
        $proto = ''
        if ($a.ContainsKey('protocol') -and [string]$a['protocol']) {
            $allowed = @('http', 'dns', 'tls', 'smtp', 'ftp', 'ssh', 'btle', 'btl2cap', 'zbee_nwk', 'wpan')
            if ($allowed -notcontains [string]$a['protocol']) { throw 'unknown protocol filter' }
            $proto = [string]$a['protocol']
        }
        return (Start-HybridPcapJob -Context $ctx -Mode 'search' -Pcap $p -Query ([string]$a['query']) -Regex:([bool]$a['regex']) -KeylogFile $kl -RsaKeyFile $rk -Protocol $proto)
    }
    $h['asarAnalyze'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        $out = Join-Path ([string]$ctx.Root) ('asar-extract' + [IO.Path]::DirectorySeparatorChar + 'a-' + [guid]::NewGuid().ToString('N'))
        $ctx.AsarDirs[$out] = $true
        return (Start-HybridAsarJob -Context $ctx -Mode 'analyze' -Path $p -OutDir $out)
    }
    $h['asarReadFile'] = {
        param($a, $ctx)
        return (Get-HybridAsarFileText -Context $ctx -Dir ([string]$a['dir']) -Rel ([string]$a['rel']))
    }
    $h['asarHex'] = {
        param($a, $ctx)
        $off = if ($a.ContainsKey('offset')) { [int]$a['offset'] } else { 0 }
        $len = if ($a.ContainsKey('length')) { [int]$a['length'] } else { 2048 }
        return (Get-HybridAsarFileHex -Context $ctx -Dir ([string]$a['dir']) -Rel ([string]$a['rel']) -Offset $off -Length $len)
    }
    $h['asarSearch'] = {
        param($a, $ctx)
        $dir = [string]$a['dir']
        if (-not $ctx.AsarDirs.ContainsKey($dir)) { throw 'unknown extract dir -- analyse the archive first' }
        return (Start-HybridAsarJob -Context $ctx -Mode 'search' -OutDir $dir -Query ([string]$a['query']) -Regex:([bool]$a['regex']))
    }
    $h['asarNpmAudit'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        return (Start-HybridAsarJob -Context $ctx -Mode 'audit' -Path $p)
    }
    $h['depScanDir'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        return (Get-HybridPeFiles -Dir $p)
    }
    $h['depTree'] = {
        param($a, $ctx)
        $p = Assert-HybridTargetPath $a['path']
        $d = if ($a.ContainsKey('depth')) { [int]$a['depth'] } else { 3 }
        return (Start-HybridAiReply -Context $ctx -CmdArgs $a -Command 'Get-TcpkDependencyTree' -Params @{ Path = $p; MaxDepth = $d } -AsJson -NoAi)
    }
    $h['decompileMethods'] = {
        param($a, $ctx)
        # List one type's methods with annotations (visibility, static, return, IL size). Cecil
        # is fast and the module holds it, so this runs in the host, not a background job.
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $dll = Resolve-HybridAssemblyArg -Context $ctx -CmdArgs $a -RunTarget $t
        $type = if ($a.ContainsKey('type')) { ([string]$a['type']).Trim() } else { '' }
        if (-not $type) { throw 'choose a type first' }
        $methods = @(& $ctx.Module {
            param($dll, $type)
            $asm = Get-TcpkCecilAssembly -DllPath $dll
            if (-not $asm) { return @() }
            $out = New-Object System.Collections.Generic.List[object]
            foreach ($ty in $asm.MainModule.GetTypes()) {
                if ([string]$ty.FullName -ne $type) { continue }
                foreach ($m in $ty.Methods) {
                    $sig = ($m.Parameters | ForEach-Object { $_.ParameterType.Name }) -join ', '
                    $vis = if ($m.IsPublic) { 'public' } elseif ($m.IsFamily) { 'protected' } elseif ($m.IsAssembly) { 'internal' } elseif ($m.IsPrivate) { 'private' } else { 'other' }
                    $out.Add([ordered]@{
                        name         = [string]$m.Name
                        signature    = ('{0}({1})' -f $m.Name, $sig)
                        ret          = [string]$m.ReturnType.Name
                        instructions = if ($m.HasBody) { $m.Body.Instructions.Count } else { 0 }
                        static       = [bool]$m.IsStatic
                        visibility   = $vis
                        abstract     = [bool]$m.IsAbstract
                    })
                }
                break
            }
            $out.ToArray()
        } $dll $type)
        return [ordered]@{ type = $type; count = @($methods).Count; methods = @($methods) }
    }
    $h['decompileIl'] = {
        param($a, $ctx)
        # Disassemble one method (all overloads of that name in the type) to IL text.
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $dll = Resolve-HybridAssemblyArg -Context $ctx -CmdArgs $a -RunTarget $t
        $type = if ($a.ContainsKey('type')) { ([string]$a['type']).Trim() } else { '' }
        $method = if ($a.ContainsKey('method')) { ([string]$a['method']).Trim() } else { '' }
        if (-not $type -or -not $method) { throw 'choose a type and a method' }
        $il = & $ctx.Module {
            param($dll, $type, $method)
            $asm = Get-TcpkCecilAssembly -DllPath $dll
            if (-not $asm) { return '' }
            $sb = New-Object Text.StringBuilder
            foreach ($ty in $asm.MainModule.GetTypes()) {
                if ([string]$ty.FullName -ne $type) { continue }
                foreach ($m in $ty.Methods) {
                    if ([string]$m.Name -ne $method) { continue }
                    $sig = ($m.Parameters | ForEach-Object { $_.ParameterType.Name }) -join ', '
                    $n = if ($m.HasBody) { $m.Body.Instructions.Count } else { 0 }
                    [void]$sb.AppendLine(('// {0}::{1}({2}) -- returns {3}, {4} instruction(s)' -f $ty.FullName, $m.Name, $sig, $m.ReturnType.Name, $n))
                    if (-not $m.HasBody) { [void]$sb.AppendLine('  (no body: abstract, extern or interface method)'); [void]$sb.AppendLine(''); continue }
                    foreach ($ins in $m.Body.Instructions) {
                        $op = $ins.OpCode.Name
                        $arg = if ($null -ne $ins.Operand) { ' ' + [string]$ins.Operand } else { '' }
                        [void]$sb.AppendLine(('  IL_{0:x4}: {1,-11}{2}' -f $ins.Offset, $op, $arg))
                        if ($sb.Length -gt 200000) { [void]$sb.AppendLine('  ... (truncated)'); break }
                    }
                    [void]$sb.AppendLine('')
                    if ($sb.Length -gt 200000) { break }
                }
                break
            }
            $sb.ToString()
        } $dll $type $method
        if (-not $il) { throw 'no such method in that type, or it has no IL' }
        return [ordered]@{ type = $type; method = $method; il = $il }
    }
    $h['decompilePe'] = {
        param($a, $ctx)
        # Native PE fallback: a file with no .NET metadata cannot be decompiled, so show its PE
        # header, sections and exports instead.
        $p = Assert-HybridTargetPath $a['path']
        $pe = @(& $ctx.Module { param($x) Get-TcpkPeInfo -Path $x } $p)
        if (-not $pe -or @($pe).Count -eq 0) { throw 'could not read PE headers from that file' }
        return [ordered]@{ path = [IO.Path]::GetFileName($p); pe = @($pe) }
    }
    $h['runtimeCatalog'] = {
        param($a, $ctx)
        $map = Get-HybridRuntimeMap
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($id in $map.Keys) {
            $sp = $map[$id]
            $list.Add([ordered]@{
                id           = $id
                title        = $sp.Title
                kind         = $sp.Kind
                needsProcess = ($sp.Kind -eq 'proc' -or $sp.Kind -eq 'mem' -or $sp.Kind -eq 'trace')
                needsPath    = ($sp.Kind -eq 'path')
                timed        = ($sp.Kind -eq 'trace' -or $sp.Kind -eq 'clipboard')
            })
        }
        return [ordered]@{ checks = @($list.ToArray()) }
    }
    $h['runtimeCheck'] = {
        param($a, $ctx)
        $map = Get-HybridRuntimeMap
        $id = [string]$a['check']
        if (-not $map.Contains($id)) { throw 'unknown runtime check' }
        $sp = $map[$id]
        $kind = [string]$sp.Kind
        $seconds = if ($a.ContainsKey('seconds')) { [int]$a['seconds'] } else { 30 }
        $target = [string]$a['target']
        if ($kind -eq 'path') {
            $target = Assert-HybridTargetPath $target
        } elseif ($kind -eq 'proc' -or $kind -eq 'mem' -or $kind -eq 'trace') {
            if (-not $target) { throw 'a process name is required for this check' }
            if ($target.Length -gt 260) { throw 'process name too long' }
        }
        return (Start-HybridRuntimeJob -Context $ctx -Fn ([string]$sp.Fn) -Kind $kind -Target $target -Seconds $seconds)
    }
    return $h
}

# Fast managed-PE test: read the COM descriptor data directory (index 14). A native PE has
# RVA 0 there; only managed assemblies belong in the decompiler list. Pure byte reads, so no
# engine call is needed. Mirrors the classic GUI's Test-DecIsManagedPe.
function Test-HybridManagedPe {
    param([Parameter(Mandatory)][string]$Path)
    $fs = $null; $br = $null
    try {
        $fs = [IO.File]::OpenRead($Path)
        if ($fs.Length -lt 0x80) { return $false }
        $br = [IO.BinaryReader]::new($fs)
        $fs.Position = 0x3C
        $peOff = $br.ReadInt32()
        if ($peOff -le 0 -or $peOff -gt ($fs.Length - 24)) { return $false }
        $fs.Position = $peOff
        if ($br.ReadUInt32() -ne 0x00004550) { return $false }          # 'PE\0\0'
        $fs.Position = $peOff + 24
        $magic = $br.ReadUInt16()                                        # 0x10B PE32 / 0x20B PE32+
        $ddStart = $peOff + 24 + 96
        if ($magic -eq 0x20B) { $ddStart = $peOff + 24 + 112 }
        $comOff = $ddStart + (14 * 8)                                    # data directory 14
        if (($comOff + 4) -gt $fs.Length) { return $false }
        $fs.Position = $comOff
        return ($br.ReadUInt32() -ne 0)
    } catch { return $false }
    finally {
        if ($br) { $br.Dispose() }
        if ($fs) { $fs.Dispose() }
    }
}

# Resolve the .NET assembly a decompile or code-search command targets: the DLL recorded in
# a finding (index), or a path typed by the page contained to the scanned app folder. Throws
# a page-safe message on anything invalid. Shared so both commands apply the same containment.
function Resolve-HybridAssemblyArg {
    param(
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][hashtable]$CmdArgs,
        [hashtable]$RunTarget
    )
    $installRoot = if ($RunTarget) { Get-HybridInstallRoot -Context $Context -RunDir $RunTarget.Dir -Run $RunTarget.Run } else { $null }
    $hasIndex = $CmdArgs.ContainsKey('index') -and $null -ne $CmdArgs['index']
    if ($hasIndex) {
        if (-not $RunTarget) { throw 'a finding needs a loaded scan; browse to an assembly instead' }
        $detail = Get-HybridFindingDetail -RunDir $RunTarget.Dir -Index ([int]$CmdArgs['index']) -Module $Context.Module -Cache $Context.Cache -EnrichOn (Test-HybridEnrichOn $Context) -KeepKey (Get-HybridEnrichKey $Context)
        $dll = Get-HybridDllFromFinding $detail.file
        if (-not $dll) { throw 'that finding is not tied to a .NET assembly on disk' }
        if ($installRoot) { $dll = Assert-HybridFileUnderRoot -Root $installRoot -File $dll }
    } else {
        $path = if ($CmdArgs.ContainsKey('path')) { ([string]$CmdArgs['path']).Trim() } else { '' }
        if (-not $path) { throw 'browse to a .NET assembly first' }
        if ([IO.Path]::IsPathRooted($path)) {
            # An absolute path is one the operator chose through the host file dialog, so it is
            # used as picked. A scan need not be loaded, and the file may sit anywhere.
            $dll = $path
        } elseif ($installRoot) {
            $dll = Assert-HybridFileUnderRoot -Root $installRoot -File ([IO.Path]::Combine($installRoot, $path))
        } else {
            throw 'browse to a .NET assembly, or load a scan first'
        }
    }
    $ext = [IO.Path]::GetExtension($dll)
    if ($ext -ine '.dll' -and $ext -ine '.exe') { throw 'only .dll or .exe assemblies can be decompiled' }
    if (-not [IO.File]::Exists($dll)) { throw 'that assembly was not found on disk' }
    if (-not (Test-HybridManagedPe -Path $dll)) {
        throw "$([IO.Path]::GetFileName($dll)) is a native file with no .NET metadata, so it cannot be decompiled. Pick a managed .NET assembly (one listed by Scan target for assemblies)."
    }
    return $dll
}

# --- timer tick and shutdown --------------------------------------------------------------

# Removes parked jobs that have reached a final state. Returns how many are still parked.
function Remove-HybridParkedJobs {
    param([Parameter(Mandatory)][hashtable]$Context)
    $keep = New-Object System.Collections.Generic.List[object]
    foreach ($j in @($Context.Parked.ToArray())) {
        if (Test-HybridJobTerminal (Get-HybridJobState $j)) {
            try { Remove-Job -Job $j -Force -ErrorAction SilentlyContinue } catch { }
        } else { $keep.Add($j) }
    }
    $Context.Parked.Clear()
    foreach ($j in $keep) { $Context.Parked.Add($j) }
    return $Context.Parked.Count
}

# One tick of the host timer. Posts the events and returns $true while the timer is still
# needed (a scan or an enrichment runs, or a parked job or runspace has not stopped yet).
function Invoke-HybridTick {
    param([Parameter(Mandatory)][hashtable]$Context)
    $scan = $Context.Scan
    if (Test-HybridScanActive $scan) {
        foreach ($e in @(Step-HybridScan -Scan $scan)) { Send-HybridContextEvent -Context $Context -Event $e }
        if ($null -ne $scan.ParkedJob) { $Context.Parked.Add($scan.ParkedJob); $scan['ParkedJob'] = $null }
    }
    foreach ($e in @(Step-HybridEnrichment -Context $Context)) { Send-HybridContextEvent -Context $Context -Event $e }
    $left = Remove-HybridParkedJobs -Context $Context
    Step-HybridAiTest $Context
    Step-HybridAiReplies $Context
    Step-HybridPreview $Context
    $busy = ($null -ne $Context.AiTest) -or ($Context.AiReplies.Count -gt 0) -or ($null -ne $Context.Preview) -or ($null -ne $Context.Enrich) -or ($Context.EnrichParked.Count -gt 0)
    return [bool]((Test-HybridScanActive $Context.Scan) -or $left -gt 0 -or $busy)
}

# Called from FormClosing after the user agreed. Stops the worker and the enrichment,
# removes what can be removed without blocking and deletes the pause flag. Returns $true
# when a job object or an enrichment runspace is still busy, so the host should end the
# process instead of waiting on it.
function Close-HybridContext {
    param([Parameter(Mandatory)][hashtable]$Context)
    Stop-HybridEnrichment -Context $Context -Reason 'the window is closing' -NoEvent
    Stop-HybridAiTest $Context
    foreach ($job in @($Context.AiReplies.ToArray())) { Stop-HybridAiReply $Context $job }
    Stop-HybridPreview $Context
    $busyRunspaces = Remove-HybridParkedEnrichment -Context $Context
    $scan = $Context.Scan
    if ($null -ne $scan) {
        if (Test-HybridScanActive $scan) {
            try { [void](Stop-HybridScan -Scan $scan) } catch { }
            if (-not $scan.KillSent -and $null -ne $scan.Job) {
                try { Stop-Job -Job $scan.Job -ErrorAction SilentlyContinue } catch { }
            }
        }
        if ($null -ne $scan.Job) {
            $j = $scan.Job
            $scan['Job'] = $null
            if (Test-HybridJobTerminal (Get-HybridJobState $j)) {
                try { Remove-Job -Job $j -Force -ErrorAction SilentlyContinue } catch { }
            } else { $Context.Parked.Add($j) }
        }
        if ($null -ne $scan.ParkedJob) { $Context.Parked.Add($scan.ParkedJob); $scan['ParkedJob'] = $null }
        Remove-HybridPauseFlag -Scan $scan
        $scan['Finished'] = $true
    }
    $left = Remove-HybridParkedJobs -Context $Context
    return [bool]($left -gt 0 -or $busyRunspaces -gt 0)
}
