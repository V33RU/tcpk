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

function New-HybridProgressEvent {
    param([Parameter(Mandatory)][hashtable]$Scan, [datetime]$Now = [datetime]::Now)
    $wall = ($Now - $Scan.StartedAt).TotalSeconds
    if ($wall -lt 0) { $wall = 0 }
    $eta = $null
    if ($Scan.Phase -eq 'checks' -and $Scan.Done -ge 3) {
        $paused = [double]$Scan.PausedSeconds
        if ($null -ne $Scan.PausedAt) { $paused += ($Now - $Scan.PausedAt).TotalSeconds }
        $active = [Math]::Max(0.0, $wall - $paused)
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

# Builds the -Target / -OutDir / ... splat for Invoke-TcpkAudit. Discovery only: no AI or
# LLM options, no exploit options, no PackageName lookup.
function New-HybridAuditParams {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$OutDir,
        [Parameter(Mandatory)][string]$PauseFlag,
        [ValidateSet('Quick', 'Standard', 'Full')][string]$ScanProfile = 'Standard',
        [bool]$OnlineCve = $true,
        [AllowNull()][AllowEmptyString()][string]$ProcessName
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
    if ($ProcessName) { $p['ProcessName'] = $ProcessName }
    return $p
}

# The worker. Tags its output the way Get-TcpkWebAuditJobScript (_WebUi.ps1) does:
# TCPKFND records become FND lines, LOGX trace lines are dropped, everything else is LOG.
# WPID goes first, before the module import, so a cancel can find the worker at once.
function Get-HybridJobScript {
    return {
        param($modulePath, $params)
        "WPID`t$PID"
        Import-Module $modulePath -Force -ErrorAction Stop
        Invoke-TcpkAudit @params 6>&1 | ForEach-Object {
            if ($_ -is [string]) { if ($_.StartsWith("TCPKFND`t")) { "FND`t" + $_.Substring(8) } elseif ($_ -notmatch '^LOGX\t') { "LOG`t$_" } }
            elseif ($_ -is [System.Management.Automation.InformationRecord]) { $t = "$_"; if ($t.StartsWith("TCPKFND`t")) { "FND`t" + $t.Substring(8) } elseif ($t -notmatch '^LOGX\t') { "LOG`t$t" } }
            elseif ($null -ne $_ -and $_.GetType().Name -eq 'TcpkFinding') { "FND`t$($_.Severity)`t$($_.Confidence)`t$($_.RuleId)`t$($_.Title)" }
        }
    }
}

function Start-HybridScan {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Target,
        [ValidateSet('Quick', 'Standard', 'Full')][string]$ScanProfile = 'Standard',
        [bool]$OnlineCve = $true,
        [AllowNull()][AllowEmptyString()][string]$ProcessName,
        [scriptblock]$JobStarter,
        [datetime]$Now = [datetime]::Now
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

    $params = New-HybridAuditParams -Target $Target -OutDir $outDir -PauseFlag $flag -ScanProfile $ScanProfile -OnlineCve $OnlineCve -ProcessName $ProcessName
    $total = Get-HybridCheckTotal -AuditFile $layout.AuditFile -HasProcessName ([bool]$ProcessName)
    $scan = New-HybridScanState -Run $run -OutDir $outDir -Target $Target -Total $total -Now $Now
    $scan['PauseFlag'] = $flag
    $scan['Params'] = $params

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
    foreach ($e in @($errs)) { if ($e) { $lines.Add("LOG`t[job error] " + (Get-HybridSafeText ([string]$e) 1000)) } }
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

function Read-HybridFindingsFile {
    param([Parameter(Mandatory)][string]$Path)
    $list = New-Object System.Collections.Generic.List[object]
    if (-not [IO.File]::Exists($Path)) { return , $list.ToArray() }
    $text = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    if (-not $text.Trim()) { return , $list.ToArray() }
    $parsed = ConvertFrom-HybridJsonText -Json $text
    foreach ($f in $parsed) { if ($null -ne $f) { $list.Add($f) } }
    return , $list.ToArray()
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

function Get-HybridRecentRuns {
    param([Parameter(Mandatory)][string]$Root, [int]$Max = 20)
    $names = New-Object System.Collections.Generic.List[string]
    $outRoot = Get-HybridOutRoot -Root $Root
    if (-not [IO.Directory]::Exists($outRoot)) { return , ([object[]]$names.ToArray()) }
    $items = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($d in (New-Object IO.DirectoryInfo($outRoot)).GetDirectories()) {
            if (Get-HybridRunNameProblem $d.Name) { continue }
            $fj = [IO.Path]::Combine($d.FullName, 'findings.json')
            if (-not [IO.File]::Exists($fj)) { continue }
            $items.Add([pscustomobject]@{ Name = $d.Name; Time = [IO.File]::GetLastWriteTimeUtc($fj) })
        }
    } catch { }
    foreach ($i in @($items.ToArray() | Sort-Object -Property Time -Descending | Select-Object -First $Max)) { $names.Add([string]$i.Name) }
    return , ([object[]]$names.ToArray())
}

# Category and CVSS for every finding in one call through the engine module's scope (both
# functions are private to the module). Each value has its own try/catch; anything missing
# stays null.
function Get-HybridEnrichment {
    param($Module, [AllowNull()][AllowEmptyCollection()][object[]]$Findings)
    $n = @($Findings).Count
    $result = New-Object object[] $n
    if ($null -eq $Module -or $n -eq 0) { return , $result }
    $rows = $null
    try {
        $rows = @(& $Module {
            param($fs)
            foreach ($f in $fs) {
                $cat = $null; $cv = $null
                try { $cat = @(Get-TcpkCategoryList -RuleId ([string]$f.RuleId)) } catch { $cat = $null }
                try { $cv = Get-TcpkCvssVector $f } catch { $cv = $null }
                [pscustomobject]@{ Category = $cat; Cvss = $cv }
            }
        } $Findings)
    } catch { $rows = $null }
    if ($null -ne $rows -and $rows.Count -eq $n) {
        for ($i = 0; $i -lt $n; $i++) { $result[$i] = $rows[$i] }
    }
    return , $result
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

# findings.json of one run, parsed and enriched once, then reused until the file changes.
function Get-HybridFindingSet {
    param([Parameter(Mandatory)][string]$RunDir, $Module, [hashtable]$Cache)
    $path = [IO.Path]::Combine($RunDir, 'findings.json')
    if (-not [IO.File]::Exists($path)) { return $null }
    $fi = New-Object IO.FileInfo($path)
    $stamp = '{0}|{1}' -f $fi.LastWriteTimeUtc.Ticks, $fi.Length
    $key = $path.ToLowerInvariant()
    if ($null -ne $Cache -and $Cache.ContainsKey($key) -and $Cache[$key].Stamp -eq $stamp) { return $Cache[$key] }
    $raw = Read-HybridFindingsFile -Path $path
    $enrich = Get-HybridEnrichment -Module $Module -Findings $raw
    $set = @{}
    $set['Stamp'] = $stamp
    $set['Raw'] = $raw
    $set['Enrich'] = $enrich
    if ($null -ne $Cache) {
        if ($Cache.Count -ge 8) { $Cache.Clear() }
        $Cache[$key] = $set
    }
    return $set
}

function Get-HybridCategoryOf {
    param($Enrich)
    if ($null -eq $Enrich) { return , @() }
    return , (ConvertTo-HybridStringList (Get-HybridField $Enrich 'Category'))
}

function Get-HybridCvssScore {
    param($Enrich)
    if ($null -eq $Enrich) { return $null }
    $cv = Get-HybridField $Enrich 'Cvss'
    if ($null -eq $cv) { return $null }
    $s = Get-HybridField $cv 'Score'
    if ($null -eq $s -or "$s" -eq '') { return $null }
    $d = 0.0
    if ([double]::TryParse([string]$s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    return $null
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
    param($Finding, [int]$Index, $Enrich, [AllowNull()][AllowEmptyString()][string]$VerifyHint)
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
    return $o
}

function Get-HybridFindings {
    param([Parameter(Mandatory)][string]$RunDir, $Module, [hashtable]$Cache)
    $list = New-Object System.Collections.Generic.List[object]
    $set = Get-HybridFindingSet -RunDir $RunDir -Module $Module -Cache $Cache
    if ($null -eq $set) { return , $list.ToArray() }
    for ($i = 0; $i -lt $set.Raw.Count; $i++) {
        $list.Add((New-HybridFindingSummary -Finding $set.Raw[$i] -Index $i -Enrich $set.Enrich[$i]))
    }
    return , $list.ToArray()
}

function Get-HybridFindingDetail {
    param([Parameter(Mandatory)][string]$RunDir, [Parameter(Mandatory)][int]$Index, $Module, [hashtable]$Cache)
    $set = Get-HybridFindingSet -RunDir $RunDir -Module $Module -Cache $Cache
    if ($null -eq $set) { throw 'findings are not available for this run yet' }
    if ($Index -lt 0 -or $Index -ge $set.Raw.Count) { throw 'no finding at that index' }
    $f = $set.Raw[$Index]
    $hint = Get-HybridVerifyHint -Module $Module -Finding $f
    return (New-HybridFindingDetail -Finding $f -Index $Index -Enrich $set.Enrich[$Index] -VerifyHint $hint)
}

# --- command handlers ---------------------------------------------------------------------

# The state shared by the handlers and the timer tick. Dialogs, folder opening, the event
# sink and the job starter are injected by the host; the defaults refuse.
function New-HybridContext {
    param([Parameter(Mandatory)][string]$Root, $Module)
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

function Copy-HybridReport {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    $src = [IO.Path]::GetFullPath($Source)
    $dst = [IO.Path]::GetFullPath($Destination)
    if ([string]::Equals($src, $dst, [StringComparison]::OrdinalIgnoreCase)) { return $dst }
    [IO.File]::Copy($src, $dst, $true)
    return $dst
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
    $h['startScan'] = {
        param($a, $ctx)
        if (Test-HybridScanActive $ctx.Scan) { throw 'a scan is already running' }
        $target = Assert-HybridTargetPath $a['target']
        $pn = ''
        if ($a.ContainsKey('processName')) { $pn = [string]$a['processName'] }
        $scan = Start-HybridScan -Root $ctx.Root -Target $target -ScanProfile ([string]$a['profile']) -OnlineCve ([bool]$a['onlineCve']) -ProcessName $pn -JobStarter $ctx.JobStarter
        $ctx['Scan'] = $scan
        $ctx['LastRun'] = $scan.Run
        Send-HybridContextEvent -Context $ctx -Event (New-HybridStateEvent -Scan $scan)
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
    $h['getFindings'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        $r = [ordered]@{ run = $null; outDir = $null; complete = $false }
        $r['findings'] = @()
        if ($null -ne $t) {
            $r['run'] = $t.Run
            $r['outDir'] = $t.Dir
            $running = (Test-HybridScanActive $ctx.Scan) -and ($ctx.Scan.Run -eq $t.Run)
            $complete = (-not $running) -and [IO.File]::Exists([IO.Path]::Combine($t.Dir, 'findings.json'))
            $r['complete'] = $complete
            if ($complete) { $r['findings'] = Get-HybridFindings -RunDir $t.Dir -Module $ctx.Module -Cache $ctx.Cache }
        }
        $r['recentRuns'] = Get-HybridRecentRuns -Root $ctx.Root -Max 20
        if ($null -ne $t) { $r['reports'] = Get-HybridReportAvailability -RunDir $t.Dir } else { $r['reports'] = $null }
        return $r
    }
    $h['getFinding'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run is loaded' }
        $d = Get-HybridFindingDetail -RunDir $t.Dir -Index ([int]$a['index']) -Module $ctx.Module -Cache $ctx.Cache
        return [ordered]@{ finding = $d }
    }
    $h['openOutputFolder'] = {
        param($a, $ctx)
        $t = Resolve-HybridRunTarget -Context $ctx -CmdArgs $a
        if ($null -eq $t) { throw 'no run to open' }
        & $ctx.OpenFolder $t.Dir
        return [ordered]@{ opened = $true }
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
    return $h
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
# needed (a scan runs or a parked job has not finished yet).
function Invoke-HybridTick {
    param([Parameter(Mandatory)][hashtable]$Context)
    $scan = $Context.Scan
    if (Test-HybridScanActive $scan) {
        foreach ($e in @(Step-HybridScan -Scan $scan)) { Send-HybridContextEvent -Context $Context -Event $e }
        if ($null -ne $scan.ParkedJob) { $Context.Parked.Add($scan.ParkedJob); $scan['ParkedJob'] = $null }
    }
    $left = Remove-HybridParkedJobs -Context $Context
    return [bool]((Test-HybridScanActive $Context.Scan) -or $left -gt 0)
}

# Called from FormClosing after the user agreed. Stops the worker, removes what can be
# removed without blocking and deletes the pause flag. Returns $true when a job object is
# still alive, so the host should end the process instead of waiting on it.
function Close-HybridContext {
    param([Parameter(Mandatory)][hashtable]$Context)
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
    return [bool]($left -gt 0)
}
