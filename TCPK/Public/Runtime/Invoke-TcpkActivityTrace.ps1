function Invoke-TcpkActivityTrace {
<#
.SYNOPSIS
    E24. One ETW capture window, analysed five ways: DLL probes, file writes, registry writes,
    module loads and privileged writes in directories other users control.

.DESCRIPTION
    The ProcMon-equivalent entry point. Starts a SINGLE logman session carrying the kernel
    file, kernel registry and kernel process providers, waits while the operator exercises the
    target, then runs the analysers over the one capture.

    The account each traced process runs as is read from its token while it runs: the tree
    before the capture starts, and every process that appeared in the window right after it
    stops. A process that exited before that is reported with an account that was not read,
    which never carries boundary=true.

    Detection only: nothing is written into, copied to or loaded from a directory the trace
    names. Each rule reads the ACL of the directory and reports who can add files there.

    WHY THIS EXISTS. Test-TcpkDllSearchTrace, Test-TcpkFileActivity and Test-TcpkRegistryWrites
    each opened their own session. The first two subscribe to the SAME provider, and the audit
    ran all three in sequence at 30 seconds each. That cost the operator three separate
    exercise cycles for one question, and because the two file captures came from different
    windows, a DLL probe and the write that followed it could never be correlated. They can now.

    WHAT IT DOES NOT DO. This is not ProcMon. There are no per-event call stacks (that needs a
    kernel driver), and reads and queries are not captured, only creates, writes and probes.
    Where ProcMon shows you everything and asks you to filter, this applies a security rule set
    and reports findings. -Include and -Exclude narrow it further.

    The checks:
      DllSearch         a DLL the process asked a directory for and did not find (the create
                        and its OperationEnd are paired by Irp), where a standard user can
                        create that file. dll-search.name-not-found, always a lead.
      FileWrites        file writes outside the install tree or under credential-like names.
      RegistryWrites    registry writes to credential-like values and persistence keys.
      ImageLoads        modules loaded in the window, short-lived processes included, that a
                        standard user can replace. Graded as Test-TcpkLoadedModulePaths grades.
      PrivilegedWrites  files a LocalSystem, service-account or elevated process created,
                        wrote, deleted or renamed in a directory a standard user can add files
                        to: the precondition of a link redirection. redirect.privileged-write-
                        user-dir, always a lead.

    Requires admin. Exercise the application during the capture window.

.PARAMETER ProcessName
    Process name, with or without .exe.

.PARAMETER ProcessId
    PID to trace.

.PARAMETER Seconds
    Capture duration. Default 30.

.PARAMETER InstallPath
    Install directory. Writes outside this tree are flagged as unexpected output. Inferred from
    the process main module when omitted.

.PARAMETER Include
    Regex patterns. A path must match at least one to be considered. Applied on top of each
    check's own rules, never instead of them.

.PARAMETER Exclude
    Regex patterns. A matching path is dropped. Exclude beats Include: silencing a chatty
    logger is the common intent, and an exclusion that Include could override would not silence.

.PARAMETER IncludeChildren
    Also attribute events raised by child processes of the target, including children that
    start and exit inside the window (from the process start events of the capture). Off by
    default because it widens the result set; on is usually what you want for an app that
    spawns helpers.

.PARAMETER KeepEtl
    Keep the .etl instead of deleting it, and name its path in the summary finding. A capture
    costs 30 seconds of human interaction; re-reading it in Windows Performance Analyzer beats
    re-recording it.

.PARAMETER Check
    Which analysers to run. Default all five.

.EXAMPLE
    Invoke-TcpkActivityTrace -ProcessName MyApp -Seconds 45 -IncludeChildren -KeepEtl

.EXAMPLE
    # Narrow to one directory and silence the app's own log writes
    Invoke-TcpkActivityTrace -ProcessName MyApp -Include '\\ProgramData\\Acme\\' -Exclude '\.log$'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding(DefaultParameterSetName = 'ByName')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName')][string]$ProcessName,
        [Parameter(Mandatory, ParameterSetName = 'ById')][int]$ProcessId,
        [int]$Seconds = 30,
        [string]$InstallPath,
        [string[]]$Include,
        [string[]]$Exclude,
        [switch]$IncludeChildren,
        [switch]$KeepEtl,
        [ValidateSet('DllSearch', 'FileWrites', 'RegistryWrites', 'ImageLoads', 'PrivilegedWrites')]
        [string[]]$Check = @('DllSearch', 'FileWrites', 'RegistryWrites', 'ImageLoads', 'PrivilegedWrites')
    )

    if (-not (Assert-TcpkWindows 'Invoke-TcpkActivityTrace')) { return }
    if (-not (Test-TcpkIsAdmin)) {
        New-TcpkSkippedFinding -RuleId 'activity-trace.skipped-no-admin' `
            -Title 'Activity trace skipped (admin required)'
        return
    }

    $proc = if ($PSCmdlet.ParameterSetName -eq 'ByName') {
        Get-Process -Name ($ProcessName -replace '\.exe$', '') -ErrorAction SilentlyContinue | Select-Object -First 1
    } else {
        Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    }
    if (-not $proc) {
        $who = if ($PSCmdlet.ParameterSetName -eq 'ByName') { $ProcessName } else { "pid $ProcessId" }
        New-TcpkSkippedFinding -RuleId 'activity-trace.no-process' -Title "Process not found: $who"
        return
    }

    $installDir = ''
    if ($InstallPath -and (Test-Path -LiteralPath $InstallPath)) {
        $installDir = (Resolve-Path -LiteralPath $InstallPath).Path.TrimEnd('\').ToLowerInvariant()
    }
    if (-not $installDir) {
        try {
            $mainMod = $proc.MainModule.FileName
            if ($mainMod) { $installDir = (Split-Path -Parent $mainMod).TrimEnd('\').ToLowerInvariant() }
        } catch { }
    }

    # Kernel file and process providers by name, kernel registry provider by GUID (documented,
    # stable across Win10/11). All in ONE session so every event shares a clock and a window.
    # Kernel-Process with the process (0x10) and image (0x40) keywords only: its thread and
    # other keywords would flood the capture.
    $fileProv = 'Microsoft-Windows-Kernel-File'
    $procProv = 'Microsoft-Windows-Kernel-Process'
    $providers = @()
    if ($Check -contains 'DllSearch' -or $Check -contains 'FileWrites' -or $Check -contains 'PrivilegedWrites') { $providers += $fileProv }
    if ($Check -contains 'RegistryWrites') { $providers += '{70EB4F03-C1DE-4F73-A051-33D13D5413BD}' }
    if ($Check -contains 'ImageLoads' -or $IncludeChildren) { $providers += $procProv }
    if (-not $providers.Count) { return }

    $pidsBefore = Get-TcpkProcessTreeId -ProcessId $proc.Id
    $drives = Get-TcpkDosDeviceMap
    $contexts = @{}
    $ctxIds = @($proc.Id)
    if ($IncludeChildren) { $ctxIds = @($pidsBefore) }
    $contexts = Get-TcpkEtwProcessContexts -ProcessIds $ctxIds -Into $contexts -DriveMap $drives
    $sess = Start-TcpkEtwCapture -Provider $providers -Label 'Activity' -Keywords @{ $procProv = '0x50' }
    if (-not $sess.Started) {
        New-TcpkSkippedFinding -RuleId 'activity-trace.etw-start-failed' `
            -Title 'Could not start the activity ETW session' -Reason $sess.Reason
        return
    }

    try {
        Write-Information -MessageData ("  Capturing {0}s of file+registry ETW for {1} (pid {2}) -- exercise the app now..." -f $Seconds, $proc.ProcessName, $proc.Id) -InformationAction Continue
        if ($Seconds -gt 0) { Start-Sleep -Seconds $Seconds }
    } finally {
        Stop-TcpkEtwCapture -Session $sess
    }
    $windowEnd = Get-Date

    # Union of the trees seen before and after. A child that both started and exited inside the
    # window is in neither; -FollowChildren adds it from its process start event.
    $pids = $pidsBefore
    if ($IncludeChildren) {
        foreach ($p in (Get-TcpkProcessTreeId -ProcessId $proc.Id)) { [void]$pids.Add($p) }
    } else {
        $pids = [System.Collections.Generic.HashSet[int]]::new()
        [void]$pids.Add($proc.Id)
    }

    $events = $null
    $readStats = @{}
    try { $events = Read-TcpkEtwEvents -Etl $sess.Etl -ProcessIds $pids -FollowChildren:$IncludeChildren -Stats $readStats }
    catch {
        # Keep the ETL on a parse failure regardless of -KeepEtl. This is precisely the case
        # where the operator wants the file, and the old code deleted it here.
        New-TcpkSkippedFinding -RuleId 'activity-trace.etw-parse-failed' `
            -Title 'Cannot parse the captured ETL' `
            -Reason "$($_.Exception.Message) -- capture retained at $($sess.Etl)"
        return
    }

    # The account of every process that raised an event and was not read before the capture.
    # One that exited inside the window is not read: its PID may belong to another process now.
    $seenIds = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($e in @($events)) { if ($e -and @('file', 'image', 'process') -contains "$($e.Kind)") { [void]$seenIds.Add([int]$e.ProcessId) } }
    $exited = Get-TcpkEtwExitedIds -Events @($events)
    $contexts = Get-TcpkEtwProcessContexts -ProcessIds @($seenIds | Where-Object { -not $exited.Contains($_) }) -NotAfter $windowEnd -Into $contexts -DriveMap $drives
    $children = @($seenIds | Where-Object { -not $pids.Contains($_) }).Count

    if ($readStats['Truncated']) {
        New-TcpkSkippedFinding -RuleId 'activity-trace.read-incomplete' `
            -Title 'Activity trace: the time budget ran out before every captured event was read' `
            -Reason "events=$($readStats['Events']); parsed=$($readStats['Parsed']); not-read=rest of the capture"
    }

    $failed = @($sess.FailedProviders | Where-Object { $_ })
    $lost = @()
    if ($failed -contains $fileProv) { $lost += @('DllSearch', 'FileWrites', 'PrivilegedWrites' | Where-Object { $Check -contains $_ }) }
    if ($failed -contains $procProv -and $Check -contains 'ImageLoads') { $lost += 'ImageLoads' }
    if ($lost.Count) {
        New-TcpkSkippedFinding -RuleId 'activity-trace.provider-failed' `
            -Title "Activity trace: $($lost -join ', ') saw nothing (provider not attached)" `
            -Reason "failed-providers=$($failed -join ','); checks=$($lost -join ',')"
    }

    if ($Check -contains 'DllSearch') {
        ConvertTo-TcpkDllSearchFinding -Events $events -ProcName $proc.ProcessName -Include $Include -Exclude $Exclude -Contexts $contexts -DriveMap $drives
    }
    if ($Check -contains 'FileWrites') {
        ConvertTo-TcpkFileActivityFinding -Events $events -ProcName $proc.ProcessName -InstallDir $installDir -Include $Include -Exclude $Exclude
    }
    if ($Check -contains 'RegistryWrites') {
        ConvertTo-TcpkRegistryFinding -Events $events -ProcName $proc.ProcessName -Include $Include -Exclude $Exclude
    }
    if ($Check -contains 'ImageLoads') {
        ConvertTo-TcpkImageLoadFinding -Events $events -ProcName $proc.ProcessName -Include $Include -Exclude $Exclude -Contexts $contexts -DriveMap $drives
    }
    if ($Check -contains 'PrivilegedWrites') {
        ConvertTo-TcpkPrivilegedWriteFinding -Events $events -ProcName $proc.ProcessName -Include $Include -Exclude $Exclude -Contexts $contexts -DriveMap $drives
    }

    $kept = Remove-TcpkEtl -Etl $sess.Etl -Keep:$KeepEtl

    # State what the window actually saw. Zero findings from a capture that recorded 40,000
    # events means something different from zero findings from a capture that recorded none,
    # and without this line the report cannot tell them apart.
    $ev = "events=$(@($events).Count) pids=$(($pids | Sort-Object) -join ',') children-seen=$children accounts-read=$($contexts.Count) read-complete=$(-not $readStats['Truncated']) seconds=$Seconds providers=$($sess.Providers -join ',')"
    if ($sess.FailedProviders -and $sess.FailedProviders.Count) { $ev += " FAILED-PROVIDERS=$($sess.FailedProviders -join ',')" }
    if ($kept) { $ev += " etl=$kept" }
    New-TcpkFinding -Module 'runtime' -RuleId 'activity-trace.window' `
        -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "Activity trace captured $(@($events).Count) event(s) for $($proc.ProcessName) over ${Seconds}s" `
        -File $proc.ProcessName -Evidence $ev `
        -Description ('Scope line for the capture window. A check that reported nothing over a ' +
            'window that recorded no events was not answered; a check that reported nothing over ' +
            'a window full of events was. Read this before treating any absent finding above as ' +
            'a clean result. If a provider failed to attach it is named here, and the checks ' +
            'depending on it saw nothing at all.') `
        -Fix 'Not a defect. Re-run with a longer -Seconds, with -IncludeChildren, or exercise more of the application if the event count looks low.'
}
