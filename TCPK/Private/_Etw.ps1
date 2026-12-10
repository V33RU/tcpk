#requires -Version 5.1
# Shared ETW capture and analysis for the ProcMon-equivalent runtime checks.
#
# WHY THIS EXISTS. Test-TcpkDllSearchTrace, Test-TcpkFileActivity and Test-TcpkRegistryWrites
# each opened their own logman session, slept, stopped, parsed and deleted the ETL. Two of
# them subscribe to the SAME provider (Microsoft-Windows-Kernel-File), and Invoke-TcpkAudit
# ran all three in sequence at 30 seconds each. So the operator had to exercise the
# application three times to answer three questions about what should have been one window,
# and because the two file captures came from DIFFERENT windows, a DLL probe and the write it
# led to could never be correlated. Capturing once and analysing three ways fixes both.
#
# Capture and analysis are separated here for a second reason. An analyser that is a pure
# function over already-parsed events can be tested: a Pester suite feeds it synthetic records
# with no admin rights, no Windows ETW session and no 30-second wait. The old shape could not
# be tested at all, which is why these two cmdlets shipped with no suite.

function Get-TcpkProcessTreeId {
<#
.SYNOPSIS
    A PID plus every descendant PID currently alive.

.DESCRIPTION
    ETW attributes each event to the PID that raised it. Filtering on the target PID alone
    discards everything a spawned helper, updater or renderer child does, which for a modern
    thick client can be most of the interesting activity. ProcMon shows the tree; so should we.

    KNOWN LIMIT, stated rather than hidden: this is a snapshot. A child that both starts and
    exits inside the capture window appears in neither the start nor the stop snapshot. Callers
    take the union of a before and after call. When the session also carries the Kernel-Process
    provider, Read-TcpkEtwEvents -FollowChildren adds every child whose process start event names
    a traced parent, which closes that gap for the window.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [int]$MaxDepth = 6)

    $out = [System.Collections.Generic.HashSet[int]]::new()
    [void]$out.Add($ProcessId)

    $all = $null
    try { $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId) }
    catch { return ,$out }
    if (-not $all.Count) { return ,$out }

    $frontier = @($ProcessId)
    for ($d = 0; $d -lt $MaxDepth -and $frontier.Count; $d++) {
        $next = New-Object 'System.Collections.Generic.List[int]'
        foreach ($p in $all) {
            $ppid = [int]$p.ParentProcessId
            if ($frontier -notcontains $ppid) { continue }
            $cpid = [int]$p.ProcessId
            # A PID is reused after the process dies, so a self-parent or an already-seen id
            # would loop forever. Add() returning false is the guard.
            if ($cpid -eq $ppid) { continue }
            if ($out.Add($cpid)) { $next.Add($cpid) }
        }
        $frontier = $next.ToArray()
    }
    # Unary comma: return the HashSet itself, not its enumerated members (a bare 'return $out'
    # makes PowerShell unroll it, so the caller gets an int or object[] instead of the set).
    return ,$out
}

function Start-TcpkEtwCapture {
<#
.SYNOPSIS
    Start ONE logman session carrying every provider a caller needs.

.DESCRIPTION
    Returns a session object, or $null with $Reason set when the session could not start.
    Never throws: a failed capture is a Skipped finding at the call site, not an exception.

.PARAMETER Provider
    One or more provider names or GUIDs. Multiple providers in one session is the entire point.

.PARAMETER Keywords
    Provider name -> keyword mask as logman takes it ('0x50'). A provider not named here is
    enabled with every keyword (0xffffffff), as before.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Provider,
        [string]$Label = 'Trace',
        [hashtable]$Keywords = @{}
    )

    $sess = "TCPK-$Label-$([Guid]::NewGuid().ToString().Substring(0, 8))"
    $etl  = Join-Path (Get-TcpkWorkDir -Kind 'trace') "$sess.etl"
    $kw = {
        param([string]$Name)
        if ($Keywords -and $Keywords.ContainsKey($Name) -and "$($Keywords[$Name])") { return "$($Keywords[$Name])" }
        return '0xffffffff'
    }

    $first = $Provider[0]
    $out = & logman create trace $sess -p $first (& $kw $first) 0xff -o $etl -ets 2>&1
    if ($LASTEXITCODE -ne 0) {
        return [pscustomobject]@{
            Name = $sess; Etl = $etl; Started = $false
            Reason = "logman create exit $LASTEXITCODE : $($out -join ' ')"
        }
    }

    # Providers 2..n are added to the running session. A failure here is not fatal: a capture
    # with one of two providers is degraded, not useless, and the caller is told which are live
    # so a finding can say what it could not see rather than reporting a clean result.
    $live = New-Object 'System.Collections.Generic.List[string]'
    $live.Add($first)
    $failed = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 1; $i -lt $Provider.Count; $i++) {
        $u = & logman update trace $sess -p $Provider[$i] (& $kw $Provider[$i]) 0xff -ets 2>&1
        if ($LASTEXITCODE -eq 0) { $live.Add($Provider[$i]) } else { $failed.Add($Provider[$i]) }
    }

    return [pscustomobject]@{
        Name = $sess; Etl = $etl; Started = $true; Reason = ''
        Providers = $live.ToArray(); FailedProviders = $failed.ToArray()
    }
}

function Stop-TcpkEtwCapture {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Session)
    if (-not $Session -or -not $Session.Started) { return }
    & logman stop $Session.Name -ets 2>&1 | Out-Null
}

# Provider names as Get-WinEvent reports them. Kernel-Registry is enabled by GUID and named by
# Kind 'registry' from its KeyName field, so it needs no entry here.
$script:TcpkEtwFileProvider    = 'Microsoft-Windows-Kernel-File'
$script:TcpkEtwProcessProvider = 'Microsoft-Windows-Kernel-Process'

# ETW FACTS this file relies on (provider manifests, documentation knowledge; verify on a kept
# ETL with 'wevtutil gp Microsoft-Windows-Kernel-File /ge /gm' and the same for Kernel-Process):
#   Kernel-File  12 Create and 30 CreateNewFile carry Irp, FileObject, CreateOptions and FileName,
#                but no result. The result of that request is event 24 OperationEnd, which
#                carries the same Irp, Status and ExtraInformation (the IO_STATUS_BLOCK
#                Information: 2 created, 3 overwritten, 0 superseded, 1 opened). An Irp address
#                is reused once the request completes, so a pair is the create and the FIRST end
#                after it. The end can be raised in another process context than the create.
#                CreateOptions holds the create disposition in its top byte.
#                16 Write, 18 SetDelete and 19 Rename carry FileObject, not a name; 14 Close ends
#                the use of that FileObject. 26 DeletePath and 27 RenamePath carry FilePath.
#                A missing-file probe answered on the fast I/O path may raise no 12 at all
#                (unverified), so a trace without probes is not a clean result.
#   Kernel-Process  1 ProcessStart (ProcessID, ParentProcessID, ImageName), 2 ProcessStop
#                (ProcessID), 5 ImageLoad (ProcessID, ImageName). The payload ProcessID is the
#                process the event is about: a start event is raised by the parent. Keywords
#                0x10 process and 0x40 image.
#   ImageName and FileName are NT paths (\Device\HarddiskVolumeN\...).

# One normalised record from the parts of one event. Pure, so the record shape is testable
# without an ETL.
#   EventId, Kind ('file', 'registry', 'process', 'image', 'other'), ProcessId (the process the
#   event is about), RaisedBy (the process that raised it), Provider, TimeCreated, Path,
#   ValueName, Status, Fields.
# For Kernel-File and Kernel-Registry ProcessId and RaisedBy are the same. For Kernel-Process
# ProcessId is the payload ProcessID.
function New-TcpkEtwRecord {
    [CmdletBinding()]
    param(
        [int]$EventId,
        [AllowEmptyString()][string]$Provider = '',
        [int]$RaisedBy = -1,
        $TimeCreated = $null,
        [hashtable]$Fields = @{}
    )
    if ($null -eq $Fields) { $Fields = @{} }
    $path = $null; $kind = 'other'; $procId = $RaisedBy
    if ($Provider -eq $script:TcpkEtwProcessProvider) {
        if ($EventId -eq 1 -or $EventId -eq 2) { $kind = 'process' }
        elseif ($EventId -eq 5) { $kind = 'image' }
        if ($Fields.ContainsKey('ImageName')) { $path = $Fields['ImageName'] }
        $n = 0
        if ($Fields.ContainsKey('ProcessID') -and [int]::TryParse("$($Fields['ProcessID'])", [ref]$n)) { $procId = $n }
    }
    # Kind records WHICH provider named the path, and it is load-bearing once one session
    # carries two providers. Without it a registry key called ApiToken reaches the file
    # analyser, matches its credential-name pattern, and is reported as a file write.
    elseif ($Fields.ContainsKey('FileName')) { $path = $Fields['FileName']; $kind = 'file' }
    elseif ($Fields.ContainsKey('KeyName')) { $path = $Fields['KeyName']; $kind = 'registry' }

    $val = $null
    if ($Fields.ContainsKey('ValueName')) { $val = $Fields['ValueName'] }
    $st = $null
    if ($Fields.ContainsKey('Status')) { $st = $Fields['Status'] }

    [pscustomobject]@{
        EventId     = $EventId
        Kind        = $kind
        ProcessId   = $procId
        RaisedBy    = $RaisedBy
        Provider    = $Provider
        TimeCreated = $TimeCreated
        Path        = $path
        ValueName   = $val
        Status      = $st
        Fields      = $Fields
    }
}

# A Kernel-File OperationEnd (24). Records without a provider (fixtures) count as Kernel-File.
function Test-TcpkEtwOperationEnd {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)
    if ([int]$Record.EventId -ne 24 -or $Record.Kind -eq 'registry') { return $false }
    $prov = "$($Record.Provider)"
    return (-not $prov -or $prov -eq $script:TcpkEtwFileProvider)
}

# Which records of a capture belong to the traced processes. Pure: the reader feeds it one
# record at a time, in capture order, with one -State for the whole capture:
#   [pscustomobject]@{ Keep = HashSet[int]; Roots = HashSet[int]; Pending = HashSet[string]; Follow = bool }
# Keep grows with -Follow: a process start whose parent is kept adds the child. A stop removes
# the PID again, a root included: Windows gives a free PID to the next process, so a later
# event with it is of an unrelated process unless its start names a kept parent.
# A Kernel-File OperationEnd is kept when it ends a create that was kept, whatever process
# raised it: pairing happens before filtering, so a completion in another context is not lost.
function Test-TcpkEtwKeep {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)]$State)
    $f = $Record.Fields
    if ($Record.Kind -eq 'process') {
        $procId = [int]$Record.ProcessId
        if ([int]$Record.EventId -eq 1) {
            $parent = 0
            if ($f -and $f.ContainsKey('ParentProcessID')) { [void][int]::TryParse("$($f['ParentProcessID'])", [ref]$parent) }
            if ($State.Keep.Contains($procId)) { return $true }
            if ($State.Follow -and $parent -and $State.Keep.Contains($parent)) { [void]$State.Keep.Add($procId); return $true }
            return $false
        }
        if ($State.Keep.Contains($procId)) {
            [void]$State.Keep.Remove($procId)
            return $true
        }
        return $false
    }
    if ($Record.Kind -eq 'image') { return $State.Keep.Contains([int]$Record.ProcessId) }
    $irp = ''
    if ($f -and $f.ContainsKey('Irp')) { $irp = "$($f['Irp'])".ToLowerInvariant() }
    if (Test-TcpkEtwOperationEnd -Record $Record) {
        return ($irp -and $State.Pending.Remove($irp))
    }
    if (-not $State.Keep.Contains([int]$Record.RaisedBy)) { return $false }
    if ($irp -and $Record.Kind -eq 'file' -and @(12, 30) -contains [int]$Record.EventId) { [void]$State.Pending.Add($irp) }
    return $true
}

# NTSTATUS values as ConvertTo-TcpkEtwUInt32 returns them. Not hex literals: PowerShell reads
# 0xC0000034 as a negative Int32, which never equals the unsigned value.
$script:TcpkNtNameNotFound = [long]3221225524   # 0xC0000034 STATUS_OBJECT_NAME_NOT_FOUND
$script:TcpkNtPathNotFound = [long]3221225530   # 0xC000003A STATUS_OBJECT_PATH_NOT_FOUND
$script:TcpkNtErrorFloor   = [long]3221225472   # 0xC0000000, the first error status

# A 32-bit field as a provider renders it ('0xC0000034', '3221225524', '-1073741772'), as an
# unsigned value: an NTSTATUS, CreateOptions, ExtraInformation. -1 when the text is no number.
function ConvertTo-TcpkEtwUInt32 {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()]$Value)
    $t = "$Value".Trim()
    if (-not $t) { return [long]-1 }
    $n = [long]0
    if ($t.StartsWith('0x', [System.StringComparison]::OrdinalIgnoreCase)) {
        try { $n = [Convert]::ToInt64($t.Substring(2), 16) } catch { return [long]-1 }
    } elseif (-not [long]::TryParse($t, [ref]$n)) { return [long]-1 }
    if ($n -lt 0) { $n = $n + 4294967296 }
    if ($n -lt 0 -or $n -gt 4294967295) { return [long]-1 }
    return $n
}

# '0xC0000034' for a status from ConvertTo-TcpkEtwUInt32, '' for -1.
function Format-TcpkNtStatus {
    [CmdletBinding()]
    param([long]$Status)
    if ($Status -lt 0) { return '' }
    return ('0x{0:X8}' -f $Status)
}

# Pair each Kernel-File create with its OperationEnd by Irp (see ETW FACTS above) and copy the
# result onto the create: Status (normalised text) and Fields['EndInfo']. Running it twice over
# the same records gives the same pairs. A create whose end is not in the capture keeps the
# Status it had (empty from the reader): nothing is guessed. Pure.
function Join-TcpkEtwFileStatus {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Events)
    $open = @{}
    foreach ($ev in @($Events)) {
        if (-not $ev -or -not $ev.Fields -or $ev.Kind -eq 'registry') { continue }
        $f = $ev.Fields
        if (-not $f.ContainsKey('Irp')) { continue }
        $irp = "$($f['Irp'])".ToLowerInvariant()
        if (-not $irp) { continue }
        $id = [int]$ev.EventId
        if ($ev.Kind -eq 'file' -and ($id -eq 12 -or $id -eq 30)) { $open[$irp] = $ev; continue }
        if (-not (Test-TcpkEtwOperationEnd -Record $ev) -or -not $open.ContainsKey($irp)) { continue }
        # The first end after the create is its result: the Irp is free for the next request.
        $cr = $open[$irp]
        $open.Remove($irp)
        $txt = Format-TcpkNtStatus (ConvertTo-TcpkEtwUInt32 $f['Status'])
        if ($txt) { $cr.Status = $txt }
        if ($f.ContainsKey('ExtraInformation')) { $cr.Fields['EndInfo'] = "$($f['ExtraInformation'])" }
    }
}

function Read-TcpkEtwEvents {
<#
.SYNOPSIS
    Parse an ETL once into normalised records that every analyser can read.

.DESCRIPTION
    One pass, one shape (New-TcpkEtwRecord). Each record carries EventId, Kind, ProcessId,
    RaisedBy, Provider, TimeCreated, the promoted fields the analysers use (Path, ValueName,
    Status), and Fields for anything else the provider emitted.

    Path is FileName for the file provider, KeyName for the registry provider and ImageName for
    the process provider, because every consumer wants "the thing that was touched".

    A Kernel-File create gets the Status of its OperationEnd (Join-TcpkEtwFileStatus). The
    provider never puts the name and the result on one event, so without this pairing a rule
    that needs both never fires on a real capture.

.PARAMETER ProcessIds
    Keep only events about these PIDs. Pass the process tree, not a single id.

.PARAMETER FollowChildren
    With the Kernel-Process provider in the session: also keep every process started during the
    window by a kept process, and its events.

.PARAMETER Stats
    A hashtable of the caller that gets Events (read from the ETL), Parsed and Truncated
    ($true when the time budget of the check ran out before every event was read).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Etl,
        $ProcessIds,
        [switch]$AllProcesses,
        [switch]$FollowChildren,
        [hashtable]$Stats = @{}
    )

    $out = New-Object 'System.Collections.Generic.List[object]'
    if (-not (Test-Path -LiteralPath $Etl)) { return $out }

    # Deliberately not caught. A parse failure has to reach the caller, which decides to keep
    # the .etl and say so in a Skipped finding.
    $events = Get-WinEvent -Path $Etl -Oldest -ErrorAction Stop

    # A copy: the set grows with -FollowChildren and the caller's set stays as it was given.
    $state = [pscustomobject]@{
        Keep    = (New-Object 'System.Collections.Generic.HashSet[int]')
        Roots   = (New-Object 'System.Collections.Generic.HashSet[int]')
        Pending = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
        Follow  = [bool]$FollowChildren
    }
    foreach ($x in @($ProcessIds)) {
        $n = 0
        if ($null -ne $x -and [int]::TryParse("$x", [ref]$n)) { [void]$state.Keep.Add($n); [void]$state.Roots.Add($n) }
    }
    if (-not $AllProcesses -and -not $state.Keep.Count) { return $out }

    $Stats['Events'] = @($events).Count
    $Stats['Parsed'] = 0
    $Stats['Truncated'] = $false
    $done = 0
    foreach ($e in $events) {
        $done++
        if (($done % 1000) -eq 0 -and (Test-TcpkCheckBudgetExpired)) {
            Write-Verbose "Read-TcpkEtwEvents: time budget used up after $done of $($Stats['Events']) events; the rest was not read"
            $Stats['Truncated'] = $true
            break
        }
        $prov = "$($e.ProviderName)"
        $id = [int]$e.Id
        $hdr = -1
        try { if ($null -ne $e.ProcessId) { $hdr = [int]$e.ProcessId } } catch { $hdr = -1 }
        # Cheap skip before the XML parse: an event of another process that neither ends a
        # create nor starts a process. Kernel-Process events name their process in the payload.
        if (-not $AllProcesses -and $hdr -ge 0 -and $prov -ne $script:TcpkEtwProcessProvider -and
            -not ($id -eq 24 -and $prov -eq $script:TcpkEtwFileProvider) -and -not $state.Keep.Contains($hdr)) { continue }

        $xml = $null
        try { $xml = [xml]$e.ToXml() } catch { continue }
        try { $hdr = [int]($xml.Event.System.Execution.ProcessID) } catch { continue }

        $fields = @{}
        try {
            foreach ($d in $xml.Event.EventData.Data) {
                $n = "$($d.Name)"
                if ($n) { $fields[$n] = "$($d.'#text')" }
            }
        } catch { Write-Verbose "Read-TcpkEtwEvents: event $id of ${prov}: EventData not read ($($_.Exception.Message))" }

        # Some builds emit the MOF message string instead of structured EventData. The registry
        # cmdlet already carried this fallback; it belongs here so every consumer gets it.
        if (-not $fields.Count -and $e.Message) {
            foreach ($k in 'FileName', 'KeyName', 'ValueName', 'Status') {
                if ($e.Message -match ($k + '\s*:\s*(.+?)(?:\r?\n|$)')) { $fields[$k] = $matches[1].Trim() }
            }
        }

        $Stats['Parsed'] = [int]$Stats['Parsed'] + 1
        $rec = New-TcpkEtwRecord -EventId $id -Provider $prov -RaisedBy $hdr -TimeCreated $e.TimeCreated -Fields $fields
        if (-not $AllProcesses -and -not (Test-TcpkEtwKeep -Record $rec -State $state)) { continue }
        $out.Add($rec)
    }
    Join-TcpkEtwFileStatus -Events $out.ToArray()
    return $out
}

# PID -> image of every process start in the records, as the provider names it (NT path).
function Get-TcpkEtwProcessImages {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Events)
    $map = @{}
    foreach ($ev in @($Events)) {
        if (-not $ev -or $ev.Kind -ne 'process' -or [int]$ev.EventId -ne 1 -or -not "$($ev.Path)") { continue }
        $map[[int]$ev.ProcessId] = "$($ev.Path)"
    }
    return $map
}

# PIDs whose last process event in the records is a stop: the process exited inside the window.
# Windows gives a free PID to the next process, so a live process with that PID after the capture
# is another one, whatever its start time, and its token says nothing about the traced one.
function Get-TcpkEtwExitedIds {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Events)
    $out = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($ev in @($Events)) {
        if (-not $ev -or $ev.Kind -ne 'process') { continue }
        if ([int]$ev.EventId -eq 2) { [void]$out.Add([int]$ev.ProcessId) }
        elseif ([int]$ev.EventId -eq 1) { [void]$out.Remove([int]$ev.ProcessId) }
    }
    return ,$out
}

# The account and integrity level of each live process of a trace, read from its token while it
# runs. Windows only; off Windows nothing is added. Returns -Into: PID -> [pscustomobject]@{
# Context (Get-TcpkProcessLoaderContext); Image; Name }. A PID whose process has exited is left
# out, and so is one whose process started after -NotAfter: the PID was reused by another
# process, whose token says nothing about the traced one. Read the tree before the capture
# starts and the processes that appeared in it right after it stops.
function Get-TcpkEtwProcessContexts {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$ProcessIds,
        [datetime]$NotAfter = [datetime]::MaxValue,
        [hashtable]$Into = @{},
        $DriveMap = $null,
        [int]$Max = 256
    )
    if (-not (Test-TcpkIsWindows)) { return $Into }
    $n = 0
    foreach ($x in @($ProcessIds)) {
        $procId = 0
        if ($null -eq $x -or -not [int]::TryParse("$x", [ref]$procId) -or $procId -le 4) { continue }
        if ($Into.ContainsKey($procId)) { continue }
        if ($n -ge $Max -or (Test-TcpkCheckBudgetExpired)) {
            Write-Verbose "Get-TcpkEtwProcessContexts: stopped after $n processes (cap $Max or time budget); the rest count as not read"
            break
        }
        $n++
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if (-not $p) { Write-Verbose "Get-TcpkEtwProcessContexts: PID $procId has exited, its account is not read"; continue }
        $start = $null
        try { $start = $p.StartTime } catch { $start = $null }
        if ($start -and $start -gt $NotAfter) { Write-Verbose "Get-TcpkEtwProcessContexts: PID $procId was reused after the window"; continue }
        $image = "$(Get-TcpkProcessImagePath -Process $p)"
        if ($image) {
            $loc = Resolve-TcpkModuleLocation -Path $image -Device '' -DriveMap $DriveMap
            if ($loc.State -eq 'local') { $image = $loc.File } else { $image = '' }
        }
        $ctx = Get-TcpkProcessLoaderContext -Process $p -Image $image
        $Into[$procId] = [pscustomobject]@{ Context = $ctx; Image = $image; Name = "$($p.Name)" }
    }
    return $Into
}

function Test-TcpkEtwPathFilter {
<#
.SYNOPSIS
    Operator-supplied -Include / -Exclude, applied on top of a check's own rules.

.DESCRIPTION
    ProcMon's value is not that it sees events, it is that you can narrow to the ones you care
    about. Every one of these checks shipped with its filter hardcoded, so an operator chasing
    one directory had no way to say so and no way to silence a chatty logger.

    Semantics, chosen to match what an operator expects rather than what is easiest:
      - No -Include: everything the check's own rules matched stays.
      - -Include given: the path must match at least ONE include pattern.
      - -Exclude always wins over -Include, because silencing noise is the more common intent
        and an exclusion that could be overridden by an inclusion is not a silencer.
    Patterns are regexes, case-insensitive. An invalid pattern returns $true rather than
    silently dropping every event, so a typo cannot manufacture a clean result.
#>
    [CmdletBinding()]
    param(
        [string]$Path,
        [string[]]$Include,
        [string[]]$Exclude
    )
    if (-not $Path) { return $false }

    if ($Exclude) {
        foreach ($rx in $Exclude) {
            if (-not $rx) { continue }
            try { if ($Path -match $rx) { return $false } } catch { return $true }
        }
    }
    if ($Include) {
        $hit = $false
        foreach ($rx in $Include) {
            if (-not $rx) { continue }
            try { if ($Path -match $rx) { $hit = $true; break } } catch { return $true }
        }
        if (-not $hit) { return $false }
    }
    return $true
}

function Remove-TcpkEtl {
<#
.SYNOPSIS
    Delete a capture unless the caller asked to keep it, and say where it is when kept.

.DESCRIPTION
    Every one of these captures costs a human 30 seconds of exercising an application, and the
    old code deleted the ETL unconditionally including on a PARSE FAILURE, which is exactly the
    case where an operator most wants the file. -KeepEtl exists so the capture can be re-read
    with tracerpt or Windows Performance Analyzer instead of being re-recorded.
#>
    [CmdletBinding()]
    param([string]$Etl, [switch]$Keep)
    if (-not $Etl -or -not (Test-Path -LiteralPath $Etl)) { return '' }
    if ($Keep) { return $Etl }
    Remove-Item -LiteralPath $Etl -Force -ErrorAction SilentlyContinue
    return ''
}
