#requires -Version 5.1
# Analysers for a captured ETW window. Pure functions over normalised records from
# Read-TcpkEtwEvents: no session, no admin, no sleep, therefore testable. The ones that grade a
# directory read its ACL through the shared evaluator (_ObjSecurity.ps1, _AceMasks.ps1); tests
# stand in for those reads.
#
# One capture can be run through all of them. That is the point: a DLL probe that got NAME NOT
# FOUND and the file the app wrote a moment later come from the same window and can be reasoned
# about together, which was impossible when each check recorded its own.
#
# Evidence names the PID that raised the event, which may be a child of the target. Who that
# process runs as comes from -Contexts (Get-TcpkEtwProcessContexts, read from the live token
# during the window). A PID that is not in it was not read: its class is 'unknown', which never
# carries boundary=true.
#
# LOADER FACTS
#   * A DLL loaded by name is searched in a fixed order of directories, and the search stops at
#     the first file of that name (documented). A process that asked directory D for x.dll and got
#     STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034), or STATUS_OBJECT_PATH_NOT_FOUND (0xC000003A) when
#     D does not exist, opens a file of that name in D the next time it asks the same way.
#   * NOT measured: whether the open came from the loader's search or from code that only checks
#     for the file, and whether the next ask goes the same way. So every probe finding stays
#     Inferred. KnownDLLs and API set names are not searched for on disk by the loader, so an
#     open of such a name is not a search step and is left out.
#   * A missing-file probe that the I/O manager answers on its fast path may raise no Create
#     event (unverified ETW behaviour). A trace without probes is therefore not a clean result.

# Where an NT path of a trace is on this host, without opening anything: Resolve-TcpkModuleLocation
# with the path as its own device name. Returns [pscustomobject]@{ State; File; Why }:
#   local       File is the drive-letter path whose ACL can be read
#   network     on a share: never opened, Why names it
#   not-opened  not mapped to a drive of this session (a volume without a letter, a drive table
#               that was not read): Why says which
function Resolve-TcpkEtwPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, $DriveMap)
    $dev = ''
    if ($Path.StartsWith('\Device\', [System.StringComparison]::OrdinalIgnoreCase)) { $dev = $Path }
    $loc = Resolve-TcpkModuleLocation -Path $Path -Device $dev -DriveMap $DriveMap
    $why = "$($loc.Why)"
    if ($loc.State -eq 'network') { $why = "on the share \\$($loc.Server)\$($loc.Share), not opened" }
    elseif ($loc.State -ne 'local' -and -not $why) { $why = 'not mapped to a drive of this session' }
    [pscustomobject]@{ State = "$($loc.State)"; File = "$($loc.File)"; Why = $why }
}

# The -Contexts entry of a PID, or the record of a process whose account was not read.
function Get-TcpkEtwContext {
    [CmdletBinding()]
    param([AllowNull()][hashtable]$Contexts, [int]$ProcessId, [AllowEmptyString()][string]$Name = '')
    if ($Contexts -and $Contexts.ContainsKey($ProcessId)) { return $Contexts[$ProcessId] }
    $ctx = [pscustomobject]@{
        Class = 'unknown'; Sid = ''; ElevatedBy = ''; Sure = $false; Integrity = 'not-read'; Privileged = $false
        Tag = (New-TcpkLoaderContext -Kind 'process' -Name $Name -Class 'unknown').Tag
        Title = ' (account not read)'
        Text = 'The process had exited, or its token could not be read, when the trace ended, so the account it ran as was not established.'
    }
    [pscustomobject]@{ Context = $ctx; Image = ''; Name = $Name }
}

# Display name of a traced PID: its context, else the image its start event named, else -Fallback.
function Get-TcpkEtwProcessName {
    [CmdletBinding()]
    param([AllowNull()][hashtable]$Contexts, [AllowNull()][hashtable]$Images, [int]$ProcessId, [AllowEmptyString()][string]$Fallback = '')
    if ($Contexts -and $Contexts.ContainsKey($ProcessId) -and "$($Contexts[$ProcessId].Name)") { return "$($Contexts[$ProcessId].Name)" }
    if ($Images -and $Images.ContainsKey($ProcessId)) {
        $leaf = Get-TcpkWinPathLeaf "$($Images[$ProcessId])"
        if ($leaf.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) { $leaf = $leaf.Substring(0, $leaf.Length - 4) }
        if ($leaf) { return $leaf }
    }
    return $Fallback
}

# Loader tokens of a context for Evidence, the format of the loaded-module checks.
function Format-TcpkEtwLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [string]$Prefix = 'loader')
    $t = "$Prefix=$($Context.Tag); $Prefix-class=$($Context.Class); integrity=$($Context.Integrity)"
    if ($Context.Class -eq 'elevated') {
        $by = "$($Context.ElevatedBy)"
        if (-not $by) { $by = $(if ($Context.Sure) { 'this-instance' } else { 'not-read' }) }
        $t = "$t; elevated-by=$by"
    }
    return $t
}

# Up to -First items as Evidence text, with the count of the rest.
function Format-TcpkEtwList {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Items, [int]$First = 10)
    $l = @($Items | Where-Object { $_ })
    $t = ConvertTo-TcpkEvidenceText (@($l | Select-Object -First $First) -join ', ') -Max 2000
    if ($l.Count -gt $First) { $t = "$t (+$($l.Count - $First) more)" }
    return $t
}

# KnownDLL names of this host for both bitnesses: the probing process's bitness is not in the event.
function Get-TcpkEtwKnownDllNames {
    [CmdletBinding()]
    param()
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($b in '64', '32') {
        try { foreach ($n in @((Get-TcpkKnownDllSet -Bitness $b).Set)) { if ($n) { [void]$set.Add("$n") } } }
        catch { Write-Verbose "Get-TcpkEtwKnownDllNames: KnownDLLs ($b-bit) not read: $($_.Exception.Message)" }
    }
    return ,$set
}

# 'established-footprint' when -Dir is the directory of the program the process runs, or below
# it, '' otherwise: a directory the search order or the program reached outside its own tree is
# tied to the target by the trace only.
function Get-TcpkEtwAttribution {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Image, [AllowEmptyString()][AllowNull()][string]$Dir)
    $home0 = Get-TcpkWinPathDir "$Image"
    if ($home0.Length -le 3 -or -not $Dir) { return '' }
    if ($Dir.Equals($home0, [System.StringComparison]::OrdinalIgnoreCase) -or (Test-TcpkPathUnderRoots -Path $Dir -Roots @($home0))) { return 'established-footprint' }
    return ''
}

# Per-PID lists the analysers close with: directories nobody else can write, and what was not read.
function Get-TcpkEtwPidBucket {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Map, [int]$ProcessId)
    if (-not $Map.ContainsKey($ProcessId)) {
        $Map[$ProcessId] = [pscustomobject]@{
            Closed = (New-Object 'System.Collections.Generic.List[string]')
            Unread = (New-Object 'System.Collections.Generic.List[string]')
        }
    }
    return $Map[$ProcessId]
}

function ConvertTo-TcpkDllSearchFinding {
<#
.SYNOPSIS
    DLL probes of the traced processes that went to a directory a standard user can add files to.

.DESCRIPTION
    A probe is a Kernel-File create of a *.dll whose OperationEnd (paired by Irp) returned
    NAME NOT FOUND (0xC0000034) or PATH NOT FOUND (0xC000003A). Probes are grouped per process
    and directory, and each directory's ACL is read once (Get-TcpkPlantGrants: a missing
    directory is judged by the right to create it in the nearest existing one).

      dll-search.name-not-found     a standard user can create the probed file. Inferred always:
                                    that the open came from the loader's search is not measured
      dll-search.probe-dirs-closed  INFO, one per process: probed directories nobody else can write
      dll-search.not-evaluated      INFO Skipped, one per process: probes whose directory was not
                                    judged (ACL not read, share, unmapped volume, budget)

    Severity follows the account of the probing process (-Contexts):
      LocalSystem, a service account, a program that always runs elevated     HIGH, boundary=true
      account or reason of elevation not read                                 HIGH, no boundary
      the user who starts it                                                  MEDIUM
      not privileged, and the grant is the one Windows sets in that place     INFO
    The grant is to a group, so a plant by another standard user crosses an account even for a
    process of the user who runs it. A directory no group can write but that is in the profile of
    another user counts for that user, and is INFO when that user is an administrator. The
    profile of the user the process runs as is that user's own.

    Probes under the Windows directories, of KnownDLLs and of API set names are left out.
#>
    [CmdletBinding()]
    param(
        $Events, [string]$ProcName, [string[]]$Include, [string[]]$Exclude,
        [AllowNull()][hashtable]$Contexts = $null, $DriveMap = $null, [int]$MaxDirs = 2000
    )

    $all = @($Events | Where-Object { $_ })
    Join-TcpkEtwFileStatus -Events $all
    if ($null -eq $DriveMap) { $DriveMap = Get-TcpkDosDeviceMap }
    $images = Get-TcpkEtwProcessImages -Events $all

    $groups = [ordered]@{}           # 'pid|dir' -> probes of one process in one directory
    $buckets = @{}                   # pid -> Closed / Unread
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $known = $null
    $roots = $null
    $left = 0
    foreach ($ev in $all) {
        if ($ev.Kind -ne 'file') { continue }
        $raw = "$($ev.Path)"
        if (-not $raw -or -not $raw.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $st = ConvertTo-TcpkEtwUInt32 $ev.Status
        if ($st -ne $script:TcpkNtNameNotFound -and $st -ne $script:TcpkNtPathNotFound) { continue }
        if (-not (Test-TcpkEtwPathFilter -Path $raw -Include $Include -Exclude $Exclude)) { continue }
        $procId = [int]$ev.ProcessId
        if (-not $seen.Add("$procId|$raw")) { continue }

        if ($null -eq $known) { $known = Get-TcpkEtwKnownDllNames; $roots = @(Get-TcpkSystemModuleRoots) }
        $leaf = Get-TcpkWinPathLeaf $raw
        if ((Test-TcpkIsApiSetName $leaf) -or $known.Contains($leaf)) { $left++; continue }

        $loc = Resolve-TcpkEtwPath -Path $raw -DriveMap $DriveMap
        if ($loc.State -ne 'local') { (Get-TcpkEtwPidBucket -Map $buckets -ProcessId $procId).Unread.Add("$raw ($($loc.Why))"); continue }
        if (Test-TcpkPathUnderRoots -Path $loc.File -Roots $roots) { $left++; continue }
        $dir = Get-TcpkWinPathDir $loc.File
        $k = "$procId|$($dir.ToLowerInvariant())"
        if (-not $groups.Contains($k)) {
            $groups[$k] = [pscustomobject]@{
                Pid = $procId; Dir = $dir; First = $loc.File
                Names = (New-Object 'System.Collections.Generic.List[string]'); Status = (New-Object 'System.Collections.Generic.List[string]')
            }
        }
        $g = $groups[$k]
        if (-not $g.Names.Contains($leaf)) { $g.Names.Add($leaf) }
        $stTxt = Format-TcpkNtStatus $st
        if (-not $g.Status.Contains($stTxt)) { $g.Status.Add($stTxt) }
    }
    if ($left) { Write-Verbose "ConvertTo-TcpkDllSearchFinding: $left probe(s) of KnownDLLs, API set names or the Windows directories left out" }

    $acl = @{}
    $profiles = $null
    $profNames = @{}
    $admins = @{}
    foreach ($g in $groups.Values) {
        $bucket = Get-TcpkEtwPidBucket -Map $buckets -ProcessId $g.Pid
        $dk = $g.Dir.ToLowerInvariant()
        if (-not $acl.ContainsKey($dk)) {
            if ($acl.Count -ge $MaxDirs -or (Test-TcpkCheckBudgetExpired)) {
                Write-Verbose "ConvertTo-TcpkDllSearchFinding: directory cap ($MaxDirs) or time budget reached at $($g.Dir)"
                $bucket.Unread.Add("$($g.Dir) (not judged: directory cap or time budget)")
                continue
            }
            $acl[$dk] = Get-TcpkPlantGrants -Path $g.First
        }
        $pg = $acl[$dk]
        if (-not $pg.Ok -or -not $pg.Anchor) {
            $what = "$($pg.Anchor)"
            if (-not $what) { $what = $g.Dir }
            $bucket.Unread.Add("$($g.Dir) (permissions of $what not read)")
            continue
        }
        $grants = @($pg.Grants | Where-Object { $_ })
        $name = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $g.Pid -Fallback $ProcName
        $entry = Get-TcpkEtwContext -Contexts $Contexts -ProcessId $g.Pid -Name $name
        $ctx = $entry.Context
        $owner = $null
        $admin = 'no'
        if (-not $grants.Count) {
            # No group every user is in can add files there. The one user whose profile it is in?
            if ($null -eq $profiles) { $profiles = Get-TcpkUserProfiles }
            $prof = Find-TcpkPathProfile -Path $g.First -Profiles @($profiles.Profiles) -Names $profNames
            if (-not $prof -and -not $profiles.Ok -and ($ctx.Privileged -or -not $ctx.Sure)) { $bucket.Unread.Add("$($g.Dir) (list of user profiles not read)"); continue }
            if ($prof -and $prof.Sid -ne $ctx.Sid) {
                $a = Get-TcpkAccountReplace -Path ("$($pg.Anchor)".TrimEnd([char]92) + [char]92 + $g.Names[0]) -Sid $prof.Sid
                if ($a.How -and -not $ctx.Sid -and -not $ctx.Privileged) {
                    # The owner of the profile may be the user the process ran as.
                    $bucket.Unread.Add("$($g.Dir) (account of the process not read)")
                    continue
                }
                if ($a.How) {
                    $owner = $prof
                    if (-not $admins.ContainsKey($prof.Sid)) { $admins[$prof.Sid] = Get-TcpkAccountAdminState -Sid $prof.Sid }
                    $admin = $admins[$prof.Sid]
                }
            }
            if (-not $owner) { $bucket.Closed.Add($g.Dir); continue }
        }

        $stock = ''
        if ($grants.Count) {
            $need = 0x2
            if ($pg.Needed -ne 'WriteData/AddFile') { $need = 0x4 }
            $stock = Get-TcpkStockAclNote -Dir "$($pg.Anchor)" -Need $need
        }
        # Peers: a grant Windows sets in that place is INFO unless the process is privileged.
        $sev = 'MEDIUM'
        if ($ctx.Privileged -or -not $ctx.Sure) { $sev = 'HIGH' }
        if ($stock -and -not $ctx.Privileged) { $sev = 'INFO' }
        if ($owner -and $admin -eq 'yes') { $sev = 'INFO' }
        # The writer gains rights only when the process is privileged and the writer is not an
        # administrator already.
        $boundary = ($ctx.Privileged -and $ctx.Sure -and $admin -eq 'no')

        $ev = "PID=$($g.Pid); status=$($g.Status -join ','); probed=$(Format-TcpkEtwList $g.Names); names=$($g.Names.Count); item=dir; plant-dir=$(ConvertTo-TcpkEvidenceText $g.Dir)"
        $made = ''
        if ((ConvertTo-TcpkLoaderKey "$($pg.Anchor)") -ne (ConvertTo-TcpkLoaderKey $g.Dir)) {
            $ev = "$ev; creatable-under=$(ConvertTo-TcpkEvidenceText "$($pg.Anchor)")"
            $made = " The directory does not exist, and it can be created under '$($pg.Anchor)'."
        }
        if ($owner) {
            $acct = Get-TcpkSidDisplayName $owner.Sid
            $ev = "$ev; writable-by=$(ConvertTo-TcpkEvidenceText $acct) (profile owner); writer-is-admin=$admin"
            $place = 'a directory of another user''s profile'
            $whoText = "The user whose profile it is in ($acct) can create files there."
            if ($admin -eq 'yes') { $whoText = "$whoText That user is an administrator of this host, who gains nothing." }
            elseif ($admin -ne 'no') { $whoText = "$whoText Whether that user is an administrator was not established." }
        } else {
            $who = @($grants | Select-Object -Unique) -join ', '
            $ev = "$ev; dir-writable-by=$(ConvertTo-TcpkEvidenceText $who)"
            $place = 'a directory a standard user can add files to'
            $whoText = "A standard user can create files at that place ($who)."
        }
        $ev = "$ev; $(Format-TcpkEtwLoader -Context $ctx)"
        if ($boundary) { $ev = "$ev; boundary=true" }
        if ($stock) { $ev = "$ev; acl=windows-default" }
        $ev = "$ev; source=etw; not-verified=probe-origin"

        # The PID is in the Title so triage (which dedupes on RuleId, File and Title) keeps one
        # probe per process, and File is a probed file so the attack graph's probe join reads its
        # directory. Severity, class and names are in Dimension and ObsValue, so the report never
        # folds a weaker record into a stronger one about the same directory.
        New-TcpkFinding -Module 'runtime' -RuleId 'dll-search.name-not-found' `
            -Severity $sev -Confidence 'Inferred' `
            -Title "$name (PID $($g.Pid))$($ctx.Title) probed ${place}: $($g.Dir) ($($g.Names.Count) DLL name(s))" `
            -File $g.First -Evidence $ev `
            -Cwe @('CWE-427') `
            -Description ("During the trace the process asked '$($g.Dir)' for $(Format-TcpkEtwList $g.Names) and the file was not there. " +
                "$whoText$made $($ctx.Text) " +
                'Not measured: whether the open came from the DLL search of the loader or from code that only checks for the file, so this is a lead.' + $stock) `
            -Fix 'Load the DLL by full path, or call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR) at start. Restrict the directory to Administrators and SYSTEM, and remove PATH entries that point to a user-writable or missing directory.' `
            -AttributionBasis (Get-TcpkEtwAttribution -Image $entry.Image -Dir $g.Dir) `
            -Subject $g.Dir -Dimension "etw-dll-probe-plant-$($ctx.Class)-$sev" -ObsValue ((@($g.Names | Sort-Object) -join ',').ToLowerInvariant()) -Basis 'Inferred'
    }

    foreach ($procId in @($buckets.Keys | Sort-Object)) {
        $b = $buckets[$procId]
        $name = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $procId -Fallback $ProcName
        if ($b.Closed.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'dll-search.probe-dirs-closed' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$name (PID $procId): DLL probes went to $($b.Closed.Count) directory(ies) standard users cannot add files to" `
                -File "$name (PID $procId)" `
                -Evidence "PID=$procId; dirs=$($b.Closed.Count); $(Format-TcpkEtwList $b.Closed); source=etw" `
                -Description ('The process asked these directories for a DLL that was not there. The ACL of each was read, and no group that standard users are in can create files in it. ' +
                    'An application asking its own folder under Program Files for DLLs that live in System32 is the normal case. Recorded so the check is visibly complete rather than silent.')
        }
        if ($b.Unread.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'dll-search.not-evaluated' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "$name (PID $procId): $($b.Unread.Count) DLL probe target(s) not judged" `
                -File "$name (PID $procId)" `
                -Evidence "PID=$procId; not-read=$($b.Unread.Count); $(Format-TcpkEtwList $b.Unread); source=etw" `
                -Description 'The process asked these places for a DLL that was not there, but whether a standard user can create a file there was not decided: the ACL was not read, the place is on a share (never opened), the volume has no drive letter in this session, or the check ran out of time. This is not a clean result.' `
                -Fix 'Run the trace elevated in the session of the program, or read the ACL of the named directories by hand.'
        }
    }
}

function ConvertTo-TcpkFileActivityFinding {
    [CmdletBinding()]
    param($Events, [string]$ProcName, [string]$InstallDir, [string[]]$Include, [string[]]$Exclude)

    $sensPathRx = '(?i)(\\Temp\\|\\AppData\\Roaming\\|\\AppData\\Local\\|\\ProgramData\\)'
    $credNameRx = '(?i)(password|passwd|credential|token|secret|apikey|api[-_]?key|\.key$|\.pem$|\.pfx$|\.p12$|cookie|session|auth)'
    # System and ETW-noise paths: the session's own ETL, WER, the OS tree.
    $noiseRx    = '(?i)(\\Windows\\(System32|SysWOW64|WinSxS|Temp\\WER|Temp\\Etw)|\.etl$|\.log$)'

    $all = @($Events | Where-Object { $_ })
    Join-TcpkEtwFileStatus -Events $all
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ev in $all) {
        if ($ev.Kind -ne 'file') { continue }
        $file = $ev.Path
        if (-not $file) { continue }
        # A create whose OperationEnd failed touched nothing. That covers the DLL probes
        # (NAME or PATH NOT FOUND), which belong to ConvertTo-TcpkDllSearchFinding. A create
        # whose end is not in the capture has no status and is judged as before.
        $st = ConvertTo-TcpkEtwUInt32 $ev.Status
        if ($st -ge $script:TcpkNtErrorFloor) { continue }
        if ($file -match $noiseRx) { continue }
        if ($file -match '(?i)^\\Device\\[^\\]+\\Windows\\(System32|SysWOW64|WinSxS)\\') { continue }
        if (-not (Test-TcpkEtwPathFilter -Path $file -Include $Include -Exclude $Exclude)) { continue }

        $isSenspath = $file -match $sensPathRx
        $isCredName = $file -match $credNameRx
        $isOutsideInstall = $false
        if ($InstallDir) {
            $fileLow = $file.ToLowerInvariant()
            # Kernel paths are \Device\HarddiskVolumeN\... ; drop the device prefix to compare.
            $fileNorm = $fileLow -replace '^\\device\\harddiskvolume\d+', ''
            $instNorm = $InstallDir -replace '^[a-z]:', ''
            $isOutsideInstall = $fileLow -notmatch '(?i)\\(Windows|WinSxS|System32|SysWOW64)\\' -and
                                $fileNorm -notlike "$instNorm*"
        }

        if (-not ($isSenspath -or $isCredName -or $isOutsideInstall)) { continue }
        if (-not $seen.Add($file)) { continue }

        if ($isCredName) {
            # Lead: a filename match only, the file content is not read.
            New-TcpkFinding -Module 'runtime' -RuleId 'file.write-credential-name' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "$ProcName wrote credential-named file: $file" `
                -File $file `
                -Evidence "PID=$($ev.ProcessId) -- filename contains credential-related term" `
                -Cwe @('CWE-312') `
                -Description ('The process created or wrote a file with a name that matches a ' +
                    'credential pattern (password, token, key, pem, pfx, secret, cookie, etc.) ' +
                    'during the exercise window. This indicates the app may be persisting sensitive ' +
                    'material to disk. Read the file immediately after exercise to confirm whether ' +
                    'cleartext secret data is present.') `
                -Fix ('Do not write plaintext credentials or key material to disk. Use DPAPI ' +
                    '(ProtectedData.Protect) for on-disk secrets, or Windows Credential Manager. ' +
                    'If the file is a certificate bundle (.pfx/.p12), verify it is protected by a ' +
                    'strong passphrase and stored under a restricted DACL.')
        } else {
            $ruleId2 = if ($isSenspath) { 'file.write-user-writable-path' } else { 'file.write-outside-install' }
            $reason2 = if ($isSenspath) {
                'path is in a user-writable location (TEMP / AppData / ProgramData)'
            } else {
                "path is outside the inferred install directory ($InstallDir)"
            }
            New-TcpkFinding -Module 'runtime' -RuleId $ruleId2 `
                -Severity 'INFO' -Confidence 'Inferred' `
                -Title "Observed: $ProcName wrote file outside install tree: $file" `
                -File $file `
                -Evidence "PID=$($ev.ProcessId) -- $reason2" `
                -Cwe @('CWE-377', 'CWE-732') `
                -Description ('ETW observed the target process write a file during the exercise window. ' +
                    $reason2 + '. This is an observation, not a confirmed vulnerability. ' +
                    'Many applications legitimately write to TEMP (extraction, cache) and AppData ' +
                    '(config, user data). To assess exploitability: ' +
                    '(1) read the file content -- if it contains sensitive data, escalate to Confirmed (CWE-312); ' +
                    '(2) check whether the filename is predictable (no random suffix) AND the file is ' +
                    'later opened by a higher-privilege process -- if so, this is a TOCTOU race (CWE-377); ' +
                    '(3) check the file DACL with Get-Acl -- if other local users can read it, escalate to Confirmed (CWE-732).') `
                -Fix ('No action required unless follow-up confirms sensitive content or a weak DACL. ' +
                    'For temp files: use [IO.Path]::GetTempFileName() (unique name) and set a ' +
                    'restrictive DACL immediately after creation. For config/data outside install: ' +
                    'store under a per-user subdirectory in %LOCALAPPDATA% with restricted ACL.')
        }
    }
}

function ConvertTo-TcpkRegistryFinding {
    [CmdletBinding()]
    param($Events, [string]$ProcName, [string[]]$Include, [string[]]$Exclude)

    $sensitiveRx = '(?i)(\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' +
        '|\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' +
        '|\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options' +
        '|\\System\\CurrentControlSet\\Services' +
        '|\\Software\\Classes\\CLSID' +
        '|\\Software\\Classes\\Interface' +
        '|\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths' +
        '|\\Software\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad' +
        '|\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags' +
        '|\\Software\\Policies' +
        '|AppInit_DLLs' +
        '|password|passwd|credential|token|secret|apikey|api_key)'
    $credTermRx = '(?i)(password|passwd|credential|token|secret|apikey|api_key)'

    # 5 SetValue, 6 DeleteValue, 13 CreateKey, 14 DeleteKey.
    $writeIds = [System.Collections.Generic.HashSet[int]]@(5, 6, 13, 14)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($ev in $Events) {
        if ($ev.Kind -ne 'registry') { continue }
        if (-not $writeIds.Contains([int]$ev.EventId)) { continue }
        $keyName = $ev.Path
        $valName = $ev.ValueName
        if (-not $keyName) { continue }
        if (-not (Test-TcpkEtwPathFilter -Path $keyName -Include $Include -Exclude $Exclude)) { continue }
        if ($keyName -notmatch $sensitiveRx -and "$valName" -notmatch $sensitiveRx) { continue }

        $op = switch ([int]$ev.EventId) {
            5  { 'SetValue' }
            6  { 'DeleteValue' }
            13 { 'CreateKey' }
            14 { 'DeleteKey' }
            default { "op$($ev.EventId)" }
        }
        $uniq = "$op|$keyName|$valName"
        if (-not $seen.Add($uniq)) { continue }

        $isCredential = ($keyName -match $credTermRx -or "$valName" -match $credTermRx)

        if ($isCredential) {
            # Writing a credential-named value is suspicious regardless of key path.
            # Lead: the credential classification is a name match only; the value data is not read.
            $title2 = if ($valName) {
                "$ProcName wrote credential-named registry value: $keyName -> $valName"
            } else {
                "$ProcName $op credential-named registry key: $keyName"
            }
            New-TcpkFinding -Module 'runtime' -RuleId 'reg.write.credential' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title $title2 `
                -File $keyName `
                -Evidence "PID=$($ev.ProcessId) op=$op" `
                -Cwe @('CWE-312') `
                -Description ('The process wrote a registry value whose name matches a credential pattern ' +
                    '(password, token, secret, apikey, etc.) during the exercise window. This indicates ' +
                    'the app may be persisting sensitive material in the registry in cleartext. ' +
                    'Retrieve the current value with: ' +
                    "Get-ItemPropertyValue 'Registry::$keyName' '$valName' " +
                    'to confirm whether cleartext secret data is present.') `
                -Fix ('Replace cleartext registry storage with Windows Credential Manager ' +
                    '(CredWrite/CredRead) or DPAPI-encrypted bytes (ProtectedData.Protect). ' +
                    'Never store plaintext tokens, passwords, or API keys in registry values.')
        } else {
            # Observation only: the app used a persistence or security-relevant registry path.
            # This is NORMAL for many applications (COM registration, service install, autorun).
            # Confidence = Inferred so it lands in Leads, not Proven.
            $title2 = if ($valName) {
                "Observed: $ProcName wrote to $op path: $keyName -> $valName"
            } else {
                "Observed: $ProcName $op registry key: $keyName"
            }
            New-TcpkFinding -Module 'runtime' -RuleId 'reg.write.persistence-path' `
                -Severity 'INFO' -Confidence 'Inferred' `
                -Title $title2 `
                -File $keyName `
                -Evidence "PID=$($ev.ProcessId) op=$op" `
                -Cwe @('CWE-269') `
                -Description ('ETW observed the target process write to a persistence or security-relevant ' +
                    'registry path during the exercise window. This is an observation, not a confirmed ' +
                    'vulnerability. Many applications legitimately write to Run keys (autorun), ' +
                    'CLSID keys (COM registration), or Services keys (service install). ' +
                    'To confirm exploitability: (1) retrieve the value data and check whether the ' +
                    'target path is user-writable with Test-TcpkInstallDirAcl -- a user-writable ' +
                    'autorun or COM path is a confirmed hijack candidate; ' +
                    '(2) check the key ACL with Get-Acl -- if non-admin users can write to the key, ' +
                    'it is a registry permission misconfiguration (CWE-732).') `
                -Fix ('No action required unless the follow-up ACL checks confirm a weakness. ' +
                    'If the registered path is user-writable, harden the ACL or move the binary ' +
                    'to a location writable only by admin/SYSTEM.')
        }
    }
}

# What a Kernel-File create asked for, from the disposition in the top byte of CreateOptions
# (FILE_SUPERSEDE 0, FILE_OPEN 1, FILE_CREATE 2, FILE_OPEN_IF 3, FILE_OVERWRITE 4,
# FILE_OVERWRITE_IF 5, documented for NtCreateFile) and, for FILE_OPEN_IF, the Information of its
# OperationEnd (2 created, 3 overwritten). 'create', 'overwrite', or '' for an open that writes
# nothing that can be told from the event. CreateNewFile (30) is a create.
function Get-TcpkEtwCreateOp {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)
    if ([int]$Record.EventId -eq 30) { return 'create' }
    $f = $Record.Fields
    if (-not $f -or -not $f.ContainsKey('CreateOptions')) { return '' }
    $v = ConvertTo-TcpkEtwUInt32 $f['CreateOptions']
    if ($v -lt 0) { return '' }
    $disp = [int](($v -shr 24) -band 0xFF)
    $info = [long]-1
    if ($f.ContainsKey('EndInfo')) { $info = ConvertTo-TcpkEtwUInt32 $f['EndInfo'] }
    switch ($disp) {
        0 { return 'overwrite' }
        2 { return 'create' }
        3 {
            if ($info -eq 2) { return 'create' }
            if ($info -eq 3) { return 'overwrite' }
            return ''
        }
        4 { return 'overwrite' }
        5 { return 'overwrite' }
    }
    return ''
}

function ConvertTo-TcpkPrivilegedWriteFinding {
<#
.SYNOPSIS
    Files a privileged process of the trace created, wrote, deleted or renamed in a directory that
    a standard user can add files to.

.DESCRIPTION
    Operations read from Kernel-File: a create whose disposition creates or overwrites (12, 30)
    and whose OperationEnd did not fail, Write (16), SetDelete (18), Rename (19), DeletePath (26)
    and RenamePath (27). Write, SetDelete and Rename name the file through the FileObject of an
    earlier create of the same capture (forgotten at its Close, 14); an operation on a file opened
    before the capture started has no name and is counted only.

    A user who can add entries to that directory can create the name first, or a link under it,
    and a privileged write then goes where that user chose. That is the precondition of the
    junction, hard-link and object-manager link redirections. Whether this process follows such a
    link (FILE_FLAG_OPEN_REPARSE_POINT, a check of the final path) and which link mitigations this
    Windows build enforces is not measured, so every finding is Inferred.

      redirect.privileged-write-user-dir   LocalSystem HIGH; a service account or an elevated
                                           process MEDIUM. The same, when the grant is the one
                                           Windows sets in that place and the process is elevated
                                           only because it was started that way: INFO. A directory
                                           in the profile of another user counts for that user;
                                           INFO when that user is an administrator.
      redirect.write-dirs-closed           INFO, one per process: written directories nobody
                                           else can add files to
      redirect.not-evaluated               INFO Skipped, one per process: directories not judged,
                                           and writes by a process whose account was not read

    Writes by a process of the user who runs it at medium integrity are not reported: the user
    who redirects them is the user who makes them. Writes in the user's own profile by an elevated
    process of the same user are not reported either. The TCPK work folder, .etl files and the
    Windows directories are left out.
#>
    [CmdletBinding()]
    param(
        $Events, [string]$ProcName, [string[]]$Include, [string[]]$Exclude,
        [AllowNull()][hashtable]$Contexts = $null, $DriveMap = $null, [int]$MaxDirs = 2000
    )

    $all = @($Events | Where-Object { $_ })
    Join-TcpkEtwFileStatus -Events $all
    if ($null -eq $DriveMap) { $DriveMap = Get-TcpkDosDeviceMap }
    $images = Get-TcpkEtwProcessImages -Events $all
    $work = ''
    try { $work = Get-TcpkWinPathDir (Get-TcpkWorkDir -Kind 'trace' -NoCreate) } catch { $work = '' }
    $roots = $null

    $byObject = @{}                  # FileObject -> NT path of the create that opened it
    $groups = [ordered]@{}           # 'pid|dir' -> operations of one process in one directory
    $buckets = @{}
    $entries = @{}                   # pid -> Get-TcpkEtwContext, read once
    $noName = 0
    foreach ($ev in $all) {
        if (@('registry', 'process', 'image') -contains "$($ev.Kind)") { continue }
        if ("$($ev.Provider)" -and "$($ev.Provider)" -ne $script:TcpkEtwFileProvider) { continue }
        $f = $ev.Fields
        $id = [int]$ev.EventId
        $obj = ''
        if ($f -and $f.ContainsKey('FileObject')) { $obj = "$($f['FileObject'])".ToLowerInvariant() }
        $paths = @()
        $op = ''
        if ($ev.Kind -eq 'file' -and ($id -eq 12 -or $id -eq 30)) {
            # A create whose OperationEnd failed opened nothing and wrote nothing. One whose end is
            # not in the capture is judged by its disposition.
            if ((ConvertTo-TcpkEtwUInt32 $ev.Status) -ge $script:TcpkNtErrorFloor) { continue }
            if ($obj -and "$($ev.Path)") { $byObject[$obj] = "$($ev.Path)" }
            $op = Get-TcpkEtwCreateOp -Record $ev
            $paths = @("$($ev.Path)")
        } elseif ($id -eq 14) {
            # Close: the FileObject address can be used again for another file.
            if ($obj) { $byObject.Remove($obj) }
            continue
        } elseif ($id -eq 16 -or $id -eq 18 -or $id -eq 19) {
            $op = @{ 16 = 'write'; 18 = 'delete'; 19 = 'rename' }[$id]
            if ($obj -and $byObject.ContainsKey($obj)) { $paths = @($byObject[$obj]) } else { $noName++; continue }
        } elseif ($id -eq 26 -or $id -eq 27) {
            $op = 'delete'
            if ($id -eq 27) { $op = 'rename' }
            if ($f -and "$($f['FilePath'])") { $paths += "$($f['FilePath'])" }
            if ($obj -and $byObject.ContainsKey($obj)) { $paths += $byObject[$obj] }
            if (-not $paths.Count) { $noName++; continue }
        }
        if (-not $op) { continue }

        $procId = [int]$ev.ProcessId
        if (-not $entries.ContainsKey($procId)) {
            $nm = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $procId -Fallback $ProcName
            $entries[$procId] = Get-TcpkEtwContext -Contexts $Contexts -ProcessId $procId -Name $nm
        }
        $cls = "$($entries[$procId].Context.Class)"
        # A process of the user who runs it, below High: whoever redirects its write is that user.
        if ($cls -eq 'none-found') { continue }
        foreach ($raw in @($paths | Select-Object -Unique)) {
            if (-not $raw -or $raw.EndsWith('.etl', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not (Test-TcpkEtwPathFilter -Path $raw -Include $Include -Exclude $Exclude)) { continue }
            $loc = Resolve-TcpkEtwPath -Path $raw -DriveMap $DriveMap
            if ($loc.State -ne 'local') {
                $u = (Get-TcpkEtwPidBucket -Map $buckets -ProcessId $procId).Unread
                $t = "$(Get-TcpkWinPathDir $raw) ($($loc.Why))"
                if (-not $u.Contains($t)) { $u.Add($t) }
                continue
            }
            if ($null -eq $roots) { $roots = @(Get-TcpkSystemModuleRoots) }
            if (Test-TcpkPathUnderRoots -Path $loc.File -Roots $roots) { continue }
            if ($work -and (Test-TcpkPathUnderRoots -Path $loc.File -Roots @($work))) { continue }
            $dir = Get-TcpkWinPathDir $loc.File
            if ($cls -eq 'unknown') {
                $u = (Get-TcpkEtwPidBucket -Map $buckets -ProcessId $procId).Unread
                $t = "$dir (account of the process not read)"
                if (-not $u.Contains($t)) { $u.Add($t) }
                continue
            }
            $k = "$procId|$($dir.ToLowerInvariant())"
            if (-not $groups.Contains($k)) {
                $groups[$k] = [pscustomobject]@{
                    Pid = $procId; Dir = $dir; First = $loc.File
                    Ops = (New-Object 'System.Collections.Generic.List[string]'); Files = (New-Object 'System.Collections.Generic.List[string]')
                }
            }
            $g = $groups[$k]
            if (-not $g.Ops.Contains($op)) { $g.Ops.Add($op) }
            $leaf = Get-TcpkWinPathLeaf $loc.File
            if (-not $g.Files.Contains($leaf)) { $g.Files.Add($leaf) }
        }
    }
    if ($noName) { Write-Verbose "ConvertTo-TcpkPrivilegedWriteFinding: $noName operation(s) on files opened before the capture have no name and were not judged" }

    $acl = @{}
    $profiles = $null
    $profNames = @{}
    $admins = @{}
    foreach ($g in $groups.Values) {
        $bucket = Get-TcpkEtwPidBucket -Map $buckets -ProcessId $g.Pid
        $entry = $entries[$g.Pid]
        $ctx = $entry.Context
        $dk = $g.Dir.ToLowerInvariant()
        if (-not $acl.ContainsKey($dk)) {
            if ($acl.Count -ge $MaxDirs -or (Test-TcpkCheckBudgetExpired)) {
                Write-Verbose "ConvertTo-TcpkPrivilegedWriteFinding: directory cap ($MaxDirs) or time budget reached at $($g.Dir)"
                $bucket.Unread.Add("$($g.Dir) (not judged: directory cap or time budget)")
                continue
            }
            $acl[$dk] = Get-TcpkPlantGrants -Path $g.First
        }
        $pg = $acl[$dk]
        if (-not $pg.Ok -or -not $pg.Anchor) {
            $what = "$($pg.Anchor)"
            if (-not $what) { $what = $g.Dir }
            $bucket.Unread.Add("$($g.Dir) (permissions of $what not read)")
            continue
        }
        $grants = @($pg.Grants | Where-Object { $_ })
        $owner = $null
        $admin = 'no'
        if (-not $grants.Count) {
            # No group every user is in can add files there. The one user whose profile it is in?
            if ($null -eq $profiles) { $profiles = Get-TcpkUserProfiles }
            $prof = Find-TcpkPathProfile -Path $g.First -Profiles @($profiles.Profiles) -Names $profNames
            if (-not $prof -and -not $profiles.Ok) { $bucket.Unread.Add("$($g.Dir) (list of user profiles not read)"); continue }
            if ($prof -and $prof.Sid -ne $ctx.Sid) {
                $a = Get-TcpkAccountReplace -Path $g.First -Sid $prof.Sid
                if ($a.How) {
                    $owner = $prof
                    if (-not $admins.ContainsKey($prof.Sid)) { $admins[$prof.Sid] = Get-TcpkAccountAdminState -Sid $prof.Sid }
                    $admin = $admins[$prof.Sid]
                } elseif (-not $a.Ok -and -not (Get-TcpkFileAceList -Path $g.Dir).Ok) {
                    $bucket.Unread.Add("$($g.Dir) (permissions for the owner of the profile not read)")
                    continue
                }
            }
            if (-not $owner) { $bucket.Closed.Add($g.Dir); continue }
        }

        $stock = ''
        if ($grants.Count) {
            $need = 0x2
            if ($pg.Needed -ne 'WriteData/AddFile') { $need = 0x4 }
            $stock = Get-TcpkStockAclNote -Dir "$($pg.Anchor)" -Need $need
        }
        $sev = 'MEDIUM'
        if ($ctx.Class -eq 'system') { $sev = 'HIGH' }
        if ($stock -and -not $ctx.Privileged) { $sev = 'INFO' }
        if ($owner -and $admin -eq 'yes') { $sev = 'INFO' }

        $ops = @($g.Ops | Sort-Object)
        $ev = "PID=$($g.Pid); ops=$($ops -join ','); files=$(Format-TcpkEtwList $g.Files); item=dir; dir=$(ConvertTo-TcpkEvidenceText $g.Dir)"
        if ((ConvertTo-TcpkLoaderKey "$($pg.Anchor)") -ne (ConvertTo-TcpkLoaderKey $g.Dir)) { $ev = "$ev; creatable-under=$(ConvertTo-TcpkEvidenceText "$($pg.Anchor)")" }
        $place = 'a directory a standard user can add files to'
        if ($owner) {
            $acct = Get-TcpkSidDisplayName $owner.Sid
            $ev = "$ev; writable-by=$(ConvertTo-TcpkEvidenceText $acct) (profile owner); writer-is-admin=$admin"
            $whoText = "the user whose profile it is in ($acct) can add files there"
            if ($admin -eq 'yes') { $whoText = "$whoText, and that user is an administrator of this host, who gains nothing" }
            elseif ($admin -ne 'no') { $whoText = "$whoText; whether that user is an administrator was not established" }
            $place = 'a directory of another user''s profile'
        } else {
            $who = @($grants | Select-Object -Unique) -join ', '
            $ev = "$ev; dir-writable-by=$(ConvertTo-TcpkEvidenceText $who)"
            $whoText = "a standard user can add files there ($who)"
        }
        $ev = "$ev; $(Format-TcpkEtwLoader -Context $ctx -Prefix 'writer')"
        if ($stock) { $ev = "$ev; acl=windows-default" }
        $ev = "$ev; source=etw; not-verified=link-follow,link-mitigations"

        New-TcpkFinding -Module 'runtime' -RuleId 'redirect.privileged-write-user-dir' `
            -Severity $sev -Confidence 'Inferred' `
            -Title "$($entry.Name) (PID $($g.Pid))$($ctx.Title) wrote in ${place}: $($g.Dir)" `
            -File $g.First -Evidence $ev `
            -Cwe @('CWE-59', 'CWE-379') `
            -Description ("During the trace the process did $($ops -join ', ') on $(Format-TcpkEtwList $g.Files) in '$($g.Dir)', and $whoText. $($ctx.Text) " +
                'Whoever controls the entries of that directory can create the name first, or a link under it, so that the write lands in a place of their choosing. ' +
                'Not measured: whether the process opens the file without following links or checks the final path, and which link mitigations this Windows build enforces. A lead.' + $stock) `
            -Fix 'Keep files a privileged process writes in a directory only Administrators and SYSTEM can change: Program Files, or a ProgramData subfolder with an explicit ACL that drops the inherited Users rights. Write in a user''s location while impersonating that user, and open files with FILE_FLAG_OPEN_REPARSE_POINT and check the final path.' `
            -AttributionBasis (Get-TcpkEtwAttribution -Image $entry.Image -Dir $g.Dir) `
            -Subject $g.Dir -Dimension "etw-privileged-write-$($ctx.Class)-$sev" -ObsValue ($ops -join ',') -Basis 'Inferred'
    }

    foreach ($procId in @($buckets.Keys | Sort-Object)) {
        $b = $buckets[$procId]
        $name = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $procId -Fallback $ProcName
        if ($b.Closed.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'redirect.write-dirs-closed' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$name (PID $procId): wrote in $($b.Closed.Count) directory(ies) standard users cannot add files to" `
                -File "$name (PID $procId)" `
                -Evidence "PID=$procId; dirs=$($b.Closed.Count); $(Format-TcpkEtwList $b.Closed); source=etw" `
                -Description 'The process, which runs with more rights than a standard user, wrote in these directories. The ACL of each was read, and no group that standard users are in, and no other user whose profile it is in, can add files to it. Recorded so the check is visibly complete rather than silent.'
        }
        if ($b.Unread.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'redirect.not-evaluated' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "$name (PID $procId): $($b.Unread.Count) written directory(ies) not judged" `
                -File "$name (PID $procId)" `
                -Evidence "PID=$procId; not-read=$($b.Unread.Count); $(Format-TcpkEtwList $b.Unread); source=etw" `
                -Description 'The process wrote in these places, but whether somebody else controls them was not decided: the account of the process was not read (it had exited), the ACL was not read, the place is on a share (never opened) or on a volume without a drive letter here, or the check ran out of time. This is not a clean result.' `
                -Fix 'Trace again while the process runs, elevated and in the session of the program, or read the ACL of the named directories by hand.'
        }
    }
}

function ConvertTo-TcpkImageLoadFinding {
<#
.SYNOPSIS
    Modules the traced processes loaded during the window that a standard user can replace, or
    whose directory takes new files.

.DESCRIPTION
    The Kernel-Process ImageLoad events of the window, so a process that starts, loads and exits
    inside it (an updater, an installer action, a helper) is seen as well as one that is still
    running. Each module is judged as Test-TcpkLoadedModulePaths judges the modules of a live
    process, with the same rule ids and grades (Get-TcpkLoadedModuleGrade), and Evidence
    source=etw-image-load:

      loaded.non-system-path           a standard user can overwrite the module, or remove it and
                                       create another (how=overwrite|swap), or add files to the
                                       directory it came from (how=add, one per directory)
      loaded.non-system-path-checked   INFO: the modules nobody else can write
      loaded.acl-unreadable            Skipped: modules whose ACL, location or loading account was
                                       not established

    A process that has exited before its token was read has the class 'unknown': graded as the
    peer grades an account that was not read, never Confirmed and never with a boundary. The
    program of the process itself and modules under the Windows directories are left out. A module
    on a share is not opened.
#>
    [CmdletBinding()]
    param(
        $Events, [string]$ProcName, [string[]]$Include, [string[]]$Exclude,
        [AllowNull()][hashtable]$Contexts = $null, $DriveMap = $null, [int]$MaxFiles = 2000
    )

    $all = @($Events | Where-Object { $_ })
    if ($null -eq $DriveMap) { $DriveMap = Get-TcpkDosDeviceMap }
    $images = Get-TcpkEtwProcessImages -Events $all
    $roots = $null
    $byPid = [ordered]@{}
    $buckets = @{}
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ev in $all) {
        if ($ev.Kind -ne 'image') { continue }
        $raw = "$($ev.Path)"
        if (-not $raw) { continue }
        $procId = [int]$ev.ProcessId
        if (-not $seen.Add("$procId|$raw")) { continue }
        if (-not (Test-TcpkEtwPathFilter -Path $raw -Include $Include -Exclude $Exclude)) { continue }
        $loc = Resolve-TcpkEtwPath -Path $raw -DriveMap $DriveMap
        if ($loc.State -ne 'local') { (Get-TcpkEtwPidBucket -Map $buckets -ProcessId $procId).Unread.Add("$(Get-TcpkWinPathLeaf $raw) ($($loc.Why))"); continue }
        if ($null -eq $roots) { $roots = @(Get-TcpkSystemModuleRoots) }
        if (Test-TcpkPathUnderRoots -Path $loc.File -Roots $roots) { continue }
        # String keys: an int indexes an ordered dictionary by position.
        $pk = "$procId"
        if (-not $byPid.Contains($pk)) { $byPid[$pk] = New-Object 'System.Collections.Generic.List[string]' }
        $byPid[$pk].Add($loc.File)
    }

    $writes = @{}
    $profiles = $null
    $profNames = @{}
    $admins = @{}
    foreach ($pk in @($byPid.Keys)) {
        $procId = [int]$pk
        $name = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $procId -Fallback $ProcName
        $entry = Get-TcpkEtwContext -Contexts $Contexts -ProcessId $procId -Name $name
        $ctx = $entry.Context
        $bucket = Get-TcpkEtwPidBucket -Map $buckets -ProcessId $procId
        $loader = Format-TcpkEtwLoader -Context $ctx
        $main = "$($entry.Image)"
        if (-not $main -and $images.ContainsKey($procId)) {
            $ml = Resolve-TcpkEtwPath -Path "$($images[$procId])" -DriveMap $DriveMap
            if ($ml.State -eq 'local') { $main = $ml.File }
        }
        $mainDir = ''
        if ($main) { $mainDir = Get-TcpkWinPathDir $main }
        $open = [ordered]@{}

        foreach ($file in @($byPid[$pk])) {
            if ($main -and $file.Equals($main, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $leaf = Get-TcpkWinPathLeaf $file
            $fk = $file.ToLowerInvariant()
            if (-not $writes.ContainsKey($fk)) {
                if ($writes.Count -ge $MaxFiles -or (Test-TcpkCheckBudgetExpired)) {
                    Write-Verbose "ConvertTo-TcpkImageLoadFinding: module cap ($MaxFiles) or time budget reached at $file"
                    $bucket.Unread.Add("$leaf (not judged: module cap or time budget)")
                    continue
                }
                $writes[$fk] = Get-TcpkFileReplaceGrants -Path $file
            }
            $w = $writes[$fk]
            $over = @($w.Overwrite | Where-Object { $_ })
            $swap = @($w.Swap | Where-Object { $_ })
            $add = @($w.AddOnly | Where-Object { $_ })
            $how = ''
            if ($over.Count) { $how = 'overwrite' } elseif ($swap.Count) { $how = 'swap' } elseif ($add.Count) { $how = 'add' }
            $dir = Get-TcpkWinPathDir $file
            $strength = 'folder'
            if ($mainDir -and $dir.Equals($mainDir, [System.StringComparison]::OrdinalIgnoreCase)) { $strength = 'program' }
            elseif ($mainDir.Length -gt 3 -and (Test-TcpkPathUnderRoots -Path $dir -Roots @($mainDir))) { $strength = 'tree' }
            $who = 'a standard user'
            $own = $false
            $account = ''
            $admin = 'no'

            if ($how -ne 'overwrite' -and $how -ne 'swap') {
                # No group every user is in can replace it. The one user whose profile it is in?
                if ($null -eq $profiles) { $profiles = Get-TcpkUserProfiles }
                $prof = Find-TcpkPathProfile -Path $file -Profiles @($profiles.Profiles) -Names $profNames
                if ($ctx.Privileged -and -not $how -and -not $prof -and -not $profiles.Ok) { $bucket.Unread.Add("$leaf (list of user profiles)"); continue }
                $a = $null
                if ($prof -and ($prof.Sid -ne $ctx.Sid -or @('elevated', 'unknown') -contains $ctx.Class)) { $a = Get-TcpkAccountReplace -Path $file -Sid $prof.Sid }
                if ($a -and $a.How -and $a.How -ne 'add') {
                    $same = ($prof.Sid -eq $ctx.Sid)
                    if ($ctx.Privileged -or ($ctx.Sid -and -not $same)) {
                        $how = $a.How
                        $account = Get-TcpkSidDisplayName $prof.Sid
                        $own = $same
                        $who = 'the user whose profile it is in'
                        if ($own) { $who = 'its own user without elevation' }
                        else {
                            if (-not $admins.ContainsKey($prof.Sid)) { $admins[$prof.Sid] = Get-TcpkAccountAdminState -Sid $prof.Sid }
                            $admin = $admins[$prof.Sid]
                        }
                    } elseif (-not $ctx.Sure -and -not $how) {
                        $bucket.Unread.Add("$leaf (account or elevation of the process)")
                        continue
                    }
                }
            }
            # An ACL that was not read is not a clean one.
            if (-not $how -and -not $w.Ok) { $bucket.Unread.Add("$leaf (permissions of the file or its directory)"); continue }
            if (-not $how) { $bucket.Closed.Add($leaf); continue }
            if ($how -eq 'add') {
                if (-not $open.Contains($dir)) { $open[$dir] = [pscustomobject]@{ Strength = $strength; By = (@($add | Select-Object -Unique) -join ', '); Names = (New-Object 'System.Collections.Generic.List[string]') } }
                $open[$dir].Names.Add($leaf)
                continue
            }

            $grade = Get-TcpkLoadedModuleGrade -Context $ctx -Strength 'replace' -OwnUser:$own -WriterUnsure:($admin -ne 'no')
            $ev = "PID=$procId; how=$how"
            if ($over.Count) { $ev = "$ev; file-writable-by=$(ConvertTo-TcpkEvidenceText (@($over | Select-Object -Unique) -join ', '))" }
            if ($swap.Count) { $ev = "$ev; dir-writable-by=$(ConvertTo-TcpkEvidenceText (@($swap | Select-Object -Unique) -join ', '))" }
            if ($account) { $ev = "$ev; writable-by=$(ConvertTo-TcpkEvidenceText $account) (profile owner)" }
            if ($account -and -not $own) { $ev = "$ev; writer-is-admin=$admin" }
            $ev = "$ev; $loader"
            $do = 'overwrite'
            $act = 'can overwrite that file'
            if ($how -eq 'overwrite') { $ev = "$ev; item=file" }
            else {
                $ev = "$ev; item=dir; plant-dir=$(ConvertTo-TcpkEvidenceText $dir)"
                $do = 'delete and create again'
                $act = 'can delete that file and create another under its name'
            }
            if ($grade.Boundary) { $ev = "$ev; boundary=true" }
            $ev = "$ev; source=etw-image-load"
            $ownText = ''
            if ($account) {
                $ownText = ' No group that every user is in can replace it. The owner of the profile is not an administrator of this host.'
                if ($admin -eq 'yes') { $ownText = ' No group that every user is in can replace it, and the owner of the profile is an administrator of this host, who gains nothing but a way around the elevation prompt.' }
                elseif ($admin -ne 'no') { $ownText = ' No group that every user is in can replace it. Whether the owner of the profile is an administrator was not established, so this is a lead.' }
            }
            if ($own) { $ownText = ' The process runs as the same user with an administrator token. Windows does not treat the step between the two tokens of one user as a security boundary, so this matters as a way around the elevation prompt only.' }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path' `
                -Severity $grade.Severity -Confidence $grade.Confidence `
                -Title "$name (PID $procId)$($ctx.Title) loaded a module $who can $do during the trace: $leaf" `
                -File $file -Evidence $ev `
                -Cwe @('CWE-427', 'CWE-732') `
                -Description ("During the trace the process loaded '$file', and $who $act. The next time the module is loaded, " +
                    "the replacement runs with the rights of the process. $($ctx.Text)$ownText") `
                -Fix 'Restrict write access to the module and its directory to Administrators and SYSTEM, or install it under Program Files.' `
                -AttributionBasis $(if ($strength -ne 'folder') { 'established-footprint' } else { '' }) `
                -Subject $file -Dimension "loaded-module-replace-$($ctx.Class)-$($grade.Severity)-$($grade.Confidence)" -ObsValue $how -Basis 'Measured'
        }

        foreach ($dir in @($open.Keys)) {
            $o = $open[$dir]
            $grade = Get-TcpkLoadedModuleGrade -Context $ctx -Strength $o.Strength
            $what = 'loaded modules during the trace from a directory'
            $why = 'Windows does not search this directory for a DLL that is loaded by name unless the program asks for it, with LOAD_WITH_ALTERED_SEARCH_PATH or SetDllDirectory for example, or by loading every file of a plug-in directory. That was not measured, so this is a lead.'
            if ($o.Strength -eq 'program') {
                $what = 'runs from a directory'
                $why = 'This is the directory of the program, where Windows looks first for a DLL that is loaded by name and is not a KnownDLL. Which names the program loads that way was not measured here, so this is a lead.'
            }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path' `
                -Severity $grade.Severity -Confidence $grade.Confidence `
                -Title "$name (PID $procId)$($ctx.Title) $what a standard user can add files to: $dir" `
                -File $dir `
                -Evidence "PID=$procId; how=add; dir-writable-by=$(ConvertTo-TcpkEvidenceText $o.By); $loader; item=dir; plant-dir=$(ConvertTo-TcpkEvidenceText $dir); modules=$($o.Names.Count); $(Format-TcpkEtwList $o.Names); source=etw-image-load" `
                -Cwe @('CWE-427', 'CWE-732') `
                -Description "A standard user can add files to '$dir'. No right was found to replace the modules the process loaded from it. $why $($ctx.Text)" `
                -Fix 'Restrict write access to the directory to Administrators and SYSTEM, or install the program under Program Files.' `
                -AttributionBasis $(if ($o.Strength -ne 'folder') { 'established-footprint' } else { '' }) `
                -Subject $dir -Dimension "loaded-module-add-$($ctx.Class)-$($grade.Severity)" -ObsValue 'add' -Basis 'Inferred'
        }
    }

    foreach ($procId in @($buckets.Keys | Sort-Object)) {
        $b = $buckets[$procId]
        $name = Get-TcpkEtwProcessName -Contexts $Contexts -Images $images -ProcessId $procId -Fallback $ProcName
        $ctx = (Get-TcpkEtwContext -Contexts $Contexts -ProcessId $procId -Name $name).Context
        if ($b.Closed.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path-checked' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$name (PID $procId): $($b.Closed.Count) module(s) loaded during the trace from outside the system directories that standard users cannot write" `
                -File "$name (PID $procId)" `
                -Evidence "PID=$procId; not-writable=$($b.Closed.Count); $(Format-TcpkEtwList $b.Closed); $(Format-TcpkEtwLoader -Context $ctx); source=etw-image-load" `
                -Description ('The ACL of every one of these modules and of its directory was read, and no group that standard users are in can write to either. ' +
                    'A module in the profile of the user who runs the program is in this list: that user can write it, and it runs with the rights of the same user. Recorded so the check is visibly complete rather than silent.')
        }
        if ($b.Unread.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.acl-unreadable' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "$name (PID $procId): $($b.Unread.Count) module(s) loaded during the trace whose write access was not decided" `
                -File "$name (PID $procId)" `
                -Evidence "not-read=$($b.Unread.Count); PID=$procId; $(Format-TcpkEtwList $b.Unread); source=etw-image-load" `
                -Description 'The ACL of these modules or of the directory they were loaded from, or the fact named beside them, was not read, so whether somebody else can replace them was not decided. A module on a share, or on a volume without a drive letter in this session, is not opened. This is not a clean result.' `
                -Fix 'Trace again elevated and in the session of the program, while the process runs.'
        }
    }
}
