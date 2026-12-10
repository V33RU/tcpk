# Rights maps for the ServiceDll check. Defined at module scope (not inside the function)
# so the test suite can assert their exact contents: the composite-mask false positive
# these maps avoid is the whole reason the check is usable on a live machine.
#
# They name the rights in a finding. Which right, or pair of rights, is a finding on its own is
# decided in _ServiceDll.ps1 (Resolve-TcpkServiceDllFileGrants, Resolve-TcpkServiceDllDirGrants)
# after generic bits are mapped, InheritOnly ACEs dropped and denies subtracted.
#
# DELIBERATE OMISSIONS (each one is a false-positive guard, do not "complete" these maps):
#
#   FILE_ALL_ACCESS (0x1F01FF) / KEY_ALL_ACCESS (0xF003F) are NOT listed. A right is matched by
#   bit intersection, and a composite constant carries the READ bits too, so listing it would
#   match a plain read-only ACE -- which is exactly what Users holds on every DLL in System32.
#   The write bits inside those composites are already listed individually, so an ACE that
#   really does grant full control still matches.
#
#   FILE_WRITE_EA (0x10) and FILE_WRITE_ATTRIBUTES (0x100) are NOT listed: neither one lets a
#   caller change a single byte of DLL content.
#
#   FILE_APPEND_DATA (0x4) is NOT listed in the FILE map: appending to a mapped PE does not
#   redirect execution, and claiming "replaceable" off an append-only grant would overstate it.
#
#   FILE_ADD_SUBDIRECTORY (0x4) is NOT listed in the DIRECTORY map even though it shares the
#   0x4 bit with APPEND_DATA. The default ACL on C:\ grants "Create folders / append data" to
#   standard users, so listing it would flag the parent directory of anything installed at the
#   root of a volume. Planting a DLL beside an existing one needs FILE_ADD_FILE. (A MISSING
#   directory is a different question and is judged by Get-TcpkPlantGrants.)
$script:TcpkServiceDllFileRights = [ordered]@{
    WRITE_DATA    = 0x0002       # overwrite the DLL in place
    DELETE        = 0x10000      # delete it, then recreate (a finding only with ADD_FILE on the parent)
    WRITE_DAC     = 0x40000      # grant yourself write
    WRITE_OWNER   = 0x80000      # take ownership, then grant yourself write
    GENERIC_ALL   = 0x10000000   # SDDL "GA"
    GENERIC_WRITE = 0x40000000   # SDDL "GW"
}
$script:TcpkServiceDllDirRights = [ordered]@{
    ADD_FILE      = 0x0002       # plant a new file next to (or in place of a deleted) DLL
    DELETE_CHILD  = 0x0040       # delete the existing DLL regardless of its own ACL (a finding only with ADD_FILE)
    WRITE_DAC     = 0x40000
    WRITE_OWNER   = 0x80000
    GENERIC_ALL   = 0x10000000
    GENERIC_WRITE = 0x40000000
}
$script:TcpkServiceDllKeyRights = [ordered]@{
    KEY_SET_VALUE      = 0x0002  # repoint ServiceDll
    KEY_CREATE_SUB_KEY = 0x0004  # create Parameters where it does not exist yet
    WRITE_DAC          = 0x40000
    WRITE_OWNER        = 0x80000
    GENERIC_ALL        = 0x10000000
    GENERIC_WRITE      = 0x40000000
}

function Test-TcpkServiceDll {
<#
.SYNOPSIS
    C24. svchost ServiceDll hijack: writable service DLL, writable DLL directory, missing DLL
    a standard user can create, or a service registry key that lets a non-admin repoint
    ServiceDll.

.DESCRIPTION
    A shared-process Windows service does not run an ImagePath executable of its own --
    svchost.exe loads its code from the ServiceDll value under
    HKLM:\SYSTEM\CurrentControlSet\Services\<name>\Parameters. Test-TcpkServicePermissions
    covers the SCM security descriptor and Test-TcpkServiceBinaryAcl covers the ImagePath
    executable; neither one looks at ServiceDll, so this check covers that path.

    Four separate primitives are checked, because they are separate:

      1. THE DLL FILE      Can a low-privileged principal overwrite or re-ACL the DLL itself?
                           DELETE on the file counts only when the same user can also add a
                           file to the directory: deleting alone replaces nothing.
      2. THE DLL DIRECTORY WRITE_DAC, WRITE_OWNER, or DELETE_CHILD together with ADD_FILE,
                           swap the existing DLL. ADD_FILE alone cannot overwrite an existing
                           file and is graded one step lower. DELETE_CHILD alone is not
                           reported.
      3. A MISSING DLL     ServiceDll names a file that does not exist on disk, and a standard
                           user can create it: ADD_FILE on the directory, or
                           ADD_SUBDIRECTORY on the nearest existing parent when the directory
                           is missing too (servicedll.missing-plantable).
      4. THE SERVICE KEY   KEY_SET_VALUE on Parameters repoints ServiceDll. KEY_SET_VALUE on
                           the service key itself rewrites ImagePath, ObjectName and Start,
                           so it reaches LocalSystem whatever the account is today.

    Each grant is read from the object's own DACL by SID and access mask. Generic bits are
    mapped to the specific rights of the object type, ACEs that are inherit-only are ignored
    (they apply to children, not to the object), and deny ACEs are subtracted.

    SEVERITY FOLLOWS THE SERVICE. ObjectName, Start, Type and ImagePath are read from the
    service key. A service that runs as LocalSystem or another account: HIGH for a primitive
    that decides the loaded code, MEDIUM for ADD_FILE beside an existing DLL. A disabled
    service (Start=4): one step lower, because it cannot start until an administrator enables
    it. A per-user service (Type bit 0x40) runs with the logged-on user's own token: LOW / INFO.
    A writable service key is HIGH in all three cases, because the writer can change the
    account and the start type; only the per-logon instance key of a per-user service is graded
    like its Parameters, because Windows recreates it. Evidence carries account=, start=, start-needs=, loader=,
    loader-class= and, when a standard user's file or value reaches another account,
    boundary=true.

    Confirmed means all of these were read on this host: the grant, the service account, the
    start type, a REG_EXPAND_SZ ServiceDll value under Parameters, and an ImagePath that is the
    Windows svchost.exe. When one is not established the finding is Inferred and Evidence names
    the gap in unverified=.

    ENVIRONMENT VARIABLES are expanded for the service (and for a 32-bit svchost when ImagePath
    is the SysWOW64 one), not with the scanner's environment. A value that uses a per-user or
    undefined variable is counted, not resolved to the scanning user's profile.

    NETWORK PATHS are classified from the text of the path and of any symbolic link it goes
    through. Nothing on a share is opened and no ACL is read across the network. A ServiceDll in
    scope that is on a share is reported as the lead servicedll.network-path: who controls the
    server was not measured. SYSVOL and NETLOGON paths are only counted. A file on a mapped or
    subst drive, or on a volume that could not be classified as local, is not opened either: the
    summary counts the service and gives the reason. The ACLs of the service key are local and
    are checked in all of these cases as for any other service.

    DEFAULT-PERMISSIVE DIRECTORIES. A volume root, %ProgramData% (and everything Windows
    inherits it into), and %WINDIR%\Temp ship with an ACL that already lets standard users
    create files or folders. A service DLL parked in one of those genuinely is plantable by a
    standard user, so the finding is NOT suppressed. When the group and the rights match that
    default, its text says so, because that decides what the fix is (relocate the DLL, or set
    an explicit ACL on the vendor subfolder). A wider grant, or one to another group, gets no
    such note.

    ATTRIBUTION. This enumerates every service on the machine, which is not the same thing
    as auditing one application. With -Path, only services whose ServiceDll resolves inside
    that install tree are reported, and those are attributable to the audited vendor.
    Without -Path, every service is examined, but a service with no tie to a target is host
    state: each finding is INFO, its attribution is recorded as unproven, its text says the
    service may belong to someone else, and Evidence keeps the grade it would have for an
    audited target as severity-if-in-target=. Do not send an unscoped finding to a vendor
    without confirming they own the service.

    LIMITS -- what this check does NOT do:
      * It reads CurrentControlSet only, not the other control sets or a mounted offline hive.
      * A ServiceDll value that is not a rooted path is counted but not reported: it has no
        path into the audited tree, so it cannot be attributed, and svchost's search order for
        it cannot be proven from the registry. The enumeration summary carries the count and a
        capped sample.
      * A missing DLL outside -Path is counted and sampled in the summary, not reported.
      * A ServiceDll stored on the service key instead of Parameters is reported as Inferred:
        Parameters is the documented location.
      * KEY_CREATE_SUB_KEY alone on a service key whose Parameters subkey exists cannot change
        ServiceDll. It is reported as a MEDIUM lead because it can add a Performance subkey,
        another DLL load point this check does not follow.
      * Registry ACLs are per key. A key-writable finding means the whole key is writable;
        there is no per-value granularity to report.
      * UNDER-REPORTING: only well-known low-privilege SIDs are matched (Everyone,
        Authenticated Users, Users, INTERACTIVE, ANONYMOUS, Guests, Power Users, app packages,
        Domain Users). An ACE granting write to a custom local group or to one named non-admin
        user is NOT reported, and neither is a conditional ACE. ACE order is not modelled, so
        an explicit allow that would beat an inherited deny is missed. A clean result means
        "no well-known low-privilege SID holds these rights", not "the ACL is correct".
      * File and directory findings are deduped per (object, SID). Many services share one
        directory (System32 above all), so one finding names the service with the most severe
        result and says how many share the object. An Inferred result never replaces a Confirmed
        one: when it is more severe, both are reported.
      * The walk is capped by -MaxServices. If the machine has more service keys than the
        cap, the enumeration summary says WALK TRUNCATED and names the total, because a
        truncated walk is not a clean one.
      * Runs read-only. Nothing is opened for write, and no service is started or stopped.
      * A 32-bit PowerShell on a 64-bit OS is refused outright (Skipped finding): file-system
        redirection would silently resolve System32 paths to SysWOW64 and the ACLs reported
        would be the wrong file's.
      * On a non-Windows host the cmdlet warns and returns without emitting any finding, per
        the module-wide Assert-TcpkWindows convention.

.PARAMETER Path
    Install directory (or a file inside it) of the audited application. When supplied, only
    services whose resolved ServiceDll lives inside that tree are reported. Omit for a
    machine-wide survey.

.PARAMETER MaxServices
    Cap on service keys inspected (default 2000; a normal Windows install has well under
    1000). Bounds the walk on a machine with an unusual number of services.

.EXAMPLE
    Test-TcpkServiceDll -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [string]$Path,
        [ValidateRange(1, 20000)][int]$MaxServices = 2000
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkServiceDll')) { return }

    # WOW64 file-system redirection would make every System32 ServiceDll path resolve to the
    # SysWOW64 copy, so the ACL reported would belong to a different file than the one svchost
    # loads. Refuse rather than emit confidently wrong data.
    $is64Os = $false
    $is64Proc = $false
    try { $is64Os = [System.Environment]::Is64BitOperatingSystem } catch { }
    try { $is64Proc = [System.Environment]::Is64BitProcess } catch { }
    # New-TcpkSkippedFinding is NOT used for these: it hardcodes -Module 'runtime', which would
    # file this check's non-run records under the wrong module and leave the 'os' bucket with no
    # record that the check refused. Emitted directly with -Module 'os' instead, same as
    # Test-TcpkAvExclusions in this bucket. Confidence and RuleId are unchanged.
    if ($is64Os -and -not $is64Proc) {
        New-TcpkFinding -Module 'os' -RuleId 'servicedll.unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'ServiceDll check skipped under 32-bit PowerShell' `
            -File 'HKLM:\SYSTEM\CurrentControlSet\Services' `
            -Evidence 'This is a 32-bit process on a 64-bit OS. WOW64 redirection would resolve System32 ServiceDll paths to SysWOW64 and report the wrong file ACL. Re-run in 64-bit PowerShell.'
        return
    }

    # ---- attribution scope ----------------------------------------------------------
    $scopeRoot = ''
    if ($Path) {
        $scopeRoot = Get-TcpkServiceDllScopeRoot -Path $Path
        if (-not $scopeRoot) {
            New-TcpkFinding -Module 'os' -RuleId 'servicedll.unreadable' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title 'ServiceDll check skipped: -Path does not exist' `
                -File "$Path" `
                -Evidence "Cannot scope the enumeration: '$Path' was not found."
            return
        }
    }

    $scopeNote = 'This enumeration is machine-wide, so THIS SERVICE MAY BE UNRELATED TO THE AUDITED APPLICATION. Confirm the service belongs to the audited vendor before reporting it to them; re-run with -Path <install dir> to restrict the check to the audited install tree.'
    $basis = 'unproven'
    if ($scopeRoot) {
        $scopeNote = "The ServiceDll path is inside the audited install tree ($scopeRoot), so this is attributable to the audited application."
        $basis = 'established-footprint'
    }

    # In-tree test on canonical text, with an explicit separator boundary so 'C:\App' does not
    # match 'C:\AppData'. No file access: the path can be on a share.
    function _InScope([string]$file) {
        if (-not $scopeRoot) { return $true }
        if (-not $file) { return $false }
        return $file.StartsWith($scopeRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)
    }

    # ---- ACL reader ------------------------------------------------------------------
    # Cached: hundreds of services share System32 as their DLL directory, and re-reading
    # that ACL once per service is pure waste. Returns the Get-TcpkFileAceList record.
    $aclCache = @{}
    function _Aces([string]$target) {
        $ck = $target.ToLowerInvariant()
        if (-not $aclCache.ContainsKey($ck)) { $aclCache[$ck] = Get-TcpkFileAceList -Path $target }
        return $aclCache[$ck]
    }

    # ---- findings kept until the walk ends -------------------------------------------
    # One finding per (object, SID). Services that share a directory or a DLL can have
    # different accounts and start types, so the most severe one is kept, not the first one.
    # Confirmed results and leads are kept apart: a lead must not hide a proven result.
    $hits = [ordered]@{}
    function _Keep([string]$key, [string]$svc, $finding) {
        if (-not $hits.Contains($key)) { $hits[$key] = @{ Services = 0; Confirmed = $null; Lead = $null } }
        $h = $hits[$key]
        $h.Services = $h.Services + 1
        $slot = 'Lead'
        if ($finding.Confidence -eq 'Confirmed') { $slot = 'Confirmed' }
        $rank = Get-TcpkSeverityRank -Severity $finding.Severity
        if (-not $h[$slot] -or $rank -gt $h[$slot].Rank) { $h[$slot] = [pscustomobject]@{ Rank = $rank; Service = $svc; Finding = $finding } }
    }

    # Evidence tail shared by every finding: who loads the DLL, when, and what is not verified.
    function _ContextEvidence($ctx, $hostInfo, [string[]]$gaps, [bool]$boundary) {
        $t = "account=$($ctx.Account); start=$($ctx.Start); start-needs=$($ctx.StartNeeds); loader=$($ctx.Loader); loader-class=$($ctx.Class)"
        if ($gaps.Count) { $t = $t + "; unverified=$($gaps -join ',')" }
        if ($boundary) { $t = $t + '; boundary=true' }
        return $t + "; host=$($hostInfo.Text)"
    }

    # ---- service list ----------------------------------------------------------------
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $svcKey  = 'HKLM\SYSTEM\CurrentControlSet\Services'
    $list = Read-TcpkRegKeyRaw -Key $svcKey -View '64' -ValueName @() -IncludeSubKeyNames
    $svcNames = @($list.SubKeyNames | Where-Object { $_ })
    if (-not $svcNames.Count) {
        $hiveWhy = "Reading $svcRoot returned no subkeys. ServiceDll coverage did not run -- this is NOT a clean result."
        if ("$($list.Error)") { $hiveWhy = $hiveWhy + " Error: $($list.Error)" }
        New-TcpkFinding -Module 'os' -RuleId 'servicedll.unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'Service registry hive could not be enumerated' `
            -File $svcRoot -Evidence $hiveWhy
        return
    }

    # Truncation must be visible: keysSeen alone cannot be told apart from a complete walk,
    # and an audit that silently stopped at the cap is not a clean audit.
    $totalKeys = $svcNames.Count
    $truncated = ($totalKeys -gt $MaxServices)

    # Sample caps for the summary line. The exact counts below are never capped, and a list
    # is capped at exactly the number rendered so its length can never be read as a count.
    $sampleCap    = 15
    $notEvalCap   = 10

    $n = @{
        KeysSeen = 0; KeyUnread = 0; ParamUnread = 0; WithDll = 0; Unrooted = 0; Unresolved = 0
        Network = 0; OtherDrive = 0; Missing = 0; MissingInScope = 0; MissingPlantable = 0
        StateUnread = 0; Considered = 0; AclTried = 0; AclDenied = 0; SkipIn = 0; SkipOut = 0
    }
    $rows    = New-Object 'System.Collections.Generic.List[string]'
    # Two samples, so the services of the host cannot push one of the target's out of the cap.
    $skipIn  = New-Object 'System.Collections.Generic.List[string]'
    $skipOut = New-Object 'System.Collections.Generic.List[string]'
    function _NotEvaluated([string]$svc, [string]$value, [string]$why, [bool]$inTarget) {
        $list = $skipOut
        if ($inTarget) { $n.SkipIn++; $list = $skipIn } else { $n.SkipOut++ }
        if ($list.Count -lt $notEvalCap) { $list.Add("$svc=$value [$why]") }
    }
    function _SkipSample($list, [int]$total) {
        $t = ($list.ToArray() -join '; ')
        if ($total -gt $list.Count) { $t = $t + " ... (capped at $notEvalCap of $total)" }
        return $t
    }

    foreach ($svcName in ($svcNames | Select-Object -First $MaxServices)) {
        $n.KeysSeen++
        $keyPath = "$svcKey\$svcName"
        $display = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$svcName"

        $keyRead = Read-TcpkRegKeyRaw -Key $keyPath -View '64' -IncludeSubKeyNames `
            -ValueName @('ServiceDll', 'ImagePath', 'ObjectName', 'Start', 'Type')
        if (-not $keyRead.Ok) { $n.KeyUnread++ }
        $parRead = Read-TcpkRegKeyRaw -Key "$keyPath\Parameters" -View '64' -ValueName @('ServiceDll')
        if (-not $parRead.Ok) { $n.ParamUnread++ }

        $rec = Get-TcpkServiceDllValue -ParametersRead $parRead -KeyRead $keyRead
        if (-not $rec) { continue }
        $n.WithDll++

        $imagePath = ''
        $iv = Get-TcpkServiceDllRegValue -Read $keyRead -Name 'ImagePath'
        if ($iv) { $imagePath = "$($iv.Value)" }
        $hostInfo = Get-TcpkServiceDllHost -ImagePath $imagePath

        $loc = Resolve-TcpkServiceDllPath -Raw $rec.Raw -Kind $rec.Kind -Bitness $hostInfo.Bitness
        if ($loc.Status -eq 'unrooted') {
            # Counted, not reported: see the LIMITS section in the help.
            $n.Unrooted++
            _NotEvaluated $svcName $rec.Raw 'not a rooted path' $false
            continue
        }
        if ($loc.Status -eq 'unresolved-variable') {
            $n.Unresolved++
            _NotEvaluated $svcName $rec.Raw 'per-user or undefined variable' $false
            continue
        }
        $resolved = $loc.Path
        $inScope = _InScope $resolved

        # On a share, directly or through a link: classified, never opened. The same holds for a
        # drive that a service does not see or that is not known to be local. Everything below
        # that tests for a file or reads a file ACL is skipped when $net or $closed is set. The
        # service keys are on this host and are checked either way.
        $net = $null
        $closed = ($loc.Status -eq 'other-drive' -or $loc.Status -eq 'mapped-drive')
        $state = 'network'
        if ($closed) { $state = "$($loc.Status), file not opened" }
        elseif ($loc.Status -eq 'network') { $net = $loc }
        else { $net = Get-TcpkServiceDllRemoteLink -Path $resolved }
        if (-not $net -and -not $closed) {
            $state = Get-TcpkServiceDllFileState -Path $resolved
            # LoadLibrary appends .dll to a name without an extension, so 'C:\App\svc' is not
            # missing when C:\App\svc.dll exists.
            if ($state -ne 'file' -and $resolved.Substring($resolved.LastIndexOf('\') + 1).IndexOf('.') -lt 0 -and
                (Get-TcpkServiceDllFileState -Path ($resolved + '.dll')) -eq 'file') {
                $resolved = $resolved + '.dll'
                $state = 'file'
                $net = Get-TcpkServiceDllRemoteLink -Path $resolved
                if ($net) { $state = 'network' }
            }
        }
        if ($net) { $n.Network++ }
        elseif ($closed) { $n.OtherDrive++ }
        elseif ($state -eq 'missing') { $n.Missing++; if ($inScope) { $n.MissingInScope++ } }
        elseif ($state -ne 'file') { $n.StateUnread++ }
        if (-not $inScope) {
            if ($state -ne 'file') { _NotEvaluated $svcName $resolved $state $false }
            continue
        }

        $ctx = Get-TcpkServiceDllContext -ServiceName $svcName -KeyRead $keyRead -HostInfo $hostInfo
        # What has to hold for "svchost loads this file", and the subset that has to hold for
        # "svchost reads Parameters\ServiceDll" (used when the key, not the file, is writable).
        $ctxGaps = @($ctx.Unverified)
        $gaps = @($ctxGaps) + @($loc.Unverified)
        if ($rec.OnServiceKey) { $gaps = @($gaps) + @('servicedll-on-service-key') }
        $gaps = @($gaps | Where-Object { $_ })
        $conf = 'Confirmed'
        if ($gaps.Count) { $conf = 'Inferred' }
        $obsBasis = 'Measured'
        if ($conf -ne 'Confirmed') { $obsBasis = 'Inferred' }
        $lead = "$svcName -> $($rec.Source)='$($rec.Raw)' -> $resolved"

        if ($net -and @('SYSVOL', 'NETLOGON') -contains $net.Share) {
            _NotEvaluated $svcName $resolved 'domain controller share' $true
        } elseif ($net) {
            # --- 0. the DLL is on a share ---------------------------------------------------
            $g = Get-TcpkServiceDllGrade -Context $ctx -Strength 'plant'
            _Keep "net|$($resolved.ToLowerInvariant())" $svcName (New-TcpkFinding -Module 'os' -RuleId 'servicedll.network-path' `
                -Severity $g.Severity -Confidence 'Inferred' `
                -Title "Service DLL is loaded from a network path: $svcName" `
                -File $resolved `
                -Evidence ("$lead; remote=$($net.Path); locality=$($net.Locality); server=$($net.Server); share=$($net.Share); acl=not-read; " +
                    (_ContextEvidence $ctx $hostInfo @(@($gaps) + @('server-control')) $false)) `
                -Cwe @('CWE-427') `
                -Description ("The service DLL is a file on a share, so whoever controls that server, the share " +
                    "or an unsigned connection to it supplies the code the service runs. $($ctx.WhoText) " +
                    "$($ctx.StartText) No network access was made: whether the file exists, its permissions and " +
                    "who controls the server were not measured, so this is a lead. $scopeNote") `
                -Fix 'Install the service DLL on a local disk under Program Files and point ServiceDll at that path.' `
                -AttributionBasis $basis -Subject $resolved -Dimension 'servicedll-network-path' -ObsValue "$($net.Locality)" -Basis 'Inferred')
        } elseif ($state -eq 'missing') {
            # --- 3. the DLL does not exist: can a standard user create it? ------------------
            # Documented: svchost loads the full path in ServiceDll at service start, so a file
            # created at that path is the service's code. No search order is involved.
            $n.AclTried++
            $pg = Get-TcpkPlantGrants -Path $resolved
            if (-not $pg.Ok) { $n.AclDenied++ }
            $who = @($pg.Grants | Where-Object { $_ })
            if ($who.Count) {
                $n.MissingPlantable++
                $g = Get-TcpkServiceDllGrade -Context $ctx -Strength 'replace'
                $how = "A standard user can create a file in $($loc.Dir)."
                $needBit = 0x2
                if ("$($pg.Needed)" -like 'AppendData*') {
                    $how = "The directory $($loc.Dir) is missing too; a standard user can create it under $($pg.Anchor), which makes that user its owner."
                    $needBit = 0x4
                }
                $aclNote = Get-TcpkServiceDllDefaultAclNote -Dir "$($pg.Anchor)" -Records @(Resolve-TcpkFileReplace -DirAces @((_Aces "$($pg.Anchor)").Aces)) -Need $needBit
                _Keep "missing|$($resolved.ToLowerInvariant())" $svcName (New-TcpkFinding -Module 'os' -RuleId 'servicedll.missing-plantable' `
                    -Severity $g.Severity -Confidence $conf `
                    -Title "Service DLL is missing and a standard user can create it: $svcName" `
                    -File $resolved `
                    -Evidence ("$lead (file not found); plant-dir=$($loc.Dir); anchor=$($pg.Anchor); needed=$($pg.Needed); grants=$($who -join ' / '); " +
                        (_ContextEvidence $ctx $hostInfo $gaps ($g.Boundary -and $conf -eq 'Confirmed'))) `
                    -Cwe @('CWE-427', 'CWE-732', 'CWE-269') `
                    -Description ("ServiceDll names a file that does not exist. $how The service loads whatever is at " +
                        "that path when it starts. $($ctx.WhoText) $($ctx.StartText)$aclNote $scopeNote") `
                    -Fix 'Remove the leftover service registration, or install the DLL and restrict its directory to SYSTEM and Administrators for write.' `
                    -AttributionBasis $basis -Subject $resolved -Dimension 'servicedll-missing-plant' -ObsValue 'plantable' -Basis $obsBasis)
            } else {
                $skipWhy = 'missing, no standard-user grant to create it'
                if (-not $pg.Ok) { $skipWhy = 'missing, directory ACL not read' }
                _NotEvaluated $svcName $resolved $skipWhy $true
            }
        } elseif ($state -ne 'file') {
            _NotEvaluated $svcName $resolved $state $true
        } else {
            $n.Considered++
            # Bounded sample for the enumeration summary; exact counts are never capped.
            if ($rows.Count -lt $sampleCap) { $rows.Add("$svcName=$resolved") }

            # Both are read first: DELETE on the file is a replacement only together with
            # ADD_FILE on the directory.
            $dllDir = $loc.Dir
            $n.AclTried++
            $dirRes = _Aces $dllDir
            if (-not $dirRes.Ok) { $n.AclDenied++ }
            $n.AclTried++
            $fileRes = _Aces $resolved
            if (-not $fileRes.Ok) { $n.AclDenied++ }
            $recs = @(Resolve-TcpkFileReplace -FileAces @($fileRes.Aces) -DirAces @($dirRes.Aces))

            # --- 1. the DLL file itself ---------------------------------------------------
            $g = Get-TcpkServiceDllGrade -Context $ctx -Strength 'replace'
            foreach ($w in @(Resolve-TcpkServiceDllFileGrants -Records $recs)) {
                $rightsTxt = (@($w.Rights) -join ', ')
                $how = 'The rights on the file itself are enough to change its content.'
                if ($w.How -eq 'delete-and-recreate') { $how = 'The file can be deleted and, because the same user can add files to the directory, created again with other content.' }
                _Keep "file|$($resolved.ToLowerInvariant())|$($w.Sid)" $svcName (New-TcpkFinding -Module 'os' -RuleId 'servicedll.writable' `
                    -Severity $g.Severity -Confidence $conf `
                    -Title "Service DLL is writable by $($w.Account): $svcName" `
                    -File $resolved `
                    -Evidence ("$lead; item=file; $($w.Account) ($($w.Sid)) -> $rightsTxt; how=$($w.How); " +
                        (_ContextEvidence $ctx $hostInfo $gaps ($g.Boundary -and $conf -eq 'Confirmed'))) `
                    -Cwe @('CWE-732', 'CWE-427', 'CWE-269') `
                    -Description ("A low-privileged principal can replace the DLL this service loads. $how svchost " +
                        "runs that DLL under the service account. $($ctx.WhoText) $($ctx.StartText) $scopeNote") `
                    -Fix 'Restrict the DLL to SYSTEM and Administrators for write, Users for read and execute only. Remove the explicit low-privilege grant; do not rely on the service key ACL to compensate.' `
                    -AttributionBasis $basis -Subject "$resolved|$($w.Sid)" -Dimension 'servicedll-file-write' -ObsValue $rightsTxt -Basis $obsBasis)
            }

            # --- 2. the directory that holds it -------------------------------------------
            foreach ($w in @(Resolve-TcpkServiceDllDirGrants -Records $recs)) {
                # ADD_FILE (what GENERIC_WRITE maps to here) cannot overwrite an existing file,
                # so it is a planting primitive rather than a replacement primitive.
                $grantedTxt = (@($w.Rights) -join ', ')
                $g = Get-TcpkServiceDllGrade -Context $ctx -Strength $w.Strength
                $why = "The granted rights ($grantedTxt) add files to the directory but cannot overwrite the existing DLL, so this is a planting primitive: it reaches the service only if the DLL is later deleted, renamed, or resolves a dependency from this directory."
                $plantTok = ''
                if ($w.Strength -eq 'replace') {
                    $why = "These rights ($grantedTxt) reach the existing DLL: the current file can be deleted or re-ACLed and a replacement put in its place, regardless of the ACL on the DLL itself."
                    $plantTok = "plant-dir=$dllDir; "
                }
                $why = $why + (Get-TcpkServiceDllDefaultAclNote -Dir $dllDir -Records $w -Need 0x2)

                _Keep "dir|$($dllDir.ToLowerInvariant())|$($w.Sid)" $svcName (New-TcpkFinding -Module 'os' -RuleId 'servicedll.writable' `
                    -Severity $g.Severity -Confidence $conf `
                    -Title "Service DLL directory is writable by $($w.Account): $svcName" `
                    -File $dllDir `
                    -Evidence ("$lead; item=dir; directory $dllDir; $($w.Account) ($($w.Sid)) -> $grantedTxt; how=$($w.Strength); $plantTok" +
                        (_ContextEvidence $ctx $hostInfo $gaps ($g.Boundary -and $conf -eq 'Confirmed'))) `
                    -Cwe @('CWE-732', 'CWE-427') `
                    -Description ("A low-privileged principal can write into the directory holding this " +
                        "service's DLL. $why svchost runs the service DLL under the service account. " +
                        "$($ctx.WhoText) $($ctx.StartText) $scopeNote") `
                    -Fix 'Restrict the directory to SYSTEM and Administrators for write (inherit from Program Files or System32). Standard users should have read and execute only.' `
                    -AttributionBasis $basis -Subject "$dllDir|$($w.Sid)" -Dimension 'servicedll-dir-write' -ObsValue $grantedTxt -Basis $obsBasis)
            }
        }

        # --- 4. the service key and its Parameters subkey ------------------------------
        # A locked-down DLL is worthless if the value naming it can be rewritten.
        $subKeys = @($keyRead.SubKeyNames)
        # Absent only when the registry said so: a Parameters key that failed to open is there.
        $hasParams = ($parRead.Exists -or -not $parRead.Ok)
        foreach ($sub in @('', '\Parameters')) {
            if ($sub -and -not $hasParams) { continue }
            $need = 'Any'
            if ($sub) { $need = 'SetValue' }   # a subkey of Parameters does not name ServiceDll
            $n.AclTried++
            $kg = Get-TcpkKeyWriteGrants -Key ($keyPath + $sub) -View '64' -Need $need
            if (-not $kg.Ok) { $n.AclDenied++; continue }
            if (-not $kg.AnchorIsKey) { continue }

            $label = 'service key'
            if ($sub) { $label = 'Parameters subkey' }
            foreach ($r in @($kg.GrantRecords | Where-Object { $_ })) {
                $rightsTxt = (@(Get-TcpkMaskNames -Mask ([int]$r.Mask) -Bits $script:TcpkServiceDllKeyRights) -join ', ')
                $canSet = (([int]$r.Mask -band (0x2 -bor 0x40000 -bor 0x80000)) -ne 0)
                $kSev = 'HIGH'
                $kConf = 'Confirmed'
                $kBoundary = $true
                $kGaps = @()
                $kCtx = $ctx
                if ($sub -or $ctx.Instance) {
                    # Parameters names the DLL only, so the account and start type stay what they
                    # are. The same holds for a per-logon instance key: Windows recreates it.
                    $g = Get-TcpkServiceDllGrade -Context $ctx -Strength 'replace'
                    $kSev = $g.Severity
                    $kGaps = @($ctxGaps)
                    if ($ctx.Instance -and -not $sub) { $kGaps = @($kGaps) + @('per-logon-instance-key') }
                    if ($kGaps.Count) { $kConf = 'Inferred' }
                    $kBoundary = ($g.Boundary -and $kConf -eq 'Confirmed')
                    $kWhy = 'KEY_SET_VALUE there is enough to repoint ServiceDll at any DLL the attacker controls, and WRITE_DAC or WRITE_OWNER gets there in one extra step. ' + $ctx.WhoText + ' ' + $ctx.StartText
                } else {
                    # Documented service configuration: the SCM takes the image, the account and
                    # the start type from this key, so the writer picks LocalSystem and automatic
                    # start whatever the values are today. The class is therefore system.
                    $kWhy = 'The service control manager takes ImagePath, ObjectName and Start from this key, so its writer chooses the program, can select LocalSystem and can enable a disabled service; WRITE_DAC or WRITE_OWNER gets there in one extra step. Registry edits to these values are normally picked up at the next boot.'
                    $kCtx = $ctx.PSObject.Copy()
                    $kCtx.Class = 'system'
                    $kCtx.Loader = (New-TcpkLoaderContext -Kind 'service' -Name $svcName -Account 'LocalSystem' -Class 'system').Tag
                    $kCtx.StartNeeds = 'reboot'
                }
                $kTitle = "Service $label is writable by $($r.Account): $svcName"
                $kLead = "A low-privileged principal can write this service's registry key."
                $kTail = 'This bypasses a correctly locked-down DLL entirely, because the attacker changes WHICH code is loaded rather than its contents.'
                if (-not $canSet) {
                    # KEY_CREATE_SUB_KEY only.
                    $kConf = 'Inferred'
                    $kBoundary = $false
                    $kCtx = $ctx
                    $kTitle = "Service key lets $($r.Account) create subkeys: $svcName"
                    $kLead = "A low-privileged principal can create subkeys under this service's registry key."
                    $kTail = ''
                    if (-not $hasParams) {
                        $kSev = (Get-TcpkServiceDllGrade -Context $ctx -Strength 'replace').Severity
                        $kGaps = @($ctxGaps) + @('parameters-read-before-service-key')
                        $kWhy = 'The grant only creates subkeys. This service has no Parameters subkey, so the attacker can create one and put a ServiceDll value in it. Parameters is the documented location; that svchost prefers it over the value on the service key was not verified, so this is a lead. ' + $ctx.WhoText + ' ' + $ctx.StartText
                    } elseif ($subKeys -contains 'Performance') {
                        Write-Verbose "Test-TcpkServiceDll: $svcName : KEY_CREATE_SUB_KEY only, Parameters and Performance exist; not reported"
                        continue
                    } else {
                        $kSev = 'MEDIUM'
                        $kGaps = @('performance-library-load')
                        $kWhy = 'The grant only creates subkeys: ServiceDll lives in the existing Parameters subkey and cannot be changed with it. A new Performance subkey can name a performance counter DLL, which programs that read performance data load. That load was not checked here, so this is a lead.'
                    }
                }
                $kBasis = 'Measured'
                if ($kConf -ne 'Confirmed') { $kBasis = 'Inferred' }
                _Keep "key|$(($display + $sub).ToLowerInvariant())|$($r.Sid)" $svcName (New-TcpkFinding -Module 'os' -RuleId 'servicedll.key-writable' `
                    -Severity $kSev -Confidence $kConf `
                    -Title $kTitle `
                    -File ($display + $sub) `
                    -Evidence ("$svcName $label; $($r.Account) ($($r.Sid)) -> $rightsTxt; current ServiceDll=$resolved; " +
                        (_ContextEvidence $kCtx $hostInfo @($kGaps) $kBoundary)) `
                    -Cwe @('CWE-732', 'CWE-427', 'CWE-269') `
                    -Description ((@($kLead, $kWhy, $kTail, $scopeNote) | Where-Object { $_ }) -join ' ') `
                    -Fix 'Restrict the service key and its Parameters subkey to SYSTEM and Administrators for write. Service configuration must not be modifiable by the accounts the service protects against.' `
                    -AttributionBasis $basis -Subject "$display$sub|$($r.Sid)" -Dimension 'servicedll-key-write' -ObsValue $rightsTxt -Basis $kBasis)
            }
        }
    }

    foreach ($h in @($hits.Values)) {
        $c = $h.Confirmed
        $l = $h.Lead
        $share = "reported once per (object, SID), $($h.Services) services share this one"
        # A lead adds something to a Confirmed result on the same object only when it is more severe.
        if ($c -and $l -and $l.Rank -le $c.Rank) { $l = $null }
        if ($c -and $l) {
            $c.Finding.Evidence = "$($c.Finding.Evidence); $share; the more severe but unverified result for $($l.Service) is reported separately"
            $l.Finding.Evidence = "$($l.Finding.Evidence); $share; the Confirmed result for $($c.Service) is reported separately"
            # The service makes it a claim of its own: the audit folds an Inferred finding into a
            # Measured one that has the same subject, dimension and value.
            $l.Finding.Subject = "$($l.Finding.Subject)|$($l.Service)"
        } elseif ($h.Services -gt 1) {
            $one = $c
            if (-not $one) { $one = $l }
            $one.Finding.Evidence = "$($one.Finding.Evidence); $share and the most severe is named"
        }
        foreach ($x in @($c, $l)) {
            if (-not $x) { continue }
            if (-not $scopeRoot) {
                # Host state with no tie to a target, graded like the other host-state checks do it
                # (Resolve-TcpkHostStateBasis). The ranking above used the real grade.
                $x.Finding.Evidence = "$($x.Finding.Evidence); severity-if-in-target=$($x.Finding.Severity)"
                $x.Finding.Severity = 'INFO'
            }
            $x.Finding
        }
    }

    # ---- enumeration summary ----------------------------------------------------------
    # Emitted even when nothing was flagged, so a clean run is distinguishable from a run
    # that never looked. Counts are exact; the service lists are capped samples.
    $considered = $n.Considered
    $withDll = $n.WithDll
    $keysSeen = $n.KeysSeen
    $sample = ''
    if ($rows.Count) {
        $sample = ($rows.ToArray() -join '; ')
        if ($considered -gt $rows.Count) { $sample = $sample + " ... (sample capped at $sampleCap of $considered)" }
    }
    $scopeLabel = 'machine-wide (no -Path given; services may belong to other vendors)'
    if ($scopeRoot) { $scopeLabel = "restricted to $scopeRoot" }

    $evidence = "service keys present=$totalKeys; service keys read=$keysSeen (cap $MaxServices); " +
        "with a ServiceDll value=$withDll; " +
        "in scope and resolving to a file=$considered; " +
        "ServiceDll path not found on disk=$($n.Missing) (in scope=$($n.MissingInScope), creatable by a standard user=$($n.MissingPlantable)); " +
        "ServiceDll value not a rooted path (counted, not reported)=$($n.Unrooted); " +
        "value uses a per-user or undefined variable=$($n.Unresolved); " +
        "network path (no network access made)=$($n.Network); " +
        "drive a service does not see or not classified as local=$($n.OtherDrive); " +
        "presence could not be read=$($n.StateUnread); " +
        "ACL checks attempted=$($n.AclTried), denied=$($n.AclDenied) (per service; repeat paths are served from cache); " +
        "service keys that could not be read=$($n.KeyUnread); Parameters subkeys that could not be read=$($n.ParamUnread); scope=$scopeLabel"
    $title = "svchost ServiceDll surface: $considered service DLL(s) in scope, $withDll on the machine"
    if ($truncated) {
        $evidence = $evidence + "; WALK TRUNCATED: $totalKeys service keys exist but only $keysSeen were read because -MaxServices is $MaxServices. The unread keys were NOT checked. Re-run with -MaxServices $totalKeys or higher."
        $title = $title + ' (WALK TRUNCATED)'
    }
    if ($sample) { $evidence = $evidence + '; sample: ' + $sample }
    if ($skipIn.Count) { $evidence = $evidence + '; in scope without a file verdict: ' + (_SkipSample $skipIn $n.SkipIn) }
    if ($skipOut.Count) { $evidence = $evidence + '; not evaluated (host services, not tied to the target): ' + (_SkipSample $skipOut $n.SkipOut) }

    $summaryFix = 'No action. Review the counts: a non-zero denied count means part of the surface was not covered by this run, and re-running elevated will cover it.'
    if ($truncated) { $summaryFix = "Re-run with -MaxServices $totalKeys or higher: this run stopped at the cap and the remaining service keys were never examined. " + $summaryFix }

    New-TcpkFinding -Module 'os' -RuleId 'servicedll.enumerated' `
        -Severity 'INFO' -Confidence 'Confirmed' `
        -Title $title `
        -File $svcRoot -Evidence $evidence -Cwe @('CWE-732') `
        -Description ('Coverage record for the ServiceDll check: which shared-process services were ' +
            'examined and how many could not be resolved or ACL-read. A service whose ServiceDll path ' +
            'did not resolve, or whose ACL could not be read, was NOT checked -- those counts are here ' +
            'so an unchecked service is not mistaken for a clean one. Only well-known low-privilege ' +
            'SIDs are matched, so a zero here is not proof the ACLs are correct.') `
        -Fix $summaryFix

    if ($n.AclTried -gt 0 -and $n.AclDenied -eq $n.AclTried) {
        New-TcpkFinding -Module 'os' -RuleId 'servicedll.unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'No ServiceDll ACL could be read' `
            -File $svcRoot `
            -Evidence "The security descriptor could not be read for any of the $($n.AclTried) objects examined. No conclusion about ServiceDll writability can be drawn from this run."
    }
}
