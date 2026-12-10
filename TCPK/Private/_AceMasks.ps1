#requires -Version 5.1
# What can a standard user do to this file, directory, registry key, process or service? Decided by
# SID and access mask, in one place, for every check. No checks and no findings live here.
#
#   Get-TcpkFileAceList             READER: the DACL of a file or directory as ACE records
#   Read-TcpkVolumeFlags            is the volume read-only, does it store ACLs
#   Resolve-TcpkLowPrivAccess       EVALUATOR: ACE records -> the rights of each low-privilege SID
#   Resolve-TcpkFileReplace         the evaluator for a file and its directory together: who can put
#                                   other content at the path of a file that exists
#   Get-TcpkFileReplaceGrants       the same for a path, as evidence text
#   Get-TcpkStartedFileRisk         the same for a path somebody else starts or loads, whether the
#                                   file exists or not
#   Get-TcpkStandardUserWrites      one right on one existing object, as evidence text
#   Get-TcpkProcessTakeoverGrants   can a standard user take over a PROCESS object, by its DACL
#   Resolve-TcpkProcessGrantRating  does the integrity label of the process let that user through,
#                                   and is the process above the user
#   Get-TcpkServiceControlGrants    can a standard user reconfigure a SERVICE object, by its DACL
#   Test-TcpkLocalRootedPath        is this path one whose ACL can be measured on this host
#
# Get-TcpkItemWriteGrants and Get-TcpkPlantGrants (_ObjSecurity.ps1) and Get-TcpkKeyWriteGrants
# (_RegLoadPoint.ps1) ask their questions through the same reader and evaluator.
#
# An ACE record is { Type 'allow'|'deny'; Sid; Mask; InheritOnly; ObjectInherit }. The one parser is
# Get-TcpkKeyAceList (_RegLoadPoint.ps1), which despite its name takes the SDDL of any object.

# Is this the text of a NULL DACL, which grants every access to everyone? -Sddl must come from a
# read that asked for the DACL: in text from any other read a missing D: section means nothing.
# Two forms exist:
#   D:NO_ACCESS_CONTROL    written by the Windows API
#   owner and group only   written by .NET, so by Get-Acl: it replaces a NULL DACL with a made-up
#                          Everyone rule, shows that rule in .Access and leaves it out of the SDDL
# No text, and text that is not a descriptor, are a failed read. An empty DACL ('D:' with no ACE
# after it) is the opposite of a NULL DACL: it grants nothing.
function Test-TcpkNullDaclSddl {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Sddl)
    return ("$Sddl" -match 'D:[A-Z]*NO_ACCESS_CONTROL' -or "$Sddl" -match '^(?:[OG]:(?:S-[-0-9]+|[A-Z]{2}))+(?:S:.*)?$')
}

# The flags GetVolumeInformation gives for the volume a path is on, -1 when they were not read.
# Reads only. Windows only.
function Read-TcpkVolumeFlags {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-TcpkIsWindows)) { return -1 }
    try {
        if (-not ('Tcpk.VolumeFlags' -as [type])) {
            Add-Type -ErrorAction Stop -Namespace 'Tcpk' -Name 'VolumeFlags' -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
static extern bool GetVolumePathNameW(string path, System.Text.StringBuilder root, int len);
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
static extern bool GetVolumeInformationW(string root, IntPtr name, int nameLen, IntPtr serial,
   IntPtr maxComponent, out int flags, IntPtr fs, int fsLen);

// The root can be a folder a volume is mounted in, so it is asked for and not cut from the path.
public static int Get(string path){
   System.Text.StringBuilder root = new System.Text.StringBuilder(Math.Max(path.Length, 260) + 2);
   int flags;
   if (!GetVolumePathNameW(path, root, root.Capacity)) return -1;
   if (!GetVolumeInformationW(root.ToString(), IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, out flags, IntPtr.Zero, 0)) return -1;
   return flags;
}
'@
        }
        return [Tcpk.VolumeFlags]::Get($Path)
    } catch {
        Write-Verbose "Read-TcpkVolumeFlags: '$Path': $($_.Exception.Message)"
        return -1
    }
}

# The DACL of one file or directory. Returns the Get-TcpkKeyAceList record { Ok; Aces; NullDacl }.
# Ok=$false: the ACL was not read or its text does not parse, which is neither clean nor open.
# A file system that stores no ACLs (FAT, exFAT, CDFS, UDF) gives a NULL DACL for everything on it.
# That is the truth on a writable volume. On a read-only one, such as a mounted ISO image, nobody
# can write, and the list is empty. An ACL that the volume does store (FILE_PERSISTENT_ACLS) is
# kept on a read-only volume too: it is what the product set, and the volume may be an image of it
# that was attached read-only.
function Get-TcpkFileAceList {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $sddl = ''
    try { $sddl = "$((Get-Acl -LiteralPath $Path -ErrorAction Stop).Sddl)" } catch {
        Write-Verbose "Get-TcpkFileAceList: ACL of '$Path' not read: $($_.Exception.Message)"
    }
    if (Test-TcpkNullDaclSddl $sddl) {
        $sddl = 'D:NO_ACCESS_CONTROL'
        $vol = Read-TcpkVolumeFlags -Path $Path
        # FILE_READ_ONLY_VOLUME 0x80000, FILE_PERSISTENT_ACLS 0x8
        if ($vol -ne -1 -and ($vol -band 0x80008) -eq 0x80000) {
            Write-Verbose "Get-TcpkFileAceList: '$Path' is on a read-only volume without ACLs"
            return [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @() }
        }
    }
    return (Get-TcpkKeyAceList -Sddl $sddl)
}

# The low-privilege SIDs a member of -Sid is sure to hold besides it. An access check adds up what
# all groups of a token are granted, and one standard user is in Everyone, Authenticated Users,
# Users and INTERACTIVE at once; a member of Power Users or Domain Users is in those four too.
# A guest is sure to be in Everyone only. ANONYMOUS and the application package groups are judged
# alone.
function Get-TcpkTokenSids {
    param([string]$Sid)
    $std = @($script:TcpkStandardUserSids)
    if ($std -contains $Sid) { return $std }
    if ($Sid -eq 'S-1-5-32-547' -or $Sid -like 'S-1-5-21-*-513') { return @($Sid) + $std }
    if ($Sid -eq 'S-1-5-32-546') { return @($Sid, 'S-1-1-0') }
    return $Sid
}

# The rights a DACL leaves each low-privilege SID on the object that carries it.
#   -Aces        ACE records
#   -ObjectType  decides the generic mapping
# Returns an ordered dictionary SID -> { Own; Held }, masks in the specific rights of the object:
#   Own   from the entries that name this SID. For a question about one right, and for evidence.
#   Held  what a member of it holds, through Get-TcpkTokenSids. For a question that needs two
#         rights, which can come from two groups.
# Rules:
#   * grantees are the SIDs of Test-TcpkLowPrivSid. On files, keys and services the application
#     package groups are left out: no normal token holds them, and an AppContainer gets only what its user is
#     granted as well, so an entry for them adds nothing to what a standard user may write. They
#     stay for processes, where the user is normally granted anyway (Resolve-TcpkProcessGrantRating
#     rates them as a Low caller).
#   * an InheritOnly entry does not apply to the object and is ignored, allow or deny
#   * a deny counts when it names the grantee or a group every standard user is in
#     (Test-TcpkStandardUserSid). A deny to Domain Users does not touch a grant to Users, because a
#     local account is not in Domain Users; it does touch what a member of Domain Users holds.
#   * under-reported rather than over-reported: an explicit allow that would beat an inherited deny
#     (entry order is not modelled), and a grant to Guests or ANONYMOUS beside a deny to a group
#     they may not be in
function Resolve-TcpkLowPrivAccess {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Aces,
        [ValidateSet('file', 'key', 'process', 'service')][string]$ObjectType = 'file'
    )
    $allow = [ordered]@{}
    $deny = @{}
    foreach ($a in @($Aces)) {
        if (-not $a -or $a.InheritOnly -or -not "$($a.Sid)") { continue }
        $sid = "$($a.Sid)"
        switch ($ObjectType) {
            'file'    { $m = ConvertTo-TcpkFileSpecificMask ([int]$a.Mask) }
            'key'     { $m = ConvertTo-TcpkKeySpecificMask ([int]$a.Mask) }
            'process' { $m = ConvertTo-TcpkProcessSpecificMask ([int]$a.Mask) }
            'service' { $m = ConvertTo-TcpkServiceSpecificMask ([int]$a.Mask) }
        }
        if ("$($a.Type)" -eq 'deny') { $deny[$sid] = [int]$deny[$sid] -bor $m }
        elseif ("$($a.Type)" -eq 'allow' -and (Test-TcpkLowPrivSid $sid) -and ($ObjectType -eq 'process' -or $sid -notlike 'S-1-15-2-*')) {
            $allow[$sid] = [int]$allow[$sid] -bor $m
        }
    }
    $stdDeny = 0
    foreach ($k in @($deny.Keys)) { if (Test-TcpkStandardUserSid $k) { $stdDeny = $stdDeny -bor $deny[$k] } }
    $out = [ordered]@{}
    foreach ($sid in @($allow.Keys)) {
        $left = -bnot ($stdDeny -bor [int]$deny[$sid])
        $held = 0
        foreach ($g in @(Get-TcpkTokenSids $sid)) { $held = $held -bor [int]$allow[$g] }
        $out[$sid] = [pscustomobject]@{ Own = ($allow[$sid] -band $left); Held = ($held -band $left) }
    }
    return $out
}

# Account name of a SID for evidence text, the SID itself when it does not translate.
function Get-TcpkSidDisplayName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)
    try {
        return ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value
    } catch { return $Sid }
}

# The names in a rights table whose bit is set in a mask.
function Get-TcpkMaskNames {
    [CmdletBinding()]
    param([int]$Mask, [Parameter(Mandatory)][System.Collections.IDictionary]$Bits)
    return @($Bits.Keys | Where-Object { ($Mask -band [int]$Bits[$_]) -ne 0 })
}

# Evidence text of a file or directory DACL: 'Account -> Right,Right' for every SID that holds a
# right in -Want, with the names from -Bits. -List is a record from Get-TcpkFileAceList.
function Format-TcpkFileGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$List, [Parameter(Mandatory)][System.Collections.IDictionary]$Bits, [Parameter(Mandatory)][int]$Want)
    $note = ''
    if ($List.NullDacl) { $note = ' (NULL DACL)' }
    $acc = Resolve-TcpkLowPrivAccess -Aces @($List.Aces)
    foreach ($sid in @($acc.Keys)) {
        if (($acc[$sid].Own -band $Want) -eq 0) { continue }
        "$(Get-TcpkSidDisplayName $sid) -> $(@(Get-TcpkMaskNames -Mask $acc[$sid].Own -Bits $Bits) -join ',')$note"
    }
}


# =====================================================================================
# Process objects
# =====================================================================================

# PROCESS rights that hand control of the process to the holder. These are process-specific
# bits: 0x2 is PROCESS_CREATE_THREAD here and FILE_WRITE_DATA on a file, so a process DACL must
# never go through the file mapping.
#   CREATE_THREAD, VM_OPERATION, VM_WRITE   remote thread, section mapping, memory write
#   DUP_HANDLE      duplicating the target's own pseudo handle returns a full-access handle
#   CREATE_PROCESS  the target can be named as the parent of a new process, which then gets the
#                   target's token (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, documented)
#   WRITE_DAC, WRITE_OWNER                  grant itself any of the above
# PROCESS_ALL_ACCESS is deliberately not an entry. It contains the query, read, terminate and
# synchronize bits, so testing a mask against it matches an ACE that only allows querying.
$script:TcpkProcessTakeoverBits = [ordered]@{
    'CREATE_THREAD'  = 0x00000002
    'VM_OPERATION'   = 0x00000008
    'VM_WRITE'       = 0x00000020
    'DUP_HANDLE'     = 0x00000040
    'CREATE_PROCESS' = 0x00000080
    'WRITE_DAC'      = 0x00040000
    'WRITE_OWNER'    = 0x00080000
}

# Generic bits of a process access mask mapped to PROCESS rights, generic bits dropped.
# GENERIC_READ and GENERIC_EXECUTE map to query, read, synchronize and terminate rights only,
# none of which is in the table above, so they are dropped without being mapped.
function ConvertTo-TcpkProcessSpecificMask {
    [CmdletBinding()]
    param([int]$Mask)
    $m = $Mask
    if (($m -band 0x10000000) -ne 0) { $m = $m -bor 0x001FFFFF }   # GENERIC_ALL   -> PROCESS_ALL_ACCESS
    if (($m -band 0x40000000) -ne 0) { $m = $m -bor 0x00020BEB }   # GENERIC_WRITE -> the PROCESS write rights
    return ($m -band 0x0FFFFFFF)
}

# The DACL or the integrity label of a running process as SDDL, $null when it cannot be read. Opens
# the process with PROCESS_QUERY_INFORMATION | READ_CONTROL and reads only; READ_CONTROL is enough
# for the label too (LABEL_SECURITY_INFORMATION). A process without a label gives ''. Windows only.
function Read-TcpkProcessSddl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ProcessId,
        [ValidateSet('Dacl', 'Label')][string]$Section = 'Dacl'
    )
    if (-not (Test-TcpkIsWindows)) { return $null }
    $info = 0x4                                   # DACL_SECURITY_INFORMATION
    if ($Section -eq 'Label') { $info = 0x10 }    # LABEL_SECURITY_INFORMATION
    try {
        if (-not ('Tcpk.ProcSddl' -as [type])) {
            Add-Type -ErrorAction Stop -Namespace 'Tcpk' -Name 'ProcSddl' -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)]
public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
[DllImport("advapi32.dll")]
public static extern uint GetSecurityInfo(IntPtr handle, int objectType, int securityInfo,
   IntPtr o, IntPtr g, out IntPtr dacl, IntPtr sacl, out IntPtr sd);
[DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
   IntPtr sd, uint rev, int si, out IntPtr str, out int len);

public static string Get(int pid, int info){
   IntPtr h = OpenProcess(0x0400 | 0x00020000, false, pid); // QUERY_INFORMATION | READ_CONTROL
   if (h == IntPtr.Zero) return null;
   try {
      IntPtr sd; IntPtr dacl;
      uint r = GetSecurityInfo(h, 6, info, IntPtr.Zero, IntPtr.Zero, out dacl, IntPtr.Zero, out sd); // SE_KERNEL_OBJECT
      if (r != 0 || sd == IntPtr.Zero) return null;
      // A NULL DACL. The conversion below is documented to fail for it.
      if (info == 4 && dacl == IntPtr.Zero) { LocalFree(sd); return "D:NO_ACCESS_CONTROL"; }
      IntPtr str; int len;
      bool ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, info, out str, out len);
      string s = ok ? System.Runtime.InteropServices.Marshal.PtrToStringUni(str) : null;
      if (str != IntPtr.Zero) LocalFree(str);
      LocalFree(sd);
      return s;
   } finally { CloseHandle(h); }
}
'@
        }
        return [Tcpk.ProcSddl]::Get($ProcessId, $info)
    } catch {
        Write-Verbose "Read-TcpkProcessSddl: PID ${ProcessId} ${Section}: $($_.Exception.Message)"
        return $null
    }
}

# The integrity label in an SDDL string from Read-TcpkProcessSddl -Section Label.
# Returns [pscustomobject]@{ Ok; Rid; NoWriteUp }. $null (not read) and a label that is not
# understood give Ok=$false. No label at all is an answer: Windows treats such an object as Medium
# with no-write-up (documented).
function ConvertFrom-TcpkLabelSddl {
    [CmdletBinding()]
    param([AllowNull()]$Sddl)
    $res = [pscustomobject]@{ Ok = $false; Rid = -1; NoWriteUp = $false }
    if ($null -eq $Sddl) { return $res }
    if ("$Sddl" -notmatch '\(ML;') { $res.Ok = $true; $res.Rid = 0x2000; $res.NoWriteUp = $true; return $res }
    $m = [regex]::Match("$Sddl", '\(ML;[^;]*;(?<p>[^;]*);;;(?<s>[^)]+)\)')
    if (-not $m.Success) { return $res }
    $short = @{ LW = 0x1000; ME = 0x2000; MP = 0x2100; HI = 0x3000; SI = 0x4000 }
    $sid = $m.Groups['s'].Value
    if ($short.ContainsKey($sid)) { $res.Rid = $short[$sid] }
    elseif ($sid -match '^S-1-16-(\d{1,9})$') { $res.Rid = [int]$matches[1] }
    else { return $res }
    $pol = $m.Groups['p'].Value
    if ($pol -match '^0x[0-9a-fA-F]{1,7}$') { $res.NoWriteUp = (([Convert]::ToInt32($pol, 16) -band 0x1) -ne 0) }
    else { $res.NoWriteUp = ($pol -match 'NW') }
    $res.Ok = $true
    return $res
}

# What a takeover grant on a process is worth to a caller who holds it through -Sid.
#
# Windows compares integrity levels before it reads the DACL. A process object normally carries a
# label with the level of its token and the no-write-up policy, and a caller below the label is
# then refused every write right, WRITE_DAC and WRITE_OWNER included, whatever the DACL grants. So
# a grant on a High or System process is an escalation only when the label lets the caller through.
#   -Sid       the granted group. A standard user runs at Medium; code in an AppContainer runs at
#              Low, an anonymous logon at Untrusted.
#   -TokenRid  integrity level of the process token, below 0 when it could not be read
#   -Label     record from ConvertFrom-TcpkLabelSddl
# Returns [pscustomobject]@{ Severity; Confidence; Stopped; Why }:
#   the label stops the caller          LOW, Confirmed
#   it does not, level of the token     HIGH for High and System, MEDIUM for Medium, LOW below; Confirmed
#   token level or label not read       the same scale, HIGH for an unread level; Inferred
function Resolve-TcpkProcessGrantRating {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Sid,
        [Parameter(Mandatory)][int]$TokenRid,
        [Parameter(Mandatory)]$Label
    )
    $caller = 0x2000
    if ($Sid -like 'S-1-15-2-*') { $caller = 0x1000 } elseif ($Sid -eq 'S-1-5-7') { $caller = 0 }
    $callerName = Get-TcpkIntegrityLabel -Rid $caller
    $name = 'unreadable'
    if ($TokenRid -ge 0) { $name = Get-TcpkIntegrityLabel -Rid $TokenRid }
    $res = [pscustomobject]@{ Severity = 'LOW'; Confidence = 'Confirmed'; Stopped = $false; Why = '' }

    if ($Label.Ok -and $Label.NoWriteUp -and $Label.Rid -gt $caller) {
        $res.Stopped = $true
        $res.Why = "the process object carries a $(Get-TcpkIntegrityLabel -Rid $Label.Rid) integrity label with no-write-up. " +
            "A caller at $callerName integrity, the level this group normally runs at, is refused these rights " +
            'before the DACL is read. What is left is a caller at the level of the label or above that is also ' +
            'in the group, such as a service account'
        return $res
    }

    if ($TokenRid -lt 0) {
        $res.Severity = 'HIGH'
        $res.Confidence = 'Inferred'
        $res.Why = 'the integrity level of the process could not be read, so whether this crosses a privilege ' +
            'boundary is unmeasured and the finding is rated as if it does'
    } else {
        if ($TokenRid -ge 0x3000) { $res.Severity = 'HIGH' } elseif ($TokenRid -ge 0x2000) { $res.Severity = 'MEDIUM' }
        $level = $TokenRid -band 0x7000
        if ($level -gt $caller) {
            $res.Why = "this process runs at $name integrity, above the granted principal, so the grant is a privilege-escalation primitive"
        } elseif ($level -eq $caller) {
            $res.Why = "this process runs at $name integrity, the same level as the granted principal. The user it " +
                'runs as gains nothing; another standard user of this host can run code as that user'
        } else {
            $res.Why = "this process runs at $name integrity, BELOW the granted principal, so the grant is not an escalation path"
        }
    }
    if (-not $Label.Ok) {
        $res.Confidence = 'Inferred'
        $res.Why = "$($res.Why). The integrity label of the process object could not be read, so whether Windows " +
            'refuses the access to a lower caller was not measured'
    }
    return $res
}

# Who, among the low-privilege groups, can take over a process with this DACL.
# Returns [pscustomobject]@{ Ok; Grants = @({ Sid; Account; Rights = string[]; Mask }) }, one
# grant record per SID. Ok=$false: the SDDL could not be parsed, which is not a clean result.
function Get-TcpkProcessTakeoverGrants {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Sddl)
    $list = Get-TcpkKeyAceList -Sddl $Sddl
    if (-not $list.Ok) { return [pscustomobject]@{ Ok = $false; Grants = @() } }
    $acc = Resolve-TcpkLowPrivAccess -Aces @($list.Aces) -ObjectType 'process'
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($sid in @($acc.Keys)) {
        $mask = $acc[$sid].Own
        $rights = @(Get-TcpkMaskNames -Mask $mask -Bits $script:TcpkProcessTakeoverBits)
        if (-not $rights.Count) { continue }
        # 0x1F0FFF is the pre-Vista PROCESS_ALL_ACCESS, contained in the current 0x1FFFFF.
        if (($mask -band 0x001F0FFF) -eq 0x001F0FFF) { $rights += 'ALL_ACCESS' }
        $out.Add([pscustomobject]@{ Sid = $sid; Account = (Get-TcpkSidDisplayName $sid); Rights = $rights; Mask = $mask })
    }
    return [pscustomobject]@{ Ok = $true; Grants = $out.ToArray() }
}


# =====================================================================================
# Service objects
# =====================================================================================

# Rights on a service object, for evidence. These are service-specific bits: 0x2 is
# SERVICE_CHANGE_CONFIG here and FILE_WRITE_DATA on a file. The first three let the holder decide
# what the service runs and as whom ($script:TcpkServiceControlMask):
#   CHANGE_CONFIG           ChangeServiceConfig sets the program, the account and the start type
#   WRITE_DAC, WRITE_OWNER  grant itself CHANGE_CONFIG
# START and STOP control when it runs, not what. Windows grants START to ordinary users on many of
# its own services, so alone they are no weakness.
$script:TcpkServiceControlMask = 0x000C0002
$script:TcpkServiceAccessBits = [ordered]@{
    'CHANGE_CONFIG' = 0x00000002
    'WRITE_DAC'     = 0x00040000
    'WRITE_OWNER'   = 0x00080000
    'START'         = 0x00000010
    'STOP'          = 0x00000020
}

# Generic bits of a service access mask mapped to SERVICE rights (the documented mapping of the
# service control manager), generic bits dropped. GENERIC_READ maps to query, enumerate and
# interrogate rights only, none of which is in the table above, so it is dropped without being mapped.
function ConvertTo-TcpkServiceSpecificMask {
    [CmdletBinding()]
    param([int]$Mask)
    $m = $Mask
    if (($m -band 0x10000000) -ne 0) { $m = $m -bor 0x000F01FF }   # GENERIC_ALL     -> SERVICE_ALL_ACCESS
    if (($m -band 0x40000000) -ne 0) { $m = $m -bor 0x00020002 }   # GENERIC_WRITE   -> READ_CONTROL, CHANGE_CONFIG
    if (($m -band 0x20000000) -ne 0) { $m = $m -bor 0x00020170 }   # GENERIC_EXECUTE -> READ_CONTROL, START, STOP, PAUSE_CONTINUE, USER_DEFINED_CONTROL
    return ($m -band 0x0FFFFFFF)
}

# The DACL of a service as SDDL, read with 'sc.exe sdshow'. Reads only. Windows only.
# Returns [pscustomobject]@{ Ok; Sddl; Error }. Ok=$false: the descriptor was not read, which a
# caller reports as skipped, never as clean.
# sc.exe prints the descriptor on one line. A failure is a localized message, so it is told by the
# exit code, which is the Win32 error, and not by the text. sdshow asks for the DACL: a descriptor
# that comes back without a D: section has a NULL DACL.
function Read-TcpkServiceSddl {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    $res = [pscustomobject]@{ Ok = $false; Sddl = ''; Error = '' }
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }
    $lines = @()
    $code = -1
    try {
        $lines = @(& sc.exe sdshow $Name 2>$null)
        $code = $LASTEXITCODE
    } catch { $res.Error = "sc.exe did not run: $($_.Exception.Message)"; return $res }
    if ($code -ne 0) { $res.Error = "sc.exe sdshow error $code"; return $res }
    $text = "$(@($lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ -cmatch '^[OGDS]:' }) | Select-Object -First 1)"
    if (-not $text) { $res.Error = 'sc.exe sdshow printed no descriptor'; return $res }
    if ($text -cnotmatch 'D:') { $text = 'D:NO_ACCESS_CONTROL' }
    $res.Ok = $true
    $res.Sddl = $text
    return $res
}

# Who, among the low-privilege groups, can decide what a service with this DACL runs.
# Returns [pscustomobject]@{ Ok; Grants = string[] ('Account -> Right,Right') }, one text per SID.
# Ok=$false: the SDDL could not be parsed, which is not a clean result.
function Get-TcpkServiceControlGrants {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Sddl)
    $list = Get-TcpkKeyAceList -Sddl $Sddl
    if (-not $list.Ok) { return [pscustomobject]@{ Ok = $false; Grants = @() } }
    $note = ''
    if ($list.NullDacl) { $note = ' (NULL DACL)' }
    $acc = Resolve-TcpkLowPrivAccess -Aces @($list.Aces) -ObjectType 'service'
    $out = @(foreach ($sid in @($acc.Keys)) {
        if (($acc[$sid].Own -band $script:TcpkServiceControlMask) -eq 0) { continue }
        "$(Get-TcpkSidDisplayName $sid) -> $(@(Get-TcpkMaskNames -Mask $acc[$sid].Own -Bits $script:TcpkServiceAccessBits) -join ',')$note"
    })
    return [pscustomobject]@{ Ok = $true; Grants = $out }
}


# =====================================================================================
# Existing files
#
# Replacing a file that exists takes one of two routes:
#   overwrite  WriteData on the file, or WriteDAC / WriteOwner to obtain it
#   swap       remove the file, then create one with the same name. Removing needs DELETE on the
#              file or FILE_DELETE_CHILD on its folder; creating needs FILE_ADD_FILE on the
#              folder. WriteDAC or WriteOwner on the folder leads to both.
# DELETE alone, or FILE_DELETE_CHILD alone, removes the file and puts nothing in its place.
# FILE_ADD_FILE alone adds other names and leaves the file as it is. Neither is a replacement.
# =====================================================================================
$script:TcpkFolderSwapBits = [ordered]@{
    'AddFile'     = 0x00000002
    'DeleteChild' = 0x00000040
    'WriteDAC'    = 0x00040000
    'WriteOwner'  = 0x00080000
}

# What the DACL of an existing file and the DACL of its directory together let each low-privilege
# SID do to the file. The same person must hold both halves of a swap (Held), and a SID is named
# only for a route its own entries are part of.
# Writes one record per SID { Sid; File; Dir; Overwrite; ViaDir; ViaDelete }:
#   File, Dir   the rights its own entries leave it on the two objects
#   Overwrite   the file can be written
#   ViaDir      the file can be swapped with rights on the directory alone
#   ViaDelete   the file can be swapped with DELETE on the file and FILE_ADD_FILE on the directory
function Resolve-TcpkFileReplace {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$FileAces,
        [AllowNull()][AllowEmptyCollection()][object[]]$DirAces
    )
    # A SID that one of the two objects names is judged on both: its members may hold the other
    # half through another group, or be denied it.
    $named = @(@($FileAces) + @($DirAces) | Where-Object { $_ -and -not $_.InheritOnly -and "$($_.Type)" -eq 'allow' } |
        ForEach-Object { [pscustomobject]@{ Type = 'allow'; Sid = $_.Sid; Mask = 0; InheritOnly = $false } })
    $file = Resolve-TcpkLowPrivAccess -Aces (@($FileAces) + $named)
    $dir = Resolve-TcpkLowPrivAccess -Aces (@($DirAces) + $named)
    foreach ($sid in @($dir.Keys)) {
        $f = $file[$sid]
        $d = $dir[$sid]
        $swap = $d.Held -band 0x000C0000
        if (($d.Held -band 0x42) -eq 0x42) { $swap = $swap -bor 0x42 }
        $delete = (($d.Held -band 0x2) -ne 0 -and ($f.Held -band 0x10000) -ne 0)
        [pscustomobject]@{
            Sid = $sid; File = $f.Own; Dir = $d.Own
            Overwrite = (($f.Own -band 0x000C0002) -ne 0)
            ViaDir    = (($d.Own -band $swap) -ne 0)
            ViaDelete = ($delete -and (($d.Own -band 0x2) -ne 0 -or ($f.Own -band 0x10000) -ne 0))
        }
    }
}

# Evidence text of a swap from Resolve-TcpkFileReplace records: 'Account -> AddFile,DeleteChild on
# the folder' and, when DELETE on the file is the removing half, 'Account -> Delete on the file'.
# Every group that supplies a part is named, so the text holds both halves. Nothing without a swap.
function Format-TcpkFileSwap {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Records)
    $hits = @($Records | Where-Object { $_ -and ($_.ViaDir -or $_.ViaDelete) })
    $viaDir = @($hits | Where-Object { $_.ViaDir })
    if ($viaDir.Count) { $hits = $viaDir }
    $sids = @($hits | ForEach-Object { Get-TcpkTokenSids $_.Sid } | Select-Object -Unique)
    foreach ($r in @($Records | Where-Object { $_ -and $sids -contains $_.Sid })) {
        $n = @(Get-TcpkMaskNames -Mask $r.Dir -Bits $script:TcpkFolderSwapBits)
        if ($n.Count) { "$(Get-TcpkSidDisplayName $r.Sid) -> $($n -join ',') on the folder" }
        if (-not $viaDir.Count -and ($r.File -band 0x10000) -ne 0) { "$(Get-TcpkSidDisplayName $r.Sid) -> Delete on the file" }
    }
}

# Can a standard user put other content at the path of a file that exists?
# Returns [pscustomobject]@{ Ok; Dir; Overwrite; Swap; AddOnly }, the last three string[].
#   Overwrite  write grants on the file itself
#   Swap       grants that remove the file and create a new one
#   AddOnly    the folder accepts NEW files but this file cannot be removed or overwritten. Not a
#              replacement; matters only to a caller whose loader also reads other names from
#              the folder (the DLL search in an application directory).
# Ok=$false: the ACL of the file or of the folder was not read. Whatever was measured is still
# returned; an empty result with Ok=$false is a skip, not a clean result.
function Get-TcpkFileReplaceGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $dir = Get-TcpkWinPathDir $Path
    $w = Get-TcpkItemWriteGrants -Path $Path
    $res = [pscustomobject]@{ Ok = [bool]$w.Ok; Dir = $dir; Overwrite = @($w.Grants | Where-Object { $_ }); Swap = @(); AddOnly = @() }
    if (-not $dir) { return $res }
    $d = Get-TcpkFileAceList -Path $dir
    if (-not $d.Ok) { $res.Ok = $false; return $res }
    $f = Get-TcpkFileAceList -Path $Path
    $res.Swap = @(Format-TcpkFileSwap (Resolve-TcpkFileReplace -FileAces @($f.Aces) -DirAces @($d.Aces)))
    if (-not $res.Swap.Count) { $res.AddOnly = @((Get-TcpkPlantGrants -Path $Path).Grants | Where-Object { $_ }) }
    return $res
}

# Can a standard user decide what a file holds that somebody else starts or loads?
# Returns [pscustomobject]@{ State; Dir; Grants = string[]; Unread }:
#   replaceable           the file exists and can be overwritten, or removed and created again
#   missing               the file does not exist and can be created
#   folder-accepts-files  -Program only: the file is protected, but new files can be added beside
#                         it. Windows searches the folder of a program first for a DLL the program
#                         loads by name. Which names it loads is not read here.
#   ''                    none of these. Unread names the path whose ACL could not be read, if any:
#                         then nothing was established, which is not a clean result.
# -Program is left out for a DLL that rundll32 or regsvr32 loads: the folder searched first is
# then that of the host program, not the folder of the DLL.
function Get-TcpkStartedFileRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Program)
    $res = [pscustomobject]@{ State = ''; Dir = ''; Grants = @(); Unread = '' }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $r = Get-TcpkFileReplaceGrants -Path $Path
        $res.Dir = "$($r.Dir)"
        $res.Grants = @(@($r.Overwrite) + @($r.Swap) | Where-Object { $_ })
        if ($res.Grants.Count) { $res.State = 'replaceable'; return $res }
        if (-not $r.Ok) { $res.Unread = $Path; return $res }
        if ($Program -and $r.AddOnly.Count) { $res.State = 'folder-accepts-files'; $res.Grants = @($r.AddOnly) }
        return $res
    }
    $g = Get-TcpkPlantGrants -Path $Path
    $res.Dir = "$($g.Anchor)"
    if (-not $g.Ok) { $res.Unread = $res.Dir; return $res }
    $res.Grants = @($g.Grants | Where-Object { $_ })
    if ($res.Grants.Count) { $res.State = 'missing' }
    return $res
}

# One right on one EXISTING file or directory. -Need:
#   Overwrite        the content of a file, through the rights on the file
#   AddFile          a new file in a directory
#   AddSubdirectory  a new directory in a directory (to create a missing path below it)
# WriteDAC and WriteOwner count for each: they lead to the right.
# Returns [pscustomobject]@{ Ok; Item = 'file'|'dir'; Grants = string[] ('Account -> Right,Right');
# CanReplace }. CanReplace says that a file can be deleted and another created under its name:
#   AddFile    any file in the directory, whatever its own DACL says
#   Overwrite  this file, which cannot be written: Grants are then DELETE on it and AddFile on its
#              directory. Not set when the rights on the directory alone are enough (AddFile says so).
# Ok=$false: a DACL was not read, which a caller reports as skipped, never as clean.
$script:TcpkFileAccessBits = [ordered]@{
    'WriteData/AddFile'          = 0x00000002
    'AppendData/AddSubdirectory' = 0x00000004
    'DeleteChild'                = 0x00000040
    'WriteDAC'                   = 0x00040000
    'WriteOwner'                 = 0x00080000
}
function Get-TcpkStandardUserWrites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('Overwrite', 'AddFile', 'AddSubdirectory')][string]$Need
    )
    $res = [pscustomobject]@{ Ok = $false; Item = 'dir'; Grants = @(); CanReplace = $false }
    if ($Need -eq 'Overwrite') { $res.Item = 'file' }
    $list = Get-TcpkFileAceList -Path $Path
    if (-not $list.Ok) { return $res }
    $res.Ok = $true
    if ($Need -eq 'Overwrite') {
        $res.Grants = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkFileWriteBits -Want 0x000C0002)
        if ($res.Grants.Count) { return $res }
        $up = Get-TcpkFileAceList -Path (Get-TcpkWinPathDir $Path)
        $res.Ok = [bool]$up.Ok
        $recs = @(Resolve-TcpkFileReplace -FileAces @($list.Aces) -DirAces @($up.Aces))
        if (-not @($recs | Where-Object { $_.ViaDir }).Count) { $res.Grants = @(Format-TcpkFileSwap $recs) }
        $res.CanReplace = ($res.Grants.Count -gt 0)
        return $res
    }
    $want = 0x000C0002
    if ($Need -eq 'AddSubdirectory') { $want = 0x000C0004 }
    elseif (@(Resolve-TcpkFileReplace -DirAces @($list.Aces) | Where-Object { $_.ViaDir }).Count) {
        $res.CanReplace = $true
        $want = 0x000C0042
    }
    $res.Grants = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkFileAccessBits -Want $want)
    return $res
}

# True for a path with a fixed local root. A bare name, a relative path and a UNC path are not:
# the first two depend on the search order of whoever starts them, and the ACL of a share is
# not this host's.
function Test-TcpkLocalRootedPath {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path -or $Path.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $false }
    if ($Path -match '^[A-Za-z]:[\\/]') { return $true }
    # Off Windows (tests) '/x' is the rooted form; on Windows '\x' depends on the current drive.
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { return $false }
    return [System.IO.Path]::IsPathRooted($Path)
}
