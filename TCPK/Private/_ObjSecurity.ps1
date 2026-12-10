# Security descriptors for kernel objects other than the process itself: THREADS and
# ACCESS TOKENS. Test-TcpkProcessDacl already covers the process object; these are the
# same class of bug on the neighbouring objects, and both are injection primitives in
# their own right:
#
#   thread  THREAD_SET_CONTEXT lets a caller rewrite the register state of a thread,
#           which redirects execution without ever touching process memory rights.
#   token   TOKEN_DUPLICATE on an elevated process's token lets a caller clone it and
#           spawn a process with those rights.
#
# Also exposes the token's UAC virtualization state, which is read from the same handle.
# Read-only throughout: opens with QUERY | READ_CONTROL and never modifies anything.

$script:TcpkObjSecSrc = @'
using System;
using System.Runtime.InteropServices;
namespace Tcpk {
 public static class ObjSec {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool inh, int pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenThread(uint a, bool inh, int tid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr tok);
  [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle, int objectType, int securityInfo,
     IntPtr o, IntPtr g, out IntPtr dacl, IntPtr sacl, out IntPtr sd);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, int si, out IntPtr str, out int len);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr tok, int cls, out uint val, int len, out int ret);

  const int SE_KERNEL_OBJECT = 6;
  const int DACL_SECURITY_INFORMATION = 4;
  const uint READ_CONTROL = 0x00020000;

  static string SddlFrom(IntPtr handle) {
     IntPtr sd; IntPtr dacl;
     uint r = GetSecurityInfo(handle, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                              IntPtr.Zero, IntPtr.Zero, out dacl, IntPtr.Zero, out sd);
     if (r != 0 || sd == IntPtr.Zero) return null;
     // A NULL DACL. The conversion below is documented to fail for it.
     if (dacl == IntPtr.Zero) { LocalFree(sd); return "D:NO_ACCESS_CONTROL"; }
     IntPtr str; int len;
     bool ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, DACL_SECURITY_INFORMATION, out str, out len);
     string s = ok ? Marshal.PtrToStringUni(str) : null;
     if (str != IntPtr.Zero) LocalFree(str);
     LocalFree(sd);
     return s;
  }

  // THREAD_QUERY_INFORMATION | READ_CONTROL
  public static string GetThreadSddl(int tid) {
     IntPtr h = OpenThread(0x0040 | READ_CONTROL, false, tid);
     if (h == IntPtr.Zero) return null;
     try { return SddlFrom(h); } finally { CloseHandle(h); }
  }

  // PROCESS_QUERY_INFORMATION -> TOKEN_QUERY | READ_CONTROL
  public static string GetTokenSddl(int pid) {
     IntPtr h = OpenProcess(0x0400, false, pid);
     if (h == IntPtr.Zero) return null;
     IntPtr tok = IntPtr.Zero;
     try {
        if (!OpenProcessToken(h, 0x0008 | READ_CONTROL, out tok)) return null;
        return SddlFrom(tok);
     } finally {
        if (tok != IntPtr.Zero) CloseHandle(tok);
        CloseHandle(h);
     }
  }

  // Packed UAC virtualization state: -1 unreadable, else (allowed ? 2 : 0) | (enabled ? 1 : 0).
  // TokenVirtualizationAllowed = 23, TokenVirtualizationEnabled = 24.
  public static int GetVirtualization(int pid) {
     IntPtr h = OpenProcess(0x0400, false, pid);
     if (h == IntPtr.Zero) return -1;
     IntPtr tok = IntPtr.Zero;
     try {
        if (!OpenProcessToken(h, 0x0008, out tok)) return -1;
        uint allowed = 0, enabled = 0; int ret;
        bool okA = GetTokenInformation(tok, 23, out allowed, 4, out ret);
        bool okE = GetTokenInformation(tok, 24, out enabled, 4, out ret);
        if (!okA && !okE) return -1;
        int v = 0;
        if (okA && allowed != 0) v |= 2;
        if (okE && enabled != 0) v |= 1;
        return v;
     } finally {
        if (tok != IntPtr.Zero) CloseHandle(tok);
        CloseHandle(h);
     }
  }
 }
}
'@

if (-not ('Tcpk.ObjSec' -as [type])) {
    try { Add-Type -TypeDefinition $script:TcpkObjSecSrc -ErrorAction Stop } catch { }
}

# Well-known low-privilege SIDs. THE one list: Test-TcpkProcessDacl used to carry a
# byte-identical copy, which is exactly how two graders drift apart.
#
# S-1-15-2-1 (ALL APPLICATION PACKAGES) and S-1-15-2-2 (ALL RESTRICTED APPLICATION
# PACKAGES) are here because TCPK audits MSIX targets, and for a packaged application the
# principal on the other side of the boundary IS the AppContainer. They count for kernel
# objects (process, thread, token, handle), whose DACL normally grants the user the sandboxed
# code runs as. For "what can a standard user write" on a file or key they do not count: see
# Resolve-TcpkLowPrivAccess (_AceMasks.ps1).
#
# Per-package SIDs (S-1-15-2-<hash>-<hash>-...) are deliberately NOT matched. They identify
# one specific package, so a grant to one is normal for that package's own data and says
# nothing about a boundary; only the two catch-all SIDs mean "any sandboxed code".
#
# S-1-5-32-547 (Power Users) came from Test-TcpkPersistenceLoadPoints and
# Test-TcpkUninstallStringHijack, which carried their own list containing it while this one
# did not. That is the cost of a duplicate: this list was the narrower of the two and every
# consumer of it was blind to a Power Users grant. The group is deprecated but present on
# upgraded and domain-joined machines, and a write grant to it is a real one.
$script:TcpkLowPrivSids = @(
    'S-1-1-0',          # Everyone
    'S-1-5-11',         # Authenticated Users
    'S-1-5-32-545',     # BUILTIN\Users
    'S-1-5-4',          # INTERACTIVE
    'S-1-5-7',          # ANONYMOUS
    'S-1-5-32-546',     # Guests
    'S-1-5-32-547',     # Power Users (legacy, still present on upgraded installs)
    'S-1-15-2-1',       # ALL APPLICATION PACKAGES
    'S-1-15-2-2'        # ALL RESTRICTED APPLICATION PACKAGES
)

# Domain Users (S-1-5-21-<domain>-513; on a workgroup machine the local 'None' group with the
# same RID) holds every ordinary account, so a write grant to it is a standard-user grant.
# It cannot sit in the list above because the domain part differs per host. The old
# English-name checks caught it through '\bUsers\b'; the SID checks must too.
function Test-TcpkLowPrivSid {
    param([AllowEmptyString()][AllowNull()][string]$Sid)
    if (-not $Sid) { return $false }
    if ($script:TcpkLowPrivSids -contains $Sid) { return $true }
    return [regex]::IsMatch($Sid, '^S-1-5-21-\d+-\d+-\d+-513$')
}

# Groups every standard interactive user is in. A deny ACE for any of them applies to that
# user whichever group the matching allow ACE names. Domain Users (-513) is NOT one of them:
# a local account is never in a domain's Domain Users, and a user from another domain is not
# in this one's, yet both hold BUILTIN\Users. A deny to -513 removes only a grant to -513.
$script:TcpkStandardUserSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4')
function Test-TcpkStandardUserSid {
    param([AllowEmptyString()][AllowNull()][string]$Sid)
    if (-not $Sid) { return $false }
    return ($script:TcpkStandardUserSids -contains $Sid)
}

# Generic bits of a file or directory access mask mapped to the specific rights they stand
# for (FILE_ALL_ACCESS, FILE_GENERIC_WRITE), generic bits dropped. Windows maps them when an
# ACE is inherited, so an object-inherit ACE (where they usually sit) and the ACE a file gets
# from it differ: compare allows and denies only after mapping both.
function ConvertTo-TcpkFileSpecificMask {
    param([int]$Mask)
    $m = $Mask
    if (($m -band 0x10000000) -ne 0) { $m = $m -bor 0x001F01FF }   # GENERIC_ALL
    if (($m -band 0x40000000) -ne 0) { $m = $m -bor 0x00120116 }   # GENERIC_WRITE
    return ($m -band 0x0FFFFFFF)
}

# Every allow entry in the SDDL of a kernel object (thread, token, object behind a handle) that
# grants a low-privilege well-known group any right in $RightsMap. Returns records
# @{ Account; Sid; Granted[]; Mask }, one per entry. An InheritOnly entry does not apply to the
# object and is not listed.
# This LISTS entries: denies are not subtracted and application package groups count. To ask what a
# standard user may do to a file, directory or key, use Get-TcpkItemWriteGrants, Get-TcpkPlantGrants
# or Get-TcpkKeyWriteGrants.
#   -Sddl  from a read that asked for the DACL. A NULL DACL (Test-TcpkNullDaclSddl) is then one
#          record: Everyone, every right of the map, Mask -1 (all bits).
# A conditional entry is not listed, because whether its condition holds is not measured. Text
# that does not parse lists nothing, which the caller cannot tell from a clean DACL.
function Get-TcpkSddlLowPrivGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Sddl,
          [Parameter(Mandatory)][System.Collections.IDictionary]$RightsMap)

    $danger = 0
    foreach ($v in $RightsMap.Values) { $danger = $danger -bor [int]$v }
    # READ_CONTROL (0x20000) and SYNCHRONIZE (0x100000) are benign standard rights that a
    # composite *_ALL_ACCESS mask carries. A low-privilege grant of ONLY those is not an
    # injection primitive (it reads the descriptor / waits on the object), so strip them --
    # otherwise any RightsMap containing ALL_ACCESS flags read-only ACEs as dangerous.
    $danger = $danger -band (-bnot 0x00120000)

    $text = $Sddl
    if (Test-TcpkNullDaclSddl $Sddl) { $text = 'D:NO_ACCESS_CONTROL' }
    $list = Get-TcpkKeyAceList -Sddl $text
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($a in @($list.Aces)) {
        if (-not $a -or $a.InheritOnly -or "$($a.Type)" -ne 'allow' -or -not (Test-TcpkLowPrivSid $a.Sid)) { continue }
        $mask = [int]$a.Mask
        if ($list.NullDacl) { $mask = -1 }
        if (($mask -band $danger) -eq 0) { continue }
        $out.Add([pscustomobject]@{
            Account = (Get-TcpkSidDisplayName $a.Sid); Sid = $a.Sid
            Granted = @(Get-TcpkMaskNames -Mask $mask -Bits $RightsMap); Mask = $mask
        })
    }
    return $out.ToArray()
}


# Can a standard user CREATE a file at this path? Overwriting a file that exists is a different
# question with a right of its own: Get-TcpkItemWriteGrants. Creating one is a right on a DIRECTORY:
#
#   leaf directory EXISTS      -> needs FILE_ADD_FILE (0x2) on it
#   leaf directory is MISSING  -> needs FILE_ADD_SUBDIRECTORY (0x4) on the nearest
#                                 existing ancestor. Creating the directory makes the
#                                 attacker its owner, so everything below follows.
#
# The second case is the one that matters in practice. The registration that prompted
# this check pointed into %PROGRAMDATA%\<vendor>\, where the vendor directory did not
# exist and C:\ProgramData grants Users FILE_ADD_SUBDIRECTORY by default.
#
# Keep FILE_ADD_SUBDIRECTORY out of the first case: it puts no file into a directory that exists,
# and every drive root grants it to Users by default.
#
# Who holds the right is decided by SID and mask (Resolve-TcpkLowPrivAccess) rather than by
# regex on the FileSystemRights string, because a substring match on 'Write' also hits
# WriteAttributes and WriteExtendedAttributes, which change metadata and cannot plant
# anything. WriteDAC and WriteOwner also place the file: the holder grants itself the rest.
# Returns Ok=$false when the ACL could not be read or parsed, so such a path is reported as
# skipped rather than silently passing as clean.
$script:TcpkPlantRights = [ordered]@{
    'WriteData/AddFile'          = 0x00000002
    'AppendData/AddSubdirectory' = 0x00000004
    'WriteDAC'                   = 0x00040000
    'WriteOwner'                 = 0x00080000
}

function Get-TcpkPlantGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)

    $ImagePath = $Path
    $none = [pscustomobject]@{ Ok = $true; Anchor = $null; Needed = $null; Grants = @() }

    $leaf = $null
    try { $leaf = [IO.Path]::GetDirectoryName($ImagePath) } catch { return $none }
    if (-not $leaf) { return $none }

    # Walk up to the deepest directory that actually exists. Whether we stopped at the
    # leaf or above it decides which right is the planting primitive.
    $anchor = $leaf
    while ($anchor -and -not (Test-Path -LiteralPath $anchor -PathType Container)) {
        $up = $null
        try { $up = [IO.Path]::GetDirectoryName($anchor) } catch { $up = $null }
        if (-not $up -or $up -eq $anchor) { $anchor = $null; break }
        $anchor = $up
    }
    if (-not $anchor) { return $none }

    $needed = if ($anchor -eq $leaf) { 'WriteData/AddFile' } else { 'AppendData/AddSubdirectory' }

    $list = Get-TcpkFileAceList -Path $anchor
    $grants = @()
    if ($list.Ok) { $grants = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$needed])) }
    return [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $anchor; Needed = $needed; Grants = $grants }
}

# Rights that let a standard user change an existing FILE: overwrite its content, or rewrite
# its DACL or owner and then overwrite it. WriteAttributes and WriteExtendedAttributes change
# metadata only and are deliberately absent; the old name-and-string checks counted them
# because 'WriteAttributes' contains 'Write'.
$script:TcpkFileWriteBits = [ordered]@{
    'WriteData'  = 0x00000002
    'WriteDAC'   = 0x00040000
    'WriteOwner' = 0x00080000
}

# Can a standard user write an EXISTING file or directory? By SID and access mask, so it
# works on non-English Windows and ignores metadata-only rights.
#   directory: can a file be added to it (Get-TcpkPlantGrants on a child path)
#   file:      can it be overwritten, or its DACL / owner taken over
# Returns [pscustomobject]@{ Ok; Item = 'dir'|'file'; Grants = string[] }. Ok is $false when
# the ACL could not be read or parsed, so callers report a skip instead of a clean result.
function Get-TcpkItemWriteGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)

    if ($Directory) {
        $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($Path, 'tcpk-plant-probe.dll'))
        return [pscustomobject]@{ Ok = [bool]$g.Ok; Item = 'dir'; Grants = @($g.Grants | Where-Object { $_ }) }
    }

    $list = Get-TcpkFileAceList -Path $Path
    $grants = @()
    if ($list.Ok) { $grants = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkFileWriteBits -Want 0x000C0002) }
    return [pscustomobject]@{ Ok = [bool]$list.Ok; Item = 'file'; Grants = $grants }
}

# Can a standard user overwrite the FILES a directory hands its ACL down to? An allow ACE
# with object-inherit (OI) carries its rights to every file created in the directory, so a
# write grant there makes those files overwritable even when the directory itself only allows
# reading (the grant is InheritOnly on the directory). Get-TcpkItemWriteGrants -Directory
# answers a different question (can a file be ADDED) and correctly ignores such an ACE.
# Returns [pscustomobject]@{ Ok; Grants = string[] }; Ok is $false when the ACL could not be
# read or parsed. The rules are those of Resolve-TcpkLowPrivAccess, applied to the object-inherit
# entries alone. A NULL DACL hands nothing down, although .Access shows a made-up inheritable rule
# for it: files created there get the default DACL of whoever creates them.
function Get-TcpkInheritedFileWriteGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $fail = [pscustomobject]@{ Ok = $false; Grants = @() }
    $acl = $null
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $fail }
    if (-not $acl) { return $fail }
    $names = @{}
    $aces = @()
    $sddl = "$($acl.Sddl)"
    if (Test-TcpkNullDaclSddl $sddl) { return [pscustomobject]@{ Ok = $true; Grants = @() } }
    if ($sddl) {
        $list = Get-TcpkKeyAceList -Sddl $sddl
        if (-not $list.Ok) { return $fail }
        $aces = @($list.Aces | Where-Object { $_.ObjectInherit })
    } else {
        # A descriptor object without text: its rules. They show a conditional entry as a plain one.
        $aces = @(foreach ($r in @($acl.Access)) {
            if (-not $r -or ([int]$r.InheritanceFlags -band [int][System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -eq 0) { continue }
            $sid = ''
            try { $sid = "$($r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value)" } catch { continue }
            $names[$sid] = "$($r.IdentityReference.Value)"
            [pscustomobject]@{ Type = "$($r.AccessControlType)".ToLowerInvariant(); Sid = $sid; Mask = [int]$r.FileSystemRights }
        })
    }
    # InheritOnly describes the directory. For the files these entries are their own.
    $acc = Resolve-TcpkLowPrivAccess -Aces @($aces | ForEach-Object { [pscustomobject]@{ Type = $_.Type; Sid = $_.Sid; Mask = $_.Mask; InheritOnly = $false } })
    $out = @(foreach ($sid in @($acc.Keys)) {
        $keep = @(Get-TcpkMaskNames -Mask $acc[$sid].Own -Bits $script:TcpkFileWriteBits)
        if (-not $keep.Count) { continue }
        $who = $names[$sid]
        if (-not $who) { $who = Get-TcpkSidDisplayName $sid }
        "$who -> $($keep -join ',') (inherited by files)"
    })
    return [pscustomobject]@{ Ok = $true; Grants = $out }
}

# Pick the image path out of a server value. LocalServer32 carries arguments and the
# value may or may not be quoted, so a single regex strip is not safe: it turns
# "C:\Program Files\My App -X\srv.exe" into a path that does not exist, which would be
# reported as a dangling registration. Try the readings in order and prefer whichever
# one resolves; only when none resolves does the choice matter, and then the quoted
# span (or the argument-stripped form) is the honest candidate to name in the finding.
function Resolve-TcpkComServerImage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $v = "$Value".Trim()
    if (-not $v) { return $null }

    $cands = New-Object 'System.Collections.Generic.List[string]'
    if ($v.StartsWith('"')) {
        $close = $v.IndexOf('"', 1)
        if ($close -gt 1) { [void]$cands.Add($v.Substring(1, $close - 1)) }
    }
    [void]$cands.Add(($v -replace '"', ''))
    [void]$cands.Add((($v -replace '"', '') -replace '\s+[/-].*$', ''))

    $best = $null
    foreach ($c in $cands) {
        $p = "$c".Trim()
        if (-not $p) { continue }
        try { $p = [Environment]::ExpandEnvironmentVariables($p) } catch { }

        # IsPathRooted / GetFullPath throw on an invalid path character in .NET
        # Framework. Registry data is attacker-influenced and routinely junk, so a
        # value like that is dropped rather than allowed to terminate the check.
        $bad = $false
        foreach ($ch in [IO.Path]::GetInvalidPathChars()) {
            if ($p.IndexOf($ch) -ge 0) { $bad = $true; break }
        }
        if ($bad) { continue }
        try { if ([IO.Path]::IsPathRooted($p)) { $p = [IO.Path]::GetFullPath($p) } } catch { continue }

        if (-not $best) { $best = $p }
        if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) {
            return [pscustomobject]@{ Path = $p; Exists = $true }
        }
    }
    return [pscustomobject]@{ Path = $best; Exists = $false }
}


# =====================================================================================
# COM security descriptors (AppID LaunchPermission / AccessPermission, and the machine
# defaults under HKLM\SOFTWARE\Microsoft\Ole).
#
# These are stored as a BINARY self-relative SECURITY_DESCRIPTOR, not SDDL text, so they
# cannot go through Get-TcpkSddlLowPrivGrants directly. This converts once and applies the
# same low-privilege trustee test both callers need.
#
# COM access-mask bits, for reading the Evidence: Execute 0x01 = Local Access,
# 0x02 = Remote Access, Execute_Local 0x04 = Local Launch, 0x08 = Remote Launch,
# 0x10 = Local Activate, 0x20 = Remote Activate.
#
# Trustees are matched by SDDL alias AND raw SID, because GetSddlForm emits the alias for
# well-known accounts (WD, AU, BU, IU, AN) and a raw SID for everything else. Matching only
# one form silently misses half the cases.
#
# The stored value is the whole descriptor, so one without a DACL has a NULL DACL: every access
# for everyone, reported as such in BadAces. Only with an owner and a group, though: AccessCheck
# fails on a descriptor that lacks one of them, so such a value is not a readable one.
#
# Returns @{ Ok; Sddl; BadAces[] }. Ok=$false means the descriptor could not be parsed at
# all, which the caller must report as unknown rather than clean.
function Get-TcpkComSdLowPrivAces {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$Binary)

    $none = [pscustomobject]@{ Ok = $false; Sddl = ''; BadAces = @() }
    if ($null -eq $Binary) { return $none }

    $sddl = ''
    try {
        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($Binary, 0)
        if ($null -eq $sd.DiscretionaryAcl) {
            if (-not $sd.Owner -or -not $sd.Group) { return $none }
            return [pscustomobject]@{ Ok = $true; Sddl = 'D:NO_ACCESS_CONTROL'; BadAces = @('NULL DACL, every access for Everyone') }
        }
        $sddl = $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    } catch { return $none }
    if (-not $sddl) { return $none }

    $bad = @()
    foreach ($aceMatch in [regex]::Matches($sddl, '\(([^()]*)\)')) {
        $ace = $aceMatch.Groups[1].Value
        $parts = $ace -split ';'
        if ($parts.Count -lt 6) { continue }
        if ($parts[0] -notmatch '^A') { continue }   # Allow ACEs only
        $trustee = $parts[5]
        if ($trustee -match '^(WD|AU|BU|IU|AN|S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-4|S-1-5-7)$') {
            $bad += $ace
        }
    }
    return [pscustomobject]@{ Ok = $true; Sddl = $sddl; BadAces = $bad }
}
