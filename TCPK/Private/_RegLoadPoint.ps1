#requires -Version 5.1
# Registry load-point foundation helpers. No checks and no findings live here: the registry
# load-point checks (COM, ServiceDll, persistence and registry load points, IFEO, print, LSA,
# time providers) call these so every one of them reads values, views and key ACLs the same way.
#
#   Get-TcpkRegValueRaw       one value, UNEXPANDED, with its kind (REG_SZ vs REG_EXPAND_SZ)
#   Get-TcpkRegKeyBothViews   one key read in the 64-bit and the 32-bit registry view
#   Get-TcpkKeyWriteGrants    can a standard user write (or create) this key, by SID and mask
#   Find-TcpkTreeTwin         is this System32 file a byte-identical copy of a file in -Path
#
# Lower-level pieces, also callable: ConvertFrom-TcpkRegPath, Read-TcpkRegKeyRaw,
# Read-TcpkRegKeySddl, ConvertTo-TcpkKeySpecificMask, Get-TcpkKeyAceList,
# Resolve-TcpkKeyWriteGrants, Get-TcpkTreeFileIndex, Get-TcpkFileSha256, Clear-TcpkTreeTwinCache.
#
# WHY RAW VALUES. RegistryKey.GetValue and Get-ItemProperty expand a REG_EXPAND_SZ value in the
# SCANNING process's environment. The process that loads the DLL expands it in its own
# environment, which differs for per-user variables (%TEMP%, %LOCALAPPDATA%) and for the
# bitness-dependent ones (%ProgramFiles% is the (x86) directory in a 32-bit process). Reading
# with DoNotExpandEnvironmentNames keeps the value as stored, and Expand-TcpkLoaderEnvString
# (_LoaderEnv.ps1) expands it for the loader's identity and bitness.
#
# WHY BOTH VIEWS. On a 64-bit OS, HKLM\SOFTWARE (with documented shared exceptions) and
# HKCU\SOFTWARE\Classes are redirected for 32-bit processes to WOW6432Node. A 32-bit loader reads
# the 32-bit view, so a check that reads only the 64-bit view misses every 32-bit registration.
# RegistryKey.OpenBaseKey with an explicit view reads either view whatever the scanner's bitness.
#
# HKCR merges the scanning user's HKCU\Software\Classes over HKLM\Software\Classes, so a check
# that wants machine registrations passes HKLM\SOFTWARE\Classes\..., not HKCR\...
#
# The only code here that touches Microsoft.Win32 is Read-TcpkRegKeyRaw and Read-TcpkRegKeySddl.
# Everything else works on their plain records, so the logic is testable off Windows by mocking
# those two.

$script:TcpkRegHiveAlias = @{
    'HKLM' = 'LocalMachine';  'HKEY_LOCAL_MACHINE'  = 'LocalMachine'
    'HKCU' = 'CurrentUser';   'HKEY_CURRENT_USER'   = 'CurrentUser'
    'HKCR' = 'ClassesRoot';   'HKEY_CLASSES_ROOT'   = 'ClassesRoot'
    'HKU'  = 'Users';         'HKEY_USERS'          = 'Users'
    'HKCC' = 'CurrentConfig'; 'HKEY_CURRENT_CONFIG' = 'CurrentConfig'
}
$script:TcpkRegHiveShort = @{
    'LocalMachine' = 'HKLM'; 'CurrentUser' = 'HKCU'; 'ClassesRoot' = 'HKCR'; 'Users' = 'HKU'; 'CurrentConfig' = 'HKCC'
}

# Split a registry key path into hive and subkey. Accepts 'HKLM\...', 'HKLM:\...',
# 'HKEY_LOCAL_MACHINE\...', 'Registry::HKEY_LOCAL_MACHINE\...' and the
# 'Microsoft.PowerShell.Core\Registry::' provider form. '/' is NOT treated as a separator: it is
# a legal character in a key name (MIME types under HKCR). Returns $null when the hive is not
# recognised, else [pscustomobject]@{ Hive (RegistryHive name); SubKey; Display ('HKLM\...') }.
function ConvertFrom-TcpkRegPath {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Key)
    if ([string]::IsNullOrWhiteSpace($Key)) { return $null }
    $k = $Key.Trim()
    foreach ($pre in @('Microsoft.PowerShell.Core\Registry::', 'Registry::')) {
        if ($k.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) { $k = $k.Substring($pre.Length); break }
    }
    $cut = $k.IndexOf('\')
    $hiveTok = $k
    $rest = ''
    if ($cut -ge 0) { $hiveTok = $k.Substring(0, $cut); $rest = $k.Substring($cut + 1) }
    $hiveTok = $hiveTok.TrimEnd(':')
    if (-not $script:TcpkRegHiveAlias.ContainsKey($hiveTok)) { return $null }
    $hive = $script:TcpkRegHiveAlias[$hiveTok]
    $sub = $rest.Trim('\')
    while ($sub.Contains('\\')) { $sub = $sub.Replace('\\', '\') }
    $display = $script:TcpkRegHiveShort[$hive]
    if ($sub) { $display = $display + '\' + $sub }
    [pscustomobject]@{ Hive = $hive; SubKey = $sub; Display = $display }
}

# '64', '32' or 'Default' from the spellings callers use ('64', 'Registry64', '32', ...).
function ConvertTo-TcpkRegViewName {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$View)
    $v = "$View".Trim()
    if ($v -eq '64' -or $v -ieq 'Registry64') { return '64' }
    if ($v -eq '32' -or $v -ieq 'Registry32') { return '32' }
    return 'Default'
}

# RegistryView value for a view name from ConvertTo-TcpkRegViewName.
function ConvertTo-TcpkRegViewEnum {
    param([string]$View)
    switch ($View) {
        '64'    { return [Microsoft.Win32.RegistryView]::Registry64 }
        '32'    { return [Microsoft.Win32.RegistryView]::Registry32 }
        default { return [Microsoft.Win32.RegistryView]::Default }
    }
}

# THE registry reader. Opens the key read-only in the given view and returns its values exactly
# as stored: REG_EXPAND_SZ stays unexpanded (DoNotExpandEnvironmentNames) and each value carries
# its kind (String, ExpandString, MultiString, DWord, QWord, Binary, None, Unknown).
#   -ValueName           read only these values (case-insensitive; '' is the default value)
#   -IncludeSubKeyNames  also list the subkey names (skipped by default: a key such as CLSID has
#                        thousands of them)
# Returns [pscustomobject]@{ Ok; Exists; Key; Display; View; Values = @({ Name; Kind; Value });
# SubKeyNames; Error }. Ok is $false when nothing could be read (not Windows, access denied,
# bad key); Ok=$true with Exists=$false is a measured absence.
function Read-TcpkRegKeyRaw {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Key,
        [AllowEmptyString()][string]$View = '64',
        [string[]]$ValueName,
        [switch]$IncludeSubKeyNames
    )
    $v = ConvertTo-TcpkRegViewName $View
    $res = [pscustomobject]@{ Ok = $false; Exists = $false; Key = $Key; Display = ''; View = $v; Values = @(); SubKeyNames = @(); Error = '' }
    $p = ConvertFrom-TcpkRegPath -Key $Key
    if (-not $p) { $res.Error = 'bad-key'; return $res }
    $res.Display = $p.Display
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }

    $base = $null
    $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$p.Hive, (ConvertTo-TcpkRegViewEnum $v))
        if ($p.SubKey) { $k = $base.OpenSubKey($p.SubKey, $false) } else { $k = $base }
    } catch [System.Security.SecurityException] {
        # OpenSubKey opens by name, so a denial means the key exists and cannot be read.
        $res.Exists = $true
        $res.Error = 'access-denied'
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    } catch {
        $res.Error = "open-failed: $($_.Exception.Message)"
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    }
    if (-not $k) {
        $res.Ok = $true
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    }
    try {
        $res.Exists = $true
        $names = @($k.GetValueNames())
        $want = $names
        if ($PSBoundParameters.ContainsKey('ValueName')) {
            $want = @(foreach ($n in @($ValueName)) {
                $hit = @($names | Where-Object { "$_" -ieq "$n" })
                if ($hit.Count) { $hit[0] }
            })
        }
        $vals = New-Object 'System.Collections.Generic.List[object]'
        foreach ($n in $want) {
            $kind = 'Unknown'
            $val = $null
            try { $kind = "$($k.GetValueKind($n))" } catch { $kind = 'Unknown' }
            try {
                $val = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            } catch {
                Write-Verbose "Read-TcpkRegKeyRaw: value '$n' under $($p.Display) unreadable: $($_.Exception.Message)"
                continue
            }
            $vals.Add([pscustomobject]@{ Name = "$n"; Kind = $kind; Value = $val })
        }
        $res.Values = $vals.ToArray()
        if ($IncludeSubKeyNames) { $res.SubKeyNames = @($k.GetSubKeyNames()) }
        $res.Ok = $true
    } catch {
        $res.Error = "read-failed: $($_.Exception.Message)"
    } finally {
        if ($k -and -not [object]::ReferenceEquals($k, $base)) { try { $k.Dispose() } catch { } }
        if ($base) { try { $base.Dispose() } catch { } }
    }
    return $res
}

# One registry value, unexpanded, with its kind.
#   -Key   'HKLM\SOFTWARE\Classes\CLSID\{...}\InprocServer32' (any form ConvertFrom-TcpkRegPath takes)
#   -Name  value name; '' or '(default)' is the default value
#   -View  '64' (default), '32' or 'Default' (the scanner's own view: avoid)
# Returns [pscustomobject]@{ Ok; KeyExists; Found; Key; Name; View; Kind; Value; Error }.
# Kind 'ExpandString' means Value still holds %VAR% references the loader expands; 'MultiString'
# means Value is a string[]. Ok=$false: nothing measured (Error says why).
function Get-TcpkRegValueRaw {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [AllowEmptyString()][AllowNull()][string]$Name = '',
        [AllowEmptyString()][string]$View = '64'
    )
    $n = "$Name"
    if ($n -ieq '(default)') { $n = '' }
    $r = Read-TcpkRegKeyRaw -Key $Key -View $View -ValueName @($n)
    $hit = $null
    foreach ($x in @($r.Values)) { if ("$($x.Name)" -ieq $n) { $hit = $x; break } }
    $disp = "$($r.Display)"
    if (-not $disp) { $disp = $Key }
    $kind = ''
    $val = $null
    if ($null -ne $hit) { $kind = "$($hit.Kind)"; $val = $hit.Value }
    [pscustomobject]@{
        Ok        = [bool]$r.Ok
        KeyExists = [bool]$r.Exists
        Found     = ($null -ne $hit)
        Key       = $disp
        Name      = $n
        View      = "$($r.View)"
        Kind      = $kind
        Value     = $val
        Error     = "$($r.Error)"
    }
}

# Comparable text of one read (existence, values with kinds, subkey names), for the both-views
# merge. Values are ordered by name so enumeration order does not matter.
function Get-TcpkRegReadSignature {
    param($Read)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $parts.Add("exists=$([bool]$Read.Exists)")
    foreach ($v in @($Read.Values | Sort-Object { "$($_.Name)".ToLowerInvariant() })) {
        $val = $v.Value
        $txt = ''
        if ($val -is [byte[]]) { $txt = [BitConverter]::ToString($val) }
        elseif ($val -is [array]) { $txt = (@($val) | ForEach-Object { "$_" }) -join [char]0 }
        else { $txt = "$val" }
        $parts.Add("$("$($v.Name)".ToLowerInvariant())|$($v.Kind)|$txt")
    }
    foreach ($s in @($Read.SubKeyNames | Sort-Object { "$_".ToLowerInvariant() })) { $parts.Add("sub|$("$s".ToLowerInvariant())") }
    return ($parts.ToArray() -join [char]1)
}

# True when any string value of a read references a variable whose value differs between a
# 64-bit and a 32-bit process (%ProgramFiles%, %CommonProgramFiles%, %PROCESSOR_ARCHITECTURE%).
function Test-TcpkRegReadBitnessDependent {
    param($Read)
    foreach ($v in @($Read.Values)) {
        foreach ($s in @($v.Value)) {
            if ($s -is [string] -and (Test-TcpkEnvBitnessDependent -Value $s)) { return $true }
        }
    }
    return $false
}

# One key read in both registry views. A 32-bit loader reads the 32-bit view (WOW6432Node for
# the redirected parts of the registry), a 64-bit loader the 64-bit view.
#   -Key                 as for Read-TcpkRegKeyRaw
#   -ValueName           read only these values
#   -IncludeSubKeyNames  also compare and return subkey names
# Writes one or two records:
#   [pscustomobject]@{ Key; View = '64'|'32'|'both'|'single'; Bitnesses = string[];
#                      Ok; Exists; Values; SubKeyNames; BitnessDependent; Error }
# 'both'   the two views read identically (a shared key, or identical content) and no string
#          value references a bitness-dependent variable: one record, Bitnesses '64','32'.
# '64'/'32' the views differ, or a value references %ProgramFiles% or another bitness-dependent
#          variable. The raw text may be identical, but it expands to different paths, so each
#          view is its own record and must be expanded with its own bitness.
# 'single' a 32-bit OS has one view; Bitnesses '32'.
# A consumer still maps %SystemRoot%\System32 per entry of Bitnesses (Get-TcpkLoaderViewDir):
# file-system redirection is separate from registry redirection.
function Get-TcpkRegKeyBothViews {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [string[]]$ValueName,
        [switch]$IncludeSubKeyNames
    )
    $splat = @{ Key = $Key; IncludeSubKeyNames = $IncludeSubKeyNames }
    if ($PSBoundParameters.ContainsKey('ValueName')) { $splat.ValueName = $ValueName }
    $mk = {
        param($Read, [string]$ViewTag, [string[]]$Bits, [bool]$Dep)
        $disp = "$($Read.Display)"
        if (-not $disp) { $disp = $Key }
        [pscustomobject]@{
            Key              = $disp
            View             = $ViewTag
            Bitnesses        = $Bits
            Ok               = [bool]$Read.Ok
            Exists           = [bool]$Read.Exists
            Values           = @($Read.Values)
            SubKeyNames      = @($Read.SubKeyNames)
            BitnessDependent = $Dep
            Error            = "$($Read.Error)"
        }
    }
    if (-not (Test-TcpkDllResolveOs64)) {
        $r = Read-TcpkRegKeyRaw @splat -View 'Default'
        & $mk $r 'single' @('32') $false
        return
    }
    $r64 = Read-TcpkRegKeyRaw @splat -View '64'
    $r32 = Read-TcpkRegKeyRaw @splat -View '32'
    $dep = ((Test-TcpkRegReadBitnessDependent $r64) -or (Test-TcpkRegReadBitnessDependent $r32))
    if ($r64.Ok -and $r32.Ok -and -not $dep -and
        (Get-TcpkRegReadSignature $r64) -eq (Get-TcpkRegReadSignature $r32)) {
        & $mk $r64 'both' @('64', '32') $false
        return
    }
    & $mk $r64 '64' @('64') $dep
    & $mk $r32 '32' @('32') $dep
}


# =====================================================================================
# Registry key DACLs.
#
# Registry keys have their own generic mapping, so the file helpers in _ObjSecurity.ps1 cannot
# be reused for them as they are:
#   GENERIC_WRITE (0x40000000) -> KEY_WRITE      0x20006 (READ_CONTROL|KEY_SET_VALUE|KEY_CREATE_SUB_KEY)
#   GENERIC_ALL   (0x10000000) -> KEY_ALL_ACCESS 0xF003F
# ConvertTo-TcpkFileSpecificMask maps GENERIC_WRITE to FILE_GENERIC_WRITE (0x120116), which
# carries 0x2 and 0x4 by accident of numbering but also bits that mean nothing on a key.
#
# Rights that let a standard user redirect a load through a key:
#   SetValue      KEY_SET_VALUE      0x2      rewrite a value (InprocServer32, ServiceDll, Debugger)
#   CreateSubKey  KEY_CREATE_SUB_KEY 0x4      create a missing subkey (InprocServer32, IFEO\<exe>)
#   WriteDAC      WRITE_DAC          0x40000  grant itself either of the above
#   WriteOwner    WRITE_OWNER        0x80000  take ownership, then grant itself either
# DELIBERATE OMISSIONS: KEY_CREATE_LINK (0x20) and DELETE (0x10000) do not repoint a value, and
# the composite KEY_ALL_ACCESS is not listed because it carries the read bits (a map entry for it
# would match read-only ACEs).
# A key whose whole content matters (KnownDLLs) is another question, -Need Content: there a missing
# value is the effect, so DELETE, which removes the key with its values, counts, and
# KEY_CREATE_SUB_KEY, which changes no value, does not.
# =====================================================================================
$script:TcpkKeyWriteBits = [ordered]@{
    'SetValue'     = 0x00000002
    'CreateSubKey' = 0x00000004
    'WriteDAC'     = 0x00040000
    'WriteOwner'   = 0x00080000
}
$script:TcpkKeyContentBits = [ordered]@{
    'SetValue'   = 0x00000002
    'Delete'     = 0x00010000
    'WriteDAC'   = 0x00040000
    'WriteOwner' = 0x00080000
}

# Generic bits of a registry key access mask mapped to the KEY rights they stand for, generic
# bits dropped. Map both the allow and the deny before comparing them.
function ConvertTo-TcpkKeySpecificMask {
    [CmdletBinding()]
    param([int]$Mask)
    $m = $Mask
    if (($m -band 0x10000000) -ne 0) { $m = $m -bor 0x000F003F }   # GENERIC_ALL   -> KEY_ALL_ACCESS
    if (($m -band 0x40000000) -ne 0) { $m = $m -bor 0x00020006 }   # GENERIC_WRITE -> KEY_WRITE
    if (($m -band 0x20000000) -ne 0) { $m = $m -bor 0x00020019 }   # GENERIC_EXECUTE -> KEY_EXECUTE
    if (($m -band [int]::MinValue) -ne 0) { $m = $m -bor 0x00020019 } # GENERIC_READ -> KEY_READ
    return ($m -band 0x0FFFFFFF)
}

# The security descriptor of one key as SDDL (DACL section). Opens the key with READ_CONTROL
# only, so a standard user can read most keys. The second registry choke point (with
# Read-TcpkRegKeyRaw). Returns [pscustomobject]@{ Ok; Exists; Key; View; Sddl; Error }.
# Ok=$true, Exists=$false: the key is absent. Ok=$false: unknown (not Windows, denied, failed).
# A key with a NULL DACL gives '': .NET leaves the DACL out, and no other section was asked for.
function Read-TcpkRegKeySddl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Key,
        [AllowEmptyString()][string]$View = '64'
    )
    $v = ConvertTo-TcpkRegViewName $View
    $res = [pscustomobject]@{ Ok = $false; Exists = $false; Key = $Key; View = $v; Sddl = ''; Error = '' }
    $p = ConvertFrom-TcpkRegPath -Key $Key
    if (-not $p) { $res.Error = 'bad-key'; return $res }
    $res.Key = $p.Display
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }

    $base = $null
    $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$p.Hive, (ConvertTo-TcpkRegViewEnum $v))
        if ($p.SubKey) {
            $k = $base.OpenSubKey($p.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default,
                [System.Security.AccessControl.RegistryRights]::ReadPermissions)
        } else {
            $k = $base
        }
    } catch [System.Security.SecurityException] {
        $res.Exists = $true
        $res.Error = 'access-denied'
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    } catch {
        $res.Error = "open-failed: $($_.Exception.Message)"
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    }
    if (-not $k) {
        $res.Ok = $true
        if ($base) { try { $base.Dispose() } catch { } }
        return $res
    }
    try {
        $res.Exists = $true
        $sec = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
        $res.Sddl = "$($sec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access))"
        $res.Ok = $true
    } catch {
        $res.Error = "acl-read-failed: $($_.Exception.Message)"
    } finally {
        if ($k -and -not [object]::ReferenceEquals($k, $base)) { try { $k.Dispose() } catch { } }
        if ($base) { try { $base.Dispose() } catch { } }
    }
    return $res
}

# The DACL of an SDDL string as plain records, so the grant logic can be tested without a
# Windows security descriptor parser. For any object type: what differs is the generic mapping,
# which Resolve-TcpkLowPrivAccess (_AceMasks.ps1) applies. Returns [pscustomobject]@{ Ok; NullDacl;
# Aces = @({ Type 'allow'|'deny'; Sid; Mask; InheritOnly; ObjectInherit }) }. Ok=$false when the SDDL
# cannot be parsed (off Windows the parser is unavailable) or carries no DACL section. Only the
# reader knows whether the DACL was asked for, so a reader that got text without one for a NULL
# DACL passes 'D:NO_ACCESS_CONTROL' (Get-TcpkFileAceList, Get-TcpkKeyWriteGrants).
#   NULL DACL ('D:NO_ACCESS_CONTROL'): Windows grants every access to everyone, so it is returned
#             as one allow of GENERIC_ALL to Everyone. An empty DACL is Ok with no entries.
#   Callback (conditional) ACEs: whether the condition holds is not measured. An allow is skipped
#             and a deny counts, as Windows does for a condition it cannot evaluate.
function Get-TcpkKeyAceList {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Sddl)
    $res = [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() }
    if ("$Sddl" -notmatch 'D:') { return $res }
    if ($Sddl -match 'D:[A-Z]*NO_ACCESS_CONTROL') {
        $res.Ok = $true
        $res.NullDacl = $true
        $res.Aces = @([pscustomobject]@{ Type = 'allow'; Sid = 'S-1-1-0'; Mask = 0x10000000; InheritOnly = $false; ObjectInherit = $false })
        return $res
    }
    $rsd = $null
    try { $rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($Sddl) } catch {
        Write-Verbose "Get-TcpkKeyAceList: SDDL not parsed: $($_.Exception.Message)"
        return $res
    }
    if ($null -eq $rsd.DiscretionaryAcl) { return $res }
    $res.Aces = @(foreach ($ace in $rsd.DiscretionaryAcl) {
        $t = "$($ace.AceType)"
        $type = ''
        if ($t -like 'AccessDenied*') { $type = 'deny' }
        elseif ($t -like 'AccessAllowed*' -and $t -notlike '*Callback*') { $type = 'allow' }
        $sid = "$($ace.SecurityIdentifier.Value)"
        if (-not $type -or -not $sid) { continue }
        $fl = [int]$ace.AceFlags
        [pscustomobject]@{
            Type = $type; Sid = $sid; Mask = [int]$ace.AccessMask
            InheritOnly   = (($fl -band [int][System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0)
            ObjectInherit = (($fl -band [int][System.Security.AccessControl.AceFlags]::ObjectInherit) -ne 0)
        }
    })
    $res.Ok = $true
    return $res
}

# The write grants a set of ACE records leaves a standard user on a key, by the rules of
# Resolve-TcpkLowPrivAccess (_AceMasks.ps1).
#   -Aces  records from Get-TcpkKeyAceList
#   -Need  'SetValue' (change a value of this key), 'CreateSubKey' (create a missing subkey
#          under it), 'Any' of the two, or 'Content' (change or remove the values of this key).
#          WriteDAC and WriteOwner always count: they lead to the others.
# Writes one record per SID: [pscustomobject]@{ Sid; Account; Rights = string[]; Mask }.
function Resolve-TcpkKeyWriteGrants {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Aces,
        [ValidateSet('SetValue', 'CreateSubKey', 'Any', 'Content')][string]$Need = 'SetValue'
    )
    $want = 0x000C0000 -bor @{ SetValue = 0x2; CreateSubKey = 0x4; Any = 0x6; Content = 0x10002 }[$Need]
    $bits = $script:TcpkKeyWriteBits
    if ($Need -eq 'Content') { $bits = $script:TcpkKeyContentBits }
    $acc = Resolve-TcpkLowPrivAccess -Aces $Aces -ObjectType 'key'
    foreach ($sid in @($acc.Keys)) {
        $m = $acc[$sid].Own
        if (($m -band $want) -eq 0) { continue }
        [pscustomobject]@{ Sid = $sid; Account = (Get-TcpkSidDisplayName $sid); Rights = @(Get-TcpkMaskNames -Mask $m -Bits $bits); Mask = $m }
    }
}

# Can a standard user write this registry key, or create it when it is absent?
#   -Key   any form ConvertFrom-TcpkRegPath takes
#   -View  '64' (default) or '32'
#   -Need  'SetValue' (default), 'CreateSubKey', 'Any' or 'Content': the right needed on the key
#          itself (Resolve-TcpkKeyWriteGrants)
#   -Sddl  use this descriptor for -Key instead of reading it (no walk-up)
# When the key does not exist the walk goes up to the nearest existing ancestor, and the right
# needed there is CreateSubKey (creating the missing key makes the attacker its owner).
# Returns [pscustomobject]@{ Ok; Key; View; Anchor; AnchorIsKey; Needed; Grants = string[]
# ('Account -> Right,Right', the Get-TcpkPlantGrants form); GrantRecords = @({ Sid; Account;
# Rights; Mask }); Error }. Ok=$false: the descriptor was not read or parsed, which a caller
# reports as skipped, never as clean.
# ATTRIBUTION is the caller's: an OS-owned anchor (the IFEO root, Print, Lsa, TimeProviders)
# that grants CreateSubKey is host state, not a target defect (Resolve-TcpkHostStateBasis).
function Get-TcpkKeyWriteGrants {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [AllowEmptyString()][string]$View = '64',
        [ValidateSet('SetValue', 'CreateSubKey', 'Any', 'Content')][string]$Need = 'SetValue',
        [AllowEmptyString()][AllowNull()][string]$Sddl
    )
    $v = ConvertTo-TcpkRegViewName $View
    $res = [pscustomobject]@{
        Ok = $false; Key = $Key; View = $v; Anchor = ''; AnchorIsKey = $false; Needed = $Need
        Grants = @(); GrantRecords = @(); Error = ''
    }
    $p = ConvertFrom-TcpkRegPath -Key $Key
    if (-not $p) { $res.Error = 'bad-key'; return $res }
    $res.Key = $p.Display

    $sd = ''
    if ($PSBoundParameters.ContainsKey('Sddl')) {
        $sd = "$Sddl"
        $res.Anchor = $p.Display
        $res.AnchorIsKey = $true
    } else {
        $cur = $p.SubKey
        $hiveShort = $script:TcpkRegHiveShort[$p.Hive]
        while ($true) {
            $path = $hiveShort
            if ($cur) { $path = $hiveShort + '\' + $cur }
            $r = Read-TcpkRegKeySddl -Key $path -View $v
            if (-not $r.Ok) {
                $res.Anchor = $path
                $res.Error = "$($r.Error)"
                return $res
            }
            if ($r.Exists) {
                $sd = "$($r.Sddl)"
                # The DACL was asked for and read, so no text is a NULL DACL (Read-TcpkRegKeySddl).
                if (-not $sd) { $sd = 'D:NO_ACCESS_CONTROL' }
                $res.Anchor = $path
                break
            }
            if (-not $cur) { $res.Error = 'no-existing-ancestor'; return $res }
            $cut = $cur.LastIndexOf('\')
            if ($cut -lt 0) { $cur = '' } else { $cur = $cur.Substring(0, $cut) }
        }
        $res.AnchorIsKey = ($res.Anchor -ieq $p.Display)
        if (-not $res.AnchorIsKey) {
            $res.Needed = 'CreateSubKey'
            Write-Verbose "Get-TcpkKeyWriteGrants: $($p.Display) is absent; judged on CreateSubKey at $($res.Anchor)"
        }
    }

    $list = Get-TcpkKeyAceList -Sddl $sd
    if (-not $list.Ok) { $res.Error = 'sddl-unparsed'; return $res }
    $recs = @(Resolve-TcpkKeyWriteGrants -Aces @($list.Aces) -Need $res.Needed)
    $res.GrantRecords = $recs
    $note = ''
    if ($list.NullDacl) { $note = ' (NULL DACL)' }
    $res.Grants = @($recs | ForEach-Object { "$($_.Account) -> $(@($_.Rights) -join ',')$note" })
    $res.Ok = $true
    return $res
}


# =====================================================================================
# Tree twin: attribution of a System32 file to the audited target by file identity.
#
# A registration that names a bare DLL in System32 (an LSA package, a print provider, a time
# provider) carries no path into the target, so Resolve-TcpkHostStateBasis cannot tie it to the
# target. When the target tree ships a byte-identical copy of that System32 file, the installer
# is what put it there. Identity is SHA256 equality; a name or version match alone is not
# attribution (_Attribution.ps1). The tree is pre-filtered by file name and length so only real
# candidates are hashed.
# =====================================================================================
$script:TcpkTreeTwinIndex = @{}
$script:TcpkTreeTwinHash  = @{}

# Forget the per-root file index and the file hashes Find-TcpkTreeTwin keeps.
function Clear-TcpkTreeTwinCache {
    [CmdletBinding()]
    param()
    $script:TcpkTreeTwinIndex = @{}
    $script:TcpkTreeTwinHash  = @{}
}

# Lower-case SHA256 of a file, '' when it cannot be read. Opened with ReadWrite|Delete sharing
# so a DLL another process holds open can still be read.
function Get-TcpkFileSha256 {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $fs = $null
    $sha = $null
    try {
        $share = [System.IO.FileShare]([int][System.IO.FileShare]::ReadWrite -bor [int][System.IO.FileShare]::Delete)
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $b = $sha.ComputeHash($fs)
        return (([BitConverter]::ToString($b)) -replace '-', '').ToLowerInvariant()
    } catch {
        Write-Verbose "Get-TcpkFileSha256: $Path unreadable: $($_.Exception.Message)"
        return ''
    } finally {
        if ($fs) { try { $fs.Dispose() } catch { } }
        if ($sha) { try { $sha.Dispose() } catch { } }
    }
}

# Files under a root, indexed by file name (case-insensitive) -> list of { Path; Length }.
# Walked once per root with the loop-safe walker and cached until Clear-TcpkTreeTwinCache.
function Get-TcpkTreeFileIndex {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $rk = $Root.TrimEnd('\', '/').ToLowerInvariant()
    if ($script:TcpkTreeTwinIndex.ContainsKey($rk)) { return ,$script:TcpkTreeTwinIndex[$rk] }
    $idx = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-TcpkChildItemSafe -Path $Root -File)) {
        if (-not $f) { continue }
        $n = "$($f.Name)"
        if (-not $idx.ContainsKey($n)) { $idx[$n] = New-Object 'System.Collections.Generic.List[object]' }
        $len = [long]-1
        try { $len = [long]$f.Length } catch { $len = [long]-1 }
        $idx[$n].Add([pscustomobject]@{ Path = "$($f.FullName)"; Length = $len })
    }
    $script:TcpkTreeTwinIndex[$rk] = $idx
    return ,$idx
}

# Is the file at -SystemPath a byte-identical copy of a file under -Root?
#   -SystemPath  the file the loader loads, normally %SystemRoot%\System32\<name>
#   -Root        the audited tree (-Path); a file path means its directory
#   -Bitness     '64' (default) or '32': the loader's bitness. A 32-bit loader asking for
#                System32 gets SysWOW64, so that is the file hashed (Get-TcpkLoaderViewDir).
# Returns [pscustomobject]@{ Ok; Found; SystemPath; Sha256; Twins = string[]; Candidates; Reason }.
# Reason: sha256-match | no-hash-match | no-same-name-same-size | system-file-missing |
# system-file-unreadable | root-missing | bad-input. Ok=$false means the comparison could not be
# made, which is not the same as "no twin".
function Find-TcpkTreeTwin {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$SystemPath,
        [AllowEmptyString()][AllowNull()][string]$Root,
        [ValidateSet('64', '32')][string]$Bitness = '64'
    )
    $res = [pscustomobject]@{ Ok = $false; Found = $false; SystemPath = "$SystemPath"; Sha256 = ''; Twins = @(); Candidates = 0; Reason = 'bad-input' }
    if ([string]::IsNullOrWhiteSpace($SystemPath) -or [string]::IsNullOrWhiteSpace($Root)) { return $res }

    $sp = $SystemPath.Trim().Trim('"')
    try {
        $dir = [System.IO.Path]::GetDirectoryName($sp)
        $leaf = [System.IO.Path]::GetFileName($sp)
        if ($dir -and $leaf) {
            $vd = Get-TcpkLoaderViewDir -Dir $dir -Bitness $Bitness
            if ($vd) { $sp = [System.IO.Path]::Combine($vd, $leaf) }
        }
    } catch {
        return $res
    }
    $res.SystemPath = $sp

    $rootDir = $Root.Trim().Trim('"')
    if ([System.IO.File]::Exists($rootDir)) { $rootDir = [System.IO.Path]::GetDirectoryName($rootDir) }
    if (-not $rootDir -or -not [System.IO.Directory]::Exists($rootDir)) { $res.Reason = 'root-missing'; return $res }
    if (-not [System.IO.File]::Exists($sp)) { $res.Ok = $true; $res.Reason = 'system-file-missing'; return $res }

    $len = [long]-1
    try { $len = (New-Object System.IO.FileInfo($sp)).Length } catch { $res.Reason = 'system-file-unreadable'; return $res }
    $name = [System.IO.Path]::GetFileName($sp)
    $idx = Get-TcpkTreeFileIndex -Root $rootDir
    $cands = @()
    if ($idx.ContainsKey($name)) {
        $cands = @($idx[$name] | Where-Object {
            $_.Length -eq $len -and -not ([string]$_.Path).Equals($sp, [System.StringComparison]::OrdinalIgnoreCase)
        })
    }
    $res.Candidates = $cands.Count
    if (-not $cands.Count) { $res.Ok = $true; $res.Reason = 'no-same-name-same-size'; return $res }

    $h = Get-TcpkFileSha256 -Path $sp
    if (-not $h) { $res.Reason = 'system-file-unreadable'; return $res }
    $res.Sha256 = $h
    $twins = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $cands) {
        $ck = "$($c.Path)".ToLowerInvariant() + '|' + $c.Length
        $ch = ''
        if ($script:TcpkTreeTwinHash.ContainsKey($ck)) { $ch = $script:TcpkTreeTwinHash[$ck] }
        else {
            $ch = Get-TcpkFileSha256 -Path "$($c.Path)"
            $script:TcpkTreeTwinHash[$ck] = $ch
        }
        if ($ch -and $ch -eq $h) { $twins.Add("$($c.Path)") }
    }
    $res.Twins = $twins.ToArray()
    $res.Found = ($twins.Count -gt 0)
    $res.Ok = $true
    if ($res.Found) { $res.Reason = 'sha256-match' } else { $res.Reason = 'no-hash-match' }
    return $res
}
