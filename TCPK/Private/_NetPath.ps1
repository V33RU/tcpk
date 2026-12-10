#requires -Version 5.1
# Where a load path points, decided from the text of the path and this session's drive table,
# WITHOUT network I/O. No checks and no findings live here: checks that read a DLL path, a PATH
# entry or a loaded module path call Get-TcpkPathLocality before they read an ACL, so a remote
# share is classified instead of having its server-side ACL read as if it were local (a remote
# BUILTIN\Users is not this host's Users) and so a dead server cannot stall the scan.
#
# Classes (Get-TcpkPathLocality .Class):
#   local           a drive-letter path on a local volume, a volume GUID path, or a subst drive
#                   onto a local path
#   unc             \\server\share\..., \\?\UNC\..., \Device\Mup\..., file://server/share
#   webdav          \\host@SSL\..., \\host@SSL@port\..., \\host@port\..., \\host\DavWWWRoot\...
#   mapped-network  a drive letter the drive table maps to a network redirector (SMB, WebDAV,
#                   RDP client drives, other redirectors) or a subst drive onto a UNC path
#   missing-drive   a drive letter that does not exist in this session
#   relative        no root: 'x.dll', 'bin\x.dll', '.\x', 'C:x' (drive-relative), '\x'
#                   (root-relative), or an unexpanded leading %VAR%
#   device          \\.\pipe\..., \\?\GLOBALROOT\..., other device namespace paths
#   url             http://, https:// and other non-file URLs
#   invalid         empty
#
# DRIVE TABLE. Drive letters are read with GetLogicalDrives and QueryDosDevice. Both ask the
# object manager for this process's device map and do no I/O against the volume or the server,
# so a disconnected mapped drive cannot block them (GetDriveType and DriveInfo.IsReady are not
# used for that reason). Mapped drives and subst drives are PER LOGON SESSION (documentation
# knowledge): a service or another user does not see the scanning user's mappings, and the
# scanning user does not see theirs. Every drive-letter verdict therefore carries
# SessionScoped=$true where it depends on that, and a mapped-network verdict says something only
# about processes in the scanning session.
#
# NOT MEASURED: who controls the server, share permissions, SMB signing, whether the WebClient
# service would answer a plain \\host\share over WebDAV, and whether a standard user can create
# a missing drive letter for another session (removable media, disk image mount).

$script:TcpkDosDeviceSrc = @'
using System;
using System.Runtime.InteropServices;
namespace Tcpk {
 public static class NetPathDosDevice {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);
  [DllImport("kernel32.dll")] static extern uint GetLogicalDrives();
  public static uint LogicalDrives() { return GetLogicalDrives(); }
  // First string of the device's target list, null when the name is not defined.
  public static string Target(string device) {
     char[] buf = new char[4096];
     uint n = QueryDosDeviceW(device, buf, (uint)buf.Length);
     if (n == 0) return null;
     int end = Array.IndexOf(buf, '\0');
     if (end < 0 || end > (int)n) end = (int)n;
     return new string(buf, 0, end);
  }
 }
}
'@

$script:TcpkDosDeviceCache   = $null
$script:TcpkDosDeviceTime    = [datetime]::MinValue
$script:TcpkDosDeviceTtlSec  = 60

# Compile the drive-table interop on first use (not at module load), Windows only.
function Initialize-TcpkDosDeviceType {
    [CmdletBinding()]
    param()
    if ('Tcpk.NetPathDosDevice' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition $script:TcpkDosDeviceSrc -ErrorAction Stop
        return $true
    } catch {
        Write-Verbose "drive table: interop not available: $($_.Exception.Message)"
        return $false
    }
}

# Forget the cached drive table, so the next Get-TcpkDosDeviceMap reads it again.
function Clear-TcpkDosDeviceCache {
    [CmdletBinding()]
    param()
    $script:TcpkDosDeviceCache = $null
    $script:TcpkDosDeviceTime  = [datetime]::MinValue
}

# This session's drive table: letter -> NT device target, e.g.
#   C -> \Device\HarddiskVolume3
#   Z -> \Device\LanmanRedirector\;Z:0000000000012345\server\share
#   S -> \??\C:\src          (subst)
# Returns [pscustomobject]@{ Ok; Drives (hashtable, letter upper case -> target, '' when the
# letter exists but its target could not be read); Error }. Ok=$false off Windows or when the
# interop is unavailable. Cached for 60 seconds; -Refresh re-reads.
function Get-TcpkDosDeviceMap {
    [CmdletBinding()]
    param([switch]$Refresh)
    $now = [datetime]::UtcNow
    if (-not $Refresh -and $null -ne $script:TcpkDosDeviceCache -and
        ($now - $script:TcpkDosDeviceTime).TotalSeconds -lt $script:TcpkDosDeviceTtlSec) {
        return $script:TcpkDosDeviceCache
    }
    $res = [pscustomobject]@{ Ok = $false; Drives = @{}; Error = '' }
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }
    if (-not (Initialize-TcpkDosDeviceType)) { $res.Error = 'interop-unavailable'; return $res }
    $mask = [long]0
    try { $mask = [long][Tcpk.NetPathDosDevice]::LogicalDrives() } catch {
        $res.Error = "GetLogicalDrives failed: $($_.Exception.Message)"
        return $res
    }
    $drives = @{}
    for ($i = 0; $i -lt 26; $i++) {
        if (($mask -band ([long]1 -shl $i)) -eq 0) { continue }
        $letter = [string][char](65 + $i)
        $t = $null
        try { $t = [Tcpk.NetPathDosDevice]::Target("${letter}:") } catch { $t = $null }
        $drives[$letter] = "$t"
    }
    $res.Drives = $drives
    $res.Ok = $true
    $script:TcpkDosDeviceCache = $res
    $script:TcpkDosDeviceTime  = $now
    return $res
}

# Server and share from the tail of a redirector device target or a UNC body. Leading segments
# that start with ';' are the redirector's per-session prefix (';Z:0000000000012345') and are
# skipped.
function Get-TcpkUncParts {
    param([AllowEmptyString()][string]$Tail)
    $segs = @("$Tail".Split([char]'\') | Where-Object { $_ -ne '' })
    $segs = @($segs | Where-Object { -not $_.StartsWith(';') })
    $server = ''
    $share = ''
    if ($segs.Count -ge 1) { $server = $segs[0] }
    if ($segs.Count -ge 2) { $share = $segs[1] }
    [pscustomobject]@{ Server = $server; Share = $share }
}

# Detail tokens and webdav verdict for a UNC server and share (text only, no lookups).
function Get-TcpkUncDetail {
    param([AllowEmptyString()][string]$Server, [AllowEmptyString()][string]$Share)
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    $webdav = $false
    $host0 = "$Server"
    $at = $host0.IndexOf('@')
    if ($at -ge 0) {
        $suffix = $host0.Substring($at)
        $host0 = $host0.Substring(0, $at)
        if ($suffix -match '(?i)^@SSL(@\d+)?$') { $webdav = $true; $tokens.Add('webdav-ssl') }
        elseif ($suffix -match '^@\d+$') { $webdav = $true; $tokens.Add('webdav-port') }
    }
    if ("$Share" -ieq 'DavWWWRoot') { $webdav = $true; $tokens.Add('davwwwroot') }
    if ("$Share" -ieq 'SYSVOL') { $tokens.Add('sysvol') }
    if ("$Share" -ieq 'NETLOGON') { $tokens.Add('netlogon') }
    if ("$Share" -match '^[A-Za-z]\$$' -or "$Share" -ieq 'ADMIN$') { $tokens.Add('admin-share') }
    $cn = "$env:COMPUTERNAME"
    if (@('localhost', '127.0.0.1', '::1') -contains $host0 -or ($cn -and $host0 -ieq $cn)) { $tokens.Add('loopback') }
    if (-not $webdav) { $tokens.Insert(0, 'smb') }
    [pscustomobject]@{ Host = $host0; WebDav = $webdav; Detail = ($tokens.ToArray() -join ',') }
}

# Classify one path. See the class list at the top of this file.
#   -Path      the path as the loader would receive it, already expanded for the loader
#              (Expand-TcpkLoaderEnvString); a leading unexpanded %VAR% is classified relative
#   -DriveMap  a Get-TcpkDosDeviceMap result, or a hashtable letter -> device target, to classify
#              many paths against one table (and in tests); read from this session when omitted
# Returns [pscustomobject]@{
#   Path; Class; IsNetwork; Normalized; Letter; Server; Share; DeviceTarget; SessionScoped;
#   Certain; Detail; Note }
#   IsNetwork      Class is unc, webdav, mapped-network or url
#   Normalized     the path with \\?\, \\.\ and \??\ prefixes removed and '/' turned into '\'
#   Server, Share  for unc and webdav, and for a mapped drive whose target names them; Server
#                  has any '@SSL' / '@port' suffix removed
#   DeviceTarget   the drive letter's device target from the drive table
#   SessionScoped  the verdict depends on this session's drive table (mapped, subst, missing)
#   Certain        $false when the drive table could not be read or the device was not
#                  recognised; the Class is then a best guess ('local') and is not measured
#   Detail         comma-joined tokens: smb, webdav-ssl, webdav-port, davwwwroot, sysvol,
#                  netlogon, admin-share, loopback, subst, subst-unc, rdp-client-drive,
#                  redirector, cdrom, floppy, volume-guid, drive-relative, root-relative,
#                  bare-name, unexpanded-variable, pipe, nt-device, drive-map-unavailable,
#                  device-unread, device-unrecognised, or the URL scheme
function Get-TcpkPathLocality {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Path,
        [AllowNull()]$DriveMap
    )
    $r = [pscustomobject]@{
        Path = "$Path"; Class = 'invalid'; IsNetwork = $false; Normalized = ''; Letter = ''
        Server = ''; Share = ''; DeviceTarget = ''; SessionScoped = $false; Certain = $true
        Detail = ''; Note = ''
    }
    $p = "$Path".Trim().Trim('"').Trim()
    if (-not $p) { return $r }

    $setUnc = {
        param([string]$Body, [string]$Norm)
        $parts = Get-TcpkUncParts -Tail $Body
        $d = Get-TcpkUncDetail -Server $parts.Server -Share $parts.Share
        $r.Server = $d.Host
        $r.Share = $parts.Share
        $r.Normalized = $Norm
        $r.IsNetwork = $true
        if ($d.WebDav) { $r.Class = 'webdav' } else { $r.Class = 'unc' }
        $r.Detail = $d.Detail
        $r.Note = 'Network path. No network I/O was done: server control, share permissions and signing are not measured.'
        if (-not $d.Host) { $r.Class = 'invalid'; $r.IsNetwork = $false; $r.Note = 'UNC path with no server name.' }
    }

    # URLs. file: URLs are paths; anything else is not a file-system path at all.
    if ($p -match '^(?i)file:') {
        $rest = $p.Substring(5).Replace('/', '\')
        $body = $rest.TrimStart('\')
        $slashes = $rest.Length - $body.Length
        if ($body -match '^[A-Za-z][:|](\\|$)') { $p = $body.Substring(0, 1) + ':' + $body.Substring(2) }   # file:///C:/x, and file://C:/x, which means the same
        elseif ($slashes -eq 2 -or $slashes -ge 4) { $p = '\\' + $body }   # file://server/share, file:////server/share
        else { $p = $body }
    } elseif ($p -match '^(?i)([a-z][a-z0-9+.\-]+)://') {
        $r.Class = 'url'
        $r.IsNetwork = $true
        $r.Normalized = $p
        $r.Detail = $Matches[1].ToLowerInvariant()
        $r.Note = 'A URL, not a file-system path. LoadLibrary does not accept it; a consumer that does (a managed codeBase) fetches it over the network.'
        return $r
    }

    $p = $p.Replace('/', '\')

    # Namespace prefixes. \??\ is the NT form a registry value can carry (ImagePath).
    if ($p.StartsWith('\??\')) { $p = $p.Substring(4) }
    elseif ($p.StartsWith('\\?\') -or $p.StartsWith('\\.\')) {
        $rest = $p.Substring(4)
        if ($rest.StartsWith('UNC\', [System.StringComparison]::OrdinalIgnoreCase)) { $p = '\\' + $rest.Substring(4) }
        elseif ($rest -match '^[A-Za-z]:') { $p = $rest }
        elseif ($rest.StartsWith('Volume{', [System.StringComparison]::OrdinalIgnoreCase)) {
            $r.Class = 'local'; $r.Normalized = $p; $r.Detail = 'volume-guid'
            return $r
        }
        elseif ($rest.StartsWith('GLOBALROOT\', [System.StringComparison]::OrdinalIgnoreCase)) { $p = '\' + $rest.Substring(11) }
        elseif ($rest.StartsWith('pipe\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $r.Class = 'device'; $r.Normalized = $p; $r.Detail = 'pipe'
            return $r
        }
        else {
            $r.Class = 'device'; $r.Normalized = $p; $r.Detail = 'nt-device'
            return $r
        }
    }
    if ($p.StartsWith('UNC\', [System.StringComparison]::OrdinalIgnoreCase)) { $p = '\\' + $p.Substring(4) }

    # NT device paths (from GLOBALROOT, or written that way in a registry value).
    if ($p.StartsWith('\Device\', [System.StringComparison]::OrdinalIgnoreCase)) {
        foreach ($pre in @('\Device\Mup\', '\Device\LanmanRedirector\', '\Device\WebDavRedirector\')) {
            if ($p.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) {
                $tail = $p.Substring($pre.Length)
                $segs = @($tail.Split([char]'\') | Where-Object { $_ -ne '' -and -not $_.StartsWith(';') })
                & $setUnc $tail ('\\' + ($segs -join '\'))
                if ($pre -like '*WebDav*' -and $r.Class -eq 'unc') { $r.Class = 'webdav'; $r.Detail = ($r.Detail -replace '^smb', 'webdav') }
                return $r
            }
        }
        $r.Class = 'device'; $r.Normalized = $p; $r.Detail = 'nt-device'
        return $r
    }

    # UNC.
    if ($p.StartsWith('\\')) {
        if ($p.Length -eq 2 -or $p[2] -eq '\') {
            $r.Normalized = $p
            $r.Note = 'UNC path with no server name.'
            return $r
        }
        & $setUnc $p.Substring(2) $p
        return $r
    }

    # Drive letter.
    if ($p -match '^[A-Za-z]:') {
        $r.Letter = $p.Substring(0, 1).ToUpperInvariant()
        $r.Normalized = $p
        if ($p.Length -eq 2 -or $p[2] -ne '\') {
            $r.Class = 'relative'; $r.Detail = 'drive-relative'
            $r.Note = 'Drive-relative path: it resolves against the current directory of that drive in the loading process.'
            return $r
        }
        $map = $DriveMap
        if ($null -eq $map) { $map = Get-TcpkDosDeviceMap }
        $ok = $false
        $drives = $null
        if ($map -is [System.Collections.IDictionary]) { $ok = $true; $drives = $map }
        elseif ($map -and $map.PSObject.Properties['Drives']) { $ok = [bool]$map.Ok; $drives = $map.Drives }
        if (-not $ok -or $null -eq $drives) {
            $r.Class = 'local'; $r.Certain = $false; $r.Detail = 'drive-map-unavailable'
            $r.Note = 'The drive table could not be read, so mapped and missing drives cannot be told apart from local ones.'
            return $r
        }
        $hasLetter = $false
        $target = ''
        foreach ($k in @($drives.Keys)) {
            if ("$k".TrimEnd(':') -ieq $r.Letter) { $hasLetter = $true; $target = "$($drives[$k])"; break }
        }
        if (-not $hasLetter) {
            $r.Class = 'missing-drive'; $r.SessionScoped = $true
            $r.Note = "Drive $($r.Letter): is not defined in the scanning session. Whether a standard user can create that letter where the loader runs is not measured."
            return $r
        }
        $r.DeviceTarget = $target
        $r.SessionScoped = $true
        $mappedNote = 'Drive mapping read from the scanning logon session. Mapped drives are per logon session: a service or another user does not see this mapping.'
        if ($target.StartsWith('\Device\LanmanRedirector\', [System.StringComparison]::OrdinalIgnoreCase) -or
            $target.StartsWith('\Device\Mup\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $parts = Get-TcpkUncParts -Tail ($target.Substring($target.IndexOf('\', 8) + 1))
            $d = Get-TcpkUncDetail -Server $parts.Server -Share $parts.Share
            $r.Class = 'mapped-network'; $r.IsNetwork = $true; $r.Server = $d.Host; $r.Share = $parts.Share
            $r.Detail = $d.Detail; $r.Note = $mappedNote
            return $r
        }
        if ($target.StartsWith('\Device\WebDavRedirector\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $parts = Get-TcpkUncParts -Tail $target.Substring(25)
            $d = Get-TcpkUncDetail -Server $parts.Server -Share $parts.Share
            $r.Class = 'mapped-network'; $r.IsNetwork = $true; $r.Server = $d.Host; $r.Share = $parts.Share
            $tok = @('webdav') + @("$($d.Detail)".Split(',') | Where-Object { $_ -and $_ -ne 'smb' -and $_ -notlike 'webdav*' })
            $r.Detail = ($tok -join ','); $r.Note = $mappedNote
            return $r
        }
        if ($target.StartsWith('\Device\RdpDr\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $r.Class = 'mapped-network'; $r.IsNetwork = $true; $r.Detail = 'rdp-client-drive'; $r.Note = $mappedNote
            return $r
        }
        if ($target.StartsWith('\??\UNC\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $parts = Get-TcpkUncParts -Tail $target.Substring(8)
            $d = Get-TcpkUncDetail -Server $parts.Server -Share $parts.Share
            $r.Class = 'mapped-network'; $r.IsNetwork = $true; $r.Server = $d.Host; $r.Share = $parts.Share
            $r.Detail = 'subst-unc,' + $d.Detail; $r.Note = $mappedNote
            return $r
        }
        if ($target.StartsWith('\??\')) {
            $r.Class = 'local'; $r.Detail = 'subst'
            $r.Note = "Drive $($r.Letter): is a substitute for $($target.Substring(4)) in the scanning session only."
            return $r
        }
        if ($target -match '(?i)^\\Device\\(?:[^\\]*Redirector|VBoxMiniRdr|P9Rdr|hgfs|vmsmb|CscDevice)(?:\\|$)') {
            $r.Class = 'mapped-network'; $r.IsNetwork = $true; $r.Detail = 'redirector'; $r.Note = $mappedNote
            return $r
        }
        $r.Class = 'local'
        $r.SessionScoped = $false
        if ($target -match '(?i)^\\Device\\CdRom') { $r.Detail = 'cdrom'; return $r }
        if ($target -match '(?i)^\\Device\\Floppy') { $r.Detail = 'floppy'; return $r }
        if ($target -match '(?i)^\\Device\\(?:HarddiskVolume|Harddisk\d|Ramdisk)') { return $r }
        $r.Certain = $false
        if (-not $target) { $r.Detail = 'device-unread' } else { $r.Detail = 'device-unrecognised' }
        $r.Note = 'The drive exists but its device target was not recognised as local or network.'
        return $r
    }

    # No root.
    $r.Normalized = $p
    $r.Class = 'relative'
    if ($p.StartsWith('\')) { $r.Detail = 'root-relative'; $r.Note = 'Root-relative path: it resolves against the drive of the loading process''s current directory.'; return $r }
    if ($p.StartsWith('%') -and $p.IndexOf('%', 1) -gt 1) {
        $r.Detail = 'unexpanded-variable'
        $r.Note = 'Starts with an unexpanded %VAR%: expand it for the loader first (Expand-TcpkLoaderEnvString). Left unexpanded, Windows treats it as a relative path.'
        return $r
    }
    if ($p.IndexOf('\') -lt 0) { $r.Detail = 'bare-name' } else { $r.Detail = 'relative' }
    $r.Note = 'Relative path: it resolves against the loading process''s current directory or search path.'
    return $r
}
