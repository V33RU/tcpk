#requires -Version 5.1
# Office add-in registrations: which DLL, manifest or XLL an Office program loads, and for whom.
# Reads the registry and the header of the Office program. No findings are created here.
#
# Loader facts and where they come from
#   * Documented (registry entries for add-ins): an add-in is the key
#     Software\Microsoft\Office\<application>\Addins\<add-in ID> (Visio: Software\Microsoft\Visio\
#     Addins), under HKEY_LOCAL_MACHINE for all users and HKEY_CURRENT_USER for one. A 32-bit Office on
#     a 64-bit Windows reads the machine key in the 32-bit view.
#   * Documented (LoadBehavior): 3 loads at startup, 9 on demand, 16 the first time at startup and then
#     on demand. 0, 1, 2 and 8 do not load the add-in by themselves: Office writes 2 in place of 3, and
#     8 in place of 9, when a load failed, and then waits for the user to load it by hand.
#   * Documented: with a Manifest value the add-in is a managed one that the VSTO runtime loads from a
#     deployment manifest, from its folder when the value ends in '|vstolocal'. The runtime checks the
#     signature and trust of the manifest and the hashes in it. None of that is evaluated here.
#   * Without a Manifest value the add-in ID is a ProgID. COM turns it into a CLSID and loads
#     InprocServer32, for a managed class mscoree.dll, which loads the assembly named by CodeBase. COM
#     takes classes of the current user before those of the machine.
#   * Documented (Excel): OPEN, OPEN1, ... under HKCU\Software\Microsoft\Office\<version>\Excel\Options
#     name files Excel opens when it starts. An .xll is a DLL.
#   * Not documented: Click-to-Run Office keeps the registrations of its own package under
#     HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE. They are read, and stay leads.

$script:TcpkOfficeExe = @{
    'Excel' = 'excel.exe'; 'Word' = 'winword.exe'; 'PowerPoint' = 'powerpnt.exe'; 'Outlook' = 'outlook.exe'; 'Access' = 'msaccess.exe'
    'OneNote' = 'onenote.exe'; 'Publisher' = 'mspub.exe'; 'MS Project' = 'winproj.exe'; 'Visio' = 'visio.exe'; 'InfoPath' = 'infopath.exe'
}

# The path in a file URL, or the text as it is when it is none. A CodeBase is written with plain
# spaces by some tools and with %20 by others. Pure.
function ConvertFrom-TcpkFileUrlText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $s = "$Text".Trim().Trim('"').Trim()
    if (-not $s.StartsWith('file:', [System.StringComparison]::OrdinalIgnoreCase)) { return $s }
    if ($s -match '%[0-9A-Fa-f]{2}') { try { $s = [uri]::UnescapeDataString($s) } catch { Write-Verbose "file URL '$s' kept as it is: $($_.Exception.Message)" } }
    $rest = $s.Substring(5).Replace('/', '\')
    if ($rest -match '^\\*(?<p>[A-Za-z]:\\.*)$') { return $Matches['p'] }
    # file://server/share and file:////server/share
    return '\\' + $rest.TrimStart('\')
}

# The Manifest value of a managed add-in. Pure.
# Returns [pscustomobject]@{ Path; Local }: Local is the '|vstolocal' suffix.
function ConvertFrom-TcpkVstoManifestValue {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $s = "$Value".Trim().Trim('"')
    $isLocal = $false
    $bar = $s.IndexOf('|')
    if ($bar -ge 0) {
        $isLocal = ($s.Substring($bar + 1).Trim() -ieq 'vstolocal')
        $s = $s.Substring(0, $bar)
    }
    [pscustomobject]@{ Path = (ConvertFrom-TcpkFileUrlText $s); Local = $isLocal }
}

# One OPEN value of Excel. Pure. It is a file name, quoted or not, after optional switches:
# /R (read-only), /F, /A (the rest is the ProgID of an automation add-in).
# Returns [pscustomobject]@{ Kind; Text }: xll, automation, other (a workbook) or none.
function ConvertFrom-TcpkExcelOpenValue {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $s = "$Value".Trim()
    $auto = $false
    while ($s -match '^/(?<sw>[A-Za-z])(?:\s+(?<rest>.*)|(?<rest>".*)|(?<rest>))$') {
        if ($Matches['sw'] -ieq 'A') { $auto = $true }
        $s = "$($Matches['rest'])".Trim()
    }
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -lt 0) { $end = $s.Length }
        $s = $s.Substring(1, $end - 1).Trim()
    }
    $kind = 'other'
    if (-not $s) { $kind = 'none' }
    elseif ($auto) { $kind = 'automation' }
    elseif ($s.EndsWith('.xll', [System.StringComparison]::OrdinalIgnoreCase)) { $kind = 'xll' }
    [pscustomobject]@{ Kind = $kind; Text = $s }
}

# What a LoadBehavior value means: 'startup', 'demand', 'off' or 'unset'. Pure.
function Get-TcpkOfficeLoadMode {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'unset' }
    $n = 0
    if (-not [int]::TryParse("$Value", [ref]$n)) { return 'unset' }
    if ($n -band 0x10) { return 'demand' }
    if (-not ($n -band 1)) { return 'off' }
    if ($n -band 2) { return 'startup' }
    if ($n -band 8) { return 'demand' }
    return 'off'
}

# The Office program an application key belongs to.
# Returns [pscustomobject]@{ State; Exe; Bitness }. State: found, absent (App Paths has no entry for
# it or the file is gone) or unknown (no name for it here, a read that failed, a path not opened).
function Get-TcpkOfficeProgram {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$App)
    $r = [pscustomobject]@{ State = 'unknown'; Exe = ''; Bitness = '' }
    if (-not $script:TcpkOfficeExe.ContainsKey($App)) { return $r }
    $key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($script:TcpkOfficeExe[$App])"
    $views = @('Default')
    if (Test-TcpkDllResolveOs64) { $views = @('64', '32') }
    $failed = $false
    foreach ($v in $views) {
        $x = Get-TcpkRegValueRaw -Key $key -Name '' -View $v
        if (-not $x.Ok) { $failed = $true; continue }
        if (-not $x.Found -or -not "$($x.Value)") { continue }
        $t = Resolve-TcpkLoadPointDll -Value "$($x.Value)" -Kind "$($x.Kind)" -Identity 'none-found' -DefaultExtension '.exe'
        if ($t.Status -ne 'resolved') { $failed = $true; continue }
        if (-not (Test-TcpkLoadPointFile $t.Path)) { continue }
        $pe = Read-TcpkPe -Path $t.Path
        $r.Exe = $t.Path
        if (-not $pe) { return $r }
        $r.State = 'found'
        $r.Bitness = '32'
        if ($pe.IsPE32Plus) { $r.Bitness = '64' }
        return $r
    }
    if (-not $failed) { $r.State = 'absent' }
    return $r
}

# The places one Office bitness reads. Scope: machine, user or package (Click-to-Run).
# Classes lists the class roots in the order COM asks them for that scope.
function Get-TcpkOfficeRoots {
    [CmdletBinding()]
    param()
    $views = @(, @('Default', '32'))
    if (Test-TcpkDllResolveOs64) { $views = @(@('64', '64'), @('32', '32')) }
    foreach ($v in $views) {
        $m = [pscustomobject]@{ Scope = 'machine'; Progs = 'HKLM\SOFTWARE\Classes'; Clsid = 'HKLM\SOFTWARE\Classes\CLSID'; View = $v[0] }
        $u = [pscustomobject]@{ Scope = 'user'; Progs = 'HKCU\SOFTWARE\Classes'; Clsid = 'HKCU\SOFTWARE\Classes\CLSID'; View = $v[0] }
        [pscustomobject]@{ Scope = 'machine'; Bitness = $v[1]; View = $v[0]; Software = 'HKLM\SOFTWARE'; Classes = @($m, $u) }
        [pscustomobject]@{ Scope = 'user'; Bitness = $v[1]; View = $v[0]; Software = 'HKCU\SOFTWARE'; Classes = @($u, $m) }
        # Not redirected: the 32-bit part of the package hive is written out as WOW6432Node.
        $c2r = 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software'
        $soft = $c2r; $cls = "$c2r\Classes\CLSID"; $view = $v[0]
        if ($v[0] -eq '32') { $soft = "$c2r\Wow6432Node"; $cls = "$c2r\Classes\Wow6432Node\CLSID"; $view = '64' }
        $p = [pscustomobject]@{ Scope = 'package'; Progs = "$c2r\Classes"; Clsid = $cls; View = $view }
        [pscustomobject]@{ Scope = 'package'; Bitness = $v[1]; View = $view; Software = $soft; Classes = @($p, $m) }
    }
}

# The in-process server of a ProgID.
#   -Classes  class roots in lookup order (Get-TcpkOfficeRoots)
# Returns [pscustomobject]@{ State; Value; Kind; Clsid; Managed; Scope }.
#   State  ok | no-class | no-server (out of process, or a managed class without CodeBase) | unread
#   Scope  where the server was registered
function Resolve-TcpkOfficeComServer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ProgId,
        [Parameter(Mandatory)][object[]]$Classes,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    $r = [pscustomobject]@{ State = 'no-class'; Value = ''; Kind = ''; Clsid = ''; Managed = $false; Scope = '' }
    $guid = '^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
    if ($ProgId -match $guid) { $r.Clsid = $ProgId }
    foreach ($c in $Classes) {
        if ($r.Clsid) { break }
        $k = "$($c.Progs)\$ProgId\CLSID"
        $x = Get-TcpkRegValueRaw -Key $k -Name '' -View $c.View
        if (-not $x.Ok) { $Unread.Add("$k ($($x.Error))"); $r.State = 'unread'; return $r }
        if ($x.Found -and "$($x.Value)".Trim() -match $guid) { $r.Clsid = "$($x.Value)".Trim() }
    }
    if (-not $r.Clsid) { return $r }
    foreach ($c in $Classes) {
        $k = "$($c.Clsid)\$($r.Clsid)\InprocServer32"
        $x = Read-TcpkRegKeyRaw -Key $k -View $c.View -IncludeSubKeyNames
        if (-not $x.Ok) { $Unread.Add("$k ($($x.Error))"); $r.State = 'unread'; return $r }
        if (-not $x.Exists) { continue }
        $r.Scope = $c.Scope
        $r.State = 'no-server'
        $def = @($x.Values | Where-Object { "$($_.Name)" -eq '' })
        if (-not $def.Count -or -not "$($def[0].Value)".Trim()) { return $r }
        $r.Value = "$($def[0].Value)"
        $r.Kind = "$($def[0].Kind)"
        if ((Get-TcpkWinPathLeaf $r.Value.Trim().Trim('"')) -ine 'mscoree.dll') { $r.State = 'ok'; return $r }

        # regasm /codebase writes CodeBase on the key and in a subkey per assembly version.
        $r.Managed = $true
        $r.Value = ''
        $cb = @($x.Values | Where-Object { "$($_.Name)" -ieq 'CodeBase' })
        foreach ($n in @($x.SubKeyNames | Sort-Object -Descending)) {
            if ($cb.Count) { break }
            $y = Read-TcpkRegKeyRaw -Key "$k\$n" -View $c.View -ValueName 'CodeBase'
            if (-not $y.Ok) { $Unread.Add("$k\$n ($($y.Error))"); $r.State = 'unread'; return $r }
            $cb = @($y.Values | Where-Object { $_ })
        }
        if ($cb.Count -and "$($cb[0].Value)") {
            $r.Value = ConvertFrom-TcpkFileUrlText "$($cb[0].Value)"
            # A URL holds no variables, so the registry kind leaves no doubt about the path.
            $r.Kind = 'ExpandString'
            $r.State = 'ok'
        }
        return $r
    }
    return $r
}

# Every add-in registration of the given roots.
# Writes [pscustomobject]@{ Type; Scope; Bitness; App; Id; Key; Mode; Value; Kind; State }.
#   Type   com | managed-com | vsto | xll
#   Mode   Get-TcpkOfficeLoadMode; 'startup' for an XLL
#   State  ok, or why there is no file: no-class, no-server, unread, not-a-path
function Get-TcpkOfficeAddinEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $roots = @(Get-TcpkOfficeRoots)
    foreach ($root in $roots) {
        $apps = New-Object 'System.Collections.Generic.List[object]'
        $office = "$($root.Software)\Microsoft\Office"
        $o = Read-TcpkRegKeyRaw -Key $office -View $root.View -IncludeSubKeyNames
        if (-not $o.Ok) { $Unread.Add("$office, $($root.Bitness)-bit ($($o.Error))") }
        foreach ($n in @($o.SubKeyNames)) { if ($n) { $apps.Add(@($n, "$office\$n\Addins")) } }
        $apps.Add(@('Visio', "$($root.Software)\Microsoft\Visio\Addins"))
        foreach ($a in $apps) {
            $l = Read-TcpkRegKeyRaw -Key $a[1] -View $root.View -IncludeSubKeyNames
            if (-not $l.Ok) { $Unread.Add("$($a[1]), $($root.Bitness)-bit ($($l.Error))"); continue }
            foreach ($id in @($l.SubKeyNames)) {
                if (-not $id) { continue }
                $e = Read-TcpkRegKeyRaw -Key "$($a[1])\$id" -View $root.View
                if (-not $e.Ok) { $Unread.Add("$($a[1])\$id, $($root.Bitness)-bit ($($e.Error))"); continue }
                $vals = @{}
                foreach ($v in @($e.Values)) { $vals["$($v.Name)"] = $v }
                $mode = 'unset'
                if ($vals['LoadBehavior']) { $mode = Get-TcpkOfficeLoadMode $vals['LoadBehavior'].Value }
                $row = [pscustomobject]@{
                    Type = 'com'; Scope = $root.Scope; Bitness = $root.Bitness; App = $a[0]; Id = $id; Key = "$($a[1])\$id"
                    Mode = $mode; Value = ''; Kind = ''; State = 'ok'
                }
                if ($vals['Manifest'] -and "$($vals['Manifest'].Value)") {
                    $row.Type = 'vsto'
                    $row.Value = (ConvertFrom-TcpkVstoManifestValue "$($vals['Manifest'].Value)").Path
                    $row.Kind = "$($vals['Manifest'].Kind)"
                } else {
                    $s = Resolve-TcpkOfficeComServer -ProgId $id -Classes $root.Classes -Unread $Unread
                    if ($s.Managed) { $row.Type = 'managed-com' }
                    $row.Value = $s.Value; $row.Kind = $s.Kind; $row.State = $s.State
                    # A class only this user has: other users of a machine-wide add-in do not get it.
                    if ($s.Scope -eq 'user') { $row.Scope = 'user' }
                }
                $row
            }
        }
        if ($root.Scope -ne 'user') { continue }
        foreach ($ver in @($o.SubKeyNames | Where-Object { "$_" -match '^\d+\.\d+$' })) {
            $k = "$office\$ver\Excel\Options"
            $x = Read-TcpkRegKeyRaw -Key $k -View $root.View
            if (-not $x.Ok) { $Unread.Add("$k ($($x.Error))"); continue }
            foreach ($v in @($x.Values | Where-Object { "$($_.Name)" -match '^OPEN\d*$' })) {
                $p = ConvertFrom-TcpkExcelOpenValue "$($v.Value)"
                $row = [pscustomobject]@{
                    Type = 'xll'; Scope = 'user'; Bitness = $root.Bitness; App = 'Excel'; Id = "$($v.Name)"; Key = "$k\$($v.Name)"
                    Mode = 'startup'; Value = $p.Text; Kind = "$($v.Kind)"; State = 'ok'
                }
                if ($p.Kind -eq 'automation') {
                    $s = Resolve-TcpkOfficeComServer -ProgId $p.Text -Classes $root.Classes -Unread $Unread
                    $row.Type = 'com'
                    if ($s.Managed) { $row.Type = 'managed-com' }
                    $row.Value = $s.Value; $row.Kind = $s.Kind; $row.State = $s.State
                } elseif ($p.Kind -ne 'xll') { continue }
                # Excel looks for a bare name in its own library folders, not in System32.
                elseif ($p.Text.IndexOfAny([char[]]'\/') -lt 0) { $row.State = 'not-a-path' }
                $row
            }
        }
    }
}
