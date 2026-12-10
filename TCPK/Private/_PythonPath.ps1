#requires -Version 5.1
# The module search path of an embedded or vendored CPython, read from its files and from the
# environment of whoever starts it. Used by Test-TcpkPythonLoadPath. Get-TcpkPythonDirPlantRisk and
# Get-TcpkPythonPathGrade are shared with Test-TcpkPyInstallerExtract. No findings are created here.
#
#   Get-TcpkPythonPthFile       the ._pth file that replaces the search path of one runtime
#   Read-TcpkPythonPth          its entries and whether it imports site
#   Get-TcpkPythonPathSetters   functions a program imports to set the path or home itself
#   Get-TcpkPythonEnvDirs       the directories PYTHONPATH or PYTHONHOME put in the path
#   Get-TcpkPythonDirPlantRisk  can a standard user add a file to a directory, or create it
#   Get-TcpkPythonPathGrade     severity and confidence of a place in the path
#   ConvertTo-TcpkPythonEnvIdentity  the identity a start context expands variables with
#
# LOADER FACTS (CPython documentation for Windows, 'Finding modules' and the embeddable package, and
# the getpath module of 3.11; documentation knowledge):
#   * A ._pth file named after the Python DLL (python311._pth beside python311.dll), or after the
#     program (app._pth beside app.exe), looked for in that order, replaces the search path. Each
#     line, cut at '#' and trimmed, is a directory or zip file relative to the ._pth file, 'import
#     site' turns site on, and PYTHONPATH, PYTHONHOME and the registry are ignored. Read from 3.6 on.
#   * A program that sets the path or home itself (Py_SetPath, Py_SetPythonHome, or the PyConfig
#     fields through PyConfig_SetString and the string list functions) can override what that file
#     sets, so the file counts for sure only for programs that import none of those functions.
#   * Without a ._pth, PYTHONPATH (';' separated) comes first in the path, before the standard
#     library, and PYTHONHOME is the prefix whose DLLs and Lib directories are searched. python.exe
#     honours both unless it is started with -E or -I, and an embedding program can turn the
#     environment off. Neither is measured, so a directory taken from the environment is a lead.
#   * The first path directory that holds a module wins. A module in a directory in front of the
#     standard library replaces it (encodings is imported at every start). With site imported,
#     sitecustomize.py runs at start from the first path directory that holds one.

$script:TcpkPythonPathSetters = @('Py_SetPath', 'Py_SetPythonHome', 'PyConfig_SetString', 'PyConfig_SetBytesString',
    'PyConfig_SetWideStringList', 'PyWideStringList_Append', 'PyWideStringList_Insert')
$script:TcpkPythonRuntimeCap = 16
$script:TcpkPythonPthLineCap = 64
$script:TcpkPythonPthMaxBytes = 65536

# The -Identity for Expand-TcpkLoaderEnvString of one start context. No context: the user who
# starts the program. An account class Expand does not know (a named user or a group) keeps
# per-user variables unresolved, as for a service account.
function ConvertTo-TcpkPythonEnvIdentity {
    [CmdletBinding()]
    param([AllowNull()]$Context)
    if (-not $Context) { return 'current-user' }
    $c = "$($Context.Class)"
    if (@('system', 'service-account', 'elevated', 'none-found') -contains $c) { return $c }
    return 'service-account'
}

# The ._pth file that applies to a runtime, '' when there is none. -Images the programs that load
# the DLL (Get-TcpkImporterProcessImages).
function Get-TcpkPythonPthFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dll, [AllowEmptyCollection()][string[]]$Images = @())
    $try = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in @(@($Dll) + @($Images | Where-Object { $_ }))) {
        $dir = [System.IO.Path]::GetDirectoryName($f)
        if (-not $dir) { continue }
        $try.Add([System.IO.Path]::Combine($dir, [System.IO.Path]::GetFileNameWithoutExtension($f) + '._pth'))
    }
    foreach ($t in $try) { if ([System.IO.File]::Exists($t)) { return $t } }
    return ''
}

# Entries of a ._pth file. Returns [pscustomobject]@{ Ok; Error; Entries = @({ Line; Text; Index });
# Site; StdlibIndex }. StdlibIndex is the Index of the first entry that is the standard library (a
# pythonXY.zip or a Lib directory), -1 when no entry is.
function Read-TcpkPythonPth {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Entries = @(); Site = $false; StdlibIndex = -1 }
    $text = ''
    try {
        $len = (New-Object System.IO.FileInfo($Path)).Length
        if ($len -gt $script:TcpkPythonPthMaxBytes) { $res.Error = "larger than $($script:TcpkPythonPthMaxBytes) bytes"; return $res }
        $text = [System.IO.File]::ReadAllText($Path)
    } catch { $res.Error = "$($_.Exception.Message)"; return $res }
    $list = New-Object 'System.Collections.Generic.List[object]'
    $no = 0
    foreach ($raw in ($text -split "`r?`n")) {
        $no++
        $t = $raw
        $hash = $t.IndexOf('#')
        if ($hash -ge 0) { $t = $t.Substring(0, $hash) }
        $t = $t.Trim()
        if (-not $t) { continue }
        if ($t -ceq 'import site') { $res.Site = $true; continue }
        if ($t.StartsWith('import ', [System.StringComparison]::Ordinal)) { continue }
        $idx = $list.Count
        $leaf = [regex]::Replace($t.TrimEnd('\', '/'), '^.*[\\/]', '')
        if ($res.StdlibIndex -lt 0 -and ([regex]::IsMatch($leaf, '(?i)^python\d+\.zip$') -or $leaf -ieq 'Lib')) { $res.StdlibIndex = $idx }
        $list.Add([pscustomobject]@{ Line = $no; Text = $t; Index = $idx })
    }
    $res.Entries = $list.ToArray()
    $res.Ok = $true
    return $res
}

# Functions the programs import from the Python DLL (or python3.dll) that set the path or the home
# directory themselves. Returns [pscustomobject]@{ Read; Setters = string[]; Unread = string[] }.
# Read is $false when an import table could not be read: then nothing is known for that program.
function Get-TcpkPythonPathSetters {
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Images = @(), [Parameter(Mandatory)][string]$DllLeaf)
    $res = [pscustomobject]@{ Read = $true; Setters = @(); Unread = @() }
    $keys = @("$DllLeaf".ToLowerInvariant(), 'python3.dll')
    $hit = New-Object 'System.Collections.Generic.List[string]'
    $bad = New-Object 'System.Collections.Generic.List[string]'
    foreach ($img in @($Images | Where-Object { $_ })) {
        $fi = $null
        try { $fi = Get-TcpkPeFunctionImports -Path $img } catch { $fi = $null }
        if (-not $fi) { $bad.Add($img); continue }
        foreach ($tbl in @($fi.Imported, $fi.DelayImported)) {
            if (-not $tbl) { continue }
            foreach ($k in $keys) {
                if (-not $tbl.ContainsKey($k)) { continue }
                foreach ($fn in @($tbl[$k])) { if ($script:TcpkPythonPathSetters -ccontains "$fn" -and -not $hit.Contains("$fn")) { $hit.Add("$fn") } }
            }
        }
    }
    $res.Setters = $hit.ToArray()
    $res.Unread = $bad.ToArray()
    $res.Read = ($bad.Count -eq 0)
    return $res
}

# The directories one variable puts in the path: each entry of PYTHONPATH, and for PYTHONHOME its
# DLLs and Lib directories (the Windows layout of a prefix). Text is not expanded here.
function Get-TcpkPythonEnvDirs {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if (-not $v) { return }
    if ($Name -ieq 'PYTHONHOME') {
        $h = $v.Trim('"').TrimEnd('\', '/')
        if ($h) { [System.IO.Path]::Combine($h, 'DLLs'); [System.IO.Path]::Combine($h, 'Lib') }
        return
    }
    foreach ($p in $v.Split(';')) {
        $t = $p.Trim().Trim('"')
        if ($t) { $t }
    }
}

# Can a standard user add a file to a directory, or create it? A file added there, or a directory
# created there, is the standard user's.
# Returns [pscustomobject]@{ State = 'add'|'create'|'closed'|'unread'|'remote'; Anchor; Grants; Stock }.
#   add     the directory exists and a standard user can add files to it
#   create  it is missing and a standard user can create it under Anchor
#   Stock   the sentence of Get-TcpkStockAclNote when the grant is the one Windows sets there
function Get-TcpkPythonDirPlantRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $res = [pscustomobject]@{ State = 'closed'; Anchor = ''; Grants = @(); Stock = '' }
    # Existence tests and ACL reads follow links, so a link to a share is looked for first.
    if (Get-TcpkServiceDllRemoteLink -Path $Dir) { $Open.Add("$Dir leads to a share through a link: not opened"); $res.State = 'remote'; return $res }
    $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($Dir, 'tcpk-plant-probe.dll'))
    $res.Anchor = "$($g.Anchor)"
    if (-not $g.Ok) { $Open.Add("permissions of $($g.Anchor)"); $res.State = 'unread'; return $res }
    $res.Grants = @($g.Grants | Where-Object { $_ })
    if (-not $res.Grants.Count) { return $res }
    $need = 0x2
    $res.State = 'add'
    if ((ConvertTo-TcpkLoaderKey $res.Anchor) -ne (ConvertTo-TcpkLoaderKey $Dir)) { $res.State = 'create'; $need = 0x4 }
    $res.Stock = "$(Get-TcpkStockAclNote -Dir $res.Anchor -Need $need)"
    return $res
}

# Severity, confidence and Evidence tokens of a place in the module path (or the unpack directory)
# a standard user can write, by the rule the load-directory checks follow:
#   HIGH    a privileged loader: service, privileged task, elevation manifest, COM registration.
#           Confirmed with boundary=true when -Proven: every step measured or documented.
#   INFO    the grant is the one Windows sets in that place (-Stock) and nothing privileged starts
#           the program, also when the lookup was not complete
#   HIGH    as a lead, while the sources that can start it were not all read
#   MEDIUM  the lookup was complete and found none: the grant is to a group of ordinary users, so
#           whoever starts the program loads what another user put there. Confirmed when -Proven.
#   -Need   the sources that can start it (Test-TcpkLoaderLookupComplete): services and tasks for a
#           launcher script
function Get-TcpkPythonPathGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [bool]$Proven, [bool]$Stock, [string[]]$Need = @('services', 'tasks', 'service-dlls', 'com'))
    $complete = Test-TcpkLoaderLookupComplete -Loader $Loader -Need $Need
    $sev = 'MEDIUM'; $conf = 'Inferred'; $boundary = $false
    if ($Loader.Privileged) {
        $sev = 'HIGH'
        if ($Proven) { $conf = 'Confirmed'; $boundary = $true }
    } elseif ($Stock) {
        $sev = 'INFO'
        if ($Proven) { $conf = 'Confirmed' }
    } elseif (-not $complete) {
        $sev = 'HIGH'
    } elseif ($Proven) {
        $conf = 'Confirmed'
    }
    $ev = @("loader=$($Loader.Token)", "loader-class=$($Loader.Class)", "loader-host=$($Loader.HostToken)")
    if (-not $Loader.Privileged -and -not $complete) { $ev += 'loader-lookup=incomplete' }
    if ($boundary) { $ev += 'boundary=true' }
    $note = Format-TcpkLoaderText -Loader $Loader
    if ($Loader.Privileged -and -not $boundary) {
        $note = "Loader context: $($Loader.Token). Part of the way from that process to this place rests on an assumption stated above, so no privilege boundary is claimed."
    } elseif (-not $Loader.Privileged -and -not $complete -and -not $Stock) {
        $note = "$note Severity stays HIGH for that reason, as a lead; it is MEDIUM when nothing privileged starts the program."
    }
    [pscustomobject]@{ Severity = $sev; Confidence = $conf; Boundary = $boundary; Evidence = $ev; Note = $note }
}
