#requires -Version 5.1
# The current directory as a step of the DLL search: whether Windows searches it, which names get
# that far, and who decides what it is. Used by Test-TcpkCwdDllHijack. No findings are made here.
#
# Documented (DLL search order, unpackaged application):
#   SafeDllSearchMode not 0 (default)  application directory, System32, System, Windows, CURRENT
#                                      DIRECTORY, PATH. Only a name found in none of the first four
#                                      gets to the current directory.
#   SafeDllSearchMode = 0              application directory, CURRENT DIRECTORY, System32, ... A
#                                      name that exists in System32 gets there too, unless it is a
#                                      KnownDLL.
#   LOAD_LIBRARY_SEARCH_* flags, SetDefaultDllDirectories and SetDllDirectory take the current
#   directory out.
#   A scheduled task without a working directory starts in %SystemRoot%\System32.
# From the update notes of CWDIllegalInDllSearch (KB2264107), not measured here. DWORD under
# Session Manager for the host, or under Image File Execution Options\<exe name> for one program:
#   0xFFFFFFFF  the current directory is not searched
#   2           it is not searched when it is on a share or a WebDAV host
#   1           it is not searched when it is on a WebDAV host
#   other, or no value: searched as above
# That the program entry is used instead of the host value when both exist is assumed.
#
# NOT VERIFIED: that the loader searches the current directory for the static imports it resolves
# while the process starts, and that CWDIllegalInDllSearch applies to them. For a delay import the
# search runs at the first call, and the program may have changed its current directory by then.
# So what follows from a current directory is a lead (Inferred), whatever else was measured.
#
# SetSearchPathMode changes the SearchPath function only and not LoadLibrary: it is not read. A
# service starts in System32, which a standard user cannot write: services are not looked at.

$script:TcpkCwdHostPolicyCache = $null
$script:TcpkSessionManagerKey  = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'

# One DWORD out of a Read-TcpkRegKeyRaw record: { State; Value }. State is 'set', 'absent', or
# 'not-read' for a failed read and for a value of another type, which Windows may not accept.
function Get-TcpkCwdPolicyDword {
    param([Parameter(Mandatory)]$Read, [Parameter(Mandatory)][string]$Name)
    $r = [pscustomobject]@{ State = 'not-read'; Value = [long]0 }
    if (-not $Read.Ok) { return $r }
    $hit = @($Read.Values | Where-Object { $_ -and "$($_.Name)" -ieq $Name })
    if (-not $hit.Count) { $r.State = 'absent'; return $r }
    if ("$($hit[0].Kind)" -ne 'DWord') { return $r }
    # .NET gives a DWORD as a signed Int32: 0xFFFFFFFF arrives as -1.
    $r.Value = ([long]$hit[0].Value) -band ([long]4294967295)
    $r.State = 'set'
    return $r
}

# How this host treats the current directory in the DLL search.
#   -ImagePath  the program, for its Image File Execution Options entry. Without it, the host values
#               alone.
# Returns [pscustomobject]@{ SafeModeOff; Cwd; Tokens; HostTokens; NotRead }:
#   SafeModeOff  SafeDllSearchMode was read and is 0
#   Cwd          'searched', 'no-webdav', 'no-remote' or 'removed' (the values above). A value that
#                was not read changes nothing: the directory counts as searched
#   Tokens       Evidence: safe-dll-search=<0|1|absent|not-read>, cwd-illegal=<value(source)|...>
#   HostTokens   the host values that differ from the Windows default, empty when none does
#   NotRead      the values that could not be read
function Get-TcpkCwdSearchPolicy {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ImagePath = '')
    if ($null -eq $script:TcpkCwdHostPolicyCache) {
        $read = Read-TcpkRegKeyRaw -Key $script:TcpkSessionManagerKey -View '64' -ValueName @('SafeDllSearchMode', 'CWDIllegalInDllSearch')
        $script:TcpkCwdHostPolicyCache = [pscustomobject]@{
            Safe = (Get-TcpkCwdPolicyDword -Read $read -Name 'SafeDllSearchMode')
            Cwd  = (Get-TcpkCwdPolicyDword -Read $read -Name 'CWDIllegalInDllSearch')
        }
    }
    $safe = $script:TcpkCwdHostPolicyCache.Safe
    $cwd = $script:TcpkCwdHostPolicyCache.Cwd
    $names = @{ ([long]4294967295) = 'removed'; ([long]2) = 'no-remote'; ([long]1) = 'no-webdav' }
    $notRead = New-Object 'System.Collections.Generic.List[string]'
    $hostTok = New-Object 'System.Collections.Generic.List[string]'
    $safeOff = ($safe.State -eq 'set' -and $safe.Value -eq 0)
    $safeTxt = $safe.State
    if ($safe.State -eq 'set') { $safeTxt = "$($safe.Value)" }
    if ($safe.State -eq 'not-read') { $notRead.Add("$($script:TcpkSessionManagerKey)\SafeDllSearchMode") }
    if ($safeOff) { $hostTok.Add('safe-dll-search=0') }
    if ($cwd.State -eq 'not-read') { $notRead.Add("$($script:TcpkSessionManagerKey)\CWDIllegalInDllSearch") }
    if ($cwd.State -eq 'set' -and $names.ContainsKey($cwd.Value)) { $hostTok.Add(('cwd-illegal=0x{0:X}(global)' -f $cwd.Value)) }

    $src = 'global'
    $leaf = Get-TcpkWinPathLeaf $ImagePath
    if ($leaf -and (Test-TcpkPlainName -Name $leaf)) {
        $read = Read-TcpkRegKeyRaw -Key "$($script:TcpkIfeoKey)\$leaf" -View '64' -ValueName @('CWDIllegalInDllSearch', 'UseFilter')
        $own = Get-TcpkCwdPolicyDword -Read $read -Name 'CWDIllegalInDllSearch'
        # An entry split by path (UseFilter) may not be the one this program gets.
        $split = @($read.Values | Where-Object { $_ -and "$($_.Name)" -ieq 'UseFilter' -and "$($_.Value)" -ne '0' }).Count
        if ($own.State -ne 'absent' -and $split) { $own.State = 'not-read' }
        if ($own.State -eq 'not-read') { $notRead.Add("$($script:TcpkIfeoKey)\$leaf\CWDIllegalInDllSearch") }
        if ($own.State -ne 'absent') { $cwd = $own; $src = 'ifeo' }
    }
    $mode = 'searched'
    $cwdTxt = $cwd.State
    if ($cwd.State -eq 'set') {
        $cwdTxt = '0x{0:X}({1})' -f $cwd.Value, $src
        if ($names.ContainsKey($cwd.Value)) { $mode = $names[$cwd.Value] }
    }
    [pscustomobject]@{
        SafeModeOff = $safeOff
        Cwd         = $mode
        Tokens      = [string[]]@("safe-dll-search=$safeTxt", "cwd-illegal=$cwdTxt")
        HostTokens  = $hostTok.ToArray()
        NotRead     = $notRead.ToArray()
    }
}

# The directory a task starts its program in, from the stored text. Nothing is opened except the
# links on a local path.
#   -Raw      the working directory of the action
#   -Bitness  bitness of the program, for System32
# Returns [pscustomobject]@{ Status; Dir }. Status:
#   default  no text: System32
#   local    Dir is on a local volume every session sees
#   anything else says why the directory was not looked at: network, mapped-drive, other-drive,
#   unresolved-variable (per-user or undefined for the account of the task), unrooted
# The variables are those of the task's account, not of the scanner (Resolve-TcpkServiceDllPath).
function Resolve-TcpkTaskStartDir {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Raw, [ValidateSet('64', '32')][string]$Bitness = '64')
    $t = "$Raw".Trim().Trim('"').Trim()
    if (-not $t) { return [pscustomobject]@{ Status = 'default'; Dir = '' } }
    # 'C:' is the current directory of that drive, not its root.
    if ([regex]::IsMatch($t, '^[A-Za-z]:$')) { return [pscustomobject]@{ Status = 'unrooted'; Dir = '' } }
    $r = Resolve-TcpkServiceDllPath -Raw ($t.TrimEnd('\', '/') + '\tcpk-plant-probe.dll') -Kind 'ExpandString' -Bitness $Bitness
    if ($r.Status -ne 'local') { return [pscustomobject]@{ Status = "$($r.Status)"; Dir = '' } }
    if (Get-TcpkServiceDllRemoteLink -Path $r.Path) { return [pscustomobject]@{ Status = 'network'; Dir = '' } }
    return [pscustomobject]@{ Status = 'local'; Dir = "$($r.Dir)" }
}

# File types whose registered command starts a program of the audited tree. A program opened on a
# file gets the folder of that file as its current directory from the Windows shell (observed
# behaviour of Explorer, not a documented contract).
#   -ExePaths  comparison key (ConvertTo-TcpkLoaderKey) -> path, for the programs in the tree
#   -RootKey   comparison key of the tree
# Read: the default ProgID and OpenWithProgids of every extension under HKLM and HKCU
# Software\Classes, and the command of every verb of those ProgIDs. Not read: the per-user default
# chosen in Settings, Applications\<exe>, the verbs under *, Directory and SystemFileAssociations,
# DelegateExecute and DropTarget handlers.
# HKCU is the hive of the scanning user. A handler counts only when its program is in the tree.
# Returns [pscustomobject]@{ Map; NotRead }: Map is program key -> sorted string[] of extensions.
function Get-TcpkFileTypeHandlers {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$ExePaths, [Parameter(Mandatory)][string]$RootKey)
    $notRead = New-Object 'System.Collections.Generic.List[string]'
    $hives = @('HKLM\SOFTWARE\Classes', 'HKCU\Software\Classes')
    $keys = @{}
    foreach ($h in $hives) {
        $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $top = Read-TcpkRegKeyRaw -Key $h -ValueName @() -IncludeSubKeyNames
        if (-not $top.Ok) { $notRead.Add($h) }
        foreach ($n in @($top.SubKeyNames)) { if ($n) { [void]$set.Add("$n") } }
        $keys[$h] = $set
    }
    # ProgID -> extensions
    $types = @{}
    foreach ($h in $hives) {
        foreach ($ext in @($keys[$h] | Where-Object { $_.Length -gt 1 -and $_[0] -eq '.' })) {
            $k = Read-TcpkRegKeyRaw -Key "$h\$ext" -ValueName @('') -IncludeSubKeyNames
            if (-not $k.Ok) { $notRead.Add("$h\$ext"); continue }
            $ids = @(@($k.Values) | Where-Object { $_ } | ForEach-Object { "$($_.Value)".Trim() })
            if (@($k.SubKeyNames) -contains 'OpenWithProgids') {
                $o = Read-TcpkRegKeyRaw -Key "$h\$ext\OpenWithProgids"
                if (-not $o.Ok) { $notRead.Add("$h\$ext\OpenWithProgids") }
                $ids += @(@($o.Values) | Where-Object { $_ } | ForEach-Object { "$($_.Name)".Trim() })
            }
            foreach ($id in $ids) {
                if (-not $id -or $id.IndexOf('\') -ge 0) { continue }
                if (-not $types.ContainsKey($id)) { $types[$id] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase) }
                [void]$types[$id].Add($ext.ToLowerInvariant())
            }
        }
    }
    $hits = @{}
    foreach ($id in @($types.Keys)) {
        foreach ($h in $hives) {
            if (-not $keys[$h].Contains($id)) { continue }
            $shell = Read-TcpkRegKeyRaw -Key "$h\$id\shell" -ValueName @() -IncludeSubKeyNames
            if (-not $shell.Ok) { $notRead.Add("$h\$id\shell"); continue }
            foreach ($verb in @($shell.SubKeyNames)) {
                if (-not $verb) { continue }
                $c = Get-TcpkRegValueRaw -Key "$h\$id\shell\$verb\command"
                if (-not $c.Ok) { $notRead.Add("$h\$id\shell\$verb\command"); continue }
                $cmd = "$($c.Value)".Trim()
                # %1 and %L are arguments of the shell, %NAME% is a variable.
                if ([regex]::IsMatch($cmd, '%[A-Za-z_][^%]+%')) { $cmd = "$((Expand-TcpkLoaderEnvString -Value $cmd -Identity 'current-user').Value)" }
                # Cheap test first: thousands of commands, and splitting one may look for files.
                if ($cmd.Replace('/', '\').IndexOf($RootKey, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                $exe = ConvertTo-TcpkLoaderKey "$((Split-TcpkLoadPointCommand -Command $cmd).Image)"
                if (-not $exe -or -not $ExePaths.ContainsKey($exe)) { continue }
                if (-not $hits.ContainsKey($exe)) { $hits[$exe] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase) }
                foreach ($ext in $types[$id]) { [void]$hits[$exe].Add($ext) }
            }
        }
    }
    $map = @{}
    foreach ($exe in @($hits.Keys)) { $map[$exe] = [string[]]@($hits[$exe] | Sort-Object) }
    return [pscustomobject]@{ Map = $map; NotRead = $notRead.ToArray() }
}

# The imported names of one module for which the search gets to the current directory. Writes one
# record per name { Name; Delay; InSystem32; Restricted }:
#   InSystem32  the name exists in the system directory; only with -SafeModeOff
#   Restricted  a delay import in a process that imports SetDefaultDllDirectories or
#               SetDllDirectory. Both calls take the current directory out; the import does not show
#               that the call is made, or when (_NativeSearchControls.ps1)
# Left out: a static import whose DependentLoadFlags leave the current directory out, and every name
# that is satisfied earlier.
function Get-TcpkCwdReachNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ImporterPath, [Parameter(Mandatory)][string]$Root, [switch]$SafeModeOff)
    $info = Read-TcpkPe -Path $ImporterPath
    if (-not $info) { return }
    if (Test-TcpkIsKernelImage -Info $info) { return }
    $appDir = Get-TcpkImporterAppDir -ImporterPath $ImporterPath -Root $Root
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $ctl = $null
    foreach ($kind in 'import', 'delay') {
        $list = $info.Imports
        if ($kind -eq 'delay') { $list = $info.DelayImports }
        foreach ($imp in @($list)) {
            if ([string]::IsNullOrWhiteSpace("$imp")) { continue }
            $v = Resolve-TcpkDllPlantability -Name "$imp" -LoadKind $kind -ImporterPath $ImporterPath -ImporterInfo $info -AppDir $appDir
            if (-not $v.Stem -or -not $seen.Add($v.Stem)) { continue }
            if ($v.DependentLoadNoCwdPath) { continue }
            if ($v.Class -ne 'phantom' -and -not ($SafeModeOff -and $v.Class -eq 'system32-name')) { continue }
            $less = $false
            if ($kind -eq 'delay') {
                if ($null -eq $ctl) { $ctl = Get-TcpkDelaySearchControl -ImporterPath $ImporterPath -Root $Root }
                $less = ("$($ctl.DefaultDirs)" -ne '' -or "$($ctl.SetDllDirectory)" -ne '')
            }
            [pscustomobject]@{ Name = $v.Stem; Delay = ($kind -eq 'delay'); InSystem32 = ($v.Class -eq 'system32-name'); Restricted = $less }
        }
    }
}
