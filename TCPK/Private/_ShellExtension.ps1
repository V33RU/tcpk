#requires -Version 5.1
# Where Windows lists the DLLs the shell loads into Explorer and other processes. Reads the
# registry through Read-TcpkRegKeyRaw only. No files are opened and no findings are created here.
#
#   Get-TcpkShellExRegistrations   every <class>\shellex\<family> of one hive, in one pass
#   Get-TcpkShellListRegistrations the fixed lists below ...\CurrentVersion
#
# Both write one record per registration:
#   [pscustomobject]@{ Family; Hive; Key; Name; Clsid; Views; State; Why }
#   Family  census name ('shell-context-menu', ...)
#   Clsid   '' when the registration holds no CLSID
#   Views   registry views whose CLSID key the loading process reads
#   State   active  the shell loads it, by documented behaviour
#           off     a setting on this host keeps the shell from loading it; Why names it
#           unsure  whether it is loaded is not documented or was not measured; Why says what

$script:TcpkClsidRx = '^\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}$'

# shellex subkeys that hold one subkey per handler. Every other subkey (IconHandler, DropHandler,
# DataHandler, or an interface ID for thumbnails, previews and info tips) is one handler, named by
# its default value. ColumnHandlers is not listed: Windows Vista dropped column handlers.
$script:TcpkShellExLists = @{
    ContextMenuHandlers   = 'shell-context-menu'
    PropertySheetHandlers = 'shell-property-sheet'
    DragDropHandlers      = 'shell-drag-drop'
    CopyHookHandlers      = 'shell-copy-hook'
}

# Registry views a process on this host can read: '64' first on a 64-bit OS.
function Get-TcpkRegHostViews {
    if (Test-TcpkDllResolveOs64) { return @('64', '32') }
    return @('Default')
}

function New-TcpkShellRegistration {
    param([string]$Family, [string]$Key, [string]$Name, [AllowEmptyString()][string]$Clsid, [string[]]$Views, [string]$State = 'active', [string]$Why = '')
    [pscustomobject]@{ Family = $Family; Hive = $Key.Substring(0, 4); Key = $Key; Name = $Name; Clsid = $Clsid; Views = $Views; State = $State; Why = $Why }
}

# The CLSID of a handler key: its default value, or its own name when an installer used the CLSID
# as the name. '' when neither is one.
function Get-TcpkHandlerClsid {
    param([AllowNull()]$Default, [AllowEmptyString()][string]$Name)
    foreach ($c in @("$(@($Default)[0])".Trim(), "$Name".Trim())) { if ($c -match $script:TcpkClsidRx) { return $c } }
    return ''
}

# All shellex registrations of one hive.
#   -Hive    HKLM or HKCU
#   -Unread  list that receives the keys that could not be read
# Registry fact (documented list of keys affected by WOW64, Windows 7 and later): SOFTWARE\Classes is
# shared by both views and only a few subkeys, CLSID among them, are redirected. So a file type's
# shellex key is read once, and its CLSID is looked up in each view.
# One pass: the class names are listed once, then each class is asked for its shellex key. A
# recursive search per CLSID would read the whole of Classes again for every DLL.
# Not read: CLSID\{...}\shellex (handlers of a namespace extension on its own folders).
function Get-TcpkShellExRegistrations {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('HKLM', 'HKCU')][string]$Hive,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    $views = @(Get-TcpkRegHostViews)
    $base = "$Hive\SOFTWARE\Classes"
    $list = {
        param([string]$Key)
        $r = Read-TcpkRegKeyRaw -Key $Key -View $views[0] -ValueName @('') -IncludeSubKeyNames
        if (-not $r.Ok) { $Unread.Add("$Key ($($r.Error))") }
        $r
    }
    $classes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in @((& $list $base).SubKeyNames)) {
        $classes.Add("$c")
        if ("$c" -ieq 'Directory') { $classes.Add("$c\Background") }
        if ("$c" -ieq 'SystemFileAssociations') {
            foreach ($t in @((& $list "$base\$c").SubKeyNames)) { $classes.Add("$c\$t") }
        }
    }
    for ($i = 0; $i -lt $classes.Count; $i++) {
        if (Test-TcpkCheckBudgetExpired) {
            $Unread.Add("$base ($($classes.Count - $i) of $($classes.Count) classes: the time for this check ran out)")
            break
        }
        $sx = & $list "$base\$($classes[$i])\shellex"
        foreach ($f in @($sx.SubKeyNames)) {
            $fk = "$base\$($classes[$i])\shellex\$f"
            $fr = & $list $fk
            if ($script:TcpkShellExLists.ContainsKey("$f")) {
                foreach ($h in @($fr.SubKeyNames)) {
                    $hr = & $list "$fk\$h"
                    $id = Get-TcpkHandlerClsid -Default (@($hr.Values | ForEach-Object { $_.Value }) | Select-Object -First 1) -Name "$h"
                    New-TcpkShellRegistration -Family $script:TcpkShellExLists["$f"] -Key "$fk\$h" -Name "$h" -Clsid $id -Views $views
                }
                continue
            }
            # The name of such a key can be an interface ID, so only its value is a handler.
            $id = Get-TcpkHandlerClsid -Default (@($fr.Values | ForEach-Object { $_.Value }) | Select-Object -First 1) -Name ''
            if ($id) { New-TcpkShellRegistration -Family 'shell-type-handler' -Key $fk -Name "$f" -Clsid $id -Views $views }
        }
    }
    Write-Verbose "Get-TcpkShellExRegistrations: $($classes.Count) classes under $base"
}

# The lists below SOFTWARE\Microsoft\Windows\CurrentVersion. HKLM has a 32-bit copy of them, read by
# 32-bit processes; HKCU has one copy for both. Read = views the list is read in. Ask = views its
# CLSIDs are looked up in, when that is not the view the list came from.
#   Explorer\ShellIconOverlayIdentifiers  one subkey per handler (documented)
#   Explorer\ShellExecuteHooks            value names. Documented: since Windows Vista hooks run only
#                                         when the policy EnableShellExecuteHooks is 1
#   Explorer\ShellServiceObjects          subkey names. Explorer creates them at logon; observed, not
#                                         documented. Explorer is a native process: one view
#   PreviewHandlers                       value names. The list says which preview handlers exist;
#                                         the file type's shellex key is what makes one load
function Get-TcpkShellListRegistrations {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $views = @(Get-TcpkRegHostViews)
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'

    $hook = @{ State = 'off'; Why = 'EnableShellExecuteHooks is not set' }
    foreach ($h in 'HKLM', 'HKCU') {
        $p = Get-TcpkRegValueRaw -Key "$h\$cv\Policies\Explorer" -Name 'EnableShellExecuteHooks' -View $views[0]
        if (-not $p.Ok) {
            $Unread.Add("$h\$cv\Policies\Explorer ($($p.Error))")
            if ($hook.State -eq 'off') { $hook = @{ State = 'unsure'; Why = 'EnableShellExecuteHooks was not read' } }
        } elseif ($p.Found -and "$($p.Value)" -eq '1') { $hook = @{ State = 'active'; Why = '' } }
    }

    $lists = @(
        @{ Family = 'shell-icon-overlay'; Key = "HKLM\$cv\Explorer\ShellIconOverlayIdentifiers"; By = 'subkey'; Read = $views; State = 'active'; Why = '' }
        @{ Family = 'shell-service-object'; Key = "HKLM\$cv\Explorer\ShellServiceObjects"; By = 'subkey'; Read = @($views[0]); State = 'unsure'; Why = 'the list is not documented' }
        @{ Family = 'shell-execute-hook'; Key = "HKLM\$cv\Explorer\ShellExecuteHooks"; By = 'value'; Read = $views; State = $hook.State; Why = $hook.Why }
        @{ Family = 'shell-preview-list'; Key = "HKLM\$cv\PreviewHandlers"; By = 'value'; Read = $views; State = 'unsure'; Why = 'no file type in the list itself' }
        @{ Family = 'shell-preview-list'; Key = "HKCU\$cv\PreviewHandlers"; By = 'value'; Read = @($views[0]); Ask = $views; State = 'unsure'; Why = 'no file type in the list itself' }
    )
    foreach ($l in $lists) {
        foreach ($v in $l.Read) {
            $ask = @($v)
            if ($l.Ask) { $ask = $l.Ask }
            $r = Read-TcpkRegKeyRaw -Key $l.Key -View $v -IncludeSubKeyNames
            if (-not $r.Ok) { $Unread.Add("$($l.Key) ($($r.Error))"); continue }
            $names = @($r.SubKeyNames)
            if ($l.By -eq 'value') { $names = @($r.Values | ForEach-Object { "$($_.Name)" } | Where-Object { $_ }) }
            foreach ($n in $names) {
                $key = $l.Key
                $def = ''
                if ($l.By -eq 'subkey') {
                    $key = "$key\$n"
                    $d = Get-TcpkRegValueRaw -Key $key -View $v
                    if (-not $d.Ok) { $Unread.Add("$key ($($d.Error))") }
                    $def = $d.Value
                }
                New-TcpkShellRegistration -Family $l.Family -Key $key -Name "$n" -Clsid (Get-TcpkHandlerClsid -Default $def -Name "$n") -Views $ask -State $l.State -Why $l.Why
            }
        }
    }
}
