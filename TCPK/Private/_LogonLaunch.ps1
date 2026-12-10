#requires -Version 5.1
# What Windows starts for every user of the machine, and what any user can start from a shared place:
# the Run keys of HKLM, Active Setup, the shortcuts of the all-users StartUp folder, Start Menu and
# desktop, and the verbs of HKLM classes that load a DLL. No findings are created here.
#
#   Get-TcpkLogonLaunchers    what runs when somebody logs on (kept for the lifetime of the host index)
#   Get-TcpkMenuLaunchers     shortcuts a user starts by hand
#   Get-TcpkVerbDllLaunchers  verbs whose command is rundll32
#   Get-TcpkTargetLaunchers   all of them that start or load a file of the audited tree
#   Get-TcpkLogonStartNote    the same question for one importer, asked by _DllLoader.ps1
#
# FACTS
#   * Documented: the Run and RunOnce values of HKLM are run for every user who logs on, with the token of
#     that user, RunOnce values once. The same holds for the StartUp folder of all users and for the policy
#     'Run these programs at user logon' (Policies\Explorer\Run).
#   * Seen, not documented: Active Setup runs StubPath once for each user and version, and leaves out a
#     component with IsInstalled 0. An odd first byte in a StartupApproved value means switched off in the
#     Startup list of Task Manager.
#   * Documented: a shortcut has a target, arguments and a start directory, and can ask to be run as
#     administrator (bit 13 of its flags).
# None of this is a privilege boundary: the started program has the token of whoever logs on, for an
# administrator the filtered one. HKCU starts programs for its own user only and is not read.

# One launcher.
#   Source    run | runonce | policy-run | active-setup | startup | start-menu | desktop | verb
#   Where     the registry key or the shortcut, for evidence
#   AtLogon   started without anybody asking for it
#   Elevated  the launcher itself asks for an administrator
#   Weak      it runs at most once more, or not at all
#   Unsure    what is not established about it, '' when nothing is open
function New-TcpkLauncher {
    param(
        [Parameter(Mandatory)][string]$Source, [string]$Name = '', [string]$Where = '', [string]$Image = '', [string]$Arguments = '',
        [string]$Status = '', [string]$Text = '', [string]$StartIn = '', [switch]$AtLogon, [switch]$Elevated, [switch]$Weak, [string]$Unsure = ''
    )
    [pscustomobject]@{
        Source = $Source; Name = $Name; Where = $Where; Image = $Image; Arguments = $Arguments; Status = $Status; Text = $Text
        StartIn = $StartIn; AtLogon = [bool]$AtLogon; Elevated = [bool]$Elevated; Weak = [bool]$Weak; Unsure = $Unsure
    }
}

# A command line from the registry as a launcher. -Fields are further parameters of New-TcpkLauncher.
function ConvertTo-TcpkCommandLauncher {
    param([Parameter(Mandatory)][hashtable]$Fields, [AllowEmptyString()][AllowNull()][string]$Command, [string]$Kind = 'String')
    # 'none-found': a per-user variable stays, since its value is another one for every user.
    $r = Resolve-TcpkLoadPointCommand -Command $Command -Kind $Kind -Identity 'none-found'
    $f = @{}
    foreach ($k in $Fields.Keys) { $f[$k] = $Fields[$k] }
    # '%1' in the command of a verb is the opened file, not a variable.
    if ($r.ExpansionUnverified -and [regex]::IsMatch("$Command", '%[A-Za-z_][^%"\\]*%')) { $f.Unsure = (@("$($f.Unsure)", 'variable-in-a-text-value-is-expanded' | Where-Object { $_ }) -join ',') }
    New-TcpkLauncher @f -Image "$($r.Path)" -Arguments "$($r.Arguments)" -Status "$($r.Status)" -Text "$Command"
}

# The shortcuts below one directory: { Path; TargetPath; Arguments; WorkingDirectory; RunAs; Error }.
# Reading a shortcut does not look for its target, so a target on a share is not opened.
function Read-TcpkShortcuts {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Files)
    $list = @($Files | Where-Object { $_ })
    if (-not $list.Count) { return }
    $sh = $null
    $why = ''
    try { $sh = New-Object -ComObject WScript.Shell -ErrorAction Stop } catch { $why = "$($_.Exception.Message)" }
    try {
        foreach ($f in $list) {
            $o = [pscustomobject]@{ Path = $f; TargetPath = ''; Arguments = ''; WorkingDirectory = ''; RunAs = $false; Error = $why }
            if ($sh) {
                $l = $null
                try {
                    $l = $sh.CreateShortcut($f)
                    $o.TargetPath = "$($l.TargetPath)"
                    $o.Arguments = "$($l.Arguments)"
                    $o.WorkingDirectory = "$($l.WorkingDirectory)"
                    # LinkFlags are the four bytes at 0x14 of the file.
                    $b = New-Object byte[] 24
                    $fs = [System.IO.File]::Open($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    try { if ($fs.Read($b, 0, 24) -eq 24) { $o.RunAs = (($b[0x15] -band 0x20) -ne 0) } } finally { $fs.Dispose() }
                } catch { $o.Error = "$($_.Exception.Message)" } finally {
                    if ($l) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($l) }
                }
            }
            $o
        }
    } finally { if ($sh) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($sh) } }
}

# A folder of all users as Windows has it: 'Common Startup', 'Common Start Menu' or 'Common Desktop'.
# Returns { Dir; Error }; Dir is '' when the folder is on a share or cannot be named.
function Get-TcpkCommonFolder {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Default)
    $key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $r = Read-TcpkRegKeyRaw -Key $key -View $(@(Get-TcpkComViews)[0]) -ValueName $Name
    $t = "$(@($r.Values | Where-Object { $_.Name -ieq $Name })[0].Value)"
    if (-not $t) { $t = $Default }
    $s = Resolve-TcpkTaskStartDir -Raw $t
    if ($s.Status -ne 'local') { return [pscustomobject]@{ Dir = ''; Error = "folder '$t' ($($s.Status), not opened)" } }
    return [pscustomobject]@{ Dir = $s.Dir.TrimEnd('\'); Error = '' }
}

# The shortcuts in a folder of all users as launchers, added to -Items.
#   -Skip  a folder below it that is read elsewhere
function Add-TcpkShortcutLaunchers {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Items, [Parameter(Mandatory)][AllowEmptyCollection()]$Unread,
        [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)]$Folder, [string]$Skip = '', [switch]$AtLogon, [AllowNull()][hashtable]$Off = $null
    )
    if ($Folder.Error) { $Unread.Add("shortcuts: $($Folder.Error)"); return }
    if (-not (Test-Path -LiteralPath $Folder.Dir -PathType Container)) { return }
    $before = (Get-TcpkScanStats).UnreadableCount
    $files = @(Get-TcpkChildItemSafe -Path $Folder.Dir -File | ForEach-Object { "$($_.FullName)" } | Where-Object {
        $_.EndsWith('.lnk', [System.StringComparison]::OrdinalIgnoreCase) -and -not ($Skip -and $_.StartsWith("$Skip\", [System.StringComparison]::OrdinalIgnoreCase))
    })
    if ((Get-TcpkScanStats).UnreadableCount -gt $before) { $Unread.Add("shortcuts: a directory below $($Folder.Dir) (not readable)") }
    foreach ($l in @(Read-TcpkShortcuts -Files $files)) {
        if ($l.Error) { $Unread.Add("shortcut $($l.Path) ($($l.Error))"); continue }
        # A shortcut without a path opens a shell object, for example a store app.
        if (-not $l.TargetPath) { continue }
        $r = Resolve-TcpkLoadPointDll -Value $l.TargetPath -Kind 'ExpandString' -Identity 'none-found' -DefaultExtension ''
        $name = Get-TcpkWinPathLeaf $l.Path
        $no = ($Off -and $Off.ContainsKey($name))
        $why = ''
        if ($no) { $why = 'switched-off-in-the-startup-list' }
        $Items.Add((New-TcpkLauncher -Source $Source -Name $name -Where $l.Path -Image "$($r.Path)" -Arguments $l.Arguments -Status "$($r.Status)" `
            -Text "$($l.TargetPath) $($l.Arguments)" -StartIn $l.WorkingDirectory -AtLogon:$AtLogon -Elevated:$l.RunAs -Weak:$no -Unsure $why))
    }
}

# Names an administrator switched off in the Startup list, as a hashtable.
function Get-TcpkStartupOff {
    param([Parameter(Mandatory)][string]$List, [Parameter(Mandatory)][AllowEmptyCollection()]$Unread)
    $off = @{}
    $key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$List"
    $r = Read-TcpkRegKeyRaw -Key $key -View $(@(Get-TcpkComViews)[0])
    if (-not $r.Ok) { $Unread.Add("$key ($($r.Error))") }
    foreach ($v in @($r.Values)) {
        $b = @($v.Value)
        if ($v.Kind -eq 'Binary' -and $b.Count -and ([int]$b[0] -band 1)) { $off["$($v.Name)"] = $true }
    }
    return $off
}

# Everything that is started at logon for every user. Returns [pscustomobject]@{ Items; Unread }.
function Get-TcpkLogonLaunchers {
    [CmdletBinding()]
    param()
    if (-not (Test-TcpkDllResolveOnWindows)) { return [pscustomobject]@{ Items = @(); Unread = @() } }
    return (Get-TcpkComHostCached -Key 'logon-launchers' -Read {
        $items = New-Object 'System.Collections.Generic.List[object]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $cv = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'
        foreach ($v in @(Get-TcpkComViews)) {
            $tag = 'Run'
            if ($v -eq '32') { $tag = 'Run32' }
            $off = Get-TcpkStartupOff -List $tag -Unread $unread
            foreach ($k in @(@('run', "$cv\Run"), @('runonce', "$cv\RunOnce"), @('policy-run', "$cv\Policies\Explorer\Run"))) {
                $where = Format-TcpkRegKeyView -Key $k[1] -View $v
                $r = Read-TcpkRegKeyRaw -Key $k[1] -View $v
                if (-not $r.Ok) { $unread.Add("$where ($($r.Error))"); continue }
                foreach ($x in @($r.Values)) {
                    # A key that both views share gives each value twice.
                    if (-not "$($x.Value)".Trim() -or ($x.Kind -ne 'String' -and $x.Kind -ne 'ExpandString') -or -not $seen.Add("$($k[1])|$($x.Name)|$($x.Value)")) { continue }
                    $f = @{ Source = $k[0]; Name = "$($x.Name)"; Where = $where; AtLogon = $true }
                    if ($k[0] -eq 'runonce') { $f.Weak = $true; $f.Unsure = 'value-is-run-once' }
                    if ($k[0] -eq 'run' -and $off.ContainsKey("$($x.Name)")) { $f.Weak = $true; $f.Unsure = 'switched-off-in-the-startup-list' }
                    $items.Add((ConvertTo-TcpkCommandLauncher -Fields $f -Command "$($x.Value)" -Kind $x.Kind))
                }
            }
            $as = 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components'
            $r = Read-TcpkRegKeyRaw -Key $as -View $v -IncludeSubKeyNames
            if (-not $r.Ok) { $unread.Add("$(Format-TcpkRegKeyView -Key $as -View $v) ($($r.Error))"); continue }
            foreach ($id in @($r.SubKeyNames | Where-Object { $_ })) {
                $where = Format-TcpkRegKeyView -Key "$as\$id" -View $v
                $c = Read-TcpkRegKeyRaw -Key "$as\$id" -View $v -ValueName 'StubPath', 'IsInstalled'
                if (-not $c.Ok) { $unread.Add("$where ($($c.Error))"); continue }
                $stub = @($c.Values | Where-Object { $_.Name -ieq 'StubPath' })[0]
                $on = @($c.Values | Where-Object { $_.Name -ieq 'IsInstalled' })[0]
                if (-not "$($stub.Value)".Trim() -or ($on -and "$($on.Value)" -eq '0') -or -not $seen.Add("$id|$($stub.Value)")) { continue }
                $items.Add((ConvertTo-TcpkCommandLauncher -Command "$($stub.Value)" -Kind $stub.Kind -Fields @{
                    Source = 'active-setup'; Name = $id; Where = $where; AtLogon = $true; Unsure = 'active-setup-runs-the-command-for-new-users' }))
            }
        }
        $pd = "$((Get-TcpkMachineFixedEnv).Values['ProgramData'])"
        Add-TcpkShortcutLaunchers -Items $items -Unread $unread -Source 'startup' -AtLogon -Off (Get-TcpkStartupOff -List 'StartupFolder' -Unread $unread) `
            -Folder (Get-TcpkCommonFolder -Name 'Common Startup' -Default "$pd\Microsoft\Windows\Start Menu\Programs\StartUp")
        [pscustomobject]@{ Items = $items.ToArray(); Unread = @($unread.ToArray() | Select-Object -Unique) }
    })
}

# The shortcuts of the Start Menu and the desktop that every user sees. Same return.
function Get-TcpkMenuLaunchers {
    [CmdletBinding()]
    param()
    $items = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $fx = (Get-TcpkMachineFixedEnv).Values
    $menu = "$($fx['ProgramData'])\Microsoft\Windows\Start Menu"
    $start = Get-TcpkCommonFolder -Name 'Common Startup' -Default "$menu\Programs\StartUp"
    Add-TcpkShortcutLaunchers -Items $items -Unread $unread -Source 'start-menu' -Folder (Get-TcpkCommonFolder -Name 'Common Start Menu' -Default $menu) -Skip $start.Dir
    Add-TcpkShortcutLaunchers -Items $items -Unread $unread -Source 'desktop' -Folder (Get-TcpkCommonFolder -Name 'Common Desktop' -Default "$($fx['PUBLIC'])\Desktop")
    [pscustomobject]@{ Items = $items.ToArray(); Unread = $unread.ToArray() }
}

# Verbs of HKLM classes whose command is rundll32 with a DLL. Same return, kept for the lifetime of the
# host index. One registry search for 'rundll32' finds them under any spelling of the path; a search for
# the audited directory would need one walk of all classes for its long and one for its short name.
function Get-TcpkVerbDllLaunchers {
    [CmdletBinding()]
    param()
    return (Get-TcpkComHostCached -Key 'verb-dll-launchers' -Read {
        $items = New-Object 'System.Collections.Generic.List[object]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $cls = 'HKLM\SOFTWARE\Classes'
        # The 64-bit view has the keys of 32-bit programs below WOW6432Node, so one view is enough.
        $view = @(Get-TcpkComViews)[0]
        $s = Search-TcpkRegData -Key $cls -Text 'rundll32' -View $view
        if (-not $s.Ok) { $unread.Add("verbs below $cls ($($s.Error))") }
        foreach ($k in @($s.Keys | Where-Object { $_ } | Select-Object -Unique)) {
            $m = [regex]::Match("$k", '\\shell\\([^\\]+)\\command$', 'IgnoreCase')
            if (-not $m.Success) { continue }
            $r = Read-TcpkRegKeyRaw -Key $k -View $view -ValueName @('', 'DelegateExecute')
            if (-not $r.Ok) { $unread.Add("$k ($($r.Error))"); continue }
            $c = @($r.Values | Where-Object { $_.Name -eq '' })[0]
            if (-not (Test-TcpkDllHostText "$($c.Value)")) { continue }
            $f = @{ Source = 'verb'; Name = "$k".Substring($cls.Length + 1); Where = "$k"; Elevated = ($m.Groups[1].Value -ieq 'runas') }
            # With this value the shell calls a COM class. The command is for programs that do not know it.
            if (@($r.Values | Where-Object { $_.Name -ieq 'DelegateExecute' -and "$($_.Value)".Trim() }).Count) { $f.Unsure = 'verb-also-has-delegateexecute' }
            $items.Add((ConvertTo-TcpkCommandLauncher -Fields $f -Command "$($c.Value)" -Kind $c.Kind))
        }
        [pscustomobject]@{ Items = $items.ToArray(); Unread = $unread.ToArray() }
    })
}

# The launchers that start a program of the audited tree or load a DLL of it.
# Returns [pscustomobject]@{ Items = @({ Path; Dll; Launcher; Unsure }); Unread }. Dll is 'rundll32' or
# 'regsvr32' when the file is their argument, '' for a program. A launcher that only has the name of the
# target and starts something else is not in the list.
function Get-TcpkTargetLaunchers {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $items = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $names = @(Get-TcpkRootNames -Root $Root)
    $text = $Root.TrimEnd('\', '/').Replace('/', '\')
    foreach ($set in @((Get-TcpkLogonLaunchers), (Get-TcpkMenuLaunchers), (Get-TcpkVerbDllLaunchers))) {
        foreach ($u in @($set.Unread)) { if ($u) { $unread.Add("$u") } }
        foreach ($l in @($set.Items)) {
            $label = "$($l.Source) $($l.Name)"
            $in = ConvertTo-TcpkTreePath -Path $l.Image -Names $names
            if ($in) {
                if ($l.Status -eq 'resolved') { $items.Add([pscustomobject]@{ Path = $in; Dll = ''; Launcher = $l; Unsure = $l.Unsure }) }
                else { $unread.Add("${label}: $($l.Image) ($($l.Status), not opened)") }
                continue
            }
            $r = $null
            if (Test-TcpkDllHostText $l.Image) { $r = Resolve-TcpkCommandDll -Image $l.Image -Arguments $l.Arguments -Identity 'none-found' -StartIn $l.StartIn }
            $how = "$($l.Status)"
            if ($r) {
                $in = ConvertTo-TcpkTreePath -Path $r.Path -Names $names
                if ($in -and $r.Status -eq 'local') {
                    $items.Add([pscustomobject]@{ Path = $in; Dll = $r.How; Launcher = $l; Unsure = (@($l.Unsure, $r.Unsure | Where-Object { $_ }) -join ',') })
                    continue
                }
                $how = "$($r.Status)"
                if (-not $in -and $how -eq 'local') { continue }
            } elseif ($l.Status -eq 'resolved') { $how = 'argument of another program' }
            # cmd.exe, a script host or an updater with a file of the target as its argument.
            $x = Expand-TcpkLoaderEnvString -Value "$($l.Text)" -Identity 'none-found'
            if ("$($x.Value)".Replace('/', '\').IndexOf("$text\", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $unread.Add("${label}: $($l.Text) ($how)") }
        }
    }
    [pscustomobject]@{ Items = $items.ToArray(); Unread = @($unread.ToArray() | Select-Object -Unique) }
}

# Who starts the processes that load -ImporterPath at logon of every user, for a plant that no privileged
# account loads. Returns $null or [pscustomobject]@{ Token; Text }. It changes no severity: the token is
# the one of the user who logs on.
function Get-TcpkLogonStartNote {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ImporterPath, [AllowEmptyString()][AllowNull()][string]$Root)
    $by = @((Get-TcpkLogonLaunchers).Items | Where-Object { $_.Status -eq 'resolved' -and -not $_.Weak })
    if (-not $by.Count) { return $null }
    $exe = @{}
    foreach ($f in @((Get-TcpkImporterProcessImages -ImporterPath $ImporterPath -Root $Root).Paths)) { $exe[(ConvertTo-TcpkLoaderKey $f)] = $true }
    $hit = @($by | Where-Object { $exe.ContainsKey((ConvertTo-TcpkLoaderKey $_.Image)) })
    if (-not $hit.Count) { return $null }
    $t = @($hit | Select-Object -First 3 | ForEach-Object { "$($_.Source):$($_.Name -replace '[,;|=]', '_')" }) -join ','
    [pscustomobject]@{
        Token = "started-at-logon=$t"
        Text  = "The program is started when any user of the machine logs on ($($hit[0].Where)), so a DLL that one user plants runs as the others, administrators included. That is their normal token and not an elevated one, so it does not raise severity."
    }
}
