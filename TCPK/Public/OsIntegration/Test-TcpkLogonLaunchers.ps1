function Test-TcpkLogonLaunchers {
<#
.SYNOPSIS
    Files of the audited application that Windows starts for every user, or that any user starts from a
    shared shortcut, and that a standard user can replace.

.DESCRIPTION
    A value in an HKLM Run key, an Active Setup command and a shortcut in the all-users StartUp folder run
    in the session of everybody who logs on. Shortcuts in the all-users Start Menu and on the public
    desktop, and verbs of a file type or URL scheme, run as whoever uses them. When a standard user can
    change what such a launcher starts, the code runs as the other users of the machine, administrators
    included.

      logon.target-plantable  the program, or the DLL a rundll32 or regsvr32 command loads, can be
                              replaced, or is missing and can be created
      logon.startin-plant     a shortcut starts the program in a directory that takes a DLL the program
                              imports and Windows finds nowhere earlier

    The import checks name the launcher too: when a DLL can be planted beside a program that starts at
    logon, their Evidence has started-at-logon=.

    Only launchers whose program or DLL is inside -Path are looked at, whatever they are called. HKCU and
    the folders of one user are left out: they start programs for that user only.

    WHAT IS MEASURED. The launcher, the file it names, permissions by SID and access mask and, for a start
    directory, the imports of the program and where each name resolves.

    SEVERITY. No privilege boundary is claimed: the program has the token of the user who starts it, which
    for an administrator is the filtered one.
      MEDIUM  started at logon, or started by a user and asking for an administrator (manifest, 'Run as
              administrator' in the shortcut, the verb runas)
      LOW     started by a user, a RunOnce value, or an entry switched off in the Startup list
      Confirmed when every fact was measured. Inferred for Active Setup, RunOnce and an entry that is
      switched off, for a verb that also has DelegateExecute, and for every start directory: that the
      current directory is searched for this import was not verified.
      logon.not-evaluated  INFO. What was not read or not opened.

    LIMITS
      * A program behind cmd.exe, a script host or an updater is listed as not evaluated.
      * Shortcuts of Windows Installer that install on first use have no target path and are not seen.
      * Verbs are looked at for rundll32 commands only.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one program or DLL.

.EXAMPLE
    Test-TcpkLogonLaunchers -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkLogonLaunchers')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    $onlyKey = ''
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName; $onlyKey = ConvertTo-TcpkLoaderKey $item.FullName }

    $open = New-Object 'System.Collections.Generic.List[string]'
    $files = [ordered]@{}
    if (Test-TcpkLoadPointRootTooBroad -Root $root) {
        $open.Add("launchers (the audited path '$root' is a system-wide directory, so a program below it is not necessarily the target's)")
    } else {
        $t = Get-TcpkTargetLaunchers -Root $root
        foreach ($u in @($t.Unread)) { if ($u) { $open.Add("$u") } }
        foreach ($i in @($t.Items)) {
            $k = ConvertTo-TcpkLoaderKey $i.Path
            if ($onlyKey -and $k -ne $onlyKey) { continue }
            if (-not $files.Contains($k)) { $files[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $files[$k].Add($i)
        }
    }

    # MEDIUM or LOW for one launcher of one program.
    $grade = {
        param($Launcher, [string]$Level)
        if ($Launcher.Weak) { return 'LOW' }
        if ($Launcher.AtLogon -or $Launcher.Elevated -or $Level -ieq 'requireAdministrator' -or $Level -ieq 'highestAvailable') { return 'MEDIUM' }
        return 'LOW'
    }
    $when = {
        param($Launcher)
        if ($Launcher.AtLogon) { return 'when a user logs on' }
        if ($Launcher.Source -eq 'verb') { return 'when a user opens such a file or address' }
        return 'when a user opens the shortcut'
    }
    $list = {
        param([object[]]$Items)
        $x = @($Items | Select-Object -First 5 | ForEach-Object { "$($_.Launcher.Source):$($_.Launcher.Name -replace '[,;|=]', '_')" }) -join ','
        if ($Items.Count -gt 5) { $x = "$x,(+$($Items.Count - 5) more)" }
        $x
    }

    # ---- the file itself ------------------------------------------------------------
    $start = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in @($files.Keys)) {
        $all = @($files[$k].ToArray())
        $p = $all[0].Path
        $level = ''
        # A program behind a link to a share is named below and not opened.
        if (@($all | Where-Object { -not $_.Dll }).Count -and -not (Get-TcpkServiceDllRemoteLink -Path $p)) { $level = "$(Get-TcpkPeExecutionLevel -Path $p)" }
        # The strongest launcher decides, and among equals one with nothing open.
        $all = @($all | Sort-Object -Property @{ Expression = { if ((& $grade $_.Launcher $level) -eq 'MEDIUM') { 0 } else { 1 } } }, @{ Expression = { if ($_.Unsure) { 1 } else { 0 } } }, @{ Expression = { "$($_.Launcher.Where)" } })
        foreach ($i in $all) { if (-not $i.Dll -and "$($i.Launcher.StartIn)".Trim()) { $start.Add([pscustomobject]@{ Path = $p; Item = $i; Level = $level }) } }

        $f = Get-TcpkStartedFileFacts -Path $p -What (& $list $all) -Open $open
        if (-not $f) { continue }
        $top = $all[0]
        $l = $top.Launcher
        $leaf = Get-TcpkWinPathLeaf $p
        $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $p + '"') -TargetRoot $root -MatchDetail "$($l.Source) $($l.Name)" -ActionableSeverity (& $grade $l $level)
        $ev = @($f.Tokens) + @("started-by=$(& $list $all)", "launcher=$(ConvertTo-TcpkEvidenceText $l.Where)")
        if ($top.Dll) { $ev += "loaded-by=$($top.Dll)" }
        if ($level) { $ev += "manifest-level=$level" }
        if ($l.Elevated) { $ev += 'launcher-asks-for-administrator=true' }
        $conf = 'Confirmed'
        $obs = 'Measured'
        $tail = ''
        if ($top.Unsure) {
            $conf = 'Inferred'
            $obs = 'Inferred'
            $ev += "unverified=$($top.Unsure)"
            $tail = " Not established: $($top.Unsure)."
        }
        $title = "Started for other users and replaceable by a standard user: $leaf"
        if ($f.State -eq 'missing') { $title = "Started for other users, missing and creatable by a standard user: $leaf" }
        New-TcpkFinding -Module 'os' -RuleId 'logon.target-plantable' -Severity $b.Severity -Confidence $conf `
            -Title $title -File $p -Evidence (@($ev) -join '; ') -Cwe @('CWE-732', 'CWE-427') `
            -Description "$($l.Where) starts or loads $p for every user of the machine, $(& $when $l). $($f.Text) What is in the file runs as that user, an administrator included.$($f.Stock)$tail" `
            -Fix 'Install the file in a directory only administrators can write (Program Files), remove write access for standard users from the file and its directory, and take launchers of removed files out.' `
            -AttributionBasis $b.Basis -Subject $p -Dimension 'logon-target' -ObsValue $f.State -Basis $obs
    }

    # ---- the start directory --------------------------------------------------------
    # LOADER FACT (documented): the current directory is searched after the system directories, and a
    # shortcut decides it. Most shortcuts name the directory of the program, which the import checks judge.
    $todo = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in $start) {
        $sd = Resolve-TcpkTaskStartDir -Raw $s.Item.Launcher.StartIn
        $app = Get-TcpkWinPathDir $s.Path
        if ($sd.Status -eq 'local' -and (ConvertTo-TcpkLoaderKey $sd.Dir) -eq (ConvertTo-TcpkLoaderKey $app)) { continue }
        # %HOMEDRIVE%%HOMEPATH% and the like: a folder of the user who opens the shortcut.
        if ($sd.Status -eq 'unresolved-variable') { Write-Verbose "start directory of $($s.Item.Launcher.Where) belongs to the user: $($s.Item.Launcher.StartIn)"; continue }
        $todo.Add([pscustomobject]@{ Start = $s; App = $app; Dir = [pscustomobject]@{ Raw = $s.Item.Launcher.StartIn; Dir = "$($sd.Dir)"; Status = "$($sd.Status)"; Machine = $false; Unsure = '' } })
    }
    if ($todo.Count) {
        $safeOff = [bool](Get-TcpkCwdSearchPolicy).SafeModeOff
        $byProg = Get-TcpkProgramSearchNames -Root $root -Programs @($todo | ForEach-Object { $_.Start.Path }) -SafeModeOff:$safeOff -Open $open
        $done = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($x in $todo) {
            $p = $x.Start.Path
            $l = $x.Start.Item.Launcher
            $use = @($byProg[(ConvertTo-TcpkLoaderKey $p)] | Where-Object { $_ })
            if (-not $use.Count) { continue }
            $free = @($use | Where-Object { -not $_.NoCwd })
            if ($free.Count) { $use = $free }
            if ($x.Dir.Status -ne 'local') { $open.Add("$($l.Where): start directory '$($x.Dir.Raw)' ($($x.Dir.Status), not opened)"); continue }
            foreach ($h in @(Find-TcpkSearchDirPlants -Names $use -Dirs @($x.Dir) -AppDir $x.App -What "$($l.Source) $($l.Name)" -Open $open)) {
                # Sorted above, so the first launcher of a directory is the strongest.
                if (-not $done.Add("$p|$($h.Dir)")) { continue }
                $cap = Get-TcpkPlantCaps -Program $p -Names (@($h.Plant.ToArray()) + @($h.Swap.ToArray())) -Cwd
                foreach ($n in $cap.NotRead) { $open.Add("registry value $n") }
                $fmt = Format-TcpkSearchDirPlant -Hit $h
                $sev = & $grade $l $x.Start.Level
                if ($cap.Caps.Count) { $sev = 'LOW' }
                $why = @('current-directory-step-for-this-import') + @($x.Start.Item.Unsure | Where-Object { $_ })
                $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $p + '"') -TargetRoot $root -MatchDetail "$($l.Source) $($l.Name)" -ActionableSeverity $sev
                $ev = @($fmt.Tokens) + @('directory-from=start-directory', "launcher=$(ConvertTo-TcpkEvidenceText $l.Where)") + @($cap.Tokens)
                if ($x.Start.Level) { $ev += "manifest-level=$($x.Start.Level)" }
                if ($l.Elevated) { $ev += 'launcher-asks-for-administrator=true' }
                $ev += "unverified=$($why -join ',')"
                $tail = ''
                if ($h.Stock) { $tail += ' Windows sets this permission in that place by default; what exposes the program is the choice of the directory.' }
                $tail += " Not established: $($why -join ', '). Confirm with a load trace of the program started from the shortcut."
                if ($cap.Caps.Count) { $tail += " Severity is LOW: $($cap.Caps -join ' ')" }
                $exe = Get-TcpkWinPathLeaf $p
                New-TcpkFinding -Module 'os' -RuleId 'logon.startin-plant' -Severity $b.Severity -Confidence 'Inferred' `
                    -Title "Shared shortcut starts a program in a directory a standard user can plant a DLL in: $exe" `
                    -File $p -Evidence (@($ev) -join '; ') -Cwe @('CWE-427', 'CWE-426') `
                    -Description "$($l.Where) starts $exe in $($h.Dir), $(& $when $l). The program imports DLLs that Windows finds nowhere before the current directory. $($fmt.Text) The DLL runs as the user who starts the program, an administrator included.$tail" `
                    -Fix 'Let the shortcut start the program in its own directory, or in one only administrators can write. Ship the DLLs beside the program.' `
                    -AttributionBasis $b.Basis -Subject "$p|$($h.Dir)" -Dimension 'logon-startin' -ObsValue 'plantable' -Basis 'Inferred'
            }
        }
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkLogonLaunchers'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'logon.not-evaluated' `
            -Title 'Launchers of all users: not everything could be evaluated' -File $root `
            -Description 'These launchers, directories or permissions were not read, so nothing is known about what is behind them. That is not a clean result. Nothing on a share is opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on.' `
            -Subject $root -Dimension 'logon-coverage'
    }
}
