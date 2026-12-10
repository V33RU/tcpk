function Test-TcpkAppPaths {
<#
.SYNOPSIS
    C10. App Paths registry entries: the program they name and the directories of their Path value.

.DESCRIPTION
    HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths\<name>.exe is consulted by ShellExecute
    when a bare program name is started (the Run dialog, 'start name.exe', a shortcut without a path).
    The default value is the program. The value 'Path' is a list of directories that the shell adds to
    the PATH of the process it starts.

      app-paths.entry          one record per entry. HIGH when a standard user can replace the program, or
                               create it when it is missing, and the program is inside -Path
      app-paths.path-plant     a directory in the Path value takes a DLL the program imports and Windows
                               finds nowhere earlier
      app-paths.not-evaluated  INFO. What was not read or not opened

    Permissions are judged by SID and access mask. Entries of HKCU are listed, but their Path value is not
    judged: only the user who can write it starts programs through it.

    SEVERITY OF app-paths.path-plant
      MEDIUM: the DLL runs as every user who starts the program by name, an administrator included. No
      privilege boundary is claimed. Confirmed when the entry, the imports and the permissions were
      measured.
      Inferred when the manifest of the program asks for an administrator. Windows builds the environment
      of a program it starts through a UAC prompt anew, so the Path value arrives only when the caller runs
      elevated already.
      LOW when a setting of this host keeps the DLL from loading, or when every name is a delay import of a
      process that imports a function which takes PATH out of the search.
      Whether the shell puts the directories before or after the machine PATH is not settled. A name that a
      directory of the machine PATH holds is therefore left out.

.PARAMETER NameLike
    Substring to match against the .exe key name (default: every entry). An entry whose program is inside
    -Path is reported under any name.

.PARAMETER Path
    The audited target's install/expand root. A writable App Paths target is reported at HIGH
    only when the referenced binary resolves inside this tree; an entry on the operator's
    machine that merely name-matches is reported AMBIENT at INFO.

.EXAMPLE
    Test-TcpkAppPaths -NameLike 'acme' -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike = @(), [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkAppPaths')) { return }

    $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
    $open = New-Object 'System.Collections.Generic.List[string]'
    $root = Get-TcpkLoadPointRoot -Path $Path
    $names = @()
    if ($root -and (Test-TcpkLoadPointRootTooBroad -Root $root)) {
        $open.Add("ties to the target (the audited path '$root' is a system-wide directory, so a program below it is not necessarily the target's)")
        $root = ''
    }
    if ($root) { $names = @(Get-TcpkRootNames -Root $root) }

    # ---- the entries ----------------------------------------------------------------
    # Since Windows 7 both registry views show the same HKLM key, so an equal entry of the second view is
    # the same one.
    $base = 'Software\Microsoft\Windows\CurrentVersion\App Paths'
    $places = @(foreach ($v in @(Get-TcpkComViews)) {
        $shown = "HKEY_LOCAL_MACHINE\$base"
        if ($v -eq '32') { $shown = 'HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths' }
        [pscustomobject]@{ Key = "HKLM\$base"; View = $v; Shown = $shown; Machine = $true }
    })
    $places += [pscustomobject]@{ Key = "HKCU\$base"; View = 'Default'; Shown = "HKEY_CURRENT_USER\$base"; Machine = $false }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $progs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pl in $places) {
        $list = Read-TcpkRegKeyRaw -Key $pl.Key -View $pl.View -IncludeSubKeyNames
        if (-not $list.Ok) { $open.Add("$(Format-TcpkRegKeyView -Key $pl.Key -View $pl.View) ($($list.Error))"); continue }
        foreach ($n in @($list.SubKeyNames | Where-Object { $_ } | Sort-Object)) {
            $hit = (-not $terms.Count -or (Test-TcpkTermMatch -Text $n -Terms $terms))
            $k = Read-TcpkRegKeyRaw -Key "$($pl.Key)\$n" -View $pl.View -ValueName @('', 'Path')
            if (-not $k.Ok) {
                # The program of an entry that was not read may be in the tree under any name.
                if ($hit -or $names.Count) { $open.Add("$(Format-TcpkRegKeyView -Key "$($pl.Key)\$n" -View $pl.View) ($($k.Error))") }
                continue
            }
            $def = @($k.Values | Where-Object { $_.Name -eq '' })[0]
            if (-not $def -or -not "$($def.Value)".Trim()) { continue }
            $add = @($k.Values | Where-Object { $_.Name -ieq 'Path' })[0]
            $who = 'none-found'
            if (-not $pl.Machine) { $who = 'current-user' }
            $r = Resolve-TcpkLoadPointCommand -Command "$($def.Value)" -Kind $def.Kind -Identity $who
            $in = ''
            if ($r.Status -eq 'resolved') { $in = ConvertTo-TcpkTreePath -Path $r.Path -Names $names }
            if (-not $hit -and -not $in) { continue }
            if (-not $seen.Add("$($pl.Machine)|$n|$($def.Value)|$($add.Value)")) { continue }

            $tok = @("target=$(ConvertTo-TcpkEvidenceText "$($def.Value)")")
            $sev = 'INFO'
            $note = ''
            $facts = $null
            $gaps = New-Object 'System.Collections.Generic.List[string]'
            if ($r.Status -eq 'resolved') { $facts = Get-TcpkStartedFileFacts -Path $r.Path -What "App Paths $n" -Open $gaps }
            else { $gaps.Add("App Paths ${n}: '$($def.Value)' ($($r.Status), not opened)") }
            if ($facts) {
                $sev = 'HIGH'
                $note = ' (target writable by non-admin)'
                if ($facts.State -eq 'missing') { $note = ' (target missing, can be created by non-admin)' }
                $tok += $facts.Tokens
            } elseif ($gaps.Count) {
                $tok += 'permissions=not-evaluated'
                # Without a tie to the target the record is INFO whatever the permissions are.
                if ($in) { foreach ($g in $gaps) { $open.Add($g) } }
            }
            $img = "$($def.Value)"
            if ($in) { $img = '"' + $in + '"' }
            $shown = "Microsoft.PowerShell.Core\Registry::$($pl.Shown)\$n"
            $sa = Resolve-TcpkHostStateBasis -ImagePath $img -TargetRoot $root -ActionableSeverity $sev -Subject $shown -MatchDetail "App Paths entry '$n' matched target term"
            $more = @{}
            if ($facts) {
                $more.Description = "The App Paths entry $n names $($r.Path). $($facts.Text) Whoever starts $n by name runs that file.$($facts.Stock)"
                $more.Fix = 'Install the program in a directory only administrators can write, and remove the entry when the program is removed.'
            }
            New-TcpkFinding @more -Module 'os' -RuleId 'app-paths.entry' `
                -Severity $sa.Severity -Confidence 'Confirmed' `
                -Title "App Paths: $n -> $($def.Value)$note" `
                -File $shown -Evidence ($tok -join '; ') `
                -AttributionBasis $sa.Basis -Subject $sa.Subject `
                -Cwe @('CWE-426','CWE-427')

            # The image is read below, so a program behind a link to a share, named above, stays out.
            if ($in -and $pl.Machine -and $add -and "$($add.Value)".Trim() -and -not (Get-TcpkServiceDllRemoteLink -Path $in)) {
                $progs.Add([pscustomobject]@{ Name = $n; Path = $in; Text = "$($add.Value)"; Literal = ($add.Kind -ne 'ExpandString') })
            }
        }
    }

    # ---- the Path value -------------------------------------------------------------
    # LOADER FACT (documented for App Paths): the shell adds the directories to the PATH of the process. The
    # loader takes PATH last, so only a name that is found nowhere earlier gets there.
    $todo = New-Object 'System.Collections.Generic.List[object]'
    foreach ($g in $progs) {
        $bits = '64'
        $pe = Read-TcpkPe -Path $g.Path
        if ($pe -and -not $pe.IsPE32Plus) { $bits = '32' }
        $app = ConvertTo-TcpkLoaderKey (Get-TcpkWinPathDir $g.Path)
        $dirs = @(Get-TcpkSearchPathDirs -Text $g.Text -Identity 'none-found' -Bitness $bits -Literal:$g.Literal)
        # Most entries name the directory of the program only. Nothing has to be parsed for those.
        if (-not @($dirs | Where-Object { $_.Status -ne 'local' -or (ConvertTo-TcpkLoaderKey $_.Dir) -ne $app }).Count) { continue }
        $todo.Add([pscustomobject]@{ Entry = $g; Dirs = (@(Get-TcpkSearchPathDirs -Text '%PATH%' -Bitness $bits) + $dirs) })
    }
    if ($todo.Count) {
        $byProg = Get-TcpkProgramSearchNames -Root $root -Programs @($todo | ForEach-Object { $_.Entry.Path }) -Open $open
        $done = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($t in $todo) {
            $g = $t.Entry
            $use = @($byProg[(ConvertTo-TcpkLoaderKey $g.Path)] | Where-Object { $_ -and -not $_.InSystem32 })
            if (-not $use.Count) { continue }
            $free = @($use | Where-Object { -not $_.NoPath })
            if ($free.Count) { $use = $free }
            foreach ($x in @($t.Dirs | Where-Object { $_.Status -ne 'local' -and -not $_.Machine })) { $open.Add("App Paths $($g.Name): directory '$($x.Raw)' ($($x.Status), not opened)") }
            $level = "$(Get-TcpkPeExecutionLevel -Path $g.Path)"
            $exe = Get-TcpkWinPathLeaf $g.Path
            foreach ($h in @(Find-TcpkSearchDirPlants -Names $use -Dirs $t.Dirs -AppDir (Get-TcpkWinPathDir $g.Path) -What "App Paths $($g.Name)" -Open $open)) {
                if (-not $done.Add("$($g.Path)|$($h.Dir)")) { continue }
                $cap = Get-TcpkPlantCaps -Program $g.Path -Names (@($h.Plant.ToArray()) + @($h.Swap.ToArray()))
                $fmt = Format-TcpkSearchDirPlant -Hit $h
                $why = @($h.Unsure.ToArray())
                if ($level -ieq 'requireAdministrator' -or $level -ieq 'highestAvailable') { $why += 'path-value-reaches-a-program-that-asks-for-an-administrator' }
                $sev = 'MEDIUM'
                if ($cap.Caps.Count) { $sev = 'LOW' }
                $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $g.Path + '"') -TargetRoot $root -MatchDetail "App Paths entry '$($g.Name)'" -ActionableSeverity $sev
                $ev = @($fmt.Tokens) + @('directory-from=app-paths', "entry=$(ConvertTo-TcpkEvidenceText $g.Name)") + @($cap.Tokens)
                if ($level) { $ev += "manifest-level=$level" }
                if ($why.Count) { $ev += "unverified=$($why -join ',')" }
                $conf = 'Confirmed'
                $obs = 'Measured'
                if ($why.Count -or $cap.Caps.Count) { $conf = 'Inferred'; $obs = 'Inferred' }
                $tail = ''
                if ($h.Stock) { $tail += ' Windows sets this permission in that place by default; what exposes the program is the choice of the directory.' }
                if ($why.Count) { $tail += " Not established: $($why -join ', '). Confirm with a load trace of the program started by name." }
                if ($cap.Caps.Count) { $tail += " Severity is LOW: $($cap.Caps -join ' ')" }
                New-TcpkFinding -Module 'os' -RuleId 'app-paths.path-plant' -Severity $b.Severity -Confidence $conf `
                    -Title "App Paths adds a directory a standard user can plant a DLL in to the PATH of $exe" `
                    -File $g.Path -Evidence (@($ev) -join '; ') -Cwe @('CWE-427', 'CWE-426') `
                    -Description "The App Paths entry $($g.Name) has $($h.Dir) in its Path value, and the shell adds that to the PATH of $exe when the program is started by name. The program imports DLLs that Windows finds neither beside it nor in the system directories nor in the machine PATH. $($fmt.Text) The DLL runs as whoever starts the program.$tail" `
                    -Fix 'Take the directory out of the Path value, or let only administrators write to it. Ship the DLLs beside the program. Link with /DEPENDENTLOADFLAG:0x800 when a DLL belongs in System32.' `
                    -AttributionBasis $b.Basis -Subject "$($g.Path)|$($h.Dir)" -Dimension 'app-paths-path' -ObsValue 'plantable' -Basis $obs
            }
        }
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkAppPaths'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'app-paths.not-evaluated' `
            -Title 'App Paths: not everything could be evaluated' -File $root `
            -Description 'These entries, directories or permissions were not read, so nothing is known about what is behind them. That is not a clean result. Nothing on a share is opened.' `
            -Subject "$root" -Dimension 'app-paths-coverage'
    }
}
