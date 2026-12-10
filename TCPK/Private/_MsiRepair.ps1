#requires -Version 5.1
# The findings of Test-TcpkMsiRepairSurface for one installed product. The tables come from _Msi.ps1, the
# paths on this host from _MsiInstalled.ps1, and permissions are judged by _PlantFacts.ps1 and _AceMasks.ps1.
#
# INSTALLER FACTS the grades rest on (documented): a repair or removal runs InstallExecuteSequence of the
# cached package again; an action without a condition runs in each of them; a deferred action that does not
# impersonate runs in the system context when the product is installed for the machine. A repair with the
# default mode keeps a file whose version is not lower than the one in the package, so a replaced file can
# survive it; a missing file is written again, unless something with a higher version is there by then.

# How one started file is graded for one action. Returns { Weak; Why }: Weak when the action does not run in
# an ordinary repair, Why = what is not established about the file or the run.
function Get-TcpkMsiStartGrade {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Runs, [bool]$Sure, [AllowEmptyCollection()][string[]]$Changes = @())
    $why = New-Object 'System.Collections.Generic.List[string]'
    if (-not $Sure) { $why.Add('path-follows-from-the-package-tables') }
    if (-not $Action.InSequence) { $why.Add('action-is-started-by-another-action') } elseif ($Action.Condition) { $why.Add('condition-holds') }
    if ($Action.Phase -eq 'rollback') { $why.Add('runs-only-when-the-installer-rolls-back') }
    foreach ($c in @($Changes)) { if ($c) { $why.Add($c) } }
    [pscustomobject]@{ Weak = ($Runs.Repair -eq 'F' -or $Action.Phase -eq 'rollback'); Why = $why.ToArray() }
}

# 'repair,removal' for evidence; '?' marks a condition that depends on something not known here.
function Format-TcpkMsiRuns {
    param([Parameter(Mandatory)]$Runs)
    $x = @()
    if ($Runs.Repair -ne 'F') { $x += $(if ($Runs.Repair -eq 'U') { 'repair?' } else { 'repair' }) }
    if ($Runs.Remove -ne 'F') { $x += $(if ($Runs.Remove -eq 'U') { 'removal?' } else { 'removal' }) }
    return ($x -join ',')
}

# The cached package of a product: { State = 'file'|'missing'|...; Path }. Anything but the two means that it
# was not looked at.
function Get-TcpkMsiCachedPackage {
    param([Parameter(Mandatory)]$Product)
    if (-not $Product.LocalPackage) { return [pscustomobject]@{ State = 'not-recorded'; Path = '' } }
    $f = Resolve-TcpkServiceDllPath -Raw $Product.LocalPackage -Kind 'ExpandString'
    if ($f.Status -ne 'local') { return [pscustomobject]@{ State = "$($f.Status)"; Path = "$($Product.LocalPackage)" } }
    if (Get-TcpkServiceDllRemoteLink -Path $f.Path) { return [pscustomobject]@{ State = 'network'; Path = $f.Path } }
    return [pscustomobject]@{ State = (Get-TcpkServiceDllFileState -Path $f.Path); Path = $f.Path }
}

# The finding for a product whose cached package is gone.
function Get-TcpkMsiSourceFinding {
    param([Parameter(Mandatory)]$Product, [Parameter(Mandatory)]$Tie, [Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $src = Get-TcpkMsiSources -Product $Product
    foreach ($u in $src.Unread) { $Open.Add("$u") }
    if (-not $src.PackageName) { $Open.Add("${Label}: the cached package is missing and the name of the original one was not read"); return }
    $why = 'installer-takes-a-changed-package'
    foreach ($d in $src.Dirs) {
        $f = Resolve-TcpkServiceDllPath -Raw ($d.TrimEnd('\', '/') + '\' + $src.PackageName) -Kind 'ExpandString'
        if ($f.Status -ne 'local') { $Open.Add("${Label}: source $d ($($f.Status), not opened)"); $why = 'installer-takes-a-changed-package,an-earlier-source-was-not-looked-at'; continue }
        $had = $Open.Count
        $x = Get-TcpkStartedFileFacts -Path $f.Path -What "package source of $Label" -Open $Open
        if (-not $x) {
            # The sources are tried in this order (documented), so a protected package ends the search.
            if ($Open.Count -gt $had) { $why = 'installer-takes-a-changed-package,an-earlier-source-was-not-looked-at' }
            elseif (Test-TcpkLoadPointFile $f.Path) { Write-Verbose "$Label : the source $($f.Path) holds the package and is protected"; return }
            continue
        }
        $sev = 'HIGH'
        if ($x.Stock) { $sev = 'MEDIUM' }
        $b = Resolve-TcpkHostStateBasis -ImagePath $Tie.Path -TargetRoot $Tie.Root -ActionableSeverity $sev -MatchDetail "installed product '$Label'"
        $tieText = 'name'
        if ($Tie.By) { $tieText = $Tie.By }
        $ev = @("product=$(ConvertTo-TcpkEvidenceText $Label)", "product-code=$($Product.Code)", "cached-package=$(ConvertTo-TcpkEvidenceText $Product.LocalPackage)", 'cached-package-state=missing', "source=$(ConvertTo-TcpkEvidenceText $d)") +
            @($x.Tokens) + @("plant-dir=$(ConvertTo-TcpkEvidenceText $x.Dir)", "loader=msi-service:$(($Label -replace '[,;|=:]', '_').Trim()):LocalSystem", 'loader-class=system', "target-tie=$tieText", "unverified=$why")
        New-TcpkFinding -Module 'os' -RuleId 'msi.repair-source-writable' -Severity $b.Severity -Confidence 'Inferred' `
            -Title "Installer package is gone from the cache and a standard user can supply it: $Label" -File $f.Path -Evidence ($ev -join '; ') -Cwe @('CWE-732', 'CWE-494') `
            -Description "Windows Installer keeps a copy of the package of $Label as $($Product.LocalPackage). That file does not exist, so a repair, change or removal has to take the package from a source the installer remembers: $($f.Path). $($x.Text)$($x.Stock) The actions of the package run as SYSTEM. Not verified: that the installer accepts a package that was changed, which it compares by its package code." `
            -Fix 'Put the original package back into the installer cache by installing the same version again from a trusted copy, and remove write access for standard users from the source directory.' `
            -AttributionBasis $b.Basis -Subject "$($Product.Code)|source" -Dimension 'msi-repair-source' -ObsValue $x.State -Basis 'Inferred'
        return
    }
}

# Everything for one product.
#   -Tie    Resolve-TcpkUninstallTie, By is '' when only the name or the publisher matched
#   -Root   audited directory; -Scope is the path the audit was given, a directory or a file
#   -Open   takes what was not read, one line each
function Get-TcpkMsiRepairFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Product, [Parameter(Mandatory)]$Tie, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Scope,
        [Parameter(Mandatory)][AllowEmptyCollection()]$Open
    )
    $label = $Product.DisplayName
    if (-not $label) { $label = $Product.Code }
    $cache = Get-TcpkMsiCachedPackage -Product $Product
    if ($cache.State -eq 'missing') { Get-TcpkMsiSourceFinding -Product $Product -Tie $Tie -Label $label -Open $Open; return }
    if ($cache.State -ne 'file') { $Open.Add("${label}: cached package $($cache.Path) ($($cache.State))"); return }
    $pkg = Get-TcpkMsiPackage -Path $cache.Path
    if (-not $pkg.Ok) { $Open.Add("${label}: cached package $($cache.Path) ($($pkg.Error))"); return }
    $acts = @(Get-TcpkMsiSystemActions -Package $pkg)
    if (-not $acts.Count) { return }

    # What is open about a product that turns out not to be the target is not a gap of this audit.
    $mine = New-Object 'System.Collections.Generic.List[string]'
    if ($pkg.Capped) { $mine.Add("${label}: tables longer than $($script:TcpkMsiMaxRows) rows") }
    $ctx = New-TcpkMsiContext -Product $Product -Package $pkg -Open $mine
    $tie = $Tie
    if (-not $tie.By) {
        $c = Find-TcpkMsiComponentInTree -Ctx $ctx -Root $Root
        if ($c.Path) { $tie = [pscustomobject]@{ By = 'component'; Path = ('"' + $c.Path + '"'); Root = $Root } }
        elseif ($c.Rest) { $Open.Add("${label}: whether it is installed in the audited directory ($($c.Rest) of its components were not asked for)") }
    }
    $tieText = 'name'
    if ($tie.By) { $tieText = $tie.By }
    $changes = @(Get-TcpkMsiProductChanges -Product $Product)
    $prompt = Get-TcpkMsiRepairPrompt -Code $Product.Code
    if ($prompt -eq 'not-read') { $mine.Add("$($script:TcpkMsiPolicyKey)\SecureRepairPolicy") }
    $basis = { param([string]$Severity) Resolve-TcpkHostStateBasis -ImagePath $tie.Path -TargetRoot $tie.Root -ActionableSeverity $Severity -MatchDetail "installed product '$label'" }
    $head = @("product=$(ConvertTo-TcpkEvidenceText $label)", "product-code=$($Product.Code)")
    $tail = @("target-tie=$tieText")
    if ($prompt -eq 'off') { $tail += 'repair-prompt=off' } else { $tail += 'repair-started-by-a-standard-user=not-measured' }
    $when = {
        param($Runs)
        $t = 'the product is repaired, changed or removed'
        if ($Runs.Repair -eq 'F') { $t = 'the product is removed' } elseif ($Runs.Remove -eq 'F') { $t = 'the product is repaired or changed' }
        $t
    }
    $starter = 'Who can start a repair on this host was not measured: Windows with the updates since September 2024 asks for the credentials of an administrator first.'
    if ($prompt -eq 'off') { $starter = 'An administrator took the credential prompt away for repairs of this product (SecureRepairPolicy), so any user can start one.' }

    # ---- the files the actions start --------------------------------------------------------
    $live = New-Object 'System.Collections.Generic.List[object]'
    $files = [ordered]@{}
    foreach ($a in $acts) {
        $runs = Get-TcpkMsiActionRuns -Action $a
        if ($runs.Repair -eq 'F' -and $runs.Remove -eq 'F') { Write-Verbose "$label : action $($a.Name) runs in the first installation only: $($a.Condition)"; continue }
        $started = @(Get-TcpkMsiStartedFiles -Ctx $ctx -Action $a)
        $live.Add([pscustomobject]@{ Action = $a; Runs = $runs; Started = $started })
        foreach ($f in $started) {
            if ($f.Status -eq 'open') { $mine.Add("${label}: file started by action $($a.Name) ($("$($f.Path) $($f.Why)".Trim()))"); continue }
            if ($f.Status -eq 'absent') { Write-Verbose "$label : action $($a.Name) starts a file the product did not install"; continue }
            $k = "$($f.Path)".ToLowerInvariant()
            if (-not $files.Contains($k)) { $files[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $g = Get-TcpkMsiStartGrade -Action $a -Runs $runs -Sure $f.Sure -Changes $changes
            $files[$k].Add([pscustomobject]@{ Action = $a; Runs = $runs; File = $f; Weak = $g.Weak; Why = $g.Why })
        }
    }
    $n = 0
    foreach ($k in @($files.Keys)) {
        if (Test-TcpkCheckBudgetExpired) { $mine.Add("${label}: $($files.Count - $n) files its actions start (time budget of the check used up)"); break }
        $n++
        # The strongest action decides: one that runs in a repair, then the one with the least open.
        $all = @($files[$k].ToArray() | Sort-Object -Property @{ Expression = { [int]$_.Weak } }, @{ Expression = { @($_.Why).Count } }, @{ Expression = { $_.Action.Name } })
        $top = $all[0]
        $p = $top.File.Path
        $why = @($top.Why)
        $sev = 'HIGH'
        if ($top.Weak) { $sev = 'MEDIUM' }
        $leaf = Get-TcpkWinPathLeaf $p
        $state = ''
        $tok = @()
        $text = ''
        $dir = ''
        $covered = $false
        if ($top.File.Status -eq 'user') {
            $state = 'user-folder'
            $dir = $top.File.Why
            $why = @('whose-folder-the-installer-takes') + $why
            $tok = @('item=file', "file=$(ConvertTo-TcpkEvidenceText ($p -replace '[<>]', ''))", "folder=$($top.File.Why)")
            $text = "The file is below $($top.File.Why), a folder of the user whose session the installer serves, and that user can change everything in it."
            $title = "Installer runs a file from a folder of the user as SYSTEM: $leaf"
        } else {
            if (Get-TcpkServiceDllRemoteLink -Path $p) { $mine.Add("$p (a link to a share, not opened)"); continue }
            $x = Get-TcpkStartedFileFacts -Path $p -What "installer action $($top.Action.Name)" -Open $mine
            if ($x) {
                $state = $x.State; $tok = @($x.Tokens); $dir = $x.Dir
                $text = "$($x.Text)$($x.Stock)"
                $title = "Installer runs a file as SYSTEM that a standard user can replace: $leaf"
                if ($state -eq 'missing') {
                    $title = "Installer runs a missing file as SYSTEM that a standard user can create: $leaf"
                    $why += 'a-repair-does-not-write-the-file-again-first'
                }
            } elseif (@($all | Where-Object { $_.File.Role -eq 'program' }).Count) {
                $r = Get-TcpkStartedFileRisk -Path $p -Program
                if ($r.State -ne 'folder-accepts-files') { continue }
                $who = (@($r.Grants | Select-Object -Unique) -join ', ')
                $state = $r.State; $dir = $r.Dir; $sev = 'MEDIUM'
                if ($top.Weak) { $sev = 'LOW' }
                $why += 'the-program-loads-a-dll-by-name'
                $tok = @('item=dir', 'file=protected', "writable-by=$(ConvertTo-TcpkEvidenceText $who)")
                $text = "The file itself is protected, but a standard user can add files beside it, where Windows looks first for a DLL the program loads by name: $who."
                $title = "Installer runs a program as SYSTEM from a directory that takes files of a standard user: $leaf"
            } else { continue }
            $covered = ($state -ne 'missing' -and (Test-TcpkPathUnderTarget -Value ('"' + $p + '"') -InstallDir $Scope))
        }
        $conf = 'Confirmed'
        $obs = 'Measured'
        if ($why.Count) { $conf = 'Inferred'; $obs = 'Inferred' }
        # install-dir.user-writable has the permission of everything that exists in the tree.
        if ($covered) { $sev = 'INFO' }
        $b = & $basis $sev
        $ev = $head + @((Format-TcpkMsiAction -Action $top.Action), "runs-in=$(Format-TcpkMsiRuns $top.Runs)", "role=$($top.File.Role)", "path=$(ConvertTo-TcpkEvidenceText ($p -replace '[<>]', ''))") + $tok + @("plant-dir=$(ConvertTo-TcpkEvidenceText $dir)") + $tail
        $others = @($all | Select-Object -Skip 1 | ForEach-Object { $_.Action.Name -replace '[,;|=:]', '_' } | Select-Object -Unique)
        if ($others.Count) { $ev += "also-started-by=$(@($others | Select-Object -First 8) -join ',')" }
        if ($why.Count) { $ev += "unverified=$(@($why | Select-Object -Unique) -join ',')" }
        if ($covered) { $ev += 'permission-reported-by=install-dir.user-writable' }
        elseif ($conf -eq 'Confirmed' -and $b.Established) { $ev += 'boundary=true' }
        $more = ''
        if ($why.Count) { $more = " Not established: $(@($why | Select-Object -Unique) -join ', ')." }
        if ($covered) { $more = "$more The permission itself is reported by install-dir.user-writable; this record says who runs the file." }
        $file = $p
        if ($state -eq 'user-folder') { $file = $cache.Path }
        New-TcpkFinding -Module 'os' -RuleId 'msi.repair-elevated-writable-binary' -Severity $b.Severity -Confidence $conf `
            -Title $title -File $file -Evidence ($ev -join '; ') -Cwe @('CWE-732', 'CWE-269') `
            -Description "The custom action '$($top.Action.Name)' of $label runs in the system context when $(& $when $top.Runs), and it starts or loads $($p -replace '[<>]', ''). $text What is in the file then runs as SYSTEM. $starter$more" `
            -Fix 'Keep every file a system action starts in a directory only administrators can write, such as the install directory below Program Files, or in the Binary table. Do not run anything from a temporary folder of the user. Give the action a condition when it is needed in the first installation only, and drop the NoImpersonate bit when the rights of the user are enough.' `
            -AttributionBasis $b.Basis -Subject "$($Product.Code)|$($p.ToLowerInvariant())" -Dimension 'msi-action-file' -ObsValue $state -Basis $obs
    }

    # ---- the directory a program starts in --------------------------------------------------
    # LOADER FACT (documented): the current directory is searched after the system directories. Source of
    # a type 34 action is the working directory.
    $done = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($l in $live) {
        if (Test-TcpkCheckBudgetExpired) { $mine.Add("${label}: working directories of its actions (time budget of the check used up)"); break }
        $a = $l.Action
        if ($a.Kind -ne 'exe' -or $a.From -ne 'directory' -or -not $a.Source) { continue }
        $img = @($l.Started | Where-Object { $_.Role -eq 'program' -and $_.Status -eq 'local' }) | Select-Object -First 1
        if (-not $img) { continue }
        $w = Get-TcpkMsiDirectoryPath -Ctx $ctx -Key $a.Source
        $user = ''
        $dir = ''
        if ($w.Path -match '^<user:(\w+)>') { $user = $matches[1]; $dir = $w.Path } else {
            if ($w.Path.IndexOf('<') -ge 0) { $mine.Add("${label}: working directory of action $($a.Name) ($($a.Source) is not in the package)"); continue }
            $sd = Resolve-TcpkTaskStartDir -Raw $w.Path
            if ($sd.Status -ne 'local') { $mine.Add("${label}: working directory of action $($a.Name) ($($w.Path) $($sd.Status), not opened)"); continue }
            $dir = $sd.Dir
            # The imports are read only for a directory that takes files.
            $g = Get-TcpkPlantGrants -Path ($dir.TrimEnd('\') + '\tcpk-plant-probe.dll')
            if (-not $g.Ok) { $mine.Add("permissions of $dir (working directory of action $($a.Name))"); continue }
            if (-not @($g.Grants | Where-Object { $_ }).Count) { continue }
        }
        if (-not $done.Add("$($img.Path)|$dir")) { continue }
        # A program behind a link to a share is named above and not opened.
        if ((Get-TcpkServiceDllRemoteLink -Path $img.Path) -or -not (Test-TcpkLoadPointFile $img.Path)) { continue }
        $at = $Root
        if (-not (Test-TcpkPathUnderTarget -Value ('"' + $img.Path + '"') -InstallDir $Root)) { $at = Get-TcpkWinPathDir $img.Path }
        if (Test-TcpkLoadPointRootTooBroad -Root $at) { $mine.Add("${label}: imports of $($img.Path) (it is in a system-wide directory)"); continue }
        $safeOff = [bool](Get-TcpkCwdSearchPolicy).SafeModeOff
        $names = @((Get-TcpkProgramSearchNames -Root $at -Programs @($img.Path) -SafeModeOff:$safeOff -Open $mine)[(ConvertTo-TcpkLoaderKey $img.Path)] | Where-Object { $_ })
        $free = @($names | Where-Object { -not $_.NoCwd })
        if ($free.Count) { $names = $free }
        if (-not $names.Count) { continue }
        if ($user) {
            $tok = @("names=$(@($names | Select-Object -First 12 | ForEach-Object { $_.Name }) -join ',')", "search-dir=$($dir -replace '[<>]', '')", "folder=$user")
            $text = "That is below $user, a folder of the user whose session the installer serves, and that user can create $(@($names | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ') there."
        } else {
            $h = @(Find-TcpkSearchDirPlants -Names $names -Dirs @([pscustomobject]@{ Raw = $dir; Dir = $dir; Status = 'local'; Machine = $false; Unsure = '' }) -AppDir (Get-TcpkWinPathDir $img.Path) -What "installer action $($a.Name)" -Open $mine) | Select-Object -First 1
            if (-not $h) { continue }
            $fmt = Format-TcpkSearchDirPlant -Hit $h
            $tok = @($fmt.Tokens)
            $text = $fmt.Text
            if ($h.Stock) { $text = "$text Windows sets this permission in that place by default; what exposes the program is the choice of the directory." }
            $names = @($h.Plant.ToArray()) + @($h.Swap.ToArray())
        }
        $cap = Get-TcpkPlantCaps -Program $img.Path -Names $names -Cwd
        foreach ($x in $cap.NotRead) { $mine.Add("registry value $x") }
        $g = Get-TcpkMsiStartGrade -Action $a -Runs $l.Runs -Sure ($w.Sure -and $img.Sure) -Changes $changes
        $why = @('current-directory-step-for-this-import') + @($g.Why)
        if ($user) { $why += 'whose-folder-the-installer-takes' }
        $sev = 'HIGH'
        if ($g.Weak) { $sev = 'MEDIUM' }
        if ($cap.Caps.Count) { $sev = 'LOW' }
        $b = & $basis $sev
        $ev = $head + @((Format-TcpkMsiAction -Action $a), "runs-in=$(Format-TcpkMsiRuns $l.Runs)", "path=$(ConvertTo-TcpkEvidenceText $img.Path)") + $tok + @($cap.Tokens) + $tail + @("unverified=$($why -join ',')")
        $more = " Not established: $($why -join ', ')."
        if ($cap.Caps.Count) { $more = "$more Severity is LOW: $($cap.Caps -join ' ')" }
        $leaf = Get-TcpkWinPathLeaf $img.Path
        New-TcpkFinding -Module 'os' -RuleId 'msi.repair-workdir-plant' -Severity $b.Severity -Confidence 'Inferred' `
            -Title "Installer starts a program as SYSTEM in a directory a standard user can plant a DLL in: $leaf" -File $img.Path -Evidence ($ev -join '; ') -Cwe @('CWE-427', 'CWE-426') `
            -Description "The custom action '$($a.Name)' of $label starts $leaf in the system context, with $($dir -replace '[<>]', '') as its current directory, when $(& $when $l.Runs). The program imports DLLs that Windows finds nowhere before the current directory. $text $starter$more" `
            -Fix 'Use the install directory as the working directory of the action, and ship the DLLs beside the program.' `
            -AttributionBasis $b.Basis -Subject "$($Product.Code)|$($img.Path.ToLowerInvariant())|$($dir.ToLowerInvariant())" -Dimension 'msi-action-workdir' -ObsValue 'plantable' -Basis 'Inferred'
    }

    # ---- properties of the user -------------------------------------------------------------
    $pass = Get-TcpkMsiPassable -Package $pkg
    if ($pass.Unread) { $mine.Add($pass.Unread) }
    $notSure = @()
    if ($changes.Count) { $notSure = @("unverified=$($changes -join ',')") }
    foreach ($l in $live) {
        # A standard user starts a repair, not a removal.
        if ($l.Runs.Repair -eq 'F') { continue }
        $f = Get-TcpkMsiPropertyFinding -Package $pkg -Action $l.Action -Passable $pass
        if (-not $f) { continue }
        $b = & $basis $f.Severity
        New-TcpkFinding -Module 'os' -RuleId 'msi.repair-action-property' -Severity $b.Severity -Confidence 'Inferred' `
            -Title "Repair of the installed product runs a SYSTEM action with a property a standard user can set: $($l.Action.Name)" -File $cache.Path `
            -Evidence (($head + @($f.Evidence, "runs-in=$(Format-TcpkMsiRuns $l.Runs)") + $tail + $notSure) -join '; ') -Cwe $f.Cwe `
            -Description "$($f.Text) The product is installed for the machine, so its repair is an elevated run. $starter No repair was started." -Fix $f.Fix `
            -AttributionBasis $b.Basis -Subject "$($Product.Code)|$($l.Action.Name)" -Dimension 'msi-repair-property' -ObsValue $f.Use -Basis 'Inferred'
    }

    # ---- DLLs the action DLLs import --------------------------------------------------------
    foreach ($h in @(Get-TcpkMsiActionDllPlants -Package $pkg -Actions @($live | ForEach-Object { $_.Action }) -Open $mine)) {
        $f = Format-TcpkMsiDllPlant -Plant $h
        $b = & $basis 'HIGH'
        New-TcpkFinding -Module 'os' -RuleId 'msi.custom-action-dll-phantom' -Severity $b.Severity -Confidence 'Inferred' `
            -Title "Installer action DLL of the installed product imports a name a standard user can supply from PATH: $($h.Binary)" -File $cache.Path `
            -Evidence (($head + @($f.Evidence) + $tail) -join '; ') -Cwe @('CWE-427') -Description $f.Text -Fix $f.Fix `
            -AttributionBasis $b.Basis -Subject "$($cache.Path)|$($h.Binary)|$($h.Dir)" -Dimension 'msi-action-dll-search' -ObsValue 'plantable' -Basis 'Inferred'
    }

    foreach ($m in $mine) { if ($tie.By) { $Open.Add($m) } else { Write-Verbose "not evaluated, product tied by name only: $m" } }
}
