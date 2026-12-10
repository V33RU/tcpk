function Test-TcpkPythonLoadPath {
<#
.SYNOPSIS
    Directories in the module search path of a Python runtime of the target that a standard user
    can add files to or create, outside the audited directory.

.DESCRIPTION
    A Python process imports modules (.py files, and .pyd files, which are DLLs) from the
    directories of its search path, first hit wins. A module a standard user puts in a directory
    in front of the standard library replaces it (encodings is imported at every start), and with
    site imported a sitecustomize.py in any path directory runs at start.

    Examined: every python3XY.dll (and python27.dll) under -Path, and
      * its ._pth file (pythonXY._pth beside the DLL, or <program>._pth beside a program that loads
        it), which replaces the whole path: each entry is judged
      * without a ._pth, PYTHONPATH and PYTHONHOME in the Environment value of a service that loads
        the runtime, and in the launcher scripts (.bat, .cmd, .ps1) of the target
      * PYTHONPATH and PYTHONHOME of the machine environment (host state, INFO)
    A directory inside -Path that exists is left to the install directory checks, which judge every
    folder of the tree. Nothing is run.

    Rules:
      dllsearch.python-path-plantable     A path directory a standard user can add files to, or
                                          create (a zip entry: replace or create).
      dllsearch.python-path-ambient       INFO: the machine environment sets PYTHONPATH or
                                          PYTHONHOME to such a directory. Host state.
      dllsearch.python-path-not-evaluated INFO, Skipped: what was not read or not judged.

    SEVERITY follows who loads the runtime (Get-TcpkImporterLoaderContext; for a launcher, the
    services and tasks that start it): HIGH for a service, a privileged task, an elevation manifest
    or a COM registration, HIGH as a lead while those were not all read, MEDIUM when the lookup was
    complete and found none (the grant is to a group of ordinary users), INFO when that grant is the
    one Windows sets in the place and nothing privileged loads the runtime.

    CONFIDENCE: Confirmed only for a ._pth entry when the programs that load the runtime import no
    function that sets the path themselves, and either the file imports site or the entry comes
    before the standard library. A directory from the environment is a lead (Inferred): whether the
    process honours the environment (-E, -I, an embedding program's configuration) is not measured.
    The registry PythonPath of the scanning host is not read.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkPythonLoadPath -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $rootKey = ConvertTo-TcpkLoaderKey $root
    $open = New-Object 'System.Collections.Generic.List[string]'
    $report = {
        if (-not $open.Count) { return }
        $u = @($open | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.python-path-not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "Python path check: $($u.Count) item(s) not read or not judged" -File $root `
            -Evidence "count=$($u.Count); $(ConvertTo-TcpkEvidenceText (@($u | Select-Object -First 5) -join '; '))" `
            -Subject $root -Dimension 'python-path-not-evaluated' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These files, environments or permissions could not be read, or name a place that is not judged (a share, a relative path). This is not a clean result.' `
            -Fix 'Run the scan elevated, and look at a directory on a share or relative to the working directory where it is.'
    }

    # ---- runtimes ----------------------------------------------------------------------------------
    $rts = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        $v = ConvertTo-TcpkPythonVersion "$($pe.Name)"
        if (-not $v) { continue }
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while looking for Python runtimes'); break }
        if ($rts.Count -ge $script:TcpkPythonRuntimeCap) { $open.Add("Python runtimes: the first $($script:TcpkPythonRuntimeCap) were judged"); break }
        $rts.Add([pscustomobject]@{ Dll = "$($pe.FullName)"; Version = $v })
    }
    if (-not $rts.Count) { & $report; return }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkPythonLoadPath: permissions, starts and environments are read on Windows only; nothing was judged'
        return
    }

    $hits = [ordered]@{}
    # Inside the tree and present: the install directory checks judge every folder there. A link to a
    # share is looked for before the existence test, which would follow it; $judge refuses it.
    $skip = {
        param([string]$P)
        $k = ConvertTo-TcpkLoaderKey $P
        if (-not ($k -and ($k -eq $rootKey -or $k.StartsWith("$rootKey\", [System.StringComparison]::Ordinal)))) { return $false }
        if (Get-TcpkServiceDllRemoteLink -Path $P) { return $false }
        return (Test-Path -LiteralPath $P)
    }
    # What a standard user can do at one path entry: $null, or the risk with State add, create or
    # replace. Shares and places that are not judged go to $open.
    $judge = {
        param([string]$Full, [string]$What)
        $loc = Get-TcpkPathLocality -Path $Full
        if ($loc.IsNetwork) { $open.Add("$What is $Full, on a share ($($loc.Class)): not opened"); return $null }
        if ("$($loc.Class)" -ne 'local') { $open.Add("$What is '$Full' ($($loc.Class)): not judged"); return $null }
        if ($Full -like '*.zip') {
            $f = Get-TcpkStartedFileFacts -Path $Full -What $What -Open $open
            if (-not $f) { return $null }
            $st = 'replace'
            if ("$($f.State)" -eq 'missing') { $st = 'create' }
            $anchor = "$($f.Dir)"
            foreach ($t in @($f.Tokens)) { if ("$t".StartsWith('creatable-under=')) { $anchor = "$t".Substring(16) } }
            return [pscustomobject]@{ State = $st; Item = 'file'; Anchor = $anchor; Who = "$($f.Who)"; Stock = "$($f.Stock)" }
        }
        $r = Get-TcpkPythonDirPlantRisk -Dir $Full -Open $open
        if (@('add', 'create') -notcontains $r.State) { return $null }
        return [pscustomobject]@{ State = $r.State; Item = 'dir'; Anchor = $r.Anchor; Who = (@($r.Grants | Select-Object -Unique) -join ', '); Stock = $r.Stock }
    }
    $keep = {
        param($Rec)
        $k = "$($Rec.Source)|$(ConvertTo-TcpkLoaderKey $Rec.Full)|$($Rec.Loader.Token)"
        if (-not $hits.Contains($k)) { $hits[$k] = $Rec }
    }
    $svcEnv = @{}
    $noPth = New-Object 'System.Collections.Generic.List[object]'

    foreach ($rt in $rts) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up before every Python runtime was judged'); break }
        $pi = Get-TcpkImporterProcessImages -ImporterPath $rt.Dll -Root $root
        $images = @(@($pi.Paths) | Where-Object { $_ })
        $ldr = Get-TcpkImporterLoaderContext -ImporterPath $rt.Dll -Root $root
        $leaf = Get-TcpkWinPathLeaf $rt.Dll
        $pth = ''
        if ($rt.Version -ge 306) { $pth = Get-TcpkPythonPthFile -Dll $rt.Dll -Images $images }
        if ($pth) {
            $doc = Read-TcpkPythonPth -Path $pth
            if (-not $doc.Ok) { $open.Add("$pth ($($doc.Error))"); continue }
            # A ._pth named after a program is read by that program's process only (CPython looks for
            # the DLL's first, then the running program's), so its loader and imports are that program's.
            $pthLdr = $ldr
            $dllPth = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($rt.Dll), [System.IO.Path]::GetFileNameWithoutExtension($rt.Dll) + '._pth')
            if (-not $pth.Equals($dllPth, [System.StringComparison]::OrdinalIgnoreCase)) {
                $own = @($images | Where-Object { [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($_), [System.IO.Path]::GetFileNameWithoutExtension($_) + '._pth').Equals($pth, [System.StringComparison]::OrdinalIgnoreCase) })
                if ($own.Count) {
                    $images = @($own)
                    $pthLdr = Get-TcpkImporterLoaderContext -ImporterPath $own[0] -Root $root
                }
            }
            $set = Get-TcpkPythonPathSetters -Images $images -DllLeaf $leaf
            foreach ($u in @($set.Unread)) { $open.Add("imports of $u, so whether it sets its own Python path") }
            # Programs that load the DLL and were not found can set their own path: then it is a lead.
            $sure = ([bool]$pi.Known -and $set.Read -and -not @($set.Setters).Count)
            $pthDir = [System.IO.Path]::GetDirectoryName($pth)
            foreach ($e in @($doc.Entries)) {
                if ($e.Index -ge $script:TcpkPythonPthLineCap) { $open.Add("$pth`: the first $($script:TcpkPythonPthLineCap) entries were judged"); break }
                $full = Join-TcpkJavaBase -Base $pthDir -Path $e.Text
                if (-not $full) { $open.Add("line $($e.Line) of $pth ('$($e.Text)') is not a path that was judged"); continue }
                # Inside the tree and present: the install directory checks judge every folder there.
                if (& $skip $full) { Write-Verbose "Test-TcpkPythonLoadPath: '$full' is in the audited tree"; continue }
                $risk = & $judge $full "entry '$($e.Text)' of $pth"
                if (-not $risk) { continue }
                $early = ($doc.StdlibIndex -ge 0 -and $e.Index -lt $doc.StdlibIndex)
                & $keep ([pscustomobject]@{
                    Source = 'pth'; Origin = "${pth}:$($e.Line)"; Entry = $e.Text; Full = $full; Risk = $risk; Loader = $pthLdr; Need = $null
                    Proven = ($sure -and ($doc.Site -or $early)); Site = $(if ($doc.Site) { 'imported' } else { 'not-imported' }); Early = $early
                    Setters = @($set.Setters); Runtime = $rt; Var = ''; ImagesKnown = [bool]$pi.Known
                })
            }
            continue
        }
        $noPth.Add($rt)

        # No ._pth: the Environment value of each service that loads the runtime.
        foreach ($c in @(@($ldr.Contexts) | Where-Object { $_ -and "$($_.Kind)" -eq 'service' -and "$($_.Name)" })) {
            if (-not $svcEnv.ContainsKey("$($c.Name)")) { $svcEnv["$($c.Name)"] = Get-TcpkLoaderEnvironment -ServiceName "$($c.Name)" }
            $le = $svcEnv["$($c.Name)"]
            if (-not $le.Ok) { $open.Add("environment of service $($c.Name)"); continue }
            $L = New-TcpkLoaderSummary -Contexts @($c) -HostToken "$($ldr.HostToken)"
            foreach ($nm in 'PYTHONPATH', 'PYTHONHOME') {
                $v = Get-TcpkLoaderEnvValue -LoaderEnv $le -Name $nm
                if (-not $v -or -not "$($v.Value)".Trim()) { continue }
                foreach ($d in @(Get-TcpkPythonEnvDirs -Name $nm -Value "$($v.Value)")) {
                    $x = Expand-TcpkLoaderEnvString -Value $d -Identity (ConvertTo-TcpkPythonEnvIdentity -Context $c) -LoaderEnv $le
                    if (-not $x.Complete) { $open.Add("$nm entry '$d' of service $($c.Name): $(@($x.Unresolved) -join ',') not known"); continue }
                    $full = "$($x.Value)".Trim().TrimEnd('\', '/')
                    if (& $skip $full) { continue }
                    $risk = & $judge $full "$nm entry of service $($c.Name)"
                    if (-not $risk) { continue }
                    & $keep ([pscustomobject]@{
                        Source = 'service-env'; Origin = "$($v.Origin)"; Entry = "$($v.Value)"; Full = $full; Risk = $risk; Loader = $L; Need = $null
                        Proven = $false; Site = 'unknown'; Early = ($nm -eq 'PYTHONPATH'); Setters = @(); Runtime = $rt; Var = $nm
                    })
                }
            }
        }
    }

    # ---- launcher scripts of the target, for runtimes without a ._pth -------------------------------
    if ($noPth.Count) {
        $as = @(Get-TcpkTreeLauncherEnv -Root $root -Names 'PYTHONPATH', 'PYTHONHOME' | Where-Object { $_ -and "$($_.Scope)" -eq 'process' })
        if ($as.Count) {
            $hc = Get-TcpkJavaHostCommands
            $tok = "services:$($hc.Services),tasks:$($hc.Tasks)"
            $cmds = @(Get-TcpkJavaTargetCommands -Root $root -HostCommands $hc)
            $n = 0
            foreach ($a in $as) {
                if (++$n -gt 64) { $open.Add("launcher assignments: the first 64 were judged"); break }
                if ($a.Computed) { $open.Add("$($a.Name) in $($a.File):$($a.Line) is computed at run time: not judged"); continue }
                $fk = ConvertTo-TcpkLoaderKey "$($a.File)"
                $ctx = @(foreach ($c in $cmds) { if ($c.PathKeys -and $c.PathKeys.Contains($fk)) { @($c.Contexts) } })
                $L = New-TcpkLoaderSummary -Contexts @($ctx | Where-Object { $_ }) -HostToken $tok
                $ident = 'current-user'
                if ($L.Privileged) { $ident = "$($L.Class)" }   # system, service-account or elevated
                foreach ($d in @(Get-TcpkPythonEnvDirs -Name "$($a.Name)" -Value "$($a.Resolved)")) {
                    if ($d.Contains("%$($a.Name)%")) { continue }   # the earlier value, judged where it is set
                    $x = Expand-TcpkLoaderEnvString -Value $d -Identity $ident
                    if (-not $x.Complete) { $open.Add("$($a.Name) entry '$d' in $($a.File):$($a.Line): $(@($x.Unresolved) -join ',') not known"); continue }
                    $full = "$($x.Value)".Trim().TrimEnd('\', '/')
                    if (& $skip $full) { continue }
                    $risk = & $judge $full "$($a.Name) entry in $($a.File):$($a.Line)"
                    if (-not $risk) { continue }
                    & $keep ([pscustomobject]@{
                        Source = 'launcher'; Origin = "$($a.File):$($a.Line)"; Entry = "$($a.Value)"; Full = $full; Risk = $risk; Loader = $L; Need = @('services', 'tasks')
                        Proven = $false; Site = 'unknown'; Early = ("$($a.Name)" -ieq 'PYTHONPATH'); Setters = @(); Runtime = $noPth[0]; Var = "$($a.Name)"
                    })
                }
            }
        }
    }

    # ---- machine environment: every Python process without a ._pth reads it --------------------------
    if ($noPth.Count) {
        $m = Get-TcpkMachineEnvironment
        if (-not $m.Ok) { $open.Add("$($m.Key) ($($m.Error)): whether PYTHONPATH or PYTHONHOME is set for every process was not read") }
        foreach ($v in @($m.Vars | Where-Object { $_ -and @('PYTHONPATH', 'PYTHONHOME') -contains "$($_.Name)".ToUpperInvariant() -and "$($_.Value)".Trim() })) {
            foreach ($d in @(Get-TcpkPythonEnvDirs -Name "$($v.Name)" -Value "$($v.Value)")) {
                $x = Expand-TcpkLoaderEnvString -Value $d -Identity 'system'
                if (-not $x.Complete) { $open.Add("machine $($v.Name) entry '$d': $(@($x.Unresolved) -join ',') not known"); continue }
                $full = "$($x.Value)".Trim().TrimEnd('\', '/')
                if (& $skip $full) { continue }
                $risk = & $judge $full "machine $($v.Name) entry"
                if (-not $risk) { continue }
                $who = ConvertTo-TcpkEvidenceText $risk.Who
                New-TcpkFinding -Module 'static' -RuleId 'dllsearch.python-path-ambient' -Severity 'INFO' -Confidence 'Inferred' `
                    -Title "Machine environment variable $($v.Name) puts a directory a standard user can write in the path of every Python process" -File $full `
                    -Evidence "variable=$($v.Name); value=$(ConvertTo-TcpkEvidenceText "$($v.Value)"); item=$($risk.Item); state=$($risk.State); plant-dir=$($risk.Anchor); writable-by=$who; source=$($m.Key)" `
                    -AttributionBasis 'unproven' -Subject "$($m.Key)\$($v.Name)" -Dimension "python-path-ambient:$(ConvertTo-TcpkLoaderKey $full)" -ObsValue "$($risk.State)" -Cwe @('CWE-427') `
                    -Description ("Every process on this host gets the machine environment, so a Python runtime of the target that has no ._pth file reads $($v.Name) unless it is started with -E or -I or turns the environment off. " +
                        "A standard user can $(if ($risk.State -eq 'add') { 'add files to' } elseif ($risk.State -eq 'replace') { 'replace' } else { 'create' }) $full ($who). Only an administrator can change the machine environment, and nothing ties this value to the target: it is host state.") `
                    -Fix 'Remove the variable from the machine environment, or let only administrators write the directory it names. Ship a ._pth file with the runtime so the environment is ignored.'
            }
        }
    }

    # ---- one finding per place and loader ----------------------------------------------------------
    foreach ($h in @($hits.Values)) {
        $r = $h.Risk
        $need = @('services', 'tasks', 'service-dlls', 'com')
        if ($h.Need) { $need = @($h.Need) }
        $g = Get-TcpkPythonPathGrade -Loader $h.Loader -Proven ([bool]$h.Proven) -Stock ([bool]$r.Stock) -Need $need
        $who = ConvertTo-TcpkEvidenceText $r.Who
        $ver = $h.Runtime.Version
        $py = "$([Math]::Floor($ver / 100)).$($ver % 100)"
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($r.Item)")
        $ev.Add("state=$($r.State)")
        $ev.Add("source=$($h.Source)")
        $ev.Add("origin=$(ConvertTo-TcpkEvidenceText $h.Origin)")
        $ev.Add("entry=$(ConvertTo-TcpkEvidenceText $h.Entry)")
        if ($h.Var) { $ev.Add("variable=$($h.Var)") }
        $ev.Add("path-dir=$(ConvertTo-TcpkEvidenceText $h.Full)")
        $ev.Add("runtime=$(Get-TcpkWinPathLeaf $h.Runtime.Dll)")
        $ev.Add("python=$py")
        $ev.Add("site=$($h.Site)")
        $ev.Add("before-stdlib=$($h.Early)".ToLowerInvariant())
        if (@($h.Setters).Count) { $ev.Add("path-setters=$(@($h.Setters) -join ',')") }
        if ($h.Source -eq 'pth' -and -not $h.ImagesKnown) { $ev.Add('process-images=unknown') }
        $ev.Add("plant-dir=$($r.Anchor)")
        if ($r.State -eq 'create') { $ev.Add("creatable-under=$($r.Anchor)") }
        if ($r.Stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$who")
        foreach ($x in $g.Evidence) { $ev.Add($x) }

        $from = switch ($h.Source) {
            'pth'         { "The ._pth file $($h.Origin.Substring(0, $h.Origin.LastIndexOf(':'))) lists '$($h.Entry)' (line $($h.Origin.Substring($h.Origin.LastIndexOf(':') + 1))), and a ._pth file replaces the search path of the runtime." }
            'service-env' { "The Environment value of the service sets $($h.Var)=$($h.Entry)." }
            default       { "The launcher script $($h.Origin) sets $($h.Var)=$($h.Entry). Which runtime it starts was not read." }
        }
        $can = switch ($r.State) {
            'add'     { "A standard user can add files to $($h.Full) ($who)." }
            'replace' { "A standard user can replace $($h.Full) ($who)." }
            default   { "$($h.Full) does not exist, and a standard user can create it under $($r.Anchor) ($who)." }
        }
        $runs = 'A module placed there is imported when the program asks for a name no directory before it holds.'
        if ($h.Early) { $runs = 'The directory comes before the standard library, so a module placed there replaces a standard one; encodings is imported at every start.' }
        if ($h.Site -eq 'imported') { $runs = "$runs The ._pth file imports site, so a sitecustomize.py placed there runs at start." }
        $lead = ''
        if ($h.Source -ne 'pth') { $lead = ' This is a lead: whether the process honours the environment (python -E or -I, or an embedding program that turns it off) is not measured.' }
        elseif (@($h.Setters).Count) { $lead = " This is a lead: a program that loads the runtime imports $(@($h.Setters) -join ', '), so it may set its own path and skip the ._pth file." }
        elseif (-not $h.ImagesKnown) { $lead = ' This is a lead: the programs that load the runtime were not all found, so whether one of them sets its own path and skips the ._pth file was not read.' }
        elseif (-not $h.Proven) { $lead = ' This is a lead: the entry comes after the standard library and site is not imported, so only a module the program asks for and does not ship comes from there.' }
        $verb = 'add a Python module to'
        if ($r.State -eq 'create') { $verb = 'create' } elseif ($r.State -eq 'replace') { $verb = 'replace' }
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.python-path-plantable' -Severity $g.Severity -Confidence $g.Confidence `
            -Title "Non-admin can $verb a module search path entry of $(Get-TcpkWinPathLeaf $h.Runtime.Dll): $($h.Full)" -File $h.Runtime.Dll `
            -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') -AttributionBasis 'established-footprint' `
            -Subject $h.Full -Dimension "python-path-write:$($h.Source):$($h.Loader.Token)" -ObsValue "$($r.State)" -Basis 'Measured' `
            -Description ("Python $py ($($h.Runtime.Dll)) imports modules, .py files and .pyd DLLs, from the directories of its search path. $from $can $runs$lead $($g.Note)$($r.Stock)") `
            -Fix 'List only directories inside the install folder in the ._pth file (or set PYTHONPATH and PYTHONHOME to them), and let only administrators write every directory in the path.'
    }

    & $report
}
