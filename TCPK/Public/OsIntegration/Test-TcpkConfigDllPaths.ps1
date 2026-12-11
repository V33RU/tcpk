function Test-TcpkConfigDllPaths {
<#
.SYNOPSIS
    DLL paths and plug-in folders that the target's configuration names, where a standard user can
    create or replace the DLL, add files to the folder, or change the NLog configuration that
    loads an extension assembly.

.DESCRIPTION
    Vendors keep the path of a plug-in, module or extension DLL in configuration: a value under
    their HKLM key, or a text configuration file. When the key or the file is protected but the
    path it names is not (a folder under ProgramData, a folder that does not exist yet under the
    root of a drive), a standard user decides what the program loads (T1574). NLog loads the
    assembly an <extensions><add assemblyFile="..."/> entry names, and reads the files <include>
    names, so whoever can write the NLog configuration of a program decides which DLL it loads.

    Examined:
      - HKLM\SOFTWARE keys (both registry views) whose name goes with the name of a target
        folder, and their subkeys. A key counts only when one of its values names a path in
        -Path: a key that only matches by name is not the target's. This is judged per product:
        a product key (HKLM\SOFTWARE\<Vendor>\<Product>) counts with all its subkeys when a value
        anywhere in it names a path in -Path; the vendor key (HKLM\SOFTWARE\<Vendor>) counts only
        for its own values. So the values of another product of the same vendor are left out.
        When only the vendor key itself names -Path, its subkeys count as well: they cannot be
        told apart from the target's own (<Vendor>\Plugins).
        Values that end in '.dll', '.ocx', '.node' or '.pyd', and values named like a plug-in
        folder (PluginDir, ModulePath, Extensions, ...).
      - Text configuration files in -Path (.ini, .json, .xml, .config, .cfg, .conf, .yaml, ...):
        absolute paths that end in .dll, .ocx, .node or .pyd. Configuration of .NET programs and
        of the .NET host, Java options and OpenSSL files have checks of their own. A line that is
        commented out is an example, not a setting.
      - The NLog configurations NLog reads on its own, in -Path beside NLog.dll: NLog.config and
        NLog.dll.nlog for every program beside them, <name>.exe.nlog and <name>.dll.nlog (the
        entry assembly of a .NET 5+ program) for <name>.exe only. Another
        *.nlog file is read only when a configuration includes it, and is not looked at alone.
        For each: the file itself, the files it includes, and the assemblyFile of each extension.
    Paths in -Path (judged by the install tree checks) and under %SystemRoot% are left out. A path
    on a share is not opened.

    Rules:
      dllconfig.path-plantable
          A standard user can create or replace a DLL, or add a file to a plug-in folder, that the
          target's configuration names. A lead (Inferred): which program reads the value is not seen.
      dllconfig.assemblyfile-writable
          A standard user can change an NLog configuration a program of the target reads (or create
          one it includes), or create or replace the extension assembly it loads. Inferred: whether
          the program reads its configuration from the file is not read.
      dllconfig.not-evaluated
          What was not read or was not judged. INFO, Skipped.

    SEVERITY. dllconfig.path-plantable is MEDIUM when a program of the target runs as a service, a
    privileged task, a privileged COM server or with an elevation manifest, or when that lookup was
    not complete (a service wrapper whose program is not known counts, loader-host ,wrappers:partial);
    LOW otherwise; INFO for the grant Windows sets in that place (the root of a drive,
    a ProgramData subfolder) without such a program. dllconfig.assemblyfile-writable follows the
    programs beside the configuration: HIGH with a privileged one or an incomplete lookup, MEDIUM
    otherwise, INFO for a Windows default grant without a privileged one. Writability is decided by
    SID and access mask.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkConfigDllPaths -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $open = New-Object 'System.Collections.Generic.List[string]'
    $report = {
        $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkConfigDllPaths'
        if ($rec) {
            New-TcpkFinding @rec -Module 'os' -RuleId 'dllconfig.not-evaluated' `
                -Title 'Configuration DLL paths: part of them were not evaluated' -File $root `
                -Subject $root -Dimension 'dllconfig-not-evaluated' -Basis 'Measured' `
                -Description 'These registry keys, configuration files, paths or permissions were not read, or name a place that is not judged (a share, a relative path, a layout renderer). Nothing is known about them; that is not a clean result. Nothing on a share is opened.' `
                -Fix 'Run the scan elevated, and look at the items named here by hand.'
        }
    }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkConfigDllPaths: the registry and permissions are read on Windows only; nothing was judged'
        return
    }

    # ---- references: HKLM keys of the target -------------------------------------------------------
    $refs = New-Object 'System.Collections.Generic.List[object]'
    $terms = @(Get-TcpkConfigSearchTerms -Root $root)
    if (-not $terms.Count) { Write-Verbose "Test-TcpkConfigDllPaths: no folder name of '$root' is specific to the target; HKLM was not searched" }
    else {
        $views = @(Get-TcpkRegHostViews)
        $keys = 0
        foreach ($v in $views) {
            foreach ($k in @(Get-TcpkVendorRegKeys -Terms $terms -View $v -Open $open | Select-Object -Unique)) {
                if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while reading HKLM keys'); break }
                if (++$keys -gt 40) { $open.Add('HKLM keys named like the target: more than 40, the rest not read'); break }
                $kOpen = New-Object 'System.Collections.Generic.List[string]'
                $vals = @(Get-TcpkRegSubtreeValues -Key $k -View $v -Open $kOpen)
                # Only the values of a product tied to the target, not those of another product of the vendor.
                $own = @(Select-TcpkTiedRegValues -Values $vals -Key $k -Root $root)
                if (-not $own.Count) {
                    # Part of the key was not read: whether it belongs to the target is not known.
                    if ($kOpen.Count) { foreach ($x in $kOpen) { $open.Add("$x (a key named like the target; whether it names the target is not known)") } }
                    else { Write-Verbose "Test-TcpkConfigDllPaths: $k ($v-bit view) holds no path in the target; a name match ties nothing" }
                    continue
                }
                foreach ($x in $kOpen) { $open.Add($x) }
                foreach ($r in @(Get-TcpkRegDllRefs -Values $own -Open $open)) { $refs.Add($r) }
            }
        }
    }

    # ---- references: text configuration and NLog files of the tree -------------------------------
    $files = @(Get-TcpkChildItemSafe -Path $root -File)
    foreach ($r in @(Get-TcpkConfigTextRefs -Files $files -Open $open)) { $refs.Add($r) }

    # ---- what a standard user can do at each place -----------------------------------------------
    $places = [ordered]@{}
    foreach ($r in $refs) {
        $why = Test-TcpkCfgPathOutOfScope -Path $r.Path -Root $root
        if ($why) { Write-Verbose "Test-TcpkConfigDllPaths: $($r.Path) ($($r.Origin)) is $why; left to the checks of that place"; continue }
        $k = "$($r.Type)|$(ConvertTo-TcpkLoaderKey $r.Path)"
        if ($places.Contains($k)) { $places[$k].Origins.Add($r.Origin); continue }
        if ($places.Count -ge 64) { $open.Add("configuration DLL paths: more than 64, the rest not judged ($($r.Origin))"); continue }
        if ($r.Type -eq 'file') { $pl = Get-TcpkSearchPlace -File $r.Path } else { $pl = Get-TcpkSearchDirPlace -Dir $r.Path }
        if ($pl.Bar) { $open.Add("$($r.Path) ($($r.Origin)) is not opened ($($pl.Bar))"); continue }
        if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)") }
        $o = New-Object 'System.Collections.Generic.List[string]'
        $o.Add($r.Origin)
        $places[$k] = [pscustomobject]@{ Ref = $r; Place = $pl; Origins = $o }
    }
    $union = $null
    foreach ($e in @($places.Values)) {
        $pl = $e.Place
        if (-not $pl.State) { continue }
        if (-not $union) { $union = Get-TcpkTargetLoaderUnion -Root $root }
        $g = Get-TcpkSearchPlaceGrade -Loader $union -Lead -Stock ([bool]$pl.Stock)
        $r = $e.Ref
        $who = (@($pl.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $src = 'a value under the target''s HKLM key'
        if ($r.Source -eq 'config-file') { $src = 'a configuration file of the target' }
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($pl.Item)")
        $ev.Add("state=$($pl.State)")
        if ($r.Type -eq 'file') { $ev.Add("file=$($r.Path)") } else { $ev.Add("dir=$($r.Path)") }
        $ev.Add("source=$($r.Source)")
        $ev.Add("named-in=$(ConvertTo-TcpkEvidenceText $e.Origins[0])")
        if ($e.Origins.Count -gt 1) { $ev.Add("named-count=$($e.Origins.Count)") }
        $ev.Add("plant-dir=$($pl.Anchor)")
        if ($pl.Stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        foreach ($x in $g.Evidence) { $ev.Add($x) }
        $creat = ''
        if ($pl.State -eq 'missing') { $creat = " ($($pl.Anchor) is the nearest existing folder and accepts it)" }
        $lead = ' Which program reads this setting, and when, is not seen here, so this is a lead: confirm that a program of the target loads the path.'
        if ($r.Type -eq 'file') {
            $what = 'replace'; if ($pl.State -eq 'missing') { $what = 'create' }
            $title = "Non-admin can $what DLL $($r.Path), named in $src"
            $desc = "$($e.Origins[0]) names the DLL $($r.Path). A standard user can $what it$creat`: $who. A program that loads the DLL from that path runs the code that user put there."
            $dim = 'config-dll-path'
        } else {
            $title = "Non-admin can add files to plug-in folder $($r.Path), named in $src"
            $desc = "$($e.Origins[0]) names the folder $($r.Path), by its name a folder of plug-ins, modules or extensions. A standard user can add a file to it$creat`: $who. A program that loads what it finds there runs the code that user put there."
            $dim = 'config-plugin-dir'
        }
        New-TcpkFinding -Module 'os' -RuleId 'dllconfig.path-plantable' -Severity $g.Severity -Confidence $g.Confidence `
            -Title $title -File $root -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-15') -AttributionBasis 'established-footprint' `
            -Subject $r.Path -Dimension $dim -ObsValue $pl.State -Basis 'Measured' `
            -Description ("$desc$lead $($g.Note)$($pl.Stock)") `
            -Fix 'Keep plug-in and extension DLLs under the protected install folder, or give the folder the configuration names the permissions of Program Files (administrators and SYSTEM write, users read) before the program runs.'
    }

    # ---- NLog configurations ---------------------------------------------------------------------
    # NLog reads NLog.config and NLog.dll.nlog for any program, <name>.exe.nlog for <name>.exe and,
    # on .NET 5 and later, <name>.dll.nlog for the entry assembly <name>.dll, whose program here is
    # <name>.exe. Any other *.nlog is read only through an include, which the walk below follows.
    $nlog = @($files | Where-Object { $_ -and ($_.Name -ieq 'NLog.config' -or $_.Name -like '*.nlog') } | Where-Object {
        if ($_.Name -ieq 'NLog.config' -or $_.Name -like '*.dll.nlog' -or $_.Name -like '*.exe.nlog') { return $true }
        Write-Verbose "Test-TcpkConfigDllPaths: NLog does not read '$($_.FullName)' on its own; read only when a configuration includes it"
        return $false
    } | Select-Object -First 33)
    if ($nlog.Count -gt 32) { $open.Add('NLog configurations: more than 32, the first 32 read'); $nlog = @($nlog | Select-Object -First 32) }
    $nhits = [ordered]@{}
    foreach ($cfg in $nlog) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while reading NLog configurations'); break }
        $dir = [System.IO.Path]::GetDirectoryName($cfg.FullName)
        if (-not [System.IO.File]::Exists([System.IO.Path]::Combine($dir, 'NLog.dll'))) { Write-Verbose "Test-TcpkConfigDllPaths: no NLog.dll beside '$($cfg.FullName)'; not read"; continue }
        $exes = @()
        if ($cfg.Name -like '*.exe.nlog') { $exes = @([System.IO.Path]::Combine($dir, $cfg.Name.Substring(0, $cfg.Name.Length - 5)) | Where-Object { [System.IO.File]::Exists($_) }) }
        elseif ($cfg.Name -like '*.dll.nlog' -and $cfg.Name -ine 'NLog.dll.nlog') { $exes = @([System.IO.Path]::Combine($dir, $cfg.Name.Substring(0, $cfg.Name.Length - 9) + '.exe') | Where-Object { [System.IO.File]::Exists($_) }) }
        else { $exes = @($files | Where-Object { $_ -and $_.Extension -ieq '.exe' -and ([System.IO.Path]::GetDirectoryName($_.FullName)) -eq $dir } | ForEach-Object { $_.FullName } | Select-Object -First 16) }
        if (-not $exes.Count) { Write-Verbose "Test-TcpkConfigDllPaths: no program beside '$($cfg.FullName)'"; continue }
        $ctx = New-Object 'System.Collections.Generic.List[object]'
        $tok = ''
        foreach ($x in $exes) {
            $l = Get-TcpkImporterLoaderContext -ImporterPath $x -Root $root
            foreach ($c in @($l.Contexts)) { if ($c) { $ctx.Add($c) } }
            if (-not $tok -or -not (Test-TcpkLoaderLookupComplete -Loader $l)) { $tok = "$($l.HostToken)" }
        }
        $ldr = New-TcpkLoaderSummary -Contexts $ctx.ToArray() -HostToken $tok
        $progs = (@($exes | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ',')
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([pscustomobject]@{ Path = $cfg.FullName; Depth = 0; Via = '' })
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        while ($queue.Count -gt 0 -and $seen.Count -lt 8) {
            $c = $queue.Dequeue()
            if (-not $seen.Add((ConvertTo-TcpkLoaderKey $c.Path))) { continue }
            $pl = Get-TcpkSearchPlace -File $c.Path
            if ($pl.Bar) { $open.Add("NLog configuration $($c.Path) is not opened ($($pl.Bar))"); continue }
            if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)") }
            if ($pl.State) {
                $g = Get-TcpkSearchPlaceGrade -Loader $ldr -Sure $false -Stock ([bool]$pl.Stock)
                $h = [pscustomobject]@{ Kind = 'config'; Path = $c.Path; Via = $c.Via; Place = $pl; Names = @(); Consumers = @($progs); Config = $cfg.FullName }
                Add-TcpkSearchHit -Hits $nhits -Key "config|$(ConvertTo-TcpkLoaderKey $c.Path)" -Grade $g -Hit $h
            }
            if (-not [System.IO.File]::Exists($c.Path)) { continue }
            $n = Read-TcpkNLogConfig -Path $c.Path
            if (-not $n.Ok) { $open.Add("NLog configuration $($c.Path) not read ($($n.Error))"); continue }
            if (-not $n.IsNLog) { continue }
            $cdir = [System.IO.Path]::GetDirectoryName($c.Path)
            foreach ($af in @($n.AssemblyFiles)) {
                $rp = Resolve-TcpkNLogPathText -Text $af -ConfigDir $cdir -AppDir $dir
                if ($rp.Problem) { $open.Add("assemblyFile in $($c.Path): $($rp.Problem)"); continue }
                $ap = Get-TcpkSearchPlace -File $rp.Path
                if ($ap.Bar) { $open.Add("assemblyFile $($rp.Path) is not opened ($($ap.Bar))"); continue }
                if ($ap.Unread) { $open.Add("permissions of $($ap.Unread)") }
                if (-not $ap.State) { continue }
                $g = Get-TcpkSearchPlaceGrade -Loader $ldr -Sure $false -Stock ([bool]$ap.Stock)
                $h = [pscustomobject]@{ Kind = 'assembly'; Path = $rp.Path; Via = $c.Path; Place = $ap; Names = @(); Consumers = @($progs); Config = $cfg.FullName }
                Add-TcpkSearchHit -Hits $nhits -Key "assembly|$(ConvertTo-TcpkLoaderKey $rp.Path)" -Grade $g -Hit $h
            }
            if ($c.Depth -ge 2) { if (@($n.Includes).Count) { $open.Add("$($c.Path) includes more files below two levels; not read") }; continue }
            foreach ($inc in @($n.Includes)) {
                $rp = Resolve-TcpkNLogPathText -Text $inc -ConfigDir $cdir -AppDir $dir
                if ($rp.Problem) { $open.Add("include in $($c.Path): $($rp.Problem)"); continue }
                $queue.Enqueue([pscustomobject]@{ Path = $rp.Path; Depth = ($c.Depth + 1); Via = $c.Path })
            }
        }
    }
    foreach ($h in @($nhits.Values)) {
        $pl = $h.Place
        $g = $h.Grade
        $progList = (@($h.Consumers | Select-Object -First 4) -join ',')
        $who = (@($pl.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $what = 'replace'; if ($pl.State -eq 'missing') { $what = 'create' }
        $creat = ''
        if ($pl.State -eq 'missing') { $creat = " ($($pl.Anchor) is the nearest existing folder and accepts it)" }
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($pl.Item)")
        $ev.Add("state=$($pl.State)")
        $ev.Add("file=$($h.Path)")
        $ev.Add("nlog-config=$($h.Config)")
        if ($h.Via) { $ev.Add("named-in=$($h.Via)") }
        $ev.Add("program=$(ConvertTo-TcpkEvidenceText $progList)")
        $ev.Add("plant-dir=$($pl.Anchor)")
        if ($pl.Stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        foreach ($x in $g.Evidence) { $ev.Add($x) }
        $lead = ' Whether the program sets its NLog configuration in code instead of reading the file is not read, so this is a lead.'
        if ($h.Kind -eq 'config') {
            $how = 'is the NLog configuration'
            if ($h.Via) { $how = "is included by the NLog configuration $($h.Via)" }
            $title = "Non-admin can $what NLog configuration $($h.Path) read by $($progList)"
            $desc = "$($h.Path) $how that NLog in $($progList) reads. A standard user can $what it$creat`: $who. An <extensions><add assemblyFile=""...""/> entry in it makes NLog load any DLL into that program."
            $dim = 'nlog-config-write'
        } else {
            $title = "Non-admin can $what NLog extension assembly $($h.Path) loaded by $($progList)"
            $desc = "The NLog configuration $($h.Via) loads the extension assembly $($h.Path) (assemblyFile) into $($progList). A standard user can $what it$creat`: $who."
            $dim = 'nlog-assembly-write'
        }
        New-TcpkFinding -Module 'os' -RuleId 'dllconfig.assemblyfile-writable' -Severity $g.Severity -Confidence $g.Confidence `
            -Title $title -File $h.Config -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-15') -AttributionBasis 'established-footprint' `
            -Subject $h.Path -Dimension $dim -ObsValue $pl.State -Basis 'Measured' `
            -Description ("$desc$lead $($g.Note)$($pl.Stock)") `
            -Fix 'Give NLog configuration files, the files they include and extension assemblies the permissions of Program Files (administrators and SYSTEM write, users read), and do not include configuration from ProgramData folders standard users can write.'
    }
    & $report
}
