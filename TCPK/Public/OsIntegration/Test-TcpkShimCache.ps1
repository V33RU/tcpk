function Test-TcpkShimCache {
<#
.SYNOPSIS
    C08. AppCompat shim registrations for the target, and whether a standard user can replace an
    installed shim database or a DLL that one injects.

.DESCRIPTION
    Windows applies the fixes of a custom shim database (.sdb) to a program when it starts. One of the
    fixes, InjectDll, loads a DLL into it. This check reads

      HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{id}
                                              DatabasePath, DatabaseDescription
      HKLM\...\AppCompatFlags\Custom\<exe>    one value '{id}.sdb' per database that names the program

    then the database file itself, for the programs it names and the DLLs it injects.

    ATTRIBUTION. A finding above INFO needs one of these:
      path          the database or the injected DLL is inside -Path
      sha256-twin   the installed database is byte-identical to an .sdb the target ships (the installer
                    copies it to %WINDIR%\AppPatch under another name)
      target-exe    the database is applied to a program name, and a program of that name is in -Path.
                    Windows looks databases up by that name. For an injected DLL the entry must have no
                    further conditions, because those are not evaluated here. Only services and tasks
                    that start a program in -Path count then, not those of another product whose
                    program has the same name.
    A match of -NameLike is not a tie: such entries stay INFO.

    SEVERITY follows who runs the program the database is applied to: HIGH (boundary=true) for a
    service or a task under another account, MEDIUM for a program that asks for elevation, LOW for one
    that runs as the user, or when no program is registered for the database.

    Rules:
      shim.applied              INFO     a registered value that names the target
      shim.sdb-writable         see above, Inferred   a standard user can overwrite or replace the
                                         database, or create it when it is missing
      shim.injectdll-plantable  see above, Inferred   the same for a DLL that InjectDll loads
      shim.unread               INFO     Skipped: keys, databases and ACLs that were not read

    The two writable rules are leads. What was measured is the registration, the content of the
    database and the ACL. That Windows opens the file DatabasePath names, and how InjectDll loads its
    DLL, is known from public analysis and not documented. Public analysis also says that InjectDll
    works for 32-bit programs only; the bitness of the program is not checked.

    LIMITS
      * The databases Windows ships (%WINDIR%\AppPatch\sysmain.sdb and others) are not custom ones and
        are not read.
      * Fixes other than InjectDll are not followed, among them RedirectEXE and in-memory patches.
      * A database or DLL on a network path is never opened.

    Read-only: no database is applied.

.PARAMETER NameLike
    Substrings to match against the key name, value name and value (default: every entry).

.PARAMETER Path
    Install directory of the audited target, or a file in it. Without it nothing is tied to the target
    and every finding is INFO.

.EXAMPLE
    Test-TcpkShimCache -NameLike 'Acme' -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike = @(), [string]$Path = '')

    if (-not (Assert-TcpkWindows 'Test-TcpkShimCache')) { return }
    Clear-TcpkTreeTwinCache

    $terms = Get-TcpkNameTerms -NameLike $NameLike
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $flags = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags'

    $root = Get-TcpkLoadPointRoot -Path $Path
    if ($root -and (Test-TcpkLoadPointRootTooBroad -Root $root)) {
        Write-Verbose "shim attribution off: -Path '$root' is a system-wide directory"
        $root = ''
    }

    # ---- Registrations ---------------------------------------------------------------
    $keys = New-Object 'System.Collections.Generic.List[object]'
    $customRead = $true
    foreach ($list in 'Custom', 'InstalledSDB') {
        $l = Read-TcpkRegKeyRaw -Key "$flags\$list" -IncludeSubKeyNames
        if (-not $l.Ok) { $unread.Add("$flags\$list ($($l.Error))"); if ($list -eq 'Custom') { $customRead = $false }; continue }
        foreach ($n in @($l.SubKeyNames)) {
            $k = Read-TcpkRegKeyRaw -Key "$flags\$list\$n"
            if (-not $k.Ok) { $unread.Add("$flags\$list\$n ($($k.Error))"); if ($list -eq 'Custom') { $customRead = $false }; continue }
            $keys.Add([pscustomobject]@{ List = $list; Name = "$n"; Key = "$flags\$list\$n"; Values = @($k.Values) })
        }
    }
    # Database id -> the program names it is registered for.
    $applied = @{}
    foreach ($k in @($keys | Where-Object { $_.List -eq 'Custom' })) {
        foreach ($v in $k.Values) {
            $id = "$($v.Name)" -replace '(?i)\.sdb$', ''
            $applied[$id] = @($applied[$id] | Where-Object { $_ }) + $k.Name
        }
    }

    # ---- What the target holds -------------------------------------------------------
    # Most hosts have no custom database. The tree is not walked then.
    $tree = $null
    $exeNames = @()
    if ($root -and @($keys | Where-Object { $_.List -eq 'InstalledSDB' }).Count -and (Test-Path -LiteralPath $root -PathType Container)) {
        $tree = Get-TcpkTreeFileIndex -Root $root
        $exeNames = @($tree.Keys | Where-Object { $_.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase) })
    }
    # Files of the target whose name matches one of the program names.
    $treeExes = {
        param([string[]]$Names)
        foreach ($leaf in $exeNames) {
            foreach ($n in $Names) {
                if (-not (Test-TcpkSdbNameMatch $n $leaf)) { continue }
                foreach ($f in $tree[$leaf]) { $f.Path }
                break
            }
        }
    }
    # Who starts a program of one of these names: services and tasks by image name, elevation
    # manifests of the target's own programs.
    #   $OwnOnly  leave out images outside the target: a database that is not the target's, tied by the
    #             name of a program, says nothing about the service of another product with that name
    $loaderOf = {
        param([string[]]$Names, [string[]]$Files, [bool]$OwnOnly)
        $ctx = New-Object 'System.Collections.Generic.List[object]'
        $idx = Get-TcpkLoaderHostIndex
        foreach ($img in @($idx.Map.Keys)) {
            $leaf = Get-TcpkWinPathLeaf $img
            if (-not @($Names | Where-Object { Test-TcpkSdbNameMatch $_ $leaf }).Count) { continue }
            if ($OwnOnly -and -not (Test-TcpkPathUnderTarget -Value ('"' + $img + '"') -InstallDir $root)) { continue }
            foreach ($c in $idx.Map[$img]) { $ctx.Add($c) }
        }
        foreach ($f in @($Files | Where-Object { $_ })) {
            foreach ($c in @((Get-TcpkImporterLoaderContext -ImporterPath $f -Root $root).Contexts)) { if ($c) { $ctx.Add($c) } }
        }
        foreach ($s in @(@('services', $idx.Services), @('tasks', $idx.Tasks))) {
            if ($s[1] -ne 'evaluated') { $unread.Add("list of $($s[0]) ($($s[1])): who starts $($Names -join ', ')") }
        }
        Get-TcpkLoaderContextSummary -Contexts $ctx.ToArray()
    }
    # Severity, attribution and Evidence shared by the two writable rules.
    #   $tie  ''|path|sha256-twin|target-exe, $tieFile the file of the target that makes it
    # $none (set per database below) is the loader token and the sentence for an empty $Names.
    $grade = {
        param([string]$Subject, [string[]]$Names, [string[]]$Files, [string]$Tie, [string]$TieFile)
        $who = [pscustomobject]@{ Class = 'none-found'; Token = $none[0] }
        if ($Names.Count) { $who = & $loaderOf $Names $Files ($Tie -eq 'target-exe') }
        $sev = switch ($who.Class) { 'system' { 'HIGH' } 'service-account' { 'HIGH' } 'elevated' { 'MEDIUM' } default { 'LOW' } }
        $img = ''
        if ($Tie) { $img = '"' + $TieFile + '"' }
        $sa = Resolve-TcpkHostStateBasis -ImagePath $img -TargetRoot $root -ActionableSeverity $sev -Subject $Subject
        $ev = @("applied-to=$(ConvertTo-TcpkEvidenceText ((@($Names | Select-Object -First 8)) -join ',') 200)", "loader=$($who.Token)", "loader-class=$($who.Class)")
        if ($sa.Established) { $ev += @("attribution=$Tie", "target-file=$(ConvertTo-TcpkEvidenceText $TieFile)") } else { $ev += 'attribution=none' }
        if ($sa.Established -and $sev -eq 'HIGH') { $ev += 'boundary=true' }
        $these = 'these programs'
        if ($Tie -eq 'target-exe') { $these = 'the programs of the target with these names' }
        $run = switch ($who.Class) {
            'system' { "One of $these is started as LocalSystem." }
            'service-account' { "One of $these is started under a service account." }
            'elevated' { "One of $these asks for an administrator token." }
            default { "No service, task or elevation manifest was found for $these, so they run as the user who starts them." }
        }
        if (-not $Names.Count) { $run = $none[1] }
        [pscustomobject]@{ Basis = $sa; Evidence = $ev; Run = $run }
    }
    $grantEvidence = {
        param($g)
        "target-state=$($g.State)"; "how=$($g.How)"; "item=$($g.Item)"
        if ($g.Item -eq 'dir') { "plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object)" }
        "grants=$(ConvertTo-TcpkEvidenceText (@($g.Grants | Select-Object -First 4) -join ' , '))"
    }

    # ---- Installed databases ---------------------------------------------------------
    $ties = @{}
    foreach ($k in @($keys | Where-Object { $_.List -eq 'InstalledSDB' })) {
        $dbp = @($k.Values | Where-Object { "$($_.Name)" -ieq 'DatabasePath' })
        if (-not $dbp.Count -or -not "$($dbp[0].Value)") { $unread.Add("$($k.Key) (no DatabasePath)"); continue }
        $t = Resolve-TcpkLoadPointDll -Value "$($dbp[0].Value)" -Kind "$($dbp[0].Kind)" -Identity 'system' -DefaultExtension ''
        if ($t.Status -ne 'resolved') { $unread.Add("$($k.Key): database not opened, $($t.Status) $(ConvertTo-TcpkEvidenceText "$($dbp[0].Value)" 200)"); continue }
        $names = @($applied[$k.Name] | Where-Object { $_ } | Select-Object -Unique)
        # A pattern such as '*' or '*.exe' names every program and so ties and grades nothing.
        $any = @($names | Where-Object { $_ -match '^[*?]+(\.(exe|\*))?$' })
        $none = @('no-program-registered', 'No registered program was found that gets it, so Windows does not apply it at present.')
        if (-not $customRead) { $none = @('program-list-not-read', 'The programs it is registered for were not all read, so who runs them is not known.') }
        if ($any.Count) {
            $none = @('every-program-name', 'It is registered for every program name. Who runs those programs was not graded.')
            $unread.Add("$($k.Key): applied to every program name ($($any -join ', ')), not graded for those")
            $names = @($names | Where-Object { $any -notcontains $_ })
        }
        $files = @(& $treeExes $names)

        $g = Get-TcpkLoadTargetGrants -Target $t
        $file = $null
        $sdb = $null
        if ($g.State -eq 'present') {
            $file = Read-TcpkSdbFile -Path $t.Path
            if ($file.Ok) { $sdb = ConvertFrom-TcpkSdbBytes -Bytes $file.Bytes }
            if (-not $file.Ok) { $unread.Add("$($t.Path) ($($file.Error))") }
            elseif (-not $sdb.Ok) { $unread.Add("$($t.Path) (not parsed: $($sdb.Error))") }
        }

        # Is the database the target's? The installed copy is named after its id, so Find-TcpkTreeTwin,
        # which compares files of one name, does not see it. Same index, same hash, any .sdb.
        $tie = ''
        $tieFile = ''
        if ($root -and (Test-TcpkPathUnderTarget -Value ('"' + $t.Path + '"') -InstallDir $root)) { $tie = 'path'; $tieFile = $t.Path }
        elseif ($file -and $file.Length -gt 0 -and $null -ne $tree) {
            $sha = ''
            foreach ($leaf in @($tree.Keys | Where-Object { $_.EndsWith('.sdb', [System.StringComparison]::OrdinalIgnoreCase) })) {
                foreach ($f in @($tree[$leaf] | Where-Object { $_.Length -eq $file.Length })) {
                    if (-not $sha) { $sha = Get-TcpkFileSha256 -Path $t.Path }
                    if (-not $tie -and $sha -and (Get-TcpkFileSha256 -Path $f.Path) -eq $sha) { $tie = 'sha256-twin'; $tieFile = $f.Path }
                }
            }
        }
        if ($tie) { $ties[$k.Name] = [pscustomobject]@{ Via = $tie; File = $tieFile } }

        if (($g.State -eq 'present' -or $g.State -eq 'absent') -and -not $g.AclOk -and -not $g.How) { $unread.Add("ACL of $($t.Path)") }
        if ($g.How) {
            # Whoever writes the database also writes its conditions, so the program name is enough.
            $wt = $tie; $wf = $tieFile
            if (-not $wt -and $files.Count) { $wt = 'target-exe'; $wf = $files[0] }
            $x = & $grade $t.Path $names $files $wt $wf
            $verb = 'can be replaced by a standard user'
            if ($g.How -eq 'create') { $verb = 'is missing and can be created by a standard user' }
            New-TcpkFinding -Module 'os' -RuleId 'shim.sdb-writable' -Severity $x.Basis.Severity -Confidence 'Inferred' `
                -Title "Installed shim database ${verb}: $($t.Path)" -File $t.Path `
                -Evidence ((@("key=$($k.Key)") + @(& $grantEvidence $g) + $x.Evidence) -join '; ') `
                -Cwe @('CWE-732', 'CWE-427') -AttributionBasis $x.Basis.Basis -Subject $x.Basis.Subject `
                -Description ("$(Format-TcpkLoadTargetHow $g) Windows applies the fixes in an installed shim database to the programs " +
                    "registered for it, and a fix can load a DLL into them or patch them. $($x.Run) The registration and the ACL " +
                    'were read on this host. That Windows opens this file when the program starts is known from public analysis, not ' +
                    'from documentation, and was not observed, so this is a lead.') `
                -Fix 'Keep shim databases in the directory the Windows installer for them uses (%WINDIR%\AppPatch), writable only by administrators, or uninstall the database.'
        }
        if (-not $sdb -or -not $sdb.Ok) { continue }

        # ---- InjectDll ---------------------------------------------------------------
        # DLL path -> the programs it is injected into.
        $dlls = [ordered]@{}
        foreach ($e in @($sdb.Exes | Where-Object { $_.Inject.Count })) {
            # The lookup goes through Custom\<exe>: an entry without it is not applied.
            $on = @($names | Where-Object { (Test-TcpkSdbNameMatch $e.Name $_) -or $_ -ieq $e.Name })
            $hit = @(& $treeExes $on)
            foreach ($dll in @($e.Inject | ForEach-Object { Split-TcpkInjectDllNames $_ } | Select-Object -Unique)) {
                # A second drive letter: two paths that are not separated by ';'. No file has that name.
                if ($dll -match '^[A-Za-z]:.*:') { $unread.Add("list of DLLs injected by $($t.Path) not understood: $(ConvertTo-TcpkEvidenceText $dll 200)"); continue }
                $cands = @(foreach ($b in '64', '32') { Resolve-TcpkLoadPointDll -Value $dll -Kind 'ExpandString' -Identity 'system' -Bitness $b })
                # A bare name is looked for in the directory of the program before System32.
                if ($cands[0].IsBare) {
                    $leaf = Get-TcpkWinPathLeaf $cands[0].Path
                    $cands = @($hit | ForEach-Object { Resolve-TcpkLoadPointDll -Value "$(Get-TcpkWinPathDir $_)\$leaf" }) + $cands
                }
                foreach ($c in $cands) {
                    if ($c.Status -ne 'resolved') { $unread.Add("DLL injected by $($t.Path) not opened, $($c.Status): $(ConvertTo-TcpkEvidenceText $dll 200)"); continue }
                    $key = $c.Path.ToLowerInvariant()
                    if (-not $dlls.Contains($key)) { $dlls[$key] = [pscustomobject]@{ Target = $c; Names = @(); Files = @(); Sure = @() } }
                    $dlls[$key].Names += $on
                    $dlls[$key].Files += $hit
                    if ($e.Conditions -eq 0) { $dlls[$key].Sure += $hit }
                }
            }
        }
        foreach ($d in $dlls.Values) {
            $dg = Get-TcpkLoadTargetGrants -Target $d.Target
            if (($dg.State -eq 'present' -or $dg.State -eq 'absent') -and -not $dg.AclOk -and -not $dg.How) { $unread.Add("ACL of $($d.Target.Path)") }
            if (-not $dg.How) { continue }
            $wt = $tie; $wf = $tieFile
            if ($root -and (Test-TcpkPathUnderTarget -Value ('"' + $d.Target.Path + '"') -InstallDir $root)) { $wt = 'path'; $wf = $d.Target.Path }
            elseif (-not $wt -and $d.Sure.Count) { $wt = 'target-exe'; $wf = $d.Sure[0] }
            $x = & $grade $d.Target.Path @($d.Names | Select-Object -Unique) @($d.Files | Select-Object -Unique) $wt $wf
            $verb = 'can be replaced by a standard user'
            if ($dg.How -eq 'create') { $verb = 'is missing and can be created by a standard user' }
            New-TcpkFinding -Module 'os' -RuleId 'shim.injectdll-plantable' -Severity $x.Basis.Severity -Confidence 'Inferred' `
                -Title "DLL injected by a shim database ${verb}: $($d.Target.Path) ($($k.Name))" -File $d.Target.Path `
                -Evidence ((@("key=$($k.Key)", "database=$(ConvertTo-TcpkEvidenceText $t.Path)") + @(& $grantEvidence $dg) + $x.Evidence) -join '; ') `
                -Cwe @('CWE-732', 'CWE-427') -AttributionBasis $x.Basis.Basis -Subject $x.Basis.Subject `
                -Description ("An installed shim database uses the InjectDll fix to load this DLL into programs. $(Format-TcpkLoadTargetHow $dg) " +
                    "$($x.Run) The database, the registration and the ACL were read on this host. The further conditions of the " +
                    'database entry and the bitness of the program were not evaluated, how InjectDll loads its DLL is not documented, ' +
                    'and the load was not observed, so this is a lead.') `
                -Fix 'Name the DLL by its full path in a directory only SYSTEM and Administrators can write, or remove the fix from the database.'
        }
    }

    # ---- Registered values -----------------------------------------------------------
    foreach ($k in $keys) {
        foreach ($v in $k.Values) {
            $id = $k.Name
            if ($k.List -eq 'Custom') { $id = "$($v.Name)" -replace '(?i)\.sdb$', '' }
            $own = $ties[$id]
            $named = (-not $terms.Count)
            foreach ($text in $k.Name, "$($v.Name)", "$($v.Value)") { if (Test-TcpkTermMatch -Text $text -Terms $terms) { $named = $true } }
            if (-not $own -and -not $named) { continue }
            $img = ''
            if ($own) { $img = '"' + $own.File + '"' }
            $match = ''
            if ($terms.Count -and $named) { $match = "name match on $($k.Key)" }
            $sa = Resolve-TcpkHostStateBasis -ImagePath $img -TargetRoot $root -MatchDetail $match -ActionableSeverity 'INFO' -Subject $k.Key
            New-TcpkFinding -Module 'os' -RuleId 'shim.applied' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "AppCompat shim entry: $($k.Name) $($v.Name)" `
                -File $k.Key -Evidence "$($v.Value)" -AttributionBasis $sa.Basis -Subject $sa.Subject
        }
    }

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkSkippedFinding -RuleId 'shim.unread' -Title "Shim registrations not read completely: $($u.Count) item(s)" `
            -Reason ('Nothing can be concluded about these: ' + (@($u | Select-Object -First 20) -join '; ') +
                $(if ($u.Count -gt 20) { "; and $($u.Count - 20) more" }) + '. Run again with rights to read them.')
    }
}
