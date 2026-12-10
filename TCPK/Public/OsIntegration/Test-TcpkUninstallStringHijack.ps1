function Test-TcpkUninstallStringHijack {
<#
.SYNOPSIS
    C22. Uninstall commands an administrator runs from Programs and Features: an unquoted path
    with a plantable prefix, an uninstaller a standard user can replace, and a DLL a standard
    user can replace that rundll32 or regsvr32 loads.

.DESCRIPTION
    Reads UninstallString, QuietUninstallString and ModifyPath of every entry under
    HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall in the 64-bit and 32-bit registry
    views. The command runs as whoever removes the product, usually an administrator.

    UNQUOTED PATHS. CreateProcess without an application name reads

        C:\Vendor Apps\My Tool\uninstall.exe

    as C:\Vendor.exe, then C:\Vendor Apps\My.exe, then the real file, and starts the first that
    exists. Each of those prefixes is measured: can a standard user create that file? The default
    ACL of a system drive root does not allow it (Authenticated Users may create folders there,
    not files), so the common C:\Program Files case is not a hijack on a stock host. A path with
    no space before its file name has no prefix and is not reported, whatever arguments follow.
    When one of the prefixes exists as a file, that file is started instead of the uninstaller.
    This is the state after a successful plant, and it is reported with the name of the file.

    Whether Programs and Features or Settings passes the value to CreateProcess unchanged is not
    documented, so both unquoted rules are leads.

    REPLACEABLE FILES. The program the command starts, and the DLL a rundll32 or regsvr32 command
    loads, are measured when they lie outside -Path or do not exist. A file that exists under
    -Path is not repeated here: install-dir.user-writable already reports it.

    Rules:
      installer.uninstall-string-hijack    HIGH    Inferred   unquoted, a standard user can create
                                                               a prefix or replace the one that
                                                               exists, the uninstaller's manifest
                                                               asks for elevation
                                           MEDIUM  Inferred   the same without that manifest
      installer.uninstall-string-unquoted  MEDIUM  Inferred   unquoted, and a prefix exists as a file
                                                               that was not measured as replaceable
                                           LOW     Inferred   unquoted with a prefix, none of them
                                                               measured as creatable
      installer.uninstall-image-writable   HIGH    Confirmed  a standard user can replace the
                                                               uninstaller, and its manifest asks for
                                                               elevation
                                           MEDIUM  Confirmed  the same without that manifest, or the
                                                               uninstaller is missing and a standard
                                                               user can create it (Inferred when the
                                                               command is unquoted and has prefixes).
                                                               Inferred in all cases when a prefix
                                                               exists as a file and comes first
                                           MEDIUM  Inferred   only new files can be added beside an
                                                               uninstaller that asks for elevation;
                                                               which DLLs it loads was not measured
                                           LOW     Inferred   the same without that manifest
      installer.uninstall-dll-writable     MEDIUM  Confirmed  a standard user can replace or create
                                                               the DLL rundll32 / regsvr32 loads
      installer.uninstall-acl-unreadable   INFO    Skipped    the Uninstall key or an ACL could not
                                                               be read, so it was not judged

    These severities apply when the entry is tied to the audited target: its program, DLL or
    InstallLocation lies under -Path, or -Path lies inside its InstallLocation. An entry selected
    by name only is INFO with the host-state attribution.

    Writability is decided by SID and access mask (the well-known low-privilege groups and Domain
    Users), after inherit-only ACEs are dropped and denied rights removed. A NULL DACL counts as
    full access for everyone.

    Not covered: msiexec commands, commands that start a shell or script host, HKCU entries (same
    user), network paths, files under %SystemRoot%, a program or DLL path that holds a per-user
    variable, and a rundll32 or regsvr32 command whose DLL path has a space and no quotes.

.PARAMETER NameLike
    Optional. Substrings matched against the entry's DisplayName and key name. Without -NameLike
    and -Path every entry on the host is listed.

.PARAMETER Path
    The audited install directory or file. Ties an entry to the target; an entry tied this way is
    reported even when its name does not match -NameLike.

.EXAMPLE
    Test-TcpkUninstallStringHijack -NameLike 'Acme' -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike = @(), [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkUninstallStringHijack')) { return }

    $root = "$Path"
    if ($root -and (Test-Path -LiteralPath $root -PathType Leaf)) { $root = Split-Path -Parent $root }
    $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $elevated = @('requireAdministrator', 'highestAvailable')

    foreach ($e in @(Get-TcpkUninstallEntries)) {
        if ($e.Error) { $unread.Add("$($e.Key) ($($e.Error))"); continue }
        if (-not $e.Commands.Count) { continue }

        $cmds = [ordered]@{}
        foreach ($n in @($e.Commands.Keys)) { $cmds[$n] = Resolve-TcpkUninstallCommand $e.Commands[$n] }
        $started = @($cmds.Values | ForEach-Object { $_.Image; $_.Dll } | Where-Object { Test-TcpkLocalRootedPath $_ } | Select-Object -Unique)
        $tie = Resolve-TcpkUninstallTie -Entry $e -Started $started -TargetRoot $root

        $named = ($terms.Count -and ((Test-TcpkTermMatch -Text $e.DisplayName -Terms $terms) -or (Test-TcpkTermMatch -Text $e.Id -Terms $terms)))
        $survey = (-not $terms.Count -and -not $root)
        if (-not ($tie.By -or $named -or $survey)) { continue }

        $label = $e.DisplayName
        if (-not $label) { $label = $e.Id }
        $detail = ''
        if ($named) { $detail = "Uninstall entry '$label' matched a target term" }
        $tieText = 'none'
        if ($tie.By) { $tieText = $tie.By }
        $tag = "loader=uninstall:$(("$label" -replace '[,;|=]', '_').Trim()); target-tie=$tieText"

        # ---- unquoted command lines, one finding per value ----------------------------------
        foreach ($n in @($cmds.Keys)) {
            $c = $cmds[$n]
            if (-not $c.Slots.Count -and -not $c.Taken) { continue }
            $hit = Find-TcpkPlantablePrefix -Slots $c.Slots -Taken $c.Taken
            $ev = "value=$n; command=$($e.Commands[$n]); image=$($c.Image)"
            $fix = "Store the value with the program path in double quotes in $($e.Key) (value $n). If the vendor's installer writes it, fix the installer."
            if ($c.Taken) {
                $ev = "$ev; started-instead=$($c.Taken)"
                $fix = "$fix Find out what put '$($c.Taken)' there before anyone removes the product."
            }
            if ($hit.Slot) {
                $title = "Unquoted uninstall command with a prefix a non-admin can create: $label ($n)"
                $how = "tries '$($hit.Slot)' before '$($c.Image)', and the ACL of '$($hit.Dir)' lets a standard user create that file"
                $seen = 'the missing prefix'
                if ($hit.Slot -eq $c.Taken) {
                    $title = "Unquoted uninstall command that starts a file a non-admin can replace: $label ($n)"
                    $how = "starts '$($hit.Slot)', which exists, instead of '$($c.Image)', and a standard user can replace that file"
                    $seen = 'the existing prefix'
                }
                $level = Get-TcpkPeExecutionLevel -Path $c.Image
                $sev = 'MEDIUM'; $class = 'none-found'
                if ($elevated -contains $level) { $sev = 'HIGH'; $class = 'elevated' }
                $sa = Resolve-TcpkHostStateBasis -ImagePath $tie.Path -TargetRoot $tie.Root -ActionableSeverity $sev -Subject $e.Key -MatchDetail $detail
                New-TcpkFinding -Module 'os' -RuleId 'installer.uninstall-string-hijack' `
                    -Severity $sa.Severity -Confidence 'Inferred' `
                    -Title $title `
                    -File $e.Key `
                    -Evidence "$ev; plant-slot=$($hit.Slot); plant-dir=$($hit.Dir); $(@($hit.Grants | Select-Object -First 3) -join '; '); exec-level=$level; $tag; loader-class=$class" `
                    -Cwe @('CWE-428','CWE-732') `
                    -AttributionBasis $sa.Basis -Subject $sa.Subject `
                    -Description ("The Uninstall entry stores an unquoted path with a space. CreateProcess without an " +
                        "application name $how. It then runs as whoever removes the product, usually an " +
                        "administrator. Measured: the value, $seen and the ACL. Not verified: that " +
                        "Programs and Features or Settings passes the value to CreateProcess unchanged, so this is a lead.") `
                    -Fix $fix
            } else {
                $sev = 'LOW'
                $title = "Uninstall-string unquoted: $label ($n)"
                $note = 'None of the prefixes can be created by a standard user on this host.'
                if ($hit.Unread.Count) {
                    $ev = "$ev; acl-unread=$(@($hit.Unread | Select-Object -Unique) -join ',')"
                    $note = 'No prefix was measured as creatable by a standard user, but at least one ACL could not be read.'
                }
                $note = "$note The value becomes a hijack only on a host where one of those folders accepts new files from a standard user."
                if ($c.Taken) {
                    $sev = 'MEDIUM'
                    $title = "Unquoted uninstall command that starts another file than the uninstaller: $label ($n)"
                    $note = "'$($c.Taken)' exists on this host, and CreateProcess without an application name starts it " +
                        "instead of '$($c.Image)', as whoever removes the product. "
                    if ($hit.Unread.Count) { $note += 'At least one ACL could not be read, so whether a standard user can replace it was not settled. ' }
                    else { $note += 'A standard user cannot replace that file now. ' }
                    $note += 'What the file is and who created it was not measured. Not verified: that Programs and ' +
                        'Features or Settings passes the value to CreateProcess unchanged, so this is a lead.'
                }
                $sa = Resolve-TcpkHostStateBasis -ImagePath $tie.Path -TargetRoot $tie.Root -ActionableSeverity $sev -Subject $e.Key -MatchDetail $detail
                New-TcpkFinding -Module 'os' -RuleId 'installer.uninstall-string-unquoted' `
                    -Severity $sa.Severity -Confidence 'Inferred' `
                    -Title $title `
                    -File $e.Key -Evidence "$ev; prefixes=$(@(@($c.Slots) + $c.Taken | Where-Object { $_ }) -join ','); $tag" `
                    -Cwe @('CWE-428') `
                    -AttributionBasis $sa.Basis -Subject $sa.Subject `
                    -Description "The Uninstall entry stores an unquoted path with a space. $note" `
                    -Fix $fix
            }
        }

        # ---- the files the commands start, one finding per file -----------------------------
        $files = [ordered]@{}
        foreach ($n in @($cmds.Keys)) {
            $c = $cmds[$n]
            $isDll = ($c.Kind -eq 'dll')
            $f = $c.Image
            if ($isDll) { $f = $c.Dll }
            if (-not $f) { continue }
            if (-not (Test-TcpkLocalRootedPath $f)) {
                Write-Verbose "Test-TcpkUninstallStringHijack: $($e.Key) ${n}: '$f' is not a local absolute path; not measured"
                continue
            }
            if (Test-TcpkPathUnderTarget -Value "`"$f`"" -InstallDir $env:SystemRoot) { continue }
            $fk = "$isDll|$($f.ToLowerInvariant())"
            if (-not $files.Contains($fk)) {
                $files[$fk] = [pscustomobject]@{ File = $f; IsDll = $isDll; Values = @(); Sure = $false; Second = $true; Taken = $c.Taken }
            }
            $files[$fk].Values += $n
            # Nothing on this host shows where an unquoted path with spaces ends when the program
            # is missing.
            if ($isDll -or (-not $c.Slots.Count -and -not $c.Taken)) { $files[$fk].Sure = $true }
            # Second: in every command that names this file, another one that exists comes first.
            if (-not $c.Taken) { $files[$fk].Second = $false }
        }
        foreach ($x in @($files.Values)) {
            # install-dir.user-writable measures every file that exists under -Path.
            if ($Path -and (Test-Path -LiteralPath $x.File -PathType Leaf) -and
                (Test-TcpkPathUnderTarget -Value "`"$($x.File)`"" -InstallDir $Path)) { continue }

            $risk = Get-TcpkStartedFileRisk -Path $x.File -Program:(-not $x.IsDll)
            if (-not $risk.State) {
                if ($risk.Unread) { $unread.Add($risk.Unread) }
                continue
            }
            $level = ''
            if (-not $x.IsDll) { $level = Get-TcpkPeExecutionLevel -Path $x.File }
            $elev = ($elevated -contains $level)
            $addOnly = ($risk.State -eq 'folder-accepts-files')
            $guess = ($risk.State -eq 'missing' -and -not $x.Sure)

            $sev = 'MEDIUM'
            if ($elev -and -not $addOnly) { $sev = 'HIGH' } elseif ($addOnly -and -not $elev) { $sev = 'LOW' }
            $conf = 'Confirmed'
            if ($addOnly -or $guess -or $x.Second) { $conf = 'Inferred' }
            $sa = Resolve-TcpkHostStateBasis -ImagePath $tie.Path -TargetRoot $tie.Root -ActionableSeverity $sev -Subject $x.File -MatchDetail $detail

            $rule = 'installer.uninstall-image-writable'; $what = 'program'; $noun = 'uninstaller'
            $who = "It runs with the token of whoever removes the product; no elevation manifest was read from it, so it is elevated only when that user's shell is."
            if ($elev) { $who = "Its manifest asks for $level, so it runs with an administrator token when an administrator removes the product." }
            if ($x.IsDll) {
                $rule = 'installer.uninstall-dll-writable'; $what = 'DLL'; $noun = 'uninstall DLL'
                $who = 'rundll32 and regsvr32 load it with the token of whoever removes the product.'
            }
            $item = 'dir'
            if ($risk.State -eq 'replaceable') {
                $item = 'file'
                $title = "Non-admin can replace the ${noun}: $label"
                $how = 'replace it'
            } elseif ($risk.State -eq 'missing') {
                $title = "Non-admin can create the missing ${noun}: $label"
                $how = 'create it: the file does not exist and the nearest existing folder allows it'
            } else {
                $title = "Non-admin can add files beside the ${noun}: $label"
                $how = 'add files beside it, where Windows looks first for a DLL the program loads by name'
                $who = "$who Which DLLs the program loads by name was not measured, so this is a lead."
            }
            if ($x.Second) { $who = "$who The command is unquoted and '$($x.Taken)' exists, which CreateProcess starts first, so this is a lead." }
            elseif ($guess) { $who = "$who The command is unquoted and has spaces, so this path is one reading of it." }

            $class = 'none-found'
            if ($elev) { $class = 'elevated' }
            $ev = "values=$($x.Values -join ','); file=$($x.File); state=$($risk.State); item=$item; plant-dir=$($risk.Dir); $(@($risk.Grants | Select-Object -First 4) -join '; ')"
            if (-not $x.IsDll) { $ev = "$ev; exec-level=$level" }
            $ev = "$ev; $tag; loader-class=$class"
            if ($elev -and $sa.Established -and $conf -eq 'Confirmed') { $ev = "$ev; boundary=true" }
            New-TcpkFinding -Module 'os' -RuleId $rule `
                -Severity $sa.Severity -Confidence $conf `
                -Title $title -File $x.File -Evidence $ev `
                -Cwe @('CWE-732','CWE-427') `
                -AttributionBasis $sa.Basis -Subject $sa.Subject `
                -Description ("The machine-wide Uninstall entry $($e.Key) starts the $what '$($x.File)', and a standard " +
                    "user can $how. $who") `
                -Fix 'Keep the uninstaller and everything it loads in a folder only administrators can write, such as a folder under Program Files, and remove the Uninstall entry when its files are gone.'
        }
    }

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'os' -RuleId 'installer.uninstall-acl-unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "Uninstall locations that could not be read: $($u.Count)" `
            -File $u[0] -Evidence "count=$($u.Count); $(@($u | Select-Object -First 5) -join '; ')" `
            -Description 'The Uninstall key or the ACL of these files could not be read with the rights of this scan, so they were not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated to read the remaining ACLs.'
    }
}
