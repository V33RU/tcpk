function Test-TcpkProgramDataAcls {
<#
.SYNOPSIS
    C13. World-writable app data dirs under %ProgramData% / %PUBLIC% (EoP / TOCTOU).

.DESCRIPTION
    Apps frequently create a data directory under C:\ProgramData\<Vendor> or
    C:\Users\Public\<Vendor> and leave it writable by all users so the
    unprivileged UI can write there. If a privileged component (service,
    elevated updater, SYSTEM scheduled task) later reads or executes content
    from that directory, a standard user can plant a malicious file, swap a
    binary, or win a symlink/TOCTOU race -> privilege escalation.

    Looks at the first-level directories under %ProgramData% and %PUBLIC% whose
    name matches, and at the directories below them. Reported is the first
    directory on each way down that a standard user can add a file to, and every
    writable directory below it that holds code. Read by SID and access mask
    (WriteData/AddFile on the directory itself; InheritOnly ACEs and a deny of
    that right are honoured). Junctions are not followed. Evidence starts with
    item=dir.

    SEVERITY follows who runs or loads the files in the directory, as in
    Test-TcpkInstallDirAcl: HIGH when an enabled service, a privileged task, a COM
    server or an elevation manifest does (boundary=true when that is established)
    or when the search for one was incomplete (loader-lookup=incomplete), MEDIUM
    for other code, LOW for a directory without code.

    Windows itself lets Users create files in every directory below %ProgramData%.
    A directory with just that grant is INFO (acl=windows-default), unless a
    privileged program is in it. So is one without code below %PUBLIC%, which is
    there for every user to write.

    A matching first-level directory that refuses new files but passes write on
    its files down to a standard user (an object-inherit ACE) is reported with
    item=files: HIGH when files in it were measured overwritable (writable-files=
    lists them), MEDIUM Inferred when no file there now carries the grant.

    acl.programdata-not-evaluated (INFO) names what was not measured.

    LIMIT. The directory is found by its name. Nothing else ties it to the
    application.

.PARAMETER NameLike
    Vendor / product substring to match the directory name.

.EXAMPLE
    Test-TcpkProgramDataAcls -NameLike 'Vendor'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike)

    if (-not $script:TcpkProgramDataFileCap) { $script:TcpkProgramDataFileCap = 2000 }
    if (-not $script:TcpkProgramDataDirCap) { $script:TcpkProgramDataDirCap = 2000 }

    if (-not (Assert-TcpkWindows 'Test-TcpkProgramDataAcls')) { return }

    $terms = Get-TcpkNameTerms -NameLike $NameLike
    if (-not $terms.Count) { return }

    $open = New-Object 'System.Collections.Generic.List[string]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $public = Join-Path $env:SystemDrive 'Users\Public'
    $bases = @($env:ProgramData, $public) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($base in $bases) {
        $dirs = Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-TcpkTermMatch -Text $_.Name -Terms $terms }
        foreach ($d in $dirs) {
            if (Test-TcpkCheckBudgetExpired) {
                $open.Add("$($d.FullName) (time budget)")
                Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($d.FullName) (permissions)"
                continue
            }
            $link = Resolve-TcpkAclLink -Item $d -Open $open
            if ($link.Skip) { continue }
            $r = Get-TcpkItemWriteGrants -Path $d.FullName -Directory
            $topRead = [bool]$r.Ok
            $top = @()
            if ($topRead) { $top = @($r.Grants | Where-Object { $_ } | Select-Object -Unique) } else { $unread.Add($d.FullName) }

            # Directories that take a file from a standard user, from the top down. A directory below a
            # writable one normally inherits the grant and adds nothing unless it holds code.
            $lookup = New-TcpkAclLookup -Root $d.FullName
            $writable = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $n = 0
            foreach ($e in @(Get-TcpkAclTreeItems -Path $d.FullName -DirectoryOnly -Max $script:TcpkProgramDataDirCap -Open $open)) {
                $n++
                if ($n -gt $script:TcpkProgramDataDirCap -or (Test-TcpkCheckBudgetExpired)) {
                    $open.Add("directories below $($d.FullName) after the first $($n - 1)")
                    Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($d.FullName) (permissions, after $($n - 1) directories)"
                    break
                }
                # One directory must not end the check: .NET throws on a path that is too long, for example.
                try {
                    $grants = $top
                    if ($n -gt 1) {
                        $r = Get-TcpkItemWriteGrants -Path $e.Path -Directory
                        if (-not $r.Ok) { $unread.Add($e.Path); continue }
                        $grants = @($r.Grants | Where-Object { $_ } | Select-Object -Unique)
                    }
                    if (-not $grants.Count) { continue }
                    [void]$writable.Add($e.Path)
                    $g = Get-TcpkAclItemGrade -Item $e -Lookup $lookup -Shared:($base -eq $public) -Open $open
                    if ($n -gt 1 -and -not $g.HoldsCode -and $writable.Contains([System.IO.Path]::GetDirectoryName($e.Path))) { continue }
                    New-TcpkFinding -Module 'os' -RuleId 'acl.programdata-user-writable' `
                        -Severity $g.Severity -Confidence $g.Confidence `
                        -Title "User-writable app data dir: $($e.Path)" `
                        -File $e.Path -Evidence (@(@('item=dir') + $grants + @($g.Tokens)) -join '; ') -Cwe @('CWE-732','CWE-367') `
                        -Description "$($g.Text) The directory was found by its name. A privileged process that reads data from here can also be misled by a planted file or a link; which process reads it was not measured." `
                        -Fix 'Remove inherited write for standard users; grant write only to the specific identity that needs it, and have privileged readers validate file ownership + signature before use.' `
                        -Subject $e.Path -Dimension 'programdata-dir-write' -ObsValue "$($grants -join ', ')"
                } catch { $open.Add("$($e.Path) ($($_.Exception.Message))") }
            }
            if ($topRead -and -not $top.Count) {
                # The directory refuses new files, but files created in it may still inherit
                # write for a standard user (an object-inherit ACE that is InheritOnly on the
                # directory). Those files are what a privileged reader opens.
                $fi = Get-TcpkInheritedFileWriteGrants -Path $d.FullName
                if (-not $fi.Ok) { $unread.Add($d.FullName); continue }
                $fg = @($fi.Grants | Where-Object { $_ } | Select-Object -Unique)
                if ($fg.Count) {
                    # The ACE says what a NEW file gets. Whether the files there now can be
                    # overwritten is read file by file: an application that sets its own
                    # descriptor, or a file created before the ACE, does not carry it.
                    $wFiles = New-Object 'System.Collections.Generic.List[string]'
                    $n = 0
                    foreach ($f in @(Get-TcpkChildItemSafe -Path $d.FullName -File | Select-Object -First ($script:TcpkProgramDataFileCap + 1))) {
                        $n++
                        if ($n -gt $script:TcpkProgramDataFileCap -or (Test-TcpkCheckBudgetExpired)) {
                            $open.Add("files below $($d.FullName) after the first $($n - 1)")
                            break
                        }
                        if ((Resolve-TcpkAclLink -Item $f -Root $d.FullName -Open $open).Skip) { continue }
                        $fr = Get-TcpkItemWriteGrants -Path $f.FullName
                        if (-not $fr.Ok) { $unread.Add($f.FullName); continue }
                        if (@($fr.Grants | Where-Object { $_ }).Count) {
                            $wFiles.Add($f.FullName)
                            if ($wFiles.Count -ge 5) { break }
                        }
                    }
                    if ($wFiles.Count) {
                        New-TcpkFinding -Module 'os' -RuleId 'acl.programdata-user-writable' `
                            -Severity 'HIGH' -Confidence 'Confirmed' `
                            -Title "Files in app data dir are user-writable: $($d.FullName)" `
                            -File $d.FullName -Evidence ('item=files; ' + ($fg -join '; ') + '; writable-files=' + ($wFiles -join ',')) -Cwe @('CWE-732','CWE-367') `
                            -Description 'A standard user cannot add a file to this directory, but the files in it inherit write access for a standard user, and the files listed in the Evidence were measured overwritable. If a privileged process reads, loads or executes one of them, that is privilege escalation. Confirm which privileged component reads them.' `
                            -Fix 'Remove the object-inherit write grant for standard users from this directory and reset the ACL of the files already in it; grant write only to the identity that needs it.'
                    } else {
                        New-TcpkFinding -Module 'os' -RuleId 'acl.programdata-user-writable' `
                            -Severity 'MEDIUM' -Confidence 'Inferred' `
                            -Title "Files created in app data dir inherit user write: $($d.FullName)" `
                            -File $d.FullName -Evidence ('item=files; ' + ($fg -join '; ') + '; writable-files=none-found') -Cwe @('CWE-732','CWE-367') `
                            -Description 'A standard user cannot add a file to this directory, but a file created in it inherits write access for a standard user. No file there now was measured overwritable (the directory is empty, or the application sets its own descriptor on what it writes). If the application or a later version creates a file here without its own descriptor, that file is overwritable by a standard user, and a privileged reader of it is privilege escalation. Confirm what the application writes here and its ACL after a normal run.' `
                            -Fix 'Remove the object-inherit write grant for standard users from this directory; grant write only to the identity that needs it.'
                    }
                }
            }
        }
    }
    Add-TcpkAclUnread -Open $open -Paths $unread.ToArray()
    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkProgramDataAcls'
    if ($o) {
        New-TcpkFinding -Module 'os' -RuleId 'acl.programdata-not-evaluated' @o `
            -Title 'App data directories: not everything could be measured' -File "$($env:ProgramData)" `
            -Description 'Whether a standard user can write these directories or files is not known. That is not a clean result. Run the check elevated.' `
            -Subject "$($env:ProgramData)" -Dimension 'programdata-acl-coverage'
    }
}
