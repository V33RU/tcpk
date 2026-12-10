function Test-TcpkInstallDirAcl {
<#
.SYNOPSIS
    C01. Non-admin-writable files in an admin-installed directory.

.DESCRIPTION
    Walks the path, the directory itself included, and reports every file a
    standard user can overwrite (WriteData, WriteDAC, WriteOwner) and every
    directory a standard user can add a file to (WriteData/AddFile, or WriteDAC /
    WriteOwner on it). Grants are read by SID and access mask against the
    low-privilege groups (Everyone, Authenticated Users, Users, INTERACTIVE and
    the other well-known low-privilege SIDs), so the check works on non-English
    Windows and does not count WriteAttributes as a write. A deny of the needed
    right removes the grant. Junctions are not followed; a link to a share is not
    opened.

    SEVERITY follows who runs or loads the item: the enabled services, privileged
    scheduled tasks, COM registrations and elevation manifests of this host. For a
    directory, the files in it are asked.
      HIGH    such a process uses it. Confirmed with boundary=true in Evidence when
              that is established, else Inferred. Inferred too for a library or
              module that can be replaced and that such a process may load at run
              time (a .NET assembly, a plugin below the program, a class path).
              Also code for which none was found when the search was not complete
              (loader-lookup=incomplete).
      MEDIUM  code for which a complete search found no such process.
      LOW     data, and a directory without code. Also a directory whose
              privileged programs take no DLL from it (plant-blocked=).
      INFO    a directory with the permissions Windows sets in that place
              (acl=windows-default) and no privileged program in it.

    RULES
      install-dir.user-writable         as above. Evidence starts with item=dir or
                                        item=file, which the attack graph uses to
                                        tell a writable directory from a writable
                                        file inside it.
      install-dir.user-replaceable-dir  a lead (Inferred): the directory with the
                                        code is protected, but a standard user can
                                        rename it or a directory above it and create
                                        another one under that name.
      acl.not-evaluated                 INFO. What was not measured. A target that
                                        was unpacked for the scan (.msi, .msix, .zip)
                                        gives only this record: the permissions of
                                        the copy are not those of the installation.

.PARAMETER Path
    Directory, or a single file: then the file and the directory it sits in
    are measured, nothing else in that directory.

.EXAMPLE
    Test-TcpkInstallDirAcl -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkInstallDirAcl')) { return }
    $open = New-Object 'System.Collections.Generic.List[string]'
    $full = Get-TcpkAclFullPath -Path $Path
    $bar = Get-TcpkAclPathBar -Path $full
    if ($bar) {
        $open.Add("$full ($bar)")
        New-TcpkAclOpenFinding -Open $open -Root $full -Caller 'Test-TcpkInstallDirAcl'
        return
    }
    if (-not (Test-Path -LiteralPath $full)) { return }
    $lookup = New-TcpkAclLookup -Root (Get-TcpkLoadPointRoot -Path $full)
    $items = @(Get-TcpkAclTreeItems -Path $full -Open $open)
    # Directories that hold code and take no new file from a standard user: path -> files.
    $guarded = [ordered]@{}
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $n = 0
    foreach ($e in $items) {
        $n++
        if (Test-TcpkCheckBudgetExpired) {
            $open.Add("$($items.Count - $n + 1) of $($items.Count) items (time budget)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$full (permissions, after $($n - 1) items)"
            break
        }
        Write-TcpkHeartbeat -Component 'install-dir-acl' -Index $n -Total $items.Count -Current $e.Name
        # One item must not end the check: .NET throws on a path that is too long, for example.
        try {
            $r = Get-TcpkItemWriteGrants -Path $e.Path -Directory:$e.Directory
            if (-not $r.Ok) { $unread.Add($e.Path) }
            $grants = @()
            if ($r.Ok) { $grants = @($r.Grants | Where-Object { $_ }) }
            if ($e.Directory) { if ($r.Ok -and -not $grants.Count -and -not $e.LinkTo) { $guarded[$e.Path] = New-Object 'System.Collections.Generic.List[string]' } }
            else {
                $dir = [System.IO.Path]::GetDirectoryName($e.Path)
                if ($guarded.Contains($dir) -and @('program', 'library', 'module', 'script') -contains (Get-TcpkAclFileRole -Path $e.Path)) { $guarded[$dir].Add($e.Path) }
            }
            if (-not $grants.Count) { continue }
            $g = Get-TcpkAclItemGrade -Item $e -Lookup $lookup -Open $open
            New-TcpkWritableItemFinding -RuleId 'install-dir.user-writable' -Title "User-writable item in admin install context: $($e.Name)" -Item $e -Grants $grants -Grade $g
        } catch { $open.Add("$($e.Path) ($($_.Exception.Message))") }
    }
    $dirs = @(foreach ($k in @($guarded.Keys)) { if ($guarded[$k].Count) { [pscustomobject]@{ Path = $k; Files = $guarded[$k].ToArray() } } })
    if ($dirs.Count) {
        try { Get-TcpkDirSwapFindings -Dirs $dirs -Lookup $lookup -Open $open } catch { $open.Add("whether protected directories can be replaced as a whole ($($_.Exception.Message))") }
    }
    Add-TcpkAclUnread -Open $open -Paths $unread.ToArray()
    New-TcpkAclOpenFinding -Open $open -Root $full -Caller 'Test-TcpkInstallDirAcl'
}
