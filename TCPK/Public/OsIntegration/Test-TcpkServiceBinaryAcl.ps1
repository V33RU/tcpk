function Test-TcpkServiceBinaryAcl {
<#
.SYNOPSIS
    C18. Service / scheduled-task image or its directory writable by a standard user (EoP).

.DESCRIPTION
    Complements Test-TcpkServicePermissions (which checks the service *config*
    SDDL). This checks what the service or task RUNS:

      item=dir   a standard user can add a file to the directory the image runs
                 from. Windows searches that directory before the system
                 directory for every DLL that is not a KnownDLL, so a DLL planted
                 beside the image loads into the process. When the image itself is
                 missing, the same right (or, when the directory is missing too,
                 the right to create it) lets the user create the image. With Full
                 control, or the right to change the DACL or owner of the
                 directory, the user can also replace a file in it. The directory
                 of a script (.bat, .cmd) is reported only then: a script loads no
                 DLL from its own directory.
      item=file  a standard user can overwrite the image file, or delete it and
                 create another under its name, and its directory is not
                 reported. When it is, the directory's finding names the file in
                 image-writable= instead of a second finding.

    Test-TcpkInstallDirAcl lists writable files and directories under -Path
    without saying what runs them. This check names the service or task and the
    account.

    Images come from Win32_Service and the Task Scheduler COM interface, so the
    check does not depend on the display language. Only images that run as
    someone other than the standard user who writes the file are considered:
    LocalSystem, a service account, another named account, or an administrator's
    token. A disabled service or task, and a task that runs as the scanning user
    or as ordinary users at the limited run level, is not reported.

    Writability is decided by SID and access mask: localized group names work,
    WriteAttributes and the right to create a subdirectory beside the image do
    not count, inherit-only entries do not count, and a deny removes the right. A
    missing (NULL) DACL is full access for everyone. A grant to ALL APPLICATION
    PACKAGES alone does not count: it gives a standard user nothing.

    HIGH when the image is under -Path. An image elsewhere that only matches a
    name term is host state: INFO, not attributed to the target. One finding per
    directory or file, naming every service and task that runs from it.

.PARAMETER NameLike
    Substrings matched against the service or task name, the service display
    name and command line, and the image path. An image under -Path is always
    included. No term (or '*') includes every service and privileged task.

.PARAMETER Path
    The audited target's install root.

.EXAMPLE
    Test-TcpkServiceBinaryAcl -NameLike Acme -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike = @(), [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkServiceBinaryAcl')) { return }

    $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
    $root = "$Path"
    if ($root) { try { $root = (Get-Item -LiteralPath $root -Force -ErrorAction Stop).FullName } catch { $root = "$Path" } }

    $sel = Get-TcpkPrivilegedImages -Terms $terms -TargetRoot $root
    if ($sel.HostToken -ne 'services:evaluated,tasks:evaluated') {
        Write-Verbose "Test-TcpkServiceBinaryAcl: service or task list incomplete ($($sel.HostToken)); images not listed were not checked"
    }

    # One group per measured object. Several services often share one directory.
    $groups = [ordered]@{}
    $addTo = {
        param([string]$Item, [string]$Object, $Rec, $Access, [string]$Anchor, $FileAccess, [bool]$IsProcess)
        $k = "$Item|$($Rec.UnderTarget)|$Object"
        if (-not $groups.Contains($k)) {
            $groups[$k] = [pscustomobject]@{
                Item = $Item; Object = $Object; Under = $Rec.UnderTarget; Access = $Access; Anchor = $Anchor
                Images   = (New-Object 'System.Collections.Generic.List[object]')
                Contexts = (New-Object 'System.Collections.Generic.List[object]')
            }
        }
        $groups[$k].Images.Add([pscustomobject]@{ Path = $Rec.Image; Exists = $Rec.Exists; IsProcess = $IsProcess; FileGrants = @($FileAccess.Grants | Where-Object { $_ }); Recreate = [bool]$FileAccess.CanReplace })
        foreach ($c in $Rec.Contexts) { $groups[$k].Contexts.Add($c) }
    }

    $dirCache = @{}
    foreach ($rec in $sel.Images) {
        $img = "$($rec.Image)"
        $dir = Get-TcpkImageParentDir -Path $img
        if (-not $dir) { continue }

        # The directory: FILE_ADD_FILE on it, or FILE_ADD_SUBDIRECTORY on the nearest existing
        # ancestor when it is missing.
        if (-not $dirCache.ContainsKey($dir)) {
            $near = Get-TcpkNearestExistingDir -Dir $dir
            $need = 'AddFile'
            if ($near -ne $dir) { $need = 'AddSubdirectory' }
            $acc = $null
            if ($near) { $acc = Get-TcpkStandardUserWrites -Path $near -Need $need }
            if (-not $acc -or -not $acc.Ok) { Write-Verbose "Test-TcpkServiceBinaryAcl: ACL for '$dir' could not be read; directory skipped" }
            $anchor = ''
            if ($near -ne $dir) { $anchor = Resolve-TcpkPathCase -Path $near }
            $dirCache[$dir] = [pscustomobject]@{ Access = $acc; Anchor = $anchor }
        }
        $d = $dirCache[$dir]

        # The file.
        $file = $null
        if ($rec.Exists) {
            $file = Get-TcpkStandardUserWrites -Path $img -Need 'Overwrite'
            if (-not $file.Ok) { Write-Verbose "Test-TcpkServiceBinaryAcl: ACL of '$img' could not be read; file skipped" }
        }

        # A script (.bat, .cmd) runs in an interpreter whose own directory is the one searched for
        # DLLs. A file added beside an existing script loads nowhere, so its directory matters
        # only when the script itself can be replaced through it.
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($img).ToLowerInvariant() } catch { $ext = '' }
        $isProc = ($script:TcpkProcessImageExts -contains $ext)
        $dirCounts = ($d.Access -and $d.Access.Ok -and @($d.Access.Grants).Count -gt 0)
        if ($dirCounts -and $rec.Exists -and -not $isProc) { $dirCounts = [bool]$d.Access.CanReplace }
        if ($dirCounts) { & $addTo 'dir' $dir $rec $d.Access $d.Anchor $file $isProc }
        elseif ($file -and @($file.Grants).Count) { & $addTo 'file' $img $rec $file '' $file $isProc }
    }

    foreach ($grp in $groups.Values) {
        $ctxs = $grp.Contexts.ToArray()
        $sum = Get-TcpkLoaderContextSummary -Contexts $ctxs
        $svc = @($ctxs | Where-Object { $_.Kind -eq 'service' })
        $ruleId = 'taskbin.user-writable'
        $named = $ctxs
        $kindText = 'Scheduled task'
        if ($svc.Count) { $ruleId = 'servicebin.user-writable'; $named = $svc; $kindText = 'Service' }
        $names = @($named | ForEach-Object { "$($_.Name)" } | Select-Object -Unique)
        $ctx = "$kindText '$($names[0])'"
        $others = @($ctxs | ForEach-Object { $_.Tag } | Select-Object -Unique).Count - 1
        $who = $ctx
        if ($others -gt 0) { $who = "$ctx (and $others more)" }

        $imgs = @($grp.Images | ForEach-Object {
            $p = Resolve-TcpkPathCase -Path $_.Path
            if ($_.Exists) { $p } else { "$p(missing)" }
        } | Select-Object -Unique)
        $allMissing = (@($grp.Images | Where-Object { $_.Exists }).Count -eq 0)
        $object = Resolve-TcpkPathCase -Path $grp.Object
        $leaf = Get-TcpkImageLeaf -Path $object
        $runAs = switch ($sum.Class) {
            'system'          { 'LocalSystem' }
            'service-account' { 'a separate service or user account' }
            default           { "an administrator's token when an administrator runs it" }
        }

        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($grp.Item)")
        $ev.Add("image=$($imgs -join ',')")
        $open = @()
        if ($grp.Item -eq 'dir') {
            $open = @($grp.Images | Where-Object { $_.FileGrants.Count } | ForEach-Object { "$(Resolve-TcpkPathCase -Path $_.Path) ($($_.FileGrants -join ', '))" })
        }
        if ($open.Count) { $ev.Add("image-writable=$($open -join ', ')") }
        $ev.Add("loader=$($sum.Token)")
        $ev.Add("loader-class=$($sum.Class)")
        $ev.Add("loader-host=$($sel.HostToken)")
        if ($grp.Item -eq 'dir') { $ev.Add("plant-dir=$object") }
        if ($grp.Anchor) { $ev.Add("create-under=$($grp.Anchor)") }
        # Only for the target's own images: the boundary of an unrelated service on the scan host
        # is not a fact about the target.
        if ($grp.Under) { $ev.Add('boundary=true') }
        foreach ($x in $grp.Access.Grants) { $ev.Add($x) }

        if ($grp.Item -eq 'file') {
            $title = "$who runs an image a standard user can overwrite: $leaf"
            $how = "overwrite '$object', or take over its DACL or owner and then overwrite it"
            if ($grp.Access.CanReplace) {
                $title = "$who runs an image a standard user can replace: $leaf"
                $how = "delete '$object' and create another file under its name"
            }
            $desc = "A standard user can $how. The image runs as $runAs, so the replacement runs as that account at the next start, which crosses a privilege boundary."
        } elseif ($allMissing) {
            $shown = Get-TcpkImageLeaf -Path $grp.Images[0].Path
            $how = "can add files to '$object'"
            if ($grp.Anchor) {
                # The whole path: File names the ancestor, which other missing images may share.
                $shown = Resolve-TcpkPathCase -Path $grp.Images[0].Path
                $how = "can create the missing directory '$object' (it may add a subdirectory to '$($grp.Anchor)')"
            }
            $title = "$who starts a missing image a standard user can create: $shown"
            $desc = "The registered image does not exist on this host and a standard user $how. A file created at that path runs as $runAs at the next start, which crosses a privilege boundary."
        } else {
            $canDo = 'add files to'
            if ($grp.Access.CanReplace) { $canDo = 'replace files in' }
            $title = "$who runs from a directory a standard user can ${canDo}: $leaf"
            $desc = "A standard user can add files to '$object', the directory the image runs from."
            if (@($grp.Images | Where-Object { $_.Exists -and $_.IsProcess }).Count) {
                $desc += " Windows searches that directory before the system directory for every DLL that is not a KnownDLL, so a DLL planted there under a name the process loads runs as $runAs at the next start, which crosses a privilege boundary."
            }
            if ($grp.Access.CanReplace) {
                $desc += " The grant also covers deleting files in the directory, or changing its DACL or owner, which leads to that. The user can delete or rename the image and create another under its name, which runs as $runAs at the next start and crosses a privilege boundary."
            } elseif (-not $open.Count) {
                $desc += ' This right alone does not overwrite the existing image.'
            }
            if ($open.Count) {
                $how = 'overwritten directly'
                if (-not @($grp.Images | Where-Object { $_.FileGrants.Count -and -not $_.Recreate }).Count) { $how = 'deleted and created again' }
                $desc += " An image file in it can also be $how (image-writable in the evidence)."
            }
        }

        # File is the object whose ACL was read, so the verify step built from it works: for a
        # missing directory that is the ancestor. Subject stays the directory itself.
        $measured = $object
        if ($grp.Anchor) { $measured = $grp.Anchor }
        $first = '"' + $grp.Images[0].Path + '"'
        $sa = Resolve-TcpkHostStateBasis -ImagePath $first -TargetRoot $root -ActionableSeverity 'HIGH' -Subject $object -MatchDetail "$ctx matched target term"
        New-TcpkFinding -Module 'os' -RuleId $ruleId `
            -Severity $sa.Severity -Confidence 'Confirmed' `
            -Title $title `
            -File $measured -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-732','CWE-276','CWE-269') `
            -Description $desc `
            -AttributionBasis $sa.Basis -Subject $sa.Subject `
            -Fix 'Restrict the image and its directory to admin-only write (inherit from Program Files) and remove explicit grants to non-admin groups. Delete a registration whose image no longer exists.'
    }
}
