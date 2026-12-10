function Test-TcpkFolderAcls {
<#
.SYNOPSIS
    C05. Recursive ACL audit on a folder.

.DESCRIPTION
    Emits a finding for every item a standard user can write, the folder itself
    included: a file it can overwrite (WriteData, WriteDAC, WriteOwner) or a
    directory it can add a file to. Grants are read by SID and access mask.
    Evidence starts with item=dir or item=file.

    The items, the severity and the evidence are those of Test-TcpkInstallDirAcl,
    which describes them. An audit runs both on the same tree and keeps one
    finding per item.

.PARAMETER Path
    Folder, or a single file: then the file and the directory it sits in
    are measured, nothing else in that directory.

.EXAMPLE
    Test-TcpkFolderAcls -Path 'C:\ProgramData\Vendor'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkFolderAcls')) { return }
    $open = New-Object 'System.Collections.Generic.List[string]'
    $full = Get-TcpkAclFullPath -Path $Path
    $bar = Get-TcpkAclPathBar -Path $full
    if ($bar) {
        $open.Add("$full ($bar)")
        New-TcpkAclOpenFinding -Open $open -Root $full -Caller 'Test-TcpkFolderAcls'
        return
    }
    if (-not (Test-Path -LiteralPath $full)) { return }
    $lookup = New-TcpkAclLookup -Root (Get-TcpkLoadPointRoot -Path $full)
    $items = @(Get-TcpkAclTreeItems -Path $full -Open $open)
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $n = 0
    foreach ($e in $items) {
        $n++
        if (Test-TcpkCheckBudgetExpired) {
            $open.Add("$($items.Count - $n + 1) of $($items.Count) items (time budget)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$full (permissions, after $($n - 1) items)"
            break
        }
        Write-TcpkHeartbeat -Component 'folder-acl' -Index $n -Total $items.Count -Current $e.Name
        # One item must not end the check: .NET throws on a path that is too long, for example.
        try {
            $r = Get-TcpkItemWriteGrants -Path $e.Path -Directory:$e.Directory
            if (-not $r.Ok) { $unread.Add($e.Path); continue }
            $grants = @($r.Grants | Where-Object { $_ })
            if (-not $grants.Count) { continue }
            $g = Get-TcpkAclItemGrade -Item $e -Lookup $lookup -Open $open
            New-TcpkWritableItemFinding -RuleId 'acl.user-writable' -Title "User-writable: $($e.Name)" -Item $e -Grants $grants -Grade $g
        } catch { $open.Add("$($e.Path) ($($_.Exception.Message))") }
    }
    Add-TcpkAclUnread -Open $open -Paths $unread.ToArray()
    New-TcpkAclOpenFinding -Open $open -Root $full -Caller 'Test-TcpkFolderAcls'
}
