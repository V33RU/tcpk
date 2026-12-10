function Test-TcpkTaskDllTargets {
<#
.SYNOPSIS
    DLLs of the audited application that a scheduled task loads under another account, when a standard
    user can replace or create the file.

.DESCRIPTION
    A task does not have to start a program of its own. Its action can be rundll32.exe or regsvr32.exe
    with a DLL as argument, or a COM handler: a class whose DLL the task scheduler loads. The DLL runs
    with the account of the task, and Test-TcpkServiceBinaryAcl sees only rundll32.exe.

    The check looks at enabled tasks that run as LocalSystem, as a service account or another named
    account, or with the highest run level, and whose DLL is inside -Path. It asks whether a standard user
    can overwrite the file, remove it and create another, or create it when it is missing. A task that is
    named like the product and loads a DLL from somewhere else is not reported.

    WHAT IS MEASURED. The action, its arguments and principal from the task scheduler, the class
    registration in HKLM for a COM handler, and the permissions of the file and its directory by SID and
    access mask.

    SEVERITY
      scheduled-task.dll-target-plantable  HIGH, Confirmed, with boundary=true in Evidence. Inferred
                                           without it when the file rests on something that is not
                                           established; Evidence names it in unverified= (a DLL given
                                           without a directory, which is taken from the working
                                           directory of the task, or a class with a second server).
      scheduled-task.dll-not-evaluated     INFO. Commands of the target whose DLL was not looked at.

    DEFAULT PERMISSIONS. Windows lets standard users create files below ProgramData and folders in a
    volume root. A DLL that is missing there is reported with acl=windows-default in Evidence. A DLL that
    exists there is protected by those permissions and is not reported.

    NOT REPORTED HERE
      * A task that runs as the scanning user, or as a group of ordinary users, without the highest run
        level: the DLL runs with the rights of whoever could plant it.
      * A protected DLL in a directory that accepts new files. rundll32.exe and the task scheduler are not
        known to search that directory for what the DLL imports. Test-TcpkPhantomDlls and
        Test-TcpkDllSideload report such imports as leads.
      * The program a task starts: Test-TcpkServiceBinaryAcl.

    LIMITS
      * A standard user sees only the tasks it may read. Run elevated for a complete list.
      * A DLL argument without a file extension, or an unquoted path with spaces, is not parsed and is
        listed as not evaluated.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one DLL.

.EXAMPLE
    Test-TcpkTaskDllTargets -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkTaskDllTargets')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    $only = ''
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName; $only = $item.FullName }

    $idx = Get-TcpkLoaderHostIndex
    $t = Get-TcpkTargetCommandDlls -Root $root -Source 'task' -HostIndex $idx
    $open = New-Object 'System.Collections.Generic.List[string]'
    if ("$($idx.Tasks)" -ne 'evaluated') { $open.Add("scheduled tasks: list $($idx.Tasks)") }
    foreach ($u in @($t.Unread)) { if ($u) { $open.Add("$u") } }

    foreach ($grp in @(Get-TcpkCommandDllFiles -Items $t.Items -Only $only)) {
        $f = Get-TcpkStartedFileFacts -Path $grp.Path -What "task $($grp.Top.Name)" -Open $open
        if (-not $f) { continue }
        $how = "with $($grp.Top.How).exe"
        if ($grp.Top.How -eq 'com-handler') { $how = "as COM handler $($grp.Top.Clsid)" }
        $r = Get-TcpkCommandDllReport -Group $grp -Facts $f -Root $root -HostToken "tasks:$($idx.Tasks)"
        $title = "Scheduled task loads a DLL a standard user can replace: $($r.Leaf)"
        if ($f.State -eq 'missing') { $title = "Scheduled task loads a missing DLL a standard user can create: $($r.Leaf)" }
        New-TcpkFinding -Module 'os' -RuleId 'scheduled-task.dll-target-plantable' -Severity $r.Severity -Confidence $r.Confidence `
            -Title $title -File $grp.Path -Evidence $r.Evidence -Cwe @('CWE-732', 'CWE-427') `
            -Description "Scheduled task '$($grp.Top.Name)' loads $($grp.Path) $how. $($f.Text) $($r.Runs)$($f.Stock)$($r.Tail)" `
            -Fix 'Install the DLL in a directory only administrators can write (Program Files) and name it in the task by its full path, in quotes. Remove write access for standard users from the file and its directory. Delete the task when the DLL is gone.' `
            -AttributionBasis $r.Basis -Subject $grp.Path -Dimension 'task-dll-target' -ObsValue $f.State -Basis $r.Observed
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkTaskDllTargets'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'scheduled-task.dll-not-evaluated' `
            -Title 'DLLs loaded by scheduled tasks: not everything could be evaluated' -File $root `
            -Description 'These tasks, commands or permissions were not read, so nothing is known about the DLLs behind them. That is not a clean result. A file on a share is never opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on, and look at the listed commands by hand.' `
            -Subject $root -Dimension 'task-dll-coverage'
    }
}
