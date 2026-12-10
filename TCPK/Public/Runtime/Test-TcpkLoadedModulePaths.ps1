function Test-TcpkLoadedModulePaths {
<#
.SYNOPSIS
    E10. Modules of a live process that a standard user can replace, or that came from a share.

.DESCRIPTION
    Reads the list of modules of the process, 32-bit and 64-bit, and looks at where each one
    outside the directories of Windows came from: %SystemRoot%\System32, SysWOW64, WinSxS and
    Microsoft.NET, and %ProgramFiles%\WindowsApps. Those are compared as path prefixes, so a
    folder that is only called System32 is checked like any other. The program itself is left to
    the checks of the files on disk.

      loaded.non-system-path          a standard user can put other content in a loaded module
                                      (how=overwrite, how=swap), or cannot but can add files to the
                                      directory it came from (how=add, one finding per directory)
      loaded.network-path             modules came from a network share. A lead: who controls the
                                      server is not measured, and nothing on the share is opened
      loaded.cwd-network              the current directory of the process is on a share. Windows
                                      looks there, after its own directories, for a DLL that is
                                      loaded by name. A lead about this instance
      loaded.non-system-path-checked  INFO     the modules nobody else can write
      loaded.acl-unreadable           Skipped  modules whose ACL was not read
      loaded.module-list-incomplete   Skipped  the list of modules was not read, or only a part
      loaded.budget-exhausted         Skipped  the time budget of the check ran out

    Severity of loaded.non-system-path follows the account the process runs as, read from its token:

                                                          how=overwrite,swap  how=add
      LocalSystem, a service account, or a program that
      always runs elevated (manifest or scheduled task)   HIGH Confirmed      MEDIUM Inferred
      the user who starts it, elevated by choice or not   MEDIUM Confirmed    LOW Inferred
      account not read                                    HIGH Inferred       MEDIUM Inferred

    That is how=add for the directory of the program, which Windows searches first for a DLL loaded by
    name. It searches others only when the program asks for it: one step lower for a directory below
    that of the program, INFO for any other. Every folder below ProgramData lets users add files.

    A standard user is a member of the groups every user is in. A module in the profile of one user
    that a process of another account has loaded is checked for that user too. That is Confirmed when
    the user is not an administrator of this host. It is Inferred, without a boundary, for an
    administrator, who has those rights already, and when that was not established. When both are the same
    person it is a LOW finding for a program that always runs elevated, because Windows does not treat
    the step to the administrator token as a security boundary, and none for any other program.

    Who can write is decided by SID and access mask, as in Test-TcpkInstallDirAcl.

.PARAMETER ProcessName
    Name of the running process (no .exe).

.PARAMETER ProcessId
    PID of the running process.

.EXAMPLE
    Test-TcpkLoadedModulePaths -ProcessName 'acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName='ByName')][string]$ProcessName,
        [Parameter(Mandatory, ParameterSetName='ById')][int]$ProcessId
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkLoadedModulePaths')) { return }
    $procs = @(if ($PSCmdlet.ParameterSetName -eq 'ByName') {
        Get-TcpkProcess -ProcessName $ProcessName
    } else {
        Get-TcpkProcess -ProcessId $ProcessId
    })

    $roots = @(Get-TcpkSystemModuleRoots)
    $drives = Get-TcpkDosDeviceMap
    $writes = @{}          # file -> Get-ModuleWrite, for the instances of a multi-process program
    $profiles = Get-TcpkUserProfiles
    $profNames = @{}       # directory of a profile -> its long and short names
    $admins = @{}          # SID of a profile owner -> Get-TcpkAccountAdminState

    # What a standard user can do to the file of a module and to its directory.
    # How: overwrite, swap (delete it and create another under its name), add (a file beside it), ''.
    function Get-ModuleWrite([string]$File) {
        $f = Get-TcpkItemWriteGrants -Path $File
        $g = Get-TcpkPlantGrants -Path $File
        $r = [pscustomobject]@{ FileState = 'not-read'; DirState = 'not-read'; FileBy = ''; DirBy = ''; How = '' }
        if ($f.Ok) { $r.FileBy = @($f.Grants | Where-Object { $_ }) -join ', '; $r.FileState = "$([bool]$r.FileBy)" }
        if ($g.Ok) { $r.DirBy = @($g.Grants | Where-Object { $_ }) -join ', '; $r.DirState = "$([bool]$r.DirBy)" }
        if ($r.FileBy) { $r.How = 'overwrite' }
        elseif ($r.DirBy) {
            # Every way to swap a file includes a right Get-TcpkPlantGrants reports, so a directory
            # without one needs no second look.
            $r.How = 'add'
            $swap = @((Get-TcpkFileReplaceGrants -Path $File).Swap | Where-Object { $_ })
            if ($swap.Count) { $r.How = 'swap'; $r.DirBy = $swap -join ', ' }
        }
        return $r
    }

    function Format-ModuleNames($Names) {
        $l = @($Names)
        $t = @($l | Select-Object -First 10) -join ', '
        $t = ConvertTo-TcpkEvidenceText $t -Max 2000
        if ($l.Count -gt 10) { $t = "$t (+$($l.Count - 10) more)" }
        return $t
    }

    $work = @(foreach ($p in $procs) {
        if (Test-TcpkCheckBudgetExpired) { break }
        [pscustomobject]@{ Process = $p; List = (Get-TcpkProcessModulePaths -Process $p) }
    })
    $late = $procs.Count - $work.Count      # processes whose modules were not even listed
    $total = 0
    foreach ($w in $work) { $total += @($w.List.Modules).Count }
    $done = 0

    :proc foreach ($w in $work) {
        $p = $w.Process
        $where = "$($p.Name) (PID $($p.Id))"
        if (-not $w.List.Complete) { New-TcpkModuleListFinding -Process $p -List $w.List }

        # The process's OWN main module (the .exe) always sits in the app dir and is NOT a
        # DLL-search-order hijack candidate -- excluding it removes a guaranteed false positive on
        # every per-user-installed app. Its path/signature posture is already covered statically
        # (authenticode.pe-not-signed / DLL hardening matrix). Dependency DLLs stay in scope.
        $main = "$(Get-TcpkProcessImagePath -Process $p)"
        $mainDir = ''
        $image = ''
        if ($main) {
            $m0 = @($w.List.Modules | Where-Object { $_.Path -eq $main })[0]
            $mainDevice = ''
            if ($m0) { $mainDevice = $m0.Device }
            $mainLoc = Resolve-TcpkModuleLocation -Path $main -Device $mainDevice -DriveMap $drives
            if ($mainLoc.State -eq 'local') { $image = $mainLoc.File; $mainDir = Get-TcpkWinPathDir $image }
        }
        $ctx = Get-TcpkProcessLoaderContext -Process $p -Image $image
        $loader = "loader=$($ctx.Tag); loader-class=$($ctx.Class); integrity=$($ctx.Integrity)"
        if ($ctx.Class -eq 'elevated') {
            $by = $ctx.ElevatedBy
            if (-not $by) { $by = $(if ($ctx.Sure) { 'this-instance' } else { 'not-read' }) }
            $loader = "$loader; elevated-by=$by"
        }

        $clean = New-Object 'System.Collections.Generic.List[string]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $shares = [ordered]@{}
        $open = [ordered]@{}       # directory -> how=add, where no module can be replaced
        foreach ($m in @($w.List.Modules)) {
            if (Test-TcpkCheckBudgetExpired) { break }
            $done++
            Write-TcpkHeartbeat -Component 'Test-TcpkLoadedModulePaths' -Index $done -Total $total -Current $m.Name

            $loc = Resolve-TcpkModuleLocation -Path $m.Path -Device $m.Device -DriveMap $drives
            if ($loc.State -eq 'network') {
                # The program counts here: on a share it is as replaceable as its DLLs.
                $sk = "\\$($loc.Server)\$($loc.Share)"
                if (-not $shares.Contains($sk)) { $shares[$sk] = [pscustomobject]@{ First = $loc; Names = (New-Object 'System.Collections.Generic.List[string]') } }
                $shares[$sk].Names.Add($m.Name)
                continue
            }
            if ($m.Path -eq $main -or $loc.File -eq $image) { continue }
            # OS-owned, ACL-protected locations: skipping them removes noise rather than coverage.
            #
            # NOTE: Program Files is deliberately NOT skipped. It is protected by DEFAULT,
            # but installers routinely loosen ACLs on their own subdirectories, and a
            # user-writable directory under Program Files feeding a module into a
            # privileged process is one of the most common real thick-client LPE findings.
            # Skipping the whole tree discarded that entire class. The ACL check below is
            # what decides, not the path.
            if (Test-TcpkPathUnderRoots -Path $loc.File -Roots $roots) { continue }
            if ($loc.State -ne 'local') { $unread.Add("$($m.Name) ($($loc.Why))"); continue }

            $file = $loc.File
            if (-not $writes.ContainsKey($file)) { $writes[$file] = Get-ModuleWrite $file }
            $g = $writes[$file]
            $dir = Get-TcpkWinPathDir $file
            $strength = 'folder'
            if ($mainDir -and $dir -eq $mainDir) { $strength = 'program' }
            elseif ($mainDir.Length -gt 3 -and (Test-TcpkPathUnderRoots -Path $dir -Roots @($mainDir))) { $strength = 'tree' }
            $how = $g.How
            $who = 'a standard user'
            $own = $false
            $account = ''
            $admin = 'no'

            if ($how -ne 'overwrite' -and $how -ne 'swap') {
                # No group every user is in can replace it. The one user whose profile it is in?
                $prof = Find-TcpkPathProfile -Path $file -Profiles @($profiles.Profiles) -Names $profNames
                if ($ctx.Privileged -and -not $how -and -not $prof -and -not $profiles.Ok) { $unread.Add("$($m.Name) (list of user profiles)"); continue }
                # A user, or a service account, that loads from its own profile loads its own files.
                # With an administrator token that is worth a note.
                $a = $null
                if ($prof -and ($prof.Sid -ne $ctx.Sid -or @('elevated', 'unknown') -contains $ctx.Class)) { $a = Get-TcpkAccountReplace -Path $file -Sid $prof.Sid }
                if ($a -and $a.How -and $a.How -ne 'add') {
                    $same = ($prof.Sid -eq $ctx.Sid)
                    if ($ctx.Privileged -or ($ctx.Sid -and -not $same)) {
                        $how = $a.How
                        $account = Get-TcpkSidDisplayName $prof.Sid
                        $own = $same
                        $who = 'the user whose profile it is in'
                        if ($own) { $who = 'its own user without elevation' }
                        else {
                            if (-not $admins.ContainsKey($prof.Sid)) { $admins[$prof.Sid] = Get-TcpkAccountAdminState -Sid $prof.Sid }
                            $admin = $admins[$prof.Sid]
                        }
                    } elseif (-not $ctx.Sure -and -not $how) {
                        # Nothing, when that user runs the program. Not known here.
                        $unread.Add("$($m.Name) (account or elevation of the process)")
                        continue
                    }
                }
            }

            # An ACL that was not read is not a clean one.
            if (-not $how -and ($g.FileState -eq 'not-read' -or $g.DirState -eq 'not-read')) {
                $which = @()
                if ($g.FileState -eq 'not-read') { $which += 'file' }
                if ($g.DirState -eq 'not-read') { $which += 'directory' }
                $unread.Add("$($m.Name) ($($which -join ', '))")
                continue
            }

            # NOT WRITABLE MEANS NOT HIJACKABLE, so it is not a finding. This used to emit
            # MEDIUM for every module regardless, and on a self-contained .NET app that is
            # ~76 MEDIUM findings for the app loading its own runtime out of its own install
            # directory -- all of them reading file-writable=False; dir-writable=False. The
            # handful of genuinely interesting results in the same run were buried under it.
            # Writability is the entire point of this check, so it now decides whether there
            # is a finding at all, not just how severe it is.
            if (-not $how) { $clean.Add($m.Name); continue }

            if ($how -eq 'add') {
                # One directory, one fact, however many modules came from it.
                if (-not $open.Contains($dir)) { $open[$dir] = [pscustomobject]@{ Strength = $strength; Write = $g; States = (New-Object 'System.Collections.Generic.List[string]'); Names = (New-Object 'System.Collections.Generic.List[string]') } }
                $open[$dir].Names.Add($m.Name)
                $open[$dir].States.Add($g.FileState)
                continue
            }

            # The grade is in Dimension below: of two findings about one file with equal Subject,
            # Dimension and ObsValue the report keeps the first, not the worse.
            $grade = Get-TcpkLoadedModuleGrade -Context $ctx -Strength 'replace' -OwnUser:$own -WriterUnsure:($admin -ne 'no')
            $ev = "PID=$($p.Id); file-writable=$($g.FileState); dir-writable=$($g.DirState); how=$how"
            if ($account) { $ev = "$ev; writable-by=$(ConvertTo-TcpkEvidenceText $account) (profile owner)" }
            if ($account -and -not $own) { $ev = "$ev; writer-is-admin=$admin" }
            if ($g.FileBy) { $ev = "$ev; file-writable-by=$($g.FileBy)" }
            if ($g.DirBy) { $ev = "$ev; dir-writable-by=$($g.DirBy)" }
            $ev = "$ev; $loader"
            if ($how -eq 'overwrite') { $ev = "$ev; item=file"; $do = 'overwrite' } else { $ev = "$ev; item=dir; plant-dir=$(ConvertTo-TcpkEvidenceText $dir)"; $do = 'delete and create again' }
            if ($grade.Boundary) { $ev = "$ev; boundary=true" }
            $act = 'can overwrite that file'
            if ($how -eq 'swap') { $act = 'can delete that file and create another under its name' }
            $ownText = ''
            if ($account) {
                $ownText = ' No group that every user is in can replace it. The owner of the profile is not an administrator of this host.'
                if ($admin -eq 'yes') { $ownText = ' No group that every user is in can replace it, and the owner of the profile is an administrator of this host, who gains nothing but a way around the elevation prompt. It is a lead for hosts where the program loads from the profile of a standard user.' }
                elseif ($admin -ne 'no') { $ownText = ' No group that every user is in can replace it. Whether the owner of the profile is an administrator was not established, so this is a lead.' }
            }
            if ($own) { $ownText = ' The process runs as the same user with an administrator token. Windows does not treat the step between the two tokens of one user as a security boundary, so this matters as a way around the elevation prompt only.' }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path' `
                -Severity $grade.Severity -Confidence $grade.Confidence `
                -Title "$($p.Name)$($ctx.Title) loaded a module $who can ${do}: $($m.Name)" `
                -File $file -Evidence $ev `
                -Cwe @('CWE-427', 'CWE-732') `
                -Description ("The process loaded '$file', and $who $act. The next time the module is loaded, " +
                    "the replacement runs with the rights of the process. $($ctx.Text)$ownText") `
                -Fix 'Restrict write access to the module and its directory to Administrators and SYSTEM, or install it under Program Files.' `
                -AttributionBasis $(if ($strength -ne 'folder') { 'established-footprint' } else { '' }) `
                -Subject $file -Dimension "loaded-module-replace-$($ctx.Class)-$($grade.Severity)-$($grade.Confidence)" -ObsValue $how -Basis 'Measured'
        }

        foreach ($dir in @($open.Keys)) {
            $o = $open[$dir]
            $grade = Get-TcpkLoadedModuleGrade -Context $ctx -Strength $o.Strength
            $state = 'False'
            $keep = 'No right was found to replace the modules already loaded from it.'
            if ($o.States -contains 'not-read') {
                $state = 'not-read'
                $keep = 'Whether it can replace the modules already loaded from it was not decided, because the ACL of at least one could not be read.'
            }
            $what = 'loaded modules from a directory'
            $why = 'Windows does not search this directory for a DLL that is loaded by name unless the program asks for it, with LOAD_WITH_ALTERED_SEARCH_PATH or SetDllDirectory for example, or by loading every file of a plug-in directory. That was not measured, so this is a lead.'
            if ($o.Strength -eq 'program') {
                $what = 'runs from a directory'
                $why = 'This is the directory of the program, where Windows looks first for a DLL that is loaded by name and is not a KnownDLL. Which names the program loads that way was not measured here, so this is a lead.'
            }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path' `
                -Severity $grade.Severity -Confidence $grade.Confidence `
                -Title "$($p.Name)$($ctx.Title) $what a standard user can add files to: $dir" `
                -File $dir `
                -Evidence "PID=$($p.Id); file-writable=$state; dir-writable=True; how=add; dir-writable-by=$($o.Write.DirBy); $loader; item=dir; plant-dir=$(ConvertTo-TcpkEvidenceText $dir); modules=$($o.Names.Count); $(Format-ModuleNames $o.Names)" `
                -Cwe @('CWE-427', 'CWE-732') `
                -Description "A standard user can add files to '$dir'. $keep $why $($ctx.Text)" `
                -Fix 'Restrict write access to the directory to Administrators and SYSTEM, or install the program under Program Files.' `
                -AttributionBasis $(if ($o.Strength -ne 'folder') { 'established-footprint' } else { '' }) `
                -Subject $dir -Dimension "loaded-module-add-$($ctx.Class)-$($grade.Severity)" -ObsValue 'add' -Basis 'Inferred'
        }

        foreach ($sk in @($shares.Keys)) {
            $s = $shares[$sk]
            # SYSVOL and NETLOGON are written by domain administrators. A loopback share is this host.
            $quiet = ($s.First.Detail -match '(?:^|,)(?:sysvol|netlogon|loopback)(?:,|$)')
            $sev = 'LOW'
            if ($ctx.Privileged -or -not $ctx.Sure) { $sev = 'MEDIUM' }
            if ($quiet) { $sev = 'INFO' }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.network-path' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "$($p.Name)$($ctx.Title) loaded modules from a network path: $sk" `
                -File $s.First.Remote `
                -Evidence "PID=$($p.Id); remote=$(ConvertTo-TcpkEvidenceText $s.First.Remote); path=$(ConvertTo-TcpkEvidenceText $s.First.File); locality=$($s.First.Class); server=$(ConvertTo-TcpkEvidenceText $s.First.Server); share=$(ConvertTo-TcpkEvidenceText $s.First.Share); detail=$($s.First.Detail); acl=not-read; $loader; not-verified=server-control; modules=$($s.Names.Count); $(Format-ModuleNames $s.Names)" `
                -Cwe @('CWE-427') `
                -Description ('The process runs code that came from a network share, so whoever controls that server, the share or an unsigned connection ' +
                    "to it supplies the code. $($ctx.Text) Nothing on the share was opened: its permissions and who controls the server were not measured, so this is a lead.") `
                -Fix 'Install the modules on a local disk under Program Files. Block images from network paths with the process mitigation BlockRemoteImageLoads.' `
                -Subject $sk -Dimension "loaded-network-path-$($ctx.Class)-$sev" -ObsValue "$($s.First.Class)" -Basis 'Inferred'
        }

        # The current directory. Documented search order with SafeDllSearchMode on, the default: the
        # directory of the program, the system directories, the Windows directory, the current
        # directory, PATH. A file dialog moves it, so on a healthy machine it is wherever the user
        # last opened a document: no more than INFO unless the process is a privileged one.
        $cwd = "$(Get-TcpkProcessCurrentDirectory -ProcessId ([int]$p.Id) -Wow64 $w.List.Wow64)"
        $cwdState = 'not-read'
        if ($cwd) {
            $cl = Get-TcpkPathLocality -Path $cwd -DriveMap $drives
            $cwdState = $cl.Class
            if ($cl.IsNetwork) {
                $sev = 'INFO'
                if ($ctx.Privileged -and $cl.Detail -notmatch '(?:^|,)(?:sysvol|netlogon|loopback)(?:,|$)') { $sev = 'LOW' }
                $on = "\\$($cl.Server)\$($cl.Share)"
                if (-not $cl.Server) { $on = $cwd }       # a drive of the remote desktop client
                $session = ''
                if ($cl.SessionScoped) { $session = ' The drive letter was looked up in the session of this scan.' }
                New-TcpkFinding -Module 'runtime' -RuleId 'loaded.cwd-network' `
                    -Severity $sev -Confidence 'Inferred' `
                    -Title "$($p.Name)$($ctx.Title) has its current directory on a network path: $on" `
                    -File $where `
                    -Evidence "PID=$($p.Id); current-dir=$(ConvertTo-TcpkEvidenceText $cwd); locality=$($cl.Class); server=$(ConvertTo-TcpkEvidenceText $cl.Server); share=$(ConvertTo-TcpkEvidenceText $cl.Share); detail=$($cl.Detail); $loader; not-verified=server-control,dll-names,search-policy" `
                    -Cwe @('CWE-427') `
                    -Description ('Windows looks in the current directory, after the directory of the program and its own, for a DLL that is loaded by name. ' +
                        'A DLL that this program asks for and that is missing from those directories would come from the share. ' +
                        "Whether it asks for one, and whether the search was restricted (SetDllDirectory, SetDefaultDllDirectories, CWDIllegalInDllSearch), was not measured.$session " +
                        "The current directory belongs to this instance: it depends on how the program was started and on the last folder used in a file dialog. $($ctx.Text)") `
                    -Fix "Call SetDllDirectory with an empty string, or SetDefaultDllDirectories, at the start of the program, and load DLLs by full path." `
                    -Subject $where -Dimension 'loaded-current-directory' -ObsValue "$($cl.Class)" -Basis 'Inferred'
            }
        }

        # One aggregated INFO for everything checked and found NOT writable. Keeps the
        # coverage visible -- silence would otherwise be indistinguishable from "never
        # looked" -- without emitting a finding per DLL.
        if ($clean.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.non-system-path-checked' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$($p.Name): $($clean.Count) module(s) loaded from outside the system directories that standard users cannot write" `
                -File $where `
                -Evidence "not-writable=$($clean.Count); $(Format-ModuleNames $clean); no-path=$($w.List.NoPath); current-dir=$cwdState; $loader" `
                -Description ('The ACL of every one of these modules and of its directory was read, and no group that ' +
                    'standard users are in can write to either. A module in the profile of the user who runs the program ' +
                    'is in this list: that user can write it, and it runs with the rights of the same user. ' +
                    'A self-contained .NET or Electron app loading its own runtime from its own install directory is the ' +
                    'normal case. Recorded so the check is visibly complete rather than silent.')
        }
        # Modules without a file name are counted in the record above. Without one they need their own.
        elseif ($w.List.Complete -and $w.List.NoPath) { New-TcpkModuleListFinding -Process $p -List $w.List }
        if ($unread.Count) {
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.acl-unreadable' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "$($p.Name): $($unread.Count) loaded module(s) whose write access was not decided" `
                -File $where `
                -Evidence "not-read=$($unread.Count); $(Format-ModuleNames $unread)" `
                -Description 'The ACL of these modules or of the directory they were loaded from, or the fact named beside them, was not read, so whether somebody else can replace them was not decided. A module on a drive that only the session of the process has is not opened, because the drive may be a network one. This is not a clean result.' `
                -Fix 'Run the scan elevated to read the remaining ACLs, and in the session of the process to see its drives.'
        }
        if (Test-TcpkCheckBudgetExpired) { break proc }
    }

    if ($done -lt $total -or $late) {
        $rest = "$($total - $done) of $total modules"
        if ($late) { $rest = "$rest and $late process(es)" }
        New-TcpkSkippedFinding -RuleId 'loaded.budget-exhausted' `
            -Title "Loaded-module path check stopped early: $rest not checked" `
            -Reason "This check hit its wall-clock budget after $done modules. The others were not checked, which is not a clean result. Raise -CheckBudgetSec, or name one process."
    }
}
