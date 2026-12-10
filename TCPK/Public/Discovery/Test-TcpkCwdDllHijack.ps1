function Test-TcpkCwdDllHijack {
<#
.SYNOPSIS
    DLL names of the audited programs that Windows looks for in the current directory, when a
    scheduled task or an opened file decides what that directory is.

.DESCRIPTION
    A DLL that is imported by name and exists neither beside the program nor in the system
    directories is searched for in the current directory of the process, and after that along
    PATH. Test-TcpkPhantomDlls reports such names. This check asks who sets the current directory:

      task       A scheduled task under another account or with a higher run level starts the
                 program in a working directory a standard user can write or create. The DLL the
                 user puts there runs in the task. dllsearch.cwd-plant.
                 Without a name that gets to the current directory, the writable working directory
                 is reported alone: dllsearch.task-cwd-writable.
      open file  The program is registered for a file type. Explorer starts it with the folder of
                 the opened file as its current directory, so a DLL beside a document on a share or
                 in an unpacked archive is in the search. dllsearch.document-dir-plant.

    Only programs inside -Path are looked at. A task or file type that names a program elsewhere is
    not reported, whatever it is called.

    WHAT IS MEASURED. The imports and where each name resolves, the account and working directory
    of the task, the permissions of that directory by SID and access mask (a missing directory
    counts when a standard user can create it), the file type registrations, and the values
    SafeDllSearchMode and CWDIllegalInDllSearch. When the working directory already holds a DLL of
    the name, the question is whether a standard user can replace that file; a protected file is
    what gets loaded, and is not reported.

    DEFAULT PERMISSIONS. Windows lets standard users create files below ProgramData and in
    Windows\Temp, and folders in a volume root. A task that starts in such a place is reported when
    a DLL name is searched for there, with acl=windows-default in Evidence. Without such a name the
    default permission is no finding; a wider one set by an installer is.

    WHAT IS NOT. That the loader searches the current directory for static imports while the
    process starts is documented for the search order as a whole and was not verified for this
    case. A delay import is searched for at its first call, when the program may have changed its
    current directory. Every lead of this check is Inferred for that reason.

    SEVERITY
      dllsearch.cwd-plant           HIGH for a task under LocalSystem, a service account or another
                                    named account, MEDIUM for one that runs elevated for whoever
                                    logs on. Evidence carries boundary=true.
      dllsearch.task-cwd-writable   MEDIUM and LOW for the same two cases. No DLL name is known to
                                    be taken from the directory, so boundary=true is not set.
      dllsearch.document-dir-plant  MEDIUM when the folder can be on a share, LOW when the host or
                                    the program rules that out.
    All three drop to LOW when CWDIllegalInDllSearch takes the current directory out of the search,
    when the program loads only images signed by Microsoft, and when the only names are delay
    imports of a process that imports SetDefaultDllDirectories or SetDllDirectory.

    HOST STATE. SafeDllSearchMode and CWDIllegalInDllSearch belong to the host. When one of them is
    not at its Windows default the check records it once as INFO (dllsearch.cwd-policy).
    SafeDllSearchMode = 0 puts the current directory in front of System32, so names that exist in
    System32 are then included.

    NOT EVALUATED. Working directories on a share, on a drive only the scanning session has, with a
    per-user variable or without a root, permissions and registry keys that could not be read, and
    an incomplete task list are named in one INFO record (dllsearch.cwd-not-evaluated). Nothing on
    a share is opened.

    LIMITS
      * An unpacked installer, archive or package is not what tasks and file types point at. For
        such a target the check is silent; run it on the installed directory.
      * A standard user sees only the tasks it may read.
      * Services start in System32 and are not looked at. Shortcuts are not read.
      * A packaged (MSIX) program has no current directory step. A program under WindowsApps is
        left out.
      * Names asked for with LoadLibrary or P/Invoke are not in the import table and are not seen.
      * A task that starts the program in the program's own directory is left to
        Test-TcpkPhantomDlls: that directory is searched as the application directory.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one program.

.EXAMPLE
    Test-TcpkCwdDllHijack -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkCwdDllHijack')) { return }
    Clear-TcpkDllResolveCache

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    $idx = Get-TcpkLoaderRootIndex -Root $root
    $exes = @{}
    foreach ($k in @($idx.ExePaths.Keys)) {
        if ($item.PSIsContainer -or $k -eq (ConvertTo-TcpkLoaderKey $item.FullName)) { $exes[$k] = $idx.ExePaths[$k] }
    }
    if (-not $exes.Count) { return }

    # What was not looked at, for the closing record.
    $open = New-Object 'System.Collections.Generic.List[string]'
    if ("$($idx.Tasks)" -ne 'evaluated') { $open.Add("scheduled tasks: list $($idx.Tasks)") }

    # ---- who sets the current directory of which program ----------------------------
    $types = Get-TcpkFileTypeHandlers -ExePaths $exes -RootKey (ConvertTo-TcpkLoaderKey $root)
    foreach ($n in $types.NotRead) { $open.Add("registry key $n") }
    $ctl = @{}
    $ctlDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($exes.Keys)) {
        $tasks = @()
        if ($idx.Map.ContainsKey($k)) { $tasks = @($idx.Map[$k] | Where-Object { $_.Kind -eq 'task' -and @($_.StartIn).Count }) }
        $exts = @()
        if ($types.Map.ContainsKey($k)) { $exts = @($types.Map[$k]) }
        if (-not $tasks.Count -and -not $exts.Count) { continue }
        if (Get-TcpkPackageFamilyFromPath -Path $exes[$k]) {
            Write-Verbose "Test-TcpkCwdDllHijack: packaged program, no current directory step: $($exes[$k])"
            continue
        }
        $dir = [System.IO.Path]::GetDirectoryName($exes[$k])
        $ctl[$k] = [pscustomobject]@{ Path = $exes[$k]; DirKey = (ConvertTo-TcpkLoaderKey $dir); Tasks = $tasks; Exts = $exts; Names = @{} }
        [void]$ctlDirs.Add($ctl[$k].DirKey)
    }

    # ---- host values ----------------------------------------------------------------
    $hostPol = Get-TcpkCwdSearchPolicy
    foreach ($n in $hostPol.NotRead) { $open.Add("registry value $n") }
    if ($hostPol.HostTokens.Count) {
        $txt = 'This host does not use the Windows default for the current directory in the DLL search. '
        if ($hostPol.SafeModeOff) { $txt += 'SafeDllSearchMode is 0: the current directory is searched before System32, for every program on the host. ' }
        if ("$($hostPol.HostTokens)" -match 'cwd-illegal') { $txt += 'CWDIllegalInDllSearch restricts the current directory: 0xFFFFFFFF takes it out of the search, 2 when it is on a share or a WebDAV host, 1 when it is on a WebDAV host. ' }
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.cwd-policy' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title 'DLL search order setting of this host: current directory' `
            -File $script:TcpkSessionManagerKey `
            -Evidence ($hostPol.HostTokens -join '; ') `
            -Description ($txt + 'It is a setting of the scan host, not of the audited application, and other machines may not have it.') `
            -AttributionBasis 'unproven' -Subject $script:TcpkSessionManagerKey -Dimension 'cwd-search-policy' -ObsValue ($hostPol.HostTokens -join ',') -Basis 'Measured'
    }

    # ---- names that get to the current directory, per program -----------------------
    if ($ctl.Count) {
        if ($idx.AppCapped) { $open.Add('imports of DLLs: the import walk stopped at its cap') }
        foreach ($pe in @(Get-TcpkPeFiles -Path $root)) {
            if (-not $pe -or -not $ctlDirs.Contains((ConvertTo-TcpkLoaderKey $pe.DirectoryName))) { continue }
            if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
            $by = @(@((Get-TcpkImporterProcessImages -ImporterPath $pe.FullName -Root $root).Paths) | ForEach-Object { ConvertTo-TcpkLoaderKey $_ } | Where-Object { $ctl.ContainsKey($_) })
            if (-not $by.Count) { continue }
            foreach ($n in @(Get-TcpkCwdReachNames -ImporterPath $pe.FullName -Root $root -SafeModeOff:$hostPol.SafeModeOff)) {
                foreach ($k in $by) {
                    $have = $ctl[$k].Names[$n.Name]
                    # Restricted speaks for all programs that load the module. This one can be the only one
                    # with the call.
                    $less = $n.Restricted
                    if ($n.Delay -and -not $less) { $own = Get-TcpkNativeSearchControls -Path $ctl[$k].Path; $less = ($own.DefaultDirs -or $own.SetDllDirectory) }
                    # One module that reaches the current directory is enough.
                    if ($have -and ($less -or -not $have.Restricted)) { continue }
                    $ctl[$k].Names[$n.Name] = [pscustomobject]@{ Name = $n.Name; Delay = $n.Delay; InSystem32 = $n.InSystem32; Restricted = $less; Module = $pe.Name }
                }
            }
        }
    }

    $list = {
        param([string[]]$Items, [int]$Max = 12)
        $t = @($Items | Select-Object -First $Max | ForEach-Object { "$_" -replace '[,;|=]', '_' }) -join ','
        if ($Items.Count -gt $Max) { $t = "$t,(+$($Items.Count - $Max) more)" }
        return $t
    }
    $label = { param($n) if ($n.Delay) { return "$($n.Name)(delay)" } else { return $n.Name } }
    $unverified = 'unverified=current directory step for this import'
    $fixNames = 'Ship the DLL with the application, or remove the import. Link with /DEPENDENTLOADFLAG:0x800 when the DLL belongs in System32, and call SetDefaultDllDirectories at start-up for delay imports: both take the current directory out of the search.'
    $targetRoot = $root
    if (Test-TcpkLoadPointRootTooBroad -Root $root) { $targetRoot = '' }

    foreach ($k in @($ctl.Keys | Sort-Object)) {
        $c = $ctl[$k]
        $exeName = [System.IO.Path]::GetFileName($c.Path)
        $pol = Get-TcpkCwdSearchPolicy -ImagePath $c.Path
        foreach ($n in @($pol.NotRead | Where-Object { $hostPol.NotRead -notcontains $_ })) { $open.Add("registry value $n") }
        $img = Get-TcpkImageLoadPolicy -ImagePath $c.Path
        $imgRead = ($null -ne $img -and $img.Read)
        $signedOnly = ($imgRead -and $img.MicrosoftSignedOnly)
        $noShare = ($pol.Cwd -eq 'no-remote' -or ($imgRead -and $img.NoRemoteImages))

        $names = @($c.Names.Values | Where-Object { -not ($imgRead -and $img.PreferSystem32 -and $_.InSystem32) } | Sort-Object Name)
        $free = @($names | Where-Object { -not $_.Restricted })
        $onlyRestricted = ($names.Count -gt 0 -and -not $free.Count)
        if ($free.Count) { $names = $free }

        # Reasons that cap a lead at LOW, with their text.
        $why = New-Object 'System.Collections.Generic.List[string]'
        if ($pol.Cwd -eq 'removed') { $why.Add('CWDIllegalInDllSearch is 0xFFFFFFFF on this host for this program, which takes the current directory out of the DLL search.') }
        if ($signedOnly) { $why.Add('An Image File Execution Options entry on this host lets a program of this name load only images signed by Microsoft.') }
        $whyNames = @($why.ToArray())
        if ($onlyRestricted) { $whyNames += 'The names are delay imports and the process imports SetDefaultDllDirectories or SetDllDirectory, which take the current directory out of the search once called. The import does not show when that is.' }
        $common = New-Object 'System.Collections.Generic.List[string]'
        foreach ($t in $pol.Tokens) { $common.Add($t) }
        if ($signedOnly) { $common.Add('image-load-policy=ms-signed-only(ifeo)') }
        elseif ($imgRead -and $img.NoRemoteImages) { $common.Add('image-load-policy=no-remote(ifeo)') }
        elseif ($null -ne $img -and -not $imgRead) { $common.Add("image-load-policy=not-read($($exeName -replace '[,;|=]', '_'))") }

        # ---- scheduled tasks --------------------------------------------------------
        $bits = '64'
        $pe = Read-TcpkPe -Path $c.Path
        if ($pe -and -not $pe.IsPE32Plus) { $bits = '32' }
        $byDir = [ordered]@{}
        foreach ($t in $c.Tasks) {
            foreach ($raw in @($t.StartIn)) {
                $sd = Resolve-TcpkTaskStartDir -Raw $raw -Bitness $bits
                if ($sd.Status -eq 'default') { continue }
                if ($sd.Status -ne 'local') { $open.Add("task $($t.Name): working directory '$raw' ($($sd.Status))"); continue }
                $dk = ConvertTo-TcpkLoaderKey $sd.Dir
                # The application directory is searched first anyway: Test-TcpkPhantomDlls.
                if (-not $dk -or $dk -eq $c.DirKey) { continue }
                if (-not $byDir.Contains($dk)) { $byDir[$dk] = [pscustomobject]@{ Dir = $sd.Dir; Contexts = (New-Object 'System.Collections.Generic.List[object]') } }
                $byDir[$dk].Contexts.Add($t)
            }
        }
        foreach ($dk in @($byDir.Keys)) {
            $cwd = $byDir[$dk].Dir
            $ldr = Get-TcpkLoaderContextSummary -Contexts $byDir[$dk].Contexts.ToArray()
            $plant = New-Object 'System.Collections.Generic.List[object]'
            $swap = New-Object 'System.Collections.Generic.List[object]'
            $grants = @()
            foreach ($n in $names) {
                $file = $cwd.TrimEnd('\') + '\' + $n.Name
                if (Get-TcpkServiceDllRemoteLink -Path $file) { $open.Add("$file (a link to a share)"); continue }
                $risk = Get-TcpkStartedFileRisk -Path $file
                if ($risk.State -eq 'missing') { $plant.Add($n); $grants += @($risk.Grants) }
                elseif ($risk.State -eq 'replaceable') { $swap.Add($n); $grants += @($risk.Grants) }
                elseif ($risk.Unread) { $open.Add("permissions of $($risk.Unread) (task $($byDir[$dk].Contexts[0].Name))") }
            }
            $hit = ($plant.Count + $swap.Count) -gt 0
            $dirGrants = Get-TcpkPlantGrants -Path ($cwd.TrimEnd('\') + '\tcpk-plant-probe.dll')
            if (-not $hit) {
                if (-not $dirGrants.Ok) { $open.Add("permissions of $($dirGrants.Anchor) (working directory of task $($byDir[$dk].Contexts[0].Name))"); continue }
                $grants = @($dirGrants.Grants)
                if (-not @($grants | Where-Object { $_ }).Count) { continue }
            }
            $missingDir = ("$($dirGrants.Needed)" -eq 'AppendData/AddSubdirectory')
            # Permissions Windows sets in that place itself are no finding on their own. With a DLL
            # name that is searched for there they are named in the text, as in Test-TcpkServiceDll.
            $stock = $false
            if ($dirGrants.Ok -and -not $swap.Count) {
                $need = 0x2
                if ($missingDir) { $need = 0x4 }
                $recs = @(Resolve-TcpkFileReplace -DirAces @((Get-TcpkFileAceList -Path "$($dirGrants.Anchor)").Aces))
                $stock = [bool](Get-TcpkServiceDllDefaultAclNote -Dir "$($dirGrants.Anchor)" -Records $recs -Need $need)
            }
            if ($stock -and -not $hit) {
                Write-Verbose "Test-TcpkCwdDllHijack: $cwd has the permissions Windows sets there, and no import is searched for in it: $($c.Path)"
                continue
            }
            $who = (@($grants | Where-Object { $_ } | Select-Object -Unique) -join ', ')

            $sev = 'HIGH'
            if ($ldr.Class -eq 'elevated') { $sev = 'MEDIUM' }
            if (-not $hit) { if ($sev -eq 'HIGH') { $sev = 'MEDIUM' } else { $sev = 'LOW' } }
            $caps = @($why.ToArray())
            if ($hit) { $caps = $whyNames }
            if ($caps.Count) { $sev = 'LOW' }
            $b = Resolve-TcpkHostStateBasis -ImagePath $c.Path -TargetRoot $targetRoot -MatchDetail "task starts $exeName" -ActionableSeverity $sev
            $boundary = ($hit -and -not $caps.Count -and $b.Established)

            $ev = New-Object 'System.Collections.Generic.List[string]'
            if ($plant.Count) { $ev.Add("names=$(& $list @($plant | ForEach-Object { & $label $_ }))") }
            if ($swap.Count) { $ev.Add("replaceable=$(& $list @($swap | ForEach-Object { & $label $_ }))") }
            if ($hit) { $ev.Add("imported-by=$(& $list @(@($plant.ToArray()) + @($swap.ToArray()) | ForEach-Object { $_.Module } | Select-Object -Unique))") }
            $ev.Add("cwd=$(ConvertTo-TcpkEvidenceText $cwd)")
            if ($missingDir) { $ev.Add("cwd-missing=true; creatable-under=$(ConvertTo-TcpkEvidenceText "$($dirGrants.Anchor)")") }
            $ev.Add("cwd-controller=$(& $list @($byDir[$dk].Contexts | ForEach-Object { "task:$($_.Name)" } | Select-Object -Unique))")
            $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
            if ($stock) { $ev.Add('acl=windows-default') }
            foreach ($t in $common) { $ev.Add($t) }
            $ev.Add("loader=$($ldr.Token)")
            $ev.Add("loader-class=$($ldr.Class)")
            $ev.Add("loader-host=services:$($idx.Services),tasks:$($idx.Tasks)")
            if ($boundary) { $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $cwd)"); $ev.Add('boundary=true') }
            if ($hit) { $ev.Add($unverified) }

            $start = "A scheduled task starts $exeName in $cwd ($($ldr.Token)). "
            if ($missingDir) { $start += "That directory does not exist, and a standard user can create it under $($dirGrants.Anchor): $who. The task cannot start before somebody does. " }
            elseif ($plant.Count -or -not $hit) { $start += "A standard user can create files there: $who. " }
            if ($stock) { $start += "Windows sets this permission in $($dirGrants.Anchor) by default; what exposes the task is the choice of the directory. " }
            $tail = ''
            if ($caps.Count) { $tail = ' Severity is LOW: ' + ($caps -join ' ') }
            if ($hit) {
                $body = ''
                if ($plant.Count) { $body += "The search for $(@($plant | ForEach-Object { $_.Name } | Select-Object -First 5) -join ', ') gets to the current directory, and no such file is there yet. " }
                if ($swap.Count) { $body += "The directory holds $(@($swap | ForEach-Object { $_.Name } | Select-Object -First 5) -join ', '), which the program imports and which is nowhere earlier in the search. A standard user can replace it: $who. " }
                $rule = 'dllsearch.cwd-plant'
                $dim = 'task-cwd-dll'
                $title = "DLL search of a scheduled task reaches a user-writable working directory: $exeName"
                $desc = $start + $body + 'A DLL a standard user puts there runs with the account of the task. Not verified: that the loader searches the current directory for a static import while the process starts, or that the program has not changed its current directory before a delay import is needed. Confirm with a load trace of the task.' + $tail
                $fix = "Give the task a working directory only administrators can write (the program's own directory, or none, which is System32). $fixNames"
            } else {
                $rule = 'dllsearch.task-cwd-writable'
                $dim = 'task-cwd'
                $title = "Scheduled task starts in a directory a standard user can write: $exeName"
                $desc = $start + 'No import of the program is known that a standard user could supply there. A DLL it loads by name at run time, and any file or program it opens by a relative path, is taken from that directory. Trace the task to see which names it asks for.' + $tail
                $fix = "Give the task a working directory only administrators can write (the program's own directory, or none, which is System32), and open files by full path."
            }
            New-TcpkFinding -Module 'static' -RuleId $rule -Severity $b.Severity -Confidence 'Inferred' `
                -Title $title -File $c.Path -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-426') `
                -Description $desc -Fix $fix -AttributionBasis $b.Basis `
                -Subject "$($c.Path)|$cwd" -Dimension $dim -ObsValue $rule -Basis 'Inferred'
        }

        # ---- opened files -----------------------------------------------------------
        if (-not $c.Exts.Count -or -not $names.Count) { continue }
        $caps = @($whyNames)
        if ($noShare) { $caps += 'On this host the program does not load a DLL from a share, so the file has to be opened from a local folder, for example an unpacked archive.' }
        $sev = 'MEDIUM'
        if ($caps.Count) { $sev = 'LOW' }
        $man = @()
        if ($idx.Map.ContainsKey($k)) { $man = @($idx.Map[$k] | Where-Object { $_.Kind -eq 'manifest' }) }
        $ldr = Get-TcpkLoaderContextSummary -Contexts $man
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("names=$(& $list @($names | ForEach-Object { & $label $_ }))")
        $ev.Add("imported-by=$(& $list @($names | ForEach-Object { $_.Module } | Select-Object -Unique))")
        $ev.Add("cwd-controller=fileassoc:$(& $list $c.Exts)")
        foreach ($t in $common) { $ev.Add($t) }
        $ev.Add("loader=$($ldr.Token)")
        $ev.Add("loader-class=$($ldr.Class)")
        $ev.Add($unverified)
        $tail = ''
        if ($caps.Count) { $tail = ' Severity is LOW: ' + ($caps -join ' ') }
        $b = Resolve-TcpkHostStateBasis -ImagePath $c.Path -TargetRoot $targetRoot -MatchDetail "file type opens with $exeName" -ActionableSeverity $sev
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.document-dir-plant' -Severity $b.Severity -Confidence 'Inferred' `
            -Title "DLL search reaches the folder of an opened file: $exeName ($(@($c.Exts | Select-Object -First 4) -join ', '))" `
            -File $c.Path -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-426') `
            -Description ("$exeName is registered to open $(@($c.Exts | Select-Object -First 12) -join ', '). Explorer normally starts it with the folder of the opened file as its current directory, and the search for " +
                "$(@($names | ForEach-Object { $_.Name } | Select-Object -First 5) -join ', ') gets there because the name is found nowhere earlier. Whoever supplies that folder, on a share or as an archive, can put the DLL beside the document, and it runs as the user who opens the document. " +
                'Not verified: that the loader searches the current directory for a static import while the process starts, or that the program has not changed its current directory before a delay import is needed. Confirm with a load trace while opening a file.' + $tail) `
            -Fix $fixNames -AttributionBasis $b.Basis `
            -Subject "$($c.Path)|opened-file-folder" -Dimension 'document-dir-dll' -ObsValue 'dllsearch.document-dir-plant' -Basis 'Inferred'
    }

    if ($open.Count) {
        $items = @($open.ToArray() | Select-Object -Unique)
        $shown = @($items | Select-Object -First 20 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ })
        $txt = $shown -join '; '
        if ($items.Count -gt 20) { $txt = "$txt; (+$($items.Count - 20) more)"; foreach ($x in $items) { Write-Verbose "Test-TcpkCwdDllHijack: not evaluated: $x" } }
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.cwd-not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'Current directory of the audited programs: not everything could be evaluated' `
            -File $root -Evidence "not evaluated ($($items.Count)): $txt" `
            -Description 'These inputs were not read or not opened, so nothing is known about a DLL plant through them. A directory on a share is never opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on, and look at the listed working directories by hand.' `
            -Subject $root -Dimension 'cwd-coverage' -ObsValue 'not-evaluated'
    }
}
