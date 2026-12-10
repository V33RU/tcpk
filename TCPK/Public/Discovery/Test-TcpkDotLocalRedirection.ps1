function Test-TcpkDotLocalRedirection {
<#
.SYNOPSIS
    A52. DotLocal (.local) DLL redirection of the target's programs, present or open to a standard user.

.DESCRIPTION
    A file or folder named <program>.local beside a program (app.exe.local beside app.exe) changes
    where Windows takes the DLLs of that program from:

      file     a DLL is tried in the program folder first, also when the program asks for it by
               full path
      folder   a DLL that is in <program>.local\ is loaded from there first

    KnownDLLs are not redirected. A program with an application manifest ignores both forms, unless
    DevOverrideEnable=1 is set on the machine. There is one exception, observed by others and not
    documented: when the manifest names a side-by-side assembly, Windows looks for the folder of
    that assembly in <program>.local\ first. <library>.dll.local has no effect and is not reported,
    and neither is a <program>.local without its program.

    dllredirect.dotlocal (INFO)
        A redirection is present. Evidence says which form it is, what the manifest makes of it,
        whether a standard user can write where it points, and who runs the program.

    dllredirect.dotlocal-plantable
        A standard user can decide what is in <program>.local\ although the program folder is
        protected. Either the folder is missing and can be created, which takes only the right to
        add a subfolder to the program folder, or it exists with an ACL of its own. A program folder
        that accepts files from standard users is not reported here: install-dir.user-writable
        covers it and redirection adds nothing to it.

        HIGH   the program runs as LocalSystem, as another account, or elevated. Confirmed with
               boundary=true when the program has no manifest and imports a DLL that is redirected.
               Inferred for the side-by-side form, and when a fact was not read.
        HIGH   Inferred, no boundary: the folder can be created and the services or tasks of the
               host were not all read, so a privileged program can have been missed.
        LOW    Inferred: the folder can be created and no privileged program was found. The DLL then
               runs as whoever starts the program next. One finding per program folder.

        An existing writable folder of a program nobody privileged runs is left to
        install-dir.user-writable. A program in the root of a drive, where Windows lets every user
        add folders, is reported only when a service or task starts it there.

    dllredirect.dotlocal-unread (INFO, Skipped)
        Permissions or programs that could not be read, and where the check stopped early.

    Permissions, services, tasks and DevOverrideEnable are read on Windows only. Elsewhere the check
    lists what is present and judges no permission, and the same goes for a target on a share.
    DevOverrideEnable is the setting of the scan
    host: it is written to the evidence and changes no severity.

.PARAMETER Path
    Directory (recursive), or a single program: then that program, its .local item and the folder
    it is in.

.EXAMPLE
    Test-TcpkDotLocalRedirection -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    Clear-TcpkDllResolveCache
    $onWin = Test-TcpkDllResolveOnWindows
    # A single program is its own root: the other programs in its folder are not the target.
    $root = $item.FullName
    # A whole drive, Windows or Program Files holds everybody's programs, so nothing in it is tied to
    # the target.
    $tied = -not ($item.PSIsContainer -and (Test-TcpkLoadPointRootTooBroad -Root $root))

    $unread = New-Object 'System.Collections.Generic.List[string]'
    if ($onWin -and (Get-TcpkPathLocality -Path $root).IsNetwork) {
        $unread.Add("$root (on a share, whose permissions name the groups of the server)")
        $onWin = $false
    }
    $set = Get-TcpkDotLocalItems -Item $item -Unread $unread
    $devOverride = ''
    $access = @{}
    $open = [ordered]@{}
    $done = 0
    # What is there comes first, so a time budget cuts off the search for what can be created.
    $there = @($set.Programs | Where-Object { $set.Locals.ContainsKey("$_.local".ToLowerInvariant()) })
    if ($set.Locals.Count -gt $there.Count) { Write-Verbose "Test-TcpkDotLocalRedirection: $($set.Locals.Count - $there.Count) .local item(s) without a program of that name, no effect" }
    foreach ($prog in @($there + @($set.Programs | Where-Object { $there -notcontains $_ }))) {
        if (Test-TcpkCheckBudgetExpired) {
            $unread.Add("time budget used up after $done of $($set.Programs.Count) programs")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$root (DotLocal, after $done program(s))"
            break
        }
        $done++
        $local = $set.Locals["$prog.local".ToLowerInvariant()]
        if (-not $local -and -not $onWin) { continue }

        # The program folder, read once per folder.
        $dir = [System.IO.Path]::GetDirectoryName($prog)
        $acc = $null
        if ($onWin) {
            if (-not $access.ContainsKey($dir)) {
                $access[$dir] = Get-TcpkDotLocalFolderAccess -Path $dir
                if (-not $access[$dir].Ok) { $unread.Add("$dir (ACL)") }
            }
            $acc = $access[$dir]
        }
        $dirTakesFiles = ($acc -and $acc.AddFile.Count -gt 0)
        # Nothing there and nobody can create it: the usual case, done without opening the program.
        if (-not $local -and ($dirTakesFiles -or -not $acc.AddFolder.Count)) { continue }

        $man = Get-TcpkDotLocalManifest -Path $prog
        $names = Get-TcpkDotLocalNames -Info $man.Info
        if (-not $devOverride) { $devOverride = Get-TcpkDevOverrideState }
        $rec = [pscustomobject]@{
            Path = $prog; Dir = $dir; Manifest = $man; Names = $names; DevOverride = $devOverride; Route = $null; Loader = $null
            DirRead = [bool]($acc -and $acc.Ok); Form = 'missing'; Modules = @(); Writable = 'not-evaluated'
        }

        if ($local) {
            $rec.Loader = Get-TcpkDotLocalLoader -Path $prog -Root $root
            $here = Get-TcpkDotLocalState -Item $local -ProgramDir $dir -Judge $onWin -Unread $unread
            $rec.Form = $here.Form
            $rec.Modules = $here.Modules
            $rec.Writable = $here.Writable
            New-TcpkDotLocalPresence -Record $rec -Tied $tied
        }

        if (-not $onWin -or $dirTakesFiles) { continue }
        # A file of that name, or a link, is in the way of a new folder. Whether somebody may delete
        # it first is not judged.
        if ($rec.Form -eq 'file' -or $rec.Form -eq 'link') { continue }
        if ($man.State -eq 'unread') { $unread.Add("$prog (manifest: $($man.Source))"); continue }
        if ($man.State -eq 'no-dependency') { Write-Verbose "Test-TcpkDotLocalRedirection: '$prog' has a manifest without assemblies, .local is ignored"; continue }

        if ($local) {
            $rec.Route = Get-TcpkDotLocalFolderRoute -Path $local.FullName -State $man.State -Names $names.Names -Unread $unread
            if (-not $rec.Route) { continue }
        } else {
            $rec.Loader = Get-TcpkDotLocalLoader -Path $prog -Root $root
            # Every drive root lets users add folders by default. A program there that no service or
            # task starts was put there by whoever runs the scan, so the place says nothing about it.
            if ((Test-TcpkDotLocalDriveRoot -Path $dir) -and -not @($rec.Loader.Contexts | Where-Object { $_.Kind -ne 'manifest' }).Count) {
                Write-Verbose "Test-TcpkDotLocalRedirection: '$prog' is in a drive root and nothing is registered to start it there, not reported"
                continue
            }
            $rec.Route = [pscustomobject]@{ How = 'create'; Item = 'dir'; Object = $dir; Grants = $acc.AddFolder; Reported = $false; Names = $names.Names }
        }
        if ($rec.Loader.Privileged) { New-TcpkDotLocalPlant -Records @($rec) -Tied $tied; continue }
        # Nobody else runs it, and the ACL itself is on record elsewhere.
        if ($rec.Route.Reported) { continue }
        $k = "$($rec.Route.Object)|$($man.State)|$($rec.Route.How)"
        if (-not $open.Contains($k)) { $open[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $open[$k].Add($rec)
    }
    foreach ($k in @($open.Keys)) { New-TcpkDotLocalPlant -Records $open[$k].ToArray() -Tied $tied }

    $all = @($unread | Select-Object -Unique)
    foreach ($u in $all) { Write-Verbose "Test-TcpkDotLocalRedirection: not read: $u" }
    if ($all.Count) {
        $show = @($all | Select-Object -First 10 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ', '
        New-TcpkFinding -Module 'static' -RuleId 'dllredirect.dotlocal-unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "DotLocal redirection not judged for $($all.Count) item(s)" `
            -File $root -Evidence "not-read=$($all.Count); first=$show" `
            -Description 'These folders, files or programs could not be read, or were left out. Whether a standard user can redirect the DLL loads of the programs concerned is not established.' `
            -Fix 'Run the scan elevated, or on the folder of one program.' `
            -AttributionBasis 'established-footprint' -Subject $root -Dimension 'dotlocal-unread' -ObsValue "$($all.Count)" -Basis 'Measured'
    }
}
