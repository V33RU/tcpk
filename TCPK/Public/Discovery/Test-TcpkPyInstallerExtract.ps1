function Test-TcpkPyInstallerExtract {
<#
.SYNOPSIS
    PyInstaller onefile programs of the target that unpack their DLLs below a directory a standard
    user can write, when another account starts them.

.DESCRIPTION
    A PyInstaller onefile program carries python3XY.dll, its .pyd extension modules and other DLLs
    inside the .exe. At every start the bootloader creates a new directory _MEI<digits> below a base
    directory, writes those files into it and loads them from there. The base is the run-time option
    pyi-runtime-tmpdir when the build sets one, otherwise the TMP or TEMP directory of the process.

    The new directory gets another name at every start, so placing a file there in advance is not the
    question. What counts is what the new directory takes over from the base: its inheritable
    permissions, or the whole base when a standard user can create it and so owns it. The bootloader
    of the program is read for the descriptor it gives the new directory: none (the older builds
    read), or one without the protected flag (the newer builds read), to which Windows adds the
    inheritable entries of the parent. A protected descriptor shuts the base's permissions out.

    Examined: every .exe under -Path that holds a PyInstaller archive whose table of contents lists
    DLLs to unpack (a onefile build). The table of contents and the bootloader bytes are read;
    nothing is run and nothing is unpacked. A onedir build keeps its DLLs beside the program, where
    the install directory checks judge them.

    Rules:
      dllsearch.pyinstaller-extract-plantable  The base comes from the build (pyi-runtime-tmpdir)
                                               or from the Environment value of the service that
                                               starts it, and a standard user can add files to it
                                               or create it. Always a lead (Inferred).
      dllsearch.pyinstaller-extract-base       INFO: a service or task of another account starts
                                               the program, and the base is closed to standard
                                               users, or is the temp directory of the machine
                                               environment (host state, also when Windows lets
                                               users create files there).
      dllsearch.pyinstaller-not-evaluated      INFO, Skipped: what was not read or not judged.

    SEVERITY follows who starts the program (Get-TcpkImporterLoaderContext): HIGH for a service, a
    privileged task, an elevation manifest or a COM registration, and HIGH as well while services,
    tasks or COM registrations were not all read; MEDIUM when the lookup was complete and found none,
    because the grant is to a group of ordinary users and whoever starts the program loads what
    another user put there; INFO when that grant is the one Windows sets in the place and nothing
    privileged starts the program.

    CONFIDENCE is always Inferred. Whether the new directory takes the grant rests on the inheritance
    flags of the entry that grants it, which the shared permission reader does not return yet, and
    on the bootloader, which is read, not run. The directory name is new at every start and is found
    by listing the base or guessing it. Publicly known PyInstaller advisories touch the temporary
    directory; run the CVE lookup for the PyInstaller version before calling a finding new.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkPyInstallerExtract -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $open = New-Object 'System.Collections.Generic.List[string]'
    # What was not read or not judged: one INFO record, never silence.
    $report = {
        if (-not $open.Count) { return }
        $u = @($open | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.pyinstaller-not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "PyInstaller extraction check: $($u.Count) item(s) not read or not judged" -File $root `
            -Evidence "count=$($u.Count); $(ConvertTo-TcpkEvidenceText (@($u | Select-Object -First 5) -join '; '))" `
            -Subject $root -Dimension 'pyinstaller-not-evaluated' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These programs, environments or permissions could not be read, or name a place that is not judged (a share, a relative path). This is not a clean result.' `
            -Fix 'Run the scan elevated, and look at a directory on a share or relative to the working directory where it is.'
    }

    # ---- onefile programs: an archive that lists DLLs to unpack -----------------------------------
    $progs = New-Object 'System.Collections.Generic.List[object]'
    $n = 0
    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        if ("$($pe.Extension)" -ine '.exe') { continue }
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while looking for PyInstaller programs'); break }
        if (++$n -gt $script:TcpkPyiExtractScanCap) { $open.Add("programs read for a PyInstaller archive: stopped after $($n - 1)"); break }
        $a = Read-TcpkPyInstallerArchive -Path $pe.FullName
        if ($a.ReadFailed) { $open.Add("$($pe.FullName) ($($a.Error))"); continue }
        if (-not $a.Found) { continue }
        if (-not $a.Ok) { $open.Add("PyInstaller archive of $($pe.FullName) did not parse ($($a.Error))"); continue }
        $libs = @(Get-TcpkPyInstallerUnpacked -Archive $a | Where-Object { "$($_.Name)" -match '(?i)\.(dll|pyd)$' })
        if (-not $libs.Count) { Write-Verbose "Test-TcpkPyInstallerExtract: no DLL is unpacked at start (a onedir build): $($pe.FullName)"; continue }
        if ($progs.Count -ge $script:TcpkPyiExtractProgCap) { $open.Add("onefile programs: the first $($script:TcpkPyiExtractProgCap) were judged"); break }
        $progs.Add([pscustomobject]@{ Path = $pe.FullName; Archive = $a; Libs = $libs })
    }
    if (-not $progs.Count) { & $report; return }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkPyInstallerExtract: starts, environments and permissions are read on Windows only; nothing was judged'
        return
    }

    foreach ($pg in $progs) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up before every PyInstaller program was judged'); break }
        $exe = $pg.Path
        $leaf = Get-TcpkWinPathLeaf $exe
        $ldr = Get-TcpkImporterLoaderContext -ImporterPath $exe -Root $root
        $opt = Get-TcpkPyInstallerOptionValue -Archive $pg.Archive -Name 'pyi-runtime-tmpdir'
        $boot = Get-TcpkPyiBootloaderInfo -Path $exe -ArchiveBase $pg.Archive.ArchiveBase
        if (-not $boot.Read) { $open.Add("bootloader of $exe ($($boot.Error))") }
        $bits = '64'
        $pe = $null
        try { $pe = Read-TcpkPe -Path $exe } catch { $pe = $null }
        if ($pe -and -not $pe.IsPE32Plus) { $bits = '32' }

        $libNames = @($pg.Libs | ForEach-Object { Get-TcpkWinPathLeaf "$($_.Name)" } | Select-Object -Unique)
        $libText = ConvertTo-TcpkEvidenceText ((@($libNames | Select-Object -First 4) -join ',') + $(if ($libNames.Count -gt 4) { ",+$($libNames.Count - 4)" }))
        $bootTok = "bootloader-dacl=$($boot.State)"
        if (@($boot.Templates).Count) { $bootTok = "$bootTok($(ConvertTo-TcpkEvidenceText (@($boot.Templates) -join ',')))" }
        $bootText = switch ("$($boot.State)") {
            'default'            { 'Its bootloader sets no descriptor on the new directory (no descriptor text and no ConvertStringSecurityDescriptorToSecurityDescriptorW import in it), so the directory takes the inheritable entries of the base.' }
            'own-dacl'           { "Its bootloader gives the new directory the descriptor '$(@($boot.Templates)[0])', which is not protected, so Windows adds the inheritable entries of the base to it." }
            'own-dacl-protected' { "Its bootloader gives the new directory the protected descriptor '$(@($boot.Templates)[0])', which keeps the entries of the base out." }
            default              { 'What its bootloader does to the new directory was not read.' }
        }

        foreach ($b in @(Get-TcpkPyiExtractBases -Program $exe -Loader $ldr -Option $opt -Boot $boot -Open $open -Bitness $bits)) {
            if (-not $b) { continue }
            $L = New-TcpkLoaderSummary -Contexts @($b.Contexts.ToArray()) -HostToken "$($ldr.HostToken)"
            $risk = $null
            if ($b.Source -ne 'system-temp') { $risk = Get-TcpkPythonDirPlantRisk -Dir $b.Dir -Open $open }
            if ($risk -and @('unread', 'remote') -contains $risk.State) { continue }
            $state = 'closed'
            if ($risk) { $state = "$($risk.State)" }
            # A protected descriptor shuts out what the base hands down. A base a standard user creates
            # stays theirs: the owner of a directory can delete or rename what is in it.
            $shut = ($state -eq 'add' -and "$($boot.State)" -eq 'own-dacl-protected')
            if ($shut) { $state = 'closed' }

            $ev = New-Object 'System.Collections.Generic.List[string]'
            $ev.Add('item=dir')
            $ev.Add("base=$(ConvertTo-TcpkEvidenceText $b.Dir)")
            $ev.Add("base-source=$($b.Source)")
            $ev.Add("base-text=$(ConvertTo-TcpkEvidenceText $b.Text)")
            $ev.Add("state=$state")
            $ev.Add($bootTok)
            if ($boot.TempApi) { $ev.Add("temp-api=$($boot.TempApi)") }
            if ($boot.SetsDllDirectory) { $ev.Add('set-dll-directory=imported') }
            $ev.Add("unpacked=$libText")
            $ev.Add("python=$($pg.Archive.PyText)")

            $what = "$leaf is a PyInstaller onefile program: at every start its bootloader creates a new directory _MEI<digits> below $($b.Dir), writes $($libNames.Count) DLL(s) and extension module(s) into it ($libText) and loads them from there."
            $from = switch ($b.Source) {
                'option'      { " The build sets that directory (pyi-runtime-tmpdir '$(ConvertTo-TcpkEvidenceText $b.Text.Substring(19))')." }
                'service'     { " The Environment value of the service sets it ($($b.Text))." }
                'machine'     { " It is the temp directory of the machine environment ($($b.Text)), which applies to every LocalSystem process on this host and was not set by the target." }
                default       { ' A bootloader that imports GetTempPath2W gives LocalSystem %SystemRoot%\SystemTemp, which only SYSTEM and administrators can write.' }
            }

            $plant = (@('add', 'create') -contains $state)
            if (-not $plant -or $b.Source -eq 'machine') {
                # Context only: who unpacks DLLs where, for a start by another account.
                if (-not $L.Privileged) { continue }
                foreach ($x in @("loader=$($L.Token)", "loader-class=$($L.Class)", "loader-host=$($L.HostToken)")) { $ev.Add($x) }
                $say = 'A standard user can neither add files to that directory nor create it.'
                if ($shut) { $say = 'A standard user can add files to that directory, but the new directory does not take that grant.' }
                elseif ($plant) {
                    $who = ConvertTo-TcpkEvidenceText (@($risk.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
                    $ev.Add("plant-dir=$($risk.Anchor)")
                    $ev.Add("writable-by=$who")
                    if ($risk.Stock) { $ev.Add('acl=windows-default') }
                    $say = "A standard user can add files to that directory ($who), and the new directory takes that grant when it is inheritable. That is host state and a lead.$($risk.Stock)"
                }
                if ($b.Source -eq 'system-temp') { $say = '' }
                New-TcpkFinding -Module 'static' -RuleId 'dllsearch.pyinstaller-extract-base' -Severity 'INFO' -Confidence 'Inferred' `
                    -Title "PyInstaller onefile program unpacks DLLs when a service or task starts it: $leaf" -File $exe `
                    -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-377') -AttributionBasis 'established-footprint' `
                    -Subject $exe -Dimension "pyinstaller-extract-base:$($b.Source):$(ConvertTo-TcpkLoaderKey $b.Dir)" -ObsValue $state -Basis 'Measured' `
                    -Description ("$what$from $bootText $say $(Format-TcpkLoaderText -Loader $L)".Trim()) `
                    -Fix 'Set pyi-runtime-tmpdir, or TMP in the Environment value of the service, to a directory only the account that runs the program and administrators can write, or ship a onedir build under Program Files.'
                continue
            }

            $g = Get-TcpkPythonPathGrade -Loader $L -Proven $false -Stock ([bool]$risk.Stock)
            $who = ConvertTo-TcpkEvidenceText (@($risk.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
            $ev.Add("plant-dir=$($risk.Anchor)")
            if ($state -eq 'create') { $ev.Add("creatable-under=$($risk.Anchor)") }
            if ($risk.Stock) { $ev.Add('acl=windows-default') }
            $ev.Add("writable-by=$who")
            foreach ($x in $g.Evidence) { $ev.Add($x) }
            $how = "A standard user can add files to $($b.Dir) ($who), and the new directory takes that grant when the entry that grants it is inheritable, which is not read here."
            if ($state -eq 'create') { $how = "$($b.Dir) does not exist, and a standard user can create it under $($risk.Anchor) ($who). Whoever creates it owns it, sets what it hands down to the new directory, and can rename what is in it." }
            New-TcpkFinding -Module 'static' -RuleId 'dllsearch.pyinstaller-extract-plantable' -Severity $g.Severity -Confidence 'Inferred' `
                -Title "Non-admin can reach the DLLs a PyInstaller program unpacks at start: $leaf ($($b.Dir))" -File $exe `
                -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-377') -AttributionBasis 'established-footprint' `
                -Subject $b.Dir -Dimension "pyinstaller-extract:$(ConvertTo-TcpkLoaderKey $exe):$($L.Token)" -ObsValue $state -Basis 'Measured' `
                -Description ("$what$from $how $bootText A DLL added there under a name the program loads and does not unpack, or one written over an unpacked file before it is loaded, runs in the process. " +
                    "This is a lead: the inheritance flags are not read, and the name of the new directory has to be found by listing the base or guessed. $($g.Note)$($risk.Stock)") `
                -Fix 'Point pyi-runtime-tmpdir (or TMP for the service) at a directory only the account that runs the program and administrators can write, or ship a onedir build under Program Files.'
        }
    }

    & $report
}
