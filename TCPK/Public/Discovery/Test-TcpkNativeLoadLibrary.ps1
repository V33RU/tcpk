function Test-TcpkNativeLoadLibrary {
<#
.SYNOPSIS
    DLL names that native code passes to LoadLibrary, and who can supply such a file.

.DESCRIPTION
    The import checks read the import tables. A DLL that native code loads at run time, with
    LoadLibrary and a name, stands in no table. This check reads the calls out of the x86 and
    x64 code of the images under -Path: the string each LoadLibraryA / W / ExA / ExW call gets,
    and the flags of the Ex functions. It is static and read-only; nothing is started.

    That an image imports LoadLibrary and holds the name of a DLL is no evidence: the C runtime
    imports LoadLibraryExW in nearly every image, and names also serve GetModuleHandle,
    messages and block lists. Only a name that the code hands to the function is judged.

    WHAT IS REPORTED.
      dllsearch.loadlibrary-plantable      a standard user can put the file where the call looks
          for it. One finding per image and place, with all names. Either the directory of the
          program that makes the call is writable (it is searched before System32, so names
          Windows ships count too), or the name is nowhere and a machine PATH directory is
          writable while the program runs privileged, or the code loads a full path, or a path
          below the program, that a standard user can create or replace.
      dllsearch.loadlibrary-unresolved     INFO, one record for the whole target: names that are
          missing here and that nobody was found to be able to supply. loaded= lists names a
          call was found for, named= names that only stand in the data of an image that imports
          LoadLibrary. Use it as a list of names for a load trace.
      dllsearch.loadlibrary-not-evaluated  INFO: what was not read or not opened.

    WHAT IS NOT REPORTED.
      * Names the image also has in its import tables (Test-TcpkPhantomDlls), API set names,
        KnownDLLs of the scan host, names a side-by-side manifest supplies, names shipped in the
        directory of the program.
      * Calls that cannot run a planted file: flags that leave only System32 or directories the
        process adds (LOAD_LIBRARY_SEARCH_SYSTEM32), that map the file as data
        (LOAD_LIBRARY_AS_DATAFILE), or that want a signature.
      * Names that exist in System32 while the directory of the program is protected.

    SEVERITY follows who runs the code, with the same helper as the import checks
    (Get-TcpkDllPlantContext): HIGH when a service, a privileged task or an elevated program does,
    and when that search was incomplete (loader-lookup=incomplete); MEDIUM when it was complete
    and found none, because the file then runs as whoever starts the program next; LOW when an
    image-load policy of the process refuses the file. Evidence names loader=, loader-class=,
    plant-dir= and boundary=true as the import checks do. A program that names
    SetDefaultDllDirectories (default-dll-directories=) gets no boundary and no lead through PATH:
    that call can take both places out of the search, and its argument is not read.

    CONFIDENCE is Inferred throughout. The call is in the image. That it runs, and what the
    process did to its search before (SetDllDirectory, a changed PATH), was not observed. Confirm
    with a load trace.

    LIMITS.
      * Not seen: a name that is put together at run time or taken from a table, LoadLibrary
        looked up with GetProcAddress, LdrLoadDll, ARM64 code and packed images.
      * A call with flags that could not be read from the code goes to the unresolved list when the
        DLL is missing, and to the not-evaluated record when a standard user can supply the file.
      * Files of other makers (.NET, the C runtime, Chromium, bundled libraries TCPK knows) are
        left out, as are images over 80 MB; -Verbose counts them.
      * For a DLL that no program under -Path is known to load, the scanned directory stands in
        for the directory of the program, as in the import checks (load-dir-basis=scan-root).
      * A relative path (plugins\x.dll) is looked for below the program only.
      * Off Windows there is no System32 to look in and no permission to read: the check then
        writes the names it found as INFO.

.PARAMETER Path
    File or directory to scan.

.PARAMETER MaxSeconds
    Time for the whole check (default 180). The images left over are named in
    dllsearch.loadlibrary-not-evaluated.

.EXAMPLE
    Test-TcpkNativeLoadLibrary -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(1, 3600)][int]$MaxSeconds = 180
    )

    Clear-TcpkDllResolveCache
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
    $open = New-Object 'System.Collections.Generic.List[string]'
    $onWindows = Test-TcpkDllResolveOnWindows

    # ---- names the target ships, anywhere ---------------------------------------------
    $files = @(Get-TcpkPeFiles -Path $Path | Where-Object { $_ })
    if (Test-TcpkCheckBudgetExpired) { $open.Add("files under ${root}: the list is incomplete, the time for this check ran out") }
    $shipped = New-TcpkDllNameSet
    foreach ($f in $files) { [void]$shipped.Add(($f.Name -replace '(?i)\.deploy$', '')) }
    if (-not $item.PSIsContainer) { foreach ($n in (Get-TcpkDllDirNameSet -Dir $root)) { [void]$shipped.Add($n) } }

    # ---- the calls, per image ---------------------------------------------------------
    $scans = [ordered]@{}
    $late = New-Object 'System.Collections.Generic.List[string]'
    $foreign = 0
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    # Half of the time is kept for judging what was read.
    foreach ($f in $files) {
        if (-not (Test-TcpkIsFirstParty -Name $f.Name -SizeBytes $f.Length -Path $f.FullName)) { $foreign++; continue }
        if ($clock.Elapsed.TotalSeconds -gt ($MaxSeconds / 2) -or (Test-TcpkCheckBudgetExpired)) { $late.Add($f.FullName); continue }
        $s = Get-TcpkNativeLoadSites -Path $f.FullName
        if (-not $s.Read) {
            if ($s.Why -eq 'reader-unavailable') { $open.Add('native code: the reader could not be compiled on this host, no image was read'); break }
            if ($s.Why -eq 'not-pe') { Write-Verbose "Test-TcpkNativeLoadLibrary: not a program image: $($f.FullName)" }
            else { $open.Add("$($f.FullName) ($($s.Why))") }
            continue
        }
        if (-not $s.ImportsLoader) { continue }
        if (-not $s.CodeRead) { $open.Add("$($f.FullName) (code of a processor that is not read, names only)") }
        if ($s.NamesCapped) { $open.Add("$($f.FullName) (more than $($script:TcpkLoadSiteMaxNames) DLL names in the data, the rest was left out)") }
        $scans[(ConvertTo-TcpkLoaderKey $f.FullName)] = [pscustomobject]@{ File = $f; Scan = $s }
    }
    Write-Verbose "Test-TcpkNativeLoadLibrary: $($files.Count) image(s), $($scans.Count) import LoadLibrary, $foreign of other makers left out, $($late.Count) not read in time"

    # ---- who can supply them ----------------------------------------------------------
    $loaded = [ordered]@{}
    $named = [ordered]@{}
    foreach ($k in @($scans.Keys)) {
        $f = $scans[$k].File
        $s = $scans[$k].Scan
        if (-not @($s.Calls).Count -and -not @($s.Names).Count) { continue }
        if ($clock.Elapsed.TotalSeconds -gt $MaxSeconds -or (Test-TcpkCheckBudgetExpired)) { $late.Add($f.FullName); continue }
        # One image that cannot be judged does not take the results of the others with it.
        try {
            $info = Read-TcpkPe -Path $f.FullName
            if (-not $info) { $open.Add("$($f.FullName) (import tables not parsed)"); continue }
            if (Test-TcpkIsKernelImage -Info $info) { continue }

            # The text SetDefaultDllDirectories, in this image or in every program that loads it.
            $dd = ''
            if ($s.NamesDefaultDirs) { $dd = $f.Name }
            else {
                $exes = @((Get-TcpkImporterProcessImages -ImporterPath $f.FullName -Root $root).Paths | Where-Object { $_ })
                $with = @($exes | Where-Object { $e = $scans[(ConvertTo-TcpkLoaderKey $_)]; $e -and $e.Scan.NamesDefaultDirs })
                if ($exes.Count -and $with.Count -eq $exes.Count) { $dd = [System.IO.Path]::GetFileName($exes[0]) }
            }
            foreach ($h in @(Get-TcpkRuntimeLoadPlaces -File $f -Scan $s -Info $info -Root $root -Shipped $shipped -DefaultDirsIn $dd -Loose $loaded -Open $open)) {
                New-TcpkRuntimeLoadFinding -File $f -Hit $h -Root $root -DefaultDirsIn $dd
            }
            Add-TcpkNamedOnlyDlls -File $f -Scan $s -Info $info -Root $root -Shipped $shipped -Named $named
        } catch { $open.Add("$($f.FullName) ($($_.Exception.Message))") }
    }

    if ($late.Count) {
        foreach ($l in $late) { Write-Verbose "Test-TcpkNativeLoadLibrary: time ran out before $l" }
        $open.Add("$($late.Count) image(s), the time for this check ran out: $(@($late | Select-Object -First 5) -join ', ')")
    }

    # ---- one list of the names nobody was found to be able to supply --------------------
    if ($loaded.Count -or $named.Count) {
        $ev = New-Object 'System.Collections.Generic.List[string]'
        if ($loaded.Count) { $ev.Add("loaded=$(Format-TcpkRuntimeLoadMap -Map $loaded)") }
        if ($named.Count) { $ev.Add("named=$(Format-TcpkRuntimeLoadMap -Map $named)") }
        if (-not $onWindows) { $ev.Add('system-probe=skipped') }
        foreach ($m in @(@('loaded', $loaded), @('named', $named))) {
            foreach ($n in @($m[1].Keys)) { Write-Verbose "Test-TcpkNativeLoadLibrary: $($m[0]): $n ($($m[1][$n].ToArray() -join ', '))" }
        }
        $txt = 'These DLL names are in native code of the application, and no such file is in the directory of the program, in the system directories or on the machine PATH. '
        if (-not $onWindows) { $txt = 'These DLL names are in native code of the application, and it does not ship them. Off Windows there is no System32 to look in, so names that Windows has are among them. ' }
        $unsure = ''
        if (@($loaded.Keys | Where-Object { $_.EndsWith('(flags not read)') -or $_.EndsWith('(program not known)') -or $_.EndsWith('(current directory or drive)') }).Count) {
            $unsure = 'That does not hold for the names with a remark in brackets: where Windows looks for them depends on something that was not read, so they were not judged. '
        }
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.loadlibrary-unresolved' -Severity 'INFO' -Confidence 'Inferred' `
            -Title "DLL names in native code that are missing here: $($loaded.Count) passed to LoadLibrary, $($named.Count) only named" `
            -File $root -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') `
            -Description ($txt + 'loaded= are names a LoadLibrary call gets: when the call runs, the search goes on to the current directory and, unless the flags say otherwise, to PATH. No place was found where a standard user can supply the file to this application. ' + $unsure +
                'named= are names that only stand in the data of an image that imports LoadLibrary. Many are never loaded: optional drivers, older versions of a library, lists of other products. Use both as names to look for in a load trace.') `
            -Fix 'Load optional DLLs by full path, or with LOAD_LIBRARY_SEARCH_SYSTEM32 when they belong to Windows, and remove calls for files that are no longer shipped.' `
            -AttributionBasis 'established-code' -Subject $root -Dimension 'dll-runtime-names' -ObsValue 'unresolved' -Basis 'Inferred'
    }

    $left = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkNativeLoadLibrary'
    if ($left) {
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.loadlibrary-not-evaluated' @left `
            -Title 'DLL loads in native code: not everything could be evaluated' -File $root `
            -Description 'These images or places were not read, so nothing is known about a DLL plant through them. A path on a share is never opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on, with a larger -MaxSeconds when the time ran out.' `
            -Subject $root -Dimension 'dll-runtime-coverage'
    }
}
