function Test-TcpkExportForwarders {
<#
.SYNOPSIS
    Export forwarders of shipped DLLs that send the loader to a DLL a standard user can supply.

.DESCRIPTION
    A DLL can forward an export to another DLL: the export address table entry holds the text
    'MODULE.Function' (or 'MODULE.#ordinal') instead of code, and the loader loads MODULE when a
    program binds that export. The import checks read import tables only, so a forward to a module
    that is shipped nowhere is not seen there. This check reads every export address table under
    -Path (Get-TcpkPeExportForwarders, offline, on any host), groups the forwarders of one DLL by
    the module they name and asks the shared DLL resolver (Resolve-TcpkDllPlantability) where that
    module would be taken from. It is static and read-only: nothing is loaded, written or started.

    WHAT IS REPORTED (dllsearch.forwarder-phantom, one finding per forwarding DLL and module, up to
    8 forwarders named):
      * the module is not shipped beside the DLL or in the application directory, is not a
        KnownDLL and is not in the system directory: the search runs on to the current directory
        and PATH
      * the module exists in System32 and is not a KnownDLL, and the directory searched before it
        takes new files from a standard user (only then: a name System32 has is no lead when that
        directory is protected)
      * the forwarder names a module by full path in a directory a standard user can write

    WHAT IS NOT REPORTED.
      * API set names, KnownDLLs of the scan host, names a side-by-side manifest supplies, and
        modules shipped beside the forwarding DLL or in the application directory.
      * A forward to the forwarding DLL itself, and a module the forwarding DLL imports in its own
        import table (Test-TcpkPhantomDlls judges that import).
      * Forwarders of files named like an API set (api-ms-win-crt-*.dll of the UCRT redistributable),
        of .NET and SDK files and of the runtimes TCPK knows (C runtime, graphics, browser).

    CONSUMERS. The forward is resolved when a program binds the export. An image of the tree that
    imports a forwarded export by name from the forwarding DLL, and whose import lands on that
    file, is a consumer (consumer=). Severity then follows who runs the consumer, with the helper the
    import checks use (Get-TcpkDllPlantContext): HIGH for a service, privileged task or elevated
    program, or for an incomplete loader search (loader-lookup=incomplete), when a standard user
    can write the load directory or a machine PATH directory; MEDIUM for a missing module otherwise.
    Without a consumer only GetProcAddress or an import by ordinal (not read here) resolves the
    forward: LOW when a standard user can place the file, INFO otherwise.

    CONFIDENCE is Inferred throughout, and boundary=true is never set. Which directories the
    loader searches for a forwarded module is not documented; the check assumes the search of a load
    by name in the consuming process, with no DependentLoadFlags cap (forwarder-search=unverified).

    NOT EVALUATED (dllsearch.forwarder-not-evaluated, INFO): export tables that could not be read,
    forwarder text that names no module, modules not looked up in System32 off Windows, load
    directories whose permissions were not read or are on a share (never opened), copies of packages,
    and whatever the time for the check left over.

.PARAMETER Path
    File or directory to scan.

.PARAMETER MaxSeconds
    Time for the whole check (default 180). Half of it is for reading export tables. What is left
    over is named in dllsearch.forwarder-not-evaluated.

.EXAMPLE
    Test-TcpkExportForwarders -Path 'C:\Program Files\Acme'

.EXAMPLE
    Test-TcpkExportForwarders -Path 'C:\Program Files\Acme\bin\proxy.dll' -Verbose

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
    $skipped = @{}
    $clock = [System.Diagnostics.Stopwatch]::StartNew()

    $files = @(Get-TcpkPeFiles -Path $Path | Where-Object { $_ })
    if (Test-TcpkCheckBudgetExpired) { $open.Add("files under ${root}: the list is incomplete, the time for this check ran out") }

    # ---- forwarders, per image (half of the time) ----------------------------------------
    $sources = New-Object 'System.Collections.Generic.List[object]'
    $late = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $files) {
        $leaf = Get-TcpkForwarderLeaf -Name $f.Name
        $why = Get-TcpkForwarderSourceSkip -Leaf $leaf
        if ($why) { $skipped["source-$why"] = 1 + [int]$skipped["source-$why"]; continue }
        if ($clock.Elapsed.TotalSeconds -gt ($MaxSeconds / 2) -or (Test-TcpkCheckBudgetExpired)) { $late.Add($f.FullName); continue }
        $fw = Get-TcpkPeExportForwarders -Path $f.FullName
        if (-not $fw.Read) { $open.Add("$($f.FullName) (not opened: $($fw.Why))"); continue }
        if (-not $fw.IsPe) { Write-Verbose "Test-TcpkExportForwarders: not a program image: $($f.FullName)"; continue }
        if (-not $fw.Ok) { $open.Add("$($f.FullName) (export table not read: $($fw.Why))"); continue }
        if ($fw.Capped) { $open.Add("$($f.FullName) (more than $($script:TcpkForwarderMaxFunctions) exports, the rest was not read)") }
        foreach ($u in @($fw.Unparsed | Select-Object -First 5)) { $open.Add("$($f.FullName) ($u)") }
        if (@($fw.Unparsed).Count -gt 5) { $open.Add("$($f.FullName) ($(@($fw.Unparsed).Count - 5) more forwarders not understood)") }
        if (@($fw.Forwarders).Count) { $sources.Add([pscustomobject]@{ File = $f; Leaf = $leaf; Fwd = $fw }) }
    }
    Write-Verbose "Test-TcpkExportForwarders: $($files.Count) image(s), $($sources.Count) with forwarders, $($late.Count) not read in time"

    # ---- who can supply each forwarded module ----------------------------------------------
    $index = $null
    $fnCache = @{}
    foreach ($src in $sources) {
        $f = $src.File
        if ($clock.Elapsed.TotalSeconds -gt $MaxSeconds -or (Test-TcpkCheckBudgetExpired)) { $late.Add($f.FullName); continue }
        # One image that cannot be judged does not take the results of the others with it.
        try {
            $info = Read-TcpkPe -Path $f.FullName
            if (-not $info) { $open.Add("$($f.FullName) (headers not parsed, its forwarders were not judged)"); continue }
            if (Test-TcpkIsKernelImage -Info $info) { $skipped['source-kernel-image'] = 1 + [int]$skipped['source-kernel-image']; continue }
            $appDir = Get-TcpkImporterAppDir -ImporterPath $f.FullName -Root $root
            $groups = @(Get-TcpkForwarderGroups -Forwarders @($src.Fwd.Forwarders))
            if ($groups.Count -gt $script:TcpkForwarderMaxGroups) {
                $open.Add("$($f.FullName) (forwards to $($groups.Count) modules, the first $($script:TcpkForwarderMaxGroups) were judged)")
                $groups = @($groups | Select-Object -First $script:TcpkForwarderMaxGroups)
            }
            foreach ($g in $groups) {
                if ($clock.Elapsed.TotalSeconds -gt $MaxSeconds -or (Test-TcpkCheckBudgetExpired)) { $late.Add("$($f.FullName) -> $($g.Stem)"); continue }
                # The import tables of the tree are read once, and only when a forward needs them.
                if ($null -eq $index) {
                    $index = Get-TcpkForwarderImportIndex -Files $files -Clock $clock -MaxSeconds $MaxSeconds
                    if (-not $index.Complete) { $open.Add("import tables under ${root}: not all read, the time for this check ran out, so a consumer can be missing") }
                }
                $d = Resolve-TcpkForwarderGroup -Source $src -Group $g -Info $info -AppDir $appDir -Root $root -Index $index -FnCache $fnCache
                if ($d.Search -and $d.Search.Capped) { $open.Add("$($f.FullName) -> $($g.Stem) (consumers: $($d.Search.Read) of $($d.Search.Candidates) images read)") }
                if ($d.Search) { foreach ($u in @($d.Search.Unread)) { $open.Add("$u (function imports not read, so whether it binds an export $($f.Name) forwards is not known)") } }
                switch ($d.Action) {
                    'report' { New-TcpkForwarderFinding -Source $src -Group $g -Decision $d }
                    'open'   { $open.Add($d.Open) }
                    default  { $skipped[$d.Reason] = 1 + [int]$skipped[$d.Reason] }
                }
            }
        } catch { $open.Add("$($f.FullName) ($($_.Exception.Message))") }
    }

    if ($late.Count) {
        foreach ($l in $late) { Write-Verbose "Test-TcpkExportForwarders: time ran out before $l" }
        $open.Add("$($late.Count) image(s) or module(s), the time for this check ran out: $(@($late | Select-Object -First 5) -join ', ')")
    }
    if ($skipped.Count) {
        $parts = @($skipped.Keys | Sort-Object | ForEach-Object { "$_=$($skipped[$_])" })
        Write-Verbose "Test-TcpkExportForwarders: not reported: $($parts -join ', ')"
    }

    $left = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkExportForwarders'
    if ($left) {
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.forwarder-not-evaluated' @left `
            -Title 'Export forwarders: not everything could be evaluated' -File $root `
            -Description 'These export tables, forwarded modules or directories were not read, so nothing is known about a DLL plant through them. A directory on a share is never opened. Run the check on the machine the application is installed on, from an elevated 64-bit PowerShell, with a larger -MaxSeconds when the time ran out.' `
            -AttributionBasis 'established-code' -Subject $root -Dimension 'dll-forwarder-coverage'
    }
}
