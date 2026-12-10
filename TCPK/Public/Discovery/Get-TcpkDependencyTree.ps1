function Get-TcpkDependencyTree {
<#
.SYNOPSIS
    Recursive DLL dependency analysis -- Dependency Walker equivalent.

.DESCRIPTION
    Builds the full DLL dependency tree for a PE file, resolving each import
    against the Windows DLL search order and annotating every node with its
    resolution status and hijack risk position.

    Resolution order used (matching Windows loader behavior):
      1. Application directory  (same directory as the root PE)
      2. System32               (%SystemRoot%\System32, or SysWOW64 if the root PE is 32-bit)
      3. Windows directory      (%SystemRoot%)
      4. PATH directories       (the system PATH, which every process has; the PATH of the
                                 scanning user is not used). An entry on a share is never
                                 opened; -Verbose names it.

    Resolution status per DLL node:
      FOUND-APPDIR   -- resolved to application directory
      FOUND-SYSTEM32 -- resolved to System32 or SysWOW64
      FOUND-WINDOWS  -- resolved to Windows directory
      FOUND-PATH     -- resolved to a PATH directory
      API-SET        -- an API set contract (api-* / ext-* prefix), routed by the loader; not a file
      MISSING        -- not found in any search location

    A name on this machine's KnownDLLs list is reported as FOUND-SYSTEM32 even when a
    same-named file sits in the application directory, because the loader uses its own copy.

    Each node also reports:
      IsDelayLoad    -- true if the DLL is delay-imported (wider hijack window)
      HijackRisk     -- NONE / MEDIUM / HIGH based on resolution position + writability
                        HIGH   : MISSING; or a standard user can write the application
                                 directory and the name is taken from there (FOUND-APPDIR) or
                                 searched for there first (FOUND-SYSTEM32, FOUND-WINDOWS and
                                 FOUND-PATH, unless it is a KnownDLL)
                        MEDIUM : FOUND-PATH; FOUND-APPDIR when no standard user can write the
                                 directory or its permissions were not read
                        NONE   : a KnownDLL, an API set, and FOUND-SYSTEM32 or FOUND-WINDOWS
                                 otherwise

    Who can write the application directory is read from its permissions, by SID. Nothing is
    written to it.

    The tree is built recursively up to $MaxDepth levels. Circular imports are
    detected and not followed again (marked Circular = true).

    Use Get-TcpkPeInfo to get the full PE header detail; this cmdlet focuses on
    the dependency graph for hijack analysis.

.PARAMETER Path
    The root PE file to analyze.

.PARAMETER MaxDepth
    Maximum recursion depth. Default 3 (covers most installer/app dependency trees).
    Set to 1 for a flat import list.

.PARAMETER ShowAll
    Include all nodes in the output, not just those with HijackRisk HIGH or MEDIUM.
    Default is to show all nodes.

.EXAMPLE
    Get-TcpkDependencyTree -Path .\app.exe | Format-Table -AutoSize
    Get-TcpkDependencyTree -Path .\app.exe -MaxDepth 2 |
        Where-Object { $_.HijackRisk -ne 'NONE' } |
        Sort-Object HijackRisk, DllName | Format-Table -AutoSize

.OUTPUTS
    [pscustomobject]  -- one per unique DLL node in the tree.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxDepth   = 3,
        [switch]$ShowAll
    )

    if (-not (Assert-TcpkWindows 'Get-TcpkDependencyTree')) { return }

    $rootFile = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $rootFile -or $rootFile.PSIsContainer) {
        Write-Warning "Get-TcpkDependencyTree: '$Path' is not a file."
        return
    }

    $appDir   = $rootFile.DirectoryName
    $sys32    = [IO.Path]::Combine($env:SystemRoot, 'System32')
    $wow64    = [IO.Path]::Combine($env:SystemRoot, 'SysWOW64')
    $winDir   = $env:SystemRoot
    Clear-TcpkDllResolveCache
    $pathDirs = @(foreach ($pd in @(Get-TcpkMachinePathDirs)) {
        $bar = Get-TcpkPathEntryBar -Dir $pd
        if ($bar) { Write-Verbose "Get-TcpkDependencyTree: PATH entry '$pd' not searched ($bar)"; continue }
        $pd
    })

    # Can a standard user add a file to the application directory? (affects HijackRisk)
    $appDirWritable = [bool](Get-TcpkDllLoadDirWritable -Dir $appDir).Writable

    # ---- Parse imports and delay-imports from a PE file using Read-TcpkPe ----
    # Read-TcpkPe returns Imports and DelayImports as arrays of DLL NAME STRINGS.
    # (This used to read a .DllName property that a string does not have, so every
    # file came back with no imports and the tree was always empty.)
    function _GetImports([string]$filePath) {
        try {
            $pe = Read-TcpkPe -Path $filePath
            if (-not $pe) { return @() }
            $result = [System.Collections.Generic.List[hashtable]]::new()
            foreach ($imp in $pe.Imports) {
                $n = "$imp".Trim()
                if ($n) { $result.Add(@{ Name=$n; IsDelay=$false }) }
            }
            foreach ($imp in $pe.DelayImports) {
                $n = "$imp".Trim()
                if ($n) { $result.Add(@{ Name=$n; IsDelay=$true }) }
            }
            return $result.ToArray()
        } catch { return @() }
    }

    # KnownDLLs. The loader takes these from its own copy and never searches for them, so a
    # same-named file in the application directory is not used. The set is the shared
    # resolver's scan-host set (live \KnownDlls, then the registry key, then a static
    # fallback list), read for the root PE's bitness.
    $rootBits = '64'
    try {
        $rootPe = Read-TcpkPe -Path $rootFile.FullName
        if ($rootPe -and $rootPe.PSObject.Properties['IsPE32Plus'] -and -not $rootPe.IsPE32Plus) { $rootBits = '32' }
    } catch { }
    $knownDlls = (Get-TcpkKnownDllSet -Bitness $rootBits).Set
    # The system directory a process of this bitness sees.
    $sysDir = $sys32
    if ($rootBits -eq '32' -and (Test-TcpkDllResolveOs64)) { $sysDir = $wow64 }

    # ---- Resolve a DLL name to a physical path using the search order ----
    function _ResolveDll([string]$dllName) {
        # API set contracts are routed by the loader to the DLL that implements them. No file
        # with that name has to exist, so the name is neither missing nor something that can
        # be supplied from a folder. The shared predicate (Test-TcpkIsApiSetName) is used so
        # this cmdlet and the DLL-planting checks agree: the loader routes names that begin
        # with api- or ext- to the API set runtime.
        if (Test-TcpkIsApiSetName -Name $dllName) {
            return @{ Status='API-SET'; ResolvedPath='' }
        }
        # The name is raw file content: a packed or truncated image can yield section bytes
        # here. On .NET Framework (Windows PowerShell 5.1) Path.Combine throws on a name
        # holding " < > | or a control character, which would end the whole walk and discard
        # the nodes already resolved. Such a name cannot be a file, so report it as missing.
        if ($dllName.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
            return @{ Status='MISSING'; ResolvedPath='' }
        }
        if ($knownDlls.Contains($dllName)) {
            $full = [IO.Path]::Combine($sysDir, $dllName)
            if ([IO.File]::Exists($full)) { return @{ Status='FOUND-SYSTEM32'; ResolvedPath=$full; Known=$true } }
            return @{ Status='FOUND-SYSTEM32'; ResolvedPath=''; Known=$true }
        }
        $candidates = @(
            @{ Status='FOUND-APPDIR';   Dir=$appDir }
            @{ Status='FOUND-SYSTEM32'; Dir=$sysDir }
            @{ Status='FOUND-WINDOWS';  Dir=$winDir }
        )
        foreach ($c in $candidates) {
            $full = [IO.Path]::Combine($c.Dir, $dllName)
            if ([IO.File]::Exists($full)) {
                return @{ Status=$c.Status; ResolvedPath=$full }
            }
        }
        foreach ($pd in $pathDirs) {
            $full = [IO.Path]::Combine((Get-TcpkLoaderViewDir -Dir $pd -Bitness $rootBits), $dllName)
            if ([IO.File]::Exists($full)) {
                return @{ Status='FOUND-PATH'; ResolvedPath=$full }
            }
        }
        return @{ Status='MISSING'; ResolvedPath='' }
    }

    # ---- Classify hijack risk ----
    function _HijackRisk($resolution) {
        if ($resolution.Known -or $resolution.Status -eq 'API-SET') { return 'NONE' }
        if ($resolution.Status -eq 'MISSING' -or $appDirWritable) { return 'HIGH' }
        if ($resolution.Status -eq 'FOUND-APPDIR' -or $resolution.Status -eq 'FOUND-PATH') { return 'MEDIUM' }
        return 'NONE'
    }

    # Known OS / redistributable DLLs to skip recursion into (they have no app-specific imports)
    $skipRecurse = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    foreach ($n in @(
        'ntdll.dll','kernel32.dll','kernelbase.dll','advapi32.dll','user32.dll',
        'gdi32.dll','ole32.dll','oleaut32.dll','comctl32.dll','shell32.dll',
        'shlwapi.dll','ws2_32.dll','rpcrt4.dll','sechost.dll','msvcrt.dll',
        'msvcp_win.dll','vcruntime140.dll','vcruntime140_1.dll',
        'msvcp140.dll','msvcp140_1.dll','api-ms-win-core-*.dll',
        'ucrtbase.dll','ucrtbased.dll','mfc140.dll','mfc140u.dll',
        'wldp.dll','crypt32.dll','bcrypt.dll','bcryptprimitives.dll',
        'wintrust.dll','version.dll','winmm.dll','imm32.dll','uxtheme.dll',
        'ntdll.dll','clr.dll','clrjit.dll','mscorwks.dll','mscoree.dll',
        'coreclr.dll','hostpolicy.dll','hostfxr.dll'
    )) { $null = $skipRecurse.Add($n) }

    # ---- BFS traversal ----
    $visited  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $results  = [System.Collections.Generic.List[pscustomobject]]::new()

    # Queue entries: @{ FilePath; DllName; ParentName; Depth; IsDelay }
    $queue = [System.Collections.Generic.Queue[hashtable]]::new()
    $queue.Enqueue(@{
        FilePath   = $rootFile.FullName
        DllName    = $rootFile.Name
        ParentName = ''
        Depth      = 0
        IsDelay    = $false
    })

    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        $imports = _GetImports $node.FilePath

        foreach ($imp in $imports) {
            $dllName = $imp.Name
            $isDelay = $imp.IsDelay

            $resolution = _ResolveDll $dllName
            $risk       = _HijackRisk $resolution

            $alreadySeen = $visited.Contains($dllName)
            $null = $visited.Add($dllName)

            $entry = [pscustomobject]@{
                DllName      = $dllName
                ParentDll    = $node.DllName
                Depth        = $node.Depth + 1
                Status       = $resolution.Status
                ResolvedPath = $resolution.ResolvedPath
                IsDelayLoad  = $isDelay
                HijackRisk   = $risk
                Circular     = $alreadySeen
            }
            $results.Add($entry)

            # Recurse if: not seen before, within depth limit, has a resolved path,
            # and not in the OS skip list.
            if (-not $alreadySeen -and
                ($node.Depth + 1) -lt $MaxDepth -and
                $resolution.ResolvedPath -and
                -not $skipRecurse.Contains($dllName)) {
                $queue.Enqueue(@{
                    FilePath   = $resolution.ResolvedPath
                    DllName    = $dllName
                    ParentName = $node.DllName
                    Depth      = $node.Depth + 1
                    IsDelay    = $isDelay
                })
            }
        }
    }

    $results.ToArray()
}
