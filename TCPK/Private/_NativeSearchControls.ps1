#requires -Version 5.1
# Calls a native program makes to change its own DLL search order, read from the import tables.
#
#   SetDefaultDllDirectories  from the call on, every LoadLibrary and delay load by bare name in
#                             the process uses only the LOAD_LIBRARY_SEARCH_* directories in its
#                             argument. None of them is the current directory or PATH. The
#                             application directory stays in the search for APPLICATION_DIR and
#                             DEFAULT_DIRS and leaves it for SYSTEM32.
#   SetDllDirectory           puts one directory after the application directory and takes the
#                             current directory out. PATH is still searched.
#   AddDllDirectory           adds a directory used only by searches with USER_DIRS.
#
# None of them changes static imports resolved before the call. An import entry does not prove that
# the call is made, when, or with which argument, so it lowers a delay-load lead and never removes
# one. A name looked up with GetProcAddress has no import entry and is not seen.

$script:TcpkSearchControlCache = @{}

# The three controls one image imports: { Read; DefaultDirs; SetDllDirectory; AddDllDirectory }.
# Read=$false: the import tables were not parsed, so the three values say nothing.
function Get-TcpkNativeSearchControls {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    $key = $Path.ToLowerInvariant()
    if ($script:TcpkSearchControlCache.ContainsKey($key)) { return $script:TcpkSearchControlCache[$key] }
    $r = [pscustomobject]@{ Read = $false; DefaultDirs = $false; SetDllDirectory = $false; AddDllDirectory = $false }
    $fi = $null
    if ($Path) { $fi = Get-TcpkPeFunctionImports -Path $Path }
    if ($null -ne $fi) {
        $r.Read = $true
        foreach ($table in @($fi.Imported, $fi.DelayImported)) {
            foreach ($dll in @($table.Keys)) {
                # The functions live in kernel32, also reached through kernelbase and the API set.
                # The same name exported by another DLL is that DLL's own function.
                if ($dll -ne 'kernel32.dll' -and $dll -ne 'kernelbase.dll' -and
                    -not $dll.StartsWith('api-ms-win-core-', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                foreach ($fn in @($table[$dll])) {
                    if ($fn -ceq 'SetDefaultDllDirectories') { $r.DefaultDirs = $true }
                    elseif ($fn -ceq 'SetDllDirectoryW' -or $fn -ceq 'SetDllDirectoryA') { $r.SetDllDirectory = $true }
                    elseif ($fn -ceq 'AddDllDirectory') { $r.AddDllDirectory = $true }
                }
            }
        }
    } elseif ($Path) {
        Write-Verbose "search controls: import tables not parsed: $Path"
    }
    $script:TcpkSearchControlCache[$key] = $r
    return $r
}

# The controls in force for the delay loads of one importer: for each control the file name of the
# module that imports it, '' when none does. The setting belongs to the process, so it counts when
# the importer itself imports the function, or when every exe known to load the importer does. One
# exe without it leaves the search as it was.
function Get-TcpkDelaySearchControl {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root
    )
    $out = [pscustomobject]@{ DefaultDirs = ''; SetDllDirectory = ''; AddDllDirectory = '' }
    if (-not $ImporterPath) { return $out }
    # Asked for once per delay import. '|' is in no file name, so the key meets none of an image.
    $ck = "$ImporterPath|$Root".ToLowerInvariant()
    if ($script:TcpkSearchControlCache.ContainsKey($ck)) { return $script:TcpkSearchControlCache[$ck] }
    $own = Get-TcpkNativeSearchControls -Path $ImporterPath
    $exes = @((Get-TcpkImporterProcessImages -ImporterPath $ImporterPath -Root $Root).Paths)
    foreach ($c in @('DefaultDirs', 'SetDllDirectory', 'AddDllDirectory')) {
        if ($own.$c) { $out.$c = [System.IO.Path]::GetFileName($ImporterPath); continue }
        if (-not $exes.Count) { continue }
        $without = @($exes | Where-Object { -not (Get-TcpkNativeSearchControls -Path $_).$c })
        if (-not $without.Count) { $out.$c = [System.IO.Path]::GetFileName($exes[0]) }
    }
    $script:TcpkSearchControlCache[$ck] = $out
    return $out
}
