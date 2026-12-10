# Where the loader looks for the static imports of a Node.js addon (.node) and of a Python extension
# module (.pyd).
#
# No program imports these files. The runtime loads them by full path, with flags that move the
# search from the folder of the program to the folder of the module:
#   .node          Node.js calls LoadLibraryExW with LOAD_WITH_ALTERED_SEARCH_PATH (libuv uv_dlopen).
#                  The folder of the addon takes the place of the application directory. System32,
#                  the Windows directory, the current directory and PATH follow as usual.
#   .pyd, 3.8 on   LOAD_LIBRARY_SEARCH_DEFAULT_DIRS and LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR (0x1100):
#                  the folder of the module, the application directory, directories added at run time
#                  (os.add_dll_directory) and System32. Not the current directory, not PATH.
#   .pyd, before   LOAD_WITH_ALTERED_SEARCH_PATH, as for .node.
# Source: the published source of libuv and CPython. The order for each flag is documented for
# LoadLibraryEx. That the program in hand uses an unmodified runtime is not measured, so a score that
# rests on the flag is Inferred.
#
# The version of Python comes from the python3XY.dll the module itself imports: the interpreter refuses
# a module that names another version. A module built for the stable ABI imports python3.dll, which
# names none; then the python3XY.dll shipped in the folder of the module or one above it decides.
#
# Not modelled: a delay import of such a module (the delay-load helper searches from the program), and
# the imports of a DLL that only the module loads, which follow the search of the module.

$script:TcpkPythonDirCache = @{}

# 311 for python311.dll, 0 for any other name. python3.dll has no minor version.
function ConvertTo-TcpkPythonVersion {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Name)
    $m = [regex]::Match("$Name".Trim(), '^(?i)python([23])(\d{1,2})t?(?:_d)?\.dll$')
    if (-not $m.Success) { return 0 }
    return (100 * [int]$m.Groups[1].Value + [int]$m.Groups[2].Value)
}

# The Python a .pyd belongs to: { Version (311, 0 when unknown); Source (import, file or ''); Dll; Dir }.
#   Dll, Dir  the python3XY.dll shipped in the folder of the module or in one above it, up to and
#             including -Top; '' when none is
# With several versions in one folder and no version in the import table the lowest counts, because it
# is the one with the wider search.
function Get-TcpkPythonRuntime {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        $Info = $null,
        [AllowEmptyString()][AllowNull()][string]$Top = ''
    )
    $res = [pscustomobject]@{ Version = 0; Source = ''; Dll = ''; Dir = '' }
    if ($null -ne $Info) {
        $vers = @(@($Info.Imports) | ForEach-Object { ConvertTo-TcpkPythonVersion "$_" } | Where-Object { $_ } | Sort-Object)
        if ($vers.Count) { $res.Version = $vers[0]; $res.Source = 'import' }
    }
    $dir = Get-TcpkDllParentDir -Path $ImporterPath
    $topKey = ConvertTo-TcpkLoaderKey $Top
    for ($i = 0; $i -lt 24 -and $dir; $i++) {
        $key = ConvertTo-TcpkLoaderKey $dir
        if ($i -gt 0 -and (-not $topKey -or ($key -ne $topKey -and -not $key.StartsWith("$topKey\")))) { break }
        if (-not $script:TcpkPythonDirCache.ContainsKey($key)) {
            $hits = foreach ($n in (Get-TcpkDllDirNameSet -Dir $dir)) {
                $v = ConvertTo-TcpkPythonVersion $n
                if ($v) { [pscustomobject]@{ Name = $n; Version = $v } }
            }
            $script:TcpkPythonDirCache[$key] = @($hits | Where-Object { $_ } | Sort-Object Version)
        }
        $found = @($script:TcpkPythonDirCache[$key] | Where-Object { $_ -and ($res.Source -ne 'import' -or $_.Version -eq $res.Version) })
        if ($found.Count) {
            if (-not $res.Version) { $res.Version = $found[0].Version; $res.Source = 'file' }
            $res.Dir = $dir
            $res.Dll = [System.IO.Path]::Combine($dir, $found[0].Name)
            break
        }
        $dir = Get-TcpkDllParentDir -Path $dir
    }
    return $res
}

# How the runtime loads this importer, $null when it is neither a .node nor a .pyd.
#   Kind        node or python
#   Flags       LOAD_LIBRARY_SEARCH_* flags of the load, 0 for LOAD_WITH_ALTERED_SEARCH_PATH
#   SearchesApp the application directory is searched too (or may be: version not known)
#   Runtime     'Node.js', 'Python 3.11' or 'Python'
#   RuntimeDir  the folder of the python3XY.dll. It is searched as the application directory of
#               python.exe, or as the directory a frozen program adds at start
#   Token       Evidence token
function Get-TcpkAddonSearchInfo {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        $Info = $null,
        [AllowEmptyString()][AllowNull()][string]$Top = ''
    )
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension("$ImporterPath").ToLowerInvariant() } catch { return $null }
    if ($ext -eq '.node') {
        return [pscustomobject]@{ Kind = 'node'; Flags = 0; SearchesApp = $false; Runtime = 'Node.js'; RuntimeDir = ''; Token = 'addon-search=own-folder(node)' }
    }
    if ($ext -ne '.pyd') { return $null }
    $py = Get-TcpkPythonRuntime -ImporterPath $ImporterPath -Info $Info -Top $Top
    $v = [int]$py.Version
    $r = [pscustomobject]@{ Kind = 'python'; Flags = 0; SearchesApp = $false; Runtime = 'Python'; RuntimeDir = $py.Dir; Token = 'addon-search=unknown(python)' }
    if (-not $v) { $r.SearchesApp = $true; return $r }
    $r.Runtime = "Python $([Math]::Floor($v / 100)).$($v % 100)"
    if ($v -lt 308) { $r.Token = "addon-search=own-folder(python$v)"; return $r }
    $r.Flags = 0x1100
    $r.SearchesApp = $true
    $r.Token = 'python-load-flags=0x1100'
    return $r
}
