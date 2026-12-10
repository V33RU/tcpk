#requires -Version 5.1
# Native library folders of a .NET application, read from its *.deps.json.
#
# The .NET host turns the native assets of the deps.json into the NATIVE_DLL_SEARCH_DIRECTORIES
# property: the folders that hold an asset which exists on disk. For a P/Invoke by bare name the
# runtime tries <folder>\<name> in each of them, by full path, before the assembly directory and
# the OS search. In a framework-dependent install the assets are the runtimeTargets entries with
# assetType native, laid out as runtimes\<rid>\native\<name>.dll. A RID-specific publish puts
# native assets flat in the application directory, which the resolver searches anyway.
#
# The host picks the entries for the RID of the process. The process architecture is known here
# only when the caller passes -Bitness; without it every Windows RID counts, x64 first.

$script:TcpkNativeAssetCache = @{}
$script:TcpkDepsJsonMaxBytes = 33554432

# The architecture a Windows RID names: 'x64', 'x86', 'arm64', 'arm', '' for a RID without one
# ('win', 'any'). $null for a RID that is not for Windows.
function Get-TcpkWindowsRidArch {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Rid)
    $r = "$Rid".Trim().ToLowerInvariant()
    if ($r -eq 'any') { return '' }
    $m = [regex]::Match($r, '^win[0-9]*(?:-(x64|x86|arm64|arm))?(?:-aot)?$')
    if (-not $m.Success) { return $null }
    return "$($m.Groups[1].Value)"
}

# Native asset folders declared by the *.deps.json files in one directory: { Dir; Arch } for each
# folder that holds at least one declared asset. Cached until Clear-TcpkDllResolveCache.
function Get-TcpkDepsNativeDirs {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) { return }
    $key = $Dir.TrimEnd('\', '/').ToLowerInvariant()
    if ($script:TcpkNativeAssetCache.ContainsKey($key)) {
        foreach ($x in $script:TcpkNativeAssetCache[$key]) { $x }
        return
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-TcpkDllNameSet
    foreach ($name in (Get-TcpkDllDirNameSet -Dir $Dir)) {
        if (-not $name.EndsWith('.deps.json', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $file = [System.IO.Path]::Combine($Dir, $name)
        $deps = $null
        try {
            $fi = New-Object System.IO.FileInfo($file)
            if (-not $fi.Exists) { continue }
            if ($fi.Length -gt $script:TcpkDepsJsonMaxBytes) { Write-Verbose "deps.json over the size limit, native folders not read: $file"; continue }
            $deps = [System.IO.File]::ReadAllText($file) | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Verbose "deps.json not parsed, native folders not read: $file ($($_.Exception.Message))"
            continue
        }
        if ($null -eq $deps -or -not $deps.PSObject.Properties['targets'] -or $null -eq $deps.targets) { continue }
        foreach ($tfm in $deps.targets.PSObject.Properties) {
            if ($null -eq $tfm.Value) { continue }
            foreach ($lib in $tfm.Value.PSObject.Properties) {
                if ($null -eq $lib.Value -or -not $lib.Value.PSObject.Properties['runtimeTargets'] -or $null -eq $lib.Value.runtimeTargets) { continue }
                foreach ($a in $lib.Value.runtimeTargets.PSObject.Properties) {
                    if ($null -eq $a.Value -or "$($a.Value.assetType)" -ine 'native') { continue }
                    $arch = Get-TcpkWindowsRidArch -Rid "$($a.Value.rid)"
                    if ($null -eq $arch) { continue }
                    # Only plain relative paths: the text comes from the target.
                    $full = $Dir
                    $ok = $true
                    foreach ($seg in "$($a.Name)".Split([char[]]@('/', '\'))) {
                        if (-not (Test-TcpkPlainName -Name $seg)) { $ok = $false; break }
                        $full = [System.IO.Path]::Combine($full, $seg)
                    }
                    if (-not $ok) { Write-Verbose "deps.json native asset '$($a.Name)' in $file is not a plain relative path, not followed"; continue }
                    $d = [System.IO.Path]::GetDirectoryName($full)
                    if ($seen.Contains("$arch|$d")) { continue }
                    if (-not [System.IO.File]::Exists($full)) { continue }
                    [void]$seen.Add("$arch|$d")
                    $out.Add([pscustomobject]@{ Dir = $d; Arch = $arch })
                }
            }
        }
    }
    $arr = $out.ToArray()
    $script:TcpkNativeAssetCache[$key] = $arr
    foreach ($x in $arr) { $x }
}

# The native library folders the runtime searches for P/Invokes of one managed assembly, in the
# order used here: caller-supplied folders, then x64 (the assumed process), no architecture, arm64
# and the 32-bit ones. Looked up from the *.deps.json in the assembly directory, in -AppDir, and,
# for an assembly under runtimes\<rid>\lib\<tfm>, in the directory that holds runtimes\.
#   -Bitness '32' or '64' keeps only folders of that architecture; '' keeps every Windows RID.
function Get-TcpkManagedNativeDirs {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$AppDir,
        [AllowEmptyString()][AllowNull()][string]$Bitness = '',
        [AllowNull()][AllowEmptyCollection()][string[]]$ProbeDirs = @()
    )
    $seen = New-TcpkDllNameSet
    foreach ($x in @($ProbeDirs)) {
        if (-not [string]::IsNullOrWhiteSpace($x) -and $seen.Add($x.TrimEnd('\', '/'))) { $x }
    }
    $impDir = Get-TcpkDllParentDir -Path $ImporterPath
    $bases = New-Object 'System.Collections.Generic.List[string]'
    foreach ($b in @($impDir, $AppDir)) { if ($b -and -not $bases.Contains($b)) { $bases.Add($b) } }
    $up = $impDir
    for ($i = 0; $i -lt 5 -and $up; $i++) {
        $parent = Get-TcpkDllParentDir -Path $up
        if ([System.IO.Path]::GetFileName($up) -ieq 'runtimes') {
            if ($parent -and -not $bases.Contains($parent)) { $bases.Add($parent) }
            break
        }
        $up = $parent
    }
    $found = New-Object 'System.Collections.Generic.List[object]'
    foreach ($b in $bases) { foreach ($n in @(Get-TcpkDepsNativeDirs -Dir $b)) { if ($n) { $found.Add($n) } } }
    $archs = @('x64', '', 'arm64', 'x86', 'arm')
    if ($Bitness -eq '64') { $archs = @('x64', '', 'arm64') }
    elseif ($Bitness -eq '32') { $archs = @('x86', '', 'arm') }
    foreach ($a in $archs) {
        foreach ($n in $found) {
            if ($n.Arch -eq $a -and $seen.Add($n.Dir.TrimEnd('\', '/'))) { $n.Dir }
        }
    }
}
