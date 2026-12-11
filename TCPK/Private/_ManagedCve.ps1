# Read a shipped .NET assembly's OWN identity (package name + version) so a bare managed DLL
# gets CVE-checked even when the app ships no *.deps.json / packages.config manifest.
#
# WHY: the OSV NuGet path only sees packages DECLARED in a manifest. A mixed native + .NET app
# often ships Newtonsoft.Json.dll etc. as loose DLLs with no manifest,
# so they were never CVE-checked. Reading the assembly identity via the bundled Mono.Cecil closes
# that gap. Uses AssemblyInformationalVersion (== the NuGet package version, e.g. "13.0.4+sha");
# NEVER AssemblyVersion, which vendors freeze (13.0.0.0) and would misfire the version compare.

# Framework / runtime assemblies whose CVEs track the .NET runtime, not a NuGet package version --
# skipped to avoid noise + wasted OSV queries. Real NuGet packages that happen to be Microsoft-
# published (System.Text.Json, System.IdentityModel.*, Microsoft.Data.SqlClient, ...) are NOT
# skipped: only the base-runtime assemblies are.
$script:TcpkFxAsmSkip = '^(mscorlib|netstandard|WindowsBase|PresentationCore|PresentationFramework|ReachFramework|System\.Private\..*|System|System\.Core|System\.Xml|System\.Data|System\.Drawing|System\.Windows\.Forms|System\.Runtime|System\.Configuration|System\.ServiceModel|System\.Web|clr.*|coreclr|Microsoft\.CSharp|Microsoft\.VisualBasic|Microsoft\.Win32\..*|Accessibility|UIAutomation.*)$'

# Assembly (and DLL) name -> the NuGet package id(s) that ship it, for packages whose id is not
# the assembly name. OSV keys NuGet advisories by package id, so a query under the assembly name
# alone came back empty. Every entry is taken from the nuget.org catalog's file list of that
# package (lib/<tfm>/<name>.dll), checked 2026-12-02:
#   SharpZipLib 1.3.2              -> ICSharpCode.SharpZipLib.dll
#   SSH.NET 2020.0.1, 2025.0.0     -> Renci.SshNet.dll
#   BouncyCastle 1.8.5, Portable.BouncyCastle 1.8.5, BouncyCastle.NetCore 1.8.5 -> BouncyCastle.Crypto.dll
# The assembly name is still queried as well. Add an entry only with the same kind of source.
$script:TcpkNugetAsmAlias = @{
    'ICSharpCode.SharpZipLib' = @('SharpZipLib')
    'Renci.SshNet'            = @('SSH.NET')
    'BouncyCastle.Crypto'     = @('BouncyCastle', 'Portable.BouncyCastle', 'BouncyCastle.NetCore')
}

# NuGet ids to query for one assembly: the mapped package id(s), then the assembly name itself.
# Keyed on the assembly name, or the DLL's base name when the assembly name is not in the map.
function Get-TcpkNugetIdsForAssembly {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$AssemblyName, [string]$FileName = '')
    $ids = New-Object System.Collections.Generic.List[string]
    $key = $null
    foreach ($k in @($script:TcpkNugetAsmAlias.Keys)) { if ($k -ieq $AssemblyName) { $key = $k; break } }
    if (-not $key -and $FileName) {
        $bn = [IO.Path]::GetFileNameWithoutExtension($FileName)
        foreach ($k in @($script:TcpkNugetAsmAlias.Keys)) { if ($k -ieq $bn) { $key = $k; break } }
    }
    if ($key) { foreach ($id in $script:TcpkNugetAsmAlias[$key]) { if (-not $ids.Contains($id)) { $ids.Add($id) } } }
    if (-not ($ids -icontains $AssemblyName)) { $ids.Add($AssemblyName) }
    return @($ids.ToArray())
}

function Get-TcpkManagedNugetComponents {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    if (-not (Initialize-TcpkCecil)) { return @() }
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter '*.dll' -ErrorAction SilentlyContinue)) {
        $asm = $null; try { $asm = Get-TcpkCecilAssembly $f.FullName } catch { }
        if (-not $asm) { continue }                          # native / unreadable -> Cecil returns null
        $name = "$($asm.Name.Name)"; if (-not $name) { continue }
        if ($name -match $script:TcpkFxAsmSkip) { continue }

        # version: AssemblyInformationalVersion first (the true NuGet version), then FileVersion.
        # AssemblyVersion is deliberately NOT used (often frozen to <major>.0.0.0).
        $ver = $null
        try {
            $ia = $asm.CustomAttributes | Where-Object { "$($_.AttributeType.FullName)" -eq 'System.Reflection.AssemblyInformationalVersionAttribute' } | Select-Object -First 1
            if ($ia -and $ia.ConstructorArguments.Count) { $ver = "$($ia.ConstructorArguments[0].Value)" }
        } catch { }
        if (-not $ver) { try { $ver = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName).FileVersion } catch { } }
        if (-not $ver) { continue }
        $mm = [regex]::Match("$ver", '^\d+\.\d+(\.\d+)?'); if (-not $mm.Success) { continue }
        $ver = $mm.Value

        # One component per NuGet id that ships this assembly, plus the assembly name. Group
        # ties them to the one DLL, so the CVE engine reports an advisory once per DLL.
        $group = "nuget-asm|$($name.ToLowerInvariant())|$ver"
        foreach ($id in @(Get-TcpkNugetIdsForAssembly -AssemblyName $name -FileName $f.Name)) {
            $key = "$($id.ToLowerInvariant())|$ver"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $out.Add([pscustomobject]@{ Name = $id; Version = $ver; File = $f.Name; Assembly = $name; Group = $group })
        }
    }
    return @($out.ToArray())
}

# ----- native e_sqlite3.dll -> SQLitePCLRaw.lib.e_sqlite3 -----
# e_sqlite3.dll is native, so the reader above skips it, and its version resource is SQLite's
# (3.x), not the package's: it never gives the package version. The version is taken only from
# a NuGet package folder around the DLL, <package>\runtimes\<rid>\native\e_sqlite3.dll, where
# <package> is one of
#   <id lower>\<version>                  global packages folder (PackageReference restore)
#   <Id>.<Version>                        packages.config restore folder
# or any folder that holds a .nuspec naming the package (a copied package folder). A .nuspec
# or a <Id>.<Version>.nupkg in that folder must agree with the folder name. Only the id
# SQLitePCLRaw.lib.e_sqlite3 is mapped. A published app keeps e_sqlite3.dll at its root or
# under runtimes\<rid>\native with no version folder: nothing is mapped there, and the package
# is checked only when a manifest (deps.json) names it.
$script:TcpkESqlite3Id = 'SQLitePCLRaw.lib.e_sqlite3'

# Id and version a .nuspec names, or $null when it cannot be read. DTDs refused, no resolver,
# at most 1 MB.
function Read-TcpkNuspecIdentity {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path)
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($fi.Length -gt 1048576) { return $null }
        $settings = New-Object System.Xml.XmlReaderSettings
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $xr = [System.Xml.XmlReader]::Create($fi.FullName, $settings)
        try {
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $doc.Load($xr)
        } finally { $xr.Close() }
        $meta = '/*[local-name()="package"]/*[local-name()="metadata"]/*[local-name()="{0}"]'
        $id = $doc.SelectSingleNode(($meta -f 'id'))
        $ver = $doc.SelectSingleNode(($meta -f 'version'))
        if ($null -eq $id -or $null -eq $ver) { return $null }
        return [pscustomobject]@{ Id = $id.InnerText.Trim(); Version = $ver.InnerText.Trim() }
    } catch {
        Write-Verbose "nuspec $Path not read: $($_.Exception.Message)"
        return $null
    }
}

# The version in '<Id>.<Version>' (a packages.config folder, or a .nupkg name without its
# extension) for the SQLitePCLRaw.lib.e_sqlite3 id, normalized, or ''.
function Get-TcpkESqlite3FolderVersion {
    [CmdletBinding()] param([AllowEmptyString()][string]$Name)
    $pre = "$script:TcpkESqlite3Id."
    if (-not $Name.StartsWith($pre, [StringComparison]::OrdinalIgnoreCase)) { return '' }
    $v = $Name.Substring($pre.Length)
    if ($v -notmatch '^\d') { return '' }
    return (ConvertTo-TcpkNuGetVersion -Version $v)
}

# One component per e_sqlite3.dll under $Dir whose NuGet package version is known from its
# package folder (see above): Name (the id), Version (normalized), File (path under $Dir),
# Evidence (what named the version). Never throws for one file.
function Get-TcpkNativeNugetComponents {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    $base = ''
    try { $base = (Get-Item -LiteralPath $Dir -ErrorAction Stop).FullName.TrimEnd('\', '/') } catch { return @() }
    foreach ($f in (Get-ChildItem -LiteralPath $base -Recurse -File -Filter 'e_sqlite3.dll' -ErrorAction SilentlyContinue)) {
        try {
            $native = $f.Directory
            if ($null -eq $native -or $native.Name -ine 'native') { continue }
            $rid = $native.Parent
            if ($null -eq $rid) { continue }
            $rt = $rid.Parent
            if ($null -eq $rt -or $rt.Name -ine 'runtimes') { continue }
            $pkg = $rt.Parent
            if ($null -eq $pkg) { continue }
            # Every source found must name the same id and version.
            $seen = New-Object 'System.Collections.Generic.List[object]'
            $bad = $false
            $fv = Get-TcpkESqlite3FolderVersion -Name $pkg.Name
            if ($fv) { $seen.Add([pscustomobject]@{ Id = $pkg.Name.Substring(0, $script:TcpkESqlite3Id.Length); Version = $fv; From = "folder $($pkg.Name)" }) }
            elseif ($null -ne $pkg.Parent -and $pkg.Parent.Name -ieq $script:TcpkESqlite3Id -and $pkg.Name -match '^\d') {
                $gv = ConvertTo-TcpkNuGetVersion -Version $pkg.Name
                if ($gv) { $seen.Add([pscustomobject]@{ Id = $pkg.Parent.Name; Version = $gv; From = "folder $($pkg.Parent.Name)\$($pkg.Name)" }) }
            }
            foreach ($ns in @(Get-ChildItem -LiteralPath $pkg.FullName -File -Filter '*.nuspec' -ErrorAction SilentlyContinue)) {
                $n = Read-TcpkNuspecIdentity -Path $ns.FullName
                $nv = ''
                if ($null -ne $n) { $nv = ConvertTo-TcpkNuGetVersion -Version $n.Version }
                if ($null -eq $n -or -not $nv -or $n.Id -ine $script:TcpkESqlite3Id) { $bad = $true; break }
                $seen.Add([pscustomobject]@{ Id = $n.Id; Version = $nv; From = $ns.Name })
            }
            if ($bad) { continue }
            foreach ($np in @(Get-ChildItem -LiteralPath $pkg.FullName -File -Filter '*.nupkg' -ErrorAction SilentlyContinue)) {
                $pn = [IO.Path]::GetFileNameWithoutExtension($np.Name)
                $pv = Get-TcpkESqlite3FolderVersion -Name $pn
                if (-not $pv) { $bad = $true; break }
                $seen.Add([pscustomobject]@{ Id = $pn.Substring(0, $script:TcpkESqlite3Id.Length); Version = $pv; From = $np.Name })
            }
            if ($bad -or $seen.Count -eq 0) { continue }
            if (@($seen | ForEach-Object { $_.Version } | Sort-Object -Unique).Count -ne 1) { continue }
            # The id as a .nuspec or an <Id>.<Version> name spells it, else the canonical spelling.
            $id = $script:TcpkESqlite3Id
            foreach ($s in $seen) { if ($s.Id -cne $s.Id.ToLowerInvariant()) { $id = $s.Id; break } }
            $rel = $f.FullName
            if ($rel.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { $rel = $rel.Substring($base.Length).TrimStart('\', '/') }
            $out.Add([pscustomobject]@{ Name = $id; Version = $seen[0].Version; File = $rel
                                        Evidence = (@($seen | ForEach-Object { $_.From }) -join ', ') })
        } catch {
            Write-Verbose "e_sqlite3.dll at $($f.FullName) not mapped: $($_.Exception.Message)"
        }
    }
    return @($out.ToArray())
}
