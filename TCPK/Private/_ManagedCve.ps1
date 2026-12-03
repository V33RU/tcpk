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
