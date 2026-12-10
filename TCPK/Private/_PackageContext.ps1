# Is an image part of an MSIX / AppX package, and what does that do to the DLL search?
#
# A process of a packaged application uses its own search order (documented): redirection, API sets,
# side-by-side manifests, loaded modules and KnownDLLs as usual, then the folders of the package and of
# the framework packages it depends on, the folder of the program, and System32. The current directory
# and PATH are not in it. The order also holds for a DLL that is not package code.
#
# An image counts as packaged when a folder at or above it holds AppxManifest.xml with an Application
# entry, and the folder is a package: it carries AppxBlockMap.xml, which every built package has, or it
# is an installed one below WindowsApps. Left out, so the desktop order stays in force:
#   * a manifest with AllowExternalContent: the program runs from a folder outside the package
#   * a framework package: its DLLs run in the process of another package
#   * a package with folders the user may change (MutablePackageDirectories)
#   * a program declared with RuntimeBehavior win32App
#
# PERMISSIONS. An installed package is in a folder Windows protects. The same files unpacked elsewhere
# carry the permissions of the copy, which say nothing about the installation. Only an installed package
# is measured.

$script:TcpkPackageContextCache = @{}

# Package facts for the folder that holds AppxManifest.xml, $null when it is not a package as above.
function Read-TcpkPackageContext {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $installed = ((Get-TcpkPackageFamilyFromPath -Path $Dir) -ne '')
    if (-not $installed -and -not [System.IO.File]::Exists([System.IO.Path]::Combine($Dir, 'AppxBlockMap.xml'))) { return $null }
    $x = Read-TcpkAppxManifest -ExpandedPath $Dir
    if ($null -eq $x) { Write-Verbose "package context: $Dir has an AppxManifest.xml that could not be parsed, so the desktop search order is assumed"; return $null }
    if (-not $x.SelectSingleNode("/*[local-name()='Package']/*[local-name()='Applications']/*[local-name()='Application']")) { return $null }
    $skip = $x.SelectSingleNode("//*[local-name()='AllowExternalContent'][normalize-space(.)='true'] | //*[local-name()='Framework'][normalize-space(.)='true'] | //*[local-name()='MutablePackageDirectories' or local-name()='MutablePackageDirectory'] | //*[local-name()='Application'][@*[local-name()='RuntimeBehavior']='win32App']")
    if ($skip) { return $null }
    $id = $x.SelectSingleNode("/*[local-name()='Package']/*[local-name()='Identity']")
    $name = ''
    if ($id) { $name = "$($id.GetAttribute('Name'))" }
    if (-not $name) { return $null }
    # LoaderSearchPathOverride names up to five more folders of the package to search.
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $dirs.Add($Dir)
    foreach ($n in @($x.SelectNodes("//*[local-name()='LoaderSearchPathOverride']/*[local-name()='LoaderSearchPathEntry']"))) {
        $f = "$($n.GetAttribute('FolderPath'))".Trim().Trim('\', '/')
        if (-not $f -or $f.IndexOf('..') -ge 0 -or $f.IndexOf(':') -ge 0) { continue }
        $dirs.Add([System.IO.Path]::Combine($Dir, $f.Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)))
    }
    return [pscustomobject]@{ Name = $name; Root = $Dir; Installed = $installed; SearchDirs = $dirs.ToArray() }
}

# The package a file or directory belongs to: { Name; Root; Installed; SearchDirs }, or $null.
#   SearchDirs  the folders of the package the loader searches by name
# Cached per directory until Clear-TcpkDllResolveCache.
function Get-TcpkPackageContext {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) { return $null }
    $first = $Dir.TrimEnd('\', '/').ToLowerInvariant()
    if ($script:TcpkPackageContextCache.ContainsKey($first)) { return $script:TcpkPackageContextCache[$first] }
    $hit = $null
    $cur = $Dir
    for ($i = 0; $i -lt 24 -and $cur; $i++) {
        $has = $false
        try { $has = [System.IO.File]::Exists([System.IO.Path]::Combine($cur, 'AppxManifest.xml')) } catch { break }
        if ($has) { $hit = Read-TcpkPackageContext -Dir $cur; break }
        $cur = Get-TcpkDllParentDir -Path $cur
    }
    $script:TcpkPackageContextCache[$first] = $hit
    return $hit
}

# The record the import checks close with when names of a package could not be decided, because the
# files are a copy of the package and not the installed one. One record for all of them: the missing
# fact is the same for every name. Nothing is written for an empty list.
# The three checks write the same Subject, Dimension and ObsValue, so the redundancy pass keeps one.
function New-TcpkPackagedOpenFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Names,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Caller,
        [ValidateSet('Measured', 'Inferred')][string]$Basis = 'Inferred'
    )
    $o = Get-TcpkOpenItemFields -Open $Names -Caller $Caller
    if (-not $o) { return }
    New-TcpkFinding -Module 'static' -RuleId 'dllsearch.packaged-not-evaluated' @o `
        -Title 'DLL imports of a package: the installed folder was not examined' -File $Root `
        -Description ('These imports are not satisfied by the package itself, so Windows looks for them in the ' +
            'folders of the package, the folder of the program, the framework packages it depends on and System32. ' +
            'The current directory and PATH are not searched for a packaged program. A plant is possible only where a ' +
            'standard user can write one of those folders, and the files examined are a copy of the package, whose ' +
            'permissions say nothing about the installation. Install the package and scan its folder below WindowsApps. ' +
            'A name that a framework package supplies (the Visual C++ runtime, for example) is in the list too.') `
        -AttributionBasis 'established-code' -Subject $Root -Dimension 'dll-load-resolution-package' -Basis $Basis
}
