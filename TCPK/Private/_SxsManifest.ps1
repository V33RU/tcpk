#requires -Version 5.1
# Private side-by-side assemblies: which DLL names an application manifest takes from a folder
# that ships with the application.
#
# A manifest dependentAssembly that is not a Windows shared assembly is looked for under the
# application directory. The documented assembly searching sequence, after WinSxS, is:
#     <appdir>\<name>.dll                  (manifest embedded in the DLL, RT_MANIFEST id 1)
#     <appdir>\<name>.manifest
#     <appdir>\<name>\<name>.dll
#     <appdir>\<name>\<name>.manifest
# and, when the reference names a language, the same four under <appdir>\<language>\ first. The
# <file name="..."> entries of the manifest found there are DLL names the loader then takes from
# that manifest's folder, at the side-by-side step, before KnownDLLs and any directory search.
#
# Limits. WinSxS itself is not searched, so a vendor assembly installed there is not followed. The
# loadFrom attribute of <file> is not read. Only the importer's own manifest is used: a DLL with no
# manifest of its own runs under the manifest of the exe that loads it, which is not followed here.
# For a DLL importer (RT_MANIFEST id 2) it was not established whether the DLL folder or the exe
# folder is <appdir>, so both are searched, the DLL folder first.

$script:TcpkManifestTextCache = @{}
$script:TcpkSxsPrivateCache   = @{}
$script:TcpkSxsPrivateCap     = 64

# Manifest text as an XmlDocument: DTDs ignored, no resolver, size capped, padding after the root
# element cut (embedded manifests can carry it). $null when the text is empty or not well formed.
function ConvertTo-TcpkManifestXml {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = $Text.Trim([char]0, ' ', "`t", "`r", "`n", [char]0xFEFF)
    $end = $clean.LastIndexOf('>')
    if ($end -ge 0 -and $end -lt ($clean.Length - 1)) { $clean = $clean.Substring(0, $end + 1) }
    try {
        $settings = New-Object System.Xml.XmlReaderSettings
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
        $settings.XmlResolver = $null
        $settings.MaxCharactersInDocument = 4194304
        $sr = New-Object System.IO.StringReader($clean)
        $xr = [System.Xml.XmlReader]::Create($sr, $settings)
        try {
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $doc.Load($xr)
        } finally { $xr.Close() }
        # The comma keeps the document whole: PowerShell would otherwise enumerate its nodes.
        return ,$doc
    } catch {
        return $null
    }
}

# The manifest that governs an importer's static imports, as text ('' when there is none).
# Process image (.exe/.scr/.com): embedded RT_MANIFEST id 1, else the sidecar <path>.manifest (an
# external manifest is ignored when one is embedded). Any other image: embedded id 2 only. Cached
# until Clear-TcpkDllResolveCache.
function Get-TcpkImporterManifestText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $key = $Path.ToLowerInvariant()
    if ($script:TcpkManifestTextCache.ContainsKey($key)) { return $script:TcpkManifestTextCache[$key] }
    $text = ''
    try {
        if ($Path.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -lt 0) {
            $ext = ''
            try { $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant() } catch { $ext = '' }
            $isProc = ($script:TcpkProcessImageExts -contains $ext)
            $id = 2
            if ($isProc) { $id = 1 }
            $m = Get-TcpkPeManifestXml -Path $Path -ResourceId $id
            if ($m -and $m.Text) {
                $text = "$($m.Text)"
            } elseif ($isProc) {
                $text = Read-TcpkManifestFile -Path "$Path.manifest"
            }
        }
    } catch {
        Write-Verbose "Get-TcpkImporterManifestText: manifest of $Path not read ($($_.Exception.Message))"
    }
    $script:TcpkManifestTextCache[$key] = $text
    return $text
}

# Text of a .manifest file, '' when it is absent, empty, over 1 MB or unreadable.
function Read-TcpkManifestFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (-not [System.IO.File]::Exists($Path)) { return '' }
        $fi = New-Object System.IO.FileInfo($Path)
        if ($fi.Length -le 0) { return '' }
        if ($fi.Length -gt 1048576) { Write-Verbose "manifest over 1 MB not read: $Path"; return '' }
        return [System.IO.File]::ReadAllText($Path)
    } catch {
        Write-Verbose "manifest not read: $Path ($($_.Exception.Message))"
        return ''
    }
}

# A name taken from a manifest that is about to be joined into a path: one plain file or folder
# name, so a crafted manifest cannot point the scanner at another directory or at a share.
function Test-TcpkPlainName {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 255) { return $false }
    if ($Name -eq '.' -or $Name -eq '..') { return $false }
    if ($Name.IndexOfAny([char[]]@('\', '/', ':', '"', '<', '>', '|', '*', '?')) -ge 0) { return $false }
    foreach ($ch in $Name.ToCharArray()) { if ([int]$ch -lt 32) { return $false } }
    return $true
}

# Assemblies a manifest depends on: { Name; Language } per dependentAssembly. Empty when the text
# is not well-formed XML (side-by-side rejects such a manifest too).
function Get-TcpkManifestAssemblyRefs {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $doc = ConvertTo-TcpkManifestXml -Text $Text
    if ($null -eq $doc) { return }
    foreach ($n in $doc.SelectNodes("//*[local-name()='dependentAssembly']/*[local-name()='assemblyIdentity']")) {
        $name = "$($n.GetAttribute('name'))".Trim()
        if ($name) { [pscustomobject]@{ Name = $name; Language = "$($n.GetAttribute('language'))".Trim() } }
    }
}

# File names an assembly manifest supplies. $null when the text is not the manifest of assembly
# -Name: side-by-side compares the identity, so a file that only has the right file name is not
# the assembly.
function Get-TcpkSxsAssemblyFileNames {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$Name)
    $doc = ConvertTo-TcpkManifestXml -Text $Text
    if ($null -eq $doc) { return $null }
    $id = $doc.SelectSingleNode("/*[local-name()='assembly']/*[local-name()='assemblyIdentity']")
    if ($null -eq $id) { return $null }
    if (-not "$($id.GetAttribute('name'))".Trim().Equals($Name, [System.StringComparison]::OrdinalIgnoreCase)) { return $null }
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $doc.SelectNodes("/*[local-name()='assembly']/*[local-name()='file']")) {
        $fn = "$($f.GetAttribute('name'))".Trim()
        if (Test-TcpkPlainName -Name $fn) { $out.Add($fn) }
        elseif ($fn) { Write-Verbose "side-by-side assembly ${Name}: file name '$fn' is not a plain name, not followed" }
    }
    return ,$out.ToArray()
}

# The private assembly -Name under one base directory, in the documented probe order, or $null.
# Returns { Name; Dir; Manifest; Text; Files }. Dir is the folder its files are loaded from.
function Find-TcpkSxsPrivateAssembly {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyString()][AllowNull()][string]$Language,
        [Parameter(Mandatory)][string]$BaseDir
    )
    if (-not (Test-TcpkPlainName -Name $Name)) { return $null }
    $prefixes = New-Object 'System.Collections.Generic.List[string]'
    $lang = "$Language".Trim()
    if ($lang -and $lang -ne '*' -and $lang -ine 'neutral' -and (Test-TcpkPlainName -Name $lang)) {
        $prefixes.Add([System.IO.Path]::Combine($BaseDir, $lang))
        $dash = $lang.IndexOf('-')
        if ($dash -gt 0) { $prefixes.Add([System.IO.Path]::Combine($BaseDir, $lang.Substring(0, $dash))) }
    }
    $prefixes.Add($BaseDir)
    foreach ($pre in $prefixes) {
        foreach ($dir in @($pre, [System.IO.Path]::Combine($pre, $Name))) {
            foreach ($ext in @('.dll', '.manifest')) {
                $file = [System.IO.Path]::Combine($dir, "$Name$ext")
                $text = ''
                if ($ext -eq '.dll') {
                    $m = $null
                    if ([System.IO.File]::Exists($file)) { $m = Get-TcpkPeManifestXml -Path $file -ResourceId 1 }
                    if ($m -and $m.Text) { $text = "$($m.Text)" }
                } else {
                    $text = Read-TcpkManifestFile -Path $file
                }
                if (-not $text) { continue }
                $files = Get-TcpkSxsAssemblyFileNames -Text $text -Name $Name
                if ($null -eq $files) { continue }
                return [pscustomobject]@{ Name = $Name; Dir = $dir; Manifest = $file; Text = $text; Files = $files }
            }
        }
    }
    return $null
}

# DLL names the importer's manifest takes from private assemblies shipped with the application.
#   -Path    the importer
#   -AppDir  the application directory, when known
# Returns a hashtable: module stem -> { Assembly; Dir; File; Exists; Manifest }. Exists=$false: the
# assembly manifest lists the file and it is not in the folder. Dependencies of a private assembly
# are part of the same activation context and are followed. Names in the shared-assembly table
# (VC80 / VC90, Common-Controls, GdiPlus) are left to that table. Cached until
# Clear-TcpkDllResolveCache.
function Get-TcpkSxsPrivateAssemblyMap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Path,
        [AllowEmptyString()][AllowNull()][string]$AppDir
    )
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Path)) { return $map }
    $key = "$Path|$AppDir".ToLowerInvariant()
    if ($script:TcpkSxsPrivateCache.ContainsKey($key)) { return $script:TcpkSxsPrivateCache[$key] }

    $bases = New-Object 'System.Collections.Generic.List[string]'
    $impDir = Get-TcpkDllParentDir -Path $Path
    if ($impDir) { $bases.Add($impDir) }
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant() } catch { $ext = '' }
    # A process image's own directory is the application directory, whatever the caller passed.
    if ($AppDir -and -not ($script:TcpkProcessImageExts -contains $ext) -and
        -not "$AppDir".TrimEnd('\', '/').Equals($impDir.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
        $bases.Add($AppDir)
    }

    $queue = New-Object System.Collections.Queue
    foreach ($r in @(Get-TcpkManifestAssemblyRefs -Text (Get-TcpkImporterManifestText -Path $Path))) { if ($r) { $queue.Enqueue($r) } }
    $seen = New-TcpkDllNameSet
    while ($queue.Count -gt 0) {
        $ref = $queue.Dequeue()
        if (-not $seen.Add("$($ref.Name)|$($ref.Language)")) { continue }
        if ($script:TcpkSxsAssemblyDlls.ContainsKey("$($ref.Name)".ToLowerInvariant())) { continue }
        if ($seen.Count -gt $script:TcpkSxsPrivateCap) {
            Write-Verbose "side-by-side: stopped after $($script:TcpkSxsPrivateCap) assembly references of $Path"
            break
        }
        $asm = $null
        foreach ($b in $bases) {
            try { $asm = Find-TcpkSxsPrivateAssembly -Name $ref.Name -Language $ref.Language -BaseDir $b } catch {
                Write-Verbose "side-by-side: $($ref.Name) not searched under $b ($($_.Exception.Message))"
                $asm = $null
            }
            if ($asm) { break }
        }
        if (-not $asm) { continue }
        foreach ($fn in @($asm.Files)) {
            $stem = ConvertTo-TcpkDllStem -Name $fn
            if (-not $stem -or $map.ContainsKey($stem)) { continue }
            $full = [System.IO.Path]::Combine($asm.Dir, $fn)
            $map[$stem] = [pscustomobject]@{
                Assembly = $asm.Name; Dir = $asm.Dir; File = $full
                Exists   = [System.IO.File]::Exists($full); Manifest = $asm.Manifest
            }
        }
        foreach ($r in @(Get-TcpkManifestAssemblyRefs -Text $asm.Text)) { if ($r) { $queue.Enqueue($r) } }
    }
    $script:TcpkSxsPrivateCache[$key] = $map
    return $map
}
