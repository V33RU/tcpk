# Extra-ecosystem component collectors for the online CVE engine: Java (Maven), Python (PyPI),
# Rust (crates.io), Go (Go modules) and Electron app.asar (npm). Each returns a plain list of
# @{ Name; Version; File } that Get-TcpkCveMatches feeds to OSV under the right ecosystem.
# All are best-effort + fully guarded: a malformed input yields nothing, never an error.

# ---- #4 Java: read Maven coordinates from shipped JARs (META-INF/maven/*/pom.properties) ----
# A Spring Boot fat jar carries its libraries as jars inside the jar (BOOT-INF/lib), a .war in
# WEB-INF/lib, and an .ear in lib/ plus its .war/.jar modules. Each library's pom.properties is
# one archive level down, so the outer archive alone names only the app. Those nested archives
# are opened in memory, within these bounds. A bound that is hit is recorded in
# $script:TcpkJarInventorySkips (Get-TcpkCveMatches reports it as a lookup gap), never dropped
# without a word.
$script:TcpkJarNestedMaxBytes = 64MB    # one nested archive, uncompressed, held in memory
$script:TcpkJarNestedMaxCount = 2000    # nested archives read per archive on disk
$script:TcpkJarNestedMaxDepth = 2       # ear -> war -> jar
$script:TcpkJarInventorySkips = New-Object 'System.Collections.Generic.List[string]'

# Main section of a META-INF/MANIFEST.MF as name -> value (continuation lines joined).
function ConvertFrom-TcpkJarManifest {
    [CmdletBinding()] param([AllowEmptyString()][string]$Text)
    $h = @{}
    $cur = $null
    foreach ($ln in ("$Text" -split "`r?`n")) {
        if ($ln -eq '') { break }   # end of the main section
        if ($ln.StartsWith(' ') -and $cur) { $h[$cur] = "$($h[$cur])$($ln.Substring(1))"; continue }
        $i = $ln.IndexOf(':')
        if ($i -le 0) { continue }
        $cur = $ln.Substring(0, $i).Trim()
        $h[$cur] = $ln.Substring($i + 1).Trim()
    }
    $h
}

# A jar with no pom.properties, named from its manifest and file name. Only when the manifest's
# Implementation-Vendor-Id gives a groupId and the file is '<artifactId>-<version>.jar' with the
# version the manifest states. Seen on jars shipped in Ghidra 11.2.1 with no pom.properties:
# bcprov-jdk15on-1.69.jar (Implementation-Vendor-Id org.bouncycastle, Bundle-Version 1.69) and
# postgresql-42.6.2.jar (org.postgresql, 42.6.2), each the jar's real Maven coordinate. Anything
# else gets no coordinate rather than a guess.
function Get-TcpkJarManifestCoordinate {
    [CmdletBinding()] param([hashtable]$Manifest, [string]$FileName)
    if (-not $Manifest) { return $null }
    $g = "$($Manifest['Implementation-Vendor-Id'])".Trim()
    if ($g -notmatch '^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+$') { return $null }
    $fm = [regex]::Match("$FileName", '^(?<a>[A-Za-z0-9_.\-]+?)-(?<v>\d[0-9A-Za-z.\-_]*)\.jar$', 'IgnoreCase')
    if (-not $fm.Success) { return $null }
    $a = $fm.Groups['a'].Value; $v = $fm.Groups['v'].Value
    foreach ($attr in 'Implementation-Version', 'Bundle-Version') {
        $mv = "$($Manifest[$attr])".Trim()
        if (-not $mv) { continue }
        if ($mv -eq $v -or $mv.StartsWith("$v.") -or $v.StartsWith("$mv.")) {
            return [pscustomobject]@{ Name = "$g`:$a"; Version = $v
                Note = "the jar has no pom.properties: groupId $g is the manifest's Implementation-Vendor-Id, artifactId and version are from the file name $FileName, and the manifest's $attr is $mv" }
        }
    }
    return $null
}

# One archive (on disk or nested): its pom.properties, the manifest fallback, then the archives
# nested in it on a classpath path.
function Read-TcpkJarArchive {
    [CmdletBinding()]
    param($Zip, [string]$Label, [string]$FileName, [int]$Depth, $Out, $State)
    $found = $false
    $mf = $null
    $nested = New-Object System.Collections.Generic.List[object]
    $isEar = $FileName -match '(?i)\.ear$'
    foreach ($e in $Zip.Entries) {
        $fn = "$($e.FullName)"
        if ($fn -match '(?i)META-INF/maven/.+/pom\.properties$') {
            $sr = $null
            try {
                $sr = New-Object System.IO.StreamReader($e.Open())
                $txt = $sr.ReadToEnd()
                $g = if ($txt -match '(?im)^groupId=(.+)$')    { $matches[1].Trim() } else { '' }
                $a = if ($txt -match '(?im)^artifactId=(.+)$') { $matches[1].Trim() } else { '' }
                $v = if ($txt -match '(?im)^version=(.+)$')    { $matches[1].Trim() } else { '' }
                if ($g -and $a -and $v -match '^\d') {
                    $Out.Add([pscustomobject]@{ Name = "$g`:$a"; Version = $v; File = $Label; Source = 'pom.properties'; Verified = $true })
                    $found = $true
                }
            } catch { } finally { if ($sr) { $sr.Dispose() } }
            continue
        }
        if ($fn -ieq 'META-INF/MANIFEST.MF') { $mf = $e; continue }
        # Library paths only: Spring Boot BOOT-INF/lib, a war's WEB-INF/lib (and the fat war's
        # WEB-INF/lib-provided), lib/ (an ear's library folder, Spring Boot before 1.4), and an
        # ear's own modules. Any other jar inside an archive is not on its classpath.
        if ($fn -match '(?i)^(BOOT-INF/lib|WEB-INF/lib|WEB-INF/lib-provided|lib)/[^/]+\.jar$' -or
            ($isEar -and $fn -match '(?i)^[^/]+\.(jar|war)$')) { $nested.Add($e) }
    }
    if (-not $found -and $mf) {
        $sr = $null
        try {
            $sr = New-Object System.IO.StreamReader($mf.Open())
            $c = Get-TcpkJarManifestCoordinate -Manifest (ConvertFrom-TcpkJarManifest -Text $sr.ReadToEnd()) -FileName $FileName
            if ($c) { $Out.Add([pscustomobject]@{ Name = $c.Name; Version = $c.Version; File = $Label; Source = 'manifest'; Verified = $false; Note = $c.Note }) }
        } catch { } finally { if ($sr) { $sr.Dispose() } }
    }
    foreach ($ne in $nested) {
        $nl = "$Label!/$($ne.FullName)"
        if ($Depth -ge $script:TcpkJarNestedMaxDepth) {
            $script:TcpkJarInventorySkips.Add("$nl`: nested more than $($script:TcpkJarNestedMaxDepth) archive levels deep, not read")
            continue
        }
        if ($State.Nested -ge $script:TcpkJarNestedMaxCount) {
            $script:TcpkJarInventorySkips.Add("$Label`: more than $($script:TcpkJarNestedMaxCount) nested archives, the rest were not read")
            break
        }
        if ([int64]$ne.Length -gt $script:TcpkJarNestedMaxBytes) {
            $script:TcpkJarInventorySkips.Add("$nl`: $([int64]$ne.Length) bytes, over the $([int]($script:TcpkJarNestedMaxBytes / 1MB)) MB limit for a nested archive read in memory, not read")
            continue
        }
        $State.Nested++
        $ms = $null; $inner = $null; $s = $null
        try {
            $ms = New-Object System.IO.MemoryStream ([int][Math]::Max(0, [int64]$ne.Length))
            $s = $ne.Open()
            $buf = New-Object byte[] 81920
            $total = [int64]0
            while ($true) {
                $n = $s.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $total += $n
                # The size in the zip directory can be wrong; the copy itself is bounded too.
                if ($total -gt $script:TcpkJarNestedMaxBytes) { throw "it expands past the $([int]($script:TcpkJarNestedMaxBytes / 1MB)) MB limit for a nested archive read in memory" }
                $ms.Write($buf, 0, $n)
            }
            $s.Dispose(); $s = $null
            $ms.Position = 0
            $inner = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
            Read-TcpkJarArchive -Zip $inner -Label $nl -FileName ([IO.Path]::GetFileName($ne.FullName)) -Depth ($Depth + 1) -Out $Out -State $State
        } catch {
            $script:TcpkJarInventorySkips.Add("$nl`: could not be read ($($_.Exception.Message))")
        } finally {
            if ($s) { $s.Dispose() }
            if ($inner) { $inner.Dispose() }
            if ($ms) { $ms.Dispose() }
        }
    }
}

function Get-TcpkJarMavenComponents {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $script:TcpkJarInventorySkips = New-Object 'System.Collections.Generic.List[string]'
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($jar in (Get-ChildItem -LiteralPath $Dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.jar', '.war', '.ear' })) {
        $zip = $null
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($jar.FullName)
            Read-TcpkJarArchive -Zip $zip -Label $jar.Name -FileName $jar.Name -Depth 0 -Out $out -State @{ Nested = 0 }
        } catch { } finally { if ($zip) { $zip.Dispose() } }
    }
    return @($out.ToArray())
}

# ---- #5 Python: dist-info/egg-info METADATA + requirements.txt -> PyPI ----
function Get-TcpkPythonComponents {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    function _add($n, $v, $f) {
        if (-not $n -or $v -notmatch '^\d') { return }
        $k = "$($n.ToLowerInvariant())|$v"; if ($seen.ContainsKey($k)) { return }; $seen[$k] = $true
        $out.Add([pscustomobject]@{ Name = $n; Version = $v; File = $f })
    }
    foreach ($m in (Get-ChildItem -LiteralPath $Dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'METADATA' -or $_.Name -eq 'PKG-INFO' })) {
        try {
            $t = Get-Content -LiteralPath $m.FullName -Raw
            $n = if ($t -match '(?im)^Name:\s*(.+)$')    { $matches[1].Trim() } else { '' }
            $v = if ($t -match '(?im)^Version:\s*(.+)$') { $matches[1].Trim() } else { '' }
            _add $n $v $m.Name
        } catch { }
    }
    foreach ($r in (Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter 'requirements*.txt' -ErrorAction SilentlyContinue)) {
        try {
            foreach ($ln in (Get-Content -LiteralPath $r.FullName -ErrorAction SilentlyContinue)) {
                if ($ln -match '^\s*([A-Za-z0-9._-]+)\s*==\s*([0-9][^\s;#]*)') { _add $matches[1] $matches[2] $r.Name }
            }
        } catch { }
    }
    return @($out.ToArray())
}

# ---- #7 Rust: Cargo.lock -> crates.io ----
function Get-TcpkRustComponents {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($lock in (Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter 'Cargo.lock' -ErrorAction SilentlyContinue)) {
        try {
            $name = $null
            foreach ($ln in (Get-Content -LiteralPath $lock.FullName -ErrorAction SilentlyContinue)) {
                if ($ln -match '^\s*name\s*=\s*"([^"]+)"')    { $name = $matches[1]; continue }
                if ($ln -match '^\s*version\s*=\s*"([0-9][^"]*)"' -and $name) {
                    $out.Add([pscustomobject]@{ Name = $name; Version = $matches[1]; File = 'Cargo.lock' }); $name = $null
                }
                if ($ln -match '^\s*\[\[package\]\]') { $name = $null }
            }
        } catch { }
    }
    return @($out.ToArray())
}

# ---- #6 Go: read the embedded build-info module list from a Go binary -> Go ecosystem ----
# Go stamps runtime/debug.BuildInfo into the binary as tab/newline-delimited text:
#   "mod\t<path>\t<version>\t<hash>" and "dep\t<path>\t<version>\t<hash>".
function Get-TcpkGoComponents {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($pe in (Get-ChildItem -LiteralPath $Dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.dll' })) {
        $t = $null; try { $t = Read-TcpkAllText -Path $pe.FullName } catch { }
        if (-not $t -or -not ($t.Contains('Go build ID:') -or ($t -match 'go1\.\d{1,2}'))) { continue }   # Go binaries only
        foreach ($mm in [regex]::Matches($t, "(?:dep|mod)\t([a-z0-9.\-]+\.[a-z]{2,}/[^\t\n]+)\t(v\d+\.\d+\.\d+[\w.\-+]*)")) {
            $n = $mm.Groups[1].Value; $v = ($mm.Groups[2].Value -replace '^v', '')
            $k = "$($n.ToLowerInvariant())|$v"; if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true
            $out.Add([pscustomobject]@{ Name = $n; Version = $v; File = $pe.Name })
        }
    }
    return @($out.ToArray())
}

# ---- #8 Electron: extract every package.json inside app.asar -> npm ----
# Minimal asar reader: [u32 @0=4][u32 @4=headerObjSize][u32 @8][u32 @12=jsonSize][json][data...].
# Data region begins at 8 + headerObjSize; a file's bytes are data[int(offset) .. +size].
function Get-TcpkAsarNpmComponents {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir)
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($asar in (Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter '*.asar' -ErrorAction SilentlyContinue)) {
        try {
            $bytes = [System.IO.File]::ReadAllBytes($asar.FullName)
            if ($bytes.Length -lt 16) { continue }
            $headerObjSize = [System.BitConverter]::ToUInt32($bytes, 4)
            $jsonSize      = [System.BitConverter]::ToUInt32($bytes, 12)
            if (($jsonSize + 16) -gt $bytes.Length) { continue }
            $json = [System.Text.Encoding]::UTF8.GetString($bytes, 16, $jsonSize)
            $tree = $json | ConvertFrom-Json
            $base = 8 + $headerObjSize
            # recursive walk: collect (offset,size) of every file named package.json
            $stack = New-Object System.Collections.Generic.Stack[object]
            $stack.Push($tree)
            while ($stack.Count) {
                $node = $stack.Pop()
                if (-not $node.files) { continue }
                foreach ($p in $node.files.PSObject.Properties) {
                    $child = $p.Value
                    if ($child.files) { $stack.Push($child) }
                    elseif ($p.Name -eq 'package.json' -and $null -ne $child.offset -and $child.size) {
                        try {
                            $off = $base + [int64]$child.offset
                            if (($off + $child.size) -le $bytes.Length) {
                                $pjTxt = [System.Text.Encoding]::UTF8.GetString($bytes, $off, [int]$child.size)
                                $pj = $pjTxt | ConvertFrom-Json
                                if ($pj.name -and "$($pj.version)" -match '^\d') {
                                    $k = "$("$($pj.name)".ToLowerInvariant())|$($pj.version)"
                                    if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $out.Add([pscustomobject]@{ Name = "$($pj.name)"; Version = "$($pj.version)"; File = $asar.Name; Source = 'asar'; Verified = $true }) }
                                }
                            }
                        } catch { }
                    }
                }
            }
        } catch { }
    }
    return @($out.ToArray())
}

# ---- Loose node_modules ON DISK (not inside the asar) -------------------------
# Get-TcpkAsarNpmComponents reads *.asar files only, so anything electron-builder
# left unpacked was invisible. That is not an edge case: native modules are ALWAYS
# unpacked (a .node cannot be loaded from inside an archive), so they land in
# app.asar.unpacked\node_modules, and some apps ship resources\node_modules whole.
# Those are exactly the stale dependencies worth finding.
#
# Walk shape: enumerate every directory named node_modules, then read only the
# IMMEDIATE package directories under each (plus one level for @scope/name).
# Nested node_modules appear in the same enumeration in their own right, so they are
# covered without a second recursive pass over an already-huge tree.
function Get-TcpkLooseNpmComponents {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Dir,
        [int]$MaxPackages = 4000
    )
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    if (-not (Test-Path -LiteralPath $Dir)) { return @() }

    $addPkg = {
        param($pkgDir, $srcLabel)
        # Hitting the cap makes the returned count a FLOOR, not a total. Record it so the
        # report can say so; a truncated list presented as an exact count is the same class
        # of lie as an unqueried inventory presented as clean.
        if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; return }
        $pjPath = Join-Path $pkgDir 'package.json'
        if (-not (Test-Path -LiteralPath $pjPath -PathType Leaf)) { return }
        try {
            $pj = Get-Content -LiteralPath $pjPath -Raw -ErrorAction Stop | ConvertFrom-Json
        } catch { return }
        if (-not $pj.name) { return }
        if ("$($pj.version)" -notmatch '^\d') { return }
        $k = "$("$($pj.name)".ToLowerInvariant())|$($pj.version)"
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        $out.Add([pscustomobject]@{
            Name = "$($pj.name)"; Version = "$($pj.version)"; File = $pkgDir; Source = $srcLabel; Verified = $true
        })
    }

    $roots = @()
    try { $roots = @(Get-ChildItem -LiteralPath $Dir -Recurse -Directory -Filter 'node_modules' -ErrorAction SilentlyContinue) } catch { }

    foreach ($nm in $roots) {
        if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; break }
        # app.asar.unpacked is called out separately in the report because "the vendor
        # shipped an unpacked native module" is a different fact from "the vendor ships
        # a plain node_modules tree".
        $label = if ("$($nm.FullName)" -match '(?i)\.asar\.unpacked') { 'unpacked' } else { 'node_modules' }
        $children = @()
        try { $children = @(Get-ChildItem -LiteralPath $nm.FullName -Directory -ErrorAction SilentlyContinue) } catch { }
        foreach ($c in $children) {
            if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; break }
            if ($c.Name -eq '.bin') { continue }
            if ($c.Name.StartsWith('@')) {
                $scoped = @()
                try { $scoped = @(Get-ChildItem -LiteralPath $c.FullName -Directory -ErrorAction SilentlyContinue) } catch { }
                foreach ($sc in $scoped) { & $addPkg $sc.FullName $label }
                continue
            }
            & $addPkg $c.FullName $label
        }
    }
    return @($out.ToArray())
}

# ---- Lockfiles ---------------------------------------------------------------
# Last resort when the dependency tree is not recoverable from disk. A lockfile is
# a DECLARATION, not proof of shipping: it lists devDependencies and packages the
# build may have pruned. Everything returned here is marked Verified = $false and the
# report labels it, so a CVE in a package that never shipped is not passed off as a
# confirmed finding.
function Get-TcpkLockfileNpmComponents {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Dir,
        [int]$MaxPackages = 4000
    )
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    if (-not (Test-Path -LiteralPath $Dir)) { return @() }

    $add = {
        param($name, $version, $src)
        if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; return }
        if (-not $name) { return }
        $v = "$version" -replace '^[v=\s]+', ''
        # npm alias: "version": "npm:real-package@1.2.3". The installed code is real-package,
        # so recording the alias name would query OSV for a package that does not exist.
        if ($v -match '^npm:(.+)@([^@]+)$') { $name = $matches[1]; $v = $matches[2] }
        # Berry's sentinel for the workspace root. Never a published package.
        if ($v -eq '0.0.0-use.local') { return }
        if ($v -notmatch '^\d') { return }
        $k = "$("$name".ToLowerInvariant())|$v"
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        $out.Add([pscustomobject]@{ Name = "$name"; Version = $v; File = $src; Source = 'lockfile'; Verified = $false })
    }

    $locks = @()
    try {
        # A lockfile inside node_modules was published with that package and lists ITS development
        # tree, not what this app installed, so it is not read.
        $locks = @(Get-ChildItem -LiteralPath $Dir -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in @('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock') -and
                           $_.FullName -notmatch '[\\/]node_modules[\\/]' } |
            Select-Object -First 21)
    } catch { }
    # 21 requested, 20 used: if a 21st exists the enumeration was truncated.
    if ($locks.Count -gt 20) { $script:TcpkNpmInventoryCapped = $true; $locks = @($locks | Select-Object -First 20) }

    foreach ($lf in $locks) {
        if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; break }
        $raw = ''
        try { $raw = Get-Content -LiteralPath $lf.FullName -Raw -ErrorAction Stop } catch { continue }
        if (-not $raw) { continue }

        if ($lf.Name -eq 'yarn.lock') {
            # yarn v1 is a custom text format ("foo@^1.0.0:" then '  version "1.2.3"');
            # yarn berry is YAML ('"foo@npm:^1.0.0":' then '  version: 1.2.3'). One pass
            # handles both: remember the last entry header, apply the next version line.
            $pending = ''
            foreach ($line in ($raw -split "`r?`n")) {
                if ($line -match '^\s*#') { continue }

                # Berry states the canonical identity on its own line:
                #   resolution: "strip-ansi@npm:6.0.1"
                # Prefer it over the descriptor. An alias ("foo@npm:bar@^1") or a patch
                # ("left-pad@patch:left-pad@1.3.0#~/p.patch") names one package in the header
                # and a DIFFERENT one in the resolution, so deriving from the header both
                # invents a package and loses the real one.
                if ($line -match '^\s+resolution:\s+"(.+)@npm:([^"]+)"\s*$') {
                    & $add $matches[1] $matches[2] $lf.Name
                    $pending = ''
                    continue
                }

                if ($line -match '^\S' -and $line -match ':\s*$') {
                    # Berry opens with a '__metadata:' block that also carries a 'version:'
                    # line. Without this it would be recorded as a package named __metadata.
                    if ($line -match '^__metadata\s*:') { $pending = ''; continue }
                    # Header can list several specifiers; the package name is the same in all.
                    $first = ($line.TrimEnd(':').Trim().Trim('"') -split ',')[0].Trim().Trim('"')
                    # workspace: is the project itself (version 0.0.0-use.local), link:/portal:
                    # are local paths. None of them is a shipped npm dependency.
                    if ($first -match '@(workspace|link|portal|file|exec):') { $pending = ''; continue }
                    if ($first -match '^(.+?)@(npm|patch|git\+ssh|git\+https|https?):') {
                        # Berry descriptor: everything before the FIRST protocol marker is the
                        # name. A patch entry repeats the name after it ("a@patch:a@npm%3A1.0.0"),
                        # so LastIndexOf would cut in the wrong place and invent 'a@patch:a'.
                        # An npm ALIAS ("my-alias@npm:strip-ansi@^6") names a DIFFERENT package
                        # after npm:, and the following resolution: line carries the real one --
                        # so defer (clear $pending) instead of recording the alias name.
                        $rest = $first.Substring($matches[0].Length)
                        $pending = if ($matches[2] -eq 'npm' -and $rest -match '@') { '' } else { $matches[1] }
                    } else {
                        # yarn v1 descriptor ("lodash@^4.17.15"): strip the range at the last '@'.
                        # Position 0 belongs to an @scope, so only an '@' after it counts.
                        $at = $first.LastIndexOf('@')
                        $pending = if ($at -gt 0) { $first.Substring(0, $at) } else { $first }
                    }
                    continue
                }
                if ($pending -and $line -match '^\s+version:?\s+"?([^"\s]+)"?\s*$') {
                    & $add $pending $matches[1] $lf.Name
                    $pending = ''
                }
            }
            continue
        }

        # PS 5.1 CANNOT PARSE A LOCKFILE v2/v3 AS WRITTEN. Every npm 7+ lockfile keys its
        # root project with the empty string ("packages": { "": {...} }), and ConvertFrom-Json
        # builds a PSCustomObject whose PSNoteProperty constructor rejects an empty name --
        # so the whole file throws and is silently dropped. -AsHashtable would avoid it but
        # is PowerShell 6+. Rename the key before parsing instead. The (?m)^\s* anchor keeps
        # this to a key at the start of a line, which is how npm writes it, so an empty string
        # appearing as a VALUE is untouched.
        $rawJson = $raw -replace '(?m)^\s*""\s*:', '"__tcpk_root__":'
        $json = $null
        try { $json = $rawJson | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        if (-not $json) { continue }

        # lockfileVersion 2/3: flat "packages" keyed by install path.
        if ($json.PSObject.Properties.Name -contains 'packages' -and $json.packages) {
            foreach ($p in $json.packages.PSObject.Properties) {
                if ($out.Count -ge $MaxPackages) { $script:TcpkNpmInventoryCapped = $true; break }
                $key = "$($p.Name)"
                # The root project is the app, not a dependency, under either spelling.
                if (-not $key -or $key -eq '__tcpk_root__') { continue }
                $ent = $p.Value
                # Path form is node_modules/foo or node_modules/@scope/foo, possibly nested.
                $idx = $key.LastIndexOf('node_modules/')
                $nm = if ($idx -ge 0) { $key.Substring($idx + 13) } else { $key }
                if ($ent.PSObject.Properties.Name -contains 'name' -and $ent.name) { $nm = "$($ent.name)" }
                & $add $nm $ent.version $lf.Name
            }
        }

        # lockfileVersion 1: nested "dependencies".
        if ($json.PSObject.Properties.Name -contains 'dependencies' -and $json.dependencies) {
            $stack = New-Object System.Collections.Generic.Stack[object]
            $stack.Push($json.dependencies)
            $guard = 0
            while ($stack.Count -and $out.Count -lt $MaxPackages) {
                $guard++; if ($guard -gt 20000) { break }
                $node = $stack.Pop()
                foreach ($d in $node.PSObject.Properties) {
                    $ent = $d.Value
                    if ($null -eq $ent) { continue }
                    # v1 top-level "dependencies" maps name -> {version, dependencies}. A
                    # plain string value is the v2 root-package form, which has no version.
                    if ($ent -is [string]) { continue }
                    & $add $d.Name $ent.version $lf.Name
                    if ($ent.PSObject.Properties.Name -contains 'dependencies' -and $ent.dependencies) { $stack.Push($ent.dependencies) }
                }
            }
        }
    }
    return @($out.ToArray())
}

# ---- Is the app webpack/esbuild-bundled? --------------------------------------
# Reads only the asar HEADER (file names + sizes), not the blobs, so this is cheap
# even on a 200 MB archive. A bundled app has few package.json entries and one or
# more very large .js files; an unbundled one has hundreds of package.json entries
# and no single dominant script. The largest script's opening bytes are then checked
# for a bundler runtime marker, which turns the inference into an observation.
function Get-TcpkAsarBundleShape {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $shape = [ordered]@{
        AsarCount = 0; AsarBytes = 0; PackageJsonCount = 0
        JsCount = 0; LargestJsBytes = 0; LargestJsName = ''; BundlerMarker = ''
    }
    if (-not (Test-Path -LiteralPath $Dir)) { return $shape }
    $asars = @()
    try { $asars = @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter '*.asar' -ErrorAction SilentlyContinue) } catch { }
    $bestPath = ''; $bestOff = 0; $bestSize = 0

    foreach ($asar in $asars) {
        $shape.AsarCount++
        $shape.AsarBytes += [int64]$asar.Length
        try {
            $fs = [IO.File]::OpenRead($asar.FullName)
            try {
                $hdr = New-Object byte[] 16
                if ($fs.Read($hdr, 0, 16) -lt 16) { continue }
                $headerObjSize = [BitConverter]::ToUInt32($hdr, 4)
                $jsonSize      = [BitConverter]::ToUInt32($hdr, 12)
                if ($jsonSize -le 0 -or ($jsonSize + 16) -gt $fs.Length) { continue }
                # Cast to int: jsonSize is UInt32, and UInt32 arithmetic would not bind to
                # Stream.Read(byte[], int, int) cleanly.
                $want = [int]$jsonSize
                $jb = New-Object byte[] $want
                $read = 0
                while ($read -lt $want) {
                    $n = $fs.Read($jb, $read, ($want - $read))
                    if ($n -le 0) { break }
                    $read += $n
                }
                if ($read -lt $want) { continue }
                $tree = ([Text.Encoding]::UTF8.GetString($jb, 0, $want)) | ConvertFrom-Json
                $base = 8 + $headerObjSize

                $stack = New-Object System.Collections.Generic.Stack[object]
                $stack.Push($tree)
                while ($stack.Count) {
                    $node = $stack.Pop()
                    if (-not $node.files) { continue }
                    foreach ($p in $node.files.PSObject.Properties) {
                        $child = $p.Value
                        if ($child.files) { $stack.Push($child); continue }
                        if ($p.Name -eq 'package.json') { $shape.PackageJsonCount++; continue }
                        # An ESM or CommonJS bundle is still a bundle. Matching only '*.js'
                        # meant an .mjs/.cjs output produced bundled=false and no warning.
                        # A .jsc carries no readable marker, so size alone has to speak for it.
                        if ($p.Name -notmatch '(?i)\.(js|mjs|cjs|jsc)$') { continue }
                        $shape.JsCount++
                        $sz = 0; try { $sz = [int64]$child.size } catch { }
                        if ($sz -gt $shape.LargestJsBytes) {
                            $shape.LargestJsBytes = $sz
                            $shape.LargestJsName = "$($p.Name)"
                        }
                        # Only a PACKED entry is addressable in this archive. An unpacked one
                        # has no usable offset, and reading offset 0 would sniff whichever file
                        # happens to sit first in the data section instead.
                        if ($sz -gt $bestSize -and $null -ne $child.offset -and $child.unpacked -ne $true) {
                            $bestPath = $asar.FullName
                            $bestOff = $base + [int64]$child.offset
                            $bestSize = $sz
                        }
                    }
                }
            } finally { $fs.Dispose() }
        } catch { }
    }

    # Read at most 64 KB of the single largest script to look for a bundler runtime.
    if ($bestPath -and $bestSize -gt 0) {
        try {
            $fs = [IO.File]::OpenRead($bestPath)
            try {
                $take = [int][Math]::Min(65536, $bestSize)
                if (($bestOff + $take) -le $fs.Length) {
                    $fs.Position = $bestOff
                    $buf = New-Object byte[] $take
                    $got = $fs.Read($buf, 0, $take)
                    if ($got -gt 0) {
                        $head = [Text.Encoding]::UTF8.GetString($buf, 0, $got)
                        if     ($head -match '__webpack_require__|webpackChunk|webpackBootstrap') { $shape.BundlerMarker = 'webpack' }
                        elseif ($head -match '__esbuild|esbuild-|__toCommonJS\s*=')               { $shape.BundlerMarker = 'esbuild' }
                        elseif ($head -match 'parcelRequire')                                      { $shape.BundlerMarker = 'parcel' }
                        elseif ($head -match 'System\.register\(|rollup')                          { $shape.BundlerMarker = 'rollup' }
                    }
                }
            } finally { $fs.Dispose() }
        } catch { }
    }
    return $shape
}

# ---------------------------------------------------------------------------
# npm supply-chain audit for a bundled Electron app (the Asar-tab "npm audit").
# Reuses the SHARED OSV engine for CVEs (no new CVE logic) and ADDS the one thing
# npm audit / CVE feeds miss: registry-flagged DEPRECATED / unmaintained packages.
# Online: OSV (npm) + the npm registry. Read-only, discovery-safe.
# ---------------------------------------------------------------------------

# Return the deprecation message for one (name,version) from the npm registry, or $null.
# One lightweight GET of the version manifest; fails closed (offline / 404 -> $null).
function Get-TcpkNpmDeprecation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Version, [int]$TimeoutSec = 4)
    try {
        $enc = "$Name".Replace('/', '%2f')   # scoped names: @scope/name -> @scope%2fname
        $url = "https://registry.npmjs.org/$enc/$Version"
        $r = Invoke-RestMethod -Uri $url -TimeoutSec $TimeoutSec -ErrorAction Stop
        if ($r.PSObject.Properties['deprecated'] -and "$($r.deprecated)".Trim()) { return "$($r.deprecated)".Trim() }
    } catch { }
    return $null
}

# Audit the npm packages bundled in a target's app.asar: OSV CVEs + deprecated flags.
# $Path may be an app.asar file or the install directory (we scan the dir for *.asar).
function Get-TcpkAsarNpmAudit {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxDeprecatedChecks = 60, [switch]$SkipDeprecated)
    $dir = $Path
    # Split-Path -LiteralPath + -Parent is an ambiguous parameter set on PS 5.1; use the .NET call.
    if (Test-Path -LiteralPath $Path -PathType Leaf) { $dir = [System.IO.Path]::GetDirectoryName($Path) }
    if (-not (Test-Path -LiteralPath $dir)) { return [ordered]@{ error = "path not found: $Path" } }
    # Each call is its own run, like Get-TcpkCveMatches. The GUI npm audit tab calls this in its
    # long-lived module, so without this a host marked down by an earlier offline click kept
    # every later click from sending anything to OSV until the mark lapsed.
    Reset-TcpkCveHostState
    # Three independent sources. The asar alone is not the inventory: native modules are
    # always unpacked to disk, and a webpack/esbuild build leaves no package.json at all.
    $script:TcpkNpmInventoryCapped = $false
    $fromAsar = @(Get-TcpkAsarNpmComponents -Dir $dir)
    $fromDisk = @()
    try { $fromDisk = @(Get-TcpkLooseNpmComponents -Dir $dir) } catch { }
    $shape = $null
    try { $shape = Get-TcpkAsarBundleShape -Dir $dir } catch { }

    # Merge real-file sources first so a verified package always wins over a lockfile
    # entry for the same name+version.
    $pkgs = New-Object System.Collections.Generic.List[object]
    $mseen = @{}
    foreach ($p in (@($fromAsar) + @($fromDisk))) {
        if (-not $p) { continue }
        $k = "$("$($p.Name)".ToLowerInvariant())|$($p.Version)"
        if ($mseen.ContainsKey($k)) { continue }
        $mseen[$k] = $true; $pkgs.Add($p)
    }
    $verifiedCount = $pkgs.Count

    # Lockfile fallback: only when the real-file inventory is too thin to be the truth.
    # Pulling it in unconditionally would add devDependencies that never shipped.
    $fromLock = @()
    $lockUsed = $false
    if ($verifiedCount -lt 20) {
        try { $fromLock = @(Get-TcpkLockfileNpmComponents -Dir $dir) } catch { }
        foreach ($p in $fromLock) {
            if (-not $p) { continue }
            $k = "$("$($p.Name)".ToLowerInvariant())|$($p.Version)"
            if ($mseen.ContainsKey($k)) { continue }
            $mseen[$k] = $true; $pkgs.Add($p); $lockUsed = $true
        }
    }
    $pkgs = @($pkgs.ToArray())

    # Is this inventory believable? A multi-megabyte asar that yields a handful of
    # packages means the dependency tree was bundled away, not that the app has three
    # dependencies. Saying nothing here is what made a blind scan read as a clean one.
    $blind = ''
    if ($shape) {
        $bundled = ($shape.BundlerMarker -ne '') -or ($shape.LargestJsBytes -ge 512000)
        if ($verifiedCount -lt 20 -and $shape.AsarBytes -ge 2097152 -and $bundled) {
            $how = if ($shape.BundlerMarker) { "$($shape.BundlerMarker) bundle detected" } else { 'single large bundled script' }
            $blind = ("Dependency inventory is INCOMPLETE. Only $verifiedCount package(s) were recoverable from " +
                "an app.asar of $([math]::Round($shape.AsarBytes / 1MB, 1)) MB ($how" +
                "$(if ($shape.LargestJsName) { ", largest script $($shape.LargestJsName) at $([math]::Round($shape.LargestJsBytes / 1MB, 1)) MB" })). " +
                'A bundler inlines every dependency into its output, leaving no package.json to read, so most ' +
                'shipped packages carry no recoverable name or version. TREAT A ZERO-VULNERABILITY RESULT AS ' +
                'UNKNOWN, NOT AS CLEAN: the packages were never queried.')
        }
    }

    if (-not $pkgs.Count) {
        # An asar that WAS parsed and simply held no package.json is a different fact from
        # "this is not an Electron app". Saying the latter about a measured multi-megabyte
        # archive is just wrong, and it is the reading that makes a blind result look benign.
        if ($shape -and $shape.AsarCount -gt 0) {
            $mb = [math]::Round($shape.AsarBytes / 1MB, 1)
            $mk = if ($shape.BundlerMarker) { ", bundler marker: $($shape.BundlerMarker)" } else { '' }
            $note = ("$($shape.AsarCount) asar archive(s) totalling $mb MB were parsed and contained no " +
                "package.json$mk. The dependency tree was inlined by the bundler, so no package name or " +
                'version is recoverable, and no node_modules or lockfile was found on disk. This result is ' +
                'UNKNOWN, NOT CLEAN: nothing was queried.')
            # Set blindspot too, so the GUI cannot take its "audit done" branch on this path.
            if (-not $blind) { $blind = $note }
        } else {
            $note = 'No npm packages found -- not an Electron app.asar, and no node_modules or lockfile on disk.'
            if ($blind) { $note = $blind }
        }
        return [ordered]@{ packages = 0; uniqueNames = 0; vulns = @(); deprecated = @(); deprecatedChecked = 0; deprecatedCapped = $false
            sources = @{}; unverified = 0; verifiedPackages = 0; inventoryCapped = [bool]$script:TcpkNpmInventoryCapped
            blindspot = $blind; shape = $shape; note = $note }
    }
    Add-TcpkTls12Protocol   # added to the allowed protocols, not replacing them (_Osv.ps1)
    $vulns = @()
    # How much of the inventory OSV answered live. Only a component with its whole list and
    # every record from this call counts; one answered from the saved list does not.
    $osvWhy = ''
    Reset-TcpkOsvQueryStatus
    # Packages answered from the saved OSV list (the live list request failed) are counted on
    # the session, which keeps run-wide totals. Read this call's share: the count is the change,
    # and the date range is cleared for the call and merged back after it.
    $sess = $null; $staleBefore = 0; $oldBefore = $null; $newBefore = $null
    try {
        $sess = Get-TcpkOsvSession
        $staleBefore = [int]$sess.OsvStaleServed
        $oldBefore = $sess.OsvStaleOldest; $newBefore = $sess.OsvStaleNewest
        $sess.OsvStaleOldest = $null; $sess.OsvStaleNewest = $null
    } catch { $sess = $null }
    try { $vulns = @(Get-TcpkOsvMatches -Components $pkgs -Ecosystem 'npm') }
    catch { $osvWhy = "$($_.Exception.Message)" }
    $osvStale = 0; $osvStaleDate = ''
    if ($sess) {
        try {
            $osvStale = [int]$sess.OsvStaleServed - $staleBefore
            if ($osvStale -gt 0) { $osvStaleDate = "$(Format-TcpkOsvStaleDate -Oldest $sess.OsvStaleOldest -Newest $sess.OsvStaleNewest)" }
            if ($null -ne $oldBefore -and ($null -eq $sess.OsvStaleOldest -or $oldBefore -lt $sess.OsvStaleOldest)) { $sess.OsvStaleOldest = $oldBefore }
            if ($null -ne $newBefore -and ($null -eq $sess.OsvStaleNewest -or $newBefore -gt $sess.OsvStaleNewest)) { $sess.OsvStaleNewest = $newBefore }
        } catch { if (-not $osvWhy) { $osvWhy = "saved-list state could not be read: $($_.Exception.Message)" } }
    }
    if ($osvStale -lt 0) { $osvStale = 0 }
    $osvQueried = @($pkgs | Where-Object { "$($_.Name)" -and "$($_.Version)" }).Count
    $osvAnswered = 0
    try {
        $qs = Get-TcpkOsvQueryStatus
        $osvAnswered = [int]$qs.Answered.Count
        if (-not $osvWhy) {
            if ($qs.Reason) { $osvWhy = "$($qs.Reason)" }
            elseif ($qs.Truncated) { $osvWhy = 'the advisory-detail cap was reached' }
            elseif ($qs.PageCapNote) { $osvWhy = "$($qs.PageCapNote)" }
        }
    } catch { if (-not $osvWhy) { $osvWhy = "$($_.Exception.Message)" } }
    if ($osvAnswered -gt $osvQueried) { $osvAnswered = $osvQueried }
    $osvComplete = ($osvAnswered -ge $osvQueried)
    if (-not $osvComplete -and -not $osvWhy) { $osvWhy = 'some advisory lists or records were not answered' }

    # Tag each match with whether its package was read off a shipped file or only declared in
    # a lockfile. Without this the two render identically, and a CVE in a devDependency that
    # never shipped reads as a confirmed exposure. The OSV match carries Package and
    # ShippedVersion, which is exactly the dedup key used above.
    $verifiedKey = @{}
    foreach ($p in $pkgs) {
        $isVerified = $true
        if ($p.PSObject.Properties.Name -contains 'Verified') { $isVerified = [bool]$p.Verified }
        $verifiedKey["$("$($p.Name)".ToLowerInvariant())|$($p.Version)"] = $isVerified
    }
    foreach ($v in $vulns) {
        $vk = "$("$($v.Package)".ToLowerInvariant())|$($v.ShippedVersion)"
        $vv = $true
        if ($verifiedKey.ContainsKey($vk)) { $vv = $verifiedKey[$vk] }
        if ($v.PSObject.Properties.Name -contains 'Verified') { $v.Verified = $vv }
        else { $v | Add-Member -NotePropertyName 'Verified' -NotePropertyValue $vv -Force }
    }
    $deprecated = New-Object System.Collections.Generic.List[object]
    $checked = 0; $capped = $false
    if (-not $SkipDeprecated) {
        # Check the vulnerable packages first, then the rest, deduped by name, up to the cap.
        $vulnNames = @{}; foreach ($v in $vulns) { $vulnNames["$($v.Package)"] = $true }
        $ordered = @($pkgs | Sort-Object @{ E = { if ($vulnNames.ContainsKey("$($_.Name)")) { 0 } else { 1 } } }, @{ E = { "$($_.Name)" } })
        $seenName = @{}
        foreach ($p in $ordered) {
            $nm = "$($p.Name)"; if ($seenName.ContainsKey($nm)) { continue }; $seenName[$nm] = $true
            if ($checked -ge $MaxDeprecatedChecks) { $capped = $true; break }
            $checked++
            $msg = Get-TcpkNpmDeprecation -Name $nm -Version "$($p.Version)"
            if ($msg) { $deprecated.Add([pscustomobject]@{ Name = $nm; Version = "$($p.Version)"; Message = $msg }) }
        }
    }
    # Per-source counts, so the report can say WHERE the inventory came from rather than
    # presenting a lockfile-derived list as if it were read off the shipped files.
    $srcCounts = [ordered]@{}
    foreach ($p in $pkgs) {
        $s = "$($p.Source)"; if (-not $s) { $s = 'asar' }
        if (-not $srcCounts.Contains($s)) { $srcCounts[$s] = 0 }
        $srcCounts[$s]++
    }

    return [ordered]@{
        packages          = $pkgs.Count
        uniqueNames       = @($pkgs | Select-Object -ExpandProperty Name -Unique).Count
        vulns             = @($vulns)
        deprecated        = @($deprecated.ToArray())
        deprecatedChecked = $checked
        deprecatedCapped  = [bool]$capped
        sources           = $srcCounts
        unverified        = @($pkgs | Where-Object { $_.PSObject.Properties.Name -contains 'Verified' -and -not $_.Verified }).Count
        # Count read off shipped FILES, before any lockfile entries were merged in. The GUI
        # needs this: saying "only N recoverable" while N includes lockfile declarations
        # contradicts the report body and overstates what was actually observed.
        verifiedPackages  = $verifiedCount
        inventoryCapped   = [bool]$script:TcpkNpmInventoryCapped
        lockfileUsed      = [bool]$lockUsed
        blindspot         = $blind
        shape             = $shape
        # OSV answered every package live. False: the packages not answered are unknown, not clean.
        osvComplete       = [bool]$osvComplete
        osvQueried        = [int]$osvQueried
        osvAnswered       = [int]$osvAnswered
        osvReason         = $(if ($osvComplete) { '' } else { "$osvWhy" })
        # Packages answered from the saved list instead (not counted in osvAnswered): their
        # advisories stop at the list date.
        osvStaleServed    = [int]$osvStale
        osvStaleListDate  = "$osvStaleDate"
    }
}

# Render a Get-TcpkAsarNpmAudit result as an npm-audit-style text report. Pure/offline
# (no network) so it is unit-testable; the orchestrator above does the I/O.
function Format-TcpkNpmAuditReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Result, [string]$TargetName = '')
    $sb = New-Object System.Text.StringBuilder
    # External strings (OSV titles, registry deprecation notes) can carry emoji / non-ASCII;
    # the report is contractually ASCII-only, so fold anything outside printable ASCII to space.
    $asc = { param($s) ((("$s") -replace '[^\x20-\x7E]', ' ') -replace '\s{2,}', ' ').Trim() }
    [void]$sb.AppendLine('npm supply-chain audit -- bundled Electron dependencies')
    if ($TargetName) { [void]$sb.AppendLine("target: $TargetName") }
    [void]$sb.AppendLine('=' * 62)
    if ($Result.error) { [void]$sb.AppendLine("error: $($Result.error)"); return $sb.ToString() }
    # Wrap the blind-spot warning to the report width instead of emitting one long line.
    $wrap = {
        param($text, $width)
        $lines = New-Object System.Collections.Generic.List[string]
        $cur = ''
        foreach ($w in (("$text" -replace '\s+', ' ').Trim() -split ' ')) {
            if (-not $w) { continue }
            if ($cur -and ($cur.Length + 1 + $w.Length) -gt $width) { $lines.Add($cur); $cur = $w }
            else { $cur = if ($cur) { "$cur $w" } else { $w } }
        }
        if ($cur) { $lines.Add($cur) }
        return $lines
    }

    if (-not $Result.packages) { [void]$sb.AppendLine("$($Result.note)"); return $sb.ToString() }

    # The warning goes ABOVE the counts. Printed underneath, it reads as a footnote to a
    # clean result; printed first, it frames every number that follows.
    if ("$($Result.blindspot)") {
        [void]$sb.AppendLine('!! INCOMPLETE INVENTORY -- RESULTS BELOW ARE NOT A CLEAN BILL OF HEALTH !!')
        foreach ($l in (& $wrap $Result.blindspot 78)) { [void]$sb.AppendLine("   $l") }
        [void]$sb.AppendLine('')
    }

    if ($Result.inventoryCapped) {
        [void]$sb.AppendLine("bundled npm packages: AT LEAST $($Result.packages)  ($($Result.uniqueNames) unique names)")
        [void]$sb.AppendLine('  (enumeration hit its cap -- more packages exist; the counts below are a floor, not a total)')
    } else {
        [void]$sb.AppendLine("bundled npm packages: $($Result.packages)  ($($Result.uniqueNames) unique names)")
    }
    # $Result may be an ordered dictionary (the orchestrator) or a pscustomobject (a caller
    # that round-tripped it through JSON), so probe the value rather than call .Contains().
    $srcMap = $null
    try { $srcMap = $Result.sources } catch { }
    if ($srcMap -and @($srcMap.Keys).Count) {
        $lbl = @{ asar = 'inside app.asar'; unpacked = 'app.asar.unpacked'; node_modules = 'loose node_modules'; lockfile = 'lockfile (declared, presence not verified)' }
        $parts = @()
        foreach ($k in @($srcMap.Keys)) {
            $name = if ($lbl.ContainsKey("$k")) { $lbl["$k"] } else { "$k" }
            $parts += "$($srcMap[$k]) $name"
        }
        [void]$sb.AppendLine("  sources: " + ($parts -join '; '))
    }
    if ([int]$Result.unverified -gt 0) {
        [void]$sb.AppendLine("  NOTE: $($Result.unverified) package(s) come from a lockfile. A lockfile lists what was")
        [void]$sb.AppendLine("        declared at build time, including devDependencies, so a vulnerability in one")
        [void]$sb.AppendLine("        of these is a lead to confirm, not a confirmed shipped exposure.")
    }
    [void]$sb.AppendLine('')
    # OSV did not answer every package. Absent on an older result shape, which reads as answered.
    $osvGap = ''
    $osvOk = $null
    try { $osvOk = $Result.osvComplete } catch { }
    if ($null -ne $osvOk -and -not [bool]$osvOk) {
        $q = [int]$Result.osvQueried; $a = [int]$Result.osvAnswered
        $stale = 0
        try { $stale = [int]$Result.osvStaleServed } catch { }
        $osvGap = "OSV answered $a of $q package(s) live"
        if ("$($Result.osvReason)") { $osvGap += " ($(& $asc $Result.osvReason))" }
        if ($stale -gt 0) {
            # Answered from the saved list: checked, but only up to the list date.
            $dt = "$($Result.osvStaleListDate)"; if (-not $dt) { $dt = 'unknown' }
            $osvGap += ". $stale package(s) were answered from the saved OSV list dated $dt; advisories published after that date are not included"
            $rest = $q - $a - $stale
            if ($rest -gt 0) { $osvGap += ". The other $rest package(s) were not checked: UNKNOWN, NOT CLEAN." }
            else { $osvGap += '. A result from the saved list is not a current clean result.' }
        } else {
            $osvGap += '. The packages not answered were not checked: UNKNOWN, NOT CLEAN.'
        }
        [void]$sb.AppendLine('!! CVE LOOKUP INCOMPLETE !!')
        foreach ($l in (& $wrap $osvGap 78)) { [void]$sb.AppendLine("   $l") }
        [void]$sb.AppendLine('')
    }
    $order = @('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
    $vulns = @($Result.vulns)
    if ($vulns.Count) {
        $counts = [ordered]@{}; foreach ($s in $order) { $counts[$s] = 0 }; $counts['OTHER'] = 0
        foreach ($v in $vulns) { $s = "$($v.Severity)".ToUpper(); if ($counts.Contains($s)) { $counts[$s]++ } else { $counts['OTHER']++ } }
        # The count of an incomplete lookup is a floor; say so on the heading itself.
        if ($osvGap) { [void]$sb.AppendLine("VULNERABILITIES ($($vulns.Count), INCOMPLETE LOOKUP: see above)") }
        else { [void]$sb.AppendLine("VULNERABILITIES ($($vulns.Count))") }
        $sorted = @($vulns | Sort-Object @{ E = { $i = [array]::IndexOf($order, "$($_.Severity)".ToUpper()); if ($i -lt 0) { 9 } else { $i } } })
        $lockVulns = 0
        foreach ($v in $sorted) {
            if ($v.PSObject.Properties.Name -contains 'Verified' -and -not $v.Verified) { $lockVulns++ }
        }
        # Group under severity headers so the worst block is read first; within a block, a
        # lockfile-declared match is still flagged on its own line (a lead, not a shipped
        # exposure), and each finding carries its advisory link for the reader to open.
        $groups = $sorted | Group-Object { "$($_.Severity)".ToUpper() }
        foreach ($sev in (@($order) + 'OTHER')) {
            $members = @($groups | Where-Object { if ($sev -eq 'OTHER') { $order -notcontains $_.Name } else { $_.Name -eq $sev } } | ForEach-Object { $_.Group })
            if (-not $members.Count) { continue }
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("  == $sev ($($members.Count)) ==")
            foreach ($v in $members) {
                $fx = if ("$($v.FixedVersion)") { " -> fixed in $($v.FixedVersion)" } else { '' }
                $mk = ''
                if ($v.PSObject.Properties.Name -contains 'Verified' -and -not $v.Verified) { $mk = '  [LOCKFILE-DECLARED, PRESENCE NOT VERIFIED]' }
                [void]$sb.AppendLine(("    [{0,-8}] {1} {2}  {3}  {4}{5}{6}" -f "$($v.Severity)".ToUpper(), $v.Package, $v.ShippedVersion, $v.Cve, (& $asc $v.Title), $fx, $mk))
                if ("$($v.Cve)") { [void]$sb.AppendLine("       https://osv.dev/vulnerability/$($v.Cve)") }
            }
        }
        $parts = @(); foreach ($s in $order) { if ($counts[$s]) { $parts += "$($counts[$s]) $($s.ToLower())" } }
        if ($counts['OTHER']) { $parts += "$($counts['OTHER']) other" }
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("  $($vulns.Count) vulnerabilities: " + ($parts -join ', '))
        if ($lockVulns -gt 0) {
            [void]$sb.AppendLine("  of these, $($vulns.Count - $lockVulns) are in packages read off shipped files and $lockVulns are lockfile declarations.")
        }
        # Remediation rollup: one upgrade per shipped package, worst severity first, so the
        # report ends on the concrete action -- what to bump and how many findings it clears.
        $fixMap = [ordered]@{}
        foreach ($v in $sorted) {
            if (-not "$($v.FixedVersion)") { continue }
            $k = "$($v.Package)|$($v.ShippedVersion)"
            if (-not $fixMap.Contains($k)) { $fixMap[$k] = [pscustomobject]@{ Pkg = "$($v.Package)"; Ver = "$($v.ShippedVersion)"; Fixes = (New-Object System.Collections.Generic.List[string]); Sev = ([ordered]@{}) } }
            $e = $fixMap[$k]
            $e.Fixes.Add("$($v.FixedVersion)")
            $sv = "$($v.Severity)".ToUpper()
            if ($e.Sev.Contains($sv)) { $e.Sev[$sv]++ } else { $e.Sev[$sv] = 1 }
        }
        if ($fixMap.Count) {
            $rows = foreach ($k in $fixMap.Keys) {
                $e = $fixMap[$k]
                $fixed = @($e.Fixes) | Sort-Object { try { [version]([regex]::Match($_, '^\d+(\.\d+){0,3}').Value) } catch { [version]'0.0' } } | Select-Object -Last 1
                $tot = 0; foreach ($c in $e.Sev.Values) { $tot += $c }
                $worst = 9; foreach ($sv in $e.Sev.Keys) { $wi = [array]::IndexOf($order, $sv); if ($wi -ge 0 -and $wi -lt $worst) { $worst = $wi } }
                [pscustomobject]@{ Pkg = $e.Pkg; Ver = $e.Ver; Fixed = $fixed; Total = $tot; Worst = $worst; Sev = $e.Sev }
            }
            $rows = @($rows | Sort-Object @{ E = { $_.Worst } }, @{ E = { - $_.Total } }, @{ E = { $_.Pkg } })
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('REMEDIATION (upgrade to clear the most)')
            foreach ($r in $rows) {
                $bits = @(); foreach ($s in $order) { if ($r.Sev.Contains($s)) { $bits += "$($r.Sev[$s]) $($s.ToLower())" } }
                [void]$sb.AppendLine(("  {0} {1} -> {2}  (clears {3}: {4})" -f $r.Pkg, $r.Ver, $r.Fixed, $r.Total, ($bits -join ', ')))
            }
        }
    } elseif ($osvGap) {
        [void]$sb.AppendLine('VULNERABILITIES: none found in the part OSV answered. The rest is unknown, see above.')
    } else {
        [void]$sb.AppendLine('VULNERABILITIES: none found (matched live against OSV / GHSA).')
    }
    [void]$sb.AppendLine('')
    $dep = @($Result.deprecated)
    if ($dep.Count) {
        [void]$sb.AppendLine("DEPRECATED / UNMAINTAINED ($($dep.Count))")
        foreach ($d in $dep) {
            $m = (& $asc $d.Message); if ($m.Length -gt 96) { $m = $m.Substring(0, 96) + '...' }
            [void]$sb.AppendLine(("  {0} {1}  -- {2}" -f $d.Name, $d.Version, $m))
        }
    } else {
        [void]$sb.AppendLine('DEPRECATED: none among the packages checked.')
    }
    if ($Result.deprecatedCapped) {
        [void]$sb.AppendLine("  (deprecated status sampled for the first $($Result.deprecatedChecked) package names -- more packages exist)")
    } elseif ($Result.deprecatedChecked) {
        [void]$sb.AppendLine("  (deprecated status checked for $($Result.deprecatedChecked) package names)")
    }
    [void]$sb.AppendLine('')
    if ($osvGap) {
        [void]$sb.AppendLine('The CVE lookup against OSV (npm / GHSA) did not complete: see CVE LOOKUP INCOMPLETE above.')
    } else {
        [void]$sb.AppendLine('CVEs matched live against OSV (npm / GHSA), for the packages listed above only.')
    }
    [void]$sb.AppendLine('Inventory sources: package.json inside app.asar, app.asar.unpacked and loose')
    [void]$sb.AppendLine('node_modules on disk, and a lockfile when too little was recoverable from files.')
    [void]$sb.AppendLine('A full audit also covers native + .NET components and more sources.')
    return $sb.ToString()
}
