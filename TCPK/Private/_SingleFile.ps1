# .NET single-file bundle reader.
#
# `dotnet publish -p:PublishSingleFile=true` produces an apphost .exe with all
# managed assemblies (and optionally native libs) appended after the PE image as
# a "bundle". TCPK's static scanners read loose .dll/.exe files -- for a single-
# file app there are none on disk, so without this extractor those scanners would
# silently see almost nothing. This parses the bundle manifest (Microsoft.NET.
# HostModel format, major versions 1/2/6) and carves each embedded file back out,
# decompressing Deflate-compressed entries (EnableCompressionInSingleFile).
#
# Format (little-endian):
#   - A 16-byte signature is compiled into the apphost; the 8 bytes immediately
#     BEFORE it hold the int64 offset of the bundle header.
#   - Header @ offset: int32 major, int32 minor, int32 fileCount, string bundleId,
#     (major>=2) int64 depsOffset/depsSize/rtcfgOffset/rtcfgSize/flags,
#     then fileCount entries: int64 offset, int64 size,
#       (major>=6) int64 compressedSize, byte type, string relativePath.
#   - Strings use BinaryReader's 7-bit length-prefixed UTF-8 form.

# Signature the .NET bundler embeds in every single-file apphost.
$script:TcpkBundleSignature = [byte[]]@(
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
    0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32
)

# The manifest comes from the target, so the carve cannot trust it to stay small.
# A real bundler writes each file once, and Deflate on assemblies and native libs
# lands around 2-4x, so 8x the apphost size covers any honest bundle while capping
# what overlapping entries or a Deflate bomb can write to the work folder.
$script:TcpkBundleMaxExpansion = 8
$script:TcpkBundleMaxEntries   = 100000
# A bundler never writes an entry that fails to carve. One that fails at its first byte
# costs no bytes but still a file create and delete, so after a handful the manifest is
# hostile or damaged and the rest is not worth the churn.
$script:TcpkBundleMaxBadEntries = 16

# FileType enum (Microsoft.NET.HostModel.Bundle.FileType).
$script:TcpkBundleFileType = @{
    0 = 'Unknown'; 1 = 'Assembly'; 2 = 'NativeBinary'
    3 = 'DepsJson'; 4 = 'RuntimeConfigJson'; 5 = 'Symbols'
}

# Find a byte sub-sequence using Array.IndexOf to skip between first-byte
# candidates (native, so this stays fast even on a 100 MB+ apphost).
function Find-TcpkByteSequence {
    [CmdletBinding()] param(
        [Parameter(Mandatory)][byte[]]$Haystack,
        [Parameter(Mandatory)][byte[]]$Needle
    )
    $n = $Needle.Length
    $h = $Haystack.Length
    if ($n -eq 0 -or $h -lt $n) { return -1 }
    $first = $Needle[0]
    $idx = [Array]::IndexOf($Haystack, $first, 0)
    while ($idx -ge 0 -and $idx -le ($h - $n)) {
        $match = $true
        for ($j = 1; $j -lt $n; $j++) {
            if ($Haystack[$idx + $j] -ne $Needle[$j]) { $match = $false; break }
        }
        if ($match) { return $idx }
        $idx = [Array]::IndexOf($Haystack, $first, $idx + 1)
    }
    return -1
}

# Read the bundle header offset from an already-loaded byte[]. Returns -1 if the
# file is not a single-file bundle (signature absent / offset implausible).
function Get-TcpkBundleHeaderOffset {
    [CmdletBinding()] param([Parameter(Mandatory)][byte[]]$Bytes)
    $sig = Find-TcpkByteSequence -Haystack $Bytes -Needle $script:TcpkBundleSignature
    if ($sig -lt 8) { return -1 }
    try {
        $headerOffset = [BitConverter]::ToInt64($Bytes, $sig - 8)
    } catch { return -1 }
    if ($headerOffset -le 0 -or $headerOffset -ge $Bytes.Length) { return -1 }
    return $headerOffset
}

# Get-TcpkBundleInfo results by path, for the files seen in this audit.
$script:TcpkBundleInfoCache = @{}

function Clear-TcpkBundleInfoCache {
    [CmdletBinding()]
    param()
    $script:TcpkBundleInfoCache = @{}
}

# The fixed part of the bundle header at $Offset and, with -Entries, the file list after it.
# Returns [pscustomobject]@{ Major; Minor; Count; BundleId; Flags; Entries }. Throws on a truncated
# header and on an implausible entry count, which would otherwise build millions of records.
function Read-TcpkBundleManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IO.Stream]$Stream,
        [Parameter(Mandatory)][int64]$Offset,
        [string]$Path = '',
        [switch]$Entries
    )
    $Stream.Position = $Offset
    # Not disposed: that would close the caller's stream.
    $br = New-Object System.IO.BinaryReader($Stream, [Text.Encoding]::UTF8)
    $res = [pscustomobject]@{ Major = $br.ReadInt32(); Minor = $br.ReadInt32(); Count = $br.ReadInt32(); BundleId = ''; Flags = [int64]0; Entries = @() }
    if ($res.Count -le 0 -or $res.Count -gt $script:TcpkBundleMaxEntries) {
        throw "Implausible bundle entry count $($res.Count) (limit $script:TcpkBundleMaxEntries): $Path"
    }
    if (-not $Entries) { return $res }
    $res.BundleId = $br.ReadString()
    if ($res.Major -ge 2) {
        $null = $br.ReadInt64(); $null = $br.ReadInt64()   # deps json offset/size
        $null = $br.ReadInt64(); $null = $br.ReadInt64()   # runtimeconfig offset/size
        $res.Flags = $br.ReadInt64()
    }
    $list = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $res.Count; $i++) {
        $off  = $br.ReadInt64()
        $size = $br.ReadInt64()
        $csize = 0
        if ($res.Major -ge 6) { $csize = $br.ReadInt64() }
        $type = [int]$br.ReadByte()
        $rel  = $br.ReadString()
        $list.Add([pscustomobject]@{ Offset = $off; Size = $size; CompressedSize = $csize; Type = $type; Rel = $rel })
    }
    $res.Entries = $list.ToArray()
    return $res
}

# What the host writes to disk before the application starts. Version 1 bundles and bundles with
# header flag 1 (IncludeAllContentForSelfExtract, seen in a .NET 8 bundle) unpack every file. The
# others unpack everything except assemblies and the two json files, which the host reads from
# the bundle (host source as remembered, not measured here).
function Get-TcpkBundleExtractedFiles {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Manifest)
    $all = ($Manifest.Major -eq 1 -or ($Manifest.Flags -band 1) -ne 0)
    foreach ($e in @($Manifest.Entries)) {
        if ($all -or @(1, 3, 4) -notcontains $e.Type) { $e }
    }
}

# Is $Path a single-file apphost, and what is in its header? The file is streamed, not held in
# memory, and the answer is kept per path, size and write time: the host check and the carve ask
# about the same files. Returns [pscustomobject]@{ Ok; IsBundle; Offset; Major; Flags; BundleId;
# Entries; Extracted; NewTempApi; Error }.
#   Ok=$false   the file could not be read, or it is a bundle whose file list is damaged (Error)
#   Extracted   the entries the host unpacks (Get-TcpkBundleExtractedFiles)
#   NewTempApi  the host part of the file names GetTempPath2W, so it can use that function to
#               find the temp directory. It gives LocalSystem %SystemRoot%\SystemTemp.
function Get-TcpkBundleInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{
        Ok = $false; IsBundle = $false; Offset = [int64]-1; Major = 0; Flags = [int64]0; BundleId = ''
        Entries = @(); Extracted = @(); NewTempApi = $false; Error = ''
    }
    $fi = $null
    try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { $res.Error = $_.Exception.Message; return $res }
    $key = "$($fi.FullName)|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)"
    if ($script:TcpkBundleInfoCache.ContainsKey($key)) { return $script:TcpkBundleInfoCache[$key] }
    $fs = $null
    try {
        # The regex kind runs natively over each chunk; the byte-pattern kinds compare in PowerShell.
        $rx = -join @($script:TcpkBundleSignature | ForEach-Object { '\x{0:x2}' -f $_ })
        $hit = @((Find-TcpkByteMatches -Path $fi.FullName -Query $rx -Kind regex -MaxMatches 1).Matches)
        if ($hit.Count -and $hit[0].Offset -ge 8) {
            $fs = [IO.File]::Open($fi.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $fs.Position = $hit[0].Offset - 8
            $off = (New-Object System.IO.BinaryReader($fs)).ReadInt64()
            # 0 is the apphost of an application that is not bundled.
            if ($off -gt 0 -and $off -lt $fs.Length) {
                $h = $null
                # A header that does not add up is a signature that occurs by chance.
                try { $h = Read-TcpkBundleManifest -Stream $fs -Offset $off -Path $fi.FullName } catch { Write-Verbose "bundle header: $($_.Exception.Message)" }
                if ($h -and $h.Major -ge 1 -and $h.Major -le 6) {
                    $res.IsBundle = $true
                    $res.Offset = $off
                    $res.Major = $h.Major
                    $m = Read-TcpkBundleManifest -Stream $fs -Offset $off -Path $fi.FullName -Entries
                    $res.Flags = $m.Flags
                    $res.BundleId = $m.BundleId
                    $res.Entries = $m.Entries
                    $res.Extracted = @(Get-TcpkBundleExtractedFiles -Manifest $m)
                    if ($res.Extracted.Count) {
                        $first = [int64]($m.Entries | Measure-Object -Property Offset -Minimum).Minimum
                        $t = @((Find-TcpkByteMatches -Path $fi.FullName -Query 'GetTempPath2W' -Kind regex -MaxMatches 1).Matches)
                        $res.NewTempApi = ($t.Count -gt 0 -and $t[0].Offset -lt $first)
                    }
                }
            }
        }
        $res.Ok = $true
    } catch {
        $res.Error = $_.Exception.Message
        Write-Verbose "Get-TcpkBundleInfo: $Path : $($res.Error)"
    } finally { if ($fs) { $fs.Dispose() } }
    $script:TcpkBundleInfoCache[$key] = $res
    return $res
}

# Single-file probe: returns the header offset (int64) if $Path is a single-file
# apphost, else $null. The ceiling is for the carve, which holds the file in memory.
function Test-TcpkSingleFileExe {
    [CmdletBinding()] param(
        [Parameter(Mandatory)][string]$Path,
        [int64]$MaxBytes = 734003200   # 700 MB
    )
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
    } catch { return $null }
    if ($fi.PSIsContainer -or $fi.Length -lt 64) { return $null }
    # A file above the ceiling used to return $null, which is the SAME value this function
    # returns for "not a single-file bundle". The caller cannot tell the two apart, so an
    # oversized self-contained app had its whole managed attack surface skipped and the
    # audit looked identical to one on a plain native exe. Record the shortfall centrally
    # before returning, so Test-TcpkScanCoverage reports it for the run.
    if ($fi.Length -gt $MaxBytes) {
        try {
            # Report exact bytes alongside MB. Rounding alone renders a sub-megabyte value
            # as "0 MB", which reads as a bug in the reporter rather than a real ceiling.
            $mb  = [math]::Round($fi.Length / 1MB, 1)
            $cap = [math]::Round($MaxBytes  / 1MB, 1)
            Add-TcpkScanSkip -Kind 'BundleTooLarge' -ItemPath ("$($fi.FullName) ($($fi.Length) bytes / $mb MB, ceiling $MaxBytes bytes / $cap MB)")
        } catch { }
        return $null
    }
    $info = Get-TcpkBundleInfo -Path $fi.FullName
    if (-not $info.IsBundle) { return $null }
    return $info.Offset
}

# Copy at most $Limit bytes. Returns the count copied, or -1 when the source holds
# more, so an entry that inflates past its allowance is caught while streaming
# instead of after it has been held whole in memory. On -1 exactly $Limit + 1 bytes
# were read from $Source, which is what the carve charges for the entry.
function Copy-TcpkStreamBounded {
    [CmdletBinding()] param(
        [Parameter(Mandatory)][IO.Stream]$Source,
        [Parameter(Mandatory)][IO.Stream]$Destination,
        [Parameter(Mandatory)][int64]$Limit
    )
    $buf = New-Object byte[] 81920
    $total = [int64]0
    while ($true) {
        # Ask for one byte past the limit, so "exactly at it" and "over it" differ.
        $want = $buf.Length
        $left = $Limit - $total + 1
        if ($left -lt $want) { $want = [int]$left }
        $r = $Source.Read($buf, 0, $want)
        if ($r -le 0) { break }
        if ($total + $r -gt $Limit) { return [int64]-1 }
        $Destination.Write($buf, 0, $r)
        $total += $r
    }
    return $total
}

# Parse + carve every embedded file from a single-file apphost into $OutDir.
# Returns one record per extracted file (Name/Type/Size/Path/Compressed). Throws
# only on unreadable input or an implausible entry count; per-entry failures are
# skipped. Every byte the carve produces, kept or not, counts toward $MaxOutputBytes
# (default 8x the apphost size), and any entry not carved is recorded with
# Add-TcpkScanSkip so the report does not read as complete.
function Expand-TcpkSingleFileBundle {
    [CmdletBinding()] param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OutDir,
        [int64]$MaxOutputBytes = 0
    )
    $bytes = [IO.File]::ReadAllBytes($Path)
    $headerOffset = Get-TcpkBundleHeaderOffset -Bytes $bytes
    if ($headerOffset -lt 0) { throw "Not a single-file bundle: $Path" }
    if ($MaxOutputBytes -le 0) { $MaxOutputBytes = [int64]$bytes.Length * $script:TcpkBundleMaxExpansion }

    # The entry limit is checked again here: the file is read twice and can change in between.
    $ms = New-Object System.IO.MemoryStream(, $bytes)
    try { $entries = @((Read-TcpkBundleManifest -Stream $ms -Offset $headerOffset -Path $Path -Entries).Entries) }
    finally { $ms.Dispose() }

    if (-not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }

    $out = New-Object System.Collections.Generic.List[object]
    $n = 0
    # Entries are only checked against the file bounds, so overlapping entries and
    # Deflate bombs share one allowance. A dropped or failed entry is charged for what
    # it produced too: many entries can point at one bad stream, and if those cost
    # nothing each one starts again with the full allowance.
    $spent   = [int64]0
    $dropped = 0
    $failed  = 0
    $stop    = $null
    foreach ($e in $entries) {
        if (Test-TcpkCheckBudgetExpired) { $stop = 'budget'; break }
        if (($dropped + $failed) -ge $script:TcpkBundleMaxBadEntries) { $stop = 'bad'; break }
        $compressed = ($e.CompressedSize -gt 0)
        $srcLen = if ($compressed) { $e.CompressedSize } else { $e.Size }
        # An empty entry has nothing to scan. One that points outside the file is broken,
        # and its file is missing from the scan just the same.
        if ($srcLen -le 0) { continue }
        if ($e.Offset -lt 0 -or ($e.Offset + $srcLen) -gt $bytes.Length) { $failed++; continue }
        $left = $MaxOutputBytes - $spent
        if ($left -le 0 -or (-not $compressed -and $srcLen -gt $left)) { $stop = 'ceiling'; break }

        # Sanitize the relative path so a hostile manifest cannot write outside OutDir.
        $rel = ($e.Rel -replace '/', '\') -replace '\.\.', ''
        $rel = $rel.TrimStart('\')
        if (-not $rel) { $rel = "bundle_entry_$n.bin" }
        $dest = Join-Path $OutDir $rel
        $destDir = Split-Path $dest -Parent
        if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        }

        # Stream straight to disk: the old MemoryStream + ToArray held two copies of
        # every inflated entry, up to the 2 GB MemoryStream limit.
        $len  = [int64]-1   # bytes kept, -1 when the entry is not kept
        $used = [int64]0    # bytes the entry produced, kept or not
        $fs = $null
        try {
            $fs = [IO.File]::Create($dest)
            if ($compressed) {
                # The manifest declares the inflated size, so more than that is a
                # malformed entry, not a bigger file.
                $limit = $left
                $overDeclared = $false
                if ($e.Size -gt 0 -and $e.Size -lt $left) { $limit = $e.Size; $overDeclared = $true }
                $in = New-Object System.IO.MemoryStream($bytes, [int]$e.Offset, [int]$srcLen, $false)
                $ds = New-Object System.IO.Compression.DeflateStream($in, [System.IO.Compression.CompressionMode]::Decompress)
                try {
                    $len = Copy-TcpkStreamBounded -Source $ds -Destination $fs -Limit $limit
                } finally { $ds.Dispose(); $in.Dispose() }
                if ($len -lt 0) {
                    $used = $limit + 1
                    if ($overDeclared) { $dropped++ } else { $stop = 'ceiling' }
                }
            } else {
                $fs.Write($bytes, [int]$e.Offset, [int]$srcLen)
                $len = $srcLen
            }
        } catch {
            $len = -1
            $failed++
        } finally {
            if ($fs) {
                # A stream that throws part-way has still written this much.
                try { if ($fs.Position -gt $used) { $used = $fs.Position } } catch { }
                $fs.Dispose()
            }
        }
        $spent += $used
        if ($len -lt 0) {
            try { [IO.File]::Delete($dest) } catch { }
            if ($stop) { break }
            continue
        }

        $out.Add([pscustomobject]@{
            Name       = [IO.Path]::GetFileName($rel)
            Rel        = $rel
            Type       = if ($script:TcpkBundleFileType.ContainsKey($e.Type)) { $script:TcpkBundleFileType[$e.Type] } else { "Type$($e.Type)" }
            Size       = $len
            Compressed = $compressed
            Path       = $dest
        })
        $n++
    }

    if ($stop -eq 'budget') {
        try { Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (single-file carve, $($out.Count) of $($entries.Count) entries)" } catch { }
    }
    # BundleTooLarge is the only kind that marks the managed surface as missing. Its
    # report wording says nothing was carved, so the item text states what was.
    if ($stop -eq 'ceiling' -or $dropped -gt 0 -or $failed -gt 0) {
        $why = @()
        if ($stop -eq 'ceiling') { $why += "stopped at the output ceiling of $MaxOutputBytes bytes" }
        if ($stop -eq 'bad')     { $why += "stopped after $($dropped + $failed) bad entries" }
        if ($dropped -gt 0) { $why += "$dropped inflated past their declared size" }
        if ($failed -gt 0)  { $why += "$failed could not be read or inflated" }
        $item = "$Path (partial carve, $($out.Count) of $($entries.Count) entries written: " + ($why -join '; ') + ')'
        try { Add-TcpkScanSkip -Kind 'BundleTooLarge' -ItemPath $item } catch { }
    }
    return $out
}

# Audit helper: find single-file exes under $Path, extract each into one temp
# root, and return that root (or $null if nothing was a single-file bundle).
function Expand-TcpkSingleFileForScan {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    $exes = if ($item.PSIsContainer) {
        Get-TcpkChildItemSafe -Path $Path -File |
            Where-Object { $_.Extension.ToLowerInvariant() -eq '.exe' }
    } else { @($item) }

    $outRoot = $null
    foreach ($exe in $exes) {
        if ($null -eq (Test-TcpkSingleFileExe -Path $exe.FullName)) { continue }
        if (-not $outRoot) {
            $outRoot = Join-Path (Get-TcpkWorkDir -Kind 'extract') ('sf_' + [guid]::NewGuid().ToString('N').Substring(0,12))
            New-Item -ItemType Directory -Path $outRoot -Force | Out-Null
        }
        $sub = Join-Path $outRoot $exe.BaseName
        try { [void](Expand-TcpkSingleFileBundle -Path $exe.FullName -OutDir $sub) } catch { }
    }
    return $outRoot
}
