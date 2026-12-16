# NVD (National Vulnerability Database) online CVE lookup for NATIVE libraries and runtimes
# (PHP, Node.js) by CPE.
#
# WHY NVD, not OSV, for native C libs: OSV keys native results to DISTRO packages (Alpine /
# Debian / RHEL advisories) that are versioned per-distro, not by the upstream library version,
# so a bundled libcrypto returns a firehose of mis-versioned advisories. NVD is CPE-based
# (cpe:2.3:a:openssl:openssl:<version>) and version-accurate.
#
# ACCURACY RULE (critical): NVD's cpeName query over-returns -- old CVEs whose CPE has NO
# version bound (versionEnd*) match every version, so a current, patched lib looks vulnerable.
# We therefore flag a CVE ONLY when a vulnerable=true vendor:product entry either has a real
# END bound with the shipped version inside [start, end), or names the shipped version itself
# (cpe:2.3:a:openssl:openssl:3.3.0:*:...). Unbounded / wildcard matches are dropped, and so are
# vulnerable=false entries: those are the platform a different product runs on or with.
#
# PRIVACY: sends ONLY a public CPE (vendor + product + version) to NVD -- never findings,
# secrets, file contents, or the target name. Called from Get-TcpkCveMatches, which queries
# live whenever it runs; Invoke-TcpkAudit runs it by default and skips it with -Offline.

$script:TcpkNvdUri = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

# Native DLL/lib basename (lowercased, de-suffixed) -> NVD @(vendor, product). Only libraries
# with a stable, well-known CPE are mapped; an unmapped lib is skipped (no guess = no noise).
$script:TcpkNvdCpe = @{
    # crypto / TLS
    'openssl'    = @('openssl','openssl');      'libcrypto' = @('openssl','openssl'); 'libssl' = @('openssl','openssl')
    'libssh2'    = @('libssh2','libssh2');       'libssh'   = @('libssh','libssh')
    'nettle'     = @('nettle_project','nettle'); 'gnutls'   = @('gnu','gnutls')
    'mbedtls'    = @('arm','mbed_tls');          'wolfssl'  = @('wolfssl','wolfssl')
    # compression
    'zlib'       = @('zlib','zlib');            'zlib1'     = @('zlib','zlib')
    'bzip2'      = @('bzip','bzip2');            'libbz2'   = @('bzip','bzip2')
    'lzma'       = @('tukaani','xz');            'liblzma'  = @('tukaani','xz');        'xz' = @('tukaani','xz')
    'zstd'       = @('facebook','zstandard');    'libzstd'  = @('facebook','zstandard')
    'lz4'        = @('lz4_project','lz4');        'brotli'   = @('google','brotli')
    # brotli ships as split libraries too. NVD has one product for all of them (google:brotli).
    'brotlicommon'    = @('google','brotli'); 'brotlidec'    = @('google','brotli'); 'brotlienc'    = @('google','brotli')
    'libbrotlicommon' = @('google','brotli'); 'libbrotlidec' = @('google','brotli'); 'libbrotlienc' = @('google','brotli')
    # runtimes. php:php and nodejs:node.js are the CPEs NVD uses for CVE-2026-109618 and
    # CVE-2026-111497. php-cgi / php-win need their own keys: the '-\d' strip does not touch them.
    'php'     = @('php','php'); 'php5ts' = @('php','php'); 'php7ts' = @('php','php'); 'php8ts' = @('php','php')
    'php7'    = @('php','php'); 'php8'   = @('php','php'); 'php-cgi' = @('php','php'); 'php-win' = @('php','php')
    'php7apache2_4' = @('php','php'); 'php8apache2_4' = @('php','php')
    'node'    = @('nodejs','node.js'); 'libnode' = @('nodejs','node.js')
    # database
    'sqlite'     = @('sqlite','sqlite');        'sqlite3'   = @('sqlite','sqlite'); 'e_sqlite3' = @('sqlite','sqlite'); 'winsqlite3' = @('sqlite','sqlite')
    # xml / parsing
    'libxml2'    = @('xmlsoft','libxml2');        'libxslt'  = @('xmlsoft','libxslt')
    'expat'      = @('libexpat_project','libexpat'); 'libexpat' = @('libexpat_project','libexpat')
    'pcre'       = @('pcre','pcre')
    # imaging / fonts / media
    'freetype'   = @('freetype','freetype');    'freetype6' = @('freetype','freetype')
    'libwebp'    = @('webmproject','libwebp');    'libvpx'  = @('webmproject','libvpx')
    'libpng'     = @('libpng','libpng');          'libpng16' = @('libpng','libpng'); 'libpng15' = @('libpng','libpng'); 'libpng12' = @('libpng','libpng')
    'libtiff'    = @('libtiff','libtiff');        'tiff'    = @('libtiff','libtiff')
    'libjpeg'    = @('libjpeg-turbo','libjpeg-turbo'); 'jpeg' = @('libjpeg-turbo','libjpeg-turbo'); 'turbojpeg' = @('libjpeg-turbo','libjpeg-turbo')
    'harfbuzz'   = @('harfbuzz_project','harfbuzz')
    'openjpeg'   = @('uclouvain','openjpeg')
    'ffmpeg'     = @('ffmpeg','ffmpeg');          'avcodec' = @('ffmpeg','ffmpeg'); 'avformat' = @('ffmpeg','ffmpeg')
    # The other FFmpeg libraries. Their FileVersion is the library's own version, never the
    # FFmpeg release (Get-TcpkNvdFileVersion reads the release from ProductVersion instead).
    'avutil'     = @('ffmpeg','ffmpeg');          'swscale' = @('ffmpeg','ffmpeg'); 'swresample' = @('ffmpeg','ffmpeg')
    'avfilter'   = @('ffmpeg','ffmpeg');          'avdevice' = @('ffmpeg','ffmpeg'); 'postproc' = @('ffmpeg','ffmpeg')
    # archives. 7z.dll is the 7-Zip codec library; 7za is the standalone build.
    '7z'         = @('7-zip','7-zip');            '7za'     = @('7-zip','7-zip')
    # networking / serialization
    'curl'       = @('haxx','curl');             'libcurl' = @('haxx','libcurl')
    'nghttp2'    = @('nghttp2','nghttp2');         'cares'  = @('c-ares_project','c-ares'); 'libcares' = @('c-ares_project','c-ares')
    'protobuf'   = @('google','protobuf');        'libprotobuf' = @('google','protobuf')
    'jansson'    = @('jansson_project','jansson')
}

# Stems matched by pattern, after the exact names above. Qt ships one DLL per module
# (Qt6Core, Qt6Network, Qt5WebEngineCore ...), all with the Qt release as FileVersion. CPython
# ships python3.dll and python3NN.dll (python311.dll).
$script:TcpkNvdCpePattern = @(
    @{ Rx = '^qt[56][a-z0-9]+$';   Cpe = @('qt','qt') }
    @{ Rx = '^python3\d{0,2}$';    Cpe = @('python','python') }
)

# Mapped stems that must not map for some file extensions. node.dll is how NW.js and old
# Electron builds embed Node, and suffixed copies (node_x64.dll, node64.dll, node-12.dll) reduce
# to the same stem. Whether their FileVersion is the Node version is UNVERIFIED. A .node file is
# a native addon with its own version. NVD node.js ranges open at 0, so a host or addon version
# would match every one of them as Confirmed. node.exe and libnode.* still map.
$script:TcpkNvdCpeSkip = @{ 'node' = @('dll', 'node') }

# Runtime CPEs whose FileVersion counts only when the file's ProductName names the runtime. NVD
# node.js ranges open at 0, so any file named node.exe (a launcher or version-manager shim) would
# send its own FileVersion and match every bounded node.js CVE as Confirmed. The values are the
# ProductName strings in the runtimes' resource scripts: "Node.js" in nodejs/node src/res/node.rc,
# "PHP" in php-src win32/build/template.rc (read from source, not from a built binary).
$script:TcpkNvdRuntimeProduct = @{ 'node.js' = 'Node.js'; 'php' = 'PHP' }
# The same gate as a pattern. A Qt module DLL names 'Qt6' (read from a real Qt6Core.dll); a
# file such as Qt5Pas.dll (Lazarus bindings, own version) does not pass.
$script:TcpkNvdRuntimeProductRx = @{ 'qt' = '^Qt\s*\d*\b' }

# $true when $ProductName may vouch for a FileVersion of this CPE product. Products with no
# entry above are not gated.
function Test-TcpkNvdFileProduct {
    [CmdletBinding()] param([string]$CpeProduct, [string]$ProductName)
    if ($script:TcpkNvdRuntimeProductRx.ContainsKey($CpeProduct)) {
        return ("$ProductName".Trim() -match $script:TcpkNvdRuntimeProductRx[$CpeProduct])
    }
    if (-not $script:TcpkNvdRuntimeProduct.ContainsKey($CpeProduct)) { return $true }
    return ("$ProductName".Trim() -ieq $script:TcpkNvdRuntimeProduct[$CpeProduct])
}

# The version-resource field that carries the release number NVD ranges use, per CPE product.
# Returns @{ Version; Source }. Version '' means no field is usable and only the embedded
# banner may give the version.
#   ffmpeg  avcodec-59.dll has FileVersion 59.37.100 (the libavcodec version), ProductVersion
#           5.1.6 and ProductName FFmpeg (read from a real build). NVD ranges are FFmpeg
#           releases, so only ProductVersion counts, and only when it is a release number. A
#           git snapshot ('N-62994-g2baf1c8') has none.
#   python  ProductVersion ('3.11.4'). The python3NN.dll FileVersion format was not observed.
function Get-TcpkNvdFileVersion {
    [CmdletBinding()]
    param([string]$CpeProduct, [string]$FileVersion, [string]$ProductVersion, [string]$ProductName)
    $pv = "$ProductVersion".Trim()
    if ($CpeProduct -eq 'ffmpeg') {
        if ("$ProductName".Trim() -ieq 'FFmpeg' -and $pv -match '^n?(\d+\.\d+(?:\.\d+)?)$') {
            return @{ Version = $matches[1]; Source = 'ProductVersion' }
        }
        return @{ Version = ''; Source = '' }
    }
    if ($CpeProduct -eq 'python') {
        if ($pv -match '^\d+\.\d+\.\d+') { return @{ Version = $pv; Source = 'ProductVersion' } }
        return @{ Version = ''; Source = '' }
    }
    return @{ Version = "$FileVersion"; Source = 'FileVersion' }
}

# CPE products whose NVD matches are leads (Confidence 'Inferred') even with a version read from
# the file, with the reason shown in the match summary.
$script:TcpkNvdLeadProduct = @{
    'qt'    = 'Qt advisories are usually in one Qt module (QtNetwork, QtSvg, QtImageFormats ...). The version is the Qt release, so check that the affected module ships and is used.'
    '7-zip' = 'Some 7-Zip advisories are in the 7-Zip file manager or command line, not in the 7z.dll library an application embeds. Check that the affected code path is the one shipped.'
}

# Native DLL/EXE/.node basename -> NVD @(vendor, product). Tries the de-suffixed name, then
# progressively strips a trailing version tail (libpng16 -> libpng, libssl-3 -> libssl) so
# ABI-versioned names still map. An unmapped lib returns $null (no guess = no false positive).
# The caller passes .exe and .node names too (php.exe, node.exe, sqlite3.exe, zlib.node).
function Get-TcpkNvdCpe {
    [CmdletBinding()] param([string]$Name)
    $lower = "$Name".ToLowerInvariant()
    $ext = ''
    $em = [regex]::Match($lower, '\.(dll|so|dylib|exe|node)$')
    if ($em.Success) { $ext = $em.Groups[1].Value }
    $base = $lower -replace '\.(dll|so|dylib|exe|node)$','' -replace '_x64$|-x64$|_x86$|-x86$',''
    $cands = New-Object System.Collections.Generic.List[string]
    $cands.Add($base)
    $cands.Add(($base -replace '-\d.*$',''))     # libssl-3-x64 -> libssl
    $cands.Add(($base -replace '(32|64)$',''))
    # NB: no generic trailing-digit strip -- it would wrongly collapse distinct products whose
    # name ends in a digit (pcre2 -> pcre, nghttp2 -> nghttp, libxml2 -> libxml). ABI-versioned
    # names without a dash (libpng16) are handled by explicit keys instead.
    foreach ($c in $cands) {
        if (-not $c -or -not $script:TcpkNvdCpe.ContainsKey($c)) { continue }
        if ($ext -and $script:TcpkNvdCpeSkip.ContainsKey($c) -and ($script:TcpkNvdCpeSkip[$c] -contains $ext)) { return $null }
        return $script:TcpkNvdCpe[$c]
    }
    foreach ($p in $script:TcpkNvdCpePattern) {
        if ($base -match $p.Rx) { return $p.Cpe }
    }
    return $null
}

# Embedded version-string patterns, keyed by NVD product. Used when a native DLL that maps to a
# CPE has NO usable FileVersion (common) -- the library stamps its version into a banner string
# (e.g. "OpenSSL 3.0.21 ..."), which is the authoritative version. The library NAME must be
# adjacent to the number, so this stays low-false-positive.
$script:TcpkNativeVerRx = @{
    # OpenSSL letter releases run a..z, then za, zb ... (1.0.2zd, 1.1.1za). One letter only read
    # 'OpenSSL 1.1.1za' as 1.1.1z, an older release than the one shipped.
    'openssl'  = 'OpenSSL\s+(\d+\.\d+\.\d+(?:z[a-z]|[a-z])?)(?![a-z])'
    'sqlite'   = 'SQLite\s+(?:version\s+)?(\d+\.\d+\.\d+)'
    'zlib'     = '(?:in|de)flate\s+(\d+\.\d+\.\d+(?:\.\d+)?)\s+Copyright'
    'libpng'   = 'libpng\s+(?:version\s+)?(\d+\.\d+\.\d+)'
    'curl'     = 'libcurl/(\d+\.\d+\.\d+)'
    'libcurl'  = 'libcurl/(\d+\.\d+\.\d+)'
    'freetype' = 'FreeType\s+(\d+\.\d+\.\d+)'
    # av_*_ffversion[] = "FFmpeg version " FFMPEG_VERSION, in every FFmpeg library. A release
    # build reads '5.1.6' or 'n5.1.6' (also '6.0-essentials_build-...'); a git snapshot
    # ('N-62994-g2baf1c8') does not match.
    'ffmpeg'   = 'FFmpeg version n?(\d+\.\d+(?:\.\d+)?)'
}
function Get-TcpkNativeLibVersionString {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Product)
    $rx = $script:TcpkNativeVerRx["$Product"]; if (-not $rx) { return $null }
    $t = $null; try { $t = Read-TcpkAllText -Path $Path } catch { }
    if (-not $t) { return $null }
    $m = [regex]::Match($t, $rx, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m.Success) { return $m.Groups[1].Value }
    if ($Product -eq 'sqlite' -and $t -match '(?<!\d)20\d\d-\d\d-\d\d \d\d:\d\d:\d\d [0-9a-f]{40}') {
        $vs = @([regex]::Matches($t, '(?<![\w.])3\.\d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?![\w.])') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        if ($vs.Count -eq 1) { return $vs[0] }
    }
    return $null
}

# NVD version string as a sort key: Parts (one @(digits, letters) per dotted number), Pre (a
# pre-release, or $null) and Lossy ($true when some text was not ordered and was ignored).
#   1.0.2k, 1.1.1za   OpenSSL letter release: the letters come straight after the number and
#                     sort after it, by length then alphabet (1.0.2 < 1.0.2a < 1.0.2z < 1.0.2za).
#                     Only a single letter or 'z' plus one letter, the only forms OpenSSL uses.
#   1.0.0-rc1, 3.12.0b1, 1.0.0-beta.2
#                     pre-release: sorts before the release (dev < alpha < beta < pre < rc, then
#                     any other word after '-'). A single a/b/c counts only with a number after it,
#                     so it cannot be read as a letter release.
#   1.2.3-4           a number after '-' is one more version part, as Test-TcpkSemVerLt read it.
# Any other part keeps the Test-TcpkSemVerLt rule: its leading digits, or 0. Text after '+' or
# after white space is ignored. Numbers are compared as digit strings, so no [int] overflow.
$script:TcpkNvdPreRank = @{ 'dev' = 0; 'alpha' = 1; 'a' = 1; 'beta' = 2; 'b' = 2; 'pre' = 3; 'preview' = 3; 'rc' = 4; 'c' = 4 }
function ConvertTo-TcpkNvdVersionKey {
    [CmdletBinding()] param([string]$Version)
    $s = "$Version".Trim().ToLowerInvariant()
    $lossy = $false
    $cut = [regex]::Match($s, '[\s+]')
    if ($cut.Success) { $s = $s.Substring(0, $cut.Index); $lossy = $true }
    $parts = New-Object 'System.Collections.Generic.List[object]'
    $pre = $null
    $sep = ''
    foreach ($t in [regex]::Split($s, '([.\-])')) {
        if ($t -eq '.' -or $t -eq '-') { $sep = $t; continue }
        if (-not $t) { continue }
        if ($null -ne $pre) {
            # Inside a pre-release ('rc.1'): numbers extend it, anything else is not ordered.
            if ($t -match '^\d+$') { $pre.Nums.Add($t) } else { $lossy = $true }
            continue
        }
        if ($t -match '^\d+$') { $parts.Add(@($t, '')); continue }
        $lm = [regex]::Match($t, '^(\d+)(z[a-z]|[a-z])$')
        if ($lm.Success) { $parts.Add(@($lm.Groups[1].Value, $lm.Groups[2].Value)); continue }
        $pm = [regex]::Match($t, '^(\d*)(dev|alpha|beta|preview|pre|rc|a|b|c)(\d*)$')
        $isPre = $false
        if ($pm.Success) {
            $lead = $pm.Groups[1].Value; $word = $pm.Groups[2].Value; $num = $pm.Groups[3].Value
            if ($lead) { $isPre = ($word.Length -gt 1 -or [bool]$num) } else { $isPre = ($sep -eq '-') }
        }
        if ($isPre) {
            if ($lead) { $parts.Add(@($lead, '')) }
            $pre = @{ Rank = [int]$script:TcpkNvdPreRank[$word]; Word = $word; Nums = (New-Object 'System.Collections.Generic.List[string]') }
            if ($num) { $pre.Nums.Add($num) }
            continue
        }
        if ($sep -eq '-' -and $t -match '^[a-z]') {
            # Another word after '-' ('-lts', '-essentials'): a SemVer pre-release, below the release.
            $wm = [regex]::Match($t, '^([a-z]+)(\d*)')
            $pre = @{ Rank = 5; Word = $wm.Groups[1].Value; Nums = (New-Object 'System.Collections.Generic.List[string]') }
            if ($wm.Groups[2].Value) { $pre.Nums.Add($wm.Groups[2].Value) }
            if ($wm.Length -lt $t.Length) { $lossy = $true }
            continue
        }
        $dm = [regex]::Match($t, '^\d+')
        if ($dm.Success) { $parts.Add(@($dm.Value, '')) } else { $parts.Add(@('0', '')) }
        $lossy = $true
    }
    [pscustomobject]@{ Parts = $parts.ToArray(); Pre = $pre; Lossy = $lossy }
}

# -1 / 0 / 1 for two NVD version strings, ordered as ConvertTo-TcpkNvdVersionKey describes.
# Missing parts count as 0 with no letter, so 1.2.13 equals 1.2.13.0 as before.
function Compare-TcpkNvdVersion {
    [CmdletBinding()] param([string]$A, [string]$B)
    $ka = ConvertTo-TcpkNvdVersionKey -Version $A
    $kb = ConvertTo-TcpkNvdVersionKey -Version $B
    $pa = $ka.Parts; $pb = $kb.Parts
    $n = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = @('0', ''); if ($i -lt $pa.Count) { $x = $pa[$i] }
        $y = @('0', ''); if ($i -lt $pb.Count) { $y = $pb[$i] }
        $c = Compare-TcpkDigitString -A $x[0] -B $y[0]
        if ($c -ne 0) { return $c }
        if ($x[1].Length -ne $y[1].Length) { return [Math]::Sign($x[1].Length - $y[1].Length) }
        $c = [Math]::Sign([string]::CompareOrdinal($x[1], $y[1]))
        if ($c -ne 0) { return $c }
    }
    $ra = $ka.Pre; $rb = $kb.Pre
    if ($null -eq $ra -and $null -eq $rb) { return 0 }
    if ($null -eq $ra) { return 1 }     # the release sorts after any of its pre-releases
    if ($null -eq $rb) { return -1 }
    if ($ra.Rank -ne $rb.Rank) { return [Math]::Sign($ra.Rank - $rb.Rank) }
    if ($ra.Rank -eq 5) {
        # Two words TCPK does not rank: alphabetical, as SemVer orders them.
        $c = [Math]::Sign([string]::CompareOrdinal($ra.Word, $rb.Word))
        if ($c -ne 0) { return $c }
    }
    $m =[Math]::Min($ra.Nums.Count, $rb.Nums.Count)
    for ($i = 0; $i -lt $m; $i++) {
        $c = Compare-TcpkDigitString -A $ra.Nums[$i] -B $rb.Nums[$i]
        if ($c -ne 0) { return $c }
    }
    return [Math]::Sign($ra.Nums.Count - $rb.Nums.Count)
}

# $true when a cpeMatch criteria with no version bounds names exactly the shipped release:
# field 5 (version) is that version and field 6 (update) is '*' or '-'. A '*' or '-' version is
# every version and stays a miss (the ACCURACY RULE above), and so does an update such as
# beta1 or pre2, which is a pre-release the shipped version string does not name.
function Test-TcpkNvdExactVersion {
    [CmdletBinding()] param([string]$Shipped, [string]$Criteria)
    $f = [regex]::Split("$Criteria", '(?<!\\):')
    if ($f.Count -lt 7) { return $false }
    $rawVer = $f[5]; $upd = $f[6]
    if (-not $rawVer -or $rawVer -eq '*' -or $rawVer -eq '-') { return $false }
    if ($rawVer -match '(?<!\\)[*?]') { return $false }   # a CPE wildcard inside the version
    if ($upd -and $upd -ne '*' -and $upd -ne '-') { return $false }
    $ver = $rawVer -replace '\\(.)', '$1'
    $sv = "$Shipped".Trim()
    if (-not $sv) { return $false }
    if ([string]::Equals($ver, $sv, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    # 3.3.0 equals 3.3.0.0, but only when neither string had text the comparison ignores.
    if ((ConvertTo-TcpkNvdVersionKey -Version $ver).Lossy -or (ConvertTo-TcpkNvdVersionKey -Version $sv).Lossy) { return $false }
    return ((Compare-TcpkNvdVersion -A $sv -B $ver) -eq 0)
}

# Is $Shipped affected by one cpeMatch entry? A range needs a real END bound; open-ended and
# wildcard entries are NOT a reliable version hit (returns $false). An entry with no bounds at
# all is a hit only when its criteria names the shipped version (Test-TcpkNvdExactVersion).
# The caller skips vulnerable=false entries before calling this.
function Test-TcpkNvdInRange {
    [CmdletBinding()] param([string]$Shipped, $CpeMatch)
    $endEx = "$($CpeMatch.versionEndExcluding)"; $endIn = "$($CpeMatch.versionEndIncluding)"
    $stIn = "$($CpeMatch.versionStartIncluding)"; $stEx = "$($CpeMatch.versionStartExcluding)"
    if (-not $endEx -and -not $endIn) {
        if ($stIn -or $stEx) { return $false }   # start bound only -> unreliable, drop
        return (Test-TcpkNvdExactVersion -Shipped $Shipped -Criteria "$($CpeMatch.criteria)")
    }
    if ($stIn -and (Compare-TcpkNvdVersion -A $Shipped -B $stIn) -lt 0) { return $false }      # shipped < startIncluding
    if ($stEx -and (Compare-TcpkNvdVersion -A $Shipped -B $stEx) -le 0) { return $false }     # shipped <= startExcluding
    if ($endEx) { return ((Compare-TcpkNvdVersion -A $Shipped -B $endEx) -lt 0) }              # shipped < endExcluding
    if ($endIn) { return ((Compare-TcpkNvdVersion -A $Shipped -B $endIn) -le 0) }             # shipped <= endIncluding
    return $false
}

# Why one NVD answer is not a CVE API 2.0 result, or '' when it is one. A CVE API answer is an
# object with a vulnerabilities field (an empty list when nothing matched); a missing
# totalResults is accepted when that field is there. Invoke-RestMethod hands back a body it
# cannot read as JSON (a proxy or captive page) as a string.
function Get-TcpkNvdAnswerProblem {
    [CmdletBinding()] param([AllowNull()]$Response)
    if ($null -eq $Response) { return 'NVD answered with an empty body, not a CVE result' }
    if ($Response -is [string]) {
        $t = $Response.Trim()
        if (-not $t) { return 'NVD answered with an empty body, not a CVE result' }
        $kind = 'a text'
        if ($t.StartsWith('<')) { $kind = 'an HTML or XML' }
        return "NVD answered with $kind body ($($t.Length) characters), not a CVE result"
    }
    $has = $false
    if ($Response -is [System.Collections.IDictionary]) { $has = $Response.Contains('vulnerabilities') }
    else { $has = ($null -ne $Response.PSObject.Properties['vulnerabilities']) }
    if (-not $has) { return 'NVD answered without a CVE result (no vulnerabilities field)' }
    return ''
}

# NETWORK (opt-in). Query NVD by CPE for each native component; return version-accurate matches.
# Rate limits: NVD allows ~5 requests / 30s anonymous, 50 / 30s with an API key (env NVD_API_KEY).
# We sleep between requests to stay under the anonymous limit; a small native inventory is a few
# requests. A failure is non-fatal to the RUN (warn + return what we have) but it is not
# harmless: TCPK ships no offline CVE data, so an unreachable NVD means that component was
# never checked. The gap is registered via Add-TcpkScanSkip 'CveLookupFailed', and every query
# and failure is counted in the CVE session (Add-TcpkNvdSessionQuery in _Osv.ps1).
# A component may carry its own Cpe = @(vendor, product). That is how a version read from inside
# a runtime (the Chromium of an Electron or CEF app) is sent without mapping a file name.
# A CPE with more results than one page (NVD pages at 2000) is read page by page with
# startIndex. A page that fails after the first leaves the CPE recorded as failed, and the
# matches from the pages that did arrive are kept.
# A request that fails with no HTTP answer and no timeout (a TLS handshake or connection
# failure, "The SSL connection could not be established") is sent once more after
# TcpkNvdRetryWaitSec, or after the rate-limit gap when that is longer. Only the second failure
# counts. A timeout already waited -TimeoutSec, and an HTTP error is NVD answering, so neither
# is retried. After TcpkNvdRetryGiveUp retries in a row failed again with no NVD answer between
# them (a TLS-intercepting proxy with an untrusted root fails every handshake the same way),
# the later requests of the run are not retried.
$script:TcpkNvdMaxPages = 20
$script:TcpkNvdRetryWaitSec = 5
$script:TcpkNvdRetryGiveUp = 2

# Whether a failed NVD request is worth sending once more: no HTTP answer and no timeout. On
# Windows PowerShell 5.1 a connect that timed out (packets dropped) is WebException
# ConnectFailure over SocketException TimedOut, which Get-TcpkConnectionFailureKind reads as
# 'connect'. It already waited, so it is not retried either.
function Test-TcpkNvdRetryable {
    [CmdletBinding()] param($Failure)
    $kind = Get-TcpkConnectionFailureKind $Failure
    if ($kind -eq 'http' -or $kind -eq 'timeout') { return $false }
    $e = $Failure
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    $depth = 0
    while ($null -ne $e -and $depth -lt 10) {
        $depth++
        if ($e -is [System.Net.Sockets.SocketException] -and "$($e.SocketErrorCode)" -eq 'TimedOut') { return $false }
        $e = $e.InnerException
    }
    $true
}

# The text of a failed NVD request: the outer message plus the innermost one. pwsh 7 says
# "The SSL connection could not be established, see inner exception." over "Authentication
# failed, see inner exception."; only the innermost names the cause, such as "...certificate
# chain: UntrustedRoot" or an OpenSSL alert (pwsh 7.7, 2026-12-11).
function Get-TcpkNvdFailureText {
    [CmdletBinding()] param($Exception)
    $msg = "$($Exception.Message)".Trim()
    $e = $Exception.InnerException; $last = $null; $depth = 0
    while ($null -ne $e -and $depth -lt 10) { $depth++; $last = $e; $e = $e.InnerException }
    if ($null -ne $last) {
        $im = "$($last.Message)".Trim()
        if ($im -and -not $msg.Contains($im)) { $msg = "$msg ($im)" }
    }
    $msg
}
function Get-TcpkNvdMatches {
    [CmdletBinding()]
    param([object[]]$Components, [int]$TimeoutSec = 25, [string]$ApiKey = $env:NVD_API_KEY)
    $out = New-Object System.Collections.Generic.List[object]
    # NVD refuses TLS 1.0 and 1.1; Windows PowerShell 5.1 may not offer 1.2 (_Osv.ps1).
    Add-TcpkTls12Protocol
    $gap = 6; if ($ApiKey) { $gap = 1 }   # seconds between requests, under NVD's rate limit
    $retryWait = [Math]::Max($script:TcpkNvdRetryWaitSec, $gap)
    $seenReq = 0
    $retryFails = 0   # retried requests in a row that failed again, with no NVD answer between
    $skipped = 0; $downWhy = ''
    foreach ($comp in @($Components)) {
        $ver = "$($comp.Version)"; if ($ver -notmatch '^\d+\.\d+') { continue }
        $cpe = $null
        if ($comp.Cpe) { $cpe = @($comp.Cpe) } else { $cpe = Get-TcpkNvdCpe $comp.Name }
        if (-not $cpe -or @($cpe).Count -lt 2) { continue }
        $vendor = $cpe[0]; $product = $cpe[1]
        $cpeName = "cpe:2.3:a:${vendor}:${product}:${ver}:*:*:*:*:*:*:*"
        # NVD failed at connection level earlier in this run (Get-TcpkCveHostDown, _Osv.ps1).
        # Record the gap for this component instead of waiting out another timeout.
        $down = Get-TcpkCveHostDown -Name 'nvd'
        if ($down) {
            $skipped++; $downWhy = $down
            $why = "not sent after an NVD connection failure or timeout earlier in this run ($down)"
            Add-TcpkNvdSessionQuery -Failed -Reason "$product@${ver}: $why"
            try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "NVD $product@$ver ($cpeName): $why" }
            catch { Write-Warning "Could not record the NVD gap in the scan coverage: $($_.Exception.Message)" }
            continue
        }
        $headers = @{}; if ($ApiKey) { $headers['apiKey'] = $ApiKey }
        $vulns = New-Object System.Collections.Generic.List[object]
        $start = 0; $page = 0; $pageWhy = ''; $firstFailed = $false
        while ($true) {
            if ($seenReq -gt 0) { Start-Sleep -Seconds $gap }   # rate limit
            $seenReq++
            $page++
            $uri = $script:TcpkNvdUri + '?cpeName=' + [uri]::EscapeDataString($cpeName)
            if ($start -gt 0) { $uri += "&startIndex=$start" }
            $resp = $null
            $fail = $null; $retried = $false; $noRetry = ''
            for ($try = 1; $try -le 2; $try++) {
                try {
                    $resp = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec $TimeoutSec -ErrorAction Stop
                    Set-TcpkCveHostAnswered -Name 'nvd'
                    $fail = $null; $retryFails = 0
                    break
                } catch {
                    $fail = $_
                    if ($try -ge 2 -or -not (Test-TcpkNvdRetryable $_)) { break }
                    if ($retryFails -ge $script:TcpkNvdRetryGiveUp) {
                        $noRetry = "not sent again: the last $retryFails retries in this run failed too"
                        break
                    }
                    $retried = $true
                    Write-Verbose "NVD request for $product@$ver failed ($($_.Exception.Message)); sending it once more in $retryWait s."
                    Start-Sleep -Seconds $retryWait
                    $seenReq++
                }
            }
            if ($null -ne $fail) {
                # This used to say it was "keeping the offline catalog result only". There is no
                # offline catalog: TCPK ships no CVE data. A failed NVD query means this native
                # library was NOT checked against any vulnerability source, so saying it fell back
                # to something told the operator the opposite of what happened.
                $pageWhy = Get-TcpkNvdFailureText $fail.Exception
                if ($retried) {
                    $pageWhy += " (failed again when sent once more $retryWait s later)"
                    # An HTTP error on the retry is NVD answering: the network works.
                    if ((Get-TcpkConnectionFailureKind $fail) -eq 'http') { $retryFails = 0 } else { $retryFails++ }
                } elseif ($noRetry) { $pageWhy += " ($noRetry)" }
                # DNS, refused, no route, or a timeout before NVD answered in this run: the rest
                # of this run's NVD queries are not sent. A timeout after NVD answered loses this
                # CPE only (Register-TcpkCveHostFailure in _Osv.ps1).
                $null = Register-TcpkCveHostFailure -Name 'nvd' -Failure $fail -Reason $pageWhy
                if ($page -eq 1) { $firstFailed = $true }
                break
            }
            # HTTP 200 that is not a CVE API answer (a proxy or captive page, which Invoke-RestMethod
            # returns as a string, or JSON with no vulnerabilities field) is a failed page. Read as
            # zero results, it marked the CPE answered with no CVEs and the report read complete.
            $shapeWhy = Get-TcpkNvdAnswerProblem -Response $resp
            if ($shapeWhy) {
                $pageWhy = $shapeWhy
                if ($page -eq 1) { $firstFailed = $true }
                break
            }
            $got = @($resp.vulnerabilities | Where-Object { $null -ne $_ })
            foreach ($v in $got) { $vulns.Add($v) }
            $total = 0
            try { $total = [int]$resp.totalResults } catch { $total = 0 }
            $start += $got.Count
            if ($start -ge $total) { break }
            # Fewer read than NVD said exist, and this page brought nothing: the rest is missing.
            if ($got.Count -le 0) {
                $pageWhy = "NVD returned an empty page at startIndex $start of $total"
                break
            }
            if ($page -ge $script:TcpkNvdMaxPages) {
                $pageWhy = "stopped after $page pages ($start of $total results read)"
                break
            }
            if (Get-TcpkCveHostDown -Name 'nvd') { $pageWhy = "NVD connection failure or timeout before page $($page + 1)"; break }
        }
        if ($firstFailed) {
            $why = $pageWhy
            # Counted in the session so the report cannot say "matched live against NVD".
            Add-TcpkNvdSessionQuery -Failed -Reason "$product@${ver}: $why"
            try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "NVD $product@$ver ($cpeName): $why" }
            catch { Write-Warning "Could not record the NVD gap in the scan coverage: $($_.Exception.Message)" }
            Write-Warning "NVD online query for $product@$ver failed ($why); this component was NOT checked against any CVE source."
            continue
        }
        if ($pageWhy) {
            # Part of the result set arrived. Its matches are kept; the CPE still counts as failed.
            $why = "only $start of the NVD results were read ($pageWhy)"
            Add-TcpkNvdSessionQuery -Failed -Reason "$product@${ver}: $why"
            try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath "NVD $product@$ver ($cpeName): $why" }
            catch { Write-Warning "Could not record the NVD gap in the scan coverage: $($_.Exception.Message)" }
            Write-Warning "NVD online query for $product@${ver}: $why. CVEs on the pages not read are missing."
        } else {
            Add-TcpkNvdSessionQuery
        }
        foreach ($v in $vulns) {
            $id = "$($v.cve.id)"; if (-not $id) { continue }
            $bounded = $false; $fixed = ''
            # Platforms: the OS nodes of an AND configuration that holds the in-range match
            # ('google:android' for a Chrome-on-Android CVE). Reported, not used to drop the match.
            # Empty when any in-range match sits in a configuration without an OS node.
            $plat = New-Object 'System.Collections.Generic.List[string]'
            $unscoped = $false
            foreach ($cfg in @($v.cve.configurations)) {
                $cfgHit = $false
                foreach ($n in @($cfg.nodes)) { foreach ($cm in @($n.cpeMatch)) {
                    if ("$($cm.criteria)" -notmatch ":a:${vendor}:${product}:") { continue }
                    # vulnerable=false: this product is only the platform another one runs on or
                    # with (CVE-2020-7043: openfortivpn AND openssl < 1.0.2). In an AND
                    # configuration the vulnerable entry decides. An entry with no flag counts.
                    if ($cm.vulnerable -eq $false) { continue }
                    if (Test-TcpkNvdInRange -Shipped $ver -CpeMatch $cm) { $bounded = $true; $cfgHit = $true; if ("$($cm.versionEndExcluding)") { $fixed = "$($cm.versionEndExcluding)" } }
                }}
                if (-not $cfgHit) { continue }
                $cfgOs = 0
                if ("$($cfg.operator)" -eq 'AND') {
                    foreach ($n in @($cfg.nodes)) { foreach ($cm in @($n.cpeMatch)) {
                        $pm = [regex]::Match("$($cm.criteria)", '^cpe:2\.3:o:([^:]+):([^:]+):')
                        if ($pm.Success -and -not $cm.vulnerable) {
                            $cfgOs++
                            $pn = "$($pm.Groups[1].Value):$($pm.Groups[2].Value)"
                            if (-not $plat.Contains($pn)) { $plat.Add($pn) }
                        }
                    }}
                }
                if ($cfgOs -eq 0) { $unscoped = $true }
            }
            if ($unscoped) { $plat.Clear() }
            if (-not $bounded) { continue }   # only version-accurate, bounded matches
            $sev = ''
            try { $sev = "$((@($v.cve.metrics.cvssMetricV31)[0]).cvssData.baseSeverity)" } catch { }
            if (-not $sev) { try { $sev = "$((@($v.cve.metrics.cvssMetricV30)[0]).cvssData.baseSeverity)" } catch { } }
            $title = ''
            try { $title = "$((@($v.cve.descriptions | Where-Object { $_.lang -eq 'en' })[0]).value)" } catch { }
            if ($title.Length -gt 160) { $title = $title.Substring(0,160) + '...' }
            $out.Add([pscustomobject]@{
                Cve = $id; Package = $product; ShippedVersion = $ver; FixedVersion = $fixed
                Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = $(if ($sev) { $sev } else { 'UNKNOWN' })
                File = $comp.File; Title = $title; Source = 'NVD'; Platforms = $plat.ToArray()
            })
        }
    }
    if ($skipped -gt 0) {
        Write-Warning "NVD had a connection failure or timeout earlier in this run ($downWhy); $skipped more native component(s) were not sent and were NOT checked against any CVE source."
    }
    return @($out.ToArray())
}
