#requires -Version 5.1
# Helpers for ConvertFrom-TcpkOsvVuln and Get-TcpkCveMatches: per-package fixed version, the
# CVE id of a record, and merging two matches that describe the same issue.
#
# Why per package: one OSV record covers many packages and release lines. GHSA-p3jp-9v83-76w9
# lists Microsoft.DotNet.ILCompiler 8.0.0 -> 8.0.33 first, then the runtime packs for 8.0, 9.0,
# 10.0 and 11.0. GHSA-jr5w-w6x2-84p9 lists electron 45.0.0-beta.6, 44.9.1, 43.8.1, 42.11.16 in
# that order. Taking the first 'fixed' event told a 9.0 runtime to upgrade to 8.0.33 and an
# Electron 44.7.0 app to upgrade to 45.0.0-beta.6. All pure, no network.

# Compare two digit strings of any length (Go pseudo-version timestamps overflow [int]).
function Compare-TcpkDigitString {
    [CmdletBinding()] param([string]$A, [string]$B)
    $x = $A.TrimStart('0'); $y = $B.TrimStart('0')
    if ($x.Length -ne $y.Length) { return [Math]::Sign($x.Length - $y.Length) }
    return [Math]::Sign([string]::CompareOrdinal($x, $y))
}

# Split '45.0.0-beta.6' into Core 45,0,0 and Tail 'beta.6'. A leading 'v' (Go) is dropped,
# '+build' / '+local' metadata is ignored and a PEP 440 epoch ('1!2.0') goes to Epoch.
# $null when the string does not start with a number.
function Split-TcpkOsvVersion {
    [CmdletBinding()] param([string]$Version)
    $v = "$Version".Trim()
    if ($v -match '^[vV]\d') { $v = $v.Substring(1) }
    $plus = $v.IndexOf('+')
    if ($plus -ge 0) { $v = $v.Substring(0, $plus) }
    $epoch = '0'
    $em = [regex]::Match($v, '^(\d+)!(.+)$')
    if ($em.Success) { $epoch = $em.Groups[1].Value; $v = $em.Groups[2].Value }
    $m = [regex]::Match($v, '^(\d+(?:\.\d+)*)(.*)$')
    if (-not $m.Success) { return $null }
    $tail = $m.Groups[2].Value.TrimStart('-', '.', '_')
    # No qualifier is dropped here. Maven's final / ga / release equal the release only in Maven,
    # and Compare-TcpkMavenTail ranks them so. In npm or NuGet '1.0.0-release' is a pre-release.
    [pscustomobject]@{ Epoch = $epoch; Core = @($m.Groups[1].Value -split '\.'); Tail = $tail }
}

# Default tail order (semver style: npm, NuGet, crates.io, Go). Any tail is a pre-release and
# sorts below the release (SemVer 2.0 section 11), whatever its word: 2.0.0-sp.1 < 2.0.0.
# PEP 440 post releases and Maven sp releases are handled by their own comparers. Two
# pre-release tails compare token by token, numbers below words as in semver.
function Compare-TcpkOsvTail {
    [CmdletBinding()] param([string]$A, [string]$B)
    if (-not $A -and -not $B) { return 0 }
    if (-not $A) { return 1 }
    if (-not $B) { return -1 }
    $ta = @([regex]::Matches($A, '\d+|[A-Za-z]+') | ForEach-Object { $_.Value })
    $tb = @([regex]::Matches($B, '\d+|[A-Za-z]+') | ForEach-Object { $_.Value })
    for ($i = 0; $i -lt [Math]::Min($ta.Count, $tb.Count); $i++) {
        $na = $ta[$i] -match '^\d+$'; $nb = $tb[$i] -match '^\d+$'
        if ($na -and $nb) { $c = Compare-TcpkDigitString -A $ta[$i] -B $tb[$i] }
        elseif ($na)      { $c = -1 }
        elseif ($nb)      { $c = 1 }
        else              { $c = [Math]::Sign([string]::Compare($ta[$i], $tb[$i], [StringComparison]::OrdinalIgnoreCase)) }
        if ($c -ne 0) { return $c }
    }
    return [Math]::Sign($ta.Count - $tb.Count)
}

# PEP 440 suffix as a sort key, ordered the way the 'packaging' library orders it:
# 1.0.dev1 < 1.0a1 < 1.0b1 < 1.0rc1 < 1.0 < 1.0.post1 (and 1.0-1 is 1.0.post1).
# Returns four numbers (pre tier, pre number, post, dev), or $null for a tail that is not PEP 440.
function Get-TcpkPep440TailKey {
    [CmdletBinding()] param([string]$Tail)
    $t = "$Tail".ToLowerInvariant()
    $inf = [decimal]::MaxValue
    $num = { param($s) if (-not $s) { return [decimal]0 }; if ($s.Length -gt 27) { throw "number too long: $s" }; [decimal]$s }
    $pre = $null; $post = $null; $dev = $null
    try {
        $m = [regex]::Match($t, '^[-_.]?(alpha|a|beta|b|preview|pre|rc|c)[-_.]?(\d*)')
        if ($m.Success) {
            $tier = 2
            if ($m.Groups[1].Value -in 'alpha', 'a') { $tier = 0 }
            elseif ($m.Groups[1].Value -in 'beta', 'b') { $tier = 1 }
            $pre = @([decimal]$tier, (& $num $m.Groups[2].Value))
            $t = $t.Substring($m.Length)
        }
        $m = [regex]::Match($t, '^(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)|-?(\d+))')
        if ($m.Success) {
            $post = & $num ($m.Groups[1].Value + $m.Groups[2].Value)
            $t = $t.Substring($m.Length)
        }
        $m = [regex]::Match($t, '^[-_.]?dev[-_.]?(\d*)')
        if ($m.Success) {
            $dev = & $num $m.Groups[1].Value
            $t = $t.Substring($m.Length)
        }
    } catch { return $null }
    if ($t) { return $null }
    # A dev release with no pre or post part sorts before every pre-release of that version.
    if ($null -eq $pre) {
        if ($null -eq $post -and $null -ne $dev) { $pre = @([decimal]-1, [decimal]0) }
        else { $pre = @([decimal]3, [decimal]0) }
    }
    if ($null -eq $post) { $post = [decimal]-1 }
    if ($null -eq $dev)  { $dev = $inf }
    , @($pre[0], $pre[1], $post, $dev)
}

# Maven qualifier order (ComparableVersion): alpha < beta < milestone < rc = cr < snapshot <
# release < sp < any other word (compared by name). A number sorts above any word, so
# 1.0.0-1 is after 1.0.0. a1 / b1 / m1 are short for alpha-1 / beta-1 / milestone-1.
$script:TcpkMavenQualifier = @{ alpha = 1; beta = 2; milestone = 3; rc = 4; cr = 4; snapshot = 5
                                '' = 6; ga = 6; final = 6; release = 6; sp = 7 }

function Compare-TcpkMavenTail {
    [CmdletBinding()] param([string]$A, [string]$B)
    $tok = {
        param($s)
        $raw = @([regex]::Matches("$s".ToLowerInvariant(), '\d+|[a-z]+') | ForEach-Object { $_.Value })
        for ($i = 0; $i -lt $raw.Count - 1; $i++) {
            if ($raw[$i + 1] -notmatch '^\d') { continue }
            if ($raw[$i] -eq 'a') { $raw[$i] = 'alpha' } elseif ($raw[$i] -eq 'b') { $raw[$i] = 'beta' } elseif ($raw[$i] -eq 'm') { $raw[$i] = 'milestone' }
        }
        , $raw
    }
    $ta = & $tok $A; $tb = & $tok $B
    for ($i = 0; $i -lt [Math]::Max($ta.Count, $tb.Count); $i++) {
        $x = $null; if ($i -lt $ta.Count) { $x = $ta[$i] }
        $y = $null; if ($i -lt $tb.Count) { $y = $tb[$i] }
        # The shorter tail is padded: with 0 against a number, with the release against a word.
        if ($null -eq $x) { if ($y -match '^\d') { $x = '0' } else { $x = '' } }
        if ($null -eq $y) { if ($x -match '^\d') { $y = '0' } else { $y = '' } }
        $nx = $x -match '^\d'; $ny = $y -match '^\d'
        if ($nx -and $ny) { $c = Compare-TcpkDigitString -A $x -B $y }
        elseif ($nx) { $c = 1 }
        elseif ($ny) { $c = -1 }
        else {
            $rx = 8; if ($script:TcpkMavenQualifier.ContainsKey($x)) { $rx = $script:TcpkMavenQualifier[$x] }
            $ry = 8; if ($script:TcpkMavenQualifier.ContainsKey($y)) { $ry = $script:TcpkMavenQualifier[$y] }
            $c = [Math]::Sign($rx - $ry)
            if ($c -eq 0 -and $rx -eq 8) { $c = [Math]::Sign([string]::CompareOrdinal($x, $y)) }
        }
        if ($c -ne 0) { return $c }
    }
    return 0
}

# -1 / 0 / 1, or $null when either side is not a version this can order (GIT hashes, words).
# $Ecosystem picks the tail rules: PyPI follows PEP 440, Maven its qualifier order, anything
# else (npm, NuGet, crates.io, Go, or none given) the semver-style default.
function Compare-TcpkOsvVersion {
    [CmdletBinding()] param([string]$A, [string]$B, [string]$Ecosystem)
    $pa = Split-TcpkOsvVersion -Version $A
    $pb = Split-TcpkOsvVersion -Version $B
    if (-not $pa -or -not $pb) { return $null }
    $c = Compare-TcpkDigitString -A $pa.Epoch -B $pb.Epoch
    if ($c -ne 0) { return $c }
    $n = [Math]::Max($pa.Core.Count, $pb.Core.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = '0'; if ($i -lt $pa.Core.Count) { $x = $pa.Core[$i] }
        $y = '0'; if ($i -lt $pb.Core.Count) { $y = $pb.Core[$i] }
        $c = Compare-TcpkDigitString -A $x -B $y
        if ($c -ne 0) { return $c }
    }
    if ($Ecosystem -eq 'PyPI') {
        $ka = Get-TcpkPep440TailKey -Tail $pa.Tail
        $kb = Get-TcpkPep440TailKey -Tail $pb.Tail
        if ($null -eq $ka -or $null -eq $kb) { return $null }
        for ($i = 0; $i -lt 4; $i++) {
            if ($ka[$i] -lt $kb[$i]) { return -1 }
            if ($ka[$i] -gt $kb[$i]) { return 1 }
        }
        return 0
    }
    if ($Ecosystem -eq 'Maven') { return (Compare-TcpkMavenTail -A $pa.Tail -B $pb.Tail) }
    return (Compare-TcpkOsvTail -A $pa.Tail -B $pb.Tail)
}

# The version an OSV event names, '' when it names none.
function Get-TcpkOsvEventVersion {
    [CmdletBinding()] param($OsvEvent)
    foreach ($k in 'introduced', 'fixed', 'last_affected', 'limit') { if ("$($OsvEvent.$k)") { return "$($OsvEvent.$k)" } }
    ''
}

# Range events sorted by version. The OSV schema only recommends a sorted array, and its
# evaluation pseudocode sorts before walking. introduced '0' goes first. Ties keep their order.
# If any two events cannot be ordered (a word, a hash) the given order is returned unchanged.
function Get-TcpkOsvSortedEvents {
    [CmdletBinding()] param($Events, [string]$Ecosystem)
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ev in @($Events)) { if ($null -ne $ev -and (Get-TcpkOsvEventVersion -OsvEvent $ev)) { $list.Add($ev) } }
    $key = { param($e) if ("$($e.introduced)" -eq '0') { return $null }; Get-TcpkOsvEventVersion -OsvEvent $e }
    for ($i = 1; $i -lt $list.Count; $i++) {
        $cur = $list[$i]; $kc = & $key $cur
        $j = $i - 1
        while ($j -ge 0) {
            $kp = & $key $list[$j]
            if ($null -eq $kc -and $null -eq $kp) { break }
            if ($null -eq $kc) { $c = -1 }
            elseif ($null -eq $kp) { $c = 1 }
            else {
                $c = Compare-TcpkOsvVersion -A $kc -B $kp -Ecosystem $Ecosystem
                if ($null -eq $c) { return @($Events) }
            }
            if ($c -ge 0) { break }
            $list[$j + 1] = $list[$j]; $j--
        }
        $list[$j + 1] = $cur
    }
    $list.ToArray()   # unrolled; the caller wraps the call in @()
}

# Is $Version inside one OSV range? Returns @{ Fixed = '<version or empty>' } on a hit, $null
# otherwise. Events are sorted first (Get-TcpkOsvSortedEvents), then walked as introduced/end
# pairs. introduced '0' means "from the start". last_affected closes the interval inclusively and
# has no fix. GIT ranges hold commit hashes, not versions, and are skipped.
function Get-TcpkOsvRangeHit {
    [CmdletBinding()] param($Range, [string]$Version, [string]$Ecosystem)
    $type = "$($Range.type)".ToUpperInvariant()
    if ($type -and $type -ne 'SEMVER' -and $type -ne 'ECOSYSTEM') { return $null }
    $intro = $null
    foreach ($ev in @(Get-TcpkOsvSortedEvents -Events $Range.events -Ecosystem $Ecosystem)) {
        if ($null -eq $ev) { continue }
        if ("$($ev.introduced)") { $intro = "$($ev.introduced)"; continue }
        if ($null -eq $intro) { continue }
        $from = $intro; $intro = $null
        $geFrom = $true
        if ($from -ne '0') {
            $c = Compare-TcpkOsvVersion -A $Version -B $from -Ecosystem $Ecosystem
            $geFrom = ($null -ne $c -and $c -ge 0)
        }
        if ("$($ev.fixed)") {
            $c = Compare-TcpkOsvVersion -A $Version -B "$($ev.fixed)" -Ecosystem $Ecosystem
            if ($geFrom -and $null -ne $c -and $c -lt 0) { return @{ Fixed = "$($ev.fixed)" } }
        } elseif ("$($ev.last_affected)") {
            $c = Compare-TcpkOsvVersion -A $Version -B "$($ev.last_affected)" -Ecosystem $Ecosystem
            if ($geFrom -and $null -ne $c -and $c -le 0) { return @{ Fixed = '' } }
        } elseif ("$($ev.limit)") {
            $c = Compare-TcpkOsvVersion -A $Version -B "$($ev.limit)" -Ecosystem $Ecosystem
            if ($geFrom -and $null -ne $c -and $c -lt 0) { return @{ Fixed = '' } }
        }
    }
    # introduced with nothing after it: open-ended, no fix published.
    if ($null -ne $intro) {
        if ($intro -eq '0') { return @{ Fixed = '' } }
        $c = Compare-TcpkOsvVersion -A $Version -B $intro -Ecosystem $Ecosystem
        if ($null -ne $c -and $c -ge 0) { return @{ Fixed = '' } }
    }
    return $null
}

# Package name as OSV compares it. PyPI names are normalised per PEP 503 (Brotli == brotli,
# zope_interface == zope-interface). Every other ecosystem TCPK queries compares case-insensitively.
function ConvertTo-TcpkOsvPackageKey {
    [CmdletBinding()] param([string]$Name, [string]$Ecosystem)
    $n = "$Name".Trim().ToLowerInvariant()
    if ($Ecosystem -eq 'PyPI') { $n = $n -replace '[-_.]+', '-' }
    $n
}

# Does this affected[] entry describe the package TCPK queried? Case-insensitive on purpose:
# GHSA-cvvh-rhrc-wg4q spells it Microsoft.NetCore.App.Runtime.linux-x64, deps.json says NETCore.
function Test-TcpkOsvAffectedPackage {
    [CmdletBinding()] param($Affected, [string]$Package, [string]$Ecosystem)
    $pn = "$($Affected.package.name)"
    if (-not $pn) { return $false }
    $pe = "$($Affected.package.ecosystem)"
    # OSV ecosystems can carry a release suffix ('Debian:12'); compare the base name only.
    if ($Ecosystem -and $pe -and (($pe -split ':')[0] -ne $Ecosystem)) { return $false }
    return ((ConvertTo-TcpkOsvPackageKey -Name $pn -Ecosystem $Ecosystem) -eq (ConvertTo-TcpkOsvPackageKey -Name $Package -Ecosystem $Ecosystem))
}

# Fixed version for $Package at $ShippedVersion: the 'fixed' event of the range that contains the
# shipped version, taken only from affected entries for that package. Entries with no package
# name are used only when no entry names one (hand-built records). Returns '' when the matching
# range has no fix, and $null when no range could be placed. Never borrows another package's fix.
function Select-TcpkOsvFixedVersion {
    [CmdletBinding()] param($Vuln, [string]$Package, [string]$Ecosystem, [string]$ShippedVersion)
    $named = New-Object 'System.Collections.Generic.List[object]'
    $unnamed = New-Object 'System.Collections.Generic.List[object]'
    $anyNamed = $false
    foreach ($aff in @($Vuln.affected)) {
        if ($null -eq $aff) { continue }
        if (-not "$($aff.package.name)") { $unnamed.Add($aff); continue }
        $anyNamed = $true
        if (Test-TcpkOsvAffectedPackage -Affected $aff -Package $Package -Ecosystem $Ecosystem) { $named.Add($aff) }
    }
    $pool = $named
    if (-not $anyNamed) { $pool = $unnamed }
    $openHit = $false
    foreach ($aff in $pool) {
        foreach ($rng in @($aff.ranges)) {
            if ($null -eq $rng) { continue }
            $h = Get-TcpkOsvRangeHit -Range $rng -Version $ShippedVersion -Ecosystem $Ecosystem
            if ($null -eq $h) { continue }
            if ($h.Fixed) { return $h.Fixed }
            $openHit = $true
        }
    }
    if ($openHit) { return '' }
    return $null
}

# The CVE id a record is about: its id, an aliases entry, or a CVE that the summary or details
# open with as the advisory's own name ("Microsoft Security Advisory CVE-X - ...", or the
# "# Microsoft Security Advisory CVE-X" heading of the details). GHSA-p3jp-9v83-76w9 has no
# aliases and names CVE-2026-111497 only that way. Any other CVE in the text is not taken: it is
# often a different issue. BIT-php-2024-8926's summary ends "(CVE-2024-4577 bypass)", a KEV-listed
# CVE that is not its own, and the details of BIT-php-2026-91766 and GHSA-j84w-jfhq-vhvj each cite
# one CVE that is not theirs. A wrong id here would merge two issues and claim the other's KEV.
# 'Microsoft' is required: it is the only self-naming form in the saved records, and a bare
# "Security Advisory: CVE-X bypass ..." can be citing another issue's CVE.
function Get-TcpkOsvCveAlias {
    [CmdletBinding()] param($Vuln)
    $rx = 'CVE-\d{4}-\d{4,}'
    if ("$($Vuln.id)" -match "^(?i)$rx$") { return "$($Vuln.id)".ToUpperInvariant() }
    foreach ($a in @($Vuln.aliases)) { if ("$a" -match "^(?i)$rx$") { return "$a".ToUpperInvariant() } }
    $self = "^(?i)[#\s]*Microsoft\s+Security\s+Advisory:?\s+($rx)\b"
    foreach ($text in @("$($Vuln.summary)", "$($Vuln.details)")) {
        $m = [regex]::Match($text, $self)
        if ($m.Success) { return $m.Groups[1].Value.ToUpperInvariant() }
    }
    return ''
}

# Every id a match is known by, upper-cased: Cve, CveAlias and the OSV aliases. Used for dedup
# (GHSA-6q48-6c7w-9gw2 <-> PYSEC-2026-4320 list each other) and for the KEV check.
function Get-TcpkCveMatchIds {
    [CmdletBinding()] param($Match)
    $ids = New-Object 'System.Collections.Generic.List[string]'
    foreach ($i in @($Match.Cve, $Match.CveAlias) + @($Match.Aliases)) {
        $s = "$i".Trim().ToUpperInvariant()
        if ($s -and -not $ids.Contains($s)) { $ids.Add($s) }
    }
    $ids.ToArray()   # unrolled on purpose; callers wrap the call in @()
}

# The CVE a match is about: CveAlias, or Cve when that is a CVE id (NVD hits and cache entries
# written before CveAlias existed). '' when neither is.
function Get-TcpkCveMatchCve {
    [CmdletBinding()] param($Match)
    $c = "$($Match.CveAlias)".Trim()
    if (-not $c -and "$($Match.Cve)" -match '^(?i)CVE-\d') { $c = "$($Match.Cve)".Trim() }
    $c.ToUpperInvariant()
}

# Two matches for one package and version are one issue when they share an id and do not name
# two different CVEs. A GHSA that lists CVE-A and CVE-B therefore stays apart from a record for
# CVE-B alone, so CVE-B keeps its own row, band and KEV flag.
function Test-TcpkCveMatchSameIssue {
    [CmdletBinding()] param($A, $B)
    $ca = Get-TcpkCveMatchCve -Match $A
    $cb = Get-TcpkCveMatchCve -Match $B
    if ($ca -and $cb -and $ca -ne $cb) { return $false }
    $ia = @(Get-TcpkCveMatchIds -Match $A)
    foreach ($i in @(Get-TcpkCveMatchIds -Match $B)) { if ($ia -contains $i) { return $true } }
    return $false
}

# Strings in first-seen order, duplicates dropped ignoring case. $Max 0 = no cap.
function Join-TcpkUniqueString {
    [CmdletBinding()] param([object[]]$Items, [int]$Max = 0)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($i in @($Items)) {
        if ($Max -gt 0 -and $list.Count -ge $Max) { break }
        $s = "$i".Trim()
        if ($s -and $seen.Add($s)) { $list.Add($s) }
    }
    , $list.ToArray()
}

# Sort key for which of two merged matches supplies the shown id and text. Smaller wins: a CVE id
# over a GHSA over any other id, then the id itself, then the record's own id the same way. Arrival
# order plays no part: OSV detail fetches run in hashtable key order, which PS 7 randomises per run.
function Get-TcpkCveMatchPickKey {
    [CmdletBinding()] param($Match)
    $k = {
        param($s)
        $s = "$s".Trim().ToUpperInvariant()
        $r = '2'
        if ($s -match '^CVE-\d') { $r = '0' } elseif ($s -match '^GHSA-') { $r = '1' }
        "$r$s"
    }
    $own = "$($Match.Cve)"
    $al = @($Match.Aliases)
    if ($al.Count -and "$($al[0])") { $own = "$($al[0])" }
    "$(& $k $Match.Cve)|$(& $k $own)"
}

# Merge two matches for the same issue without losing data: the higher severity band, every id,
# the CVE alias, references, the KEV flag, and the higher fixed version ($Ecosystem orders it).
# Upgrading to the higher fix clears both records; the summary names the lower one. Returns the
# kept object, updated in place.
function Join-TcpkCveMatch {
    [CmdletBinding()] param($A, $B, [string]$Ecosystem)
    $keep = $A; $drop = $B
    if ([string]::CompareOrdinal((Get-TcpkCveMatchPickKey -Match $B), (Get-TcpkCveMatchPickKey -Match $A)) -lt 0) { $keep = $B; $drop = $A }
    # Each record's own advisory id (Aliases[0] is the OSV id), read before Aliases is merged, so
    # the fix-disagreement note can say which advisory lists which fix.
    $ownId = { param($m) $al = @($m.Aliases); if ($al.Count -and "$($al[0])") { "$($al[0])" } else { "$($m.Cve)" } }
    $keepOwn = & $ownId $keep; $dropOwn = & $ownId $drop
    $rank = @{ CRITICAL = 4; HIGH = 3; MEDIUM = 2; LOW = 1 }
    $rk = 0; if ($rank.ContainsKey("$($keep.Severity)".ToUpperInvariant())) { $rk = $rank["$($keep.Severity)".ToUpperInvariant()] }
    $rd = 0; if ($rank.ContainsKey("$($drop.Severity)".ToUpperInvariant())) { $rd = $rank["$($drop.Severity)".ToUpperInvariant()] }
    if ($rd -gt $rk) { $keep | Add-Member -NotePropertyName Severity -NotePropertyValue "$($drop.Severity)".ToUpperInvariant() -Force }
    if (-not "$($keep.CveAlias)" -and "$($drop.CveAlias)") {
        $keep | Add-Member -NotePropertyName CveAlias -NotePropertyValue "$($drop.CveAlias)" -Force
    }
    $ids = Join-TcpkUniqueString -Items (@($keep.Aliases) + @($keep.Cve, $keep.CveAlias) + @($drop.Aliases) + @($drop.Cve, $drop.CveAlias))
    $keep | Add-Member -NotePropertyName Aliases -NotePropertyValue $ids -Force
    $refs = Join-TcpkUniqueString -Items (@($keep.References) + @($drop.References)) -Max 6
    $keep | Add-Member -NotePropertyName References -NotePropertyValue $refs -Force
    $kf = "$($keep.FixedVersion)"; $df = "$($drop.FixedVersion)"
    if (-not $kf -and $df) {
        # The summary carries the "no fixed version" note, so it moves with the fix.
        $keep | Add-Member -NotePropertyName FixedVersion -NotePropertyValue $df -Force
        $keep | Add-Member -NotePropertyName Summary -NotePropertyValue "$($drop.Summary)" -Force
    } elseif ($null -eq $keep.FixedVersion -and $null -ne $drop.FixedVersion -and -not $df) {
        # $null is "could not place the version", '' is "placed, no fix on this line". The other
        # record placed it, so its value and note replace "could not place".
        $keep | Add-Member -NotePropertyName FixedVersion -NotePropertyValue '' -Force
        $keep | Add-Member -NotePropertyName Summary -NotePropertyValue "$($drop.Summary)" -Force
    } elseif ($kf -and $df -and $kf -ne $df) {
        # Take the higher fix and name the lower one: the two records disagree on which release
        # fixes this line, and only the higher one clears both. Two fixes that cannot be ordered:
        # keep this one, name the other.
        $c = Compare-TcpkOsvVersion -A $df -B $kf -Ecosystem $Ecosystem
        $note = " The advisories for this issue disagree on the fix: $keepOwn lists $kf, $dropOwn lists $df."
        if ($null -eq $c) { $note += " The two versions cannot be ordered, so $kf is shown." }
        else {
            if ($c -gt 0) { $keep | Add-Member -NotePropertyName FixedVersion -NotePropertyValue $df -Force }
            $note += ' The higher one is shown, since only it clears both.'
        }
        $keep | Add-Member -NotePropertyName Summary -NotePropertyValue "$($keep.Summary)$note" -Force
    }
    if ($drop.Kev) { $keep | Add-Member -NotePropertyName Kev -NotePropertyValue $true -Force }
    $keep
}
