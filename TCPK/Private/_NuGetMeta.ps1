#requires -Version 5.1
# Outdated NuGet packages: the version the app ships against the latest stable version on
# nuget.org, for the NuGet packages Get-TcpkCveMatches found.
#
# Source: the flat-container version index, one GET per package id:
#   https://api.nuget.org/v3-flatcontainer/<id lower>/index.json   { "versions": [ ... ] }
# Plain JSON, no gzip (measured 2026-12-11). It lists every version the package has:
# prerelease ones (a '-' label) and also versions the owner unlisted, with no flag for them,
# and no dates. So the latest stable version here is the highest version with no prerelease
# label, which can be a version nuget.org no longer shows, and nothing here says how old a
# version is.
#
# Rules (Get-TcpkNuGetOutdatedVerdict). gap = latest stable major - shipped major.
#   security package, not .NET-aligned  gap >= 1
#   security package, .NET-aligned      gap >= 2, or behind the newest stable release of its
#                                       own major
#   any other package                   gap >= 2
#   a shipped prerelease, or a shipped version at or above the latest stable: never
# A security package is one whose id contains Cryptography, Security, Identity, Auth, Ssl, Tls
# or WebView, in any case.
# .NET-aligned is a heuristic for packages whose major version follows the .NET release: the
# id starts with System., Microsoft.AspNetCore., Microsoft.Extensions.,
# Microsoft.EntityFrameworkCore., Microsoft.Bcl. or Microsoft.Win32., and the latest stable
# version has minor 0 (M.0.p). One major behind is normal for these while the older .NET
# release is in use, so the patch level of the shipped major is what is checked:
#   Microsoft.AspNetCore.Authentication.JwtBearer, latest stable 11.0.1: 10.0.3 is reported
#   (10.0.16 is out), a fully patched 10.0.16 is not.
#   System.IdentityModel.Tokens.Jwt, latest stable 8.25.0 (minor 25): not aligned, so 7.7.3 is
#   one major behind and reported.
# Microsoft.Web.WebView2 is 1.0.x for every release (latest stable 1.0.4370.26 on 2026-12-11),
# so no major rule fires for it. Its DLLs are thin wrappers: the engine is the WebView2
# runtime, installed and updated apart from the app. This check does not look at the runtime
# version; Test-TcpkWv2Sideload looks at where the runtime is loaded from and who can write there.
#
# Only the package id goes to api.nuget.org, never the version. An id read from a DLL is its
# assembly name, which can be the vendor's own. The HTTP helper, the id and version rules and
# the 'nuget' host state are those of the deprecation check (_NuGetDeprecation.ps1, _Osv.ps1).

$script:TcpkNuGetFlatBase = 'https://api.nuget.org/v3-flatcontainer/'
$script:TcpkNuGetSecurityWords = @('Cryptography', 'Security', 'Identity', 'Auth', 'Ssl', 'Tls', 'WebView')
$script:TcpkNuGetAlignedPrefixes = @('System.', 'Microsoft.AspNetCore.', 'Microsoft.Extensions.',
                                     'Microsoft.EntityFrameworkCore.', 'Microsoft.Bcl.', 'Microsoft.Win32.')
# Most entries of one version index that are read. Serilog's had 607 on 2026-12-11.
$script:TcpkNuGetIndexMax = 50000
$script:TcpkNuGetOutdatedResult = $null

# ----- versions -----

# A NuGet version as numbers: Text (normalized, ConvertTo-TcpkNuGetVersion), Nums (4 integers,
# a missing fourth part is 0), Major, Prerelease ($true when it has a '-' label). $null when
# $Version is not a NuGet version.
function ConvertTo-TcpkNuGetVersionParts {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Version)
    $norm = ConvertTo-TcpkNuGetVersion -Version $Version
    if (-not $norm) { return $null }
    $core = $norm
    $dash = $norm.IndexOf('-')
    if ($dash -ge 0) { $core = $norm.Substring(0, $dash) }
    $nums = New-Object 'int[]' 4
    $i = 0
    foreach ($p in $core.Split('.')) { $nums[$i] = [int]$p; $i++ }
    return [pscustomobject]@{ Text = $norm; Nums = $nums; Major = $nums[0]; Prerelease = ($dash -ge 0) }
}

# -1, 0 or 1 for two ConvertTo-TcpkNuGetVersionParts results: the four numbers one by one, then
# a release above a prerelease of the same numbers. Two prerelease labels are not ordered (0):
# the rules never compare two prerelease versions.
function Compare-TcpkNuGetVersionParts {
    [CmdletBinding()] param([Parameter(Mandatory)]$A, [Parameter(Mandatory)]$B)
    for ($i = 0; $i -lt 4; $i++) {
        if ($A.Nums[$i] -lt $B.Nums[$i]) { return -1 }
        if ($A.Nums[$i] -gt $B.Nums[$i]) { return 1 }
    }
    if ($A.Prerelease -and -not $B.Prerelease) { return -1 }
    if ($B.Prerelease -and -not $A.Prerelease) { return 1 }
    return 0
}

# ----- one package id -----

# The latest stable version of package $Id on nuget.org, from one GET of its flat-container
# version index. Returns
#   Id, Url, LatestStable ('' when the index has no release version), LatestStableMajor (-1
#   then), LatestPerMajor (hashtable: major [int] -> newest release version of that major),
#   StableCount, VersionCount
# or $null when nuget.org has no such package (HTTP 404). Throws on any other failure, for the
# caller to classify (Register-TcpkCveHostFailure). An id that fails Test-TcpkNuGetId is refused
# with no request. Versions are compared as numbers, part by part, never as strings, and a
# version with a prerelease label is never the latest stable.
function Get-TcpkNuGetLatestVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Id, [int]$TimeoutSec = 8)
    if (-not (Test-TcpkNuGetId -Id $Id)) {
        throw "'$(ConvertTo-TcpkNuGetText -Value $Id -Max 128)' is not a NuGet package id; not looked up"
    }
    $url = "$script:TcpkNuGetFlatBase$($Id.ToLowerInvariant())/index.json"
    $doc = $null
    try {
        $doc = Invoke-TcpkNuGetJson -Uri $url -TimeoutSec $TimeoutSec
    } catch {
        if ((Get-TcpkHttpStatusCode $_) -eq 404) { return $null }
        throw
    }
    $vs = $null
    if ($null -ne $doc -and $null -ne $doc.PSObject.Properties['versions']) { $vs = $doc.versions }
    if ($null -eq $vs -or $vs -isnot [array]) { throw 'api.nuget.org sent a version index with no version list' }
    if ($vs.Count -gt $script:TcpkNuGetIndexMax) { throw "api.nuget.org sent a version index of $($vs.Count) entries; more than $script:TcpkNuGetIndexMax are not read" }

    $latest = $null
    $perMajor = @{}   # major -> parts of its newest release
    $stable = 0
    foreach ($v in $vs) {
        if ($v -isnot [string]) { continue }
        $p = ConvertTo-TcpkNuGetVersionParts -Version $v
        if ($null -eq $p -or $p.Prerelease) { continue }
        $stable++
        if ($null -eq $latest -or (Compare-TcpkNuGetVersionParts -A $p -B $latest) -gt 0) { $latest = $p }
        if (-not $perMajor.ContainsKey($p.Major) -or (Compare-TcpkNuGetVersionParts -A $p -B $perMajor[$p.Major]) -gt 0) { $perMajor[$p.Major] = $p }
    }
    $per = @{}
    foreach ($k in @($perMajor.Keys)) { $per[[int]$k] = $perMajor[$k].Text }
    $lt = ''; $lm = -1
    if ($null -ne $latest) { $lt = $latest.Text; $lm = $latest.Major }
    return [pscustomobject]@{
        Id = $Id; Url = $url; LatestStable = $lt; LatestStableMajor = $lm; LatestPerMajor = $per
        StableCount = $stable; VersionCount = $vs.Count
    }
}

# The security word $Id contains (case-insensitive substring), or '' for none.
function Get-TcpkNuGetSecurityWord {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Id)
    foreach ($w in $script:TcpkNuGetSecurityWords) {
        if ("$Id".IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $w }
    }
    return ''
}

# $true when package $Id looks .NET-aligned (its major follows the .NET release): the id starts
# with one of TcpkNuGetAlignedPrefixes and the latest stable version has minor 0. A heuristic,
# see the top of this file.
function Test-TcpkNuGetDotnetAligned {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Id, [AllowNull()][AllowEmptyString()][string]$LatestStable)
    $l = ConvertTo-TcpkNuGetVersionParts -Version $LatestStable
    if ($null -eq $l -or $l.Prerelease -or $l.Nums[1] -ne 0) { return $false }
    foreach ($p in $script:TcpkNuGetAlignedPrefixes) {
        if ("$Id".StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Whether shipped version $Version of package $Id is reported, judged from $Latest (a
# Get-TcpkNuGetLatestVersion result). $null when it is not. Otherwise
#   Rule           'major' (major versions behind) or 'patch' (behind the newest release of its
#                  own major; .NET-aligned security packages only)
#   Version, Latest, LatestMajor, NewestOfMajor ('' when the index has no release of the
#   shipped major), Gap (latest stable major - shipped major), SecurityWord ('' for none), Aligned
function Get-TcpkNuGetOutdatedVerdict {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Id,
          [Parameter(Mandatory)][AllowEmptyString()][string]$Version,
          [Parameter(Mandatory)]$Latest)
    $s = ConvertTo-TcpkNuGetVersionParts -Version $Version
    if ($null -eq $s -or $s.Prerelease) { return $null }
    $l = ConvertTo-TcpkNuGetVersionParts -Version "$($Latest.LatestStable)"
    if ($null -eq $l -or $l.Prerelease) { return $null }
    if ((Compare-TcpkNuGetVersionParts -A $s -B $l) -ge 0) { return $null }
    $gap = $l.Major - $s.Major
    $word = Get-TcpkNuGetSecurityWord -Id $Id
    $aligned = Test-TcpkNuGetDotnetAligned -Id $Id -LatestStable $l.Text
    $newest = ''
    $per = $Latest.LatestPerMajor
    if ($per -is [hashtable] -and $per.ContainsKey($s.Major)) { $newest = "$($per[$s.Major])" }
    $rule = ''
    if ($word -and -not $aligned) {
        if ($gap -ge 1) { $rule = 'major' }
    } elseif ($word) {
        if ($gap -ge 2) { $rule = 'major' }
        elseif ($newest) {
            $n = ConvertTo-TcpkNuGetVersionParts -Version $newest
            if ($null -ne $n -and (Compare-TcpkNuGetVersionParts -A $s -B $n) -lt 0) { $rule = 'patch' }
        }
    } elseif ($gap -ge 2) {
        $rule = 'major'
    }
    if (-not $rule) { return $null }
    return [pscustomobject]@{
        Rule = $rule; Version = $s.Text; Latest = $l.Text; LatestMajor = $l.Major; NewestOfMajor = $newest
        Gap = $gap; SecurityWord = $word; Aligned = $aligned
    }
}

# ----- the run over all NuGet packages -----

function New-TcpkNuGetOutdatedResultObject {
    [CmdletBinding()] param([string]$Reason = '')
    [pscustomobject]@{
        Ran = $false; Candidates = 0; Checked = 0; Outdated = [object[]]@(); NotFound = 0; Failed = 0; NotSent = 0
        Capped = 0; TimeLimited = 0; Unusable = 0; Prerelease = 0; MaxChecks = 0; TimeBudgetSec = 0; Reason = "$Reason"
    }
}

# Clears the stored result. -Reason says why no check ran (shown by the audit).
function Reset-TcpkNuGetOutdatedResult {
    [CmdletBinding()] param([string]$Reason = '')
    $script:TcpkNuGetOutdatedResult = New-TcpkNuGetOutdatedResultObject -Reason $Reason
}

# The result of the last Invoke-TcpkNuGetOutdatedCheck in this session:
#   Ran         the check ran (Get-TcpkCveMatches had NuGet packages and no -SkipOutdatedCheck)
#   Candidates  distinct package ids that could be looked up
#   Checked     version index requests sent (each counts against MaxChecks)
#   Outdated    { Id; Version; Latest; LatestMajor; NewestOfMajor; Gap; Rule; SecurityWord;
#                 Aligned; Url; File; Inferred; InferredReason }, one per reported package version;
#               Id is spelled as File spells it
#   NotFound    nuget.org has no such package (HTTP 404)
#   Failed      requests that got no usable answer (Reason says why)
#   NotSent     ids not requested because api.nuget.org failed at connection level earlier in
#               this run (in this check or in the deprecation check before it)
#   Capped      ids not requested because MaxChecks was reached
#   TimeLimited ids not requested because the run reached TimeBudgetSec
#   Unusable    components with no NuGet id or version
#   Prerelease  shipped prerelease versions, never compared
#   MaxChecks   the cap used
#   TimeBudgetSec the wall-clock limit used, in seconds
#   Reason      why requests failed or were not sent, or why no check ran
function Get-TcpkNuGetOutdatedResult {
    [CmdletBinding()] param()
    if ($null -eq $script:TcpkNuGetOutdatedResult) { return (New-TcpkNuGetOutdatedResultObject) }
    return $script:TcpkNuGetOutdatedResult
}

# What Invoke-TcpkNuGetOutdatedCheck does with -Components, before any request:
#   Order           the ids to look up, in request order: Id, Manifest, Word, Release (the
#                   release versions shipped: Name, Version, File, Inferred, InferredReason)
#   Unusable        components with no NuGet id or version
#   Prerelease      shipped prerelease versions, never compared
#   PrereleaseOnly  ids shipped only as prerelease versions: no request for them
# -Components and -Inferred are those of Invoke-TcpkNuGetOutdatedCheck. Sends nothing.
function Get-TcpkNuGetOutdatedPlan {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Components,
        [AllowNull()][hashtable]$Inferred
    )
    $byId = [ordered]@{}
    $unusable = 0; $pre = 0; $preOnly = 0
    # Sorted first: Get-TcpkCveMatches builds the list from a hashtable, whose order changes from
    # run to run, and the first component seen for a version gives its File and spelling.
    $sorted = @(@($Components) | Where-Object { $null -ne $_ } |
                Sort-Object -CaseSensitive -Property @{ Expression = { "$($_.File)" } }, @{ Expression = { "$($_.Name)" } }, @{ Expression = { "$($_.Version)" } })
    foreach ($c in $sorted) {
        $name = "$($c.Name)"; $ver = "$($c.Version)"; $file = "$($c.File)"
        $p = ConvertTo-TcpkNuGetVersionParts -Version $ver
        if (-not (Test-TcpkNuGetId -Id $name) -or $null -eq $p) { $unusable++; continue }
        $lid = $name.ToLowerInvariant()
        $isBin = Test-TcpkNuGetBinaryLabel -File $file
        $inf = ''
        if ($isBin -and $null -ne $Inferred -and $Inferred.ContainsKey("$lid|$ver")) { $inf = "$($Inferred["$lid|$ver"])" }
        if (-not $byId.Contains($lid)) {
            $byId[$lid] = [pscustomobject]@{ Id = $name; Manifest = $false; Word = (Get-TcpkNuGetSecurityWord -Id $name); Versions = [ordered]@{} }
        }
        $e = $byId[$lid]
        if (-not $isBin) { $e.Manifest = $true }
        # Name: the id as the cited File spells it, shown in the finding. The request uses the
        # lowercased id, so the spelling does not change what is looked up.
        if (-not $e.Versions.Contains($p.Text)) {
            $e.Versions[$p.Text] = [pscustomobject]@{ Name = $name; Version = $p.Text; File = $file; Manifest = (-not $isBin); InferredReason = $inf; Prerelease = $p.Prerelease }
        } else {
            $v = $e.Versions[$p.Text]
            # A manifest names the package itself: its File is shown, and the version is not a lead.
            if (-not $isBin -and -not $v.Manifest) { $v.Manifest = $true; $v.File = $file; $v.Name = $name }
            if ($inf -and -not $v.InferredReason) { $v.InferredReason = $inf }
        }
    }
    $todo = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in @($byId.Values)) {
        $rel = @($e.Versions.Values | Where-Object { -not $_.Prerelease })
        $pre += @($e.Versions.Values).Count - $rel.Count
        # An id shipped only as prerelease versions can give no finding: no request for it.
        if ($rel.Count -eq 0) { $preOnly++; continue }
        foreach ($v in $rel) {
            $why = ''
            if (-not $v.Manifest) {
                $why = "$($v.InferredReason)"
                if (-not $why) {
                    $why = ("the package id and version were read from $($v.File) (its assembly name and version), and no manifest of the app " +
                            "(deps.json, packages.config or a project file) names the package, so it is not shown that this file came from " +
                            "the nuget.org package $($v.Name) $($v.Version).")
                }
            }
            $v | Add-Member -NotePropertyName Inferred -NotePropertyValue (-not $v.Manifest) -Force
            $v.InferredReason = $why
        }
        $e | Add-Member -NotePropertyName Release -NotePropertyValue $rel -Force
        $todo.Add($e)
    }
    $order = @($todo.ToArray() | Sort-Object -Property @{ Expression = { if ($_.Word) { 0 } else { 2 } } },
                                                        @{ Expression = { if ($_.Manifest) { 0 } else { 1 } } },
                                                        @{ Expression = { $_.Id.ToLowerInvariant() } })
    return [pscustomobject]@{ Order = $order; Unusable = $unusable; Prerelease = $pre; PrereleaseOnly = $preOnly }
}

# Looks up each NuGet package id once on nuget.org and stores the reported package versions
# (Get-TcpkNuGetOutdatedResult). Outputs nothing and never throws for one package.
#   -Components    objects with Name, Version, File (the same bag as the deprecation check)
#   -Inferred      bag key ('<name lower>|<version>') -> reason, for a component read from a DLL
#                  whose package id is not known. It replaces the default lead reason.
#   -MaxChecks     most version index requests sent; the other ids are counted as Capped
#   -TimeBudgetSec wall-clock limit for the whole run; the ids not reached by then are counted
#                  as TimeLimited. 0 (default): 2 s per request to send, at least
#                  60 s. Each request also gets at most the time that is left.
#   -TimeoutSec    per-request deadline (Invoke-TcpkNuGetJson)
# One request per id: every shipped version of that id is judged from the same index. A
# package version that no manifest names (read from a DLL or EXE only) is a lead, as in the
# deprecation check. Order (Get-TcpkNuGetOutdatedPlan): security ids a manifest names, security
# ids read only from a DLL, other ids a manifest names, other DLL-only ids; by id within each.
# Once api.nuget.org fails at connection level ('nuget' host state) the rest are NotSent, with
# no request.
function Invoke-TcpkNuGetOutdatedCheck {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Components,
        [AllowNull()][hashtable]$Inferred,
        [int]$MaxChecks = 30,
        [int]$TimeBudgetSec = 0,
        [int]$TimeoutSec = 8
    )
    if ($MaxChecks -lt 0) { $MaxChecks = 0 }
    $plan = Get-TcpkNuGetOutdatedPlan -Components $Components -Inferred $Inferred
    $order = @($plan.Order)
    if ($TimeBudgetSec -le 0) { $TimeBudgetSec = [Math]::Max(60, 2 * [Math]::Min($MaxChecks, $order.Count)) }
    $unusable = $plan.Unusable; $pre = $plan.Prerelease

    $outdated = New-Object 'System.Collections.Generic.List[object]'
    $checked = 0; $notFound = 0; $failed = 0; $notSent = 0; $capped = 0; $timeLimited = 0
    $reason = ''
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($t in $order) {
            $down = Get-TcpkCveHostDown -Name 'nuget'
            if ($down) {
                $notSent++
                if (-not $reason) { $reason = "api.nuget.org unreachable ($down)" }
                continue
            }
            if ($checked -ge $MaxChecks) { $capped++; continue }
            $left = [int][Math]::Ceiling($TimeBudgetSec - $clock.Elapsed.TotalSeconds)
            if ($left -le 0) { $timeLimited++; continue }
            $to = $TimeoutSec
            if ($to -le 0 -or $to -gt $left) { $to = $left }
            $checked++
            $info = $null
            try {
                $info = Get-TcpkNuGetLatestVersion -Id $t.Id -TimeoutSec $to
                # An index or a 404: either way the host answered.
                Set-TcpkCveHostAnswered -Name 'nuget'
            } catch {
                $why = ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160
                $kind = Register-TcpkCveHostFailure -Name 'nuget' -Failure $_ -Reason $why
                $failed++
                if (-not $reason) { $reason = Get-TcpkNuGetFailureCause -Kind $kind -Failure $_ }
                continue
            }
            if ($null -eq $info) { $notFound++; continue }
            foreach ($v in $t.Release) {
                $j = Get-TcpkNuGetOutdatedVerdict -Id $v.Name -Version $v.Version -Latest $info
                if ($null -eq $j) { continue }
                $outdated.Add([pscustomobject]@{
                    Id = $v.Name; Version = $j.Version; Latest = $j.Latest; LatestMajor = $j.LatestMajor; NewestOfMajor = $j.NewestOfMajor
                    Gap = $j.Gap; Rule = $j.Rule; SecurityWord = $j.SecurityWord; Aligned = [bool]$j.Aligned; Url = "$($info.Url)"
                    File = $v.File; Inferred = [bool]$v.Inferred; InferredReason = "$($v.InferredReason)"
                })
            }
        }
    } finally {
        $res = New-TcpkNuGetOutdatedResultObject -Reason $reason
        $res.Ran = $true
        $res.Candidates = $order.Count
        $res.Checked = $checked
        $res.Outdated = $outdated.ToArray()
        $res.NotFound = $notFound
        $res.Failed = $failed
        $res.NotSent = $notSent
        $res.Capped = $capped
        $res.TimeLimited = $timeLimited
        $res.Unusable = $unusable
        $res.Prerelease = $pre
        $res.MaxChecks = $MaxChecks
        $res.TimeBudgetSec = $TimeBudgetSec
        $script:TcpkNuGetOutdatedResult = $res
    }
}

# ----- reporting -----

# One INFO finding for one entry of Get-TcpkNuGetOutdatedResult's Outdated list.
function New-TcpkNuGetOutdatedFinding {
    [CmdletBinding()] param([Parameter(Mandatory)]$Entry)
    $id = "$($Entry.Id)"; $ver = "$($Entry.Version)"; $latest = "$($Entry.Latest)"
    $gap = [int]$Entry.Gap; $newest = "$($Entry.NewestOfMajor)"; $word = "$($Entry.SecurityWord)"
    $major = $ver.Split('.')[0]
    $majors = 'major versions'
    if ($gap -eq 1) { $majors = 'major version' }
    $newestText = 'none'
    if ($newest) { $newestText = $newest }

    $kind = 'not in the security category'
    if ($word -and $Entry.Aligned) { $kind = "security, .NET-aligned (id contains '$word')" }
    elseif ($word) { $kind = "security (id contains '$word')" }
    $ev = "nuget.org: $id $ver shipped; latest stable $latest; newest $major.x $newestText; $gap major(s) behind; package: $kind; index: $($Entry.Url)"

    $aligned = ('its major version follows the .NET release (a heuristic: the id starts with System., Microsoft.AspNetCore., ' +
                'Microsoft.Extensions., Microsoft.EntityFrameworkCore., Microsoft.Bcl. or Microsoft.Win32., and the latest stable version is M.0.p)')
    if ("$($Entry.Rule)" -eq 'patch') {
        $title = "$id $ver is behind $newest, the newest $major.x release"
        $desc = "$id $ver is behind $newest, the newest $major.x release nuget.org lists for it (latest stable overall: $latest). " +
                "$id is a security package (its id contains '$word') and $aligned, so TCPK reports it when it is behind the newest " +
                'release of its own major, or two major versions or more behind.'
        $fix = "Move to $id $newest, the newest $major.x release, which stays on the same major version: https://www.nuget.org/packages/$id/$newest"
        $cwe = [string[]]@()
    } else {
        $title = "$id $ver is $gap $majors behind $latest on NuGet"
        $desc = "$id $ver is $gap $majors behind $latest, the latest stable version nuget.org lists for it. "
        if ($word -and $Entry.Aligned) {
            $desc += "$id is a security package (its id contains '$word') and $aligned, so TCPK reports it when it is two major versions or more behind, or behind the newest release of its own major."
        } elseif ($word) {
            $desc += "$id is a security package (its id contains '$word'), so TCPK reports it when it is one major version or more behind."
        } else {
            $desc += 'TCPK reports a package outside the security category when it is two major versions or more behind.'
        }
        $fix = "Move to $id $latest, the latest stable version: https://www.nuget.org/packages/$id/$latest. A new major version can have breaking changes; read its release notes."
        $cwe = [string[]]@('CWE-1104')
    }
    $desc += (' This is not a CVE and claims no vulnerability: it says only that newer releases exist. Fixes, security fixes ' +
              'included, ship in newer releases, so a vulnerability found later may stay unfixed in this version. Known ' +
              'vulnerabilities are reported by the CVE lookup. The nuget.org version index has no dates, so this says nothing about ' +
              'the age of a version, and it also lists versions the owner unlisted, so the latest stable version may be one nuget.org no longer shows.')
    $conf = 'Confirmed'
    if ($Entry.Inferred) {
        $conf = 'Inferred'
        $desc += " This is a lead: $($Entry.InferredReason)"
        $fix = "Only if $($Entry.File) comes from the nuget.org package $id $ver (see the description): $fix"
    }
    New-TcpkFinding -Module 'static' -RuleId 'deps.nuget-outdated' -Severity INFO -Confidence $conf `
        -Title $title -File "$($Entry.File)" -Evidence $ev -Cwe $cwe -Description $desc -Fix $fix
}

# The audit's console and log line for a Get-TcpkNuGetOutdatedResult, as @{ Text; Level }, or
# $null when there is nothing to say (no NuGet packages). It names every id not checked and why.
function Format-TcpkNuGetOutdatedSummary {
    [CmdletBinding()] param([AllowNull()]$Result)
    if ($null -eq $Result) { return $null }
    if ($Result.Ran) {
        # Ids are counted, except the outdated figure: one id can ship in several outdated versions.
        # Reason is the first problem of the run. It goes with the failed requests when there are
        # any, else with the ids not sent.
        $t = "NuGet version check: checked $($Result.Checked) of $($Result.Candidates) package id(s): " +
             "$(@($Result.Outdated).Count) outdated package version(s), $($Result.NotFound) not on nuget.org, $($Result.Failed) not answered"
        if ($Result.Failed -gt 0 -and "$($Result.Reason)") { $t += " ($($Result.Reason))" }
        if ($Result.NotSent -gt 0) {
            $t += ", $($Result.NotSent) not checked (api.nuget.org failed earlier in this run"
            if ($Result.Failed -eq 0 -and "$($Result.Reason)") { $t += ": $($Result.Reason)" }
            $t += ')'
        }
        $t += ", $($Result.Capped) not checked (cap $($Result.MaxChecks)"
        if ($Result.Capped -gt 0) { $t += "; raise -MaxOutdatedChecks to $($Result.Candidates) to check them" }
        $t += ')'
        if ($Result.TimeLimited -gt 0) { $t += ", $($Result.TimeLimited) not checked (time limit $($Result.TimeBudgetSec) s)" }
        if ($Result.Prerelease -gt 0) { $t += ", $($Result.Prerelease) prerelease version(s) not compared" }
        if ($Result.Unusable -gt 0) { $t += ", $($Result.Unusable) skipped (no NuGet id or version)" }
        $lvl = 'INFO'
        if ($Result.Failed -gt 0 -or $Result.NotSent -gt 0 -or $Result.Capped -gt 0 -or $Result.TimeLimited -gt 0) { $lvl = 'WARN' }
        return [pscustomobject]@{ Text = $t; Level = $lvl }
    }
    if ("$($Result.Reason)") {
        $lvl = 'WARN'
        if ("$($Result.Reason)" -like '-SkipOutdatedCheck*') { $lvl = 'INFO' }
        return [pscustomobject]@{ Text = "NuGet version check: not checked ($($Result.Reason))"; Level = $lvl }
    }
    return $null
}
