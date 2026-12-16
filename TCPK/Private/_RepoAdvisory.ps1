# Security advisories published only on a NuGet package's GitHub repository (network).
$script:TcpkGitHubApi = 'https://api.github.com'
$script:TcpkRepoAdvisoryHours = 6
$script:TcpkRepoAdvisoryCacheSchema = 1
$script:TcpkRepoAdvisorySkipId = '^(?i)(?:System|Microsoft|Azure|runtime|runtimepack|NETStandard)(?:\.|\z)'

function Get-TcpkGitHubRepoName {
    [CmdletBinding()] param([AllowNull()][AllowEmptyString()][string]$Url)
    $m = [regex]::Match("$Url".Trim(), '^(?i)(?:(?:git\+)?(?:https?|git|ssh)://(?:[^@/\s]+@)?(?:www\.)?github\.com/|git@github\.com:)([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})(?:[/?#].*)?\z')
    if (-not $m.Success) { return '' }
    $owner = $m.Groups[1].Value
    $repo = $m.Groups[2].Value -replace '(?i)\.git\z', ''
    if (-not $repo -or $repo -eq '.' -or $repo -eq '..') { return '' }
    return "$owner/$repo"
}

function Get-TcpkNuspecRepoName {
    [CmdletBinding()] param([Parameter(Mandatory)][byte[]]$Bytes)
    $set = New-Object System.Xml.XmlReaderSettings
    $set.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $set.XmlResolver = $null
    $ms = New-Object System.IO.MemoryStream (, $Bytes)
    $rd = $null
    try {
        $rd = [System.Xml.XmlReader]::Create($ms, $set)
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($rd)
    } finally {
        if ($null -ne $rd) { $rd.Dispose() }
        $ms.Dispose()
    }
    $base = '/*[local-name()="package"]/*[local-name()="metadata"]/*[local-name()="{0}"]'
    $node = $doc.SelectSingleNode(($base -f 'repository'))
    if ($null -ne $node) {
        $name = Get-TcpkGitHubRepoName -Url $node.GetAttribute('url')
        if ($name) { return $name }
    }
    $node = $doc.SelectSingleNode(($base -f 'projectUrl'))
    if ($null -ne $node) { return (Get-TcpkGitHubRepoName -Url $node.InnerText) }
    return ''
}

function Test-TcpkAdvisoryRange {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Version, [AllowNull()][AllowEmptyString()][string]$Range)
    if (-not "$Range".Trim()) { return $null }
    $one = '(<=|>=|<|>|=)?\s*v?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z][0-9A-Za-z.\-]*)?)'
    $unread = $false
    foreach ($alt in ($Range -split '\|\|')) {
        $bounds = New-Object 'System.Collections.Generic.List[bool]'
        $exact = New-Object 'System.Collections.Generic.List[bool]'
        $ok = $true
        foreach ($part in ($alt -split ',')) {
            $p = $part.Trim()
            if (-not $p) { continue }
            if ($p -notmatch "^(?:$one|(?:(?:<=|>=|<|>)\s*v?\d[0-9A-Za-z.\-]*\s*)+)\z") { $ok = $false; break }
            foreach ($x in [regex]::Matches($p, $one)) {
                $c = Compare-TcpkNvdVersion -A $Version -B $x.Groups[2].Value
                switch ($x.Groups[1].Value) {
                    '<='    { $bounds.Add($c -le 0) }
                    '>='    { $bounds.Add($c -ge 0) }
                    '<'     { $bounds.Add($c -lt 0) }
                    '>'     { $bounds.Add($c -gt 0) }
                    default { $exact.Add($c -eq 0) }
                }
            }
        }
        if (-not $ok -or ($bounds.Count + $exact.Count) -eq 0) { $unread = $true; continue }
        if ($exact.Contains($true)) { return $true }
        if ($bounds.Count -and -not $bounds.Contains($false)) { return $true }
    }
    if ($unread) { return $null }
    return $false
}

function ConvertFrom-TcpkRepoAdvisory {
    [CmdletBinding()]
    param([AllowNull()][object[]]$Advisories, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Version,
          [string]$Repo, [string]$File, [string]$LeadReason)
    $found = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($a in @($Advisories)) {
        if ($null -eq $a) { continue }
        $ghsa = "$($a.ghsa_id)"
        if ($ghsa -notmatch '^(?i)GHSA(?:-[0-9a-z]{4}){3}\z') { continue }
        if ("$($a.state)" -and "$($a.state)" -ne 'published') { continue }
        if ($a.withdrawn_at) { continue }
        $hit = $false; $viaFix = $false; $fixed = ''; $unclear = $false
        foreach ($v in @($a.vulnerabilities)) {
            if ($null -eq $v -or $null -eq $v.package -or "$($v.package.name)".Trim() -ine $Id) { continue }
            if ("$($v.package.ecosystem)" -match '^(?i)(?:npm|pip|maven|rubygems|composer|go|rust|erlang|actions|pub|swift)\z') { continue }
            $fx = ''
            $fm = [regex]::Match("$($v.patched_versions)", '^\s*(?:>=\s*)?v?(\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.\-]+)?)\s*\z')
            if ($fm.Success) { $fx = $fm.Groups[1].Value }
            $in = Test-TcpkAdvisoryRange -Version $Version -Range "$($v.vulnerable_version_range)"
            $guess = $false
            if ($null -eq $in) {
                if (-not $fx) { $unclear = $true; continue }
                $in = (Compare-TcpkNvdVersion -A $Version -B $fx) -lt 0
                $guess = $true
            }
            if (-not $in) { continue }
            if (-not $hit) { $viaFix = $guess; $fixed = $fx }
            elseif ($viaFix -and -not $guess) { $viaFix = $false; $fixed = $fx }
            $hit = $true
        }
        if (-not $hit) { if ($unclear) { $unread.Add($ghsa) }; continue }
        $cve = ''
        if ("$($a.cve_id)" -match '^(?i)CVE-\d{4}-\d{4,}\z') { $cve = "$($a.cve_id)".ToUpperInvariant() }
        $sev = "$($a.severity)".ToUpperInvariant()
        if ($sev -eq 'MODERATE') { $sev = 'MEDIUM' }
        if ($sev -notin 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW') { $sev = 'UNKNOWN' }
        $title = ConvertTo-TcpkNuGetText -Value $a.summary -Max 200
        $fixTxt = 'the advisory names no fixed version'
        if ($fixed) { $fixTxt = "fixed in $fixed" }
        $sum = "The GitHub repository $Repo publishes $ghsa for $Id $Version ($fixTxt): $title"
        $conf = 'Confirmed'
        if ($viaFix) {
            $conf = 'Inferred'
            $sum += ' Version-based lead: the affected range in the advisory could not be read, so the shipped version was compared with the fixed version only.'
        }
        if ($LeadReason) { $conf = 'Inferred'; $sum += " Version-based lead: $LeadReason" }
        $shown = $ghsa; $aliases = @($ghsa)
        if ($cve) { $shown = $cve; $aliases += $cve }
        $cwes = @(foreach ($c in @($a.cwe_ids)) { if ("$c" -match '^CWE-\d+\z') { "$c" } })
        $found.Add([pscustomobject]@{
            Cve = $shown; CveAlias = $cve; Aliases = $aliases
            Package = $Id; ShippedVersion = $Version; FixedVersion = $fixed
            Status = 'Vulnerable'; Confidence = $conf; Severity = $sev; Area = 'Dependency (GitHub repository advisory)'
            Cwe = $cwes; Title = $title; Summary = $sum
            Kev = $false; References = @("https://github.com/$Repo/security/advisories/$ghsa")
            Exploit = $null; File = $File; Source = 'GitHub repository'
        })
    }
    [pscustomobject]@{ Matches = $found.ToArray(); Unread = $unread.ToArray() }
}

function Invoke-TcpkGitHubAdvisoryList {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Repo, [int]$TimeoutSec = 15)
    Add-TcpkTls12Protocol
    $h = @{ 'Accept' = 'application/vnd.github+json'; 'User-Agent' = 'TCPK'; 'X-GitHub-Api-Version' = '2022-11-28' }
    if ($env:GITHUB_TOKEN) { $h['Authorization'] = "Bearer $($env:GITHUB_TOKEN)" }
    $r = Invoke-RestMethod -Uri "$script:TcpkGitHubApi/repos/$Repo/security-advisories?state=published&per_page=100" -Headers $h -TimeoutSec $TimeoutSec -ErrorAction Stop
    $items = @(foreach ($x in $r) { if ($null -ne $x) { $x } })
    foreach ($x in $items) {
        if ($x -is [string] -or $null -eq $x.PSObject.Properties['ghsa_id']) { throw 'the answer is not a GitHub advisory list' }
    }
    [pscustomobject]@{ Items = $items; More = ($items.Count -ge 100) }
}

function Get-TcpkRepoAdvisoryCachePath {
    [CmdletBinding()] param()
    Join-Path (Get-TcpkWorkDir -Kind 'vulndb') 'repo-advisories-cache.json'
}

function Read-TcpkRepoAdvisoryCache {
    [CmdletBinding()] param()
    $c = @{ Repos = @{}; Lists = @{} }
    try {
        $p = Get-TcpkRepoAdvisoryCachePath
        if ([IO.File]::Exists($p)) {
            $j = [IO.File]::ReadAllText($p) | ConvertFrom-Json -ErrorAction Stop
            if ("$($j.schema)" -eq "$script:TcpkRepoAdvisoryCacheSchema") {
                foreach ($x in $j.repos.PSObject.Properties) { $c.Repos[$x.Name] = "$($x.Value)" }
                foreach ($x in $j.lists.PSObject.Properties) { $c.Lists[$x.Name] = $x.Value }
            }
        }
    } catch {
        Write-Verbose "repository advisory cache not read ($($_.Exception.Message)); treated as empty."
        $c = @{ Repos = @{}; Lists = @{} }
    }
    $c
}

function Test-TcpkRepoAdvisoryFresh {
    [CmdletBinding()] param($List)
    if ($null -eq $List) { return $false }
    $when = ConvertTo-TcpkUtcDate $List.fetchedUtc
    if ($null -eq $when) { return $false }
    $age = ([DateTimeOffset]::UtcNow - $when).TotalHours
    return ($age -ge -1 -and $age -lt $script:TcpkRepoAdvisoryHours)
}

function Save-TcpkRepoAdvisoryCache {
    [CmdletBinding()] param([Parameter(Mandatory)]$Cache)
    try {
        $lists = @{}
        foreach ($k in @($Cache.Lists.Keys)) { if (Test-TcpkRepoAdvisoryFresh $Cache.Lists[$k]) { $lists[$k] = $Cache.Lists[$k] } }
        $doc = [ordered]@{ schema = $script:TcpkRepoAdvisoryCacheSchema; repos = $Cache.Repos; lists = $lists }
        Write-TcpkOsvCacheFile -Path (Get-TcpkRepoAdvisoryCachePath) -Text (ConvertTo-Json -InputObject $doc -Depth 12 -Compress)
    } catch { Write-Verbose "repository advisory cache not saved: $($_.Exception.Message)" }
}

function Get-TcpkRepoAdvisoryMatches {
    [CmdletBinding()]
    param([AllowNull()][object[]]$Components, [AllowNull()][hashtable]$Inferred,
          [int]$MaxPackages = 100, [int]$MaxRepos = 40, [switch]$Refresh)
    $todo = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    foreach ($c in @($Components)) {
        if ($null -eq $c) { continue }
        $id = "$($c.Name)"; $ver = ConvertTo-TcpkNuGetVersion -Version "$($c.Version)"
        if (-not $ver -or -not (Test-TcpkNuGetId -Id $id) -or $id -match $script:TcpkRepoAdvisorySkipId) { continue }
        $lid = $id.ToLowerInvariant()
        if ($seen.ContainsKey("$lid|$ver")) { continue }
        $seen["$lid|$ver"] = $true
        $why = ''
        if ($Inferred -and $Inferred.ContainsKey("$lid|$($c.Version)")) { $why = "$($Inferred["$lid|$($c.Version)"])" }
        elseif (Test-TcpkNuGetBinaryLabel -File "$($c.File)") { $why = "the package id was inferred from $($c.File); no manifest of the app names the package." }
        $todo.Add([pscustomobject]@{ Key = "$lid|$ver"; Lid = $lid; Id = $id; Version = $ver; Shipped = "$($c.Version)"; File = "$($c.File)"; Why = $why })
    }
    if (-not $todo.Count) { return }
    $cache = Read-TcpkRepoAdvisoryCache
    $gaps = [ordered]@{}   # reason -> list of what was not checked
    function _gap([string]$why, [string]$what) {
        if (-not $gaps.Contains($why)) { $gaps[$why] = New-Object 'System.Collections.Generic.List[string]' }
        $gaps[$why].Add($what)
    }

    $byRepo = [ordered]@{}
    $asked = 0
    foreach ($t in @($todo.ToArray() | Sort-Object -Property @{ e = { [bool]$_.Why } }, Key)) {
        $repo = ''
        if ($cache.Repos.ContainsKey($t.Key)) { $repo = "$($cache.Repos[$t.Key])" }
        else {
            $what = "$($t.Id) $($t.Version)"
            $down = Get-TcpkCveHostDown -Name 'nuget'
            if ($down) { _gap "api.nuget.org unreachable ($down)" $what; continue }
            if ($asked -ge $MaxPackages) { _gap "the limit of $MaxPackages package lookups was reached" $what; continue }
            $asked++
            try {
                $bytes = Invoke-TcpkNuGetHttpGet -Uri "$($script:TcpkNuGetFlatBase)$($t.Lid)/$($t.Version)/$($t.Lid).nuspec"
                Set-TcpkCveHostAnswered -Name 'nuget'
                $repo = "$(Get-TcpkNuspecRepoName -Bytes $bytes)"
                $cache.Repos[$t.Key] = $repo
            } catch {
                $msg = ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160
                $null = Register-TcpkCveHostFailure -Name 'nuget' -Failure $_ -Reason $msg
                if ((Get-TcpkHttpStatusCode $_) -ne 404) { _gap "the package's repository could not be read ($msg)" $what }
                continue
            }
        }
        $repo = Get-TcpkGitHubRepoName -Url "https://github.com/$repo"
        if (-not $repo) { continue }
        $rk = $repo.ToLowerInvariant()
        if (-not $byRepo.Contains($rk)) { $byRepo[$rk] = [pscustomobject]@{ Repo = $repo; Items = (New-Object 'System.Collections.Generic.List[object]') } }
        $byRepo[$rk].Items.Add($t)
    }

    $fetched = 0; $limited = ''
    foreach ($rk in @($byRepo.Keys)) {
        $repo = $byRepo[$rk].Repo
        $list = $null
        if (-not $Refresh -and (Test-TcpkRepoAdvisoryFresh $cache.Lists[$rk])) { $list = $cache.Lists[$rk] }
        if ($null -eq $list) {
            if ($limited) { _gap $limited $repo; continue }
            $down = Get-TcpkCveHostDown -Name 'github'
            if ($down) { _gap "api.github.com unreachable ($down)" $repo; continue }
            if ($fetched -ge $MaxRepos) { _gap "the limit of $MaxRepos repository lookups was reached" $repo; continue }
            $fetched++
            try {
                $r = Invoke-TcpkGitHubAdvisoryList -Repo $repo
                Set-TcpkCveHostAnswered -Name 'github'
                $keep = @(foreach ($x in @($r.Items)) {
                    [pscustomobject]@{ ghsa_id = $x.ghsa_id; cve_id = $x.cve_id; summary = $x.summary; severity = $x.severity; state = $x.state
                                       withdrawn_at = $x.withdrawn_at; cwe_ids = @($x.cwe_ids); vulnerabilities = @($x.vulnerabilities) }
                })
                $list = [pscustomobject]@{ fetchedUtc = [DateTimeOffset]::UtcNow.ToString('o'); items = $keep; more = [bool]$r.More }
                $cache.Lists[$rk] = $list
            } catch {
                $msg = ConvertTo-TcpkNuGetText -Value $_.Exception.Message -Max 160
                $null = Register-TcpkCveHostFailure -Name 'github' -Failure $_ -Reason $msg
                $code = Get-TcpkHttpStatusCode $_
                if ($code -eq 404) { continue }
                if ($code -eq 403 -or $code -eq 429) {
                    $limited = "api.github.com refused the request (HTTP $code, usually its rate limit; set GITHUB_TOKEN for a higher one)"
                } elseif ($code -eq 401) {
                    $limited = 'api.github.com rejected GITHUB_TOKEN (HTTP 401)'
                }
                if ($limited) { _gap $limited $repo } else { _gap "the advisory list could not be read ($msg)" $repo }
                continue
            }
        }
        if ($list.more) { _gap 'only the first 100 advisories of the repository were read' $repo }
        foreach ($t in $byRepo[$rk].Items) {
            $res = ConvertFrom-TcpkRepoAdvisory -Advisories @($list.items) -Id $t.Id -Version $t.Shipped -Repo $repo -File $t.File -LeadReason $t.Why
            foreach ($u in @($res.Unread)) { _gap 'the affected version range could not be read' "$u ($($t.Id) $($t.Version))" }
            $res.Matches
        }
    }
    Save-TcpkRepoAdvisoryCache -Cache $cache
    foreach ($why in @($gaps.Keys)) {
        $l = $gaps[$why]
        $what = (@($l.ToArray() | Select-Object -First 5) -join ', ')
        if ($l.Count -gt 5) { $what += " and $($l.Count - 5) more" }
        $txt = "GitHub repository advisories not checked for $($l.Count) item(s), ${why}: $what"
        Write-Warning "$txt. Advisories published only there are unknown for them."
        try { Add-TcpkScanSkip -Kind 'CveLookupFailed' -ItemPath $txt }
        catch { Write-Warning "Could not record that gap in the scan coverage: $($_.Exception.Message)" }
    }
}
