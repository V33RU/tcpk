# .NET runtimes named in runtimeconfig.json, for the CVE lookup (Get-TcpkCveMatches).
#
# A framework-dependent app lists runtimeOptions.framework (or frameworks[]) with the lowest
# version it accepts. The SDK writes <major>.<minor>.0 there unless the project sets another, and
# the host then runs the newest installed patch of that line (rollForward), so that version says
# nothing about the patch level in use. A self-contained app lists runtimeOptions.includedFrameworks
# with the exact version it ships.
#
# OSV files .NET runtime advisories under the runtime packs, <framework>.Runtime.<rid>, not under
# the framework names: on 2026-12-11 Microsoft.NETCore.App 8.0.0 and 10.0.0 returned no record,
# Microsoft.NETCore.App.Runtime.win-x64 10.0.0 returned 25 (AspNetCore and WindowsDesktop alike).

# Runtime identifier of a deps.json runtime target as the pack names use it. The older RID graph
# wrote the Windows version in it (win10-x64, win7-x86); the packs only exist as win-<arch>.
# '' for anything else.
function ConvertTo-TcpkDotnetPackRid {
    [CmdletBinding()] param([string]$Rid)
    $r = "$Rid".Trim().ToLowerInvariant()
    if ($r -match '^win(?:\d+)?-(x64|x86|arm64)$') { return "win-$($matches[1])" }
    if ($r -match '^(?:linux|linux-musl|osx)-(?:x64|arm64|arm)$') { return $r }
    return ''
}

# The .NET runtimes one runtimeconfig.json names. One object per framework:
#   Name        framework as written (Microsoft.NETCore.App, .AspNetCore.App, .WindowsDesktop.App)
#   Pack        <Name>.Runtime.<Rid>, the NuGet id OSV knows
#   Version     as written
#   Shipped     $true for includedFrameworks (self-contained: the app carries this exact runtime)
#   RollForward runtimeOptions.rollForward, or the framework's own; '' when not set
#   Rid, RidFrom  the platform, and where it came from: 'deps.json' (runtime target the SDK wrote),
#                 'apphost' (machine type of <name>.exe) or 'assumed' (win-x64)
# Other framework names are left out. Throws when the file is not JSON.
function Get-TcpkRuntimeConfigFrameworks {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $j = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $o = $j.runtimeOptions
    if (-not $o) { return }
    $base = $Path.Substring(0, $Path.Length - '.runtimeconfig.json'.Length)

    $rid = ''; $ridFrom = ''
    $deps = "$base.deps.json"
    if (Test-Path -LiteralPath $deps -PathType Leaf) {
        try {
            $d = Get-Content -LiteralPath $deps -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            # '.NETCoreApp,Version=v10.0/win-x64'; a portable build has no '/<rid>'.
            if ("$($d.runtimeTarget.name)" -match '/([^/]+)$') {
                $rid = ConvertTo-TcpkDotnetPackRid $matches[1]
                if ($rid) { $ridFrom = 'deps.json' }
            }
        } catch { Write-Verbose "Get-TcpkRuntimeConfigFrameworks: $deps not read ($($_.Exception.Message))" }
    }
    if (-not $rid -and (Test-Path -LiteralPath "$base.exe" -PathType Leaf)) {
        $h = Read-TcpkClrHeader -Path "$base.exe"
        if ($h.Ok -and -not $h.Managed) {
            if ($h.Machine -eq 0x8664) { $rid = 'win-x64' }
            elseif ($h.Machine -eq 0x14C) { $rid = 'win-x86' }
            elseif ($h.Machine -eq 0xAA64) { $rid = 'win-arm64' }
            if ($rid) { $ridFrom = 'apphost' }
        }
    }
    if (-not $rid) { $rid = 'win-x64'; $ridFrom = 'assumed' }

    $rf = "$($o.rollForward)"
    foreach ($set in @(@{ Shipped = $false; Items = @(@($o.framework) + @($o.frameworks)) },
                       @{ Shipped = $true;  Items = @($o.includedFrameworks) })) {
        foreach ($fw in $set.Items) {
            if (-not $fw) { continue }
            $n = "$($fw.name)"; $v = "$($fw.version)"
            if ($n -notmatch '^Microsoft\.(?:NETCore|AspNetCore|WindowsDesktop)\.App$' -or $v -notmatch '^\d+\.\d+\.\d+') {
                Write-Verbose "Get-TcpkRuntimeConfigFrameworks: $Path names '$n' '$v', not a runtime OSV has packs for."
                continue
            }
            $frf = $rf
            if ("$($fw.rollForward)") { $frf = "$($fw.rollForward)" }
            [pscustomobject]@{ Name = $n; Pack = "$n.Runtime.$rid"; Version = $v; Shipped = $set.Shipped
                               RollForward = $frf; Rid = $rid; RidFrom = $ridFrom }
        }
    }
}

# One lead for the runtime a framework-dependent app runs on, from the OSV matches of its pack at
# the declared version. One row per advisory would put every patch-level CVE of the release line
# on every such app; this row carries every id (Aliases), so the KEV pass sees all of them.
# $Framework: an object from Get-TcpkRuntimeConfigFrameworks with File (the label) added.
function New-TcpkDotnetRuntimeLead {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Framework, [Parameter(Mandatory)][object[]]$Hits)
    $sevRank = @{ CRITICAL = 4; HIGH = 3; MEDIUM = 2; LOW = 1 }
    # One issue per CVE; an advisory without one counts under its own id.
    $issues = [ordered]@{}
    foreach ($h in $Hits) {
        $key = "$($h.CveAlias)"
        if (-not $key) { $key = "$($h.Cve)" }
        if (-not $issues.Contains($key)) { $issues[$key] = $h }
    }
    # Shown: the highest band, then one with a CVE id, then the latest fix (the newest advisory).
    $fixKey = { ((("$($_.FixedVersion)" -split '[.\-+]') | Select-Object -First 4 | ForEach-Object { '{0:D9}' -f [int]("0$_" -replace '\D.*$', '') }) -join '.') }
    $top = @($Hits | Sort-Object -Property @{ e = { $sevRank["$($_.Severity)".ToUpperInvariant()] }; Descending = $true },
                                           @{ e = { [bool]"$($_.CveAlias)" }; Descending = $true },
                                           @{ e = $fixKey; Descending = $true }, @{ e = { "$($_.Cve)" }; Descending = $true })[0]
    $ids = @($Hits | ForEach-Object { Get-TcpkCveMatchIds -Match $_ } | Sort-Object -Unique)
    $minFix = ''; $maxFix = ''
    foreach ($h in $Hits) {
        $fx = "$($h.FixedVersion)"
        if (-not $fx) { continue }
        if (-not $maxFix -or (Test-TcpkSemVerLt -A $maxFix -B $fx)) { $maxFix = $fx }
        if (-not $minFix -or (Test-TcpkSemVerLt -A $fx -B $minFix)) { $minFix = $fx }
    }
    $bands = foreach ($b in 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN') {
        $c = @($issues.Values | Where-Object {
            $s = "$($_.Severity)".ToUpperInvariant()
            $s -eq $b -or ($b -eq 'UNKNOWN' -and -not $sevRank.ContainsKey($s))
        }).Count
        if ($c) { "$b $c" }
    }

    $name = "$($Framework.Name)"; $ver = "$($Framework.Version)"; $pack = "$($Framework.Pack)"
    $line = (($ver -split '[.\-+]') | Select-Object -First 2) -join '.'
    $rf = "$($Framework.RollForward)"
    if ($rf -ieq 'Disable') {
        $runs = "rollForward is Disable, so it starts only on exactly $ver and every advisory below applies wherever it runs."
    } elseif ($rf -and $rf -notin 'Minor', 'LatestPatch') {
        $runs = "rollForward is $rf, so it runs on the newest installed $line patch, or on a later minor or major release that these advisories may not cover."
    } else {
        $runs = "It runs on the newest $line patch installed on the machine; $ver is the lowest it accepts, and the SDK writes $line.0 there by default."
    }
    $fixTxt = 'OSV names no fixed version for them.'
    if ($minFix -and $minFix -ne $maxFix) { $fixTxt = "They are fixed in $minFix to $maxFix." }
    elseif ($maxFix) { $fixTxt = "They are fixed in $maxFix." }
    $ridTxt = ''
    if ("$($Framework.RidFrom)" -eq 'assumed') {
        $ridTxt = " The platform is assumed to be $($Framework.Rid): no deps.json runtime target or apphost says which."
    }
    $n = $issues.Count
    $ordered = @($issues.Values | Sort-Object -Property @{ e = { $sevRank["$($_.Severity)".ToUpperInvariant()] }; Descending = $true },
                                                        @{ e = { "$($_.CveAlias)|$($_.Cve)" }; Descending = $true })
    $detail = @(foreach ($h in $ordered) {
        $id = "$($h.CveAlias)"
        if (-not $id) { $id = "$($h.Cve)" }
        $ttl = "$($h.Title)".Trim()
        $note = ''
        if ($ttl -match '(?i)\bQUIC\b') { $note = 'Only where the app uses QUIC or HTTP/3.' }
        elseif ($ttl -match '(?i)\b(?:Linux|macOS|Unix)\b' -and $ttl -notmatch '(?i)\bWindows\b') { $note = 'The title names another platform than Windows.' }
        elseif ($ttl -match '(?i)\bVisual Studio\b' -and $ttl -notmatch '(?i)\.NET\b') { $note = 'The title names only Visual Studio: check whether it applies outside development.' }
        [pscustomobject]@{
            Id = $id; Severity = "$($h.Severity)".ToUpperInvariant(); FixedVersion = "$($h.FixedVersion)"
            Title = $ttl; Note = $note; Reference = "$(@($h.References)[0])"
        }
    })
    [pscustomobject]@{
        Cve = $top.Cve; CveAlias = $top.CveAlias; Aliases = $ids
        Package = $pack; ShippedVersion = $ver; FixedVersion = $maxFix
        Status = 'Vulnerable'; Confidence = 'Inferred'; Severity = "$($top.Severity)".ToUpperInvariant(); Area = 'Dependency (OSV)'
        Cwe = @(); Title = "$name $ver (framework-dependent): $n OSV advisories for the $line runtime"
        Summary = ("$($Framework.File) asks for $name $ver. The app does not ship this runtime. $runs " +
                   "OSV lists $n advisories for $pack $ver ($($bands -join ', ')). $fixTxt " +
                   "Each one applies when the $line runtime installed on the machine is older than its fixed version; " +
                   "TCPK does not read the machine's runtimes, check them with 'dotnet --list-runtimes'.$ridTxt " +
                   "Shown: $($top.Cve): $("$($top.Title)".TrimEnd('.')).")
        Kev = $false; References = @($top.References); Exploit = $null; File = "$($Framework.File)"; Source = 'osv.dev'
        GroupCount = $n
        Advisories = $detail
    }
}
