#requires -Version 5.1
# Grading for Test-TcpkComHijack and Test-TcpkComOrphanedClsid: who activates a class, who runs its
# server, and what a writable or missing server is worth. Reads no registry and creates no findings.

$script:TcpkComSeverityRank = @{ INFO = 0; LOW = 1; MEDIUM = 2; HIGH = 3 }

# Seconds Test-TcpkComHijack spends on reading the classes, and again on judging them. An ordinary
# target has fewer than 100 classes and needs a few seconds.
$script:TcpkComClassSeconds = 90

# The activations that read a registration in one of -Views. Bitness '' is a library, which runs in
# processes of either bitness.
function Select-TcpkComActivations {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Activations, [AllowEmptyCollection()][string[]]$Views = @())
    foreach ($a in @($Activations | Where-Object { $_ })) {
        if (-not $a.Bitness -or $Views -contains $a.Bitness) { $a }
    }
}

# Who the activating programs run as.
# Returns [pscustomobject]@{ Class; Token; HostToken; Privileged; ReadsPerUser }.
#   Class, Token   strongest loader class, from activations that were seen in code ('activated').
#                  A declared class or a CLSID in a native image is no proof that the call is made.
#   ReadsPerUser   $false when every activating program is a service, a task of another account or
#                  a requireAdministrator program. The first two read their own account's HKCU and
#                  COM ignores per-user classes above medium integrity (documented), so a class in
#                  the standard user's HKCU does not reach any of them.
function Get-TcpkComActivationContext {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Activations, [AllowEmptyString()][AllowNull()][string]$Root)
    $ctx = New-Object 'System.Collections.Generic.List[object]'
    $hostToken = 'services:not-evaluated,tasks:not-evaluated'
    $list = @($Activations | Where-Object { $_ })
    $reads = ($list.Count -eq 0)
    foreach ($a in $list) {
        $own = @()
        foreach ($img in @(@($a.Image, $a.Process) | Select-Object -Unique)) {
            $l = Get-TcpkImporterLoaderContext -ImporterPath $img -Root $Root
            $own += @($l.Contexts)
            $hostToken = "$($l.HostToken)"
        }
        if ($a.Basis -eq 'activated') { foreach ($c in $own) { $ctx.Add($c) } }
        $fixed = @($own | Where-Object { $_.Class -eq 'system' -or $_.Class -eq 'service-account' -or ($_.Kind -eq 'manifest' -and $_.Name -eq 'requireAdministrator') })
        if (-not $fixed.Count) { $reads = $true }
    }
    $s = Get-TcpkLoaderContextSummary -Contexts $ctx.ToArray()
    [pscustomobject]@{ Class = $s.Class; Token = $s.Token; HostToken = $hostToken; Privileged = ($s.Class -ne 'none-found'); ReadsPerUser = $reads }
}

# What control of a server is worth.
#   -Server    a server record of Get-TcpkComClass
#   -Context   Get-TcpkComActivationContext of the programs that activate the class
#   -Identity  Get-TcpkComLaunchIdentity, for LocalServer32
# An in-process server of a machine-wide class runs inside every process that activates it, of any
# user: HIGH. A LocalServer32 program runs as the activating user, MEDIUM, unless RunAs names an
# account. Returns [pscustomobject]@{ Severity; Confidence; Boundary; Loader; LoaderClass; Who;
# Gaps }. Gaps are the facts not established here; any of them makes the result a lead.
function Get-TcpkComServerGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Server, [Parameter(Mandatory)]$Context, [AllowNull()]$Identity)
    $gaps = New-Object 'System.Collections.Generic.List[string]'
    $res = [pscustomobject]@{ Severity = 'HIGH'; Confidence = 'Confirmed'; Boundary = $Context.Privileged; Loader = $Context.Token; LoaderClass = $Context.Class; Who = ''; Gaps = @() }
    if ($Server.SubKey -eq 'LocalServer32') {
        $res.Boundary = ($Identity.Class -eq 'system' -or $Identity.Class -eq 'service-account')
        $res.Loader = $Identity.Token
        $res.LoaderClass = $Identity.Class
        if (-not $res.Boundary) { $res.Severity = 'MEDIUM' }
        $res.Who = switch ($Identity.Kind) {
            'account'          { "COM starts this program as $($Identity.Account), the account in the RunAs value of the AppID." }
            'interactive-user' { 'COM starts this program as the user who is logged on at the console (RunAs is Interactive User), whoever activates the class.' }
            'unread'           { 'COM starts this program. The AppID that decides which account it runs as could not be read.' }
            default            { 'COM starts this program as the user who activates the class, so it is a boundary when another user does.' }
        }
        if ($Identity.Kind -eq 'unread') { $gaps.Add('launch-identity') }
        # Which Program Files directory a 32-bit registration means to the 64-bit COM service was not established.
        if (@($Server.Views).Count -eq 1 -and $Server.Views[0] -eq '32' -and $Server.Raw -match '(?i)%(Common)?ProgramFiles%') { $gaps.Add('program-files-of-32-bit-registration') }
    } else {
        $res.Who = 'COM loads this file into the process that activates the class. The class is registered for the whole machine, so that is any program of any user.'
        if ($Context.Privileged) { $res.Who = "$($res.Who) A program of the target that activates it runs with more rights than a standard user: $($Context.Token)." }
    }
    if ($Server.StrongNamed) {
        # Documented: outside the application directory the runtime checks the signature of a
        # strong-named assembly, so another file needs the vendor's key.
        $res.Severity = 'MEDIUM'
        $gaps.Add('strong-name-check')
        $res.Who = "$($res.Who) The registration asks for a strong-named assembly. The runtime refuses a file without that signature unless the check is off for the process, which was not measured."
    }
    if ($Server.Target.ExpansionUnverified) { $gaps.Add('variable-in-REG_SZ') }
    if ($gaps.Count) {
        $res.Confidence = 'Inferred'
        $res.Boundary = $false
    }
    $res.Gaps = $gaps.ToArray()
    return $res
}

# One record per object from the hits of several classes: a type library server registers dozens of
# classes for one DLL. A hit is an object with Rule, Object, Severity, Confidence, Boundary, Clsid.
# Returns the strongest hit of each rule, object and confidence with Clsids (string[]) and Subject
# added. An Inferred hit beside a Confirmed one for the same object is kept only when it is more
# severe, under a Subject of its own: with the same one the report would keep only one of the two.
function Merge-TcpkComHits {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Hits)
    $rank = $script:TcpkComSeverityRank
    $best = [ordered]@{}
    foreach ($h in @($Hits | Where-Object { $_ })) {
        $k = "$($h.Rule)|$($h.Object)|$($h.Confidence)".ToLowerInvariant()
        $score = 2 * $rank[$h.Severity] + [int][bool]$h.Boundary
        if (-not $best.Contains($k)) { $best[$k] = [pscustomobject]@{ Hit = $h; Score = $score; Ids = (New-Object 'System.Collections.Generic.List[string]') } }
        elseif ($score -gt $best[$k].Score) { $best[$k].Hit = $h; $best[$k].Score = $score }
        if (-not $best[$k].Ids.Contains($h.Clsid)) { $best[$k].Ids.Add($h.Clsid) }
    }
    foreach ($b in @($best.Values)) {
        $h = $b.Hit
        $subject = $h.Object
        if ($h.Confidence -ne 'Confirmed') {
            $sure = $best["$($h.Rule)|$($h.Object)|Confirmed".ToLowerInvariant()]
            if ($sure) {
                if ($rank[$sure.Hit.Severity] -ge $rank[$h.Severity]) { continue }
                $subject = "$subject|unverified"
            }
        }
        $h | Add-Member -NotePropertyMembers @{ Clsids = $b.Ids.ToArray(); Subject = $subject } -Force
        $h
    }
}
