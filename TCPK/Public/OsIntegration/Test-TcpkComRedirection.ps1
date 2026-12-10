function Test-TcpkComRedirection {
<#
.SYNOPSIS
    COM classes and ProgIDs of the target that lead to another class: TreatAs and CurVer
    redirections to a server a standard user can replace, or to a class nobody registers.

.DESCRIPTION
    Test-TcpkComHijack judges the server file a class names itself. Two registry entries make COM
    load a different one, and this check follows them:

      TreatAs   CLSID\{x}\TreatAs names the class COM activates instead of {x} (documented for
                CoTreatAsClass). Read for every class whose server file is below -Path.
                AutoTreatAs is not followed by activation: CoTreatAsClass copies it into TreatAs.
                It is only counted.
      ProgID    code asks for a class by name and COM looks the name up. Read for every literal
                ProgID the target's code activates: Type.GetTypeFromProgID and VB CreateObject in
                .NET code, CreateObject and ActiveXObject in shipped .vbs, .wsf and .hta files.

    The class at the end is read from HKLM in the registry view of the process that asks. Its
    server file is then judged by SID and access mask: can a standard user overwrite it, replace
    it through its directory, or create it when it is missing.

    Rules:
      comhijack.treatas-server-plantable  MEDIUM  TreatAs leads to a file a standard user controls
      comhijack.progid-server-plantable   MEDIUM  the same for an activated ProgID
                                                  Both are HIGH with boundary=true when the file
                                                  runs as SYSTEM, a service account or elevated:
                                                  from the AppID for an out-of-process server
                                                  (not for RunAs SYSTEM, which COM does not start),
                                                  from services, tasks and manifests for the
                                                  program that activates the ProgID.
      comhijack.treatas-orphaned          LOW     TreatAs names a class HKLM does not have
      comhijack.progid-orphaned           LOW     the ProgID leads to a class HKLM does not have
                                                  A user can register the class for himself. That
                                                  reaches his own processes only.
      comhijack.treatas-per-user          LOW     the scanning user has a TreatAs of his own for a
                                                  class of the target
      comhijack.redirect-census           INFO    redirections examined and not reported
      comhijack.redirect-unread           INFO    keys and ACLs that were not read (Skipped)

    Confirmed means every registry step and the grant were read. A finding is a lead (Inferred)
    when it goes through CurVer, through a second TreatAs or a .NET CodeBase, when the AppID sets
    RunAs to SYSTEM, when the ProgID comes from a script, when .NET code looks the ProgID up in a
    method that does not create the object, or when the bitness of the activating process is not
    known and only one registry view is affected.

    NOT REPORTED
      * A ProgID or class that could be shadowed in HKCU. That is true of every one of them.
      * A ProgID HKLM does not have at all: a product that is not installed on this host.
      * An emulating class that is the target's own. Its server is judged by Test-TcpkComHijack.

.PARAMETER Path
    Install directory of the target, or a file in it.

.EXAMPLE
    Test-TcpkComRedirection -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkComRedirection')) { return }

    $root = Get-TcpkLoadPointRoot -Path $Path
    $target = Get-TcpkComTargetClasses -Root $root
    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in @($target.Unread)) { $unread.Add($u) }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $census = [ordered]@{}
    $sample = New-Object 'System.Collections.Generic.List[string]'
    function _Census([string]$reason, [string]$detail) {
        if (-not $seen.Add("census|$reason|$detail")) { return }
        if (-not $census.Contains($reason)) { $census[$reason] = 0 }
        $census[$reason] = [int]$census[$reason] + 1
        if ($sample.Count -lt 8) { $sample.Add("$reason -> $detail") }
    }

    # The class COM ends up with after one more TreatAs hop. Whether activation follows a chain is
    # not documented, so Hops > 0 makes a lead. Clsid is the class that was looked for last, also
    # when it is absent.
    function _Follow([string]$clsid, [string]$view) {
        $r = Read-TcpkComClassAnyView -Clsid $clsid -View $view -RootNames $target.RootNames
        foreach ($u in @($r.Unread)) { $unread.Add($u) }
        $hops = 0
        $last = $clsid
        if ($r.State -eq 'present' -and $r.Class.TreatAs -match $script:TcpkComGuidRx -and $r.Class.TreatAs -ine $clsid) {
            $n = Read-TcpkComClassAnyView -Clsid $r.Class.TreatAs -View $view -RootNames $target.RootNames
            foreach ($u in @($n.Unread)) { $unread.Add($u) }
            $last = $r.Class.TreatAs
            $r = $n
            $hops = 1
        }
        [pscustomobject]@{ State = $r.State; Class = $r.Class; Hops = $hops; Clsid = $last }
    }

    # What a standard user can do to the servers of the class a redirection leads to. Writes
    # { Server; Grants; Loader; Verified }, one per file a standard user controls.
    function _Judge($follow, [string]$from) {
        $c = $follow.Class
        if ($c.InTree) { _Census 'leads to a class of the target, judged by Test-TcpkComHijack' "$from -> $($c.Clsid)"; return }
        $id = $null
        foreach ($s in @($c.Servers)) {
            $g = Get-TcpkLoadTargetGrants -Target $s.Target
            if ($g.State -eq 'network') { _Census 'server file on a network path, not opened' "$from -> $(ConvertTo-TcpkEvidenceText $s.Raw 160)"; continue }
            if ($g.State -eq 'unresolved') { _Census 'server value names no file that can be resolved' "$from -> $(ConvertTo-TcpkEvidenceText $s.Raw 160)"; continue }
            # A bare name that System32 does not hold is searched for further, in directories that
            # depend on the process.
            if ($g.State -eq 'absent' -and $s.Target.IsBare) { _Census 'server is a bare name that is not in System32' "$from -> $(ConvertTo-TcpkEvidenceText $s.Raw 160)"; continue }
            if (-not $g.How) {
                if (-not $g.AclOk -and $g.State -ne 'not-a-file') { $unread.Add("ACL of $($s.Target.Path)") }
                continue
            }
            if (-not $id) {
                $id = Get-TcpkComAppIdentity -AppId $c.AppId -View $c.View
                foreach ($u in @($id.Unread)) { $unread.Add($u) }
            }
            $l = Get-TcpkComServerLoader -Class $c -Server $s -Identity $id
            if (-not $l.Used) { _Census 'LocalServer32 that COM never starts, the AppID names a service' "$from -> $($s.Target.Path)"; continue }
            $ok = ($s.Verified -and $follow.Hops -eq 0)
            # Documented for RunAs: COM does not start a server as SYSTEM, it only connects to one that
            # runs already. Nothing here says that the file is ever started as SYSTEM.
            if ($l.OutOfProcess -and $id.Kind -eq 'runas' -and $id.Class -eq 'system') {
                $ok = $false
                $l.Class = 'none-found'
                $l.Token = 'none-found'
                $l.Text = 'The AppID sets RunAs to SYSTEM. COM does not start a server under that account, it only connects to one that runs already, and what starts this file was not established.'
            }
            [pscustomobject]@{ Server = $s; Grants = $g; Loader = $l; Verified = $ok }
        }
    }

    # One finding for a file a standard user controls at the end of a redirection.
    function _EmitPlant([hashtable]$f, $hit) {
        $s = $hit.Server
        $g = $hit.Grants
        $sev = 'MEDIUM'
        $tail = "loader=$($hit.Loader.Token); loader-class=$($hit.Loader.Class)"
        if ($hit.Loader.Class -ne 'none-found') { $sev = 'HIGH'; $tail = "$tail; boundary=true" }
        $plant = ''
        if ($g.Item -eq 'dir') { $plant = "plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object); " }
        $state = 'a standard user can replace'
        if ($g.How -eq 'create') { $state = 'is missing and a standard user can create' }
        New-TcpkFinding -Module 'os' -RuleId $f.Rule -Severity $sev -Confidence $f.Confidence `
            -Title "$($f.What) leads to a server file that ${state}: $($s.Target.Path)" `
            -File "$($s.Target.Path)" `
            -Evidence "$($f.Evidence); server-key=$($s.Key); server=$(ConvertTo-TcpkEvidenceText $s.Raw); resolved=$(ConvertTo-TcpkEvidenceText $s.Target.Path); target-state=$($g.State); how=$($g.How); item=$($g.Item); ${plant}grants=$(ConvertTo-TcpkEvidenceText (@($g.Grants | Select-Object -First 4) -join ' , ')); $tail" `
            -Cwe @('CWE-427', 'CWE-732') -AttributionBasis $f.Basis -Subject "$($s.Target.Path)" `
            -Description "$($f.Description) $(Format-TcpkLoadTargetHow $g) $($hit.Loader.Text) The file does not belong to the target, but the target's registration or code is what loads it, for every user of this machine. The registry values and the permissions were read on this host; nothing was activated." `
            -Fix 'Have the target name the class it needs directly and ship its server in a directory only administrators can write. Remove the redirection if the component it names is not required. Restrict the file and its directory to administrators.'
    }

    # ---- TreatAs on the target's own classes ---------------------------------------
    foreach ($c in @($target.Classes)) {
        $viewText = ''
        if ($c.View -eq '32') { $viewText = ' (32-bit view)' }
        if ($c.AutoTreatAs) { _Census 'AutoTreatAs, which activation does not read' "$($c.Clsid) -> $(ConvertTo-TcpkEvidenceText $c.AutoTreatAs 60)" }

        # HKCU\Software\Classes is merged over HKLM for processes of that user (documented).
        # Whether an elevated process honours it is not established, so it stays at LOW.
        $own = Get-TcpkRegValueRaw -Key "HKCU\Software\Classes\CLSID\$($c.Clsid)\TreatAs" -Name '' -View $c.View
        $to = "$($own.Value)".Trim()
        if (-not $own.Ok) { $unread.Add("$($own.Key) ($($own.Error))") }
        elseif ($to -match $script:TcpkComGuidRx -and $to -ine $c.TreatAs -and $to -ine $c.Clsid -and $seen.Add("user|$($c.Clsid)|$to")) {
            New-TcpkFinding -Module 'os' -RuleId 'comhijack.treatas-per-user' -Severity 'LOW' -Confidence 'Confirmed' `
                -Title "The scanning user redirects COM class $($c.Clsid) of the target to $to" `
                -File $own.Key `
                -Evidence "clsid=$($c.Clsid); view=$($c.View); treatas=$to; machine-treatas=$(if ($c.TreatAs) { $c.TreatAs } else { 'none' }); hive-user=$(Get-TcpkCurrentUserSid); loader-class=none-found" `
                -Cwe @('CWE-427') -AttributionBasis 'established-footprint' -Subject $own.Key `
                -Description "HKCU of the user who ran this scan holds a TreatAs entry for a class the target registers for the whole machine. Processes of that user get the class it names instead of the target's server. Only this user is affected, and the user can write the key anyway, so no boundary is crossed. An entry the user did not set is a sign of persistence. Hives of other users were not read." `
                -Fix 'Delete the HKCU TreatAs key unless the redirection is intended.'
        }

        if (-not $c.TreatAs -or $c.TreatAs -ieq $c.Clsid) { continue }
        if ($c.TreatAs -notmatch $script:TcpkComGuidRx) { _Census 'TreatAs value is not a CLSID' "$($c.Clsid) -> $(ConvertTo-TcpkEvidenceText $c.TreatAs 60)"; continue }
        $to = _Follow $c.TreatAs $c.View
        $fact = "clsid=$($c.Clsid); view=$($c.View); treatas=$($c.TreatAs)"
        if ($to.State -eq 'other-view') { _Census 'class is registered for the other bitness only' "$($c.Clsid) -> $($c.TreatAs)" }
        elseif ($to.State -eq 'absent' -and $seen.Add("orphan|$($c.Clsid)|$($c.TreatAs)")) {
            $conf = 'Confirmed'
            $then = ''
            if ($to.Hops) { $conf = 'Inferred'; $then = " $($c.TreatAs) is registered, but has a TreatAs entry of its own that names the missing class. Whether COM follows a second entry is not documented." }
            New-TcpkFinding -Module 'os' -RuleId 'comhijack.treatas-orphaned' -Severity 'LOW' -Confidence $conf `
                -Title "COM class $($c.Clsid) of the target is redirected to a class that is not registered: $($to.Clsid)" `
                -File "$($c.Key)\TreatAs" `
                -Evidence "$fact; missing=$($to.Clsid) is absent from HKLM in both views; hops=$($to.Hops); loader-class=none-found" `
                -Cwe @('CWE-427', 'CWE-1188') -AttributionBasis 'established-footprint' -Subject "$($c.Key)\TreatAs" `
                -Description "COM activates the class TreatAs names instead of this one, and HKLM does not have $($to.Clsid), so activation fails or falls back.$then A user can register the missing class in HKCU and have it loaded by every program he runs that asks for the class of the target. That reaches his own processes only, which is why this is LOW." `
                -Fix "Delete the TreatAs key if the class it names is no longer shipped. Otherwise repair that class's registration."
        } elseif ($to.State -eq 'present') {
            foreach ($hit in @(_Judge $to $c.Clsid)) {
                if (-not $seen.Add("treatas|$($c.Clsid)|$($hit.Server.Target.Path)")) { continue }
                $conf = 'Confirmed'
                if (-not $hit.Verified) { $conf = 'Inferred' }
                _EmitPlant @{
                    Rule = 'comhijack.treatas-server-plantable'; Confidence = $conf; Basis = 'established-footprint'
                    What = "TreatAs of COM class $($c.Clsid)$viewText"
                    Evidence = "$fact; emulating-class=$($to.Class.Clsid); hops=$($to.Hops)"
                    Description = "The target registers class $($c.Clsid), and the TreatAs entry of that class makes COM load the server of $($to.Class.Clsid) in its place."
                } $hit
            }
        }
    }

    # ---- ProgIDs the target's code activates ----------------------------------------
    $acts = @(Get-TcpkProgIdActivations -Path $Path)
    if (Test-TcpkCheckBudgetExpired) { $unread.Add('the remaining program and script files of the target and the ProgIDs in them (time budget of the check used up)') }
    foreach ($a in $acts) {
        if (Test-TcpkCheckBudgetExpired) { $unread.Add('the remaining ProgIDs (time budget of the check used up)'); break }
        # A lookup is all that was seen when the method does not create the object.
        $does = 'activates'
        $done = 'activated'
        if ($a.Source -eq 'il-lookup') { $does = 'looks up'; $done = 'looked up' }
        $views = @(Get-TcpkComViews)
        if ($views.Count -gt 1 -and $a.Bitness -ne 'any') { $views = @($a.Bitness) }

        $hits = @{}
        foreach ($v in $views) {
            $pr = Resolve-TcpkProgId -ProgId $a.ProgId -View $v
            $fact = "progid=$($a.ProgId); activated-in=$(ConvertTo-TcpkEvidenceText $a.Site 160); source=$($a.Source); view=$v; via=$($pr.Via)"
            if ($pr.CurVer) { $fact = "$fact; curver=$(ConvertTo-TcpkEvidenceText $pr.CurVer 60)" }
            $conf = 'Confirmed'
            if ($a.Source -ne 'il' -or $pr.Via -ne 'clsid') { $conf = 'Inferred' }
            $missing = ''
            $to = $null
            switch ($pr.State) {
                'unread'         { $unread.Add($pr.Error) }
                'not-registered' { _Census 'ProgID is not registered on this host' "$($a.ProgId)" }
                'no-class'       { _Census 'ProgID key leads to no class' "$($a.ProgId)" }
                'curver-broken'  { $missing = "CurVer names $($pr.CurVer), which HKLM does not resolve" }
                'resolved'       {
                    $to = _Follow $pr.Clsid $v
                    if ($to.State -eq 'other-view') { _Census 'class is registered for the other bitness only' "$($a.ProgId) -> $($pr.Clsid)" }
                    if ($to.State -eq 'absent') {
                        $missing = "its class $($pr.Clsid) is absent from HKLM in both views"
                        if ($to.Hops) { $missing = "the class $($to.Clsid), which TreatAs of its class $($pr.Clsid) names, is absent from HKLM in both views" }
                    }
                    if ($to.Hops) { $conf = 'Inferred' }
                }
            }
            if ($missing -and $seen.Add("orphan|$($a.ProgId)")) {
                New-TcpkFinding -Module 'os' -RuleId 'comhijack.progid-orphaned' -Severity 'LOW' -Confidence $conf `
                    -Title "The target $does ProgID $($a.ProgId), which leads to a class that is not registered" `
                    -File $a.File `
                    -Evidence "$fact; key=$($pr.Key); missing=$missing; loader-class=none-found" `
                    -Cwe @('CWE-427', 'CWE-1188') -AttributionBasis 'established-code' -Subject $pr.Key `
                    -Description "HKLM has the ProgID, but $missing. The activation fails today. A user can register the missing part in HKCU and have his own server loaded by this program. That reaches programs he runs himself only, which is why this is LOW. A component that was removed and left its ProgID behind is the usual cause, so check whether it is present where the product is normally installed." `
                    -Fix 'Remove the activation if the component is no longer used. Otherwise have the installer check that the class is registered in HKLM.'
            }
            if (-not $to -or $to.State -ne 'present') { continue }
            foreach ($hit in @(_Judge $to $a.ProgId)) {
                $k = "$($hit.Server.Target.Path)".ToLowerInvariant()
                # Per file: one that is a lead does not make a lead of the next.
                $fileConf = $conf
                if (-not $hit.Verified) { $fileConf = 'Inferred' }
                if ($hits.ContainsKey($k)) {
                    $hits[$k].Views++
                    if ($fileConf -eq 'Inferred') { $hits[$k].Confidence = 'Inferred' }
                    continue
                }
                $hits[$k] = @{ Views = 1; Hit = $hit; Fact = $fact; Confidence = $fileConf; Clsid = $to.Class.Clsid }
            }
        }

        foreach ($k in @($hits.Keys)) {
            $h = $hits[$k]
            if (-not $seen.Add("progid|$($a.ProgId)|$k|$($a.File)")) { continue }
            $conf = $h.Confidence
            # A process of the other bitness does not get this file.
            if ($h.Views -lt $views.Count) { $conf = 'Inferred' }
            # An in-process server runs in the program that asks for it.
            if (-not $h.Hit.Loader.OutOfProcess) {
                $ctx = Get-TcpkImporterLoaderContext -ImporterPath $a.File -Root $root
                $h.Hit.Loader.Class = "$($ctx.Class)"
                $h.Hit.Loader.Token = "$($ctx.Token)"
                $h.Hit.Loader.Text = (Format-TcpkLoaderText -Loader $ctx)
            }
            _EmitPlant @{
                Rule = 'comhijack.progid-server-plantable'; Confidence = $conf; Basis = 'established-code'
                What = "ProgID $($a.ProgId), $done by $(Get-TcpkWinPathLeaf $a.File),"
                Evidence = "$($h.Fact); clsid=$($h.Clsid)"
                Description = "Code of the target ($(ConvertTo-TcpkEvidenceText $a.Site 160)) $does the ProgID $($a.ProgId), which HKLM resolves to class $($h.Clsid)."
            } $h.Hit
        }
    }

    if ($census.Count) {
        $total = 0
        foreach ($k in $census.Keys) { $total += [int]$census[$k] }
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.redirect-census' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "COM redirections examined and not reported: $total" -File $Path `
            -Evidence "$(@($census.Keys | ForEach-Object { "$_ : $($census[$_])" }) -join '; ') | sample: $($sample -join ' | ')" `
            -Description 'TreatAs entries and ProgIDs of the target that were looked at and left out of the findings, counted by reason.' `
            -Fix 'No action. Use the list to follow an entry by hand.'
    }
    if ($unread.Count) {
        $list = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.redirect-unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "COM redirection check: $($list.Count) item(s) could not be read" -File $Path `
            -Evidence (ConvertTo-TcpkEvidenceText (@($list | Select-Object -First 12) -join ' , ') 1500) `
            -Description 'These registry keys or permissions were not read, so redirections behind them are unknown. They are not clean results.' `
            -Fix 'Run the check again from an elevated session, or look at the listed items by hand.'
    }
}
