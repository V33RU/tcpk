function Test-TcpkComPrivilegeEscalation {
<#
.SYNOPSIS
    C34. COM servers of the target that run out of process: the account they run under, who
    may launch and call them, and classes that can be started elevated.

.DESCRIPTION
    An out-of-process COM server can run under another account than its caller. The AppID
    decides which, and its two security descriptors decide who gets in.

    Classes are read from HKLM\SOFTWARE\Classes\CLSID in the 64-bit and the 32-bit registry
    view. HKCR is not used: it lays the registrations of the user who scans over the machine's.
    With -Path a class is examined when its server file is below that directory. Covered are
    LocalServer32 servers, services (AppID LocalService) and InprocServer32 DLLs whose AppID has
    a DllSurrogate, which COM hosts in dllhost.exe. A DLL without a surrogate runs in its caller
    and has no AppID identity.

    THE ACCOUNT. LocalService wins over RunAs, RunAs over the default, which is the user who
    activates the class. Every severity below follows from the account that was read:

                           RunAs   Launch grant  Access grant  no Launch / Access value
      system, service      HIGH    HIGH          HIGH          MEDIUM lead
      one named account    MEDIUM  MEDIUM        MEDIUM        MEDIUM lead      (all leads)
      Interactive User     MEDIUM  MEDIUM        MEDIUM        MEDIUM lead      (all leads)
      service key unread   -       MEDIUM        MEDIUM        MEDIUM lead      (all leads)
      disabled service     -       LOW           LOW           INFO
      the activating user  -       INFO          LOW           INFO

    RunAs is INFO when both permission values are set and neither admits a broad group. A missing
    value is INFO when the machine default that replaces it admits none either. For AccessPermission
    that is the stock state.

    ELEVATION. Elevation\Enabled=1 on the CLSID key lets a client ask for the class through the
    elevation moniker. A class that is not part of Windows then shows a consent prompt, so the
    flag alone is INFO. It matters when a standard user decides what runs after the prompt: the
    server file can be replaced or created, or its registration can be changed. COM refuses the
    elevated start of a class without a LocalizedString value (the name in the prompt) and of one
    whose AppID sets an account, so for these the flag stays INFO.

    Rules:
      com.appid.runas                        see table  RunAs is set and used
      com.appid.launch-perm-weak             see table  LaunchPermission grants a broad group
      com.appid.access-perm-weak             see table  AccessPermission grants a broad group
      com.appid.no-launch-perm               see table  machine default applies
      com.appid.no-access-perm               see table  machine default applies
      com.appid.perm-unparsed                INFO       descriptor could not be parsed (Skipped)
      com.appid.auto-elevation               INFO       class can be started elevated
      com.appid.elevated-server-plantable    HIGH       and a standard user controls its file
      com.appid.elevated-key-writable        HIGH       and a standard user can repoint it. A lead
                                                        when only the CLSID key is open, not the key
                                                        that names the server
      com.appid.not-evaluated                INFO       keys or ACLs that were not read (Skipped)

    LIMITS
      * Registration state only. No server is started and no method is called.
      * A class that is tied to a service by its AppID alone, without a server file of its own in
        the registration, has no path that ties it to the target and is not found.
      * A server can replace the AccessPermission descriptor by calling CoInitializeSecurity.
      * Without -Path classes are found by name. That ties nothing to the target, so every
        finding is INFO.

.PARAMETER NameLike
    Text to look for in the server value. Used only without -Path.

.PARAMETER Path
    Install directory of the target (or a file in it). Only classes whose server file is below
    it are examined.

.EXAMPLE
    Test-TcpkComPrivilegeEscalation -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike, [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkComPrivilegeEscalation')) { return }

    $classes = @()
    $unread = New-Object 'System.Collections.Generic.List[string]'
    if ($Path) {
        $found = Get-TcpkComTargetClasses -Root (Get-TcpkLoadPointRoot -Path $Path)
        $classes = @($found.Classes)
    } else {
        $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
        if (-not $terms.Count) { return }
        $found = Find-TcpkComClasses -Text $terms
        $classes = @($found.Classes | Where-Object { @($_.Servers | Where-Object { Test-TcpkTermMatch -Text $_.Raw -Terms $terms }).Count })
    }
    foreach ($u in @($found.Unread)) { $unread.Add($u) }

    # One finding about a class. Found by name only, it is INFO whatever it says.
    function _Emit([string]$rule, [string]$severity, [string]$confidence, [hashtable]$f) {
        $basis = 'established-footprint'
        if (-not $Path) { $basis = 'name-match-only'; $severity = 'INFO' }
        New-TcpkFinding -Module 'os' -RuleId $rule -Severity $severity -Confidence $confidence `
            -Title $f.Title -File $f.File -Evidence $f.Evidence -Cwe $f.Cwe `
            -AttributionBasis $basis -Subject $f.Subject -Description $f.Description -Fix $f.Fix
    }

    # Severity and confidence by Get-TcpkComAppIdentity Grade. The descriptor and the account are
    # both read, so a grant is Confirmed where the account is known to be privileged or known not
    # to be; in between what the account is worth is an assumption.
    $grade = @{
        'privileged'    = @{ RunAs = 'HIGH'; Launch = 'HIGH'; Access = 'HIGH'; Absent = 'MEDIUM'; Confidence = 'Confirmed' }
        'other-account' = @{ RunAs = 'MEDIUM'; Launch = 'MEDIUM'; Access = 'MEDIUM'; Absent = 'MEDIUM'; Confidence = 'Inferred' }
        'interactive'   = @{ RunAs = 'MEDIUM'; Launch = 'MEDIUM'; Access = 'MEDIUM'; Absent = 'MEDIUM'; Confidence = 'Inferred' }
        'unknown'       = @{ RunAs = 'MEDIUM'; Launch = 'MEDIUM'; Access = 'MEDIUM'; Absent = 'MEDIUM'; Confidence = 'Inferred' }
        'inactive'      = @{ RunAs = 'INFO'; Launch = 'LOW'; Access = 'LOW'; Absent = 'INFO'; Confidence = 'Confirmed' }
        'caller'        = @{ RunAs = 'INFO'; Launch = 'INFO'; Access = 'LOW'; Absent = 'INFO'; Confidence = 'Confirmed' }
    }
    # The machine defaults a missing permission value falls back to, as 'open', 'closed' (no broad
    # group) or 'unread'. Documented for a default that is not set: AccessPermission then admits only
    # the account of the server and SYSTEM, LaunchPermission also every interactive user.
    $default = @{ LaunchPermission = 'unread'; AccessPermission = 'unread' }
    $ole = Read-TcpkRegKeyRaw -Key 'HKLM\SOFTWARE\Microsoft\Ole' -ValueName @('DefaultLaunchPermission', 'DefaultAccessPermission')
    if ($ole.Ok) {
        foreach ($n in @($default.Keys)) {
            $v = Get-TcpkServiceDllRegValue -Read $ole -Name "Default$n"
            if (-not $v -or -not $v.Value) { $default[$n] = $(if ($n -eq 'AccessPermission') { 'closed' } else { 'open' }); continue }
            $sd = Get-TcpkComSdLowPrivAces -Binary $v.Value
            if ($sd.Ok) { $default[$n] = $(if (@($sd.BadAces).Count) { 'open' } else { 'closed' }) }
        }
    }
    $seenApp = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $seenUp = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($c in $classes) {
        $id = Get-TcpkComAppIdentity -AppId $c.AppId -View $c.View
        # Documented for RunAs: COM connects to a server that runs as SYSTEM, it does not start one.
        if ($id.Kind -eq 'runas' -and $id.Class -eq 'system') { $id.Text = 'RunAs is LocalSystem. COM does not start a server under that account, it connects callers to an instance that something else started as LocalSystem.' }
        foreach ($u in @($id.Unread)) { $unread.Add($u) }

        # The servers that run out of process. A service has no server file in the registration.
        $hosted = @(foreach ($s in @($c.Servers)) {
            $l = Get-TcpkComServerLoader -Class $c -Server $s -Identity $id
            if ($l.Used -and $l.OutOfProcess) { [pscustomobject]@{ Server = $s; Loader = $l } }
        })
        if (-not $hosted.Count -and $id.Kind -ne 'service') { continue }

        $viewText = ''
        if ($c.View -eq '32') { $viewText = ', 32-bit view' }
        $tokens = New-Object 'System.Collections.Generic.List[string]'
        $tokens.Add("clsid=$($c.Clsid)")
        $tokens.Add("view=$($c.View)")
        $first = @(@($hosted | Where-Object { $_.Server.InTree }) + $hosted)[0]
        if ($first) {
            $tokens.Add("server-key=$($first.Server.SubKey)")
            $tokens.Add("server=$(ConvertTo-TcpkEvidenceText $first.Server.Raw)")
        }
        if ($id.Service) { $tokens.Add("service=$(ConvertTo-TcpkEvidenceText $id.Service)") }
        elseif ($id.HasSurrogate -and $first -and $first.Server.SubKey -eq 'InprocServer32') { $tokens.Add("surrogate=$(if ($id.Surrogate) { ConvertTo-TcpkEvidenceText $id.Surrogate } else { 'dllhost.exe' })") }
        $tokens.Add("runs-as=$(if ($id.Account) { ConvertTo-TcpkEvidenceText $id.Account } else { $id.Kind })")
        # A reader of the evidence takes the first loader-class, so an elevated finding starts from
        # $about and adds its own.
        $about = $tokens.ToArray() -join '; '
        $ev = "$about; loader-class=$($id.Class)"

        # ---- AppID: account and permissions ---------------------------------------
        # One AppID usually serves many classes and reads the same in both views: report it once.
        $sig = "$($id.AppId)|$($id.RunAs)|$($id.Service)|$($id.Grade)"
        foreach ($b in @($id.Launch, $id.Access)) { $sig += '|' + $(if ($b -is [byte[]]) { [BitConverter]::ToString($b) } else { "$b" }) }
        if ($id.Exists -and $seenApp.Add($sig)) {
            $g = $grade[$id.Grade]
            $sds = @{}
            if ($id.Launch) { $sds.LaunchPermission = Get-TcpkComSdLowPrivAces -Binary $id.Launch }
            if ($id.Access) { $sds.AccessPermission = Get-TcpkComSdLowPrivAces -Binary $id.Access }

            if ($id.Kind -eq 'runas') {
                $runSev = $g.RunAs
                $who = 'Who may launch and call it is decided by the two permission values of the AppID.'
                if (@($sds.Values | Where-Object { $_.Ok -and -not @($_.BadAces).Count }).Count -eq 2) {
                    $runSev = 'INFO'
                    $who = 'Both permission values of the AppID are set and admit no broad group, so an ordinary user is not let in.'
                }
                $what = 'Whoever may launch and call the server uses that account through its methods. If a method writes files or registry keys, starts programs or returns data the caller could not read, the caller gets the effect with the rights of that account.'
                _Emit 'com.appid.runas' $runSev $g.Confidence @{
                    Title = "COM AppID $($id.AppId) RunAs='$($id.RunAs)' (CLSID $($c.Clsid)$viewText)"
                    File = $id.Key; Subject = "$($id.Key)\RunAs"; Evidence = "$ev; RunAs=$(ConvertTo-TcpkEvidenceText $id.RunAs)"; Cwe = @('CWE-269', 'CWE-732')
                    Description = "$($id.Text) $what $who"
                    Fix = 'Remove RunAs if the server can work with the rights of its caller. If it cannot, restrict LaunchPermission and AccessPermission of the AppID to the accounts that need the server, and check the caller in every method that does privileged work.'
                }
            }

            foreach ($perm in @(
                    @{ Name = 'LaunchPermission'; Value = $id.Launch; Grade = $g.Launch; Weak = 'com.appid.launch-perm-weak'; None = 'com.appid.no-launch-perm'
                       May = 'launch or activate the server'; Default = 'DefaultLaunchPermission'
                       Stock = 'On a stock Windows that lets every interactively logged-on user start it.' }
                    @{ Name = 'AccessPermission'; Value = $id.Access; Grade = $g.Access; Weak = 'com.appid.access-perm-weak'; None = 'com.appid.no-access-perm'
                       May = 'call a running instance of the server, also one that somebody else started'; Default = 'DefaultAccessPermission'
                       Stock = 'On a stock Windows that admits SYSTEM, administrators and the account of the server itself, but the server can set another descriptor with CoInitializeSecurity.' }
                )) {
                if (-not $perm.Value) {
                    $absent = $g.Absent
                    if ($default[$perm.Name] -eq 'closed') { $absent = 'INFO' }
                    _Emit $perm.None $absent 'Inferred' @{
                        Title = "COM AppID $($id.AppId) has no explicit $($perm.Name) (falls back to machine default$viewText)"
                        File = $id.Key; Subject = "$($id.Key)\$($perm.Name)"; Evidence = "$ev; $($perm.Name) value absent; machine-default=$($default[$perm.Name])"; Cwe = @('CWE-732', 'CWE-269')
                        Description = "$($id.Text) The AppID does not say who may $($perm.May), so $($perm.Default) under HKLM\SOFTWARE\Microsoft\Ole decides. $($perm.Stock) The machine value is reported separately (com.machine-default-perms-weak) when it is open."
                        Fix = "Set an explicit $($perm.Name) on the AppID that names only the accounts that need the server (dcomcnfg.exe, Component Services)."
                    }
                    continue
                }
                $sd = $sds[$perm.Name]
                if (-not $sd.Ok) {
                    _Emit 'com.appid.perm-unparsed' 'INFO' 'Skipped' @{
                        Title = "COM AppID $($id.AppId) $($perm.Name) could not be parsed"
                        File = $id.Key; Subject = "$($id.Key)\$($perm.Name)"; Evidence = "$ev; $($perm.Name) present but not a readable security descriptor"; Cwe = @()
                        Description = "The value is set but is not a security descriptor this scan can read, so who may $($perm.May) is not known."
                        Fix = 'Inspect the AppID with dcomcnfg.exe by hand.'
                    }
                    continue
                }
                if (-not @($sd.BadAces).Count) { continue }
                $bound = 'The caller is another account than the server, so the descriptor is what separates them.'
                if ($id.Grade -eq 'caller') { $bound = 'The server has no account of its own, so starting it gains the caller nothing. Calling into an instance another user started is what the grant is worth.' }
                elseif ($id.Grade -eq 'inactive') { $bound = 'As long as that is so, nobody reaches the server.' }
                elseif ($id.Grade -eq 'unknown') { $bound = 'Without the account it is not known whether the grant crosses a boundary.' }
                _Emit $perm.Weak $perm.Grade $g.Confidence @{
                    Title = "COM AppID $($id.AppId) $($perm.Name) grants a broad principal (CLSID $($c.Clsid)$viewText)"
                    File = $id.Key; Subject = "$($id.Key)\$($perm.Name)"; Cwe = @('CWE-284', 'CWE-732', 'CWE-269')
                    Evidence = "$ev; risky ACEs: $(@($sd.BadAces | Select-Object -First 3) -join ' '); SDDL=$($sd.Sddl)"
                    Description = "$($id.Text) The $($perm.Name) of its AppID is set explicitly and lets Everyone, Authenticated Users, Users, INTERACTIVE or ANONYMOUS $($perm.May). $bound The descriptor and the account were read on this host; no call was made."
                    Fix = "Restrict $($perm.Name) of the AppID to administrators or to the accounts that need the server (dcomcnfg.exe, Component Services). Deleting the value is not a fix: the machine default then applies."
                }
            }
        }

        # ---- Elevation moniker ------------------------------------------------------
        if (-not $c.Elevated -and $id.ElevationFlag -and $seenUp.Add("app|$($id.AppId)")) {
            _Emit 'com.appid.auto-elevation' 'INFO' 'Confirmed' @{
                Title = "COM AppID $($id.AppId) carries Elevation\Enabled=1, which COM reads from the CLSID key"
                File = "$($id.Key)\Elevation"; Subject = "$($id.Key)\Elevation"; Evidence = "$ev; Elevation\Enabled=1; location=appid"; Cwe = @('CWE-269')
                Description = 'The flag is documented for the CLSID key. On the AppID key it has no documented effect, and the class does not carry it, so the class is not expected to start elevated. It is recorded because the vendor meant it to.'
                Fix = 'Delete the value from the AppID key.'
            }
        }
        if (-not $c.Elevated) { continue }
        # Documented (CO_E_RUNAS_VALUE_MUST_BE_AAA): the elevation moniker refuses a class with any
        # identity but "activate as activator", and (CO_E_MISSING_DISPLAYNAME) one without a
        # LocalizedString value.
        $shown = Get-TcpkRegValueRaw -Key $c.Key -Name 'LocalizedString' -View $c.View
        if (-not $shown.Ok) { $unread.Add("$(Format-TcpkRegKeyView $c.Key $c.View) ($($shown.Error))"); continue }
        $named = ("$($shown.Value)".Trim() -ne '')
        $usable = ($id.Kind -eq 'launching-user' -and $named)
        if ($seenUp.Add("class|$($c.Clsid)|$usable|$(@($hosted | ForEach-Object { $_.Server.Target.Path }) -join '|')")) {
            $now = 'A client can ask COM to start this class with an administrator token. Windows shows a consent prompt first unless the class is on its own list of approved Windows classes, so the flag alone gives a standard user nothing. What runs after the prompt is the registered server file.'
            $can = 'can be started elevated'
            if (-not $usable) {
                $can = 'is marked for elevated start, which COM refuses'
                $now = "The class is marked for elevated start, but its AppID sets the account of the server, and COM refuses elevated activation in that case. $($id.Text)"
                if (-not $named) { $now = 'The class is marked for elevated start, but its key has no LocalizedString value, the name the consent prompt shows. COM refuses elevated activation in that case.' }
            }
            _Emit 'com.appid.auto-elevation' 'INFO' 'Confirmed' @{
                Title = "COM class $($c.Clsid) $can (Elevation\Enabled=1$viewText)"
                File = "$($c.Key)\Elevation"; Subject = "$($c.Key)\Elevation"; Evidence = "$ev; Elevation\Enabled=1; location=clsid; usable=$("$usable".ToLowerInvariant())"; Cwe = @('CWE-269')
                Description = $now
                Fix = 'Remove Elevation\Enabled if no client uses the elevation moniker. Otherwise keep the server file, its directory and the CLSID key writable by administrators only.'
            }
        }
        if (-not $usable) { continue }

        $loader = "loader=com:$($c.Clsid):elevated; loader-class=elevated"
        # Whoever can change a server key names another file. Whoever can change only the class key
        # can add TreatAs or name another AppID. What an elevated start makes of that is not
        # documented, so it is a lead, and the server keys are asked first.
        foreach ($q in @(@($hosted | ForEach-Object { @{ Key = $_.Server.Key; Need = 'SetValue' } }) + @(@{ Key = $c.Key; Need = 'Any' }))) {
            $k = Get-TcpkKeyWriteGrants -Key $q.Key -View $c.View -Need $q.Need
            if (-not $k.Ok) { $unread.Add("ACL of $(Format-TcpkRegKeyView $q.Key $c.View) ($($k.Error))"); continue }
            if (-not @($k.Grants).Count -or -not $seenUp.Add("key|$($c.View)|$($c.Clsid)")) { continue }
            $conf = 'Confirmed'
            $verb = 'repoint'
            $then = 'the registry key that names its server can be changed by a standard user. The next time an administrator approves the elevation prompt of this class, COM starts what the changed key names with an administrator token.'
            if ($q.Key -eq $c.Key) {
                $conf = 'Inferred'
                $verb = 'change the CLSID key of'
                $then = 'a standard user can change its CLSID key, which is not the key that names the server. A TreatAs subkey or another AppID there redirects an ordinary activation. Whether an elevated one follows it was not established.'
            }
            _Emit 'com.appid.elevated-key-writable' 'HIGH' $conf @{
                Title = "A standard user can $verb COM class $($c.Clsid), which can be started elevated$viewText"
                File = (Format-TcpkRegKeyView $q.Key $c.View); Subject = (Format-TcpkRegKeyView $q.Key $c.View); Cwe = @('CWE-732', 'CWE-269')
                Evidence = "$about; Elevation\Enabled=1; key=$($q.Key); grants=$(ConvertTo-TcpkEvidenceText (@($k.Grants | Select-Object -First 4) -join ' , ')); $loader; boundary=true"
                Description = "The class is marked for elevated start, and $then The flag and the key permissions were read on this host; nothing was activated."
                Fix = 'Remove the write grant from the CLSID key and its subkeys, so that they inherit the permissions of HKLM\SOFTWARE\Classes.'
            }
        }

        foreach ($h in $hosted) {
            $s = $h.Server
            $w = Get-TcpkLoadTargetGrants -Target $s.Target
            if ($w.State -eq 'network' -or $w.State -eq 'unresolved') { $unread.Add("server file $(ConvertTo-TcpkEvidenceText $s.Raw 160) of $($c.Clsid) ($($w.State))"); continue }
            if (-not $w.How) {
                if (-not $w.AclOk -and $w.State -ne 'not-a-file') { $unread.Add("ACL of $($s.Target.Path)") }
                continue
            }
            if (-not $seenUp.Add("file|$($c.Clsid)|$($s.Target.Path)")) { continue }
            $conf = 'Confirmed'
            if (-not $s.Verified) { $conf = 'Inferred' }
            $plant = ''
            if ($w.Item -eq 'dir') { $plant = "plant-dir=$(ConvertTo-TcpkEvidenceText $w.Object); " }
            $verb = 'replace the'
            if ($w.How -eq 'create') { $verb = 'create the missing' }
            _Emit 'com.appid.elevated-server-plantable' 'HIGH' $conf @{
                Title = "A standard user can $verb server file of COM class $($c.Clsid), which can be started elevated: $(Get-TcpkWinPathLeaf $s.Target.Path)"
                File = "$($s.Target.Path)"; Subject = "$($s.Target.Path)"; Cwe = @('CWE-732', 'CWE-427', 'CWE-269')
                Evidence = "$about; Elevation\Enabled=1; resolved=$(ConvertTo-TcpkEvidenceText $s.Target.Path); target-state=$($w.State); how=$($w.How); item=$($w.Item); ${plant}grants=$(ConvertTo-TcpkEvidenceText (@($w.Grants | Select-Object -First 4) -join ' , ')); $loader; boundary=true"
                Description = "The class is marked for elevated start. $(Format-TcpkLoadTargetHow $w) The next time an administrator approves the elevation prompt of this class, that file runs with an administrator token. The registration and the permissions were read on this host; nothing was activated."
                Fix = 'Install the server in a directory only administrators can write and register that path. If the class is no longer shipped, delete its registration.'
            }
        }
    }

    if ($unread.Count) {
        $list = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'os' -RuleId 'com.appid.not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "COM server check: $($list.Count) item(s) could not be read" `
            -File "$script:TcpkComClassesKey\CLSID" `
            -Evidence (ConvertTo-TcpkEvidenceText (@($list | Select-Object -First 12) -join ' , ') 1500) `
            -Description 'These registry keys, files or permissions were not read, so nothing is known about the COM servers behind them. They are not clean results.' `
            -Fix 'Run the check again from an elevated session, or look at the listed items by hand.'
    }
}
