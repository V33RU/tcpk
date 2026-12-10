function Test-TcpkPersistenceLoadPoints {
<#
.SYNOPSIS
    C24. Machine-wide Windows persistence load points that are NOT covered by
    Test-TcpkRegistryLoadPoints (which restricts to per-app in-tree DLLs).

.DESCRIPTION
    Reads a fixed list of registry keys that Windows honours at boot or logon and reports
    every value that is not the Windows default. Each value is read unexpanded from the
    64-bit registry view (the processes that read these keys are 64-bit on a 64-bit OS) and
    resolved the way the process that loads it resolves it.

    A value that names a DLL is one file name: 'C:\Program Files\Acme\tp.dll' is never cut
    at the space. Only command values (Shell, Userinit, Taskman, Session Manager) are parsed
    for arguments.

      HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
        Shell      (default explorer.exe)                          T1547.004
        Userinit   (default %SystemRoot%\system32\userinit.exe,)   T1547.004
        Taskman    (default unset)                                 T1547.004
        GinaDLL    (not loaded since Windows Vista: INFO only)

      HKLM\SYSTEM\CurrentControlSet\Control\Lsa                    loaded by lsass.exe, SYSTEM
        Authentication Packages, Notification Packages,            T1547.002
        Security Packages, OSConfig\Security Packages              T1547.005

      HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\*
        DllName, Enabled                  loaded by the W32Time service account  T1547.003

      HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad
      HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler
        each value is a CLSID whose DLL Explorer loads             T1547

      HKLM\SYSTEM\CurrentControlSet\Control\Session Manager        started by smss.exe, SYSTEM
        BootExecute, Execute, S0InitialCommand, SetupExecute
        KnownDLLs: DACL of the key only

    AppCertDlls is not read here: Test-TcpkAppInitDlls reports it (appcert.configured).

    ATTRIBUTION. These keys exist on every host, so a value is a finding about the audited
    target only when the file it names is inside -Path, or is a System32 file that is
    byte-identical (SHA256) to one the target ships. Everything else is INFO host state.

    SEVERITY of an attributed value follows who loads it. The registration alone is MEDIUM
    for a SYSTEM or service-account loader and LOW for one that runs as the logged-on user.
    It becomes HIGH (loadpoint.value-target-writable, Evidence boundary=true) only when a
    standard user can overwrite the file, replace it through its directory, or create it when
    it is missing. Rights are decided by SID and access mask, InheritOnly ACEs do not count
    and deny ACEs are subtracted.

    Rules (severity when attributed to the target):
      loadpoint.winlogon-shell            LOW     Shell holds an entry that is not explorer.exe
      loadpoint.winlogon-userinit         LOW     Userinit holds an extra entry
      loadpoint.winlogon-taskman          LOW     Taskman is set
      loadpoint.winlogon-gina             INFO    GinaDLL is set (no supported Windows loads it)
      loadpoint.lsa-package               MEDIUM  entry that is not a Windows default
      loadpoint.time-provider             MEDIUM  provider that is not a Windows one; LOW when
                                                  the provider or the service is disabled
      loadpoint.ssodl                     LOW     non-empty ShellServiceObjectDelayLoad
      loadpoint.shared-task-scheduler     LOW     non-empty SharedTaskScheduler
      loadpoint.session-manager           MEDIUM  non-default BootExecute / Execute /
                                                  S0InitialCommand / SetupExecute entry
      loadpoint.value-target-writable     HIGH    SYSTEM or service-account loader and a standard
                                                  user controls the file. MEDIUM for a loader
                                                  that runs as the logged-on user, and for an LSA
                                                  package while RunAsPPL is on. LOW for a
                                                  disabled time provider.
      loadpoint.knowndlls-writable        INFO    a standard user can change the values of the
                                                  KnownDLLs key or delete it (host state, never
                                                  the target's)
      loadpoint.persistence-unread        INFO    keys that could not be read (Skipped)

    LIMITS
      * Reads registration state and ACLs. It does not observe the load.
      * A file on a network path is reported but never opened, so its ACL is not judged.
      * A bare name is taken from System32. If System32 does not hold it, the rest of the
        search is not followed.
      * RunAsPPL is the configured value, not the observed protection level of lsass.exe.

.PARAMETER Path
    Optional install directory (or a file in it) of the audited target. Without it every
    value is reported as INFO host state.

.EXAMPLE
    Test-TcpkPersistenceLoadPoints -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()] param([string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkPersistenceLoadPoints')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $root = Get-TcpkLoadPointRoot -Path $Path
    $sysDir = Get-TcpkLoadPointSystemDir -Bitness '64'
    $sysRoot = Get-TcpkLoadPointSystemRoot
    $unread = New-Object 'System.Collections.Generic.List[string]'

    # A key read in the 64-bit view, unexpanded. A read that failed is recorded, so a denied key
    # is not mistaken for an empty one. $null when there is nothing to look at.
    function _ReadKey([string]$key, [switch]$SubKeys) {
        $r = Read-TcpkRegKeyRaw -Key $key -View '64' -IncludeSubKeyNames:$SubKeys
        if (-not $r.Ok) { $unread.Add("$key ($($r.Error))"); return $null }
        if (-not $r.Exists) { return $null }
        return $r
    }
    # One value record (Name, Kind, Value) by name, $null when it is not set.
    function _Val($read, [string]$name) {
        if (-not $read) { return $null }
        foreach ($v in @($read.Values)) { if ("$($v.Name)" -ieq $name) { return $v } }
        return $null
    }
    function _Int($rec, [int]$default) {
        if (-not $rec) { return $default }
        $n = 0
        if ([int]::TryParse("$($rec.Value)", [ref]$n)) { return $n }
        return $default
    }
    function _IsSystemFile($target, [string[]]$names) {
        if ("$($target.Status)" -ne 'resolved') { return $false }
        foreach ($n in $names) {
            if ("$($target.Path)".Equals("$sysDir\$n", [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        return $false
    }

    # Emits the registration finding and, when a standard user controls the file it names,
    # loadpoint.value-target-writable. Keys of $s:
    #   RuleId, Title, Key, Desc, Fix
    #   Name         the load point in words. It is part of the writable finding's title: triage
    #                keeps one finding per rule, file and title, and two load points that name the
    #                same file can differ in severity (a disabled and an enabled time provider).
    #   Value        the stored value (one entry of a list), Kind its registry kind
    #   Target       record from Resolve-TcpkLoadPointDll / Resolve-TcpkLoadPointCommand
    #   Loader       who loads it, LoaderClass system | service-account | none-found
    #   Severity     of the registration when it is the target's
    #   WriteSeverity  of the writable finding when it is the target's; '' = never emitted
    #   Documented   $false when the load is not documented for current Windows (writable
    #                finding is then Inferred)
    #   Extra        more Evidence tokens
    function _EmitLoadPoint([hashtable]$s) {
        $t = $s.Target
        $g = Get-TcpkLoadTargetGrants -Target $t
        $sa = Resolve-TcpkLoadPointBasis -Target $t -Root $root -ActionableSeverity $s.Severity `
            -MatchDetail "$($s.RuleId) load point ($($s.Key))" -FallbackSubject $s.Key

        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("value=$(ConvertTo-TcpkEvidenceText $s.Value)")
        $ev.Add("value-kind=$($s.Kind)")
        $ev.Add("resolved=$(ConvertTo-TcpkEvidenceText $t.Path)")
        $ev.Add("target-state=$($g.State)")
        if ($t.Detail) { $ev.Add("detail=$(ConvertTo-TcpkEvidenceText $t.Detail)") }
        if (($g.State -eq 'present' -or $g.State -eq 'absent') -and -not $g.AclOk) { $ev.Add('acl=unread') }
        $ev.Add("loader=$($s.Loader)")
        $ev.Add("loader-class=$($s.LoaderClass)")
        $ev.Add("attribution=$($sa.Via)")
        if ($sa.Twin) { $ev.Add("twin=$(ConvertTo-TcpkEvidenceText $sa.Twin)") }
        foreach ($x in @($s.Extra | Where-Object { $_ })) { $ev.Add("$x") }

        New-TcpkFinding -Module 'os' -RuleId $s.RuleId `
            -Severity $sa.Severity -Confidence 'Confirmed' `
            -Title $s.Title -File $s.Key -Evidence ($ev.ToArray() -join '; ') `
            -Cwe @('CWE-732', 'CWE-1188') -Description $s.Desc `
            -AttributionBasis $sa.Basis -Subject $sa.Subject -Fix $s.Fix

        if (-not $g.How -or -not $s.WriteSeverity) { return }

        $wsev = 'INFO'
        if ($sa.Established) { $wsev = $s.WriteSeverity }
        $wconf = 'Confirmed'
        if (-not $s.Documented -or $t.ExpansionUnverified) { $wconf = 'Inferred' }
        $wt = 'Load-point target can be replaced by a standard user'
        if ($g.How -eq 'create') { $wt = 'Load-point target is missing and can be created by a standard user' }
        $wt = "${wt}: $($t.Path) ($(ConvertTo-TcpkEvidenceText $s.Name 120))"

        $wev = New-Object 'System.Collections.Generic.List[string]'
        $wev.Add("reached-via=$($s.RuleId)")
        $wev.Add("key=$($s.Key)")
        $wev.Add("resolved=$(ConvertTo-TcpkEvidenceText $t.Path)")
        $wev.Add("target-state=$($g.State)")
        $wev.Add("how=$($g.How)")
        $wev.Add("item=$($g.Item)")
        if ($g.Item -eq 'dir') { $wev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object)") }
        $wev.Add("grants=$(ConvertTo-TcpkEvidenceText (@($g.Grants | Select-Object -First 4) -join ' , '))")
        $wev.Add("loader=$($s.Loader)")
        $wev.Add("loader-class=$($s.LoaderClass)")
        $wev.Add("attribution=$($sa.Via)")
        foreach ($x in @($s.Extra | Where-Object { $_ })) { $wev.Add("$x") }
        if ($wsev -eq 'HIGH' -and $s.LoaderClass -ne 'none-found') { $wev.Add('boundary=true') }

        New-TcpkFinding -Module 'os' -RuleId 'loadpoint.value-target-writable' `
            -Severity $wsev -Confidence $wconf `
            -Title $wt -File "$($t.Path)" -Evidence ($wev.ToArray() -join '; ') `
            -Cwe @('CWE-732', 'CWE-427') `
            -Description ("The registry value under $($s.Key) names a file that $($s.Loader) loads. " +
                (Format-TcpkLoadTargetHow $g) + ' The code then runs with the identity of that process, not ' +
                'of the user who wrote the file. The ACL and the registry value were read on this host; the ' +
                'load itself was not observed.') `
            -AttributionBasis $sa.Basis -Subject $sa.Subject `
            -Fix 'Restrict the file and its directory to SYSTEM and Administrators for write. If the file is missing or the load point is not needed, delete the registry value.'
    }

    # ---- Winlogon ----------------------------------------------------------------
    # Shell and Userinit are comma-separated lists of command lines (documented) that run as the
    # user who logs on. Each entry is judged on its own: the default entry is not reported
    # because another one was added after it. The default has no arguments; explorer.exe opens a
    # file it is given, so the default program with an argument is not the default entry.
    function _SplitCommandList([string]$value) {
        $out = New-Object 'System.Collections.Generic.List[string]'
        foreach ($part in @("$value" -split ',(?=(?:[^"]*"[^"]*")*[^"]*$)')) {
            $x = "$part".Trim()
            if (-not $x) { continue }
            # 'rundll32.exe x.dll,Start': the text after the comma is the entry point, not a
            # command. Only after a rundll32 command: anywhere else a bare name is a program of
            # its own ('userinit.exe,evil' runs evil.exe).
            if ($out.Count -and @($x -split '\s+', 2)[0].IndexOfAny([char[]]'.\/') -lt 0) {
                $prev = Resolve-TcpkLoadPointCommand -Command $out[$out.Count - 1]
                if ((Get-TcpkWinPathLeaf $prev.Path) -ieq 'rundll32.exe') { $out[$out.Count - 1] = $out[$out.Count - 1] + ',' + $x; continue }
            }
            $out.Add($x)
        }
        foreach ($x in $out) { $x }
    }
    $wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $wlRead = _ReadKey $wl
    $userLoader = 'process:userinit.exe:each logged-on user'

    $sh = _Val $wlRead 'Shell'
    foreach ($cmd in @(if ($sh) { _SplitCommandList "$($sh.Value)" })) {
        $t = Resolve-TcpkLoadPointCommand -Command $cmd -Kind $sh.Kind
        # explorer.exe lives in %SystemRoot%; the default value is the bare name.
        if ($cmd.Trim('"') -ieq 'explorer.exe' -or ("$($t.Path)" -ieq "$sysRoot\explorer.exe" -and -not $t.Arguments)) { continue }
        _EmitLoadPoint @{
            RuleId = 'loadpoint.winlogon-shell'; Title = "Winlogon Shell entry is not the Windows default: $(ConvertTo-TcpkEvidenceText $cmd 160)"
            Name = 'Winlogon Shell'; Key = $wl; Value = $cmd; Kind = $sh.Kind; Target = $t; Loader = $userLoader; LoaderClass = 'none-found'
            Severity = 'LOW'; WriteSeverity = 'MEDIUM'; Documented = $true
            Desc = 'Winlogon\Shell defaults to explorer.exe. Any other entry is started at every interactive logon as the user who logs on. ATT&CK T1547.004.'
            Fix = 'Reset to explorer.exe. If a per-user shell is intended, set it for that user only instead of in the machine key.'
        }
    }
    $ui = _Val $wlRead 'Userinit'
    foreach ($cmd in @(if ($ui) { _SplitCommandList "$($ui.Value)" })) {
        $t = Resolve-TcpkLoadPointCommand -Command $cmd -Kind $ui.Kind
        if ((_IsSystemFile $t @('userinit.exe')) -and -not $t.Arguments) { continue }
        _EmitLoadPoint @{
            RuleId = 'loadpoint.winlogon-userinit'; Title = "Winlogon Userinit entry is not the Windows default: $(ConvertTo-TcpkEvidenceText $cmd 160)"
            Name = 'Winlogon Userinit'; Key = $wl; Value = $cmd; Kind = $ui.Kind; Target = $t; Loader = $userLoader; LoaderClass = 'none-found'
            Severity = 'LOW'; WriteSeverity = 'MEDIUM'; Documented = $true
            Desc = 'Winlogon\Userinit defaults to %SystemRoot%\system32\userinit.exe. Any other entry is run at every interactive logon as the user who logs on. ATT&CK T1547.004.'
            Fix = 'Restore Userinit to the Windows default value.'
        }
    }
    $tm = _Val $wlRead 'Taskman'
    if ($tm -and "$($tm.Value)".Trim()) {
        _EmitLoadPoint @{
            RuleId = 'loadpoint.winlogon-taskman'; Title = "Winlogon Taskman is set: $(ConvertTo-TcpkEvidenceText $tm.Value 160)"
            Name = 'Winlogon Taskman'; Key = $wl; Value = "$($tm.Value)"; Kind = $tm.Kind; Target = (Resolve-TcpkLoadPointCommand -Command "$($tm.Value)" -Kind $tm.Kind)
            Loader = $userLoader; LoaderClass = 'none-found'
            # Which Windows versions still honour Taskman is not documented.
            Severity = 'LOW'; WriteSeverity = 'MEDIUM'; Documented = $false
            Desc = 'Winlogon\Taskman names a replacement task manager that runs as the logged-on user. It is unset on a default install. ATT&CK T1547.004.'
            Fix = 'Delete the Taskman value unless a documented alternate task manager is required.'
        }
    }
    $gina = _Val $wlRead 'GinaDLL'
    if ($gina -and "$($gina.Value)".Trim()) {
        # Loader fact: the GINA model was removed in Windows Vista and replaced by credential
        # providers. No Windows this module runs on loads the DLL, so it is a leftover value:
        # INFO, and no writable-target finding.
        _EmitLoadPoint @{
            RuleId = 'loadpoint.winlogon-gina'; Title = "Winlogon GinaDLL is set (not loaded by this Windows): $(ConvertTo-TcpkEvidenceText $gina.Value 160)"
            Name = 'Winlogon GinaDLL'; Key = $wl; Value = "$($gina.Value)"; Kind = $gina.Kind; Target = (Resolve-TcpkLoadPointDll -Value "$($gina.Value)" -Kind $gina.Kind)
            Loader = 'none'; LoaderClass = 'none-found'
            Severity = 'INFO'; WriteSeverity = ''; Documented = $true
            Desc = 'GinaDLL replaced the logon user interface on Windows XP and Server 2003. Windows Vista and later do not load it, so the value has no effect on this host. It is recorded as a leftover registration.'
            Fix = 'Delete the GinaDLL value.'
        }
    }

    # ---- LSA packages ------------------------------------------------------------
    # lsass.exe loads each entry as SYSTEM at boot (documented). With RunAsPPL on, lsass runs as a
    # protected process and refuses a package without the required signature (documented), so a
    # file a standard user wrote is not loaded: the writable finding drops to MEDIUM.
    $lsa = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
    $lsaRead = _ReadKey $lsa
    $ppl = _Int (_Val $lsaRead 'RunAsPPL') 0
    $pplOn = ($ppl -eq 1 -or $ppl -eq 2)
    $lsaWrite = 'HIGH'
    if ($pplOn) { $lsaWrite = 'MEDIUM' }
    $secDefaults = @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts')
    $lsaLists = @(
        @{ Key = $lsa; Read = $lsaRead; Name = 'Authentication Packages'; Defaults = @('msv1_0') }
        @{ Key = $lsa; Read = $lsaRead; Name = 'Notification Packages'; Defaults = @('scecli', 'rassfm') }
        @{ Key = $lsa; Read = $lsaRead; Name = 'Security Packages'; Defaults = $secDefaults }
        @{ Key = "$lsa\OSConfig"; Read = (_ReadKey "$lsa\OSConfig"); Name = 'Security Packages'; Defaults = $secDefaults }
    )
    $lsaSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($l in $lsaLists) {
        $rec = _Val $l.Read $l.Name
        if (-not $rec) { continue }
        foreach ($entry in @($rec.Value)) {
            # The stock Lsa\Security Packages value is the two-character string "".
            $name = "$entry".Trim().Trim('"').Trim()
            if (-not $name) { continue }
            if (@($l.Defaults) -contains ($name -replace '(?i)\.dll$', '')) { continue }
            # AddSecurityPackage writes the same name to both Security Packages lists.
            if (-not $lsaSeen.Add("$($l.Name)|$name")) { continue }
            _EmitLoadPoint @{
                RuleId = 'loadpoint.lsa-package'; Title = "LSA $($l.Name) non-default entry: $(ConvertTo-TcpkEvidenceText $name 160)"
                Name = "LSA $($l.Name)"; Key = $l.Key; Value = $name; Kind = $rec.Kind; Target = (Resolve-TcpkLoadPointDll -Value $name -Kind $rec.Kind)
                Loader = 'process:lsass.exe:LocalSystem'; LoaderClass = 'system'
                Severity = 'MEDIUM'; WriteSeverity = $lsaWrite; Documented = $true
                Extra = @("list=$($l.Name)", "runasppl=$ppl")
                Desc = ("$($l.Key)\'$($l.Name)' names DLLs that lsass.exe loads as SYSTEM at boot, with access to " +
                    'credential material. This entry is not one Windows ships. ATT&CK T1547.002 / T1547.005.')
                Fix = "Remove the entry from '$($l.Name)' unless it is a package you audited. Keep its DLL writable only by SYSTEM and Administrators, and enable RunAsPPL."
            }
        }
    }

    # ---- Time providers ----------------------------------------------------------
    # W32Time loads DllName of each provider whose Enabled value is 1 (documented) under the
    # service's own account, LocalService by default.
    $w32 = 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time'
    $tpRead = _ReadKey "$w32\TimeProviders" -SubKeys
    $tpNames = @()
    if ($tpRead) { $tpNames = @($tpRead.SubKeyNames) }
    $svcRead = $null
    if ($tpNames.Count) { $svcRead = _ReadKey $w32 }
    foreach ($sub in $tpNames) {
        $key = "$w32\TimeProviders\$sub"
        $pr = _ReadKey $key
        $dn = _Val $pr 'DllName'
        if (-not $dn -or -not "$($dn.Value)".Trim()) { continue }

        $acct = [pscustomobject]@{ Account = 'account-unread'; Class = 'service-account' }
        if ($svcRead) {
            $on = _Val $svcRead 'ObjectName'
            $onText = ''
            if ($on) { $onText = "$($on.Value)" }
            $acct = Get-TcpkLoaderAccountClass -Name $onText -Service
        }
        $cls = "$($acct.Class)"
        if ($cls -ne 'system') { $cls = 'service-account' }

        $t = Resolve-TcpkLoadPointDll -Value "$($dn.Value)" -Kind $dn.Kind -Identity $cls
        # NtpClient and NtpServer are w32time.dll, VMICTimeProvider is vmictimeprovider.dll. The
        # whole path has to match: a w32time.dll somewhere else is not the Windows one.
        if (_IsSystemFile $t @('w32time.dll', 'vmictimeprovider.dll')) { continue }

        $enRec = _Val $pr 'Enabled'
        $en = _Int $enRec -1
        $start = _Int (_Val $svcRead 'Start') -1
        $enText = "$en"
        if (-not $enRec) { $enText = 'unset' }
        $off = ($en -eq 0 -or $start -eq 4)
        $sev = 'MEDIUM'
        $wsev = 'HIGH'
        $state = ''
        if ($off) {
            $sev = 'LOW'
            $wsev = 'LOW'
            $state = ' It is not loaded at present: the provider (Enabled=0) or the W32Time service (Start=4) is disabled, and changing either needs administrator rights.'
        }
        $titleState = ''
        if ($off) { $titleState = ' (disabled)' }
        _EmitLoadPoint @{
            RuleId = 'loadpoint.time-provider'; Title = "Non-default W32Time provider${titleState}: $sub -> $(ConvertTo-TcpkEvidenceText $dn.Value 160)"
            Name = "W32Time provider $sub"; Key = $key; Value = "$($dn.Value)"; Kind = $dn.Kind; Target = $t
            Loader = "service:W32Time:$($acct.Account)"; LoaderClass = $cls
            # Enabled not set, or the service key unreadable: whether it is loaded is not measured.
            Severity = $sev; WriteSeverity = $wsev; Documented = ($enRec -and $svcRead)
            Extra = @("enabled=$enText", "service-start=$start")
            Desc = ('A time provider DLL runs inside the Windows Time service. The providers Windows ships are ' +
                "w32time.dll and vmictimeprovider.dll in System32; this one is not.$state ATT&CK T1547.003.")
            Fix = 'Delete the TimeProviders subkey unless a vendor time source is documented for this host. Keep the DLL writable only by SYSTEM and Administrators.'
        }
    }

    # ---- Explorer service objects --------------------------------------------------
    # Both keys list CLSIDs that Explorer instantiates as the logged-on user. The shell is a
    # 64-bit process on a 64-bit OS, so the 32-bit copies of these keys are not read by it.
    # Whether current Windows builds still process the two keys is not documented, so a writable
    # target is a lead (Inferred).
    foreach ($fam in @(
            @{ Rule = 'loadpoint.ssodl'; Label = 'ShellServiceObjectDelayLoad'
               Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad' }
            @{ Rule = 'loadpoint.shared-task-scheduler'; Label = 'SharedTaskScheduler'
               Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler' }
        )) {
        $r = _ReadKey $fam.Key
        if (-not $r) { continue }
        foreach ($v in @($r.Values)) {
            # ShellServiceObjectDelayLoad stores name -> CLSID, SharedTaskScheduler stores
            # CLSID -> description. Take whichever side is the CLSID.
            $clsid = ''
            foreach ($c in @("$($v.Value)".Trim(), "$($v.Name)".Trim())) {
                if ($c -match '^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') { $clsid = $c; break }
            }
            if (-not $clsid) {
                if ("$($v.Name)$($v.Value)".Trim()) { Write-Verbose "$($fam.Key): entry '$($v.Name)' holds no CLSID, skipped" }
                continue
            }
            $srvKey = "HKLM\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
            $srv = Get-TcpkRegValueRaw -Key $srvKey -View '64'
            $dll = ''
            if ($srv.Ok -and $srv.Found) { $dll = "$($srv.Value)" }
            $t = Resolve-TcpkLoadPointDll -Value $dll -Kind "$($srv.Kind)" -Identity 'none-found'
            $shown = $dll
            if (-not $dll) { $shown = 'no machine-wide InprocServer32' }
            if (-not $srv.Ok) {
                $unread.Add("$srvKey ($($srv.Error))")
                $t.Detail = 'server-key-unread'
                $shown = 'InprocServer32 not read'
            }
            # WebCheck, the one entry Windows itself registers here.
            if ($clsid -ieq '{E6FB5E20-DE35-11CF-9C87-00AA005127ED}' -and (-not $dll -or (_IsSystemFile $t @('webcheck.dll')))) { continue }
            _EmitLoadPoint @{
                RuleId = $fam.Rule; Title = "$($fam.Label) entry: $(ConvertTo-TcpkEvidenceText $v.Name 80) -> $clsid ($(ConvertTo-TcpkEvidenceText $shown 160))"
                Name = "$($fam.Label) $clsid"; Key = $fam.Key; Value = $dll; Kind = "$($srv.Kind)"; Target = $t
                Loader = 'process:explorer.exe:each logged-on user'; LoaderClass = 'none-found'
                Severity = 'LOW'; WriteSeverity = 'MEDIUM'; Documented = $false
                Extra = @("clsid=$clsid")
                Desc = ("$($fam.Label) lists COM objects that Explorer loads at logon as the user who logs on. " +
                    'Third-party entries are rare on current Windows. ATT&CK T1547.')
                Fix = "Delete the $($fam.Label) value unless it is a documented vendor component."
            }
        }
    }

    # ---- Session Manager ------------------------------------------------------------
    # smss.exe starts these as SYSTEM. It splits a command at the first space unless it is quoted,
    # takes a bare name from System32 and appends .exe; 'autocheck', 'async' and 'debug' in front
    # are its own keywords (knowledge of smss, only BootExecute is documented).
    function _ResolveBootCommand([string]$cmd, [string]$kind) {
        $c = "$cmd".Trim()
        while ($c -match '^(?i)(?:autocheck|async|debug)\s+(\S.*)$') { $c = $Matches[1] }
        $tok = ''
        if ($c.StartsWith('"')) {
            $end = $c.IndexOf('"', 1)
            if ($end -gt 1) { $tok = $c.Substring(1, $end - 1) }
        } else { $tok = @($c -split '\s+', 2)[0] }
        if ($tok -and (Get-TcpkWinPathLeaf $tok).IndexOf('.') -lt 0) { $tok = "$tok.exe" }
        return (Resolve-TcpkLoadPointDll -Value $tok -Kind $kind)
    }
    $sm = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    $smRead = _ReadKey $sm
    $smValues = [ordered]@{
        'BootExecute'      = 'BootExecute lists programs smss.exe runs as SYSTEM at boot, before any logon. The Windows default is the autochk disk check.'
        'Execute'          = 'Execute lists programs smss.exe runs as SYSTEM at boot. It is empty on a default install.'
        'S0InitialCommand' = 'S0InitialCommand is run by smss.exe as SYSTEM when session 0 starts. It is empty on a default install.'
        'SetupExecute'     = 'SetupExecute is run by smss.exe as SYSTEM during setup. It is empty on an installed system.'
    }
    foreach ($vn in $smValues.Keys) {
        $rec = _Val $smRead $vn
        if (-not $rec) { continue }
        foreach ($entry in @($rec.Value)) {
            $cmd = "$entry".Trim()
            if (-not $cmd) { continue }
            $t = _ResolveBootCommand $cmd $rec.Kind
            # 'autocheck autochk *' and its variants (/q /v *, /p \??\C:) all run the disk check.
            if ($vn -eq 'BootExecute' -and (_IsSystemFile $t @('autochk.exe'))) { continue }
            _EmitLoadPoint @{
                RuleId = 'loadpoint.session-manager'; Title = "Session Manager $vn entry: $(ConvertTo-TcpkEvidenceText $cmd 160)"
                Name = "Session Manager $vn"; Key = $sm; Value = $cmd; Kind = $rec.Kind; Target = $t
                Loader = 'process:smss.exe:LocalSystem'; LoaderClass = 'system'
                Severity = 'MEDIUM'; WriteSeverity = 'HIGH'; Documented = ($vn -eq 'BootExecute')
                Extra = @("list=$vn")
                Desc = "$($smValues[$vn]) ATT&CK T1547."
                Fix = "Delete the entry or restore the default for $sm\$vn."
            }
        }
    }

    # ---- KnownDLLs key ---------------------------------------------------------------
    # smss.exe reads the VALUES of this key at boot, so what matters is the right to change or
    # remove them: KEY_SET_VALUE, DELETE on the key (it goes with every value), or WRITE_DAC /
    # WRITE_OWNER, which lead to both. KEY_CREATE_SUB_KEY alone changes nothing smss reads.
    # Rights are registry rights: GENERIC_WRITE maps to KEY_WRITE, not to file rights.
    $kd = "$sm\KnownDLLs"
    $kw = Get-TcpkKeyWriteGrants -Key $kd -Need 'Content'
    $kGrants = @()
    if (-not $kw.Ok) { $unread.Add("$kd DACL ($($kw.Error))") }
    elseif ($kw.AnchorIsKey) { $kGrants = @($kw.Grants) }
    if ($kGrants.Count) {
        # A fixed OS key with no path into the target: always host state, never the target's.
        $sa = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $root -ActionableSeverity 'HIGH' -Subject $kd
        New-TcpkFinding -Module 'os' -RuleId 'loadpoint.knowndlls-writable' `
            -Severity $sa.Severity -Confidence 'Confirmed' `
            -Title 'KnownDLLs registry key can be written by a standard user' `
            -File $kd -Evidence "grants=$(@($kGrants | Select-Object -First 3) -join ' , ')" `
            -Cwe @('CWE-732', 'CWE-427') `
            -AttributionBasis $sa.Basis -Subject $sa.Subject `
            -Description ('The KnownDLLs key lists the modules Windows maps from System32 at boot without ' +
                'running the DLL search. A standard user who can set values there, or delete the key, can ' +
                'remove a name, so that after the next boot every process searches for that DLL again. With ' +
                'the right to set values they can also change the directory the list is loaded from. This is ' +
                'the state of the host, not of the audited application.') `
            -Fix 'Restrict the KnownDLLs key to SYSTEM and Administrators for write.'
    }

    # ---- What was not read -------------------------------------------------------------
    if ($unread.Count) {
        New-TcpkFinding -Module 'os' -RuleId 'loadpoint.persistence-unread' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'Some persistence load-point keys could not be read' `
            -File 'HKLM' -Evidence (@($unread | Select-Object -Unique) -join '; ') `
            -Description 'No conclusion can be drawn about the keys listed in the evidence. Run again with rights to read them.'
    }
}
