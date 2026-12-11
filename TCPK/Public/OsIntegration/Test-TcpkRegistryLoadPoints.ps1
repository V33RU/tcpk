function Test-TcpkRegistryLoadPoints {
<#
.SYNOPSIS
    C26. Registry DLL load points registered BY THE AUDITED APPLICATION: credential
    providers, shell extensions, print monitors, processors and providers, netsh helpers
    and WER runtime-exception helper modules.

.DESCRIPTION
    Windows has many registry locations whose only purpose is to make some other
    process load a DLL. TCPK already covers COM InprocServer32 (Test-TcpkComHijack)
    and Image File Execution Options (Test-TcpkIfeoHijack). This check covers:

      credential provider   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
                            Authentication\Credential Providers\{CLSID}, and the
                            Credential Provider Filters and PLAP Providers keys beside it.
                            The CLSID is resolved through Software\Classes\CLSID\
                            {CLSID}\InprocServer32. Host: LogonUI / winlogon, SYSTEM.
      shell extension       HKLM and HKCU Software\Classes\<class>\shellex: context menu,
                            property sheet, drag-drop and copy-hook handlers, and the
                            handlers of one file type (icon, drop, data, thumbnail, preview,
                            info tip), for every class. Plus the Explorer lists
                            ShellIconOverlayIdentifiers, ShellServiceObjects and
                            ShellExecuteHooks, and PreviewHandlers.
                            Same CLSID resolution. Host: explorer.exe, user identity.
      print monitor         HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\*
                            value 'Driver'. Host: spoolsv.exe, SYSTEM.
      print processor       HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\
                            *\Print Processors\*  value 'Driver'. Host: spoolsv, SYSTEM.
      print provider        HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers\*
                            value 'Name'. Host: spoolsv, SYSTEM.
      netsh helper          HKLM\SOFTWARE\Microsoft\Netsh -- each VALUE is a DLL name
                            loaded by netsh.exe.
      WER helper module     HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\
                            RuntimeExceptionHelperModules -- each VALUE NAME is a DLL
                            path loaded into a faulting process, including elevated ones.

    THE ATTRIBUTION FILTER IS THE POINT OF THIS CHECK. Every one of these keys is
    machine-wide. Enumerating them all and reporting them would be a worse Autoruns:
    a wall of third-party and OS state that the audited vendor cannot fix. So:

      * A load point becomes an individual finding ONLY when its resolved DLL sits
        INSIDE the -Path tree, or is a file below %SystemRoot% that is byte-identical
        (SHA256) to a file in the tree. Print and logon DLLs are installed into System32,
        so the path alone can never tie them. Be precise about what that proves: the
        observable fact is that a machine-wide load point points at a file the audited
        application ships. WHO wrote the registry value is not observed, so a third
        party that registered a DLL living in the audited tree looks the same. It is
        still the only slice of this surface the vendor can act on, which is why it
        is the filter.
      * Every other load point is COUNTED and reported as one INFO census line
        (loadpoint.census) with per-family counts and a small capped sample. It is
        context for the analyst, never an individual finding.

    One DLL gives one finding per host process, however many file types it is registered for.
    That finding, loadpoint.app-registered, is INFO in every family, loaded at present or not: it
    names the host process the registry tells to load a file the application ships. It does not
    say that anyone can change the file or the value.

    For each attributed load point the DACLs of the DLL file and of its directory are read,
    by SID and access mask. loadpoint.writable carries how= in the evidence:

      how=replace  the DLL exists and a standard user can overwrite it, or delete it and
                   create another under its name
      how=create   the DLL is missing and a standard user can create it, together with its
                   directory when that is missing too
      how=plant    the DLL exists and cannot be replaced, but a standard user can add files
                   to its directory

    The right to delete alone is not reported: it puts nothing in the place of the DLL. When an
    ACL that decides this could not be read, loadpoint.acl-unreadable (Skipped) says so.

    For the print and credential families the DACL of the registry key that names the DLL is
    read as well. loadpoint.key-writable: a standard user can change that value and so point
    the SYSTEM process at another file. The CLSID keys of shell extensions are left to
    Test-TcpkComHijack. A key DACL that was not read gives loadpoint.key-acl-unreadable.

    SEVERITY of loadpoint.writable and loadpoint.key-writable follows who loads the DLL:

      HIGH, Confirmed    SYSTEM host and the entry is loaded on this host. boundary=true is set
                         for how=replace, how=create and a writable key.
      HIGH, Confirmed    shell extension registered for all users, netsh helper, WER module
      HIGH, Inferred     SYSTEM host, but whether it loads the entry is not documented or was not
                         measured: a print processor with a full path, a print provider that is
                         not found in the Order list, a PLAP provider, an unread Spooler start type
      MEDIUM, Inferred   the same for a shell list (ShellServiceObjects, PreviewHandlers)
      LOW, Confirmed     loaded for the scanning user only (HKCU, or a per-user variable in the
                         path), or not loaded at present: Spooler disabled, print processor of
                         another architecture, credential provider with Disabled=1, execute
                         hooks without the policy that turns them on

    how=plant is one step lower than that in every family, and is not reported when the right
    to add files is the one Windows gives Users below ProgramData by default.

    WHAT THIS CHECK DOES NOT DO (do not read more into a finding than this):
      * It does not prove the host process currently loads the DLL. It reads
        registration state only; nothing is launched and no process is inspected.
        Windows protected print mode, which keeps vendor DLLs out of the spooler, is not read.
      * The DLL must be REGISTERED to be seen. A load point the installer only writes
        at first run, or one registered under a different user's HKCU, is invisible here.
      * Bare DLL names are taken from %SystemRoot%\System32 for the logon, print monitor,
        print provider and netsh families and from System32\spool\prtprocs\<environment>
        for print processors. A bare name in a shell extension's CLSID key is counted as
        unresolved unless System32 holds a copy of a file the target ships.
      * Shell handlers below CLSID\{...}\shellex, property handlers, and verbs with a COM
        handler (shell\<verb>\DelegateExecute) are not read. Neither is the CodeBase of a
        managed handler, whose registered DLL is mscoree.dll.
      * CLSID resolution reads the view of the registry the host process reads: the 64-bit view
        for the logon families on 64-bit Windows, both views for the shell families. HKCU
        is read for the shell families only -- explorer.exe resolves through the current user's
        HKCR merge, but LogonUI does not, so consulting the auditing user's HKCU for it would
        resolve a DLL the host process would never load.
      * Path comparison is a lowercased prefix match on the full path. It does not resolve
        junctions or symlinks, and PowerShell 7 does not expand 8.3 short names, so there a load
        point recorded as C:\PROGRA~1\Vendor\x.dll will NOT match a long-form -Path and is
        counted out-of-tree.
      * The ACL test reads the DLL and its directory, or the nearest directory that exists
        when that one is missing. It does not walk the rest of the parent chain, so a
        writable grandparent that would allow a directory rename is not detected. A DLL on a
        network path is never opened.
      * A -Path that does not exist produces NO output at all (module convention), not
        a Skipped finding. Unreadable registry locations DO produce a Skipped
        loadpoint.census finding, so a denied hive is never silently a clean result.

    Bounded: each registry family is enumerated once. Enumeration counts stay exact even
    after the -MaxKeys cap stops the expensive per-entry work, the census marks which
    families were capped, and the census sample is capped independently of the counts.
    If -MaxKeys also truncates the list of findings actually emitted, a Skipped
    loadpoint.app-registered finding says how many were suppressed.

    Read-only: opens registry keys and reads ACLs, modifies nothing.

.PARAMETER Path
    The audited application's install directory (or a file inside it). A load point is
    reported individually only when its resolved DLL is inside this tree, or is a copy below
    %SystemRoot% of a file in it. A path that does not exist returns nothing.

.PARAMETER MaxKeys
    Per-family cap on how many enumerated keys/values are resolved and ACL-checked, AND
    the cap on how many attributed DLLs are reported in total. A shell handler counts once,
    however many file types it is registered for. Exact enumeration counts are still reported
    in the census, and both kinds of truncation are reported rather than being silent.
    Default 300.

.EXAMPLE
    Test-TcpkRegistryLoadPoints -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(20, 5000)][int]$MaxKeys = 300
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkRegistryLoadPoints')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    if (-not $root) { return }
    $rootNorm = $root.TrimEnd('\').ToLowerInvariant()

    # --- FP guard: a -Path that is a system root makes the attribution filter useless.
    # Everything on the machine would look "in tree" and this would turn into the
    # Autoruns dump the filter exists to prevent. Refuse attribution, still emit census.
    $tooBroad = @()
    foreach ($b in @($env:SystemRoot, "$env:SystemRoot\System32", $env:ProgramFiles,
                     ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemDrive\",
                     "$env:PUBLIC", "$env:LOCALAPPDATA", "$env:APPDATA", "$env:TEMP")) {
        if ($b) { $tooBroad += $b.TrimEnd('\').ToLowerInvariant() }
    }
    $attribute = $true
    if ($tooBroad -contains $rootNorm) { $attribute = $false }

    # Views of the registry a process on this host can read; the first is the native one, which
    # LogonUI, spoolsv and Explorer use.
    $views = @(Get-TcpkRegHostViews)

    $records = New-Object 'System.Collections.Generic.List[object]'
    $stats   = [ordered]@{}
    $aclUnread = New-Object 'System.Collections.Generic.List[string]'
    $keyUnread = New-Object 'System.Collections.Generic.List[string]'
    # Unreadable locations: the exact total is counted on the object, while the printable
    # list is capped, so a hive that denies hundreds of subkeys cannot balloon the evidence.
    $unread     = New-Object 'System.Collections.Generic.List[string]'
    $unreadStat = [pscustomobject]@{ Total = 0 }

    function _NoteUnread([string]$What) {
        $unreadStat.Total++
        if ($unread.Count -lt 50) { [void]$unread.Add($What) }
    }

    function _Stat([string]$Source) {
        if (-not $stats.Contains($Source)) {
            $stats[$Source] = [pscustomobject]@{
                Source = $Source; Entries = 0; Processed = 0; Resolved = 0; InTree = 0; Twin = 0
                Capped = $false
            }
        }
        return $stats[$Source]
    }

    # Missing vs denied. Test-Path on a registry key the caller cannot OPEN returns
    # $false with no error, which is indistinguishable from "key does not exist" -- that
    # is exactly how a denied hive (HKLM\SYSTEM\...\Print on a hardened host) turns into
    # a silent zero-count clean result. Returns 'ok' / 'denied' / 'missing' as STRINGS;
    # callers must compare with -eq, never with if(), because every one of these is
    # truthy.
    function _KeyState([string]$KeyPath) {
        try {
            $null = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
            return 'ok'
        } catch {
            $ex = $_.Exception
            while ($ex) {
                if (($ex -is [System.Security.SecurityException]) -or
                    ($ex -is [System.UnauthorizedAccessException])) { return 'denied' }
                $ex = $ex.InnerException
            }
            return 'missing'
        }
    }

    # Subkey names of a key in the native view. A read that failed is recorded, so a denied key
    # does not look like an empty one.
    function _Names([string]$KeyPath, [string]$Source) {
        $k = Read-TcpkRegKeyRaw -Key $KeyPath -View $views[0] -ValueName @('') -IncludeSubKeyNames
        if (-not $k.Ok) { _NoteUnread "$Source : $KeyPath ($($k.Error))" }
        foreach ($n in @($k.SubKeyNames)) { if ("$n") { "$n" } }
    }

    # One value as stored, with its kind: @{ Ok; Found; Value; Kind }.
    function _Raw([string]$KeyPath, [string]$Name, [string]$View, [string]$Source) {
        $x = Get-TcpkRegValueRaw -Key $KeyPath -Name $Name -View $View
        if (-not $x.Ok) { _NoteUnread "$Source : $KeyPath ($($x.Error))" }
        return $x
    }

    function _KeyValue([string]$KeyPath, [string]$Name) {
        $k = $null
        try { $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop } catch { return '' }
        $v = $null
        try { $v = $k.GetValue($Name) } catch { return '' }
        if ($null -eq $v) { return '' }
        # REG_MULTI_SZ / REG_BINARY come back as arrays; "$v" would join the elements with
        # spaces and produce a path-shaped string that never existed. Take the first
        # element instead and let resolution reject it if it is not a path.
        if ($v -is [System.Array]) {
            if ($v.Length -eq 0) { return '' }
            $v = $v[0]
        }
        return "$v"
    }

    # Resolve the DLL reference of a netsh helper or a WER module to a full path.
    #   BareInSystem  bare names are the documented convention for netsh helpers, which the
    #                 loader takes from System32. A WER module is registered by its full path.
    function _ResolveDll([string]$Raw, [bool]$BareInSystem) {
        if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
        $s = $Raw.Trim().Trim('"').Trim()
        if (-not $s) { return '' }
        try { $s = [System.Environment]::ExpandEnvironmentVariables($s) } catch { }
        # IsPathRooted / GetFullPath THROW on .NET Framework for an invalid path
        # character. Registry data is attacker-influenced and routinely junk, so reject
        # such a value as unresolved instead of letting it terminate the check.
        foreach ($ch in [System.IO.Path]::GetInvalidPathChars()) {
            if ($s.IndexOf($ch) -ge 0) { return '' }
        }
        if (-not [System.IO.Path]::IsPathRooted($s)) {
            if (-not $BareInSystem) { return '' }
            if (-not $env:SystemRoot) { return '' }
            try { $s = Join-Path (Join-Path $env:SystemRoot 'System32') $s } catch { return '' }
        }
        try { $s = [System.IO.Path]::GetFullPath($s) } catch { }
        return $s
    }

    # The file a stored value names for the process that loads it: -Identity and -View are those of
    # the host process, so %ProgramFiles%, %APPDATA% and System32 are the ones it sees.
    function _Target([string]$Raw, [string]$Kind, [string]$Identity, [string]$View) {
        $bits = '32'
        if ($View -eq '64') { $bits = '64' }
        $t = Resolve-TcpkLoadPointDll -Value $Raw -Kind $Kind -Identity $Identity -Bitness $bits
        if (-not $t.Path) { return $t }
        # 'C:\Vendor\..\Other\x.dll' is not in C:\Vendor. GetFullPath asks the volume for the long
        # form of an 8.3 name in Windows PowerShell, so it is kept away from network paths.
        $t.Path = ConvertTo-TcpkServiceDllPlainPath $t.Path
        if ("$($t.Status)" -eq 'resolved' -and [System.IO.Path]::DirectorySeparatorChar -eq '\') {
            try { $t.Path = [System.IO.Path]::GetFullPath($t.Path) } catch { Write-Verbose "full path of $($t.Path): $($_.Exception.Message)" }
        }
        return $t
    }

    # The InprocServer32 values of a CLSID, one record per hive and view that has one. Only the
    # shell families pass HKCU: explorer.exe reads HKCR, which merges HKCU\SOFTWARE\Classes over
    # HKLM for the logged-on user. LogonUI runs as SYSTEM and never sees this user's hive.
    $servers = @{}
    function _Servers([string]$Clsid, [string[]]$Hives, [string[]]$InViews, [string]$Source) {
        foreach ($h in $Hives) {
            foreach ($v in $InViews) {
                $k = "$h\SOFTWARE\Classes\CLSID\$Clsid\InprocServer32"
                $c = "$v|$k".ToLowerInvariant()
                if (-not $servers.ContainsKey($c)) { $servers[$c] = _Raw $k '' $v $Source }
                $x = $servers[$c]
                if ($x.Ok -and $x.Found -and "$($x.Value)".Trim()) { [pscustomobject]@{ Hive = $h; View = $v; Key = $k; Value = "$($x.Value)"; Kind = "$($x.Kind)" } }
            }
        }
    }

    # The weaker of two load states. An entry that is off stays off, whatever else is unknown.
    function _Weaker($A, $B) {
        foreach ($s in 'off', 'unsure') { foreach ($x in $A, $B) { if ($x.State -eq $s) { return $x } } }
        return $A
    }

    function _InTree([string]$FullPath) {
        if (-not $FullPath) { return $false }
        $p = $FullPath.TrimEnd('\').ToLowerInvariant()
        if ($p -eq $rootNorm) { return $true }
        return $p.StartsWith($rootNorm + '\')
    }

    # What a standard user can do to the DLL of a load point, by the evaluator every check uses
    # (_AceMasks.ps1). Returns @{ How = 'replace'|'create'|'plant'|''; File; Dir; Unread }, File and
    # Dir the rights on the two objects as evidence text. Unread: an ACL was not read that could
    # still make the answer 'replace' or 'create'. Stock: the only right is the one Windows itself
    # gives Users below ProgramData and Windows\Temp, to add files.
    $fileBits = [ordered]@{ WriteData = 0x2; Delete = 0x10000; WriteDAC = 0x40000; WriteOwner = 0x80000 }
    function _DllAccess([string]$Dll, [bool]$Exists) {
        $res = @{ How = ''; File = ''; Dir = ''; Unread = $false; Stock = $false }
        if (-not $Exists) {
            $pg = Get-TcpkPlantGrants -Path $Dll
            $res.Unread = (-not $pg.Ok)
            $res.Dir = (@($pg.Grants | Where-Object { $_ }) -join '; ')
            if ($res.Dir) { $res.How = 'create' }
            return $res
        }
        $fa = Get-TcpkFileAceList -Path $Dll
        $dir = Get-TcpkWinPathDir $Dll
        $da = Get-TcpkFileAceList -Path $dir
        $recs = @(Resolve-TcpkFileReplace -FileAces @($fa.Aces) -DirAces @($da.Aces))
        if (@($recs | Where-Object { $_.Overwrite -or $_.ViaDir -or $_.ViaDelete }).Count) { $res.How = 'replace' }
        else {
            if (@($recs | Where-Object { ($_.Dir -band 0x2) -ne 0 }).Count) {
                $res.How = 'plant'
                $res.Stock = [bool](Get-TcpkServiceDllDefaultAclNote -Dir $dir -Records $recs -Need 0x2)
            }
            $res.Unread = (-not ($fa.Ok -and $da.Ok))
        }
        foreach ($x in @(@('File', $fileBits), @('Dir', $script:TcpkFolderSwapBits))) {
            $res[$x[0]] = (@(foreach ($r in $recs) {
                $n = @(Get-TcpkMaskNames -Mask $r.($x[0]) -Bits $x[1])
                if ($n.Count) { "$(Get-TcpkSidDisplayName $r.Sid) [$($r.Sid)] -> $($n -join ',')" }
            }) -join '; ')
        }
        return $res
    }

    # One load point. $More: View, State and Why (active | off | unsure, see _ShellExtension.ps1),
    # Scope ('user' when only the scanning user's processes load it), Id and Count (a handler and
    # the number of keys that name it), Bare (System32 was assumed, not documented for the host),
    # NameKey and NameValue (the registry value that names the DLL).
    function _Add([string]$Source, [string]$KeyPath, [string]$Entry, [string]$Raw, [string]$Dll, [hashtable]$More = @{}) {
        $rec = [pscustomobject]@{
            Source = $Source; KeyPath = $KeyPath; Entry = $Entry; Raw = $Raw; Dll = $Dll
            InTree = (_InTree $Dll); Twin = ''; View = $views[0]; State = 'active'; Why = ''; Scope = 'machine'
            Id = "$KeyPath|$Entry"; Count = 1; Bare = $false; NameKey = ''; NameValue = ''
        }
        foreach ($k in $More.Keys) { $rec.$k = $More[$k] }
        $records.Add($rec)
    }

    $on = @{ State = 'active'; Why = '' }
    # A REG_SZ value with %VAR%: the registry API does not expand it, and whether the host does is
    # not documented.
    function _Expansion($Target) {
        if ($Target.ExpansionUnverified) { return @{ State = 'unsure'; Why = 'the value is REG_SZ and holds a variable' } }
        return $on
    }

    # --- 1. Credential providers, filters and PLAP providers -----------------------
    # Documented: LogonUI creates each registered class as SYSTEM. It is a native process and sits
    # in System32, so a bare server name is found there first. Disabled=1 turns a provider off. A
    # PLAP provider is created only where Windows offers network sign-in before logon (a domain
    # member, for one), which is not measured.
    $authRoot = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
    foreach ($fam in @(
            @{ Source = 'credential-provider'; Key = "$authRoot\Credential Providers"; State = $on }
            @{ Source = 'credential-provider-filter'; Key = "$authRoot\Credential Provider Filters"; State = $on }
            @{ Source = 'plap-provider'; Key = "$authRoot\PLAP Providers"; State = @{ State = 'unsure'; Why = 'network sign-in before logon may not be offered on this host' } }
        )) {
        $src = $fam.Source
        $st = _Stat $src
        $all = @(_Names $fam.Key $src)
        $st.Entries = $all.Count
        if ($all.Count -gt $MaxKeys) { $st.Capped = $true }
        foreach ($clsid in @($all | Select-Object -First $MaxKeys)) {
            $st.Processed++
            $key = "$($fam.Key)\$clsid"
            $srv = @()
            # A key name that is no CLSID could hold anything, also text that leads to another key.
            if ($clsid -match $script:TcpkClsidRx) { $srv = @(_Servers $clsid @('HKLM') @($views[0]) $src) }
            if (-not $srv.Count) { _Add $src $key $clsid '' ''; continue }
            $state = $fam.State
            if ($src -eq 'credential-provider') {
                $dis = _Raw $key 'Disabled' $views[0] $src
                if (-not $dis.Ok) { $state = @{ State = 'unsure'; Why = 'the Disabled value was not read' } }
                elseif ($dis.Found -and "$($dis.Value)" -eq '1') { $state = @{ State = 'off'; Why = 'the provider is disabled (Disabled=1)' } }
            }
            $t = _Target $srv[0].Value $srv[0].Kind 'system' $srv[0].View
            $state = _Weaker $state (_Expansion $t)
            _Add $src $key $clsid $srv[0].Value $t.Path @{ State = $state.State; Why = $state.Why; NameKey = $srv[0].Key; NameValue = '(default)' }
        }
    }

    # --- 2. Shell extensions -----------------------------------------------------
    # The registrations are folded into one entry per family and handler first, so a handler that
    # serves 200 file types is resolved once. -MaxKeys stops only the resolution: every
    # registration is counted, so Entries stays an exact enumeration count.
    $shellUnread = New-Object 'System.Collections.Generic.List[string]'
    $handlers = [ordered]@{}
    foreach ($f in 'shell-context-menu', 'shell-property-sheet', 'shell-drag-drop', 'shell-copy-hook', 'shell-type-handler',
        'shell-icon-overlay', 'shell-service-object', 'shell-execute-hook', 'shell-preview-list') { $null = _Stat $f }
    foreach ($x in @(
            Get-TcpkShellExRegistrations -Hive 'HKLM' -Unread $shellUnread
            Get-TcpkShellExRegistrations -Hive 'HKCU' -Unread $shellUnread
            Get-TcpkShellListRegistrations -Unread $shellUnread
        )) {
        (_Stat $x.Family).Entries++
        $id = "$($x.Clsid)"
        if (-not $id) { $id = $x.Key }
        # The list of one registry view names handlers for processes of that bitness only.
        $hk = "$($x.Family)|$id|$(@($x.Views) -join ',')".ToLowerInvariant()
        if (-not $handlers.Contains($hk)) { $handlers[$hk] = @{ First = $x; Id = $hk; Total = 0 } }
        $handlers[$hk].Total++
        # A registration in HKLM is for every user, one in HKCU for the scanning user.
        if ($x.Hive -eq 'HKLM' -and $handlers[$hk].First.Hive -ne 'HKLM') { $handlers[$hk].First = $x }
    }
    foreach ($u in $shellUnread) { _NoteUnread "shell : $u" }
    foreach ($h in @($handlers.Values)) {
        $x = $h.First
        $st = _Stat $x.Family
        if ($st.Processed -ge $MaxKeys) { $st.Capped = $true; continue }
        $st.Processed++
        $srv = @()
        if ($x.Clsid) { $srv = @(_Servers $x.Clsid @('HKCU', 'HKLM') $x.Views $x.Family) }
        if (-not $srv.Count) { _Add $x.Family $x.Key $x.Name '' '' @{ Id = $h.Id; Count = $h.Total }; continue }
        foreach ($s in $srv) {
            $t = _Target $s.Value $s.Kind 'current-user' $s.View
            $scope = 'machine'
            $own = @(Get-TcpkEnvVarReferences -Value $s.Value | Where-Object { (Get-TcpkEnvVarClass -Name $_) -eq 'identity-dependent' })
            if ($x.Hive -ne 'HKLM' -or $s.Hive -ne 'HKLM' -or $own.Count) { $scope = 'user' }
            $state = _Weaker $x (_Expansion $t)
            _Add $x.Family $x.Key $x.Name $s.Value $t.Path @{
                View = $s.View; State = $state.State; Why = $state.Why; Scope = $scope; Id = $h.Id; Count = $h.Total; Bare = $t.IsBare }
        }
    }

    # --- 3. Print monitors, processors and providers --------------------------------
    # Documented: spoolsv.exe runs as SYSTEM and loads these when it starts. Nothing is loaded while
    # the service is disabled, and enabling it needs administrator rights.
    $printRoot = 'HKLM\SYSTEM\CurrentControlSet\Control\Print'
    $spooler = $on
    $start = _Raw 'HKLM\SYSTEM\CurrentControlSet\Services\Spooler' 'Start' $views[0] 'print'
    if (-not $start.Ok -or -not $start.Found) { $spooler = @{ State = 'unsure'; Why = 'the start type of the Spooler service was not read' } }
    elseif ("$($start.Value)" -eq '4') { $spooler = @{ State = 'off'; Why = 'the Spooler service is disabled' } }

    function _AddPrint([string]$Source, [string]$KeyPath, [string]$Entry, [string]$ValueName, $Own, [string]$ProcessorDir = '') {
        $x = _Raw $KeyPath $ValueName $views[0] $Source
        $raw = "$(@($x.Value)[0])".Trim()
        $state = _Weaker $spooler $Own
        $text = $raw
        if ($ProcessorDir -and $raw) {
            $loc = Get-TcpkPathLocality -Path $raw
            if ("$($loc.Class)" -eq 'relative' -and -not $loc.Letter -and -not $raw.StartsWith('\')) { $text = "$ProcessorDir\$raw" }
            else { $state = _Weaker $state @{ State = 'unsure'; Why = 'a print processor is taken from the print processor directory, not from a full path' } }
        }
        $t = _Target $text "$($x.Kind)" 'system' $views[0]
        $state = _Weaker $state (_Expansion $t)
        _Add $Source $KeyPath $Entry $raw $t.Path @{ State = $state.State; Why = $state.Why; NameKey = $KeyPath; NameValue = $ValueName }
    }

    # A monitor DLL is a bare name in System32 (documented for AddMonitor) or a full path.
    $src = 'print-monitor'
    $st = _Stat $src
    $all = @(_Names "$printRoot\Monitors" $src)
    $st.Entries = $all.Count
    if ($all.Count -gt $MaxKeys) { $st.Capped = $true }
    foreach ($n in @($all | Select-Object -First $MaxKeys)) {
        $st.Processed++
        _AddPrint $src "$printRoot\Monitors\$n" $n 'Driver' $on
    }

    # A processor DLL is a name relative to the directory GetPrintProcessorDirectory returns,
    # System32\spool\prtprocs\<Directory value of the environment> (documented for x64). The spooler
    # runs the processors of its own architecture only.
    $src = 'print-processor'
    $st = _Stat $src
    $archRead = _Raw 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'PROCESSOR_ARCHITECTURE' $views[0] $src
    $hostEnv = @{ AMD64 = 'Windows x64'; ARM64 = 'Windows ARM64'; x86 = 'Windows NT x86' }["$($archRead.Value)"]
    $stockDir = @{ 'Windows x64' = 'x64'; 'Windows ARM64' = 'ARM64'; 'Windows NT x86' = 'W32X86' }
    $sysRoot = Get-TcpkLoadPointSystemRoot
    foreach ($e in @(_Names "$printRoot\Environments" $src)) {
        $ek = "$printRoot\Environments\$e"
        $all = @(_Names "$ek\Print Processors" $src)
        $st.Entries += $all.Count
        if (-not $all.Count) { continue }
        $sub = "$((_Raw $ek 'Directory' $views[0] $src).Value)".Trim('\', ' ')
        if (-not $sub) { $sub = "$($stockDir[$e])" }
        $state = $on
        if (-not $hostEnv) { $state = @{ State = 'unsure'; Why = 'the architecture of the spooler was not read' } }
        elseif ($e -ine $hostEnv) { $state = @{ State = 'off'; Why = "it is registered for '$e' and this host runs '$hostEnv'" } }
        foreach ($n in $all) {
            if ($st.Processed -ge $MaxKeys) { $st.Capped = $true; break }
            $st.Processed++
            if (-not $sub -or -not $sysRoot) { _Add $src "$ek\Print Processors\$n" "$e\$n" '' ''; continue }
            _AddPrint $src "$ek\Print Processors\$n" "$e\$n" 'Driver' $state "$sysRoot\System32\spool\prtprocs\$sub"
        }
    }

    # A provider DLL is the value Name. Order lists the providers the spooler uses, in that order
    # (documented for AddPrintProvidor). Whether one that is not listed is loaded is not documented.
    $src = 'print-provider'
    $st = _Stat $src
    $all = @(_Names "$printRoot\Providers" $src)
    $st.Entries = $all.Count
    if ($all.Count -gt $MaxKeys) { $st.Capped = $true }
    $order = @()
    if ($all.Count) { $order = @((_Raw "$printRoot\Providers" 'Order' $views[0] $src).Value | ForEach-Object { "$_".Trim() }) }
    foreach ($n in @($all | Select-Object -First $MaxKeys)) {
        $st.Processed++
        $state = $on
        if ($order -notcontains $n) { $state = @{ State = 'unsure'; Why = 'the provider was not found in the Order list' } }
        _AddPrint $src "$printRoot\Providers\$n" $n 'Name' $state
    }

    # --- 4. Netsh helpers --------------------------------------------------------
    # Values, not subkeys: each value's DATA is the helper DLL name.
    $netshRoot = 'HKLM:\SOFTWARE\Microsoft\Netsh'
    $src = 'netsh-helper'
    $st = _Stat $src
    $netshState = _KeyState $netshRoot
    if ($netshState -eq 'denied') { _NoteUnread "$src : $netshRoot (key open denied)" }
    if ($netshState -eq 'ok') {
        $nk = $null
        try { $nk = Get-Item -LiteralPath $netshRoot -ErrorAction Stop } catch { _NoteUnread "$src : $netshRoot (key open denied)" }
        if ($nk) {
            $names = @()
            try { $names = @($nk.GetValueNames()) } catch { _NoteUnread "$src : $netshRoot (value read denied)" }
            # The key's own default value is not a helper registration, so drop it BEFORE
            # counting. Counting it and skipping it later made Entries disagree with the
            # number of entries that could ever be processed.
            $names = @($names | Where-Object { "$_" -ne '' })
            $st.Entries = $names.Count
            if ($names.Count -gt $MaxKeys) { $st.Capped = $true }
            foreach ($n in @($names | Select-Object -First $MaxKeys)) {
                $st.Processed++
                $raw = _KeyValue $netshRoot $n
                $dll = _ResolveDll $raw $true
                _Add $src $netshRoot $n $raw $dll
            }
        }
    }

    # --- 5. WER runtime exception helper modules ---------------------------------
    # Here the value NAME is the DLL path; the data is a flag.
    $werRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules'
    $src = 'wer-helper'
    $st = _Stat $src
    $werState = _KeyState $werRoot
    if ($werState -eq 'denied') { _NoteUnread "$src : $werRoot (key open denied)" }
    if ($werState -eq 'ok') {
        $wk = $null
        try { $wk = Get-Item -LiteralPath $werRoot -ErrorAction Stop } catch { _NoteUnread "$src : $werRoot (key open denied)" }
        if ($wk) {
            $names = @()
            try { $names = @($wk.GetValueNames()) } catch { _NoteUnread "$src : $werRoot (value read denied)" }
            $names = @($names | Where-Object { "$_" -ne '' })
            $st.Entries = $names.Count
            if ($names.Count -gt $MaxKeys) { $st.Capped = $true }
            foreach ($n in @($names | Select-Object -First $MaxKeys)) {
                $st.Processed++
                $dll = _ResolveDll $n $false
                _Add $src $werRoot $n $n $dll
            }
        }
    }

    # --- Attribution -------------------------------------------------------------
    # By path, or for a DLL below %SystemRoot% by identity: the same bytes as a file the target
    # ships. A name or a version is no tie.
    if ($attribute -and $sysRoot) {
        $twinOf = @{}
        foreach ($r in $records) {
            if (-not $r.Dll -or $r.InTree -or -not $r.Dll.StartsWith("$sysRoot\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $tk = $r.Dll.ToLowerInvariant()
            if (-not $twinOf.ContainsKey($tk)) {
                $bits = '32'
                if ($r.View -eq '64') { $bits = '64' }
                $tw = Find-TcpkTreeTwin -SystemPath $r.Dll -Root $root -Bitness $bits
                if (-not $tw.Ok) { _NoteUnread "$($r.Source) : $($r.Dll) (not compared with the files of the target: $($tw.Reason))" }
                $twinOf[$tk] = "$(@($tw.Twins)[0])"
            }
            $r.Twin = $twinOf[$tk]
        }
    }
    $counted = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $records) {
        # System32 was only a candidate for this name. Without the twin no file is known.
        if ($r.Bare -and -not $r.Twin) { $r.Dll = ''; $r.InTree = $false }
        $sRec = _Stat $r.Source
        if ($r.Dll -and $counted.Add("resolved|$($r.Source)|$($r.Id)")) { $sRec.Resolved++ }
        if ($r.InTree -and $counted.Add("tree|$($r.Source)|$($r.Id)")) { $sRec.InTree++ }
        if ($r.Twin -and $counted.Add("twin|$($r.Source)|$($r.Id)")) { $sRec.Twin++ }
    }

    # Group   families of one host process. A DLL gives one finding per group.
    # Class, Loader  evidence tokens of the loader; Exe is the host in words when it is not certain
    #         that it loads the DLL
    # The registration itself is INFO in every family (see loadpoint.app-registered below).
    $logon = @{ Group = 'credential provider'; Class = 'system'; Loader = 'process:LogonUI.exe:LocalSystem'
        Exe = 'LogonUI.exe (SYSTEM)'; Host = 'LogonUI.exe / winlogon.exe as SYSTEM on the secure desktop' }
    $print = @{ Group = 'print spooler'; Class = 'system'; Loader = 'service:Spooler:LocalSystem'
        Exe = 'spoolsv.exe (SYSTEM)'; Host = 'spoolsv.exe as SYSTEM' }
    $shell = @{ Group = 'shell extension'; Class = 'none-found'; Loader = 'process:explorer.exe:each logged-on user'
        Exe = 'explorer.exe'; Host = 'explorer.exe or another process that shows shell items, menus or file dialogs (previews and thumbnails: a separate host process), as the logged-on user' }
    $hostMap = @{
        'credential-provider' = $logon; 'credential-provider-filter' = $logon; 'plap-provider' = $logon
        'print-monitor' = $print; 'print-processor' = $print; 'print-provider' = $print
        'netsh-helper' = @{ Group = 'netsh-helper'; Class = 'none-found'; Loader = 'process:netsh.exe:whoever runs it'
            Host = 'netsh.exe, under whatever identity runs it (often an administrator)' }
        'wer-helper'   = @{ Group = 'wer-helper'; Class = 'none-found'; Loader = 'process:WerFault.exe:identity of the faulting process'
            Host = 'any faulting process, including elevated ones, via WER' }
    }
    function _Meta([string]$Source) {
        if ($hostMap.ContainsKey($Source)) { return $hostMap[$Source] }
        return $shell
    }

    # The host process in words, for the state of one load point.
    function _HostText($Rec, $Meta, [bool]$Only32) {
        if ($Rec.State -eq 'off') { return "$($Meta.Exe), but not at present: $($Rec.Why)" }
        $text = $Meta.Host
        if ($Only32) { $text = '32-bit processes that show shell items, menus or file dialogs, as the logged-on user' }
        if ($Rec.State -eq 'unsure') { $text = "$($Meta.Exe), if it loads this entry ($($Rec.Why))" }
        if ($Rec.Scope -eq 'user') { $text = "$text (registered for the scanning user only)" }
        return $text
    }

    # Severity and confidence of "a standard user decides which code is loaded here".
    # A shell extension in HKLM is loaded for every user who logs on, administrators included.
    function _Grade($Rec, $Meta) {
        if ($Rec.State -eq 'off' -or $Rec.Scope -eq 'user') {
            $conf = 'Confirmed'
            if ($Rec.State -eq 'unsure') { $conf = 'Inferred' }
            return @{ Sev = 'LOW'; Conf = $conf }
        }
        if ($Rec.State -ne 'unsure') { return @{ Sev = 'HIGH'; Conf = 'Confirmed' } }
        if ($Meta.Class -eq 'system') { return @{ Sev = 'HIGH'; Conf = 'Inferred' } }
        return @{ Sev = 'MEDIUM'; Conf = 'Inferred' }
    }

    # Declared out here, not inside the else: the census block below reads it on both
    # branches, and the module deliberately runs without Set-StrictMode, so an undefined
    # $suppressed would silently compare as $null instead of failing loudly.
    $suppressed = 0

    if (-not $attribute) {
        New-TcpkSkippedFinding -RuleId 'loadpoint.app-registered' `
            -Title 'Registry load-point attribution skipped: -Path is a system-wide directory' `
            -Reason ("-Path resolved to '$root', which is a system or profile root. Attribution " +
                'works by testing whether a load point''s DLL sits inside the audited ' +
                'application''s install tree, and with a root this broad every unrelated ' +
                'load point would match. Re-run with the application''s own install directory. ' +
                'The census below still enumerates what is registered.')
    } else {
        $groups = [ordered]@{}
        foreach ($r in $records) {
            if (-not $r.InTree -and -not $r.Twin) { continue }
            $gk = "$((_Meta $r.Source).Group)|$($r.Dll)".ToLowerInvariant()
            if (-not $groups.Contains($gk)) { $groups[$gk] = New-Object 'System.Collections.Generic.List[object]' }
            $groups[$gk].Add($r)
        }
        $reported = 0
        foreach ($regs in @($groups.Values)) {
            # 'continue', not 'break': the remainder still has to be counted so the
            # truncation can be reported instead of vanishing.
            if ($reported -ge $MaxKeys) { $suppressed++; continue }
            $reported++

            # The registration with the widest effect speaks for the DLL.
            $r = $null
            foreach ($want in 'active|machine', 'unsure|machine', 'active|user', 'unsure|user', '') {
                foreach ($x in $regs) { if (-not $r -and (-not $want -or "$($x.State)|$($x.Scope)" -eq $want)) { $r = $x } }
            }
            $meta = _Meta $r.Source
            $hostText = _HostText $r $meta ($views[0] -eq '64' -and $meta.Group -eq 'shell extension' -and @($regs | Where-Object { $_.View -eq '64' }).Count -eq 0)
            $families = @($regs | ForEach-Object { $_.Source } | Select-Object -Unique)
            $kind = $families[0]
            if ($families.Count -gt 1) { $kind = $meta.Group }
            $ids = @{}
            foreach ($x in $regs) { $ids["$($x.Source)|$($x.Id)"] = $x.Count }
            $keys = ($ids.Values | Measure-Object -Sum).Sum
            $where = 'a DLL inside the audited application''s install tree'
            $via = 'attribution=path'
            if (-not $r.InTree) {
                $where = 'a DLL in a Windows directory that is byte-identical to a file the audited application ships'
                $via = "attribution=sha256-twin; twin=$(ConvertTo-TcpkEvidenceText $r.Twin)"
            }
            $keyText = ConvertTo-TcpkEvidenceText $r.KeyPath
            $dllText = ConvertTo-TcpkEvidenceText $r.Dll
            $tokens = "loader=$($meta.Loader); loader-class=$($meta.Class); load-state=$($r.State); $via"

            # A file on a share is never opened, not even to see whether it is there.
            $remote = [bool](Get-TcpkPathLocality -Path $r.Dll).IsNetwork
            $exists = (-not $remote -and (Test-Path -LiteralPath $r.Dll -PathType Leaf))
            $present = "$exists"
            if ($remote) { $present = 'not-checked' }
            # Test-Path also says "not there" for a file in a directory the scanner may not read.
            elseif (-not $exists -and (Get-TcpkServiceDllFileState -Path $r.Dll) -eq 'unreadable') { $present = 'unread' }

            # INFO in every family, loaded or not: a registration is no weakness. Who can replace
            # the DLL or change the value is graded below (loadpoint.writable, loadpoint.key-writable).
            # Only the print and credential readers record the key that names the DLL (NameKey),
            # so only they can give loadpoint.key-writable.
            $graded = 'Whether a standard user can replace the DLL is reported as loadpoint.writable'
            if (@($regs | Where-Object { $_.NameKey }).Count) {
                $graded += ', and whether they can change the value that names it as loadpoint.key-writable.'
            } elseif ($meta.Group -eq 'shell extension') {
                $graded += '. The CLSID key that names it is not read here; that is left to Test-TcpkComHijack.'
            } else {
                $graded += '. The registry key that names it is not read.'
            }
            New-TcpkFinding -Module 'os' -RuleId 'loadpoint.app-registered' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "App-registered $kind load point: $(Get-TcpkWinPathLeaf $r.Dll)" `
                -File $r.Dll `
                -Evidence ("key=$keyText; entry=$(ConvertTo-TcpkEvidenceText $r.Entry); registered-value=$(ConvertTo-TcpkEvidenceText $r.Raw); " +
                    "resolved=$dllText; dll-present=$present; loaded-by=$hostText; $tokens; " +
                    "families=$($families -join ','); registrations=$keys") `
                -Cwe @('CWE-427') `
                -AttributionBasis 'established-footprint' -Subject $r.Dll `
                -Description ('This registry load point resolves to ' + $where + ', so the file ' +
                    'Windows is told to load is one the vendor ships. Host process: ' +
                    $hostText + '. That is attack surface the vendor ' +
                    'owns: any memory-safety or logic bug in the DLL is reachable from that host ' +
                    'process, and the registration itself is a persistence and code-injection ' +
                    'primitive if an attacker can influence what the entry points at. Two limits ' +
                    'on this finding: the check reads registration state from the registry only ' +
                    'and does not observe the host process loading the DLL, and the tie to the ' +
                    'application shows whose file it is, not which installer wrote the registry ' +
                    'value. The registration alone is INFO. ' + $graded) `
                -Fix ('Confirm the load point is genuinely required. If it is, keep the DLL and its ' +
                    'directory writable only by SYSTEM and Administrators, sign the DLL, and remove ' +
                    'the registration on uninstall. If it is not required, do not register it.')

            # The value that names the DLL: whoever can change it needs no access to the file.
            # One server key can serve a provider that is disabled and a filter that is not, so the
            # entry that is loaded is asked first and grades the key.
            $asked = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($x in @(foreach ($s in 'active', 'unsure', 'off') { $regs | Where-Object { $_.State -eq $s } })) {
                if (-not $x.NameKey -or -not $asked.Add("$($x.View)|$($x.NameKey)")) { continue }
                $kg = Get-TcpkKeyWriteGrants -Key $x.NameKey -View $x.View -Need 'SetValue'
                if (-not $kg.Ok) { $keyUnread.Add("$($x.NameKey) ($($kg.Error))"); continue }
                # AnchorIsKey is false when the key went away since it was read: nothing to change.
                if (-not $kg.AnchorIsKey -or -not @($kg.Grants).Count) { continue }
                $g = _Grade $x $meta
                $kHost = _HostText $x $meta $false
                $kTok = "loader=$($meta.Loader); loader-class=$($meta.Class); load-state=$($x.State)"
                if ($x.State -eq 'active') { $kTok = "$kTok; boundary=true" }
                New-TcpkFinding -Module 'os' -RuleId 'loadpoint.key-writable' `
                    -Severity $g.Sev -Confidence $g.Conf `
                    -Title "Registry value that names a $($x.Source) DLL can be changed by a standard user: $(ConvertTo-TcpkEvidenceText $x.Entry 120)" `
                    -File $x.NameKey `
                    -Evidence ("key=$(ConvertTo-TcpkEvidenceText $x.NameKey); value=$($x.NameValue); view=$($x.View); resolved=$dllText; " +
                        "grants=$(ConvertTo-TcpkEvidenceText (@($kg.Grants | Select-Object -First 4) -join ' , ')); loaded-by=$kHost; $kTok; $via") `
                    -Cwe @('CWE-732', 'CWE-427') `
                    -AttributionBasis 'established-footprint' -Subject $x.NameKey `
                    -Description ("The value $($x.NameValue) of this key names the DLL that the audited application registered. " +
                        'A standard user can change the value, or take the right to change it, and name another file. ' +
                        "No access to the DLL is needed. Host process: $kHost. It reads the value when it starts. " +
                        'The key DACL was read on this host; the load was not observed.') `
                    -Fix 'Remove the write access of standard users from this registry key. Vendor setup code should create it with the permissions inherited from its parent.'
            }

            if ($remote) { $aclUnread.Add("$($r.Dll) (network path, not opened)"); continue }
            if ($present -eq 'unread') { $aclUnread.Add($r.Dll); continue }
            $acc = _DllAccess $r.Dll $exists
            if ($acc.Unread) { $aclUnread.Add($r.Dll) }
            if (-not $acc.How) { continue }
            if ($acc.Stock) {
                Write-Verbose "Test-TcpkRegistryLoadPoints: $($r.Dll): files can be added beside it by the Windows default ACL only, not reported"
                continue
            }

            $can = 'A standard user can overwrite the registered DLL, or delete it and create another ' +
                'under its name. Host process: ' + $hostText + '.'
            if ($acc.How -eq 'create') {
                $can = 'The registered DLL is missing and a standard user can create it. Host process: ' + $hostText + '.'
            } elseif ($acc.How -eq 'plant') {
                $own = 'but cannot replace the DLL itself'
                if ($acc.Unread) { $own = 'and whether the DLL itself can be replaced was not read' }
                $can = 'A standard user can add files to the directory of the registered DLL, ' + $own +
                    '. A planted file reaches the host process only when the DLL ' +
                    'loads it by name from this directory, which was not measured, or when the DLL is ' +
                    'removed later. Host process: ' + $hostText + '.'
            }
            $g = _Grade $r $meta
            # Adding a file beside the DLL is weaker than replacing it: one step down, as
            # Test-TcpkServiceDll does.
            if ($acc.How -eq 'plant') { $g.Sev = @{ HIGH = 'MEDIUM'; MEDIUM = 'LOW'; LOW = 'INFO' }[$g.Sev] }
            if ($meta.Class -eq 'system' -and $r.State -eq 'active' -and $acc.How -ne 'plant') { $tokens = "$tokens; boundary=true" }

            New-TcpkFinding -Module 'os' -RuleId 'loadpoint.writable' `
                -Severity $g.Sev -Confidence $g.Conf `
                -Title "App-registered $kind load point is plantable: $(Get-TcpkWinPathLeaf $r.Dll)" `
                -File $r.Dll `
                -Evidence ("key=$keyText; resolved=$dllText; dll-present=$exists; " +
                    "file-grants=[$($acc.File)]; dir-grants=[$($acc.Dir)]; how=$($acc.How); loaded-by=$hostText; $tokens") `
                -Cwe @('CWE-732', 'CWE-427') `
                -AttributionBasis 'established-footprint' -Subject $r.Dll `
                -Description ('This load point resolves to ' + $where + '. ' + $can +
                    ' Rights that a deny entry takes away are not counted, and neither are entries ' +
                    'that apply only to files created later.') `
                -Fix ('Restrict the DLL and its containing directory to SYSTEM and Administrators. ' +
                    'A load point must never point into a directory a standard user can write.')
        }
    }

    # --- Census ------------------------------------------------------------------
    # out-of-tree / unresolved are computed over the PROCESSED records, not over the exact
    # enumeration counts -- resolving an entry is what tells you which bucket it belongs
    # in, and resolution is what -MaxKeys caps. The exact per-family enumeration counts are
    # reported alongside as entries=, and cap-hit families are named, so a capped run
    # cannot be mistaken for a complete one. The sample list is capped separately so a
    # machine with hundreds of shell extensions cannot balloon the evidence string.
    $sample = New-Object 'System.Collections.Generic.List[string]'
    $outOfTree = 0
    $unresolved = 0
    # A handler has one record per hive and view that holds its CLSID, and is one entry here.
    foreach ($r in $records) {
        $e = "$($r.Source)|$($r.Id)"
        if ($counted.Contains("tree|$e") -or $counted.Contains("twin|$e")) { continue }
        if (-not $counted.Contains("resolved|$e")) { if ($counted.Add("none|$e")) { $unresolved++ }; continue }
        if (-not $r.Dll -or -not $counted.Add("out|$e")) { continue }
        $outOfTree++
        if ($sample.Count -lt 12) {
            $sample.Add("$($r.Source):$(Get-TcpkWinPathLeaf $r.Dll)")
        }
    }
    $perSource = @()
    $entriesTotal = 0
    $examined = 0
    $cappedSources = @()
    foreach ($key in $stats.Keys) {
        $s = $stats[$key]
        $entriesTotal += [int]$s.Entries
        $examined += [int]$s.Processed
        $line = "$($s.Source) entries=$($s.Entries) processed=$($s.Processed) resolved=$($s.Resolved) in-tree=$($s.InTree)"
        if ($s.Twin) { $line += " hash-twin=$($s.Twin)" }
        # -eq $true, not if($s.Capped): keep the comparison explicit so this cannot rot
        # into a truthiness test if the field ever becomes a string.
        if ($s.Capped -eq $true) { $line += ' CAPPED'; $cappedSources += $s.Source }
        $perSource += $line
    }
    $sampleText = 'none'
    if ($sample.Count -gt 0) { $sampleText = ($sample -join ', ') }
    $cappedText = 'none'
    if ($cappedSources.Count -gt 0) { $cappedText = ($cappedSources -join ',') }

    New-TcpkFinding -Module 'os' -RuleId 'loadpoint.census' `
        -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "Registry DLL load-point census: $entriesTotal registered, $examined examined, $outOfTree outside the audited tree" `
        -File $root `
        -Evidence (($perSource -join ' | ') +
            "; entries-total=$entriesTotal; processed-total=$examined; " +
            "out-of-tree=$outOfTree; unresolved=$unresolved; " +
            "attribution-enabled=$attribute; max-keys=$MaxKeys; capped-families=$cappedText; " +
            "sample(max 12)=$sampleText") `
        -Cwe @('CWE-427') `
        -Description ('Context, not a finding. These registry families exist to make some ' +
            'other process load a DLL, and they are machine-wide: most entries belong to Windows ' +
            'or to unrelated software, and the audited vendor cannot fix them. They are counted ' +
            'here so the report shows what was examined, while only load points resolving inside ' +
            'the audited install tree, or to a copy of one of its files in a Windows directory ' +
            '(hash-twin), are raised as individual findings. "entries" is the exact ' +
            'number of registrations enumerated; "processed" is how many of them were resolved ' +
            'and ACL-checked before the -MaxKeys cap, a shell handler counting once for all its ' +
            'file types, so out-of-tree and unresolved are counts ' +
            'over the processed set, not over every entry. A family listed in capped-families ' +
            'was truncated: raise -MaxKeys to cover it. "unresolved" counts ' +
            'entries whose DLL reference could not be turned into a path (an unregistered CLSID, ' +
            'or a bare name outside the System32 convention); those cannot be attributed either ' +
            'way.') `
        -Fix 'No action. Review the sampled entries manually if the host is expected to be clean.'

    if ($suppressed -gt 0) {
        New-TcpkSkippedFinding -RuleId 'loadpoint.app-registered' `
            -Title 'Registry load-point findings truncated by -MaxKeys' `
            -Reason ("$suppressed registered DLL(s) of the application were found but not emitted: -MaxKeys is " +
                "$MaxKeys and that many findings were already reported. Silence on those entries " +
                'is a cap, not a clean result. Re-run with a higher -MaxKeys to see them all.')
    }

    if ($aclUnread.Count -gt 0) {
        New-TcpkSkippedFinding -RuleId 'loadpoint.acl-unreadable' `
            -Title "Registered DLLs whose ACL could not be read: $($aclUnread.Count)" `
            -Reason ("The ACL of $($aclUnread.Count) registered DLL(s) or of their directory was not read, so " +
                'whether a standard user can replace or create them was not settled. This is not a clean ' +
                'result. First 10: ' + (@($aclUnread | Select-Object -First 10) -join '; ') + '. Re-run elevated.')
    }

    if ($keyUnread.Count -gt 0) {
        New-TcpkSkippedFinding -RuleId 'loadpoint.key-acl-unreadable' `
            -Title "Registry keys of registered DLLs whose ACL could not be read: $($keyUnread.Count)" `
            -Reason ("The ACL of $($keyUnread.Count) registry key(s) that name a DLL of the application was not read, so " +
                'whether a standard user can point them at another file was not settled. This is not a clean ' +
                'result. First 10: ' + (@($keyUnread | Select-Object -First 10) -join '; ') + '. Re-run elevated.')
    }

    if ($unreadStat.Total -gt 0) {
        $shown = @($unread | Select-Object -First 10)
        New-TcpkSkippedFinding -RuleId 'loadpoint.census' `
            -Title 'Registry load-point enumeration incomplete' `
            -Reason ("$($unreadStat.Total) registry location(s) could not be read, so the census " +
                'undercounts and an in-tree load point registered under one of them would be ' +
                'missed. Unreadable (first 10 of ' + $unreadStat.Total + ', list retained up to ' +
                '50): ' + ($shown -join '; ') +
                '. Re-run elevated if these are HKLM\SYSTEM keys.')
    }
}
