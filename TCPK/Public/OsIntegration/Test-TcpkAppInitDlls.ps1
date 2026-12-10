function Test-TcpkAppInitDlls {
<#
.SYNOPSIS
    C25. AppInit_DLLs and AppCertDlls global injection registrations (read-only).

.DESCRIPTION
    Two legacy Windows mechanisms load an arbitrary DLL into processes without the
    process asking for it:

      AppInit_DLLs   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows
                     Every DLL listed there is loaded into every process that links
                     user32.dll, gated by LoadAppInit_DLLs and (since Windows 8)
                     RequireSignedAppInit_DLLs. On a 64-bit OS both the 64-bit and
                     the 32-bit (WOW6432Node) registry view are read, because they
                     govern processes of different bitness independently. On a
                     32-bit OS the two views are the same physical key, so only one
                     is read and findings are not emitted twice.

      AppCertDlls    HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls
                     Every DLL listed there is loaded into every process that calls
                     the CreateProcess family. Not gated by Secure Boot.

    ATTRIBUTION. Findings are split deliberately, because these are not the same
    kind of problem:

      VENDOR-REPORTABLE  a configured AppInit or AppCert DLL that lives inside the
                         audited application's install directory, or a System32 DLL
                         that is byte-identical (SHA256) to one the application
                         ships. The application registered itself as a global
                         injection point, so other processes on the machine load
                         vendor code. That is the vendor's own design decision and
                         the vendor can remove it. A DLL whose FILE NAME matches
                         -NameLike is reported the same way but only as a lead
                         (Confidence Inferred): a name is not proof of origin.

      ENVIRONMENT STATE  everything else, always INFO. Populating these keys
                         requires ADMIN, AppInit_DLLs is neutralised by default when
                         Secure Boot is on, and Microsoft has deprecated it. The
                         audited application's vendor cannot fix a populated
                         AppInit_DLLs and it is NOT an application defect. It is
                         recorded because a populated key on an audited machine means
                         the target process, along with every other process on the
                         box, is being injected right now, which is a compromise
                         indicator worth surfacing. The finding text says this in
                         plain words so nobody files it against the vendor.

    SEVERITY of a vendor-reportable DLL. The registration alone is MEDIUM when Windows
    loads the list and LOW when it does not (LoadAppInit_DLLs is not 1, or Secure Boot is
    on). It is HIGH, with Evidence boundary=true, only when a standard user can overwrite
    the DLL, replace it through its directory or create it while it is missing, and the
    loader accepts an unsigned file (RequireSignedAppInit_DLLs = 0; AppCertDlls has no
    such check). A DLL a standard user controls is MEDIUM while a signature is required or
    the requirement is unknown, and LOW while the list is not loaded.

    LIMITS, stated so the docstring does not overstate the code:
      * Reads the registry only. It does not enumerate loaded modules in any
        process, so it does not prove that a listed DLL was actually mapped into
        the target. It proves the machine is configured to map it.
      * RequireSignedAppInit_DLLs is often absent. When absent the effective value
        is an OS default (0 on Windows 7 and earlier, 1 on Windows 8 and later),
        derived from the CurrentBuildNumber value. When Windows loads the list, a
        finding that rests on that inferred value is marked Confidence = Inferred
        rather than Confirmed; when the list is not loaded the inference does not
        affect the verdict and the finding stays Confirmed. If the build cannot be
        read, the requirement is reported as unknown and never used to raise severity.
      * Secure Boot state comes from Confirm-SecureBootUEFI, which is unavailable
        on BIOS machines and on some SKUs. Unknown is reported as unknown and never
        used to lower severity.
      * Writability is decided by SID and access mask on the object itself: an
        InheritOnly ACE does not count and a deny ACE is subtracted. An existing DLL
        counts when it can be overwritten, or deleted and re-created through its
        directory. A missing DLL counts when it can be created, including when its
        directory is missing too and can be created. When an ACL cannot be read the
        evidence says acl=unread; that is not evidence that the path is locked down.
      * A bare name is looked up in the System32 directory of the processes the
        registry view governs (SysWOW64 for the 32-bit view). When it is not there the
        DLL search goes on to other directories, which this check does not follow: the
        entry is listed as unresolved in the evidence and nothing more is claimed.
      * Windows splits AppInit_DLLs at spaces as well as commas. An entry that is a
        path with a space in it is read here as one path, and findings about it are
        Inferred, because Windows does not load it as written.
      * The signature of a listed DLL is not checked. When Windows requires one, or the
        requirement is unknown, whether it loads the DLL is open: appinit.configured and
        appinit.app-registers-dll are then Inferred.
      * At most 32 AppInit entries and 32 AppCert values are RESOLVED, ACL-checked
        and attributed per key. The exact entry count is reported separately from
        that sample and is what severity is decided from, but an entry past the cap
        is counted only: it is not resolved, not ACL-checked and not attributed to
        the vendor. A key with more than 32 entries is already anomalous and the
        evidence states "showing N" so the truncation is visible.
      * If one registry view cannot be opened while another can, the check reports
        which views it actually read. A clean result from this check covers only the
        views named in its evidence.

    Read-only. Opens registry keys for read and calls Get-Acl. Nothing is modified.

.PARAMETER Path
    Optional install directory of the audited application. A configured DLL that
    resolves underneath it, or a System32 DLL identical to a file in it, is reported as
    vendor-attributable instead of as environment state.

.PARAMETER NameLike
    Optional vendor/package substrings. A configured DLL whose FILE NAME matches one
    is reported as a lead against the vendor. The match is deliberately restricted to
    the file name: matching the whole path would attribute an unrelated machine-wide
    DLL to the audited vendor whenever a term happened to appear in a directory
    component (a user profile name, a temp folder, an unrelated product folder).
    Directory-level attribution is the job of -Path, which is anchored.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [string]$Path,
        [string[]]$NameLike = @()
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkAppInitDlls')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $terms = Get-TcpkNameTerms -NameLike $NameLike

    # The tree a DLL has to sit in to be the vendor's. Empty when -Path is missing or is a
    # system-wide directory, which would claim every DLL on the machine.
    $appDir = Get-TcpkLoadPointRoot -Path $Path
    if ($appDir -and (Test-TcpkLoadPointRootTooBroad -Root $appDir)) {
        Write-Verbose "Test-TcpkAppInitDlls: -Path '$appDir' is a system-wide directory, attribution is off"
        $appDir = ''
    }

    # Bounds. A sane machine has 0-2 entries; these caps only stop a hostile or
    # corrupt value from ballooning the run. Exact counts are kept separately from
    # the capped sample lists so severity is never decided from a truncated view.
    $maxEntries = 32

    # One registered DLL, judged: where it is for a process of this bitness, what a standard
    # user can do to it, and whether it is the target's.
    #   Owner   vendor (path or SHA256 twin) | name (only -NameLike matched) | none
    function _Judge([string]$entry, [string]$kind, [string]$bits) {
        $t = Resolve-TcpkAppInitEntry -Entry $entry -Kind $kind -Bitness $bits
        $g = Get-TcpkLoadTargetGrants -Target $t
        $sa = Resolve-TcpkLoadPointBasis -Target $t -Root $appDir -Bitness $bits
        $owner = 'none'
        # A bare name System32 does not hold names no file, so there is nothing to attribute.
        $phantom = ($t.IsBare -and $g.State -eq 'absent')
        if ($sa.Established) { $owner = 'vendor' }
        # -AppDir '': the directory question is answered above on the normalised path, so what
        # is left to ask is the file name.
        elseif (-not $phantom -and (Test-TcpkAppInitVendorOwned -Resolved "$($t.Path)" -Entry $entry -AppDir '' -Terms $terms)) { $owner = 'name' }
        [pscustomobject]@{ Entry = $entry; Target = $t; Grants = $g; Basis = $sa; Owner = $owner; Phantom = $phantom }
    }

    # Evidence tokens both halves share: the state of the file, and the grant when there is one.
    function _TargetEvidence($j) {
        $g = $j.Grants
        $e = New-Object 'System.Collections.Generic.List[string]'
        $e.Add("target-state=$($g.State)")
        if ($j.Target.Detail) { $e.Add("detail=$(ConvertTo-TcpkEvidenceText $j.Target.Detail)") }
        if (($g.State -eq 'present' -or $g.State -eq 'absent') -and -not $g.AclOk) { $e.Add('acl=unread') }
        $e.Add("attribution=$($j.Basis.Via)")
        if ($j.Basis.Twin) { $e.Add("twin=$(ConvertTo-TcpkEvidenceText $j.Basis.Twin)") }
        if ($g.How) {
            $e.Add("how=$($g.How)")
            $e.Add("item=$($g.Item)")
            if ($g.Item -eq 'dir') { $e.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object)") }
            $shown = @($g.Grants | Select-Object -First 4)
            $txt = $shown -join ' , '
            # Capped at 4: say so, or a reader takes the sample for the complete set.
            if (@($g.Grants).Count -gt $shown.Count) { $txt += " (+$(@($g.Grants).Count - $shown.Count) more)" }
            $e.Add("grants=$(ConvertTo-TcpkEvidenceText $txt 600)")
        }
        return ($e.ToArray() -join '; ')
    }

    # --- OS build, used only to explain an ABSENT RequireSignedAppInit_DLLs ------
    $buildNum = -1
    try {
        $cv = Get-TcpkRegValueRaw -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'CurrentBuildNumber'
        if ($cv.Ok -and $cv.Found) { $buildNum = [int]"$($cv.Value)" }
    } catch { $buildNum = -1 }

    # --- Secure Boot. Unknown stays unknown and never lowers a severity ----------
    # $null = could not determine (BIOS machine, cmdlet absent, access denied).
    $secureBoot = $null
    if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
        try { $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $secureBoot = $null }
    }
    $sbText = 'unknown'
    if ($secureBoot -eq $true)  { $sbText = 'on' }
    if ($secureBoot -eq $false) { $sbText = 'off' }

    # --- Registry views ---------------------------------------------------------
    # On a 64-bit OS the native key and WOW6432Node govern 64-bit and 32-bit
    # processes independently, so both are read, and each list is resolved with the
    # bitness of the processes it governs. A 32-bit OS has one view.
    $aiKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    $views = @()
    foreach ($rec in @(Get-TcpkRegKeyBothViews -Key $aiKey -ValueName 'AppInit_DLLs', 'LoadAppInit_DLLs', 'RequireSignedAppInit_DLLs')) {
        foreach ($b in @($rec.Bitnesses)) {
            $label = '64-bit view'
            if ($b -eq '32') { $label = '32-bit view (WOW6432Node)' }
            if ("$($rec.View)" -eq 'single') { $label = '32-bit OS (single view)' }
            $views += [pscustomobject]@{ Label = $label; Bits = "$b"; Read = $rec }
        }
    }

    $anyKeyRead   = $false
    $anyConfigured = $false
    # Which views were actually opened. A clean result must name only the views it
    # really read: claiming "empty in 64-bit view, 32-bit view" when the second view
    # was denied is exactly the silence-mistaken-for-clean case this check exists to
    # avoid.
    $readLabels   = @()
    $unreadLabels = @()

    foreach ($v in $views) {
        if (-not $v.Read.Ok) {
            $unreadLabels += $v.Label
            continue
        }
        $anyKeyRead = $true
        $readLabels += $v.Label

        $keyPath = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows ($($v.Label))"

        $rawAppInit = ''
        $rawKind    = 'String'
        $loadFlag   = -1
        $reqRaw     = $null
        foreach ($val in @($v.Read.Values)) {
            switch ("$($val.Name)") {
                'AppInit_DLLs'              { $rawAppInit = "$($val.Value)"; $rawKind = "$($val.Kind)" }
                'LoadAppInit_DLLs'          { try { $loadFlag = [int]$val.Value } catch { $loadFlag = -1 } }
                'RequireSignedAppInit_DLLs' { $reqRaw = $val.Value }
            }
        }

        $entries = @(Split-TcpkAppInitValue -Raw $rawAppInit)
        if (-not $entries.Count) { continue }
        $anyConfigured = $true

        $entryCount   = $entries.Count
        $sampleEntries = @($entries | Select-Object -First $maxEntries)

        # Effective signing requirement. Explicit value wins; an absent value is an
        # OS default, and that inference is carried into the finding confidence.
        $reqEffective = -1
        $reqSource    = 'unknown (RequireSignedAppInit_DLLs absent and OS build unreadable)'
        $reqInferred  = $false
        if ($null -ne $reqRaw) {
            try { $reqEffective = [int]$reqRaw } catch { $reqEffective = -1 }
            $reqSource = "explicit value $reqEffective"
        } elseif ($buildNum -ge 9200) {
            $reqEffective = 1
            $reqInferred  = $true
            $reqSource    = "absent; OS default 1 on build $buildNum (Windows 8+)"
        } elseif ($buildNum -gt 0) {
            $reqEffective = 0
            $reqInferred  = $true
            $reqSource    = "absent; OS default 0 on build $buildNum (Windows 7 and earlier)"
        }

        # Judge entries once; reused by the per-entry findings below.
        $judged = @(foreach ($e in $sampleEntries) { _Judge $e $rawKind $v.Bits })
        # Named in the evidence only: no path, or a bare name System32 does not hold.
        $unrooted = @($judged | Where-Object { $_.Phantom -or $_.Target.Status -eq 'unresolved' })
        $vendorHit = @($judged | Where-Object { $_.Owner -eq 'vendor' } | Select-Object -First 1)

        # Windows loads the list only with LoadAppInit_DLLs = 1, and with Secure Boot on
        # Windows 8+ ignores it entirely. Unknown Secure Boot state changes nothing.
        $live = ($loadFlag -eq 1 -and $secureBoot -ne $true)
        # Loader fact (documented): with RequireSignedAppInit_DLLs = 1 only a signed DLL is
        # loaded. The signature is not checked here, so unless 0 was measured or is the OS
        # default, whether a listed DLL is loaded stays open. A default is an inference too.
        $sigOpen = ($live -and $reqEffective -ne 0)
        $loadInferred = ($sigOpen -or ($live -and $reqInferred))
        $reqText = "$reqEffective"
        if ($reqEffective -lt 0) { $reqText = 'unknown' }
        $sigNote = "Windows loads the list on this host, but refuses an unsigned DLL when a signature is required ($reqSource). "

        # Severity of a registration that is the target's: MEDIUM when it is loaded, LOW when
        # it is only listed. The list of somebody else is INFO. Writing the key needs admin, so
        # a populated list is not HIGH by itself; a DLL a standard user controls is (below).
        $regSev = 'LOW'
        if ($live) { $regSev = 'MEDIUM' }
        $sev = 'INFO'
        $cfgBasis = 'unproven'
        $cfgSubject = $keyPath
        if ($vendorHit.Count) {
            $sev = $regSev
            $cfgBasis = "$($vendorHit[0].Basis.Basis)"
            $cfgSubject = "$($vendorHit[0].Basis.Subject)"
        }

        $sbNote = "Secure Boot: $sbText."
        if ($secureBoot -eq $true) {
            $sbNote = 'Secure Boot is ON, so Windows 8+ ignores AppInit_DLLs entirely.'
        }

        $conf = 'Confirmed'
        if ($loadInferred) { $conf = 'Inferred' }

        # An absent LoadAppInit_DLLs means 0, i.e. the list is configured but nothing
        # is loaded from it. Spell that out rather than printing the -1 sentinel.
        $loadText = "$loadFlag"
        if ($loadFlag -lt 0) { $loadText = 'absent (OS default 0, list not loaded)' }

        # Title is bounded: a hostile value could otherwise put kilobytes into it.
        $entryText = ($sampleEntries -join ' | ')
        if ($entryText.Length -gt 120) { $entryText = $entryText.Substring(0, 120) + '...' }

        # Evidence carries the raw value, but bounded: a registry string can be very
        # large and the exact entry count above is what the severity was decided from.
        $rawShown = ConvertTo-TcpkEvidenceText $rawAppInit 512

        $ev = "AppInit_DLLs=$rawShown; entries=$entryCount (showing $($sampleEntries.Count)); " +
              "LoadAppInit_DLLs=$loadText; RequireSignedAppInit_DLLs: $reqSource; SecureBoot=$sbText"
        if ($unrooted.Count) {
            # Bounded for the same reason as the raw value above: each unresolved entry
            # is attacker-influenced text straight out of the registry.
            $unrootedText = ConvertTo-TcpkEvidenceText (@($unrooted | ForEach-Object { $_.Entry }) -join ', ') 512
            $ev += "; unresolved ($($unrooted.Count) of $($sampleEntries.Count) shown entries name no file in a known " +
                   "place, the DLL search at load time decides): $unrootedText"
        }

        $cfgWhy = 'It is reported because a populated key means the target process is being injected on this host. '
        if ($sigOpen) { $cfgWhy = $sigNote + 'The signatures were not checked. Every DLL it accepts is injected into the target process. ' }
        if (-not $live) { $cfgWhy = 'Windows does not load the list on this host at present (LoadAppInit_DLLs is not 1, or Secure Boot is on). ' }
        $cfgOwner = ('This is MACHINE STATE, NOT A DEFECT IN THE AUDITED APPLICATION: writing this key ' +
                'requires administrative rights, the mechanism is deprecated by Microsoft, and the ' +
                'application vendor cannot remove the entry or defend against it. ' + $cfgWhy +
                'Treat an entry nobody deliberately installed as a compromise indicator. ')
        if ($vendorHit.Count) {
            $cfgOwner = ("At least one entry is the audited application's own DLL ($($vendorHit[0].Target.Path)); see " +
                'appinit.app-registers-dll. Entries that are not the application''s are machine state. ')
        }

        New-TcpkFinding -Module 'os' -RuleId 'appinit.configured' `
            -Severity $sev -Confidence $conf `
            -Title "AppInit_DLLs is populated ($($v.Label)): $entryText" `
            -File $keyPath -Evidence $ev `
            -Cwe @('CWE-426', 'CWE-427') `
            -Description ('AppInit_DLLs lists DLLs that Windows loads into every process linking ' +
                'user32.dll, which includes the audited application. ' + $sbNote + ' ' + $cfgOwner +
                'This check reads the registry only; it does not prove the DLL was mapped into a live process.') `
            -AttributionBasis $cfgBasis -Subject $cfgSubject `
            -Fix 'Identify the owner of each listed DLL. If it is not an expected product, clear AppInit_DLLs and investigate how it was set. Otherwise set LoadAppInit_DLLs to 0 and RequireSignedAppInit_DLLs to 1; Microsoft has deprecated this mechanism.'

        foreach ($j in $judged) {
            $resolved = "$($j.Target.Path)"
            if (-not $resolved) { continue }

            # Loader fact (documented): the value is split at spaces and commas, which is why the
            # documentation asks for short file names. A path with a space is not loaded as
            # written, and REG_SZ text with %VAR% may not be expanded: both stay leads.
            $hasSpace = ($j.Entry -match '\s')
            $shaky = ($hasSpace -or $j.Target.ExpansionUnverified)
            $common = "AppInit_DLLs entry '$(ConvertTo-TcpkEvidenceText $j.Entry)' -> $(ConvertTo-TcpkEvidenceText $resolved); " +
                "$(_TargetEvidence $j); LoadAppInit_DLLs=$loadText; RequireSignedAppInit_DLLs=$reqText; SecureBoot=$sbText"
            if ($hasSpace) { $common += '; entry-has-space=true' }

            # VENDOR-REPORTABLE half: the audited application registered itself as a
            # global injection point.
            if ($j.Owner -ne 'none') {
                $rconf = 'Confirmed'
                if ($shaky -or $loadInferred -or $j.Owner -eq 'name') { $rconf = 'Inferred' }
                $rtitle = "Audited application registers a global AppInit_DLLs hook: $resolved"
                $who = 'Unlike the other findings from this check, this one IS attributable to the application vendor. '
                if ($j.Owner -eq 'name') {
                    $rtitle = "AppInit_DLLs entry carries a name of the audited product: $resolved"
                    $who = 'The file name of this DLL matches a name of the audited product, but the file is neither in its ' +
                        'install directory nor identical to a file there. Confirm who installed it before reporting it to the vendor. '
                }
                $effect = 'Windows loads that DLL into every process on the machine that links user32.dll.'
                if (-not $live) {
                    $effect = 'Windows does not load the list on this host at present (LoadAppInit_DLLs is not 1, or Secure Boot is ' +
                        'on). On a host where it is loaded, the DLL goes into every process that links user32.dll.'
                } elseif ($sigOpen) {
                    $effect = $sigNote +
                        'The signature of this DLL was not checked. If Windows accepts it, the DLL goes into every process that links user32.dll.'
                }
                if ($hasSpace) {
                    $effect += ' The entry contains a space, and Windows splits the list at spaces, so it does not load this path as written.'
                }
                New-TcpkFinding -Module 'os' -RuleId 'appinit.app-registers-dll' `
                    -Severity $regSev -Confidence $rconf `
                    -Title $rtitle `
                    -File $keyPath -Evidence $common `
                    -Cwe @('CWE-426', 'CWE-427') `
                    -Description ($who + $effect + ' Any memory-safety or load-order defect in the DLL becomes a ' +
                        'machine-wide defect, and its file and directory ACLs become a machine-wide ' +
                        'code-execution surface.') `
                    -AttributionBasis $(if ($j.Owner -eq 'vendor') { $j.Basis.Basis } else { '' }) -Subject $j.Basis.Subject `
                    -Fix 'Remove the AppInit_DLLs registration. Microsoft deprecated this mechanism; use a supported hooking or detours model scoped to the processes that actually need it.'
            }

            if (-not $j.Grants.How) { continue }

            # HIGH needs a live list that accepts an unsigned file: with RequireSignedAppInit_DLLs
            # = 1 (documented) the loader refuses a DLL that is not signed, so a file a standard
            # user wrote is not loaded unless they can also sign it. An unknown requirement never
            # raises severity. A list Windows does not load crosses no boundary, and turning it on
            # needs admin: LOW. Outside the target the writable file is host state.
            $wsev = 'INFO'
            $wconf = 'Confirmed'
            if ($shaky) { $wconf = 'Inferred' }
            $wtail = ''
            if ($j.Basis.Established) {
                $wsev = 'LOW'
                if ($live) { $wsev = 'MEDIUM' }
                if ($live -and $reqEffective -eq 0 -and -not $hasSpace) {
                    $wsev = 'HIGH'
                    $wtail = '; boundary=true'
                    if ($reqInferred) { $wconf = 'Inferred' }
                }
            }
            # The view is part of the title: triage keeps one finding per rule, file and title, and
            # the same DLL can be listed in both views with only one of them loaded.
            $wtitle = "AppInit_DLLs entry can be replaced by a standard user ($($v.Label)): $resolved"
            if ($j.Grants.How -eq 'create') { $wtitle = "AppInit_DLLs entry is missing and can be created by a standard user ($($v.Label)): $resolved" }
            $wfile = "$($j.Grants.Object)"
            if (-not $wfile) { $wfile = $resolved }
            $scope = ''
            if (-not $j.Basis.Established) {
                $scope = ' The DLL is not in the audited install directory and not identical to a file there, so this is the state ' +
                    'of the host. When the list is loaded it reaches the application too, like every process that links user32.dll.'
            }

            New-TcpkFinding -Module 'os' -RuleId 'appinit.dll-writable' `
                -Severity $wsev -Confidence $wconf `
                -Title $wtitle `
                -File $wfile `
                -Evidence "$common; loader=process:every user32.dll process:its own account; loader-class=elevated$wtail" `
                -Cwe @('CWE-732', 'CWE-427') `
                -Description ('A DLL registered for machine-wide injection sits at a path a standard user ' +
                    'controls. ' + (Format-TcpkLoadTargetHow $j.Grants) + ' When Windows loads the list ' +
                    '(LoadAppInit_DLLs = 1, Secure Boot off, and no signature required), that code runs in ' +
                    'every process that links user32.dll, including elevated ones.' + $scope) `
                -AttributionBasis $j.Basis.Basis -Subject $j.Basis.Subject `
                -Fix 'Restrict the DLL and its directory to SYSTEM and Administrators, or remove the AppInit_DLLs registration entirely.'
        }
    }

    # --- AppCertDlls ------------------------------------------------------------
    # Loaded into every process that calls the CreateProcess family. Not gated by
    # Secure Boot and not gated by a Load flag, so a populated key is always live.
    # No WOW6432Node redirection applies to HKLM\SYSTEM.
    $acRead = Read-TcpkRegKeyRaw -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -View '64'
    # Ok with Exists=$false is a measured absence (the Windows default), not a failed read.
    $acKeyRead = [bool]$acRead.Ok
    $acValues = @(foreach ($p in @($acRead.Values)) {
        if ("$($p.Value)".Trim()) { [pscustomobject]@{ Name = "$($p.Name)"; Value = "$($p.Value)"; Kind = "$($p.Kind)" } }
    })
    $osBits = '32'
    if (Test-TcpkDllResolveOs64) { $osBits = '64' }

    $acTotal = $acValues.Count
    foreach ($ac in ($acValues | Select-Object -First $maxEntries)) {
        $anyConfigured = $true
        $aj = _Judge $ac.Value $ac.Kind $osBits
        # Processes of both bitnesses read this one list. A bare name the 64-bit System32 does
        # not hold can still be a 32-bit DLL in SysWOW64.
        if ($osBits -eq '64' -and $aj.Phantom) {
            $aj32 = _Judge $ac.Value $ac.Kind '32'
            if ($aj32.Grants.State -eq 'present') { $aj = $aj32 }
        }
        $acResolved = "$($aj.Target.Path)"
        $acHow = "$($aj.Grants.How)"

        # Registration alone MEDIUM, a DLL a standard user controls HIGH, somebody else's INFO.
        $acSev = 'INFO'
        $acConf = 'Confirmed'
        $acBasis = 'unproven'
        if ($aj.Owner -eq 'vendor') {
            $acSev = 'MEDIUM'
            if ($acHow) { $acSev = 'HIGH' }
            if ($aj.Target.ExpansionUnverified) { $acConf = 'Inferred' }
            $acBasis = "$($aj.Basis.Basis)"
        } elseif ($aj.Owner -eq 'name') {
            $acSev = 'MEDIUM'
            $acConf = 'Inferred'
            $acBasis = ''
        }

        # Same bound as the AppInit raw value: a REG_SZ can hold ~1 MB and a hostile
        # or corrupt one must not be copied wholesale into the finding.
        $acRawShown = ConvertTo-TcpkEvidenceText $ac.Value 512
        $acResolvedShown = ConvertTo-TcpkEvidenceText $acResolved 512
        if (-not $acResolvedShown) { $acResolvedShown = '(no path)' }

        # A registry value NAME is attacker-influenced too and can be thousands of
        # characters, so it is bounded before it reaches the title or the evidence.
        $acName = ConvertTo-TcpkEvidenceText $ac.Name 120

        $acEv = "$acName=$acRawShown; resolved=$acResolvedShown; values-in-key=$acTotal (processing at most $maxEntries)"
        $acEv += "; $(_TargetEvidence $aj); loader=process:every process that calls CreateProcess:its own account; loader-class=system"
        if ($acSev -eq 'HIGH') { $acEv += '; boundary=true' }

        # Title is bounded for the same reason as the AppInit one.
        $acShown = "$($ac.Value)"
        if ($acShown.Length -gt 120) { $acShown = $acShown.Substring(0, 120) + '...' }

        $acDesc = ('AppCertDlls lists DLLs that Windows loads into every process that calls the ' +
            'CreateProcess family. Unlike AppInit_DLLs this is not disabled by Secure Boot and has ' +
            'no enable flag, so a populated value is live. This is MACHINE STATE, NOT A DEFECT IN ' +
            'THE AUDITED APPLICATION: the key requires administrative rights to write and the ' +
            'application vendor cannot remove or defend against the entry. It is reported because ' +
            'it means the target process is being injected on this host, and because the key is ' +
            'empty on a default Windows install, so any value is worth explaining. This check reads ' +
            'the registry only; it does not prove the DLL was mapped into a live process.')
        if ($aj.Owner -eq 'vendor') {
            $acDesc = ('The audited application registered its own DLL in AppCertDlls, so Windows ' +
                'loads vendor code into every process on this machine that calls the CreateProcess ' +
                'family, SYSTEM services included. This one IS attributable to the vendor: any defect ' +
                'in that DLL becomes a machine-wide defect. ' + (Format-TcpkLoadTargetHow $aj.Grants) +
                ' This check reads the registry and ACLs only; it does not prove the DLL was mapped ' +
                'into a live process.')
        } elseif ($aj.Owner -eq 'name') {
            $acDesc = ('The file name of this AppCertDlls entry matches a name of the audited product, but ' +
                'the file is neither in its install directory nor identical to a file there. Confirm who ' +
                'installed it before reporting it to the vendor. ' + $acDesc)
        } elseif ($acHow) {
            $acDesc = $acDesc + ' ' + (Format-TcpkLoadTargetHow $aj.Grants) + ' That affects every process on this host that starts another one.'
        }

        New-TcpkFinding -Module 'os' -RuleId 'appcert.configured' `
            -Severity $acSev -Confidence $acConf `
            -Title "AppCertDlls is populated: $acName -> $acShown" `
            -File 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' `
            -Evidence $acEv `
            -Cwe @('CWE-426', 'CWE-427') `
            -Description $acDesc `
            -AttributionBasis $acBasis -Subject $(if ($acResolved) { $acResolved } else { "AppCertDlls:$acName" }) `
            -Fix 'Identify the owner of the DLL. If it is not an expected product, remove the value and investigate how it was set. If the application registered it, remove the registration and scope the hook to the processes that need it. Where the DLL path is writable by a low-privileged group, restrict it to SYSTEM and Administrators.'
    }

    # --- Could not read something -> say so rather than implying a clean result --
    # Reported whenever EITHER key set was unreadable, because a partial read is
    # exactly the case where silence would be mistaken for a clean machine.
    if (-not $anyKeyRead -or -not $acKeyRead) {
        $unread = @()
        if (-not $anyKeyRead) { $unread += 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows (AppInit_DLLs)' }
        if (-not $acKeyRead)  { $unread += 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' }
        if ($unreadLabels.Count) { $unread += ('AppInit registry view(s): ' + ($unreadLabels -join ', ')) }
        New-TcpkSkippedFinding -RuleId 'appinit.not-readable' `
            -Title 'Global DLL-injection registry keys could not be read' `
            -Reason ("Could not open: " + ($unread -join '; ') + ". Silence from this check does not mean the machine is clean; re-run with rights to read these keys.")
        return
    }

    # --- Clean: record that the check ran and found nothing ----------------------
    if (-not $anyConfigured) {
        # Only the views that were genuinely opened may be claimed as empty. A view
        # that could not be opened is named as NOT covered, and the clean result
        # drops to Inferred, because it then rests on an incomplete read.
        $viewText  = ($readLabels -join ', ')
        $cleanConf = 'Confirmed'
        $cleanEv   = "AppInit_DLLs empty in: $viewText. AppCertDlls values: 0. Secure Boot: $sbText."
        if ($unreadLabels.Count) {
            $cleanConf = 'Inferred'
            $cleanEv += ' NOT covered by this result (view could not be opened): ' + ($unreadLabels -join ', ') + '.'
        }
        New-TcpkFinding -Module 'os' -RuleId 'appinit.clean' `
            -Severity 'INFO' -Confidence $cleanConf `
            -Title 'No AppInit_DLLs or AppCertDlls injection registrations' `
            -File 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' `
            -Evidence $cleanEv `
            -Cwe @('CWE-426') `
            -Description ('Neither global DLL-injection registration is populated in the registry ' +
                'views this check could read, so the audited process is not being injected through ' +
                'them. Recorded so a silent check is not mistaken for a check that did not run. ' +
                'This describes machine state, not the application. It covers only the views named ' +
                'in the evidence.') `
            -Fix 'No action. Keep LoadAppInit_DLLs at 0 and leave AppCertDlls empty.'
    }
}

# Module-scope helpers for Test-TcpkAppInitDlls. Not exported (the module exports only
# the function whose name matches the file), but reachable from the test suite through
# the module scope so the false-positive boundaries below can be tested directly
# instead of via a registry key no test is allowed to write.

# AppInit_DLLs is historically a SPACE-delimited list; newer builds also accept commas.
# Splitting a space-delimited value blindly destroys any path containing a space
# ("C:\Program Files\vendor\hook.dll" would become two bogus entries, and the second
# one would then be ACL-checked against a path that does not exist). So the space split
# is only accepted when EVERY resulting token still ends in .dll. Otherwise the raw
# value is treated as a single entry, which is the reading that cannot invent a path.
function Split-TcpkAppInitValue {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Raw)

    $v = "$Raw".Trim()
    if (-not $v) { return @() }
    if ($v.Contains(',')) {
        return @($v -split ',' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
    }
    $tokens = @($v -split '\s+' | Where-Object { $_ })
    if ($tokens.Count -le 1) { return @($v.Trim('"')) }
    foreach ($t in $tokens) {
        if ($t -notmatch '(?i)\.dll"?$') { return @($v.Trim('"')) }
    }
    return @($tokens | ForEach-Object { $_.Trim('"') })
}

# The file one AppInit or AppCert entry names, as a process of the given bitness resolves it.
# Returns the Resolve-TcpkLoadPointDll record, not a path: the caller has to tell a bare name
# (IsBare), a network path and an entry that names no file apart. A bare name is looked up in
# that process's System32, the first directory of the search that does not depend on the
# process. The processes of every user load these DLLs, so a per-user variable has no single
# value and stays unresolved, and so does a relative path.
function Resolve-TcpkAppInitEntry {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$Entry,
        [AllowEmptyString()][string]$Kind = 'String',
        [ValidateSet('64', '32')][string]$Bitness = '64'
    )
    return (Resolve-TcpkLoadPointDll -Value $Entry -Kind $Kind -Identity 'none-found' -Bitness $Bitness)
}

# Could this registered DLL belong to the AUDITED APPLICATION rather than to the machine? True
# when the path sits underneath the audited install directory, or when the caller supplied
# -NameLike terms and one of them matches the FILE NAME. With neither an install directory nor
# terms this always returns false, which is the correct default: an unattributed entry must not
# be filed against a vendor who did not put it there. Only the directory half is attribution;
# the check reports a name match as a lead.
#
# FP guard on the term half: the term is matched against the file name only, never the
# whole path. Matching the whole path escalates an unrelated machine-wide hook to a
# HIGH vendor-reportable finding whenever a term happens to occur in a directory
# component -- "C:\Users\acme\AppData\Local\Temp\hook.dll" under -NameLike 'acme' is a
# user profile name, not evidence that the Acme vendor registered the hook. Anchored
# directory attribution is what -Path is for, and it is checked first.
function Test-TcpkAppInitVendorOwned {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$Resolved,
        [AllowNull()][AllowEmptyString()][string]$Entry,
        [AllowNull()][AllowEmptyString()][string]$AppDir,
        [AllowNull()][string[]]$Terms = @()
    )

    $text = "$Resolved"
    if (-not $text) { $text = "$Entry" }
    if (-not $text) { return $false }

    if ($AppDir) {
        # StartsWith rather than -like: an install path can legitimately contain
        # [ or ] or ?, which -like would read as wildcard metacharacters. The trailing
        # separator matters too, so "C:\App" does not claim "C:\AppMalware\evil.dll".
        $dirPrefix = $AppDir.TrimEnd('\') + '\'
        if ($text.StartsWith($dirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $t = @($Terms | Where-Object { $_ -and $_ -ne '*' })
    if ($t.Count) {
        # File name only. Split on both separators by hand rather than calling
        # [System.IO.Path]::GetFileName: that method throws on invalid path
        # characters under .NET Framework, and under PowerShell Core on Linux it
        # does not treat '\' as a separator, which would make this predicate behave
        # differently in the cross-platform test run than it does on the target.
        $leaf = $text
        $cut  = [Math]::Max($text.LastIndexOf('\'), $text.LastIndexOf('/'))
        if ($cut -ge 0 -and $cut -lt ($text.Length - 1)) { $leaf = $text.Substring($cut + 1) }
        if (Test-TcpkTermMatch -Text $leaf -Terms $t) { return $true }
    }
    return $false
}
