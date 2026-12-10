function Test-TcpkDllSideload {
<#
.SYNOPSIS
    Detect DLL side-loading opportunities via known target DLL names.

.DESCRIPTION
    DLL side-loading exploits the Windows loader's search order: when an
    application loads a DLL by name (without a full path), the loader checks
    the application directory first.  Certain DLL names are well-known
    side-loading targets because they are commonly loaded by legitimate
    applications but often not shipped in the app directory:

      version.dll, winmm.dll, dbghelp.dll, dwmapi.dll, uxtheme.dll,
      crypt32.dll, wintrust.dll, profapi.dll, propsys.dll, etc.

    If a first-party PE imports one of these DLLs AND the application
    directory is user-writable, an attacker can drop a proxy DLL that
    forwards all exports to the real system DLL while executing payload code.

    This check identifies:
      1. Known sideload-target DLL imports from first-party PEs where the
         DLL is NOT shipped beside the importer or in the app directory
         (the attacker plants it).
      2. The writability of the directory a planted copy would land in.

    GATING. Every curated name is passed through the shared resolver
    (Resolve-TcpkDllPlantability), the same one Test-TcpkPhantomDlls and the
    other DLL-planting checks use, so two checks never disagree on a name. Only
    an application-directory lead (the name is in System32 but not a KnownDLL,
    so the application directory is searched first) or a phantom lead (the name
    resolves nowhere) is reported. A name the resolver finds not plantable (a
    KnownDLL on the scan host, a System32-only search) or host-resolved (an API
    set contract, a side-by-side assembly the importer manifest declares) is
    never reported, whatever the curated list says. A name shipped beside the
    importer or in the application directory is not reported either: the loader
    takes the shipped copy.

    KNOWNDLL SET. The KnownDLL set is the SCAN HOST's set (live \KnownDlls, then
    the registry key, then a static fallback list), not necessarily the target's.

    LIMIT. KnownDLL names stay not plantable and names a side-by-side dependency
    supplies stay host-resolved even when the importer directory is writable. A
    writable application directory lets an attacker drop a redirection manifest
    or an <exe>.local folder that overrides both, but that directory is already
    its own finding (install-dir and ACL checks), and once it holds the attacker
    can replace the application's own binaries.

    WRITABILITY. Decided per load directory from its ACL, counting only
    low-privileged SIDs (Everyone, Authenticated Users, Users, INTERACTIVE and
    the other low-privileged SIDs Get-TcpkPlantGrants knows). The scanning
    account and the directory owner are not counted. Off Windows, or when the ACL
    cannot be read, writability is reported as not evaluated.

    SEVERITY AND LOADER CONTEXT. Scored per importer by the helper the phantom checks
    use (Get-TcpkDllPlantContext), and the finding takes the strongest importer score:
    HIGH when an importer runs privileged and its load directory is writable by a
    low-privileged principal, or a phantom name reaches a machine PATH directory a
    standard user can write or create; LOW when the name exists in System32 and the
    importer's load directory is not writable; MEDIUM otherwise, including a writable
    load directory with no privileged loader found. When the search for a privileged
    loader was incomplete, a writable load directory stays HIGH and Evidence carries
    loader-lookup=incomplete. Evidence
    carries loader=, loader-class= and loader-host= over all importers, and
    boundary=true only when one importer is both privileged and plantable by a
    standard user. Then loader tokens, plant-dir= and the finding File all name that
    importer. A DLL that svchost.exe, dllhost.exe, WmiPrvSE.exe or mmc.exe loads is scored
    as described in Test-TcpkPhantomDlls: its own folder is a lead without boundary=true.

    WHAT NARROWS THE SEARCH. DependentLoadFlags on an importer (static imports),
    SetDefaultDllDirectories imported by the importer or by every exe known to load it
    (delay imports) and an image-load policy of those exes lower that importer's score
    as described in Test-TcpkPhantomDlls. An importer whose flags leave out the
    application directory and its own folder (0x800), or whose process refuses the
    file, scores LOW and its writable directory does not raise the finding. The label
    of the importer in Evidence carries the tokens, for example
    [dependent-load-flags=0x800]. The rules for .node and .pyd files, for the programs of an
    MSIX package and for directories on a share are described there too.

    SCOPE. Every first-party PE module is examined, not just .exe files:
    DLL-to-DLL side-loading is common, and a shipped DLL importing an
    unshipped sideload target is the same primitive as an EXE doing it.
    Delay-load imports (PE data directory 13) count as well, and are the
    stronger case because they resolve at first call rather than at load.
    Kernel-mode images are skipped: their imports are bound by the kernel image
    loader, not the user-mode search order this check models.

    One finding is emitted per sideload-target DLL, listing the modules that
    import it, rather than one finding per importing module. That keeps the
    count bounded on large applications while still telling the vendor every
    place the name is reachable from.

    Unlike Test-TcpkPhantomDlls (which flags ANY missing import),
    this specifically targets the well-researched sideload DLL names
    used in real-world campaigns (APT29, Lazarus, etc.).

    MITRE ATT&CK T1574.002 (DLL Side-Loading).

.PARAMETER Path
    File or directory to scan.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    Clear-TcpkDllResolveCache

    # Curated side-loading names. shcore.dll is not here: it is a KnownDLL, so a planted copy
    # is never loaded. The resolver below gates every name anyway, so a name that is a KnownDLL
    # on the scan host is dropped even if it is listed.
    $sideloadTargets = @(
        'version.dll','winmm.dll','dbghelp.dll','dwmapi.dll','uxtheme.dll',
        'crypt32.dll','wintrust.dll','profapi.dll','propsys.dll',
        'cryptsp.dll','cryptbase.dll','msasn1.dll','dpapi.dll','rsaenh.dll',
        'ntmarta.dll','ntshrui.dll','srvcli.dll','cscapi.dll','wkscli.dll',
        'netutils.dll','samcli.dll','samlib.dll','logoncli.dll','dxgi.dll',
        'dxcore.dll','d3d11.dll','d3d9.dll','d3d12.dll','d3dcompiler_47.dll',
        'dwrite.dll','d2d1.dll','textinputframework.dll','coreuicomponents.dll',
        'coremessaging.dll','wintypes.dll','twinapi.appcore.dll',
        'textshaping.dll','msftedit.dll','edputil.dll','urlmon.dll',
        'iertutil.dll','winsta.dll','wtsapi32.dll','pcacli.dll','sxs.dll',
        'userenv.dll','mpr.dll','netapi32.dll','cabinet.dll','apphelp.dll',
        'cryptui.dll','msimg32.dll','oledlg.dll','oleacc.dll',
        'coloradapterclient.dll','fltlib.dll','bcrypt.dll'
    )
    $sideloadSet = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $sideloadTargets) { [void]$sideloadSet.Add($s) }

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }

    # Pass 1: collect which first-party modules import each plantable sideload target.
    # Keyed by the canonical stem so the finding count stays bounded on large applications.
    $hits = [ordered]@{}
    $pkgOpen = New-Object 'System.Collections.Generic.List[string]'
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        # Every PE image the enumerator yields, not just .exe/.dll: an ActiveX control, a
        # Delphi package or a ClickOnce .deploy file resolves its imports the same way.
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        # A kernel image resolves through the kernel loader, not the user-mode search order.
        if (Test-TcpkIsKernelImage -Info $info) { continue }
        # The directory the loader searches for this importer's bare-name imports: the scan root,
        # or, for a DLL an exe reaches through its imports, that exe's directory. For a hosted DLL
        # (svchost.exe, dllhost.exe, ...) its own directory, which is a lead.
        $appDir = Get-TcpkImporterAppDir -ImporterPath $pe.FullName -Root $root

        $cands = New-Object 'System.Collections.Generic.List[object]'
        foreach ($imp in @($info.Imports))      { $cands.Add([pscustomobject]@{ N = "$imp"; Delay = $false }) }
        foreach ($imp in @($info.DelayImports)) { $cands.Add([pscustomobject]@{ N = "$imp"; Delay = $true  }) }

        foreach ($c in $cands) {
            if ([string]::IsNullOrWhiteSpace($c.N)) { continue }
            $raw = $c.N.Trim()
            # Only bare names: an explicit path is not a search-order load.
            if ($raw.IndexOf('\') -ge 0 -or $raw.IndexOf('/') -ge 0 -or $raw.IndexOf(':') -ge 0) { continue }
            $stem = ConvertTo-TcpkDllStem -Name $raw
            if (-not $stem -or -not $sideloadSet.Contains($stem)) { continue }

            $kind = 'import'
            if ($c.Delay) { $kind = 'delay' }
            $v = Resolve-TcpkDllPlantability -Name $raw -LoadKind $kind -ImporterPath $pe.FullName `
                -ImporterInfo $info -AppDir $appDir
            if (-not $v) { continue }
            # Reported: the application directory precedes the system copy, or the name
            # resolves nowhere. Not reported: not-plantable, host-resolved, skip, and a copy
            # shipped beside the importer or in the application directory.
            $report = (($v.Verdict -eq 'phantom-lead') -or
                       ($v.Verdict -eq 'app-dir-lead' -and $v.Class -eq 'system32-name'))
            if (-not $report) {
                Write-Verbose "Test-TcpkDllSideload: $stem from $($pe.Name) not reported ($($v.Verdict)/$($v.Reason))"
                continue
            }

            # Who runs this importer, what narrows its search, and the shared scoring.
            $pc = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $pe.FullName -Root $root
            if ($pc.Suppress) {
                Write-Verbose "Test-TcpkDllSideload: $stem from $($pe.Name) not reported ($($pc.Suppress))"
                if ($pc.Suppress -eq 'packaged-not-evaluated') { $pkgOpen.Add("$stem ($($pe.Name))") }
                continue
            }

            if (-not $hits.Contains($stem)) {
                $hits[$stem] = [pscustomobject]@{
                    Importers = (New-Object 'System.Collections.Generic.List[string]')
                    Seen      = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
                    Verdicts  = (New-Object 'System.Collections.Generic.List[object]')
                    Plants    = (New-Object 'System.Collections.Generic.List[object]')
                    AnyDelay  = $false
                    FirstFile = $pe.FullName
                }
            }
            $h = $hits[$stem]
            $label = $pe.Name
            if ($c.Delay) { $label = "$($pe.Name) [delay-load]"; $h.AnyDelay = $true }
            # One entry per importer FILE: two exes of the same name in different directories
            # have different load directories and may run as different accounts.
            if ($h.Seen.Add("$($pe.FullName)|$($c.Delay)")) {
                foreach ($t in (@($pc.SearchTokens) + @($pc.LeadTokens))) { $label = "$label [$t]" }
                if ($h.Importers.Contains($label)) { $label = "$label [$($pe.FullName)]" }
                $h.Importers.Add($label)
                $h.Verdicts.Add($v)
                $pc | Add-Member -NotePropertyName ImporterPath -NotePropertyValue $pe.FullName -Force
                $pc | Add-Member -NotePropertyName ImporterVerdict -NotePropertyValue $v -Force
                $h.Plants.Add($pc)
            }
        }
    }

    New-TcpkPackagedOpenFinding -Names $pkgOpen -Root $root -Caller 'Test-TcpkDllSideload'

    # Pass 2: one finding per sideload-target DLL.
    foreach ($dll in @($hits.Keys)) {
        $h = $hits[$dll]
        # ToArray, not @(): wrapping a List[object] of PSObjects in @() throws
        # 'Argument types do not match' on this PowerShell host.
        $imps = $h.Importers.ToArray()
        $vs   = $h.Verdicts.ToArray()
        $impTxt = ($imps | Select-Object -First 6) -join ', '
        if ($imps.Count -gt 6) { $impTxt = "$impTxt (+$($imps.Count - 6) more)" }

        # Writability of the directories a planted copy would land in (per importer). A
        # directory whose importers are all kept from loading a plant there (flags 0x800, an
        # image-load policy) is listed apart.
        $pcs = $h.Plants.ToArray()
        $writableDirs = New-Object 'System.Collections.Generic.List[string]'
        $writableBy   = New-Object 'System.Collections.Generic.List[string]'
        $dlsWritable  = New-Object 'System.Collections.Generic.List[string]'
        $hostWritable = New-Object 'System.Collections.Generic.List[string]'
        $hostBy       = New-Object 'System.Collections.Generic.List[string]'
        $evaluated = 0
        foreach ($pc in $pcs) {
            $x = $pc.ImporterVerdict
            $w = $x.Writable
            if ($null -eq $w -or -not $w.Evaluated) { continue }
            $evaluated++
            if (-not ($w.Writable -and $x.LoadDir)) { continue }
            if ($pc.Blocked) {
                if (-not $dlsWritable.Contains($x.LoadDir)) { $dlsWritable.Add($x.LoadDir) }
                continue
            }
            # The folder of a DLL that a Windows process loads: not established as a load directory.
            if ($pc.HostedDir) {
                if (-not $hostWritable.Contains($x.LoadDir)) { $hostWritable.Add($x.LoadDir) }
                if ($w.By) { $hostBy.Add("$($w.By)") }
                continue
            }
            if (-not $writableDirs.Contains($x.LoadDir)) {
                $writableDirs.Add($x.LoadDir)
                if ($w.By) { $writableBy.Add("$($w.By)") }
            }
        }
        $anyWritable = ($writableDirs.Count -gt 0)
        $allEvaluated = ($vs.Count -gt 0 -and $evaluated -eq $vs.Count)
        $dirToken = 'not-evaluated'
        if ($anyWritable -or $dlsWritable.Count -or $hostWritable.Count) { $dirToken = 'True' } elseif ($allEvaluated) { $dirToken = 'False' }

        # Severity is the strongest per-importer score from Get-TcpkDllPlantContext, the same
        # rule Test-TcpkPhantomDlls applies to each importer: a writable directory raises it only
        # for an importer that searches it.
        $sevRank = @{ 'LOW' = 1; 'MEDIUM' = 2; 'HIGH' = 3 }
        $sev = 'MEDIUM'
        if ($pcs.Count) {
            $sev = @($pcs | Sort-Object -Property @{ Expression = { [int]$sevRank["$($_.Severity)"] }; Descending = $true } | Select-Object -First 1)[0].Severity
        }

        $blockAll = ($pcs.Count -gt 0 -and @($pcs | Where-Object { -not $_.Blocked }).Count -eq 0)
        $blockAny = (@($pcs | Where-Object { $_.Blocked }).Count -gt 0)

        # Confidence belongs to the importer that gives the severity: a confirmed weaker one does
        # not confirm a stronger lead.
        $conf = 'Inferred'
        if (@($pcs | Where-Object { $_.Severity -eq $sev -and $_.Confidence -eq 'Confirmed' }).Count -gt 0) { $conf = 'Confirmed' }

        $verdictTxt = (@($vs | ForEach-Object { "$($_.Verdict)/$($_.Reason)" }) | Select-Object -Unique) -join ','
        $setSrc = (@($vs | ForEach-Object { "$($_.SetSource)" } | Where-Object { $_ }) | Select-Object -Unique) -join ','
        if (-not $setSrc) { $setSrc = 'unknown' }

        $writeNote = ''
        if ($anyWritable) {
            $writeNote = "The load directory $(($writableDirs | Select-Object -First 3) -join ', ') is writable by $(($writableBy | Select-Object -Unique) -join '; '), so a standard user can plant the DLL there."
        } elseif (@($pcs | Where-Object { $_.NamedUser }).Count) {
            $writeNote = "The load directory is writable by the local user $((@($pcs | Where-Object { $_.NamedUser } | ForEach-Object { $_.NamedUser }) | Select-Object -Unique) -join ', ')."
        } elseif ($hostWritable.Count) {
            $writeNote = "The folder of an importer that a Windows process loads, $(($hostWritable | Select-Object -First 3) -join ', '), is writable by $(($hostBy | Select-Object -Unique) -join '; ')."
        } elseif ($dlsWritable.Count) {
            $writeNote = "The load directory $(($dlsWritable | Select-Object -First 3) -join ', ') is writable by a standard user, but every importer that loads from it is kept from taking a plant there by its DependentLoadFlags or by an image-load policy (see the importer labels in Evidence), so a plant loads only where that does not apply."
        } elseif ($allEvaluated) {
            $writeNote = 'The load directory is not writable by Everyone / Authenticated Users / Users / INTERACTIVE on this host; this should be verified on all deployment targets, where a per-user install or a different ACL can differ.'
        } else {
            $writeNote = 'The writability of the load directory was not evaluated on this host (writable=not-evaluated); check its ACL on each deployment target.'
        }

        $delayNote = ''
        if ($h.AnyDelay) {
            $delayNote = ' At least one importer DELAY-loads this DLL, which resolves at the first call rather than at process start, so the search runs against the process state at that moment and after any start-up integrity check.'
        }
        $dlsNote = ''
        if ($blockAll) {
            $dlsNote = ' Every importer is kept from taking a plant by its DependentLoadFlags or by an image-load policy, marked in the Evidence, so the lead holds only where that does not apply; severity is capped at LOW.'
        } elseif ($blockAny) {
            $dlsNote = ' Some importers are kept from taking a plant by their DependentLoadFlags or by an image-load policy; they are marked in the Evidence.'
        }

        $dlsTok = ''
        if (@($vs | Where-Object { $_.DependentLoadSystem32 }).Count) { $dlsTok = '; dependent-load-flags=0x800' }

        # Loader context. boundary=true only when one importer is both privileged and plantable
        # by a standard user. When it is, loader=, loader-class= and plant-dir= all describe ONE
        # such importer, the one with the strongest account, so a consumer reading
        # boundary=true with loader-class=system never pairs one importer's writable directory
        # with a different importer's privilege. Without a boundary they summarise all importers.
        $bPcs = @($pcs | Where-Object { $_.Boundary })
        $top = $null
        if ($bPcs.Count) {
            $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
            $top = @($bPcs | Sort-Object -Property @{ Expression = { [int]$rank["$($_.Loader.Class)"] }; Descending = $true } | Select-Object -First 1)[0]
        }
        $ctxSet = $pcs
        if ($top) { $ctxSet = @($top) }
        $ldrTags = @($ctxSet | ForEach-Object { $_.Loader.Contexts } | ForEach-Object { $_.Tag } | Select-Object -Unique)
        $ldrTok = 'none-found'
        if ($ldrTags.Count) { $ldrTok = ($ldrTags -join ',') }
        $ldrClass = 'none-found'
        foreach ($want in @('system', 'service-account', 'elevated')) {
            if (@($ctxSet | Where-Object { $_.Loader.Class -eq $want }).Count) { $ldrClass = $want; break }
        }
        $hostTok = "$(@($pcs | ForEach-Object { $_.Loader.HostToken } | Select-Object -First 1))"
        # An importer whose writable directory counts as HIGH because the search for its loader
        # was incomplete. Not mentioned beside a measured boundary, which is HIGH by itself.
        $openPc = $null
        if (-not $top) { $openPc = $pcs | Where-Object { $_.LoaderOpen } | Select-Object -First 1 }
        if ($openPc) { $hostTok = "$($openPc.Loader.HostToken)" }
        $ppDirs = @($pcs | ForEach-Object { $_.PathPlant } | Where-Object { $_ } | ForEach-Object {
            if ($_.Exists) { "$($_.Dir)" } else { "$($_.Dir)(missing)" } } | Select-Object -Unique -First 3)
        $ldrEv = "; loader=$ldrTok; loader-class=$ldrClass; loader-host=$hostTok"
        if ($openPc) { $ldrEv = "$ldrEv; loader-lookup=incomplete" }
        foreach ($t in @($pcs | ForEach-Object { $_.PathTokens } | Where-Object { $_ } | Select-Object -Unique)) { $ldrEv = "$ldrEv; $t" }
        if ($ppDirs.Count) { $ldrEv = "$ldrEv; path-plant=$($ppDirs -join ',')" }
        if ($top) {
            # The directory that importer's plant lands in, for the attack graph. A PATH
            # boundary has no load-directory plant; path-plant= above names the directories.
            if ("$($top.PlantDir)") { $ldrEv = "$ldrEv; plant-dir=$($top.PlantDir)" }
            $ldrEv = "$ldrEv; boundary=true"
        }
        # The text of an importer that has the severity of the finding: another one can be LOW and say so.
        $ldrNote = ''
        if ($top) { $ldrNote = ' ' + $top.Note }
        elseif ($openPc) { $ldrNote = ' ' + $openPc.Note }
        elseif ($pcs.Count) { $ldrNote = ' ' + @($pcs | Where-Object { $_.Severity -eq $sev } | Select-Object -First 1)[0].Note }

        # Copy-paste hint: the operator can generate a real proxy-DLL scaffold via
        # New-TcpkProxyDll pointed at the FIRST importer (its export list tells the
        # scaffold which forwarders to emit). The scaffold is generated only when the
        # operator explicitly opts in (Enable-TcpkExploit), so leaving the command in
        # the finding is documentation, not an implicit exploit-gen trigger.
        # The finding names the importer that crosses the boundary when there is one, so File,
        # loader= and plant-dir= describe the same module; otherwise the first importer seen.
        $mainFile = $h.FirstFile
        $mainV = $vs[0]
        if ($top -and "$($top.ImporterPath)") { $mainFile = "$($top.ImporterPath)"; if ($top.ImporterVerdict) { $mainV = $top.ImporterVerdict } }
        $scaffoldHint = "Reproduce: Enable-TcpkExploit; New-TcpkProxyDll -Path '$mainFile' -OutDir <lab-dir>"

        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.sideload-candidate' `
            -Severity $sev -Confidence $conf `
            -Title "DLL sideload target: $dll (imported by $($imps.Count) module(s))" `
            -File $mainFile `
            -Evidence "$dll not shipped beside the importer or in the app dir; verdict=$verdictTxt; set-source=$setSrc; importers: $impTxt; dir writable=$dirToken$dlsTok$ldrEv | $scaffoldHint" `
            -Cwe @('CWE-427') `
            -Description ('A first-party module imports a DLL that is a well-known side-loading ' +
                'target (used in real APT campaigns). The DLL is not shipped beside the importer ' +
                'or in the application directory, and the shared resolver found it plantable: ' +
                "$($mainV.ReasonText). An attacker can plant a proxy DLL that forwards to the " +
                'real DLL (where one exists) while executing arbitrary code. ' + $writeNote + $delayNote + $dlsNote + $ldrNote +
                ' (ATT&CK T1574.002 DLL Side-Loading). To reproduce in an authorised lab, ' +
                'the finding Evidence contains a copy-paste New-TcpkProxyDll invocation ' +
                'that produces a compilable scaffold with the correct forwarders.') `
            -Fix 'Ship the DLL with the application, use SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32), or sign the application and enforce code integrity.'
    }
}
