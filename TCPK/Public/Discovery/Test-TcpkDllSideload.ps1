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

    DEPENDENT LOAD FLAGS. An importer built with DependentLoadFlags bit 0x800
    asks the loader to resolve its static imports from System32 only. Such a
    lead is kept but capped at LOW and its Evidence carries
    dependent-load-flags=0x800, when every importer of the name has the flag.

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
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        # Every PE image the enumerator yields, not just .exe/.dll: an ActiveX control, a
        # Delphi package or a ClickOnce .deploy file resolves its imports the same way.
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $info = Read-TcpkPe -Path $pe.FullName
        if (-not $info) { continue }
        # A kernel image resolves through the kernel loader, not the user-mode search order.
        if (Test-TcpkIsKernelImage -Info $info) { continue }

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
                -ImporterInfo $info -AppDir $root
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

            if (-not $hits.Contains($stem)) {
                $hits[$stem] = [pscustomobject]@{
                    Importers = (New-Object 'System.Collections.Generic.List[string]')
                    Verdicts  = (New-Object 'System.Collections.Generic.List[object]')
                    AnyDelay  = $false
                    FirstFile = $pe.FullName
                }
            }
            $h = $hits[$stem]
            $label = $pe.Name
            if ($c.Delay) { $label = "$($pe.Name) [delay-load]"; $h.AnyDelay = $true }
            if ($v.DependentLoadSystem32) { $label = "$label [dependent-load-flags=0x800]" }
            if (-not $h.Importers.Contains($label)) {
                $h.Importers.Add($label)
                $h.Verdicts.Add($v)
            }
        }
    }

    # Pass 2: one finding per sideload-target DLL.
    foreach ($dll in @($hits.Keys)) {
        $h = $hits[$dll]
        # ToArray, not @(): wrapping a List[object] of PSObjects in @() throws
        # 'Argument types do not match' on this PowerShell host.
        $imps = $h.Importers.ToArray()
        $vs   = $h.Verdicts.ToArray()
        $impTxt = ($imps | Select-Object -First 6) -join ', '
        if ($imps.Count -gt 6) { $impTxt = "$impTxt (+$($imps.Count - 6) more)" }

        # Writability of the directories a planted copy would land in (per importer).
        $writableDirs = New-Object 'System.Collections.Generic.List[string]'
        $writableBy   = New-Object 'System.Collections.Generic.List[string]'
        $evaluated = 0
        foreach ($x in $vs) {
            $w = $x.Writable
            if ($null -eq $w -or -not $w.Evaluated) { continue }
            $evaluated++
            if ($w.Writable -and $x.LoadDir -and -not $writableDirs.Contains($x.LoadDir)) {
                $writableDirs.Add($x.LoadDir)
                if ($w.By) { $writableBy.Add("$($w.By)") }
            }
        }
        $anyWritable = ($writableDirs.Count -gt 0)
        $allEvaluated = ($vs.Count -gt 0 -and $evaluated -eq $vs.Count)
        $dirToken = 'not-evaluated'
        if ($anyWritable) { $dirToken = 'True' } elseif ($allEvaluated) { $dirToken = 'False' }

        $sev = 'MEDIUM'
        if ($anyWritable) { $sev = 'HIGH' }

        # Capped at LOW only when every importer asks for System32-only static imports.
        $dlsAll = ($vs.Count -gt 0 -and @($vs | Where-Object { -not $_.DependentLoadSystem32 }).Count -eq 0)
        $dlsAny = (@($vs | Where-Object { $_.DependentLoadSystem32 }).Count -gt 0)
        if ($dlsAll) { $sev = 'LOW' }

        $conf = 'Inferred'
        if (@($vs | Where-Object { $_.Confidence -eq 'Confirmed' }).Count -gt 0) { $conf = 'Confirmed' }

        $verdictTxt = (@($vs | ForEach-Object { "$($_.Verdict)/$($_.Reason)" }) | Select-Object -Unique) -join ','
        $setSrc = (@($vs | ForEach-Object { "$($_.SetSource)" } | Where-Object { $_ }) | Select-Object -Unique) -join ','
        if (-not $setSrc) { $setSrc = 'unknown' }

        $writeNote = ''
        if ($anyWritable) {
            $writeNote = "The load directory $(($writableDirs | Select-Object -First 3) -join ', ') is writable by $(($writableBy | Select-Object -Unique) -join '; '), so exploitation is straightforward."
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
        if ($dlsAll) {
            $dlsNote = ' Every importer asks the loader to resolve its static imports from System32 only (dependent-load-flags=0x800), so the lead holds only where that flag is not applied to this load; severity is capped at LOW.'
        } elseif ($dlsAny) {
            $dlsNote = ' Some importers ask the loader to resolve their static imports from System32 only (dependent-load-flags=0x800); they are marked in the Evidence.'
        }

        $dlsTok = ''
        if ($dlsAny) { $dlsTok = '; dependent-load-flags=0x800' }

        # Copy-paste hint: the operator can generate a real proxy-DLL scaffold via
        # New-TcpkProxyDll pointed at the FIRST importer (its export list tells the
        # scaffold which forwarders to emit). The scaffold is generated only when the
        # operator explicitly opts in (Enable-TcpkExploit), so leaving the command in
        # the finding is documentation, not an implicit exploit-gen trigger.
        $scaffoldHint = "Reproduce: Enable-TcpkExploit; New-TcpkProxyDll -Path '$($h.FirstFile)' -OutDir <lab-dir>"

        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.sideload-candidate' `
            -Severity $sev -Confidence $conf `
            -Title "DLL sideload target: $dll (imported by $($imps.Count) module(s))" `
            -File $h.FirstFile `
            -Evidence "$dll not shipped beside the importer or in the app dir; verdict=$verdictTxt; set-source=$setSrc; importers: $impTxt; dir writable=$dirToken$dlsTok | $scaffoldHint" `
            -Cwe @('CWE-427') `
            -Description ('A first-party module imports a DLL that is a well-known side-loading ' +
                'target (used in real APT campaigns). The DLL is not shipped beside the importer ' +
                'or in the application directory, and the shared resolver found it plantable: ' +
                "$($vs[0].ReasonText). An attacker can plant a proxy DLL that forwards to the " +
                'real DLL (where one exists) while executing arbitrary code. ' + $writeNote + $delayNote + $dlsNote +
                ' (ATT&CK T1574.002 DLL Side-Loading). To reproduce in an authorised lab, ' +
                'the finding Evidence contains a copy-paste New-TcpkProxyDll invocation ' +
                'that produces a compilable scaffold with the correct forwarders.') `
            -Fix 'Ship the DLL with the application, use SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32), or sign the application and enforce code integrity.'
    }
}
