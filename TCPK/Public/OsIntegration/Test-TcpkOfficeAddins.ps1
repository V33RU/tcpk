function Test-TcpkOfficeAddins {
<#
.SYNOPSIS
    C39. Office add-ins of the target: COM add-ins, VSTO manifests and Excel XLLs that an Office
    program loads, and whether a standard user can replace them.

.DESCRIPTION
    Reads, in the 64-bit and the 32-bit registry view:

      HKLM and HKCU Software\Microsoft\Office\<application>\Addins\<add-in ID>
      HKLM and HKCU Software\Microsoft\Visio\Addins\<add-in ID>
      HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\... (the same keys in the
      package hive of Click-to-Run Office)
      HKCU\Software\Microsoft\Office\<version>\Excel\Options   OPEN, OPEN1, ...

    and follows each one to a file: the Manifest value of a VSTO add-in; ProgID, CLSID and
    InprocServer32 for a COM add-in; CodeBase for a managed COM add-in; the .xll of an OPEN value.

    ATTRIBUTION. An add-in is a finding only when its file is inside -Path, or is a System32 file that
    is byte-identical (SHA256) to one the target ships. The others are counted in one INFO record.

    An add-in runs as the user who starts the Office program, never as a service, so nothing here is
    HIGH and boundary=true is never set.

    Rules:
      loadpoint.office-addin            LOW     the target registers an add-in
                                        INFO    it is registered but not loaded: LoadBehavior does not
                                                load it, App Paths names no installed Office program for
                                                it, or that program has the other bitness
      loadpoint.office-addin-writable   a standard user can overwrite the file, remove it and create
                                        another, or create it when it is missing
                                        MEDIUM  registered for all users
                                        LOW     registered for the scanning user only, or not loaded
                                        Inferred for a VSTO manifest (the trust and signature checks of
                                        the runtime are not evaluated), for the Click-to-Run hive and
                                        when it is not known whether the add-in is loaded
      loadpoint.office-census           INFO    what was read
      loadpoint.office-unread           INFO    Skipped: keys or ACLs that were not read

    LIMITS
      * HKCU is the hive of the scanning user. Add-ins of other users are not seen.
      * Only .xll files are followed from OPEN values. Workbook add-ins (.xla, .xlam) hold macros, not
        a DLL.
      * The assemblies a VSTO manifest names are not read.
      * Files in the Office startup folders, add-ins of the macro editor and browser helper objects are
        not covered.
      * A file on a network path is never opened.

    Read-only.

.PARAMETER Path
    Install directory of the audited target, or a file in it.

.EXAMPLE
    Test-TcpkOfficeAddins -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkOfficeAddins')) { return }
    Clear-TcpkTreeTwinCache

    $root = Get-TcpkLoadPointRoot -Path $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $entries = @(Get-TcpkOfficeAddinEntries -Unread $unread)

    $labels = @{ 'com' = 'COM add-in'; 'managed-com' = 'managed COM add-in'; 'vsto' = 'VSTO add-in manifest'; 'xll' = 'XLL' }
    $programs = @{}
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $mine = 0
    $others = 0
    $noFile = 0
    $sample = New-Object 'System.Collections.Generic.List[string]'
    foreach ($e in $entries) {
        $t = $null
        if ($e.State -eq 'ok') {
            # A per-user variable in a machine-wide add-in is a different path for each user.
            $as = 'none-found'
            if ($e.Scope -eq 'user') { $as = 'current-user' }
            $ext = '.dll'
            if ($e.Type -eq 'vsto') { $ext = '' }
            $t = Resolve-TcpkLoadPointDll -Value $e.Value -Kind $e.Kind -Identity $as -Bitness $e.Bitness -DefaultExtension $ext
        }
        if (-not $t -or -not $t.Path) {
            $noFile++
            Write-Verbose "office add-in $($e.Key) ($($e.Bitness)-bit): no file, $($e.State) $(if ($t) { $t.Detail })"
            continue
        }
        if (-not $programs.ContainsKey($e.App)) { $programs[$e.App] = Get-TcpkOfficeProgram -App $e.App }
        $pgm = $programs[$e.App]
        # HKCU\Software is one key for both bitnesses, so an add-in of this user is read twice. The
        # reading for the Office that is installed counts.
        if ($e.Scope -eq 'user' -and $pgm.State -eq 'found' -and $pgm.Bitness -ne $e.Bitness -and
            @($entries | Where-Object { $_.Key -eq $e.Key -and $_.Bitness -eq $pgm.Bitness -and $_.Scope -eq 'user' -and $_.State -eq 'ok' }).Count) { continue }
        if (-not $seen.Add("$($e.Scope)|$($e.Key)|$($t.Path)|$(if ($e.Scope -ne 'user') { $e.Bitness })")) { continue }

        # Loaded: yes, no or unknown, and why.
        $loaded = 'yes'
        $why = ''
        if ($e.Mode -eq 'off') { $loaded = 'no'; $why = 'LoadBehavior does not load it.' }
        elseif ($pgm.State -eq 'absent') { $loaded = 'no'; $why = "App Paths names no installed $($e.App) on this host." }
        elseif ($pgm.State -eq 'found' -and $pgm.Bitness -ne $e.Bitness) { $loaded = 'no'; $why = "It is registered for $($e.Bitness)-bit Office and the installed $($e.App) is $($pgm.Bitness)-bit." }
        elseif ($pgm.State -ne 'found') { $loaded = 'unknown'; $why = "Whether $($e.App) is installed, and with which bitness, was not established." }
        elseif ($e.Mode -eq 'unset') { $loaded = 'unknown'; $why = 'It has no LoadBehavior value.' }

        $reg = 'LOW'
        if ($loaded -eq 'no') { $reg = 'INFO' }
        $sa = Resolve-TcpkLoadPointBasis -Target $t -Root $root -ActionableSeverity $reg -Bitness $e.Bitness -FallbackSubject $e.Key
        $leaf = Get-TcpkWinPathLeaf $t.Path
        if (-not $sa.Established) {
            $others++
            if ($sample.Count -lt 12 -and $sample -notcontains "$($e.App):$leaf") { $sample.Add("$($e.App):$leaf") }
            continue
        }
        $mine++

        $all = ($e.Scope -ne 'user')
        $wsev = 'MEDIUM'
        if (-not $all -or $loaded -eq 'no') { $wsev = 'LOW' }
        $wconf = 'Confirmed'
        if ($e.Type -eq 'vsto' -or $e.Scope -eq 'package' -or $loaded -eq 'unknown') { $wconf = 'Inferred' }
        $for = 'the user who was scanned'
        $acct = 'scanning user'
        if ($all) { $for = 'every user of this host'; $acct = 'each user' }
        $effect = "$($e.App) loads it for $for, so code in it runs as the user who starts $($e.App)."
        if ($loaded -eq 'no') { $effect = "It is not loaded at present. $why" }
        elseif ($why) { $effect += " $why" }
        if ($e.Type -eq 'vsto') {
            $effect += ' The file is a manifest: the runtime checks its signature, its trust and the hashes in it before it ' +
                'loads an assembly, and whether a changed manifest passes was not evaluated.'
        }
        $label = $labels[$e.Type]
        New-TcpkLoadPointPair -Basis $sa -Unread $unread -Spec @{
            RuleId = 'loadpoint.office-addin'
            Title = "$($e.App) $label of the target: $(ConvertTo-TcpkEvidenceText $e.Id 120) ($leaf, $($e.Scope), $($e.Bitness)-bit)"
            Name = "$($e.App) $label $(ConvertTo-TcpkEvidenceText $e.Id 120) ($($e.Scope), $($e.Bitness)-bit)"
            Key = $e.Key; Value = $e.Value; Target = $t
            Loader = "process:$(if ($script:TcpkOfficeExe.ContainsKey($e.App)) { $script:TcpkOfficeExe[$e.App] } else { $e.App }):$acct"; LoaderClass = 'none-found'
            WriteSeverity = $wsev; WriteConfidence = $wconf; Effect = $effect
            Extra = @("type=$($e.Type)", "scope=$($e.Scope)", "bitness=$($e.Bitness)", "load-mode=$($e.Mode)", "loaded=$loaded", "office-program=$($pgm.State)")
            Desc = ("$($e.App) is told to load a file of the audited application into its own process, for $for. $why " +
                'A defect in the add-in is reachable through the documents and messages that program opens. The ' +
                'registration was read; a load was not observed.')
            Fix = ('Keep the add-in and its directory writable only by SYSTEM and Administrators, sign it, and remove the ' +
                'registration on uninstall.')
        }
    }

    $broad = Test-TcpkLoadPointRootTooBroad -Root $root
    $key = 'HKLM\SOFTWARE\Microsoft\Office'
    $host0 = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $root -Subject $key
    New-TcpkFinding -Module 'os' -RuleId 'loadpoint.office-census' -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "Office add-in registrations: $($entries.Count) read, $mine of the target" `
        -File $key -AttributionBasis $host0.Basis -Subject $host0.Subject `
        -Evidence ("registrations=$($entries.Count); target=$mine; others=$others; without-a-file=$noFile; not-read=$($unread.Count); " +
            "attribution-enabled=$(-not $broad); sample(max 12)=$(ConvertTo-TcpkEvidenceText ($sample -join ','))") `
        -Description ('Context, not a weakness. Only an add-in whose file the audited application ships is reported on its own. ' +
            'without-a-file counts registrations that name no file: an unregistered class, a server in another process, a managed ' +
            'class without CodeBase, or a bare XLL name. An add-in of the scanning user is read once per bitness.')

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkSkippedFinding -RuleId 'loadpoint.office-unread' -Title "Office add-in registrations not read completely: $($u.Count) item(s)" `
            -Reason ('Nothing can be concluded about these: ' + (@($u | Select-Object -First 20) -join '; ') +
                $(if ($u.Count -gt 20) { "; and $($u.Count - 20) more" }) + '. Run again with rights to read them.')
    }
}
