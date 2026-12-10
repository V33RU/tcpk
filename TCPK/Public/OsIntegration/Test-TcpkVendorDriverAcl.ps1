function Test-TcpkVendorDriverAcl {
<#
.SYNOPSIS
    C19. Vendor kernel driver (.sys) attack surface: DACL on the shipped file, the parent
    folder, the service registry key, and INF / installer-script signals that would arm
    the primitive.

.DESCRIPTION
    Test-TcpkKernelDrivers (C14) reports that a .sys is shipped and reports its
    Authenticode status. Test-TcpkInstallDirAcl (C05) reports that an install path is
    user-writable. Test-TcpkServiceBinaryAcl (C18) reports that a service EXE is
    user-writable. None of them combine those three facts on a KERNEL driver: a .sys
    that is a kernel PE AND sitting on a user-writable file or folder AND registered as
    Type 1/2 service is a direct SYSTEM-level LPE at next boot.

    This cmdlet closes that gap. Every rule is gated on the shape check
    driver.kernel-pe-confirmed (real MZ/PE + IMAGE_SUBSYSTEM_NATIVE + at least one
    import resolved against a kernel module) so a .sys extension alone cannot fire it.

    Rules (rule id / severity / confidence):
      driver.kernel-pe-confirmed          INFO    Confirmed  Shape gate: .sys is a real kernel PE
      driver.sys-file-dacl-writable       HIGH    Confirmed  A standard user can overwrite the .sys itself
      driver.sys-folder-dacl-writable     HIGH    Confirmed  A standard user can swap the .sys through its folder
      driver.service-regkey-dacl-writable HIGH    Confirmed  A standard user can rewrite values of Services\<Name>
                                          MEDIUM  Inferred   A standard user can only create subkeys under it
                                          INFO               The service is tied to the target by name only
      driver.dacl-unreadable              INFO    Skipped    An ACL or an installed driver could not be read,
                                                             so it was not judged
      driver.imagepath-outside-system32   INFO    Confirmed  Type 1/2 service ImagePath outside System32\drivers
      driver.inf-registers-kernel-service MEDIUM  Confirmed  INF install section registers a boot/system/auto driver
      driver.inf-missing-catalog          MEDIUM  Confirmed  INF Version section names no CatalogFile
      driver.installer-disables-dse       HIGH    Inferred   Shipped script calls 'bcdedit /set testsigning on'
      driver.vendor-known-package         INFO    Confirmed  Basename matches a curated vendor dictionary
      driver.jungo-windriver-shipped      HIGH    Inferred   windrvr6.sys shipped (Jungo WinDriver, BYOVD staple)

    Writability is decided by SID and access mask, after inherit-only ACEs are dropped and
    denied rights removed. Low-privilege SIDs are the well-known ones plus Domain Users. A NULL
    DACL counts as full access for everyone.
      file     WriteData, WriteDAC or WriteOwner on the .sys overwrites it
      folder   removing the .sys (FILE_DELETE_CHILD on the folder or DELETE on the file) AND
               adding a file to the folder swaps it. Either one alone does not; a folder under
               -Path that only accepts new files is reported by install-dir.user-writable.
      key      KEY_SET_VALUE, WriteDAC or WriteOwner on the service key rewrites ImagePath
    WriteAttributes, WriteEA and AppendData change no driver bytes and are not counted.

    A driver service is attributed to the target when its image lies under -Path or is a
    byte-identical copy of a .sys under -Path. A matching name alone is host state, and so is an
    installed driver that could not be read for the comparison; the evidence then says so.

.PARAMETER Path
    Install directory or a single .sys file.

.PARAMETER NameLike
    Optional. Vendor / product substring for matching an installed service in
    HKLM\SYSTEM\CurrentControlSet\Services when the .sys basename does not match
    any registered service.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$NameLike
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkVendorDriverAcl')) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }

    $unread = New-Object 'System.Collections.Generic.List[string]'
    # The tree and the installed drivers may have changed since the last run in this session.
    Clear-TcpkTreeTwinCache

    # The file a driver service loads, from its ImagePath. The kernel takes '\SystemRoot\...',
    # '\??\C:\...' and a path relative to the Windows directory ('System32\drivers\x.sys', the
    # form most INF-installed drivers use). With no ImagePath it loads
    # System32\drivers\<service name>.sys.
    function _DriverImage([string]$ImagePath, [string]$ServiceName) {
        $sysRoot = "$env:SystemRoot".TrimEnd('\')
        $v = [Environment]::ExpandEnvironmentVariables("$ImagePath").Trim().Trim('"')
        if (-not $v) { return "$sysRoot\System32\drivers\$ServiceName.sys" }
        $oic = [System.StringComparison]::OrdinalIgnoreCase
        if ($v.StartsWith('\??\')) { return $v.Substring(4) }
        if ($v.StartsWith('\SystemRoot\', $oic)) { return "$sysRoot\" + $v.Substring(12) }
        if ($v.Length -ge 2 -and $v[1] -eq ':') { return $v }
        if ($v.StartsWith('\')) { return $v }
        return "$sysRoot\$v"
    }

    # ---- vendor driver dictionary ---------------------------------------------------
    # basename (lower) -> vendor label. Curated from vendor INF and driver-catalog sources.
    # Deliberately excludes in-box Windows drivers (winusb.sys, usbser.sys) which are the OS.
    $vendorDict = @{
        'silabser.sys'      = 'Silicon Labs CP210x USB-to-UART'
        'cp210xvcp.sys'     = 'Silicon Labs CP210x VCP'
        'ch34xser.sys'      = 'WCH CH340/CH341 USB-to-UART'
        'ch341ser.sys'      = 'WCH CH341 USB-to-UART'
        'ch341s64.sys'      = 'WCH CH341 USB-to-UART (x64)'
        'ftdibus.sys'       = 'FTDI D2XX bus'
        'ftser2k.sys'       = 'FTDI VCP'
        'stlink.sys'        = 'STMicroelectronics ST-LINK'
        'st-link_dbg.sys'   = 'STMicroelectronics ST-LINK debugger'
        'jlinkcdc.sys'      = 'Segger J-Link CDC'
        'jlink_x86_x64_usb.sys' = 'Segger J-Link USB (x86/x64)'
        'jlinkwinusb.sys'   = 'Segger J-Link WinUSB'
        'nrfconnect.sys'    = 'Nordic nRF Connect'
        'mchpcdc.sys'       = 'Microchip CDC'
        'atmelusb.sys'      = 'Atmel USB'
        'rzudd.sys'         = 'Razer devices (BYOVD known)'
        'asusio.sys'        = 'ASUS Aura Sync IO (BYOVD known)'
        'gdrv.sys'          = 'Gigabyte AORUS (BYOVD known)'
        'iomap64.sys'       = 'MSI Live Update (BYOVD known)'
    }

    # ---- enumerate .sys candidates --------------------------------------------------
    $treeFiles = @(Get-TcpkChildItemSafe -Path $Path -File | Where-Object { $_ })
    $sysFiles = @($treeFiles | Where-Object { $_.Extension -ieq '.sys' })

    $seenFolders = @{}
    $kernelSysConfirmed = New-Object 'System.Collections.Generic.List[object]'

    foreach ($s in $sysFiles) {
        # ---- shape gate --------------------------------------------------------------
        $pe = $null
        try { $pe = Read-TcpkPe -Path $s.FullName } catch { }
        if (-not $pe) { continue }
        $peInfo = $null
        try { $peInfo = Get-TcpkPeInfo -Path $s.FullName } catch { }
        $subsystem = if ($peInfo) { "$($peInfo.Subsystem)" } else { '' }
        if ($subsystem -notmatch '(?i)Native') { continue }
        # Import corroboration: at least one import from a kernel module.
        $kernelImports = @('ntoskrnl.exe','hal.dll','wdfldr.sys','storport.sys','netio.sys','ndis.sys','fltmgr.sys','ksecdd.sys')
        $importedFrom  = @()
        foreach ($imp in $pe.Imports) {
            $mod = "$imp".ToLowerInvariant()     # Read-TcpkPe imports are DLL name strings
            if ($kernelImports -contains $mod) { $importedFrom += $mod }
        }
        if ($importedFrom.Count -eq 0) { continue }

        $kernelSysConfirmed.Add($s) | Out-Null

        # ---- driver.kernel-pe-confirmed ---------------------------------------------
        New-TcpkFinding -Module 'os' -RuleId 'driver.kernel-pe-confirmed' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "Kernel PE confirmed: $($s.Name) (Subsystem=Native, imports $(($importedFrom | Select-Object -Unique) -join ','))" `
            -File $s.FullName -Evidence "Subsystem=Native; kernel imports=$(($importedFrom | Select-Object -Unique) -join ',')" `
            -Description ("Shape gate for the driver.* rules. The .sys is a real kernel-mode PE " +
                "(MZ/PE header valid, IMAGE_SUBSYSTEM_NATIVE, at least one import resolves against " +
                "ntoskrnl / hal / wdfldr / storport / netio / ndis / fltmgr / ksecdd). Other rules " +
                "under this cmdlet only apply to files that clear this gate.") `
            -Fix 'No fix required. This finding scopes the DACL rules that follow.'

        # ---- driver.sys-file-dacl-writable ------------------------------------------
        $rep = Get-TcpkFileReplaceGrants -Path $s.FullName
        if ($rep.Overwrite.Count -gt 0) {
            New-TcpkFinding -Module 'os' -RuleId 'driver.sys-file-dacl-writable' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "Kernel driver is non-admin writable: $($s.Name)" `
                -File $s.FullName -Evidence "item=file; $(@($rep.Overwrite | Select-Object -First 4) -join '; ')" `
                -Cwe @('CWE-732','CWE-1188','CWE-427') `
                -Description ("The DACL of a confirmed kernel .sys lets a standard user overwrite the file " +
                    "(WriteData), or rewrite its DACL or owner and then overwrite it. An attacker replaces the " +
                    "bytes; the next time the driver is loaded the replacement runs with kernel privileges, " +
                    "subject to the driver signing policy of the host. Delete, WriteAttributes and AppendData " +
                    "are not counted because none of them changes the bytes of the file.") `
                -Fix 'Restrict the .sys DACL to admin-only write (SYSTEM + BUILTIN\Administrators). Remove explicit grants to Users / Authenticated Users; inherit from a protected parent (e.g. Program Files) rather than declaring an explicit ACE.'
        }
        if (-not $rep.Ok) { $unread.Add($s.FullName) }

        # ---- driver.sys-folder-dacl-writable ----------------------------------------
        # Once per folder, for the first driver in it that can be swapped. Whether one can be
        # depends on the DACL of that driver too, so a folder is not settled by its first driver.
        $dk = "$($rep.Dir)".ToLowerInvariant()
        if ($rep.Swap.Count -gt 0 -and -not $seenFolders.ContainsKey($dk)) {
            $seenFolders[$dk] = $true
            New-TcpkFinding -Module 'os' -RuleId 'driver.sys-folder-dacl-writable' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "Parent folder of a kernel driver is non-admin writable: $(Split-Path -Leaf $rep.Dir)" `
                -File $rep.Dir -Evidence "item=dir; $(@($rep.Swap | Select-Object -First 4) -join '; '); child driver: $($s.Name)" `
                -Cwe @('CWE-732','CWE-1188','CWE-427') `
                -Description ("A standard user can remove the kernel driver from this folder and create a file " +
                    "with the same name, even when the DACL of the .sys refuses a write. Removing takes " +
                    "FILE_DELETE_CHILD on the folder or DELETE on the file, creating takes FILE_ADD_FILE on the " +
                    "folder, and both were measured for the same user.") `
                -Fix 'Restrict the folder to admin-only write. If the grant is inherited, fix the closest ancestor rather than adding a deny ACE.'
        }

        # ---- driver.jungo-windriver-shipped -----------------------------------------
        if ($s.Name.ToLowerInvariant() -eq 'windrvr6.sys') {
            $version = $null
            try { $version = (Get-Item -LiteralPath $s.FullName).VersionInfo.CompanyName } catch { }
            # Basename match only, no version or hash check.
            New-TcpkFinding -Module 'os' -RuleId 'driver.jungo-windriver-shipped' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Jungo WinDriver (windrvr6.sys) shipped in the install tree" `
                -File $s.FullName -Evidence "windrvr6.sys; CompanyName=$version" `
                -Cwe @('CWE-1188','CWE-782') `
                -Description ("windrvr6.sys is Jungo WinDriver. Historically it exposes broad IOCTL primitives " +
                    "(arbitrary physical memory read/write, arbitrary MSR / port I/O) that map directly to " +
                    "SYSTEM privilege escalation and DKOM. It has been catalogued in BYOVD lists for years. " +
                    "Bundling it with an application widens the local attack surface even when the app itself " +
                    "does not need those primitives.") `
                -Fix 'Remove windrvr6.sys and re-architect around a purpose-built minimal driver, or a user-mode driver framework (UMDF). If it must ship, restrict its device object DACL to a specific account and remove all not-needed IOCTLs.'
        }

        # ---- driver.vendor-known-package --------------------------------------------
        $baseLower = $s.Name.ToLowerInvariant()
        if ($vendorDict.ContainsKey($baseLower)) {
            New-TcpkFinding -Module 'os' -RuleId 'driver.vendor-known-package' `
                -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "Vendor driver identified: $($s.Name) - $($vendorDict[$baseLower])" `
                -File $s.FullName -Evidence "basename match: $baseLower -> $($vendorDict[$baseLower])" `
                -Description ("The .sys basename matches an entry in the TCPK vendor dictionary. This is scope " +
                    "information: it names the vendor toolchain the app depends on, so a tester knows which " +
                    "IOCTL surface (and public advisories) to review. Basename match alone does not imply " +
                    "vulnerability.") `
                -Fix 'Track the vendor driver in the SBOM and monitor the vendor advisory feed. If the driver is on a public BYOVD list, replace it.'
        }
    }

    # ---- INF-based rules ------------------------------------------------------------
    # Static parse of every INF under the install tree. Cheap: INFs are small.
    $infs = @($treeFiles | Where-Object { $_.Extension -ieq '.inf' })

    foreach ($inf in $infs) {
        $infText = $null
        try { $infText = [IO.File]::ReadAllText($inf.FullName) } catch { continue }
        if (-not $infText) { continue }

        # driver.inf-registers-kernel-service
        # Correlate ServiceType and StartType INSIDE THE SAME section body. INF service-install
        # sections are usually named [*_Service_Inst], but any [Name] block that carries both
        # a ServiceType kernel/fs value AND a StartType is a real install directive. Split the
        # INF into sections and evaluate each.
        $sections = [regex]::Matches($infText, '(?ms)^\s*\[([^\]\r\n]+)\]\s*\r?\n(.*?)(?=^\s*\[[^\]\r\n]+\]|\z)')
        $reportedSection = $false
        foreach ($sec in $sections) {
            if ($reportedSection) { break }
            $secName = $sec.Groups[1].Value.Trim()
            $secBody = $sec.Groups[2].Value
            $svcM   = [regex]::Match($secBody, '(?im)^\s*ServiceType\s*=\s*(1|2|SERVICE_KERNEL_DRIVER|SERVICE_FILE_SYSTEM_DRIVER)\s*(;.*)?$')
            $startM = [regex]::Match($secBody, '(?im)^\s*StartType\s*=\s*(0|1|2|3|SERVICE_BOOT_START|SERVICE_SYSTEM_START|SERVICE_AUTO_START|SERVICE_DEMAND_START)\s*(;.*)?$')
            if ($svcM.Success -and $startM.Success) {
                $startVal = $startM.Groups[1].Value
                $isDemand = ($startVal -eq '3' -or $startVal -eq 'SERVICE_DEMAND_START')
                $sev = if ($isDemand) { 'LOW' } else { 'MEDIUM' }
                New-TcpkFinding -Module 'os' -RuleId 'driver.inf-registers-kernel-service' `
                    -Severity $sev -Confidence 'Confirmed' `
                    -Title "INF registers a kernel driver: $($inf.Name) [$secName] (StartType=$startVal)" `
                    -File $inf.FullName -Evidence "[$secName] ServiceType=$($svcM.Groups[1].Value); StartType=$startVal" `
                    -Cwe @('CWE-1188') `
                    -Description ("The INF section [$secName] carries both a kernel/file-system ServiceType " +
                        "and a StartType. StartType 0 (Boot), 1 (System) or 2 (Auto) loads at every boot with " +
                        "SYSTEM privilege; StartType 3 (Demand) requires a trigger and is a lower-impact case.") `
                    -Fix 'If a kernel driver is not strictly required, ship a user-mode alternative. If it is, restrict install to admin, sign with WHQL, and set the narrowest StartType that fits the use case.'
                $reportedSection = $true
            }
        }

        # driver.inf-missing-catalog
        $verSection = [regex]::Match($infText, '(?is)\[Version\](.*?)(\r?\n\[|\z)')
        if ($verSection.Success) {
            $verBody = $verSection.Groups[1].Value
            if ($verBody -notmatch '(?im)^\s*CatalogFile\s*=') {
                New-TcpkFinding -Module 'os' -RuleId 'driver.inf-missing-catalog' `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title "INF names no CatalogFile: $($inf.Name)" `
                    -File $inf.FullName -Evidence "[Version] section has no CatalogFile= directive" `
                    -Cwe @('CWE-347') `
                    -Description ("The INF's [Version] section does not name a CatalogFile. A driver package " +
                        "without a .cat cannot be authenticode-verified as a package on install (Windows may " +
                        "warn / refuse depending on OS release and SecureBoot policy). Missing catalog is also " +
                        "consistent with a self-signed / dev-only package that was shipped by accident.") `
                    -Fix 'Add CatalogFile=<name>.cat to [Version] and ship the signed .cat alongside the .sys.'
            } else {
                # Optional: catalog named but missing on disk
                $catName = [regex]::Match($verBody, '(?im)^\s*CatalogFile\s*=\s*([^\s;]+)').Groups[1].Value
                if ($catName) {
                    $catPath = Join-Path $inf.Directory.FullName $catName
                    if (-not (Test-Path -LiteralPath $catPath)) {
                        New-TcpkFinding -Module 'os' -RuleId 'driver.inf-missing-catalog' `
                            -Severity 'MEDIUM' -Confidence 'Confirmed' `
                            -Title "INF references a CatalogFile that is not shipped: $($inf.Name) -> $catName" `
                            -File $inf.FullName -Evidence "CatalogFile=$catName; not found next to INF" `
                            -Cwe @('CWE-347') `
                            -Description ("The INF names a CatalogFile but the .cat is not present next to the INF. " +
                                "Install-time signature verification will fail and Windows will fall back to " +
                                "unsigned-driver policy for the release.") `
                            -Fix 'Ship the named .cat alongside the INF.'
                    }
                }
            }
        }
    }

    # ---- driver.installer-disables-dse ---------------------------------------------
    # Grep every shipped .ps1/.bat/.cmd/.vbs/.js/.iss for a bcdedit call that flips
    # testsigning ON or turns nointegritychecks ON. Note: this is Inferred (script
    # reachability from an installer action is not proven here).
    $scriptExts = @('.ps1','.bat','.cmd','.vbs','.js','.iss','.wxs')
    $scripts = @($treeFiles | Where-Object { $scriptExts -contains $_.Extension.ToLowerInvariant() -and $_.Length -lt 262144 })
    foreach ($scr in $scripts) {
        $body = $null
        try { $body = [IO.File]::ReadAllText($scr.FullName) } catch { continue }
        if (-not $body) { continue }
        $m = [regex]::Match($body,
            '(?im)bcdedit(\.exe)?\s+.*?/set\s+(TESTSIGNING\s+ON|NOINTEGRITYCHECKS\s+ON|LOADOPTIONS\s+DISABLE_INTEGRITY_CHECKS)')
        if ($m.Success) {
            New-TcpkFinding -Module 'os' -RuleId 'driver.installer-disables-dse' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Shipped script disables Driver Signature Enforcement: $($scr.Name)" `
                -File $scr.FullName -Evidence $m.Value.Trim() `
                -Cwe @('CWE-693','CWE-347') `
                -Description ("A script in the install tree calls bcdedit with a switch that turns off " +
                    "Driver Signature Enforcement (TESTSIGNING ON, NOINTEGRITYCHECKS ON, or LOADOPTIONS " +
                    "DISABLE_INTEGRITY_CHECKS). On the host that runs it, any driver (including an attacker's " +
                    "modified copy of the shipped .sys) loads without signature. Inferred because the script may " +
                    "sit under docs/ or samples/ and never be reached by the actual installer.") `
                -Fix 'Delete the bcdedit call. If a driver has to be loaded in test mode during development, do it out-of-band and never ship the script.'
        }
    }

    # ---- driver.service-regkey-dacl-writable + driver.imagepath-outside-system32 ---
    # These need the registry. Cross-reference the shipped .sys basename against
    # HKLM\SYSTEM\CurrentControlSet\Services and evaluate the DACL of the matched key.
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $svcKeys = $null
    try { $svcKeys = @(Get-ChildItem -Path $svcRoot -ErrorAction SilentlyContinue) } catch { }
    if ($svcKeys -and $kernelSysConfirmed.Count -gt 0) {
        $sysBasenames = @($kernelSysConfirmed | ForEach-Object { $_.BaseName.ToLowerInvariant() })
        $terms = @()
        if ($NameLike) { $terms = Get-TcpkNameTerms -NameLike $NameLike }
        foreach ($k in $svcKeys) {
            $keyName = $k.PSChildName
            $keyNameLc = $keyName.ToLowerInvariant()
            $props = $null
            try { $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
            if ($props.Type -notin 1,2) { continue }
            # Match: either the service name matches a shipped .sys basename, or NameLike hits.
            $isOurs = ($sysBasenames -contains $keyNameLc)
            if (-not $isOurs -and $terms.Count -and (Test-TcpkTermMatch -Text $keyName -Terms $terms)) { $isOurs = $true }
            if (-not $isOurs) {
                # ImagePath-based fallback: does the ImagePath name a shipped .sys?
                $ip = "$($props.ImagePath)"
                if ($ip) {
                    $ipNorm = ($ip -replace '^\\SystemRoot\\','' -replace '^\\\?\?\\','').ToLowerInvariant()
                    foreach ($base in $sysBasenames) {
                        if ($ipNorm.EndsWith("\$base.sys")) { $isOurs = $true; break }
                    }
                }
            }
            if (-not $isOurs) { continue }

            # Is this service the target's? Yes when the image it loads lies under -Path or is a
            # byte-identical copy of a .sys under -Path (an installer that copies the driver to
            # System32\drivers). A matching service or file name alone is host state.
            $keyPath = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$keyName"
            $img = _DriverImage "$($props.ImagePath)" $keyName
            $tie = '"' + $img + '"'
            $notCompared = ''
            if (-not (Test-TcpkPathUnderTarget -Value $tie -InstallDir $Path)) {
                $twin = Find-TcpkTreeTwin -SystemPath $img -Root $Path
                if ($twin.Found) { $tie = '"' + @($twin.Twins)[0] + '"' }
                elseif (-not $twin.Ok) { $notCompared = "$($twin.Reason)" }
            }
            $match = "Driver service '$keyName' matched the target by name"

            # DACL check
            $kg = Get-TcpkKeyWriteGrants -Key $keyPath -Need 'Any'
            if (-not $kg.Ok) {
                $unread.Add($keyPath)
            } elseif (@($kg.GrantRecords).Count -gt 0) {
                # CreateSubKey alone leaves ImagePath as it is. It allows a Performance subkey whose
                # Library DLL is loaded by performance counter readers; that such a reader runs on
                # this host is not measured, so it is a lead.
                $setters = @($kg.GrantRecords | Where-Object { @($_.Rights | Where-Object { $_ -ne 'CreateSubKey' }).Count -gt 0 })
                $sev = 'HIGH'; $conf = 'Confirmed'
                $what = "lets a standard user change ImagePath (SetValue), or rewrite the DACL or the owner and " +
                    "then change it. An attacker points ImagePath at another file, which is loaded with kernel " +
                    "privileges at the next driver start, subject to the driver signing policy of the host."
                if (-not $setters.Count) {
                    $sev = 'MEDIUM'; $conf = 'Inferred'
                    $what = "lets a standard user create subkeys but not change ImagePath. A Performance subkey " +
                        "created there names a Library DLL that performance counter readers load, some of which " +
                        "run as SYSTEM. Whether one reads this service's counters on this host was not measured."
                }
                $ev = "$(@($kg.Grants | Select-Object -First 4) -join '; '); image=$img"
                if ($notCompared) {
                    $ev = "$ev; image-compare=$notCompared"
                    $what = "$what The installed driver could not be compared with the shipped ones ($notCompared), so " +
                        "whether this service belongs to the target is open."
                    $unread.Add("$img (not compared with the shipped drivers: $notCompared)")
                }
                $sa = Resolve-TcpkHostStateBasis -ImagePath $tie -TargetRoot $Path -ActionableSeverity $sev -Subject $keyPath -MatchDetail $match
                New-TcpkFinding -Module 'os' -RuleId 'driver.service-regkey-dacl-writable' `
                    -Severity $sa.Severity -Confidence $conf `
                    -Title "Kernel driver service key is non-admin writable: $keyName" `
                    -File $keyPath `
                    -Evidence $ev `
                    -Cwe @('CWE-732','CWE-1188') `
                    -AttributionBasis $sa.Basis -Subject $sa.Subject `
                    -Description ("HKLM\SYSTEM\CurrentControlSet\Services\$keyName holds Type=$($props.Type) " +
                        "(1=kernel, 2=file-system driver) and its DACL " + $what) `
                    -Fix 'Restrict the service key DACL to SYSTEM + BUILTIN\Administrators write. Read for authenticated users if the tooling needs it; do not grant write.'
            }

            # ImagePath outside System32\drivers
            $ip = "$($props.ImagePath)"
            if ($ip) {
                $drvDir = "$env:SystemRoot".TrimEnd('\') + '\System32\drivers\'
                $inSystem32 = $img.StartsWith($drvDir, [System.StringComparison]::OrdinalIgnoreCase)
                if (-not $inSystem32) {
                    $sa = Resolve-TcpkHostStateBasis -ImagePath $tie -TargetRoot $Path -ActionableSeverity 'INFO' -Subject $keyPath -MatchDetail $match
                    New-TcpkFinding -Module 'os' -RuleId 'driver.imagepath-outside-system32' `
                        -Severity 'INFO' -Confidence 'Confirmed' `
                        -Title "Kernel driver service ImagePath outside System32\drivers: $keyName" `
                        -File $keyPath `
                        -Evidence "ImagePath=$ip; image=$img" `
                        -AttributionBasis $sa.Basis -Subject $sa.Subject `
                        -Description ("The service key names a driver image that does not live under " +
                            "%SystemRoot%\System32\drivers. Legitimate for some vendor drivers, but a non-standard " +
                            "location is worth pairing with the folder-DACL rule above: if the containing folder " +
                            "is user-writable, the driver bytes can be swapped without changing the ImagePath.") `
                        -Fix 'If policy allows, move the driver under %SystemRoot%\System32\drivers so the OS-default folder DACL applies.'
                }
            }
        }
    }

    if ($unread.Count) {
        New-TcpkFinding -Module 'os' -RuleId 'driver.dacl-unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "Driver ACLs or images that could not be read: $($unread.Count)" `
            -File $Path -Evidence "count=$($unread.Count); $(@($unread | Select-Object -First 5) -join '; ')" `
            -Description 'The ACL of these driver files, folders or service keys, or the installed driver itself, could not be read with the rights of this scan, so they were not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated to read the rest.'
    }
}
