function Test-TcpkMsiCustomActions {
<#
.SYNOPSIS
    C28. Custom actions of the installer packages in the target that run as SYSTEM, and what a
    standard user can put into them.

.DESCRIPTION
    Reads the tables of every .msi and .msm file under -Path. No installer is started and nothing is
    installed.

    A custom action runs in the system context when it is deferred, a rollback or a commit action
    (Type 0x400) and does not impersonate the user (Type 0x800). An immediate action never does,
    whatever other bits it has. Almost every package for the machine has such actions, so they are
    listed once per package as INFO. A finding needs a way in:

      PROPERTIES. When a user who is no administrator starts an elevated run of a package (a
      managed or advertised product, AlwaysInstallElevated, a repair), Windows Installer passes
      only the restricted public properties on: a fixed list, and the names the package adds in
      SecureCustomProperties. EnableUserControl, in the package or as a policy of the machine, lets
      every public property through. Such a property in the command line of a system action is
      text of the user in a SYSTEM process. A property that is not passed on is no finding.

      DLL SEARCH. A DLL in the Binary table imports other DLLs. A name that is in no system
      directory is searched for along PATH. When a directory of the machine PATH takes files of a
      standard user, that user decides what the SYSTEM process loads. Only on such a host, the DLL is
      copied from the package to the work folder of the tool to read its imports. It gets a name
      nothing loads (image.bin), is never loaded, and is deleted again.

    Rules:
      msi.custom-action.system-elevation  Inferred. A property a standard user can pass
                                            HIGH    decides which program runs, or is part of a
                                                    cmd or PowerShell command
                                            MEDIUM  is an argument of another program
      msi.custom-action-dll-phantom       HIGH, Inferred. The flags msiexec.exe loads the DLL with
                                          are not documented.
      msi.custom-action.system-list       INFO. The system actions of a package, and the properties a
                                          standard user can pass into the input of their DLLs and
                                          scripts or that name a directory
      msi.custom-action.not-evaluated     INFO. Packages, streams or settings that were not read.
      msi.always-install-elevated         INFO. The policy of that name is 1 for the machine and in
                                          the HKCU of the account that scans: a state of the scanning
                                          host, not of the target. HKCU is that account's hive, so on
                                          an elevated scan it says nothing about a standard user.

    What is not measured: whether a standard user can start an elevated run of the package on this
    host, and what an action does with its input. For installed products see
    Test-TcpkMsiRepairSurface.

    LIMITS
      * The input another DLL computes at run time is in no table and is not seen.
      * Patches (.msp) and packages inside an .exe are not opened.

.PARAMETER Path
    Directory, or a single .msi or .msm file to audit.

.EXAMPLE
    Test-TcpkMsiCustomActions -Path 'C:\Downloads\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkMsiCustomActions')) { return }

    # ------------------------------------------------------------------
    # AlwaysInstallElevated. Both values are read here, so Confirmed. HKCU is the hive of the
    # account that scans, and the policy is the host's, not the target's: INFO host state,
    # attribution 'unproven' like the other host-state checks.
    # ------------------------------------------------------------------
    $aieHklm = try { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -EA Stop).AlwaysInstallElevated } catch { 0 }
    $aieHkcu = try { (Get-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -EA Stop).AlwaysInstallElevated } catch { 0 }
    if ($aieHklm -eq 1 -and $aieHkcu -eq 1) {
        $aieKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated'
        $elevated = 'unknown'
        try { $elevated = "$([bool](Test-TcpkIsAdmin))".ToLowerInvariant() } catch { Write-Verbose "elevation of the scan not read: $($_.Exception.Message)" }
        New-TcpkFinding -Module 'os' -RuleId 'msi.always-install-elevated' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title 'AlwaysInstallElevated is 1 in HKLM and in the HKCU of the scanning account (state of the scanning host)' `
            -File $aieKey `
            -Evidence "HKLM=1; HKCU=1; hkcu=scanning-account; scan-elevated=$elevated; read-on=scan-host" `
            -Cwe @('CWE-250','CWE-269') `
            -AttributionBasis 'unproven' -Subject $aieKey -Dimension 'msi-always-install-elevated' -ObsValue 'hklm=1;hkcu=1' -Basis 'Measured' `
            -Description ('AlwaysInstallElevated is 1 in HKLM and in HKCU, as read on this host. With both ' +
                'set, Windows Installer runs the packages this account installs with elevated rights, ' +
                'custom actions included. HKCU is the hive of the account that ran the scan: on an ' +
                'elevated scan it says nothing about a standard user, whose own value was not read. ' +
                'This is the state of the scanning host, not of the audited application.') `
            -Fix ('Disable AlwaysInstallElevated via GPO: Computer and User Configuration -> ' +
                'Administrative Templates -> Windows Components -> Windows Installer -> ' +
                '"Always install with elevated privileges" = Disabled.')
    }

    # A single file is opened only when it is an installer database: the audit hands this
    # check whatever the target is. That is an .msi or a merge module (.msm), which has the
    # same format and its own CustomAction table. A patch (.msp) is left out: it is a
    # different storage that cannot be opened as a database in this mode.
    # The extension is tested on every file instead of with a '*.msi' filter, which also matches
    # 8.3 short names (setup.msix).
    $maxPackages = 20
    $open = New-Object 'System.Collections.Generic.List[string]'
    $msiFiles = @(Get-TcpkChildItemSafe -Path $Path -File | Where-Object { $_ -and ($_.Extension -ieq '.msi' -or $_.Extension -ieq '.msm') })
    if (-not $msiFiles.Count) { return }
    if ($msiFiles.Count -gt $maxPackages) { $open.Add("$($msiFiles.Count - $maxPackages) more packages (the check reads $maxPackages)") }

    foreach ($msi in @($msiFiles | Select-Object -First $maxPackages)) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add("$($msi.FullName) (time budget of the check used up)"); continue }
        # One package the code cannot handle does not end the check.
        try {
            $pkg = Get-TcpkMsiPackage -Path $msi.FullName
            if (-not $pkg.Ok) {
                $open.Add("$($msi.FullName) ($($pkg.Error))")
                try { Add-TcpkScanSkip -Kind 'Unreadable' -ItemPath $msi.FullName } catch { }
                continue
            }
            if ($pkg.Capped) { $open.Add("$($msi.FullName) (tables longer than $($script:TcpkMsiMaxRows) rows)") }
            $acts = @(Get-TcpkMsiSystemActions -Package $pkg)
            if (-not $acts.Count) { continue }

            $pass = Get-TcpkMsiPassable -Package $pkg
            if ($pass.Unread) { $open.Add($pass.Unread) }

            # ---- the list -----------------------------------------------------------------------
            $names = @($acts | Select-Object -First 20 | ForEach-Object { "$($_.Name -replace '[,;|=()]', '_')($($_.Kind)/$($_.From)/$($_.Phase))" }) -join ','
            if ($acts.Count -gt 20) { $names = "$names,(+$($acts.Count - 20) more)"; foreach ($a in $acts) { Write-Verbose "system action in $($msi.Name): $($a.Name)" } }
            $note = 'This is normal for a package that installs for the machine. It says which code runs with the highest rights when the package is installed, repaired or removed.'
            if ($pkg.PerUser) { $note = 'The package says that it needs no elevation and does not ask for an installation for the machine, so these actions then run with the rights of the user.' }
            $soft = @(foreach ($a in $acts) {
                foreach ($r in @(Get-TcpkMsiPropertyReach -Package $pkg -Action $a -Passable $pass)) { if ($r.Directory -or $r.Use -eq 'data') { "$($a.Name -replace '[,;|=:]', '_'):$($r.Property)" } }
            })
            $ev = "actions=$names; elevation-not-required=$("$($pkg.PerUser)".ToLowerInvariant())"
            if ($soft.Count) { $ev = "$ev; input-from-user-properties=$(@($soft | Select-Object -First 20) -join ',')"; if ($soft.Count -gt 20) { $ev = "$ev,(+$($soft.Count - 20) more)" } }
            New-TcpkFinding -Module 'os' -RuleId 'msi.custom-action.system-list' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "Installer actions marked to run as SYSTEM: $($msi.Name) ($($acts.Count))" -File $msi.FullName `
                -Evidence $ev `
                -Description "The CustomAction table of the package has $($acts.Count) actions that are queued in the install script (Type 0x400) and do not impersonate the user (Type 0x800). $note" `
                -Fix 'Keep this list short. Run an action without the NoImpersonate bit where the rights of the user are enough.' `
                -Subject $msi.FullName -Dimension 'msi-system-actions' -ObsValue "$($acts.Count)" -Basis 'Measured'
            if ($pkg.PerUser) { continue }

            # ---- properties of the user ---------------------------------------------------------
            foreach ($a in $acts) {
                $f = Get-TcpkMsiPropertyFinding -Package $pkg -Action $a -Passable $pass
                if (-not $f) { continue }
                # Property reachability is read from the tables; no run was observed.
                $conf = 'Inferred'
                New-TcpkFinding -Module 'os' -RuleId 'msi.custom-action.system-elevation' `
                    -Severity $f.Severity -Confidence $conf `
                    -Title "MSI $($a.Phase) custom action runs as SYSTEM with a property a standard user can set: $($a.Name)" `
                    -File $msi.FullName -Evidence $f.Evidence -Cwe $f.Cwe `
                    -Description "$($f.Text) A standard user can set it in a run of this package that is elevated: a managed or advertised installation, AlwaysInstallElevated, or a repair. Whether such a run can be started on this host was not measured." `
                    -Fix $f.Fix -Subject "$($msi.FullName)|$($a.Name)" -Dimension 'msi-action-property' -ObsValue $f.Use -Basis 'Inferred'
            }

            # ---- DLLs the action DLLs import ----------------------------------------------------
            foreach ($h in @(Get-TcpkMsiActionDllPlants -Package $pkg -Actions $acts -Open $open)) {
                $f = Format-TcpkMsiDllPlant -Plant $h
                New-TcpkFinding -Module 'os' -RuleId 'msi.custom-action-dll-phantom' -Severity 'HIGH' -Confidence 'Inferred' `
                    -Title "Installer action DLL imports a name a standard user can supply from PATH: $($h.Binary)" `
                    -File $msi.FullName -Evidence $f.Evidence -Cwe @('CWE-427') -Description $f.Text -Fix $f.Fix `
                    -Subject "$($msi.FullName)|$($h.Binary)|$($h.Dir)" -Dimension 'msi-action-dll-search' -ObsValue 'plantable' -Basis 'Inferred'
            }
        } catch { $open.Add("$($msi.FullName) ($($_.Exception.Message))") }
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkMsiCustomActions'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'msi.custom-action.not-evaluated' `
            -Title 'Installer packages: not everything could be evaluated' -File $Path `
            -Description 'These packages, streams or settings were not read, so nothing is known about the actions in them. That is not a clean result.' `
            -Subject $Path -Dimension 'msi-action-coverage'
    }
}
