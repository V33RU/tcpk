function Test-TcpkWritablePath {
<#
.SYNOPSIS
    Detect writable directories in the system PATH (binary planting surface).

.DESCRIPTION
    The system and user PATH environment variable determines where Windows
    searches for executables.  If any directory in the PATH is writable by
    non-admin users, an attacker can plant a malicious binary with the same
    name as a legitimate tool (e.g. python.exe, git.exe, curl.exe) and it
    will be executed instead of the real one whenever the application or any
    child process resolves that name.

    This is particularly dangerous for thick-client applications that shell
    out to external tools via Process.Start without a full path.

    MITRE ATT&CK T1574.007 (Path Interception by PATH Environment Variable).

    Writability is decided by SID and access mask (Get-TcpkPlantGrants), so it holds on
    non-English Windows. A PATH entry that does not exist is reported when a non-admin user
    can create it (FILE_ADD_SUBDIRECTORY on its nearest existing ancestor), because the
    search still visits it.

    RULES
      path.writable-entry  HIGH, Confirmed, for an entry in, at or above the audited directory.
                           %LOCALAPPDATA%\Microsoft\WindowsApps is on the PATH of every Windows
                           user and writable for its owner by design. It says nothing about the
                           application and is INFO, ambient; the attack graph uses it together
                           with a name the application does not find.
      path.network-entry   An entry on a share or a mapped drive. Whoever controls the server
                           supplies the file. Nothing on the network is opened, so who that is
                           was not measured: Inferred. INFO, or MEDIUM when the entry is in the
                           audited directory.
      path.drive-missing   An entry of the system PATH on a drive letter that does not exist. It
                           is searched as soon as the letter does. Whether a standard user can
                           bring that about (by mounting an image, for example) was not
                           verified: INFO, Inferred.
      path.not-evaluated   INFO. Entries of the application whose permissions were not readable.

.PARAMETER Path
    File or directory to scan (used to identify application-specific PATH
    entries; also checks the system PATH).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkWritablePath')) { return }

    # Resolve the target install directory for relevance filtering
    $tgtItem = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $tgtItem) { return }
    $targetDir = if ($tgtItem.PSIsContainer) { $tgtItem.FullName } else { $tgtItem.DirectoryName }
    $targetDir = $targetDir.TrimEnd('\')

    $pathDirs = @()
    $sysPath = Get-TcpkPathVariable -Target 'Machine'
    if ($sysPath) { $pathDirs += $sysPath.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries) }
    $usrPath = Get-TcpkPathVariable -Target 'User'
    if ($usrPath) { $pathDirs += $usrPath.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries) }

    # PATH entries that are user-writable BY DESIGN, not by vendor mistake. These live in
    # the user's own profile, so the user can always write to them, and an elevated process
    # launched from that user's session inherits the user PATH -- which is precisely the
    # privilege crossing. %LOCALAPPDATA%\Microsoft\WindowsApps is the sink in several of the
    # publicly disclosed DLL-hijack reports in this class.
    #
    # They must bypass the target-relevance filter below. That filter keeps this check
    # attributable by only reporting PATH directories at or around the install tree -- but
    # WindowsApps sits nowhere near an install dir, so the single highest-yield hijack sink
    # on Windows was structurally unreachable by this check.
    $knownSinks = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($env:LOCALAPPDATA) { [void]$knownSinks.Add((Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps').TrimEnd('\')) }

    # PATH entries may be REG_EXPAND_SZ (%ProgramFiles%\x); the loader expands them. A drive-root
    # entry trims to 'C:', which Windows reads as the current directory of that drive, so the root
    # is kept as 'C:\'.
    $clean = {
        param([string]$Entry)
        $x = [Environment]::ExpandEnvironmentVariables($Entry.Trim().Trim('"')).TrimEnd('\')
        if ($x.Length -eq 2 -and $x[1] -eq ':') { $x = $x + '\' }
        $x
    }
    $sysSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sp in "$sysPath".Split(';')) { $x = & $clean $sp; if ($x) { [void]$sysSet.Add($x) } }
    $windows = "$env:SystemRoot".TrimEnd('\')
    if (-not $windows) { $windows = 'C:\Windows' }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $open = New-Object 'System.Collections.Generic.List[string]'
    $isCopy = ((Get-TcpkDllDirBar -Dir $targetDir) -eq 'copy')

    foreach ($dir in $pathDirs) {
        $d = & $clean $dir
        if (-not $d) { continue }
        if (-not $seen.Add($d)) { continue }
        if ($d.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { continue }
        if ($d -ieq $windows -or $d.StartsWith("$windows\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $scope = 'user'
        if ($sysSet.Contains($d)) { $scope = 'system' }

        # A share is classified by its text and never opened, an existence test included.
        $bar = Get-TcpkPathEntryBar -Dir $d
        if ($bar) {
            $loc = Get-TcpkPathLocality -Path $d
            if ($bar -eq 'missing-drive' -and $scope -ne 'system') {
                Write-Verbose "Test-TcpkWritablePath: '$d' in the user PATH is on a drive that does not exist; not reported"
                continue
            }
            $who = 'every process of this user'
            if ($scope -eq 'system') { $who = 'every process on this machine, services included' }
            $b = Resolve-TcpkHostStateBasis -ImagePath $d -TargetRoot $targetDir -MatchDetail "$scope PATH entry" -ActionableSeverity 'MEDIUM'
            if ($bar -eq 'network') {
                $how = 'on a share'
                if ($loc.Class -eq 'mapped-network') { $how = 'on a mapped drive, which exists in the logon session that mapped it' }
                elseif ($loc.Class -eq 'local') {
                    $how = 'a link to a share'
                    $link = Get-TcpkServiceDllRemoteLink -Path $d
                    if ($link) { $loc.Server = $link.Server; $loc.Share = $link.Share }
                }
                New-TcpkFinding -Module 'os' -RuleId 'path.network-entry' -Severity $b.Severity -Confidence 'Inferred' `
                    -Title "PATH entry on the network: $d" -File $d `
                    -Evidence "$scope PATH; locality=$($loc.Class); server=$(ConvertTo-TcpkEvidenceText $loc.Server); share=$(ConvertTo-TcpkEvidenceText $loc.Share); acl=not-read" `
                    -Cwe @('CWE-427', 'CWE-426') `
                    -Description ("This entry of the $scope PATH is $how. It is searched by $who for a program or DLL " +
                        'asked for by name and not found earlier, so whoever controls the server, the share or an ' +
                        'unsigned connection to it can supply the file. Nothing on the network was opened: what is in ' +
                        'the directory and who can write it were not measured, so this is a lead.') `
                    -Fix 'Remove the entry from PATH, or install the tools in a local directory only administrators can write.' `
                    -AttributionBasis $b.Basis -Subject $d -Dimension 'path-entry-locality' -ObsValue "$($loc.Class)" -Basis 'Inferred'
            } else {
                New-TcpkFinding -Module 'os' -RuleId 'path.drive-missing' -Severity 'INFO' -Confidence 'Inferred' `
                    -Title "System PATH entry on a drive that does not exist: $d" -File $d `
                    -Evidence "$scope PATH; drive=$($loc.Letter); drive-missing=true; letter-creation=not-verified" `
                    -Cwe @('CWE-427', 'CWE-426') `
                    -Description ("Drive $($loc.Letter): does not exist in the session of this scan. The entry is in the " +
                        "environment of $who, and is searched as soon as a drive with that letter exists. A standard user " +
                        'may be able to bring one about by mounting a disk image or connecting removable media. Whether ' +
                        'the letter would be this one, and whether a service would see it, was not verified.') `
                    -Fix 'Remove the stale entry from the system PATH.' `
                    -AttributionBasis $b.Basis -Subject $d -Dimension 'path-entry-locality' -ObsValue 'missing-drive' -Basis 'Inferred'
            }
            continue
        }

        # Only report PATH dirs related to the target: dir is a parent of
        # the target, dir is inside the target, or dir equals the target. The PATH of this host
        # has nothing to do with a target that was unpacked for the scan, wherever the copy is.
        $isKnownSink = $knownSinks.Contains($d)
        $dNorm = ($d -replace '/', '\').TrimEnd('\').ToLower()
        $tNorm = ($targetDir -replace '/', '\').TrimEnd('\').ToLower()
        $isParent = $tNorm.StartsWith($dNorm + '\')
        $isChild  = $dNorm.StartsWith($tNorm + '\')
        $isEqual  = $dNorm -eq $tNorm
        $related = (-not $isCopy -and ($isParent -or $isChild -or $isEqual))
        if (-not $related -and -not $isKnownSink) { continue }

        # A PATH entry that does not exist is still searched. If a standard user can create
        # it, it is as good as a writable one: that is the classic leftover entry of an
        # uninstalled tool under a drive root. Get-TcpkPlantGrants walks up to the nearest
        # existing ancestor and asks for FILE_ADD_SUBDIRECTORY there.
        $exists = Test-Path -LiteralPath $d -PathType Container
        if (-not $exists -and $isKnownSink) { continue }

        # Writability by SID and access mask (Get-TcpkPlantGrants), not by account name: a
        # name regex missed non-English installs and counted WriteAttributes as a write.
        $g = $null
        try { $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($d, 'tcpk-plant-probe.exe')) } catch { $g = $null }
        if (-not $g -or -not $g.Ok) {
            Write-Verbose "Test-TcpkWritablePath: ACL of '$d' (or its nearest existing ancestor) could not be read"
            if (-not $isKnownSink) { $open.Add("$d ($scope PATH)") }
            continue
        }
        $bad = @($g.Grants | Where-Object { $_ })
        # A profile-local sink usually grants the OWNING USER rather than a well-known group,
        # so the SID check above legitimately finds nothing. Writability is structural
        # there -- it is the user's own directory -- so do not require a group ACE for it.
        if ($bad.Count -eq 0 -and -not $isKnownSink) { continue }

        $ev = if ($bad.Count) {
            $bad -join '; '
        } else {
            # sink=user-profile: only its owner can write it, so the attack graph joins it only
            # to a privileged process.
            'sink=user-profile; user-writable by design (directory lives in the current user profile)'
        }
        if (-not $exists) { $ev = "missing; creatable under $($g.Anchor): $ev" }

        if ($isKnownSink) {
            # The directory is a Windows default of the scanning account. It exists on every
            # Windows box whatever the target is, so it is ambient state: INFO. It matters when
            # this application also searches for a name it does not find from a process launched
            # in that session, and the attack graph makes that join from this row.
            $b = Resolve-TcpkHostStateBasis -ImagePath $d -TargetRoot $targetDir -MatchDetail 'default entry of the user PATH' -ActionableSeverity 'MEDIUM'
            New-TcpkFinding -Module 'os' -RuleId 'path.writable-entry' `
                -Severity $b.Severity -Confidence 'Confirmed' `
                -AttributionBasis $b.Basis -Subject $d -Dimension 'path-entry-sink' -ObsValue 'user-profile' -Basis 'Measured' `
                -Title "Known user-writable PATH sink on the search path: $d" `
                -File $d `
                -Evidence "$scope PATH; $ev" `
                -Cwe @('CWE-427','CWE-426') `
                -Description ('This directory is in the ' + $scope + ' PATH and sits in the ' +
                    'current user profile, so any non-admin user can write to it. It is a ' +
                    'Windows default, NOT a vendor mistake -- but an elevated process launched ' +
                    'from this user session inherits the user PATH, so anything this application ' +
                    'resolves by NAME rather than by full path can be satisfied from here. That ' +
                    'is the privilege crossing behind the publicly disclosed DLL-hijack reports ' +
                    'in this class, where a missing DLL (for example tcmalloc.dll, providers.dll, ' +
                    'perf.dll) was planted in this exact directory and loaded by an elevated ' +
                    'process. On its own this is only the SINK: it matters when paired with a ' +
                    'name this application searches for and does not find.') `
                -Fix ('The vendor cannot remove this directory from PATH, and does not need to. ' +
                    'Fix the loading side instead: load DLLs by full path, call ' +
                    'SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) at startup, remove ' +
                    'imports of DLLs that are not shipped, and launch child processes with a ' +
                    'fully qualified path rather than a bare name.')
        } else {
            $titleLead = "Writable $scope PATH directory"
            if (-not $exists) { $titleLead = "Creatable $scope PATH directory (missing)" }
            New-TcpkFinding -Module 'os' -RuleId 'path.writable-entry' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "${titleLead}: $d" `
                -File $d `
                -Evidence "$scope PATH; $ev" `
                -Cwe @('CWE-427','CWE-426') `
                -Description ('This directory is in the ' + $scope + ' PATH and is writable by ' +
                    'non-admin users' + $(if ($exists) { '' } else { ' (it does not exist, and a non-admin user can create it under ' + $g.Anchor + ')' }) +
                    '. An attacker can plant a malicious executable here with the ' +
                    'same name as a legitimate tool. When the application (or any process on the ' +
                    'system) resolves that tool name, the planted binary runs instead ' +
                    '(ATT&CK T1574.007 Path Interception).') `
                -Fix "Remove the directory from PATH or restrict its ACL to administrators/SYSTEM only."
        }
    }

    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkWritablePath'
    if ($o) {
        New-TcpkFinding -Module 'os' -RuleId 'path.not-evaluated' @o `
            -Title 'PATH entries of the application: permissions were not read' -File $targetDir `
            -Description 'These PATH entries belong to the audited directory and it is not known who can write them. That is not a clean result. Run the check elevated, on the machine the application is installed on.' `
            -Subject $targetDir -Dimension 'path-entry-coverage'
    }
}
