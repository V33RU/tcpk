function Test-TcpkServicePermissions {
<#
.SYNOPSIS
    C02. Service binary writable / weak SDDL.

.DESCRIPTION
    Two questions about each Win32 service of the target:

      service.weak-dacl        can a standard user decide what the service runs, through the
                               DACL of the service object (sc.exe sdshow)? Reported for
                               SERVICE_CHANGE_CONFIG, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE
                               and GENERIC_ALL. The holder sets the program, the account and
                               the start type, so the result is code execution as
                               LocalSystem whatever the account and the start type are today.
                               The right to start or stop a service is not reported: Windows
                               grants it to ordinary users on many of its own services.
      service.writable-binary  can a standard user put another file in the place of the
                               program the service starts: overwrite it, or remove it and
                               create another under its name? A missing program, and a folder
                               that only accepts new files, are Test-TcpkServiceBinaryAcl.

    Both are decided by SID and access mask, so localized group names work, a deny removes the
    right and an inherit-only entry does not count. A missing (NULL) DACL is full access for
    everyone. Rights given to administrators, SYSTEM, the service itself or a named account
    are not reported.

    SEVERITY. service.weak-dacl is HIGH. service.writable-binary follows who runs the program,
    read from the service key: HIGH with boundary=true for LocalSystem or another account.
    MEDIUM and no boundary for a disabled service, which does not start until an administrator
    enables it. LOW and no boundary for a per-user service, which runs with the token of the
    user who logs on. HIGH without a boundary, as a lead (Inferred), when the key was not read.
    All of this only when the program is under -Path; every other service is INFO.

    What could not be read (the list of services, the descriptor of a service, the ACL of a
    program, a program on a share) is named in service.acl-unreadable (Skipped).

    LIMIT. A service hosted by svchost.exe has no program under -Path, so its DACL is INFO.
    Test-TcpkServiceDll checks the DLL of such a service and its registry key.

.PARAMETER NameLike
    Substring to match against the service Name (case-insensitive). Without a term only the
    services whose program is under -Path are examined.

.PARAMETER Path
    The audited target's install/expand root. A service whose program is inside this tree is
    always examined and is the only one reported above INFO (install-footprint attribution); a
    service that merely name-matches the target but lives elsewhere on the operator's machine
    is reported AMBIENT at INFO, so operator machine state is never attributed to the target.

.EXAMPLE
    Test-TcpkServicePermissions -NameLike Acme -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike, [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkServicePermissions')) { return }

    $terms = Get-TcpkNameTerms -NameLike $NameLike
    if (-not $terms.Count -and -not $Path) { return }

    $unread = New-Object 'System.Collections.Generic.List[string]'
    $services = @()
    try { $services = @(Get-TcpkCimSafe -ClassName Win32_Service -Strict) }
    catch { $unread.Add("the list of services ($($_.Exception.Message))") }

    foreach ($s in $services) {
        if (-not $s) { continue }
        $name = "$($s.Name)"
        $cmd = "$($s.PathName)"

        # The program. Finding it in an unquoted command line opens files, so the command line has
        # to start on a local drive: nothing on a share is opened.
        $exe = ''
        $loc = Get-TcpkPathLocality -Path ([Environment]::ExpandEnvironmentVariables($cmd))
        if ($loc.Class -eq 'local') { $exe = Get-TcpkCommandImagePath -CommandLine $cmd }
        # Quoted: an unquoted value is cut at the first '.com' or '.exe' in it, which is wrong for
        # a folder such as 'C:\Acme.com Agent'.
        $quoted = ''
        if ($exe) { $quoted = '"' + $exe + '"' }
        if (-not (Test-TcpkTermMatch -Text $name -Terms $terms) -and -not (Test-TcpkPathUnderTarget -Value $cmd -InstallDir $Path) -and
            -not (Test-TcpkPathUnderTarget -Value $quoted -InstallDir $Path)) { continue }
        if ($loc.IsNetwork) { $unread.Add("$name (program on a network path, not opened)") }
        $match = "Service '$name' matched target term"

        if ($exe -and (Test-TcpkImageFileExists -Path $exe)) {
            $g = Get-TcpkFileReplaceGrants -Path $exe
            $how = 'overwrite'
            $grants = @($g.Overwrite)
            if (-not $grants.Count) { $how = 'swap'; $grants = @($g.Swap) }
            if ($grants.Count) {
                # Account, start type and per-user bit from the service key, graded like a service
                # DLL that can be replaced.
                $key = Read-TcpkRegKeyRaw -Key "HKLM\SYSTEM\CurrentControlSet\Services\$name" -View '64' -ValueName @('ObjectName', 'Start', 'Type')
                $ctx = Get-TcpkServiceDllContext -ServiceName $name -KeyRead $key
                $grade = Get-TcpkServiceDllGrade -Context $ctx -Strength 'replace'
                $sa = Resolve-TcpkHostStateBasis -ImagePath $quoted -TargetRoot $Path -ActionableSeverity $grade.Severity -Subject $exe -MatchDetail $match

                $can = 'A standard user can overwrite the program of this service.'
                if ($how -eq 'swap') { $can = 'A standard user can remove the program of this service and create another file under its name.' }
                $conf = 'Confirmed'
                if ($ctx.PerUser) {
                    $who = 'It is a per-user service: it runs with the token of the user who logs on, so the replacement reaches another account only when a different user logs on.'
                } elseif ($ctx.Start -eq 'disabled') {
                    $who = "The service is disabled. It does not start until an administrator enables it, so the replacement runs nothing today. It would then run as $($ctx.Account)."
                } elseif ($grade.Boundary) {
                    $who = "The service runs as $($ctx.Account), so the replacement is code execution as that account at the next start."
                } else {
                    $who = 'The account and start type of the service could not be read, so who runs the replacement was not established.'
                    $conf = 'Inferred'
                }
                $ev = @("how=$how") + $grants + @("loader=$($ctx.Loader)", "loader-class=$($ctx.Class)", "start=$($ctx.Start)")
                # Only for the target's own program: the boundary of another service on the scan
                # host is not a fact about the target.
                if ($grade.Boundary -and $sa.Established) { $ev += 'boundary=true' }
                New-TcpkFinding -Module 'os' -RuleId 'service.writable-binary' `
                    -Severity $sa.Severity -Confidence $conf `
                    -Title "Service '$name' binary writable by non-admin" `
                    -File $exe -Evidence ($ev -join '; ') -Cwe @('CWE-732') `
                    -Description "$can $who" `
                    -Fix 'Restrict the program and its folder to administrators and SYSTEM (inherit from Program Files).' `
                    -AttributionBasis $sa.Basis -Subject $sa.Subject
            } elseif (-not $g.Ok) { $unread.Add("$name (ACL of $exe)") }
        }

        # The service object.
        $sd = Read-TcpkServiceSddl -Name $name
        if (-not $sd.Ok) { $unread.Add("$name (service DACL: $($sd.Error))"); continue }
        $c = Get-TcpkServiceControlGrants -Sddl $sd.Sddl
        if (-not $c.Ok) { $unread.Add("$name (service DACL not understood: $($sd.Sddl))"); continue }
        if (-not $c.Grants.Count) { continue }
        $subject = $name
        if ($exe) { $subject = $exe }
        $sa = Resolve-TcpkHostStateBasis -ImagePath $quoted -TargetRoot $Path -ActionableSeverity 'HIGH' -Subject $subject -MatchDetail $match
        $ev = @("service=$name") + $c.Grants
        if ($sa.Established) { $ev += @('loader-class=system', 'boundary=true') }
        New-TcpkFinding -Module 'os' -RuleId 'service.weak-dacl' `
            -Severity $sa.Severity -Confidence 'Confirmed' `
            -Title "Service '$name' can be reconfigured by non-admin" `
            -File $name -Evidence (($ev -join '; ') + "; sddl=$($sd.Sddl)") -Cwe @('CWE-732') `
            -Description ('The DACL of the service object gives a standard user the right to change its configuration, or to ' +
                'change the DACL or owner, which leads to that right. The holder can set another program, LocalSystem as the ' +
                'account and automatic start, also for a service that is disabled or runs under a weaker account today. The ' +
                'program then runs as LocalSystem at the next start of the service, at the latest when the machine restarts.') `
            -Fix 'Set a service DACL that gives SERVICE_CHANGE_CONFIG, WRITE_DAC and WRITE_OWNER to administrators and SYSTEM only (sc.exe sdset, or the installer). Ordinary users need at most query and start.' `
            -AttributionBasis $sa.Basis -Subject $sa.Subject
    }

    if ($unread.Count) {
        $shown = @($unread | Select-Object -First 10) -join ', '
        if ($unread.Count -gt 10) { $shown = "$shown (+$($unread.Count - 10) more)" }
        New-TcpkSkippedFinding -RuleId 'service.acl-unreadable' `
            -Title "Service permissions not read for $($unread.Count) object(s)" `
            -Reason "not-read=$($unread.Count); $shown. Not read is not a clean result; run the audit elevated, or check with: sc.exe sdshow <service>"
    }
}
