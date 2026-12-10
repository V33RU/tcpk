function Test-TcpkProcessDacl {
<#
.SYNOPSIS
    E15. Running-process DACL -- injectable by low-privileged users?

.DESCRIPTION
    Reads the target process's discretionary ACL (GetSecurityInfo) and flags a
    LOW-PRIVILEGE group (Everyone, Authenticated Users, Users, INTERACTIVE, Domain
    Users and the other well-known low-privilege SIDs) that holds one of the takeover
    rights: PROCESS_VM_WRITE, PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION,
    PROCESS_DUP_HANDLE, PROCESS_CREATE_PROCESS, WRITE_DAC or WRITE_OWNER.

    Groups are matched by SID and rights by PROCESS access bits, after the generic bits
    are mapped and the rights denied to the group or to every standard user are removed.
    Query, read, terminate and synchronize rights are not takeover rights and are not
    reported. A process with a NULL DACL grants everything to everyone and is reported.

    Whether such a grant is an ESCALATION is measured, not assumed. Windows compares
    integrity levels before it reads the DACL: a process object normally carries a label
    with the level of its token and the no-write-up policy, and a caller below that label
    is refused all of these rights whatever the DACL grants. So both the label of the
    process object and the integrity level of its token are read:

      LOW     Confirmed  the label stops the granted group. A standard user runs at
                         Medium, so this is the normal case for a High or System process.
                         The grant is still wrong: it serves a caller at the level of the
                         label that is in the group, such as a service account.
      HIGH    Confirmed  the label lets the group through and the token is High or System
      MEDIUM  Confirmed  the same for a Medium token: another standard user of the host can
                         run code as the user of the process
      LOW     Confirmed  the same for a token below Medium
      HIGH    Inferred   the integrity level of the token could not be read. An unmeasured
                         boundary must not read as an absent one.

    A label that could not be read makes any of them Inferred. The process owner's own
    full-control ACE is intentionally ignored (that is normal, not a finding).

.PARAMETER ProcessName
    Name of the running process (no .exe).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName='ByName')][string]$ProcessName,
        [Parameter(Mandatory, ParameterSetName='ById')][int]$ProcessId
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkProcessDacl')) { return }

    $procs = if ($PSCmdlet.ParameterSetName -eq 'ByName') {
        Get-TcpkProcess -ProcessName $ProcessName
    } else {
        Get-TcpkProcess -ProcessId $ProcessId
    }

    foreach ($p in $procs) {
        # Whether a weak process DACL is an ESCALATION depends on where this process sits
        # relative to the principal being granted the rights, and on whether the integrity
        # label of the process lets that principal use them at all. Both are measured here and
        # judged per grant by Resolve-TcpkProcessGrantRating. -1 means the integrity could not
        # be read, which is treated as unknown rather than assumed safe.
        $intRid = -1
        try { $intRid = Get-TcpkProcessIntegrityRid -ProcessId $p.Id } catch { $intRid = -1 }
        $intLabel = if ($intRid -ge 0) { Get-TcpkIntegrityLabel -Rid $intRid } else { 'unreadable' }

        $sddl = Read-TcpkProcessSddl -ProcessId $p.Id
        $why = ''
        $takeover = $null
        if (-not $sddl) {
            $why = 'OpenProcess/GetSecurityInfo denied (likely insufficient rights).'
        } else {
            $takeover = Get-TcpkProcessTakeoverGrants -Sddl $sddl
            if (-not $takeover.Ok) { $why = 'The DACL was read but could not be parsed.' }
        }
        if ($why) {
            New-TcpkFinding -Module 'runtime' -RuleId 'process.dacl-unreadable' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "Could not read DACL for $($p.Name) (PID $($p.Id))" `
                -File "$($p.Name) (PID $($p.Id))" -Evidence $why
            continue
        }

        if (-not @($takeover.Grants).Count) { continue }

        $label = ConvertFrom-TcpkLabelSddl (Read-TcpkProcessSddl -ProcessId $p.Id -Section 'Label')
        $labelText = 'unreadable'
        if ($label.Ok) {
            $labelText = Get-TcpkIntegrityLabel -Rid $label.Rid
            if ($label.NoWriteUp) { $labelText = "$labelText,no-write-up" }
        }

        foreach ($g in @($takeover.Grants)) {
            $sidVal  = "$($g.Sid)"
            $acct    = "$($g.Account)"
            $granted = @($g.Rights)
            $rate    = Resolve-TcpkProcessGrantRating -Sid $sidVal -TokenRid $intRid -Label $label
            $note    = "target integrity: $intLabel"
            if ($rate.Stopped) { $note = "$note, its label stops a lower caller" }

            New-TcpkFinding -Module 'runtime' -RuleId 'process.dacl-injectable' `
                -Severity $rate.Severity -Confidence $rate.Confidence `
                -Title "$($p.Name) process DACL grants injection rights to $acct ($note)" `
                -File "$($p.Name) (PID $($p.Id))" `
                -Evidence "$acct ($sidVal) -> $($granted -join ', '); target integrity=$intLabel; object label=$labelText" `
                -Cwe @('CWE-732','CWE-269') `
                -Description ('The DACL of this process grants a low-privileged group rights that allow code ' +
                    'injection or a DACL rewrite. Severity follows the measured integrity levels: ' +
                    $rate.Why + '.') `
                -Fix 'Do not loosen the default process DACL. Remove explicit grants to Users/Everyone/Authenticated Users.'
        }
    }
}
