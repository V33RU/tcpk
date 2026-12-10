function Test-TcpkPwshProfileAcl {
<#
.SYNOPSIS
    C20. PowerShell profile.ps1 auto-load points: DACL and content sniff (ATT&CK T1546.013).

.DESCRIPTION
    Every PowerShell host launch of the current user (or every launch of that host by any
    user, for the AllUsers scope) sources up to two profile files. If a non-admin can write
    the file - or, if the file does not exist yet, create it - they land arbitrary code in
    the security context of anyone who opens a PowerShell session.

    Canonical paths, checked in this order:
      1. %WINDIR%\System32\WindowsPowerShell\v1.0\profile.ps1                 (AllUsers, AllHosts, 5.1 x64)
      2. %WINDIR%\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1 (AllUsers, CurrentHost, 5.1 x64)
      3. %WINDIR%\SysWOW64\WindowsPowerShell\v1.0\profile.ps1                 (AllUsers, AllHosts, 5.1 x86)
      4. %PROGRAMFILES%\PowerShell\7\ (and the x86 twin), both profile names  (AllUsers, 7.x)
      5. <Documents>\WindowsPowerShell\, both profile names                   (CurrentUser, 5.1)
      6. <Documents>\PowerShell\, both profile names                          (CurrentUser, 7.x)

    Rules:
      loadpoint.pwsh-profile.file-writable   HIGH    Confirmed  The profile file exists and a
                                                                 standard user can overwrite it, or
                                                                 delete it and create a new one.
      loadpoint.pwsh-profile.dir-writable    HIGH    Confirmed  The profile file does NOT exist and
                                                                 a standard user can create it. For
                                                                 a per-user profile whose folder is
                                                                 missing, the nearest existing
                                                                 ancestor is measured.
      loadpoint.pwsh-profile.hijack-source   MEDIUM  Inferred   An existing profile dot-sources
                                                                 or imports a local absolute path
                                                                 that a standard user can replace or
                                                                 create.
      loadpoint.pwsh-profile.acl-unreadable  INFO    Skipped    An ACL could not be read, so that
                                                                 location was not judged.

    These severities apply when the finding is tied to the audited target: the profile lies under
    -Path, or, for hijack-source, the referenced path does. Any other profile location is machine
    state that exists with or without the target, and is reported as INFO with the host-state
    attribution.

    Writability is decided by SID and access mask (the well-known low-privilege groups and Domain
    Users), after inherit-only ACEs are dropped and denied rights removed. A NULL DACL counts as
    full access for everyone. The current user's own SID is not in that set, so a per-user profile
    its owner can write is not reported: it is no gain over the rights the owner already has.

    Not measured: the script execution policy. Under Restricted no profile runs.

.PARAMETER Path
    The audited install directory or file. Ties a profile to the target. Without it every finding
    is host state (INFO).

.EXAMPLE
    Test-TcpkPwshProfileAcl -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkPwshProfileAcl')) { return }

    $root = "$Path"
    if ($root -and (Test-Path -LiteralPath $root -PathType Leaf)) { $root = Split-Path -Parent $root }
    $unread = New-Object 'System.Collections.Generic.List[string]'

    foreach ($p in @(Get-TcpkPwshProfileSlots)) {
        $target = "$($p.Path)"
        $parent = Split-Path -Parent $target
        # No PowerShell in this directory: nothing reads an all-users profile from it.
        if ($p.HostDir -and -not (Test-Path -LiteralPath $p.HostDir -PathType Container)) { continue }
        $own = Get-TcpkStartedFileRisk -Path $target
        if ($own.Unread) { $unread.Add($own.Unread) }
        $sa = Resolve-TcpkHostStateBasis -ImagePath "`"$target`"" -TargetRoot $root -ActionableSeverity 'HIGH' -Subject $target

        if ($own.State -eq 'replaceable') {
            New-TcpkFinding -Module 'os' -RuleId 'loadpoint.pwsh-profile.file-writable' `
                -Severity $sa.Severity -Confidence 'Confirmed' `
                -Title "PowerShell profile is non-admin writable: $target" `
                -File $target -Evidence "scope=$($p.Scope); item=file; $(@($own.Grants | Select-Object -First 4) -join '; ')" `
                -Cwe @('CWE-732','CWE-269','CWE-427') `
                -AttributionBasis $sa.Basis -Subject $sa.Subject `
                -Description ("A PowerShell profile file for the '$($p.Scope)' scope is present and a standard " +
                    "user can overwrite it, or delete it and create a new one in its place. Every PowerShell " +
                    "host launch under that scope that does not pass -NoProfile sources this file (ATT&CK " +
                    "T1546.013), so the attacker's code runs in the target user's PowerShell session on the " +
                    "next launch, unless the execution policy blocks scripts.") `
                -Fix 'Restrict the profile DACL and its folder to SYSTEM + BUILTIN\Administrators write. If the profile is empty and the app does not need it, delete the file.'
        } elseif ($own.State -eq 'missing') {
            New-TcpkFinding -Module 'os' -RuleId 'loadpoint.pwsh-profile.dir-writable' `
                -Severity $sa.Severity -Confidence 'Confirmed' `
                -Title "PowerShell profile directory is non-admin writable (no profile yet): $parent" `
                -File $parent -Evidence "scope=$($p.Scope); item=dir; plant-dir=$($own.Dir); $(@($own.Grants | Select-Object -First 4) -join '; '); expected profile: $(Split-Path -Leaf $target)" `
                -Cwe @('CWE-732','CWE-269','CWE-427') `
                -AttributionBasis $sa.Basis -Subject $sa.Subject `
                -Description ("The '$($p.Scope)' PowerShell profile does not exist, and a standard user can " +
                    "create $(Split-Path -Leaf $target) where the host looks for it. Every later PowerShell " +
                    "host launch under the scope that does not pass -NoProfile sources it as the target user, " +
                    "unless the execution policy blocks scripts.") `
                -Fix 'Restrict the profile directory DACL to admin-only write.'
        }

        # Content sniff: does the existing profile pull in a path a standard user controls?
        foreach ($ref in @(Get-TcpkPwshProfileRefs -Path $target)) {
            # Import-Module with a folder reads <folder name>.psd1 in it before any other module file.
            $file = $ref
            if (Test-Path -LiteralPath $ref -PathType Container) { $file = [System.IO.Path]::Combine($ref, "$(Split-Path -Leaf $ref).psd1") }
            $risk = Get-TcpkStartedFileRisk -Path $file
            if (-not $risk.State) {
                if ($risk.Unread) { $unread.Add($risk.Unread) }
                continue
            }
            # The finding is the target's when the referenced file is, or the profile itself.
            $owner = $ref
            if ($sa.Established) { $owner = $target }
            $ra = Resolve-TcpkHostStateBasis -ImagePath "`"$owner`"" -TargetRoot $root -ActionableSeverity 'MEDIUM' -Subject $ref
            New-TcpkFinding -Module 'os' -RuleId 'loadpoint.pwsh-profile.hijack-source' `
                -Severity $ra.Severity -Confidence 'Inferred' `
                -Title "PowerShell profile sources a path a non-admin can write: $ref" `
                -File $target -Evidence "scope=$($p.Scope); reference=$ref; file=$file; state=$($risk.State); plant-dir=$($risk.Dir); $(@($risk.Grants | Select-Object -First 4) -join '; ')" `
                -Cwe @('CWE-427') `
                -AttributionBasis $ra.Basis -Subject $ra.Subject `
                -Description ("The profile at $target dot-sources or imports '$ref', and a standard user can " +
                    "replace the file it reads, or create it when it is missing, even when the profile itself is " +
                    "protected. Inferred because the profile was read as text: whether the line is reached when " +
                    "the profile runs was not evaluated.") `
                -Fix 'Move the referenced file into an admin-only location and hard-code that path, or remove the line.'
        }
    }

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'os' -RuleId 'loadpoint.pwsh-profile.acl-unreadable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title "PowerShell profile ACLs that could not be read: $($u.Count)" `
            -File $u[0] -Evidence "count=$($u.Count); $(@($u | Select-Object -First 5) -join '; ')" `
            -Description 'The ACL of these profile locations could not be read with the rights of this scan, so they were not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated to read the remaining ACLs.'
    }
}
