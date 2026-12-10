function Test-TcpkComOrphanedClsid {
<#
.SYNOPSIS
    C27. COM classes the target activates that are registered nowhere.

.DESCRIPTION
    Test-TcpkComHijack examines classes that are registered. This check looks at the others: classes
    the target's managed code asks for that no registration answers. The request fails today. A user
    can register the class under HKCU\Software\Classes\CLSID, and the next request of a program of
    that user loads the DLL named there. Nothing stops working, because there was no server before.

    Only classes the target's own code uses are examined:
      * GetTypeFromCLSID with a literal, or 'new' of a [ComImport] class: an activation
      * a [ComImport] class that no scanned code constructs: a declaration, reported as a lead
    Most GUIDs in a binary are interface, type library and assembly IDs, which are never registered
    under CLSID, so GUID-shaped text is not used here.

    A class is reported when it is absent from HKLM and HKCU in the 64-bit and the 32-bit view, from
    the index of packaged COM classes, and from the manifests of the target. When a view cannot be
    read nothing is called absent; a comhijack.unread record says so.

    The entry is in the user's own hive, so it only reaches programs of the same user, and COM
    ignores it above medium integrity: LOW, or INFO when every program that activates the class is a
    service or always elevated.

    Rules:
      comhijack.orphaned-clsid  LOW or INFO
      comhijack.unread          INFO

.PARAMETER Path
    File or directory.

.EXAMPLE
    Test-TcpkComOrphanedClsid -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkComOrphanedClsid')) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }

    $acts = Get-TcpkComActivations -Path $Path
    if (-not $acts.Count) { return }
    $root = Get-TcpkLoadPointRoot -Path $Path
    $index = Get-TcpkComClassIndex
    $hklm = Get-TcpkComIndexSet -Index $index -Hive 'HKLM'
    $hkcu = Get-TcpkComIndexSet -Index $index -Hive 'HKCU'
    $absent = @($acts.Keys | Where-Object { -not $hklm.Contains($_) -and -not $hkcu.Contains($_) })
    if (-not $absent.Count) { return }
    Clear-TcpkDllResolveCache

    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in $index.Unread) { $unread.Add($u) }
    $manifest = Get-TcpkComManifestClasses -Root $root
    $sid = Get-TcpkCurrentUserSid
    $judged = 0

    foreach ($clsid in $absent) {
        if ($index.Unread.Count) { break }
        if ($manifest.Contains($clsid)) { $judged++; Write-Verbose "Test-TcpkComOrphanedClsid: $clsid is supplied by a manifest of the target"; continue }
        # Classes of packaged applications are listed here and have no CLSID key.
        $pkg = @(foreach ($h in 'HKLM', 'HKCU') { Read-TcpkRegKeyRaw -Key "$h\SOFTWARE\Classes\PackagedCom\ClassIndex\$clsid" -View $index.Views[0] -ValueName @('') })
        if (@($pkg | Where-Object { $_.Ok -and $_.Exists }).Count) { $judged++; Write-Verbose "Test-TcpkComOrphanedClsid: $clsid is a packaged COM class"; continue }
        $bad = @($pkg | Where-Object { -not $_.Ok })
        if ($bad.Count) { $unread.Add("$($bad[0].Key) ($($bad[0].Error))"); continue }

        $judged++
        $list = @($acts[$clsid])
        $ctx = Get-TcpkComActivationContext -Activations $list -Root $root
        $lists = "list of services, tasks or COM registrations that start the target ($($ctx.HostToken))"
        if (-not (Test-TcpkLoaderLookupComplete -Loader $ctx) -and -not $unread.Contains($lists)) { $unread.Add($lists) }
        $conf = 'Inferred'; $obsBasis = 'Inferred'
        $verb = 'declares'
        $lead = 'The target declares this COM class and nothing registers it. No code that constructs it was found, so whether it is ever activated is not known.'
        if (@($list | Where-Object { $_.Basis -eq 'activated' }).Count) {
            $conf = 'Confirmed'; $obsBasis = 'Measured'
            $verb = 'activates'
            $lead = 'The target activates this COM class and nothing registers it, so the request fails today.'
        }
        $sev = 'LOW'
        $who = 'A user can register the class in their own HKCU, and programs of that user that ask for it then load the DLL named there. Nothing stops working, because there was no server before. It is the same user, so it is a way to stay on the machine and not a way to more rights.'
        if (-not $ctx.ReadsPerUser) {
            $sev = 'INFO'
            $who = 'Every program of the target that asks for it is a service or always elevated. Those do not read the classes of a standard user, so an HKCU entry does not reach them.'
        }
        $by = @($list | Select-Object -First 3 | ForEach-Object { ConvertTo-TcpkEvidenceText "$($_.Name) ($($_.Basis): $($_.Site))" -Max 160 }) -join ', '
        if ($list.Count -gt 3) { $by = "$by and $($list.Count - 3) more" }

        New-TcpkFinding -Module 'os' -RuleId 'comhijack.orphaned-clsid' `
            -Severity $sev -Confidence $conf `
            -Title "Application $verb an unregistered COM class: $clsid" `
            -File $list[0].Image `
            -Evidence "clsid=$clsid; activated-by=$by; absent=HKLM,HKCU; view=$($index.Views -join ','); hive=HKCU of $sid; loader=$($ctx.Token); loader-class=$($ctx.Class); loader-host=$($ctx.HostToken)" `
            -Cwe @('CWE-1188', 'CWE-427') `
            -Description "$lead $who" `
            -Fix 'Remove the activation when it is a leftover of a component that is no longer shipped. When the class is needed, have the installer register it in HKLM or supply it through a registration-free COM manifest.' `
            -AttributionBasis 'established-code' -Subject $clsid -Dimension 'com-class-registration' -ObsValue 'absent' -Basis $obsBasis
    }

    if ($unread.Count) {
        $show = @($unread | Select-Object -First 10 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ' | '
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "COM class lists or loader lists that could not be read: $($unread.Count)" `
            -File $Path `
            -Evidence "not-read=$($unread.Count); first=$show; classes-not-judged=$($absent.Count - $judged)" `
            -Description 'A class is only called unregistered when every place that can register it was read, and the severity needs the lists of services and tasks. These could not be read, so the result for the classes that depend on them is unknown, not clean.' `
            -Fix 'Run the scan elevated.' `
            -Subject $Path -Dimension 'com-class-registration-unread' -ObsValue "$($unread.Count)" -Basis 'Measured'
    }
}
