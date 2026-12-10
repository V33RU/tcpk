#requires -Version 5.1
# The two findings of a registered DLL that belongs to the audited target: the registration, and
# who can change the file. Shared by Test-TcpkWinsockCatalog and Test-TcpkOfficeAddins. How the file
# is found, tied to the target and judged is in _LoadPointTarget.ps1.

# Writes the registration finding and, when a standard user can put other content at the file, a
# second one under '<RuleId>-writable'. Call it only for a file that is the target's.
#   -Basis   record from Resolve-TcpkLoadPointBasis; its Severity is that of the registration
#   -Unread  List[string] that gets the files whose ACL could not be read
# Keys of -Spec:
#   RuleId, Title, Desc, Fix   the registration finding
#   Name          the load point in words, part of the second title: triage keeps one finding per
#                 rule, file and title, and one DLL can be registered in places of unequal weight
#   Key, Value    where it is registered, and the stored text
#   Target        record from Resolve-TcpkLoadPointDll
#   Loader, LoaderClass   who loads it; class system | service-account | elevated | none-found
#   WriteSeverity, WriteConfidence   of the second finding
#   Effect        one or two sentences for the second finding: what the replaced file leads to
#   Extra         more Evidence tokens for both
function New-TcpkLoadPointPair {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Spec,
        [Parameter(Mandatory)]$Basis,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    $t = $Spec.Target
    $g = Get-TcpkLoadTargetGrants -Target $t
    $extra = @($Spec.Extra | Where-Object { $_ })

    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("key=$(ConvertTo-TcpkEvidenceText $Spec.Key)")
    $ev.Add("value=$(ConvertTo-TcpkEvidenceText $Spec.Value)")
    $ev.Add("resolved=$(ConvertTo-TcpkEvidenceText $t.Path)")
    $ev.Add("target-state=$($g.State)")
    if ($t.Detail) { $ev.Add("detail=$(ConvertTo-TcpkEvidenceText $t.Detail)") }
    if (($g.State -eq 'present' -or $g.State -eq 'absent') -and -not $g.AclOk) {
        $ev.Add('acl=unread')
        if (-not $g.How) { $Unread.Add("ACL of $($t.Path)") }
    }
    $who = New-Object 'System.Collections.Generic.List[string]'
    $who.Add("loader=$(ConvertTo-TcpkEvidenceText $Spec.Loader)")
    $who.Add("loader-class=$($Spec.LoaderClass)")
    $who.Add("attribution=$($Basis.Via)")
    if ($Basis.Twin) { $who.Add("twin=$(ConvertTo-TcpkEvidenceText $Basis.Twin)") }
    foreach ($x in $extra) { $who.Add("$x") }

    New-TcpkFinding -Module 'os' -RuleId $Spec.RuleId -Severity $Basis.Severity -Confidence 'Confirmed' `
        -Title $Spec.Title -File $Spec.Key -Evidence ((@($ev) + @($who)) -join '; ') `
        -Cwe @('CWE-427') -Description $Spec.Desc -Fix $Spec.Fix `
        -AttributionBasis $Basis.Basis -Subject $Basis.Subject

    if (-not $g.How) { return }

    $title = 'can be replaced by a standard user'
    if ($g.How -eq 'create') { $title = 'is missing and can be created by a standard user' }
    $wev = New-Object 'System.Collections.Generic.List[string]'
    $wev.Add("key=$(ConvertTo-TcpkEvidenceText $Spec.Key)")
    $wev.Add("resolved=$(ConvertTo-TcpkEvidenceText $t.Path)")
    $wev.Add("target-state=$($g.State)")
    $wev.Add("how=$($g.How)")
    $wev.Add("item=$($g.Item)")
    if ($g.Item -eq 'dir') { $wev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object)") }
    $wev.Add("grants=$(ConvertTo-TcpkEvidenceText (@($g.Grants | Select-Object -First 4) -join ' , '))")
    $privileged = ($Spec.LoaderClass -eq 'system' -or $Spec.LoaderClass -eq 'service-account')
    if ($Spec.WriteSeverity -eq 'HIGH' -and $privileged) { $who.Add('boundary=true') }

    $conf = $Spec.WriteConfidence
    if ($t.ExpansionUnverified) { $conf = 'Inferred' }
    New-TcpkFinding -Module 'os' -RuleId "$($Spec.RuleId)-writable" -Severity $Spec.WriteSeverity -Confidence $conf `
        -Title "$($Spec.Name) ${title}: $($t.Path)" -File "$($t.Path)" -Evidence ((@($wev) + @($who)) -join '; ') `
        -Cwe @('CWE-732', 'CWE-427') -AttributionBasis $Basis.Basis -Subject $Basis.Subject `
        -Description ((Format-TcpkLoadTargetHow $g) + " $($Spec.Effect) The registration and the ACL were read on this " +
            'host; the load itself was not observed.') `
        -Fix ('Restrict the file and its directory to SYSTEM and Administrators for write. If the file is missing, ' +
            'remove the registration.')
}
