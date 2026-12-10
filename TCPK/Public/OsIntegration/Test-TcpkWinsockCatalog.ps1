function Test-TcpkWinsockCatalog {
<#
.SYNOPSIS
    C38. Winsock provider DLLs of the target: name space providers and transport (layered)
    providers that Windows loads into other programs.

.DESCRIPTION
    Reads the Winsock catalog in use under
    HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters, for 64-bit and 32-bit processes:

      name space provider   LibraryPath. ws2_32.dll loads every enabled one into a process that looks
                            up a host name. Services that run as LocalSystem do that on any
                            Windows, the background transfer service for example.
      transport provider    PackedCatalogItem. ws2_32.dll loads it into a process that opens a socket
                            the entry matches. Windows keeps layered providers out of some of its
                            own services and out of Store apps, so no SYSTEM load is claimed.

    ATTRIBUTION. The catalog is machine-wide. An entry is a finding only when its DLL is inside
    -Path, or is a System32 file that is byte-identical (SHA256) to one the target ships. All other
    entries are counted in one INFO record.

    Rules:
      loadpoint.winsock-provider           the target registers a provider
                                           MEDIUM  enabled name space provider for processes with the
                                                   bitness of Windows
                                           LOW     32-bit name space provider on a 64-bit Windows,
                                                   transport provider
                                           INFO    disabled, or a layered provider no chain names
      loadpoint.winsock-provider-writable  a standard user can overwrite the DLL, remove it and create
                                           another, or create it when it is missing
                                           HIGH    boundary=true, enabled name space provider as above
                                           MEDIUM  32-bit name space provider on a 64-bit Windows,
                                                   transport provider (Inferred for a base provider
                                                   and for a chain behind another entry for the same
                                                   sockets: the order of the catalog decides who loads
                                                   it)
                                           LOW     disabled or not named by a chain
      loadpoint.winsock-census             INFO    what was read
      loadpoint.winsock-unread             INFO    Skipped: keys, values or ACLs that were not read

    LIMITS
      * Reads registration state and ACLs. It does not observe a load.
      * A bare DLL name is taken from System32. If System32 does not hold it, the rest of the search
        is not followed.
      * A DLL on a network path is never opened.
      * The per-program category list (AppId_Catalog) is not read.

    Read-only.

.PARAMETER Path
    Install directory of the audited target, or a file in it.

.EXAMPLE
    Test-TcpkWinsockCatalog -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkWinsockCatalog')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $root = Get-TcpkLoadPointRoot -Path $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $entries = @(Get-TcpkWinsockEntries -Unread $unread)

    # Reg, Write: severity of the registration and of a writable DLL. Rank: one DLL usually has
    # several entries, and the one with the most weight speaks for it.
    $unknownUse = 'Whether it is in use could not be read from the entry. '
    $grades = @{
        'namespace|enabled|native'  = @{ Rank = 9; Reg = 'MEDIUM'; Write = 'HIGH'; Conf = 'Confirmed'; Class = 'system'; Loader = 'process:services that look up host names:LocalSystem' }
        'namespace|unknown|native'  = @{ Rank = 8; Reg = 'MEDIUM'; Write = 'HIGH'; Conf = 'Inferred'; Class = 'system'; Loader = 'process:services that look up host names:LocalSystem'; Note = $unknownUse }
        'namespace|enabled|other'   = @{ Rank = 7; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Confirmed'; Class = 'none-found'; Loader = 'process:32-bit programs that look up host names:each user' }
        'namespace|unknown|other'   = @{ Rank = 6; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Inferred'; Class = 'none-found'; Loader = 'process:32-bit programs that look up host names:each user'; Note = $unknownUse }
        'namespace|disabled'        = @{ Rank = 1; Reg = 'INFO'; Write = 'LOW'; Conf = 'Confirmed'; Class = 'none-found'; Loader = 'none'; Note = 'The provider is disabled, so nothing loads it until an administrator enables it. ' }
        'transport|layered'         = @{ Rank = 5; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Confirmed'; Class = 'none-found'; Loader = 'process:programs that open a matching socket:each user' }
        'transport|layered-later'   = @{ Rank = 4; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Inferred'; Class = 'none-found'; Loader = 'process:programs that open a matching socket:each user'; Note = 'An earlier catalog entry takes the same kind of socket or could not be read, so a process may load this one only when it asks for the entry itself. ' }
        'transport|base'            = @{ Rank = 4; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Inferred'; Class = 'none-found'; Loader = 'process:programs that open a matching socket:each user'; Note = 'It is a base provider: a process loads it only when it asks for this address family and no earlier entry matches. ' }
        'transport|unknown'         = @{ Rank = 3; Reg = 'LOW'; Write = 'MEDIUM'; Conf = 'Inferred'; Class = 'none-found'; Loader = 'process:programs that open a matching socket:each user'; Note = $unknownUse }
        'transport|layered-unused'  = @{ Rank = 1; Reg = 'INFO'; Write = 'LOW'; Conf = 'Confirmed'; Class = 'none-found'; Loader = 'none'; Note = 'No protocol chain names this layered provider, so no socket reaches it. ' }
    }

    $groups = [ordered]@{}
    $unresolved = New-Object 'System.Collections.Generic.List[string]'
    foreach ($e in $entries) {
        # 'ExpandString': ws2_32.dll expands the text itself, whatever kind it is stored as.
        $t = Resolve-TcpkLoadPointDll -Value $e.Raw -Kind 'ExpandString' -Identity 'system' -Bitness $e.Bitness
        if (-not $t.Path) { $unresolved.Add("$($e.Raw) ($($t.Detail))"); continue }
        $k = "$($e.Family)|$($e.Use)"
        if (-not $grades.ContainsKey($k)) { $k = "$k|$(if ($e.Native) { 'native' } else { 'other' })" }
        $id = "$($e.Family)|$($e.Bitness)|$($t.Path)".ToLowerInvariant()
        if (-not $groups.Contains($id)) {
            $groups[$id] = [pscustomobject]@{ Entry = $e; Grade = $grades[$k]; Target = $t; Entries = 0 }
        }
        $g = $groups[$id]
        $g.Entries++
        if ($grades[$k].Rank -gt $g.Grade.Rank) { $g.Entry = $e; $g.Grade = $grades[$k] }
    }

    $mine = 0
    $sample = New-Object 'System.Collections.Generic.List[string]'
    foreach ($g in $groups.Values) {
        $e = $g.Entry
        $sa = Resolve-TcpkLoadPointBasis -Target $g.Target -Root $root -ActionableSeverity $g.Grade.Reg -Bitness $e.Bitness -FallbackSubject $e.Key
        $leaf = Get-TcpkWinPathLeaf $g.Target.Path
        if (-not $sa.Established) {
            if ($sample.Count -lt 12 -and $sample -notcontains $leaf) { $sample.Add($leaf) }
            continue
        }
        $mine++
        $what = 'transport provider'
        $when = 'a process that opens a socket the catalog entry matches'
        if ($e.Family -eq 'namespace') { $what = 'name space provider'; $when = 'a process that looks up a host name' }
        $effect = "$($g.Grade.Note)"
        if ($g.Grade.Class -eq 'system') {
            $effect += 'Windows loads it into services that look up host names, and code in it then runs as LocalSystem.'
        } elseif ($g.Grade.Loader -ne 'none') {
            $effect += "Windows loads it into $when, whoever runs it, so code in it runs as other users of this host. " +
                'Whether a service loads it as well was not measured.'
        }
        New-TcpkLoadPointPair -Basis $sa -Unread $unread -Spec @{
            RuleId = 'loadpoint.winsock-provider'
            Title = "Winsock $what of the target ($($e.Bitness)-bit catalog): $leaf"
            Name = "Winsock $what ($($e.Bitness)-bit catalog)"
            Key = $e.Key; Value = $e.Raw; Target = $g.Target
            Loader = $g.Grade.Loader; LoaderClass = $g.Grade.Class
            WriteSeverity = $g.Grade.Write; WriteConfidence = $g.Grade.Conf; Effect = $effect
            Extra = @("provider=$($e.Family)", "use=$($e.Use)", "catalog-bitness=$($e.Bitness)", "catalog-entries=$($g.Entries)", "label=$(ConvertTo-TcpkEvidenceText $e.Label 120)")
            Desc = ("The Winsock catalog names a DLL of the audited application as a $what. $($g.Grade.Note)" +
                "An active provider is loaded by ws2_32.dll into $when, so a defect in this DLL reaches programs that " +
                'have nothing to do with the application. Store apps and programs with a restricted provider category ' +
                'are left out by Windows for layered providers. The registration was read; a load was not observed.')
            Fix = ('Register a Winsock provider only when the product cannot do without it, remove it on uninstall, and keep ' +
                'the DLL and its directory writable only by SYSTEM and Administrators.')
        }
    }

    $count = { param($f, $b) @($entries | Where-Object { $_.Family -eq $f -and $_.Bitness -eq $b }).Count }
    $broad = Test-TcpkLoadPointRootTooBroad -Root $root
    $host0 = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $root -Subject $script:TcpkWinsockKey
    New-TcpkFinding -Module 'os' -RuleId 'loadpoint.winsock-census' -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "Winsock catalog: $($entries.Count) provider entries, $mine DLL(s) of the target" `
        -File $script:TcpkWinsockKey -AttributionBasis $host0.Basis -Subject $host0.Subject `
        -Evidence ("transport-64=$(& $count 'transport' '64'); transport-32=$(& $count 'transport' '32'); " +
            "namespace-64=$(& $count 'namespace' '64'); namespace-32=$(& $count 'namespace' '32'); " +
            "target-dlls=$mine; other-dlls=$($groups.Count - $mine); unresolved=$($unresolved.Count); " +
            "not-read=$($unread.Count); attribution-enabled=$(-not $broad); sample(max 12)=$($sample -join ',')") `
        -Description ('Context, not a weakness. Most entries belong to Windows. Only a DLL that the audited application ships is ' +
            'reported on its own. With a drive root, Windows, Program Files or ProgramData as -Path nothing is tied to the target ' +
            '(attribution-enabled=False).')

    foreach ($u in $unresolved) { $unread.Add("no file can be named for: $(ConvertTo-TcpkEvidenceText $u 200)") }
    if ($unread.Count) {
        New-TcpkSkippedFinding -RuleId 'loadpoint.winsock-unread' -Title "Winsock catalog not read completely: $($unread.Count) item(s)" `
            -Reason ('Nothing can be concluded about these: ' + (@($unread | Select-Object -First 20) -join '; ') +
                $(if ($unread.Count -gt 20) { "; and $($unread.Count - 20) more" }) + '. Run again with rights to read them.')
    }
}
