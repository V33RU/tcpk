function Export-TcpkSbom {
<#
.SYNOPSIS
    Export a CycloneDX 1.5 SBOM (software bill of materials) of bundled components.

.DESCRIPTION
    Inventories every PE (EXE/DLL) shipped under -Path and emits a CycloneDX JSON
    SBOM: name, version, publisher, SHA-256 hash, and a purl per component. This
    includes direct static relationships between shipped files from PE imports,
    delay imports and .NET assembly references. Missing links do not establish
    that a file has no dependencies.

.PARAMETER Path
    Install directory (or single file). The PE inventory is built from this.

.PARAMETER Components
    Pre-built component inventory from Get-TcpkSbomComponents. Pass this when the
    caller has already inventoried the tree (e.g. to share it with the HTML/Excel
    reports) so the SHA-256 hashing isn't repeated.

.PARAMETER OutFile
    Path to write the .cdx.json SBOM.

.PARAMETER Profile
    Optional Get-TcpkTargetProfile object (drives metadata.component = the app).

.PARAMETER ProcessName
    Optional running application name. Records a snapshot of loaded shipped modules
    only for processes whose executable exactly matches the inventory. Observed
    edges represent process membership, not loader attribution or continuous tracing.

.PARAMETER CveLookup
    Optional Get-TcpkCveLookupSummary output, the same object the HTML report gets. Its State
    is written as tcpk:cve-lookup (not-run when the audit ran with -Offline / no-components /
    incomplete / complete), so the SBOM and the report agree. Without it, the state comes from
    the CVE session when it shows a lookup, else 'not-attempted'.

.OUTPUTS
    [string] the OutFile path.
#>
    [CmdletBinding(DefaultParameterSetName = 'FromPath')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'FromPath')][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'FromComponents')][object[]]$Components,
        [Parameter(Mandatory)][string]$OutFile,
        [object]$Profile = $null,
        [object[]]$CveMatches = @(),
        [object]$CveLookup = $null,
        [string]$ProcessName = ''
    )

    $inventory = if ($PSCmdlet.ParameterSetName -eq 'FromComponents') { @($Components) } else { @(Get-TcpkSbomComponents -Path $Path) }

    # Distinct files can have the same package name and version. Keep the
    # original reference where possible, without modifying a caller's inventory.
    $usedRefs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $suffixes = @{}
    $inventory = @(foreach ($item in $inventory) {
        $base = [string]$item.BomRef
        if (!$base) { $base = "$($item.Name)@$($item.Version)" }
        $key = $base
        while (!$usedRefs.Add($key)) {
            $suffixes[$base] = 1 + [int]$suffixes[$base]
            $key = "$base#$($suffixes[$base])"
        }
        if ($key -cne $item.BomRef) {
            $copy = $item | Select-Object * -ExcludeProperty BomRef
            $copy | Add-Member -NotePropertyName BomRef -NotePropertyValue $key
            $copy
        } else { $item }
    })

    # NB: local name must differ from the [object[]]$Components parameter -- PS vars
    # are case-insensitive, so reusing $components would coerce this List into a
    # fixed-size array (the parameter's type) and .Add() would throw.
    $cdxComps = New-Object System.Collections.Generic.List[object]
    foreach ($pe in $inventory) {
        $comp = [ordered]@{
            type        = "$($pe.Type)"
            'bom-ref'   = "$($pe.BomRef)"
            name        = "$($pe.Name)"
            version     = "$($pe.Version)"
            purl        = "$($pe.Purl)"
        }
        if ($pe.Publisher) { $comp.publisher = "$($pe.Publisher)"; $comp.author = "$($pe.Publisher)" }
        if ($pe.Sha256)    { $comp.hashes = @([ordered]@{ alg = 'SHA-256'; content = "$($pe.Sha256)" }) }
        $comp.properties = @(
            [ordered]@{ name = 'tcpk:file';     value = "$($pe.Path)" }
            [ordered]@{ name = 'tcpk:managed';  value = "$($pe.Managed)" }
        )
        $cdxComps.Add([pscustomobject]$comp)
    }

    # metadata.component = the application itself
    $appComp = $null
    if ($Profile) {
        $appRef = "$($Profile.Name)@$($Profile.Version)"
        while ($usedRefs.Contains($appRef)) { $appRef = 'app:' + $appRef }
        $appComp = [ordered]@{
            type      = 'application'
            'bom-ref' = $appRef
            name      = "$($Profile.Name)"
            version   = "$($Profile.Version)"
        }
        # Keep the application descriptor separate from its entry binary.
        # A profile selection is navigation metadata, not an imported library.
        if ($Profile.MainExecutable) {
            $entry = @($inventory | Where-Object { [IO.Path]::GetFileName($_.Path) -eq $Profile.MainExecutable })
            if ($entry.Count -eq 1) {
                $appComp.properties = @([ordered]@{ name = 'tcpk:entry-point-ref'; value = $entry[0].BomRef })
            }
        }
        if ($Profile.Publisher) { $appComp.publisher = "$($Profile.Publisher)" }
    }

    $meta = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        tools     = @([ordered]@{ vendor = 'TCPK'; name = 'Thick Client Pentest Kit'; version = (Get-TcpkModuleVersion) })
    }
    if ($appComp) { $meta.component = $appComp }

    $bom = [ordered]@{
        bomFormat    = 'CycloneDX'
        specVersion  = '1.5'
        serialNumber = "urn:uuid:$([guid]::NewGuid().ToString())"
        version      = 1
        metadata     = $meta
    }
    # NOTE: assigning a List[object] via @(...) INSIDE the [ordered]@{} literal
    # throws "Argument types do not match" in PS 5.1 -- set it via the indexer instead.
    $bom['components'] = @($cdxComps.ToArray())
    $links = @(Get-TcpkSbomDependencies -Inventory $inventory)
    $runtime = Get-TcpkSbomRuntimeDependencies -Inventory $inventory -ProcessName $ProcessName
    $merged = @{}
    foreach ($edge in @($links) + @($runtime.Rows)) {
        if (!$merged.ContainsKey($edge.ref)) {
            $merged[$edge.ref] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        }
        foreach ($target in $edge.dependsOn) { [void]$merged[$edge.ref].Add($target) }
    }
    $links = @(foreach ($ref in @($merged.Keys | Sort-Object -CaseSensitive)) {
        if ($merged[$ref].Count) { [ordered]@{ ref=$ref; dependsOn=@($merged[$ref] | Sort-Object -CaseSensitive) } }
    })
    if ($links.Count) { $bom['dependencies'] = $links }
    foreach ($comp in $cdxComps) {
        $observations = @($runtime.Rows | Where-Object { $_.ref -ceq $comp.'bom-ref' })
        if ($observations.Count) {
            $comp.properties += [ordered]@{
                name='tcpk:runtime-modules'
                value=(ConvertTo-Json -InputObject $observations -Depth 5 -Compress)
            }
        }
    }

    # CVE-LOOKUP PROVENANCE. An SBOM is a machine-readable artifact another pipeline ingests
    # as truth, and in CycloneDX an absent or empty vulnerabilities[] reads as "checked,
    # none". It must therefore never be produced by a lookup that did not complete. Record
    # what actually happened as metadata.properties, which is the spec's own extension point,
    # so a consumer can tell "verified clean" from "never asked" without reading the HTML.
    # With -CveLookup (the audit passes it) the state is the one the HTML report shows. A direct
    # caller gets the combined session summary when the session shows a lookup happened, and
    # 'not-attempted' when the session is empty (it cannot tell "not asked" from "found nothing").
    $cveState = 'not-attempted'
    $lk = $null
    if ($CveLookup -and "$($CveLookup.State)") { $lk = $CveLookup }
    else {
        try {
            $sess = Get-TcpkOsvSession
            if ($sess.Attempted -or $sess.Inventory -gt 0 -or $sess.EngineFailed -or $sess.KevFailed -or
                $sess.RuntimeReadFailed -or $sess.Failures -gt 0 -or $sess.Incomplete -gt 0) {
                $lk = Get-TcpkCveLookupSummary -Requested $true
            }
        } catch { $cveState = 'unknown' }
    }
    if ($lk) { $cveState = "$($lk.State)" }
    $props = New-Object System.Collections.Generic.List[object]
    $props.Add([ordered]@{ name = 'tcpk:cve-lookup'; value = $cveState })
    if ($cveState -eq 'incomplete') {
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-failures';      value = "$($lk.OsvFailures)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-unanswered';    value = "$($lk.OsvIncomplete)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-truncated';     value = "$([bool]$lk.OsvTruncated)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-nvd-queried';   value = "$($lk.NvdQueried)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-nvd-failures';  value = "$($lk.NvdFailures)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-engine-failed'; value = "$([bool]$lk.EngineFailed)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-runtime-read-failed'; value = "$([bool]$lk.RuntimeReadFailed)" })
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-note'
                               value = 'An online CVE lookup was requested but did not complete for every component. An empty or short vulnerabilities[] in this document is UNKNOWN, not verified clean.' })
    }
    elseif ($cveState -eq 'no-components') {
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-note'
                               value = 'An online CVE lookup was requested, but no component with a usable name and version was identified, so nothing was sent to OSV or NVD. An empty vulnerabilities[] in this document is NOT verified clean.' })
    }
    elseif ($cveState -eq 'not-run') {
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-note'
                               value = 'No CVE lookup was run: it was skipped because -Offline was set (TCPK ships no offline CVE data). An empty vulnerabilities[] in this document is NOT verified clean. Re-run the audit without -Offline (needs network) to match the components.' })
    }
    elseif ($cveState -eq 'not-attempted') {
        $props.Add([ordered]@{ name = 'tcpk:cve-lookup-note'
                               value = 'No CVE lookup ran in this session (TCPK ships no offline CVE data). An empty vulnerabilities[] in this document is NOT verified clean. Run the audit without -Offline (needs network) to match the components.' })
    }
    # Matching can finish while the KEV list fails: a KEV flag absent from a match is then unknown.
    if ($lk -and $lk.KevFailed) { $props.Add([ordered]@{ name = 'tcpk:kev-lookup'; value = 'failed' }) }
    if (-not $bom.metadata.Contains('properties')) { $bom.metadata['properties'] = @() }
    $props.Add([ordered]@{ name='tcpk:runtime-dependencies'; value=$runtime.State })
    $bom.metadata['properties'] = @($props.ToArray())

    # CycloneDX vulnerabilities array: TCPK's own CVE matches, linked to the affected
    # component's bom-ref so the SBOM is self-contained (findings + inventory agree).
    # Grouped by CVE id; a group with no confirmed-Vulnerable match (native Present /
    # PossiblyEmbedded) is marked analysis.state = in_triage (version unconfirmed).
    if ($CveMatches -and @($CveMatches).Count) {
        $sevMap = @{ CRITICAL = 'critical'; HIGH = 'high'; MEDIUM = 'medium'; LOW = 'low'; INFO = 'info' }
        $vulns = New-Object System.Collections.Generic.List[object]
        foreach ($grp in (@($CveMatches) | Group-Object Cve)) {
            $ms = @($grp.Group); $first = $ms[0]
            $seen = @{}; $refList = New-Object System.Collections.Generic.List[object]
            foreach ($m in $ms) {
                $hit = $inventory | Where-Object { $_.Name -eq $m.Package -and "$($_.Version)" -eq "$($m.ShippedVersion)" } | Select-Object -First 1
                if (-not $hit -and $m.File) { $hit = $inventory | Where-Object { (Split-Path $_.Path -Leaf) -eq $m.File } | Select-Object -First 1 }
                if (-not $hit) { $hit = $inventory | Where-Object { $_.Name -eq $m.Package } | Select-Object -First 1 }
                $r = if ($hit) { "$($hit.BomRef)" } else { "$($m.Package)@$($m.ShippedVersion)" }
                if (-not $seen.ContainsKey($r)) { $seen[$r] = $true; $refList.Add([ordered]@{ ref = $r }) }
            }
            $sev = if ($sevMap.ContainsKey("$($first.Severity)")) { $sevMap["$($first.Severity)"] } else { 'unknown' }
            $cwes = @(); foreach ($c in @($first.Cwe)) { if ("$c" -match '(\d+)') { $cwes += [int]$matches[1] } }
            $desc = "$($first.Title)"; if ($first.Summary) { $desc = "$desc -- $($first.Summary)" }
            # A Vulnerable match with Confidence Inferred is a version-based lead (e.g. the Node.js
            # string inside an Electron exe), not a confirmed affected component.
            $vulnMs = @($ms | Where-Object { $_.Status -eq 'Vulnerable' })
            $confirmed = @($vulnMs | Where-Object { "$($_.Confidence)" -notlike 'Inferred*' }).Count -gt 0
            $v = [ordered]@{
                id      = "$($first.Cve)"
                source  = (Get-TcpkSbomVulnSource -Match $first)
                ratings = @([ordered]@{ severity = $sev; method = 'other' })
            }
            # The same issue in the other source, so a consumer keyed on either id and source
            # still joins: an OSV match's own advisory (OSV) and its CVE alias (NVD), less the
            # pair already given as id + source.
            $vrefs = New-Object System.Collections.Generic.List[object]
            $rseen = @{}
            $rseen["$($v.source.name)|$($first.Cve)".ToUpperInvariant()] = $true
            foreach ($m in $ms) {
                if ("$($m.Source)" -ne 'osv.dev') { continue }
                $cand = @(
                    [pscustomobject]@{ Id = "$(@($m.Aliases)[0])".Trim(); Name = 'OSV'; Url = 'https://osv.dev/vulnerability/' }
                    [pscustomobject]@{ Id = "$($m.CveAlias)".Trim(); Name = 'NVD'; Url = 'https://nvd.nist.gov/vuln/detail/' }
                )
                foreach ($c in $cand) {
                    if (-not $c.Id) { continue }
                    $rk = "$($c.Name)|$($c.Id)".ToUpperInvariant()
                    if ($rseen.ContainsKey($rk)) { continue }
                    $rseen[$rk] = $true
                    $vrefs.Add([ordered]@{ id = $c.Id; source = [ordered]@{ name = $c.Name; url = "$($c.Url)$($c.Id)" } })
                }
            }
            if ($vrefs.Count) { $v.references = @($vrefs.ToArray()) }
            if ($cwes.Count) { $v.cwes = @($cwes) }
            $v.description = $desc
            if (-not $confirmed -and $vulnMs.Count) {
                $lead = $vulnMs[0]
                $what = "$($lead.Package) $($lead.ShippedVersion)"
                if ("$($lead.Package)" -match '^(?i)node(\.js)?$') { $what = "the Node.js version string $($lead.ShippedVersion)" }
                $v.analysis = [ordered]@{ state = 'in_triage'; detail = "Version-based lead: $what was read from $($lead.File), not measured on the component itself. An embedding runtime (Electron or another Chromium-based runtime for Node.js) can carry backported fixes that the version string does not show; confirm in its release notes before treating it as affected." }
            }
            elseif (-not $confirmed) { $v.analysis = [ordered]@{ state = 'in_triage'; detail = 'Version unconfirmed (native / statically-linked); verify the embedding or native build.' } }
            $v.affects = @($refList.ToArray())
            $vulns.Add([pscustomobject]$v)
        }
        if ($vulns.Count) { $bom['vulnerabilities'] = @($vulns.ToArray()) }
    }

    $json = $bom | ConvertTo-Json -Depth 8
    $dir = Split-Path -Parent $OutFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath $OutFile -Value $json -Encoding UTF8
    Write-TcpkInfo "SBOM written: $OutFile ($($cdxComps.Count) components)"
    return $OutFile
}
