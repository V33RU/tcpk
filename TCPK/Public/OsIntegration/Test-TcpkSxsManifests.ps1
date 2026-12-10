function Test-TcpkSxsManifests {
<#
.SYNOPSIS
    C09. Side-by-side activation context manifests.

.DESCRIPTION
    Inventories *.manifest files under the path. A manifest can name side-by-side
    assemblies, which decide where DLLs are loaded from ahead of the DLL search
    order. Each is INFO -- not itself a vulnerability, but feeds the DLL-hijack
    analysis. *.local items are reported by Test-TcpkDotLocalRedirection.

.PARAMETER Path
    Folder.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }

    foreach ($f in @(Get-TcpkChildItemSafe -Path $Path -File | Where-Object { $_.Extension -eq '.manifest' })) {
        New-TcpkFinding -Module 'os' -RuleId 'sxs.manifest' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "$($f.Name) ($($f.Extension)) present" `
            -File $f.FullName `
            -Description 'Interacts with the DLL search order. Cross-reference against the DLL-hijack analysis (Test-TcpkPInvokeSurface + Test-TcpkPeImports).'
    }
}
