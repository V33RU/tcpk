function Test-TcpkAvExclusions {
<#
.SYNOPSIS
    C17. Microsoft Defender exclusions that cover the app, and whether a standard user can
    put files into what they cover.

.DESCRIPTION
    Reads the Defender exclusion lists (Get-MpPreference, which returns them to an elevated
    session only) and ties each exclusion to the audited target by path:

      path       an excluded folder or file at or below -Path (tie=in-tree), or a folder
                 -Path lies in that is not a machine-wide one (tie=covers-target: who
                 added it is not established, so Inferred). Variables are expanded as
                 SYSTEM sees them; '*' and '?' are matched against the folders on disk. A
                 pattern with only wildcards at the level of the tree's own folder
                 (C:\Program Files\*) is weighed as an exclusion of the folder above it.
      process    a full path at or below -Path, or a name (or name pattern) that a file
                 of the tree has. A name without a folder excludes that name from any
                 folder (scope=any-path). Only wildcards for the name or for the
                 tree's own folder (*.exe, C:\Program Files\*\*.exe) tie nothing.
      extension  a non-code extension that files of the tree have. An extension of code
                 (dll, exe, ps1, ...) is excluded machine-wide: INFO host state, with
                 Evidence that every place a standard user can add a file is unscanned
                 for that type.
    An exclusion tied by a name term only is host state: INFO (name-match-only).

    For a tied exclusion the check measures, by SID and access mask, whether a standard
    user can add a file to the excluded folders (and the folders below them), create a
    missing excluded folder, replace an excluded file, or add a file beside an excluded
    program. Defender does not scan such a file (path), or a file the excluded program
    opens (process), so the exclusion amplifies the plant. The plant itself is reported
    by the permission checks with the severity of whoever loads it; this check stays an
    amplifier:

      avexclusion.writable-path / avexclusion.writable-process-dir  MEDIUM, Confirmed
          (Inferred for covers-target): a standard user can place unscanned files.
      avexclusion.path / avexclusion.process  LOW, Confirmed: nothing measured writable.
          MEDIUM for a process name excluded from any folder: a standard user can run a
          program of that name from a folder of their own. MEDIUM, Inferred, with
          writable=not-read when a permission that decides it was not read.
      avexclusion.extension  LOW for an extension of the tree's files, INFO for code.

    avexclusion.not-readable (INFO, Skipped): the lists were not read (not elevated,
    no Defender cmdlets, or the read failed). avexclusion.not-evaluated (INFO, Skipped)
    names the permissions and places that were not measured.

.PARAMETER NameLike
    Vendor / package terms. A term match alone gives INFO.

.PARAMETER Path
    The audited install directory, which ties exclusions to the target.

.EXAMPLE
    Test-TcpkAvExclusions -NameLike 'Acme' -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [string[]]$NameLike = @(),
        [string]$Path
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkAvExclusions')) { return }
    $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
    $root = ''
    if ($Path) { $root = "$(Get-TcpkLoadPointRoot -Path $Path)".TrimEnd('\') }

    $ex = Read-TcpkDefenderExclusions
    if ($ex.State -ne 'read') {
        $why = switch ($ex.State) {
            'not-admin' { 'Re-run elevated to enumerate Defender exclusions.' }
            'no-cmdlet' { 'Get-MpPreference is not available on this host (Defender module absent); the exclusion lists were not read.' }
            default     { "Get-MpPreference failed: $(ConvertTo-TcpkEvidenceText $ex.Error 200). The exclusion lists were not read." }
        }
        $title = 'Defender exclusions require elevation to read'
        if ($ex.State -ne 'not-admin') { $title = 'Defender exclusions were not read' }
        New-TcpkFinding -Module 'os' -RuleId 'avexclusion.not-readable' `
            -Severity 'INFO' -Confidence 'Skipped' `
            -Title $title `
            -File 'Get-MpPreference' -Evidence $why
        return
    }

    $open = New-Object 'System.Collections.Generic.List[string]'
    $sets = @(
        @{ Kind = 'path'; Items = @($ex.Paths) },
        @{ Kind = 'process'; Items = @($ex.Processes) },
        @{ Kind = 'extension'; Items = @($ex.Extensions) }
    )
    foreach ($s in $sets) {
        $items = @($s.Items | Where-Object { $_ })
        if ($items.Count -gt $script:TcpkAvItemCap) { $open.Add("Defender $($s.Kind) exclusions after the first $($script:TcpkAvItemCap)") }
        foreach ($item in @($items | Select-Object -First $script:TcpkAvItemCap)) {
            if (Test-TcpkCheckBudgetExpired) {
                $open.Add("Defender $($s.Kind) exclusions from $item on (time budget)")
                Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "Defender exclusions (from $item)"
                break
            }
            try {
                switch ($s.Kind) {
                    'path'      { Test-TcpkAvPathExclusion -Item $item -Root $root -Terms $terms -Open $open }
                    'process'   { Test-TcpkAvProcessExclusion -Item $item -Root $root -Terms $terms -Open $open }
                    'extension' { Test-TcpkAvExtensionExclusion -Item $item -Root $root -Terms $terms }
                }
            } catch {
                $open.Add("Defender $($s.Kind) exclusion $item ($($_.Exception.Message))")
            }
        }
    }

    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkAvExclusions'
    if ($o) {
        $subj = 'Get-MpPreference'
        if ($root) { $subj = $root }
        New-TcpkFinding -Module 'os' -RuleId 'avexclusion.not-evaluated' @o `
            -Title 'Defender exclusions: not every covered place could be measured' -File 'Get-MpPreference' `
            -Description 'Whether a standard user can put files into these places that Defender does not scan is not known. That is not a clean result.' `
            -Subject $subj -Dimension 'av-exclusion-coverage'
    }
}
