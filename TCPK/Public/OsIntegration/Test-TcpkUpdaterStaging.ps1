function Test-TcpkUpdaterStaging {
<#
.SYNOPSIS
    Staging directory of a privileged updater of the target that a standard user can write (EoP lead).

.DESCRIPTION
    An updater that runs as a service or a privileged scheduled task often downloads a
    package into a directory outside the install tree (below %ProgramData%, Windows\Temp
    or Users\Public) and then starts or copies it. When a standard user can add a file to
    that directory, a DLL put beside the staged program loads into it when it starts,
    because Windows searches the directory of a program first. When files created there
    inherit write for a standard user, the package can be replaced between download and
    use. When the directory does not exist yet and a standard user can create it, the
    user owns it before the updater does.

    Programs looked at: the images of enabled services and privileged tasks that lie
    under -Path (Get-TcpkPrivilegedImages). Disabled services and tasks, per-user
    services and tasks that run as the user who plants the file are not in that list.

    TIE. A directory is reported only when the program, or a configuration file in its
    directory, names the directory's own path: absolute (C:\ProgramData\Acme\Updates),
    with a variable (%ProgramData%\Acme\Updates, expanded as the loader's account sees
    it), or relative with two or more segments (Acme\Updates) for a directory that
    exists below %ProgramData%, %PUBLIC% or -Path. The last segment of what is named must
    be a staging name (update, download, staging, pending, patch, upgrade). Generic
    words alone tie nothing.

    Writability is decided by SID and access mask through the shared evaluator.

    SEVERITY follows the account of the program that names the directory: HIGH for
    LocalSystem or a service account, MEDIUM for a task at the highest run level of an
    administrator. Always Inferred: that the updater starts or copies files from the
    directory is not read from its code. No boundary=true for the same reason.

    acl.updater-staging-not-evaluated (INFO, Skipped) names what was not measured:
    ACLs that were not read, paths on a share, variables whose value for the account
    is not known, caps and the time budget, and a service or task list that was not
    read completely.

.PARAMETER Path
    The audited target's install root.

.PARAMETER NameLike
    Vendor / product terms. Used only to find the vendor's directories below
    %ProgramData% and %PUBLIC%, whose relative paths are then looked for in the
    program text. A name match alone never reports anything.

.EXAMPLE
    Test-TcpkUpdaterStaging -Path 'C:\Program Files\Acme' -NameLike 'Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string]$Path, [string[]]$NameLike = @())

    if (-not (Assert-TcpkWindows 'Test-TcpkUpdaterStaging')) { return }
    if (-not $Path) { Write-Verbose 'Test-TcpkUpdaterStaging: no -Path, nothing ties a program to the target'; return }
    $root = "$Path"
    try { $root = (Get-Item -LiteralPath $root -Force -ErrorAction Stop).FullName } catch { $root = "$Path" }
    $root = $root.TrimEnd('\')
    $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
    $open = New-Object 'System.Collections.Generic.List[string]'

    $sel = Get-TcpkPrivilegedImages -Terms $terms -TargetRoot $root
    # Services and tasks are the sources of this list (Get-TcpkPrivilegedImages).
    if (-not (Test-TcpkLoaderLookupComplete -Loader $sel -Need @('services', 'tasks'))) {
        $open.Add("privileged programs: $($sel.HostToken) (the service or task list was not read completely; only an elevated audit reads every scheduled task)")
    }
    $images = @($sel.Images | Where-Object { $_ -and $_.UnderTarget -and $_.Exists })

    # Directory key -> what names it.
    $cands = [ordered]@{}
    $known = $null
    $seen = @{}
    $n = 0
    foreach ($img in $images) {
        $n++
        if ($n -gt $script:TcpkStagingImageCap -or (Test-TcpkCheckBudgetExpired)) {
            $open.Add("privileged programs of the target after the first $($n - 1)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "updater staging (after $($n - 1) of $($images.Count) programs)"
            break
        }
        $ctxs = @($img.Contexts | Where-Object { $_ })
        $sum = Get-TcpkLoaderContextSummary -Contexts $ctxs
        $identity = ConvertTo-TcpkStagingIdentity -Class $sum.Class
        if ($null -eq $known) { $known = @(Get-TcpkStagingKnownDirs -Root $root -Terms $terms -Open $open) }
        foreach ($src in @(Get-TcpkStagingTexts -Image $img.Image -Seen $seen -Open $open)) {
            $where = Get-TcpkImageLeaf -Path $src.File
            $refs = @(Get-TcpkStagingPathRefs -Text $src.Text -Identity $identity -Bitness '64' -Where $where -Open $open)
            $refs += @(Find-TcpkStagingRelativeRefs -Text $src.Text -Known $known)
            foreach ($r in $refs) {
                $k = ConvertTo-TcpkLoaderKey $r.Dir
                if (-not $k) { continue }
                if (-not $cands.Contains($k)) {
                    $cands[$k] = [pscustomobject]@{
                        Dir = $r.Dir; Named = (New-Object 'System.Collections.Generic.List[string]')
                        Contexts = (New-Object 'System.Collections.Generic.List[object]'); Images = (New-Object 'System.Collections.Generic.List[string]')
                    }
                }
                $c = $cands[$k]
                $tag = "$where`:$($r.Named)"
                if (-not $c.Named.Contains($tag)) { $c.Named.Add($tag) }
                if (-not $c.Images.Contains($img.Image)) {
                    $c.Images.Add($img.Image)
                    foreach ($x in $ctxs) { $c.Contexts.Add($x) }
                }
            }
        }
    }

    $m = 0
    foreach ($c in $cands.Values) {
        $m++
        if ($m -gt $script:TcpkStagingCandidateCap -or (Test-TcpkCheckBudgetExpired)) {
            $open.Add("staging directories after the first $($m - 1) of $($cands.Count)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "updater staging directories (after $($m - 1) of $($cands.Count))"
            break
        }
        $acc = $null
        try { $acc = Get-TcpkStagingDirAccess -Dir $c.Dir } catch { $open.Add("$($c.Dir) ($($_.Exception.Message))"); continue }
        if ($acc.State -eq 'unread') { $open.Add("permissions of $(if ($acc.Anchor) { $acc.Anchor } else { $c.Dir }) (staging directory $($c.Dir))"); continue }
        if ($acc.State -eq 'skipped') {
            if ($acc.Why -like 'nothing of the path*') { Write-Verbose "staging: '$($c.Dir)': $($acc.Why)" } else { $open.Add("$($c.Dir) ($($acc.Why))") }
            continue
        }
        if ($acc.State -eq 'closed') { continue }
        New-TcpkStagingFinding -Candidate $c -Access $acc -HostToken "$($sel.HostToken)"
    }

    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkUpdaterStaging'
    if ($o) {
        New-TcpkFinding -Module 'os' -RuleId 'acl.updater-staging-not-evaluated' @o `
            -Title 'Staging directories of privileged updaters: not everything could be measured' -File $root `
            -Description 'Whether a standard user can write the directories the privileged programs of the target name for downloads and updates is not known for the items in the Evidence. That is not a clean result.' `
            -AttributionBasis 'established-footprint' -Subject $root -Dimension 'updater-staging-coverage'
    }
}
