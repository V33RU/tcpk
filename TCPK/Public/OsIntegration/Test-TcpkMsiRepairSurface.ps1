function Test-TcpkMsiRepairSurface {
<#
.SYNOPSIS
    What a standard user can change that the Windows Installer service runs as SYSTEM when the
    installed product is repaired, changed or removed.

.DESCRIPTION
    Windows keeps the package of every installed product and runs its custom actions again in a
    repair or removal. Actions that are deferred and do not impersonate the user run as SYSTEM. Many
    of them start a file that the product installed, or one in a temporary folder. This check reads the
    cached package of the target, finds those files on this host and asks who can change them.

    Nothing is repaired, installed or started. The registry, the tables of the cached package and
    permissions are read.

    Rules:
      msi.repair-elevated-writable-binary
          The program, DLL or script of a system action can be replaced by a standard user, or is
          missing and can be created, or lies in a folder of the user who starts the repair
          (TempFolder, LocalAppDataFolder and the like).
            HIGH    the action runs in a repair. Confirmed with boundary=true only when the path was
                    read from this host, the action has no condition, the file exists and no patch or
                    transform changed the package. Inferred otherwise, always for a folder of the user.
            MEDIUM  the action runs in a removal or rollback only, or the file is protected and only
                    new files can be added beside the program. Inferred.
            INFO    the file exists inside -Path: install-dir.user-writable reports the permission,
                    this record adds who runs the file.
      msi.repair-workdir-plant
          A system action starts its program in a directory a standard user can write, and the program
          imports a DLL that Windows finds nowhere before the current directory. HIGH, Inferred.
      msi.repair-action-property
          A property that any user can pass to an elevated run is in the command line or input of a
          system action that runs in a repair. Severity as in Test-TcpkMsiCustomActions, Inferred.
      msi.custom-action-dll-phantom
          See Test-TcpkMsiCustomActions. Here for the cached package. HIGH, Inferred.
      msi.repair-source-writable
          The cached package is gone, so the installer needs the original one again, and a standard user
          can write or create it at a place the installer looks in. HIGH, or MEDIUM when the place has
          the permissions Windows sets there itself. Inferred: that the installer takes a changed package
          was not verified.
      msi.repair-not-evaluated
          INFO. What was not read or not opened.

    These severities hold for a product with files inside -Path (its install location, or the path of a
    component as the installer recorded it). A product that only has the name or publisher of the target
    is INFO.

    WHO CAN START A REPAIR was not measured. Since the updates of September 2024, Windows asks for the
    credentials of an administrator before a repair that runs a system action. Evidence has
    repair-prompt=off when an administrator switched that off for this product. A file that is replaced
    today also runs when an administrator repairs or removes the product later.

    LIMITS
      * Products installed for one user are not looked at: their actions have the rights of that user.
      * The tables are those of the cached package. Patches and transforms are not applied to them; a
        product that has any gets no Confirmed finding.
      * What a custom action DLL or a script does by itself is not in the tables.
      * A product whose cached package is gone is tied to -Path by its install location only.
      * Loops and encoded commands in a cmd or PowerShell command are not followed.

    On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one file in it.

.PARAMETER NameLike
    Names the product can have in the list of installed products. Most packages do not record an
    install location, so the product is found by name first and then tied to -Path by its components.
    Taken from the files in -Path when not given.

.EXAMPLE
    Test-TcpkMsiRepairSurface -Path 'C:\Program Files\Acme' -NameLike 'Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string[]]$NameLike = @())

    if (-not (Assert-TcpkWindows 'Test-TcpkMsiRepairSurface')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    $maxPackages = 25
    $open = New-Object 'System.Collections.Generic.List[string]'

    $todo = @()
    if (Test-TcpkLoadPointRootTooBroad -Root $root) {
        $open.Add("installed products (the audited path '$root' is a system-wide directory, so a product below it is not necessarily the target)")
    } else {
        $terms = @(Get-TcpkNameTerms -NameLike $NameLike)
        if (-not $terms.Count) { $terms = @(Get-TcpkIdentityTerms -Path $root) }
        $list = Get-TcpkMsiMachineProducts
        foreach ($u in @($list.Unread)) { if ($u) { $open.Add("$u") } }
        $todo = @(foreach ($p in @($list.Products)) {
            $tie = Resolve-TcpkUninstallTie -Entry $p -Started @() -TargetRoot $root
            $named = ((Test-TcpkTermMatch -Text $p.DisplayName -Terms $terms) -or (Test-TcpkTermMatch -Text $p.Publisher -Terms $terms))
            if ($tie.By -or $named) { [pscustomobject]@{ Product = $p; Tie = $tie } }
        })
        # Products tied by their install location first, then those with the name of the target.
        $todo = @(@($todo | Where-Object { $_.Tie.By }) + @($todo | Where-Object { -not $_.Tie.By -and (Test-TcpkTermMatch -Text $_.Product.DisplayName -Terms $terms) }) +
            @($todo | Where-Object { -not $_.Tie.By -and -not (Test-TcpkTermMatch -Text $_.Product.DisplayName -Terms $terms) }))
    }

    $n = 0
    foreach ($t in $todo) {
        if ($n -ge $maxPackages -or (Test-TcpkCheckBudgetExpired)) { $open.Add("$($todo.Count - $n) products with the name or publisher of the target (limit of the check reached)"); break }
        $n++
        # One product the code cannot handle does not end the check.
        try { Get-TcpkMsiRepairFindings -Product $t.Product -Tie $t.Tie -Root $root -Scope $item.FullName -Open $open }
        catch { $open.Add("$($t.Product.DisplayName) $($t.Product.Code) ($($_.Exception.Message))") }
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkMsiRepairSurface'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'msi.repair-not-evaluated' `
            -Title 'Installer actions of the installed product: not everything could be evaluated' -File $root `
            -Description 'These products, packages, files or permissions were not read, so nothing is known about what the installer runs from them. That is not a clean result. Nothing on a share is opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on.' `
            -Subject $root -Dimension 'msi-repair-coverage'
    }
}
