function Test-TcpkBundledDllReplace {
<#
.SYNOPSIS
    DLLs the application ships, that a service or another privileged process of it loads, and that a
    standard user can replace.

.DESCRIPTION
    The other import checks look for a name the application does not ship. This one looks at the
    names it does ship. The loader takes the shipped copy, so whoever can change that file runs code
    in every process that imports it.

    For each program under -Path that runs as another account (an enabled service, a privileged
    scheduled task, a COM server with an identity, an elevation manifest), and for the DLLs its
    imports lead to, the check resolves the static and delay imports with the shared resolver. For an
    import that is satisfied by a file of the application it reads the permissions of that file and
    of its directory.

    REPLACING IS NOT ADDING. Reported is a file a standard user can overwrite, or remove and create
    again. A directory that only accepts new files leaves the shipped DLL as it is and is not
    reported here.

    RULES
      dllsearch.bundled-replaceable    HIGH. Confirmed with boundary=true in Evidence when the
                                       account of the loader and the permissions were read. Without
                                       boundary=true and Inferred where the loader or its search is
                                       not established (a DLL that a Windows process hosts, a delay
                                       import in a program that calls SetDefaultDllDirectories). LOW
                                       when an image-load policy of the process refuses the file.
      dllsearch.bundled-not-evaluated  INFO. What was not read: permissions, services, tasks. Also
                                       when -Path was unpacked for the scan: the permissions of the
                                       copy are not those of the installation.

    DLLs of one directory with the same permissions and the same loader are one finding. Evidence:
    how=overwrite or swap, writable-by= or writable-by-user= (one named local user, see
    Test-TcpkPhantomDlls), imported-by=, loader=, loader-class=, plant-dir=.

    OTHER CHECKS. Test-TcpkInstallDirAcl reports every writable file of the installation without
    asking who loads it. This finding is the one that names the account behind the file.
    Test-TcpkServiceBinaryAcl covers the program of the service itself, Test-TcpkServiceDll and
    Test-TcpkComHostContext a DLL that a Windows process loads. Framework and third-party files
    count here: it does not matter who wrote the DLL that is replaced.

    LIMITS. A DLL loaded by path at run time (a plugin) is in no import table. The owner of a file
    can change its permissions; that is not counted.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one program or DLL of it.

.EXAMPLE
    Test-TcpkBundledDllReplace -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkBundledDllReplace')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    Clear-TcpkDllResolveCache
    $root = Get-TcpkLoadPointRoot -Path $Path
    $open = New-Object 'System.Collections.Generic.List[string]'

    $bar = Get-TcpkDllDirBar -Dir $root
    if ($bar -or (Test-TcpkLoadPointRootTooBroad -Root $root)) {
        $why = @{ 'copy' = 'a copy unpacked for the scan, not the installed files'; 'network' = 'on a share, where the permissions name accounts of the server'; 'missing-drive' = 'on a drive that does not exist' }[$bar]
        if (-not $why) { $why = 'holds more than one application' }
        $open.Add("$root ($why)")
    } else {
        $files = Get-TcpkPrivilegedBundledDlls -Path $item.FullName -Root $root -Open $open
        $groups = [ordered]@{}
        foreach ($e in $files) {
            $r = Resolve-TcpkBundledDllRisk -Entry $e -Root $root -Open $open
            if (-not $r) { continue }
            # The process, not the chain of imports that leads to the DLL.
            $by = @($r.Plant.Loader.Contexts | ForEach-Object { "$($_.Kind):$($_.Name):$($_.Account):$($_.HostImage)" } | Sort-Object -Unique) -join ','
            $k = @($r.Dir, $r.How, $r.Who, $r.Plant.Severity, $r.Plant.Confidence, $r.Plant.Boundary, $by) -join '|'
            if (-not $groups.Contains($k)) { $groups[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $groups[$k].Add($r)
        }
        foreach ($k in @($groups.Keys)) { New-TcpkBundledDllFinding -Risks $groups[$k].ToArray() }
    }

    $o = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkBundledDllReplace'
    if ($o) {
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.bundled-not-evaluated' @o `
            -Title 'Shipped DLLs of privileged programs: not everything could be evaluated' -File $root `
            -Description 'Whether a standard user can replace a DLL that a service, a privileged task or an elevated program of the application loads is not known for these items. That is not a clean result. Run the check elevated, from a 64-bit PowerShell, on the machine the application is installed on and with its install directory.' `
            -Subject $root -Dimension 'bundled-dll-coverage'
    }
}
