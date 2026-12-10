function Test-TcpkSystemProviderLoadPoints {
<#
.SYNOPSIS
    System providers of the target that Windows services load: network providers, performance
    counter libraries, Group Policy client-side extensions and ODBC drivers.

.DESCRIPTION
    Reads the machine-wide registrations, values unexpanded:

      network provider      HKLM\SYSTEM\CurrentControlSet\Services\<name>\NetworkProvider ProviderPath,
                            active when Control\NetworkProvider\Order ProviderOrder names it.
                            mpnotify.exe (winlogon, LocalSystem) loads the credential managers among
                            them at each logon and passes them the logon password.
      performance counter   HKLM\SYSTEM\CurrentControlSet\Services\<service>\Performance Library.
      library               Readers of performance data load it; the WMI performance classes do so
                            in WmiPrvSE.exe as LocalSystem, and any user can query them.
      Group Policy client-  HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\
      side extension        {GUID} DllName. The Group Policy Client service loads it as LocalSystem.
      ODBC driver           HKLM\SOFTWARE\ODBC\ODBCINST.INI\<driver> Driver and Setup, both views.
                            The driver manager loads Driver into each process that connects through it.

    ATTRIBUTION. A DLL is a finding only when it is inside -Path, is a System32 file that is
    byte-identical (SHA256) to one the target ships, or (performance libraries) is named by the
    Performance key of a service whose image is inside -Path. All other registrations are counted
    in one INFO census record.

    Rules:
      loadpoint.<family>             INFO    the target registers a DLL here (context)
      loadpoint.<family>-writable    a standard user can overwrite the DLL, remove it and create
                                     another, or create it when it is missing:
        network-provider  HIGH Confirmed   in ProviderOrder with the credential manager class:
                                           mpnotify.exe, LocalSystem (boundary=true)
                          HIGH Inferred    in ProviderOrder without that class, or ProviderOrder unread
                          LOW Confirmed    not in ProviderOrder: not loaded
        perf-library      HIGH Confirmed   counters enabled and a Collect function named (boundary=true)
                          HIGH Inferred    no Collect function, an unknown disable value, or the
                                           service is disabled or its key was not read
                          LOW Confirmed    Disable Performance Counters=1
        gp-cse            HIGH Confirmed   the Group Policy records of this host show it ran (boundary=true)
                          HIGH Inferred    no record names it
                          LOW Confirmed    NoMachinePolicy and NoUserPolicy both 1
        odbc-driver       HIGH Inferred    a service or task of the target that imports odbc32.dll runs
                                           with another identity, or the search for one was incomplete
                                           (a program of such a service or task could not be read)
                          MEDIUM Inferred  complete search, none found
                          LOW Inferred     the Setup DLL (loaded by the ODBC administrator only)
      loadpoint.system-provider-census   INFO     what was read
      loadpoint.system-provider-unread   Skipped  keys, values or ACLs that were not read

    An Inferred finding names who would load the DLL but never carries boundary=true.

    LIMITS
      * Reads registration state and ACLs. It does not observe a load.
      * A bare DLL name is taken from System32. If System32 does not hold it, the rest of the
        search is not followed.
      * A DLL on a network path is never opened.
      * Performance counter providers of the manifest kind (Perflib\_V2Providers) are not read.
      * ODBC consumers are found through the import tables of service and task programs of the
        target; a managed program that uses ODBC through the framework is not seen.
      * The DACLs of the registry keys are left to the service and registry checks.

    Read-only.

.PARAMETER Path
    Install directory of the audited target, or a file in it.

.PARAMETER MaxKeys
    Registry keys the check opens at most. What is left is named in the Skipped record. Default 6000.

.EXAMPLE
    Test-TcpkSystemProviderLoadPoints -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(1, 1000000)][int]$MaxKeys = 6000
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkSystemProviderLoadPoints')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $root = Get-TcpkLoadPointRoot -Path $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $budget = New-TcpkProviderBudget -MaxKeys $MaxKeys

    $entries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in @(Get-TcpkServiceProviderEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }
    foreach ($e in @(Get-TcpkGpCseEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }
    foreach ($e in @(Get-TcpkOdbcEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }

    Invoke-TcpkProviderReport -Entries $entries.ToArray() -Root $root -Unread $unread -Budget $budget -Census @{
        RuleId = 'loadpoint.system-provider-census'; UnreadRuleId = 'loadpoint.system-provider-unread'
        Key = 'HKLM\SYSTEM\CurrentControlSet\Services'; What = 'System provider registrations'
        Families = @('network', 'perf', 'gp-cse', 'odbc')
    }
}
