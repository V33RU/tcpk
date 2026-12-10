function Test-TcpkSecurityProviderLoadPoints {
<#
.SYNOPSIS
    Security subsystem providers of the target that Windows loads into other processes: AMSI
    providers, signature subject interface packages, trust providers, cryptographic providers
    and smart card minidrivers.

.DESCRIPTION
    Reads the machine-wide registrations of the security subsystem, in the 64-bit and the 32-bit
    registry view, values unexpanded:

      AMSI provider          HKLM\SOFTWARE\Microsoft\AMSI\Providers\{CLSID}, DLL from the class's
                             InprocServer32 under HKLM\SOFTWARE\Classes. amsi.dll loads it into each
                             process that scans through AMSI: PowerShell, script hosts, Office macros.
      subject interface      HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDll*\{GUID}
      package (SIP)          value Dll. Loaded by programs that create or check file signatures.
      trust provider         HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust\<step>\{action}
                             value $DLL. Loaded by WinVerifyTrust callers of that action.
      cryptographic provider HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider\<name> 'Image Path'
                             (CSP) and HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\
                             <name>\UM Image (CNG). Loaded by programs that open the provider.
      smart card minidriver  HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\<card> 80000001.
                             Loaded by the smart card CSP and KSP when a matching card is used.

    ATTRIBUTION. These registrations are machine-wide. A DLL is a finding only when it is inside
    -Path, or is a System32 file that is byte-identical (SHA256) to one the target ships. All other
    registrations are counted in one INFO census record.

    Rules:
      loadpoint.<family>             INFO    the target registers a DLL here (context)
      loadpoint.<family>-writable    a standard user can overwrite the DLL, remove it and create
                                     another, or create it when it is missing:
        amsi-provider     HIGH Confirmed   a service or task of this host runs a script host as
                                           LocalSystem or a service account (boundary=true), or,
                                           with none found, the native view: every user loads it,
                                           administrators included
                          MEDIUM Confirmed 32-bit view, complete search found no such service or task
                          HIGH Inferred    32-bit view, search for services and tasks incomplete
        sip-provider      HIGH Inferred    native view: LocalSystem services check signatures, but
                                           that one meets a file of this type was not measured
        trust-provider    HIGH Inferred    native view, Authenticode or driver action of Windows
                          MEDIUM Inferred  other actions and the 32-bit view
        crypto-provider   HIGH Inferred    native view, named by a smart card type (smart card logon)
                          MEDIUM Inferred  loaded only by programs that open it
        scard-minidriver  HIGH Inferred    native view: smart card logon and certificate propagation
                                           run as LocalSystem when a matching card is used
                          MEDIUM Inferred  32-bit view
      loadpoint.security-provider-census   INFO     what was read
      loadpoint.security-provider-unread   Skipped  keys, values or ACLs that were not read

    An Inferred finding names who would load the DLL but never carries boundary=true.

    LIMITS
      * Reads registration state and ACLs. It does not observe a load.
      * A bare DLL name is taken from System32. If System32 does not hold it, the rest of the
        search is not followed.
      * A DLL on a network path is never opened.
      * The AMSI Authenticode check (FeatureBits) is written as evidence and lowers nothing.
      * The DACLs of the registry keys are not read.

    Read-only.

.PARAMETER Path
    Install directory of the audited target, or a file in it.

.PARAMETER MaxKeys
    Registry keys the check opens at most. What is left is named in the Skipped record. Default 6000.

.EXAMPLE
    Test-TcpkSecurityProviderLoadPoints -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateRange(1, 1000000)][int]$MaxKeys = 6000
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkSecurityProviderLoadPoints')) { return }
    # An earlier run in this session may have indexed the target before it was updated.
    Clear-TcpkTreeTwinCache

    $root = Get-TcpkLoadPointRoot -Path $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $budget = New-TcpkProviderBudget -MaxKeys $MaxKeys
    $cardProviders = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $entries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in @(Get-TcpkAmsiProviderEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }
    foreach ($e in @(Get-TcpkSipEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }
    foreach ($e in @(Get-TcpkTrustProviderEntries -Budget $budget -Unread $unread)) { $entries.Add($e) }
    # Smart card types first: they say which providers smart card logon uses.
    foreach ($e in @(Get-TcpkSmartCardEntries -Budget $budget -Unread $unread -CardProviders $cardProviders)) { $entries.Add($e) }
    foreach ($e in @(Get-TcpkCryptoProviderEntries -Budget $budget -Unread $unread -CardProviders $cardProviders)) { $entries.Add($e) }

    Invoke-TcpkProviderReport -Entries $entries.ToArray() -Root $root -Unread $unread -Budget $budget -Census @{
        RuleId = 'loadpoint.security-provider-census'; UnreadRuleId = 'loadpoint.security-provider-unread'
        Key = 'HKLM\SOFTWARE\Microsoft\Cryptography'; What = 'Security provider registrations'
        Families = @('amsi', 'sip', 'trust', 'crypto', 'scard')
    }
}
