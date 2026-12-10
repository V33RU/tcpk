#requires -Version 5.1
# Provider registrations that make Windows load a DLL of the audited target into other processes.
# Shared by Test-TcpkSecurityProviderLoadPoints (AMSI providers, signature subject interface
# packages, trust providers, cryptographic providers, smart card minidrivers) and
# Test-TcpkSystemProviderLoadPoints (network providers, performance counter libraries, Group
# Policy client-side extensions, ODBC drivers).
#
# The registry is read with Read-TcpkRegKeyRaw (values unexpanded, with their kind), the file a
# registration names is resolved by Resolve-TcpkLoadPointDll, tied to the target by
# Resolve-TcpkLoadPointBasis (a path in the tree, or a System32 file that is a SHA256 twin of one)
# and reported by New-TcpkLoadPointPair, which asks Get-TcpkLoadTargetGrants what a standard user
# can do to the file. Nothing here reads an ACL itself.
#
# A reader writes entry records:
#   [pscustomobject]@{ Family; Key; Raw; Kind; Bitness; Native; State; Rank; Label; Extra; Data;
#                      Identity; Target }
#   Family    amsi | sip | trust | crypto | scard | network | perf | gp-cse | odbc
#   State     what the registration says about loading, in the words of the family
#   Rank      which of several registrations of one DLL speaks for it (higher wins)
#   Data      facts the grade needs (service image, data sources)
#   Target    set when the reader resolved the file itself (COM servers), else $null
# Get-TcpkProviderGrade turns an entry into the severity of "a standard user controls this file".

$script:TcpkAmsiKey = 'HKLM\SOFTWARE\Microsoft\AMSI'
$script:TcpkSipBase = 'HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0'
$script:TcpkTrustBase = 'HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust'
$script:TcpkCspBase = 'HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider'
$script:TcpkCngBase = 'HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers'
$script:TcpkCalaisCards = 'HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards'
$script:TcpkServicesKey = 'HKLM\SYSTEM\CurrentControlSet\Services'
$script:TcpkNetProviderOrderKey = 'HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
$script:TcpkGpExtKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
# Where Group Policy records the extensions it ran on this host (registry layout from
# documentation knowledge). A GUID found under either is a measured run; none found is not proof
# that the extension never runs.
$script:TcpkGpRunKeys = @(
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Extension-List'
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History'
)
$script:TcpkOdbcInstKey = 'HKLM\SOFTWARE\ODBC\ODBCINST.INI'
$script:TcpkOdbcIniKey = 'HKLM\SOFTWARE\ODBC\ODBC.INI'

# Trust actions Windows itself asks for (softpub.h): WINTRUST_ACTION_GENERIC_VERIFY_V2 (Authenticode)
# and DRIVER_ACTION_VERIFY. A step registered for one of them is loaded whenever any process checks
# an Authenticode or driver signature. Any other action GUID is graded as one only its own callers
# use, which can under-grade a Windows action that is not listed here, never over-grade.
$script:TcpkWindowsTrustActions = @('{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}', '{F750E6C3-38EE-11D1-85E5-00C04FC295EE}')

# Programs that initialise AMSI for every script they run (documented AMSI integrations).
$script:TcpkScriptHostNames = @('powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'wscript.exe', 'cscript.exe')

# The loop over the images of services and tasks stops here; what is left is named as not read.
$script:TcpkProviderImageCap = 64

# Words and texts of each family. Name is part of the title of the second finding.
$script:TcpkProviderFamilies = [ordered]@{
    'amsi' = @{
        RuleId = 'loadpoint.amsi-provider'; Name = 'AMSI provider'
        Desc = ('The antimalware scan interface (AMSI) names a DLL of the audited application as a provider. amsi.dll ' +
            'loads every registered provider into each process that scans content through AMSI: PowerShell, Windows ' +
            'Script Host, Office macros and other script engines, whoever runs them. The provider DLL is taken from the ' +
            'InprocServer32 key of its class under HKLM only.')
        Fix = 'Keep the provider DLL and its directory writable only by SYSTEM and Administrators, and remove the provider registration on uninstall.'
    }
    'sip' = @{
        RuleId = 'loadpoint.sip-provider'; Name = 'Signature subject interface package'
        Desc = ('A subject interface package (SIP) of the audited application is registered under Cryptography\OID. ' +
            'crypt32 and wintrust load its DLL into a process that creates or checks the signature of a file of this ' +
            'type, and call the IsMyFileType functions of installed packages for files the built-in packages do not claim.')
        Fix = 'Install the SIP DLL into a directory only SYSTEM and Administrators can write, and remove its registration on uninstall.'
    }
    'trust' = @{
        RuleId = 'loadpoint.trust-provider'; Name = 'Trust provider'
        Desc = ('A trust provider step of the audited application is registered under Cryptography\Providers\Trust. ' +
            'wintrust loads the DLL of each step of a trust action into the process that calls WinVerifyTrust with that action.')
        Fix = 'Keep the trust provider DLL and its directory writable only by SYSTEM and Administrators, and remove its registration on uninstall.'
    }
    'crypto' = @{
        RuleId = 'loadpoint.crypto-provider'; Name = 'Cryptographic provider'
        Desc = ('A cryptographic service provider (CSP) or CNG provider of the audited application is registered. A process ' +
            'that opens the provider, by name or as the default of its type, loads its DLL.')
        Fix = 'Keep the provider DLL and its directory writable only by SYSTEM and Administrators, and remove its registration on uninstall.'
    }
    'scard' = @{
        RuleId = 'loadpoint.scard-minidriver'; Name = 'Smart card minidriver'
        Desc = ('A smart card minidriver of the audited application is registered under Calais\SmartCards (value 80000001). ' +
            'The smart card CSP and key storage provider load it into the process that uses a card whose ATR matches the entry.')
        Fix = 'Keep the minidriver DLL and its directory writable only by SYSTEM and Administrators, and remove its registration on uninstall.'
    }
    'network' = @{
        RuleId = 'loadpoint.network-provider'; Name = 'Network provider'
        Desc = ('A network provider of the audited application is registered (Services\<name>\NetworkProvider\ProviderPath). ' +
            'The multiple provider router (mpr.dll) loads the providers named in NetworkProvider\Order\ProviderOrder into ' +
            'processes that use network connections. At each interactive logon winlogon starts mpnotify.exe as LocalSystem, ' +
            'which loads the credential manager providers and passes them the logon name and password (NPLogonNotify).')
        Fix = 'Keep the provider DLL and its directory writable only by SYSTEM and Administrators, and remove the provider from ProviderOrder on uninstall.'
    }
    'perf' = @{
        RuleId = 'loadpoint.perf-library'; Name = 'Performance counter library'
        Desc = ('A service key names a performance counter DLL of the audited application (Services\<service>\Performance\Library). ' +
            'A process that reads performance data loads the DLL and calls its Open and Collect functions. The WMI ' +
            'performance classes do this in WmiPrvSE.exe as LocalSystem, and any user can start that with a WMI query.')
        Fix = 'Keep the performance counter DLL and its directory writable only by SYSTEM and Administrators, or remove the Performance key of the service.'
    }
    'gp-cse' = @{
        RuleId = 'loadpoint.gp-cse'; Name = 'Group Policy client-side extension'
        Desc = ('A Group Policy client-side extension of the audited application is registered under Winlogon\GPExtensions. ' +
            'The Group Policy Client service (gpsvc) loads its DllName as LocalSystem when it applies a policy that uses the extension.')
        Fix = 'Keep the extension DLL and its directory writable only by SYSTEM and Administrators, and remove its GPExtensions key on uninstall.'
    }
    'odbc' = @{
        RuleId = 'loadpoint.odbc-driver'; Name = 'ODBC driver'
        Desc = ('An ODBC driver of the audited application is registered in ODBCINST.INI. The ODBC driver manager (odbc32.dll) ' +
            'loads the Driver DLL into each process that connects through it, and the Setup DLL into the ODBC administrator ' +
            'when a data source is configured.')
        Fix = 'Keep the driver DLLs and their directory writable only by SYSTEM and Administrators.'
    }
}

# The registry views a family is read in. A 64-bit Windows has the 64-bit view for native
# processes and the 32-bit view (WOW6432Node) for 32-bit ones; a 32-bit Windows has one.
function Get-TcpkProviderViews {
    [CmdletBinding()]
    param([switch]$NativeOnly)
    if (Test-TcpkDllResolveOs64) {
        $v = @([pscustomobject]@{ View = '64'; Bitness = '64'; Native = $true })
        if (-not $NativeOnly) { $v += [pscustomobject]@{ View = '32'; Bitness = '32'; Native = $false } }
        return $v
    }
    return @([pscustomobject]@{ View = 'Default'; Bitness = '32'; Native = $true })
}

# A cap on the registry keys one check opens, and the record of where it stopped.
function New-TcpkProviderBudget {
    param([int]$MaxKeys = 6000)
    [pscustomobject]@{ Left = $MaxKeys; Max = $MaxKeys; Stopped = '' }
}

# One key against the budget. Returns the Read-TcpkRegKeyRaw record when the read succeeded
# (Exists says whether the key is there), $null when it was refused or the budget is used up.
# Both are written to -Unread, so a key that was not read never looks like an empty one.
function Read-TcpkProviderKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [string]$View = '64',
        [switch]$SubKeys,
        [Parameter(Mandatory)]$Budget,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    if ($Budget.Stopped) { return $null }
    $why = ''
    if ($Budget.Left -le 0) { $why = "the cap of $($Budget.Max) registry keys (-MaxKeys)" }
    elseif (Test-TcpkCheckBudgetExpired) { $why = 'the time budget of the check' }
    if ($why) {
        $Budget.Stopped = $why
        $Unread.Add("registry keys from $Key on ($why was reached)")
        Write-Verbose "provider load points: stopped at $Key, $why was reached"
        return $null
    }
    $Budget.Left--
    $r = Read-TcpkRegKeyRaw -Key $Key -View $View -IncludeSubKeyNames:$SubKeys
    if (-not $r.Ok) {
        $tag = ''
        if ($View -eq '32') { $tag = ', 32-bit view' }
        $Unread.Add("$Key$tag ($($r.Error))")
        return $null
    }
    return $r
}

# A number value of a read (DWORD, QWORD or text), $null when it is not set or is no number.
function Get-TcpkProviderNumber {
    param($Read, [string]$Name)
    if (-not $Read) { return $null }
    foreach ($v in @($Read.Values)) {
        if ("$($v.Name)" -ine $Name) { continue }
        $n = 0L
        if ([long]::TryParse("$($v.Value)", [ref]$n)) { return $n }
        return $null
    }
    return $null
}

# A string value of a read as { Value; Kind }, $null when it is not set (Get-TcpkComText).
function Get-TcpkProviderText {
    param($Read, [AllowEmptyString()][string]$Name = '')
    if (-not $Read) { return $null }
    return (Get-TcpkComText -Read $Read -Name $Name)
}

function New-TcpkProviderEntry {
    param(
        [string]$Family, [string]$Key, $Text, $View, [string]$State, [int]$Rank, [string]$Label,
        [string[]]$Extra = @(), [hashtable]$Data = @{}, [string]$Identity = 'none-found', $Target = $null
    )
    $raw = ''
    $kind = ''
    if ($Text) { $raw = "$($Text.Value)"; $kind = "$($Text.Kind)" }
    [pscustomobject]@{
        Family = $Family; Key = $Key; Raw = $raw; Kind = $kind; Bitness = "$($View.Bitness)"; Native = [bool]$View.Native
        State = $State; Rank = $Rank; Label = $Label; Extra = @($Extra | Where-Object { $_ }); Data = $Data
        Identity = $Identity; Target = $Target
    }
}

# Rank of a registration: the view of native processes before the 32-bit one, a loaded entry
# before one that is not.
function Get-TcpkProviderRank {
    param([int]$Base, $View)
    if ($View.Native) { return $Base + 10 }
    return $Base
}

# AMSI providers: Providers\{CLSID} in each view, the DLL from the InprocServer32 key of that class
# under HKLM\SOFTWARE\Classes in the same view. Loader fact (documented): amsi.dll reads provider
# servers from HKLM only, so a per-user class registration does not redirect it.
# FeatureBits 0x2 turns on the Authenticode check of provider DLLs (Windows 10 1903 and later, off
# by default). It is written as evidence and does not lower a grade: the check is not verified here.
function Get-TcpkAmsiProviderEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    foreach ($v in Get-TcpkProviderViews) {
        $top = Read-TcpkProviderKey -Key $script:TcpkAmsiKey -View $v.View -Budget $Budget -Unread $Unread
        $sign = 'unread'
        if ($top) {
            $fb = Get-TcpkProviderNumber $top 'FeatureBits'
            $sign = 'off(not-set)'
            if ($null -ne $fb) {
                $sign = "off(featurebits=$fb)"
                if ($fb -band 2) { $sign = "on(featurebits=$fb)" }
            }
        }
        $list = Read-TcpkProviderKey -Key "$($script:TcpkAmsiKey)\Providers" -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $list -or -not $list.Exists) { continue }
        foreach ($n in @($list.SubKeyNames | Sort-Object)) {
            $clsid = ConvertTo-TcpkClsid $n
            $pk = "$($script:TcpkAmsiKey)\Providers\$n"
            if (-not $clsid) { $Unread.Add("$pk (the key name is not a class id)"); continue }
            $pr = Read-TcpkProviderKey -Key $pk -View $v.View -Budget $Budget -Unread $Unread
            $label = $clsid
            $name = Get-TcpkProviderText $pr ''
            if ($name) { $label = "$clsid $($name.Value)" }
            $sk = "HKLM\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
            $sr = Read-TcpkProviderKey -Key $sk -View $v.View -SubKeys -Budget $Budget -Unread $Unread
            if (-not $sr) { continue }
            $extra = @("amsi-signing-check=$sign", "clsid=$clsid", "view=$($v.Bitness)")
            $rank = Get-TcpkProviderRank 5 $v
            if (-not $sr.Exists) {
                $t = Resolve-TcpkLoadPointDll -Value ''
                $t.Detail = 'no-inproc-server'
                New-TcpkProviderEntry -Family 'amsi' -Key $sk -View $v -State 'active' -Rank $rank -Label $label -Extra $extra -Target $t
                continue
            }
            foreach ($s in @(Get-TcpkComServerTargets -Key $sk -Read $sr -Bitness $v.Bitness -Unread $Unread)) {
                New-TcpkProviderEntry -Family 'amsi' -Key $sk -Text ([pscustomobject]@{ Value = $s.Raw; Kind = $s.Kind }) -View $v `
                    -State 'active' -Rank $rank -Label $label -Extra $extra -Target $s.Target
            }
        }
    }
}

# Subject interface packages: EncodingType 0\CryptSIPDll<Function>\{GUID}, values Dll and FuncName.
function Get-TcpkSipEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    foreach ($v in Get-TcpkProviderViews) {
        $base = Read-TcpkProviderKey -Key $script:TcpkSipBase -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $base -or -not $base.Exists) { continue }
        foreach ($fn in @($base.SubKeyNames | Where-Object { "$_" -like 'CryptSIPDll*' } | Sort-Object)) {
            $fk = "$($script:TcpkSipBase)\$fn"
            $fr = Read-TcpkProviderKey -Key $fk -View $v.View -SubKeys -Budget $Budget -Unread $Unread
            if (-not $fr -or -not $fr.Exists) { continue }
            foreach ($g in @($fr.SubKeyNames | Sort-Object)) {
                $r = Read-TcpkProviderKey -Key "$fk\$g" -View $v.View -Budget $Budget -Unread $Unread
                $dll = Get-TcpkProviderText $r 'Dll'
                if (-not $dll) { continue }
                $func = Get-TcpkProviderText $r 'FuncName'
                $label = "$g $($fn.Substring(11))"
                if ($func) { $label = "$label $($func.Value)" }
                New-TcpkProviderEntry -Family 'sip' -Key "$fk\$g" -Text $dll -View $v -State 'active' -Rank (Get-TcpkProviderRank 5 $v) `
                    -Label $label -Extra @("sip=$g", "sip-function=$fn", "view=$($v.Bitness)")
            }
        }
    }
}

# Trust providers: Providers\Trust\<step>\{action}, values $DLL and $Function.
function Get-TcpkTrustProviderEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    foreach ($v in Get-TcpkProviderViews) {
        $base = Read-TcpkProviderKey -Key $script:TcpkTrustBase -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $base -or -not $base.Exists) { continue }
        foreach ($step in @($base.SubKeyNames | Sort-Object)) {
            $sk = "$($script:TcpkTrustBase)\$step"
            $sr = Read-TcpkProviderKey -Key $sk -View $v.View -SubKeys -Budget $Budget -Unread $Unread
            if (-not $sr -or -not $sr.Exists) { continue }
            foreach ($a in @($sr.SubKeyNames | Sort-Object)) {
                $r = Read-TcpkProviderKey -Key "$sk\$a" -View $v.View -Budget $Budget -Unread $Unread
                $dll = Get-TcpkProviderText $r '$DLL'
                if (-not $dll) { continue }
                $action = ConvertTo-TcpkClsid $a
                $state = 'vendor-action'
                $rank = 2
                if ($action -and $script:TcpkWindowsTrustActions -contains $action) { $state = 'windows-action'; $rank = 5 }
                $func = Get-TcpkProviderText $r '$Function'
                $label = "$step $a"
                if ($func) { $label = "$label $($func.Value)" }
                New-TcpkProviderEntry -Family 'trust' -Key "$sk\$a" -Text $dll -View $v -State $state -Rank (Get-TcpkProviderRank $rank $v) `
                    -Label $label -Extra @("trust-step=$step", "trust-action=$a", "view=$($v.Bitness)")
            }
        }
    }
}

# Smart card types: Calais\SmartCards\<card>, value 80000001 names the minidriver. The CSP and KSP
# names the entry gives are added to -CardProviders, so the provider families can tell which
# providers smart card logon uses.
function Get-TcpkSmartCardEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Budget,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$CardProviders
    )
    foreach ($v in Get-TcpkProviderViews) {
        $list = Read-TcpkProviderKey -Key $script:TcpkCalaisCards -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $list -or -not $list.Exists) { continue }
        foreach ($c in @($list.SubKeyNames | Sort-Object)) {
            $ck = "$($script:TcpkCalaisCards)\$c"
            $r = Read-TcpkProviderKey -Key $ck -View $v.View -Budget $Budget -Unread $Unread
            foreach ($pn in 'Crypto Provider', 'Smart Card Key Storage Provider') {
                $p = Get-TcpkProviderText $r $pn
                if ($p) { $null = $CardProviders.Add("$($p.Value)".Trim()) }
            }
            $md = Get-TcpkProviderText $r '80000001'
            if (-not $md) { continue }
            New-TcpkProviderEntry -Family 'scard' -Key $ck -Text $md -View $v -State 'card-use' -Rank (Get-TcpkProviderRank 5 $v) `
                -Label $c -Extra @("card=$(ConvertTo-TcpkEvidenceText $c 80)", "view=$($v.Bitness)")
        }
    }
}

# CSPs (Defaults\Provider\<name>, value 'Image Path', both views) and CNG providers
# (Control\Cryptography\Providers\<name>\UM, value Image; the SYSTEM hive has one view; registry
# layout from documentation knowledge). A provider that a smart card type names is 'smart-card'.
function Get-TcpkCryptoProviderEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Budget,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$CardProviders
    )
    $stateOf = {
        param([string]$Name)
        if ($CardProviders.Contains($Name)) { return 'smart-card' }
        return 'on-request'
    }
    foreach ($v in Get-TcpkProviderViews) {
        $list = Read-TcpkProviderKey -Key $script:TcpkCspBase -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $list -or -not $list.Exists) { continue }
        foreach ($n in @($list.SubKeyNames | Sort-Object)) {
            $r = Read-TcpkProviderKey -Key "$($script:TcpkCspBase)\$n" -View $v.View -Budget $Budget -Unread $Unread
            $img = Get-TcpkProviderText $r 'Image Path'
            if (-not $img) { continue }
            $st = & $stateOf $n
            $rank = 2
            if ($st -eq 'smart-card') { $rank = 5 }
            New-TcpkProviderEntry -Family 'crypto' -Key "$($script:TcpkCspBase)\$n" -Text $img -View $v -State $st -Rank (Get-TcpkProviderRank $rank $v) `
                -Label $n -Extra @('provider-kind=csp', "provider=$(ConvertTo-TcpkEvidenceText $n 80)", "view=$($v.Bitness)")
        }
    }
    $nv = @(Get-TcpkProviderViews -NativeOnly)[0]
    $list = Read-TcpkProviderKey -Key $script:TcpkCngBase -View $nv.View -SubKeys -Budget $Budget -Unread $Unread
    if (-not $list -or -not $list.Exists) { return }
    foreach ($n in @($list.SubKeyNames | Sort-Object)) {
        $uk = "$($script:TcpkCngBase)\$n\UM"
        $r = Read-TcpkProviderKey -Key $uk -View $nv.View -Budget $Budget -Unread $Unread
        $img = Get-TcpkProviderText $r 'Image'
        if (-not $img) { continue }
        $st = & $stateOf $n
        $rank = 2
        if ($st -eq 'smart-card') { $rank = 5 }
        New-TcpkProviderEntry -Family 'crypto' -Key $uk -Text $img -View $nv -State $st -Rank (Get-TcpkProviderRank $rank $nv) `
            -Label $n -Extra @('provider-kind=cng', "provider=$(ConvertTo-TcpkEvidenceText $n 80)")
    }
}

# ProviderOrder as a list of names, @() when it is empty or not set, $null when it was not read.
function Get-TcpkNetworkProviderOrder {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $nv = @(Get-TcpkProviderViews -NativeOnly)[0]
    $r = Read-TcpkProviderKey -Key $script:TcpkNetProviderOrderKey -View $nv.View -Budget $Budget -Unread $Unread
    if (-not $r) { return $null }
    $t = Get-TcpkProviderText $r 'ProviderOrder'
    if (-not $t) { return , @() }
    return , @("$($t.Value)".Split(',') | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}

# Network providers and performance counter libraries, both kept under a service key. One pass
# over Services (the SYSTEM hive has one view; the loaders are native processes).
# Loader facts:
#   network  mpr.dll loads only the providers named in ProviderOrder. mpnotify.exe, which winlogon
#            starts as LocalSystem at each interactive logon, calls NPLogonNotify of the providers
#            whose Class has WN_CREDENTIAL_CLASS (2) and passes them the logon password. Class
#            unset means WN_NETWORK_CLASS only.
#   perf     a reader of performance data loads Library and calls Open/Collect/Close; without a
#            Collect function no data is asked of it. 'Disable Performance Counters' = 1 turns the
#            library off; other non-zero values are not graded here. That a reader takes the
#            library whatever the start type of the service is not verified, so a disabled service
#            keeps the entry a lead, and so does a service key that could not be read.
function Get-TcpkServiceProviderEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $nv = @(Get-TcpkProviderViews -NativeOnly)[0]
    $order = Get-TcpkNetworkProviderOrder -Budget $Budget -Unread $Unread
    $list = Read-TcpkProviderKey -Key $script:TcpkServicesKey -View $nv.View -SubKeys -Budget $Budget -Unread $Unread
    if (-not $list -or -not $list.Exists) { return }
    foreach ($s in @($list.SubKeyNames | Sort-Object)) {
        if ($Budget.Stopped) { break }
        $sk = "$($script:TcpkServicesKey)\$s"
        $pr = Read-TcpkProviderKey -Key "$sk\Performance" -View $nv.View -Budget $Budget -Unread $Unread
        $lib = Get-TcpkProviderText $pr 'Library'
        if ($lib) {
            $svc = Read-TcpkProviderKey -Key $sk -View $nv.View -Budget $Budget -Unread $Unread
            $img = Get-TcpkProviderText $svc 'ImagePath'
            $start = Get-TcpkProviderNumber $svc 'Start'
            $off = Get-TcpkProviderNumber $pr 'Disable Performance Counters'
            $collect = Get-TcpkProviderText $pr 'Collect'
            $state = 'active'
            if ($off -eq 1) { $state = 'counters-disabled' }
            elseif ($null -ne $off -and $off -ne 0) { $state = 'counters-flag' }
            elseif (-not $collect) { $state = 'no-collect' }
            elseif (-not $svc) { $state = 'service-unread' }
            elseif ($start -eq 4) { $state = 'service-disabled' }
            $rank = @{ 'active' = 5; 'service-disabled' = 4; 'service-unread' = 4; 'no-collect' = 3; 'counters-flag' = 3; 'counters-disabled' = 1 }[$state]
            $offTxt = 'not-set'
            if ($null -ne $off) { $offTxt = "$off" }
            $startTxt = 'not-read'
            if ($null -ne $start) { $startTxt = "$start" }
            New-TcpkProviderEntry -Family 'perf' -Key "$sk\Performance" -Text $lib -View $nv -State $state -Rank (Get-TcpkProviderRank $rank $nv) `
                -Label $s -Data @{ TieImage = $img } `
                -Extra @("service=$(ConvertTo-TcpkEvidenceText $s 80)", "collect=$([bool]$collect)", "disable-performance-counters=$offTxt", "service-start=$startTxt")
        }
        $nr = Read-TcpkProviderKey -Key "$sk\NetworkProvider" -View $nv.View -Budget $Budget -Unread $Unread
        $pp = Get-TcpkProviderText $nr 'ProviderPath'
        if (-not $pp) { continue }
        $cls = Get-TcpkProviderNumber $nr 'Class'
        $pos = 'unread'
        $state = 'order-unread'
        if ($null -ne $order) {
            $i = [array]::IndexOf([string[]]@($order | ForEach-Object { "$_".ToLowerInvariant() }), $s.ToLowerInvariant())
            if ($i -ge 0) {
                $pos = "$($i + 1)/$(@($order).Count)"
                $state = 'in-order'
                if ($null -ne $cls -and ($cls -band 2)) { $state = 'logon-notify' }
            } else {
                $pos = 'absent'
                $state = 'not-in-order'
            }
        }
        $clsTxt = 'not-set'
        if ($null -ne $cls) { $clsTxt = "$cls" }
        $rank = @{ 'logon-notify' = 5; 'in-order' = 4; 'order-unread' = 3; 'not-in-order' = 1 }[$state]
        $label = $s
        $nm = Get-TcpkProviderText $nr 'Name'
        if ($nm) { $label = "$s $($nm.Value)" }
        New-TcpkProviderEntry -Family 'network' -Key "$sk\NetworkProvider" -Text $pp -View $nv -State $state -Rank (Get-TcpkProviderRank $rank $nv) `
            -Label $label -Extra @("provider-order=$pos", "provider-class=$clsTxt")
    }
}

# Group Policy client-side extensions: GPExtensions\{GUID}, value DllName, read in the view of the
# native gpsvc process. Loader fact (documented): the Group Policy Client service runs as
# LocalSystem and loads DllName in-process when it applies a policy that names the extension.
# NoMachinePolicy=1 and NoUserPolicy=1 together mean it is never called.
function Get-TcpkGpCseEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $nv = @(Get-TcpkProviderViews -NativeOnly)[0]
    $list = Read-TcpkProviderKey -Key $script:TcpkGpExtKey -View $nv.View -SubKeys -Budget $Budget -Unread $Unread
    if (-not $list -or -not $list.Exists) { return }
    $ran = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $runRead = 0
    foreach ($k in $script:TcpkGpRunKeys) {
        $r = Read-TcpkProviderKey -Key $k -View $nv.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $r) { continue }
        $runRead++
        foreach ($g in @($r.SubKeyNames)) { $c = ConvertTo-TcpkClsid $g; if ($c) { $null = $ran.Add($c) } }
    }
    foreach ($n in @($list.SubKeyNames | Sort-Object)) {
        $k = "$($script:TcpkGpExtKey)\$n"
        $r = Read-TcpkProviderKey -Key $k -View $nv.View -Budget $Budget -Unread $Unread
        $dll = Get-TcpkProviderText $r 'DllName'
        if (-not $dll) { continue }
        $noM = Get-TcpkProviderNumber $r 'NoMachinePolicy'
        $noU = Get-TcpkProviderNumber $r 'NoUserPolicy'
        $guid = ConvertTo-TcpkClsid $n
        $record = 'none'
        if ($guid -and $ran.Contains($guid)) { $record = 'found' }
        elseif ($runRead -lt $script:TcpkGpRunKeys.Count) { $record = 'unread' }
        $state = 'not-seen'
        if ($noM -eq 1 -and $noU -eq 1) { $state = 'off' }
        elseif ($record -eq 'found') { $state = 'ran' }
        $rank = @{ 'ran' = 5; 'not-seen' = 4; 'off' = 1 }[$state]
        $label = $n
        $nm = Get-TcpkProviderText $r ''
        if ($nm) { $label = "$n $($nm.Value)" }
        $fmt = { param($x) if ($null -eq $x) { 'not-set' } else { "$x" } }
        New-TcpkProviderEntry -Family 'gp-cse' -Key $k -Text $dll -View $nv -State $state -Rank (Get-TcpkProviderRank $rank $nv) `
            -Label $label -Identity 'system' `
            -Extra @("cse=$n", "processing-record=$record", "no-machine-policy=$(& $fmt $noM)", "no-user-policy=$(& $fmt $noU)")
    }
}

# ODBC drivers: ODBCINST.INI\<driver>, values Driver and Setup, both views. System data sources
# (ODBC.INI\<dsn>, value Driver) that name the same DLL are counted as evidence: a system DSN is
# visible to services, a user DSN is not.
function Get-TcpkOdbcEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Budget, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    foreach ($v in Get-TcpkProviderViews) {
        $dsn = @{}
        $il = Read-TcpkProviderKey -Key $script:TcpkOdbcIniKey -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if ($il -and $il.Exists) {
            foreach ($d in @($il.SubKeyNames | Where-Object { "$_" -ine 'ODBC Data Sources' } | Sort-Object)) {
                $dr = Read-TcpkProviderKey -Key "$($script:TcpkOdbcIniKey)\$d" -View $v.View -Budget $Budget -Unread $Unread
                $dd = Get-TcpkProviderText $dr 'Driver'
                if (-not $dd) { continue }
                $t = Resolve-TcpkLoadPointDll -Value $dd.Value -Kind $dd.Kind -Identity 'none-found' -Bitness $v.Bitness
                if (-not $t.Path) { continue }
                $pk = $t.Path.ToLowerInvariant()
                if (-not $dsn.ContainsKey($pk)) { $dsn[$pk] = New-Object 'System.Collections.Generic.List[string]' }
                $dsn[$pk].Add($d)
            }
        }
        $list = Read-TcpkProviderKey -Key $script:TcpkOdbcInstKey -View $v.View -SubKeys -Budget $Budget -Unread $Unread
        if (-not $list -or -not $list.Exists) { continue }
        foreach ($n in @($list.SubKeyNames | Sort-Object)) {
            $k = "$($script:TcpkOdbcInstKey)\$n"
            $r = Read-TcpkProviderKey -Key $k -View $v.View -Budget $Budget -Unread $Unread
            foreach ($part in @(@('Driver', 'driver', 5), @('Setup', 'setup', 1))) {
                $x = Get-TcpkProviderText $r $part[0]
                if (-not $x) { continue }
                New-TcpkProviderEntry -Family 'odbc' -Key $k -Text $x -View $v -State $part[1] -Rank (Get-TcpkProviderRank $part[2] $v) `
                    -Label $n -Data @{ Dsn = $dsn } -Extra @("odbc-driver=$(ConvertTo-TcpkEvidenceText $n 80)", "odbc-value=$($part[0])", "view=$($v.Bitness)")
            }
        }
    }
}

# The bitness of a program from its path, for the images the loader index names: SysWOW64 and
# Program Files (x86) hold 32-bit programs, everything else is taken as native.
function Get-TcpkProviderImageBitness {
    param([string]$Key)
    $native = '32'
    if (Test-TcpkDllResolveOs64) { $native = '64' }
    if ("$Key" -like '*\syswow64\*' -or "$Key" -like '*\program files (x86)\*') { return '32' }
    return $native
}

# Services and scheduled tasks of this host that run a script host with a token that is not the
# standard user's, as a Get-TcpkImporterLoaderContext-style summary for one bitness. Contexts that
# rest on something not established (Unsure) are left out. Cached in -Ctx.
function Get-TcpkScriptHostLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Bitness, [Parameter(Mandatory)][hashtable]$Ctx)
    if (-not $Ctx.ContainsKey('ScriptHosts')) { $Ctx.ScriptHosts = @{} }
    if ($Ctx.ScriptHosts.ContainsKey($Bitness)) { return $Ctx.ScriptHosts[$Bitness] }
    $idx = Get-TcpkLoaderHostIndex
    $found = New-Object 'System.Collections.Generic.List[object]'
    foreach ($key in @($idx.Map.Keys)) {
        if ($script:TcpkScriptHostNames -notcontains (Get-TcpkWinPathLeaf "$key").ToLowerInvariant()) { continue }
        if ((Get-TcpkProviderImageBitness "$key") -ne $Bitness) { continue }
        foreach ($c in @($idx.Map[$key])) {
            if ($c -and @('system', 'service-account', 'elevated') -contains "$($c.Class)" -and -not "$($c.Unsure)") { $found.Add($c) }
        }
    }
    $sum = New-TcpkLoaderSummary -Contexts $found.ToArray() -HostToken "services:$($idx.Services),tasks:$($idx.Tasks)"
    $Ctx.ScriptHosts[$Bitness] = $sum
    return $sum
}

# Programs of the target that a service or task starts with a token that is not the standard
# user's and that import odbc32.dll, per bitness. That such a program connects through a given
# driver is not measured. Cached in -Ctx; the images looked at are capped.
function Get-TcpkOdbcConsumerLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Bitness, [Parameter(Mandatory)][hashtable]$Ctx)
    if ($Ctx.ContainsKey('Odbc')) { return $Ctx.Odbc[$Bitness] }
    $idx = Get-TcpkLoaderHostIndex
    $hostTok = "services:$($idx.Services),tasks:$($idx.Tasks)"
    $by = @{ '64' = (New-Object 'System.Collections.Generic.List[object]'); '32' = (New-Object 'System.Collections.Generic.List[object]') }
    $rk = ConvertTo-TcpkLoaderKey "$($Ctx.Root)"
    $n = 0
    if ($rk) {
        foreach ($key in @($idx.Map.Keys | Sort-Object)) {
            if (-not "$key".StartsWith("$rk\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $ctxs = @(@($idx.Map[$key]) | Where-Object { $_ -and @('system', 'service-account', 'elevated') -contains "$($_.Class)" -and -not "$($_.Unsure)" })
            if (-not $ctxs.Count) { continue }
            $n++
            if ($n -gt $script:TcpkProviderImageCap) {
                $Ctx.Unread.Add("programs of the target started by services or tasks beyond the first $($script:TcpkProviderImageCap): not looked at for odbc32.dll")
                $hostTok = 'services:partial,tasks:partial'
                break
            }
            if ("$((Get-TcpkPathLocality -Path "$key").Class)" -ne 'local') { Write-Verbose "odbc consumers: $key is not on a local drive; not opened"; continue }
            $pe = Read-TcpkPe -Path "$key"
            if (-not $pe) {
                $Ctx.Unread.Add("$key (not read as a program, so whether it uses ODBC is not known)")
                # A program that is there but could not be read can be the consumer: the search is
                # not complete. A missing file or a script runs no ODBC code of its own.
                if ($script:TcpkProcessImageExts -contains ('.' + "$key".Split('.')[-1]) -and (Test-TcpkLoadPointFile "$key")) {
                    $hostTok = 'services:partial,tasks:partial'
                }
                continue
            }
            if ((@($pe.Imports) + @($pe.DelayImports)) -notcontains 'odbc32.dll') { continue }
            $b = '32'
            if ($pe.IsPE32Plus) { $b = '64' }
            foreach ($c in $ctxs) { $by[$b].Add($c) }
        }
    }
    $Ctx.Odbc = @{
        '64' = (New-TcpkLoaderSummary -Contexts $by['64'].ToArray() -HostToken $hostTok)
        '32' = (New-TcpkLoaderSummary -Contexts $by['32'].ToArray() -HostToken $hostTok)
    }
    return $Ctx.Odbc[$Bitness]
}

# Severity of "a standard user controls this file" for one entry:
#   @{ Write; Conf; Class; Loader; Note; Extra }
# Class system or service-account with Write HIGH gives boundary=true (New-TcpkLoadPointPair) when
# the grade is Confirmed; an Inferred grade never keeps it.
function Get-TcpkProviderGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][hashtable]$Ctx)
    $g = { param($W, $C, $Cl, $L, $N, $X) @{ Write = $W; Conf = $C; Class = $Cl; Loader = $L; Note = $N; Extra = @($X | Where-Object { $_ }) } }
    $lookupTok = {
        param($Sum)
        if (Test-TcpkLoaderLookupComplete -Loader $Sum -Need @('services', 'tasks')) { return 'loader-lookup=complete' }
        return 'loader-lookup=incomplete'
    }
    $native = [bool]$Entry.Native
    switch ($Entry.Family) {
        'amsi' {
            # Loader fact (documented): PowerShell, Windows Script Host, the JScript and VBScript
            # engines and Office VBA initialise AMSI, and amsi.dll loads every registered provider.
            $sum = Get-TcpkScriptHostLoader -Bitness $Entry.Bitness -Ctx $Ctx
            $tok = & $lookupTok $sum
            if ($sum.Privileged) {
                return (& $g 'HIGH' 'Confirmed' $sum.Class $sum.Token ("A service or scheduled task of this host runs a script host with this identity ($($sum.Token)), and the script host loads every AMSI provider. ") @($tok))
            }
            if ($native) {
                return (& $g 'HIGH' 'Confirmed' 'none-found' 'process:PowerShell, script hosts and Office macros:every user, administrators included' `
                    'Every user who runs PowerShell, a script host or an Office macro loads it, administrators included, so code in it runs as those users. No service or scheduled task was found that runs a script host with another identity. ' @($tok))
            }
            if ($tok -eq 'loader-lookup=complete') {
                return (& $g 'MEDIUM' 'Confirmed' 'none-found' 'process:32-bit PowerShell, script hosts and Office macros:every user' `
                    'Every user who runs a 32-bit script host or 32-bit Office macros loads it. No service or scheduled task was found that runs a 32-bit script host. ' @($tok))
            }
            return (& $g 'HIGH' 'Inferred' 'none-found' 'process:32-bit PowerShell, script hosts and Office macros:every user' `
                'Every user who runs a 32-bit script host or 32-bit Office macros loads it. The search for services and scheduled tasks that run one was incomplete, so one that runs as LocalSystem can have been missed. ' @($tok))
        }
        'sip' {
            # Loader fact (documented): crypt32/wintrust load a SIP DLL into the process that calls
            # WinVerifyTrust or CryptSIP* for a file type it claims. No caller is measured, so Inferred.
            if ($native) {
                return (& $g 'HIGH' 'Inferred' 'system' 'process:programs that check file signatures (WinVerifyTrust), LocalSystem services included:each caller' `
                    'Programs that check file signatures load it when they meet a file this package handles, LocalSystem services among them. That a LocalSystem process does so on this host was not measured. ' @())
            }
            return (& $g 'MEDIUM' 'Inferred' 'none-found' 'process:32-bit programs that check file signatures:each caller' `
                '32-bit programs that check file signatures load it when they meet a file this package handles. ' @())
        }
        'trust' {
            # Loader fact (documented): wintrust loads the DLL of each step of the trust action a caller
            # passes to WinVerifyTrust. Which process asks is not measured, so Inferred.
            if ($Entry.State -eq 'windows-action' -and $native) {
                return (& $g 'HIGH' 'Inferred' 'system' 'process:programs that check Authenticode or driver signatures, LocalSystem services included:each caller' `
                    'The step belongs to a trust action Windows uses for Authenticode or driver signatures, which LocalSystem services check. That one checks a signature on this host was not measured. ' @())
            }
            $note = 'Only programs that ask WinVerifyTrust for this trust action load it, and which ones do was not measured. '
            if ($Entry.State -eq 'windows-action') { $note = 'The step belongs to a trust action Windows uses for Authenticode or driver signatures, here for 32-bit callers. ' }
            return (& $g 'MEDIUM' 'Inferred' 'none-found' 'process:programs that ask for this trust action:each caller' $note @())
        }
        'crypto' {
            # Loader fact (documented): advapi32/ncrypt load a CSP or KSP image into the process that
            # acquires that provider; smart card logon acquires the provider its card type names.
            if ($Entry.State -eq 'smart-card' -and $native) {
                return (& $g 'HIGH' 'Inferred' 'system' 'process:smart card logon (LogonUI) and the certificate propagation service:LocalSystem' `
                    'A smart card type names this provider, so smart card logon and the certificate propagation service, both LocalSystem, load it when such a card is used. That a card was used was not measured. ' @())
            }
            return (& $g 'MEDIUM' 'Inferred' 'none-found' 'process:programs that open this provider:each caller' `
                'Programs that open this provider load it, as whoever runs them. Which ones do was not measured. ' @())
        }
        'scard' {
            # Loader fact (documented): the smart card base CSP/KSP loads the minidriver of a card
            # whose ATR matches, in the process that uses the card. No card use is measured.
            if ($native) {
                return (& $g 'HIGH' 'Inferred' 'system' 'process:smart card logon (LogonUI) and the certificate propagation service:LocalSystem' `
                    'Smart card logon and the certificate propagation service run as LocalSystem and load it when a card with a matching ATR is inserted. That a card was used was not measured. ' @())
            }
            return (& $g 'MEDIUM' 'Inferred' 'none-found' 'process:32-bit programs that use a matching smart card:each caller' `
                '32-bit programs that use a card with a matching ATR load it. ' @())
        }
        'network' {
            switch ($Entry.State) {
                'logon-notify' {
                    return (& $g 'HIGH' 'Confirmed' 'system' 'process:mpnotify.exe started by winlogon at logon:LocalSystem' `
                        'mpnotify.exe loads it as LocalSystem at every interactive logon and passes it the logon name and password, so code in it runs as LocalSystem and receives the passwords of users who log on. ' @('receives=logon-password'))
                }
                'in-order' {
                    return (& $g 'HIGH' 'Inferred' 'system' 'process:programs that use network connections through mpr.dll:each caller' `
                        'Programs that use network connections load it through the multiple provider router, services among them. Its Class does not ask for logon notification, so mpnotify.exe is not known to load it, and that a LocalSystem process uses network connections on this host was not measured. ' @())
                }
                'order-unread' {
                    return (& $g 'HIGH' 'Inferred' 'system' 'process:mpnotify.exe and programs that use network connections:LocalSystem and others' `
                        'ProviderOrder could not be read, so whether Windows loads it was not measured. ' @())
                }
            }
            return (& $g 'LOW' 'Confirmed' 'none-found' 'none' 'ProviderOrder does not name it, so the router does not load it until an administrator adds it. ' @())
        }
        'perf' {
            switch ($Entry.State) {
                'active' {
                    return (& $g 'HIGH' 'Confirmed' 'system' 'process:WmiPrvSE.exe and other performance data readers:LocalSystem' `
                        'Code in it runs as LocalSystem the next time a WMI performance class is queried, which any user can do. ' @())
                }
                'counters-disabled' {
                    return (& $g 'LOW' 'Confirmed' 'none-found' 'none' 'The performance counters of this service are disabled (Disable Performance Counters=1), so no reader loads it at present. ' @())
                }
            }
            $why = @{
                'counters-flag'    = 'Disable Performance Counters holds a value other than 0 and 1, whose meaning is not graded here. '
                'no-collect'       = 'The key names no Collect function, so whether a reader loads the DLL was not established. '
                'service-disabled' = 'The service is disabled (Start=4). Readers of performance data take the library from the service key whatever the start type, but that was not verified, so this stays a lead. '
                'service-unread'   = 'The service key could not be read, so whether the service is disabled was not measured. '
            }[$Entry.State]
            return (& $g 'HIGH' 'Inferred' 'system' 'process:WmiPrvSE.exe and other performance data readers:LocalSystem' $why @())
        }
        'gp-cse' {
            switch ($Entry.State) {
                'ran' {
                    return (& $g 'HIGH' 'Confirmed' 'system' 'service:gpsvc (Group Policy Client):LocalSystem' `
                        'The Group Policy records of this host show that the extension was run, so the service loads it again at the next policy refresh, as LocalSystem. ' @())
                }
                'off' {
                    return (& $g 'LOW' 'Confirmed' 'none-found' 'none' 'NoMachinePolicy and NoUserPolicy are both 1, so the service never calls it. ' @())
                }
            }
            return (& $g 'HIGH' 'Inferred' 'system' 'service:gpsvc (Group Policy Client):LocalSystem' `
                'No Group Policy record of this host names it, so whether a policy uses the extension was not measured. ' @())
        }
        'odbc' {
            # Loader fact (documented): the ODBC driver manager (odbc32.dll) loads Driver in the process
            # that connects through it, and Setup only when a data source is configured. A connection
            # is never measured, so ODBC is never Confirmed.
            if ($Entry.State -eq 'setup') {
                return (& $g 'LOW' 'Inferred' 'none-found' 'process:ODBC Data Source Administrator and driver setup:whoever configures a data source' `
                    'The Setup DLL is loaded only when a data source for this driver is configured, as whoever configures it. ' @())
            }
            $sum = Get-TcpkOdbcConsumerLoader -Bitness $Entry.Bitness -Ctx $Ctx
            $tok = & $lookupTok $sum
            $dsnTok = ''
            $dsn = $null
            if ($Entry.Data -and $Entry.Data.Dsn -and $Entry.Target -and $Entry.Target.Path) {
                $dsn = $Entry.Data.Dsn[$Entry.Target.Path.ToLowerInvariant()]
            }
            if ($dsn) { $dsnTok = "system-dsn=$(ConvertTo-TcpkEvidenceText ((@($dsn) | Select-Object -First 5) -join ',') 120)" }
            else { $dsnTok = 'system-dsn=none' }
            if ($sum.Privileged) {
                return (& $g 'HIGH' 'Inferred' $sum.Class $sum.Token `
                    ("A program of the target that imports odbc32.dll is started by $($sum.Token). If it connects through this driver, code in the DLL runs with that identity. That it uses this driver was not observed. ") @($tok, $dsnTok))
            }
            if ($tok -eq 'loader-lookup=complete') {
                return (& $g 'MEDIUM' 'Inferred' 'none-found' 'process:programs that connect through this driver:each caller' `
                    'Each program that connects through this driver loads it, as whoever runs it. No service or task of the target was found that imports odbc32.dll. ' @($tok, $dsnTok))
            }
            return (& $g 'HIGH' 'Inferred' 'none-found' 'process:programs that connect through this driver:each caller' `
                'Each program that connects through this driver loads it, as whoever runs it. The search for services and scheduled tasks was incomplete, so one of the target that connects through it as LocalSystem can have been missed. ' @($tok, $dsnTok))
        }
    }
    return (& $g 'LOW' 'Inferred' 'none-found' 'none' '' @())
}

# Target tie through the image of the service that owns a key (the performance key of a service of
# the target), for a DLL that is neither in the tree nor a twin of a file in it. The service image
# under -Path is a path in the tree. $null when it does not tie.
function Resolve-TcpkProviderImageBasis {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Entry, [AllowEmptyString()][AllowNull()][string]$Root)
    $img = $null
    if ($Entry.Data -and $Entry.Data.ContainsKey('TieImage')) { $img = $Entry.Data.TieImage }
    if (-not $img -or -not $Root -or (Test-TcpkLoadPointRootTooBroad -Root $Root)) { return $null }
    # Only compared with -Path as text: an image on a share is never opened.
    $t = Resolve-TcpkLoadPointCommand -Command "$($img.Value)" -Kind "$($img.Kind)" -Identity 'system'
    if (-not "$($t.Path)") { return $null }
    $sa = Resolve-TcpkHostStateBasis -ImagePath ('"' + $t.Path + '"') -TargetRoot $Root -ActionableSeverity 'INFO' -Subject "$($Entry.Target.Path)"
    if (-not $sa.Established) { return $null }
    [pscustomobject]@{
        Basis = "$($sa.Basis)"; Subject = "$($sa.Subject)"; Severity = "$($sa.Severity)"
        Established = $true; Via = 'service-image'; Twin = ''; Image = $t.Path
    }
}

# Writes the findings of one check: per DLL of the target and family the registration (INFO) and,
# when a standard user can put other content at the file, '<RuleId>-writable' with the grade of the
# registration that speaks for it; one census record; one Skipped record for what was not read.
#   -Census  @{ RuleId; UnreadRuleId; Key; What; Families (names, census order) }
function Invoke-TcpkProviderReport {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Entries = @(),
        [AllowEmptyString()][AllowNull()][string]$Root,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread,
        [Parameter(Mandatory)]$Budget,
        [Parameter(Mandatory)][hashtable]$Census
    )
    $ctx = @{ Root = "$Root"; Unread = $Unread }
    $groups = [ordered]@{}
    $counts = [ordered]@{}
    foreach ($f in $Census.Families) { $counts[$f] = 0 }
    $unresolved = New-Object 'System.Collections.Generic.List[string]'
    foreach ($e in $Entries) {
        if (-not $e) { continue }
        if ($counts.Contains($e.Family)) { $counts[$e.Family]++ }
        if (-not $e.Target) {
            $e.Target = Resolve-TcpkLoadPointDll -Value $e.Raw -Kind $e.Kind -Identity $e.Identity -Bitness $e.Bitness
        }
        if (-not $e.Target.Path) { $unresolved.Add("$($e.Key): $($e.Raw) ($($e.Target.Detail))"); continue }
        # One DLL in one family is one finding, whatever the number of registrations and views.
        $id = "$($e.Family)|$($e.Target.Path)".ToLowerInvariant()
        if (-not $groups.Contains($id)) { $groups[$id] = [pscustomobject]@{ Entry = $e; Entries = 0 } }
        $g = $groups[$id]
        $g.Entries++
        if ($e.Rank -gt $g.Entry.Rank) { $g.Entry = $e }
    }

    $mine = 0
    $sample = New-Object 'System.Collections.Generic.List[string]'
    foreach ($g in $groups.Values) {
        $e = $g.Entry
        $fam = $script:TcpkProviderFamilies[$e.Family]
        $sa = Resolve-TcpkLoadPointBasis -Target $e.Target -Root $Root -ActionableSeverity 'INFO' -Bitness $e.Bitness -FallbackSubject $e.Key
        $tie = @()
        if (-not $sa.Established) {
            $ib = Resolve-TcpkProviderImageBasis -Entry $e -Root $Root
            if ($ib) { $sa = $ib; $tie = @("service-image=$(ConvertTo-TcpkEvidenceText $ib.Image)") }
        }
        $leaf = Get-TcpkWinPathLeaf $e.Target.Path
        if (-not $sa.Established) {
            if ($sample.Count -lt 12 -and $sample -notcontains $leaf) { $sample.Add($leaf) }
            continue
        }
        $mine++
        $grade = Get-TcpkProviderGrade -Entry $e -Ctx $ctx
        $extra = @("family=$($e.Family)", "state=$($e.State)") + @($e.Extra) + @($grade.Extra) + $tie +
            @("registrations=$($g.Entries)", "label=$(ConvertTo-TcpkEvidenceText $e.Label 120)")
        $desc = "$($fam.Desc) "
        if ($e.Target.IsBare -and -not (Test-TcpkLoadPointFile $e.Target.Path)) {
            $extra += 'bare-name-not-in-system32=true'
            $desc += 'The value is a name without a path and System32 does not hold it, so the loader goes on to other directories, which this check does not follow. '
        }
        $desc += "$($grade.Note)The registration was read; a load was not observed."
        $out = @(New-TcpkLoadPointPair -Basis $sa -Unread $Unread -Spec @{
            RuleId = $fam.RuleId
            Title = "$($fam.Name) of the target: $leaf"
            Name = $fam.Name
            Key = $e.Key; Value = $e.Raw; Target = $e.Target
            Loader = $grade.Loader; LoaderClass = $grade.Class
            WriteSeverity = $grade.Write; WriteConfidence = $grade.Conf; Effect = "$($grade.Note)".Trim()
            Extra = $extra
            Desc = $desc
            Fix = $fam.Fix
        })
        foreach ($f in $out) {
            # A lead names who would load the file but does not claim the boundary.
            if ("$($f.Confidence)" -eq 'Inferred') { $f.Evidence = "$($f.Evidence)".Replace('; boundary=true', '') }
            $f
        }
    }

    $broad = Test-TcpkLoadPointRootTooBroad -Root $Root
    $total = 0
    foreach ($k in $counts.Keys) { $total += $counts[$k] }
    $host0 = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $Root -Subject $Census.Key
    $byFam = (@(foreach ($k in $counts.Keys) { "$k=$($counts[$k])" }) -join '; ')
    $capped = 'no'
    if ($Budget.Stopped) { $capped = ConvertTo-TcpkEvidenceText $Budget.Stopped 120 }
    New-TcpkFinding -Module 'os' -RuleId $Census.RuleId -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "$($Census.What): $total registrations, $mine DLL(s) of the target" `
        -File $Census.Key -AttributionBasis $host0.Basis -Subject $host0.Subject `
        -Evidence ("$byFam; target-dlls=$mine; other-dlls=$($groups.Count - $mine); unresolved=$($unresolved.Count); " +
            "not-read=$($Unread.Count); capped=$capped; attribution-enabled=$(-not $broad); sample(max 12)=$($sample -join ',')") `
        -Description ('Context, not a weakness. Most registrations belong to Windows or to other products. Only a DLL that ' +
            'the audited application ships, or that a service of it names, is reported on its own. With a drive root, ' +
            'Windows, Program Files or ProgramData as -Path nothing is tied to the target (attribution-enabled=False).')

    foreach ($u in $unresolved) { $Unread.Add("no file can be named for: $(ConvertTo-TcpkEvidenceText $u 200)") }
    if ($Unread.Count) {
        New-TcpkSkippedFinding -RuleId $Census.UnreadRuleId -Title "$($Census.What) not read completely: $($Unread.Count) item(s)" `
            -Reason ('Nothing can be concluded about these: ' + (@($Unread | Select-Object -First 20) -join '; ') +
                $(if ($Unread.Count -gt 20) { "; and $($Unread.Count - 20) more" }) + '. Run again with rights to read them.')
    }
}
