#requires -Version 5.1
# DLLs and programs of the audited target that Windows starts or loads for a registration: the
# ServiceDll of a shared service, COM servers with an identity of their own, WMI providers, COM+
# components and MMC snap-ins. _DllLoader.ps1 turns the records into loader contexts, and
# Test-TcpkComHostContext asks who can replace the files. No findings are created here.
#
# A HOSTED DLL is loaded by a process that is not part of the target (svchost.exe, dllhost.exe,
# WmiPrvSE.exe, mmc.exe). The account of that process is read. The folder it searches first for the
# DLL's OWN imports is not known:
#   * Documented: LoadLibraryEx searches the folder of the process image first, or the folder of
#     the DLL when the caller passes LOAD_WITH_ALTERED_SEARCH_PATH. Both orders go on to the system
#     directories, the current directory and PATH.
#   * Not documented: which of the two svchost.exe and the COM runtime ask for. Wine's svchost
#     passes the flag. Nobody traced the Windows one for this code.
#   * A delay import is a later LoadLibrary by name, so it uses the first order: the folder of the
#     process image, never the folder of the DLL.
# So the folder of a hosted DLL is a lead and never an established application directory.
#
# LOADER FACTS, documented by Microsoft
#   RunAs            an AppID value: the account COM starts the server under. 'Interactive User' is
#                    whoever is logged on. COM does not start a server for 'nt authority\system':
#                    the value is for one that is already running. Such a record is marked Unsure.
#   LocalService     COM starts that service and not the LocalServer32 program. The service list
#                    has it already.
#   DllSurrogate     an AppID value: the InprocServer32 DLL can be loaded in a surrogate, dllhost.exe
#                    when the value is empty. Not when the class has a LocalServer32 or LocalService.
#   Elevation        CLSID\{id}\Elevation\Enabled=1 and a LocalizedString let a client ask for the
#                    server with an administrator's token, if it has no RunAs.
#   HostingModel     a __Win32Provider value: the account of the WmiPrvSE.exe that loads the
#                    provider. Not set means NetworkServiceHostOrSelfHost.
#   COM+             a component of a server application (Activation 1) runs in dllhost.exe under
#                    the Identity of the application.
#   MMC\SnapIns      the in-process COM classes mmc.exe loads for a console that contains them. Who
#                    opens such a console is not read, so a snap-in is marked Unsure.
#
# Windows Search filters and protocol handlers are left out. The token of SearchFilterHost.exe is
# restricted in a way that is not documented, so what a plant there reaches is not known.

$script:TcpkComHostCache = @{}

# Forget the registrations found per audited directory and the lists of WMI, COM+ and MMC. They are
# also dropped after $script:TcpkLoaderHostTtlSec seconds, like the service and task index.
function Clear-TcpkHostedDllCache {
    [CmdletBinding()]
    param()
    $script:TcpkComHostCache = @{}
    Clear-TcpkComTargetCache
}

# The value -Read produces, kept for the lifetime of the host index.
function Get-TcpkComHostCached {
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][scriptblock]$Read)
    $hit = $script:TcpkComHostCache[$Key]
    if ($hit -and ([datetime]::UtcNow - $hit.Time).TotalSeconds -lt $script:TcpkLoaderHostTtlSec) { return $hit.Value }
    $v = & $Read
    $script:TcpkComHostCache[$Key] = @{ Time = [datetime]::UtcNow; Value = $v }
    return $v
}

# A Windows host program as this scanner can open it: the one a process of -Bitness is started from.
# '' when the Windows directory is not known.
function Get-TcpkWindowsHostExe {
    param([Parameter(Mandatory)][string]$Name, [ValidateSet('64', '32')][string]$Bitness = '64')
    $dir = Get-TcpkLoadPointSystemDir -Bitness $Bitness
    if (-not $dir) { return '' }
    return "$dir\$Name"
}

# ServiceDll files of shared services into the map: file key -> service contexts with the svchost.exe
# that loads the file as HostImage.
#   -Services  Win32_Service records whose PathName mentions svchost.exe, disabled ones left out
# Only what is documented counts: the Parameters\ServiceDll value, REG_EXPAND_SZ, a local path. The
# other forms are leads of Test-TcpkServiceDll. A per-user service runs with the token of the user
# who is logged on and is left out. Returns 'evaluated', or 'partial' when a key was not read.
function Add-TcpkLoaderServiceDlls {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Map, [AllowEmptyCollection()][object[]]$Services = @())
    $state = 'evaluated'
    foreach ($s in $Services) {
        $info = Get-TcpkServiceDllHost -ImagePath "$($s.PathName)"
        if (-not $info.IsSvchost) { continue }
        $key = "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        $par = Read-TcpkRegKeyRaw -Key "$key\Parameters" -ValueName @('ServiceDll', 'ServiceDllUnloadOnStop')
        if (-not $par.Ok) {
            Write-Verbose "loader context: $key\Parameters not read: $($par.Error)"
            $state = 'partial'
            continue
        }
        $val = Get-TcpkServiceDllValue -ParametersRead $par -KeyRead $null
        if (-not $val) { continue }
        $svc = Read-TcpkRegKeyRaw -Key $key -ValueName @('Type', 'Start', 'ObjectName')
        if (-not $svc.Ok) {
            Write-Verbose "loader context: $key not read: $($svc.Error)"
            $state = 'partial'
            continue
        }
        $ctx = Get-TcpkServiceDllContext -ServiceName "$($s.Name)" -KeyRead $svc -HostInfo $info
        if (-not $ctx.Privileged -or @('auto', 'demand') -notcontains $ctx.Start) { continue }
        if (@($ctx.Unverified).Count) { Write-Verbose "loader context: service $($s.Name) left out: $(@($ctx.Unverified) -join ',')"; continue }
        $file = Resolve-TcpkServiceDllPath -Raw $val.Raw -Kind $val.Kind -Bitness $info.Bitness
        if ($file.Status -ne 'local' -or @($file.Unverified).Count) {
            Write-Verbose "loader context: ServiceDll of $($s.Name) left out: '$($val.Raw)' ($($file.Status) $(@($file.Unverified) -join ','))"
            continue
        }
        $un = Get-TcpkServiceDllRegValue -Read $par -Name 'ServiceDllUnloadOnStop'
        $c = New-TcpkLoaderContext -Kind 'service' -Name "$($s.Name)" -Account $ctx.Account -Class $ctx.Class `
            -HostImage (Get-TcpkWindowsHostExe -Name 'svchost.exe' -Bitness $info.Bitness) -UnloadOnStop:($un -and "$($un.Value)" -eq '1')
        Add-TcpkLoaderEntry -Map $Map -Key (ConvertTo-TcpkLoaderKey $file.Path) -Context $c
    }
    return $state
}

# The account a host runs under, as { Account; Class }, $null when it is the interactive user or the
# scanning user: no other principal than the one who would plant a file.
function Get-TcpkHostAccount {
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if (-not "$Name".Trim() -or "$Name".Trim() -ieq 'Interactive User') { return $null }
    $ac = Get-TcpkLoaderAccountClass -Name $Name
    if ($ac.Class -eq 'group') { return $null }
    if ($ac.Class -eq 'user') {
        if ($ac.Sid -and $ac.Sid -eq (Get-TcpkCurrentUserSid)) { return $null }
        $ac.Class = 'service-account'
    }
    return [pscustomobject]@{ Account = $ac.Account; Class = $ac.Class }
}

# Every coupled WMI provider registration: { State; Items = { Clsid; Name; Namespace; HostingModel };
# Unread }. Walks the namespaces from root. Localized copies of a namespace (ms_409) hold no
# providers of their own and are not opened.
function Get-TcpkWmiProviders {
    [CmdletBinding()]
    param()
    Get-TcpkComHostCached -Key 'list|wmi' -Read {
        $items = New-Object 'System.Collections.Generic.List[object]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $stack = New-Object System.Collections.Stack
        $stack.Push('root')
        $n = 0
        while ($stack.Count -gt 0) {
            if ($n -ge 2000 -or (Test-TcpkCheckBudgetExpired)) {
                $unread.Add("WMI providers: at least $($stack.Count) namespaces not opened (time budget of the check, or more than 2000 namespaces)")
                break
            }
            $n++
            $ns = "$($stack.Pop())"
            # Some namespaces refuse a standard user. Each is in Unread; only root says that WMI is broken.
            $named = ($ns -ne 'root')
            try {
                foreach ($p in @(Get-TcpkCimSafe -Namespace $ns -ClassName '__Win32Provider' -Property @('Name', 'CLSID', 'HostingModel') -Strict -Named:$named)) {
                    if ($p -and "$($p.CLSID)") { $items.Add([pscustomobject]@{ Clsid = "$($p.CLSID)".Trim(); Name = "$($p.Name)"; Namespace = $ns; HostingModel = "$($p.HostingModel)".Trim() }) }
                }
                foreach ($c in @(Get-TcpkCimSafe -Namespace $ns -ClassName '__NAMESPACE' -Property @('Name') -Strict -Named:$named)) {
                    if ($c -and "$($c.Name)" -and "$($c.Name)" -notmatch '^(?i)ms_[0-9a-f]+$') { $stack.Push("$ns\$($c.Name)") }
                }
            } catch {
                $unread.Add("WMI namespace $ns ($($_.Exception.Message))")
            }
        }
        $state = 'evaluated'
        if ($unread.Count) { $state = 'partial'; if ($n -le 1) { $state = 'failed' } }
        [pscustomobject]@{ State = $state; Items = $items.ToArray(); Unread = $unread.ToArray() }
    }
}

# The account of the WmiPrvSE.exe that loads a provider, as { Account; Class; Model }. $null when the
# provider runs in a process of its own (SelfHost, Decoupled) or the value is not a documented one.
#   -HasProgram  the class also has a LocalServer32, so '...OrSelfHost' does not tell which is used
function Get-TcpkWmiHostAccount {
    param([AllowEmptyString()][AllowNull()][string]$HostingModel, [switch]$HasProgram)
    $m = "$HostingModel".Split([char]':')[0].Trim()
    $shown = $m
    if (-not $m) { $m = 'NetworkServiceHostOrSelfHost'; $shown = "not-set($m)" }
    if ($HasProgram -and $m -like '*OrSelfHost') { return $null }
    switch ($m) {
        { @('LocalSystemHost', 'LocalSystemHostOrSelfHost') -contains $_ } { return [pscustomobject]@{ Account = 'LocalSystem'; Class = 'system'; Model = $shown } }
        { @('NetworkServiceHost', 'NetworkServiceHostOrSelfHost') -contains $_ } { return [pscustomobject]@{ Account = 'NetworkService'; Class = 'service-account'; Model = $shown } }
        'LocalServiceHost' { return [pscustomobject]@{ Account = 'LocalService'; Class = 'service-account'; Model = $shown } }
    }
    return $null
}

# The COM+ catalog. A function of its own so tests can supply a fake.
function New-TcpkComPlusCatalog {
    [CmdletBinding()]
    param()
    return (New-Object -ComObject 'COMAdmin.COMAdminCatalog')
}

# Components of the COM+ applications that run in a process of their own under another account:
# { State; Items = { Clsid; Name; Account; Class; View }; Unread }. View is '64', '32' or '' when the
# catalog does not say. Library applications, application proxies and disabled entries are left out.
function Get-TcpkComPlusComponents {
    [CmdletBinding()]
    param()
    Get-TcpkComHostCached -Key 'list|com+' -Read {
        $items = New-Object 'System.Collections.Generic.List[object]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $apps = $null
        try {
            $apps = (New-TcpkComPlusCatalog).GetCollection('Applications')
            $apps.Populate()
        } catch {
            return [pscustomobject]@{ State = 'failed'; Items = @(); Unread = @("COM+ catalog ($($_.Exception.Message))") }
        }
        foreach ($a in $apps) {
            $name = ''
            try {
                $name = "$($a.Value('Name'))"
                if ([int]$a.Value('Activation') -ne 1 -or -not [bool]$a.Value('IsEnabled') -or [bool]$a.Value('ApplicationProxy')) { continue }
                $who = Get-TcpkHostAccount -Name "$($a.Value('Identity'))"
                $svc = "$($a.Value('ServiceName'))".Trim()
                if ($svc) {
                    # Started as a service: the account and the start type are those of the service.
                    $sr = Read-TcpkRegKeyRaw -Key "HKLM\SYSTEM\CurrentControlSet\Services\$svc" -ValueName @('Type', 'Start', 'ObjectName')
                    if (-not $sr.Ok) { throw "service $svc not read: $($sr.Error)" }
                    $sc = Get-TcpkServiceDllContext -ServiceName $svc -KeyRead $sr -HostInfo $null
                    $who = $null
                    if ($sc.Privileged -and @('auto', 'demand') -contains $sc.Start) { $who = [pscustomobject]@{ Account = $sc.Account; Class = $sc.Class } }
                }
                if (-not $who) { continue }
                $comps = $apps.GetCollection('Components', $a.Key)
                $comps.Populate()
                foreach ($c in $comps) {
                    if (-not [bool]$c.Value('IsEnabled')) { continue }
                    $view = ''
                    switch ("$($c.Value('Bitness'))") { '1' { $view = '32' } '2' { $view = '64' } }
                    $items.Add([pscustomobject]@{ Clsid = "$($c.Key)".Trim(); Name = $name; Account = $who.Account; Class = $who.Class; View = $view })
                }
            } catch {
                $unread.Add("COM+ application '$name' ($($_.Exception.Message))")
            }
        }
        $state = 'evaluated'
        if ($unread.Count) { $state = 'partial' }
        [pscustomobject]@{ State = $state; Items = $items.ToArray(); Unread = $unread.ToArray() }
    }
}

# MMC snap-ins: { State; Items = { Clsid; View; Path; Name }; Unread }. Path is set for a managed
# snap-in ('FX:{guid}'), which names its assembly here and not under CLSID. Empty when the manifest
# of mmc.exe does not ask for an administrator's token: then mmc.exe is no privileged host.
function Get-TcpkMmcSnapIns {
    [CmdletBinding()]
    param()
    Get-TcpkComHostCached -Key 'list|mmc' -Read {
        $items = New-Object 'System.Collections.Generic.List[object]'
        $unread = New-Object 'System.Collections.Generic.List[string]'
        $mmc = Get-TcpkWindowsHostExe -Name 'mmc.exe'
        $lvl = ''
        if ($mmc) { $lvl = Get-TcpkPeExecutionLevel -Path $mmc }
        if (-not $lvl) { return [pscustomobject]@{ State = 'failed'; Items = @(); Unread = @('MMC snap-ins (the manifest of mmc.exe was not read)') } }
        if (@('highestAvailable', 'requireAdministrator') -notcontains $lvl) { return [pscustomobject]@{ State = 'evaluated'; Items = @(); Unread = @() } }
        $base = 'HKLM\SOFTWARE\Microsoft\MMC\SnapIns'
        foreach ($v in @(Get-TcpkComViews)) {
            $r = Read-TcpkRegKeyRaw -Key $base -View $v -IncludeSubKeyNames
            if (-not $r.Ok) { $unread.Add("$(Format-TcpkRegKeyView $base $v) ($($r.Error))"); continue }
            foreach ($n in @($r.SubKeyNames)) {
                $it = [pscustomobject]@{ Clsid = "$n"; View = $v; Path = ''; Name = "$n" }
                if ("$n" -like 'FX:*') {
                    $k = Read-TcpkRegKeyRaw -Key "$base\$n" -View $v -ValueName @('ApplicationBase', 'ModuleName')
                    if (-not $k.Ok) { $unread.Add("$(Format-TcpkRegKeyView "$base\$n" $v) ($($k.Error))"); continue }
                    $mod = Get-TcpkServiceDllRegValue -Read $k -Name 'ModuleName'
                    $dir = Get-TcpkServiceDllRegValue -Read $k -Name 'ApplicationBase'
                    if (-not $mod -or -not "$($mod.Value)".Trim()) { continue }
                    $it.Path = "$($mod.Value)".Trim()
                    if ($it.Path.IndexOf('\') -lt 0 -and $dir) { $it.Path = "$($dir.Value)".Trim().TrimEnd('\') + '\' + $it.Path }
                }
                $items.Add($it)
            }
        }
        $state = 'evaluated'
        if ($unread.Count) { $state = 'partial' }
        [pscustomobject]@{ State = $state; Items = $items.ToArray(); Unread = $unread.ToArray() }
    }
}

# Who runs an out-of-process server of a class, as { Account; Class; Unsure }. $null for the user who
# activates it, the interactive user, the scanning user, and a service.
#   -Class     Read-TcpkComClass record
#   -Identity  Get-TcpkComAppIdentity of its AppID
#   -Unread    list that takes the name of a key that was not read
function Get-TcpkComHostIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Class, [Parameter(Mandatory)]$Identity, [Parameter(Mandatory)][AllowEmptyCollection()]$Unread)
    if ($Identity.Kind -eq 'runas') {
        if ($Identity.Class -eq 'none-found') { return $null }
        $why = ''
        if ($Identity.Class -eq 'system') { $why = 'com-does-not-start-runas-system' }
        return [pscustomobject]@{ Account = "$($Identity.Account)"; Class = "$($Identity.Class)"; Unsure = $why }
    }
    if ($Identity.Kind -ne 'launching-user' -or -not $Class.Elevated) { return $null }
    $name = Get-TcpkRegValueRaw -Key $Class.Key -Name 'LocalizedString' -View $Class.View
    if (-not $name.Ok) { $Unread.Add("$(Format-TcpkRegKeyView $Class.Key $Class.View) ($($name.Error))"); return $null }
    if (-not "$($name.Value)".Trim()) { return $null }
    return [pscustomobject]@{ Account = 'elevation moniker'; Class = 'elevated'; Unsure = '' }
}

# The files of the target that COM, WMI, COM+ or MMC runs as somebody else than the standard user.
# Returns [pscustomobject]@{ State; Hosts; Unread }.
#   State  evaluated | partial | failed | not-evaluated (off Windows, or an audited directory that
#          holds the whole machine)
#   Hosts  { Path; Status; Kind = 'com'|'wmi'|'com+'|'mmc'; Name; Account; Class; HostImage; Clsid;
#          Detail; Unsure }. Status is that of Resolve-TcpkLoadPointDll. HostImage is '' when the
#          file is a program that COM starts. Unsure names what is not established about the
#          registration, '' when every fact was read and is documented.
#   Unread what was not read, for a record that says so
# WMI, COM+ and MMC are asked only when the target registers an in-process class at all, MMC also
# for managed snap-ins, which need no class.
function Get-TcpkTargetComHosts {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Root)
    $none = [pscustomobject]@{ State = 'not-evaluated'; Hosts = @(); Unread = @() }
    if (-not $Root -or -not (Test-TcpkDllResolveOnWindows)) { return $none }
    $rootKey = ConvertTo-TcpkLoaderKey $Root
    Get-TcpkComHostCached -Key "root|$rootKey" -Read { Read-TcpkTargetComHosts -Root $Root }
}

function Read-TcpkTargetComHosts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $hosts = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $add = {
        param($Target, [string]$Kind, [string]$Name, $Who, [string]$HostImage, [string]$Clsid, [string]$Detail, [string]$Unsure)
        $hosts.Add([pscustomobject]@{
            Path = "$($Target.Path)"; Status = "$($Target.Status)"; Kind = $Kind; Name = $Name; Account = $Who.Account; Class = $Who.Class
            HostImage = $HostImage; Clsid = $Clsid; Detail = $Detail; Unsure = $Unsure
        })
    }
    $t = Get-TcpkComTargetClasses -Root $Root
    foreach ($u in @($t.Unread)) { $unread.Add($u) }
    if (-not @($t.SearchTerms).Count) { return [pscustomobject]@{ State = 'not-evaluated'; Hosts = @(); Unread = $unread.ToArray() } }

    $ids = @{}
    $inproc = New-Object 'System.Collections.Generic.List[object]'
    foreach ($c in @($t.Classes)) {
        $srv = @($c.Servers | Where-Object { $_.InTree -and $_.SubKey -ne 'InprocHandler32' })
        if (-not $srv.Count) { continue }
        $program = (@($c.Servers | Where-Object { $_.SubKey -eq 'LocalServer32' }).Count -gt 0)
        $ik = "$($c.AppId)|$($c.View)"
        if (-not $ids.ContainsKey($ik)) {
            $ids[$ik] = Get-TcpkComAppIdentity -AppId $c.AppId -View $c.View
            foreach ($u in @($ids[$ik].Unread)) { $unread.Add($u) }
        }
        $id = $ids[$ik]
        $who = Get-TcpkComHostIdentity -Class $c -Identity $id -Unread $unread
        foreach ($s in $srv) {
            # A .NET CodeBase, or text with a %VAR% that is not REG_EXPAND_SZ.
            $open = ''
            if (-not $s.Verified) { $open = 'server-file-not-verified' }
            # Documented: COM sends a request for a class with a TreatAs key to the class named there.
            if ($c.TreatAs -and $c.TreatAs -ine $c.Clsid) { $open = "$(@('class-redirected-by-treatas', $open | Where-Object { $_ }) -join ',')" }
            if ($s.SubKey -eq 'LocalServer32') {
                if ($who) { & $add $s.Target 'com' $c.Clsid $who '' $c.Clsid '' "$(@($who.Unsure, $open | Where-Object { $_ }) -join ',')" }
                continue
            }
            $inproc.Add([pscustomobject]@{ Class = $c; Server = $s; Program = $program; Open = $open })
            if (-not $who -or $program -or -not $id.HasSurrogate) { continue }
            $why = "$(@($who.Unsure, $open | Where-Object { $_ }) -join ',')"
            $hostExe = Get-TcpkWindowsHostExe -Name 'dllhost.exe' -Bitness $c.Bitness
            if ($id.Surrogate) {
                # A surrogate of the vendor's own is a program COM starts under the same account.
                $own = Resolve-TcpkLoadPointDll -Value $id.Surrogate -Kind 'String' -Identity 'none-found' -DefaultExtension ''
                # The loader model reads the import tables of a host, and nothing on a share is opened.
                if ($own.Status -ne 'resolved' -or (Get-TcpkServiceDllRemoteLink -Path $own.Path)) {
                    $unread.Add("DLL surrogate '$($id.Surrogate)' of $($c.Clsid) (not a local file)")
                    continue
                }
                $hostExe = "$($own.Path)"
                & $add $own 'com' $c.Clsid $who '' $c.Clsid 'surrogate' $who.Unsure
            }
            & $add $s.Target 'com' $c.Clsid $who $hostExe $c.Clsid 'surrogate' $why
        }
    }

    $states = New-Object 'System.Collections.Generic.List[string]'
    if ($inproc.Count) {
        $wmi = Get-TcpkWmiProviders
        $plus = Get-TcpkComPlusComponents
        foreach ($l in @($wmi, $plus)) { $states.Add($l.State); foreach ($u in @($l.Unread)) { $unread.Add($u) } }
        foreach ($i in $inproc) {
            $c = $i.Class
            foreach ($p in @($wmi.Items | Where-Object { $_.Clsid -ieq $c.Clsid })) {
                $who = Get-TcpkWmiHostAccount -HostingModel $p.HostingModel -HasProgram:$i.Program
                if (-not $who) { Write-Verbose "WMI provider $($p.Name): hosting model '$($p.HostingModel)' names no shared host"; continue }
                & $add $i.Server.Target 'wmi' "$($p.Namespace):$($p.Name)" $who (Get-TcpkWindowsHostExe -Name 'wbem\WmiPrvSE.exe' -Bitness $c.Bitness) $c.Clsid "hosting-model=$($who.Model)" $i.Open
            }
            foreach ($p in @($plus.Items | Where-Object { $_.Clsid -ieq $c.Clsid -and (-not $_.View -or $_.View -eq $c.Bitness) })) {
                & $add $i.Server.Target 'com+' $p.Name $p (Get-TcpkWindowsHostExe -Name 'dllhost.exe' -Bitness $c.Bitness) $c.Clsid 'server-application' $i.Open
            }
        }
    }
    $mmc = Get-TcpkMmcSnapIns
    $admin = [pscustomobject]@{ Account = 'administrator who opens the console'; Class = 'elevated' }
    $inTree = $false
    foreach ($m in @($mmc.Items)) {
        $bit = '64'
        if ($m.View -ne '64') { $bit = '32' }
        $exe = Get-TcpkWindowsHostExe -Name 'mmc.exe' -Bitness $bit
        if ($m.Path) {
            $own = Resolve-TcpkLoadPointDll -Value $m.Path -Kind 'String' -Identity 'none-found' -Bitness $bit
            $long = ConvertTo-TcpkTreePath -Path $own.Path -Names $t.RootNames
            if (-not $long) { continue }
            $own.Path = $long
            & $add $own 'mmc' $m.Name $admin $exe $m.Clsid 'managed-snap-in' 'console-not-seen,server-file-not-verified'
            $inTree = $true
            continue
        }
        foreach ($i in @($inproc | Where-Object { $_.Class.Clsid -ieq $m.Clsid -and $_.Class.View -eq $m.View })) {
            & $add $i.Server.Target 'mmc' $m.Name $admin $exe $m.Clsid 'snap-in' (@('console-not-seen', $i.Open | Where-Object { $_ }) -join ',')
        }
    }
    # A target without an in-process class or managed snap-in has nothing for mmc.exe to load.
    if ($inproc.Count -or $inTree) { $states.Add($mmc.State); foreach ($u in @($mmc.Unread)) { $unread.Add($u) } }

    $state = 'evaluated'
    if ($unread.Count -or @($states | Where-Object { $_ -ne 'evaluated' }).Count) { $state = 'partial' }
    [pscustomobject]@{ State = $state; Hosts = $hosts.ToArray(); Unread = @($unread | Select-Object -Unique) }
}
