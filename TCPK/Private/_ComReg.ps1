#requires -Version 5.1
# COM class registrations and COM activations, as plain records. No findings are created here.
# Shared by Test-TcpkComHijack, Test-TcpkComOrphanedClsid and Test-TcpkComObjects.
#
#   Get-TcpkComClassIndex        names of the registered classes, per hive and registry view
#   Get-TcpkComRootTerms         what to search CLSID values for to find servers under a root
#   Find-TcpkComClassIds         classes whose server values contain a text (reg.exe, one pass)
#   Get-TcpkComClass             one class: its servers, resolved as the loading process does
#   Get-TcpkComLaunchIdentity    who runs a LocalServer32 server (AppID RunAs / LocalService)
#   Get-TcpkComActivations       classes the target's IL activates or declares
#   Get-TcpkComNativeReferences  native images that import the activation API and hold a CLSID
#   Get-TcpkComManifestClasses   classes the target supplies without the registry
#
# Machine registrations are read from HKLM\SOFTWARE\Classes, never HKCR: HKCR merges the scanning
# user's own registrations over them. A 32-bit process reads the 32-bit view, so both are read.
#
# LOADER FACTS (documented by Microsoft unless marked)
#   InprocServer32   the DLL is loaded into the activating process, and the name is used as
#                    LoadLibrary uses it (CoLoadLibrary): a full path is that file, a bare name is
#                    searched for.
#   InprocHandler32  the same for an in-process handler.
#   LocalServer32    a command line COM starts. It runs as the activating user unless the AppID
#                    has RunAs. ServerExecutable, when set, is the program that is started
#                    (documentation knowledge, not checked on a host).
#   LocalService     with this AppID value COM starts the named service and not LocalServer32.
#   mscoree.dll      the server of a managed class. The assembly is found by its name (global
#                    assembly cache, application directory) and then by CodeBase.
#   HKCU             wins over HKLM for a process at medium integrity or below. Above medium the
#                    COM runtime ignores per-user registrations.
#   manifests        a class declared in the activation context is used before the registry.

$script:TcpkComServerKeys = @('InprocServer32', 'InprocHandler32', 'LocalServer32')
$script:TcpkComActivationApis = @('CoCreateInstance', 'CoCreateInstanceEx', 'CoCreateInstanceFromApp', 'CoGetClassObject')

# '{UPPER-CASE-GUID}', the form the registry uses, '' when the text is not a GUID.
function ConvertTo-TcpkClsid {
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $t = "$Text".Trim()
    if ($t.Length -ne 36 -and $t.Length -ne 38) { return '' }
    $g = [guid]::Empty
    if (-not [guid]::TryParse($t, [ref]$g) -or $g -eq [guid]::Empty) { return '' }
    return $g.ToString('B').ToUpperInvariant()
}

# Names under HKLM and HKCU SOFTWARE\Classes\CLSID, per view. One read per hive and view, so a
# caller with thousands of candidate GUIDs opens no key for the ones that are not registered.
# Returns [pscustomobject]@{ Views; HKLM; HKCU; Unread }: HKLM and HKCU map a view ('64', '32') to
# a HashSet[string], $null when it was not read (then Unread names it).
function Get-TcpkComClassIndex {
    [CmdletBinding()]
    param()
    $views = @('64', '32')
    if (-not (Test-TcpkDllResolveOs64)) { $views = @('32') }
    $res = [pscustomobject]@{ Views = $views; HKLM = @{}; HKCU = @{}; Unread = @() }
    foreach ($hive in 'HKLM', 'HKCU') {
        foreach ($v in $views) {
            $key = "$hive\SOFTWARE\Classes\CLSID"
            $r = Read-TcpkRegKeyRaw -Key $key -View $v -ValueName @('') -IncludeSubKeyNames
            $res.$hive[$v] = $null
            if (-not $r.Ok) { $res.Unread = @($res.Unread) + @("$key, $v-bit view ($($r.Error))"); continue }
            $res.$hive[$v] = [System.Collections.Generic.HashSet[string]]::new([string[]]@($r.SubKeyNames), [System.StringComparer]::OrdinalIgnoreCase)
        }
    }
    return $res
}

# Every class of one hive, whatever the view.
function Get-TcpkComIndexSet {
    param([Parameter(Mandatory)]$Index, [ValidateSet('HKLM', 'HKCU')][string]$Hive = 'HKLM')
    $all = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($v in $Index.Views) { if ($null -ne $Index.$Hive[$v]) { $all.UnionWith($Index.$Hive[$v]) } }
    return , $all
}

# 8.3 form of a directory, '' when there is none. A function of its own so tests can supply one.
function Get-TcpkShortPath {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-TcpkIsWindows) -or (Get-TcpkPathLocality -Path $Path).Class -ne 'local') { return '' }
    $fso = $null
    try {
        $fso = New-Object -ComObject Scripting.FileSystemObject
        return "$($fso.GetFolder($Path).ShortPath)".TrimEnd('\')
    } catch {
        Write-Verbose "Get-TcpkShortPath: $Path : $($_.Exception.Message)"
        return ''
    } finally {
        if ($fso) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($fso) }
    }
}

# Search terms for the servers under a root. A value can write the same directory as
# 'C:\Program Files\Acme Suite', '%ProgramFiles%\Acme Suite', 'C:\PROGRA~1\ACMESU~1' or
# 'file:///C:/Program%20Files/Acme%20Suite', so the last directory is searched for and not the
# whole path, and of its name the longest part without a space. The value itself is judged later.
# Returns [pscustomobject]@{ Terms; Needles; ShortRoot }. Needles are the directory names between
# separators, to drop the other hits of a short term; none when reg.exe would print the name in a
# code page that does not hold it. No Terms for a root that holds the whole machine.
function Get-TcpkComRootTerms {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Root)
    $res = [pscustomobject]@{ Terms = @(); Needles = @(); ShortRoot = '' }
    $r = "$Root".TrimEnd('\', '/')
    $leaf = Get-TcpkWinPathLeaf $r
    if (-not $leaf -or (Test-TcpkLoadPointRootTooBroad -Root $r)) { return $res }
    $names = @($leaf)
    $short = Get-TcpkShortPath -Path $r
    if ($short -and $short -ine $r) {
        $res.ShortRoot = $short
        if ((Get-TcpkWinPathLeaf $short) -ine $leaf) { $names += (Get-TcpkWinPathLeaf $short) }
    }
    $res.Terms = @(foreach ($n in $names) {
        $part = @($n -split '[^\w.~-]+' | Sort-Object -Property Length -Descending)[0]
        if ("$part".Length -ge 3) { $part } else { $n }
    })
    if (-not @($names | Where-Object { $_ -match '[^\x20-\x7e]' }).Count) { $res.Needles = @($names | ForEach-Object { "\$_\" }) }
    return $res
}

# A server path written with the 8.3 form of the root, with the root as given instead.
function ConvertFrom-TcpkComShortRoot {
    param([AllowEmptyString()][AllowNull()][string]$Path, [AllowEmptyString()][AllowNull()][string]$ShortRoot, [AllowEmptyString()][AllowNull()][string]$Root)
    if (-not $ShortRoot -or -not "$Path".StartsWith("$ShortRoot\", [System.StringComparison]::OrdinalIgnoreCase)) { return "$Path" }
    return $Root.TrimEnd('\', '/') + $Path.Substring($ShortRoot.Length)
}

# reg.exe query <Key> /s /f <Text> /d in one view. Walking CLSID with the registry classes opens
# tens of thousands of keys; reg.exe does it in seconds. Returns [pscustomobject]@{ Ok; Lines;
# Error }. Exit code 1 means 'nothing found' as well as 'failed', but a search that ran always
# prints its closing count line, so no output at all is a failure.
function Invoke-TcpkRegQuery {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Text, [ValidateSet('64', '32')][string]$View = '64')
    $res = [pscustomobject]@{ Ok = $false; Lines = @(); Error = '' }
    if (-not (Test-TcpkIsWindows)) { $res.Error = 'not-windows'; return $res }
    $exe = "$(Get-TcpkLoadPointSystemRoot)\System32\reg.exe"
    try { $res.Lines = @(& $exe query $Key /s /f $Text /d "/reg:$View" 2>$null) } catch { $res.Error = "$($_.Exception.Message)"; return $res }
    $res.Ok = ($res.Lines.Count -gt 0)
    if (-not $res.Ok) { $res.Error = "reg.exe gave no output, exit code $LASTEXITCODE" }
    return $res
}

# Classes with a server value that contains one of -Terms (and, when given, one of -Needles).
# Only the key names are taken from the output: the value name '(Default)' is translated on
# non-English Windows and the data is printed in the console code page, so the values are read
# again by Get-TcpkComClass. Returns [pscustomobject]@{ Ids = string[]; Unread = string[] }.
function Find-TcpkComClassIds {
    [CmdletBinding()]
    param(
        [ValidateSet('HKLM', 'HKCU')][string]$Hive = 'HKLM',
        [AllowEmptyCollection()][string[]]$Views = @('64', '32'),
        [AllowEmptyCollection()][string[]]$Terms = @(),
        [AllowEmptyCollection()][string[]]$Needles = @()
    )
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $ci = [System.StringComparison]::OrdinalIgnoreCase
    $rx = [regex]'(?i)\\CLSID\\(\{[0-9a-f-]{36}\})\\(?:InprocServer32|InprocHandler32|LocalServer32)(?:\\|$)'
    foreach ($v in $Views) {
        foreach ($t in @($Terms | Select-Object -Unique)) {
            $q = Invoke-TcpkRegQuery -Key "$Hive\SOFTWARE\Classes\CLSID" -Text $t -View $v
            if (-not $q.Ok) { $unread.Add("search of $Hive\SOFTWARE\Classes\CLSID for '$t', $v-bit view ($($q.Error))"); continue }
            $cur = ''
            foreach ($line in $q.Lines) {
                $l = "$line"
                if ($l.StartsWith('HKEY_')) {
                    $m = $rx.Match($l.TrimEnd())
                    $cur = ''
                    if ($m.Success) { $cur = ConvertTo-TcpkClsid $m.Groups[1].Value }
                    continue
                }
                if (-not $cur -or -not $l.Trim() -or $ids.Contains($cur)) { continue }
                if ($Needles.Count) {
                    $d = $l.Replace('/', '\').Replace('%20', ' ')
                    if (-not @($Needles | Where-Object { $d.IndexOf($_, $ci) -ge 0 }).Count) { continue }
                }
                [void]$ids.Add($cur)
            }
        }
    }
    [pscustomobject]@{ Ids = @($ids); Unread = $unread.ToArray() }
}

# String value of a registry read by name, as { Value; Kind }, $null when it is absent or empty.
function Get-TcpkComText {
    param([Parameter(Mandatory)]$Read, [AllowEmptyString()][string]$Name = '')
    foreach ($v in @($Read.Values)) {
        if ("$($v.Name)" -ieq $Name -and $v.Value -is [string] -and "$($v.Value)".Trim()) {
            return [pscustomobject]@{ Value = "$($v.Value)"; Kind = "$($v.Kind)" }
        }
    }
    return $null
}

# The files one server key names for a loader of one bitness, as { Source; Key; Raw; Kind; Managed;
# StrongNamed; Target }, Target from Resolve-TcpkLoadPointDll / Resolve-TcpkLoadPointCommand.
# Per-user variables stay unresolved: the key is machine-wide and every user has another value.
# regasm writes CodeBase into the server key and into one subkey per assembly version.
function Get-TcpkComServerTargets {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)]$Read,
        [ValidateSet('64', '32')][string]$Bitness = '64',
        [AllowNull()]$Unread
    )
    $mk = {
        param([string]$Source, [string]$From, $Text, $Target, [bool]$Managed, [bool]$Strong)
        [pscustomobject]@{ Source = $Source; Key = $From; Raw = $Text.Value; Kind = $Text.Kind; Managed = $Managed; StrongNamed = $Strong; Target = $Target }
    }
    $def = Get-TcpkComText -Read $Read
    if ((Get-TcpkWinPathLeaf $Key) -ieq 'LocalServer32') {
        $exe = Get-TcpkComText -Read $Read -Name 'ServerExecutable'
        # The service that starts the program is a native-bitness process, whatever view the key is in.
        if ($exe) { & $mk 'ServerExecutable' $Key $exe (Resolve-TcpkLoadPointDll -Value $exe.Value -Kind $exe.Kind -Identity 'none-found' -DefaultExtension '') $false $false }
        elseif ($def) { & $mk 'default' $Key $def (Resolve-TcpkLoadPointCommand -Command $def.Value -Kind $def.Kind) $false $false }
        return
    }
    if (-not $def) { return }
    if ((Get-TcpkWinPathLeaf $def.Value.Trim().Trim('"')) -notmatch '^(?i)mscoree(\.dll)?$') {
        & $mk 'default' $Key $def (Resolve-TcpkLoadPointDll -Value $def.Value -Kind $def.Kind -Identity 'none-found' -Bitness $Bitness) $false $false
        return
    }
    $reads = @([pscustomobject]@{ Key = $Key; Read = $Read })
    foreach ($n in @($Read.SubKeyNames | Where-Object { $_ })) {
        $s = Read-TcpkRegKeyRaw -Key "$Key\$n" -View $Bitness
        if ($s.Ok) { $reads += [pscustomobject]@{ Key = "$Key\$n"; Read = $s } }
        elseif ($null -ne $Unread) { $Unread.Add("$Key\$n, $Bitness-bit view ($($s.Error))") }
    }
    $any = $false
    foreach ($x in $reads) {
        $cb = Get-TcpkComText -Read $x.Read -Name 'CodeBase'
        if (-not $cb) { continue }
        $any = $true
        $path = $cb.Value.Trim()
        if ($path.StartsWith('file:', [System.StringComparison]::OrdinalIgnoreCase)) { $path = [uri]::UnescapeDataString($path) }
        $asm = Get-TcpkComText -Read $x.Read -Name 'Assembly'
        $strong = ($asm -and $asm.Value -match '(?i)PublicKeyToken\s*=\s*[0-9a-f]{16}')
        & $mk 'CodeBase' $x.Key $cb (Resolve-TcpkLoadPointDll -Value $path -Kind $cb.Kind -Identity 'none-found' -Bitness $Bitness) $true ([bool]$strong)
    }
    if (-not $any) {
        $t = Resolve-TcpkLoadPointDll -Value ''
        $t.Detail = 'managed-no-codebase'
        & $mk 'default' $Key $def $t $true $false
    }
}

# One class registration, both views, values read unexpanded.
# Returns [pscustomobject]@{ Clsid; Key; Views; SubKeys; AppIds; Servers; Unread }.
#   Views    views the class key exists in
#   SubKeys  view -> HashSet of subkey names
#   AppIds   view -> AppID
#   Servers  Get-TcpkComServerTargets records plus SubKey, Views (string[]) and AppId. The same
#            server in both views is one record.
#   Unread   keys that could not be read, as text
function Get-TcpkComClass {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Clsid, [ValidateSet('HKLM', 'HKCU')][string]$Hive = 'HKLM')
    $base = "$Hive\SOFTWARE\Classes\CLSID\$Clsid"
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $subs = @{}
    $appIds = @{}
    foreach ($c in @(Get-TcpkRegKeyBothViews -Key $base -ValueName @('AppID') -IncludeSubKeyNames)) {
        if (-not $c.Ok) { $unread.Add("$base, view $($c.View) ($($c.Error))"); continue }
        if (-not $c.Exists) { continue }
        $a = Get-TcpkComText -Read $c -Name 'AppID'
        foreach ($b in $c.Bitnesses) {
            $subs[$b] = [System.Collections.Generic.HashSet[string]]::new([string[]]@($c.SubKeyNames), [System.StringComparer]::OrdinalIgnoreCase)
            if ($a) { $appIds[$b] = ConvertTo-TcpkClsid $a.Value }
        }
    }
    $rows = [ordered]@{}
    foreach ($sub in $script:TcpkComServerKeys) {
        if (-not @($subs.Values | Where-Object { $_.Contains($sub) }).Count) { continue }
        foreach ($r in @(Get-TcpkRegKeyBothViews -Key "$base\$sub" -IncludeSubKeyNames)) {
            if (-not $r.Ok) { $unread.Add("$base\$sub, view $($r.View) ($($r.Error))"); continue }
            if (-not $r.Exists) { continue }
            foreach ($b in $r.Bitnesses) {
                foreach ($t in @(Get-TcpkComServerTargets -Key "$base\$sub" -Read $r -Bitness $b -Unread $unread)) {
                    $what = "$($t.Target.Path)"
                    if (-not $what) { $what = $t.Raw }
                    $id = "$($t.Key)|$($t.Source)|$($t.Target.Status)|$($appIds[$b])|$what".ToLowerInvariant()
                    if ($rows.Contains($id)) {
                        if ($rows[$id].Views -notcontains $b) { $rows[$id].Views = @($rows[$id].Views) + @($b) }
                        continue
                    }
                    $t | Add-Member -NotePropertyMembers @{ SubKey = $sub; Views = @($b); AppId = "$($appIds[$b])" }
                    $rows[$id] = $t
                }
            }
        }
    }
    [pscustomobject]@{
        Clsid = $Clsid; Key = $base; Views = @('64', '32' | Where-Object { $subs.ContainsKey($_) }); SubKeys = $subs; AppIds = $appIds
        Servers = @($rows.Values); Unread = @($unread | Select-Object -Unique)
    }
}

# Who a LocalServer32 server runs as. Returns [pscustomobject]@{ Kind; Account; Class; Token; Unread }.
#   Kind   activating-user   no AppID, or one without RunAs
#          interactive-user  RunAs 'Interactive User': whoever is logged on at the console
#          account           RunAs names one account. Class is system or service-account: any
#                            named account is another principal than the user who plants the file.
#          service           LocalService: COM starts that service, not LocalServer32
#          unread            the AppID key could not be read
#   Class  loader class as in Get-TcpkImporterLoaderContext; none-found for the first two
#   Token  Evidence form of the loader
function Get-TcpkComLaunchIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Clsid, [AllowEmptyString()][AllowNull()][string]$AppId)
    $res = [pscustomobject]@{ Kind = 'activating-user'; Account = ''; Class = 'none-found'; Token = 'com-activation:activating user'; Unread = '' }
    if (-not $AppId) { return $res }
    $key = "HKLM\SOFTWARE\Classes\AppID\$AppId"
    $svc = $null
    $runAs = $null
    foreach ($r in @(Get-TcpkRegKeyBothViews -Key $key -ValueName @('RunAs', 'LocalService'))) {
        if (-not $r.Ok) { $res.Unread = "$key, view $($r.View) ($($r.Error))"; continue }
        if (-not $svc) { $svc = Get-TcpkComText -Read $r -Name 'LocalService' }
        if (-not $runAs) { $runAs = Get-TcpkComText -Read $r -Name 'RunAs' }
    }
    if ($svc) {
        $res.Kind = 'service'; $res.Account = $svc.Value; $res.Token = (New-TcpkLoaderContext -Kind 'service' -Name $svc.Value -Class 'none-found').Tag
    } elseif ($runAs -and $runAs.Value.Trim() -ieq 'Interactive User') {
        $res.Kind = 'interactive-user'; $res.Account = 'Interactive User'; $res.Token = 'com-activation:Interactive User'
    } elseif ($runAs) {
        $ac = Get-TcpkLoaderAccountClass -Name $runAs.Value
        $res.Kind = 'account'; $res.Account = $ac.Account; $res.Class = $ac.Class
        if ($ac.Class -eq 'user') { $res.Class = 'service-account' }
        if ($ac.Class -eq 'group') { $res.Class = 'none-found' }
        $res.Token = (New-TcpkLoaderContext -Kind 'com' -Name $Clsid -Account $ac.Account -Class $res.Class).Tag
    } elseif ($res.Unread) {
        $res.Kind = 'unread'; $res.Token = 'not-read'
    }
    return $res
}

# Bitness of the process a managed image runs in: '64', '32', or '' for a library, which runs in
# whatever loads it. An AnyCPU program follows Windows unless it prefers 32 bit.
function Get-TcpkComImageBitness {
    param([Parameter(Mandatory)]$Module)
    if ("$($Module.Architecture)" -notin 'I386', '') { return '64' }
    if (([int]$Module.Attributes -band 0x2) -ne 0 -or ([int]$Module.Attributes -band 0x1) -eq 0) { return '32' }
    if ("$($Module.Kind)" -notin 'Console', 'Windows') { return '' }
    if (Test-TcpkDllResolveOs64) { return '64' }
    return '32'
}

# The program that runs a managed image: for App.dll of a .NET application that is App.exe beside
# it (App.runtimeconfig.json marks the entry assembly), otherwise the image itself.
function Get-TcpkComProcessImage {
    param([Parameter(Mandatory)][string]$Path)
    if ([System.IO.Path]::GetExtension($Path) -ine '.dll') { return $Path }
    $exe = [System.IO.Path]::ChangeExtension($Path, '.exe')
    if ([System.IO.File]::Exists([System.IO.Path]::ChangeExtension($Path, '.runtimeconfig.json')) -and [System.IO.File]::Exists($exe)) { return $exe }
    return $Path
}

# Calls in one method body that name a COM class: GetTypeFromCLSID(new Guid("...")) and 'new' of an
# imported class. Writes { Clsid or TypeName; Site }. The Guid is built just before the call, so the
# literal is looked for a few instructions back.
function Get-TcpkComMethodSites {
    param([Parameter(Mandatory)]$Method)
    $ins = $null
    try { $ins = $Method.Body.Instructions } catch { Write-Verbose "IL of $($Method.FullName) not read: $($_.Exception.Message)"; return }
    for ($i = 0; $i -lt $ins.Count; $i++) {
        $op = $ins[$i].OpCode.Name
        if ($op -ne 'call' -and $op -ne 'newobj') { continue }
        $ref = $ins[$i].Operand
        $site = "$($Method.DeclaringType.Name)::$($Method.Name)"
        if ($op -eq 'newobj') { [pscustomobject]@{ Clsid = ''; TypeName = "$($ref.DeclaringType.FullName)"; Site = "new $($ref.DeclaringType.Name) in $site" }; continue }
        if ($ref.Name -ne 'GetTypeFromCLSID' -or "$($ref.DeclaringType.FullName)" -notin 'System.Type', 'System.Runtime.InteropServices.Marshal') { continue }
        # The overloads with a String name the computer that is asked for the class. Only a null there
        # means this one, so a registration here says nothing about the others.
        if (@($ref.Parameters | Where-Object { "$($_.ParameterType.FullName)" -eq 'System.String' }).Count) {
            $arg = $i - $ref.Parameters.Count + 1
            if ($arg -lt 0 -or $ins[$arg].OpCode.Name -ne 'ldnull') { Write-Verbose "GetTypeFromCLSID with a computer name in ${site}: not an activation on this machine"; continue }
        }
        for ($j = $i - 1; $j -ge 0 -and $j -ge ($i - 6); $j--) {
            if ($ins[$j].OpCode.Name -ne 'ldstr') { continue }
            $id = ConvertTo-TcpkClsid "$($ins[$j].Operand)"
            if ($id) { [pscustomobject]@{ Clsid = $id; TypeName = ''; Site = "GetTypeFromCLSID in $site" }; break }
        }
    }
}

# COM classes the target's own managed code uses: CLSID -> array of { Image; Process; Name; Basis;
# Site; Bitness }, in the order found. Basis:
#   activated  GetTypeFromCLSID with this literal, or 'new' of the imported class
#   declared   a [ComImport] class type that no scanned code constructs. An interop assembly
#              declares every class of a type library, so this is not an activation.
# Interfaces carry an IID and are left out. Method bodies are read only in a module whose metadata
# names GetTypeFromCLSID or that declares an imported class itself; a 'new' in another module shows
# as a member reference to the constructor, with no body to read.
function Get-TcpkComActivations {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $out = [ordered]@{}
    $types = @{}                       # full name of an imported class -> { Clsid; By }
    $mods = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $asm = Get-TcpkCecilAssembly -DllPath $pe.FullName
        if (-not $asm) { continue }
        $m = [pscustomobject]@{ Pe = $pe; Module = $asm.MainModule; Types = @(); Walk = $false; Ctors = @() }
        try {
            $m.Types = @($asm.MainModule.GetTypes())
            $refs = @($asm.MainModule.GetMemberReferences())
            $m.Walk = [bool]@($refs | Where-Object { $_.Name -eq 'GetTypeFromCLSID' }).Count
            $m.Ctors = @($refs | Where-Object { $_.Name -eq '.ctor' } | ForEach-Object { "$($_.DeclaringType.FullName)" } | Select-Object -Unique)
            foreach ($t in $m.Types) {
                if (-not $t.IsImport -or $t.IsInterface) { continue }
                foreach ($ca in $t.CustomAttributes) {
                    if ("$($ca.AttributeType.FullName)" -ne 'System.Runtime.InteropServices.GuidAttribute' -or $ca.ConstructorArguments.Count -lt 1) { continue }
                    $id = ConvertTo-TcpkClsid "$($ca.ConstructorArguments[0].Value)"
                    if (-not $id) { continue }
                    $m.Walk = $true
                    if (-not $types.ContainsKey($t.FullName)) { $types[$t.FullName] = [pscustomobject]@{ Clsid = $id; Name = $t.Name; By = $m } }
                }
            }
        } catch { Write-Verbose "COM types of $($pe.FullName) not read in full: $($_.Exception.Message)" }
        $mods.Add($m)
    }
    $add = {
        param([string]$Clsid, $Mod, [string]$Basis, [string]$Site)
        if (-not $out.Contains($Clsid)) { $out[$Clsid] = New-Object 'System.Collections.Generic.List[object]' }
        foreach ($x in $out[$Clsid]) { if ($x.Image -eq $Mod.Pe.FullName -and $x.Basis -eq $Basis) { return } }
        $out[$Clsid].Add([pscustomobject]@{
            Image = $Mod.Pe.FullName; Process = (Get-TcpkComProcessImage $Mod.Pe.FullName); Name = $Mod.Pe.Name
            Basis = $Basis; Site = $Site; Bitness = (Get-TcpkComImageBitness $Mod.Module)
        })
    }
    $cut = 0
    foreach ($m in $mods) {
        foreach ($n in $m.Ctors) { if ($types.ContainsKey($n)) { & $add $types[$n].Clsid $m 'activated' "new $($types[$n].Name)" } }
        if (-not $m.Walk) { continue }
        if (Test-TcpkCheckBudgetExpired) { $cut++; continue }
        foreach ($t in $m.Types) {
            foreach ($method in @($t.Methods)) {
                if (-not $method.HasBody) { continue }
                foreach ($s in @(Get-TcpkComMethodSites -Method $method)) {
                    if ($s.Clsid) { & $add $s.Clsid $m 'activated' $s.Site }
                    elseif ($types.ContainsKey($s.TypeName)) { & $add $types[$s.TypeName].Clsid $m 'activated' $s.Site }
                }
            }
        }
    }
    if ($cut) { Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (COM activations: code of $cut module(s) not read)" }
    foreach ($n in @($types.Keys | Sort-Object)) {
        if (-not $out.Contains($types[$n].Clsid)) { & $add $types[$n].Clsid $types[$n].By 'declared' "[ComImport] class $($types[$n].Name)" }
    }
    # Arrays, because @() around a List[object] throws in Windows PowerShell.
    foreach ($k in @($out.Keys)) { $out[$k] = $out[$k].ToArray() }
    return $out
}

# Native images that import a COM activation function and contain one of -Clsids as the 16 bytes a
# compiler stores: CLSID -> array of { Image; Process; Name; Basis 'native-reference'; Site; Bitness }.
# A reference, not a proven call. The function is looked for by name whatever DLL it is imported
# from: ole32.dll, combase.dll and the api-ms-win-core-com-* sets all export it. The caller passes
# classes of the target only: every native program holds the CLSIDs of Windows components it uses.
function Get-TcpkComNativeReferences {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyCollection()][string[]]$Clsids = @())
    $out = @{}
    if (-not $Clsids.Count) { return $out }
    $byHex = @{}
    foreach ($c in $Clsids) { $byHex[[BitConverter]::ToString(([guid]$c).ToByteArray())] = $c }
    # Hundreds of alternatives at every byte take half a minute for 8 MB. The lookahead, one set of
    # bytes per position, drops nearly every offset before an alternative is tried.
    $sets = @(foreach ($i in 0..15) { '[' + (@($byHex.Keys | ForEach-Object { '\x' + $_.Substring(3 * $i, 2) } | Select-Object -Unique) -join '') + ']' }) -join ''
    $rx = "(?=$sets)(?:" + (@($byHex.Keys | ForEach-Object { '\x' + $_.Replace('-', '\x') }) -join '|') + ')'
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $f = Get-TcpkPeFunctionImports -Path $pe.FullName
        if (-not $f) { continue }
        $names = @(@($f.Imported, $f.DelayImported) | Where-Object { $_ } | ForEach-Object { $_.Values } | ForEach-Object { $_ })
        $api = @($script:TcpkComActivationApis | Where-Object { $names -contains $_ })
        if (-not $api.Count) { continue }
        $fs = $null
        try {
            $hits = @((Find-TcpkByteMatches -Path $pe.FullName -Query $rx -Kind 'regex' -RegexTimeoutMs 60000).Matches)
            if (-not $hits.Count) { continue }
            $info = Read-TcpkPe -Path $pe.FullName
            $bits = '32'
            if ($info -and $info.IsPE32Plus) { $bits = '64' }
            $fs = New-Object System.IO.FileStream($pe.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $buf = New-Object byte[] 16
            $seen = @{}
            foreach ($h in $hits) {
                $fs.Position = [int64]$h.Offset
                if ($fs.Read($buf, 0, 16) -ne 16) { continue }
                $c = $byHex[[BitConverter]::ToString($buf)]
                if (-not $c -or $seen[$c]) { continue }
                $seen[$c] = $true
                if (-not $out.ContainsKey($c)) { $out[$c] = New-Object 'System.Collections.Generic.List[object]' }
                $out[$c].Add([pscustomobject]@{
                    Image = $pe.FullName; Process = $pe.FullName; Name = $pe.Name; Basis = 'native-reference'
                    Site = "imports $($api[0]), CLSID at offset 0x$('{0:X}' -f [int64]$h.Offset)"; Bitness = $bits
                })
            }
        } catch {
            Write-Verbose "CLSID search in $($pe.FullName) not completed: $($_.Exception.Message)"
        } finally { if ($fs) { $fs.Dispose() } }
    }
    foreach ($k in @($out.Keys)) { $out[$k] = $out[$k].ToArray() }
    return $out
}

# Classes the target supplies without the registry: comClass and clrClass elements of side-by-side
# manifests (files and resources of the images) and com:Class of a package manifest. Such a class is
# found before the registry is read, so a missing or per-user registration of it changes nothing.
function Get-TcpkComManifestClasses {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $rx = [regex]'(?is)<(?:[\w.-]+:)?(?:comClass|clrClass|Class)\b[^>]*?\s(?:clsid|Id)\s*=\s*["'']([{0-9a-f-][0-9a-f-]{34,36}\}?)["'']'
    $take = { param($Text) foreach ($m in $rx.Matches("$Text")) { $id = ConvertTo-TcpkClsid $m.Groups[1].Value; if ($id) { [void]$set.Add($id) } } }
    foreach ($f in @(Get-TcpkChildItemSafe -Path $Root -File)) {
        if ($f.Extension -ine '.manifest' -and $f.Name -ine 'AppxManifest.xml') { continue }
        try { & $take ([System.IO.File]::ReadAllText($f.FullName)) } catch { Write-Verbose "manifest $($f.FullName) not read: $($_.Exception.Message)" }
    }
    foreach ($pe in Get-TcpkPeFiles -Path $Root) {
        $x = Get-TcpkPeManifestXml -Path $pe.FullName
        if ($x -and $x.Text) { & $take $x.Text }
    }
    return , $set
}

# GUIDs written as text in the target's images and configuration files that are in -Known. A name
# match: it says the file mentions the class, not that the target uses or owns it.
function Get-TcpkComTextClsids {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$Known)
    if (-not $Known.Count) { return }
    $rx = '\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}'
    $files = @(foreach ($pe in Get-TcpkPeFiles -Path $Path) { if (-not (Test-TcpkIsFrameworkFile $pe.Name)) { $pe.FullName } })
    $files += @(Get-TcpkChildItemSafe -Path $Root -File | Where-Object { $_.Extension -in '.config', '.json', '.xml', '.manifest' } | ForEach-Object { $_.FullName })
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $files) {
        foreach ($g in @(Select-TcpkFileMatch -Path $f -Pattern $rx -MaxMatches ([int]::MaxValue))) {
            if ($Known.Contains($g) -and $seen.Add($g)) { ConvertTo-TcpkClsid $g }
        }
    }
}
