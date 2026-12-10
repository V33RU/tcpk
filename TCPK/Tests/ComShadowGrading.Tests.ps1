#requires -Version 5.1
# Test-TcpkComHijack, Test-TcpkComOrphanedClsid, Test-TcpkComObjects and their helpers in _ComReg.ps1
# and _ComHijack.ps1.
#
# Host state comes from one model: registry keys per view, files, ACL entries, loader contexts. It
# feeds the raw registry reader, reg.exe and the ACL reader; everything above them is the real code,
# the decision what a standard user can write included. Nothing reads or writes the real registry.
# The activations in a target are given in most tests. They are read from real assemblies, written
# at run time, in 'Activations in managed code'.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:SavedRoot = $env:SystemRoot
    $script:App = 'C:\Program Files\Acme Suite'
    $script:Exe = "$($script:App)\acme.exe"
    $script:Dll = "$($script:App)\srv.dll"
    $script:Cls = 'HKLM\SOFTWARE\Classes\CLSID'
    $script:AppIds = 'HKLM\SOFTWARE\Classes\AppID'
    $script:A = '{AAAAAAAA-1111-2222-3333-444444444444}'
    $script:B = '{BBBBBBBB-1111-2222-3333-444444444444}'
    $script:Id = '{CCCCCCCC-1111-2222-3333-444444444444}'
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-com-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Work -Force | Out-Null

    function Ace([string]$Sid, [int]$Mask, [string]$Type = 'allow', [switch]$InheritOnly) {
        [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly }
    }
    $script:Users = 'S-1-5-32-545'
    $script:AuthUsers = 'S-1-5-11'
    $script:Read = @(Ace $script:Users 0x1200a9)

    # One activation as Get-TcpkComActivations writes it.
    function Act([string]$Image = $script:Exe, [string]$Basis = 'activated', [string]$Bitness = '64', [string]$Process = '') {
        if (-not $Process) { $Process = $Image }
        [pscustomobject]@{ Image = $Image; Process = $Process; Name = $Image.Substring($Image.LastIndexOf('\') + 1); Basis = $Basis; Site = 'new Widget in Main::Run'; Bitness = $Bitness }
    }
    function Ctx([string]$Class, [string]$Kind = 'service', [string]$Name = 'AcmeSvc', [string]$Account = 'LocalSystem') {
        [pscustomobject]@{ Kind = $Kind; Name = $Name; Account = $Account; Class = $Class; Via = ''; Tag = "${Kind}:${Name}" }
    }
    # A class with one server value: key -> name -> @(kind, value). '64|' or '32|' before a key puts
    # it in one view.
    function Reg-Class([string]$Clsid = $script:A, [string]$Value = $script:Dll, [string]$Sub = 'InprocServer32', [string]$Kind = 'String', [string]$View = '', [string]$AppId = '', [hashtable]$More = @{}) {
        $pre = ''
        if ($View) { $pre = "$View|" }
        $top = [ordered]@{}
        if ($AppId) { $top['AppID'] = @('String', $AppId) }
        $srv = [ordered]@{ '' = @($Kind, $Value) }
        foreach ($n in $More.Keys) { $srv[$n] = $More[$n] }
        return @{ "$pre$($script:Cls)\$Clsid" = $top; "$pre$($script:Cls)\$Clsid\$Sub" = $srv }
    }
    function Join-Reg { $r = @{}; foreach ($h in $args) { foreach ($k in $h.Keys) { $r[$k] = $h[$k] } }; return $r }

    # -Reg      registry (Reg-Class)
    # -Files    files that exist; their directories exist too
    # -Dirs     further directories that exist
    # -Aces     path or key -> ACE records, 'DENY' = the read is refused. Not given: read only.
    # -Acts     CLSID -> activations
    # -Native   CLSID -> references in native images
    # -Text     CLSIDs written as text in a file of the target
    # -Manifest CLSIDs a manifest of the target declares
    # -Loaders  image -> loader contexts
    # -Links    path -> link target
    # -Unread   keys whose read is refused, 'search' for reg.exe, 'services' for the list of services
    # -InSystem DLLs in System32, 'not-read' = it could not be looked at
    # -PathPlant, -Short  writable PATH directories, 8.3 form of -Path
    # -SignedOnly  an image-load policy lets the program load DLLs of Microsoft only
    # -Run      the check
    function Invoke-Com {
        param(
            [hashtable]$Reg = @{}, [string[]]$Files = @(), [string[]]$Dirs = @(), [hashtable]$Aces = @{}, [hashtable]$Acts = @{}, [hashtable]$Native = @{},
            [string[]]$Text = @(), [string[]]$Manifest = @(), [hashtable]$Loaders = @{}, [hashtable]$Links = @{}, [string[]]$Unread = @(),
            [string[]]$InSystem = @(), [string[]]$PathPlant = @(), [string]$Short = '', [string]$Path = $script:App, [switch]$SignedOnly,
            [scriptblock]$Run = { Test-TcpkComHijack -Path $script:TT.Path }
        )
        $all = @($Dirs) + @($Path, 'C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Program Files')
        foreach ($f in $Files) { $x = $f; while ($x.LastIndexOf('\') -gt 2) { $x = $x.Substring(0, $x.LastIndexOf('\')); $all += $x } }
        $fixed = [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
            SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
            ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
            CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files' } }
        $m = @{
            Reg = $Reg; Files = $Files; Dirs = $all; Aces = $Aces; Acts = $Acts; Native = $Native; Text = $Text; Manifest = $Manifest; Loaders = $Loaders; Links = $Links
            Unread = $Unread; InSystem = $InSystem; PathPlant = $PathPlant; Short = $Short; Path = $Path; Fixed = $fixed; Read = $script:Read; SignedOnly = [bool]$SignedOnly
            Opened = (New-Object 'System.Collections.Generic.List[string]'); Run = $Run.ToString()
        }
        $script:Model = $m
        InModuleScope TCPK -Parameters @{ m = $m } {
            param($m)
            $script:TT = $m
            $env:SystemRoot = 'C:\Windows'
            # Values of a key in a view, $null when it does not exist there.
            function script:TtVals([string]$Key, [string]$View) {
                foreach ($k in $script:TT.Reg.Keys) { if ($k -ieq $Key -or $k -ieq "$View|$Key") { return $script:TT.Reg[$k] } }
                return $null
            }
            function script:TtSubs([string]$Key, [string]$View) {
                @($script:TT.Reg.Keys | ForEach-Object { if ($_ -like "$View|*") { $_.Substring(3) } elseif ($_ -notlike '??|*') { $_ } } |
                    Where-Object { $_.StartsWith("$Key\", [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Substring($Key.Length + 1).Split('\')[0] } | Select-Object -Unique)
            }
            # Off Windows Get-TcpkPlantGrants cuts paths at '/', so it gets such a path and this undoes it.
            function script:TtPath([string]$x) { $y = $x.Replace('/', '\'); if ($y.StartsWith('\')) { $y = "C:$y" }; if ($y.Length -gt 3) { $y = $y.TrimEnd('\') }; $y }
            function script:TtAces([string]$x) {
                if (-not $script:TT.Aces.ContainsKey($x)) { return [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = $script:TT.Read } }
                if ("$($script:TT.Aces[$x])" -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($script:TT.Aces[$x]) }
            }
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkMachineFixedEnv { $script:TT.Fixed }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Get-TcpkShortPath { $script:TT.Short }

            # Registry.
            Mock Read-TcpkRegKeyRaw {
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                if ($script:TT.Unread -contains $Key -or $script:TT.Unread -contains "$View|$Key") { $r.Ok = $false; $r.Error = 'access-denied'; return $r }
                $vals = TtVals $Key $View
                $subs = @(TtSubs $Key $View)
                if ($null -eq $vals -and -not $subs.Count) { return $r }
                $r.Exists = $true
                $r.SubKeyNames = $subs
                if ($null -ne $vals) { $r.Values = @(foreach ($n in @($vals.Keys)) { if (-not $ValueName -or $ValueName -contains $n) { [pscustomobject]@{ Name = $n; Kind = $vals[$n][0]; Value = $vals[$n][1] } } }) }
                $r
            }
            Mock Invoke-TcpkRegQuery {
                # reg.exe prints nothing for a key that is not there. HKLM always has the key.
                $gone = ($Key -like 'HKCU\*' -and -not @(TtSubs $Key $View).Count)
                if ($gone -or $script:TT.Unread -contains 'search') { return [pscustomobject]@{ Ok = $false; Lines = @(); Error = 'no output' } }
                $out = @(foreach ($raw in $script:TT.Reg.Keys) {
                    $k = $raw
                    if ($raw -like '??|*') { if (-not $raw.StartsWith($View)) { continue }; $k = $raw.Substring(3) }
                    if (-not $k.StartsWith("$Key\", [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $hit = @(foreach ($n in $script:TT.Reg[$raw].Keys) {
                        $v = $script:TT.Reg[$raw][$n]
                        if ("$($v[1])".IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $x = $n; if (-not $x) { $x = '(Standard)' }; "    $x    REG_SZ    $($v[1])" }
                    })
                    if ($hit.Count) { $k -replace '^HKLM', 'HKEY_LOCAL_MACHINE' -replace '^HKCU', 'HKEY_CURRENT_USER'; $hit; '' }
                })
                [pscustomobject]@{ Ok = $true; Lines = @($out + 'Suchvorgang beendet'); Error = '' }
            }
            Mock Read-TcpkRegKeySddl {
                $here = ($null -ne (TtVals $Key $View) -or @(TtSubs $Key $View).Count -gt 0)
                if ("$($script:TT.Aces[$Key])" -eq 'DENY') { return [pscustomobject]@{ Ok = $false; Exists = $here; Key = $Key; View = $View; Sddl = ''; Error = 'access-denied' } }
                [pscustomobject]@{ Ok = $true; Exists = $here; Key = $Key; View = $View; Sddl = "TT|$Key"; Error = '' }
            }
            Mock Get-TcpkKeyAceList { $a = TtAces "$Sddl".Substring(3); if (-not $script:TT.Aces.ContainsKey("$Sddl".Substring(3))) { $a.Aces = @() }; $a }

            # Files. Opened records every path that is looked at.
            Mock Test-Path {
                $x = TtPath "$LiteralPath"
                $script:TT.Opened.Add($x)
                if ("$PathType" -ne 'Container' -and $script:TT.Files -contains $x) { return $true }
                return ("$PathType" -ne 'Leaf' -and $script:TT.Dirs -contains $x)
            }
            Mock Get-Item { [pscustomobject]@{ PSIsContainer = $true; FullName = "$LiteralPath"; DirectoryName = '' } }
            Mock Get-TcpkServiceDllFileState {
                $script:TT.Opened.Add("$Path")
                if ($script:TT.Unread -contains $Path) { return 'unreadable' }
                if ($script:TT.Files -contains $Path) { return 'file' }
                if ($script:TT.Dirs -contains $Path) { return 'directory' }
                return 'missing'
            }
            Mock Get-TcpkServiceDllLinkTarget { if ($script:TT.Links.ContainsKey($Path)) { return $script:TT.Links[$Path] }; return '' }
            Mock Get-TcpkFileAceList { $script:TT.Opened.Add((TtPath $Path)); TtAces (TtPath $Path) }
            if ([IO.Path]::DirectorySeparatorChar -ne '\') {
                $script:TT.Pg = ${function:Get-TcpkPlantGrants}
                Mock Get-TcpkPlantGrants { $r = & $script:TT.Pg -Path ($Path -replace '^C:', '' -replace '\\', '/'); if ($r.Anchor) { $r.Anchor = TtPath $r.Anchor }; $r }
            }
            Mock Find-TcpkTreeTwin { [pscustomobject]@{ Ok = $true; Found = $false; SystemPath = $SystemPath; Sha256 = ''; Twins = @(); Candidates = 0; Reason = '' } }

            # The target and the programs that run it.
            Mock Get-TcpkComActivations { $o = [ordered]@{}; foreach ($k in $script:TT.Acts.Keys) { $o[$k] = @($script:TT.Acts[$k]) }; $o }
            Mock Get-TcpkComNativeReferences { $o = @{}; foreach ($k in $script:TT.Native.Keys) { if ($Clsids -contains $k) { $o[$k] = @($script:TT.Native[$k]) } }; $o }
            Mock Get-TcpkComTextClsids { $script:TT.Text | Where-Object { $Known.Contains($_) } }
            Mock Get-TcpkComManifestClasses { return , ([System.Collections.Generic.HashSet[string]]::new([string[]]@($script:TT.Manifest))) }
            Mock Get-TcpkImporterLoaderContext {
                $c = @($script:TT.Loaders[$ImporterPath] | Where-Object { $_ })
                $s = Get-TcpkLoaderContextSummary -Contexts $c
                [pscustomobject]@{ Contexts = $c; Class = $s.Class; Privileged = ($s.Class -ne 'none-found'); Token = $s.Token; HostToken = $(if ($script:TT.Unread -contains 'services') { 'services:failed,tasks:evaluated,service-dlls:failed,com:evaluated' } else { 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }) }
            }
            Mock Get-TcpkImporterAppDirInfo { [pscustomobject]@{ Dir = (Get-TcpkWinPathDir $ImporterPath); Known = ($ImporterPath -like '*.exe') } }

            # The DLL search order.
            Mock Get-TcpkDllParentDir { Get-TcpkWinPathDir $Path }
            Mock Get-TcpkKnownDllSet { $s = New-TcpkDllNameSet; [void]$s.Add('ole32.dll'); [pscustomobject]@{ Set = $s; Source = 'live-knowndlls' } }
            Mock Get-TcpkPeManifestDeps { return , (New-TcpkDllNameSet) }
            Mock Get-TcpkDllDirNameSet { return , (New-TcpkDllNameSet) }
            Mock Test-TcpkDllInSystemDirs { if ($script:TT.InSystem -contains 'not-read') { return $null }; $script:TT.InSystem -contains $Stem }
            Mock Get-TcpkDllLoadDirWritable {
                $g = Get-TcpkItemWriteGrants -Path $Dir -Directory
                [pscustomobject]@{ Evaluated = $g.Ok; Writable = ($g.Grants.Count -gt 0); By = ($g.Grants -join ', ') }
            }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkMachinePathPlantDirs { foreach ($x in $script:TT.PathPlant) { [pscustomobject]@{ Dir = $x; Exists = $true; Anchor = $x; By = 'Users'; Index = 0 } } }
            Mock Get-TcpkPathFirstHolder { -1 }
            Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = $script:TT.SignedOnly; PreferSystem32 = $false; NoRemoteImages = $false; Token = '' } }
            Mock Get-TcpkLogonStartNote { }
            @(& ([scriptblock]::Create($m.Run)))
        }
    }
    function Only($Findings, [string]$RuleId) { return @($Findings | Where-Object { $_.RuleId -eq $RuleId }) }
    # Everything that is not a record of what was examined.
    function Real($Findings) { return @($Findings | Where-Object { $_.RuleId -notin 'comhijack.server-missing-census', 'comhijack.unread', 'comhijack.per-user-plantable' }) }
    function Census($Findings) { return "$(@(Only $Findings 'comhijack.server-missing-census' | ForEach-Object { $_.Evidence }))" }
}

AfterAll {
    $env:SystemRoot = $script:SavedRoot
    if ($script:Work -and [IO.Directory]::Exists($script:Work)) { [IO.Directory]::Delete($script:Work, $true) }
}

Describe 'The file of a COM server' {
    It 'reports an existing in-process server Users can overwrite' {
        $r = Invoke-Com -Reg (Reg-Class) -Files $script:Dll -Aces @{ $script:Dll = @(Ace $script:Users 0x2) }
        $f = Only $r 'comhijack.server-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $script:Dll
        $f[0].Subject | Should -Be $script:Dll
        $f[0].AttributionBasis | Should -Be 'established-footprint'
        $f[0].Evidence | Should -Match 'how=overwrite; item=file'
        $f[0].Evidence | Should -Match 'view=64,32'
        $f[0].Evidence | Should -Not -Match 'boundary=true' -Because 'no privileged program is known to activate it'
    }
    It 'reports a server that can be swapped through its directory, by SID' {
        $du = 'S-1-5-21-1004336348-1177238915-682003330-513'
        $f = Only (Invoke-Com -Reg (Reg-Class) -Files $script:Dll -Aces @{ $script:App = @(Ace $du 0x42) }) 'comhijack.server-writable'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'how=replace-in-dir; item=dir'
    }
    It 'does not call a file that can be added beside the server a replacement' {
        Real (Invoke-Com -Reg (Reg-Class) -Files $script:Dll -Aces @{ $script:App = @(Ace $script:Users 0x2) }) | Should -BeNullOrEmpty
    }
    It 'does not take WriteAttributes for a write' {
        Real (Invoke-Com -Reg (Reg-Class) -Files $script:Dll -Aces @{ $script:Dll = @(Ace $script:Users 0x1201b9) }) | Should -BeNullOrEmpty
    }
    It 'reports a missing <Sub> as <Sev>' -ForEach @(
        @{ Sub = 'InprocServer32'; Sev = 'HIGH' }, @{ Sub = 'InprocHandler32'; Sev = 'HIGH' }, @{ Sub = 'LocalServer32'; Sev = 'MEDIUM' }
    ) {
        $f = Only (Invoke-Com -Reg (Reg-Class -Sub $Sub) -Aces @{ $script:App = @(Ace $script:Users 0x2) }) 'comhijack.server-missing-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'how=create; item=dir'
    }
    It 'needs no GUID in a shipped file and reads the 32-bit view' {
        $r = Invoke-Com -Reg (Reg-Class -View '32') -Aces @{ $script:App = @(Ace $script:Users 0x2) }
        (Only $r 'comhijack.server-missing-plantable')[0].Evidence | Should -Match 'view=32;'
    }
    It 'sets boundary=true when <Why>' -ForEach @(
        @{ Why = 'a SYSTEM service of the target activates the class'; Class = 'system'; Basis = 'activated'; Bits = '64'; Want = $true }
        @{ Why = 'an elevated program activates it'; Class = 'elevated'; Basis = 'activated'; Bits = ''; Want = $true }
        @{ Why = 'not: the service only declares the class'; Class = 'system'; Basis = 'declared'; Bits = '64'; Want = $false }
        @{ Why = 'not: the service reads the other view'; Class = 'system'; Basis = 'activated'; Bits = '32'; Want = $false }
    ) {
        $r = Invoke-Com -Reg (Reg-Class -View '64') -Aces @{ $script:App = @(Ace $script:Users 0x2) } -Acts @{ $script:A = (Act -Basis $Basis -Bitness $Bits) } -Loaders @{ $script:Exe = (Ctx $Class) }
        $f = (Only $r 'comhijack.server-missing-plantable')[0]
        $f.Severity | Should -Be 'HIGH'
        if ($Want) { $f.Evidence | Should -Match "loader-class=$Class; plant-dir=C:\\Program Files\\Acme Suite; boundary=true" } else { $f.Evidence | Should -Not -Match 'boundary=true' }
    }
    It 'gives no finding for a server of another product, and counts it' {
        $other = 'C:\ProgramData\Other\x.dll'
        $r = Invoke-Com -Reg (Reg-Class -Value $other) -Text $script:A -Dirs 'C:\ProgramData' -Aces @{ 'C:\ProgramData' = @(Ace $script:Users 0x6) }
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match 'not a file of the target: 1 '
        $w = Invoke-Com -Reg (Reg-Class -Value $other) -Text $script:A -Files $other -Aces @{ $other = @(Ace $script:Users 0x2) }
        Real $w | Should -BeNullOrEmpty -Because 'a writable file of another product is not a defect of this one'
    }
    It 'ties nothing to a root that holds the whole machine' {
        $r = Invoke-Com -Path 'C:\Program Files' -Reg (Reg-Class) -Text $script:A -Aces @{ $script:App = @(Ace $script:Users 0x2) } -Dirs $script:App
        Real $r | Should -BeNullOrEmpty
    }
    It 'reports one finding for a server of several classes' {
        $f = Only (Invoke-Com -Reg (Join-Reg (Reg-Class) (Reg-Class $script:B)) -Aces @{ $script:App = @(Ace $script:Users 0x2) }) 'comhijack.server-missing-plantable'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'AAAAAAAA'
        $f[0].Evidence | Should -Match 'BBBBBBBB'
    }
    It 'names a path that is a directory, or a missing file nobody can create, in the census' {
        Census (Invoke-Com -Reg (Reg-Class) -Dirs $script:Dll) | Should -Match 'server path is a directory: 1'
        Census (Invoke-Com -Reg (Reg-Class)) | Should -Match 'a standard user cannot create it: 1'
    }
}

Describe 'Default permissions of Windows' {
    # The entries for standard users, as a new installation has them.
    It 'gives no finding for <Case>' -ForEach @(
        @{ Case = 'an existing server under Program Files'; Dll = 'C:\Program Files\Acme Suite\srv.dll'; Here = $true; On = 'C:\Program Files\Acme Suite'; Set = 'pf' }
        @{ Case = 'a missing server under Program Files'; Dll = 'C:\Program Files\Acme Suite\srv.dll'; Here = $false; On = 'C:\Program Files\Acme Suite'; Set = 'pf' }
        @{ Case = 'an existing server in a ProgramData folder'; Dll = 'C:\ProgramData\Acme\srv.dll'; Here = $true; On = 'C:\ProgramData\Acme'; Set = 'pd' }
        @{ Case = 'an existing server in Windows\Temp'; Dll = 'C:\Windows\Temp\Acme\srv.dll'; Here = $true; On = 'C:\Windows\Temp\Acme'; Set = 'pd' }
        @{ Case = 'a missing server in System32'; Dll = 'C:\Windows\System32\Acme\srv.dll'; Here = $false; On = 'C:\Windows\System32\Acme'; Set = 'pf' }
        @{ Case = 'a missing server in the profile of a user'; Dll = 'C:\Users\u\Acme\srv.dll'; Here = $false; On = 'C:\Users\u\Acme'; Set = 'own' }
    ) {
        $sets = @{
            pf  = @((Ace $script:Users 0x1200a9), (Ace $script:Users -1610612736 -InheritOnly))
            pd  = @((Ace $script:Users 0x1200a9), (Ace $script:Users 0x116))
            own = @((Ace 'S-1-5-18' 0x1F01FF), (Ace 'S-1-5-21-1-2-3-1001' 0x1F01FF))
        }
        $files = @(if ($Here) { $Dll })
        $r = Invoke-Com -Path $On -Reg (Reg-Class -Value $Dll) -Files $files -Aces @{ $On = $sets[$Set] }
        Real $r | Should -BeNullOrEmpty
    }
    It 'gives no finding for a missing server in the root of the drive, and one below a missing folder there' {
        # Authenticated Users may create folders in C:\ and no files.
        $root = @{ 'C:\' = @((Ace $script:AuthUsers 0x4), (Ace $script:AuthUsers 0x1301bf -InheritOnly)) }
        $run = { Get-TcpkLoadTargetGrants -Target ([pscustomobject]@{ Status = 'resolved'; Path = $script:TT.Reg['p'] }) }
        (Invoke-Com -Reg @{ p = 'C:\srv.dll' } -Aces $root -Run $run)[0].How | Should -Be ''
        (Invoke-Com -Reg @{ p = 'C:\Acme\srv.dll' } -Aces $root -Run $run)[0].How | Should -Be 'create'
    }
    It 'reports a missing server in a ProgramData folder, where Users may add files' {
        $on = 'C:\ProgramData\Acme'
        $r = Invoke-Com -Path $on -Reg (Reg-Class -Value "$on\srv.dll") -Aces @{ $on = @((Ace $script:Users 0x1200a9), (Ace $script:Users 0x116)) }
        (Only $r 'comhijack.server-missing-plantable').Count | Should -Be 1
    }
}

Describe 'LocalServer32' {
    BeforeAll {
        $script:Srv = "$($script:App)\srv.exe"
        $script:Open = @{ $script:App = @(Ace $script:Users 0x2) }
        function AppIdKey([string]$Name, [string]$Value) { @{ "$($script:AppIds)\$($script:Id)" = [ordered]@{ $Name = @('String', $Value) } } }
    }
    It 'finds the program in <Cmd>' -ForEach @(
        @{ Cmd = '"C:\Program Files\Acme Suite\srv.exe" -Embedding' }
        @{ Cmd = 'C:\Program Files\Acme Suite\srv.exe /automation' }
        @{ Cmd = '"C:\Program Files\Acme Suite\srv"' }
        @{ Cmd = '%ProgramFiles%\Acme Suite\srv.exe -x "C:\Other\y.exe"'; Kind = 'ExpandString' }
    ) {
        $k = 'String'
        if ($_.ContainsKey('Kind')) { $k = $_.Kind }
        $f = Only (Invoke-Com -Reg (Reg-Class -Sub 'LocalServer32' -Value $Cmd -Kind $k -View '64') -Aces $script:Open) 'comhijack.server-missing-plantable'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $script:Srv
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
    }
    It 'takes ServerExecutable for the program when it is set' {
        $reg = Reg-Class -Sub 'LocalServer32' -Value 'C:\Windows\System32\other.exe' -More @{ ServerExecutable = @('String', $script:Srv) }
        (Only (Invoke-Com -Reg $reg -Aces $script:Open) 'comhijack.server-missing-plantable')[0].File | Should -Be $script:Srv
    }
    It 'is <Sev> when RunAs is <RunAs>' -ForEach @(
        @{ RunAs = 'NT AUTHORITY\LocalService'; Sev = 'HIGH'; Boundary = $true; Class = 'service-account' }
        @{ RunAs = 'ACME\svc-com'; Sev = 'HIGH'; Boundary = $true; Class = 'service-account' }
        @{ RunAs = 'Interactive User'; Sev = 'MEDIUM'; Boundary = $false; Class = 'none-found' }
    ) {
        $reg = Join-Reg (Reg-Class -Sub 'LocalServer32' -Value $script:Srv -AppId $script:Id) (AppIdKey 'RunAs' $RunAs)
        $f = (Only (Invoke-Com -Reg $reg -Aces $script:Open) 'comhijack.server-missing-plantable')[0]
        $f.Severity | Should -Be $Sev
        $f.Evidence | Should -Match "loader-class=$Class;"
        ($f.Evidence -match 'boundary=true') | Should -Be $Boundary
    }
    It 'does not report a program COM never starts: the AppID names a service' {
        $reg = Join-Reg (Reg-Class -Sub 'LocalServer32' -Value $script:Srv -AppId $script:Id) (AppIdKey 'LocalService' 'AcmeSvc')
        $r = Invoke-Com -Reg $reg -Aces (Join-Reg $script:Open @{ "$($script:Cls)\$($script:A)\LocalServer32" = @(Ace $script:Users 0x2) })
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match 'COM starts a service for this class, not LocalServer32: 1'
    }
    It 'is a lead when the AppID cannot be read, and says so' {
        $r = Invoke-Com -Reg (Reg-Class -Sub 'LocalServer32' -Value $script:Srv -AppId $script:Id) -Aces $script:Open -Unread "$($script:AppIds)\$($script:Id)"
        $f = (Only $r 'comhijack.server-missing-plantable')[0]
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'not-verified=launch-identity'
        (Only $r 'comhijack.unread')[0].Evidence | Should -Match 'AppID'
    }
    It 'counts a program without a path' {
        Census (Invoke-Com -Reg (Reg-Class -Sub 'LocalServer32' -Value 'srv.exe -x') -Text $script:A) | Should -Match 'names a program without a path: 1'
    }
}

Describe 'Classes that share an AppID' {
    It 'names in each finding the class that is started' {
        $tool = "$($script:App)\tool.exe"
        $reg = Join-Reg (Reg-Class -Value $script:Exe -Sub 'LocalServer32' -AppId $script:Id) (Reg-Class $script:B -Value $tool -Sub 'LocalServer32' -AppId $script:Id) @{ "$($script:AppIds)\$($script:Id)" = [ordered]@{ RunAs = @('String', 'NT AUTHORITY\SYSTEM') } }
        $f = Only (Invoke-Com -Reg $reg -Files $script:Exe, $tool -Aces @{ $script:Exe = @(Ace $script:Users 0x2); $tool = @(Ace $script:Users 0x2) }) 'comhijack.server-writable'
        $f.Count | Should -Be 2
        @($f | Where-Object { $_.File -eq $script:Exe })[0].Evidence | Should -Match ([regex]::Escape("loader=com:$($script:A):LocalSystem"))
        @($f | Where-Object { $_.File -eq $tool })[0].Evidence | Should -Match ([regex]::Escape("loader=com:$($script:B):LocalSystem"))
    }
}

Describe 'Values as the loading process reads them' {
    It '%ProgramFiles% in the 32-bit view is the (x86) directory' {
        $x86 = 'C:\Program Files (x86)\Acme Suite'
        $reg = Reg-Class -Value '%ProgramFiles%\Acme Suite\srv.dll' -Kind 'ExpandString'
        $f = Only (Invoke-Com -Path $x86 -Reg $reg -Aces @{ $x86 = @(Ace $script:Users 0x2) }) 'comhijack.server-missing-plantable'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be "$x86\srv.dll"
        $f[0].Evidence | Should -Match 'view=32;'
    }
    It 'a variable in REG_SZ makes a lead' {
        $reg = Reg-Class -Value '%ProgramFiles%\Acme Suite\srv.dll' -View '64'
        $f = (Only (Invoke-Com -Reg $reg -Aces @{ $script:App = @(Ace $script:Users 0x2) } -Acts @{ $script:A = (Act) } -Loaders @{ $script:Exe = (Ctx 'system') }) 'comhijack.server-missing-plantable')[0]
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'not-verified=variable-in-REG_SZ'
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It '%ProgramFiles% of a 32-bit LocalServer32 makes a lead' {
        $reg = Reg-Class -Sub 'LocalServer32' -Value '%ProgramFiles%\Acme Suite\srv.exe' -Kind 'ExpandString' -View '32'
        (Only (Invoke-Com -Reg $reg -Aces @{ $script:App = @(Ace $script:Users 0x2) }) 'comhijack.server-missing-plantable')[0].Confidence | Should -Be 'Inferred'
    }
    It 'a per-user variable or a relative path is counted: <Value>' -ForEach @(
        @{ Value = '%LOCALAPPDATA%\Acme Suite\srv.dll'; Why = 'unresolved-variable' }, @{ Value = 'Acme Suite\srv.dll'; Why = 'relative' }
    ) {
        $r = Invoke-Com -Reg (Reg-Class -Value $Value -Kind 'ExpandString') -Text $script:A
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match "cannot be resolved \($Why"
        @($script:Model.Opened | Where-Object { $_ -like '*srv.dll' }).Count | Should -Be 0
    }
    It 'a server on a drive that is not there is counted' {
        $r = Invoke-Com -Reg (Reg-Class -Value 'Q:\Acme Suite\srv.dll') -Text $script:A
        Census $r | Should -Match 'on a drive that is not present: 1'
        @($script:Model.Opened | Where-Object { $_ -like 'Q:*' }).Count | Should -Be 0
    }
    It 'the 8.3 form of the install directory is the install directory' {
        $f = Only (Invoke-Com -Short 'C:\PROGRA~1\ACMESU~1' -Reg (Reg-Class -Value 'C:\PROGRA~1\ACMESU~1\srv.dll') -Aces @{ $script:App = @(Ace $script:Users 0x2) }) 'comhijack.server-missing-plantable'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $script:Dll
    }
}

Describe '.NET classes' {
    BeforeAll {
        function Reg-Net([string]$CodeBase = 'file:///C:/Program%20Files/Acme%20Suite/srv.dll', [string]$Assembly = 'Srv, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null', [switch]$Versioned) {
            $net = [ordered]@{ Assembly = @('String', $Assembly) }
            if ($CodeBase) { $net['CodeBase'] = @('String', $CodeBase) }
            $r = Reg-Class -Value 'mscoree.dll'
            $k = "$($script:Cls)\$($script:A)\InprocServer32"
            if ($Versioned) { $r["$k\1.0.0.0"] = $net } else { foreach ($n in $net.Keys) { $r[$k][$n] = $net[$n] } }
            return $r
        }
        $script:Open = @{ $script:App = @(Ace $script:Users 0x2) }
    }
    It 'follows CodeBase in the server key and in the version subkey' -ForEach @(@{ V = $true }, @{ V = $false }) {
        $f = Only (Invoke-Com -Reg (Reg-Net -Versioned:$V) -Aces $script:Open) 'comhijack.managed-assembly-plantable'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $script:Dll
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
    }
    It 'is a MEDIUM lead for a strong-named assembly' {
        $f = (Only (Invoke-Com -Reg (Reg-Net -Assembly 'Srv, Version=1.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089') -Aces $script:Open) 'comhijack.managed-assembly-plantable')[0]
        $f.Severity | Should -Be 'MEDIUM'
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'not-verified=strong-name-check'
    }
    It 'reports an existing assembly that can be overwritten' {
        (Only (Invoke-Com -Reg (Reg-Net) -Files $script:Dll -Aces @{ $script:Dll = @(Ace $script:Users 0x2) }) 'comhijack.server-writable').Count | Should -Be 1
    }
    It 'counts a class that is loaded by name' {
        Census (Invoke-Com -Reg (Reg-Net -CodeBase '') -Text $script:A) | Should -Match 'without CodeBase, loaded by assembly name: 1'
    }
}

Describe 'A server that is a bare file name' {
    BeforeAll { $script:Open = @{ $script:App = @(Ace $script:Users 0x2) } }
    It 'reports a writable application directory of the activating program as <Sev>' -ForEach @(
        @{ Class = 'system'; Sev = 'HIGH' }, @{ Class = ''; Sev = 'MEDIUM' }
    ) {
        $ldr = @{}
        if ($Class) { $ldr[$script:Exe] = (Ctx $Class) }
        $f = Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -Loaders $ldr -Aces $script:Open) 'comhijack.search-path-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $script:Exe
        ($f[0].Evidence -match 'boundary=true') | Should -Be ([bool]$Class)
        $f[0].Evidence | Should -Not -Match 'loader-lookup=incomplete'
    }
    It 'stays HIGH without a boundary when the list of services could not be read' {
        $f = Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -Unread 'services' -Aces $script:Open) 'comhijack.search-path-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-lookup=incomplete'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is LOW and a lead when an image-load policy refuses the file, loader <_>' -ForEach @('system', 'none-found', 'not-read') {
        $ldr = @{}; $un = @()
        if ($_ -eq 'system') { $ldr[$script:Exe] = (Ctx 'system') }
        if ($_ -eq 'not-read') { $un = @('services') }
        $f = Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -Loaders $ldr -Unread $un -Aces $script:Open -SignedOnly) 'comhijack.search-path-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'plant-blocked=image-load-policy'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a lead when <Why>' -ForEach @(
        @{ Why = 'the class is only declared'; Image = 'C:\Program Files\Acme Suite\acme.exe'; Basis = 'declared'; Gap = 'activation' }
        @{ Why = 'the program is not known'; Image = 'C:\Program Files\Acme Suite\lib.dll'; Basis = 'activated'; Gap = 'application-directory' }
    ) {
        $f = (Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act -Image $Image -Basis $Basis) } -Loaders @{ $Image = (Ctx 'system') } -Aces $script:Open) 'comhijack.search-path-plantable')[0]
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match "not-verified=$Gap"
        $f.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a lead when System32 could not be looked at' {
        $f = (Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -InSystem 'not-read' -Aces $script:Open) 'comhijack.search-path-plantable')[0]
        $f.Confidence | Should -Be 'Inferred'
        $f.Evidence | Should -Match 'not-verified=search-order'
    }
    It 'gives no finding when no searched directory is writable, or the name is a KnownDLL' {
        $r = Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -InSystem 'srv.dll'
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match 'no searched directory is writable: 1'
        $k = Invoke-Com -Reg (Reg-Class -Value 'ole32.dll') -Acts @{ $script:A = (Act) } -Aces $script:Open
        Real $k | Should -BeNullOrEmpty
        Only $k 'comhijack.unread' | Should -BeNullOrEmpty -Because 'no directory had to be read'
    }
    It 'counts a writable PATH directory only for a program with more rights' {
        $s = @{ Reg = (Reg-Class -Value 'srv.dll'); Acts = @{ $script:A = (Act) }; PathPlant = 'C:\Tools' }
        Real (Invoke-Com @s) | Should -BeNullOrEmpty
        (Only (Invoke-Com @s -Loaders @{ $script:Exe = (Ctx 'system') }) 'comhijack.search-path-plantable')[0].Evidence | Should -Match 'path-plant=C:\\Tools'
    }
    It 'says nothing about a class that is only named as text, and does not look for the name' {
        $r = Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Text $script:A -Aces $script:Open
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match 'activating program not known: 1'
        $script:Model.Opened | Should -Not -Contain 'srv.dll'
    }
}

Describe 'A server that is not on this machine' {
    It 'is a lead and is never opened: <Value>' -ForEach @(
        @{ Value = '\\srv\tools\Acme\srv.dll' }, @{ Value = 'S:\Acme\srv.dll' }, @{ Value = '\\dav.example@SSL\DavWWWRoot\srv.dll' }
    ) {
        $r = Invoke-Com -Reg (Reg-Class -Value $Value) -Acts @{ $script:A = (Act) }
        $f = Only $r 'comhijack.network-path'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        @($script:Model.Opened | Where-Object { $_ -like '*srv.dll' }).Count | Should -Be 0
    }
    It 'follows a link in the install directory that leads to a share' {
        $r = Invoke-Com -Reg (Reg-Class) -Links @{ $script:App = '\\srv\tools\Acme' } -Files $script:Dll -Aces @{ $script:Dll = @(Ace $script:Users 0x2) }
        (Only $r 'comhijack.network-path')[0].File | Should -Be '\\srv\tools\Acme\srv.dll'
        Only $r 'comhijack.server-writable' | Should -BeNullOrEmpty
        $script:Model.Opened | Should -Not -Contain $script:Dll
    }
    It 'counts <Why>' -ForEach @(
        @{ Why = 'a class that is only named as text'; Value = '\\srv\tools\srv.dll'; Own = $false; Want = 'class only named as text: 1' }
        @{ Why = 'a domain controller share'; Value = '\\acme.local\SYSVOL\srv.dll'; Own = $true; Want = 'domain controller share: 1' }
    ) {
        $acts = @{}
        if ($Own) { $acts[$script:A] = (Act) }
        $r = Invoke-Com -Reg (Reg-Class -Value $Value) -Text $script:A -Acts $acts
        Real $r | Should -BeNullOrEmpty
        Census $r | Should -Match $Want
    }
}

Describe 'The registration keys' {
    BeforeAll {
        $script:Key = "$($script:Cls)\$($script:A)"
        $script:Set = @(Ace $script:Users 0x2)
    }
    It 'reports a server key Users can write' {
        $f = Only (Invoke-Com -Reg (Reg-Class -View '64') -Files $script:Dll -Aces @{ "$($script:Key)\InprocServer32" = $script:Set }) 'comhijack.key-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be "$($script:Key)\InprocServer32"
    }
    It 'grades LocalServer32 by the account that runs it: <RunAs>' -ForEach @(@{ RunAs = ''; Sev = 'MEDIUM' }, @{ RunAs = 'NT AUTHORITY\LocalService'; Sev = 'HIGH' }) {
        $exe = "$($script:App)\srv.exe"
        $reg = Reg-Class -Sub 'LocalServer32' -Value $exe -View '64' -AppId $script:Id
        $id = [ordered]@{}
        if ($RunAs) { $id['RunAs'] = @('String', $RunAs) }
        $reg["$($script:AppIds)\$($script:Id)"] = $id
        $f = (Only (Invoke-Com -Reg $reg -Files $exe -Aces @{ "$($script:Key)\LocalServer32" = $script:Set }) 'comhijack.key-writable')[0]
        $f.Severity | Should -Be $Sev
        ($f.Evidence -match 'boundary=true') | Should -Be ([bool]$RunAs)
    }
    It 'does not ask about the keys of other products' {
        $r = Invoke-Com -Reg (Reg-Class -Value 'C:\Other\x.dll') -Files 'C:\Other\x.dll' -Text $script:A -Acts @{ $script:A = (Act) } -Aces @{ "$($script:Key)\InprocServer32" = $script:Set }
        Only $r 'comhijack.key-writable' | Should -BeNullOrEmpty
    }
    It 'takes CreateSubKey on the class key for a lead, and only without InprocServer32' {
        $sub = @{ $script:Key = @(Ace $script:Users 0x4) }
        $exe = "$($script:App)\srv.exe"
        $f = Only (Invoke-Com -Reg (Reg-Class -Sub 'LocalServer32' -Value $exe -View '64') -Files $exe -Aces $sub) 'comhijack.key-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        Only (Invoke-Com -Reg (Reg-Class -View '64') -Files $script:Dll -Aces $sub) 'comhijack.key-writable' | Should -BeNullOrEmpty
    }
    It 'takes a writable AppID key for a lead' {
        $reg = Reg-Class -AppId $script:Id
        $reg["$($script:AppIds)\$($script:Id)"] = [ordered]@{}
        $f = Only (Invoke-Com -Reg $reg -Files $script:Dll -Aces @{ "$($script:AppIds)\$($script:Id)" = $script:Set }) 'comhijack.key-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
    }
    It 'gives no finding for an AppID key that does not exist' {
        $reg = Reg-Class -AppId $script:Id
        $reg[$script:AppIds] = [ordered]@{}
        $r = Invoke-Com -Reg $reg -Files $script:Dll -Aces @{ $script:AppIds = @(Ace $script:Users 0x4) }
        Only $r 'comhijack.key-writable' | Should -BeNullOrEmpty -Because 'the key above it belongs to Windows'
        Only $r 'comhijack.unread' | Should -BeNullOrEmpty
    }
}

Describe 'Not read is not clean' {
    It 'names <What>' -ForEach @(
        @{ What = 'a class list'; Unread = '32|HKLM\SOFTWARE\Classes\CLSID'; Want = '32-bit view' }
        @{ What = 'the classes of the user'; Unread = '64|HKCU\SOFTWARE\Classes\CLSID'; Want = 'HKCU' }
        @{ What = 'a failed search'; Unread = 'search'; Want = 'search of HKLM' }
        @{ What = 'a server key'; Unread = 'HKLM\SOFTWARE\Classes\CLSID\{AAAAAAAA-1111-2222-3333-444444444444}\InprocServer32'; Want = 'InprocServer32' }
        @{ What = 'a server file'; Unread = 'C:\Program Files\Acme Suite\srv.dll'; Want = 'srv\.dll' }
    ) {
        $f = Only (Invoke-Com -Reg (Reg-Class) -Files $script:Dll -Text $script:A -Unread $Unread) 'comhijack.unread'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence | Should -Match $Want
    }
    It 'names the ACL of <What>' -ForEach @(
        @{ What = 'an existing server'; On = 'C:\Program Files\Acme Suite\srv.dll'; Here = $true; Rule = 'comhijack.unread' }
        @{ What = 'the directory of a missing server'; On = 'C:\Program Files\Acme Suite'; Here = $false; Rule = 'comhijack.server-missing' }
        @{ What = 'a server key'; On = 'HKLM\SOFTWARE\Classes\CLSID\{AAAAAAAA-1111-2222-3333-444444444444}\InprocServer32'; Here = $true; Rule = 'comhijack.unread' }
    ) {
        $files = @(if ($Here) { $script:Dll })
        $f = Only (Invoke-Com -Reg (Reg-Class) -Files $files -Aces @{ $On = 'DENY' }) $Rule
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Confidence | Should -Be 'Skipped'
    }
    It 'names the application directory of a program that searches for a bare name' {
        (Only (Invoke-Com -Reg (Reg-Class -Value 'srv.dll') -Acts @{ $script:A = (Act) } -Aces @{ $script:App = 'DENY' }) 'comhijack.unread')[0].Evidence | Should -Match 'Acme Suite'
    }
    It 'names the list of services when the result depends on who starts the program: <Value>' -ForEach @(@{ Value = 'C:\Program Files\Acme Suite\srv.dll' }, @{ Value = 'srv.dll' }) {
        $s = @{ Reg = (Reg-Class -Value $Value); Aces = @{ $script:App = @(Ace $script:Users 0x2) }; Unread = 'services'; Manifest = $script:A }
        (Only (Invoke-Com @s -Acts @{ $script:A = (Act) }) 'comhijack.unread')[0].Evidence | Should -Match 'services:failed'
        Only (Invoke-Com @s) 'comhijack.unread' | Should -BeNullOrEmpty -Because 'no program is known to activate it'
        $o = @(Invoke-Com -Acts @{ $script:A = (Act) } -Unread 'services' -Run { Test-TcpkComOrphanedClsid -Path $script:TT.Path })
        @($o | ForEach-Object { $_.RuleId }) | Should -Be @('comhijack.orphaned-clsid', 'comhijack.unread')
    }
    It 'says how many classes the time limit left out: <When>' -ForEach @(@{ When = 'while reading them' }, @{ When = 'while judging them' }) {
        # Get-TcpkComNativeReferences runs between the two loops.
        $run = { $keep = $script:TcpkComClassSeconds; Mock Get-TcpkComNativeReferences { $script:TcpkComClassSeconds = 90; @{} }; try { $script:TcpkComClassSeconds = 0; Test-TcpkComHijack -Path $script:TT.Path } finally { $script:TcpkComClassSeconds = $keep } }
        if ($When -eq 'while judging them') {
            $run = { $keep = $script:TcpkComClassSeconds; Mock Get-TcpkComNativeReferences { $script:TcpkComClassSeconds = 0; @{} }; try { Test-TcpkComHijack -Path $script:TT.Path } finally { $script:TcpkComClassSeconds = $keep } }
        }
        $r = @(Invoke-Com -Reg (Join-Reg (Reg-Class) (Reg-Class $script:B)) -Files $script:Dll -Run $run)
        @($r | ForEach-Object { $_.RuleId }) | Should -Be 'comhijack.unread'
        $r[0].Evidence | Should -Match '2 of 2 classes not examined, time limit'
    }
    It 'says nothing on another system' {
        foreach ($c in 'Test-TcpkComHijack', 'Test-TcpkComOrphanedClsid', 'Test-TcpkComObjects') {
            $r = Invoke-Com -Reg (Reg-Class) -Acts @{ $script:B = (Act) } -Aces @{ $script:App = @(Ace $script:Users 0x2) } -Run ([scriptblock]::Create("Mock Assert-TcpkWindows { `$false }; $c -Path `$script:TT.Path"))
            $r | Should -BeNullOrEmpty
        }
    }
}

Describe 'Per-user registration of a machine-wide class' {
    BeforeAll {
        $script:Sys = 'C:\Windows\System32\sys.dll'
        function Shadow { param([hashtable]$Reg = (Reg-Class -Value $script:Sys), [hashtable]$Splat = @{}) Only (Invoke-Com -Reg $Reg -Files $script:Sys, $script:Dll @Splat) 'comhijack.per-user-plantable' }
    }
    It 'is LOW, Confirmed for an activation in code' {
        $f = Shadow -Splat @{ Acts = @{ $script:A = (Act) } }
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Subject | Should -Be $script:A
        $f[0].File | Should -Be $script:Exe
        $f[0].Evidence | Should -Match 'hive=HKCU of S-1-5-21-1-2-3-1001'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'is a lead for <Why>' -ForEach @(
        @{ Why = 'a class that is only declared'; Splat = 'declared'; Sev = 'LOW' }, @{ Why = 'a server of the target without a known activation'; Splat = 'tree'; Sev = 'INFO' }
        @{ Why = 'a CLSID in a native image'; Splat = 'native'; Sev = 'LOW' }
    ) {
        $f = switch ($Splat) {
            'declared' { Shadow -Splat @{ Acts = @{ $script:A = (Act -Basis 'declared') } } }
            'tree'     { Shadow -Reg (Reg-Class) }
            'native'   { Shadow -Reg (Reg-Class) -Splat @{ Native = @{ $script:A = (Act -Basis 'native-reference') } } }
        }
        @($f).Count | Should -Be 1
        @($f)[0].Severity | Should -Be $Sev
        @($f)[0].Confidence | Should -Be 'Inferred'
    }
    It 'gives nothing above INFO for an ordinary install: <Sub>' -ForEach @(@{ Sub = 'InprocServer32' }, @{ Sub = 'LocalServer32' }) {
        $r = @(Invoke-Com -Reg (Reg-Class -Sub $Sub) -Files $script:Dll -Run { Test-TcpkComHijack -Path $script:TT.Path; Test-TcpkComObjects -Path $script:TT.Path })
        @($r | ForEach-Object { $_.RuleId }) | Should -Be @('comhijack.per-user-plantable', "com.$Sub")
        @($r | Where-Object { $_.Severity -ne 'INFO' }) | Should -BeNullOrEmpty
    }
    It 'says nothing about another product with a directory of the same name' {
        $other = Join-Reg (Reg-Class -Value 'C:\Other\Acme Suite\gone.dll') (Reg-Class $script:B -Value 'C:\Other\Acme Suite\here.dll')
        Invoke-Com -Reg $other -Files 'C:\Other\Acme Suite\here.dll' | Should -BeNullOrEmpty
        Census (Invoke-Com -Reg $other -Text $script:A) | Should -Match 'server missing, and not a file of the target: 1 .*only named as text in a file of the target: 1 '
    }
    It 'counts a value under such a directory that cannot be resolved, and not as text of the target' {
        $c = Census (Invoke-Com -Reg (Reg-Class -Value '%LOCALAPPDATA%\Acme Suite\srv.dll' -Kind 'ExpandString'))
        $c | Should -Match 'cannot be resolved'
        $c | Should -Not -Match 'named as text'
    }
    It 'does not take the CLSID a server holds of itself for an activation' {
        (Shadow -Reg (Reg-Class) -Splat @{ Native = @{ $script:A = (Act -Image $script:Dll -Basis 'native-reference') } })[0].Evidence | Should -Match 'activated-by=not-found'
    }
    It 'is <Sev> when the activating program is <Who>' -ForEach @(
        @{ Who = 'a SYSTEM service'; Class = 'system'; Kind = 'service'; Name = 'x'; Sev = 'INFO' }
        @{ Who = 'always elevated'; Class = 'elevated'; Kind = 'manifest'; Name = 'requireAdministrator'; Sev = 'INFO' }
        @{ Who = 'elevated for administrators only'; Class = 'elevated'; Kind = 'manifest'; Name = 'highestAvailable'; Sev = 'LOW' }
    ) {
        (Shadow -Splat @{ Acts = @{ $script:A = (Act) }; Loaders = @{ $script:Exe = (Ctx $Class $Kind $Name) } })[0].Severity | Should -Be $Sev
    }
    It 'stays LOW when one of two programs reads the classes of the user' {
        $two = @((Act), (Act -Image "$($script:App)\tool.exe"))
        (Shadow -Splat @{ Acts = @{ $script:A = $two }; Loaders = @{ $script:Exe = (Ctx 'system') } })[0].Severity | Should -Be 'LOW'
    }
    It 'gives no finding for a class that is <Why>' -ForEach @(
        @{ Why = 'only named as text'; Want = 'class only named as text in a file of the target: 1' }
        @{ Why = 'supplied by a manifest'; Want = 'supplied by a manifest of the target' }
        @{ Why = 'already in HKCU'; Want = 'already registered in HKCU' }
    ) {
        $reg = Reg-Class -Value $script:Sys
        $s = @{ Acts = @{ $script:A = (Act) } }
        if ($Why -eq 'only named as text') { $s = @{ Text = $script:A } }
        if ($Why -eq 'supplied by a manifest') { $s.Manifest = $script:A }
        if ($Why -eq 'already in HKCU') { $reg["64|HKCU\SOFTWARE\Classes\CLSID\$($script:A)"] = [ordered]@{} }
        $r = Invoke-Com -Reg $reg -Files $script:Sys @s
        Only $r 'comhijack.per-user-plantable' | Should -BeNullOrEmpty
        Census $r | Should -Match $Want
    }
    It 'looks in the view the activating program reads' {
        $reg = Reg-Class -Value $script:Sys
        $reg["64|HKCU\SOFTWARE\Classes\CLSID\$($script:A)"] = [ordered]@{}
        (Shadow -Reg $reg -Splat @{ Acts = @{ $script:A = (Act -Bitness '32') } })[0].Evidence | Should -Match 'hkcu-free-view=32;'
        Shadow -Reg $reg -Splat @{ Acts = @{ $script:A = (Act -Bitness '64') } } | Should -BeNullOrEmpty
    }
}

Describe 'Classes registered nowhere' {
    BeforeAll {
        function Orphan { param([hashtable]$Splat = @{}) Invoke-Com -Acts @{ $script:A = (Act) } @Splat -Run { Test-TcpkComOrphanedClsid -Path $script:TT.Path } }
    }
    It 'is LOW and Confirmed for an activation, a lead for a declaration' {
        $f = @(Orphan)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'comhijack.orphaned-clsid'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Title | Should -Match 'activates an unregistered COM class'
        $l = @(Invoke-Com -Acts @{ $script:A = (Act -Basis 'declared') } -Run { Test-TcpkComOrphanedClsid -Path $script:TT.Path })
        $l[0].Confidence | Should -Be 'Inferred'
        $l[0].Title | Should -Match 'declares an unregistered COM class'
    }
    It 'is INFO when only a service activates the class' {
        (Orphan @{ Loaders = @{ $script:Exe = (Ctx 'system') } })[0].Severity | Should -Be 'INFO'
    }
    It 'gives no finding for a class in <Where>' -ForEach @(
        @{ Where = '64|HKLM\SOFTWARE\Classes\CLSID' }, @{ Where = '32|HKLM\SOFTWARE\Classes\CLSID' }, @{ Where = '64|HKCU\SOFTWARE\Classes\CLSID' }
        @{ Where = '32|HKCU\SOFTWARE\Classes\CLSID' }, @{ Where = 'HKLM\SOFTWARE\Classes\PackagedCom\ClassIndex' }, @{ Where = 'HKCU\SOFTWARE\Classes\PackagedCom\ClassIndex' }
    ) {
        Orphan @{ Reg = @{ "$Where\$($script:A)" = [ordered]@{} } } | Should -BeNullOrEmpty
    }
    It 'gives no finding for a class in a manifest of the target' {
        Orphan @{ Manifest = $script:A } | Should -BeNullOrEmpty
    }
    It 'calls nothing absent when <What> was not read' -ForEach @(
        @{ What = 'a class list'; Key = '32|HKLM\SOFTWARE\Classes\CLSID' }
        @{ What = 'the packaged class index'; Key = 'HKLM\SOFTWARE\Classes\PackagedCom\ClassIndex\{AAAAAAAA-1111-2222-3333-444444444444}' }
    ) {
        $r = @(Orphan @{ Unread = $Key })
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'comhijack.unread'
        $r[0].Confidence | Should -Be 'Skipped'
    }
}

Describe 'Test-TcpkComObjects' {
    BeforeAll {
        function Objects { param([hashtable]$Reg, [hashtable]$Splat = @{}, [string]$Run = 'Test-TcpkComObjects -Path $script:TT.Path') @(Invoke-Com -Reg $Reg @Splat -Run ([scriptblock]::Create($Run))) }
    }
    It 'lists <Sub> in the <View>-bit view' -ForEach @(
        @{ Sub = 'InprocServer32'; View = '32' }, @{ Sub = 'InprocHandler32'; View = '64' }, @{ Sub = 'LocalServer32'; View = '32' }
    ) {
        $f = Objects (Reg-Class -Sub $Sub -View $View)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be "com.$Sub"
        $f[0].Severity | Should -Be 'INFO'
        $says = 'into its own process'
        if ($Sub -eq 'LocalServer32') { $says = 'Other processes' }
        $f[0].Description | Should -Match $says
        $f[0].Title | Should -Be "COM $Sub CLSID $($script:A) -> $($script:Dll)"
        $f[0].Evidence | Should -Match "hive=HKLM; view=$View;"
    }
    It 'gives a command to check the finding that searches for the registered value' {
        $f = Objects (Reg-Class)
        $h = InModuleScope TCPK -Parameters @{ f = $f[0] } { param($f) Get-TcpkVerifyHint -RuleId $f.RuleId -File $f.File -Evidence $f.Evidence }
        $h | Should -Match ([regex]::Escape("/f '$($script:Dll)'"))
    }
    It 'lists a class of the user, and one class once when both views hold it' {
        $f = Objects @{ "HKCU\SOFTWARE\Classes\CLSID\$($script:A)\InprocServer32" = [ordered]@{ '' = @('String', $script:Dll) } }
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'hive=HKCU; view=64,32;'
    }
    It 'expands a variable of the user in a class of that user, and not in a machine-wide one' {
        $v = [ordered]@{ '' = @('ExpandString', '%TCPK_COM_TEST%\Acme Suite\srv.dll') }
        try {
            $env:TCPK_COM_TEST = 'C:\Program Files'
            (Objects @{ "64|HKCU\SOFTWARE\Classes\CLSID\$($script:A)\InprocServer32" = $v }).Count | Should -Be 1
            (Objects @{ "64|$($script:Cls)\$($script:A)\InprocServer32" = $v }).Count | Should -Be 0
        } finally { $env:TCPK_COM_TEST = $null }
    }
    It 'takes the program from a command line with a variable of the user' {
        try {
            $env:TCPK_COM_TEST = 'C:\Program Files'
            $f = Objects @{ "64|HKCU\SOFTWARE\Classes\CLSID\$($script:A)\LocalServer32" = [ordered]@{ '' = @('ExpandString', '"%TCPK_COM_TEST%\Acme Suite\acme.exe" -ToastActivated') } }
            $f.Count | Should -Be 1
            $f[0].Evidence | Should -Match 'path=C:\\Program Files\\Acme Suite\\acme\.exe$'
        } finally { $env:TCPK_COM_TEST = $null }
    }
    It 'does not call a search failed when the user has classes in the <View>-bit view only' -ForEach @(@{ View = '64' }, @{ View = '32' }) {
        $f = Objects (Join-Reg (Reg-Class) @{ "$View|HKCU\SOFTWARE\Classes\CLSID\$($script:B)\InprocServer32" = [ordered]@{ '' = @('String', 'C:\Users\u\x.dll') } })
        @($f | ForEach-Object { $_.RuleId }) | Should -Be 'com.InprocServer32'
    }
    It 'leaves out a server outside the target whose path holds the same name' {
        Objects (Reg-Class -Value 'C:\Other\Acme Suite\srv.dll') | Should -BeNullOrEmpty
    }
    It 'searches by name without -Path' {
        # The second class has the name in another value of its server key.
        $f = Objects (Join-Reg (Reg-Class -Value 'C:\Other\acme\srv.dll') (Reg-Class $script:B -Value 'C:\Other\x.dll' -More @{ Class = @('String', 'Acme.Widget') })) -Run 'Test-TcpkComObjects -NameLike acme'
        $f.Count | Should -Be 1
        $f[0].File | Should -Be $script:A
    }
    It 'says when a search failed' {
        $f = Objects (Reg-Class) @{ Unread = 'search' }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be 'comobjects.unread'
        $f[0].Confidence | Should -Be 'Skipped'
    }
    It 'names the classes of the user when their key could not be opened' {
        $f = Objects @{} @{ Unread = '64|HKCU\SOFTWARE\Classes\CLSID' }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be 'comobjects.unread'
        $f[0].Evidence | Should -Match 'HKCU.*64-bit view'
    }
}

Describe 'Activations in managed code' {
    BeforeDiscovery { $script:HasCecil = [bool](Get-ChildItem -LiteralPath (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Recurse -Filter 'Mono.Cecil.dll' -ErrorAction SilentlyContinue | Select-Object -First 1) }
    BeforeAll {
        $null = InModuleScope TCPK { Test-TcpkCecilAvailable }
        # An assembly that declares [ComImport] Widget (-Guid) and IWidget, constructs Widget
        # (-New: its own, -NewFrom: the one of another assembly) and calls GetTypeFromCLSID (-Literal),
        # with a computer name (-Computer, 'null' for a null) the overload that takes one.
        function New-ComFixture {
            param([string]$Name, [string]$Guid = '', [string]$Literal = '', [switch]$New, [string]$NewFrom = '', [string]$Kind = 'Dll', [int]$Flags = 1, [string]$Computer = '')
            $an = New-Object Mono.Cecil.AssemblyNameDefinition(([IO.Path]::GetFileNameWithoutExtension($Name)), [version]'1.0.0.0')
            $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly($an, $Name, [Mono.Cecil.ModuleKind]$Kind)
            $mod = $asm.MainModule
            $mod.Attributes = [Mono.Cecil.ModuleAttributes]$Flags
            $ts = $mod.TypeSystem
            $core = $ts.CoreLibrary
            $cls = [Mono.Cecil.TypeAttributes]'Public, Class'
            $ctorAttr = [Mono.Cecil.MethodAttributes]'Public, HideBySig, SpecialName, RTSpecialName'
            $widget = $null
            if ($Guid) {
                $ga = New-Object Mono.Cecil.TypeReference('System.Runtime.InteropServices', 'GuidAttribute', $mod, $core)
                $gc = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $ga); $gc.HasThis = $true
                $gc.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ts.String)))
                foreach ($t in @(@('Widget', $Guid, 'Public, Class, Import'), @('IWidget', 'DDDDDDDD-1111-2222-3333-444444444444', 'Public, Interface, Abstract, Import'))) {
                    $td = New-Object Mono.Cecil.TypeDefinition('Acme.Interop', $t[0], ([Mono.Cecil.TypeAttributes]$t[2]), $ts.Object)
                    $ca = New-Object Mono.Cecil.CustomAttribute($gc)
                    $ca.ConstructorArguments.Add((New-Object Mono.Cecil.CustomAttributeArgument($ts.String, $t[1])))
                    $td.CustomAttributes.Add($ca)
                    $mod.Types.Add($td)
                    if ($t[0] -eq 'Widget') {
                        $widget = New-Object Mono.Cecil.MethodDefinition('.ctor', $ctorAttr, $ts.Void)
                        $widget.ImplAttributes = [Mono.Cecil.MethodImplAttributes]'Runtime, InternalCall'
                        $td.Methods.Add($widget)
                    }
                }
            }
            $main = New-Object Mono.Cecil.TypeDefinition('Acme', 'Main', $cls, $ts.Object)
            $mod.Types.Add($main)
            $run = New-Object Mono.Cecil.MethodDefinition('Run', ([Mono.Cecil.MethodAttributes]'Public, Static'), $ts.Void)
            $main.Methods.Add($run)
            $il = $run.Body.GetILProcessor()
            $O = [Mono.Cecil.Cil.OpCodes]
            if ($New) { $il.Append($il.Create($O::Newobj, [Mono.Cecil.MethodReference]$widget)); $il.Append($il.Create($O::Pop)) }
            if ($NewFrom) {
                $ar = New-Object Mono.Cecil.AssemblyNameReference($NewFrom, [version]'1.0.0.0')
                $mod.AssemblyReferences.Add($ar)
                $tr = New-Object Mono.Cecil.TypeReference('Acme.Interop', 'Widget', $mod, $ar)
                $mr = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $tr); $mr.HasThis = $true
                $il.Append($il.Create($O::Newobj, [Mono.Cecil.MethodReference]$mr)); $il.Append($il.Create($O::Pop))
            }
            if ($Literal) {
                $gt = New-Object Mono.Cecil.TypeReference('System', 'Guid', $mod, $core); $gt.IsValueType = $true
                $gn = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $gt); $gn.HasThis = $true
                $gn.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ts.String)))
                $tt = New-Object Mono.Cecil.TypeReference('System', 'Type', $mod, $core)
                $get = New-Object Mono.Cecil.MethodReference('GetTypeFromCLSID', $tt, $tt)
                $get.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($gt)))
                $il.Append($il.Create($O::Ldstr, $Literal)); $il.Append($il.Create($O::Newobj, [Mono.Cecil.MethodReference]$gn))
                if ($Computer) {
                    $get.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ts.String)))
                    $get.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ts.Boolean)))
                    if ($Computer -eq 'null') { $il.Append($il.Create($O::Ldnull)) } else { $il.Append($il.Create($O::Ldstr, $Computer)) }
                    $il.Append($il.Create($O::Ldc_I4_1))
                }
                $il.Append($il.Create($O::Call, [Mono.Cecil.MethodReference]$get)); $il.Append($il.Create($O::Pop))
            }
            $il.Append($il.Create($O::Ret))
            $asm.Write((Join-Path $script:Il $Name))
            $asm.Dispose()
        }
        function Read-Acts { InModuleScope TCPK -Parameters @{ r = $script:Il } { param($r) Mock Test-TcpkDllResolveOs64 { $true }; Clear-TcpkCecilCache; $o = Get-TcpkComActivations -Path $r; Clear-TcpkCecilCache; $o } }
    }
    BeforeEach {
        $script:Il = Join-Path $script:Work ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Il -Force | Out-Null
    }
    It 'reads a literal passed to GetTypeFromCLSID' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'acme.exe' -Literal $script:A.Trim('{}').ToLowerInvariant() -Kind 'Console'
        $o = Read-Acts
        @($o.Keys) | Should -Be $script:A
        $o[$script:A][0].Basis | Should -Be 'activated'
        $o[$script:A][0].Site | Should -Be 'GetTypeFromCLSID in Main::Run'
        $o[$script:A][0].Bitness | Should -Be '64'
    }
    It 'leaves out a class that is asked for on another computer' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'acme.exe' -Literal $script:A -Kind 'Console' -Computer 'plc01'
        (Read-Acts).Count | Should -Be 0
        New-ComFixture -Name 'acme.exe' -Literal $script:A -Kind 'Console' -Computer 'null'
        (Read-Acts)[$script:A][0].Basis | Should -Be 'activated'
    }
    It 'stops reading code when the time of the check is used up, and records it' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'acme.exe' -Literal $script:A -Kind 'Console'
        $n = InModuleScope TCPK -Parameters @{ r = $script:Il } {
            param($r)
            $script:TT = @{ Calls = 0; Skips = 0 }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Test-TcpkCheckBudgetExpired { $script:TT.Calls++; $script:TT.Calls -gt 1 }    # the list of files is read in time
            Mock Add-TcpkScanSkip { if ($Kind -eq 'BudgetStopped' -and $ItemPath -like '*code of 1 module*') { $script:TT.Skips++ } }
            Clear-TcpkCecilCache
            (Get-TcpkComActivations -Path $r).Count
            Clear-TcpkCecilCache
            $script:TT.Skips
        }
        $n | Should -Be @(0, 1)
    }
    It 'tells a class that is constructed from one that is only declared, and leaves out interfaces' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'one.dll' -Guid $script:A.Trim('{}') -New
        $o = Read-Acts
        @($o.Keys) | Should -Be $script:A
        $o[$script:A][0].Basis | Should -Be 'activated'
        $o[$script:A][0].Bitness | Should -Be '' -Because 'a library runs in processes of either bitness'
        New-ComFixture -Name 'one.dll' -Guid $script:A.Trim('{}')
        (Read-Acts)[$script:A][0].Basis | Should -Be 'declared'
    }
    It 'names the assembly that constructs a class of an interop assembly' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'Acme.Interop.dll' -Guid $script:A.Trim('{}')
        New-ComFixture -Name 'acme32.exe' -NewFrom 'Acme.Interop' -Kind 'Windows' -Flags 3
        $x = @((Read-Acts)[$script:A])
        $x.Count | Should -Be 1
        $x[0].Name | Should -Be 'acme32.exe'
        $x[0].Basis | Should -Be 'activated'
        $x[0].Bitness | Should -Be '32'
    }
    It 'takes App.exe for the program of a .NET App.dll' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'app.dll' -Literal $script:A
        foreach ($n in 'app.exe', 'app.runtimeconfig.json') { [IO.File]::WriteAllText((Join-Path $script:Il $n), '{}') }
        (Read-Acts)[$script:A][0].Process | Should -Be (Join-Path $script:Il 'app.exe')
    }
    It 'reaches the finding from the assembly on disk' -Skip:(-not $script:HasCecil) {
        New-ComFixture -Name 'acme.exe' -Literal $script:A -Guid $script:B.Trim('{}') -Kind 'Console'
        $r = InModuleScope TCPK -Parameters @{ r = $script:Il } {
            param($r)
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' } }
            Clear-TcpkCecilCache
            @(Test-TcpkComOrphanedClsid -Path $r | Where-Object { $_.RuleId -eq 'comhijack.orphaned-clsid' })
            Clear-TcpkCecilCache
        }
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.Subject -eq $script:A })[0].Confidence | Should -Be 'Confirmed'
        @($r | Where-Object { $_.Subject -eq $script:B })[0].Confidence | Should -Be 'Inferred'
    }
}

Describe 'Reading the target and the registry' {
    BeforeAll {
        $script:Tree = Join-Path $script:Work 'tree'
        New-Item -ItemType Directory -Path $script:Tree -Force | Out-Null
        $g = ([guid]$script:A).ToByteArray()
        [IO.File]::WriteAllBytes((Join-Path $script:Tree 'native.exe'), [byte[]](@(0) * 100 + $g + @(0) * 20))
    }
    It 'finds a CLSID in a native image that imports <Api> from <From>' -ForEach @(
        @{ Api = 'CoCreateInstance'; From = 'ole32.dll'; Want = 1 }, @{ Api = 'CoCreateInstanceEx'; From = 'api-ms-win-core-com-l1-1-0.dll'; Want = 1 }, @{ Api = 'CoInitialize'; From = 'ole32.dll'; Want = 0 }
    ) {
        $o = InModuleScope TCPK -Parameters @{ t = $script:Tree; api = $Api; from = $From; ids = @($script:A, $script:B) } {
            param($t, $api, $from, $ids)
            $script:TT = @{ F = (Join-Path $t 'native.exe'); Api = $api; From = $from }
            Mock Get-TcpkPeFiles { [pscustomobject]@{ Name = 'native.exe'; FullName = $script:TT.F } }
            Mock Get-TcpkPeFunctionImports { [pscustomobject]@{ Imported = @{ $script:TT.From = @($script:TT.Api) }; DelayImported = @{} } }
            Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = $true } }
            Get-TcpkComNativeReferences -Path $t -Clsids $ids
        }
        $o.Count | Should -Be $Want
        if ($Want) { $o[$script:A][0].Site | Should -Be "imports $Api, CLSID at offset 0x64" }
    }
    It 'finds one of many CLSIDs in seconds, whatever bytes it has, and no mixture of two' {
        # The bytes of a regular expression class: ] - ^ \ [ and a line feed.
        $odd = New-Object guid (, [byte[]](0x5d, 0x2d, 0x5e, 0x5c, 0x5b, 0x0a, 0x00, 0x2d, 0x5d, 0x5c, 0x5e, 0x2d, 0x0d, 0x24, 0x2e, 0x7c))
        $rnd = New-Object Random 7
        $b = New-Object byte[] 16
        $many = @($odd.ToString('B').ToUpperInvariant()) + @(foreach ($i in 1..499) {
            # As CoCreateGuid makes them: version 4.
            $rnd.NextBytes($b); $b[7] = 0x40 + $b[7] % 16; $b[8] = 0x80 + $b[8] % 64
            ([guid][byte[]]$b).ToString('B').ToUpperInvariant()
        })
        $blob = New-Object byte[] 4194304
        $rnd.NextBytes($blob)
        [Array]::Copy($odd.ToByteArray(), 0, $blob, 4000001, 16)
        [Array]::Copy(([guid]$many[1]).ToByteArray(), 0, $blob, 100, 8)
        [Array]::Copy(([guid]$many[2]).ToByteArray(), 8, $blob, 108, 8)
        $file = Join-Path $script:Work 'big.exe'
        [IO.File]::WriteAllBytes($file, $blob)
        $r = InModuleScope TCPK -Parameters @{ f = $file; ids = $many } {
            param($f, $ids)
            $script:TT = @{ F = $f }
            Mock Get-TcpkPeFiles { [pscustomobject]@{ Name = 'big.exe'; FullName = $script:TT.F } }
            Mock Get-TcpkPeFunctionImports { [pscustomobject]@{ Imported = @{ 'ole32.dll' = @('CoCreateInstance') }; DelayImported = @{} } }
            Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = $true } }
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $o = Get-TcpkComNativeReferences -Path $f -Clsids $ids
            [pscustomobject]@{ Ids = @($o.Keys); Seconds = $sw.Elapsed.TotalSeconds }
        }
        $r.Ids | Should -Be $many[0]
        $r.Seconds | Should -BeLessThan 8 -Because 'trying every CLSID at every byte takes about 15 seconds for this file'
    }
    It 'reads the classes of side-by-side and package manifests' {
        $x = Join-Path $script:Work 'man'
        New-Item -ItemType Directory -Path $x -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $x 'acme.exe.manifest'), "<assembly><file name=`"srv.dll`"><comClass description=`"x`"`r`n clsid=`"$($script:A)`" threadingModel=`"Both`"/></file></assembly>")
        [IO.File]::WriteAllText((Join-Path $x 'AppxManifest.xml'), "<com:ExeServer Executable=`"a.exe`"><com:Class Id=`"$($script:B.Trim('{}').ToLowerInvariant())`"/></com:ExeServer>")
        [IO.File]::WriteAllText((Join-Path $x 'other.xml'), "<comClass clsid=`"$($script:Id)`"/>")
        $s = InModuleScope TCPK -Parameters @{ x = $x } { param($x) @(Get-TcpkComManifestClasses -Root $x) | Sort-Object }
        $s | Should -Be @($script:A, $script:B)
    }
    It 'takes GUIDs in text only when they are registered' {
        [IO.File]::WriteAllText((Join-Path $script:Tree 'acme.config'), "<a b=`"$($script:A.ToLowerInvariant())`" c=`"$($script:B)`"/>")
        $s = InModuleScope TCPK -Parameters @{ t = $script:Tree; k = $script:A } { param($t, $k) @(Get-TcpkComTextClsids -Path $t -Root $t -Known ([System.Collections.Generic.HashSet[string]]::new([string[]]@($k), [StringComparer]::OrdinalIgnoreCase))) }
        $s | Should -Be $script:A
    }
    It 'searches for <Root> with <Want>' -ForEach @(
        @{ Root = 'C:\Program Files\Acme Suite'; Want = 'Suite'; Needle = '\Acme Suite\' }, @{ Root = 'C:\Acme'; Want = 'Acme'; Needle = '\Acme\' }, @{ Root = 'C:\Program Files'; Want = ''; Needle = '' }
        @{ Root = "C:\Program Files\B$([char]0xFC)ro"; Want = "B$([char]0xFC)ro"; Needle = '' }
    ) {
        $t = @(Invoke-Com -Reg @{ r = $Root } -Run { Get-TcpkComRootTerms -Root $script:TT.Reg['r'] })[0]
        "$($t.Terms -join ',')" | Should -Be $Want
        "$($t.Needles -join ',')" | Should -Be $Needle
    }
    It 'merges the hits of one object without hiding the more severe lead' {
        $r = InModuleScope TCPK {
            $h = { param($c, $s, $k) [pscustomobject]@{ Rule = 'r'; Object = 'C:\x.dll'; Severity = $s; Confidence = $k; Boundary = $false; Clsid = $c } }
            $a = @(Merge-TcpkComHits -Hits @((& $h '{1}' 'MEDIUM' 'Confirmed'), (& $h '{2}' 'HIGH' 'Inferred'), (& $h '{3}' 'MEDIUM' 'Confirmed')))
            $b = @(Merge-TcpkComHits -Hits @((& $h '{1}' 'HIGH' 'Confirmed'), (& $h '{2}' 'HIGH' 'Inferred')))
            [pscustomobject]@{ A = $a; B = $b }
        }
        $r.A.Count | Should -Be 2
        ($r.A[0].Clsids -join ',') | Should -Be '{1},{3}'
        $r.A[0].Subject | Should -Not -Be $r.A[1].Subject
        $r.B.Count | Should -Be 1
    }
}
