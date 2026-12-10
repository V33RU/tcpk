#requires -Version 5.1
# Pester 5: Test-TcpkServiceDll (C24). svchost ServiceDll hijack surface.
#
# The live suites are Windows-only (the check reads HKLM and Windows ACLs and refuses to run
# elsewhere). The grading, missing-DLL, path and scoping suites mock the registry, ACL and file
# readers, so they run on any host. The rights-map suite is gated on whether SDDL parsing
# actually works in this runtime rather than on the platform.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')

    # Capability probe, not a platform probe: RawSecurityDescriptor is what
    # Get-TcpkSddlLowPrivGrants parses with, so if it cannot be constructed the map
    # assertions below are meaningless.
    $script:canSddl = $false
    try {
        $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('D:(A;;GA;;;BA)')
        $script:canSddl = $true
    } catch { }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path -Parent $PSScriptRoot) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:root = Join-Path ([System.IO.Path]::GetTempPath()) ("tcpk-svcdll-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:root -Force | Out-Null
    # The cmdlet reports the scope root as Get-Item(...).FullName, which is not always
    # character-identical to what GetTempPath returned (8.3 short names, casing). Assert
    # against the canonical form or the scope-label test flakes on some hosts.
    $script:rootCanon = (Get-Item -LiteralPath $script:root).FullName.TrimEnd('\', '/')

    # Call the module-private SDDL parser with one of the cmdlet's own rights maps.
    function Invoke-MapGrants {
        param([string]$Sddl, [string]$MapName)
        & (Get-Module TCPK) {
            param($s, $n)
            $m = Get-Variable -Name $n -ValueOnly
            Get-TcpkSddlLowPrivGrants -Sddl $s -RightsMap $m
        } $Sddl $MapName
    }

    # Strength of every directory grant in a real SDDL string, through the check's own logic.
    function Get-SddlDirStrength {
        param([string]$Sddl)
        InModuleScope TCPK -Parameters @{ s = $Sddl } {
            param($s)
            $l = Get-TcpkKeyAceList -Sddl $s
            if (-not $l.Ok) { throw "SDDL not parsed: $s" }
            @(Resolve-TcpkServiceDllDirGrants -Records @(Resolve-TcpkFileReplace -DirAces @($l.Aces)) | ForEach-Object { $_.Strength })
        }
    }

    # One ACE record in the Get-TcpkKeyAceList form.
    function New-Ace {
        param([string]$Sid, [int]$Mask, [string]$Type = 'allow', [switch]$InheritOnly)
        [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly }
    }

    # One service for the mocked hive. Defaults: LocalSystem, automatic, svchost-hosted,
    # REG_EXPAND_SZ value under Parameters.
    function New-Svc {
        param(
            [string]$Name, [string]$Dll, [string]$Kind = 'ExpandString', [string]$Account = 'LocalSystem',
            $Start = 2, $Type = 0x20, [string]$Image = '%SystemRoot%\System32\svchost.exe -k Vendor -p',
            [switch]$OnServiceKey, [string[]]$SubKeys = @(), [switch]$KeyDenied, [switch]$ParamsFailed
        )
        [pscustomobject]@{ Name = $Name; Dll = $Dll; Kind = $Kind; Account = $Account; Start = $Start; Type = $Type
            Image = $Image; OnServiceKey = [bool]$OnServiceKey; SubKeys = $SubKeys; KeyDenied = [bool]$KeyDenied; ParamsFailed = [bool]$ParamsFailed }
    }

    # Run the check against a mocked host.
    #   -Files   path -> 'file' | 'missing' | 'directory' | 'unreadable'   (default 'missing')
    #   -Acl     path -> ACE records, or $null for an unreadable descriptor (default: admins only)
    #   -KeyAcl  key under Services -> ACE records, or $null as above       (default: admins only)
    #   -Plant   path -> Get-TcpkPlantGrants result                         (default: no grant)
    #   -Links   path -> target of the symbolic link at that path          (default: not a link)
    #   -Drives  letter -> device target, $null for a drive table that cannot be read
    # Every path whose file, ACL or plant directory the check opens is recorded in $script:Touched.
    function Invoke-Sd {
        param([object[]]$Services, [hashtable]$Files = @{}, [hashtable]$Acl = @{}, [hashtable]$KeyAcl = @{},
              [hashtable]$Plant = @{}, [hashtable]$Links = @{}, [string]$Root = 'C:\Vendor', [switch]$Unscoped,
              [AllowNull()][hashtable]$Drives = @{
                  C = '\Device\HarddiskVolume3'; D = '\Device\HarddiskVolume5'; S = '\??\C:\src'
                  Z = '\Device\LanmanRedirector\;Z:0000000000012345\filer\apps' },
              [int]$MaxServices = 2000)
        $fx = @{ Services = $Services; Files = $Files; Acl = $Acl; KeyAcl = $KeyAcl; Plant = $Plant; Links = $Links; Root = $Root
                 Drives = $Drives; MaxServices = $MaxServices
                 Touched = (New-Object 'System.Collections.Generic.List[string]') }
        $out = InModuleScope TCPK -Parameters @{ fx = $fx; unscoped = [bool]$Unscoped } {
            param($fx, $unscoped)
            $script:TSD = $fx
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkServiceDllScopeRoot { $script:TSD.Root }
            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                    SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } }
            }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = ''; Vars = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap {
                if ($null -eq $script:TSD.Drives) { return [pscustomobject]@{ Ok = $false; Error = 'interop-unavailable'; Drives = @{} } }
                [pscustomobject]@{ Ok = $true; Error = ''; Drives = $script:TSD.Drives }
            }
            Mock Read-TcpkRegKeyRaw {
                $mk = { param($ok, $exists, $vals, $subs, $err) [pscustomobject]@{ Ok = $ok; Exists = $exists; Key = $Key; Display = $Key; View = '64'; Values = @($vals); SubKeyNames = @($subs); Error = $err } }
                $base = 'HKLM\SYSTEM\CurrentControlSet\Services'
                if ($Key -eq $base) { return (& $mk $true $true @() @($script:TSD.Services | ForEach-Object { $_.Name }) '') }
                $rel = $Key.Substring($base.Length + 1)
                $isPar = $rel.EndsWith('\Parameters')
                $name = $rel
                if ($isPar) { $name = $rel.Substring(0, $rel.Length - 11) }
                $s = @($script:TSD.Services | Where-Object { $_.Name -eq $name })[0]
                $dll = [pscustomobject]@{ Name = 'ServiceDll'; Kind = $s.Kind; Value = $s.Dll }
                if ($isPar) {
                    if ($s.ParamsFailed) { return (& $mk $false $false @() @() 'open-failed: test') }
                    if ($s.OnServiceKey) { return (& $mk $true $false @() @() '') }
                    return (& $mk $true $true @($dll) @() '')
                }
                if ($s.KeyDenied) { return (& $mk $false $true @() @() 'access-denied') }
                $vals = @([pscustomobject]@{ Name = 'ImagePath'; Kind = 'ExpandString'; Value = $s.Image })
                if ($null -ne $s.Start) { $vals += [pscustomobject]@{ Name = 'Start'; Kind = 'DWord'; Value = [int]$s.Start } }
                if ($null -ne $s.Type) { $vals += [pscustomobject]@{ Name = 'Type'; Kind = 'DWord'; Value = [int]$s.Type } }
                if ($s.Account) { $vals += [pscustomobject]@{ Name = 'ObjectName'; Kind = 'String'; Value = $s.Account } }
                $subs = @($s.SubKeys)
                if ($s.OnServiceKey) { $vals += $dll } else { $subs += 'Parameters' }
                return (& $mk $true $true $vals $subs '')
            }
            Mock Get-TcpkServiceDllLinkTarget { "$($script:TSD.Links[$Path])" }
            Mock Get-TcpkServiceDllFileState {
                $script:TSD.Touched.Add($Path)
                if ($script:TSD.Files.ContainsKey($Path)) { return $script:TSD.Files[$Path] }
                return 'missing'
            }
            $admins = [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-544'; Mask = 0x10000000; InheritOnly = $false }
            $script:TSD.Admins = $admins
            Mock Get-TcpkFileAceList {
                $script:TSD.Touched.Add($Path)
                if ($script:TSD.Acl.ContainsKey($Path)) {
                    if ($null -eq $script:TSD.Acl[$Path]) { return [pscustomobject]@{ Ok = $false; Aces = @() } }
                    return [pscustomobject]@{ Ok = $true; Aces = @($script:TSD.Acl[$Path]) }
                }
                [pscustomobject]@{ Ok = $true; Aces = @($script:TSD.Admins) }
            }
            Mock Read-TcpkRegKeySddl { [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = '64'; Sddl = $Key; Error = '' } }
            Mock Get-TcpkKeyAceList {
                $rel = $Sddl.Substring('HKLM\SYSTEM\CurrentControlSet\Services\'.Length)
                if ($script:TSD.KeyAcl.ContainsKey($rel) -and $null -eq $script:TSD.KeyAcl[$rel]) { return [pscustomobject]@{ Ok = $false; Aces = @() } }
                if ($script:TSD.KeyAcl.ContainsKey($rel)) { return [pscustomobject]@{ Ok = $true; Aces = @($script:TSD.KeyAcl[$rel]) } }
                [pscustomobject]@{ Ok = $true; Aces = @($script:TSD.Admins) }
            }
            Mock Get-TcpkPlantGrants {
                $script:TSD.Touched.Add($Path)
                if ($script:TSD.Plant.ContainsKey($Path)) { return $script:TSD.Plant[$Path] }
                [pscustomobject]@{ Ok = $true; Anchor = 'C:\Vendor'; Needed = 'WriteData/AddFile'; Grants = @() }
            }
            try {
                $cap = $fx.MaxServices
                if ($unscoped) { @(Test-TcpkServiceDll -MaxServices $cap) } else { @(Test-TcpkServiceDll -Path 'C:\Vendor' -MaxServices $cap) }
            } finally { $script:TSD = $null }
        }
        $script:Touched = @($fx.Touched)
        return @($out)
    }

    function Get-Rule {
        param([object[]]$Findings, [string]$RuleId)
        @($Findings | Where-Object { $_.RuleId -eq $RuleId })
    }

    $script:BU = 'S-1-5-32-545'
    $script:AU = 'S-1-5-11'
    $script:WDsid = 'S-1-1-0'
    $script:Dll = 'C:\Vendor\svc.dll'
    $script:Dir = 'C:\Vendor'

    function Get-MapValues {
        param([string]$MapName)
        & (Get-Module TCPK) {
            param($n)
            @((Get-Variable -Name $n -ValueOnly).Values | ForEach-Object { [int]$_ })
        } $MapName
    }
}
AfterAll {
    if ($script:root) { Remove-Item -LiteralPath $script:root -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Test-TcpkServiceDll command surface' {
    It 'is exported with the attribution and bound parameters' {
        $cmd = Get-Command Test-TcpkServiceDll -ErrorAction Stop
        $cmd.Parameters.Keys | Should -Contain 'Path'
        $cmd.Parameters.Keys | Should -Contain 'MaxServices'
    }

    It 'does not throw when invoked' {
        { Test-TcpkServiceDll -Path $script:root -WarningAction SilentlyContinue } | Should -Not -Throw
    }

    It 'documents the limitations the code actually has' {
        # Docstring drift is the defect class that bites this check hardest: the help is what
        # an analyst reads before deciding whether a clean result means anything. Each string
        # below corresponds to a real behaviour of the code, so if one is deleted from the
        # help while the behaviour stays, this fails.
        $src = Get-Content -LiteralPath (Get-Command Test-TcpkServiceDll).ScriptBlock.File -Raw
        $help = [regex]::Match($src, '(?s)<#.*?#>').Value
        $help | Should -Not -BeNullOrEmpty
        foreach ($claim in @(
            'UNDER-REPORTING',      # only well-known low-priv SIDs are matched
            'inherit-only are ignored', # InheritOnly ACEs do not apply to the object
            'ACE order is not modelled', # explicit allow over inherited deny is missed
            'not a rooted path',    # unrooted ServiceDll counted, not reported
            'does not exist on disk', # reported only when a standard user can create it
            'unverified=',          # what keeps a finding from being Confirmed
            'Nothing on a share is opened', # network paths are classified from text
            'CurrentControlSet',    # other control sets and offline hives are not read
            'WALK TRUNCATED',       # -MaxServices cut the walk short
            '32-bit'                # WOW64 refusal
        )) {
            $help | Should -BeLike "*$claim*" -Because "the help must still state: $claim"
        }
    }

    It 'uses only ASCII in source and help' {
        $src = Get-Content -LiteralPath (Get-Command Test-TcpkServiceDll).ScriptBlock.File -Raw
        @([regex]::Matches($src, '[^\x00-\x7F]')).Count | Should -Be 0
    }
}

Describe 'Test-TcpkServiceDll enumeration' -Skip:(-not $script:isWin) {
    # One machine-wide run, reused. Each call reads every service key and Get-Acls every
    # resolved DLL, directory and key; running it once per It made the suite do that work
    # three times over for assertions on the same object.
    BeforeAll {
        $script:wide     = @(Test-TcpkServiceDll -WarningAction SilentlyContinue)
        $script:wideEnum = @($script:wide | Where-Object { $_.RuleId -eq 'servicedll.enumerated' })
    }

    It 'always emits a coverage record so silence is never a clean result' {
        $script:wideEnum.Count | Should -Be 1
        $script:wideEnum[0].Severity | Should -Be 'INFO'
        $script:wideEnum[0].Module   | Should -Be 'os'
        $script:wideEnum[0].Evidence | Should -Match 'service keys present=\d+'
        $script:wideEnum[0].Evidence | Should -Match 'service keys read=\d+'
        $script:wideEnum[0].Evidence | Should -Match 'with a ServiceDll value=\d+'
        $script:wideEnum[0].Evidence | Should -Match 'ACL checks attempted=\d+, denied=\d+'
    }

    It 'finds ServiceDll values on a normal Windows install' {
        # Every supported Windows build ships svchost-hosted services (Dhcp, Dnscache,
        # Schedule, ...). A zero here means the reader never worked, not that the machine
        # is clean, so this asserts the check is actually looking at something.
        $m = [regex]::Match($script:wideEnum[0].Evidence, 'with a ServiceDll value=(\d+)')
        $m.Success | Should -BeTrue
        [int]$m.Groups[1].Value | Should -BeGreaterThan 0
    }

    It 'labels an unscoped run as machine-wide' {
        $script:wideEnum[0].Evidence | Should -Match 'scope=machine-wide'
    }

    It 'does not falsely skip the whole hive when some service subkeys are unreadable' {
        # A single access-denied subkey is a NON-terminating error. If the enumerator ever
        # goes back to -ErrorAction Stop, the readable keys are discarded and the check
        # emits 'Service registry hive could not be enumerated' instead of any coverage.
        @($script:wide | Where-Object { $_.Title -eq 'Service registry hive could not be enumerated' }).Count |
            Should -Be 0
        $m = [regex]::Match($script:wideEnum[0].Evidence, 'service keys present=(\d+)')
        [int]$m.Groups[1].Value | Should -BeGreaterThan 0
    }

    It 'reports the sample as a sample and never as a count' {
        # The capped list must not be readable as a total: the exact figure lives in
        # 'in scope and resolving to a file=N' and the ellipsis names the cap explicitly.
        $ev = $script:wideEnum[0].Evidence
        $ev | Should -Match 'in scope and resolving to a file=\d+'
        $m  = [regex]::Match($ev, 'in scope and resolving to a file=(\d+)')
        if ([int]$m.Groups[1].Value -gt 15) {
            $ev | Should -Match 'sample capped at 15 of \d+'
        }
    }
}

Describe 'Test-TcpkServiceDll attribution scoping' -Skip:(-not $script:isWin) {
    BeforeAll {
        $script:scoped     = @(Test-TcpkServiceDll -Path $script:root -WarningAction SilentlyContinue)
        $script:scopedEnum = @($script:scoped | Where-Object { $_.RuleId -eq 'servicedll.enumerated' })[0]
    }

    It 'reports nothing writable when -Path is a tree that holds no service DLL' {
        @($script:scoped | Where-Object { $_.RuleId -eq 'servicedll.writable' }).Count | Should -Be 0
        @($script:scoped | Where-Object { $_.RuleId -eq 'servicedll.key-writable' }).Count | Should -Be 0
    }

    It 'records the scope root and an in-scope count of zero for an unrelated tree' {
        $script:scopedEnum.Evidence | Should -Match ([regex]::Escape("scope=restricted to $script:rootCanon"))
        $script:scopedEnum.Evidence | Should -Match 'in scope and resolving to a file=0'
    }

    It 'still counts the machine-wide surface while scoped, so scoping is visible not silent' {
        $m = [regex]::Match($script:scopedEnum.Evidence, 'with a ServiceDll value=(\d+)')
        [int]$m.Groups[1].Value | Should -BeGreaterThan 0
    }

    It 'emits a Skipped finding rather than silence when -Path does not exist' {
        $missing = Join-Path $script:root ('nope-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $r = @(Test-TcpkServiceDll -Path $missing -WarningAction SilentlyContinue)
        $s = @($r | Where-Object { $_.Confidence -eq 'Skipped' })
        $s.Count | Should -Be 1
        $s[0].RuleId | Should -Be 'servicedll.unreadable'
        # Must land in the OsIntegration bucket. New-TcpkSkippedFinding hardcodes
        # -Module 'runtime', so using it here would file the non-run record under the wrong
        # module and leave 'os' with no record that the check refused to run.
        $s[0].Module | Should -Be 'os'
        @($r | Where-Object { $_.RuleId -eq 'servicedll.enumerated' }).Count | Should -Be 0
    }

    It 'honours MaxServices as a hard cap on the walk' {
        $f = @(Test-TcpkServiceDll -MaxServices 5 -WarningAction SilentlyContinue |
            Where-Object { $_.RuleId -eq 'servicedll.enumerated' })[0]
        $m = [regex]::Match($f.Evidence, 'service keys read=(\d+)')
        [int]$m.Groups[1].Value | Should -BeLessOrEqual 5
    }

    It 'says WALK TRUNCATED when the cap cut the walk short, so a partial run is not read as clean' {
        # Every Windows install has far more than 5 service keys, so this always truncates.
        $f = @(Test-TcpkServiceDll -MaxServices 5 -WarningAction SilentlyContinue |
            Where-Object { $_.RuleId -eq 'servicedll.enumerated' })[0]
        $f.Evidence | Should -Match 'WALK TRUNCATED'
        $f.Title    | Should -Match 'WALK TRUNCATED'
        $f.Fix      | Should -Match 'Re-run with -MaxServices'
        # present > read is the whole point: read alone cannot be told from a full walk.
        $present = [int][regex]::Match($f.Evidence, 'service keys present=(\d+)').Groups[1].Value
        $read    = [int][regex]::Match($f.Evidence, 'service keys read=(\d+)').Groups[1].Value
        $present | Should -BeGreaterThan $read
    }
}

# The maps are the false-positive boundary of this check. Get-TcpkSddlLowPrivGrants ORs every
# map value into one danger mask, so a single composite constant (FILE_ALL_ACCESS,
# KEY_ALL_ACCESS) would drag the READ bits in with it and flag every read-only ACE on the
# machine. These tests pin that behaviour.
Describe 'ServiceDll rights maps reject benign ACEs' -Skip:(-not $script:canSddl) {
    It 'defines all three maps with content' {
        # A map that silently went missing or empty would make Get-TcpkSddlLowPrivGrants OR
        # up a danger mask of 0, which matches nothing: the check would report clean on a
        # world-writable machine. Assert the maps exist before asserting what is in them.
        foreach ($n in @('TcpkServiceDllFileRights', 'TcpkServiceDllDirRights', 'TcpkServiceDllKeyRights')) {
            @(Get-MapValues $n).Count | Should -BeGreaterThan 0 -Because "$n must not be empty"
        }
    }

    It 'never lists a composite ALL_ACCESS constant that would carry read bits' {
        Get-MapValues 'TcpkServiceDllFileRights' | Should -Not -Contain 0x1F01FF
        Get-MapValues 'TcpkServiceDllDirRights'  | Should -Not -Contain 0x1F01FF
        Get-MapValues 'TcpkServiceDllKeyRights'  | Should -Not -Contain 0xF003F
    }

    It 'carries GENERIC_ALL and GENERIC_WRITE in every map' {
        # SDDL writes full control as GA and write as GW. Both bits sit outside the
        # FILE_ALL_ACCESS / KEY_ALL_ACCESS numeric ranges, so dropping them from a map would
        # silently miss the most common way a full-control ACE is actually written.
        foreach ($n in @('TcpkServiceDllFileRights', 'TcpkServiceDllDirRights', 'TcpkServiceDllKeyRights')) {
            Get-MapValues $n | Should -Contain 0x10000000 -Because "$n needs GENERIC_ALL (SDDL GA)"
            Get-MapValues $n | Should -Contain 0x40000000 -Because "$n needs GENERIC_WRITE (SDDL GW)"
        }
    }

    It 'excludes the write bits that cannot change DLL content' {
        # FILE_WRITE_EA (0x10) and FILE_WRITE_ATTRIBUTES (0x100) are write-class but change
        # no byte of the DLL. They are on the default ACL of ordinary directories, so listing
        # them would flag benign trees.
        foreach ($n in @('TcpkServiceDllFileRights', 'TcpkServiceDllDirRights')) {
            Get-MapValues $n | Should -Not -Contain 0x10  -Because "$n must not list FILE_WRITE_EA"
            Get-MapValues $n | Should -Not -Contain 0x100 -Because "$n must not list FILE_WRITE_ATTRIBUTES"
        }
        # 0x116 = WRITE_DATA | APPEND | WRITE_EA | WRITE_ATTRIBUTES on a file: only the
        # WRITE_DATA bit may be reported.
        $g = @(Invoke-MapGrants 'D:(A;;0x000116;;;BU)' 'TcpkServiceDllFileRights')
        $g.Count | Should -Be 1
        @($g[0].Granted).Count | Should -Be 1
        $g[0].Granted | Should -Contain 'WRITE_DATA'
    }

    It 'ignores the read-and-execute grant Users holds on every system DLL' {
        # 0x1200A9 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE for BUILTIN\Users.
        @(Invoke-MapGrants 'D:(A;;FA;;;BA)(A;;0x1200a9;;;BU)' 'TcpkServiceDllFileRights').Count | Should -Be 0
    }

    It 'ignores an append-only grant on the DLL file' {
        # FILE_APPEND_DATA cannot redirect execution in a mapped PE, so it must not read as
        # "the DLL is replaceable".
        @(Invoke-MapGrants 'D:(A;;0x000004;;;BU)' 'TcpkServiceDllFileRights').Count | Should -Be 0
    }

    It 'flags a real write grant on the DLL file' {
        $g = @(Invoke-MapGrants 'D:(A;;0x120116;;;BU)' 'TcpkServiceDllFileRights')
        $g.Count | Should -Be 1
        $g[0].Sid | Should -Be 'S-1-5-32-545'
        $g[0].Granted | Should -Contain 'WRITE_DATA'
        $g[0].Granted | Should -Not -Contain 'DELETE'
    }

    It 'ignores FILE_ADD_SUBDIRECTORY on the DLL directory' {
        # The default ACL on C:\ grants Users "create folders / append data". Treating that
        # as a plant would flag the parent of anything installed at the root of a volume.
        @(Invoke-MapGrants 'D:(A;;0x000004;;;BU)' 'TcpkServiceDllDirRights').Count | Should -Be 0
    }

    It 'flags FILE_ADD_FILE and FILE_DELETE_CHILD on the DLL directory' {
        $add = @(Invoke-MapGrants 'D:(A;;0x000002;;;BU)' 'TcpkServiceDllDirRights')
        $add.Count | Should -Be 1
        $add[0].Granted | Should -Contain 'ADD_FILE'
        $add[0].Granted | Should -Not -Contain 'DELETE_CHILD'

        $del = @(Invoke-MapGrants 'D:(A;;0x000040;;;BU)' 'TcpkServiceDllDirRights')
        $del.Count | Should -Be 1
        $del[0].Granted | Should -Contain 'DELETE_CHILD'
        $del[0].Granted | Should -Not -Contain 'ADD_FILE'
    }

    It 'ignores KEY_READ on the service key' {
        @(Invoke-MapGrants 'D:(A;;KR;;;BU)' 'TcpkServiceDllKeyRights').Count | Should -Be 0
    }

    It 'flags KEY_WRITE on the service key' {
        $g = @(Invoke-MapGrants 'D:(A;;KW;;;BU)' 'TcpkServiceDllKeyRights')
        $g.Count | Should -Be 1
        $g[0].Granted | Should -Contain 'KEY_SET_VALUE'
        $g[0].Granted | Should -Contain 'KEY_CREATE_SUB_KEY'
    }

    It 'flags a generic-form GA ace, which KEY_ALL_ACCESS alone would miss' {
        # SDDL writes full control as "GA" (0x10000000). That bit is not inside 0xF003F, so
        # the map carries GENERIC_ALL explicitly.
        $g = @(Invoke-MapGrants 'D:(A;;GA;;;BU)' 'TcpkServiceDllKeyRights')
        $g.Count | Should -Be 1
        $g[0].Granted | Should -Contain 'GENERIC_ALL'
    }

    It 'separates the rights that reach the existing DLL from the ones that only plant next to it' {
        # This is the MEDIUM/HIGH split in the directory branch of the check, from a real
        # descriptor. ADD_FILE and GENERIC_WRITE cannot overwrite an existing file (plant);
        # WRITE_DAC, WRITE_OWNER, GENERIC_ALL and DELETE_CHILD with ADD_FILE do (replace).
        @(Get-SddlDirStrength 'D:(A;;GW;;;BU)') | Should -Be @('plant')
        @(Get-SddlDirStrength 'D:(A;;0x000002;;;BU)') | Should -Be @('plant')
        @(Get-SddlDirStrength 'D:(A;;GA;;;BU)') | Should -Be @('replace')
        @(Get-SddlDirStrength 'D:(A;;WD;;;BU)') | Should -Be @('replace')
        @(Get-SddlDirStrength 'D:(A;;0x000042;;;BU)') | Should -Be @('replace')
        @(Get-SddlDirStrength 'D:(A;;0x000040;;;BU)').Count | Should -Be 0 -Because 'DELETE_CHILD alone only removes the DLL'
    }

    It 'ignores the inherit-only half of an inheritable generic grant and keeps the effective half' {
        @(Get-SddlDirStrength 'D:(A;OICIIO;GW;;;AU)').Count | Should -Be 0
        @(Get-SddlDirStrength 'D:(A;OICIIO;GA;;;AU)').Count | Should -Be 0
        @(Get-SddlDirStrength 'D:(A;OICI;0x1301bf;;;AU)') | Should -Be @('plant') -Because 'Modify carries ADD_FILE but not DELETE_CHILD'
        @(Get-SddlDirStrength 'D:(D;;0x000002;;;WD)(A;;GW;;;BU)').Count | Should -Be 0
    }

    It 'reads a NULL DACL as full control for everyone' {
        @(Get-SddlDirStrength 'D:NO_ACCESS_CONTROL') | Should -Be @('replace')
    }

    It 'ignores full control held only by Administrators and SYSTEM' {
        foreach ($map in @('TcpkServiceDllFileRights', 'TcpkServiceDllDirRights', 'TcpkServiceDllKeyRights')) {
            @(Invoke-MapGrants 'D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;S-1-5-80-0)' $map).Count |
                Should -Be 0 -Because "$map must only report low-privilege principals"
        }
    }
}

# ---------------------------------------------------------------------------------------
# Mocked host: which grants are a finding.
# ---------------------------------------------------------------------------------------
Describe 'ServiceDll file and directory grants' {
    BeforeAll {
        $script:svc = New-Svc -Name 'VendorSvc' -Dll $script:Dll
        $script:files = @{ $script:Dll = 'file' }
    }

    It 'reports a writable DLL of a LocalSystem service as HIGH, Confirmed, with the boundary' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dll = (New-Ace $script:BU 0x1301bf) }
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].File | Should -Be $script:Dll
        $w[0].AttributionBasis | Should -Be 'established-footprint'
        foreach ($t in 'item=file', 'account=LocalSystem', 'start=auto', 'start-needs=reboot-or-service-restart',
                       'loader=service:VendorSvc:LocalSystem', 'loader-class=system', 'boundary=true') {
            $w[0].Evidence | Should -BeLike "*$t*"
        }
        $w[0].Evidence | Should -Not -BeLike '*unverified=*'
    }

    It 'ignores an inherit-only grant on the directory (the generic half Windows splits off)' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dir = @(
            (New-Ace $script:AU 0x40000000 -InheritOnly), (New-Ace $script:AU 0x10000000 -InheritOnly)) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
    }

    It 'still reports the effective half of the same inheritable grant' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dir = @(
            (New-Ace $script:AU 0x40000000 -InheritOnly), (New-Ace $script:AU 0x120116)) }
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Evidence | Should -BeLike '*ADD_FILE*'
        $w[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }

    It 'subtracts a deny that covers every standard user, after mapping generic bits' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{
            $script:Dll = @((New-Ace $script:WDsid 0x40000000 -Type 'deny'), (New-Ace $script:BU 0x2))
            $script:Dir = @((New-Ace $script:BU 0x2 -Type 'deny'), (New-Ace $script:BU 0x40000000)) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
    }

    It 'does not let an inherit-only deny, or a deny to Domain Users, cancel a grant to Users' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dll = @(
            (New-Ace $script:WDsid 0x2 -Type 'deny' -InheritOnly), (New-Ace 'S-1-5-21-1-2-3-513' 0x2 -Type 'deny'), (New-Ace $script:BU 0x2)) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 1
    }

    It 'does not report DELETE on the file alone' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dll = (New-Ace $script:BU 0x10000) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
    }

    It 'reports DELETE on the file as a replacement when a standard user can also add files' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{
            $script:Dll = (New-Ace $script:BU 0x10000); $script:Dir = (New-Ace $script:AU 0x2) }
        $w = @(Get-Rule $f 'servicedll.writable' | Where-Object { $_.File -eq $script:Dll })
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Evidence | Should -BeLike '*how=delete-and-recreate*'
        # ADD_FILE on the directory stays its own, lower finding.
        $d = @(Get-Rule $f 'servicedll.writable' | Where-Object { $_.File -eq $script:Dir })
        $d.Count | Should -Be 1
        $d[0].Severity | Should -Be 'MEDIUM'
    }

    It 'does not pair a Guests DELETE with an ADD_FILE held by Users' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{
            $script:Dll = (New-Ace 'S-1-5-32-546' 0x10000); $script:Dir = (New-Ace $script:BU 0x2) }
        @(Get-Rule $f 'servicedll.writable' | Where-Object { $_.File -eq $script:Dll }).Count | Should -Be 0
    }

    It 'does not report DELETE_CHILD on the directory alone' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dir = (New-Ace $script:BU 0x40) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
    }

    It 'reports <Name> on the directory as HIGH' -ForEach @(
        @{ Name = 'DELETE_CHILD with ADD_FILE'; Mask = 0x42 }
        @{ Name = 'WRITE_DAC'; Mask = 0x40000 }
        @{ Name = 'WRITE_OWNER'; Mask = 0x80000 }
        @{ Name = 'GENERIC_ALL'; Mask = 0x10000000 }
    ) {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dir = (New-Ace $script:BU $Mask) }
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Evidence | Should -BeLike "*item=dir*plant-dir=$($script:Dir)*boundary=true*"
    }

    It 'counts an unreadable descriptor as denied, never as clean' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dll = $null; $script:Dir = $null }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*ACL checks attempted=4, denied=2*'
        (Get-Rule $f 'servicedll.unreadable').Count | Should -Be 0 -Because 'the key descriptors were read'
    }

    It 'adds a skipped record when no descriptor at all could be read' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -Acl @{ $script:Dll = $null; $script:Dir = $null } -KeyAcl @{ 'VendorSvc' = $null; 'VendorSvc\Parameters' = $null }
        $u = Get-Rule $f 'servicedll.unreadable'
        $u.Count | Should -Be 1
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -BeLike '*any of the 4 objects examined*'
    }
}

# The one function that reads a file or directory descriptor. Get-Acl does not exist off Windows,
# so it is stubbed in module scope; on Windows the stub shadows the real cmdlet.
Describe 'ServiceDll file descriptor reader' {
    BeforeAll {
        function Read-StubAces {
            param([scriptblock]$Acl)
            InModuleScope TCPK -Parameters @{ acl = $Acl } {
                param($acl)
                $script:TSD_Acl = $acl
                function Get-Acl { [CmdletBinding()] param([string]$LiteralPath) & $script:TSD_Acl $LiteralPath }
                Mock Get-TcpkKeyAceList { [pscustomobject]@{ Ok = [bool]$Sddl; Aces = @([pscustomobject]@{ Type = 'allow'; Sid = "$Sddl"; Mask = 2; InheritOnly = $false }) } }
                Get-TcpkFileAceList -Path 'C:\Vendor\svc.dll'
            }
        }
    }

    It 'hands the SDDL of the path to the ACE parser' {
        $r = Read-StubAces { param($x) [pscustomobject]@{ Sddl = "sddl-of-$x" } }
        $r.Ok | Should -BeTrue
        $r.Aces[0].Sid | Should -Be 'sddl-of-C:\Vendor\svc.dll'
    }

    It 'is not Ok when <Case>' -ForEach @(
        @{ Case = 'Get-Acl is denied'; Acl = { throw (New-Object System.UnauthorizedAccessException 'denied') } }
        @{ Case = 'Get-Acl returns nothing'; Acl = { $null } }
        @{ Case = 'the descriptor has no SDDL'; Acl = { [pscustomobject]@{ Sddl = '' } } }
    ) {
        (Read-StubAces $Acl).Ok | Should -BeFalse
    }
}

Describe 'ServiceDll severity follows the service' {
    BeforeAll {
        $script:files = @{ $script:Dll = 'file' }
        $script:fileAcl = @{ $script:Dll = (New-Ace $script:BU 0x2) }
    }

    It 'grades <Case> as <Sev> / <Conf>' -ForEach @(
        @{ Case = 'LocalService, demand start'; Svc = @{ Account = 'NT AUTHORITY\LocalService'; Start = 3 }; Sev = 'HIGH'; Conf = 'Confirmed'; Has = @('account=LocalService', 'loader-class=service-account', 'start=demand', 'start-needs=trigger-or-start-right', 'boundary=true'); Not = @('unverified=') }
        @{ Case = 'a named account'; Svc = @{ Account = '.\svcvendor' }; Sev = 'HIGH'; Conf = 'Confirmed'; Has = @('loader-class=service-account', 'boundary=true'); Not = @() }
        @{ Case = 'no ObjectName (LocalSystem by default)'; Svc = @{ Account = '' }; Sev = 'HIGH'; Conf = 'Confirmed'; Has = @('account=LocalSystem', 'loader-class=system'); Not = @() }
        @{ Case = 'a disabled service'; Svc = @{ Start = 4 }; Sev = 'MEDIUM'; Conf = 'Confirmed'; Has = @('start=disabled', 'start-needs=administrator-enables-service'); Not = @('boundary=true') }
        @{ Case = 'a per-user service'; Svc = @{ Account = ''; Type = 0x60 }; Sev = 'LOW'; Conf = 'Confirmed'; Has = @('account=logged-on user', 'loader-class=none-found'); Not = @('boundary=true') }
        @{ Case = 'a host that is not svchost'; Svc = @{ Image = 'C:\Vendor\host.exe' }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=host-not-svchost'); Not = @('boundary=true') }
        @{ Case = 'a svchost.exe outside the Windows directory'; Svc = @{ Image = 'C:\Vendor\svchost.exe -k x' }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=host-not-svchost'); Not = @('boundary=true') }
        @{ Case = 'a service key that cannot be read'; Svc = @{ KeyDenied = $true }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('loader-class=unknown', 'unverified=service-key-not-read'); Not = @('boundary=true') }
        @{ Case = 'a value on the service key'; Svc = @{ OnServiceKey = $true }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=servicedll-on-service-key'); Not = @('boundary=true') }
        @{ Case = 'a REG_SZ value'; Svc = @{ Kind = 'String' }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=servicedll-not-expand-sz'); Not = @('boundary=true') }
        @{ Case = 'no start type'; Svc = @{ Start = $null }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('start=unknown', 'unverified=start-type'); Not = @('boundary=true') }
        @{ Case = 'a driver type'; Svc = @{ Type = 1 }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=not-a-win32-service-type'); Not = @('boundary=true') }
        @{ Case = 'no service type'; Svc = @{ Type = $null }; Sev = 'HIGH'; Conf = 'Inferred'; Has = @('unverified=not-a-win32-service-type'); Not = @('boundary=true') }
    ) {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll @Svc) -Files $script:files -Acl $script:fileAcl
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be $Sev
        $w[0].Confidence | Should -Be $Conf
        foreach ($t in $Has) { $w[0].Evidence | Should -BeLike "*$t*" }
        foreach ($t in $Not) { $w[0].Evidence | Should -Not -BeLike "*$t*" }
    }

    It 'grades ADD_FILE beside the DLL of a disabled service as LOW' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll -Start 4) -Files $script:files -Acl @{ $script:Dir = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.writable')[0].Severity | Should -Be 'LOW'
    }

    It 'names the most severe of the services that share a directory, whatever the key order' {
        $svcs = @(
            (New-Svc -Name 'AaaDisabled' -Dll 'C:\Vendor\a.dll' -Start 4)
            (New-Svc -Name 'ZzzLive' -Dll 'C:\Vendor\z.dll' -Start 2)
        )
        $f = Invoke-Sd -Services $svcs -Files @{ 'C:\Vendor\a.dll' = 'file'; 'C:\Vendor\z.dll' = 'file' } -Acl @{ $script:Dir = (New-Ace $script:BU 0x10000000) }
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'HIGH'
        $w[0].Title | Should -BeLike '*ZzzLive*'
        $w[0].Evidence | Should -BeLike '*2 services share this one*'
    }

    It 'keeps a Confirmed result next to a more severe lead on the same <Item>, whatever the key order' -ForEach @(
        @{ Item = 'directory'; ProvenDll = 'C:\Vendor\a.dll'; LeadDll = 'C:\Vendor\b.dll'; Object = 'C:\Vendor' }
        @{ Item = 'file'; ProvenDll = 'C:\Vendor\svc.dll'; LeadDll = 'C:\Vendor\svc.dll'; Object = 'C:\Vendor\svc.dll' }
    ) {
        $proven = New-Svc -Name 'ProvenSvc' -Dll $ProvenDll -Start 4
        $lead = New-Svc -Name 'LeadSvc' -Dll $LeadDll -Kind 'String'
        $present = @{}
        foreach ($x in $ProvenDll, $LeadDll) { $present[$x] = 'file' }
        foreach ($svcs in @(, @($proven, $lead)), @(, @($lead, $proven))) {
            $f = Invoke-Sd -Services $svcs[0] -Files $present -Acl @{ $Object = (New-Ace $script:AU 0x10000000) }
            $w = Get-Rule $f 'servicedll.writable'
            $w.Count | Should -Be 2
            $c = @($w | Where-Object { $_.Confidence -eq 'Confirmed' })
            $c.Count | Should -Be 1
            $c[0].Severity | Should -Be 'MEDIUM'
            $c[0].Title | Should -BeLike '*ProvenSvc*'
            $c[0].Evidence | Should -BeLike '*LeadSvc*reported separately*'
            $i = @($w | Where-Object { $_.Confidence -eq 'Inferred' })
            $i.Count | Should -Be 1
            $i[0].Severity | Should -Be 'HIGH'
            $i[0].Title | Should -BeLike '*LeadSvc*'
            $i[0].Evidence | Should -BeLike '*ProvenSvc*reported separately*'
            # The audit folds findings with the same subject, dimension and value: both must survive.
            $after = InModuleScope TCPK -Parameters @{ w = $w } { param($w) @($w | Invoke-TcpkRedundancyCorrelation) }
            @($after).Count | Should -Be 2
        }
    }

    It 'does not add a lead that is no more severe than the Confirmed result on the same object' {
        $svcs = @((New-Svc -Name 'LeadSvc' -Dll $script:Dll -Kind 'String'), (New-Svc -Name 'ProvenSvc' -Dll $script:Dll))
        $w = Get-Rule (Invoke-Sd -Services $svcs -Files $script:files -Acl $script:fileAcl) 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Confidence | Should -Be 'Confirmed'
        $w[0].Title | Should -BeLike '*ProvenSvc*'
        $w[0].Evidence | Should -BeLike '*2 services share this one*'
    }
}

# Windows itself lets BUILTIN\Users create files and folders below ProgramData and Windows\Temp, and
# lets standard users create folders (on data volumes also files) in a volume root. The text may name
# that default as the cause only for a grant that matches it.
Describe 'ServiceDll text names the Windows default only for a grant that is the default' {
    It 'says default=<Default> for <Case>' -ForEach @(
        @{ Case = 'Users create files and folders below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-5-32-545'; Mask = 0x1201BF; Default = $true }
        @{ Case = 'Users create files below Windows\Temp'; Dir = 'C:\Windows\Temp\V'; Sid = 'S-1-5-32-545'; Mask = 0x100026; Default = $true }
        @{ Case = 'Authenticated Users Modify on the root of a data volume'; Dir = 'D:\'; Sid = 'S-1-5-11'; Mask = 0x1301BF; Default = $true }
        @{ Case = 'Everyone full control below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-1-0'; Mask = 0x1F01FF; Default = $false }
        @{ Case = 'Everyone create files below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-1-0'; Mask = 0x2; Default = $false }
        @{ Case = 'Authenticated Users create files below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-5-11'; Mask = 0x116; Default = $false }
        @{ Case = 'Users DELETE_CHILD below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-5-32-545'; Mask = 0x1201FF; Default = $false }
        @{ Case = 'Users WRITE_DAC below ProgramData'; Dir = 'C:\ProgramData\V'; Sid = 'S-1-5-32-545'; Mask = 0x1601BF; Default = $false }
        @{ Case = 'Users create files in a folder that only starts like ProgramData'; Dir = 'C:\ProgramDataX\V'; Sid = 'S-1-5-32-545'; Mask = 0x116; Default = $false }
        @{ Case = 'Authenticated Users create files on the Windows volume root'; Dir = 'C:\'; Sid = 'S-1-5-11'; Mask = 0x6; Default = $false }
        @{ Case = 'Everyone create files on the root of a data volume'; Dir = 'D:\'; Sid = 'S-1-1-0'; Mask = 0x6; Default = $false }
        @{ Case = 'Users create files in an ordinary directory'; Dir = 'C:\Vendor'; Sid = 'S-1-5-32-545'; Mask = 0x116; Default = $false }
    ) {
        $dll = $Dir.TrimEnd('\') + '\svc.dll'
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $dll) -Root $Dir.TrimEnd('\') -Files @{ $dll = 'file' } -Acl @{ $Dir = (New-Ace $Sid $Mask) }
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Description.Contains('NOTE:') | Should -Be $Default -Because $w[0].Description
        if ($Default) { $w[0].Description | Should -BeLike '*matches*Windows*default*' }
    }

    It 'applies the same rule to a missing DLL: default=<Default> for <Case>' -ForEach @(
        @{ Case = 'the ProgramData default'; Anchor = 'C:\ProgramData\V'; Aces = @(, @('S-1-5-32-545', 0x1201BF)); Default = $true }
        @{ Case = 'the folder right on the Windows volume root'; Anchor = 'C:\'; Aces = @(, @('S-1-5-11', 0x4)); Default = $true }
        @{ Case = 'Everyone full control'; Anchor = 'C:\ProgramData\V'; Aces = @(, @('S-1-1-0', 0x1F01FF)); Default = $false }
        @{ Case = 'the default next to a grant Windows does not set'; Anchor = 'C:\ProgramData\V'; Aces = @(@('S-1-5-32-545', 0x1201BF), @('S-1-1-0', 0x1F01FF)); Default = $false }
        @{ Case = 'the default next to a read grant'; Anchor = 'C:\ProgramData\V'; Aces = @(@('S-1-5-32-545', 0x1201BF), @('S-1-1-0', 0x1200A9)); Default = $true }
        @{ Case = 'an ACL that cannot be read again'; Anchor = 'C:\ProgramData\V'; Aces = $null; Default = $false }
    ) {
        $dll = $Anchor.TrimEnd('\') + '\old\svc.dll'
        $acl = @{ $Anchor = $null }
        if ($Aces) { $acl[$Anchor] = @($Aces | ForEach-Object { New-Ace $_[0] $_[1] }) }
        $plant = @{ $dll = [pscustomobject]@{ Ok = $true; Anchor = $Anchor; Needed = 'AppendData/AddSubdirectory'; Grants = @('someone -> AppendData/AddSubdirectory') } }
        $m = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $dll) -Root $Anchor.TrimEnd('\') -Acl $acl -Plant $plant) 'servicedll.missing-plantable'
        $m.Count | Should -Be 1
        $m[0].Description.Contains('NOTE:') | Should -Be $Default -Because $m[0].Description
    }
}

Describe 'ServiceDll that does not exist' {
    BeforeAll {
        $script:gone = 'C:\Vendor\old\svc.dll'
        $script:plantFile = @{ $script:gone = [pscustomobject]@{ Ok = $true; Anchor = 'C:\Vendor\old'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') } }
    }

    It 'reports a missing in-tree DLL a standard user can create as HIGH and Confirmed' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone) -Plant $script:plantFile
        $m = Get-Rule $f 'servicedll.missing-plantable'
        $m.Count | Should -Be 1
        $m[0].Severity | Should -Be 'HIGH'
        $m[0].Confidence | Should -Be 'Confirmed'
        $m[0].File | Should -Be $script:gone
        foreach ($t in 'plant-dir=C:\Vendor\old', 'grants=BUILTIN\Users', 'start=auto', 'boundary=true') { $m[0].Evidence | Should -BeLike "*$t*" }
        $m[0].Description | Should -BeLike '*next reboot or service restart*'
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*not found on disk=1 (in scope=1, creatable by a standard user=1)*'
    }

    It 'says so when the directory has to be created too' {
        $p = @{ $script:gone = [pscustomobject]@{ Ok = $true; Anchor = 'C:\Vendor'; Needed = 'AppendData/AddSubdirectory'; Grants = @('BUILTIN\Users -> AppendData/AddSubdirectory') } }
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone -Start 3) -Plant $p
        $m = Get-Rule $f 'servicedll.missing-plantable'
        $m[0].Severity | Should -Be 'HIGH'
        $m[0].Description | Should -BeLike '*directory C:\Vendor\old is missing too*'
        $m[0].Evidence | Should -BeLike '*start-needs=trigger-or-start-right*'
    }

    It 'grades a disabled service MEDIUM and a per-user service LOW, without the boundary' {
        $d = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'V' -Dll $script:gone -Start 4) -Plant $script:plantFile) 'servicedll.missing-plantable'
        $d[0].Severity | Should -Be 'MEDIUM'
        $d[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $u = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'V' -Dll $script:gone -Account '' -Type 0x60) -Plant $script:plantFile) 'servicedll.missing-plantable'
        $u[0].Severity | Should -Be 'LOW'
        $u[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }

    It 'is a lead without the boundary when <Case>' -ForEach @(
        @{ Case = 'the host is not svchost'; Svc = @{ Image = 'C:\Vendor\host.exe' }; Gap = 'host-not-svchost' }
        @{ Case = 'the value is REG_SZ'; Svc = @{ Kind = 'String' }; Gap = 'servicedll-not-expand-sz' }
        @{ Case = 'the value sits on the service key'; Svc = @{ OnServiceKey = $true }; Gap = 'servicedll-on-service-key' }
        @{ Case = 'the service key cannot be read'; Svc = @{ KeyDenied = $true }; Gap = 'service-key-not-read' }
        @{ Case = 'the start type is absent'; Svc = @{ Start = $null }; Gap = 'start-type' }
        @{ Case = 'the type is not a Win32 service'; Svc = @{ Type = 1 }; Gap = 'not-a-win32-service-type' }
    ) {
        $m = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone @Svc) -Plant $script:plantFile) 'servicedll.missing-plantable'
        $m.Count | Should -Be 1
        $m[0].Confidence | Should -Be 'Inferred'
        $m[0].Basis | Should -Be 'Inferred'
        $m[0].Evidence | Should -BeLike "*unverified=*$Gap*"
        $m[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }

    It 'raises nothing when no standard user can create the file, and counts it' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone)
        (Get-Rule $f 'servicedll.missing-plantable').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*(in scope=1, creatable by a standard user=0)*'
    }

    It 'counts an unreadable plant directory as denied' {
        $p = @{ $script:gone = [pscustomobject]@{ Ok = $false; Anchor = 'C:\Vendor\old'; Needed = 'WriteData/AddFile'; Grants = @() } }
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone) -Plant $p
        (Get-Rule $f 'servicedll.missing-plantable').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*ACL checks attempted=3, denied=1*directory ACL not read*'
    }

    It 'only counts and samples a missing DLL outside the audited tree' {
        $p = @{ 'C:\VendorOther\x.dll' = [pscustomobject]@{ Ok = $true; Anchor = 'C:\VendorOther'; Needed = 'WriteData/AddFile'; Grants = @('BUILTIN\Users -> WriteData/AddFile') } }
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll 'C:\VendorOther\x.dll') -Plant $p
        @($f | Where-Object { $_.RuleId -ne 'servicedll.enumerated' }).Count | Should -Be 0
        $e = (Get-Rule $f 'servicedll.enumerated')[0].Evidence
        $e | Should -BeLike '*not found on disk=1 (in scope=0*'
        $e | Should -BeLike '*not tied to the target*Other=C:\VendorOther\x.dll `[missing`]*'
    }

    It 'does not call a file missing when its presence could not be read' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone) -Files @{ $script:gone = 'unreadable' } -Plant $script:plantFile
        (Get-Rule $f 'servicedll.missing-plantable').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*presence could not be read=1*'
    }

    It 'checks the service key even when the presence of the file could not be read' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:gone) -Files @{ $script:gone = 'unreadable' } -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.key-writable').Count | Should -Be 1
    }

    It 'does not call a value without an extension missing when the .dll exists' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll 'C:\Vendor\svc') -Files @{ $script:Dll = 'file' } -Plant @{ 'C:\Vendor\svc' = $script:plantFile[$script:gone] }
        (Get-Rule $f 'servicedll.missing-plantable').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*resolving to a file=1*'
    }

    It 'tells an absent file from an existing one and from a directory' {
        $state = { param($p) InModuleScope TCPK -Parameters @{ p = $p } { param($p) Get-TcpkServiceDllFileState -Path $p } }
        $file = Join-Path $script:root 'there.dll'
        Set-Content -LiteralPath $file -Value 'x'
        & $state $file | Should -Be 'file'
        & $state $script:root | Should -Be 'directory'
        & $state (Join-Path $script:root 'gone.dll') | Should -Be 'missing'
        & $state (Join-Path (Join-Path $script:root 'nodir') 'gone.dll') | Should -Be 'missing'
    }
}

Describe 'ServiceDll value to path' {
    BeforeAll {
        function Resolve-Sd {
            param([string]$Raw, [string]$Kind = 'ExpandString', [string]$Bitness = '64', $Map)
            InModuleScope TCPK -Parameters @{ r = $Raw; k = $Kind; b = $Bitness; m = $Map } {
                param($r, $k, $b, $m)
                $script:TSD_M = $m
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; SystemDrive = 'C:'; ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } } }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = ''; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap {
                    if ($script:TSD_M) { return $script:TSD_M }
                    [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ C = '\Device\HarddiskVolume3'; S = '\??\C:\src'; Z = '\Device\LanmanRedirector\;Z:0000000000012345\filer\apps' } }
                }
                Resolve-TcpkServiceDllPath -Raw $r -Kind $k -Bitness $b
            }
        }
    }

    It 'classifies <Raw> as <Status>' -ForEach @(
        @{ Raw = 'C:\Vendor\svc.dll'; Status = 'local' }
        @{ Raw = '\\?\C:\Vendor\svc.dll'; Status = 'local' }
        @{ Raw = 'svc.dll'; Status = 'unrooted' }
        @{ Raw = 'C:svc.dll'; Status = 'unrooted' }
        @{ Raw = '\Vendor\svc.dll'; Status = 'unrooted' }
        @{ Raw = '%LOCALAPPDATA%\Vendor\svc.dll'; Status = 'unresolved-variable' }
        @{ Raw = '%TEMP%\svc.dll'; Status = 'unresolved-variable' }
        @{ Raw = '%NOT_DEFINED_HERE%\svc.dll'; Status = 'unresolved-variable' }
        @{ Raw = '\\filer\apps\svc.dll'; Status = 'network' }
        @{ Raw = '\\host@SSL\DavWWWRoot\svc.dll'; Status = 'network' }
        @{ Raw = 'Z:\svc.dll'; Status = 'mapped-drive' }
        @{ Raw = 'S:\svc.dll'; Status = 'other-drive' }
        @{ Raw = 'Q:\svc.dll'; Status = 'other-drive' }
    ) {
        (Resolve-Sd -Raw $Raw).Status | Should -Be $Status
    }

    It 'expands ProgramFiles for the bitness of the svchost that loads the DLL' {
        (Resolve-Sd -Raw '%ProgramFiles%\V\s.dll').Path | Should -Be 'C:\Program Files\V\s.dll'
        (Resolve-Sd -Raw '%ProgramFiles%\V\s.dll' -Bitness '32').Path | Should -Be 'C:\Program Files (x86)\V\s.dll'
    }

    It 'judges the SysWOW64 file when a 32-bit svchost names System32' {
        $saved = $env:SystemRoot
        try {
            $env:SystemRoot = 'C:\Windows'
            (Resolve-Sd -Raw '%SystemRoot%\System32\V\s.dll' -Bitness '32').Path | Should -Be 'C:\Windows\SysWOW64\V\s.dll'
            (Resolve-Sd -Raw '%SystemRoot%\System32\V\s.dll' -Bitness '64').Path | Should -Be 'C:\Windows\System32\V\s.dll'

            $svc = New-Svc -Name 'VendorSvc' -Dll '%SystemRoot%\System32\V\s.dll' -Image '%SystemRoot%\SysWOW64\svchost.exe -k V'
            $f = Invoke-Sd -Services $svc -Root 'C:\Windows\SysWOW64\V' -Files @{ 'C:\Windows\SysWOW64\V\s.dll' = 'file'; 'C:\Windows\System32\V\s.dll' = 'file' } -Acl @{
                'C:\Windows\SysWOW64\V\s.dll' = (New-Ace $script:BU 0x2) }
            $w = Get-Rule $f 'servicedll.writable'
            $w.Count | Should -Be 1
            $w[0].File | Should -Be 'C:\Windows\SysWOW64\V\s.dll'
            $script:Touched | Should -Not -Contain 'C:\Windows\System32\V\s.dll'
        } finally { $env:SystemRoot = $saved }
    }

    It 'collapses dot segments of a path it must not open: <Raw>' -ForEach @(
        @{ Raw = 'Z:\Vendor\..\Other\.\s.dll'; Path = 'Z:\Other\s.dll' }
        @{ Raw = '\\?\Z:\Vendor\s.dll'; Path = 'Z:\Vendor\s.dll' }
        @{ Raw = 'Z:\..\..\s.dll'; Path = 'Z:\s.dll' }
        @{ Raw = 'S:/Vendor//s.dll'; Path = 'S:\Vendor\s.dll' }
        @{ Raw = '\\filer\apps\vendor\..\other\s.dll'; Path = '\\filer\apps\other\s.dll' }
        @{ Raw = '\\filer\apps\..\..\s.dll'; Path = '\\filer\apps\s.dll' }
    ) {
        (Resolve-Sd -Raw $Raw).Path | Should -Be $Path
    }

    It 'flags a value that is not REG_EXPAND_SZ and a quoted value as unverified' {
        (Resolve-Sd -Raw '%SystemRoot%\s.dll' -Kind 'String').Unverified | Should -Contain 'servicedll-not-expand-sz'
        (Resolve-Sd -Raw 'C:\Vendor\s.dll' -Kind 'String').Unverified | Should -Contain 'servicedll-not-expand-sz'
        (Resolve-Sd -Raw '"C:\Vendor\s.dll"').Unverified | Should -Contain 'quoted-value'
        @((Resolve-Sd -Raw 'C:\Vendor\s.dll').Unverified).Count | Should -Be 0
    }

    It 'treats only the Windows drive as local when the drive table cannot be read' {
        $none = [pscustomobject]@{ Ok = $false; Drives = @{}; Error = 'interop-unavailable' }
        (Resolve-Sd -Raw 'C:\Vendor\s.dll' -Map $none).Status | Should -Be 'local'
        (Resolve-Sd -Raw 'X:\Vendor\s.dll' -Map $none).Status | Should -Be 'other-drive'
    }

    It 'reads the bitness from the svchost image and rejects look-alikes' {
        $h = { param($i) InModuleScope TCPK -Parameters @{ i = $i } {
            param($i)
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows' } } }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = ''; Vars = @(); Error = '' } }
            Get-TcpkServiceDllHost -ImagePath $i } }
        (& $h '%SystemRoot%\system32\svchost.exe -k netsvcs -p').IsSvchost | Should -BeTrue
        (& $h '"C:\Windows\System32\svchost.exe" -k x').Bitness | Should -Be '64'
        $w = & $h '%SystemRoot%\SysWow64\svchost.exe -k x'
        $w.IsSvchost | Should -BeTrue
        $w.Bitness | Should -Be '32'
        (& $h 'C:\Windows\System32\svchost.exe.bak').IsSvchost | Should -BeFalse
        (& $h '\\filer\x\svchost.exe').IsSvchost | Should -BeFalse
        (& $h '').IsSvchost | Should -BeFalse
    }
}

Describe 'ServiceDll on a share is classified and never opened' {
    It 'raises an Inferred lead for a UNC ServiceDll inside a UNC -Path' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll '\\filer\apps\vendor\svc.dll') -Root '\\filer\apps\vendor'
        $w = Get-Rule $f 'servicedll.network-path'
        $w.Count | Should -Be 1
        $w[0].Severity | Should -Be 'MEDIUM'
        $w[0].Confidence | Should -Be 'Inferred'
        foreach ($t in 'locality=unc', 'server=filer', 'share=apps', 'acl=not-read') { $w[0].Evidence | Should -BeLike "*$t*" }
        $w[0].Evidence | Should -Not -BeLike '*boundary=true*'
        $script:Touched.Count | Should -Be 0 -Because 'no existence test and no ACL read may reach the share'
    }

    It 'treats <Case> inside the audited tree as a network path and opens nothing behind it' -ForEach @(
        @{ Case = 'a directory link to a share'; Links = @{ 'C:\Vendor\plugins' = '\\filer\apps\plugins' }; Remote = '\\filer\apps\plugins\svc.dll' }
        @{ Case = 'a file link to a share'; Links = @{ 'C:\Vendor\plugins\svc.dll' = '\\filer\apps\s.dll' }; Remote = '\\filer\apps\s.dll' }
        @{ Case = 'a local link that leads to a second link'; Links = @{ 'C:\Vendor\plugins' = 'D:\p'; 'D:\p' = 'UNC\filer\apps' }; Remote = '\\filer\apps\svc.dll' }
        @{ Case = 'a relative link that leads to a second link'; Links = @{ 'C:\Vendor\plugins' = 'real'; 'C:\Vendor\real' = '\\filer\apps' }; Remote = '\\filer\apps\svc.dll' }
    ) {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll 'C:\Vendor\plugins\svc.dll') -Links $Links -Files @{ 'C:\Vendor\plugins\svc.dll' = 'file' } -Acl @{
            'C:\Vendor\plugins\svc.dll' = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
        $w = Get-Rule $f 'servicedll.network-path'
        $w.Count | Should -Be 1
        $w[0].Evidence.Contains("remote=$Remote;") | Should -BeTrue -Because $w[0].Evidence
        $w[0].Evidence | Should -BeLike '*server=filer*'
        $script:Touched.Count | Should -Be 0
    }

    It 'follows a link that stays on a local volume like any directory' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll) -Links @{ 'C:\Vendor' = 'D:\Vendor' } -Files @{ $script:Dll = 'file' } -Acl @{ $script:Dll = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.network-path').Count | Should -Be 0
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 1
    }

    It 'does not loop on links that point at each other' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll) -Links @{ 'C:\Vendor' = 'D:\a'; 'D:\a' = 'C:\Vendor' } -Files @{ $script:Dll = 'file' }
        (Get-Rule $f 'servicedll.enumerated').Count | Should -Be 1
    }

    It 'still checks the service key, whose ACL is local' {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll '\\filer\apps\vendor\svc.dll') -Root '\\filer\apps\vendor' -KeyAcl @{ 'VendorSvc\Parameters' = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.key-writable').Count | Should -Be 1
        $script:Touched.Count | Should -Be 0
    }

    It 'reads a link target without following it, and tells a missing path from one that is no link' {
        $q = { param($x) InModuleScope TCPK -Parameters @{ x = $x } { param($x) ,@(Get-TcpkServiceDllLinkTarget -Path $x) } }
        (& $q $script:root)[0] | Should -Be ''
        (& $q (Join-Path $script:root 'not-there'))[0] | Should -BeNullOrEmpty
        $ln = Join-Path $script:root 'ln'
        try { $null = New-Item -ItemType SymbolicLink -Path $ln -Target (Join-Path $script:root 'dangling') -ErrorAction Stop } catch {
            Set-ItResult -Skipped -Because 'this account cannot create symbolic links'
            return
        }
        (& $q $ln)[0] | Should -BeLike '*dangling'
    }

    It 'only counts <Raw> when it is not in the audited tree' -ForEach @(
        @{ Raw = '\\filer\apps\svc.dll'; Count = 'network path (no network access made)=1' }
        @{ Raw = '\\host@SSL\DavWWWRoot\svc.dll'; Count = 'network path (no network access made)=1' }
        @{ Raw = 'Z:\svc.dll'; Count = 'not classified as local=1' }
    ) {
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll $Raw)
        @($f | Where-Object { $_.RuleId -ne 'servicedll.enumerated' }).Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike "*$Count*"
        $script:Touched.Count | Should -Be 0
    }

    It 'only counts a SYSVOL path, even in a machine-wide run' {
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll '\\corp.example\SYSVOL\x\svc.dll') -Unscoped
        (Get-Rule $f 'servicedll.network-path').Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*network path (no network access made)=1*'
        $script:Touched.Count | Should -Be 0
    }
}

# The file is not opened on a drive that is not known to be local, but the service registration is
# on this host: it is in scope by its path, and its key ACLs are checked.
Describe 'ServiceDll in the audited tree on a drive whose files are not opened' {
    BeforeAll {
        $script:vera = @{ C = '\Device\HarddiskVolume3'; D = '\Device\VeraCryptVolumeD' }
        $script:usual = @{ C = '\Device\HarddiskVolume3'; S = '\??\C:\src'; Z = '\Device\LanmanRedirector\;Z:0000000000012345\filer\apps' }
    }

    It 'checks the keys and lists the service with the target: <Case>' -ForEach @(
        @{ Case = 'a volume whose device is not recognised'; Letter = 'D'; Table = 'vera'; Why = 'other-drive' }
        @{ Case = 'a drive table that cannot be read'; Letter = 'D'; Table = ''; Why = 'other-drive' }
        @{ Case = 'a subst drive'; Letter = 'S'; Table = 'usual'; Why = 'other-drive' }
        @{ Case = 'a mapped drive'; Letter = 'Z'; Table = 'usual'; Why = 'mapped-drive' }
    ) {
        $drives = $null
        if ($Table) { $drives = (Get-Variable -Name $Table -Scope Script -ValueOnly) }
        $tree = "${Letter}:\Vendor"
        $dll = "$tree\svc.dll"
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $dll) -Root $tree -Drives $drives -Files @{ $dll = 'file' } -Acl @{ $dll = (New-Ace $script:AU 0x1301bf) } -KeyAcl @{
            'VendorSvc' = (New-Ace $script:BU 0x2); 'VendorSvc\Parameters' = (New-Ace $script:BU 0x2) }
        $script:Touched.Count | Should -Be 0 -Because 'neither the file nor its directory may be opened'
        (Get-Rule $f 'servicedll.writable').Count | Should -Be 0
        $k = Get-Rule $f 'servicedll.key-writable'
        $k.Count | Should -Be 2
        foreach ($x in $k) {
            $x.Severity | Should -Be 'HIGH'
            $x.Confidence | Should -Be 'Confirmed'
            $x.AttributionBasis | Should -Be 'established-footprint'
            $x.Evidence.Contains("current ServiceDll=$dll;") | Should -BeTrue -Because $x.Evidence
        }
        $e = (Get-Rule $f 'servicedll.enumerated')[0].Evidence
        $e.Contains("in scope without a file verdict: VendorSvc=$dll [$Why, file not opened]") | Should -BeTrue -Because $e
        $e | Should -Not -BeLike '*not tied to the target*'
        $e | Should -BeLike '*not classified as local=1;*'
    }

    It 'does not take a path that leaves the tree through .. for an in-tree one: <Raw>' -ForEach @(
        @{ Raw = 'Z:\Vendor\..\Other\svc.dll'; Root = 'Z:\Vendor' }
        @{ Raw = '\\filer\apps\vendor\..\other\svc.dll'; Root = '\\filer\apps\vendor' }
    ) {
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll $Raw) -Root $Root -KeyAcl @{ 'Other' = (New-Ace $script:BU 0x2) }
        @($f | Where-Object { $_.RuleId -ne 'servicedll.enumerated' }).Count | Should -Be 0
        (Get-Rule $f 'servicedll.enumerated')[0].Evidence | Should -BeLike '*not tied to the target*Other=*'
    }
}

Describe 'ServiceDll value that cannot be tied to a path stays census' {
    It 'counts and samples <Raw> without a finding' -ForEach @(
        @{ Raw = 'vendorsvc.dll'; Count = 'not a rooted path (counted, not reported)=1' }
        @{ Raw = '%LOCALAPPDATA%\Vendor\svc.dll'; Count = 'per-user or undefined variable=1' }
    ) {
        $f = Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $Raw)
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'servicedll.enumerated'
        $f[0].Evidence | Should -BeLike "*$Count*"
        $f[0].Evidence | Should -BeLike "*VendorSvc=$Raw*"
    }

    It 'caps the not-evaluated sample and says so' {
        $many = @(1..14 | ForEach-Object { New-Svc -Name "S$_" -Dll "bare$_.dll" })
        $e = (Get-Rule (Invoke-Sd -Services $many) 'servicedll.enumerated')[0].Evidence
        $e | Should -BeLike '*counted, not reported)=14*'
        $e | Should -BeLike '*(capped at 10 of 14)*'
    }

    It 'keeps a service of the target in the sample when host services fill the cap' {
        $many = @(1..14 | ForEach-Object { New-Svc -Name "S$_" -Dll "bare$_.dll" }) + @(New-Svc -Name 'VendorSvc' -Dll $script:Dll)
        $e = (Get-Rule (Invoke-Sd -Services $many) 'servicedll.enumerated')[0].Evidence
        $e | Should -BeLike '*in scope without a file verdict: VendorSvc=C:\Vendor\svc.dll `[missing, no standard-user grant to create it`]*'
    }
}

Describe 'ServiceDll registry keys' {
    BeforeAll {
        $script:svc = New-Svc -Name 'VendorSvc' -Dll $script:Dll
        $script:files = @{ $script:Dll = 'file' }
    }

    It 'reports KEY_SET_VALUE on Parameters with the service account and start type' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -KeyAcl @{ 'VendorSvc\Parameters' = (New-Ace $script:BU 0x20006) }
        $k = Get-Rule $f 'servicedll.key-writable'
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'HIGH'
        $k[0].Confidence | Should -Be 'Confirmed'
        $k[0].File | Should -Be 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VendorSvc\Parameters'
        foreach ($t in 'KEY_SET_VALUE', 'account=LocalSystem', 'boundary=true') { $k[0].Evidence | Should -BeLike "*$t*" }
    }

    It 'lowers a writable Parameters of a disabled service but not a writable service key' {
        $off = New-Svc -Name 'VendorSvc' -Dll $script:Dll -Start 4 -Account 'NT AUTHORITY\LocalService'
        $p = Get-Rule (Invoke-Sd -Services $off -Files $script:files -KeyAcl @{ 'VendorSvc\Parameters' = (New-Ace $script:BU 0x2) }) 'servicedll.key-writable'
        $p[0].Severity | Should -Be 'MEDIUM'
        $s = Get-Rule (Invoke-Sd -Services $off -Files $script:files -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x2) }) 'servicedll.key-writable'
        $s[0].Severity | Should -Be 'HIGH'
        $s[0].Evidence | Should -BeLike '*account=LocalService*loader-class=system*boundary=true*'
        $s[0].Description | Should -BeLike '*can enable a disabled service*'
    }

    It 'grades a writable per-user service key by who can change it: template HIGH, per-logon instance LOW' {
        $acl = @{ 'VendorSvc' = (New-Ace $script:BU 0x2) }
        $t = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll -Account '' -Type 0x60) -Files $script:files -KeyAcl $acl) 'servicedll.key-writable'
        $t[0].Severity | Should -Be 'HIGH'
        $t[0].Confidence | Should -Be 'Confirmed'
        $i = Get-Rule (Invoke-Sd -Services (New-Svc -Name 'VendorSvc' -Dll $script:Dll -Account '' -Type 0xE0) -Files $script:files -KeyAcl $acl) 'servicedll.key-writable'
        $i[0].Severity | Should -Be 'LOW'
        $i[0].Confidence | Should -Be 'Inferred'
        $i[0].Evidence | Should -BeLike '*unverified=per-logon-instance-key*'
        $i[0].Evidence | Should -Not -BeLike '*boundary=true*'
    }

    It 'ignores inherit-only and denied key grants' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -KeyAcl @{
            'VendorSvc' = (New-Ace $script:BU 0x10000000 -InheritOnly)
            'VendorSvc\Parameters' = @((New-Ace $script:WDsid 0x40000000 -Type 'deny'), (New-Ace $script:BU 0x2)) }
        (Get-Rule $f 'servicedll.key-writable').Count | Should -Be 0
    }

    It 'ignores KEY_CREATE_SUB_KEY on Parameters, which does not name the DLL' {
        $f = Invoke-Sd -Services $script:svc -Files $script:files -KeyAcl @{ 'VendorSvc\Parameters' = (New-Ace $script:BU 0x4) }
        (Get-Rule $f 'servicedll.key-writable').Count | Should -Be 0
    }

    It 'makes KEY_CREATE_SUB_KEY alone on the service key a lead, not a ServiceDll repoint' {
        $k = Get-Rule (Invoke-Sd -Services $script:svc -Files $script:files -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x4) }) 'servicedll.key-writable'
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'MEDIUM'
        $k[0].Confidence | Should -Be 'Inferred'
        $k[0].Title | Should -BeLike '*create subkeys*'
        $k[0].Evidence | Should -Not -BeLike '*boundary=true*'
        # Both subkeys it could add already exist: nothing left to create.
        $full = New-Svc -Name 'VendorSvc' -Dll $script:Dll -SubKeys @('Performance')
        (Get-Rule (Invoke-Sd -Services $full -Files $script:files -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x4) }) 'servicedll.key-writable').Count | Should -Be 0
    }

    It 'grades KEY_CREATE_SUB_KEY as a repoint lead only when Parameters is measured absent' {
        $on = New-Svc -Name 'VendorSvc' -Dll $script:Dll -OnServiceKey
        $k = Get-Rule (Invoke-Sd -Services $on -Files $script:files -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x4) }) 'servicedll.key-writable'
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'HIGH'
        $k[0].Confidence | Should -Be 'Inferred'
        $k[0].Description | Should -BeLike '*has no Parameters subkey*'
        $bad = New-Svc -Name 'VendorSvc' -Dll $script:Dll -OnServiceKey -ParamsFailed
        $u = Get-Rule (Invoke-Sd -Services $bad -Files $script:files -KeyAcl @{ 'VendorSvc' = (New-Ace $script:BU 0x4) }) 'servicedll.key-writable'
        $u.Count | Should -Be 1
        $u[0].Severity | Should -Be 'MEDIUM'
        $u[0].Description | Should -Not -BeLike '*has no Parameters subkey*'
    }

    It 'checks the key of a service whose DLL is missing' {
        $f = Invoke-Sd -Services $script:svc -KeyAcl @{ 'VendorSvc\Parameters' = (New-Ace $script:BU 0x2) }
        (Get-Rule $f 'servicedll.key-writable').Count | Should -Be 1
    }
}

Describe 'ServiceDll scope and platform' {
    It 'stays silent about a writable DLL outside the audited tree, including a name prefix' {
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll 'C:\VendorTwo\svc.dll') -Files @{ 'C:\VendorTwo\svc.dll' = 'file' } -Acl @{
            'C:\VendorTwo\svc.dll' = (New-Ace $script:BU 0x2); 'C:\VendorTwo' = (New-Ace $script:BU 0x2) } -KeyAcl @{ 'Other' = (New-Ace $script:BU 0x2) }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'servicedll.enumerated'
    }

    It 'reports a machine-wide finding as INFO host state and keeps its grade in Evidence' {
        $f = Invoke-Sd -Services (New-Svc -Name 'Other' -Dll $script:Dll) -Files @{ $script:Dll = 'file' } -Acl @{ $script:Dll = (New-Ace $script:BU 0x2) } -Unscoped
        $w = Get-Rule $f 'servicedll.writable'
        $w[0].Severity | Should -Be 'INFO'
        $w[0].AttributionBasis | Should -Be 'unproven'
        $w[0].Evidence | Should -BeLike '*severity-if-in-target=HIGH*'
        $w[0].Description | Should -BeLike '*MAY BE UNRELATED*'
    }

    It 'names the most severe service of a machine-wide run too' {
        $svcs = @((New-Svc -Name 'AaaDisabled' -Dll 'C:\Vendor\a.dll' -Start 4), (New-Svc -Name 'ZzzLive' -Dll 'C:\Vendor\z.dll'))
        $f = Invoke-Sd -Services $svcs -Files @{ 'C:\Vendor\a.dll' = 'file'; 'C:\Vendor\z.dll' = 'file' } -Acl @{ $script:Dir = (New-Ace $script:BU 0x10000000) } -Unscoped
        $w = Get-Rule $f 'servicedll.writable'
        $w.Count | Should -Be 1
        $w[0].Title | Should -BeLike '*ZzzLive*'
    }

    It 'emits nothing on a host that is not Windows' {
        $r = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Mock Read-TcpkRegKeyRaw { throw 'must not be reached' }
            @(Test-TcpkServiceDll -WarningAction SilentlyContinue)
        }
        @($r).Count | Should -Be 0
    }

    It 'says so when the cap cut the walk short' {
        $many = @(1..4 | ForEach-Object { New-Svc -Name "S$_" -Dll "bare$_.dll" })
        $e = (Get-Rule (Invoke-Sd -Services $many -MaxServices 3) 'servicedll.enumerated')[0]
        $e.Title | Should -BeLike '*WALK TRUNCATED*'
        $e.Evidence | Should -BeLike '*WALK TRUNCATED: 4 service keys exist but only 3 were read*'
        $e.Fix | Should -BeLike 'Re-run with -MaxServices 4*'
        (Get-Rule (Invoke-Sd -Services $many -MaxServices 4) 'servicedll.enumerated')[0].Evidence | Should -Not -BeLike '*TRUNCATED*'
    }

    It 'reports a hive that cannot be read as skipped' {
        $r = InModuleScope TCPK {
            Mock Assert-TcpkWindows { $true }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; Display = $Key; View = '64'; Values = @(); SubKeyNames = @(); Error = 'access-denied' } }
            @(Test-TcpkServiceDll)
        }
        @($r).Count | Should -Be 1
        $r[0].RuleId | Should -Be 'servicedll.unreadable'
        $r[0].Confidence | Should -Be 'Skipped'
        $r[0].Evidence | Should -BeLike '*access-denied*'
    }
}

Describe 'ServiceDll rule IDs are mapped' {
    It 'scores <Id> as <Archetype> and has a technique, a control and a category' -ForEach @(
        @{ Id = 'servicedll.missing-plantable'; Archetype = 'local-privesc' }
        @{ Id = 'servicedll.writable'; Archetype = 'local-privesc' }
        @{ Id = 'servicedll.key-writable'; Archetype = 'local-privesc' }
        @{ Id = 'servicedll.network-path'; Archetype = 'hardening' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ id = $Id } {
            param($id)
            $a = ''
            foreach ($m in $script:TcpkCvssRuleArchetype) { if ($id -match $m.Rx) { $a = $m.A; break } }
            [pscustomobject]@{ A = $a; T = @(Get-TcpkAttackTechnique -RuleId $id).Count; D = "$(Get-TcpkOwaspDa -RuleId $id)"; C = @(Get-TcpkCategoryList -RuleId $id).Count }
        }
        $r.A | Should -Be $Archetype
        $r.T | Should -BeGreaterThan 0
        $r.D | Should -Not -BeNullOrEmpty
        $r.C | Should -BeGreaterThan 0
    }
}
