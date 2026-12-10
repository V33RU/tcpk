#requires -Version 5.1
# Pester 5: Test-TcpkAppInitDlls (C25).
#
# What can and cannot be tested here, stated plainly:
#   * Populating AppInit_DLLs or AppCertDlls requires administrative rights and would
#     modify the machine under test. TCPK checks are read-only, so this suite NEVER
#     writes those keys. The end-to-end Windows tests therefore assert the invariants
#     that hold on any machine (read-only behaviour, bounded rule-id set, never silent).
#   * The false-positive boundaries that actually matter -- the AppInit_DLLs list
#     parser, the rooted-path resolver, and the vendor-attribution predicate -- live in
#     module-scope helpers and are exercised directly with hostile inputs.
#   * What the check says about a populated key is tested on a modelled host ('Registered
#     DLLs on a modelled host'): registry values, files and security descriptors are given,
#     the descriptors go through the module's own ACL code.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')
    $script:Proc64 = [Environment]::Is64BitProcess
}

BeforeAll {
    Import-Module "$PSScriptRoot\..\TCPK.psd1" -Force

    # Module-scope helpers are reached with "& (Get-Module TCPK) { ... }", the pattern
    # the rest of this suite directory uses. Resolving the module inline rather than
    # caching it in a $script: variable keeps the calls independent of Pester's
    # BeforeAll/It variable scoping.
    $script:appInitKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
}

Describe 'Test-TcpkAppInitDlls surface' {
    It 'is exported' {
        Get-Command Test-TcpkAppInitDlls -Module TCPK -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'takes -Path and -NameLike' {
        $cmd = Get-Command Test-TcpkAppInitDlls -Module TCPK
        $cmd.Parameters.Keys | Should -Contain 'Path'
        $cmd.Parameters.Keys | Should -Contain 'NameLike'
    }

    It 'does not leak its internal helpers into the public surface' {
        foreach ($h in @('Split-TcpkAppInitValue', 'Resolve-TcpkAppInitEntry', 'Test-TcpkAppInitVendorOwned')) {
            Get-Command $h -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because "$h is an internal helper"
        }
    }

    It 'documents that the finding is machine state rather than an application defect' {
        # The docstring must not let a reader file environment state against a vendor.
        $help = Get-Help Test-TcpkAppInitDlls -Full | Out-String
        $help | Should -Match 'ENVIRONMENT STATE'
        $help | Should -Match 'VENDOR-REPORTABLE'
    }
}

Describe 'AppInit_DLLs list parsing (false-positive boundaries)' {
    It 'returns nothing for an empty or whitespace value' {
        @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw '' }).Count | Should -Be 0
        @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw '   ' }).Count | Should -Be 0
    }

    It 'does NOT split a single path that contains spaces' {
        # The FP that matters: "C:\Program Files\Vendor\hook.dll" split on whitespace
        # would produce two invented paths, and the ACL pass would then report on a
        # directory that has nothing to do with the entry.
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw 'C:\Program Files\Vendor\hook.dll' })
        $r.Count | Should -Be 1
        $r[0] | Should -Be 'C:\Program Files\Vendor\hook.dll'
    }

    It 'splits a genuine space-delimited list where every token is a dll' {
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw 'hookA.dll hookB.dll' })
        $r.Count | Should -Be 2
        $r[1] | Should -Be 'hookB.dll'
    }

    It 'splits on commas and keeps spaces inside each comma-delimited path' {
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw 'C:\a\x.dll,C:\Program Files\v\y.dll' })
        $r.Count | Should -Be 2
        $r[1] | Should -Be 'C:\Program Files\v\y.dll'
    }

    It 'collapses repeated whitespace instead of emitting empty entries' {
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw "a.dll`t  b.dll " })
        $r.Count | Should -Be 2
        $r | Should -Not -Contain ''
    }

    It 'strips surrounding quotes' {
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw '"C:\a\x.dll"' })
        $r[0] | Should -Be 'C:\a\x.dll'
    }

    It 'treats a mixed value with a non-dll token as one opaque entry' {
        # "C:\Program Files\a.dll extra" is ambiguous. Falling back to a single entry
        # is the reading that cannot fabricate a path to ACL-check.
        $r = @(& (Get-Module TCPK) { Split-TcpkAppInitValue -Raw 'C:\Program Files\a.dll extra' })
        $r.Count | Should -Be 1
    }
}

Describe 'AppInit entry resolution' {
    BeforeAll {
        function Invoke-Entry {
            param([AllowEmptyString()][string]$Entry, [string]$Kind = 'String', [string]$Bitness = '64')
            $saved = $env:SystemRoot
            try {
                InModuleScope TCPK -Parameters @{ e = $Entry; k = $Kind; b = $Bitness } {
                    param($e, $k, $b)
                    $env:SystemRoot = 'C:\Windows'
                    Mock Test-TcpkDllResolveOs64 { $true }
                    Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; windir = 'C:\Windows' } } }
                    Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
                    Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3' } } }
                    Resolve-TcpkAppInitEntry -Entry $e -Kind $k -Bitness $b
                }
            } finally { $env:SystemRoot = $saved }
        }
    }

    It 'refuses to guess a directory for an entry that is neither rooted nor a bare name: "<V>"' -TestCases @(
        @{ V = '' }, @{ V = 'bin\evil.dll' }, @{ V = 'C:evil.dll' }, @{ V = '\evil.dll' }, @{ V = '/tmp/hook.dll' }
    ) {
        # These resolve against the current directory or drive of each loading process.
        # Naming a file would put an ACL verdict on the wrong one.
        $r = Invoke-Entry -Entry $V
        $r.Path | Should -Be ''
        $r.Status | Should -Be 'unresolved'
    }

    It 'takes a bare name from System32 of the loading process and marks it as bare' {
        # IsBare is what keeps the check from claiming anything when System32 does not hold
        # the file ('says nothing about a bare name System32 does not hold' below).
        $r = Invoke-Entry -Entry 'evil.dll'
        $r.Path | Should -Be 'C:\Windows\System32\evil.dll'
        $r.IsBare | Should -BeTrue
    }

    It 'takes a bare name of a 32-bit process from SysWOW64' -Skip:(-not $script:Proc64) {
        (Invoke-Entry -Entry 'evil.dll' -Bitness '32').Path | Should -Be 'C:\Windows\SysWOW64\evil.dll'
    }

    It 'returns a rooted entry unchanged' {
        $r = Invoke-Entry -Entry 'C:\Vendor Dir\hook.dll'
        $r.Path | Should -Be 'C:\Vendor Dir\hook.dll'
        $r.IsBare | Should -BeFalse
    }

    It 'expands machine variables in a rooted entry, never per-user ones' {
        (Invoke-Entry -Entry '%SystemRoot%\hook.dll' -Kind 'ExpandString').Path | Should -Be 'C:\Windows\hook.dll'
        $u = Invoke-Entry -Entry '%LOCALAPPDATA%\hook.dll' -Kind 'ExpandString'
        $u.Path | Should -Be ''
        $u.Detail | Should -Match 'LOCALAPPDATA'
    }

    It 'expands environment variables in a rooted entry on a real host' -Skip:(-not $script:isWin) {
        $r = & (Get-Module TCPK) { Resolve-TcpkAppInitEntry -Entry '%SystemRoot%\hook.dll' }
        $r.Path | Should -Not -Match '%'
        $r.Path | Should -Match '(?i)hook\.dll$'
    }
}

Describe 'Vendor attribution predicate' {
    It 'is false with no install directory and no name terms' {
        # Default must be "environment state", never "the vendor did this".
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Windows\System32\hook.dll' -Entry 'hook.dll' -AppDir '' -Terms @() } |
            Should -BeFalse
    }

    It 'is true for a DLL under the audited install directory' {
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\App\bin\hook.dll' -Entry 'hook.dll' -AppDir 'C:\App' -Terms @() } |
            Should -BeTrue
    }

    It 'does not claim a sibling directory with a shared prefix' {
        # "C:\App" must not swallow "C:\AppMalware": that would attribute an attacker's
        # DLL to the audited vendor.
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\AppMalware\hook.dll' -Entry 'hook.dll' -AppDir 'C:\App' -Terms @() } |
            Should -BeFalse
    }

    It 'tolerates a trailing separator on the install directory' {
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\App\hook.dll' -Entry 'hook.dll' -AppDir 'C:\App\' -Terms @() } |
            Should -BeTrue
    }

    It 'ignores the wildcard sentinel in the term list' {
        # '*' is the "no filter" sentinel elsewhere in TCPK; treating it as a substring
        # would attribute every AppInit entry on the machine to the vendor.
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Windows\System32\hook.dll' -Entry 'hook.dll' -AppDir '' -Terms @('*') } |
            Should -BeFalse
    }

    It 'matches a supplied vendor term case-insensitively' {
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Windows\VENDORhook.dll' -Entry 'x' -AppDir '' -Terms @('vendorhook') } |
            Should -BeTrue
    }

    It 'matches a vendor term in the file name of a deep path' {
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Program Files\Other\vendorhook.dll' -Entry 'x' -AppDir '' -Terms @('vendorhook') } |
            Should -BeTrue
    }

    It 'does NOT attribute on a term that only matches a directory component' {
        # The FP that matters for the term half: a machine-wide hook dropped in a user
        # profile whose folder name happens to contain the vendor term would otherwise
        # be escalated to a HIGH vendor-reportable finding against a vendor who never
        # registered it. Directory-level attribution is -Path's job, and it is anchored.
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Users\acme\AppData\Local\Temp\hook.dll' -Entry 'hook.dll' -AppDir '' -Terms @('acme') } |
            Should -BeFalse
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Program Files\AcmeOther\evil.dll' -Entry 'evil.dll' -AppDir '' -Terms @('acme') } |
            Should -BeFalse
    }

    It 'still attributes a directory-component match when -Path anchors it' {
        # The narrowed term match must not cost a genuine attribution: the anchored
        # install-directory half still fires for the same path.
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved 'C:\Program Files\Acme\bin\hook.dll' -Entry 'hook.dll' -AppDir 'C:\Program Files\Acme' -Terms @('acme') } |
            Should -BeTrue
    }

    It 'falls back to the raw entry when the path could not be resolved' {
        & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved '' -Entry 'vendorhook.dll' -AppDir '' -Terms @('vendorhook') } |
            Should -BeTrue
    }

    It 'does not throw on an entry with characters that are illegal in a path' {
        # GetFileName would throw on these under .NET Framework; the predicate must
        # degrade to "not attributable" rather than take the whole check down.
        { & (Get-Module TCPK) { Test-TcpkAppInitVendorOwned -Resolved '' -Entry 'C:\a|b<c>\x.dll' -AppDir '' -Terms @('zzz') } } |
            Should -Not -Throw
    }
}

Describe 'Registered DLLs on a modelled host' {
    BeforeAll {
        $script:App = 'C:\Acme'
        $script:WinKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        $script:CertKey = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
        $script:SavedRoot = $env:SystemRoot
        $script:CanSddl = $true
        try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
        # Admin-only write, Users read: what Program Files gives.
        $script:Locked = 'O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'

        # Stand-in for RawSecurityDescriptor where .NET does not have it, so the module's own
        # ACL code runs on any host. Reads '(type;flags;rights;;;sid)' ACEs.
        $script:FakeSd = {
            param([string]$Sddl)
            $sids = @{ BU = 'S-1-5-32-545'; WD = 'S-1-1-0'; AU = 'S-1-5-11'; BA = 'S-1-5-32-544'; SY = 'S-1-5-18' }
            $named = @{ FA = 0x1F01FF; GA = 0x10000000; GW = 0x40000000 }
            $aces = @(foreach ($m in [regex]::Matches($Sddl, '\(([AD]);([A-Z]*);([^;]*);;;([^)]+)\)')) {
                $type = 'AccessAllowed'; if ($m.Groups[1].Value -eq 'D') { $type = 'AccessDenied' }
                $mask = 0; if ($named.ContainsKey($m.Groups[3].Value)) { $mask = $named[$m.Groups[3].Value] } else { $mask = [Convert]::ToInt32($m.Groups[3].Value, 16) }
                $sid = $m.Groups[4].Value; if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
                $fl = 0; if (@([regex]::Matches($m.Groups[2].Value, '..') | ForEach-Object { $_.Value }) -contains 'IO') { $fl = 8 }
                [pscustomobject]@{ AceType = $type; AceFlags = $fl; AccessMask = $mask; SecurityIdentifier = [pscustomobject]@{ Value = $sid } }
            })
            [pscustomobject]@{ DiscretionaryAcl = $aces }
        }

        # -V64, -V32   AppInit values per registry view: name -> value (AppInit_DLLs is REG_SZ)
        # -Cert        AppCertDlls values: name -> @(kind, value)
        # -Files, -Dirs  what exists; -Sddl path -> descriptor ('denied' = unreadable, default locked)
        # -Twins       System32 path -> file in the tree with the same SHA256
        # -Unread      keys that cannot be opened ('32|key' for one view)
        function Invoke-Ai {
            param(
                [hashtable]$V64 = @{}, [hashtable]$V32 = @{}, [System.Collections.IDictionary]$Cert = [ordered]@{},
                [string[]]$Files = @(), [string[]]$Dirs = @('C:\'), [hashtable]$Sddl = @{}, [hashtable]$Twins = @{},
                [string[]]$Unread = @(), $SecureBoot = $false, [string]$Build = '19045',
                [string]$Path = $script:App, [string[]]$NameLike = @()
            )
            $model = @{
                '64' = $V64; '32' = $V32; Cert = $Cert; CertKey = $script:CertKey; WinKey = $script:WinKey; Files = $Files; Dirs = $Dirs
                Sddl = $Sddl; Twins = $Twins; Unread = $Unread; SecureBoot = $SecureBoot; Build = $Build
                Locked = $script:Locked; FakeSd = $script:FakeSd; CanSddl = $script:CanSddl
                Opened = (New-Object 'System.Collections.Generic.List[string]')
            }
            $f = InModuleScope TCPK -Parameters @{ m = $model; p = $Path; n = $NameLike } {
                param($m, $p, $n)
                $script:TA = $m
                $env:SystemRoot = 'C:\Windows'
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
                if (-not (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue)) { function script:Confirm-SecureBootUEFI { [CmdletBinding()] param() } }
                # '/' only appears below, where the real Get-TcpkPlantGrants splits a path off Windows.
                function script:TaP([string]$x) { $y = $x.Replace('/', '\'); if ($y.Length -eq 2) { $y += '\' }; return $y }

                Mock Assert-TcpkWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Confirm-SecureBootUEFI { if ($null -eq $script:TA.SecureBoot) { throw 'not supported on this platform' }; $script:TA.SecureBoot }
                Mock Get-TcpkMachineFixedEnv {
                    [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{
                            SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; ProgramData = 'C:\ProgramData'
                            ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } }
                }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3' } } }
                Mock Read-TcpkRegKeyRaw {
                    $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                    if ($script:TA.Unread -contains $Key -or $script:TA.Unread -contains "$View|$Key") { $r.Ok = $false; $r.Error = 'access-denied'; return $r }
                    if ($Key -eq $script:TA.CertKey) {
                        $r.Exists = ($script:TA.Cert.Count -gt 0)
                        $r.Values = @(foreach ($x in @($script:TA.Cert.Keys)) { [pscustomobject]@{ Name = $x; Kind = $script:TA.Cert[$x][0]; Value = $script:TA.Cert[$x][1] } })
                    } elseif ($Key -eq $script:TA.WinKey) {
                        $r.Exists = $true
                        $vals = $script:TA["$View"]
                        $r.Values = @(foreach ($x in @($vals.Keys)) {
                            $kind = 'DWord'; if ($vals[$x] -is [string]) { $kind = 'String' }
                            [pscustomobject]@{ Name = $x; Kind = $kind; Value = $vals[$x] }
                        })
                    } elseif ($Key -like '*\Windows NT\CurrentVersion' -and $script:TA.Build) {
                        $r.Exists = $true
                        $r.Values = @([pscustomobject]@{ Name = 'CurrentBuildNumber'; Kind = 'String'; Value = $script:TA.Build })
                    }
                    $r
                }
                Mock Test-Path {
                    $x = TaP "$LiteralPath"
                    $script:TA.Opened.Add($x)
                    if ("$PathType" -eq 'Container') { return ($script:TA.Dirs -contains $x) }
                    if ("$PathType" -eq 'Leaf') { return ($script:TA.Files -contains $x) }
                    return ($script:TA.Files -contains $x -or $script:TA.Dirs -contains $x)
                }
                Mock Get-Acl {
                    $x = TaP "$LiteralPath"
                    $script:TA.Opened.Add($x)
                    $d = $script:TA.Locked
                    if ($script:TA.Sddl.ContainsKey($x)) { $d = $script:TA.Sddl[$x] }
                    if ($d -eq 'denied') { throw 'denied' }
                    [pscustomobject]@{ Sddl = $d }
                }
                if (-not $script:TA.CanSddl) {
                    # The cmdlet object, because the mock also answers to the cmdlet's full name.
                    $script:TaNew = Get-Command -Name New-Object -CommandType Cmdlet
                    Mock New-Object {
                        if ("$TypeName" -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return (& $script:TA.FakeSd "$(@($ArgumentList)[0])") }
                        $o = & $script:TaNew @PesterBoundParameters
                        Write-Output -InputObject $o -NoEnumerate
                    }
                }
                if ([IO.Path]::DirectorySeparatorChar -ne '\') {
                    $script:TaPlant = ${function:Get-TcpkPlantGrants}
                    Mock Get-TcpkPlantGrants {
                        $g = & $script:TaPlant -Path "$Path".Replace('\', '/')
                        if ($g.Anchor) { $g.Anchor = TaP $g.Anchor }
                        $g
                    }
                }
                Mock Find-TcpkTreeTwin {
                    $h = $script:TA.Twins["$SystemPath"]
                    [pscustomobject]@{ Ok = $true; Found = [bool]$h; SystemPath = $SystemPath; Sha256 = 'ab'; Twins = @($h | Where-Object { $_ }); Candidates = 1; Reason = 'x' }
                }
                @(Test-TcpkAppInitDlls -Path $p -NameLike $n)
            }
            $script:Opened = @($model.Opened)
            return $f
        }
        function Only($Findings, [string]$RuleId) { return @($Findings | Where-Object { $_.RuleId -eq $RuleId }) }
        function List64([string]$Dlls, $Load = 1, $Req = 0) {
            $v = @{ 'AppInit_DLLs' = $Dlls }
            if ($null -ne $Load) { $v['LoadAppInit_DLLs'] = $Load }
            if ($null -ne $Req) { $v['RequireSignedAppInit_DLLs'] = $Req }
            return $v
        }
        # What an ACL on an existing in-tree DLL (and its directory) lets a standard user do.
        function Get-How([string]$File, [string]$Dir) {
            $s = @{}
            if ($File) { $s['C:\Acme\cert.dll'] = "O:BAG:SYD:$File" }
            if ($Dir) { $s['C:\Acme'] = "O:BAG:SYD:$Dir" }
            return (Only (Invoke-Ai -Cert ([ordered]@{ 'Acme' = @('ExpandString', 'C:\Acme\cert.dll') }) -Files 'C:\Acme\cert.dll' -Dirs 'C:\', 'C:\Acme' -Sddl $s) 'appcert.configured')[0]
        }
        $script:UsersWrite = 'O:BAG:SYD:(A;;FA;;;BA)(A;;0x1301bf;;;BU)'
    }
    AfterAll { $env:SystemRoot = $script:SavedRoot }

    Context 'whose registration it is' {
        It 'records a live list that has nothing to do with the target as INFO host state' {
            $r = Invoke-Ai -V64 (List64 'C:\Other\hook.dll') -Files 'C:\Other\hook.dll'
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'appinit.configured'
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'unproven'
            $r[0].Description | Should -Match 'MACHINE STATE'
            $r[0].Description | Should -Match 'is being injected on this host'
        }
        It 'does not say the target is injected through a list that is not loaded' {
            $r = Invoke-Ai -V64 (List64 'C:\Other\hook.dll' 0) -Files 'C:\Other\hook.dll'
            $r[0].Description | Should -Match 'MACHINE STATE'
            $r[0].Description | Should -Match 'does not load the list on this host'
            $r[0].Description | Should -Not -Match 'is being injected'
        }
        It 'an in-tree DLL is the vendor''s: <Sev> when <Why>' -TestCases @(
            @{ Why = 'the list is loaded'; Load = 1; Sb = $false; Sev = 'MEDIUM' }
            @{ Why = 'Secure Boot cannot be read'; Load = 1; Sb = $null; Sev = 'MEDIUM' }
            @{ Why = 'LoadAppInit_DLLs is 0'; Load = 0; Sb = $false; Sev = 'LOW' }
            @{ Why = 'LoadAppInit_DLLs is absent'; Load = $null; Sb = $false; Sev = 'LOW' }
            @{ Why = 'Secure Boot is on'; Load = 1; Sb = $true; Sev = 'LOW' }
        ) {
            $r = Invoke-Ai -V64 (List64 'C:\Acme\hook.dll' $Load) -Files 'C:\Acme\hook.dll' -SecureBoot $Sb
            foreach ($id in 'appinit.configured', 'appinit.app-registers-dll') {
                $f = Only $r $id
                $f.Count | Should -Be 1
                $f[0].Severity | Should -Be $Sev -Because $id
                $f[0].AttributionBasis | Should -Be 'established-footprint'
                $f[0].Confidence | Should -Be 'Confirmed'
            }
            (Only $r 'appinit.dll-writable').Count | Should -Be 0
        }
        It 'does not claim the load when <Why>, because the signature is not checked' -TestCases @(
            @{ Why = 'a signature is required'; Req = 1; Bld = '19045' }
            @{ Why = 'a signature is required by the Windows 8+ default'; Req = $null; Bld = '19045' }
            @{ Why = 'the requirement is unknown'; Req = $null; Bld = '' }
        ) {
            $r = Invoke-Ai -V64 (List64 'C:\Acme\hook.dll' 1 $Req) -Files 'C:\Acme\hook.dll' -Build $Bld
            foreach ($id in 'appinit.configured', 'appinit.app-registers-dll') {
                (Only $r $id)[0].Severity | Should -Be 'MEDIUM'
                (Only $r $id)[0].Confidence | Should -Be 'Inferred' -Because $id
            }
            $f = (Only $r 'appinit.app-registers-dll')[0]
            $f.Description | Should -Match 'signature.*not checked'
            $f.Description | Should -Not -Match 'Windows loads that DLL into every process'
            $o = Invoke-Ai -V64 (List64 'C:\Other\hook.dll' 1 $Req) -Files 'C:\Other\hook.dll' -Build $Bld
            $o[0].Severity | Should -Be 'INFO'
            $o[0].Confidence | Should -Be 'Inferred'
            $o[0].Description | Should -Match 'signatures were not checked'
            $o[0].Description | Should -Not -Match 'is being injected'
        }
        It 'a signature requirement changes nothing for a list that is not loaded: <Why>' -TestCases @(
            @{ Why = 'LoadAppInit_DLLs is 0'; Load = 0; Req = 1; Sb = $false }, @{ Why = 'Secure Boot is on'; Load = 1; Req = $null; Sb = $true }
        ) {
            $r = Invoke-Ai -V64 (List64 'C:\Acme\hook.dll' $Load $Req) -Files 'C:\Acme\hook.dll' -SecureBoot $Sb
            foreach ($id in 'appinit.configured', 'appinit.app-registers-dll') {
                (Only $r $id)[0].Severity | Should -Be 'LOW'
                (Only $r $id)[0].Confidence | Should -Be 'Confirmed' -Because $id
            }
        }
        It 'a file name that matches -NameLike is a lead, not proof of origin' {
            $f = Only (Invoke-Ai -V64 (List64 'C:\Other\acmehook.dll') -Files 'C:\Other\acmehook.dll' -NameLike 'acme') 'appinit.app-registers-dll'
            $f.Count | Should -Be 1
            $f[0].Confidence | Should -Be 'Inferred'
            $f[0].Title | Should -Match 'carries a name of'
            $f[0].Description | Should -Match 'Confirm who installed it'
        }
        It 'a system-wide -Path claims nothing: <P>' -TestCases @(
            @{ P = 'C:\'; In = 'C:\Windows\System32' }, @{ P = 'C:\Windows'; In = 'C:\Windows\System32' }, @{ P = 'C:\Windows\System32'; In = 'C:\Windows\System32' }
            @{ P = 'C:\Program Files'; In = 'C:\Program Files\Other' }, @{ P = 'C:\ProgramData'; In = 'C:\ProgramData\Other' }
        ) {
            $d = "$In\hook.dll"
            $r = Invoke-Ai -V64 (List64 $d) -Cert ([ordered]@{ 'x' = @('String', $d) }) -Files $d -Path $P
            @($r | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        }
        It 'a bare name is the vendor''s when the System32 file is byte-identical to one it ships' {
            $d = 'C:\Windows\System32\hook.dll'
            $f = Only (Invoke-Ai -V64 (List64 'hook.dll') -Files $d -Twins @{ $d = 'C:\Acme\redist\hook.dll' }) 'appinit.app-registers-dll'
            $f.Count | Should -Be 1
            $f[0].Confidence | Should -Be 'Confirmed'
            $f[0].Evidence | Should -Match 'attribution=sha256-twin; twin=C:\\Acme\\redist\\hook\.dll'
        }
        It 'resolves the 32-bit list against SysWOW64' -Skip:(-not $script:Proc64) {
            $d = 'C:\Windows\SysWOW64\hook.dll'
            $f = Only (Invoke-Ai -V32 (List64 'hook.dll') -Files $d -Twins @{ $d = 'C:\Acme\x86\hook.dll' }) 'appinit.app-registers-dll'
            $f.Count | Should -Be 1
            $f[0].Title | Should -Match 'SysWOW64'
            $f[0].File | Should -Match 'WOW6432Node'
        }
        It 'says nothing about a bare name System32 does not hold, even when the name matches' {
            # The rest of the DLL search depends on the process: there is no file to judge.
            $r = Invoke-Ai -V64 (List64 'acmehook.dll') -NameLike 'acme' -Dirs 'C:\', 'C:\Windows\System32'
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'appinit.configured'
            $r[0].Severity | Should -Be 'INFO'
            $r[0].Evidence | Should -Match 'unresolved \(1 of 1 .*: acmehook\.dll'
        }
    }

    Context 'a DLL a standard user controls' {
        It 'in-tree: <Sev> when <Why>' -TestCases @(
            @{ Why = 'the list is loaded and takes unsigned files'; Load = 1; Req = 0; Sb = $false; Bld = '19045'; Sev = 'HIGH'; Conf = 'Confirmed' }
            @{ Why = 'a signature is required'; Load = 1; Req = 1; Sb = $false; Bld = '19045'; Sev = 'MEDIUM'; Conf = 'Confirmed' }
            @{ Why = 'a signature is required by the Windows 8+ default'; Load = 1; Req = $null; Sb = $false; Bld = '19045'; Sev = 'MEDIUM'; Conf = 'Confirmed' }
            @{ Why = 'the Windows 7 default takes unsigned files'; Load = 1; Req = $null; Sb = $false; Bld = '7601'; Sev = 'HIGH'; Conf = 'Inferred' }
            @{ Why = 'the signature requirement is unknown'; Load = 1; Req = $null; Sb = $false; Bld = ''; Sev = 'MEDIUM'; Conf = 'Confirmed' }
            @{ Why = 'the list is not loaded'; Load = 0; Req = 0; Sb = $false; Bld = '19045'; Sev = 'LOW'; Conf = 'Confirmed' }
            @{ Why = 'the list is not loaded and nothing is set (the defaults)'; Load = $null; Req = $null; Sb = $false; Bld = '19045'; Sev = 'LOW'; Conf = 'Confirmed' }
            @{ Why = 'Secure Boot is on'; Load = 1; Req = 0; Sb = $true; Bld = '19045'; Sev = 'LOW'; Conf = 'Confirmed' }
            @{ Why = 'Secure Boot cannot be read'; Load = 1; Req = 0; Sb = $null; Bld = '19045'; Sev = 'HIGH'; Conf = 'Confirmed' }
        ) {
            $d = 'C:\Acme\hook.dll'
            $w = Only (Invoke-Ai -V64 (List64 $d $Load $Req) -Files $d -Sddl @{ $d = $script:UsersWrite } -SecureBoot $Sb -Build $Bld) 'appinit.dll-writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be $Sev
            $w[0].Confidence | Should -Be $Conf
            $w[0].Evidence | Should -Match 'how=overwrite; item=file'
            ($w[0].Evidence -match 'boundary=true') | Should -Be ($Sev -eq 'HIGH')
        }
        It 'keeps the HIGH finding through triage when the view that is not loaded names the same DLL' {
            # Triage keeps the first finding per rule, file and title; the 64-bit view is read first.
            $d = 'C:\Acme\hook.dll'
            $raw = Invoke-Ai -V64 (List64 $d 0 0) -V32 (List64 $d 1 0) -Files $d -Sddl @{ $d = $script:UsersWrite }
            foreach ($r in @(@($raw | Resolve-TcpkFindings -NoAggregate), @($raw | Resolve-TcpkFindings))) {
                $w = Only $r 'appinit.dll-writable'
                $w.Count | Should -Be 2
                $h = @($w | Where-Object { $_.Severity -eq 'HIGH' })
                $h.Count | Should -Be 1
                $h[0].Title | Should -Match 'WOW6432Node'
                $h[0].Evidence | Should -Match 'boundary=true'
            }
        }
        It 'outside the target it is INFO, and the text says how it reaches the target' {
            $d = 'C:\Other\hook.dll'
            $w = Only (Invoke-Ai -V64 (List64 $d) -Files $d -Sddl @{ $d = $script:UsersWrite }) 'appinit.dll-writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'INFO'
            $w[0].AttributionBasis | Should -Be 'unproven'
            $w[0].Description | Should -Match 'state of the host.*every process that links user32\.dll'
            $w[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'a path with a space is a lead: Windows splits the list there' {
            $d = 'C:\Program Files\Acme\hook.dll'
            $r = Invoke-Ai -V64 (List64 $d) -Files $d -Sddl @{ $d = $script:UsersWrite } -Path 'C:\Program Files\Acme'
            $w = Only $r 'appinit.dll-writable'
            $w[0].Severity | Should -Be 'MEDIUM'
            $w[0].Confidence | Should -Be 'Inferred'
            (Only $r 'appinit.app-registers-dll')[0].Confidence | Should -Be 'Inferred'
            (Only $r 'appinit.app-registers-dll')[0].Description | Should -Match 'splits the list at spaces'
        }
        It 'finds a missing DLL whose directory is missing too and can be created' {
            $r = Invoke-Ai -V64 (List64 'C:\ProgramData\Acme\hook.dll') -Dirs 'C:\', 'C:\ProgramData' -Path 'C:\ProgramData\Acme' `
                -Sddl @{ 'C:\ProgramData' = 'O:BAG:SYD:(A;OICI;FA;;;BA)(A;CI;0x4;;;BU)' }
            $w = Only $r 'appinit.dll-writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'HIGH'
            $w[0].Title | Should -Match 'is missing and can be created'
            $w[0].Evidence | Should -Match 'target-state=absent;.*how=create; item=dir; plant-dir=C:\\ProgramData;'
        }
        It 'does not report a missing DLL in a directory where only subdirectories can be created' {
            # FILE_ADD_SUBDIRECTORY on the existing directory does not create the file.
            $r = Invoke-Ai -V64 (List64 'C:\Acme\hook.dll') -Dirs 'C:\', 'C:\Acme' -Sddl @{ 'C:\Acme' = 'O:BAG:SYD:(A;;FA;;;BA)(A;CI;0x4;;;BU)' }
            (Only $r 'appinit.app-registers-dll').Count | Should -Be 1
            (Only $r 'appinit.dll-writable').Count | Should -Be 0
        }
    }

    Context 'which rights count' {
        It 'no finding about the ACL for <Why>' -TestCases @(
            @{ Why = 'read access'; F = '(A;;FA;;;BA)(A;;0x1200a9;;;BU)'; D = '' }
            @{ Why = 'an InheritOnly generic grant'; F = '(A;;FA;;;BA)(A;OICIIO;GA;;;BU)'; D = '' }
            @{ Why = 'append-data alone'; F = '(A;;FA;;;BA)(A;;0x4;;;BU)'; D = '' }
            @{ Why = 'delete on the file with no right to add one'; F = '(A;;FA;;;BA)(A;;0x10000;;;BU)'; D = '' }
            @{ Why = 'a write grant that a deny to Everyone cancels'; F = '(D;;0xD0002;;;WD)(A;;0x1301bf;;;BU)'; D = '' }
            @{ Why = 'add-file on the directory of a file that exists'; F = ''; D = '(A;;FA;;;BA)(A;OICI;0x6;;;BU)' }
            @{ Why = 'an InheritOnly grant on the directory'; F = ''; D = '(A;;FA;;;BA)(A;OICIIO;GA;;;AU)' }
        ) {
            $f = Get-How $F $D
            $f.Evidence | Should -Not -Match 'grants'
            $f.Severity | Should -Be 'MEDIUM'
        }
        It '<How> for <Why>' -TestCases @(
            @{ Why = 'write for Users'; How = 'overwrite'; F = '(A;;0x1301bf;;;BU)'; D = '' }
            @{ Why = 'write for Domain Users, by SID'; How = 'overwrite'; F = '(A;;0x2;;;S-1-5-21-1-2-3-513)'; D = '' }
            @{ Why = 'WRITE_DAC'; How = 'overwrite'; F = '(A;;0x40000;;;AU)'; D = '' }
            @{ Why = 'a deny to Domain Users next to a grant to Users'; How = 'overwrite'; F = '(D;;0x2;;;S-1-5-21-1-2-3-513)(A;;0x2;;;BU)'; D = '' }
            @{ Why = 'full control of the directory'; How = 'replace-in-dir'; F = ''; D = '(A;OICI;FA;;;BU)' }
            @{ Why = 'delete on the file plus add-file on the directory'; How = 'replace-in-dir'; F = '(A;;FA;;;BA)(A;;0x10000;;;BU)'; D = '(A;;0x2;;;BU)' }
        ) {
            $f = Get-How $F $D
            $f.Evidence | Should -Match "how=$How;"
            $f.Severity | Should -Be 'HIGH'
            $f.Evidence | Should -Match 'boundary=true'
        }
        It 'says so when an ACL cannot be read, and claims nothing' {
            $c = [ordered]@{ 'Acme' = @('ExpandString', 'C:\Acme\cert.dll') }
            $f = Only (Invoke-Ai -Cert $c -Files 'C:\Acme\cert.dll' -Sddl @{ 'C:\Acme\cert.dll' = 'denied' }) 'appcert.configured'
            $f[0].Evidence | Should -Match 'acl=unread'
            $f[0].Severity | Should -Be 'MEDIUM'
            # The file is locked, but whether it can be replaced through its directory is unknown.
            $f2 = Get-How '(A;;FA;;;BA)(A;;0x1200a9;;;BU)' ''
            $f2.Evidence | Should -Not -Match 'acl=unread'
            $f3 = Only (Invoke-Ai -Cert $c -Files 'C:\Acme\cert.dll' -Sddl @{ 'C:\Acme' = 'denied' }) 'appcert.configured'
            $f3[0].Evidence | Should -Match 'acl=unread'
            $f3[0].Severity | Should -Be 'MEDIUM'
        }
    }

    Context 'AppCertDlls' {
        It 'somebody else''s value is INFO host state, writable or not' {
            $d = 'C:\Other\cert.dll'
            foreach ($s in @(@{}, @{ $d = $script:UsersWrite })) {
                $f = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', $d) }) -Files $d -Sddl $s) 'appcert.configured'
                $f.Count | Should -Be 1
                $f[0].Severity | Should -Be 'INFO'
                $f[0].AttributionBasis | Should -Be 'unproven'
                $f[0].Description | Should -Match 'MACHINE STATE'
                $f[0].Evidence | Should -Not -Match 'boundary=true'
            }
        }
        It 'takes a full path with a space as one file' {
            $d = 'C:\Program Files\Acme\cert.dll'
            $f = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', $d) }) -Files $d -Path 'C:\Program Files\Acme') 'appcert.configured'
            $f[0].Subject | Should -Be $d
            $f[0].Severity | Should -Be 'MEDIUM'
            $f[0].Confidence | Should -Be 'Confirmed'
        }
        It 'is a lead when only the file name matches, or REG_SZ text has to be expanded' {
            $n = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', 'C:\Other\acmecert.dll') }) -Files 'C:\Other\acmecert.dll' -NameLike 'acme') 'appcert.configured'
            $n[0].Confidence | Should -Be 'Inferred'
            $n[0].Severity | Should -Be 'MEDIUM'
            $v = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', '%ProgramData%\Acme\c.dll') }) -Files 'C:\ProgramData\Acme\c.dll' -Path 'C:\ProgramData\Acme') 'appcert.configured'
            $v[0].Confidence | Should -Be 'Inferred'
        }
        It 'finds a 32-bit DLL named without a path' -Skip:(-not $script:Proc64) {
            $d = 'C:\Windows\SysWOW64\cert32.dll'
            $f = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', 'cert32') }) -Files $d -Twins @{ $d = 'C:\Acme\cert32.dll' }) 'appcert.configured'
            $f[0].Subject | Should -Be $d
            $f[0].Severity | Should -Be 'MEDIUM'
        }
        It 'never opens a network path' {
            $f = Only (Invoke-Ai -Cert ([ordered]@{ 'x' = @('String', '\\srv\share\cert.dll') })) 'appcert.configured'
            $f[0].Evidence | Should -Match 'target-state=network'
            @($script:Opened | Where-Object { $_ -like '\\*' }).Count | Should -Be 0
        }
        It 'keeps registry text out of the evidence separators' {
            $f = Only (Invoke-Ai -Cert ([ordered]@{ 'a; boundary=true' = @('String', 'C:\x\a.dll; boundary=true') })) 'appcert.configured'
            $f[0].Evidence | Should -Not -Match '; boundary=true'
        }
    }

    Context 'what was read' {
        It 'compares against the files the target has now, not those of an earlier run' {
            InModuleScope TCPK { $script:TcpkTreeTwinIndex = @{ 'stale' = 1 }; $script:TcpkTreeTwinHash = @{ 'stale' = 'ab' } }
            $null = Invoke-Ai
            InModuleScope TCPK { $script:TcpkTreeTwinIndex.Count + $script:TcpkTreeTwinHash.Count } | Should -Be 0
        }
        It 'reports a clean host, and names only the views it opened' {
            $c = Invoke-Ai
            $c.Count | Should -Be 1
            $c[0].RuleId | Should -Be 'appinit.clean'
            $c[0].Confidence | Should -Be 'Confirmed'
            $part = Invoke-Ai -Unread "32|$($script:WinKey)"
            $part[0].RuleId | Should -Be 'appinit.clean'
            $part[0].Confidence | Should -Be 'Inferred'
            $part[0].Evidence | Should -Match 'NOT covered by this result .*WOW6432Node'
        }
        It 'does not call an unreadable AppCertDlls key clean' {
            $r = Invoke-Ai -Unread $script:CertKey
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'appinit.not-readable'
            $r[0].Confidence | Should -Be 'Skipped'
        }
    }
}

Describe 'Test-TcpkAppInitDlls off Windows' -Skip:($script:isWin) {
    It 'emits nothing and does not throw' {
        $f = @(Test-TcpkAppInitDlls -WarningAction SilentlyContinue)
        $f.Count | Should -Be 0
    }
}

Describe 'Test-TcpkAppInitDlls on Windows' -Skip:(-not $script:isWin) {
    BeforeAll {
        $script:findings = @(Test-TcpkAppInitDlls)
    }

    It 'runs without throwing' {
        { Test-TcpkAppInitDlls } | Should -Not -Throw
    }

    It 'is never silent: a clean machine still records that the check ran' {
        # Silence must never be mistaken for a clean result, so the check emits either
        # a configured finding, a clean finding, or a Skipped finding.
        $script:findings.Count | Should -BeGreaterThan 0
    }

    It 'emits only rule ids belonging to this check' {
        $allowed = @(
            'appinit.configured'
            'appinit.dll-writable'
            'appinit.app-registers-dll'
            'appcert.configured'
            'appinit.clean'
            'appinit.not-readable'
        )
        foreach ($f in $script:findings) { $allowed | Should -Contain $f.RuleId }
    }

    It 'files non-skipped findings under the os module' {
        foreach ($f in ($script:findings | Where-Object { $_.Confidence -ne 'Skipped' })) {
            $f.Module | Should -Be 'os'
        }
    }

    It 'gives every reported finding a description and a fix' {
        foreach ($f in ($script:findings | Where-Object { $_.Confidence -ne 'Skipped' })) {
            $f.Description | Should -Not -BeNullOrEmpty
            $f.Fix | Should -Not -BeNullOrEmpty
        }
    }

    It 'labels a clean result INFO' {
        foreach ($f in ($script:findings | Where-Object { $_.RuleId -eq 'appinit.clean' })) {
            $f.Severity | Should -Be 'INFO'
        }
    }

    It 'names the registry views a clean result actually covers' {
        # A clean result must not imply coverage of a view it could not open, so the
        # evidence always names the views that were read.
        foreach ($f in ($script:findings | Where-Object { $_.RuleId -eq 'appinit.clean' })) {
            $f.Evidence | Should -Match 'AppInit_DLLs empty in: \S'
            $f.Evidence | Should -Match 'view'
        }
    }

    It 'says machine state in the environment-state findings' {
        # Guard against the docstring/finding drift that would let an auditor file a
        # populated AppInit_DLLs as an application defect.
        foreach ($f in ($script:findings | Where-Object { $_.RuleId -eq 'appinit.configured' })) {
            $f.Description | Should -Match 'MACHINE STATE'
        }
    }

    It 'says machine state in an unattributed AppCertDlls finding' {
        # Same drift guard for the AppCert half. The fixture runs with no -Path and no
        # -NameLike, so nothing here can be vendor-attributed and every
        # appcert.configured finding must carry the environment-state wording.
        foreach ($f in ($script:findings | Where-Object { $_.RuleId -eq 'appcert.configured' })) {
            $f.Description | Should -Match 'MACHINE STATE'
        }
    }

    It 'bounds the evidence of a populated key' {
        # A hostile or corrupt REG_SZ can hold ~1 MB. Neither half may copy it whole
        # into a finding.
        foreach ($f in ($script:findings | Where-Object { $_.RuleId -in @('appinit.configured', 'appcert.configured') })) {
            $f.Title.Length   | Should -BeLessThan 400
            $f.Evidence.Length | Should -BeLessThan 4096
        }
    }

    It 'is read-only: the AppInit_DLLs value is unchanged' {
        $before = $null
        $after  = $null
        try { $before = (Get-ItemProperty -LiteralPath $script:appInitKey -ErrorAction Stop).AppInit_DLLs } catch { }
        Test-TcpkAppInitDlls | Out-Null
        try { $after = (Get-ItemProperty -LiteralPath $script:appInitKey -ErrorAction Stop).AppInit_DLLs } catch { }
        "$after" | Should -Be "$before"
    }

    It 'tolerates a -Path that does not exist' {
        $bogus = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-appinit-' + [guid]::NewGuid().ToString('N'))
        { Test-TcpkAppInitDlls -Path $bogus } | Should -Not -Throw
    }

    It 'does not attribute machine-wide entries to an unrelated target' {
        # With a temp directory as the audited target, nothing on a normal machine can
        # be vendor-attributable, so the vendor-reportable rule must stay silent.
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-appinit-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            $f = @(Test-TcpkAppInitDlls -Path $tmp | Where-Object { $_.RuleId -eq 'appinit.app-registers-dll' })
            $f.Count | Should -Be 0
        } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
