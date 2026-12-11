#requires -Version 5.1
# Pester 5: Test-TcpkRegistryLoadPoints (C26).
#
# The value of this detector is its ATTRIBUTION FILTER, so that is what these tests
# exercise. The fixture registers six real shell-extension load points under HKCU
# (keys the test creates and removes itself, no HKLM and no elevation): three whose
# DLL lives inside the audited tree, one whose DLL lives outside it, one whose
# registered value contains an invalid path character, and one that is a bare COM
# server name. The suite then asserts the in-tree ones become findings, the
# out-of-tree one becomes census only, neither unresolvable value produces a finding
# or kills the run, and the ACL layer does not manufacture a writable finding from an
# owner-only directory or from an INHERIT-ONLY ACE.
#
# ACLs are made deterministic rather than trusted: each fixture directory gets a
# PROTECTED DACL (inheritance from %TEMP% removed), so the result does not depend on
# how the machine's temp directory happens to be secured.
#
# Windows-only work is gated on $script:isWin; the file-level BeforeAll must stay safe
# on Linux, where the registry drives and Get-Acl semantics do not exist.
#
# The blocks from 'shell extensions' on run anywhere: registry keys, files, ACLs and hash twins come
# from one model (Invoke-Rlp), and nothing reads or writes the real registry.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'TCPK.psd1') -Force

    $script:win = ($env:OS -eq 'Windows_NT')

    $tmp = [System.IO.Path]::GetTempPath()
    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $script:root     = Join-Path $tmp "tcpk-lp-$tag"
    $script:outside  = Join-Path $tmp "tcpk-lp-out-$tag"
    $script:cleanDir = Join-Path $script:root 'clean'
    $script:plantDir = Join-Path $script:root 'plant'
    $script:ioDir    = Join-Path $script:root 'inherit'
    foreach ($d in @($script:root, $script:outside, $script:cleanDir, $script:plantDir, $script:ioDir)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }

    $script:cleanDll = Join-Path $script:cleanDir 'clean.dll'
    $script:plantDll = Join-Path $script:plantDir 'plant.dll'
    $script:ioDll    = Join-Path $script:ioDir   'inherit.dll'
    $script:outDll   = Join-Path $script:outside 'other.dll'
    foreach ($f in @($script:cleanDll, $script:plantDll, $script:ioDll, $script:outDll)) {
        Set-Content -LiteralPath $f -Encoding ASCII -Value 'MZ placeholder, never parsed by this check'
    }

    $script:regLeaves   = @()
    $script:regClsids   = @()
    $script:createdKeys = @()
    $script:res         = @()

    # Two registry values that must NOT resolve to a path. 'C:\bad|name.dll' contains a
    # character in [System.IO.Path]::GetInvalidPathChars(): on .NET Framework (PS 5.1)
    # Path::IsPathRooted THROWS on it, which used to abort the whole scan from inside the
    # resolver. 'evil.dll' is a bare name under a COM family, where the check must leave
    # it unresolved instead of guessing System32.
    $script:badCharValue = 'C:\bad|name.dll'
    $script:bareComValue = 'evil.dll'

    if ($script:win) {
        # Protected DACL: current user always FullControl, optionally BUILTIN\Users
        # (S-1-5-32-545) either effectively or INHERIT-ONLY. Inheritance is switched off
        # so nothing leaks in from %TEMP%.
        function _SetFixtureAcl {
            param(
                [Parameter(Mandatory)][string]$TargetPath,
                [switch]$UsersModify,
                [switch]$UsersInheritOnly
            )
            $isDir = Test-Path -LiteralPath $TargetPath -PathType Container
            $acl = Get-Acl -LiteralPath $TargetPath
            $acl.SetAccessRuleProtection($true, $false)
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            if ($isDir) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            } else {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $me, 'FullControl', 'Allow')))
            }
            $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
            if ($UsersModify) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            }
            if ($UsersInheritOnly) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $users, 'Modify', 'ContainerInherit,ObjectInherit', 'InheritOnly', 'Allow')))
            }
            Set-Acl -LiteralPath $TargetPath -AclObject $acl
        }

        # Record which shellex ancestor keys did NOT exist before the suite ran, so
        # AfterAll can remove exactly what it created and nothing else. Leaving an empty
        # HKCU\...\Directory\shellex\ContextMenuHandlers behind on a developer machine is
        # test pollution, and blind-deleting it would destroy a real registration.
        $script:shellexChain = @(
            'HKCU:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers'
            'HKCU:\SOFTWARE\Classes\Directory\shellex'
            'HKCU:\SOFTWARE\Classes\Directory'
        )
        foreach ($ck in $script:shellexChain) {
            if (-not (Test-Path -LiteralPath $ck)) { $script:createdKeys += $ck }
        }

        # Register one shell context-menu handler for a raw InprocServer32 value. The
        # handler key's default value is the CLSID; the CLSID's InprocServer32 default
        # value is the DLL reference -- exactly the two-hop resolution the detector
        # performs. -Dll takes the raw string, not necessarily a real path, so the
        # unresolvable cases can be fixtured too.
        function _RegisterHandler {
            param([Parameter(Mandatory)][string]$Dll)
            $clsid = '{' + [guid]::NewGuid().ToString() + '}'
            $leaf  = 'TcpkLoadPointTest_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $ip = "HKCU:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
            New-Item -Path $ip -Force | Out-Null
            Set-ItemProperty -Path $ip -Name '(Default)' -Value $Dll
            $hk = "HKCU:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\$leaf"
            New-Item -Path $hk -Force | Out-Null
            Set-ItemProperty -Path $hk -Name '(Default)' -Value $clsid
            $script:regClsids += $clsid
            $script:regLeaves += $hk
        }

        # Directory ACLs first, then the file ACLs: setting a directory DACL propagates
        # inheritable ACEs to existing children, so the files are protected afterwards to
        # keep each case isolated to the property under test.
        _SetFixtureAcl -TargetPath $script:cleanDir
        _SetFixtureAcl -TargetPath $script:plantDir -UsersModify
        _SetFixtureAcl -TargetPath $script:ioDir -UsersInheritOnly
        foreach ($f in @($script:cleanDll, $script:plantDll, $script:ioDll)) {
            _SetFixtureAcl -TargetPath $f
        }

        _RegisterHandler -Dll $script:cleanDll
        _RegisterHandler -Dll $script:plantDll
        _RegisterHandler -Dll $script:ioDll
        _RegisterHandler -Dll $script:outDll
        _RegisterHandler -Dll $script:badCharValue
        _RegisterHandler -Dll $script:bareComValue

        $script:res = @(Test-TcpkRegistryLoadPoints -Path $script:root -WarningAction SilentlyContinue)
    }
}

AfterAll {
    if ($script:regLeaves) {
        foreach ($hk in $script:regLeaves) {
            Remove-Item -LiteralPath $hk -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    if ($script:regClsids) {
        foreach ($c in $script:regClsids) {
            Remove-Item -LiteralPath "HKCU:\SOFTWARE\Classes\CLSID\$c" -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    # Only the ancestor keys this suite had to create, deepest first, and only while they
    # are still empty. A key that existed beforehand, or that something else populated, is
    # left alone.
    if ($script:createdKeys) {
        foreach ($ck in $script:createdKeys) {
            if (-not (Test-Path -LiteralPath $ck)) { continue }
            $k = Get-Item -LiteralPath $ck -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            if ($k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0) {
                Remove-Item -LiteralPath $ck -Force -ErrorAction SilentlyContinue
            }
        }
    }
    foreach ($d in @($script:root, $script:outside)) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Test-TcpkRegistryLoadPoints - attribution filter' -Skip:(-not $script:isWin) {

    It 'reports exactly the load points whose DLL is inside the audited tree' {
        $app = @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' -and $_.Confidence -eq 'Confirmed' })
        $app.Count | Should -Be 3
        foreach ($f in $app) {
            "$($f.File)".ToLowerInvariant().StartsWith($script:root.ToLowerInvariant()) | Should -BeTrue
        }
    }

    It 'does not raise a finding for a load point registered outside the tree' {
        # The whole point of the filter: this registration exists and is enumerated, but
        # it is not the audited vendor's to fix, so it must not become a finding.
        @($script:res | Where-Object { "$($_.File)" -eq $script:outDll }).Count | Should -Be 0
    }

    It 'counts every enumerated load point in a single census line instead' {
        $c = @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.census' -and $_.Confidence -eq 'Confirmed' })
        $c.Count | Should -Be 1
        $c[0].Severity | Should -Be 'INFO'
        $c[0].Evidence | Should -Match 'shell-context-menu entries='
        $c[0].Evidence | Should -Match 'out-of-tree=[1-9]'
        $c[0].Evidence | Should -Match 'attribution-enabled=True'
        # entries- vs processed-: the exact enumeration count must be reported separately
        # from the count that -MaxKeys truncates, and a cap must be named, never implied
        # by a smaller number.
        $c[0].Evidence | Should -Match 'entries-total=\d+'
        $c[0].Evidence | Should -Match 'processed-total=\d+'
        $c[0].Evidence | Should -Match 'capped-families=none'
    }

    It 'does not truncate findings at the default -MaxKeys and says so by staying silent' {
        # The truncation notice is the honest half of the cap. With 3 in-tree load points
        # and a cap of 300 it must not fire; if it ever does, the cap accounting is wrong.
        @($script:res | Where-Object {
            $_.RuleId -eq 'loadpoint.app-registered' -and $_.Confidence -eq 'Skipped'
        }).Count | Should -Be 0
    }

    It 'survives a registered value containing an invalid path character' {
        # 'C:\bad|name.dll' makes Path::IsPathRooted throw on .NET Framework. That throw
        # came from inside the resolver and killed the whole cmdlet, so the real assertion
        # is that the run above produced results at all and still found exactly the three
        # in-tree load points.
        $script:res.Count | Should -BeGreaterThan 0
        @($script:res | Where-Object { "$($_.File)" -match '\|' }).Count | Should -Be 0
    }

    It 'leaves a bare COM server name unresolved instead of guessing System32' {
        # System32 resolution is the documented convention for print and netsh families
        # only. Guessing it for a COM server would put a path in the evidence that the
        # registry never contained.
        $guessed = Join-Path (Join-Path $env:SystemRoot 'System32') $script:bareComValue
        @($script:res | Where-Object { "$($_.File)" -eq $guessed }).Count | Should -Be 0
    }

    It 'names the resolved DLL and the host process in the evidence' {
        $f = @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' -and "$($_.File)" -eq $script:cleanDll })
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'ContextMenuHandlers'
        $f[0].Evidence | Should -Match 'explorer\.exe'
        # The registration is INFO in every family; only loadpoint.writable and key-writable are graded.
        $f[0].Severity | Should -Be 'INFO'
    }
}

Describe 'Test-TcpkRegistryLoadPoints - ACL false-positive boundaries' -Skip:(-not $script:isWin) {

    It 'flags an app-registered load point whose directory grants BUILTIN\Users write' {
        $w = @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.writable' -and "$($_.File)" -eq $script:plantDll })
        $w.Count | Should -Be 1
        # Registered in HKCU, so only this user loads it, and files can only be added beside the DLL.
        $w[0].Severity | Should -Be 'INFO'
        $w[0].Evidence | Should -Match '; how=plant;'
        $w[0].Evidence | Should -Match 'S-1-5-32-545'
        # The grant is on the DIRECTORY, not on the file: the file got a protected
        # owner-only DACL. Evidence that blurred the two would misdescribe the fix.
        $w[0].Evidence | Should -Match 'file-grants=\[\]'
        $w[0].Evidence | Should -Not -Match 'dir-grants=\[\]'
    }

    It 'raises exactly one writable finding for the whole fixture tree' {
        # Locks the ACL layer down in both directions at once: it fires for the one
        # deliberately weak directory and for nothing else, so a future loosening of the
        # rights map or of the inherit-only filter shows up here.
        @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.writable' }).Count | Should -Be 1
    }

    It 'does not flag a load point whose DLL and directory are owner-only' {
        @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.writable' -and "$($_.File)" -eq $script:cleanDll }).Count | Should -Be 0
    }

    It 'does not treat an INHERIT-ONLY ACE on the directory as a writable directory' {
        # An inherit-only ACE applies to children created later, not to the object it sits
        # on. Reporting it would be a false positive, and the SDDL alone cannot tell the
        # difference -- the detector cross-checks the propagation flags.
        @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.writable' -and "$($_.File)" -eq $script:ioDll }).Count | Should -Be 0
    }

    It 'still reports the inherit-only case as an app-registered load point' {
        # The registration itself is real; only the writable verdict is withheld.
        @($script:res | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' -and "$($_.File)" -eq $script:ioDll }).Count | Should -Be 1
    }
}

Describe 'Test-TcpkRegistryLoadPoints - scope guards' -Skip:(-not $script:isWin) {

    It 'refuses attribution for a system-wide -Path and says so instead of going silent' {
        $r = @(Test-TcpkRegistryLoadPoints -Path $env:SystemRoot -MaxKeys 25 -WarningAction SilentlyContinue)
        @($r | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' -and $_.Confidence -eq 'Skipped' }).Count | Should -Be 1
        @($r | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' -and $_.Confidence -eq 'Confirmed' }).Count | Should -Be 0
        $c = @($r | Where-Object { $_.RuleId -eq 'loadpoint.census' -and $_.Confidence -eq 'Confirmed' })
        $c.Count | Should -Be 1
        $c[0].Evidence | Should -Match 'attribution-enabled=False'
    }

    It 'honours -MaxKeys and keeps enumeration counts exact when the cap bites' {
        # entries= is an enumeration count and must never shrink because the cap stopped
        # the per-entry work; processed= is the number the cap governs. Conflating them
        # is what turns a truncated census into something that reads as complete.
        $r = @(Test-TcpkRegistryLoadPoints -Path $script:root -MaxKeys 20 -WarningAction SilentlyContinue)
        $c = @($r | Where-Object { $_.RuleId -eq 'loadpoint.census' -and $_.Confidence -eq 'Confirmed' })
        $c.Count | Should -Be 1
        $m = [regex]::Match("$($c[0].Evidence)", 'shell-context-menu entries=(\d+) processed=(\d+)')
        $m.Success | Should -BeTrue
        $entries   = [int]$m.Groups[1].Value
        $processed = [int]$m.Groups[2].Value
        ($processed -le 20) | Should -BeTrue
        ($entries -ge $processed) | Should -BeTrue
    }

    It 'rejects a MaxKeys below the allowed range' {
        { Test-TcpkRegistryLoadPoints -Path $script:root -MaxKeys 1 -WarningAction SilentlyContinue } | Should -Throw
    }

    It 'returns nothing for a path that does not exist' {
        # Deliberate, and documented in .PARAMETER Path. A missing -Path is a caller
        # error, not a check that could not run, and every OsIntegration cmdlet returns
        # silently for it. The silence-is-not-clean rule is carried instead by the
        # loadpoint.census Skipped finding for unreadable registry locations and by the
        # loadpoint.app-registered Skipped findings for a system-wide -Path and for
        # -MaxKeys truncation.
        $missing = Join-Path $script:root 'no-such-subdir'
        @(Test-TcpkRegistryLoadPoints -Path $missing -WarningAction SilentlyContinue).Count | Should -Be 0
    }
}

Describe 'Test-TcpkRegistryLoadPoints - surface' {

    It 'is exported with the documented parameters' {
        $cmd = Get-Command Test-TcpkRegistryLoadPoints -ErrorAction SilentlyContinue
        $cmd | Should -Not -BeNullOrEmpty
        $cmd.Parameters.Keys | Should -Contain 'Path'
        $cmd.Parameters.Keys | Should -Contain 'MaxKeys'
    }

    It 'emits nothing off Windows rather than throwing' -Skip:($script:isWin) {
        @(Test-TcpkRegistryLoadPoints -Path $script:root -WarningAction SilentlyContinue).Count | Should -Be 0
    }
}

Describe 'Test-TcpkRegistryLoadPoints - modelled host' {

    BeforeAll {
        $script:SavedRoot = $env:SystemRoot
        $script:SavedData = $env:ProgramData
        $script:Acme  = 'C:\Program Files\Acme'
        $script:Cls   = 'HKLM\SOFTWARE\Classes'
        $script:Cv    = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'
        $script:Auth  = "$script:Cv\Authentication"
        $script:Print = 'HKLM\SYSTEM\CurrentControlSet\Control\Print'
        $script:Sys   = 'C:\Windows\System32'
        $script:Id1   = '{11111111-2222-3333-4444-555555555501}'
        $script:Id2   = '{11111111-2222-3333-4444-555555555502}'
        $script:Thumb = '{e357fccd-a995-4576-b01f-234630154e96}'
        $script:Fixed = [pscustomobject]@{
            Ok = $true; Os64 = $true; Sources = @{}
            Values = @{
                SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'
                ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
            }
        }
        function Ace([string]$Sid, [int]$Mask) { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $false; ObjectInherit = $false } }
        # Users read and execute, as everywhere below Program Files and System32.
        $script:Stock   = @((Ace 'S-1-5-32-544' 0x1F01FF), (Ace 'S-1-5-32-545' 0x1200A9))
        $script:Write   = @((Ace 'S-1-5-32-545' 0x1301BF))
        $script:AddFile = @((Ace 'S-1-5-32-545' 0x1201BF))
        $script:KeySet  = @((Ace 'S-1-5-32-545' 0x20006))

        # A default value. A REG_EXPAND_SZ one with -Kind.
        function Def([string]$Value, [string]$Kind = 'String') { @{ '' = @($Kind, $Value) } }
        function Com([string]$Clsid, [string]$Dll, [string]$Hive = 'HKLM', [string]$Kind = 'String', [string]$View = '') {
            $k = "$Hive\SOFTWARE\Classes\CLSID\$Clsid\InprocServer32"
            if ($View) { $k = "$View|$k" }
            @{ $k = (Def $Dll $Kind) }
        }
        function Join-Reg([hashtable[]]$Parts) { $o = @{}; foreach ($h in $Parts) { foreach ($k in $h.Keys) { $o[$k] = $h[$k] } }; $o }
        # Spooler start type and host architecture, which every print case needs.
        function Spool([int]$Start = 2, [string]$Arch = 'AMD64') {
            @{
                'HKLM\SYSTEM\CurrentControlSet\Services\Spooler' = @{ Start = @('DWord', $Start) }
                'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' = @{ PROCESSOR_ARCHITECTURE = @('String', $Arch) }
            }
        }
        function Monitor([string]$Dll, [string]$Kind = 'String') { @{ "$script:Print\Monitors\Acme Port" = @{ Driver = @($Kind, $Dll) } } }
        function Processor([string]$Dll, [string]$Env = 'Windows x64', [string]$Dir = 'x64') {
            $o = @{ "$script:Print\Environments\$Env\Print Processors\AcmeProc" = @{ Driver = @('String', $Dll) } }
            $o["$script:Print\Environments\$Env"] = @{}
            if ($Dir) { $o["$script:Print\Environments\$Env"] = @{ Directory = @('String', $Dir) } }
            $o
        }

        # -Reg     key -> value name -> @(kind, value). '32|key' is the 32-bit view of a redirected key
        # -Files   files that exist; -Locked files in a directory that cannot be read
        # -Acl     path -> ACE records, 'denied', stock when not given
        # -Plant   path -> grants of Get-TcpkPlantGrants for a missing file
        # -KeyAcl  key -> ACE records, 'denied', or 'gone' for a key that was deleted since it was read
        # -Twins   Windows path -> file in the tree with the same SHA256, 'unreadable' when not compared
        # -Unread  keys whose read is denied
        function Invoke-Rlp {
            param([hashtable[]]$Reg = @(), [string[]]$Files = @(), [string[]]$Locked = @(), [hashtable]$Acl = @{}, [hashtable]$Plant = @{},
                [hashtable]$KeyAcl = @{}, [hashtable]$Twins = @{}, [string[]]$Unread = @(), [string]$Path = $script:Acme, [int]$MaxKeys = 300, [bool]$Os64 = $true)
            $model = @{ Reg = (Join-Reg $Reg); Files = $Files; Locked = $Locked; Acl = $Acl; Plant = $Plant; KeyAcl = $KeyAcl; Twins = $Twins; Unread = $Unread
                Fixed = $script:Fixed; Stock = $script:Stock; Path = $Path; Os64 = $Os64
                Opened = (New-Object 'System.Collections.Generic.List[string]'); Reads = (New-Object 'System.Collections.Generic.List[string]') }
            $script:Last = $model
            InModuleScope TCPK -Parameters @{ m = $model; p = $Path; n = $MaxKeys } {
                param($m, $p, $n)
                $script:TT = $m
                $env:SystemRoot = 'C:\Windows'
                # The model key for a read in a view, '' when there is none. CLSID below Classes and
                # the rest of HKLM\SOFTWARE have a 32-bit copy, everything else has one for both.
                function script:TtKey([string]$k, [string]$v) {
                    $two = ($k -like 'HK??\SOFTWARE\Classes\CLSID\*' -or ($k -like 'HKLM\SOFTWARE\*' -and $k -notlike 'HKLM\SOFTWARE\Classes*' -and $k -notlike '*\CurrentVersion\Policies\*'))
                    if ($two -and $v -eq '32') { return "32|$k" }
                    return $k
                }
                Mock Assert-TcpkWindows { $true }
                Mock Test-TcpkDllResolveOs64 { $script:TT.Os64 }
                Mock Get-TcpkMachineFixedEnv { $script:TT.Fixed }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = @(); Error = '' } }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
                Mock Get-Item {
                    if ("$LiteralPath" -eq $script:TT.Path) { return [pscustomobject]@{ FullName = $script:TT.Path; PSIsContainer = $true } }
                    throw 'no such key'
                }
                Mock Read-TcpkRegKeyRaw {
                    $script:TT.Reads.Add("$View|$Key")
                    $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                    if ($script:TT.Unread -contains $Key) { $r.Ok = $false; $r.Exists = $true; $r.Error = 'access-denied'; return $r }
                    $k = TtKey $Key $View
                    $r.SubKeyNames = @($script:TT.Reg.Keys | Where-Object { $_.StartsWith("$k\", [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Substring($k.Length + 1).Split('\')[0] } | Sort-Object -Unique)
                    $r.Exists = ($script:TT.Reg.ContainsKey($k) -or $r.SubKeyNames.Count -gt 0)
                    if ($script:TT.Reg.ContainsKey($k)) {
                        $vals = $script:TT.Reg[$k]
                        $r.Values = @(foreach ($n in @($vals.Keys)) {
                            if ($PesterBoundParameters.ContainsKey('ValueName') -and $ValueName -notcontains $n) { continue }
                            [pscustomobject]@{ Name = $n; Kind = $vals[$n][0]; Value = $vals[$n][1] }
                        })
                    }
                    $r
                }
                Mock Read-TcpkRegKeySddl {
                    if ("$($script:TT.KeyAcl[$Key])" -eq 'gone') { return [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; View = $View; Sddl = ''; Error = '' } }
                    if ("$($script:TT.KeyAcl[$Key])" -eq 'denied') { return [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; View = $View; Sddl = ''; Error = 'access-denied' } }
                    [pscustomobject]@{ Ok = $true; Exists = $true; Key = $Key; View = $View; Sddl = "TT|$Key"; Error = '' }
                }
                Mock Get-TcpkKeyAceList { [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($script:TT.KeyAcl["$Sddl".Substring(3)] | Where-Object { $_ }) } }
                Mock Get-TcpkFileAceList {
                    $script:TT.Opened.Add($Path)
                    $a = $script:TT.Acl[$Path]
                    if ("$a" -eq 'denied') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                    if (-not $a) { $a = $script:TT.Stock }
                    [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($a) }
                }
                Mock Get-TcpkPlantGrants {
                    $script:TT.Opened.Add($Path)
                    $g = $script:TT.Plant[$Path]
                    [pscustomobject]@{ Ok = ("$g" -ne 'denied'); Anchor = 'C:\'; Needed = ''; Grants = @($g | Where-Object { $_ -and $_ -ne 'denied' }) }
                }
                Mock Get-TcpkServiceDllFileState { if ($script:TT.Locked -contains $Path) { 'unreadable' } else { 'missing' } }
                Mock Test-Path { $script:TT.Opened.Add("$LiteralPath"); $script:TT.Files -contains "$LiteralPath" }
                Mock Find-TcpkTreeTwin {
                    $t = $script:TT.Twins[$SystemPath]
                    if ($t -eq 'unreadable') { return [pscustomobject]@{ Ok = $false; Found = $false; Twins = @(); Reason = 'system-file-unreadable' } }
                    [pscustomobject]@{ Ok = $true; Found = [bool]$t; Twins = @($t | Where-Object { $_ }); Reason = '' }
                }
                Test-TcpkRegistryLoadPoints -Path $p -MaxKeys $n
            }
        }
        function Rule([object[]]$Found, [string]$Id) { @($Found | Where-Object { $_.RuleId -eq $Id -and $_.Confidence -ne 'Skipped' }) }
        function Skip([object[]]$Found, [string]$Id) { @($Found | Where-Object { $_.RuleId -eq $Id -and $_.Confidence -eq 'Skipped' }) }
        function Census([object[]]$Found) { "$(@(Rule $Found 'loadpoint.census')[0].Evidence)" }
    }
    AfterAll { $env:SystemRoot = $script:SavedRoot; $env:ProgramData = $script:SavedData }

    Context 'shell extensions' {
        It 'finds a <Family> handler registered for <Class>' -ForEach @(
            @{ Family = 'shell-context-menu'; Class = '.acme'; Sub = 'ContextMenuHandlers\Acme' }
            @{ Family = 'shell-context-menu'; Class = 'Directory\Background'; Sub = 'ContextMenuHandlers\Acme' }
            @{ Family = 'shell-context-menu'; Class = '*'; Sub = 'ContextMenuHandlers\Acme' }
            @{ Family = 'shell-property-sheet'; Class = 'Acme.Document'; Sub = 'PropertySheetHandlers\Acme' }
            @{ Family = 'shell-drag-drop'; Class = 'Folder'; Sub = 'DragDropHandlers\Acme' }
            @{ Family = 'shell-copy-hook'; Class = 'Directory'; Sub = 'CopyHookHandlers\Acme' }
            @{ Family = 'shell-type-handler'; Class = 'Acme.Document'; Sub = 'IconHandler' }
            @{ Family = 'shell-type-handler'; Class = 'SystemFileAssociations\.acme'; Sub = '{e357fccd-a995-4576-b01f-234630154e96}' }
        ) {
            $dll = "$script:Acme\ext.dll"
            $r = @(Invoke-Rlp -Files $dll -Reg @{ "$script:Cls\$Class\shellex\$Sub" = (Def $script:Id1) }, (Com $script:Id1 $dll))
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            $a[0].File | Should -Be $dll
            $a[0].Severity | Should -Be 'INFO'
            $a[0].AttributionBasis | Should -Be 'established-footprint'
            $a[0].Title | Should -Match "registered $Family load point: ext\.dll"
            $a[0].Evidence | Should -Match "families=$Family; registrations=1$"
            (Rule $r 'loadpoint.writable').Count | Should -Be 0
            (Skip $r 'loadpoint.census').Count | Should -Be 0
        }
        It 'does not take the interface ID of a type handler for its CLSID' {
            $r = @(Invoke-Rlp -Reg @{ "$script:Cls\.acme\shellex\$($script:Thumb)" = @{} }, (Com $script:Thumb "$script:Acme\ext.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            Census $r | Should -Match 'shell-type-handler entries=0 '
        }
        It 'takes the CLSID from the name of a handler key' {
            $r = @(Invoke-Rlp -Reg @{ "$script:Cls\*\shellex\ContextMenuHandlers\$($script:Id1)" = (Def 'Acme menu') }, (Com $script:Id1 "$script:Acme\ext.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
        }
        It 'gives one finding for a DLL with many registrations and resolves it once' {
            $dll = "$script:Acme\ext.dll"
            $reg = @(Com $script:Id1 $dll; Com $script:Id2 $dll)
            foreach ($i in 1..40) { $reg += @{ "$script:Cls\.acme$i\shellex\$($script:Thumb)" = (Def $script:Id1) } }
            $reg += @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id2) }
            $r = @(Invoke-Rlp -Files $dll -Reg $reg -Acl @{ $dll = $script:Write })
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            $a[0].Title | Should -Match 'registered shell extension load point'
            $a[0].Evidence | Should -Match 'registrations=41$'
            (Rule $r 'loadpoint.writable').Count | Should -Be 1
            Census $r | Should -Match 'shell-type-handler entries=40 processed=1 resolved=1 in-tree=1'
            @($script:Last.Reads | Where-Object { $_ -like "64|HKLM*\CLSID\$($script:Id1)\InprocServer32" }).Count | Should -Be 1
        }
        It 'does not let the cap hide a handler behind many registrations of another' {
            $reg = @(Com $script:Id1 'C:\Other\o.dll'; Com $script:Id2 "$script:Acme\ext.dll")
            foreach ($i in 1..30) { $reg += @{ "$script:Cls\.a$i\shellex\IconHandler" = (Def $script:Id1) } }
            $reg += @{ "$script:Cls\.z\shellex\IconHandler" = (Def $script:Id2) }
            $r = @(Invoke-Rlp -Reg $reg -MaxKeys 20)
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
            Census $r | Should -Match 'capped-families=none'
        }
        It 'names a family that was capped and keeps its count' {
            $reg = @(foreach ($i in 10..34) { @{ "$script:Cls\.a$i\shellex\IconHandler" = (Def "{11111111-2222-3333-4444-5555555555$i}") } })
            $r = @(Invoke-Rlp -Reg $reg -MaxKeys 20)
            Census $r | Should -Match 'shell-type-handler entries=25 processed=20 '
            Census $r | Should -Match 'capped-families=shell-type-handler'
        }
        It 'finds a handler whose server is registered for 32-bit processes only, and says who loads it' {
            $dll = "$script:Acme\ext32.dll"
            $r = @(Invoke-Rlp -Files $dll -Reg @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 $dll -View '32'))
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            $a[0].Evidence | Should -Match 'loaded-by=32-bit processes'
        }
        It 'grades a replaceable DLL <Case>: <Sev> <Conf>' -ForEach @(
            @{ Case = 'registered for all users'; Hive = 'HKLM'; Com = 'HKLM'; Sev = 'HIGH'; Conf = 'Confirmed' }
            @{ Case = 'with the handler key in HKCU'; Hive = 'HKCU'; Com = 'HKLM'; Sev = 'LOW'; Conf = 'Confirmed' }
            @{ Case = 'with the CLSID in HKCU'; Hive = 'HKLM'; Com = 'HKCU'; Sev = 'LOW'; Conf = 'Confirmed' }
        ) {
            $dll = "$script:Acme\ext.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg @{ "$Hive\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 $dll -Hive $Com))
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be $Sev
            $w[0].Confidence | Should -Be $Conf
            $w[0].Evidence | Should -Match 'how=replace'
            $w[0].Evidence | Should -Match 'loader-class=none-found'
            $w[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'grades the DLL by the registration with the widest effect' {
            $dll = "$script:Acme\ext.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg `
                @{ 'HKCU\SOFTWARE\Classes\.a\shellex\ContextMenuHandlers\Acme' = (Def $script:Id1) },
                @{ "$script:Cls\.b\shellex\PropertySheetHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'HIGH'
            # One handler for all users, whose CLSID the scanning user also has in HKCU.
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg `
                @{ "$script:Cls\.b\shellex\PropertySheetHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 $dll -Hive 'HKCU'), (Com $script:Id1 $dll))
            @((Rule $r 'loadpoint.writable').Severity) | Should -Be @('HIGH')
        }
        It 'keeps a path with a per-user variable to the user it was resolved for' {
            $script:Saved = $env:LOCALAPPDATA
            $env:LOCALAPPDATA = 'C:\Users\me\AppData\Local'
            try {
                $dll = 'C:\Users\me\AppData\Local\Acme\ext.dll'
                $r = @(Invoke-Rlp -Path 'C:\Users\me\AppData\Local\Acme' -Files $dll -Acl @{ $dll = $script:Write } -Reg `
                    @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 '%LOCALAPPDATA%\Acme\ext.dll' -Kind 'ExpandString'))
            } finally { $env:LOCALAPPDATA = $script:Saved }
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'LOW'
        }
        It 'does not claim a load through text the registry does not expand' {
            $dll = "$script:Acme\ext.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg `
                @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 '%ProgramFiles%\Acme\ext.dll'))
            (Rule $r 'loadpoint.writable')[0].Confidence | Should -Be 'Inferred'
        }
        It 'resolves the parent of a relative segment before comparing with the tree' {
            $r = @(Invoke-Rlp -Reg @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 "$script:Acme\..\Other\ext.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            Census $r | Should -Match 'out-of-tree=1;'
        }
        It 'reads the list <Family>: <Sev> <Conf>' -ForEach @(
            @{ Family = 'shell-icon-overlay'; Key = 'Explorer\ShellIconOverlayIdentifiers\ Acme'; Value = ''; Data = 'ID'; Sev = 'HIGH'; Conf = 'Confirmed'; Hook = '' }
            @{ Family = 'shell-service-object'; Key = 'Explorer\ShellServiceObjects\ID'; Value = 'AutoStart'; Data = ''; Sev = 'MEDIUM'; Conf = 'Inferred'; Hook = '' }
            @{ Family = 'shell-preview-list'; Key = 'PreviewHandlers'; Value = 'ID'; Data = 'Acme preview'; Sev = 'MEDIUM'; Conf = 'Inferred'; Hook = '' }
            @{ Family = 'shell-execute-hook'; Key = 'Explorer\ShellExecuteHooks'; Value = 'ID'; Data = ''; Sev = 'HIGH'; Conf = 'Confirmed'; Hook = '1' }
            @{ Family = 'shell-execute-hook'; Key = 'Explorer\ShellExecuteHooks'; Value = 'ID'; Data = ''; Sev = 'LOW'; Conf = 'Confirmed'; Hook = '' }
        ) {
            $dll = "$script:Acme\ext.dll"
            $reg = @{ "$script:Cv\$($Key.Replace('ID', $script:Id1))" = @{ $Value.Replace('ID', $script:Id1) = @('String', $Data.Replace('ID', $script:Id1)) } }
            if ($Hook) { $reg["$script:Cv\Policies\Explorer"] = @{ EnableShellExecuteHooks = @('DWord', 1) } }
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg $reg, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            "$($w[0].Severity) $($w[0].Confidence)" | Should -Be "$Sev $Conf"
            Census $r | Should -Match "$Family entries=1 processed=1 resolved=1 in-tree=1"
            (Rule $r 'loadpoint.app-registered')[0].Severity | Should -Be 'INFO'
        }
        It 'does not claim that execute hooks are off when the policy was not read' {
            $dll = "$script:Acme\ext.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Unread "$script:Cv\Policies\Explorer" -Reg `
                @{ "$script:Cv\Explorer\ShellExecuteHooks" = @{ $script:Id1 = @('String', '') } }, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.writable'
            "$($w[0].Severity) $($w[0].Confidence)" | Should -Be 'MEDIUM Inferred'
            (Skip $r 'loadpoint.census')[0].Evidence | Should -Match 'Policies\\Explorer \(access-denied\)'
        }
        It 'does not read the 32-bit copy of a list that only Explorer uses' {
            $r = @(Invoke-Rlp -Reg @{ "32|$script:Cv\Explorer\ShellServiceObjects\$($script:Id1)" = @{} }, (Com $script:Id1 "$script:Acme\a32.dll" -View '32'))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
        }
        It 'looks up a preview handler of the scanning user in both CLSID views' {
            $r = @(Invoke-Rlp -Reg @{ 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\PreviewHandlers' = @{ $script:Id1 = @('String', 'Acme') } }, (Com $script:Id1 "$script:Acme\a32.dll" -View '32'))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
            Census $r | Should -Match 'shell-preview-list entries=1 '
        }
        It 'reads the 32-bit copy of a list with the 32-bit CLSID key' {
            $r = @(Invoke-Rlp -Reg @{ "32|$script:Cv\Explorer\ShellIconOverlayIdentifiers\Acme" = (Def $script:Id1) }, (Com $script:Id1 "$script:Acme\a64.dll"), (Com $script:Id1 "$script:Acme\a32.dll" -View '32'))
            @((Rule $r 'loadpoint.app-registered').File) | Should -Be @("$script:Acme\a32.dll")
        }
        It 'asks each class once, and reads a 32-bit Windows in one view' {
            $reg = @{ "$script:Cls\.a\shellex\IconHandler" = (Def $script:Id1); "$script:Cls\.b" = @{}; "$script:Cls\.c" = @{} }
            $null = @(Invoke-Rlp -Reg $reg)
            @($script:Last.Reads | Where-Object { $_ -like '*\Classes\.?\shellex' }).Count | Should -Be 3
            $r = @(Invoke-Rlp -Os64 $false -Reg $reg, (Com $script:Id1 "$script:Acme\ext.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
            @($script:Last.Reads | Where-Object { $_ -notlike 'Default|*' }).Count | Should -Be 0
        }
        It 'counts a handler once in the census, however many hives and views hold its CLSID' {
            $ov = 'Explorer\ShellIconOverlayIdentifiers\Other'
            $reg = @{ "$script:Cls\.a\shellex\IconHandler" = (Def $script:Id1); "$script:Cls\.b\shellex\IconHandler" = (Def $script:Id2)
                "$script:Cv\$ov" = (Def $script:Id1); "32|$script:Cv\$ov" = (Def $script:Id1) },
                (Com $script:Id1 'C:\Other\o.dll'), (Com $script:Id1 'C:\Other\o32.dll' -View '32'), (Com $script:Id1 'C:\Other\u.dll' -Hive 'HKCU'),
                (Com $script:Id2 'mscoree.dll'), (Com $script:Id2 'mscoree.dll' -View '32')
            $r = @(Invoke-Rlp -Reg $reg)
            # Two icon handlers, one of them a bare name, and one overlay in the list of each view.
            (Rule $r 'loadpoint.census')[0].Title | Should -Match ': 4 registered, 4 examined, 3 outside the audited tree$'
            Census $r | Should -Match 'shell-type-handler entries=2 processed=2 resolved=1 in-tree=0'
            Census $r | Should -Match 'shell-icon-overlay entries=2 processed=2 resolved=2 in-tree=0'
            Census $r | Should -Match 'entries-total=4; processed-total=4; out-of-tree=3; unresolved=1;'
        }
        It 'does not say that Explorer itself loads a preview handler' {
            $dll = "$script:Acme\prev.dll"
            $r = @(Invoke-Rlp -Files $dll -Reg @{ "$script:Cls\.acme\shellex\{8895b1c6-b41f-4c1c-a562-0d564250836f}" = (Def $script:Id1) }, (Com $script:Id1 $dll))
            (Rule $r 'loadpoint.app-registered')[0].Evidence | Should -Match 'loaded-by=[^;]*previews and thumbnails: a separate host process'
        }
        It 'says so when the time for the sweep runs out' {
            $u = InModuleScope TCPK {
                Mock Test-TcpkCheckBudgetExpired { $true }
                Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = $true; Exists = $true; Values = @(); SubKeyNames = @('.a', '.b'); Error = '' } }
                $l = New-Object 'System.Collections.Generic.List[string]'
                $null = @(Get-TcpkShellExRegistrations -Hive 'HKLM' -Unread $l)
                $l.ToArray()
            }
            @($u).Count | Should -Be 1
            $u | Should -Match '2 of 2 classes: the time for this check ran out'
        }
    }

    Context 'credential providers' {
        It 'grades a replaceable <Source>: <Conf>, boundary <Boundary>' -ForEach @(
            @{ Source = 'credential-provider'; Key = 'Credential Providers'; Conf = 'Confirmed'; Boundary = $true }
            @{ Source = 'credential-provider-filter'; Key = 'Credential Provider Filters'; Conf = 'Confirmed'; Boundary = $true }
            @{ Source = 'plap-provider'; Key = 'PLAP Providers'; Conf = 'Inferred'; Boundary = $false }
        ) {
            $dll = "$script:Acme\cp.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg @{ "$script:Auth\$Key\$($script:Id1)" = (Def 'Acme') }, (Com $script:Id1 $dll))
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            $a[0].Severity | Should -Be 'INFO'
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'HIGH'
            $w[0].Confidence | Should -Be $Conf
            $w[0].Evidence | Should -Match 'loader-class=system'
            ($w[0].Evidence -match 'boundary=true') | Should -Be $Boundary
            # The attack graph reads this phrase as a measured SYSTEM loader.
            ($w[0].Evidence -match 'loaded-by=[^;]*\bas SYSTEM\b') | Should -Be $Boundary
        }
        It 'grades a missing DLL that a standard user can create' {
            $dll = "$script:Acme\gone\cp.dll"
            $r = @(Invoke-Rlp -Plant @{ $dll = 'BUILTIN\Users -> AppendData/AddSubdirectory' } -Reg @{ "$script:Auth\Credential Provider Filters\$($script:Id1)" = @{} }, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.writable'
            $w[0].Severity | Should -Be 'HIGH'
            $w[0].Evidence | Should -Match 'dll-present=False; .*how=create; .*boundary=true'
        }
        It 'grades a provider that is turned off LOW without a boundary' {
            $dll = "$script:Acme\cp.dll"
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -Reg @{ "$script:Auth\Credential Providers\$($script:Id1)" = @{ Disabled = @('DWord', 1) } }, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.writable'
            $w[0].Severity | Should -Be 'LOW'
            $w[0].Evidence | Should -Not -Match 'boundary=true|as SYSTEM'
            $w[0].Evidence | Should -Match 'Disabled=1'
            (Rule $r 'loadpoint.app-registered')[0].Severity | Should -Be 'INFO'
        }
        It 'does not resolve through <Case>, which LogonUI never reads' -ForEach @(
            @{ Case = 'the hive of the scanning user'; Hive = 'HKCU'; View = '' }
            @{ Case = 'the 32-bit registry view'; Hive = 'HKLM'; View = '32' }
        ) {
            $r = @(Invoke-Rlp -Reg @{ "$script:Auth\Credential Providers\$($script:Id1)" = @{} }, (Com $script:Id1 "$script:Acme\cp.dll" -Hive $Hive -View $View))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            Census $r | Should -Match 'unresolved=1;'
        }
        It 'does not resolve a per-user variable with the value of the scanning user' {
            $script:Saved = $env:APPDATA
            $env:APPDATA = 'C:\Program Files'
            try { $r = @(Invoke-Rlp -Reg @{ "$script:Auth\Credential Providers\$($script:Id1)" = @{} }, (Com $script:Id1 '%APPDATA%\Acme\cp.dll' -Kind 'ExpandString')) }
            finally { $env:APPDATA = $script:Saved }
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
        }
        It 'skips a key name that is no CLSID' {
            $r = @(Invoke-Rlp -Reg @{ "$script:Auth\Credential Providers\x" = @{} }, (Com 'x' "$script:Acme\cp.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
        }
    }

    Context 'print families' {
        It 'ties a <Source> in a Windows directory to the target by hash' -ForEach @(
            @{ Source = 'print-monitor'; At = 'C:\Windows\System32\acme.dll' }
            @{ Source = 'print-provider'; At = 'C:\Windows\System32\acme.dll' }
            @{ Source = 'print-processor'; At = 'C:\Windows\System32\spool\prtprocs\x64\acme.dll' }
        ) {
            $reg = switch ($Source) {
                'print-monitor' { Monitor 'acme.dll' }
                'print-provider' { @{ "$script:Print\Providers\Acme" = @{ Name = @('String', 'acme.dll') }; "$script:Print\Providers" = @{ Order = @('MultiString', @('LanMan Print Services', 'Acme')) } } }
                'print-processor' { Processor 'acme.dll' }
            }
            $r = @(Invoke-Rlp -Files $At -Twins @{ $At = "$script:Acme\drv\acme.dll" } -Reg $reg, (Spool))
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            $a[0].File | Should -Be $At
            $a[0].Severity | Should -Be 'INFO'
            $a[0].Evidence | Should -Match 'attribution=sha256-twin; twin=C:\\Program Files\\Acme\\drv\\acme\.dll'
            $a[0].Evidence | Should -Match 'load-state=active'
            # System32 as Windows installs it.
            (Rule $r 'loadpoint.writable').Count | Should -Be 0
            (Rule $r 'loadpoint.key-writable').Count | Should -Be 0
            Census $r | Should -Match "$Source entries=1 processed=1 resolved=1 in-tree=0 hash-twin=1"
        }
        It 'leaves a DLL with the same name and other bytes in the census' {
            $r = @(Invoke-Rlp -Files "$script:Sys\acme.dll", "$script:Acme\acme.dll" -Reg (Monitor 'acme.dll'), (Spool))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            Census $r | Should -Match 'out-of-tree=1;'
            Census $r | Should -Match 'print-monitor:acme\.dll'
        }
        It 'does not look for a twin of a file outside Windows' {
            $r = @(Invoke-Rlp -Twins @{ 'C:\Other\acme.dll' = "$script:Acme\acme.dll" } -Reg (Monitor 'C:\Other\acme.dll'), (Spool))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
        }
        It 'says so when the bytes could not be compared' {
            $r = @(Invoke-Rlp -Twins @{ "$script:Sys\acme.dll" = 'unreadable' } -Reg (Monitor 'acme.dll'), (Spool))
            (Skip $r 'loadpoint.census')[0].Evidence | Should -Match 'acme\.dll \(not compared with the files of the target'
        }
        It 'uses a twin for a bare COM server name, and nothing without one' {
            $reg = @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 'ext.dll')
            (Rule @(Invoke-Rlp -Files "$script:Sys\ext.dll" -Twins @{ "$script:Sys\ext.dll" = "$script:Acme\ext.dll" } -Reg $reg) 'loadpoint.app-registered').Count | Should -Be 1
            $r = @(Invoke-Rlp -Files "$script:Sys\ext.dll" -Reg $reg)
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            Census $r | Should -Match 'out-of-tree=0; unresolved=1;'
        }
        It 'ties nothing to a system-wide -Path' {
            $env:ProgramData = 'C:\ProgramData'
            $r = @(Invoke-Rlp -Path 'C:\Windows' -Files "$script:Sys\acme.dll" -Twins @{ "$script:Sys\acme.dll" = 'C:\Windows\x\acme.dll' } -Reg (Monitor 'acme.dll'), (Spool))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 0
            (Skip $r 'loadpoint.app-registered').Count | Should -Be 1
        }
        It 'takes a processor from <Want>' -ForEach @(
            @{ Value = 'acme.dll'; Env = 'Windows x64'; Dir = 'x64'; Arch = 'AMD64'; Want = 'C:\Windows\System32\spool\prtprocs\x64\acme.dll' }
            @{ Value = 'acme.dll'; Env = 'Windows x64'; Dir = ''; Arch = 'AMD64'; Want = 'C:\Windows\System32\spool\prtprocs\x64\acme.dll' }
            @{ Value = '..\acme.dll'; Env = 'Windows ARM64'; Dir = 'ARM64'; Arch = 'ARM64'; Want = 'C:\Windows\System32\spool\prtprocs\acme.dll' }
            @{ Value = '..\..\..\..\..\Program Files\Acme\pp.dll'; Env = 'Windows x64'; Dir = 'x64'; Arch = 'AMD64'; Want = 'C:\Program Files\Acme\pp.dll' }
        ) {
            $r = @(Invoke-Rlp -Files $Want -Twins @{ $Want = "$script:Acme\t.dll" } -Acl @{ $Want = $script:Write } -Reg (Processor $Value $Env $Dir), (Spool 2 $Arch))
            $w = Rule $r 'loadpoint.writable'
            $w.Count | Should -Be 1
            $w[0].File | Should -Be $Want
            "$($w[0].Severity) $($w[0].Confidence)" | Should -Be 'HIGH Confirmed'
            $w[0].Evidence | Should -Match 'boundary=true'
        }
        It 'grades a replaceable DLL of <Case>: <Want>' -ForEach @(
            @{ Case = 'a monitor'; What = 'mon'; Start = 2; Arch = 'AMD64'; Want = 'HIGH Confirmed True' }
            @{ Case = 'a monitor while the spooler is disabled'; What = 'mon'; Start = 4; Arch = 'AMD64'; Want = 'LOW Confirmed False' }
            @{ Case = 'a monitor when the start type is missing'; What = 'mon'; Start = -1; Arch = 'AMD64'; Want = 'HIGH Inferred False' }
            @{ Case = 'a processor registered with a full path'; What = 'proc'; Start = 2; Arch = 'AMD64'; Want = 'HIGH Inferred False' }
            @{ Case = 'a processor of another architecture'; What = 'rel'; Start = 2; Arch = 'ARM64'; Want = 'LOW Confirmed False' }
            @{ Case = 'a processor when the architecture is not known'; What = 'rel'; Start = 2; Arch = ''; Want = 'HIGH Inferred False' }
            @{ Case = 'a provider in the Order list'; What = 'prov'; Order = 'Acme'; Start = 2; Arch = 'AMD64'; Want = 'HIGH Confirmed True' }
            @{ Case = 'a provider that is not in the Order list'; What = 'prov'; Order = 'LanMan Print Services'; Start = 2; Arch = 'AMD64'; Want = 'HIGH Inferred False' }
        ) {
            $dll = "$script:Acme\acme.dll"
            $reg = switch ($What) {
                'mon' { Monitor $dll }
                'proc' { Processor $dll }
                'rel' { Processor '..\..\..\..\..\Program Files\Acme\acme.dll' }
                'prov' { @{ "$script:Print\Providers\Acme" = @{ Name = @('String', $dll) }; "$script:Print\Providers" = @{ Order = @('MultiString', @($Order)) } } }
            }
            $sp = Spool $Start $Arch
            if ($Start -lt 0) { $sp['HKLM\SYSTEM\CurrentControlSet\Services\Spooler'] = @{} }
            $k = @($reg.Keys | Where-Object { $_ -match '\\(Acme|Acme Port|AcmeProc)$' })[0]
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -KeyAcl @{ $k = $script:KeySet } -Reg $reg, $sp)
            # The key that names the DLL is graded like the DLL.
            foreach ($id in 'loadpoint.writable', 'loadpoint.key-writable') {
                $w = Rule $r $id
                $w.Count | Should -Be 1 -Because $id
                "$($w[0].Severity) $($w[0].Confidence) $($w[0].Evidence -match 'boundary=true')" | Should -Be $Want -Because $id
                $w[0].Evidence | Should -Match 'loader=service:Spooler:LocalSystem; loader-class=system'
                ($w[0].Evidence -match '\bas SYSTEM\b') | Should -Be ($Want -like '*True') -Because $id
            }
        }
        It 'does not count DELETE, AddFile below ProgramData or stock rights, and grades AddFile elsewhere one step down' {
            $at = { param($Dir, $DirAcl, $FileAcl)
                $a = @{ $Dir = $DirAcl; "$Dir\m.dll" = $FileAcl }
                Rule @(Invoke-Rlp -Path $Dir -Files "$Dir\m.dll" -Acl $a -Reg (Monitor "$Dir\m.dll"), (Spool)) 'loadpoint.writable'
            }
            @(& $at 'C:\Program Files\Acme' $script:Stock $script:Stock).Count | Should -Be 0
            @(& $at 'C:\Program Files\Acme' $script:Stock @((Ace 'S-1-5-32-545' 0x1300A9))).Count | Should -Be 0
            @(& $at 'C:\ProgramData\Acme' $script:AddFile $script:Stock).Count | Should -Be 0
            # Everyone is not whom Windows gives that right to.
            @(& $at 'C:\ProgramData\Acme' @((Ace 'S-1-1-0' 0x1201BF)) $script:Stock).Count | Should -Be 1
            $w = @(& $at 'C:\Acme' $script:AddFile $script:Stock)
            $w.Count | Should -Be 1
            $w[0].Severity | Should -Be 'MEDIUM'
            $w[0].Evidence | Should -Match 'how=plant'
            $w[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'never opens a DLL on <Case>' -ForEach @(
            @{ Case = 'a share'; Root = '\\srv\share\Acme' }
            @{ Case = 'a mapped drive'; Root = 'S:\Acme' }
        ) {
            $r = @(Invoke-Rlp -Path $Root -Reg (Monitor "$Root\m.dll"), (Spool))
            (Rule $r 'loadpoint.app-registered')[0].Evidence | Should -Match 'dll-present=not-checked'
            (Skip $r 'loadpoint.acl-unreadable')[0].Evidence | Should -Match 'm\.dll \(network path, not opened\)'
            @($script:Last.Opened | Where-Object { $_ -like '*m.dll' -or $_ -eq $Root }).Count | Should -Be 0
        }
        It 'names a DLL it could not look at: <Case>' -ForEach @(
            @{ Case = 'the directory cannot be read'; Locked = @('C:\Program Files\Acme\m.dll'); Files = @(); Acl = @{} }
            @{ Case = 'the ACL is refused'; Locked = @(); Files = @('C:\Program Files\Acme\m.dll'); Acl = @{ 'C:\Program Files\Acme\m.dll' = 'denied' } }
        ) {
            $dll = "$script:Acme\m.dll"
            $r = @(Invoke-Rlp -Files $Files -Locked $Locked -Acl $Acl -Plant @{ $dll = 'BUILTIN\Users -> WriteData/AddFile' } -Reg (Monitor $dll), (Spool))
            (Rule $r 'loadpoint.writable').Count | Should -Be 0
            (Skip $r 'loadpoint.acl-unreadable')[0].Evidence | Should -Match 'm\.dll'
        }
        It 'keeps text from the registry out of the evidence tokens' {
            $r = @(Invoke-Rlp -Reg @{ "$script:Print\Monitors\x; boundary=true" = @{ Driver = @('String', "$script:Acme\m.dll") } }, (Spool 4))
            (Rule $r 'loadpoint.app-registered')[0].Evidence | Should -Not -Match '; boundary=true'
        }
    }

    Context 'the key that names the DLL' {
        It 'reports the server key of a credential provider whose DLL is protected' {
            $dll = "$script:Acme\cp.dll"
            $k = "$script:Cls\CLSID\$($script:Id1)\InprocServer32"
            $r = @(Invoke-Rlp -Files $dll -KeyAcl @{ $k = $script:KeySet } -Reg @{ "$script:Auth\Credential Providers\$($script:Id1)" = @{} }, (Com $script:Id1 $dll))
            (Rule $r 'loadpoint.writable').Count | Should -Be 0
            $w = Rule $r 'loadpoint.key-writable'
            $w.Count | Should -Be 1
            $w[0].File | Should -Be $k
            "$($w[0].Severity) $($w[0].Confidence)" | Should -Be 'HIGH Confirmed'
            $w[0].Evidence | Should -Match 'value=\(default\); .*grants=.* -> SetValue,CreateSubKey.*loader-class=system; load-state=active; boundary=true'
        }
        It 'grades a server key by the entry that is loaded when another entry with it is <Case>' -ForEach @(
            @{ Case = 'turned off'; Off = 'Credential Providers'; Want = 'HIGH Confirmed True' }
            @{ Case = 'turned off and the rest is not certain'; Off = 'Credential Providers'; Other = 'PLAP Providers'; Want = 'HIGH Inferred False' }
        ) {
            if (-not $Other) { $Other = 'Credential Provider Filters' }
            $dll = "$script:Acme\cp.dll"
            $r = @(Invoke-Rlp -Files $dll -KeyAcl @{ "$script:Cls\CLSID\$($script:Id1)\InprocServer32" = $script:KeySet } -Reg `
                @{ "$script:Auth\$Off\$($script:Id1)" = @{ Disabled = @('DWord', 1) }; "$script:Auth\$Other\$($script:Id1)" = @{} }, (Com $script:Id1 $dll))
            $w = Rule $r 'loadpoint.key-writable'
            $w.Count | Should -Be 1
            "$($w[0].Severity) $($w[0].Confidence) $($w[0].Evidence -match 'boundary=true')" | Should -Be $Want
        }
        It 'does not report <Case>' -ForEach @(
            @{ Case = 'read access'; Mask = 0x20019; Sid = 'S-1-5-32-545' }
            @{ Case = 'the right to create subkeys'; Mask = 0x4; Sid = 'S-1-5-32-545' }
            @{ Case = 'full control for Administrators'; Mask = 0xF003F; Sid = 'S-1-5-32-544' }
        ) {
            $r = @(Invoke-Rlp -KeyAcl @{ "$script:Print\Monitors\Acme Port" = @((Ace $Sid $Mask)) } -Reg (Monitor "$script:Acme\m.dll"), (Spool))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
            (Rule $r 'loadpoint.key-writable').Count | Should -Be 0
        }
        It 'does not read the key of a registration that is not the target''s, or of a shell extension' {
            $r = @(Invoke-Rlp -KeyAcl @{ "$script:Print\Monitors\Acme Port" = $script:KeySet; "$script:Cls\CLSID\$($script:Id1)\InprocServer32" = $script:KeySet } -Reg `
                (Monitor 'C:\Other\m.dll'), (Spool), @{ "$script:Cls\*\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 "$script:Acme\ext.dll"))
            (Rule $r 'loadpoint.app-registered').Count | Should -Be 1
            (Rule $r 'loadpoint.key-writable').Count | Should -Be 0
        }
        It 'does not blame the parent of a key that is gone' {
            $r = @(Invoke-Rlp -KeyAcl @{ "$script:Print\Monitors\Acme Port" = 'gone'; "$script:Print\Monitors" = $script:KeySet } -Reg (Monitor "$script:Acme\m.dll"), (Spool))
            (Rule $r 'loadpoint.key-writable').Count | Should -Be 0
        }
        It 'names a key whose ACL was refused' {
            $r = @(Invoke-Rlp -KeyAcl @{ "$script:Print\Monitors\Acme Port" = 'denied' } -Reg (Monitor "$script:Acme\m.dll"), (Spool))
            (Rule $r 'loadpoint.key-writable').Count | Should -Be 0
            (Skip $r 'loadpoint.key-acl-unreadable')[0].Evidence | Should -Match 'Monitors\\Acme Port \(access-denied\)'
        }
    }

    Context 'the registration itself' {
        # loadpoint.app-registered is INFO in every family and load state. The grades of
        # loadpoint.writable and loadpoint.key-writable stay as they were.
        It '<Case>: app-registered INFO, writable <W>, key-writable <K>' -ForEach @(
            @{ Case = 'credential provider, loaded'; W = 'HIGH Confirmed'; K = 'HIGH Confirmed'; Leaf = 'cp.dll'; Key = 'Auth'; Off = $false }
            @{ Case = 'credential provider, Disabled=1'; W = 'LOW Confirmed'; K = 'LOW Confirmed'; Leaf = 'cp.dll'; Key = 'Auth'; Off = $true }
            @{ Case = 'print monitor, loaded'; W = 'HIGH Confirmed'; K = 'HIGH Confirmed'; Leaf = 'm.dll'; Key = 'Print'; Off = $false }
            @{ Case = 'print monitor, Spooler disabled'; W = 'LOW Confirmed'; K = 'LOW Confirmed'; Leaf = 'm.dll'; Key = 'Print'; Off = $true }
            @{ Case = 'shell extension for all users'; W = 'HIGH Confirmed'; K = ''; Leaf = 'ext.dll'; Key = 'Shell'; Off = $false }
            @{ Case = 'shell execute hook without the policy'; W = 'LOW Confirmed'; K = ''; Leaf = 'ext.dll'; Key = 'Hook'; Off = $true }
        ) {
            $dll = "$script:Acme\$Leaf"
            # The key that names the DLL, writable by Users in every row. For a shell extension that
            # is the CLSID key, which this check does not read.
            $nameKey = "$script:Cls\CLSID\$($script:Id1)\InprocServer32"
            switch ($Key) {
                'Auth' {
                    $v = Def 'Acme'; if ($Off) { $v = @{ Disabled = @('DWord', 1) } }
                    $reg = @(@{ "$script:Auth\Credential Providers\$($script:Id1)" = $v }, (Com $script:Id1 $dll))
                }
                'Print' { $nameKey = "$script:Print\Monitors\Acme Port"; $st = 2; if ($Off) { $st = 4 }; $reg = @((Monitor $dll), (Spool $st)) }
                'Shell' { $reg = @(@{ "$script:Cls\.acme\shellex\ContextMenuHandlers\Acme" = (Def $script:Id1) }, (Com $script:Id1 $dll)) }
                'Hook' { $reg = @(@{ "$script:Cv\Explorer\ShellExecuteHooks" = @{ $script:Id1 = @('String', '') } }, (Com $script:Id1 $dll)) }
            }
            $r = @(Invoke-Rlp -Files $dll -Acl @{ $dll = $script:Write } -KeyAcl @{ $nameKey = $script:KeySet } -Reg $reg)
            $a = Rule $r 'loadpoint.app-registered'
            $a.Count | Should -Be 1
            "$($a[0].Severity) $($a[0].Confidence)" | Should -Be 'INFO Confirmed'
            $a[0].Description | Should -Match 'The registration alone is INFO\. Whether a standard user can replace the DLL is reported as loadpoint\.writable'
            @((Rule $r 'loadpoint.writable') | ForEach-Object { "$($_.Severity) $($_.Confidence)" }) | Should -Be @($W)
            $kw = @((Rule $r 'loadpoint.key-writable') | ForEach-Object { "$($_.Severity) $($_.Confidence)" })
            # The description names loadpoint.key-writable only for a family whose key is read.
            if ($K) {
                $kw | Should -Be @($K)
                $a[0].Description | Should -Match 'and whether they can change the value that names it as loadpoint\.key-writable\.$'
            } else {
                $kw.Count | Should -Be 0
                $a[0].Description | Should -Not -Match 'key-writable'
                $a[0].Description | Should -Match 'The CLSID key that names it is not read here; that is left to Test-TcpkComHijack\.$'
            }
        }
        It 'keeps host processes apart when the audit aggregates the rows' {
            # One grade for every family: aggregation must not put a shell extension or a print
            # monitor that is not loaded under the credential provider's host process.
            $cp = "$script:Acme\cp.dll"; $ext = "$script:Acme\ext.dll"; $ext2 = "$script:Acme\ext2.dll"; $mon = "$script:Acme\m.dll"
            $id3 = '{11111111-2222-3333-4444-555555555503}'
            $reg = @(@{ "$script:Auth\Credential Providers\$($script:Id1)" = (Def 'Acme') }, (Com $script:Id1 $cp),
                @{ "$script:Cls\.acme\shellex\ContextMenuHandlers\Acme" = (Def $script:Id2) }, (Com $script:Id2 $ext),
                @{ "$script:Cls\.acme2\shellex\ContextMenuHandlers\Acme2" = (Def $id3) }, (Com $id3 $ext2),
                (Monitor $mon), (Spool 4))
            $r = @(Invoke-Rlp -Files $cp, $ext, $ext2, $mon -Reg $reg)
            @(Rule $r 'loadpoint.app-registered').Count | Should -Be 4
            $agg = @(InModuleScope TCPK -Parameters @{ r = $r } { param($r) @($r | Resolve-TcpkFindings -AggregateOnly) })
            $rows = @($agg | Where-Object { $_.RuleId -eq 'loadpoint.app-registered' } | Sort-Object Title)
            @($rows | ForEach-Object { "$($_.Title)" }) | Should -Be @(
                'App-registered credential-provider load point: cp.dll'
                'App-registered print-monitor load point: m.dll'
                'App-registered shell-context-menu load point (2 affected)')
            $rows[0].Description | Should -Match 'Host process: LogonUI\.exe'
            $rows[1].Description | Should -Match 'Host process: spoolsv\.exe \(SYSTEM\), but not at present'
            $rows[2].Description | Should -Match 'Host process: explorer\.exe'
            @($rows[2].Affected | Sort-Object) | Should -Be @('ext.dll', 'ext2.dll')
        }
        It 'leaves the Skipped records as they were' {
            $r = @(Invoke-Rlp -Path 'C:\Windows')
            $s = Skip $r 'loadpoint.app-registered'
            $s.Count | Should -Be 1
            "$($s[0].Severity) $($s[0].Confidence)" | Should -Be 'INFO Skipped'
        }
        It 'every emission of the rule is INFO, netsh and WER families included' {
            # The netsh and WER readers take paths through [IO.Path], which this model cannot feed
            # off Windows, so the source is read: one emission site, a literal INFO.
            $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'Public/OsIntegration/Test-TcpkRegistryLoadPoints.ps1'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$null, [ref]$null)
            $emit = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-TcpkFinding' -and $n.Extent.Text -match "-RuleId 'loadpoint\.app-registered'" }, $true))
            $emit.Count | Should -Be 1
            $el = @($emit[0].CommandElements | ForEach-Object { "$_" })
            $el[[array]::IndexOf($el, '-Severity') + 1] | Should -Be "'INFO'"
        }
        It 'the help says what the registration finding shows, and not that the host loads the DLL' {
            $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'Public/OsIntegration/Test-TcpkRegistryLoadPoints.ps1'
            $h = (Get-Content -LiteralPath $src -Raw) -replace '\s+', ' '
            $h | Should -Match 'loadpoint\.app-registered, is INFO in every family, loaded at present or not: it names the host process the registry tells to load a file the application ships\. It does not say that anyone can change the file or the value\.'
            $h | Should -Not -Match 'says which host process loads a file'
        }
    }

    Context 'what was not read' {
        It 'names <_>' -ForEach @(
            'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors', 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers'
            'HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments', 'HKLM\SYSTEM\CurrentControlSet\Services\Spooler'
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters'
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers'
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects'
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\Acme'
            'HKLM\SOFTWARE\Classes', 'HKCU\SOFTWARE\Classes', 'HKLM\SOFTWARE\Classes\.acme\shellex'
        ) {
            $r = @(Invoke-Rlp -Unread $_ -Reg @{ "$script:Cls\.acme\shellex\IconHandler" = (Def $script:Id1) }, @{ "$script:Cv\Explorer\ShellIconOverlayIdentifiers\Acme" = (Def $script:Id2) })
            $s = Skip $r 'loadpoint.census'
            $s.Count | Should -Be 1
            $s[0].Evidence | Should -Match ([regex]::Escape("$_ (access-denied)"))
        }
        It 'forgets the files of an earlier run' {
            InModuleScope TCPK { $script:TcpkTreeTwinIndex = @{ old = 1 } }
            $null = @(Invoke-Rlp)
            InModuleScope TCPK { $script:TcpkTreeTwinIndex.Count } | Should -Be 0
        }
    }
}
