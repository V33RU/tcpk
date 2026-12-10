#requires -Version 5.1
# Test-TcpkProcessDacl, Test-TcpkVendorDriverAcl, Test-TcpkPwshProfileAcl and
# Test-TcpkUninstallStringHijack decide writability by SID and access mask.
#
# What they got wrong before, each covered below:
#   * a grant to Domain Users was missed (process DACL on every host, the others on non-English
#     Windows), and Remote Desktop Users counted as Users because the name ends in "Users"
#   * an inherit-only ACE counted as a grant on the folder itself, so the default ACL of C:\ made
#     every unquoted uninstall command a Confirmed HIGH
#   * deny ACEs were ignored
#   * DELETE or FILE_DELETE_CHILD alone counted as replacing a file
#   * a process DACL that only allows querying matched through PROCESS_ALL_ACCESS
#   * 'C:\Acme\uninst.exe /S' has no space before the file name and was reported as hijackable
#   * only the first prefix of an unquoted uninstall command was measured
#   * a profile with Windows line endings was never searched for the files it pulls in, except on
#     its last line
#   * a grant on a High or System process was an escalation whatever its integrity label refuses
#
# The ACLs are SDDL text served by a mocked Get-Acl and go through the real helpers. The .NET SDDL
# parser exists only on Windows, so elsewhere New-Object is mocked for that one type with a small
# parser; on Windows the real one is used.

BeforeDiscovery {
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
    # The fixtures live in the temp folder. Three cases need an unquoted path without a space.
    $script:TempHasSpace = [IO.Path]::GetTempPath().Contains(' ')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }

    # A Windows drive-root ACL as Windows sets it up: Authenticated Users may create folders, and
    # hold Modify only on what is created below (inherit-only).
    $script:StockRoot = 'O:BAG:SYD:PAI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
    $script:ReadOnly  = 'O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
    $script:DomUsers  = 'S-1-5-21-1111111111-2222222222-3333333333-513'

    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-acl-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    function New-TtFile {
        param([string]$Path, [string]$Text = 'x')
        $d = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        [IO.File]::WriteAllText($Path, $Text)
        return $Path
    }

    # Runs $Block in the module with the host mocked. $Acl is path -> SDDL ('DENY' throws, like an
    # ACL the scan may not read); any other path is read-only for standard users.
    function Invoke-TtCheck {
        param([hashtable]$Acl = @{}, [hashtable]$Data = @{}, [Parameter(Mandatory)][scriptblock]$Block)
        $map = @{}
        foreach ($k in $Acl.Keys) { $map["$k".TrimEnd('\', '/').ToLowerInvariant()] = $Acl[$k] }
        $parse = {
            param([string]$Text)
            $sids = @{ WD = 'S-1-1-0'; AU = 'S-1-5-11'; BU = 'S-1-5-32-545'; IU = 'S-1-5-4'; BA = 'S-1-5-32-544'; SY = 'S-1-5-18'; RD = 'S-1-5-32-555'; PU = 'S-1-5-32-547'; CO = 'S-1-3-0' }
            $bits = @{ GA = 0x10000000; GW = 0x40000000; GX = 0x20000000; GR = [int]::MinValue; FA = 0x1F01FF; KA = 0xF003F; SD = 0x10000; RC = 0x20000; WD = 0x40000; WO = 0x80000
                CC = 1; DC = 2; LC = 4; SW = 8; RP = 0x10; WP = 0x20; DT = 0x40; LO = 0x80; CR = 0x100 }
            if ($Text -notmatch 'D:') { throw 'no DACL' }
            # Not a list: like the RawAcl of .NET, an empty one must still count as a DACL in -not.
            $aces = New-Object 'System.Collections.Generic.Queue[object]'
            foreach ($m in [regex]::Matches($Text, '\(([AD]);([A-Z]*);([^;]*);;;([^)]+)\)')) {
                $r = $m.Groups[3].Value
                $mask = 0
                if ($r -like '0x*') { $mask = [Convert]::ToInt32($r, 16) }
                else { for ($i = 0; $i -lt $r.Length; $i += 2) { $mask = $mask -bor $bits[$r.Substring($i, 2)] } }
                $sid = $m.Groups[4].Value
                if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
                $flags = 0
                if ($m.Groups[2].Value -match 'IO') { $flags = 8 }
                $type = 'AccessAllowed'
                if ($m.Groups[1].Value -eq 'D') { $type = 'AccessDenied' }
                $aces.Enqueue([pscustomobject]@{ AceType = $type; AceFlags = $flags; AccessMask = $mask; SecurityIdentifier = [pscustomobject]@{ Value = $sid } })
            }
            [pscustomobject]@{ DiscretionaryAcl = $aces }
        }
        InModuleScope TCPK -Parameters @{ tAcl = $map; tRo = $script:ReadOnly; tParse = $parse; tReal = $script:CanSddl; tData = $Data; tBlock = $Block } {
            param($tAcl, $tRo, $tParse, $tReal, $tData, $tBlock)
            $script:TT_Acl = $tAcl; $script:TT_Ro = $tRo; $script:TT_Parse = $tParse; $script:TT = $tData
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                function script:Get-Acl { [CmdletBinding()] param([string]$LiteralPath, [string]$Path) }
            }
            Mock Assert-TcpkWindows { $true }
            Mock Get-Acl {
                $k = "$LiteralPath".TrimEnd('\', '/').ToLowerInvariant()
                $sd = $script:TT_Ro
                if ($script:TT_Acl.ContainsKey($k)) { $sd = $script:TT_Acl[$k] }
                if ($sd -eq 'DENY') { throw 'Attempted to perform an unauthorized operation.' }
                [pscustomobject]@{ Sddl = $sd }
            }
            if (-not $tReal) {
                # A filtered mock without a default one makes every other New-Object call in the
                # module throw, so one mock handles both cases.
                $script:TT_New = Get-Command New-Object -CommandType Cmdlet
                Mock New-Object {
                    if ("$TypeName" -like '*RawSecurityDescriptor') { return (& $script:TT_Parse "$($ArgumentList[0])") }
                    $o = & $script:TT_New @PesterBoundParameters
                    return ,$o
                }
            }
            if ([IO.Path]::DirectorySeparatorChar -ne '\') {
                # The real one compares with '\', so it answers $false for every path off Windows.
                Mock Test-TcpkPathUnderTarget {
                    if (-not $Value -or -not $InstallDir) { return $false }
                    $v = ($Value.Trim('"') -replace '\\', '/').TrimEnd('/') + '/'
                    $r = ($InstallDir -replace '\\', '/').TrimEnd('/') + '/'
                    return $v.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)
                }
            }
            & ([scriptblock]::Create($tBlock.ToString()))
        }
    }
}

AfterAll {
    if ($script:Root -and (Test-Path -LiteralPath $script:Root)) {
        Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Test-TcpkProcessDacl' {
    BeforeAll {
        function Invoke-Pd {
            # $Label is the integrity label of the process object. Windows sets it to the level of the
            # token with no-write-up and no-read-up; $null is a label that could not be read.
            param([AllowNull()][string]$Sddl, [int]$Rid = 0x4000, $Label = "S:(ML;;NWNR;;;S-1-16-$Rid)")
            @(Invoke-TtCheck -Data @{ Sddl = $Sddl; Rid = $Rid; Label = $Label } -Block {
                Mock Get-TcpkProcess { [pscustomobject]@{ Name = 'acmesvc'; Id = 4242 } }
                Mock Get-TcpkProcessIntegrityRid { $script:TT.Rid }
                Mock Read-TcpkProcessSddl { if ("$Section" -eq 'Label') { $script:TT.Label } else { $script:TT.Sddl } }
                @(Test-TcpkProcessDacl -ProcessId 4242)
            })
        }
    }

    It 'reports a grant to Domain Users' {
        $r = Invoke-Pd "D:(A;;0x1fffff;;;SY)(A;;0x1fffff;;;$($script:DomUsers))" -Rid 0x2000
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'process.dacl-injectable'
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].Evidence | Should -Match '-513'
        $r[0].Evidence | Should -Match 'ALL_ACCESS'
    }
    It 'does not report <What>, which PROCESS_ALL_ACCESS contains' -TestCases @(
        @{ What = 'query and synchronize rights'; Mask = '0x121400' }
        @{ What = 'terminate'; Mask = '0x1' }
        @{ What = 'set-session-id, the bit that is AppendData on a file'; Mask = '0x4' }
        @{ What = 'DELETE'; Mask = '0x10000' }
    ) {
        (Invoke-Pd "D:(A;;0x1fffff;;;SY)(A;;$Mask;;;AU)").Count | Should -Be 0
    }
    It 'names only the rights granted' {
        $r = Invoke-Pd 'D:(A;;0x1020;;;BU)'
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'VM_WRITE'
        $r[0].Evidence | Should -Not -Match 'ALL_ACCESS'
    }
    It 'reports PROCESS_CREATE_PROCESS, which hands out the token to a child' {
        (Invoke-Pd 'D:(A;;0x80;;;BU)')[0].Evidence | Should -Match 'CREATE_PROCESS'
    }
    It 'removes rights denied to Everyone' {
        (Invoke-Pd 'D:(D;;0x1fffff;;;WD)(A;;0x1fffff;;;BU)').Count | Should -Be 0
    }
    It 'maps generic bits to PROCESS rights on both sides of a deny' {
        (Invoke-Pd 'D:(A;;GA;;;BU)')[0].Evidence | Should -Match 'ALL_ACCESS'
        (Invoke-Pd 'D:(A;;GW;;;BU)')[0].Evidence | Should -Match 'CREATE_THREAD, VM_OPERATION, VM_WRITE, DUP_HANDLE'
        (Invoke-Pd 'D:(D;;GA;;;BU)(A;;0x1fffff;;;BU)').Count | Should -Be 0
    }
    It 'does not let a deny to Domain Users cancel a grant to Users' {
        (Invoke-Pd "D:(D;;0x1fffff;;;$($script:DomUsers))(A;;0x1fffff;;;BU)").Count | Should -Be 1
    }
    It 'removes what is denied to Domain Users from a grant to Domain Users' {
        (Invoke-Pd "D:(D;;0x1fffff;;;$($script:DomUsers))(A;;0x1fffff;;;$($script:DomUsers))").Count | Should -Be 0
    }
    It 'reports a NULL DACL as full access for everyone' {
        $r = Invoke-Pd 'D:NO_ACCESS_CONTROL'
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'S-1-1-0'
    }
    It 'ignores Remote Desktop Users and Administrators' {
        (Invoke-Pd 'D:(A;;0x1fffff;;;RD)(A;;0x1fffff;;;BA)').Count | Should -Be 0
    }
    Context 'the integrity label, which Windows checks before the DACL' {
        It 'rates a <Level> process LOW when its label refuses the write to a standard user' -TestCases @(
            @{ Level = 'System'; Rid = 0x4000; Sid = 'SI' }, @{ Level = 'High'; Rid = 0x3000; Sid = 'HI' }
        ) {
            $r = Invoke-Pd 'D:(A;;0x1fffff;;;BU)' -Rid $Rid -Label "S:(ML;;NWNR;;;$Sid)"
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'LOW'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].Evidence | Should -Match "object label=$Level,no-write-up"
            $r[0].Description | Should -Not -Match 'privilege-escalation primitive'
        }
        It 'is HIGH when the label of a System process lets a standard user write: <What>' -TestCases @(
            @{ What = 'a Medium label'; Label = 'S:(ML;;NWNR;;;ME)' }
            @{ What = 'a System label without no-write-up'; Label = 'S:(ML;;NR;;;SI)' }
            @{ What = 'the same policy as a number'; Label = 'S:(ML;;0x2;;;S-1-16-16384)' }
            @{ What = 'no label, which Windows treats as Medium'; Label = '' }
        ) {
            $r = Invoke-Pd 'D:(A;;0x1fffff;;;BU)' -Label $Label
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].Description | Should -Match 'privilege-escalation primitive'
        }
        It 'is a lead when <What>' -TestCases @(
            @{ What = 'the label could not be read'; Rid = 0x4000; Label = $null }
            @{ What = 'the label could not be parsed'; Rid = 0x4000; Label = 'S:(ML;;NW;;;XX)' }
            @{ What = 'the integrity level of the token could not be read'; Rid = -1; Label = 'S:(ML;;NWNR;;;ME)' }
        ) {
            $r = Invoke-Pd 'D:(A;;0x1fffff;;;BU)' -Rid $Rid -Label $Label
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Inferred'
        }
        It 'rates a Medium target MEDIUM and names who gains: another user, not the process owner' {
            $r = Invoke-Pd 'D:(A;;0x1fffff;;;BU)' -Rid 0x2000
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].Description | Should -Match 'another standard user'
            $r[0].Description | Should -Not -Match 'context the caller already has'
        }
        It 'rates a Low target LOW' {
            (Invoke-Pd 'D:(A;;0x1fffff;;;BU)' -Rid 0x1000)[0].Severity | Should -Be 'LOW'
        }
        It 'judges an AppContainer group at Low, so a Medium label stops it' {
            $r = Invoke-Pd 'D:(A;;0x1fffff;;;S-1-15-2-1)' -Rid 0x2000
            $r[0].Severity | Should -Be 'LOW'
            (Invoke-Pd 'D:(A;;0x1fffff;;;S-1-15-2-1)' -Rid 0x2000 -Label 'S:(ML;;NW;;;LW)')[0].Severity | Should -Be 'MEDIUM'
        }
    }
    It 'reports an unread and an unparsable DACL as skipped' {
        foreach ($s in @('', 'O:BAG:SY')) {
            $r = Invoke-Pd $s
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'process.dacl-unreadable'
            $r[0].Confidence | Should -Be 'Skipped'
        }
    }
}

Describe 'Test-TcpkVendorDriverAcl' {
    BeforeAll {
        $script:DrvDir = Join-Path $script:Root 'drv'
        $script:Sys = New-TtFile (Join-Path $script:DrvDir 'acme.sys')
        $script:Two = Join-Path $script:Root 'drv2'
        $script:SysA = New-TtFile (Join-Path $script:Two 'a.sys')
        $script:SysB = New-TtFile (Join-Path $script:Two 'b.sys')

        function Invoke-Drv {
            param([hashtable]$Acl = @{}, [string]$Path = $script:DrvDir, [hashtable]$Service, [string]$KeySddl = 'D:(A;;KA;;;BA)(A;;0x20019;;;BU)', [string[]]$Twin = @(), [string[]]$NameLike = @(), [string]$TwinError = '')
            @(Invoke-TtCheck -Acl $Acl -Data @{ Path = $Path; Svc = $Service; KeySddl = $KeySddl; Twin = $Twin; TwinError = $TwinError; NameLike = $NameLike } -Block {
                Mock Read-TcpkPe { [pscustomobject]@{ Imports = @('ntoskrnl.exe') } }
                Mock Get-TcpkPeInfo { [pscustomobject]@{ Subsystem = 'Native' } }
                $script:TT_Gci = Get-Command Get-ChildItem -CommandType Cmdlet
                $script:TT_Gip = Get-Command Get-ItemProperty -CommandType Cmdlet
                Mock Get-ChildItem {
                    if ("$Path" -notlike 'HKLM:*') { return (& $script:TT_Gci @PesterBoundParameters) }
                    if ($script:TT.Svc) { [pscustomobject]@{ PSChildName = $script:TT.Svc.Name; PSPath = "TtReg::$($script:TT.Svc.Name)" } }
                }
                Mock Get-ItemProperty {
                    if ("$LiteralPath" -notlike 'TtReg::*') { return (& $script:TT_Gip @PesterBoundParameters) }
                    [pscustomobject]@{ Type = 1; ImagePath = $script:TT.Svc.ImagePath }
                }
                Mock Read-TcpkRegKeySddl { [pscustomobject]@{ Ok = ($script:TT.KeySddl -ne 'DENY'); Exists = $true; Key = $Key; View = $View; Sddl = $script:TT.KeySddl; Error = 'access-denied' } }
                Mock Find-TcpkTreeTwin { [pscustomobject]@{ Ok = (-not $script:TT.TwinError); Found = ($script:TT.Twin.Count -gt 0); Twins = @($script:TT.Twin); Reason = $script:TT.TwinError } }
                $all = @(Test-TcpkVendorDriverAcl -Path $script:TT.Path -NameLike $script:TT.NameLike)
                # Without this a case that expects no finding would also pass when no driver was read.
                if (-not @($all | Where-Object { $_.RuleId -eq 'driver.kernel-pe-confirmed' }).Count) { throw 'the fixture driver was not examined' }
                @($all | Where-Object { $_.RuleId -match 'dacl|outside' })
            })
        }
    }

    It 'reports a driver Domain Users can overwrite' {
        $r = Invoke-Drv -Acl @{ $script:Sys = "O:BAG:SYD:(A;;0x1301bf;;;$($script:DomUsers))" }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'driver.sys-file-dacl-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'item=file; .*-513 -> WriteData|item=file; .* -> WriteData'
    }
    It 'examines a target that is one .sys file' {
        (Invoke-Drv -Path $script:Sys -Acl @{ $script:Sys = 'O:BAG:SYD:(A;;0x2;;;BU)' }).RuleId | Should -Be 'driver.sys-file-dacl-writable'
    }
    It 'reports nothing for <What>' -TestCases @(
        @{ What = 'Remote Desktop Users, whose name ends in Users'; File = '(A;;0x1301bf;;;RD)'; Folder = '(A;OICI;0x1301bf;;;RD)' }
        @{ What = 'an inherit-only Modify ACE on the folder'; File = '(A;;0x1200a9;;;BU)'; Folder = '(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)' }
        @{ What = 'AddFile on the folder next to an inherit-only Full Control ACE'; File = '(A;;0x1200a9;;;BU)'; Folder = '(A;;0x2;;;AU)(A;OICIIO;GA;;;AU)' }
        @{ What = 'removing the driver denied to Everyone'; File = '(D;;SD;;;WD)(A;;0x1200a9;;;BU)(A;;SD;;;BU)'; Folder = '(D;;0xc0040;;;WD)(A;;0x42;;;BU)' }
        @{ What = 'DELETE alone on the driver'; File = '(A;;SD;;;BU)'; Folder = '(A;;0x1200a9;;;BU)' }
        @{ What = 'FILE_DELETE_CHILD alone on the folder'; File = '(A;;0x1200a9;;;BU)'; Folder = '(A;;0x1200e9;;;BU)' }
        @{ What = 'a write denied to Everyone'; File = '(D;;0xd0002;;;WD)(A;;0x1301bf;;;BU)'; Folder = '(D;;0xc0002;;;WD)(A;;0x1301bf;;;BU)' }
    ) {
        (Invoke-Drv -Acl @{ $script:Sys = "O:BAG:SYD:$File"; $script:DrvDir = "O:BAG:SYD:$Folder" }).Count | Should -Be 0
    }
    It 'reports the folder when the driver can be deleted through it and a new one added' {
        $r = Invoke-Drv -Acl @{ $script:DrvDir = 'O:BAG:SYD:(A;;0x42;;;BU)' }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'driver.sys-folder-dacl-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].Evidence | Should -Match 'AddFile,DeleteChild on the folder'
    }
    It 'combines the groups one standard user is in: AddFile for Users, DELETE for Authenticated Users' {
        $r = Invoke-Drv -Acl @{ $script:DrvDir = 'O:BAG:SYD:(A;;0x2;;;BU)'; $script:Sys = 'O:BAG:SYD:(A;;SD;;;AU)' }
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'Delete on the file'
    }
    It 'leaves a folder that only takes new files to install-dir.user-writable' {
        (Invoke-Drv -Acl @{ $script:DrvDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }).Count | Should -Be 0
    }
    It 'judges a folder by every driver in it, not by the first' {
        $r = Invoke-Drv -Path $script:Two -Acl @{ $script:Two = 'O:BAG:SYD:(A;;0x2;;;BU)'; $script:SysB = 'O:BAG:SYD:(A;;SD;;;BU)' }
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'child driver: b\.sys'
    }
    It 'reports one folder once when two drivers in it can be swapped' {
        $r = Invoke-Drv -Path $script:Two -Acl @{ $script:Two = 'O:BAG:SYD:(A;;0x42;;;BU)' }
        $r.Count | Should -Be 1
    }
    It 'reports a NULL DACL as full access for everyone: <What>, <Sd>' -TestCases @(
        # Get-Acl returns the first form: .NET leaves the DACL it made up for .Access out of the SDDL.
        @{ What = 'driver'; Sd = 'O:BAG:SY'; Rule = 'driver.sys-file-dacl-writable' }
        @{ What = 'driver'; Sd = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Rule = 'driver.sys-file-dacl-writable' }
        @{ What = 'folder'; Sd = 'O:BAG:SY'; Rule = 'driver.sys-folder-dacl-writable' }
        @{ What = 'folder'; Sd = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Rule = 'driver.sys-folder-dacl-writable' }
    ) {
        $at = $script:Sys
        if ($What -eq 'folder') { $at = $script:DrvDir }
        $r = Invoke-Drv -Acl @{ $at = $Sd }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be $Rule
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
    }
    It 'does not take an empty DACL, which grants nothing, for a NULL DACL' {
        (Invoke-Drv -Acl @{ $script:Sys = 'O:BAG:SYD:'; $script:DrvDir = 'O:BAG:SYD:P' }).Count | Should -Be 0
    }
    It 'reports an ACL that was read but has no text as skipped' {
        (Invoke-Drv -Acl @{ $script:DrvDir = '' }).RuleId | Should -Be 'driver.dacl-unreadable'
    }
    It 'reports an unread ACL as skipped, not clean' {
        $r = Invoke-Drv -Acl @{ $script:Sys = 'DENY' }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'driver.dacl-unreadable'
        $r[0].Confidence | Should -Be 'Skipped'
    }

    Context 'service key' {
        It 'reports a key Domain Users can write when the installed driver is the shipped file' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -Twin $script:Sys -KeySddl "D:(A;CI;0x20006;;;$($script:DomUsers))"
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'driver.service-regkey-dacl-writable'
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].AttributionBasis | Should -Be 'established-footprint'
            $r[0].Evidence | Should -Match 'SetValue'
        }
        It 'ties a service whose image lies under -Path' {
            $r = @(Invoke-Drv -Service @{ Name = 'acme'; ImagePath = "\??\$($script:Sys)" } -KeySddl 'D:(A;CI;KA;;;BU)' | Where-Object { $_.RuleId -eq 'driver.service-regkey-dacl-writable' })
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].AttributionBasis | Should -Be 'established-footprint'
        }
        It 'is host state when only the name matches' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -KeySddl 'D:(A;CI;KA;;;BU)'
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'name-match-only'
        }
        It 'rates CreateSubKey alone as a MEDIUM lead, because ImagePath stays as it is' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -Twin $script:Sys -KeySddl 'D:(A;CI;0x4;;;BU)'
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
        }
        It 'reports nothing for <What>' -TestCases @(
            @{ What = 'DELETE alone'; Sd = 'D:(A;CI;SD;;;BU)' }
            @{ What = 'an inherit-only write'; Sd = 'D:(A;CIIO;KA;;;BU)' }
            @{ What = 'Remote Desktop Users'; Sd = 'D:(A;CI;KA;;;RD)' }
            @{ What = 'a write denied to Everyone'; Sd = 'D:(D;CI;0xc0006;;;WD)(A;CI;KA;;;BU)' }
        ) {
            (Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -Twin $script:Sys -KeySddl $Sd).Count | Should -Be 0
        }
        It 'reads <Ip> as inside System32\drivers' -TestCases @(
            @{ Ip = 'System32\drivers\acme.sys' }, @{ Ip = 'system32\DRIVERS\acme.sys' }, @{ Ip = '\SystemRoot\System32\drivers\acme.sys' }
        ) {
            (Invoke-Drv -Service @{ Name = 'acme'; ImagePath = $Ip }).Count | Should -Be 0
        }
        It 'reports an image outside System32\drivers' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = '\??\D:\Acme\acme.sys' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'driver.imagepath-outside-system32'
            $r[0].Evidence | Should -Match 'image=D:\\Acme\\acme\.sys'
        }
        It 'takes the driver named after the service in System32\drivers when ImagePath is missing' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = '' } -KeySddl 'D:(A;CI;KA;;;BU)'
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'driver.service-regkey-dacl-writable'
            $r[0].Evidence | Should -Match 'image=[^;]*\\System32\\drivers\\acme\.sys$'
        }
        It 'reports a key with a NULL DACL: <_>' -ForEach @('D:NO_ACCESS_CONTROL', '') {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -Twin $script:Sys -KeySddl $_
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'driver.service-regkey-dacl-writable'
            $r[0].Severity | Should -Be 'HIGH'
        }
        It 'says so when the installed driver could not be compared with the shipped one' {
            $r = @(Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -KeySddl 'D:(A;CI;KA;;;BU)' -TwinError 'system-file-unreadable' | Sort-Object RuleId)
            $r.RuleId | Should -Be @('driver.dacl-unreadable', 'driver.service-regkey-dacl-writable')
            $r[0].Confidence | Should -Be 'Skipped'
            $r[1].Severity | Should -Be 'INFO'
            $r[1].Evidence | Should -Match 'image-compare=system-file-unreadable'
            # A key nobody can write needs no attribution, so there is nothing to say.
            (Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -TwinError 'system-file-unreadable').Count | Should -Be 0
        }
        It 'reads the tree again on every run' {
            $n = Invoke-TtCheck -Data @{ Path = $script:DrvDir } -Block {
                $script:TcpkTreeTwinIndex = @{ stale = 1 }
                $script:TcpkTreeTwinHash = @{ stale = 1 }
                $null = @(Test-TcpkVendorDriverAcl -Path $script:TT.Path)
                @($script:TcpkTreeTwinIndex.Keys).Count + @($script:TcpkTreeTwinHash.Keys).Count
            }
            $n | Should -Be 0
        }
        It 'reports an unread key as skipped' {
            $r = Invoke-Drv -Service @{ Name = 'acme'; ImagePath = 'System32\drivers\acme.sys' } -KeySddl 'DENY'
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'driver.dacl-unreadable'
        }
    }
}

Describe 'Test-TcpkPwshProfileAcl' {
    BeforeAll {
        $script:PsDir = Join-Path $script:Root 'ps'
        New-Item -ItemType Directory -Path $script:PsDir -Force | Out-Null
        $script:PsNew = Join-Path $script:PsDir 'profile.ps1'
        $script:PsOld = New-TtFile (Join-Path (Join-Path $script:Root 'ps-old') 'profile.ps1') '# empty'

        function Invoke-Psp {
            param([hashtable]$Acl = @{}, [string]$ProfilePath, [bool]$PerUser = $false, [string]$Target = '')
            @(Invoke-TtCheck -Acl $Acl -Data @{ P = $ProfilePath; U = $PerUser; T = $Target } -Block {
                Mock Get-TcpkPwshProfileSlots {
                    $hd = ''
                    if (-not $script:TT.U) { $hd = Split-Path -Parent $script:TT.P }
                    [pscustomobject]@{ Scope = 'test scope'; Path = $script:TT.P; HostDir = $hd }
                }
                @(Test-TcpkPwshProfileAcl -Path $script:TT.T)
            })
        }
    }

    It 'reports a missing profile Domain Users can create' {
        $r = Invoke-Psp -ProfilePath $script:PsNew -Target $script:PsDir -Acl @{ $script:PsDir = "O:BAG:SYD:(A;;0x2;;;$($script:DomUsers))" }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'loadpoint.pwsh-profile.dir-writable'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It 'is host state when nothing ties the profile to the target' {
        foreach ($t in @('', (Join-Path $script:Root 'elsewhere'))) {
            $r = Invoke-Psp -ProfilePath $script:PsNew -Target $t -Acl @{ $script:PsDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'unproven'
        }
    }
    It 'reports nothing for a missing profile and <What>' -TestCases @(
        @{ What = 'an inherit-only Modify ACE'; Sd = '(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)' }
        @{ What = 'FILE_DELETE_CHILD alone'; Sd = '(A;;0x40;;;BU)' }
        @{ What = 'Remote Desktop Users'; Sd = '(A;;0x1301bf;;;RD)' }
        @{ What = 'AddFile denied to Users'; Sd = '(D;;0xc0002;;;BU)(A;;0x1301bf;;;AU)' }
    ) {
        (Invoke-Psp -ProfilePath $script:PsNew -Acl @{ $script:PsDir = "O:BAG:SYD:$Sd" }).Count | Should -Be 0
    }
    It 'reports an existing profile that can be overwritten, and one that can be swapped' {
        $d = Split-Path -Parent $script:PsOld
        (Invoke-Psp -ProfilePath $script:PsOld -Acl @{ $script:PsOld = 'O:BAG:SYD:(A;;0x2;;;BU)' })[0].RuleId | Should -Be 'loadpoint.pwsh-profile.file-writable'
        (Invoke-Psp -ProfilePath $script:PsOld -Acl @{ $d = 'O:BAG:SYD:(A;;0x42;;;BU)' })[0].RuleId | Should -Be 'loadpoint.pwsh-profile.file-writable'
    }
    It 'reports a NULL DACL on a profile, and on the folder of a missing one' {
        (Invoke-Psp -ProfilePath $script:PsOld -Acl @{ $script:PsOld = 'O:BAG:SY' }).RuleId | Should -Be 'loadpoint.pwsh-profile.file-writable'
        (Invoke-Psp -ProfilePath $script:PsNew -Acl @{ $script:PsDir = 'O:BAG:SY' }).RuleId | Should -Be 'loadpoint.pwsh-profile.dir-writable'
    }
    It 'reports nothing for DELETE alone on an existing profile' {
        (Invoke-Psp -ProfilePath $script:PsOld -Acl @{ $script:PsOld = 'O:BAG:SYD:(A;;SD;;;BU)' }).Count | Should -Be 0
    }
    It 'measures the nearest existing folder when a per-user profile folder is missing' {
        $docs = Join-Path $script:Root 'docs'
        New-Item -ItemType Directory -Path $docs -Force | Out-Null
        $p = Join-Path (Join-Path $docs 'WindowsPowerShell') 'profile.ps1'
        $r = Invoke-Psp -ProfilePath $p -PerUser $true -Acl @{ $docs = 'O:BAG:SYD:(A;;LC;;;BU)' }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'loadpoint.pwsh-profile.dir-writable'
    }
    It 'reports nothing for an all-users profile of a PowerShell that is not installed' {
        $p = Join-Path (Join-Path $script:Root 'no-pwsh') 'profile.ps1'
        (Invoke-Psp -ProfilePath $p -Acl @{ $script:Root = 'O:BAG:SYD:(A;;FA;;;BU)' }).Count | Should -Be 0
    }
    It 'reports an unread ACL as skipped' {
        $r = Invoke-Psp -ProfilePath $script:PsNew -Acl @{ $script:PsDir = 'DENY' }
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Skipped'
    }

    Context 'paths the profile pulls in' {
        BeforeAll {
            $script:AppDir = Join-Path $script:Root 'acmeapp'
            $script:AppInit = New-TtFile (Join-Path $script:AppDir 'init.ps1')
            function New-TtProfile {
                param([string]$Line)
                New-TtFile (Join-Path (Join-Path $script:Root ('psr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))) 'profile.ps1') "$Line`r`n"
            }
        }
        It 'reports a referenced target file a standard user can overwrite' {
            $r = Invoke-Psp -ProfilePath (New-TtProfile ". '$($script:AppInit)'") -Target $script:AppDir -Acl @{ $script:AppInit = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'loadpoint.pwsh-profile.hijack-source'
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].AttributionBasis | Should -Be 'established-footprint'
        }
        It 'reports nothing when the folder is missing and a standard user cannot create it' {
            $gone = Join-Path (Join-Path $script:AppDir 'gone') 'x.ps1'
            (Invoke-Psp -ProfilePath (New-TtProfile ". '$gone'") -Target $script:AppDir).Count | Should -Be 0
        }
        It 'reports a missing folder a standard user can create' {
            $gone = Join-Path (Join-Path $script:AppDir 'gone') 'x.ps1'
            $r = Invoke-Psp -ProfilePath (New-TtProfile ". '$gone'") -Target $script:AppDir -Acl @{ $script:AppDir = 'O:BAG:SYD:(A;;LC;;;AU)' }
            $r.Count | Should -Be 1
            $r[0].Evidence | Should -Match 'state=missing'
        }
        It 'reports nothing when the folder takes new files but the referenced file is protected' {
            (Invoke-Psp -ProfilePath (New-TtProfile ". '$($script:AppInit)'") -Target $script:AppDir -Acl @{ $script:AppDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }).Count | Should -Be 0
        }
        It 'does not resolve <Line> against the directory of the scan' -TestCases @(
            @{ Line = '. .\helpers.ps1' }, @{ Line = 'Import-Module tools\mod.psm1' }, @{ Line = 'Import-Module posh-git' }, @{ Line = '. $env:ACME\x.ps1' }
        ) {
            $cwd = (Get-Location).ProviderPath
            (Invoke-Psp -ProfilePath (New-TtProfile $Line) -Acl @{ $cwd = 'O:BAG:SYD:(A;;FA;;;BU)' }).Count | Should -Be 0
        }
        It 'does not take a path with a variable in double quotes as written' {
            $line = ". `"$($script:AppDir)$([IO.Path]::DirectorySeparatorChar)`$ver.ps1`""
            (Invoke-Psp -ProfilePath (New-TtProfile $line) -Target $script:AppDir -Acl @{ $script:AppDir = 'O:BAG:SYD:(A;;FA;;;BU)' }).Count | Should -Be 0
        }
        It 'finds a reference on every line, with Windows or Unix line endings' {
            foreach ($nl in "`r`n", "`n") {
                $r = @(InModuleScope TCPK -Parameters @{ f = (New-TtProfile "# a${nl}. 'C:\A\one.ps1'${nl}  Import-Module C:\A\two.psm1 -Force${nl}# b") } { param($f) Get-TcpkPwshProfileRefs -Path $f })
                $r | Should -Be @('C:\A\one.ps1', 'C:\A\two.psm1')
            }
        }
        It 'skips a network path, whose ACL is on another host' {
            @(InModuleScope TCPK -Parameters @{ f = (New-TtProfile ". '\\srv\share\x.ps1'") } { param($f) Get-TcpkPwshProfileRefs -Path $f }).Count | Should -Be 0
        }
        It 'judges an imported folder by the manifest read from it' {
            $mod = Join-Path $script:AppDir 'mod'
            $man = New-TtFile (Join-Path $mod 'mod.psd1')
            $prof = New-TtProfile "Import-Module '$mod'"
            (Invoke-Psp -ProfilePath $prof -Target $script:AppDir -Acl @{ $mod = 'O:BAG:SYD:(A;;0x2;;;BU)' }).Count | Should -Be 0
            (Invoke-Psp -ProfilePath $prof -Target $script:AppDir -Acl @{ $man = 'O:BAG:SYD:(A;;0x2;;;BU)' }).Count | Should -Be 1
        }
        It 'does not give the target a file of another product because the profile also names the target' {
            $other = New-TtFile (Join-Path (Join-Path $script:Root 'otherapp') 'o.ps1')
            $r = Invoke-Psp -ProfilePath (New-TtProfile ". '$($script:AppInit)'`r`n. '$other'") -Target $script:AppDir -Acl @{ $other = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'unproven'
        }
    }
}

Describe 'Test-TcpkUninstallStringHijack' {
    BeforeAll {
        # A stand-in drive root with the stock C:\ ACL.
        $script:Drive = Join-Path $script:Root 'c'
        $script:Sep = [string][IO.Path]::DirectorySeparatorChar
        $script:PfApp = Join-Path (Join-Path $script:Drive 'Program Files') 'Acme'
        $script:PfExe = New-TtFile (Join-Path $script:PfApp 'uninst.exe')
        $script:PlainExe = New-TtFile (Join-Path (Join-Path $script:Drive 'Acme') 'uninst.exe')
        $script:DeepDir = Join-Path $script:Drive 'Vendor Apps'
        $script:DeepExe = New-TtFile (Join-Path (Join-Path $script:DeepDir 'My Tool') 'uninst.exe')
        $script:Cache = Join-Path (Join-Path $script:Drive 'ProgramData') 'AcmeSetup'
        $script:CacheExe = New-TtFile (Join-Path $script:Cache 'setup.exe')
        $script:CacheDll = New-TtFile (Join-Path $script:Cache 'un.dll')

        # $Values: the values of one Uninstall subkey, served in the 64-bit view (or -View 32).
        function Invoke-Un {
            param([hashtable]$Values, [hashtable]$Acl = @{}, [string]$Target = $script:PfApp, [string[]]$NameLike = @('Acme'), [string]$Level = '', [string]$View = '64', [string]$RootError = '', [string]$Kind = 'String', [hashtable]$Levels = @{})
            $a = @{ $script:Drive = $script:StockRoot }
            foreach ($k in $Acl.Keys) { $a[$k] = $Acl[$k] }
            $v = @{ DisplayName = 'Acme Tool' }
            foreach ($k in $Values.Keys) { $v[$k] = $Values[$k] }
            @(Invoke-TtCheck -Acl $a -Data @{ V = $v; T = $Target; N = $NameLike; L = $Level; View = $View; RootError = $RootError; Kind = $Kind; Levels = $Levels; Pd = (Split-Path -Parent $script:Cache) } -Block {
                Mock Test-TcpkDllResolveOs64 { $true }
                Mock Get-TcpkPeExecutionLevel { if ($script:TT.Levels.ContainsKey("$Path")) { $script:TT.Levels["$Path"] } else { $script:TT.L } }
                Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Vars = @() } }
                Mock Get-TcpkMachineFixedEnv { [pscustomobject]@{ Ok = $true; Os64 = $true; Values = @{ ProgramData = $script:TT.Pd }; Sources = @{ ProgramData = 'registry' } } }
                Mock Read-TcpkRegKeyRaw {
                    $ok = (-not $script:TT.RootError)
                    if ($Key -like '*\Uninstall') {
                        $sub = @()
                        if ($View -eq $script:TT.View) { $sub = @('{ACME-1}') }
                        return [pscustomobject]@{ Ok = $ok; Exists = $ok; Values = @(); SubKeyNames = $sub; Error = $script:TT.RootError }
                    }
                    $vals = @($script:TT.V.Keys | ForEach-Object { [pscustomobject]@{ Name = $_; Kind = $script:TT.Kind; Value = $script:TT.V[$_] } })
                    [pscustomobject]@{ Ok = $true; Exists = $true; Values = $vals; SubKeyNames = @(); Error = '' }
                }
                @(Test-TcpkUninstallStringHijack -NameLike $script:TT.N -Path $script:TT.T)
            })
        }
    }

    Context 'unquoted commands' {
        It 'is not a hijack under the stock drive-root ACL, whose Modify ACE is inherit-only' {
            $r = Invoke-Un @{ UninstallString = "$($script:PfExe) /S" }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-unquoted'
            $r[0].Severity | Should -Be 'LOW'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].Evidence | Should -Match 'Program\.exe'
        }
        It 'reports nothing for a path without a space before its file name, whatever follows' -Skip:$script:TempHasSpace {
            foreach ($sd in $script:StockRoot, 'O:BAG:SYD:(A;;FA;;;BU)') {
                (Invoke-Un @{ UninstallString = "$($script:PlainExe) /S /D=C:\some dir" } -Target (Split-Path -Parent $script:PlainExe) -Acl @{ $script:Drive = $sd }).Count | Should -Be 0
            }
        }
        It 'reports nothing for a quoted path' {
            (Invoke-Un @{ UninstallString = "`"$($script:PfExe)`" /S" } -Acl @{ $script:Drive = 'O:BAG:SYD:(A;;FA;;;BU)' }).Count | Should -Be 0
        }
        It 'measures every prefix, not only the first' {
            $r = Invoke-Un @{ UninstallString = $script:DeepExe } -Target $script:DeepDir -Acl @{ $script:DeepDir = "O:BAG:SYD:(A;;0x2;;;$($script:DomUsers))" }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-hijack'
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].AttributionBasis | Should -Be 'established-footprint'
            $r[0].Evidence | Should -Match ([regex]::Escape("plant-slot=$(Join-Path $script:DeepDir 'My.exe')"))
        }
        It 'is HIGH when the uninstaller asks for elevation' {
            $r = Invoke-Un @{ UninstallString = $script:DeepExe } -Level 'requireAdministrator' -Target $script:DeepDir -Acl @{ $script:DeepDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Evidence | Should -Match 'loader-class=elevated'
        }
        It 'reports no hijack when the prefix can only be created by Remote Desktop Users' {
            (Invoke-Un @{ UninstallString = $script:DeepExe } -Target $script:DeepDir -Acl @{ $script:DeepDir = 'O:BAG:SYD:(A;;FA;;;RD)' })[0].RuleId | Should -Be 'installer.uninstall-string-unquoted'
        }
        It 'says so when a prefix folder could not be read' {
            $r = Invoke-Un @{ UninstallString = $script:PfExe } -Acl @{ $script:Drive = 'DENY' }
            $r[0].RuleId | Should -Be 'installer.uninstall-string-unquoted'
            $r[0].Evidence | Should -Match 'acl-unread='
        }
        It 'reports a prefix in a folder with a NULL DACL' {
            $r = Invoke-Un @{ UninstallString = $script:DeepExe } -Target $script:DeepDir -Acl @{ $script:DeepDir = 'O:BAG:SY' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-hijack'
            $r[0].Evidence | Should -Match 'NULL DACL'
        }
        It 'reads past a per-user variable in the arguments: <_>' -ForEach @('/LOG=%TEMP%\un.log', '"/LOG=%TEMP%\un.log"', '/S /LOG %TEMP%\x.exe', '/u=http://h/?a=%20b%20c') {
            $r = Invoke-Un @{ UninstallString = "$($script:DeepExe) $_" } -Target $script:DeepDir -Acl @{ $script:DeepDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-hijack'
            $r[0].Evidence | Should -Match ([regex]::Escape("image=$($script:DeepExe);"))
        }
    }

    Context 'unquoted commands whose prefix exists as a file' {
        BeforeAll {
            # Its own stand-in drive: 'Vendor.exe' beside 'Vendor Apps\My Tool\uninst.exe'.
            $script:Drv2 = Join-Path $script:Root 'd'
            $script:TkDir = Join-Path $script:Drv2 'Vendor Apps'
            $script:TkApp = Join-Path $script:TkDir 'My Tool'
            $script:TkExe = New-TtFile (Join-Path $script:TkApp 'uninst.exe')
            $script:Taken = New-TtFile (Join-Path $script:Drv2 'Vendor.exe')
        }
        It 'reports the file that is started instead, tied to the target by the rest of the path' {
            $r = Invoke-Un @{ UninstallString = "$($script:TkExe) /S" } -Target $script:TkApp -NameLike 'nomatch'
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-unquoted'
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].AttributionBasis | Should -Be 'established-footprint'
            $r[0].Evidence | Should -Match ([regex]::Escape("image=$($script:TkExe);"))
            $r[0].Evidence | Should -Match ([regex]::Escape("started-instead=$($script:Taken);"))
            $r[0].Evidence | Should -Match 'target-tie=command'
        }
        It 'is a hijack when a standard user can replace that file, rated by the real uninstaller' {
            $r = Invoke-Un @{ UninstallString = "$($script:TkExe) /S" } -Target $script:TkApp -Acl @{ $script:Taken = 'O:BAG:SYD:(A;;0x2;;;AU)' } -Levels @{ $script:TkExe = 'requireAdministrator' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-string-hijack'
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].Evidence | Should -Match ([regex]::Escape("plant-slot=$($script:Taken);"))
        }
        It 'says so when the ACL of that file could not be read' {
            $r = Invoke-Un @{ UninstallString = $script:TkExe } -Target $script:TkApp -Acl @{ $script:Taken = 'DENY' }
            $r[0].RuleId | Should -Be 'installer.uninstall-string-unquoted'
            $r[0].Evidence | Should -Match ([regex]::Escape("acl-unread=$($script:Taken)"))
        }
        It 'still names the uninstaller when it is gone and only its path shows what was meant' {
            $r = Invoke-Un @{ UninstallString = "$(Join-Path $script:TkApp 'gone.exe') /S" } -Target $script:TkApp -NameLike 'nomatch'
            $r.Count | Should -Be 1
            $r[0].Evidence | Should -Match 'started-instead='
        }
        It 'finds an uninstaller whose own file name holds the space' {
            $full = New-TtFile (Join-Path $script:TkApp 'Remove Tool.exe')
            $short = New-TtFile (Join-Path $script:TkApp 'Remove.exe')
            $get = { InModuleScope TCPK -Parameters @{ c = "$full /S"; i = $short } { param($c, $i) Get-TcpkCommandMeantProgram -CommandLine $c -Image $i } }
            & $get | Should -Be $full
            # Without that file, 'Tool.exe' can only be an argument.
            Remove-Item -LiteralPath $full
            & $get | Should -Be ''
        }
        It 'makes a replaceable uninstaller a lead, because the other file comes first' {
            $r = @(Invoke-Un @{ UninstallString = $script:TkExe; InstallLocation = $script:PfApp } -Acl @{ $script:TkExe = 'O:BAG:SYD:(A;;0x2;;;BU)' } -Level 'requireAdministrator' | Where-Object { $_.RuleId -eq 'installer.uninstall-image-writable' })
            $r.Count | Should -Be 1
            $r[0].File | Should -Be $script:TkExe
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'takes <Text> for a program with arguments' -Skip:$script:TempHasSpace -TestCases @(
            @{ Text = '{0} /S'; }, @{ Text = '{0} /x sub/tool.exe' }, @{ Text = '{0} tool.exe' }, @{ Text = '{0} C:\Other\tool.exe' }, @{ Text = '{0}.exe data\x y.exe' }
        ) {
            # 'Vendor' without its extension: CreateProcess appends .exe, and nothing after it is a path.
            $stem = Join-Path $script:Drv2 'Vendor'
            $r = InModuleScope TCPK -Parameters @{ c = ($Text -f $stem) } { param($c) Resolve-TcpkUninstallCommand $c }
            $r.Image | Should -Be $script:Taken
            $r.Taken | Should -Be ''
            @($r.Slots).Count | Should -Be 0
        }
    }

    Context 'the program the command starts' {
        It 'leaves a path whose folders are gone to the rule for the missing program' {
            $gone = Join-Path (Join-Path $script:Drive 'Old Apps') (Join-Path 'My Tool' 'uninst.exe')
            $r = @(Invoke-Un @{ UninstallString = $gone; InstallLocation = $script:PfApp } | Sort-Object RuleId)
            $r.RuleId | Should -Be @('installer.uninstall-image-writable', 'installer.uninstall-string-unquoted')
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].Evidence | Should -Match 'state=missing'
        }
        It 'measures an uninstaller beside a single-file target, which install-dir.user-writable does not read' {
            $app = New-TtFile (Join-Path $script:PfApp 'app.exe')
            $r = Invoke-Un @{ UninstallString = "`"$($script:PfExe)`"" } -Target $app -Acl @{ $script:PfExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Evidence | Should -Match 'target-tie=command'
        }
        It 'reports an uninstaller outside -Path that a standard user can overwrite, through InstallLocation' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`" /x"; ModifyPath = "`"$($script:CacheExe)`""; InstallLocation = "$($script:PfApp)$($script:Sep)" } -Level 'requireAdministrator' -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-image-writable'
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].Evidence | Should -Match 'values=UninstallString,ModifyPath'
            $r[0].Evidence | Should -Match 'boundary=true'
            $r[0].Evidence | Should -Match 'target-tie=InstallLocation'
        }
        It 'is MEDIUM without an elevation manifest, and claims no boundary' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Level 'asInvoker' -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'is a lead when only new files can be added beside it' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Level 'requireAdministrator' -Acl @{ $script:Cache = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Inferred'
            $r[0].Evidence | Should -Match 'state=folder-accepts-files; item=dir'
            $r[0].Evidence | Should -Not -Match 'boundary=true'
            (Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Acl @{ $script:Cache = 'O:BAG:SYD:(A;;0x2;;;BU)' })[0].Severity | Should -Be 'LOW'
        }
        It 'does not repeat install-dir.user-writable for an uninstaller under -Path' {
            (Invoke-Un @{ UninstallString = "`"$($script:PfExe)`"" } -Acl @{ $script:PfExe = 'O:BAG:SYD:(A;;FA;;;BU)'; $script:PfApp = 'O:BAG:SYD:(A;;FA;;;BU)' }).Count | Should -Be 0
        }
        It 'reports a missing uninstaller a standard user can create' {
            # The vendor folder is gone; the stock drive root lets Authenticated Users create it.
            $gone = Join-Path (Join-Path $script:Drive 'OldAcme') 'uninst.exe'
            $r = Invoke-Un @{ UninstallString = "`"$gone`""; InstallLocation = $script:PfApp }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-image-writable'
            $r[0].Evidence | Should -Match 'state=missing'
            $r[0].Confidence | Should -Be 'Confirmed'
        }
        It 'reports a NULL DACL on the uninstaller' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Level 'requireAdministrator' -Acl @{ $script:CacheExe = 'O:BAG:SY' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-image-writable'
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Confirmed'
        }
        It 'measures a quoted uninstaller whose arguments hold a per-user variable' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`" /x /log `"%TEMP%\a.log`""; InstallLocation = $script:PfApp } -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-image-writable'
        }
        It 'does not measure a program of Windows itself' {
            $keep = $env:SystemRoot
            $env:SystemRoot = $script:Cache
            try {
                $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            } finally { $env:SystemRoot = $keep }
            $r.Count | Should -Be 0
        }
        It 'reports nothing for a protected uninstaller, or one only DELETE is granted on' {
            (Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp }).Count | Should -Be 0
            (Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;SD;;;BU)' }).Count | Should -Be 0
        }
        It 'reports an unread ACL as skipped' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Acl @{ $script:CacheExe = 'DENY' }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-acl-unreadable'
            $r[0].Confidence | Should -Be 'Skipped'
        }
    }

    Context 'rundll32, regsvr32 and msiexec' {
        It 'reports the DLL of <Cmd>' -Skip:$script:TempHasSpace -TestCases @(
            @{ Cmd = 'rundll32.exe "{0}",Uninstall -x' }
            @{ Cmd = 'RunDll32 {0},LaunchSetup "C:\x\setup.exe" -l0x9' }
        ) {
            $r = Invoke-Un @{ UninstallString = ($Cmd -f $script:CacheDll); InstallLocation = $script:PfApp } -Acl @{ $script:CacheDll = "O:BAG:SYD:(A;;0x2;;;$($script:DomUsers))" }
            $r.Count | Should -Be 1
            $r[0].RuleId | Should -Be 'installer.uninstall-dll-writable'
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].File | Should -Be $script:CacheDll
        }
        It 'reports nothing for <Cmd>' -TestCases @(
            @{ Cmd = 'rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall 132 C:\Acme\x.inf' }
            @{ Cmd = 'C:\Windows\System32\msiexec.exe /X{11111111-2222-3333-4444-555555555555}' }
            @{ Cmd = 'MsiExec.exe /I{11111111-2222-3333-4444-555555555555}' }
            @{ Cmd = 'cmd.exe /c rd /s /q C:\Acme' }
        ) {
            (Invoke-Un @{ UninstallString = $Cmd; InstallLocation = $script:PfApp }).Count | Should -Be 0
        }
        It 'reads <Dll> from <Cmd>' -TestCases @(
            @{ Cmd = 'C:\Windows\SysWOW64\regsvr32.exe /u /s "C:\A B\un.dll"'; Dll = 'C:\A B\un.dll' }
            @{ Cmd = 'regsvr32 -u /i:x /n C:\Acme\un.ocx'; Dll = 'C:\Acme\un.ocx' }
            @{ Cmd = '"C:\Windows\System32\rundll32.exe" C:\PROGRA~1\un.dll,Go x'; Dll = 'C:\PROGRA~1\un.dll' }
            @{ Cmd = 'rundll32 C:\Program Files\Acme\un.dll,Go'; Dll = '' }
            @{ Cmd = 'regsvr32 /u C:\Program Files\Acme\un.dll'; Dll = '' }
            @{ Cmd = 'rundll32'; Dll = '' }
            @{ Cmd = 'rundll32.exe "C:\ProgramData\A\un.dll",Go %TEMP%'; Dll = 'C:\ProgramData\A\un.dll' }
        ) {
            $r = InModuleScope TCPK -Parameters @{ c = $Cmd } { param($c) Resolve-TcpkUninstallCommand $c }
            $r.Kind | Should -Be 'dll'
            $r.Dll | Should -Be $Dll
            $r.Image | Should -Be ''
        }
        It 'does not resolve a per-user variable in the path of the program or DLL: <_>' -ForEach @(
            'rundll32 "%LOCALAPPDATA%\A\un.dll",Go', 'regsvr32 /u %APPDATA%\un.ocx', '%LOCALAPPDATA%\A\un.exe /S'
            '"%LOCALAPPDATA%\A B\un.exe" /S', 'C:\Users\%USERNAME%\un.exe /S', 'C:\Vendor Apps\%USERNAME%\un.exe /S'
        ) {
            $r = InModuleScope TCPK -Parameters @{ c = $_ } { param($c) Resolve-TcpkUninstallCommand $c }
            $r.Kind | Should -Be 'unresolved'
            "$($r.Image)$($r.Dll)" | Should -Be ''
        }
        It 'does not report new files beside a DLL: rundll32 searches its own folder first' {
            (Invoke-Un @{ UninstallString = "rundll32 $($script:CacheDll),Go"; InstallLocation = $script:PfApp } -Acl @{ $script:Cache = 'O:BAG:SYD:(A;;0x2;;;BU)' }).Count | Should -Be 0
        }
        It 'does not look for a program on a network path: <Cmd>' -TestCases @(
            @{ Cmd = '\\srv\share\My App\setup.exe /x' }, @{ Cmd = '"\\srv\share\setup.exe" /x' }
        ) {
            InModuleScope TCPK -Parameters @{ c = $Cmd } {
                param($c)
                Mock Get-TcpkCommandImagePath { throw 'looked for the file' }
                $r = Resolve-TcpkUninstallCommand $c
                $r.Kind | Should -Be 'unresolved'
                $r.Image | Should -Be ''
            }
        }
        It 'does not take the first word of a path with spaces for a host program' {
            $r = InModuleScope TCPK { Resolve-TcpkUninstallCommand 'C:\cmd tools\uninst.exe /S' }
            $r.Kind | Should -Be 'image'
            $r.Image | Should -Be 'C:\cmd tools\uninst.exe'
        }
    }

    Context 'attribution' {
        It 'is host state when only the name matches' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`"" } -Level 'requireAdministrator' -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'name-match-only'
            $r[0].Evidence | Should -Not -Match 'boundary=true'
        }
        It 'reports an entry tied by path even when its name matches no term' {
            $r = Invoke-Un @{ UninstallString = $script:DeepExe } -NameLike 'nomatch' -Target $script:DeepDir -Acl @{ $script:DeepDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'MEDIUM'
        }
        It 'skips an entry that matches neither the name nor the path' {
            (Invoke-Un @{ UninstallString = $script:DeepExe } -NameLike 'nomatch').Count | Should -Be 0
        }
        It 'ties a target that is a subfolder of InstallLocation' {
            $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $script:PfApp } -Target (Join-Path $script:PfApp 'bin') -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r[0].Severity | Should -Be 'MEDIUM'
            $r[0].Evidence | Should -Match 'target-tie=InstallLocation-parent'
        }
        It 'names the 32-bit view key by its WOW6432Node path' {
            (Invoke-Un @{ UninstallString = $script:PfExe } -View '32')[0].File | Should -Be 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{ACME-1}'
        }
        It 'is host state without a target' {
            $r = Invoke-Un @{ UninstallString = $script:DeepExe } -NameLike @() -Target '' -Acl @{ $script:DeepDir = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
            $r[0].AttributionBasis | Should -Be 'unproven'
        }
        It 'does not take the icon of the target for attribution' {
            $v = @{ DisplayName = 'Contoso Add-in'; InstallLocation = $script:Cache; DisplayIcon = "$(Join-Path $script:PfApp 'app.exe'),0"; UninstallString = "`"$($script:CacheExe)`"" }
            $acl = @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            (Invoke-Un $v -NameLike 'nomatch' -Level 'requireAdministrator' -Acl $acl).Count | Should -Be 0
            $v.DisplayName = 'Contoso Add-in for Acme'
            foreach ($loc in $script:Cache, '') {
                $v.InstallLocation = $loc
                $r = Invoke-Un $v -Level 'requireAdministrator' -Acl $acl
                $r.Count | Should -Be 1
                $r[0].Severity | Should -Be 'INFO'
                $r[0].AttributionBasis | Should -Be 'name-match-only'
            }
        }
        It 'ties nothing through an InstallLocation that is a drive root' {
            foreach ($loc in 'C:\', 'C:') {
                $t = Invoke-TtCheck -Data @{ Loc = $loc } -Block {
                    Resolve-TcpkUninstallTie -Entry ([pscustomobject]@{ InstallLocation = $script:TT.Loc }) -Started @() -TargetRoot 'C:\Acme'
                }
                $t.By | Should -Be ''
            }
            (Invoke-TtCheck -Block {
                Resolve-TcpkUninstallTie -Entry ([pscustomobject]@{ InstallLocation = 'C:\Acme' }) -Started @() -TargetRoot 'C:\Acme\bin'
            }).By | Should -Be 'InstallLocation-parent'
        }
        It 'ties nothing through an InstallLocation that is a shared folder' {
            $keep = $env:ProgramData
            $env:ProgramData = Split-Path -Parent $script:Cache
            try {
                $r = Invoke-Un @{ UninstallString = "`"$($script:CacheExe)`""; InstallLocation = $env:ProgramData } -Target (Join-Path $env:ProgramData 'OtherApp') -Acl @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            } finally { $env:ProgramData = $keep }
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'INFO'
        }
        It 'expands a machine variable, and not a per-user one from the scanning user' {
            $leaf = "$($script:Sep)setup.exe"
            $acl = @{ $script:CacheExe = 'O:BAG:SYD:(A;;0x2;;;BU)' }
            $r = Invoke-Un @{ UninstallString = "`"%ProgramData%$($script:Sep)AcmeSetup$leaf`""; InstallLocation = $script:PfApp } -Kind 'ExpandString' -Acl $acl
            $r.Count | Should -Be 1
            $r[0].File | Should -Be $script:CacheExe
            $keep = $env:LOCALAPPDATA
            $env:LOCALAPPDATA = $script:Cache
            try {
                $r = Invoke-Un @{ UninstallString = "`"%LOCALAPPDATA%$leaf`""; InstallLocation = $script:PfApp } -Kind 'ExpandString' -Acl $acl
            } finally { $env:LOCALAPPDATA = $keep }
            $r.Count | Should -Be 0
        }
    }

    It 'reports an unread Uninstall key as skipped' {
        $r = Invoke-Un @{ UninstallString = $script:PfExe } -RootError 'access-denied'
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'installer.uninstall-acl-unreadable'
        $r[0].Confidence | Should -Be 'Skipped'
    }
}

Describe 'Helpers' {
    It 'lists the prefixes CreateProcess tries, in order, up to the image' -Skip:$script:TempHasSpace {
        $a = Join-Path $script:Root 'A B'
        $c = Join-Path $a 'C v1.2 D'
        $img = New-TtFile (Join-Path $c 'u.exe')
        $get = { param($c, $i) @(InModuleScope TCPK -Parameters @{ c = $c; i = $i } { param($c, $i) Get-TcpkCommandPrefixSlots -CommandLine $c -Image $i }) }
        & $get "$img /x y" $img | Should -Be @((Join-Path $script:Root 'A.exe'), (Join-Path $a 'C.exe'), (Join-Path $a 'C v1.2'))
        & $get "$(Join-Path $c 'u') x y" $img | Should -Be @((Join-Path $script:Root 'A.exe'), (Join-Path $a 'C.exe'), (Join-Path $a 'C v1.2'))
        & $get "`"$img`" /x y" $img | Should -BeNullOrEmpty
        # A folder with the name of a prefix: no file can take that name.
        New-Item -ItemType Directory -Path (Join-Path $a 'C v1.2') -Force | Out-Null
        & $get "$img /x y" $img | Should -Be @((Join-Path $script:Root 'A.exe'), (Join-Path $a 'C.exe'))
    }
    It 'does not combine rights of principals one user does not hold' {
        InModuleScope TCPK {
            $ace = { param($s, $m) [pscustomobject]@{ Type = 'allow'; Sid = $s; Mask = $m; InheritOnly = $false } }
            $users = & $ace 'S-1-5-32-545' 0x10000
            @(Format-TcpkFileSwap (Resolve-TcpkFileReplace -DirAces (& $ace 'S-1-5-32-546' 0x2) -FileAces $users)).Count | Should -Be 0
            @(Format-TcpkFileSwap (Resolve-TcpkFileReplace -DirAces (& $ace 'S-1-5-21-1-2-3-513' 0x2) -FileAces $users)).Count | Should -Be 2
        }
    }
    It 'lists the profile files of both PowerShell generations' {
        $keep = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)})
        $win = Join-Path $script:Root 'Windows'
        $env:WINDIR = $win; $env:ProgramFiles = Join-Path $script:Root 'PF'; ${env:ProgramFiles(x86)} = Join-Path $script:Root 'PF86'
        try { $s = @(InModuleScope TCPK { Get-TcpkPwshProfileSlots }) }
        finally { $env:WINDIR = $keep[0]; $env:ProgramFiles = $keep[1]; ${env:ProgramFiles(x86)} = $keep[2] }
        @($s | Where-Object { $_.Scope -like 'AllUsers*5.1*' }).Count | Should -Be 3
        @($s | Where-Object { $_.Scope -like 'AllUsers*7.x*' }).Count | Should -Be 4
        @($s | Where-Object { $_.Scope -like 'AllUsers*' -and -not $_.HostDir }).Count | Should -Be 0
        @($s | Where-Object { $_.Scope -like 'CurrentUser*' -and $_.HostDir }).Count | Should -Be 0
        $want = Join-Path (Join-Path $win 'System32\WindowsPowerShell\v1.0') 'profile.ps1'
        @($s | Where-Object { $_.Scope -eq 'AllUsers/AllHosts (5.1 x64)' })[0].Path | Should -Be $want
    }
    It 'reads the DACL of a real process' -Skip:(-not $script:CanSddl) {
        InModuleScope TCPK { Read-TcpkProcessSddl -ProcessId $PID } | Should -Match '^D:'
    }
}

Describe 'Off Windows' {
    It '<_> reports nothing' -ForEach @('Test-TcpkProcessDacl', 'Test-TcpkVendorDriverAcl', 'Test-TcpkPwshProfileAcl', 'Test-TcpkUninstallStringHijack') {
        $n = InModuleScope TCPK -Parameters @{ c = $_; d = $script:Root } {
            param($c, $d)
            Mock Assert-TcpkWindows { $false }
            $splat = @{ Path = $d }
            if ($c -eq 'Test-TcpkProcessDacl') { $splat = @{ ProcessId = 1 } }
            @(& $c @splat).Count
        }
        $n | Should -Be 0
    }
}

Describe 'Mappings and wiring' {
    It 'maps <Id> to <Tech>' -TestCases @(
        @{ Id = 'installer.uninstall-string-hijack'; Tech = 'T1574.009' }
        @{ Id = 'installer.uninstall-string-unquoted'; Tech = 'T1574.009' }
        @{ Id = 'installer.uninstall-image-writable'; Tech = 'T1574.005' }
        @{ Id = 'installer.uninstall-dll-writable'; Tech = 'T1574.005' }
    ) {
        (InModuleScope TCPK -Parameters @{ id = $Id } { param($id) (Get-TcpkAttackTechnique -RuleId $id) -join ' ' }) | Should -Match ([regex]::Escape($Tech))
    }
    It 'scores <Id> as <A>' -TestCases @(
        @{ Id = 'installer.uninstall-string-hijack'; A = 'local-privesc' }
        @{ Id = 'installer.uninstall-image-writable'; A = 'local-privesc' }
        @{ Id = 'installer.uninstall-dll-writable'; A = 'local-privesc' }
        @{ Id = 'installer.uninstall-string-unquoted'; A = 'hardening' }
    ) {
        (InModuleScope TCPK -Parameters @{ id = $Id } { param($id) foreach ($m in $script:TcpkCvssRuleArchetype) { if ($id -match $m.Rx) { return $m.A } } }) | Should -Be $A
    }
    It 'passes the target to <_> in the audit' -ForEach @('Test-TcpkPwshProfileAcl', 'Test-TcpkUninstallStringHijack') {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) (Join-Path 'Public' 'Invoke-TcpkAudit.ps1')))
        $src | Should -Match "_RunCheck '$_'\s+\{ $_\s[^}]*-Path \`$expanded"
    }
}
