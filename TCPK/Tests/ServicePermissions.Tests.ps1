#requires -Version 5.1
# Test-TcpkServicePermissions: the DACL of the service object and the ACL of its program, decided by
# SID and mask. Host state is mocked. Off Windows .NET cannot parse SDDL, so a stand-in parser
# supplies the entries there; on Windows the real one runs.

BeforeDiscovery {
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('D:(A;;CC;;;BU)') } catch { $script:CanSddl = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('D:(A;;CC;;;BU)') } catch { $script:CanSddl = $false }

    $script:FakeSd = {
        param([string]$Text)
        $sids = @{ WD = 'S-1-1-0'; AU = 'S-1-5-11'; BU = 'S-1-5-32-545'; BA = 'S-1-5-32-544'; SY = 'S-1-5-18'; IU = 'S-1-5-4'; SU = 'S-1-5-6'; PU = 'S-1-5-32-547' }
        $bits = @{ CC = 1; DC = 2; LC = 4; SW = 8; RP = 0x10; WP = 0x20; DT = 0x40; LO = 0x80; CR = 0x100; SD = 0x10000; RC = 0x20000; WD = 0x40000; WO = 0x80000
            GA = 0x10000000; GX = 0x20000000; GW = 0x40000000; GR = [int]::MinValue }
        $ace = '\((?<t>X?[AD]);(?<f>[A-Z]*);(?<r>[^;]*);;;(?<s>[^;)]+)(?:;\([^)]*\))?\)'
        if ($Text -notmatch "^D:[A-Z]*(?<d>($ace)*)(S:.*)?$") { throw "stand-in parser: '$Text'" }
        $aces = New-Object 'System.Collections.Generic.Queue[object]'
        foreach ($m in [regex]::Matches($Matches['d'], $ace)) {
            $r = $m.Groups['r'].Value
            $mask = 0
            if ($r -like '0x*') { $mask = [Convert]::ToInt32($r, 16) }
            else { for ($i = 0; $i -lt $r.Length; $i += 2) { $mask = $mask -bor $bits[$r.Substring($i, 2)] } }
            $sid = $m.Groups['s'].Value
            if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
            $flags = 0
            if ($m.Groups['f'].Value -match '^(..)*IO') { $flags = 8 }
            $type = 'AccessAllowed'
            if ($m.Groups['t'].Value -like '*D') { $type = 'AccessDenied' }
            if ($m.Groups['t'].Value -like 'X*') { $type = $type + 'Callback' }
            $aces.Enqueue([pscustomobject]@{ AceType = $type; AceFlags = $flags; AccessMask = $mask; SecurityIdentifier = [pscustomobject]@{ Value = $sid } })
        }
        [pscustomobject]@{ DiscretionaryAcl = $aces }
    }

    # Runs the check on one service. -Sddl $null: the descriptor is not readable. -Start: 2 auto,
    # 3 demand, 4 disabled, -1: the service key is not readable.
    function Invoke-Sp {
        param([AllowNull()]$Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)', [string[]]$Overwrite = @(), [string]$Account = 'LocalSystem', [int]$Start = 2, [int]$Type = 0x10,
            [string]$Cmd = '"C:\Acme\svc.exe" -k run', [string]$Target = 'C:\Acme', [bool]$AclOk = $true, [switch]$ListFails)
        $fx = @{ Sddl = $Sddl; Ow = $Overwrite; Acct = $Account; Start = $Start; Type = $Type; Cmd = $Cmd; AclOk = $AclOk; ListFails = [bool]$ListFails; Fake = $script:FakeSd }
        InModuleScope TCPK -Parameters @{ fx = $fx; real = $script:CanSddl; target = $Target } {
            param($fx, $real, $target)
            $script:TT = $fx
            $script:TT.Opened = New-Object 'System.Collections.Generic.List[string]'
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkCimSafe { if ($script:TT.ListFails) { throw 'access denied' }; [pscustomobject]@{ Name = 'AcmeSvc'; PathName = $script:TT.Cmd } }
            Mock Get-TcpkPathLocality {
                if ("$Path" -match '^"?\\\\') { return [pscustomobject]@{ Class = 'unc'; IsNetwork = $true } }
                [pscustomobject]@{ Class = 'local'; IsNetwork = $false }
            }
            Mock Get-TcpkCommandImagePath { $script:TT.Opened.Add("$CommandLine"); ([regex]::Match("$CommandLine", '^"([^"]+)"')).Groups[1].Value }
            Mock Test-TcpkImageFileExists { $true }
            Mock Get-TcpkFileReplaceGrants { [pscustomobject]@{ Ok = $script:TT.AclOk; Overwrite = @($script:TT.Ow); Swap = @() } }
            Mock Read-TcpkServiceSddl {
                if ($null -eq $script:TT.Sddl) { return [pscustomobject]@{ Ok = $false; Sddl = ''; Error = 'sc.exe sdshow error 5' } }
                [pscustomobject]@{ Ok = $true; Sddl = $script:TT.Sddl; Error = '' }
            }
            Mock Read-TcpkRegKeyRaw { [pscustomobject]@{ Ok = ($script:TT.Start -ge 0) } }
            Mock Get-TcpkServiceDllRegValue {
                $v = @{ Type = $script:TT.Type; Start = $script:TT.Start; ObjectName = $script:TT.Acct }[$Name]
                [pscustomobject]@{ Value = $v }
            }
            if (-not $real) {
                function script:New-Object {
                    param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                    if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') { return (& $script:TT.Fake "$($ArgumentList[0])") }
                    Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
                }
            }
            try { @(Test-TcpkServicePermissions -NameLike 'Acme' -Path $target) }
            finally { if (-not $real) { Remove-Item -LiteralPath 'function:New-Object' -ErrorAction SilentlyContinue } }
        }
    }
    $script:Admin = '(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
}

Describe 'The DACL of the service object' {
    It 'says nothing about a stock descriptor: <Case>' -ForEach @(
        @{ Case = 'the default'; S = '(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)' }
        @{ Case = 'interactive users may query and start'; S = '(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)' }
        @{ Case = 'authenticated users may query and start'; S = '(A;;CCLCSWRPLORC;;;AU)' }
        @{ Case = 'users may start and stop'; S = '(A;;CCLCSWRPWPDTLOCRRC;;;BU)' }
        @{ Case = 'generic read and execute'; S = '(A;;GRGX;;;BU)' }
    ) {
        @(Invoke-Sp -Sddl ('D:' + $script:Admin + $S)).Count | Should -Be 0
    }

    It 'reports <Case>' -ForEach @(
        @{ Case = 'DC, change configuration'; S = '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)'; Right = 'CHANGE_CONFIG' }
        @{ Case = 'the same right in hex'; S = '(A;;0x2;;;AU)'; Right = 'CHANGE_CONFIG' }
        @{ Case = 'WD'; S = '(A;;RCWD;;;IU)'; Right = 'WRITE_DAC' }
        @{ Case = 'WO'; S = '(A;;RCWO;;;WD)'; Right = 'WRITE_OWNER' }
        @{ Case = 'generic all'; S = '(A;;GA;;;BU)'; Right = 'CHANGE_CONFIG' }
        @{ Case = 'generic write'; S = '(A;;GW;;;BU)'; Right = 'CHANGE_CONFIG' }
    ) {
        $r = @(Invoke-Sp -Sddl ('D:' + $script:Admin + $S))
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'service.weak-dacl'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].Evidence | Should -Match "-> [A-Z_,]*$Right"
        $r[0].Evidence | Should -Match '; loader-class=system; boundary=true; sddl='
    }

    It 'says nothing when <Case>' -ForEach @(
        @{ Case = 'a deny removes the right'; S = 'D:(D;;DC;;;WD)(A;;CCDCLC;;;BU)' }
        @{ Case = 'only child objects would inherit it'; S = 'D:(A;CIIO;DC;;;BU)' }
        @{ Case = 'the allow is conditional'; S = 'D:(XA;;DC;;;BU;(@User.x==1))' }
        @{ Case = 'an administrator or the service holds it'; S = 'D:(A;;DC;;;BA)(A;;DC;;;SY)(A;;DC;;;S-1-5-80-1-2-3-4-5)' }
        @{ Case = 'the DACL is empty'; S = 'D:' }
    ) { @(Invoke-Sp -Sddl $S).Count | Should -Be 0 }

    It 'reports a NULL DACL' {
        $r = @(Invoke-Sp -Sddl 'D:NO_ACCESS_CONTROL')
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match '\(NULL DACL\)'
    }

    It 'is INFO without a boundary for a service outside the target' {
        $r = @(Invoke-Sp -Sddl 'D:(A;;DC;;;BU)' -Target 'C:\Other')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'names what was not read instead of staying silent: <Case>' -ForEach @(
        @{ Case = 'descriptor refused'; P = @{ Sddl = $null }; Want = 'error 5' }
        @{ Case = 'descriptor not understood'; P = @{ Sddl = 'D:(broken' }; Want = 'not understood' }
        @{ Case = 'list of services'; P = @{ ListFails = $true }; Want = 'list of services' }
        @{ Case = 'ACL of the program'; P = @{ AclOk = $false }; Want = 'ACL of C:' }
    ) {
        $r = @(Invoke-Sp @P)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'service.acl-unreadable'
        $r[0].Severity | Should -Be 'INFO'
        $r[0].Confidence | Should -Be 'Skipped'
        "$($r[0].Evidence) $($r[0].Description)" | Should -BeLike "*$Want*"
    }
}

Describe 'The program of the service' {
    It 'is <Sev> for <Case>' -ForEach @(
        @{ Case = 'LocalSystem'; P = @{}; Sev = 'HIGH'; Conf = 'Confirmed'; B = $true; Class = 'system' }
        @{ Case = 'a service account'; P = @{ Account = 'NT AUTHORITY\NetworkService' }; Sev = 'HIGH'; Conf = 'Confirmed'; B = $true; Class = 'service-account' }
        @{ Case = 'a disabled service'; P = @{ Start = 4 }; Sev = 'MEDIUM'; Conf = 'Confirmed'; B = $false; Class = 'system' }
        @{ Case = 'a per-user service'; P = @{ Type = 0x50 }; Sev = 'LOW'; Conf = 'Confirmed'; B = $false; Class = 'none-found' }
        @{ Case = 'a service key that was not read'; P = @{ Start = -1 }; Sev = 'HIGH'; Conf = 'Inferred'; B = $false; Class = 'unknown' }
        @{ Case = 'a service outside the target'; P = @{ Target = 'C:\Other' }; Sev = 'INFO'; Conf = 'Confirmed'; B = $false; Class = 'system' }
    ) {
        $r = @(Invoke-Sp -Overwrite @('VORDEFINIERT\Benutzer -> WriteData') @P)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'service.writable-binary'
        $r[0].Severity | Should -Be $Sev
        $r[0].Confidence | Should -Be $Conf
        ($r[0].Evidence -match 'boundary=true') | Should -Be $B
        $r[0].Evidence | Should -Match "loader-class=$Class"
    }

    It 'does not open a program on a share, and says so' {
        $r = @(Invoke-Sp -Cmd '"\\srv\share\svc.exe"' -Overwrite @('Everyone -> WriteData'))
        @($r | ForEach-Object RuleId) | Should -Be @('service.acl-unreadable')
        InModuleScope TCPK { $script:TT.Opened.Count } | Should -Be 0
    }
}

# The real functions from the command line to the service and from the service key to the account;
# only the host is replaced.
Describe 'From the list of services to the finding' {
    BeforeAll {
        function Invoke-Sel {
            param([string]$Name, [string]$Cmd, [string]$Target, [int]$Type = 0x10, [int]$Start = 2)
            InModuleScope TCPK -Parameters @{ n = $Name; c = $Cmd; t = $Target; ty = $Type; st = $Start } {
                param($n, $c, $t, $ty, $st)
                $script:TT = @{ N = $n; C = $c; Ty = $ty; St = $st }
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ C = '\Device\HarddiskVolume3' }; Error = '' } }
                Mock Get-TcpkCimSafe { [pscustomobject]@{ Name = $script:TT.N; PathName = $script:TT.C } }
                Mock Test-TcpkImageFileExists { $true }
                Mock Get-TcpkFileReplaceGrants { [pscustomobject]@{ Ok = $true; Overwrite = @(); Swap = @('BUILTIN\Users -> AddFile,DeleteChild on the folder') } }
                Mock Read-TcpkRegKeyRaw {
                    [pscustomobject]@{ Ok = $true; Exists = $true; Values = @(
                        [pscustomobject]@{ Name = 'Type'; Kind = 'DWord'; Value = $script:TT.Ty }
                        [pscustomobject]@{ Name = 'Start'; Kind = 'DWord'; Value = $script:TT.St }
                        [pscustomobject]@{ Name = 'ObjectName'; Kind = 'String'; Value = 'NT AUTHORITY\NetworkService' }) }
                }
                Mock Read-TcpkServiceSddl { [pscustomobject]@{ Ok = $true; Sddl = 'D:NO_ACCESS_CONTROL'; Error = '' } }
                @(Test-TcpkServicePermissions -NameLike 'Acme' -Path $t)
            }
        }
    }

    It 'finds a service of the target by its program alone: <Cmd>' -ForEach @(
        @{ Cmd = '"C:\Program Files\Widget\sh.exe" -k run'; Target = 'C:\Program Files\Widget' }
        @{ Cmd = 'C:\Program Files\Widget\sh.exe -k run'; Target = 'C:\Program Files\Widget' }
        @{ Cmd = 'C:\Program Files\Widget.Communications\sh.exe -k run'; Target = 'C:\Program Files\Widget.Communications' }
        @{ Cmd = 'C:\Program Files\Widget.com\sh.exe'; Target = 'C:\Program Files\Widget.com' }
    ) {
        $r = @(Invoke-Sel -Name 'SpoolHelper' -Cmd $Cmd -Target $Target)
        @($r | ForEach-Object RuleId) | Should -Be @('service.writable-binary', 'service.weak-dacl')
        foreach ($f in $r) { $f.Severity | Should -Be 'HIGH'; $f.Subject | Should -Be "$Target\sh.exe" }
    }

    It 'leaves out a service with another name and another program: <_>' -ForEach @(
        'C:\Program Files\Widget.Communications Suite\sh.exe -k run', 'C:\Windows\System32\svchost.exe -k netsvcs', '\\srv\share\sh.exe', ''
    ) {
        @(Invoke-Sel -Name 'SpoolHelper' -Cmd $_ -Target 'C:\Program Files\Widget.Communications').Count | Should -Be 0
    }

    It 'reports a program that can be removed and created again: start <Start>, type <Type>' -ForEach @(
        @{ Start = 2; Type = 0x10; Sev = 'HIGH'; Ev = 'loader-class=service-account; start=auto; boundary=true'; Text = 'runs as NetworkService' }
        @{ Start = 4; Type = 0x10; Sev = 'MEDIUM'; Ev = 'loader-class=service-account; start=disabled'; Text = 'The service is disabled' }
        @{ Start = 3; Type = 0x50; Sev = 'LOW'; Ev = 'loader-class=none-found; start=demand'; Text = 'per-user service' }
    ) {
        $f = @(Invoke-Sel -Name 'AcmeSvc' -Cmd '"C:\Acme\svc.exe"' -Target 'C:\Acme' -Start $Start -Type $Type | Where-Object { $_.RuleId -eq 'service.writable-binary' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Evidence | Should -BeLike "how=swap; BUILTIN\Users -> AddFile,DeleteChild on the folder; loader=service:AcmeSvc:*; $Ev"
        $f[0].Description | Should -BeLike "A standard user can remove the program of this service and create another file under its name.*$Text*"
        $f[0].Description | Should -Not -Match 'overwrite'
    }
}

Describe 'Reading the descriptor with sc.exe' {
    BeforeAll {
        function Read-Sd {
            param([string[]]$Lines, [int]$Code)
            InModuleScope TCPK -Parameters @{ l = $Lines; c = $Code } {
                param($l, $c)
                $script:TT_Lines = $l; $script:TT_Code = $c
                Mock Test-TcpkIsWindows { $true }
                Set-Item -Path 'function:script:sc.exe' -Value { $global:LASTEXITCODE = $script:TT_Code; $script:TT_Lines }
                try { Read-TcpkServiceSddl -Name 'AcmeSvc' } finally { Remove-Item -LiteralPath 'function:sc.exe' -ErrorAction SilentlyContinue }
            }
        }
    }
    It 'takes the descriptor line' { $r = Read-Sd @('', 'D:(A;;CC;;;BU)') 0; $r.Ok | Should -BeTrue; $r.Sddl | Should -BeExactly 'D:(A;;CC;;;BU)' }
    It 'goes by the exit code, not by the text' { $r = Read-Sd @('D:(A;;CC;;;BU)') 5; $r.Ok | Should -BeFalse; $r.Error | Should -BeLike '*5' }
    It 'is not a result when nothing was printed' { (Read-Sd @('') 0).Ok | Should -BeFalse }
    It 'reads a descriptor without a D: section as a NULL DACL' { (Read-Sd @('O:BAG:SY') 0).Sddl | Should -BeExactly 'D:NO_ACCESS_CONTROL' }
}
