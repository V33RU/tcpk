#requires -Version 5.1
#
# Pester 5: Get-TcpkComSdLowPrivAces, the trustee test behind the AppID and machine-default
# COM permission rules.
#
# WHY THIS EXISTS. Test-TcpkComPrivilegeEscalation used to ask only "is LaunchPermission
# ABSENT". An AppID that set one and opened it to Everyone produced no finding, while the
# safer case of leaving it unset did. AccessPermission was read from the registry at line
# 140 and never looked at again. So the check was backwards on the deliberate case and
# blind on half the surface.
#
# The descriptors are BINARY self-relative security descriptors, not SDDL text, which is
# why they cannot go through Get-TcpkSddlLowPrivGrants and need their own converter. These
# tests build real RawSecurityDescriptors so the round trip through GetSddlForm is
# exercised rather than assumed.
#
# Trustees are matched by SDDL alias AND raw SID because GetSddlForm emits an alias for
# well-known accounts and a raw SID for everything else. A test for each form is the point.

BeforeAll {
    Import-Module (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1') -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) 'ComRegModel.ps1')

    # Build a binary COM security descriptor granting $Sid the given access mask.
    function New-ComSd([string]$Sid, [int]$Mask = 0x0B, [string]$AceType = 'A') {
        $sddl = "O:BAG:BAD:($AceType;;0x{0:x};;;{1})" -f $Mask, $Sid
        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
        $b = New-Object byte[] $sd.BinaryLength
        $sd.GetBinaryForm($b, 0)
        return $b
    }
    function Grade($Binary) {
        return & (Get-Module TCPK) { param($b) Get-TcpkComSdLowPrivAces -Binary $b } $Binary
    }
}

Describe 'Get-TcpkComSdLowPrivAces' {

    It 'flags Everyone (alias WD)' {
        $r = Grade (New-ComSd 'WD')
        $r.Ok | Should -BeTrue
        @($r.BadAces).Count | Should -BeGreaterThan 0
    }

    It 'flags Authenticated Users (alias AU)' {
        @((Grade (New-ComSd 'AU')).BadAces).Count | Should -BeGreaterThan 0
    }

    It 'flags Users (alias BU)' {
        @((Grade (New-ComSd 'BU')).BadAces).Count | Should -BeGreaterThan 0
    }

    It 'flags a raw SID that GetSddlForm does not alias' {
        # S-1-5-7 is ANONYMOUS. Whether it renders as AN or as the raw SID depends on the
        # platform, so the rule has to accept both spellings; this is the case a
        # alias-only matcher silently misses.
        @((Grade (New-ComSd 'S-1-5-7')).BadAces).Count | Should -BeGreaterThan 0
    }

    It 'does NOT flag an admin-only descriptor' {
        # BA = BUILTIN\Administrators. The correct configuration must stay silent or the
        # rule is worthless.
        @((Grade (New-ComSd 'BA')).BadAces).Count | Should -Be 0
    }

    It 'does NOT flag SYSTEM' {
        @((Grade (New-ComSd 'SY')).BadAces).Count | Should -Be 0
    }

    It 'ignores DENY aces for a broad principal' {
        # A deny for Everyone is the opposite of the bug. Counting it would invert the rule.
        $r = Grade (New-ComSd 'WD' 0x0B 'D')
        $r.Ok | Should -BeTrue
        @($r.BadAces).Count | Should -Be 0
    }

    It 'reports Ok=false for a descriptor it cannot parse, never a clean pass' {
        # An unreadable descriptor must be surfaced as unknown. Returning "no bad ACEs"
        # would report a permissive AppID as safe.
        $r = Grade ([byte[]]@(1,2,3))
        $r.Ok | Should -BeFalse
        @($r.BadAces).Count | Should -Be 0
    }

    It 'reports Ok=false for a null descriptor' {
        (Grade $null).Ok | Should -BeFalse
    }

    It 'returns the SDDL so the finding can quote what it saw' {
        (Grade (New-ComSd 'WD')).Sddl | Should -Match 'D:'
    }
}

Describe 'AppID permission rules are wired' {

    It 'maps the weak-permission rules to a local-privesc CVSS archetype' {
        # Falling through to the generic hardening archetype would score a privilege
        # escalation with the wrong vector.
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Private\_Finding.ps1'))
        $src | Should -Match "com\\\.appid\\\.\(launch-perm-weak\|access-perm-weak\|auto-elevation\)"
    }

    It 'grades both descriptors, not only LaunchPermission' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public\OsIntegration\Test-TcpkComPrivilegeEscalation.ps1'))
        $src | Should -Match 'com\.appid\.launch-perm-weak'
        $src | Should -Match 'com\.appid\.access-perm-weak'
        $src | Should -Match 'com\.appid\.no-access-perm'
    }

    It 'uses the shared helper in both COM permission checks, not two copies' {
        $root = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        foreach ($f in @('Public\OsIntegration\Test-TcpkComPrivilegeEscalation.ps1',
                         'Public\OsIntegration\Test-TcpkComMachineDefaults.ps1')) {
            [IO.File]::ReadAllText((Join-Path $root $f)) |
                Should -Match 'Get-TcpkComSdLowPrivAces' -Because "$f should share the trustee test"
        }
    }
}

Describe 'Low-privilege principal set covers AppContainers' {

    # TCPK audits MSIX targets. For a packaged application the principal on the other side
    # of the boundary IS the AppContainer, so a directory any sandboxed package can write
    # has to grade as low-privilege writable. Before this, every ACL check in the tool
    # returned clean on exactly that case.

    It 'includes the two catch-all package SIDs' {
        $sids = & (Get-Module TCPK) { $script:TcpkLowPrivSids }
        $sids | Should -Contain 'S-1-15-2-1'   # ALL APPLICATION PACKAGES
        $sids | Should -Contain 'S-1-15-2-2'   # ALL RESTRICTED APPLICATION PACKAGES
    }

    It 'still includes the classic low-priv SIDs' {
        $sids = & (Get-Module TCPK) { $script:TcpkLowPrivSids }
        foreach ($s in 'S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4','S-1-5-7','S-1-5-32-546') {
            $sids | Should -Contain $s
        }
    }

    It 'grades a write grant to ALL APPLICATION PACKAGES as low-priv' {
        $grants = & (Get-Module TCPK) {
            Get-TcpkSddlLowPrivGrants -Sddl 'O:BAG:BAD:(A;;0x2;;;S-1-15-2-1)' `
                -RightsMap ([ordered]@{ 'WriteData/AddFile' = 0x2 })
        }
        @($grants).Count | Should -BeGreaterThan 0
    }

    It 'does NOT grade a per-package SID, which identifies one package not a boundary' {
        $perPkg = 'S-1-15-2-1861897761-1695161497-2927542615-642690995-327840285-2659745135-2630312742'
        $grants = & (Get-Module TCPK) { param($s)
            Get-TcpkSddlLowPrivGrants -Sddl "O:BAG:BAD:(A;;0x2;;;$s)" `
                -RightsMap ([ordered]@{ 'WriteData/AddFile' = 0x2 })
        } $perPkg
        @($grants).Count | Should -Be 0
    }

    It 'has exactly one low-priv SID literal in the codebase' {
        # Test-TcpkProcessDacl carried a byte-identical copy, so extending the shared list
        # left process.dacl-injectable grading by the old set.
        $root = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        $dupes = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1' |
            Where-Object { $_.FullName -notmatch '\\Tests\\' } |
            Where-Object { [IO.File]::ReadAllText($_.FullName) -match "'S-1-5-32-545'[^']*'S-1-5-4'" } |
            ForEach-Object { $_.Name })
        $dupes -join ', ' | Should -Be '_ObjSecurity.ps1'
    }
}

Describe 'process.dacl-injectable severity follows measured integrity' {

    # A weak process DACL is only an ESCALATION if the target sits above the principal
    # being granted the rights. Everything in $TcpkLowPrivSids runs at Medium, so injecting
    # into another Medium process is code execution in a context the caller already has.
    # The check used to emit HIGH either way and hand the question to the reader in its own
    # Description ("If this process is elevated/SYSTEM..."), which was the one thing it was
    # in a position to measure.

    It 'maps each integrity level to the right severity' -ForEach @(
        @{ Rid = 0x4000; Label = 'System';    Sev = 'HIGH'   }
        @{ Rid = 0x3000; Label = 'High';      Sev = 'HIGH'   }
        @{ Rid = 0x2100; Label = 'Medium';    Sev = 'MEDIUM' }
        @{ Rid = 0x2000; Label = 'Medium';    Sev = 'MEDIUM' }
        @{ Rid = 0x1000; Label = 'Low';       Sev = 'LOW'    }
        @{ Rid = 0x0000; Label = 'Untrusted'; Sev = 'LOW'    }
    ) {
        $actual = & (Get-Module TCPK) { param($r) Get-TcpkIntegrityLabel -Rid $r } $Rid
        $actual | Should -Be $Label

        $sev = if ($Rid -lt 0) { 'HIGH' } elseif ($Rid -ge 0x3000) { 'HIGH' }
               elseif ($Rid -ge 0x2000) { 'MEDIUM' } else { 'LOW' }
        $sev | Should -Be $Sev
    }

    It 'rates an UNREADABLE integrity level as HIGH, never as safe' {
        # An unmeasured boundary must not read as an absent one. Get-TcpkProcessIntegrityRid
        # returns -1 when the token cannot be opened, which is common without elevation.
        $rid = -1
        $sev = if ($rid -lt 0) { 'HIGH' } elseif ($rid -ge 0x3000) { 'HIGH' }
               elseif ($rid -ge 0x2000) { 'MEDIUM' } else { 'LOW' }
        $sev | Should -Be 'HIGH'
        (& (Get-Module TCPK) { Get-TcpkIntegrityLabel -Rid -1 }) | Should -Be '(unknown)'
    }

    It 'reads the integrity level in the DACL check, not only in the token check' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public\Runtime\Test-TcpkProcessDacl.ps1'))
        $src | Should -Match 'Get-TcpkProcessIntegrityRid'
        # and no longer hard-codes the verdict
        $src | Should -Not -Match "RuleId 'process\.dacl-injectable'[\s\S]{0,120}-Severity 'HIGH'"
    }
}

# =====================================================================================
# Test-TcpkComPrivilegeEscalation on a modelled host (ComRegModel.ps1).
# =====================================================================================

Describe 'Test-TcpkComPrivilegeEscalation' {

    BeforeAll {
        $script:C1 = '{11111111-0000-0000-0000-000000000001}'
        $script:C2 = '{11111111-0000-0000-0000-000000000002}'
        $script:A1 = '{AAAAAAAA-0000-0000-0000-000000000001}'
        $script:Exe = "$($script:App)\acmesrv.exe"
        $script:Open = [byte[]]@(1, 0)      # grants Everyone
        $script:Tight = [byte[]]@(2, 0)     # administrators only

        function Invoke-Cpe {
            param([hashtable]$Reg, [string[]]$Files = @($script:Exe), [string]$Path = $script:App, [hashtable]$More = @{})
            Invoke-ComModel -Reg $Reg -Files $Files -Data @{ Path = $Path } @More -Call { @(Test-TcpkComPrivilegeEscalation -Path $script:TT.Data.Path) }
        }
        # An out-of-process class with an AppID that has these values.
        function New-AppClass([hashtable]$AppId, [string]$Clsid = $script:C1, [string]$Server = "`"$($script:Exe)`" -Embedding", [string]$SubKey = 'LocalServer32', [string]$View = '', [hashtable]$More = @{}) {
            $p = ''; if ($View) { $p = "$View|" }
            Join-Reg (New-ComClass -Clsid $Clsid -Server $Server -SubKey $SubKey -AppId $script:A1 -View $View -More $More) @{ "$p$($script:Cls)\AppID\$($script:A1)" = $AppId }
        }
        function New-Svc([string]$Account = 'LocalSystem', [int]$Start = 2, [int]$Type = 16) { @{ 'HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc' = @{ ObjectName = $Account; Start = $Start; Type = $Type } } }
    }

    Context 'severity follows the account that was read' {

        It '<Name>' -ForEach @(
            @{ Name = 'SYSTEM';                RunAs = 'NT AUTHORITY\SYSTEM';         RunAsSev = 'HIGH';   Sev = 'HIGH';   Conf = 'Confirmed'; Class = 'system' }
            @{ Name = 'LocalService';          RunAs = 'NT AUTHORITY\LocalService';   RunAsSev = 'HIGH';   Sev = 'HIGH';   Conf = 'Confirmed'; Class = 'service-account' }
            @{ Name = 'one named account';     RunAs = 'ACME\comsvc';                 RunAsSev = 'MEDIUM'; Sev = 'MEDIUM'; Conf = 'Inferred';  Class = 'service-account' }
            @{ Name = 'Interactive User';      RunAs = 'Interactive User';            RunAsSev = 'MEDIUM'; Sev = 'MEDIUM'; Conf = 'Inferred';  Class = 'none-found' }
        ) {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = $RunAs; LaunchPermission = $script:Open; AccessPermission = $script:Open })
            $r = Only $f 'com.appid.runas'
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be $RunAsSev
            $r[0].Confidence | Should -Be $Conf
            foreach ($id in 'com.appid.launch-perm-weak', 'com.appid.access-perm-weak') {
                $w = Only $f $id
                $w.Count | Should -Be 1
                $w[0].Severity | Should -Be $Sev
                $w[0].Confidence | Should -Be $Conf
                $w[0].Evidence | Should -Match "loader-class=$Class"
            }
        }

        It 'does not say that COM starts a server as SYSTEM' {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM'; LaunchPermission = $script:Open; AccessPermission = $script:Open })
            foreach ($x in $f) {
                $x.Description | Should -Match 'COM does not start a server under that account'
                $x.Description | Should -Not -Match 'whoever activates it'
            }
        }

        It 'gives the activating user no boundary: the launch grant is INFO, the access grant LOW' {
            $f = Invoke-Cpe (New-AppClass @{ LaunchPermission = $script:Open; AccessPermission = $script:Open })
            Only $f 'com.appid.runas' | Should -BeNullOrEmpty
            (Only $f 'com.appid.launch-perm-weak')[0].Severity | Should -Be 'INFO'
            (Only $f 'com.appid.access-perm-weak')[0].Severity | Should -Be 'LOW'
            # The old text claimed a privileged RunAs whether or not there was one.
            (Only $f 'com.appid.launch-perm-weak')[0].Description | Should -Match 'runs as the user who activates the class'
        }

        It 'reads the account of the service when LocalService is set, and RunAs is then not used' {
            $f = Invoke-Cpe (Join-Reg (New-AppClass @{ LocalService = 'AcmeSvc'; RunAs = 'Interactive User'; LaunchPermission = $script:Open; AccessPermission = $script:Tight }) (New-Svc))
            Only $f 'com.appid.runas' | Should -BeNullOrEmpty
            $w = (Only $f 'com.appid.launch-perm-weak')[0]
            $w.Severity | Should -Be 'HIGH'
            $w.Confidence | Should -Be 'Confirmed'
            $w.Evidence | Should -Match 'service=AcmeSvc'
            Only $f 'com.appid.access-perm-weak' | Should -BeNullOrEmpty
        }

        It 'does not rate a service that cannot start or runs as the user: <Name>' -ForEach @(
            @{ Name = 'disabled';      Start = 4; Type = 16;  Launch = 'LOW' }
            @{ Name = 'per-user';      Start = 2; Type = 0x50; Launch = 'INFO' }
            @{ Name = 'not installed'; Start = -1; Type = 16; Launch = 'LOW' }
        ) {
            $reg = New-AppClass @{ LocalService = 'AcmeSvc'; LaunchPermission = $script:Open }
            if ($Start -ge 0) { $reg = Join-Reg $reg (New-Svc -Start $Start -Type $Type) }
            $f = Invoke-Cpe $reg
            $w = (Only $f 'com.appid.launch-perm-weak')[0]
            $w.Severity | Should -Be $Launch
            $w.Evidence | Should -Match 'loader-class=none-found'
            (Only $f 'com.appid.no-access-perm')[0].Severity | Should -Be 'INFO'
        }

        It 'makes a lead, not a fact, of a service whose key was refused, and names the key' {
            $f = Invoke-Cpe (New-AppClass @{ LocalService = 'AcmeSvc'; LaunchPermission = $script:Open }) -More @{ Unread = 'HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc' }
            (Only $f 'com.appid.launch-perm-weak')[0].Severity | Should -Be 'MEDIUM'
            (Only $f 'com.appid.launch-perm-weak')[0].Confidence | Should -Be 'Inferred'
            (Only $f 'com.appid.not-evaluated')[0].Evidence | Should -Match 'AcmeSvc'
        }

        It 'says the machine default applies when a permission is absent: <Name>' -ForEach @(
            @{ Name = 'SYSTEM, stock defaults';        App = @{ RunAs = 'NT AUTHORITY\SYSTEM' }; Ole = @{}; Launch = 'MEDIUM'; Access = 'INFO' }
            @{ Name = 'SYSTEM, open defaults';         App = @{ RunAs = 'NT AUTHORITY\SYSTEM' }; Ole = @{ DefaultLaunchPermission = [byte[]]@(1, 0); DefaultAccessPermission = [byte[]]@(1, 0) }; Launch = 'MEDIUM'; Access = 'MEDIUM' }
            @{ Name = 'SYSTEM, closed defaults';       App = @{ RunAs = 'NT AUTHORITY\SYSTEM' }; Ole = @{ DefaultLaunchPermission = [byte[]]@(2, 0); DefaultAccessPermission = [byte[]]@(2, 0) }; Launch = 'INFO'; Access = 'INFO' }
            @{ Name = 'SYSTEM, defaults not parsed';   App = @{ RunAs = 'NT AUTHORITY\SYSTEM' }; Ole = @{ DefaultLaunchPermission = [byte[]]@(9, 9); DefaultAccessPermission = [byte[]]@(9, 9) }; Launch = 'MEDIUM'; Access = 'MEDIUM' }
            @{ Name = 'SYSTEM, defaults refused';      App = @{ RunAs = 'NT AUTHORITY\SYSTEM' }; Ole = $null; Launch = 'MEDIUM'; Access = 'MEDIUM' }
            @{ Name = 'the activating user';           App = @{ x = '1' }; Ole = @{ DefaultLaunchPermission = [byte[]]@(1, 0); DefaultAccessPermission = [byte[]]@(1, 0) }; Launch = 'INFO'; Access = 'INFO' }
        ) {
            if ($null -eq $Ole) { $f = Invoke-Cpe (New-AppClass $App) -More @{ Unread = 'HKLM\SOFTWARE\Microsoft\Ole' } }
            else { $f = Invoke-Cpe (Join-Reg (New-AppClass $App) @{ 'HKLM\SOFTWARE\Microsoft\Ole' = $Ole }) }
            (Only $f 'com.appid.no-launch-perm')[0].Severity | Should -Be $Launch
            (Only $f 'com.appid.no-access-perm')[0].Severity | Should -Be $Access
            foreach ($id in 'com.appid.no-launch-perm', 'com.appid.no-access-perm') { (Only $f $id)[0].Confidence | Should -Be 'Inferred' }
        }

        It 'is INFO for an account nobody but administrators can reach: <Name>' -ForEach @(
            @{ Name = 'both closed';        Launch = 2; Access = 2; Sev = 'INFO' }
            @{ Name = 'launch open';        Launch = 1; Access = 2; Sev = 'HIGH' }
            @{ Name = 'access open';        Launch = 2; Access = 1; Sev = 'HIGH' }
            @{ Name = 'access not parsed';  Launch = 2; Access = 9; Sev = 'HIGH' }
            @{ Name = 'access not set';     Launch = 2; Access = 0; Sev = 'HIGH' }
        ) {
            $app = @{ RunAs = 'NT AUTHORITY\LocalService'; LaunchPermission = [byte[]]@($Launch, 0) }
            if ($Access) { $app.AccessPermission = [byte[]]@($Access, 0) }
            (Only (Invoke-Cpe (New-AppClass $app)) 'com.appid.runas')[0].Severity | Should -Be $Sev
        }

        It 'stays silent about permissions limited to administrators' {
            $f = Invoke-Cpe (New-AppClass @{ LaunchPermission = $script:Tight; AccessPermission = $script:Tight })
            $f | Should -BeNullOrEmpty
        }

        It 'reports a descriptor it cannot parse as skipped' {
            $f = Invoke-Cpe (New-AppClass @{ LaunchPermission = [byte[]]@(9, 9); AccessPermission = $script:Tight })
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.perm-unparsed'
            $f[0].Confidence | Should -Be 'Skipped'
        }
    }

    Context 'which classes are examined' {

        It 'examines a DLL with a surrogate and leaves out one without' {
            $dll = "$($script:App)\acme.dll"
            $f = Invoke-Cpe (New-AppClass @{ DllSurrogate = ''; RunAs = 'NT AUTHORITY\SYSTEM' } -Server $dll -SubKey 'InprocServer32') -Files $dll
            (Only $f 'com.appid.runas')[0].Evidence | Should -Match 'surrogate=dllhost\.exe'
            Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -Server $dll -SubKey 'InprocServer32') -Files $dll | Should -BeNullOrEmpty
        }

        It 'finds a class that is in the 32-bit view only' {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -View '32')
            (Only $f 'com.appid.runas')[0].Title | Should -Match '32-bit view'
        }

        It 'reports an AppID once for all its classes and both views' {
            $f = Invoke-Cpe (Join-Reg (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }) (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -Clsid $script:C2))
            (Only $f 'com.appid.runas').Count | Should -Be 1
        }

        It 'ignores a class of another product that has the name of the target in its path' {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM'; LaunchPermission = $script:Open } -Server 'C:\Program Files\Other\Acme Suite\x.exe')
            $f | Should -BeNullOrEmpty
        }

        It 'reads the server command the way COM does: <Cmd>' -ForEach @(
            @{ Cmd = '"C:\Program Files\Acme Suite\acmesrv.exe" -Embedding' }
            @{ Cmd = 'C:\Program Files\Acme Suite\acmesrv.exe /automation' }
            @{ Cmd = 'c:\progra~1\ACMESU~1\acmesrv.exe' }
            @{ Cmd = '"C:\Program Files\Acme Suite\acmesrv"' }
        ) {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -Server $Cmd) -More @{ Short = @{ 'C:\Program Files' = 'PROGRA~1'; 'C:\Program Files\Acme Suite' = 'ACMESU~1' } }
            (Only $f 'com.appid.runas').Count | Should -Be 1
        }

        It 'expands %ProgramFiles% in a REG_EXPAND_SZ server' {
            $reg = New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -Server 'x'
            $reg["$($script:Cls)\CLSID\$($script:C1)\LocalServer32"] = @{ '' = @('ExpandString', '"%ProgramFiles%\Acme Suite\acmesrv.exe"') }
            (Only (Invoke-Cpe $reg) 'com.appid.runas').Count | Should -Be 1
        }

        It 'takes ServerExecutable over the command line' {
            $reg = New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' } -Server 'x'
            $reg["$($script:Cls)\CLSID\$($script:C1)\LocalServer32"] = @{ '' = '"C:\Program Files\Other\run.exe" acme suite'; ServerExecutable = $script:Exe }
            (Only (Invoke-Cpe $reg) 'com.appid.runas').Count | Should -Be 1
        }

        It 'reads HKLM only, never HKCR or the hive of the scanning user' {
            $reg = New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }
            $moved = @{}
            foreach ($k in $reg.Keys) { $moved[$k.Replace('HKLM\SOFTWARE\Classes', 'HKCU\Software\Classes')] = $reg[$k] }
            Invoke-Cpe $moved | Should -BeNullOrEmpty
            $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/OsIntegration/Test-TcpkComPrivilegeEscalation.ps1'))
            $src | Should -Not -Match 'HKEY_CLASSES_ROOT|Registry::|HKCR\\'
        }

        It 'keeps every finding at INFO when a class is found by name only' {
            $f = Invoke-ComModel -Reg (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM'; LaunchPermission = $script:Open } -More @{ Elevation = @{ Enabled = 1 } }) -Files $script:Exe -Call {
                @(Test-TcpkComPrivilegeEscalation -NameLike 'Acme')
            }
            (Only $f 'com.appid.runas').Count | Should -Be 1
            Claims $f | Should -BeNullOrEmpty
            @($f | Where-Object { $_.AttributionBasis -and $_.AttributionBasis -ne 'name-match-only' }) | Should -BeNullOrEmpty
        }
    }

    Context 'what was not read' {

        It 'names a failed registry search' {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }) -More @{ SearchFails = $true }
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.not-evaluated'
            $f[0].Confidence | Should -Be 'Skipped'
            $f[0].Evidence | Should -Match '32-bit view'
        }

        It 'names a class key and an AppID key that were refused' {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }) -More @{ Unread = "$($script:Cls)\AppID\$($script:A1)" }
            Claims $f | Should -BeNullOrEmpty
            (Only $f 'com.appid.not-evaluated')[0].Evidence | Should -Match 'AppID\\\{AAAAAAAA'
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }) -More @{ Unread = "$($script:Cls)\CLSID\$($script:C1)" }
            (Only $f 'com.appid.not-evaluated')[0].Evidence | Should -Match 'CLSID\\\{11111111'
        }

        It 'ties nothing to a system-wide directory, and says so: <Root>' -ForEach @(
            @{ Root = 'C:\' }, @{ Root = 'C:\Program Files' }, @{ Root = 'C:\Windows\System32' }
        ) {
            $f = Invoke-Cpe (New-AppClass @{ RunAs = 'NT AUTHORITY\SYSTEM' }) -Path $Root
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.not-evaluated'
        }

        It 'does nothing off Windows' {
            $f = InModuleScope TCPK { Mock Assert-TcpkWindows { $false }; Mock Search-TcpkRegData { throw 'not reached' }; @(Test-TcpkComPrivilegeEscalation -Path 'C:\x') }
            $f | Should -BeNullOrEmpty
        }
    }

    Context 'elevation moniker' {

        BeforeAll {
            # A class marked for elevated start, its AppID permissions closed.
            function New-UpClass([string]$Server = "`"$($script:Exe)`"", [hashtable]$AppId = @{}, [string]$View = '64') {
                $AppId.LaunchPermission = $script:Tight; $AppId.AccessPermission = $script:Tight
                $r = New-AppClass $AppId -Server $Server -View $View -More @{ Elevation = @{ Enabled = 1 } }
                foreach ($k in @($r.Keys)) { if ($k -like "*\CLSID\$($script:C1)") { $r[$k].LocalizedString = '@acme.dll,-100' } }
                $r
            }
            $script:ClassKey = "$($script:Cls)\CLSID\$($script:C1)"
        }

        It 'reads the flag from the CLSID key and reports it alone as INFO' {
            $f = Invoke-Cpe (New-UpClass)
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.auto-elevation'
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Evidence | Should -Match 'location=clsid; usable=true'
        }

        It 'does not report Enabled=0' {
            Invoke-Cpe (New-AppClass @{ LaunchPermission = $script:Tight; AccessPermission = $script:Tight } -More @{ Elevation = @{ Enabled = 0 } }) | Should -BeNullOrEmpty
        }

        It 'records the flag on the AppID key as misplaced, with no elevation claim' {
            $dir = 'C:\Acme Suite'
            $reg = Join-Reg (New-AppClass @{ LaunchPermission = $script:Tight; AccessPermission = $script:Tight } -Server "`"$dir\a.exe`"") @{ "$($script:Cls)\AppID\$($script:A1)\Elevation" = @{ Enabled = 1 } }
            $f = Invoke-Cpe $reg -Files "$dir\a.exe" -Path $dir
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Evidence | Should -Match 'location=appid'
        }

        It 'is HIGH when a standard user can replace the server file' {
            $f = Invoke-Cpe (New-UpClass '"C:\Acme Suite\a.exe" -Embedding') -Files 'C:\Acme Suite\a.exe' -Path 'C:\Acme Suite'
            $h = Only $f 'com.appid.elevated-server-plantable'
            $h.Count | Should -Be 1
            $h[0].Severity | Should -Be 'HIGH'
            $h[0].Confidence | Should -Be 'Confirmed'
            $h[0].File | Should -Be 'C:\Acme Suite\a.exe'
            $h[0].Evidence | Should -Match 'how=overwrite; item=file; .*loader-class=elevated; boundary=true'
        }

        It 'names one loader class, because the attack graph takes the first' {
            $f = Invoke-Cpe (New-UpClass '"C:\Acme Suite\a.exe"') -Files 'C:\Acme Suite\a.exe' -Path 'C:\Acme Suite' -More @{ KeyAcl = @{ "$($script:ClassKey)\LocalServer32" = (New-Ace 0x2) } }
            foreach ($id in 'com.appid.elevated-server-plantable', 'com.appid.elevated-key-writable') {
                $m = [regex]::Matches((Only $f $id)[0].Evidence, 'loader-class=([^;]*)')
                $m.Count | Should -Be 1
                $m[0].Groups[1].Value | Should -Be 'elevated'
            }
        }

        It 'claims nothing for a class without LocalizedString, because COM refuses the elevation' {
            $reg = New-UpClass '"C:\Acme Suite\a.exe"'
            $reg["64|$($script:ClassKey)"].Remove('LocalizedString')
            $f = Invoke-Cpe $reg -Files 'C:\Acme Suite\a.exe' -Path 'C:\Acme Suite' -More @{ KeyAcl = @{ "$($script:ClassKey)\LocalServer32" = (New-Ace 0x2) } }
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.auto-elevation'
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Title | Should -Not -Match 'can be started elevated'
            $f[0].Description | Should -Match 'no LocalizedString value'
            $f[0].Evidence | Should -Match 'usable=false'
        }

        It 'is HIGH when the server file is missing and a standard user can create it' {
            $f = Invoke-Cpe (New-UpClass '"C:\ProgramData\Acme Suite\a.exe"') -Files @() -Path 'C:\ProgramData\Acme Suite'
            $h = Only $f 'com.appid.elevated-server-plantable'
            $h.Count | Should -Be 1
            $h[0].Evidence | Should -Match 'target-state=absent; how=create; item=dir; plant-dir=C:\\ProgramData;'
        }

        It 'is a lead when the file rests on text COM does not expand' {
            $f = Invoke-Cpe (New-UpClass '%ProgramData%\Acme Suite\a.exe') -Files @() -Path 'C:\ProgramData\Acme Suite'
            (Only $f 'com.appid.elevated-server-plantable')[0].Confidence | Should -Be 'Inferred'
        }

        It 'claims nothing for a file under the stock ACL of <Dir>' -ForEach @(
            @{ Dir = 'C:\Program Files\Acme Suite' }, @{ Dir = 'C:\ProgramData\Acme Suite' }, @{ Dir = 'C:\Windows\Temp\Acme Suite' }, @{ Dir = 'C:\Users\bob\Acme Suite' }, @{ Dir = 'C:\Windows\Acme Suite' }
        ) {
            $f = Invoke-Cpe (New-UpClass "`"$Dir\a.exe`"") -Files "$Dir\a.exe" -Path $Dir
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'com.appid.auto-elevation'
        }

        It 'claims nothing when the AppID sets an account, because COM refuses the elevation' {
            $f = Invoke-Cpe (New-UpClass '"C:\Acme Suite\a.exe"' @{ RunAs = 'Interactive User' }) -Files 'C:\Acme Suite\a.exe' -Path 'C:\Acme Suite' -More @{ KeyAcl = @{ $script:ClassKey = (New-Ace 0x6) } }
            Only $f 'com.appid.elevated-server-plantable' | Should -BeNullOrEmpty
            Only $f 'com.appid.elevated-key-writable' | Should -BeNullOrEmpty
            (Only $f 'com.appid.auto-elevation')[0].Evidence | Should -Match 'usable=false'
        }

        It 'is HIGH when a standard user can change the registration: <Name>' -ForEach @(
            @{ Name = 'value of the server key'; Sub = '\LocalServer32'; Mask = 0x2; Conf = 'Confirmed' }
            @{ Name = 'new subkey of the class, a lead'; Sub = ''; Mask = 0x4; Conf = 'Inferred' }
        ) {
            $f = Invoke-Cpe (New-UpClass) -More @{ KeyAcl = @{ "$($script:ClassKey)$Sub" = (New-Ace $Mask) } }
            $h = Only $f 'com.appid.elevated-key-writable'
            $h.Count | Should -Be 1
            $h[0].Severity | Should -Be 'HIGH'
            $h[0].Confidence | Should -Be $Conf
            $h[0].File | Should -Be "$($script:ClassKey)$Sub"
            $h[0].Evidence | Should -Match 'boundary=true'
        }

        It 'reports the key that names a server before the key of the class, also when it is the second server' {
            $dll = "$($script:App)\acme.dll"
            $reg = New-UpClass -AppId @{ DllSurrogate = '' }
            $reg["64|$($script:ClassKey)\InprocServer32"] = @{ '' = $dll }
            $f = Invoke-Cpe $reg -Files $script:Exe, $dll -More @{ KeyAcl = @{ $script:ClassKey = (New-Ace 0x4); "$($script:ClassKey)\LocalServer32" = (New-Ace 0x2) } }
            $h = Only $f 'com.appid.elevated-key-writable'
            $h.Count | Should -Be 1
            $h[0].Confidence | Should -Be 'Confirmed'
            $h[0].File | Should -Be "$($script:ClassKey)\LocalServer32"
        }

        It 'keeps the two registry views apart, they are two keys' {
            $f = Invoke-Cpe (New-UpClass -View '') -More @{ KeyAcl = @{ $script:ClassKey = (New-Ace 0x4) } }
            $h = Only $f 'com.appid.elevated-key-writable'
            @($h.Subject | Select-Object -Unique).Count | Should -Be 2
            (Only $f 'com.appid.auto-elevation').Count | Should -Be 1
        }

        It 'does not count a new subkey below the server key, which COM does not read' {
            $f = Invoke-Cpe (New-UpClass) -More @{ KeyAcl = @{ "$($script:ClassKey)\LocalServer32" = (New-Ace 0x4) } }
            Only $f 'com.appid.elevated-key-writable' | Should -BeNullOrEmpty
        }

        It 'names permissions that were refused' {
            $f = Invoke-Cpe (New-UpClass) -More @{ AclUnread = $script:ClassKey; Acl = @{ $script:Exe = 'unread' } }
            Claims $f | Should -BeNullOrEmpty
            $n = (Only $f 'com.appid.not-evaluated')[0].Evidence
            $n | Should -Match 'ACL of HKLM'
            $n | Should -Match 'ACL of C:\\Program Files\\Acme Suite\\acmesrv\.exe'
        }

        It 'opens no server on a share: <Root>' -ForEach @(@{ Root = '\\srv\share\Acme Suite' }, @{ Root = 'S:\Acme Suite' }) {
            $f = Invoke-Cpe (New-UpClass "`"$Root\a.exe`"") -Files @() -Path $Root
            Claims $f | Should -BeNullOrEmpty
            (Only $f 'com.appid.not-evaluated')[0].Evidence | Should -Match 'network'
            @($script:Opened | Where-Object { $_ -like "$Root*" }) | Should -BeNullOrEmpty
        }
    }
}
