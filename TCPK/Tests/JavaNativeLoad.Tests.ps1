#requires -Version 5.1
# Pester 5: Test-TcpkJavaNativeLoad (A46).
#
# The value of this check is entirely in its boundaries: it must stay silent on a non-Java
# app, must not guess at an unexpanded token or at a missing relative path, must tie severity
# to who runs the JVM, and must say out loud when it could not evaluate writability. The tests
# below target those boundaries rather than the happy path.
#
# The first Describe blocks run the check as it is on this host: off Windows the parsing is
# asserted through the Skipped finding, which carries the parse counts. The "as on Windows"
# blocks mock the host (ACLs, services, tasks, registry, PATH) and run everywhere. The last
# block uses real ACLs and needs Windows.
#
# The exact substrings asserted against the Skipped record ("existing java.library.path
# directories=N", "absent=N", "unresolved-token=N", "existing Class-Path entries=N",
# "unreadable archives=N") are the detector's $parseCounts string. Changing that wording in
# Test-TcpkJavaNativeLoad.ps1 requires changing these tests in the same commit.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    Import-Module "$PSScriptRoot\..\TCPK.psd1" -Force
    $script:isWin = ($env:OS -eq 'Windows_NT')
    # RawSecurityDescriptor is Windows-only in .NET. Where it is missing, Invoke-Jnl -Sddl stands
    # in for it with the ACEs ConvertFrom-TestSddl reads, so the grant and deny logic still runs.
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }

    try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
    # Fail loudly here rather than letting every manifest fixture die inside New-TestJar
    # with an unrelated "method not found" error.
    if (-not ('System.IO.Compression.ZipFile' -as [type])) {
        throw 'System.IO.Compression.ZipFile is unavailable; the JAR fixtures cannot be built.'
    }

    function New-TestDir {
        $d = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-jni-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        # The form the check reports: .NET Framework expands a short name such as ADMINI~1.
        return [System.IO.Path]::GetFullPath($d)
    }

    # Minimal but real JAR: a ZIP with a META-INF/MANIFEST.MF entry. The check reads the
    # manifest out of the archive without extracting, so a real ZIP is required.
    function New-TestJar([string]$JarPath, [string]$ManifestText) {
        $zip = [System.IO.Compression.ZipFile]::Open($JarPath, 'Create')
        try {
            $e = $zip.CreateEntry('META-INF/MANIFEST.MF')
            $sw = New-Object System.IO.StreamWriter($e.Open())
            try { $sw.Write($ManifestText) } finally { $sw.Dispose() }
        } finally { $zip.Dispose() }
    }

    function New-PlainJar([string]$JarPath) {
        New-TestJar -JarPath $JarPath -ManifestText "Manifest-Version: 1.0`r`nMain-Class: com.x.Main`r`n`r`n"
    }

    function New-FakeDll([string]$Path) {
        $b = New-Object byte[] 64
        $b[0] = 0x4D; $b[1] = 0x5A       # MZ
        [System.IO.File]::WriteAllBytes($Path, $b)
    }

    # Windows only: give BUILTIN\Users (S-1-5-32-545) Modify on a directory we created, so
    # the low-privilege-grant path can be exercised for real rather than mocked.
    function Grant-UsersModify([string]$DirPath) {
        $acl = Get-Acl -LiteralPath $DirPath
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $DirPath -AclObject $acl
    }

    # Windows only: replace the directory's ACL with an explicit, NON-inherited one, so the
    # machine's %TEMP% permissions cannot leak into the assertion. The current user keeps
    # FullControl (otherwise the finally-block cleanup could not remove the fixture) and
    # BUILTIN\Users gets exactly $UsersRights and nothing else.
    function Set-OnlyUsersRight([string]$DirPath, [string]$UsersRights) {
        $acl = Get-Acl -LiteralPath $DirPath
        $acl.SetAccessRuleProtection($true, $false)      # drop inheritance, copy nothing
        # RemoveAccessRuleSpecific, not RemoveAccessRule: it drops the exact rule object and
        # cannot throw on a partial-rights match while we are clearing the whole DACL.
        foreach ($r in @($acl.Access)) { $acl.RemoveAccessRuleSpecific($r) }
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, $UsersRights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $DirPath -AclObject $acl
    }

    function New-Dir([string]$Parent, [string]$Name) {
        $d = Join-Path $Parent $Name
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return $d
    }
    function Set-Text([string]$File, [string]$Text) { Set-Content -LiteralPath $File -Encoding ASCII -Value $Text }

    # An allow entry for BUILTIN\Users.
    function Ace([int]$Mask, [switch]$InheritOnly) { return @{ Mask = $Mask; Io = [bool]$InheritOnly } }

    # The ACEs of SDDL text of the form '...(A;OICIIO;GA;;;BU)...', each in the shape of a raw ACE
    # (AceType, AceFlags, AccessMask, SecurityIdentifier) and of an .Access rule at once.
    function ConvertFrom-TestSddl([string]$Sddl) {
        $sids = @{ WD = 'S-1-1-0'; AU = 'S-1-5-11'; BU = 'S-1-5-32-545'; BA = 'S-1-5-32-544' }
        $rights = @{ GA = 0x10000000; GW = 0x40000000 }
        foreach ($m in [regex]::Matches($Sddl, '\(([AD]);([A-Z]*);(\w+);;;([\w-]+)\)')) {
            $fl = 0
            foreach ($x in [regex]::Matches($m.Groups[2].Value, '..')) { $fl = $fl -bor @{ OI = 1; CI = 2; IO = 8 }[$x.Value] }
            $mask = $m.Groups[3].Value
            if ($rights.ContainsKey($mask)) { $mask = $rights[$mask] } else { $mask = [Convert]::ToInt32($mask, 16) }
            $sid = $m.Groups[4].Value
            if ($sids.ContainsKey($sid)) { $sid = $sids[$sid] }
            $kind = 'Allow'
            if ($m.Groups[1].Value -eq 'D') { $kind = 'Deny' }
            [pscustomobject]@{
                AceType = @{ Allow = 'AccessAllowed'; Deny = 'AccessDenied' }[$kind]; AceFlags = $fl; AccessMask = $mask
                SecurityIdentifier = [pscustomobject]@{ Value = $sid }
                AccessControlType = $kind; FileSystemRights = $mask; IdentityReference = [pscustomobject]@{ Value = $sid }
            }
        }
    }

    # One scheduled task with one Exec action, as the Task Scheduler COM objects present it.
    function New-TaskFix([string]$Name, [string]$User, [string]$Exe, [string]$Arguments = '', [string]$WorkDir = '', [int]$RunLevel = 0) {
        [pscustomobject]@{
            Path = $Name; Enabled = $true
            Definition = [pscustomobject]@{
                Principal = [pscustomobject]@{ UserId = $User; GroupId = ''; RunLevel = $RunLevel }
                Actions   = @([pscustomobject]@{ Type = 0; Path = $Exe; Arguments = $Arguments; WorkingDirectory = $WorkDir })
            }
        }
    }
    function New-ServiceFix([string]$Name, [string]$PathName, [string]$Account = 'LocalSystem') {
        [pscustomobject]@{ Name = $Name; PathName = $PathName; StartName = $Account; StartMode = 'Auto' }
    }

    # Runs the check as on Windows, with every host read answered from the arguments.
    #   -Acl        path -> array of Ace; any other path has no low-privilege grant
    #   -Sddl       path -> SDDL text, read by the module's own descriptor code
    #   -Reg        '<view>|<key>' -> @{ value name = data }; string[] data is REG_MULTI_SZ
    #   -PathPlant  machine PATH directories a standard user can write
    #   -Denied     paths whose ACL cannot be read
    #   -RegDenied  registry keys that exist and cannot be read
    #   -Broken     'services' and / or 'tasks': that enumeration fails
    function Invoke-Jnl {
        param([string]$Path, [hashtable]$Acl = @{}, [hashtable]$Sddl = @{}, [object[]]$Services = @(), [object[]]$Tasks = @(),
              [hashtable]$Reg = @{}, [object[]]$PathPlant = @(), [string[]]$Denied = @(), [string[]]$RegDenied = @(), [string[]]$Broken = @())
        $aces = @{}
        foreach ($k in $Sddl.Keys) { $aces[$Sddl[$k]] = @(ConvertFrom-TestSddl $Sddl[$k]) }
        InModuleScope TCPK -Parameters @{ p = $Path; acl = $Acl; sd = $Sddl; aces = $aces; real = $script:CanSddl; svc = $Services; tsk = $Tasks; reg = $Reg; pp = $PathPlant; den = $Denied; rden = $RegDenied; brk = $Broken } {
            param($p, $acl, $sd, $aces, $real, $svc, $tsk, $reg, $pp, $den, $rden, $brk)
            $script:TT_Acl = $acl; $script:TT_Sd = $sd; $script:TT_Svc = @($svc); $script:TT_Reg = $reg; $script:TT_PP = @($pp); $script:TT_Den = @($den)
            $script:TT_Aces = $aces; $script:TT_RegDen = @($rden); $script:TT_Broken = @($brk)
            $script:TT_AclReads = New-Object 'System.Collections.Generic.List[string]'
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
                function script:Get-Acl { param([string]$LiteralPath, [string]$Path) }
            }
            Mock Get-Acl {
                $lp = $LiteralPath.TrimEnd('\', '/')      # 'x\' and 'x' are one directory
                $script:TT_AclReads.Add($lp)
                if ($script:TT_Den -contains $lp) { throw 'denied' }
                $t = "path:$lp"
                $rules = @()
                if ($script:TT_Sd.ContainsKey($lp)) { $t = $script:TT_Sd[$lp]; $rules = $script:TT_Aces[$t] }
                [pscustomobject]@{ Sddl = $t; Access = $rules }
            }
            if ($sd.Count -and -not $real) {
                # Not a Mock: every other New-Object call in the module has to reach the cmdlet.
                function script:New-Object {
                    param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                    if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') {
                        return [pscustomobject]@{ DiscretionaryAcl = $script:TT_Aces["$($ArgumentList[0])"] }
                    }
                    Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
                }
            }
            if (-not $sd.Count) {
                Mock Get-TcpkSidDisplayName { 'BUILTIN\Users' }
                Mock Get-TcpkKeyAceList {
                    if (-not $Sddl) { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                    [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @(foreach ($a in @($script:TT_Acl[$Sddl.Substring(5)])) {
                        if ($a) { [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-32-545'; Mask = $a.Mask; InheritOnly = [bool]$a.Io } }
                    }) }
                }
            }
            Mock Test-TcpkIsWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $true }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $false; Drives = @{}; Error = 'mocked' } }
            Mock Get-TcpkCimSafe {
                if ($script:TT_Broken -contains 'services') { throw 'access denied' }
                foreach ($s in $script:TT_Svc) { if ($s) { $s } }
            }
            $folder = [pscustomobject]@{ T = @($tsk) }
            $folder | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) $this.T }
            $folder | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) @() }
            $script:TT_Client = [pscustomobject]@{ R = $folder }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name Connect -Value { }
            $script:TT_Client | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($f) $this.R }
            Mock Test-TcpkTaskListFiltered { $false }
            Mock New-TcpkTaskSchedulerClient {
                if ($script:TT_Broken -contains 'tasks') { throw 'class not registered' }
                $script:TT_Client
            }
            Mock Get-TcpkCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
            Mock Read-TcpkRegKeyRaw {
                if ($script:TT_RegDen -contains $Key) {
                    return [pscustomobject]@{ Ok = $false; Exists = $true; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = 'access-denied' }
                }
                $vals = @()
                $hit = $script:TT_Reg["$View|$Key"]
                if ($hit) {
                    $vals = @(foreach ($n in $hit.Keys) {
                        if ($ValueName -and $ValueName -notcontains $n) { continue }
                        $kind = 'String'
                        if ($hit[$n] -is [array]) { $kind = 'MultiString' }
                        [pscustomobject]@{ Name = $n; Kind = $kind; Value = $hit[$n] }
                    })
                }
                # Every Windows host has the machine environment key.
                $there = ([bool]$hit -or $Key -like '*\Session Manager\Environment')
                [pscustomobject]@{ Ok = $true; Exists = $there; Key = $Key; Display = $Key; View = $View; Values = $vals; SubKeyNames = @(); Error = '' }
            }
            Mock Get-TcpkMachinePathGaps { }
            Mock Get-TcpkMachinePathPlantDirs { foreach ($x in $script:TT_PP) { if ($x) { $x } } }
            Mock Get-TcpkPathFirstHolder { -1 }
            Mock Test-TcpkDllInSystemDirs { $false }
            $clear = {
                Clear-TcpkLoaderContextCache -IncludeHost
                Clear-TcpkLoaderEnvCache
                if (Get-Command Clear-TcpkJavaLaunchCache -ErrorAction SilentlyContinue) { Clear-TcpkJavaLaunchCache }
            }
            $os = $env:OS
            try {
                $env:OS = 'Windows_NT'
                & $clear
                @(Test-TcpkJavaNativeLoad -Path $p)
            } finally {
                $env:OS = $os
                & $clear
                if (Test-Path function:script:New-Object) { Remove-Item function:script:New-Object }
            }
        }
    }
    function Select-Rule($Findings, [string]$Rule) { @($Findings | Where-Object { $_.RuleId -eq $Rule }) }

    function Get-SkipReason($Findings) {
        $s = @($Findings | Where-Object { $_.RuleId -eq 'jni.load-path-unevaluated' })
        if (-not $s.Count) { return '' }
        return "$($s[0].Evidence)"
    }
}

Describe 'Test-TcpkJavaNativeLoad -- Java-signal gate' {

    It 'stays completely silent on a target with no Java signal at all' {
        $d = New-TestDir
        try {
            # A launcher that literally contains the option string, but nothing Java-shaped
            # anywhere: no .jar, no .class, no jvm.dll, no java.exe, no .vmoptions.
            # Reporting here would mean firing on ordinary native applications.
            $lib = Join-Path $d 'lib'
            New-Item -ItemType Directory -Path $lib -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'run.bat') -Encoding ASCII `
                -Value 'set OPTS=-Djava.library.path=lib'
            @(Test-TcpkJavaNativeLoad -Path $d).Count | Should -Be 0
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not treat a bare .ini or .cfg as Java evidence' {
        $d = New-TestDir
        try {
            Set-Content -LiteralPath (Join-Path $d 'app.ini') -Encoding ASCII -Value 'foo=bar'
            Set-Content -LiteralPath (Join-Path $d 'app.cfg') -Encoding ASCII -Value 'baz=qux'
            @(Test-TcpkJavaNativeLoad -Path $d).Count | Should -Be 0
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'engages once a .jar is present' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            $lib = Join-Path $d 'native'
            New-Item -ItemType Directory -Path $lib -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'run.bat') -Encoding ASCII `
                -Value 'java -Djava.library.path=native -jar app.jar'
            # Off Windows the parse counts are asserted through the Skipped record. On
            # Windows the outcome depends on the real temp-directory ACL, which the test
            # must not assume, so only the absence of an exception is asserted here; the
            # positive case is covered by the Windows-only suite below.
            if (-not $script:isWin) {
                $f = @(Test-TcpkJavaNativeLoad -Path $d)
                (Get-SkipReason $f) | Should -Match 'existing java\.library\.path directories=1'
            } else {
                { Test-TcpkJavaNativeLoad -Path $d } | Should -Not -Throw
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- false-positive guards' {

    It 'never reports a configured-but-absent library path' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=does-not-exist;also-missing'
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            @($f | Where-Object { $_.RuleId -eq 'jni.library-path-writable' }) | Should -BeNullOrEmpty
            if (-not $script:isWin) {
                (Get-SkipReason $f) | Should -Match 'existing java\.library\.path directories=0'
                (Get-SkipReason $f) | Should -Match 'absent=2'
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not guess at an unexpanded jpackage token' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            Set-Content -LiteralPath (Join-Path $d 'app.cfg') -Encoding ASCII -Value @'
[JavaOptions]
java-options=-Djava.library.path=$APPDIR/lib
'@
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            @($f | Where-Object { $_.RuleId -eq 'jni.library-path-writable' }) | Should -BeNullOrEmpty
            # An entry it refuses to resolve must be declared, not dropped -- on every
            # platform. Silence here would read as "the load path is clean".
            (Get-SkipReason $f) | Should -Match 'unresolved-token=1'
            (Get-SkipReason $f) | Should -Match 'APPDIR'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not report a Class-Path entry that does not exist on disk' {
        $d = New-TestDir
        try {
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: missing.jar missinglib/`r`n`r`n"
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            @($f | Where-Object { $_.RuleId -eq 'jni.manifest-classpath-writable' }) | Should -BeNullOrEmpty
            if (-not $script:isWin) {
                (Get-SkipReason $f) | Should -Match 'existing Class-Path entries=0'
                (Get-SkipReason $f) | Should -Match 'absent=2'
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not report a remote http Class-Path entry as a local path' {
        $d = New-TestDir
        try {
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: http://example.invalid/x.jar`r`n`r`n"
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            @($f | Where-Object { $_.RuleId -eq 'jni.manifest-classpath-writable' }) | Should -BeNullOrEmpty
            if (-not $script:isWin) {
                (Get-SkipReason $f) | Should -Match 'existing Class-Path entries=0'
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not report native-libs when the DLLs are not beside the JARs' {
        $d = New-TestDir
        try {
            $jarDir = Join-Path $d 'lib';    New-Item -ItemType Directory -Path $jarDir -Force | Out-Null
            $binDir = Join-Path $d 'bin';    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
            New-PlainJar (Join-Path $jarDir 'app.jar')
            New-FakeDll (Join-Path $binDir 'helper.dll')
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            @($f | Where-Object { $_.RuleId -eq 'jni.native-libs' }) | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- manifest parsing' {

    It 'unfolds a MANIFEST.MF continuation line before resolving Class-Path' {
        $d = New-TestDir
        try {
            # 'nativel' + continuation ' ibs/' must rejoin to 'nativelibs/'. Without
            # unfolding, every Class-Path longer than 72 bytes parses as garbage, which is
            # the common case in real JARs.
            New-Item -ItemType Directory -Path (Join-Path $d 'nativelibs') -Force | Out-Null
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: nativel`r`n ibs/`r`nMain-Class: com.x.Main`r`n`r`n"
            if (-not $script:isWin) {
                $f = @(Test-TcpkJavaNativeLoad -Path $d)
                (Get-SkipReason $f) | Should -Match 'existing Class-Path entries=1'
                (Get-SkipReason $f) | Should -Match 'nativelibs'
            } else {
                { Test-TcpkJavaNativeLoad -Path $d } | Should -Not -Throw
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'URL-unescapes a Class-Path entry rather than treating %20 literally' {
        $d = New-TestDir
        try {
            New-Item -ItemType Directory -Path (Join-Path $d 'my libs') -Force | Out-Null
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: my%20libs/`r`n`r`n"
            if (-not $script:isWin) {
                $f = @(Test-TcpkJavaNativeLoad -Path $d)
                (Get-SkipReason $f) | Should -Match 'existing Class-Path entries=1'
            } else {
                { Test-TcpkJavaNativeLoad -Path $d } | Should -Not -Throw
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'survives a JAR that is not a valid ZIP without throwing' {
        $d = New-TestDir
        try {
            [System.IO.File]::WriteAllBytes((Join-Path $d 'broken.jar'), (New-Object byte[] 32))
            { Test-TcpkJavaNativeLoad -Path $d } | Should -Not -Throw
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'discloses an archive it could not open instead of treating it as clean' {
        $d = New-TestDir
        try {
            # An unopenable JAR means its Class-Path is UNKNOWN, not absent. Swallowing it
            # would let a corrupt or locked archive read as an empty class path -- on
            # Windows too, where the Skipped record used to fire only for ACL problems.
            [System.IO.File]::WriteAllBytes((Join-Path $d 'broken.jar'), (New-Object byte[] 32))
            $f = @(Test-TcpkJavaNativeLoad -Path $d)
            (Get-SkipReason $f) | Should -Match 'unreadable archives=1'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'counts one referencing archive per JAR even when a manifest repeats an entry' {
        $d = New-TestDir
        try {
            New-Item -ItemType Directory -Path (Join-Path $d 'shared') -Force | Out-Null
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: shared/ shared/`r`n`r`n"
            if (-not $script:isWin) {
                $f = @(Test-TcpkJavaNativeLoad -Path $d)
                (Get-SkipReason $f) | Should -Match 'existing Class-Path entries=1'
            } else {
                { Test-TcpkJavaNativeLoad -Path $d } | Should -Not -Throw
            }
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- native library context' {

    It 'reports loose DLLs beside JARs at INFO with exact counts' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            New-FakeDll (Join-Path $d 'jni1.dll')
            New-FakeDll (Join-Path $d 'jni2.dll')
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.native-libs' })
            $f | Should -Not -BeNullOrEmpty
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Evidence | Should -Match 'dlls=2'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'names the no-decompilation limit so silence is not read as clean' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            New-FakeDll (Join-Path $d 'jni1.dll')
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.native-libs' })
            $f[0].Description | Should -Match 'does not decompile'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- off-Windows degradation' -Skip:($script:isWin) {

    It 'emits a Skipped finding saying writability was not evaluated' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            New-Item -ItemType Directory -Path (Join-Path $d 'native') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            $s = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.load-path-unevaluated' })
            $s | Should -Not -BeNullOrEmpty
            $s[0].Confidence | Should -Be 'Skipped'
            $s[0].Evidence | Should -Match 'WRITABILITY WAS NOT EVALUATED'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'emits no HIGH finding off Windows, because nothing was proven' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            New-Item -ItemType Directory -Path (Join-Path $d 'native') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.Severity -eq 'HIGH' }) | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- which grants count (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
        $script:native = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') "@echo off`r`ncd /d ""%~dp0""`r`njava -Djava.library.path=native -jar app.jar %*"
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reports a library directory a standard user can add a file to' {
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:native = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM' -Because 'nothing privileged runs it'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -BeLike "entry 'native' resolves to $($script:native); grants: *"
        $f[0].Evidence | Should -Match 'loader-class=none-found'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'ignores an inherit-only ACE, which does not apply to the directory itself' {
        # (A;OICIIO;GA;;;BU): what Windows leaves behind for an inheritable generic grant.
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:native = @(Ace 0x10000000 -InheritOnly) }
        Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
    }

    It 'ignores the right to create only subdirectories in a library directory' {
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:native = @(Ace 0x4) }
        Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
    }

    It 'reads <Dacl> on the library directory as <Want> finding(s): <Why>' -ForEach @(
        @{ Dacl = '(A;OICIIO;GA;;;BU)';                Want = 0; Why = 'the ACE applies only to what is created inside' }
        @{ Dacl = '(A;;0x4;;;BU)';                     Want = 0; Why = 'a subdirectory is not searched' }
        @{ Dacl = '(A;;0x2;;;BU)';                     Want = 1; Why = 'a file can be added' }
        @{ Dacl = '(A;OICI;GW;;;AU)';                  Want = 1; Why = 'GENERIC_WRITE on the directory itself includes adding a file' }
        @{ Dacl = '(D;;0x2;;;WD)(A;;0x2;;;BU)';        Want = 0; Why = 'every standard user is in Everyone' }
        @{ Dacl = '(D;OICIIO;0x2;;;BU)(A;;0x2;;;BU)';  Want = 1; Why = 'an inherit-only deny does not protect the directory' }
        @{ Dacl = '(D;;0x2;;;BU)(A;;GA;;;BU)';         Want = 1; Why = 'the DACL can still be rewritten' }
        @{ Dacl = '(A;;0x2;;;BA)';                     Want = 0; Why = 'administrators are not standard users' }
    ) {
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Sddl @{ $script:native = "O:BAG:SYD:$Dacl" }) 'jni.library-path-writable'
        $f.Count | Should -Be $Want
    }

    It 'says so when the ACL cannot be read' {
        $f = Invoke-Jnl -Path $script:d -Denied @($script:native)
        Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
        (Get-SkipReason $f) | Should -Match '1 resolved path\(s\).*UNKNOWN'
    }
}

Describe 'Test-TcpkJavaNativeLoad -- launcher parsing (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'does not read a commented-out or echoed option in <Name>' -ForEach @(
        @{ Name = 'a.bat';       Text = "rem java -Djava.library.path=native`r`n:: -Djava.library.path=native`r`necho usage: java -Djava.library.path=native" }
        @{ Name = 'b.bat';       Text = 'findstr /c:"-Djava.library.path=native" app.vmoptions' }
        @{ Name = 'a.vmoptions'; Text = '#-Djava.library.path=native' }
        @{ Name = 'a.ini';       Text = '; -Djava.library.path=native' }
        @{ Name = 'a.ps1';       Text = "# java -Djava.library.path=native`n<#`n-Djava.library.path=native`n#>" }
        @{ Name = 'a.vbs';       Text = '''sh.Run "java -Djava.library.path=native"' }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d $Name) $Text
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable' | Should -BeNullOrEmpty
    }

    It 'follows %~dp0 and variables the batch file sets itself' {
        $bin = New-Dir $script:d 'bin'
        $n = New-Dir $script:d 'native'
        # The start script layout common build tools generate, the FOR line included.
        Set-Text (Join-Path $bin 'run.bat') (@(
            'set DIRNAME=%~dp0'
            'set APP_HOME=%DIRNAME%..'
            'for %%i in ("%APP_HOME%") do set APP_HOME=%%~fi'
            'set DEFAULT_JVM_OPTS="-Djava.library.path=%APP_HOME%/native" "-Xmx64m"'
            'java %DEFAULT_JVM_OPTS% -jar app.jar'
        ) -join "`r`n")
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'config line: 4'
    }

    It 'resolves a relative entry against the directory the batch file changes to' {
        $bin = New-Dir $script:d 'bin'
        $right = New-Dir $bin 'native'
        $wrong = New-Dir $script:d 'native'
        Set-Text (Join-Path $bin 'run.bat') "cd /d ""%~dp0""`r`njava -Djava.library.path=native -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $right = @(Ace 0x2); $wrong = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $right
    }

    It 'keeps a relative entry a lead when the working directory is not known' -ForEach @(
        @{ Text = 'java -Djava.library.path=native -jar app.jar' }
        @{ Text = "if exist x cd /d ""%~dp0""`r`njava -Djava.library.path=native -jar app.jar" }
        @{ Text = "cd /d ""%~dp0""`r`npopd`r`njava -Djava.library.path=native -jar app.jar" }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') $Text
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'assumed=relative path'
    }

    It 'keeps a path with spaces whole in <Name>' -ForEach @(
        @{ Name = 'run.bat';       Fmt = 'java "-Djava.library.path={0}" -jar app.jar' }
        @{ Name = 'run2.bat';      Fmt = 'java -Djava.library.path="{0}";"C:\other dir" -jar app.jar' }
        @{ Name = 'app.vmoptions'; Fmt = '-Djava.library.path={0}' }
        @{ Name = 'app.ini';       Fmt = 'vmargs=-Djava.library.path={0} -Xmx1g' }
        @{ Name = 'app.l4j.ini';   Fmt = '-Xmx1g "-Djava.library.path={0}"' }
        @{ Name = 'run.vbs';       Fmt = 'sh.Run "java ""-Djava.library.path={0}"" -jar app.jar", 0' }
        @{ Name = 'run.ps1';       Fmt = '& java "-Djava.library.path={0}" -jar app.jar' }
        @{ Name = 'run2.ps1';      Fmt = 'Start-Process java -ArgumentList "-Djava.library.path={0} -jar app.jar"' }
    ) {
        $n = New-Dir $script:d 'native libs'
        Set-Text (Join-Path $script:d $Name) ($Fmt -f $n)
        $all = Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2); $script:d = @(Ace 0x4) }
        $f = Select-Rule $all 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $n
        @(Select-Rule $all 'jni.library-path-creatable' | Where-Object { $_.Subject -notlike '*other dir' }) | Should -BeNullOrEmpty
    }

    It 'does not take a path cut at an unquoted space for a missing directory: <Text>' -ForEach @(
        @{ Text = 'java -Djava.library.path=%~dp0native -jar app.jar';          Conf = 'Inferred' }
        @{ Text = 'java -Djava.library.path=%~dp0native com.acme.Main';         Conf = 'Inferred' }
        @{ Text = "set OPT=-Djava.library.path=%~dp0native`r`njava ""%OPT%"" -jar app.jar"; Conf = 'Confirmed' }
    ) {
        $app = New-Dir (New-Dir $script:d 'Program Files (x86)') 'App'
        $n = New-Dir $app 'native'
        Set-Text (Join-Path $app 'run.bat') $Text
        # Like a drive root: anyone can create '<root>\Program' here.
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4); $n = @(Ace 0x2) }
        Select-Rule $f 'jni.library-path-creatable' | Should -BeNullOrEmpty
        $w = Select-Rule $f 'jni.library-path-writable'
        $w.Count | Should -Be 1
        $w[0].Subject | Should -Be $n
        $w[0].Confidence | Should -Be $Conf
    }

    It 'does not add what follows to the path: <After>' -ForEach @(
        @{ After = 'com.acme.Main -verbose' }
        @{ After = 'com.acme.Main -Dmode=x' }
        @{ After = '%JAVA_OPTS% -jar app.jar' }
        @{ After = '@args.txt -jar app.jar' }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') "java ""-Djava.library.path=%~dp0native"" $After"
        (Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable')[0].Confidence | Should -Be 'Confirmed'
    }

    It 'keeps the directory apart from the arguments behind it: <Text>' -ForEach @(
        @{ Conf = 'Confirmed'; Text = 'java -Djava.library.path="{0}" Launcher /config app.xml' }
        @{ Conf = 'Confirmed'; Text = 'java -Djava.library.path="{0}" Launcher C:/data/in.txt' }
        @{ Conf = 'Confirmed'; Text = 'java -Djava.library.path="{0}" Launcher data/in.txt' }
        @{ Conf = 'Confirmed'; Text = 'java -Djava.library.path="{0}" Launcher > logs/out.log' }
        @{ Conf = 'Confirmed'; Text = 'cd /d "%~dp0" & java -Djava.library.path=native Launcher data/in.txt' }
        @{ Conf = 'Confirmed'; Text = 'cd /d "%~dp0" & java -Djava.library.path=native com/acme/Main' }
        @{ Conf = 'Inferred';  Text = 'prunsrv //IS//Acme --JvmOptions=-Djava.library.path="{0}" ++JvmOptions=-Dlog=conf/log.xml --Startup=auto' }
        @{ Conf = 'Inferred';  Text = 'reg add "HKLM/SOFTWARE/Acme" /v Options /d "-Djava.library.path={0}" /f' }
        @{ Conf = 'Inferred';  Text = 'reg add "HKLM/SOFTWARE/Acme" /v Options /d "-Xmx1g -Djava.library.path={0}" /f' }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') $Text.Replace('{0}', $n)
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $n
        $f[0].Confidence | Should -Be $Conf
        $f[0].Evidence | Should -Not -Match '^entry ''[^'']* (?:Launcher|com/acme)'
    }

    It 'names the missing directory itself when arguments follow it' {
        Set-Text (Join-Path $script:d 'run.bat') 'cd /d "%~dp0" & java -Djava.library.path=native Launcher data/in.txt'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4) }) 'jni.library-path-creatable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be (Join-Path $script:d 'native')
    }

    It 'reads a value with a trailing remark in a file with one option per line' {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'app.ini') '-Djava.library.path=native # JNI'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
    }

    It 'finds the option behind other text in <Name>: <Text>' -ForEach @(
        @{ Name = 'run.bat'; Text = 'jruby "-J-Djava.library.path={0}" app.rb' }
        @{ Name = 'run.bat'; Text = 'java %JAVA_OPTS%"-Djava.library.path={0}" -jar app.jar' }
        @{ Name = 'app.ini'; Text = '-J-Djava.library.path={0}' }
        @{ Name = 'app.ini'; Text = 'jvm:-Djava.library.path={0}' }
        @{ Name = 'app.ini'; Text = 'jvm=-Xmx1g,-Djava.library.path={0},-Xss1m' }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d $Name) $Text.Replace('{0}', $n)
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $n
    }

    It 'resolves a relative entry against the directory start /D gives' {
        $right = New-Dir (New-Dir $script:d 'work') 'native'
        $wrong = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') "cd /d ""%~dp0""`r`nstart ""Acme"" /min /D ""%~dp0work"" java -Djava.library.path=native -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $right = @(Ace 0x2); $wrong = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $right
        $f[0].Confidence | Should -Be 'Confirmed'
    }

    It 'does not call the directory known after a cd that runs only sometimes' {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') "cd /d ""%~dp0""`r`nif exist work (`r`n  cd work`r`n)`r`njava -Djava.library.path=native -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) } -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' (Join-Path $script:d 'run.bat'))) 'jni.library-path-writable'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'assumed=relative path'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'reports a value computed in VBScript as unresolved, not as a path' {
        Set-Text (Join-Path $script:d 'run.vbs') 'sh.Run "java -Djava.library.path=" & base & "\native -jar app.jar"'
        $f = Invoke-Jnl -Path $script:d
        (Get-SkipReason $f) | Should -Match 'unresolved-token=1'
        (Get-SkipReason $f) | Should -Match 'absent=0, unresolved-token'
    }

    It 'resolves $APPDIR in a jpackage layout and ties it to the launcher' {
        $app = New-Dir $script:d 'app'
        $n = New-Dir $app 'lib'
        New-FakeDll (Join-Path $script:d 'Acme.exe')
        Set-Text (Join-Path $app 'Acme.cfg') "[JavaOptions]`r`njava-options=-Djava.library.path=`$APPDIR/lib"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) } -Services @(New-ServiceFix 'AcmeSvc' ('"' + (Join-Path $script:d 'Acme.exe') + '"'))) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem; loader-class=system; '
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'names the directory without the trailing separator the launcher wrote' -ForEach @(
        @{ Entry = '%~dp0native/' }, @{ Entry = '%~dp0native\' }, @{ Entry = '%~dp0bin/../native/' }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d 'run.bat') "java ""-Djava.library.path=$Entry;"" -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $n
        $f[0].Evidence | Should -BeLike "*; plant-dir=$n; *"
    }

    It 'keeps the separator of a root, where it is part of the path' {
        $r = InModuleScope TCPK { @('C:/', '/', 'C:/a/b/') | ForEach-Object { Get-TcpkJavaFullPath $_ } }
        $r[0].Replace('\', '/') | Should -Be 'C:/'
        $r[1] | Should -Match '[\\/]$'
        $r[2].Replace('\', '/') | Should -Be 'C:/a/b'
    }

    It 'does not read a variable that holds a list, such as %PATH%, as one path' {
        Set-Text (Join-Path $script:d 'run.bat') 'java -Djava.library.path=%PATH% -jar app.jar'
        # As one path this is missing, and its nearest existing parent is the audited directory.
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4) } `
            -Reg @{ '64|HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' = @{ Path = "$($script:d)/a;$($script:d)/b" } }
        Select-Rule $f 'jni.library-path-creatable' | Should -BeNullOrEmpty
        (Get-SkipReason $f) | Should -Match 'unresolved-token=1'
        (Get-SkipReason $f) | Should -Match 'run\.bat: %PATH%'
    }

    It 'reads a batch file saved in the OEM code page' {
        $enc = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
        $leaf = 'M' + [char]0xFC + 'ller'
        if ($enc.GetString($enc.GetBytes($leaf)) -cne $leaf -or $enc.CodePage -eq 65001) { Set-ItResult -Skipped -Because 'this code page has no such letter'; return }
        $n = New-Dir $script:d $leaf
        [System.IO.File]::WriteAllBytes((Join-Path $script:d 'run.bat'), $enc.GetBytes("java ""-Djava.library.path=%~dp0$leaf"" -jar app.jar"))
        $f = Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2); $script:d = @(Ace 0x4) }
        (Select-Rule $f 'jni.library-path-writable')[0].Subject | Should -Be $n
        Select-Rule $f 'jni.library-path-creatable' | Should -BeNullOrEmpty
        # Text no code page explains is never made into a path.
        InModuleScope TCPK -Parameters @{ b = $script:d } { param($b) Join-TcpkJavaBase -Base $b -Path ('M' + [char]0xFFFD + 'ller') } | Should -BeNullOrEmpty
    }

    It 'never reads an ACL across the network' {
        Set-Text (Join-Path $script:d 'app.vmoptions') '-Djava.library.path=\\fileserver\share\native'
        $f = Invoke-Jnl -Path $script:d
        (Get-SkipReason $f) | Should -Match '1 entr\(ies\) point at a network path'
        $reads = @(InModuleScope TCPK { $script:TT_AclReads.ToArray() })
        @($reads | Where-Object { $_ -like '*fileserver*' }).Count | Should -Be 0
    }

    It 'does not copy the rest of the launcher line into the Evidence' {
        $n = New-Dir $script:d 'native'
        $secret = 'pw' + [guid]::NewGuid().ToString('N')
        Set-Text (Join-Path $script:d 'run.bat') "java -Ddb.password=$secret ""-Djava.library.path=$n"" -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        ($f | ConvertTo-Json -Depth 4) | Should -Not -Match $secret
    }
}

Describe 'Test-TcpkJavaNativeLoad -- following a launcher script (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
        $script:pd = New-Dir $script:d 'profiler'
        $script:agent = Join-Path $script:pd 'prof.dll'      # missing, and a standard user can create it
        $script:w = @{ $script:pd = @(Ace 0x2) }
        # Runs the script as SYSTEM and returns the agent findings.
        function Invoke-Script([string]$Name, [string]$Text) {
            $file = Join-Path $script:d $Name
            Set-Text $file $Text.Replace('{0}', $script:agent)
            $t = switch ([System.IO.Path]::GetExtension($Name)) {
                '.ps1'  { New-TaskFix '\Acme' 'S-1-5-18' 'powershell.exe' "-File ""$file""" }
                '.vbs'  { New-TaskFix '\Acme' 'S-1-5-18' 'wscript.exe' """$file""" }
                default { New-TaskFix '\Acme' 'S-1-5-18' 'cmd.exe' "/c ""$file""" }
            }
            Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @($t)) 'jni.agent-plantable'
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'keeps an option a lead that the JVM does not always get: <Why>' -ForEach @(
        @{ Why = 'set under a condition';      Name = 'run.bat'; Text = "if defined ACME_PROFILE set JAVA_OPTS=""-agentpath:{0}""`r`njava %JAVA_OPTS% -jar app.jar" }
        @{ Why = 'set in a block';             Name = 'run.bat'; Text = "set O=`r`nif ""%1""==""p"" (`r`n  echo on`r`n  set O=""-agentpath:{0}""`r`n)`r`njava %O% -jar app.jar" }
        @{ Why = 'variable not used';          Name = 'run.bat'; Text = "set PROFILE_OPTS=""-agentpath:{0}""`r`njava -jar app.jar" }
        @{ Why = 'branch skipped by goto';     Name = 'run.bat'; Text = "if not ""%1""==""profile"" goto run`r`njava ""-agentpath:{0}"" -jar app.jar`r`ngoto :eof`r`n:run`r`njava -jar app.jar" }
        @{ Why = 'one way jumps over the set'; Name = 'run.bat'; Text = "set O=`r`nif not ""%1""==""-p"" goto run`r`nset O=""-agentpath:{0}""`r`n:run`r`njava %O% -jar app.jar" }
        @{ Why = 'switch a called script can set'; Name = 'run.bat'; Text = "set P=0`r`ncall ""%~dp0setenv.bat""`r`nif ""%P%""==""1"" set O=""-agentpath:{0}""`r`njava %O% -jar app.jar" }
        @{ Why = 'subroutine never called';    Name = 'run.bat'; Text = "java -jar app.jar`r`nexit /b 0`r`n:profile`r`njava ""-agentpath:{0}"" -jar app.jar" }
        @{ Why = 'argument of the application'; Name = 'run.bat'; Text = 'java -Xmx1g -jar app.jar "-agentpath:{0}"' }
        @{ Why = 'only stored';                Name = 'run.bat'; Text = 'setx JAVA_TOOL_OPTIONS "-agentpath:{0}" /M' }
        @{ Why = 'set under a condition';      Name = 'run.ps1'; Text = "param([switch]`$Prof)`r`n`$o = @()`r`nif (`$Prof) { `$o += '-agentpath:{0}' }`r`n& java @o -jar app.jar" }
        @{ Why = 'variable not used';          Name = 'run.ps1'; Text = "`$prof = '-agentpath:{0}'`r`n& java -jar app.jar" }
        @{ Why = 'one value of an if';         Name = 'run.ps1'; Text = "`$o = if (`$env:PROF) { '-agentpath:{0}' } else { '-Xmx1g' }`r`n& java `$o -jar app.jar" }
        @{ Why = 'function never called';      Name = 'run.ps1'; Text = "function Start-Prof { & java '-agentpath:{0}' -jar app.jar }`r`n& java -jar app.jar" }
        @{ Why = 'set under a condition';      Name = 'run.vbs'; Text = "o = """"`r`nIf WScript.Arguments.Count > 0 Then o = """"""-agentpath:{0}""""""`r`nsh.Run ""java "" & o & "" -jar app.jar"", 0" }
        @{ Why = 'variable not used';          Name = 'run.vbs'; Text = "prof = """"""-agentpath:{0}""""""`r`nsh.Run ""java -jar app.jar"", 0" }
        @{ Why = 'sub never called';           Name = 'run.vbs'; Text = "Sub Prof`r`n  sh.Run ""java """"-agentpath:{0}"""" -jar app.jar"", 0`r`nEnd Sub`r`nsh.Run ""java -jar app.jar"", 0" }
        @{ Why = 'one branch of an If';        Name = 'run.vbs'; Text = "If x = 1 Then`r`n  sh.Run ""java """"-agentpath:{0}"""" -jar app.jar""`r`nElse`r`n  sh.Run ""java -jar app.jar""`r`nEnd If" }
    ) {
        $f = Invoke-Script $Name $Text
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $script:agent
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'assumed='
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Not -Match 'boundary='
        $f[0].Description | Should -Not -Match 'does not work on this host'
    }

    It 'is certain of an option every way to the JVM passes: <Why>' -ForEach @(
        @{ Why = 'plain';                  Name = 'run.bat'; Text = 'java "-agentpath:{0}" -jar app.jar' }
        @{ Why = 'between -jar and JAR';   Name = 'run.bat'; Text = 'java -jar "-agentpath:{0}" app.jar' }
        @{ Why = 'both branches';          Name = 'run.bat'; Text = "if ""%1""==""x"" (java ""-agentpath:{0}"" -jar a.jar) else (java ""-agentpath:{0}"" -jar b.jar)" }
        @{ Why = 'other ways end early';   Name = 'run.bat'; Text = "if not exist ""%~dp0app.jar"" (`r`n  echo not here ^(x^)`r`n  exit /b 1`r`n)`r`njava -version >nul 2>&1 || goto fail`r`njava ""-agentpath:{0}"" -jar app.jar`r`nexit /b 0`r`n:fail`r`necho no java`r`nexit /b 2" }
        @{ Why = 'a failed check ends it'; Name = 'run.bat'; Text = "java -cp app.jar Check`r`nif errorlevel 1 exit /b 1`r`njava ""-agentpath:{0}"" -jar app.jar" }
        @{ Why = 'subroutine';             Name = 'run.bat'; Text = "call :opts`r`njava %O% -jar app.jar`r`nexit /b 0`r`n:opts`r`nset O=""-agentpath:{0}""`r`ngoto :eof" }
        @{ Why = 'argument loop';          Name = 'run.bat'; Text = "set A=`r`n:next`r`nif ""%1""=="""" goto run`r`nset A=%A% %1`r`nshift`r`ngoto next`r`n:run`r`njava ""-agentpath:{0}"" -jar app.jar %A%" }
        @{ Why = 'condition on own value'; Name = 'run.bat'; Text = "set LIB={0}`r`nif defined LIB set O=""-agentpath:%LIB%""`r`njava %O% -jar app.jar" }
        @{ Why = 'continued line';         Name = 'run.bat'; Text = "java ^`r`n  ""-agentpath:{0}"" ^`r`n  -jar app.jar" }
        @{ Why = 'JVM reads the variable'; Name = 'run.bat'; Text = "set JAVA_TOOL_OPTIONS=""-agentpath:{0}""`r`n""%JAVA_HOME%\bin\java"" -jar app.jar" }
        @{ Why = 'argument array';         Name = 'run.ps1'; Text = "`$a = @('-Xmx1g')`r`n`$a += '-agentpath:{0}'`r`nif (`$env:X) { `$a += '-Dx=1' }`r`n& java @a -jar app.jar" }
        @{ Why = 'called function';        Name = 'run.ps1'; Text = "function Start-App { & java '-agentpath:{0}' -jar app.jar }`r`nStart-App" }
        @{ Why = 'two statements';         Name = 'run.vbs'; Text = "cmd = ""java """"-agentpath:{0}"""" "" & _`r`n  ""-jar app.jar""`r`nsh.Run cmd, 0, False" }
    ) {
        $f = Invoke-Script $Name $Text
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $script:agent
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Evidence | Should -Match 'boundary=true'
        $f[0].Evidence | Should -Not -Match 'assumed='
    }

    It 'reads the start script common build tools generate' {
        $app = New-Dir $script:d 'Acme App'
        $bin = New-Dir $app 'bin'
        $lib = New-Dir $app 'lib'
        $n = New-Dir $lib 'native'
        $x = Join-Path $lib 'x.jar'
        New-PlainJar $x
        New-TestJar (Join-Path $lib 'acme.jar') "Manifest-Version: 1.0`r`nClass-Path: x.jar`r`n`r`n"
        $bat = Join-Path $bin 'acme.bat'
        Set-Text $bat (@'
@if "%DEBUG%"=="" @echo off
if "%OS%"=="Windows_NT" setlocal
set DIRNAME=%~dp0
if "%DIRNAME%"=="" set DIRNAME=.
set APP_BASE_NAME=%~n0
set APP_HOME=%DIRNAME%..
for %%i in ("%APP_HOME%") do set APP_HOME=%%~fi
set DEFAULT_JVM_OPTS="-Djava.library.path=%APP_HOME%/lib/native"
if defined JAVA_HOME goto findJavaFromJavaHome
set JAVA_EXE=java.exe
%JAVA_EXE% -version >NUL 2>&1
if %ERRORLEVEL% equ 0 goto execute
echo ERROR: no 'java' command could be found in your PATH. 1>&2
goto fail
:findJavaFromJavaHome
set JAVA_HOME=%JAVA_HOME:"=%
set JAVA_EXE=%JAVA_HOME%/bin/java.exe
if exist "%JAVA_EXE%" goto execute
goto fail
:execute
set CLASSPATH=%APP_HOME%/lib/acme.jar
"%JAVA_EXE%" %DEFAULT_JVM_OPTS% %JAVA_OPTS% %ACME_OPTS%  -classpath "%CLASSPATH%" com.acme.Main %*
:end
if %ERRORLEVEL% equ 0 goto mainEnd
:fail
set EXIT_CODE=%ERRORLEVEL%
if %EXIT_CODE% equ 0 set EXIT_CODE=1
exit /b %EXIT_CODE%
:mainEnd
if "%OS%"=="Windows_NT" endlocal
'@)
        $f = Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2); $x = @(Ace 0x2) } -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $bat)
        foreach ($want in @(@('jni.library-path-writable', $n), @('jni.manifest-classpath-writable', $x))) {
            $r = Select-Rule $f $want[0]
            $r.Count | Should -Be 1
            $r[0].Subject | Should -Be $want[1]
            $r[0].Severity | Should -Be 'HIGH'
            $r[0].Confidence | Should -Be 'Confirmed'
            $r[0].Evidence | Should -Match 'boundary=true'
        }
    }

    It 'checks every value a variable can have' {
        $a = New-Dir $script:d 'native'
        $b = New-Dir $script:d 'native32'
        Set-Text (Join-Path $script:d 'run.bat') "set N=%~dp0native`r`nif ""%PROCESSOR_ARCHITECTURE%""==""x86"" set N=%~dp0native32`r`njava ""-Djava.library.path=%N%"" -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $a = @(Ace 0x2); $b = @(Ace 0x2) }) 'jni.library-path-writable'
        (@($f | ForEach-Object { $_.Subject } | Sort-Object) -join '|') | Should -Be "$a|$b"
        @($f | Where-Object { $_.Confidence -ne 'Inferred' }) | Should -BeNullOrEmpty
    }

    It 'evaluates <Ref> as cmd does' -ForEach @(
        @{ Ref = '%D:~0,-1%';  Want = 'C:\App' }
        @{ Ref = '%D:~-1%';    Want = '\' }
        @{ Ref = '%D:~3,3%';   Want = 'App' }
        @{ Ref = '%D:~3%';     Want = 'App\' }
        @{ Ref = '%D:\=/%';    Want = 'C:/App/' }
        @{ Ref = '%D:app=X%';  Want = 'C:\X\' }
        @{ Ref = '%U:"=%';     Want = '%U%' }
        @{ Ref = '%U:~0,-1%';  Want = '%U:~0,-1%' }
    ) {
        $o = @(InModuleScope TCPK -Parameters @{ r = $Ref } { param($r) ConvertFrom-TcpkJavaBatchText -Text "set D=C:\App\`r`njava ""-Djava.library.path=<$r>"" -jar app.jar" -ScriptPath 'C:\App\run.bat' })
        @($o | Where-Object { $_.Type -eq 'library-path' })[0].Value | Should -Be "<$Want>"
    }

    It 'says so when a script has more to follow than the bounds allow' {
        $n = New-Dir $script:d 'native'
        $lines = @(1..7 | ForEach-Object { "if ""%$_""==""x"" set V$_=-Dx$_=1" }) + @('java %V1% %V2% %V3% %V4% %V5% %V6% %V7% "-Djava.library.path=%~dp0native" -jar app.jar')
        Set-Text (Join-Path $script:d 'run.bat') ($lines -join "`r`n")
        $f = Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }
        (Select-Rule $f 'jni.library-path-writable')[0].Confidence | Should -Be 'Inferred' -Because 'not every reading was seen'
        (Get-SkipReason $f) | Should -Match 'BOUNDED SCAN: .*per-script'
    }

    It 'still finds the option when a script goes past what is followed: <Why>' -ForEach @(
        @{ Why = 'many statements';  Name = 'run.bat'; Head = ("set A=1`r`n" * 3100); Tail = '' }
        @{ Why = 'many on one line'; Name = 'run.bat'; Head = ('ver & ' * 3100); Tail = '' }
        @{ Why = 'deep nesting';     Name = 'run.bat'; Head = ('ver && ' * 300); Tail = '' }
        @{ Why = 'long else chain';  Name = 'run.vbs'; Head = ("If a Then`r`n" + ("ElseIf b Then`r`n  x = 1`r`n" * 150) + "Else`r`n  sh.Run """); Tail = "`"`r`nEnd If" }
    ) {
        $n = New-Dir $script:d 'native'
        Set-Text (Join-Path $script:d $Name) ($Head + 'java -Djava.library.path=native -jar app.jar' + $Tail)
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'no path from the start of the script to this line was found'
    }

    It 'is not certain of an option when blocks are nested deeper than they are read' {
        $n = New-Dir $script:d 'native'
        # 45 blocks. The JVM with the option starts in the outermost one, the other JVM after it.
        $text = ("if exist f (`r`n" * 45) + "ver`r`n" + (")`r`n" * 44) +
            "java ""-Djava.library.path=%~dp0native"" -jar app.jar`r`nexit /b 0`r`n)`r`njava -jar app.jar"
        Set-Text (Join-Path $script:d 'run.bat') $text
        $f = Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }
        $w = Select-Rule $f 'jni.library-path-writable'
        $w.Count | Should -Be 1
        $w[0].Confidence | Should -Be 'Inferred'
        (Get-SkipReason $f) | Should -Match 'BOUNDED SCAN: .*per-script'
    }

    It 'says so when a script is not followed to its end and no option was found in it' {
        Set-Text (Join-Path $script:d 'run.bat') (("set A=1`r`n" * 3100) + 'java -jar app.jar')
        (Get-SkipReason (Invoke-Jnl -Path $script:d)) | Should -Match 'BOUNDED SCAN: .*per-script'
    }

    It 'does not take <What> for a JVM that loads the JAR' -ForEach @(
        @{ What = 'a batch file that copies it'; Name = 'job.bat'; Text = '@copy /y "%~dp0main.jar" D:\Backup\' }
        @{ What = 'a script that hashes it';     Name = 'job.ps1'; Text = 'Get-FileHash "$PSScriptRoot/main.jar" # java -jar' }
        @{ What = 'a script that copies it';     Name = 'job.vbs'; Text = 'sh.Run "cmd /c copy ""{0}"" D:\Backup\ /y" '' java -jar' }
        @{ What = 'a task that packs it';        Name = '';        Text = '' }
    ) {
        $lib = New-Dir $script:d 'lib'
        $x = Join-Path $lib 'x.jar'
        $main = Join-Path $script:d 'main.jar'
        New-PlainJar $x
        New-TestJar $main "Manifest-Version: 1.0`r`nClass-Path: lib/x.jar`r`n`r`n"
        $t = New-TaskFix '\Pack' 'S-1-5-18' 'C:\Tools\7z.exe' "a D:\b.7z ""$main"""
        if ($Name) {
            $file = Join-Path $script:d $Name
            Set-Text $file $Text.Replace('{0}', $main)
            $t = New-TaskFix '\Job' 'S-1-5-18' 'C:\Windows\System32\cmd.exe' "/c ""$file"""
        }
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $x = @(Ace 0x2) } -Tasks @($t)) 'jni.manifest-classpath-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Match 'loader=none-found'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'claims no boundary for a JAR the JVM loads only on one path, or from an unknown directory' {
        $x = Join-Path $script:d 'x.jar'
        New-PlainJar $x
        New-TestJar (Join-Path $script:d 'main.jar') "Manifest-Version: 1.0`r`nClass-Path: x.jar`r`n`r`n"
        $bat = Join-Path $script:d 'run.bat'
        foreach ($case in @(@('java -jar "%~dp0main.jar"', 'HIGH'), @('if "%1"=="m" java -jar "%~dp0main.jar"', 'MEDIUM'), @('java -jar main.jar', 'MEDIUM'))) {
            Set-Text $bat "$($case[0])`r`njava -jar ""%~dp0app.jar"""
            $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $x = @(Ace 0x2) } -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $bat)) 'jni.manifest-classpath-writable'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be $case[1]
            $f[0].Evidence | Should -Match 'loader-class=system'
            ($f[0].Evidence -match 'boundary=true') | Should -Be ($case[1] -eq 'HIGH')
        }
    }
}

Describe 'Test-TcpkJavaNativeLoad -- who runs the JVM (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
        $script:native = New-Dir $script:d 'native'
        $script:bat = Join-Path $script:d 'run.bat'
        Set-Text $script:bat "cd /d ""%~dp0""`r`njava -Djava.library.path=native -jar app.jar"
        $script:w = @{ $script:native = @(Ace 0x2) }
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'is HIGH with boundary=true when a SYSTEM task runs the script' -ForEach @(
        @{ How = 'directly' }, @{ How = 'through cmd' }, @{ How = 'relative to Start in' }
    ) {
        $t = switch ($How) {
            'directly'    { New-TaskFix '\Acme' 'S-1-5-18' $script:bat }
            'through cmd' { New-TaskFix '\Acme' 'S-1-5-18' 'cmd.exe' "/c ""$($script:bat)""" }
            default       { New-TaskFix '\Acme' 'S-1-5-18' 'cmd.exe' '/c run.bat' $script:d }
        }
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @($t)) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -BeLike "*; plant-dir=$($script:native); boundary=true; *"
    }

    It 'is HIGH as elevated when the task runs at the highest run level' {
        $t = New-TaskFix '\Acme' 'S-1-5-21-1-2-3-1001' $script:bat '' '' 1
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @($t)) 'jni.library-path-writable'
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-class=elevated'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'still reads the other tasks of a folder when one cannot be read' {
        $bad = [pscustomobject]@{ Path = '\Bad'; Enabled = $true }
        $bad | Add-Member -MemberType ScriptProperty -Name Definition -Value { throw 'denied' }
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @($bad, (New-TaskFix '\Acme' 'S-1-5-18' $script:bat))) 'jni.library-path-writable'
        $f[0].Severity | Should -Be 'HIGH'
    }

    It 'stays MEDIUM when the task runs as the scanning user, or runs another script' {
        $other = Join-Path $script:d 'other.bat'
        Set-Text $other 'echo hi'
        $t = @((New-TaskFix '\Self' 'S-1-5-21-1-2-3-1001' $script:bat), (New-TaskFix '\Other' 'S-1-5-18' $other))
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks $t) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'claims no boundary for a privileged loader whose working directory is assumed' {
        Set-Text $script:bat 'java -Djava.library.path=native -jar app.jar'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $script:bat)) 'jni.library-path-writable'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'takes loader and proof from the same launcher when several name one directory' {
        Set-Text $script:bat 'echo hi'
        $abs = Join-Path $script:d 'user.bat'
        $rel = Join-Path $script:d 'svc.bat'
        Set-Text $abs "java ""-Djava.library.path=$($script:native)"" -jar app.jar"
        Set-Text $rel 'java -Djava.library.path=native -jar app.jar'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $rel)) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].File | Should -Be $abs
        $f[0].Evidence | Should -Match 'named-by=2'
        $f[0].Evidence | Should -Match 'loader-class=none-found'
    }

    It 'resolves a relative path in a script against the Start in directory of its task' {
        Set-Text $script:bat 'java -Djava.library.path=native -agentpath:native/a.dll -jar app.jar'
        $one = New-Dir $script:d 'one'
        $two = New-Dir $script:d 'two'
        $n1 = New-Dir $one 'native'
        $n2 = New-Dir $two 'native'
        $t = @((New-TaskFix '\Sys' 'S-1-5-18' 'cmd.exe' "/c ""$($script:bat)""" $one), (New-TaskFix '\Self' 'S-1-5-21-1-2-3-1001' $script:bat '' $two))
        $all = Invoke-Jnl -Path $script:d -Acl @{ $n1 = @(Ace 0x2); $n2 = @(Ace 0x2) } -Tasks $t
        $f = Select-Rule $all 'jni.library-path-writable'
        $f.Count | Should -Be 2
        $sys = @($f | Where-Object { $_.Subject -eq $n1 })[0]
        $sys.Severity | Should -Be 'HIGH'
        $sys.Confidence | Should -Be 'Confirmed'
        $sys.Evidence | Should -Match 'loader=task:\\Sys:LocalSystem; .*boundary=true'
        $self = @($f | Where-Object { $_.Subject -eq $n2 })[0]
        $self.Severity | Should -Be 'MEDIUM' -Because 'the SYSTEM task starts the script somewhere else'
        $self.Evidence | Should -Not -Match 'loader-class=system'
        $a = @(Select-Rule $all 'jni.agent-plantable' | Where-Object { $_.Subject -eq (Join-Path $n1 'a.dll') })
        $a.Count | Should -Be 1
        $a[0].Severity | Should -Be 'HIGH'
    }

    It 'ignores a disabled <Kind>' -ForEach @(@{ Kind = 'service' }, @{ Kind = 'task' }) {
        $cmd = """-Djava.library.path=$($script:native)"" -jar app.jar"
        Set-Text $script:bat 'echo hi'
        $s = New-ServiceFix 'AcmeSvc' """C:\Java\bin\java.exe"" $cmd"
        $t = New-TaskFix '\Acme' 'S-1-5-18' 'C:\Java\bin\java.exe' $cmd
        $h = @{ Services = @($s) }
        if ($Kind -eq 'task') { $h = @{ Tasks = @($t) } }
        (Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w @h) 'jni.library-path-writable').Count | Should -Be 1
        $s.StartMode = 'Disabled'
        $t.Enabled = $false
        Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w @h) 'jni.library-path-writable' | Should -BeNullOrEmpty
    }

    It 'says so when <What> cannot be listed' -ForEach @(@{ What = 'services' }, @{ What = 'tasks' }) {
        $cmd = """-Djava.library.path=$($script:native)"" -jar app.jar"
        Set-Text $script:bat 'echo hi'
        $h = @{ Services = @(New-ServiceFix 'AcmeSvc' """C:\Java\bin\java.exe"" $cmd") }
        if ($What -eq 'tasks') { $h = @{ Tasks = @(New-TaskFix '\Acme' 'S-1-5-18' 'C:\Java\bin\java.exe' $cmd) } }
        Get-SkipReason (Invoke-Jnl -Path $script:d -Acl $script:w @h) | Should -BeNullOrEmpty
        $f = Invoke-Jnl -Path $script:d -Acl $script:w @h -Broken @($What)
        Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
        (Get-SkipReason $f) | Should -Match "$($What.TrimEnd('s')) enumeration failed.*UNKNOWN rather than absent"
    }

    It 'says so when one task cannot be read' {
        $bad = [pscustomobject]@{ Path = '\Bad'; Enabled = $true }
        $bad | Add-Member -MemberType ScriptProperty -Name Definition -Value { throw 'denied' }
        (Get-SkipReason (Invoke-Jnl -Path $script:d -Tasks @($bad))) | Should -Match 'task enumeration partial'
    }

    It 'ties a service to the target through a class path wildcard' {
        Set-Text $script:bat 'echo hi'
        $lib = New-Dir $script:d 'lib'
        $x = Join-Path $lib 'x.jar'
        New-PlainJar $x
        New-TestJar (Join-Path $lib 'main.jar') "Manifest-Version: 1.0`r`nClass-Path: x.jar`r`n`r`n"
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:native = @(Ace 0x2); $x = @(Ace 0x2) } `
            -Services @(New-ServiceFix 'AcmeSvc' """C:\Java\bin\java.exe"" -cp ""$lib/*"" com.acme.Main") `
            -Reg @{ '64|HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc' = @{ Environment = [string[]]@("JAVA_TOOL_OPTIONS='-Djava.library.path=$($script:native)'") } }
        foreach ($r in 'jni.library-path-writable', 'jni.manifest-classpath-writable') {
            $one = Select-Rule $f $r
            $one.Count | Should -Be 1
            $one[0].Severity | Should -Be 'HIGH'
            $one[0].Evidence | Should -Match 'boundary=true'
        }
    }

    It 'does not tie a service by a directory whose name only starts like the target' {
        Set-Text $script:bat 'echo hi'
        $else = New-Item -ItemType Directory -Path "$($script:d)2" -Force
        try {
            $f = Invoke-Jnl -Path $script:d -Acl @{ $else.FullName = @(Ace 0x2) } -Services @(New-ServiceFix 'Other' """$($script:d)2/java.exe"" ""-Djava.library.path=$($script:d)2"" com.acme.Main")
            Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath "$($script:d)2" -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'keeps a privileged finding out of a file nothing is known to read' {
        Set-Text $script:bat 'echo hi'
        Set-Text (Join-Path $script:d 'notes.ini') "-Djava.library.path=$($script:native)"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'assumed=nothing that starts a JVM from this file was found'
    }

    It 'reads the options of a service command line' {
        Set-Text $script:bat 'echo hi'
        $cmd = """C:\Java\bin\java.exe"" ""-Djava.library.path=$($script:native)"" -jar ""$(Join-Path $script:d 'app.jar')"""
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Services @(New-ServiceFix 'AcmeSvc' $cmd 'NT AUTHORITY\LocalService')) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-class=service-account'
        $f[0].Evidence | Should -Match "source=service 'AcmeSvc' command line"
    }

    It 'ignores a service that has nothing to do with the target' {
        Set-Text $script:bat 'echo hi'
        $else = New-TestDir
        try {
            $f = Invoke-Jnl -Path $script:d -Acl @{ $else = @(Ace 0x2) } -Services @(New-ServiceFix 'Other' """C:\Java\bin\java.exe"" ""-Djava.library.path=$else"" -jar C:\Other\x.jar")
            Select-Rule $f 'jni.library-path-writable' | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $else -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'reads a service-wrapper configuration relative to the wrapper image' {
        Set-Text $script:bat 'echo hi'
        $bin = New-Dir $script:d 'bin'
        $conf = New-Dir $script:d 'conf'
        $exe = Join-Path $bin 'wrapper.exe'
        New-FakeDll $exe
        Set-Text (Join-Path $conf 'wrapper.conf') "# wrapper.java.library.path.9=../bin`r`nwrapper.java.library.path.1=../lib;../native`r`nwrapper.java.additional.1=-Xmx1g`r`nwrapper.java.additional.2=-agentpath:../native/agent.dll=port=1"
        Set-Text (Join-Path $conf 'other.conf') 'java.library.path=x'
        $svc = New-ServiceFix 'AcmeWrap' """$exe"" -s ../conf/wrapper.conf"
        $all = Invoke-Jnl -Path $script:d -Acl $script:w -Services @($svc)
        $f = Select-Rule $all 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $a = Select-Rule $all 'jni.agent-plantable'
        $a.Count | Should -Be 1
        $a[0].Severity | Should -Be 'HIGH'
        $a[0].Subject | Should -Be (Join-Path $script:native 'agent.dll')
        # With no service that names it, the wrapper directory is a guess.
        $g = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w) 'jni.library-path-writable'
        $g[0].Severity | Should -Be 'MEDIUM'
        $g[0].Confidence | Should -Be 'Inferred'
    }

    It 'resolves wrapper entries against wrapper.working.dir' {
        Set-Text $script:bat 'echo hi'
        $exe = Join-Path (New-Dir $script:d 'bin') 'wrapper.exe'
        $conf = Join-Path (New-Dir $script:d 'conf') 'wrapper.conf'
        New-FakeDll $exe
        Set-Text $conf "wrapper.working.dir=..`r`nwrapper.java.library.path.1=native"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Services @(New-ServiceFix 'AcmeWrap' """$exe"" -s ""$conf""")) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
    }

    It 'resolves procrun entries against WorkingPath' {
        Set-Text $script:bat 'echo hi'
        $exe = Join-Path $script:d 'acmesvc.exe'
        New-FakeDll $exe
        $n = New-Dir (New-Dir $script:d 'work') 'native'
        $key = '32|HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\AcmeSvc\Parameters'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) } -Services @(New-ServiceFix 'AcmeSvc' """$exe"" //RS//AcmeSvc") `
            -Reg @{ "$key\Java" = @{ Options = [string[]]@('-Djava.library.path=native') }; "$key\Start" = @{ WorkingPath = (Join-Path $script:d 'work') } }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $n
        $f[0].Severity | Should -Be 'HIGH'
    }

    It 'reads procrun options from the 32-bit registry view' {
        Set-Text $script:bat 'echo hi'
        $exe = Join-Path $script:d 'acmesvc.exe'
        New-FakeDll $exe
        $key = '32|HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\AcmeSvc\Parameters\Java'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl $script:w -Services @(New-ServiceFix 'AcmeSvc' """$exe"" //RS//AcmeSvc") `
            -Reg @{ $key = @{ Options = [string[]]@('-Xmx1g', "-Djava.library.path=$($script:native)") } }) 'jni.library-path-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'Procrun 2\.0'
    }
}

Describe 'Test-TcpkJavaNativeLoad -- missing library directory (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
        $script:bat = Join-Path $script:d 'run.bat'
        $script:gone = Join-Path (Join-Path $script:d 'data') 'native'
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reports one a standard user can create, as a lead' {
        Set-Text $script:bat "java ""-Djava.library.path=$($script:gone)"" -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4) }) 'jni.library-path-creatable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -BeLike "*creatable under $($script:d); *"
        $p = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4) } -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $script:bat)) 'jni.library-path-creatable'
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Confidence | Should -Be 'Inferred' -Because 'the library name that reaches it is not known'
        $p[0].Evidence | Should -Match 'boundary=true'
    }

    It 'needs the right to create a directory on the nearest existing ancestor' {
        Set-Text $script:bat "java ""-Djava.library.path=$($script:gone)"" -jar app.jar"
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x2) }) 'jni.library-path-creatable' | Should -BeNullOrEmpty
    }

    It 'does not claim a directory can be created where a file has that name' {
        $file = Join-Path $script:d 'jni.dll'
        New-FakeDll $file
        Set-Text $script:bat "java ""-Djava.library.path=$file"" -jar app.jar"
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:d = @((Ace 0x2), (Ace 0x4)) }
        @($f | Where-Object { $_.RuleId -like 'jni.library-path-*' }) | Should -BeNullOrEmpty
    }

    It 'does not claim a missing relative entry, whose place is a guess' {
        Set-Text $script:bat 'java -Djava.library.path=data/native -jar app.jar'
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x4) }) 'jni.library-path-creatable' | Should -BeNullOrEmpty
    }
}

Describe 'Test-TcpkJavaNativeLoad -- JVM agents (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        New-PlainJar (Join-Path $script:d 'app.jar')
        $script:bat = Join-Path $script:d 'run.bat'
        $script:dll = Join-Path $script:d 'probe.dll'
        New-FakeDll $script:dll
        $script:svcExe = Join-Path $script:d 'acmesvc.exe'
        New-FakeDll $script:svcExe
        $script:svc = New-ServiceFix 'AcmeSvc' """$($script:svcExe)"""
        $script:envKey = '64|HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc'
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reports an overwritable agent named by <Opt> and drops its options' -ForEach @(
        @{ Opt = '-agentpath:'; Leaf = 'probe.dll' }
        @{ Opt = '-javaagent:'; Leaf = 'app.jar' }
    ) {
        $a = Join-Path $script:d $Leaf
        Set-Text $script:bat "set JAVA_TOOL_OPTIONS=""${Opt}%~dp0$Leaf=key=topvalue,port=1""`r`njava -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $a = @(Ace 0x2) }) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Subject | Should -Be $a
        $f[0].Evidence | Should -Match 'item=file'
        $f[0].Evidence | Should -Not -Match 'topvalue'
    }

    It 'reads <Opt> from the arguments of a SYSTEM <Kind>' -ForEach @(
        @{ Kind = 'task';    Opt = '-agentpath:'; Leaf = 'probe.dll' }
        @{ Kind = 'task';    Opt = '-javaagent:'; Leaf = 'app.jar' }
        @{ Kind = 'service'; Opt = '-agentpath:'; Leaf = 'probe.dll' }
    ) {
        $a = Join-Path $script:d $Leaf
        $opts = """${Opt}$a=port=1"" -cp x.jar com.acme.Main"
        $h = @{ Tasks = @(New-TaskFix '\Acme' 'S-1-5-18' 'C:\Java\bin\java.exe' $opts) }
        if ($Kind -eq 'service') { $h = @{ Services = @(New-ServiceFix 'AcmeSvc' "C:\Java\bin\java.exe $opts") } }
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $a = @(Ace 0x2) } @h) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Subject | Should -Be $a
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'says nothing about an agent in a protected directory' {
        Set-Text $script:bat "java ""-agentpath:$($script:dll)"" -jar app.jar"
        Select-Rule (Invoke-Jnl -Path $script:d) 'jni.agent-plantable' | Should -BeNullOrEmpty
    }

    It 'does not treat the right to add files beside an existing agent as a way to replace it' {
        Set-Text $script:bat "java ""-agentpath:$($script:dll)"" -jar app.jar"
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x2) }) 'jni.agent-plantable' | Should -BeNullOrEmpty
    }

    It 'reports a missing agent a standard user can create' {
        $gone = Join-Path $script:d 'gone.dll'
        Set-Text $script:bat "java ""-agentpath:$gone"" -jar app.jar"
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x2) }) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'item=missing-file'
    }

    It 'does not claim a missing agent whose place is a guess' {
        Set-Text $script:bat 'java -agentpath:data/gone.dll -jar app.jar'
        $f = Invoke-Jnl -Path $script:d -Acl @{ $script:d = @((Ace 0x2), (Ace 0x4)) } -Tasks @(New-TaskFix '\Acme' 'S-1-5-18' $script:bat)
        Select-Rule $f 'jni.agent-plantable' | Should -BeNullOrEmpty
    }

    It 'uses only the last of two values for one service variable' {
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:dll = @(Ace 0x2) } -Services @($script:svc) `
            -Reg @{ $script:envKey = @{ Environment = [string[]]@("JAVA_TOOL_OPTIONS='-agentpath:$($script:dll)'", 'JAVA_TOOL_OPTIONS=-Xmx1g') } }) 'jni.agent-plantable'
        $f | Should -BeNullOrEmpty
    }

    It 'reads JAVA_TOOL_OPTIONS from the environment of a target service' {
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:dll = @(Ace 0x2) } -Services @($script:svc) `
            -Reg @{ $script:envKey = @{ Environment = [string[]]@('FOO=1', "JAVA_TOOL_OPTIONS='-agentpath:$($script:dll)=x' -Xmx1g") } }) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $script:svcExe
        $f[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem'
        $f[0].Evidence | Should -Match 'boundary=true'
    }

    It 'says so when the environment of a target service cannot be read' {
        $f = Invoke-Jnl -Path $script:d -Services @($script:svc) -RegDenied @('HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc')
        Select-Rule $f 'jni.agent-plantable' | Should -BeNullOrEmpty
        (Get-SkipReason $f) | Should -Match "registry read\(s\) for JVM options failed: Environment value of service 'AcmeSvc'"
    }

    It 'keeps <Var> a lead without a boundary claim' -ForEach @(@{ Var = '_JAVA_OPTIONS' }, @{ Var = 'JDK_JAVA_OPTIONS' }) {
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:dll = @(Ace 0x2) } -Services @($script:svc) `
            -Reg @{ $script:envKey = @{ Environment = [string[]]@("$Var='-agentpath:$($script:dll)'") } }) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Not -Match 'boundary='
    }

    It 'reports machine-wide options that are not tied to the target as host state only' {
        $else = New-TestDir
        try {
            $a = Join-Path $else 'apm.dll'
            New-FakeDll $a
            $f = Invoke-Jnl -Path $script:d -Acl @{ $a = @(Ace 0x2) } `
                -Reg @{ '64|HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' = @{ JAVA_TOOL_OPTIONS = "'-agentpath:$a'" } }
            Select-Rule $f 'jni.agent-plantable' | Should -BeNullOrEmpty
            $m = Select-Rule $f 'jni.machine-env-options'
            $m.Count | Should -Be 1
            $m[0].Severity | Should -Be 'INFO'
            $m[0].AttributionBasis | Should -Be 'unproven'
            $m[0].Title | Should -Match 'JAVA_TOOL_OPTIONS' -Because 'findings with one title and file are merged'
        } finally { Remove-Item -LiteralPath $else -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'follows -agentlib into the bundled JRE, and to PATH only for a privileged JVM' {
        $bin = New-Dir (New-Dir $script:d 'jre') 'bin'
        New-FakeDll (Join-Path (New-Dir $bin 'server') 'jvm.dll')
        $jdwp = Join-Path $bin 'jdwp.dll'
        New-FakeDll $jdwp
        $pp = @([pscustomobject]@{ Dir = 'C:\Tools'; Exists = $true; Anchor = 'C:\Tools'; By = 'BUILTIN\Users -> WriteData/AddFile'; Index = 0 })
        $task = New-TaskFix '\Acme' 'S-1-5-18' $script:bat

        Set-Text $script:bat 'java -agentlib:jdwp=transport=dt_socket,server=y -jar app.jar'
        Select-Rule (Invoke-Jnl -Path $script:d -PathPlant $pp -Tasks @($task)) 'jni.agent-plantable' | Should -BeNullOrEmpty
        (Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $jdwp = @(Ace 0x2) }) 'jni.agent-plantable')[0].Subject | Should -Be $jdwp

        Set-Text $script:bat 'java -agentlib:acmeprof -jar app.jar'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -PathPlant $pp -Tasks @($task)) 'jni.agent-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match 'path-plant=C:\\Tools; boundary=true'
        $n = Invoke-Jnl -Path $script:d -PathPlant $pp
        Select-Rule $n 'jni.agent-plantable' | Should -BeNullOrEmpty
        (Get-SkipReason $n) | Should -Match 'agentlib:acmeprof'

        # A debug switch is not how the task runs it.
        Set-Text $script:bat "if ""%DEBUG%""==""1"" set O=-agentlib:acmeprof`r`njava %O% -jar app.jar"
        $n = Invoke-Jnl -Path $script:d -PathPlant $pp -Tasks @($task)
        Select-Rule $n 'jni.agent-plantable' | Should -BeNullOrEmpty
        (Get-SkipReason $n) | Should -Match 'agentlib:acmeprof'
    }
}

Describe 'Test-TcpkJavaNativeLoad -- manifest Class-Path (as on Windows)' {

    BeforeEach {
        $script:d = New-TestDir
        $script:jar = Join-Path $script:d 'app.jar'
        function New-CpJar([string]$ClassPath) {
            New-TestJar -JarPath $script:jar -ManifestText "Manifest-Version: 1.0`r`nClass-Path: $ClassPath`r`n`r`n"
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'counts the right to create subdirectories in a class directory, where packages live' {
        $p = New-Dir $script:d 'classes'
        New-CpJar 'classes/'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $p = @(Ace 0x4) }) 'jni.manifest-classpath-writable'
        $f.Count | Should -Be 1
        # Not '(dir)': no DLL can be placed in the directory itself, which is what the graph reads.
        $f[0].Evidence | Should -BeLike "*resolves to $p (subdirs); *"
    }

    It 'names a writable class directory in the form the attack graph reads' {
        $p = New-Dir $script:d 'classes'
        New-CpJar 'classes/'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $p = @(Ace 0x2) }) 'jni.manifest-classpath-writable'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].Subject | Should -Be $p
        $f[0].Evidence | Should -BeLike "*resolves to $p (dir); *; plant-dir=$p"
        # Joined with a SYSTEM process whose image is in that directory.
        $g = InModuleScope TCPK -Parameters @{ j = $f[0]; img = (Join-Path $p 'svc.exe') } {
            param($j, $img)
            $sys = New-TcpkFinding -Module 'runtime' -RuleId 'process.running-as-system' -Severity 'MEDIUM' -Confidence 'Confirmed' -Title 'svc' -File $img -Subject $img
            @(@($sys, $j) | Get-TcpkAttackGraph)
        }
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.privileged-writable-image' }).Count | Should -Be 1
    }

    It 'ignores an inherit-only ACE on a class directory' {
        $p = New-Dir $script:d 'classes'
        New-CpJar 'classes/'
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $p = @(Ace 0x10000000 -InheritOnly) }) 'jni.manifest-classpath-writable' | Should -BeNullOrEmpty
    }

    It 'ignores a directory named without a separator at the end, which the JVM opens as a JAR' {
        $p = New-Dir $script:d 'classes'
        New-CpJar 'classes'
        Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $p = @(Ace 0x2) }) 'jni.manifest-classpath-writable' | Should -BeNullOrEmpty
    }

    It 'reads classes\ as a directory, as the JVM does on Windows' {
        $p = New-Dir $script:d 'classes'
        New-CpJar 'classes\'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $p = @(Ace 0x2) }) 'jni.manifest-classpath-writable'
        $f.Count | Should -Be 1
        $f[0].Subject | Should -Be $p
    }

    It 'finds a manifest behind any number of other entries' {
        $jar = Join-Path $script:d 'big.jar'
        $zip = [System.IO.Compression.ZipFile]::Open($jar, 'Create')
        try {
            foreach ($i in 1..5010) { [void]$zip.CreateEntry("c/$i.class") }
            $sw = New-Object System.IO.StreamWriter($zip.CreateEntry('META-INF/MANIFEST.MF').Open())
            try { $sw.Write("Manifest-Version: 1.0`r`nClass-Path: lib/`r`n`r`n") } finally { $sw.Dispose() }
        } finally { $zip.Dispose() }
        $n = New-Dir $script:d 'lib'
        (Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $n = @(Ace 0x2) }) 'jni.manifest-classpath-writable').Count | Should -Be 1
    }

    It 'keeps a missing JAR apart from the writable directory it would be in' {
        # Two JARs, one directory: the service needs lib/extra.jar, a tool has lib/ itself.
        $lib = New-Dir $script:d 'lib'
        New-CpJar 'lib/extra.jar'
        New-TestJar (Join-Path $script:d 'tool.jar') "Manifest-Version: 1.0`r`nClass-Path: lib/`r`n`r`n"
        $f = @(Invoke-Jnl -Path $script:d -Acl @{ $lib = @(Ace 0x2) } -Services @(New-ServiceFix 'AcmeSvc' """C:\Java\bin\java.exe"" -jar ""$($script:jar)"""))
        $g = @(InModuleScope TCPK -Parameters @{ f = $f } { param($f) Invoke-TcpkRedundancyCorrelation -Findings $f })
        (Select-Rule $g 'jni.manifest-classpath-writable').Count | Should -Be 1
        $m = Select-Rule $g 'jni.manifest-classpath-plantable'
        $m.Count | Should -Be 1
        $m[0].Severity | Should -Be 'HIGH'
    }

    It 'ignores a JAR named with a trailing slash, which the JVM searches as a directory' {
        $x = Join-Path $script:d 'x.jar'
        New-PlainJar $x
        New-CpJar 'x.jar/'
        $f = Invoke-Jnl -Path $script:d -Acl @{ $x = @(Ace 0x2); $script:d = @((Ace 0x2), (Ace 0x4)) }
        @($f | Where-Object { $_.RuleId -like 'jni.manifest-classpath-*' }) | Should -BeNullOrEmpty
    }

    It 'reads <Entry> as the class loader does' -ForEach @(
        @{ Entry = 'C:/libs/x.jar'; Full = '' }            # unknown URL scheme 'c': ignored
        @{ Entry = 'C:\libs\x.jar'; Full = '' }
        @{ Entry = 'http://example.invalid/x.jar'; Full = '' }
        @{ Entry = 'file://server/share/x.jar'; Full = '' }
        @{ Entry = 'file:/C:/libs/a%20b.jar'; Full = 'C:/libs/a b.jar' }
        @{ Entry = 'file:///C:/libs/x.jar'; Full = 'C:/libs/x.jar' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ e = $Entry; j = $script:d } { param($e, $j) Resolve-TcpkJarClassPathEntry -Entry $e -JarDir $j }
        if (-not $Full) { $r | Should -BeNullOrEmpty; return }
        $r.Full.Replace('\', '/') | Should -Be $Full
        $r.IsDir | Should -BeFalse
    }

    It 'groups missing entries a standard user can create into one lead per directory' {
        New-CpJar 'a.jar b.jar lib/c.jar'
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $script:d = @(Ace 0x2) }) 'jni.manifest-classpath-plantable'
        $f.Count | Should -Be 1 -Because 'creating lib needs the right to add a directory'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].Evidence | Should -Match '^missing=a\.jar, b\.jar; missing-count=2; '
        Select-Rule (Invoke-Jnl -Path $script:d) 'jni.manifest-classpath-plantable' | Should -BeNullOrEmpty
    }

    It 'follows Class-Path from the JAR a SYSTEM service runs to the writable one' {
        $mid = Join-Path $script:d 'mid.jar'
        $leaf = Join-Path $script:d 'leaf.jar'
        $stray = Join-Path $script:d 'stray.jar'
        $tool = Join-Path $script:d 'tool.jar'
        New-CpJar 'mid.jar'
        New-TestJar -JarPath $mid -ManifestText "Manifest-Version: 1.0`r`nClass-Path: leaf.jar`r`n`r`n"
        New-PlainJar $leaf
        New-TestJar -JarPath $tool -ManifestText "Manifest-Version: 1.0`r`nClass-Path: stray.jar`r`n`r`n"
        New-PlainJar $stray
        $f = Select-Rule (Invoke-Jnl -Path $script:d -Acl @{ $leaf = @(Ace 0x2); $stray = @(Ace 0x2) } `
            -Services @(New-ServiceFix 'AcmeSvc' """C:\Java\bin\java.exe"" -jar ""$($script:jar)""")) 'jni.manifest-classpath-writable'
        $f.Count | Should -Be 2
        $l = @($f | Where-Object { $_.Subject -eq $leaf })[0]
        $l.Severity | Should -Be 'HIGH'
        $l.Evidence | Should -Match 'loader-class=system'
        $l.Evidence | Should -Match 'boundary=true'
        $s = @($f | Where-Object { $_.Subject -eq $stray })[0]
        $s.Severity | Should -Be 'MEDIUM' -Because 'the service does not load tool.jar'
        $s.Evidence | Should -Not -Match 'boundary='
    }
}

Describe 'Test-TcpkJavaNativeLoad -- rule mappings' {
    It 'scores <_> as a local escalation and maps it to a technique' -ForEach @(
        'jni.library-path-creatable', 'jni.agent-plantable', 'jni.manifest-classpath-plantable'
    ) {
        $r = InModuleScope TCPK -Parameters @{ id = $_ } {
            param($id)
            $a = ''
            foreach ($m in $script:TcpkCvssRuleArchetype) { if ($id -match $m.Rx) { $a = $m.A; break } }
            [pscustomobject]@{ A = $a; T = @(Get-TcpkAttackTechnique -RuleId $id).Count; C = @(Get-TcpkCategoryList -RuleId $id).Count; O = "$(Get-TcpkOwaspDa -RuleId $id)" }
        }
        $r.A | Should -Be 'local-privesc'
        $r.T | Should -BeGreaterThan 0
        $r.C | Should -BeGreaterThan 0
        $r.O | Should -Not -BeNullOrEmpty
    }
}

Describe 'Test-TcpkJavaNativeLoad -- writable path detection' -Skip:(-not $script:isWin) {

    It 'flags a java.library.path directory that grants BUILTIN\Users write' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            $native = Join-Path $d 'native'
            New-Item -ItemType Directory -Path $native -Force | Out-Null
            Grant-UsersModify $native
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.library-path-writable' })
            $f | Should -Not -BeNullOrEmpty
            # No service, task or elevated launcher runs this fixture: cross-user, not a boundary.
            $f[0].Severity | Should -Be 'MEDIUM'
            $f[0].Evidence | Should -Match 'native'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not flag a sibling directory that was never on the library path' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            $native = Join-Path $d 'native'
            $other  = Join-Path $d 'unrelated'
            New-Item -ItemType Directory -Path $native -Force | Out-Null
            New-Item -ItemType Directory -Path $other -Force | Out-Null
            Grant-UsersModify $other
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.library-path-writable' })
            ($f | ForEach-Object { $_.Evidence }) -join ' ' | Should -Not -Match 'unrelated'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not flag a Delete-only grant, which cannot plant a library' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            $native = Join-Path $d 'native'
            New-Item -ItemType Directory -Path $native -Force | Out-Null
            # Delete is in the rights map, but deleting the directory still needs
            # AddFile/AddSubdirectory on the PARENT to put anything back, so on its own it
            # is not a plantable load-path entry and must not raise a HIGH.
            Set-OnlyUsersRight $native 'Delete'
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.library-path-writable' })
            $f | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'flags the same directory once it also grants a file-placing right' {
        $d = New-TestDir
        try {
            New-PlainJar (Join-Path $d 'app.jar')
            $native = Join-Path $d 'native'
            New-Item -ItemType Directory -Path $native -Force | Out-Null
            # Same fixture as the Delete-only case, one right different. This is the pair
            # that proves the Delete-only filter is not just suppressing everything.
            Set-OnlyUsersRight $native 'CreateFiles'
            Set-Content -LiteralPath (Join-Path $d 'app.vmoptions') -Encoding ASCII `
                -Value '-Djava.library.path=native'
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.library-path-writable' })
            $f | Should -Not -BeNullOrEmpty
            $f[0].Severity | Should -Be 'MEDIUM'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'flags a writable Class-Path directory referenced from a manifest' {
        $d = New-TestDir
        try {
            $libs = Join-Path $d 'plugins'
            New-Item -ItemType Directory -Path $libs -Force | Out-Null
            Grant-UsersModify $libs
            New-TestJar -JarPath (Join-Path $d 'app.jar') `
                -ManifestText "Manifest-Version: 1.0`r`nClass-Path: plugins/`r`n`r`n"
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.manifest-classpath-writable' })
            $f | Should -Not -BeNullOrEmpty
            $f[0].Severity | Should -Be 'MEDIUM'
            $f[0].Evidence | Should -Match 'plugins'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'emits one finding per resolved path, not one per referencing JAR' {
        $d = New-TestDir
        try {
            $libs = Join-Path $d 'shared'
            New-Item -ItemType Directory -Path $libs -Force | Out-Null
            Grant-UsersModify $libs
            1..3 | ForEach-Object {
                New-TestJar -JarPath (Join-Path $d "a$_.jar") `
                    -ManifestText "Manifest-Version: 1.0`r`nClass-Path: shared/`r`n`r`n"
            }
            $f = @(Test-TcpkJavaNativeLoad -Path $d | Where-Object { $_.RuleId -eq 'jni.manifest-classpath-writable' })
            @($f).Count | Should -Be 1
            $f[0].Evidence | Should -Match 'referenced by 3 archive'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
