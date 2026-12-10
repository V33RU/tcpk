#requires -Version 5.1
# electron.wdac-bypass: a signed Electron host whose application code a standard user can write.
#
# Inputs the old check got wrong, each covered below:
#   - writability by English account name and rights text (localized groups missed; Remote
#     Desktop Users, WriteAttributes, inherit-only and denied rights reported)
#   - only resources\ and resources\app were measured, so an overwritable app.asar or .node
#     module in a protected directory was missed
#   - any signed .exe beside resources\ counted as the host (an uninstaller, when the host itself
#     is unsigned; a larger program the app ships), and a resources folder of a non-Electron (CEF)
#     app counted as app code
#   - only an app at the top of -Path was looked at
#   - TCPK's own extraction of a package was measured as if it were the install directory
#   - Confirmed for a directory a file can be added to, and no loader context
# Host state is mocked so this runs on any host. Get-Acl also supplies the account names and rights
# text the old check read, so going back to them fails here with the old wrong answer.

BeforeDiscovery {
    $script:CanSddl = $true
    try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:BAG:SYD:(A;;FA;;;BU)') } catch { $script:CanSddl = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-elwc-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Work -Force | Out-Null

    $script:HostText = 'Chrome/87.0.4280.141 Electron/11.2.0 Safari' + [char]0 + 'ELECTRON_RUN_AS_NODE'
    function Put([string]$Root, [string]$Rel, [string]$Text = 'x') {
        $p = $Root
        foreach ($seg in $Rel.Split('/')) { $p = Join-Path $p $seg }
        New-Item -ItemType Directory -Path (Split-Path $p -Parent) -Force | Out-Null
        [IO.File]::WriteAllText($p, $Text, [Text.Encoding]::GetEncoding(28591))
    }
    # A host exe body with the framework's version and entry point texts; -Fuses appends a fuse wire ('1' in
    # position 5 is asar integrity).
    function HostBody([string]$Fuses = '') {
        $b = 'MZ' + ('A' * 4000) + [char]0 + $script:HostText + [char]0
        if ($Fuses) { $b += 'dL7pKGdnNz796PbbjQWNKmHX' + 'BZaB9tsX' + [char]1 + [char]$Fuses.Length + $Fuses + ('B' * 64) }
        return $b
    }
    function New-App([string]$Name, [string]$Fuses = '', [string]$Sub = '', [string]$HostName = 'Acme.exe') {
        $root = Join-Path $script:Work $Name
        $pre = ''; if ($Sub) { $pre = "$Sub/" }
        Put $root "${pre}$HostName" (HostBody $Fuses)
        Put $root "${pre}Uninstall Acme.exe" ('MZ' + ('U' * 9000))
        Put $root "${pre}aaa-helper.exe" 'MZ small'
        Put $root "${pre}resources/app.asar" 'asar'
        Put $root "${pre}resources/app.asar.unpacked/node_modules/kb/build/kb.node" 'MZ native'
        Put $root "${pre}resources/app.asar.unpacked/node_modules/kb/prebuilds/linux.node" ([char]0x7F + 'ELF')
        return $root
    }
    # Runs the check with grants by path. -Writable: paths relative to the app dir, '/' separated.
    # -Signed: file names with a valid signature. -Loader: contexts of Acme.exe.
    function Invoke-El {
        param([string]$Root, [string[]]$Writable = @(), [string[]]$Signed = @('Acme.exe', 'Uninstall Acme.exe', 'aaa-helper.exe'),
              [string]$LoaderClass = '', [switch]$NotWindows, [switch]$Unreadable, [string]$ExtractDir = '', [string]$HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated')
        InModuleScope TCPK -Parameters @{ r = $Root; w = $Writable; s = $Signed; lc = $LoaderClass; nw = [bool]$NotWindows; ur = [bool]$Unreadable; ex = $ExtractDir; ht = $HostToken } {
            param($r, $w, $s, $lc, $nw, $ur, $ex, $ht)
            $script:TT_Ht = $ht
            $script:TT_W = @($w | ForEach-Object { (Join-Path $r $_).Replace('\', '/').ToLowerInvariant() })
            $script:TT_S = @($s); $script:TT_Win = -not $nw; $script:TT_Ok = -not $ur; $script:TT_Ex = $ex; $script:TT_Lc = $lc
            if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
                function script:Get-AuthenticodeSignature { param([string]$LiteralPath) }
            }
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
            Mock Get-AuthenticodeSignature {
                $st = 'NotSigned'
                if ($script:TT_S -contains (Split-Path "$LiteralPath" -Leaf)) { $st = 'Valid' }
                [pscustomobject]@{ Status = $st; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Acme; boundary=true' } }
            }
            Mock Get-TcpkStandardUserWrites {
                $item = 'file'; $right = 'WriteData'
                if ($Need -ne 'Overwrite') { $item = 'dir'; $right = 'WriteData/AddFile' }
                $g = @()
                if ($script:TT_W -contains "$Path".Replace('\', '/').ToLowerInvariant()) { $g = @("VORDEFINIERT\Benutzer -> $right") }
                [pscustomobject]@{ Ok = $script:TT_Ok; Item = $item; Grants = $g; CanReplace = $false }
            }
            Mock Get-TcpkImporterLoaderContext {
                if ($script:TT_Lc -and (Split-Path "$ImporterPath" -Leaf) -eq 'Acme.exe') {
                    return [pscustomobject]@{ Contexts = @(1); Class = $script:TT_Lc; Privileged = $true; Token = 'service:AcmeSvc:LocalSystem'; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }
                }
                [pscustomobject]@{ Contexts = @(); Class = 'none-found'; Privileged = $false; Token = 'none-found'; HostToken = $script:TT_Ht }
            }
            if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
            Mock Get-Acl {
                if (-not $script:TT_Ok) { throw 'denied' }
                $who = 'BUILTIN\Administrators'
                if ($script:TT_W -contains "$LiteralPath".Replace('\', '/').ToLowerInvariant()) { $who = 'BUILTIN\Users' }
                [pscustomobject]@{ Sddl = ''; Access = @([pscustomobject]@{ AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = $who }; FileSystemRights = 'Modify, Synchronize' }) }
            }
            if ($ex) { Mock Get-TcpkWorkDir { $script:TT_Ex } -ParameterFilter { $Kind -eq 'extract' } }
            @(Test-TcpkElectron -Path $r | Where-Object { $_.RuleId -eq 'electron.wdac-bypass' })
        }
    }
    $script:App = New-App 'app'
    $script:Node = 'resources/app.asar.unpacked/node_modules/kb/build/kb.node'
}
AfterAll {
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Application code a standard user can overwrite' {
    It 'confirms an overwritable app.asar in a protected directory and names the real host' {
        $r = @(Invoke-El -Root $script:App -Writable 'resources/app.asar')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM' -Because 'no privileged process runs this host'
        $r[0].Confidence | Should -Be 'Confirmed'
        Split-Path $r[0].File -Leaf | Should -Be 'Acme.exe'
        $r[0].Evidence | Should -Match '^item=file; writable=.*app\.asar \(VORDEFINIERT\\Benutzer -> WriteData\); host-basis=framework-marker; asar-integrity=absent; loader=none-found; loader-class=none-found; '
        $r[0].Evidence | Should -Not -Match '; boundary=true' -Because 'no privileged loader was found, and the signer name cannot add a token'
    }

    It 'stays HIGH when services or tasks were not read, and says so' {
        $r = @(Invoke-El -Root $script:App -Writable 'resources/app.asar' -HostToken 'services:failed,tasks:evaluated')
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match '; loader-lookup=incomplete'
        $r[0].Evidence | Should -Not -Match '; boundary=true'
    }

    It 'adds boundary=true when the host itself runs privileged' {
        $r = @(Invoke-El -Root $script:App -Writable 'resources/app.asar' -LoaderClass 'system')
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem; loader-class=system; .*; boundary=true; signed='
        $r[0].Description | Should -Match 'The host runs as LocalSystem'
    }

    It 'confirms an overwritable package.json when the app is a loose directory' {
        $root = Join-Path $script:Work 'loose'
        Put $root 'Acme.exe' (HostBody)
        Put $root 'ffmpeg.dll'
        Put $root 'resources/app/package.json' '{}'
        $r = @(Invoke-El -Root $root -Writable 'resources/app/package.json')
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Confirmed'
    }

    It 'finds an app below the top of the audited path' {
        $root = New-App -Name 'nested' -Sub 'app-1.2.3'
        $r = @(Invoke-El -Root $root -Writable 'app-1.2.3/resources/app.asar')
        $r.Count | Should -Be 1
        $r[0].File | Should -Be (Join-Path (Join-Path $root 'app-1.2.3') 'Acme.exe')
    }
}

Describe 'Which exe is the host' {
    It 'looks past a larger program beside the host (<Case>)' -ForEach @(
        # Was: the larger exe taken as the host. Unsigned it hid the finding, signed it was
        # named as the host, and its missing fuse wire read as "no integrity validation".
        @{ Case = 'unsigned, fuse off'; Dir = 'side-b'; Fuses = '0100011'; Signed = 'Acme.exe'; Conf = 'Confirmed'; State = 'off' }
        @{ Case = 'signed, fuse on'; Dir = 'side-a'; Fuses = '0100111'; Signed = 'Acme.exe', 'acme-engine.exe'; Conf = 'Inferred'; State = 'on' }
        @{ Case = 'signed, with the version text as a user agent'; Dir = 'side-ua'; Fuses = '0100111'; Signed = 'Acme.exe', 'acme-engine.exe'; Conf = 'Inferred'; State = 'on'; Ua = 'Electron/28.0.0' }
        @{ Case = 'signed, host from before fuses'; Dir = 'side-old'; Fuses = ''; Signed = 'Acme.exe', 'acme-engine.exe'; Conf = 'Confirmed'; State = 'absent' }
        @{ Case = 'the same, with the version text as a user agent'; Dir = 'side-old-ua'; Fuses = ''; Signed = 'Acme.exe', 'acme-engine.exe'; Conf = 'Confirmed'; State = 'absent'; Ua = 'Electron/28.0.0' }
    ) {
        $root = New-App -Name $Dir -Fuses $Fuses
        Put $root 'acme-engine.exe' ('MZ' + ('E' * 20000) + [char]0 + "$Ua" + [char]0)
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar' -Signed $Signed)
        $r.Count | Should -Be 1
        Split-Path $r[0].File -Leaf | Should -Be 'Acme.exe'
        $r[0].Confidence | Should -Be $Conf
        $r[0].Evidence | Should -Match "; host-basis=framework-marker; asar-integrity=$State; "
    }

    It 'gives a lead, never Confirmed, when no exe can be identified as the host (<Case>)' -ForEach @(
        @{ Case = 'none carries a marker'; Dir = 'nomark'; HostHas = $false; OtherHas = '' }
        @{ Case = 'only another program has the version text, as a user agent'; Dir = 'uaonly'; HostHas = $false; OtherHas = 'Electron/28.0.0' }
        @{ Case = 'two carry both texts of an old host'; Dir = 'twomark'; HostHas = $true; OtherHas = 'Electron/28.0.0 ELECTRON_RUN_AS_NODE' }
    ) {
        $own = ''; if ($HostHas) { $own = $script:HostText }
        $root = Join-Path $script:Work $Dir
        Put $root 'Acme.exe' ('MZ' + ('A' * 4000) + [char]0 + $own)
        Put $root 'acme-engine.exe' ('MZ' + ('E' * 20000) + [char]0 + $OtherHas)
        Put $root 'resources/app.asar' 'asar'
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar' -Signed 'Acme.exe', 'acme-engine.exe' -LoaderClass 'system')
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Title | Should -Be 'Electron application code a standard user can write, beside signed acme-engine.exe'
        $r[0].Evidence | Should -Match '; host-basis=largest-exe; asar-integrity=not-evaluated; '
        $r[0].Evidence | Should -Not -Match '; boundary=true'
    }

    It 'reports each of two hosts that share one resources directory' {
        $root = New-App -Name 'twins' -Fuses '0100011'
        Put $root 'Acme Admin.exe' ((HostBody '0100011') + 'zz')
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar' -Signed 'Acme.exe', 'Acme Admin.exe')
        @($r | ForEach-Object { Split-Path $_.File -Leaf } | Sort-Object) | Should -Be @('Acme Admin.exe', 'Acme.exe')
    }
}

Describe 'Leads' {
    It 'keeps <Case> an Inferred lead without a boundary claim' -ForEach @(
        @{ Case = 'a directory a file can be added to'; W = 'resources'; Item = 'dir' }
        @{ Case = 'the unpacked modules directory'; W = 'resources/app.asar.unpacked'; Item = 'dir' }
        @{ Case = 'an overwritable native module'; W = 'resources/app.asar.unpacked/node_modules/kb/build/kb.node'; Item = 'file' }
        @{ Case = 'the directory of a native module'; W = 'resources/app.asar.unpacked/node_modules/kb/build'; Item = 'dir' }
    ) {
        $r = @(Invoke-El -Root $script:App -Writable $W -LoaderClass 'system')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match "^item=$Item; "
        $r[0].Evidence | Should -Not -Match '; boundary=true'
    }

    It 'ignores a native module built for another platform' {
        @(Invoke-El -Root $script:App -Writable 'resources/app.asar.unpacked/node_modules/kb/prebuilds/linux.node').Count | Should -Be 0
    }

    It 'does not confirm an overwritable app.asar when the integrity fuse is on' {
        $root = New-App -Name 'fused' -Fuses '0100111'
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar' -LoaderClass 'system')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match '; asar-integrity=on; '
        $r[0].Evidence | Should -Not -Match '; boundary=true'
    }

    It 'confirms it when <Case>' -ForEach @(
        @{ Case = 'the fuse wire says integrity is off'; Dir = 'unfused'; Fuses = '0100011'; State = 'off' }
        @{ Case = 'the fuse wire is from before the integrity fuse'; Dir = 'shortwire'; Fuses = '0100'; State = 'absent' }
    ) {
        $root = New-App -Name $Dir -Fuses $Fuses
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar')
        $r[0].Confidence | Should -Be 'Confirmed'
        $r[0].Evidence | Should -Match "; asar-integrity=$State; "
    }

    It 'does not confirm it when the wire of the host was not read (<Case>)' -ForEach @(
        @{ Case = 'a file name the fuse check leaves out'; Dir = 'unity'; HostName = 'Unity Acme.exe'; Other = '' }
        @{ Case = 'the wire read is that of another exe'; Dir = 'twohosts'; HostName = 'Acme.exe'; Other = 'tools/Big.exe' }
    ) {
        $root = New-App -Name $Dir -Fuses '0100111' -HostName $HostName
        if ($Other) { Put $root $Other ((HostBody '0100011') + ('C' * 20000)) }
        $r = @(Invoke-El -Root $root -Writable 'resources/app.asar' -Signed $HostName)
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence | Should -Match '; asar-integrity=unknown; '
        $r[0].Description | Should -Match "app\.asar'.*integrity fuse of this host could not be read"
    }
}

Describe 'What is not reported' {
    It 'nothing is writable by a low-privilege group (a per-user install: only its owner can write)' {
        @(Invoke-El -Root $script:App).Count | Should -Be 0
    }

    It 'the host is unsigned although a signed helper and uninstaller sit beside it' {
        @(Invoke-El -Root $script:App -Writable 'resources', 'resources/app.asar' -Signed 'Uninstall Acme.exe', 'aaa-helper.exe').Count | Should -Be 0
    }

    It 'the app is CEF: its resources folder holds no application code' {
        $root = Join-Path $script:Work 'cef'
        Put $root 'Viewer.exe' (HostBody)
        Put $root 'libcef.dll'
        Put $root 'resources/icons/a.png'
        @(Invoke-El -Root $root -Writable 'resources' -Signed 'Viewer.exe').Count | Should -Be 0
    }

    It 'the tree is the extraction TCPK made itself' {
        @(Invoke-El -Root $script:App -Writable 'resources', 'resources/app.asar' -ExtractDir $script:Work).Count | Should -Be 0
    }

    It 'the ACL cannot be read' {
        @(Invoke-El -Root $script:App -Writable 'resources/app.asar' -Unreadable).Count | Should -Be 0
    }

    It 'the scan host is not Windows' {
        @(Invoke-El -Root $script:App -Writable 'resources/app.asar' -NotWindows).Count | Should -Be 0
    }
}

Describe 'Which grants count' {
    BeforeAll {
        # electron.wdac-bypass findings for the app, through the real SID and mask code.
        #   -Aces   ACL of every object, as @{ Sid; Name; Mask; Rights; Deny; InheritOnly }: a
        #           stand-in for the parsed descriptor, which .NET only parses on Windows.
        #   -DirOnly   the files grant nothing
        #   -NullDacl  every object has a NULL DACL. .NET shows it as Everyone FullControl.
        #   -Sddl   a real descriptor for every object instead
        function Measure-ElFinding {
            param([object[]]$Aces = @(), [string]$Sddl = '', [switch]$DirOnly, [switch]$NullDacl)
            InModuleScope TCPK -Parameters @{ ac = $Aces; sd = $Sddl; r = $script:App; do = [bool]$DirOnly; nd = [bool]$NullDacl } {
                param($ac, $sd, $r, $do, $nd)
                if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function script:Get-Acl { param([string]$LiteralPath) } }
                if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
                    function script:Get-AuthenticodeSignature { param([string]$LiteralPath) }
                }
                $script:TT_DirOnly = $do
                $script:TT_None = [pscustomobject]@{ Sddl = 'D:none'; Access = @() }
                if ($sd) {
                    $ds = New-Object System.Security.AccessControl.DirectorySecurity
                    $ds.SetSecurityDescriptorSddlForm($sd)
                    $script:TT_Acl = [pscustomobject]@{ Sddl = $sd; Access = @($ds.GetAccessRules($true, $true, [System.Security.Principal.NTAccount])) }
                } else {
                    $script:TT_Dacl = @($ac | Where-Object { $_ } | ForEach-Object {
                        $fl = 0; if ($_.InheritOnly) { $fl = 8 }
                        $ty = 'AccessAllowed'; if ($_.Deny) { $ty = 'AccessDenied' }
                        [pscustomobject]@{ AceType = $ty; AceFlags = $fl; AccessMask = $_.Mask; SecurityIdentifier = [pscustomobject]@{ Value = $_.Sid } }
                    })
                    $admin = [pscustomobject]@{ AceType = 'AccessAllowed'; AceFlags = 0; AccessMask = 0x1f01ff; SecurityIdentifier = [pscustomobject]@{ Value = 'S-1-5-32-544' } }
                    $script:TT_Admin = @($admin)
                    # A function, not a Mock: a Mock would have to pass every other New-Object through.
                    function script:New-Object {
                        param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
                        if ($TypeName -eq 'System.Security.AccessControl.RawSecurityDescriptor') {
                            $dacl = $script:TT_Dacl
                            if ("$($ArgumentList[0])" -eq 'D:none') { $dacl = $script:TT_Admin }
                            if ("$($ArgumentList[0])" -like '*NO_ACCESS_CONTROL') { $dacl = $null }
                            return [pscustomobject]@{ DiscretionaryAcl = $dacl }
                        }
                        Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
                    }
                    $script:TT_Acl = [pscustomobject]@{ Sddl = 'D:stand-in'; Access = @($ac | Where-Object { $_ } | ForEach-Object {
                        $ty = 'Allow'; if ($_.Deny) { $ty = 'Deny' }
                        [pscustomobject]@{ AccessControlType = $ty; IdentityReference = [pscustomobject]@{ Value = $_.Name }; FileSystemRights = $_.Rights }
                    }) }
                    if ($nd) {
                        $script:TT_Acl = [pscustomobject]@{ Sddl = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Access = @([pscustomobject]@{
                            AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = 'Everyone' }; FileSystemRights = 'FullControl' }) }
                    }
                }
                Mock Test-TcpkDllResolveOnWindows { $true }
                Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = $null } }
                Mock Get-TcpkImporterLoaderContext { [pscustomobject]@{ Contexts = @(); Class = 'none-found'; Privileged = $false; Token = 'none-found'; HostToken = 'x' } }
                Mock Get-Acl { if ($script:TT_DirOnly -and [System.IO.File]::Exists("$LiteralPath")) { $script:TT_None } else { $script:TT_Acl } }
                try { @(Test-TcpkElectron -Path $r | Where-Object { $_.RuleId -eq 'electron.wdac-bypass' }) }
                finally { Remove-Item -LiteralPath 'function:New-Object' -ErrorAction SilentlyContinue }
            }
        }
    }

    It '<Case>: <Want> finding(s)' -ForEach @(
        @{ Case = 'Users may modify, under a localized name'; Want = 1; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'VORDEFINIERT\Benutzer'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
        @{ Case = 'Remote Desktop Users may modify'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-555'; Name = 'BUILTIN\Remote Desktop Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
        @{ Case = 'only ALL APPLICATION PACKAGES may modify'; Want = 0; Aces = @(
            @{ Sid = 'S-1-15-2-1'; Name = 'APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
        @{ Case = 'Users may write attributes only'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x100; Rights = 'WriteAttributes' }) }
        @{ Case = 'the grant is inherit-only'; Want = 0; Aces = @(
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize'; InheritOnly = $true }) }
        @{ Case = 'the rights are denied to Everyone'; Want = 0; Aces = @(
            @{ Sid = 'S-1-1-0'; Name = 'Everyone'; Mask = 0x1301bf; Rights = 'Modify, Synchronize'; Deny = $true }
            @{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = 0x1301bf; Rights = 'Modify, Synchronize' }) }
    ) {
        @(Measure-ElFinding -Aces $Aces).Count | Should -Be $Want
    }

    It 'confirms when the objects have a NULL DACL: everyone has full access' {
        $r = @(Measure-ElFinding -NullDacl)
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be 'Confirmed'
    }

    It 'a directory grant, the files protected: <Case> is <Conf>' -ForEach @(
        # Full control of the directory holds FILE_DELETE_CHILD: app.asar is deleted and created anew.
        @{ Case = 'Full control'; Mask = 0x1f01ff; Rights = 'FullControl'; Conf = 'Confirmed' }
        @{ Case = 'Modify'; Mask = 0x1301bf; Rights = 'Modify, Synchronize'; Conf = 'Inferred' }
    ) {
        $r = @(Measure-ElFinding -DirOnly -Aces @(@{ Sid = 'S-1-5-32-545'; Name = 'BUILTIN\Users'; Mask = $Mask; Rights = $Rights }))
        $r.Count | Should -Be 1
        $r[0].Confidence | Should -Be $Conf
        $r[0].Evidence | Should -Match '^item=dir; '
        if ($Conf -eq 'Confirmed') { $r[0].Description | Should -Match "can delete '.*app\.asar' through a grant on its directory" }
    }

    It 'real descriptor, <Case>: <Want> finding(s)' -Skip:(-not $script:CanSddl) -ForEach @(
        @{ Case = 'Users may modify'; Sddl = 'O:BAG:SYD:(A;;0x1301bf;;;BU)'; Want = 1 }
        @{ Case = 'a NULL DACL'; Sddl = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Want = 1 }
        @{ Case = 'only ALL APPLICATION PACKAGES may modify'; Sddl = 'O:BAG:SYD:(A;;0x1301bf;;;AC)'; Want = 0 }
        @{ Case = 'Remote Desktop Users may modify'; Sddl = 'O:BAG:SYD:(A;;0x1301bf;;;S-1-5-32-555)'; Want = 0 }
        @{ Case = 'Users may write attributes only'; Sddl = 'O:BAG:SYD:(A;;0x100;;;BU)'; Want = 0 }
        @{ Case = 'the grant is inherit-only'; Sddl = 'O:BAG:SYD:(A;OICIIO;0x1301bf;;;BU)'; Want = 0 }
        @{ Case = 'the rights are denied to Everyone'; Sddl = 'O:BAG:SYD:(D;;0x1301bf;;;WD)(A;;0x1301bf;;;BU)'; Want = 0 }
    ) {
        @(Measure-ElFinding -Sddl $Sddl).Count | Should -Be $Want
    }
}
