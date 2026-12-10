#requires -Version 5.1
# Get-TcpkPathLocality (_NetPath.ps1): where a load path points, from the path text and this
# session's drive table, with no network I/O. The drive table is supplied as a fixture so the
# classification runs on any host; only the live drive-table read is Windows-only.

BeforeDiscovery {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:Map = @{
        C = '\Device\HarddiskVolume3'
        D = '\Device\CdRom0'
        Z = '\Device\LanmanRedirector\;Z:0000000000012345\fileserver\apps'
        M = '\Device\Mup\;LanmanRedirector\;M:0000000000012345\nas2\tools'
        W = '\Device\WebDavRedirector\;W:0000000000012345\dav.example@SSL\DavWWWRoot'
        S = '\??\C:\src'
        U = '\??\UNC\nas\share'
        R = '\Device\RdpDr\;R:1\tsclient\C'
        V = '\Device\VBoxMiniRdr\;V:\vboxsvr\shared'
        Q = '\Device\SomethingElse0'
        E = ''
    }
    function Get-Loc {
        param([string]$P, $Map = $script:Map)
        InModuleScope TCPK -Parameters @{ p = $P; m = $Map } {
            param($p, $m)
            Get-TcpkPathLocality -Path $p -DriveMap $m
        }
    }
}

Describe 'Get-TcpkPathLocality: drive letters against the drive table' {
    It 'local volume' {
        $r = Get-Loc 'C:\Program Files\App\x.dll'
        $r.Class | Should -Be 'local'
        $r.IsNetwork | Should -BeFalse
        $r.Certain | Should -BeTrue
        $r.Letter | Should -Be 'C'
    }
    It 'SMB mapped drive names server and share and is session scoped' {
        $r = Get-Loc 'Z:\tools\x.dll'
        $r.Class | Should -Be 'mapped-network'
        $r.IsNetwork | Should -BeTrue
        $r.Server | Should -Be 'fileserver'
        $r.Share | Should -Be 'apps'
        $r.SessionScoped | Should -BeTrue
        $r.Detail | Should -Be 'smb'
        $r.Note | Should -Match 'per logon session'
    }
    It 'SMB mapped drive through Mup skips every redirector prefix segment' {
        $r = Get-Loc 'M:\x.dll'
        $r.Class | Should -Be 'mapped-network'
        $r.Server | Should -Be 'nas2'
        $r.Share | Should -Be 'tools'
    }
    It 'lower-case drive letter and quoted path' {
        (Get-Loc '"z:\quoted\x.dll"').Class | Should -Be 'mapped-network'
    }
    It 'WebDAV mapped drive' {
        $r = Get-Loc 'W:\x.dll'
        $r.Class | Should -Be 'mapped-network'
        $r.Detail | Should -Match '^webdav'
        $r.Server | Should -Be 'dav.example'
    }
    It 'subst onto a local path is local and session scoped' {
        $r = Get-Loc 'S:\x.dll'
        $r.Class | Should -Be 'local'
        $r.Detail | Should -Be 'subst'
        $r.SessionScoped | Should -BeTrue
    }
    It 'subst onto a UNC path is network' {
        $r = Get-Loc 'U:\x.dll'
        $r.Class | Should -Be 'mapped-network'
        $r.Detail | Should -Match 'subst-unc'
        $r.Server | Should -Be 'nas'
    }
    It 'RDP client drive and other redirectors are network' {
        (Get-Loc 'R:\x.dll').Detail | Should -Be 'rdp-client-drive'
        (Get-Loc 'V:\x.dll').Class | Should -Be 'mapped-network'
    }
    It 'CD-ROM letter is local with a cdrom detail' {
        $r = Get-Loc 'D:\setup\x.dll'
        $r.Class | Should -Be 'local'
        $r.Detail | Should -Be 'cdrom'
    }
    It 'unrecognised or unreadable device is local but not certain' {
        $q = Get-Loc 'Q:\x.dll'
        $q.Class | Should -Be 'local'
        $q.Certain | Should -BeFalse
        $q.Detail | Should -Be 'device-unrecognised'
        $e = Get-Loc 'E:\x.dll'
        $e.Certain | Should -BeFalse
        $e.Detail | Should -Be 'device-unread'
    }
    It 'a letter absent from the table is missing-drive' {
        $r = Get-Loc 'K:\build\bin\x.dll'
        $r.Class | Should -Be 'missing-drive'
        $r.Letter | Should -Be 'K'
        $r.SessionScoped | Should -BeTrue
        $r.IsNetwork | Should -BeFalse
    }
    It 'accepts a Get-TcpkDosDeviceMap result object' {
        $obj = [pscustomobject]@{ Ok = $true; Drives = $script:Map; Error = '' }
        (Get-Loc 'Z:\x.dll' $obj).Class | Should -Be 'mapped-network'
    }
}

Describe 'Get-TcpkPathLocality: unreadable drive table' {
    It 'calls a drive-letter path local but not certain when the table cannot be read' {
        $obj = [pscustomobject]@{ Ok = $false; Drives = @{}; Error = 'not-windows' }
        $r = Get-Loc 'K:\x.dll' $obj
        $r.Class | Should -Be 'local'
        $r.Certain | Should -BeFalse
        $r.Detail | Should -Be 'drive-map-unavailable'
    }
    It 'reads nothing off Windows and says so' {
        $m = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Clear-TcpkDosDeviceCache
            Get-TcpkDosDeviceMap
        }
        $m.Ok | Should -BeFalse
        $m.Error | Should -Be 'not-windows'
        $r = InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Clear-TcpkDosDeviceCache
            Get-TcpkPathLocality -Path 'C:\x.dll'
        }
        $r.Certain | Should -BeFalse
        $r.Class | Should -Be 'local'
    }
}

Describe 'Get-TcpkPathLocality: UNC and WebDAV forms' {
    It 'plain UNC <P>' -TestCases @(
        @{ P = '\\fileserver\share\x.dll' }
        @{ P = '\\?\UNC\fileserver\share\x.dll' }
        @{ P = '\\.\UNC\fileserver\share\x.dll' }
        @{ P = '\??\UNC\fileserver\share\x.dll' }
        @{ P = '//fileserver/share/x.dll' }
        @{ P = 'file://fileserver/share/x.dll' }
        @{ P = 'file:////fileserver/share/x.dll' }
        @{ P = 'file://///fileserver/share/x.dll' }
        @{ P = '\\?\GLOBALROOT\Device\Mup\fileserver\share\x.dll' }
    ) {
        $r = Get-Loc $P
        $r.Class | Should -Be 'unc'
        $r.IsNetwork | Should -BeTrue
        $r.Server | Should -Be 'fileserver'
        $r.Share | Should -Be 'share'
        $r.Detail | Should -Match '^smb'
    }
    It 'WebDAV over SSL with DavWWWRoot' {
        $r = Get-Loc '\\dav.example@SSL\DavWWWRoot\x.dll'
        $r.Class | Should -Be 'webdav'
        $r.Server | Should -Be 'dav.example'
        $r.Detail | Should -Match 'webdav-ssl'
        $r.Detail | Should -Match 'davwwwroot'
    }
    It 'WebDAV with an explicit port, with and without SSL' {
        (Get-Loc '\\host@8080\share\x.dll').Detail | Should -Match 'webdav-port'
        (Get-Loc '\\host@SSL@8443\share\x.dll').Class | Should -Be 'webdav'
    }
    It 'DavWWWRoot share alone marks WebDAV' {
        (Get-Loc '\\host\DavWWWRoot\x.dll').Class | Should -Be 'webdav'
    }
    It 'flags domain policy shares so a consumer can demote them' {
        (Get-Loc '\\corp.example\SYSVOL\corp.example\scripts\x.dll').Detail | Should -Match 'sysvol'
        (Get-Loc '\\corp.example\NETLOGON\x.dll').Detail | Should -Match 'netlogon'
    }
    It 'flags a loopback admin share' {
        $d = (Get-Loc '\\localhost\C$\app\x.dll').Detail
        $d | Should -Match 'loopback'
        $d | Should -Match 'admin-share'
    }
    It 'a UNC path with no server is invalid' {
        (Get-Loc '\\\share\x.dll').Class | Should -Be 'invalid'
    }
    It 'does no file-system, ACL or name-resolution call for a UNC path' {
        $r = InModuleScope TCPK {
            Mock Test-Path { throw 'no I/O expected' }
            Mock Get-Item { throw 'no I/O expected' }
            Mock Get-ChildItem { throw 'no I/O expected' }
            Mock Get-TcpkPlantGrants { throw 'no ACL read expected' }
            Mock Get-TcpkDosDeviceMap { throw 'drive table not needed for UNC' }
            Get-TcpkPathLocality -Path '\\deadserver\share\x.dll'
        }
        $r.Class | Should -Be 'unc'
    }
}

Describe 'Get-TcpkPathLocality: namespaces, URLs and relative paths' {
    It 'strips the long-path prefix before classifying' {
        $r = Get-Loc '\\?\C:\app\x.dll'
        $r.Class | Should -Be 'local'
        $r.Normalized | Should -Be 'C:\app\x.dll'
    }
    It 'file URL to a drive path: <P>' -TestCases @(
        @{ P = 'file:///C:/app/x.dll' }
        @{ P = 'file://C:/app/x.dll' }
        @{ P = 'FILE://C:\app\x.dll' }
        @{ P = 'file://C|/app/x.dll' }
        @{ P = 'file:C:/app/x.dll' }
    ) {
        # C: is a drive here and no server: System.Uri gives the same local path for all of them.
        $r = Get-Loc $P
        $r.Class | Should -Be 'local'
        $r.Normalized | Should -Be 'C:\app\x.dll'
        $r.Server | Should -BeNullOrEmpty
    }
    It 'volume GUID path is local' {
        $r = Get-Loc '\\?\Volume{12345678-0000-0000-0000-000000000000}\x.dll'
        $r.Class | Should -Be 'local'
        $r.Detail | Should -Be 'volume-guid'
    }
    It 'pipe and other device paths are device' {
        (Get-Loc '\\.\pipe\foo').Detail | Should -Be 'pipe'
        (Get-Loc '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x.dll').Class | Should -Be 'device'
    }
    It 'http URL is url and network' {
        $r = Get-Loc 'https://cdn.example/x.dll'
        $r.Class | Should -Be 'url'
        $r.IsNetwork | Should -BeTrue
        $r.Detail | Should -Be 'https'
    }
    It 'relative forms: <P> -> <D>' -TestCases @(
        @{ P = 'C:x.dll'; D = 'drive-relative' }
        @{ P = '\Windows\x.dll'; D = 'root-relative' }
        @{ P = 'x.dll'; D = 'bare-name' }
        @{ P = 'bin\x.dll'; D = 'relative' }
        @{ P = '.\x.dll'; D = 'relative' }
        @{ P = '%APPDIR%\x.dll'; D = 'unexpanded-variable' }
    ) {
        $r = Get-Loc $P
        $r.Class | Should -Be 'relative'
        $r.Detail | Should -Be $D
        $r.IsNetwork | Should -BeFalse
    }
    It 'empty input is invalid' {
        (Get-Loc '').Class | Should -Be 'invalid'
    }
}

Describe 'Get-TcpkDosDeviceMap on Windows' {
    It 'reads the system drive from the live table' -Skip:(-not $script:OnWindows) {
        $m = InModuleScope TCPK { Get-TcpkDosDeviceMap -Refresh }
        $m.Ok | Should -BeTrue
        $sd = "$env:SystemDrive".TrimEnd(':')
        $m.Drives.ContainsKey($sd) | Should -BeTrue
        $m.Drives[$sd] | Should -Match '^\\Device\\'
        $r = InModuleScope TCPK -Parameters @{ p = "$env:SystemRoot\System32\kernel32.dll" } { param($p) Get-TcpkPathLocality -Path $p }
        $r.Class | Should -Be 'local'
        $r.Certain | Should -BeTrue
    }
}
