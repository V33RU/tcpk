#requires -Version 5.1
# A43 Test-TcpkElectronV8Snapshot -- CVE-2025-55305 class. The V8 startup snapshot is mapped and
# executed at start but is neither a PE nor inside app.asar, so the host signature and the asar
# integrity fuse both miss it. Writability is a Confirmed ACL fact; the Electron version decides
# whether the shipping runtime carries the fix. The finding path is Windows-only (ACLs), so the
# Windows gate, the ACL reader and the loader context are mocked, exactly as ElectronWritableCode.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-v8snap-" + [guid]::NewGuid().ToString('N'))

    $script:Sentinel = 'dL7pKGdnNz796PbbjQWNKmHX' + 'BZaB9tsX'
    function Put([string]$Root, [string]$Rel, [string]$Content) {
        $full = Join-Path $Root ($Rel -replace '/', [IO.Path]::DirectorySeparatorChar)
        New-Item -ItemType Directory -Path (Split-Path $full -Parent) -Force | Out-Null
        [IO.File]::WriteAllText($full, $Content)
    }
    # Host exe body: MZ + fuse sentinel (so Get-TcpkElectronHosts identifies it) + an optional
    # 'Electron/<ver>' string (so Get-TcpkElectronVersion can read the version).
    function HostBody([string]$Ver) {
        $b = 'MZ' + ('A' * 128) + $script:Sentinel + [char]1 + [char]6 + '010011' + ('B' * 64)
        if ($Ver) { $b += " Electron/$Ver ELECTRON_RUN_AS_NODE" }
        return $b
    }
    # A minimal Electron app: host exe, a v8_context_snapshot.bin and app.asar (the family gate).
    function New-SnapApp([string]$Name, [string]$Ver) {
        $root = Join-Path $script:Work $Name
        Put $root 'Acme.exe' (HostBody $Ver)
        Put $root 'resources/app.asar' 'asar'
        Put $root 'v8_context_snapshot.bin' 'fake snapshot bytes'
        return $root
    }

    # Runs the check with the snapshot writable (or not). -Priv makes the host run privileged.
    function Invoke-V8 {
        param([string]$Root, [switch]$Writable, [switch]$Priv, [switch]$NotWindows, [switch]$NonElectron)
        InModuleScope TCPK -Parameters @{ r = $Root; w = [bool]$Writable; pv = [bool]$Priv; nw = [bool]$NotWindows; ne = [bool]$NonElectron } {
            param($r, $w, $pv, $nw, $ne)
            $script:TT_Win = -not $nw; $script:TT_W = $w; $script:TT_Pv = $pv
            Mock Test-TcpkDllResolveOnWindows { $script:TT_Win }
            Mock Get-TcpkStandardUserWrites {
                $g = @()
                if ($script:TT_W -and (Split-Path "$Path" -Leaf) -ieq 'v8_context_snapshot.bin') { $g = @('BUILTIN\Users -> WriteData') }
                [pscustomobject]@{ Ok = $true; Item = 'file'; Grants = $g; CanReplace = $false }
            }
            Mock Get-TcpkImporterLoaderContext {
                if ($script:TT_Pv) {
                    return [pscustomobject]@{ Contexts = @(1); Class = 'system'; Privileged = $true; Token = 'service:AcmeSvc:LocalSystem'; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }
                }
                [pscustomobject]@{ Contexts = @(); Class = 'none-found'; Privileged = $false; Token = 'none-found'; HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }
            }
            if ($ne) {
                $bare = Join-Path ([IO.Path]::GetDirectoryName($r)) ([IO.Path]::GetFileName($r) + '-bare')
                New-Item -ItemType Directory -Path $bare -Force | Out-Null
                [IO.File]::WriteAllText((Join-Path $bare 'v8_context_snapshot.bin'), 'snap')   # snapshot but no electron marker
                return @(Test-TcpkElectronV8Snapshot -Path $bare | Where-Object { $_.RuleId -eq 'electron.v8-snapshot-writable' })
            }
            @(Test-TcpkElectronV8Snapshot -Path $r | Where-Object { $_.RuleId -eq 'electron.v8-snapshot-writable' })
        }
    }

    $script:Vuln    = New-SnapApp 'vuln'    '36.5.0'   # below 36.8.1
    $script:Fixed   = New-SnapApp 'fixed'   '36.8.1'   # the fix
    $script:NoVer   = New-SnapApp 'nover'   ''         # host identified, version string absent
}
AfterAll { if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue } }

Describe 'V8 snapshot poisoning (vulnerable runtime, writable snapshot)' {
    It 'confirms the finding, names the CVE range and the version' {
        $r = @(Invoke-V8 -Root $script:Vuln -Writable)
        $r.Count          | Should -Be 1
        $r[0].Confidence  | Should -Be 'Confirmed'
        $r[0].Severity    | Should -Be 'MEDIUM' -Because 'no privileged loader runs this host'
        Split-Path $r[0].File -Leaf | Should -Be 'v8_context_snapshot.bin'
        $r[0].Evidence    | Should -Match 'cve-2025-55305=in-range'
        $r[0].Evidence    | Should -Match 'electron-version=36\.5\.0'
        $r[0].Title       | Should -Match 'poisoning'
    }
    It 'is HIGH when a privileged process runs the host' {
        $r = @(Invoke-V8 -Root $script:Vuln -Writable -Priv)
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Evidence | Should -Match 'loader-class=system'
    }
}

Describe 'V8 snapshot (fixed runtime)' {
    It 'drops to a LOW lead when the version carries the fix' {
        $r = @(Invoke-V8 -Root $script:Fixed -Writable)
        $r.Count         | Should -Be 1
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Severity   | Should -Be 'LOW'
        $r[0].Evidence   | Should -Match 'cve-2025-55305=fixed'
    }
}

Describe 'V8 snapshot (version unknown)' {
    It 'reports a lead when the host carries no version string' {
        $r = @(Invoke-V8 -Root $script:NoVer -Writable)
        $r.Count         | Should -Be 1
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Evidence   | Should -Match 'cve-2025-55305=version-unknown'
    }
}

Describe 'V8 snapshot (gates)' {
    It 'reports nothing when the snapshot is not writable' {
        @(Invoke-V8 -Root $script:Vuln).Count | Should -Be 0
    }
    It 'reports nothing off Windows (ACL facts are Windows-only)' {
        @(Invoke-V8 -Root $script:Vuln -Writable -NotWindows).Count | Should -Be 0
    }
    It 'reports nothing when the directory is not an Electron app' {
        @(Invoke-V8 -Root $script:Vuln -Writable -NonElectron).Count | Should -Be 0
    }
}

Describe 'Test-TcpkV8SnapshotCveAffected (version range)' {
    It '<v> -> <want>' -ForEach @(
        @{ v = '34.9.9'; want = $true  }
        @{ v = '35.7.4'; want = $true  }
        @{ v = '35.7.5'; want = $false }
        @{ v = '36.8.0'; want = $true  }
        @{ v = '36.8.1'; want = $false }
        @{ v = '37.3.0'; want = $true  }
        @{ v = '37.3.1'; want = $false }
        @{ v = '38.0.0'; want = $false }
    ) {
        $r = InModuleScope TCPK -Parameters @{ s = $v } { param($s) Test-TcpkV8SnapshotCveAffected -Version ([version]$s) }
        $r | Should -Be $want
    }
    It 'returns $null when the version is unknown' {
        $r = InModuleScope TCPK { Test-TcpkV8SnapshotCveAffected -Version $null }
        $r | Should -BeNullOrEmpty
    }
}
