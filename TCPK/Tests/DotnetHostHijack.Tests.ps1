#requires -Version 5.1
# Pester 5: Test-TcpkDotnetHostHijack on real files: the gate, the file readers, the launcher
# inventory and the mapping tables. Services, registry, environment and permissions are covered on
# a made-up host in DotnetHostLoad.Tests.ps1.

BeforeAll {
    Import-Module "$PSScriptRoot\..\TCPK.psd1" -Force

    $script:root = Join-Path ([System.IO.Path]::GetTempPath()) ("tcpk-dnh-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:root -Force | Out-Null

    # A .NET-shaped target: the presence of runtimeconfig/deps files is the gate the
    # detector uses to decide the target is managed at all.
    Set-Content -LiteralPath (Join-Path $script:root 'App.deps.json') -Encoding ASCII `
        -Value '{ "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0" }, "targets": {} }'
    Set-Content -LiteralPath (Join-Path $script:root 'App.runtimeconfig.json') -Encoding ASCII -Value @'
{
  "runtimeOptions": {
    "tfm": "net8.0",
    "additionalProbingPaths": [ "probe-here" ],
    "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" }
  }
}
'@
    New-Item -ItemType Directory -Path (Join-Path $script:root 'probe-here') -Force | Out-Null
}
AfterAll {
    if ($script:root) { Remove-Item -LiteralPath $script:root -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Test-TcpkDotnetHostHijack' {
    It 'stays silent on a target that is not managed' {
        $native = Join-Path ([System.IO.Path]::GetTempPath()) ("tcpk-dnh-native-" + [guid]::NewGuid().ToString('N').Substring(0, 6))
        New-Item -ItemType Directory -Path $native -Force | Out-Null
        try {
            Set-Content -LiteralPath (Join-Path $native 'readme.txt') -Value 'no managed app here'
            @(Test-TcpkDotnetHostHijack -Path $native).Count | Should -Be 0
        } finally { Remove-Item -LiteralPath $native -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'runs without throwing on a managed target' {
        { Test-TcpkDotnetHostHijack -Path $script:root } | Should -Not -Throw
    }

    It 'flags a shipped launcher that sets a .NET host variable' {
        $lp = Join-Path $script:root 'run.cmd'
        try {
            Set-Content -LiteralPath $lp -Encoding ASCII -Value @'
@echo off
set CORECLR_ENABLE_PROFILING=1
set CORECLR_PROFILER={cf0d821e-299b-5307-a3d8-b283c03916db}
App.exe
'@
            $f = @(Test-TcpkDotnetHostHijack -Path $script:root |
                Where-Object RuleId -eq 'dotnethost.launcher-sets-host-var')
            $f | Should -Not -BeNullOrEmpty
            $f[0].Evidence | Should -Match 'CORECLR'
        } finally { Remove-Item -LiteralPath $lp -Force -ErrorAction SilentlyContinue }
    }

    It 'flags a PowerShell launcher using the $env: form' {
        $lp = Join-Path $script:root 'run.ps1'
        try {
            Set-Content -LiteralPath $lp -Encoding ASCII -Value '$env:DOTNET_STARTUP_HOOKS = "C:\temp\hook.dll"'
            $f = @(Test-TcpkDotnetHostHijack -Path $script:root |
                Where-Object RuleId -eq 'dotnethost.launcher-sets-host-var')
            $f | Should -Not -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $lp -Force -ErrorAction SilentlyContinue }
    }

    It 'does not flag a launcher that sets unrelated variables' {
        $lp = Join-Path $script:root 'benign.cmd'
        try {
            Set-Content -LiteralPath $lp -Encoding ASCII -Value "@echo off`r`nset APP_LOG_LEVEL=debug`r`nApp.exe"
            $f = @(Test-TcpkDotnetHostHijack -Path $script:root |
                Where-Object { $_.RuleId -eq 'dotnethost.launcher-sets-host-var' -and $_.File -like '*benign.cmd' })
            $f | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $lp -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Off Windows' {
    It 'measures nothing and says so' {
        $f = @(& (Get-Module TCPK) { param($r) function Test-TcpkIsWindows { $false }; Test-TcpkDotnetHostHijack -Path $r } $script:root)
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        $s = @($f | Where-Object RuleId -eq 'dotnethost.not-evaluated')
        $s.Count | Should -Be 1
        $s[0].Confidence | Should -Be 'Skipped'
        $s[0].Evidence | Should -Match 'on Windows only'
    }
}

Describe 'The files that make a target a .NET target' {
    BeforeAll {
        $script:bin = Join-Path $script:root 'bin-test'
        New-Item -ItemType Directory -Path $script:bin -Force | Out-Null
        # A PE header with or without a CLI header, and a section that holds it.
        function New-Pe([string]$Name, [int]$Machine = 0x8664, [bool]$Managed = $true, [int]$CorFlags = 1, [string]$Version = 'v4.0.30319') {
            $plus = ($Machine -ne 0x14C)
            $b = New-Object byte[] 2048
            $u16 = { param($o, $v) [BitConverter]::GetBytes([uint16]$v).CopyTo($b, $o) }
            $u32 = { param($o, $v) [BitConverter]::GetBytes([uint32]$v).CopyTo($b, $o) }
            & $u16 0 0x5A4D; & $u32 0x3C 0x80; & $u32 0x80 0x4550
            & $u16 0x84 $Machine; & $u16 0x86 1
            $opt = 0x98; $dir = 96; $size = 224; $magic = 0x10B
            if ($plus) { $dir = 112; $size = 240; $magic = 0x20B }
            & $u16 0x94 $size; & $u16 $opt $magic
            if ($Managed) { & $u32 ($opt + $dir + 112) 0x2008; & $u32 ($opt + $dir + 116) 72 }
            $sec = $opt + $size
            & $u32 ($sec + 8) 0x200; & $u32 ($sec + 12) 0x2000; & $u32 ($sec + 16) 0x200; & $u32 ($sec + 20) 0x400
            & $u32 (0x408 + 8) 0x2080; & $u32 (0x408 + 12) 0x40; & $u32 (0x408 + 16) $CorFlags
            if ($Version) { & $u32 0x480 0x424A5342; & $u32 0x48C 12; [Text.Encoding]::ASCII.GetBytes($Version).CopyTo($b, 0x490) }
            $p = Join-Path $script:bin $Name
            [IO.File]::WriteAllBytes($p, $b)
            return $p
        }
        function Invoke-In([scriptblock]$Block, $Arg) { & (Get-Module TCPK) $Block $Arg }
    }
    It 'reads the CLI header of a 64-bit assembly, which has no import table' {
        $h = Invoke-In { param($p) Read-TcpkClrHeader -Path $p } ([object].Assembly.Location)
        $h.Ok | Should -BeTrue
        $h.Managed | Should -BeTrue
    }
    It 'reads <Name>: managed=<Managed>, flags=<Flags>' -ForEach @(
        @{ Name = 'a.exe'; Machine = 0x8664; Managed = $true; Flags = 1 }, @{ Name = 'b.exe'; Machine = 0x14C; Managed = $true; Flags = 3 }, @{ Name = 'c.exe'; Machine = 0x8664; Managed = $false; Flags = 0 }
    ) {
        $h = Invoke-In { param($p) Read-TcpkClrHeader -Path $p } (New-Pe $Name $Machine $Managed $Flags)
        "$($h.Ok)/$($h.Managed)/$($h.Machine)/$($h.CorFlags)" | Should -Be "True/$Managed/$Machine/$Flags"
    }
    It 'reads the version in the metadata: <V>' -ForEach @(@{ V = 'v4.0.30319' }, @{ V = 'v2.0.50727' }, @{ V = '' }) {
        $h = Invoke-In { param($p) Read-TcpkClrHeader -Path $p } (New-Pe 'v.exe' 0x8664 $true 1 $V)
        "$($h.Managed)/$($h.CorFlags)/$($h.Version)" | Should -Be "True/1/$V"
    }
    It 'joins only a path that stays below the directory: <Rel>' -ForEach @(
        @{ Rel = 'a/b.dll'; Out = 'C:\x\a\b.dll' }, @{ Rel = '\a.dll'; Out = 'C:\x\a.dll' }, @{ Rel = 'a..b\c.dll'; Out = 'C:\x\a..b\c.dll' }
        @{ Rel = '../a.dll'; Out = '' }, @{ Rel = 'a\..\..\b.dll'; Out = '' }, @{ Rel = 'D:\a.dll'; Out = '' }, @{ Rel = 'a.txt:b.dll'; Out = '' }, @{ Rel = ''; Out = '' }
    ) {
        Invoke-In { param($r) Join-TcpkDotnetPath -Base 'C:\x\' -Rel $r } $Rel | Should -Be $Out
    }
    It 'does not throw on a file that is no PE' {
        $p = Join-Path $script:bin 'x.exe'
        foreach ($n in 0, 10, 64, 300) {
            $b = New-Object byte[] $n
            if ($n -ge 64) { $b[0] = 0x4D; $b[1] = 0x5A; $b[0x3C] = 0xF0; $b[0x3D] = 0xFF }
            [IO.File]::WriteAllBytes($p, $b)
            (Invoke-In { param($p) Read-TcpkClrHeader -Path $p } $p).Ok | Should -BeFalse
        }
    }
    It 'says when a program could not be opened' {
        $h = Invoke-In { param($p) Read-TcpkClrHeader -Path $p } (Join-Path $script:bin 'gone.exe')
        "$($h.Ok)" | Should -Be 'False'
        $h.Error | Should -Not -BeNullOrEmpty
    }
    It 'lists runtime versions, highest first' {
        $fxr = Join-Path $script:bin 'fxr'
        foreach ($v in '8.0.9', '8.0.11', '9.0.0-rc.1', '9.0.0', 'junk') { New-Item -ItemType Directory -Path (Join-Path $fxr $v) -Force | Out-Null }
        $r = Invoke-In { param($p) Get-TcpkDotnetFxrVersions -Dir $p } $fxr
        $r.Names -join ',' | Should -Be '9.0.0,9.0.0-rc.1,8.0.11,8.0.9'
        $r = Invoke-In { param($p) Get-TcpkDotnetFxrVersions -Dir $p } (Join-Path $fxr 'gone')
        "$($r.Ok)/$($r.Names.Count)" | Should -Be 'True/0'
    }
    It 'survives a directory whose name is too long for a version' {
        $fxr = Join-Path $script:bin 'fxr-long'
        foreach ($v in '8.0.9', '99999999999.0.0') { New-Item -ItemType Directory -Path (Join-Path $fxr $v) -Force | Out-Null }
        (Invoke-In { param($p) Get-TcpkDotnetFxrVersions -Dir $p } $fxr).Names -join ',' | Should -Be '8.0.9'
    }
    It 'looks at a directory with only a <What>: <Seen>' -ForEach @(
        @{ What = 'managed program'; Managed = $true; Name = 'p.exe'; Seen = $true }, @{ What = 'managed library'; Managed = $true; Name = 'p.dll'; Seen = $true }, @{ What = 'native program'; Managed = $false; Name = 'p.exe'; Seen = $false }
    ) {
        Get-ChildItem -LiteralPath $script:bin -File | Remove-Item -Force
        $null = New-Pe $Name 0x8664 $Managed
        $r = Invoke-In { param($p) $run = New-TcpkDotnetRun -Root $p; Initialize-TcpkDotnetRun -Run $run -OnWindows $false } $script:bin
        $r | Should -Be $Seen
    }
    It 'finds runtimeconfig.dev.json apart from runtimeconfig.json' {
        $dev = Join-Path $script:root 'App.runtimeconfig.dev.json'
        Set-Content -LiteralPath $dev -Encoding ASCII -Value '{ "runtimeOptions": { "additionalProbingPaths": [ "C:\\Users\\builder\\.nuget\\packages" ] } }'
        try {
            $f = @(Test-TcpkDotnetHostHijack -Path $script:root)
            $d = @($f | Where-Object RuleId -eq 'dotnethost.runtimeconfig-dev-shipped')
            $d.Count | Should -Be 1
            $d[0].Evidence | Should -Match 'builder'
        } finally { Remove-Item -LiteralPath $dev -Force }
    }
}

Describe 'Get-TcpkBundleInfo' {
    BeforeAll {
        $script:sig = [byte[]](0x8b,0x12,0x02,0xb9,0x6a,0x61,0x20,0x38,0x72,0x7b,0x93,0x02,0x14,0xd7,0xa0,0x32)
        # Files: 'type|name'. Head: text in the host part of the file.
        function New-Bundle([int]$Major = 6, [long]$Flags = 0, [string[]]$Files = @('1|a.dll', '2|n.dll', '3|a.deps.json', '4|a.runtimeconfig.json', '5|a.pdb'), [string]$Head = '', [string]$Body = '', [int]$Count = -1, [string]$Config = '') {
            if ($Count -lt 0) { $Count = $Files.Count }
            $ms = New-Object IO.MemoryStream
            $bw = New-Object IO.BinaryWriter($ms, [Text.Encoding]::UTF8)
            $bw.Write([byte[]](New-Object byte[] 100))
            $bw.Write([Text.Encoding]::ASCII.GetBytes($Head))
            $at = $ms.Position
            $bw.Write([long]0); $bw.Write($script:sig)
            $off = $ms.Position
            $bw.Write([Text.Encoding]::ASCII.GetBytes("data$Body"))
            $cfgAt = $ms.Position
            $cfg = [byte[]]@(0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes($Config)
            if ($Config) { $bw.Write([byte[]]$cfg) }
            $hdr = $ms.Position
            $bw.Write([int]$Major); $bw.Write([int]0); $bw.Write([int]$Count); $bw.Write('my-id')
            if ($Major -ge 2) { 1..4 | ForEach-Object { $bw.Write([long]0) }; $bw.Write($Flags) }
            foreach ($f in $Files) {
                if ($Config -and $f -like '4|*') { $bw.Write([long]$cfgAt); $bw.Write([long]$cfg.Length) }
                else { $bw.Write([long]$off); $bw.Write([long]4) }
                if ($Major -ge 6) { $bw.Write([long]0) }
                $bw.Write([byte]$f.Split('|')[0]); $bw.Write($f.Split('|')[1])
            }
            $ms.Position = $at; $bw.Write([long]$hdr); $bw.Flush()
            $p = Join-Path $script:root 'one.bin'
            [IO.File]::WriteAllBytes($p, $ms.ToArray())
            return $p
        }
        function Info([string]$Path) { & (Get-Module TCPK) { param($p) Clear-TcpkBundleInfoCache; Get-TcpkBundleInfo -Path $p } $Path }
        function Unpacked($Info) { @($Info.Extracted | ForEach-Object { $_.Rel }) -join ',' }
    }
    AfterAll { Remove-Item -LiteralPath (Join-Path $script:root 'one.bin') -Force -ErrorAction SilentlyContinue }

    It 'reads the identifier and the files the host unpacks' {
        $i = Info (New-Bundle)
        "$($i.Ok)/$($i.IsBundle)/$($i.Major)/$($i.BundleId)" | Should -Be 'True/True/6/my-id'
        Unpacked $i | Should -Be 'n.dll,a.pdb'
    }
    It 'counts every file for version 1 and for flag 1' {
        @((Info (New-Bundle -Major 1)).Extracted).Count | Should -Be 5
        @((Info (New-Bundle -Flags 1)).Extracted).Count | Should -Be 5
        Unpacked (Info (New-Bundle -Major 2)) | Should -Be 'n.dll,a.pdb'
    }
    It 'looks for GetTempPath2W in the host, not in the bundled files' {
        (Info (New-Bundle -Head 'GetTempPath2W')).NewTempApi | Should -BeTrue
        (Info (New-Bundle -Body 'GetTempPath2W')).NewTempApi | Should -BeFalse
    }
    It 'reads the runtimeconfig.json inside a bundle' {
        $read = {
            param($p, $change)
            Clear-TcpkBundleInfoCache
            $run = New-TcpkDotnetRun -Root $p
            $b = Get-TcpkBundleInfo -Path $p
            if ($change) { @($b.Entries | Where-Object { $_.Type -eq 4 })[0].CompressedSize = 9 }
            $c = Get-TcpkDotnetAppConfig -Run $run -App ([pscustomobject]@{ Path = $p; Config = ''; Bundle = $b })
            Clear-TcpkBundleInfoCache
            "$($c.Ok)/$($c.Tfm)/$($c.HooksOff)/$($c.OwnRuntime)/$($run.Skipped.Count)"
        }
        $p = New-Bundle -Config '{ "runtimeOptions": { "tfm": "net8.0", "includedFrameworks": [ { "name": "Microsoft.NETCore.App" } ], "configProperties": { "System.StartupHookProvider.IsSupported": false } } }'
        & (Get-Module TCPK) $read $p $false | Should -Be 'True/net8.0/True/True/0'
        # Compressed, or not json: a record, not a clean configuration.
        & (Get-Module TCPK) $read $p $true | Should -Be 'False//False/False/1'
        & (Get-Module TCPK) $read (New-Bundle) $false | Should -Be 'False//False/False/1'
        & (Get-Module TCPK) $read (New-Bundle -Config '{ "runtimeOptions": { "tfm": "net8.0", "framework": { "name": "Microsoft.NETCore.App" } } }') $false | Should -Be 'True/net8.0/False/False/0'
    }
    It 'does not take an apphost with an empty header offset for a bundle' {
        $p = Join-Path $script:root 'one.bin'
        [IO.File]::WriteAllBytes($p, [byte[]](@(0) * 200 + $script:sig + @(0) * 50))
        $i = Info $p
        "$($i.Ok)/$($i.IsBundle)" | Should -Be 'True/False'
    }
    It 'says that a cut file list was not read' {
        $i = Info (New-Bundle -Count 50)
        "$($i.Ok)/$($i.IsBundle)" | Should -Be 'False/True'
        $i.Error | Should -Not -BeNullOrEmpty
    }
    It 'reads a file once until it changes or the cache is cleared' {
        $n = & (Get-Module TCPK) {
            param($p)
            Clear-TcpkBundleInfoCache
            $a = Get-TcpkBundleInfo -Path $p
            $same = [object]::ReferenceEquals($a, (Get-TcpkBundleInfo -Path $p))
            $null = Test-TcpkSingleFileExe -Path $p
            $count = $script:TcpkBundleInfoCache.Count
            Clear-TcpkBundleInfoCache
            "$same/$count/$($script:TcpkBundleInfoCache.Count)"
        } (New-Bundle)
        $n | Should -Be 'True/1/0'
    }
    It 'reads a file again after it changed' {
        $r = & (Get-Module TCPK) {
            param($new)
            Clear-TcpkBundleInfoCache
            foreach ($id in 0, 1) { @((Get-TcpkBundleInfo -Path (& $new $id)).Extracted).Count }
        } { param($flags) if ($flags) { New-Bundle -Flags 1 -Head 'x' } else { New-Bundle } }
        $r -join ',' | Should -Be '2,5'
    }
    It 'takes a header with an unknown version for a chance match' {
        $i = Info (New-Bundle -Major 99)
        "$($i.Ok)/$($i.IsBundle)" | Should -Be 'True/False'
    }
    It 'is cleared at the start of an audit' {
        [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../Public/Invoke-TcpkAudit.ps1')) | Should -Match '(?m)^\s+Clear-TcpkBundleInfoCache\s*$'
    }
}

# Same guard as the crashreporter suite: these tables use narrow alternation regexes, so a
# new rule id that does not match ships silently with no ATT&CK technique, no security category
# and a default CVSS archetype.
Describe 'dotnethost rule IDs are registered in the mapping tables' {
    It 'maps <_> to an ATT&CK technique and a security category' -ForEach @(
        'dotnethost.runtimeconfig-writable'
        'dotnethost.probing-path-writable'
        'dotnethost.deps-writable'
        'dotnethost.launcher-sets-host-var'
        'dotnethost.profiler-configured'
        'dotnethost.startup-hook-configured'
        'dotnethost.profiler-plantable'
        'dotnethost.startup-hook-plantable'
        'dotnethost.runtime-root-plantable'
        'dotnethost.runtime-root-configured'
        'dotnethost.bundle-extract-plantable'
        'dotnethost.bundle-extract-base'
        'dotnethost.probing-path-configured'
        'dotnethost.runtimeconfig-dev-shipped'
        'dotnethost.not-evaluated'
    ) {
        $rid = $_
        $tech = & (Get-Module TCPK) { param($r) Get-TcpkAttackTechnique -RuleId $r } $rid
        @($tech).Count | Should -BeGreaterThan 0 -Because "$rid must map to an ATT&CK technique"

        $ctl = & (Get-Module TCPK) { param($r) Get-TcpkCategoryList -RuleId $r } $rid
        @($ctl).Count | Should -BeGreaterThan 0 -Because "$rid must map to a security category"
    }

    It 'maps <_> specifically to T1574.012' -ForEach @('dotnethost.profiler-configured', 'dotnethost.profiler-plantable') {
        $tech = & (Get-Module TCPK) { param($r) Get-TcpkAttackTechnique -RuleId $r } $_
        ($tech -join ' ') | Should -Match 'T1574\.012'
    }
}
