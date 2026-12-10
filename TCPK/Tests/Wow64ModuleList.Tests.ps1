#requires -Version 5.1
# Pester 6: module lists of 32-bit (WOW64) targets read from a 64-bit host.
#
# Audit S22#13 and S22#14. Windows PowerShell 5.1 reads Process.Modules through
# EnumProcessModules, and from a 64-bit host that returns only the 64-bit view of a WOW64
# process: the exe, ntdll.dll and the wow64 stubs. Test-TcpkThreadStart then called every
# thread that starts in a 32-bit DLL unbacked (MEDIUM Confirmed), and Test-TcpkMemoryRegions
# never saw clr.dll or jvm.dll and rated the JIT heap HIGH.
#
# The cmdlet tests run the real cmdlet in a child PowerShell. The child loads fake
# Tcpk.ThreadStart and Tcpk.MemRegions types before the module and swaps the process and
# Win32 helpers for canned data. That way they run off Windows, and no fake type is ever
# loaded into this session, where it would shadow the real one for other test files.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')
    $script:is64 = ([IntPtr]::Size -eq 8)
    $script:wowLive = $false
    if ($script:isWin -and $script:is64) {
        $script:wowLive = Test-Path -LiteralPath (Join-Path $env:windir 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe')
    }
}

BeforeAll {
    $script:modPath = (Resolve-Path (Join-Path $PSScriptRoot '..\TCPK.psd1')).Path
    Import-Module $script:modPath -Force

    # Same edition as this host, so a 5.1 run tests 5.1.
    $script:childExe = (Get-Process -Id $PID).Path

    $script:tmpDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-wow64-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:tmpDir -Force | Out-Null
    $script:childPath = Join-Path $script:tmpDir 'child.ps1'

    $childSrc = @'
param([string]$ModulePath, [string]$Cmdlet, [string]$Scenarios)
$WarningPreference = 'SilentlyContinue'

# Stand-ins for the Win32 primitives. Loaded before the module so its own Add-Type
# guards see the type and skip compiling the real one.
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
namespace Tcpk {
 public static class MemRegions {
  public static long[] Regions = new long[0];
  public static IntPtr Open(int pid) { return new IntPtr(1); }
  public static long[] Enumerate(IntPtr h) { return Regions; }
  public static bool CloseHandle(IntPtr h) { return true; }
 }
 public static class ThreadStart {
  public static Dictionary<int, long> Starts = new Dictionary<int, long>();
  public static long GetStart(int tid) { return GetStart(tid, 0); }
  public static long GetStart(int tid, int ownerPid) {
   long v;
   if (Starts.TryGetValue(tid, out v)) return v;
   return -1;
  }
  public static int IsWow64(int pid) { return -1; }
 }
}
"@
Import-Module $ModulePath -Force

function New-FakeModule([string]$Name, [int64]$Base, [int64]$Size) {
    [pscustomobject]@{ ModuleName = $Name; BaseAddress = [IntPtr]$Base; ModuleMemorySize = [int]$Size }
}
function New-Entry([string]$Name, [int64]$Base, [int64]$Size) {
    [pscustomobject]@{ Name = $Name; Base = $Base; Size = $Size }
}

# What .NET Framework Process.Modules returns for a WOW64 target from a 64-bit host.
$stubView = @(
    (New-FakeModule 'app32.exe'    0x00400000     0x20000)
    (New-FakeModule 'ntdll.dll'    0x7FFC10000000 0x1F8000)
    (New-FakeModule 'wow64.dll'    0x7FFC0F000000 0x59000)
    (New-FakeModule 'wow64win.dll' 0x7FFC0F100000 0x7C000)
    (New-FakeModule 'wow64cpu.dll' 0x77100000     0xA000)
)
# What EnumProcessModulesEx(LIST_MODULES_ALL) returns for the same process.
$allView = @(
    (New-Entry 'app32.exe'      0x00400000     0x20000)
    (New-Entry 'ntdll.dll'      0x7FFC10000000 0x1F8000)
    (New-Entry 'wow64.dll'      0x7FFC0F000000 0x59000)
    (New-Entry 'wow64win.dll'   0x7FFC0F100000 0x7C000)
    (New-Entry 'wow64cpu.dll'   0x77100000     0xA000)
    (New-Entry 'ntdll.dll'      0x77A00000     0x1A3000)
    (New-Entry 'kernel32.dll'   0x76E00000     0xF0000)
    (New-Entry 'KERNELBASE.dll' 0x75000000     0x214000)
)
$clrView = $allView + @(
    (New-Entry 'clr.dll'        0x72000000     0x7F0000)
    (New-Entry 'clrjit.dll'     0x71F00000     0xF0000)
)
$nativeView = @(
    (New-FakeModule 'app64.exe'    0x7FF600000000 0x30000)
    (New-FakeModule 'ntdll.dll'    0x7FFC10000000 0x1F8000)
    (New-FakeModule 'kernel32.dll' 0x7FFC0E000000 0xC0000)
)

# The stand-ins read these, so each scenario only has to reassign them.
& (Get-Module TCPK) {
    function script:Assert-TcpkWindows { param($Caller) return $true }
    function script:Get-TcpkProcess { [CmdletBinding()] param([string]$ProcessName, [Nullable[int]]$ProcessId) $script:WowFakeProc }
    function script:Get-Process { [CmdletBinding()] param([int]$Id, [string]$Name) $script:WowFakeProc }
    function script:Get-TcpkWow64State { param([int]$ProcessId) return $script:WowFakeState }
    function script:Get-TcpkModuleListEx { param([int]$ProcessId) foreach ($x in @($script:WowFakeEx)) { $x } }
}

# One RWX private region and one RX image region: [base, size, protect, type].
[Tcpk.MemRegions]::Regions = [long[]]@(0x02A00000, 0x40000, 0x40, 0x20000, 0x00401000, 0x1000, 0x20, 0x1000000)

$result = @{}
foreach ($Scenario in ($Scenarios -split ',')) {
    $name = 'app32'; $mods = $stubView; $wow = 1; $ex = @()
    # Thread start addresses: 32-bit ntdll pool worker, a kernel32 start, the exe entry.
    $starts = @{ 101 = 0x77A2F120; 102 = 0x76E1A3C0; 103 = 0x00401000 }
    switch ($Scenario) {
        'wow64'           { $ex = $allView }
        'wow64-jit'       { $ex = $clrView }
        'unreadable'      { $ex = @() }
        'unknown-bitness' { $wow = -1 }
        'native' {
            $name = 'app64'; $mods = $nativeView; $wow = 0
            # One start in ntdll, one in private memory that no module explains.
            $starts = @{ 201 = 0x7FFC10012345; 202 = 0x1F000001000 }
        }
    }

    [Tcpk.ThreadStart]::Starts.Clear()
    foreach ($k in $starts.Keys) { [Tcpk.ThreadStart]::Starts[[int]$k] = [int64]$starts[$k] }

    $proc = [pscustomobject]@{
        Id = 4242; Name = $name; ProcessName = $name; Modules = $mods
        MainModule = [pscustomobject]@{ FileName = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'tcpk-no-such-dir', "$name.exe") }
        Threads = @($starts.Keys | ForEach-Object { [pscustomobject]@{ Id = [int]$_ } })
    }
    $proc | Add-Member -MemberType ScriptMethod -Name Refresh -Value { }

    & (Get-Module TCPK) {
        param($p, $w, $e)
        $script:WowFakeProc = $p; $script:WowFakeState = $w; $script:WowFakeEx = $e
    } $proc $wow $ex

    $found = @()
    if ($Cmdlet -eq 'ThreadStart') { $found = @(Test-TcpkThreadStart -ProcessId 4242) }
    else { $found = @(Test-TcpkMemoryRegions -ProcessId 4242 -NoEntropy) }
    $rows = @($found | ForEach-Object {
        [pscustomobject]@{
            RuleId = "$($_.RuleId)"; Severity = "$($_.Severity)"; Confidence = "$($_.Confidence)"
            Title = "$($_.Title)"; Evidence = "$($_.Evidence)"; Description = "$($_.Description)"
        }
    })
    $result[$Scenario] = $rows
}
'TCPKJSON:' + (ConvertTo-Json -InputObject $result -Depth 4 -Compress)
'@
    Set-Content -LiteralPath $script:childPath -Value $childSrc -Encoding ASCII

    # One child per cmdlet: importing the module dominates the run time on 5.1.
    # Returns a hashtable of scenario name -> finding rows.
    function script:Invoke-WowScenario {
        param([string]$Cmdlet, [string[]]$Scenario)
        $childArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script:childPath,
            '-ModulePath', $script:modPath, '-Cmdlet', $Cmdlet, '-Scenarios', ($Scenario -join ','))
        $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = @(& $script:childExe @childArgs 2>&1 | ForEach-Object { "$_" })
        $ErrorActionPreference = $prevEap
        $line = $out | Where-Object { $_.StartsWith('TCPKJSON:') } | Select-Object -Last 1
        if (-not $line) { throw ("child run gave no result for $Cmdlet`n" + ($out -join "`n")) }
        $parsed = ConvertFrom-Json $line.Substring(9)
        $map = @{}
        foreach ($s in $Scenario) { $map[$s] = @($parsed.$s | Where-Object { $null -ne $_ }) }
        return $map
    }

    function script:New-FakeProcess {
        param([int]$Id, [object[]]$Modules)
        $p = [pscustomobject]@{ Id = $Id; Name = 'fake'; Modules = $Modules }
        return $p
    }
    function script:New-FakeModule([string]$Name, [int64]$Base, [int64]$Size) {
        [pscustomobject]@{ ModuleName = $Name; BaseAddress = [IntPtr]$Base; ModuleMemorySize = [int]$Size }
    }
    function script:New-Entry([string]$Name, [int64]$Base, [int64]$Size) {
        [pscustomobject]@{ Name = $Name; Base = $Base; Size = $Size }
    }
}

AfterAll {
    if ($script:tmpDir -and (Test-Path -LiteralPath $script:tmpDir)) {
        Remove-Item -LiteralPath $script:tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'S22#13 Test-TcpkThreadStart: WOW64 target read from a 64-bit host' {

    Context 'real cmdlet, Win32 primitives faked in a child host' -Skip:(-not $script:is64) {
        BeforeAll {
            $ts = Invoke-WowScenario -Cmdlet 'ThreadStart' -Scenario 'wow64', 'unreadable', 'unknown-bitness', 'native'
            $script:tsWow     = $ts['wow64']
            $script:tsUnread  = $ts['unreadable']
            $script:tsUnknown = $ts['unknown-bitness']
            $script:tsNative  = $ts['native']
        }

        It 'does not call threads in 32-bit ntdll and kernel32 unbacked' {
            @($script:tsWow | Where-Object RuleId -eq 'thread.unbacked-start').Count | Should -Be 0
        }

        It 'skips instead of guessing when the 32-bit module list cannot be read' {
            @($script:tsUnread | Where-Object RuleId -eq 'thread.unbacked-start').Count | Should -Be 0
            $sk = @($script:tsUnread | Where-Object { $_.RuleId -eq 'thread-start.unavailable' -and $_.Confidence -eq 'Skipped' })
            $sk.Count | Should -Be 1
            $sk[0].Evidence | Should -Match '32-bit'
        }

        It 'skips when the module list is the 64-bit stub view and the bitness probe failed' {
            @($script:tsUnknown | Where-Object RuleId -eq 'thread.unbacked-start').Count | Should -Be 0
            @($script:tsUnknown | Where-Object { $_.RuleId -eq 'thread-start.unavailable' -and $_.Confidence -eq 'Skipped' }).Count |
                Should -Be 1
        }

        It 'still reports a genuinely unbacked thread in a native 64-bit target' {
            $u = @($script:tsNative | Where-Object RuleId -eq 'thread.unbacked-start')
            $u.Count | Should -Be 1
            $u[0].Severity | Should -Be 'MEDIUM'
            $u[0].Confidence | Should -Be 'Confirmed'
            $u[0].Evidence | Should -Match 'addrs=0x1F000001000'
        }
    }

    Context 'Get-TcpkProcessModuleList' {

        It 'reads a WOW64 target through the extended list on a 64-bit host' -Skip:(-not $script:is64) {
            Mock -ModuleName TCPK Get-TcpkWow64State { 1 }
            Mock -ModuleName TCPK Get-TcpkModuleListEx {
                New-Entry 'app32.exe' 0x00400000 0x20000
                New-Entry 'ntdll.dll' 0x7FFC10000000 0x1F8000
                New-Entry 'wow64.dll' 0x7FFC0F000000 0x59000
                New-Entry 'ntdll.dll' 0x77A00000 0x1A3000
                New-Entry 'kernel32.dll' 0x76E00000 0xF0000
            }
            $p = New-FakeProcess -Id 4242 -Modules @(
                (New-FakeModule 'app32.exe' 0x00400000 0x20000)
                (New-FakeModule 'ntdll.dll' 0x7FFC10000000 0x1F8000)
                (New-FakeModule 'wow64.dll' 0x7FFC0F000000 0x59000)
            )
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeTrue
            $ml.Source | Should -Be 'EnumProcessModulesEx'
            @($ml.Modules).Count | Should -Be 5
            @($ml.Modules | Where-Object { $_.Name -eq 'kernel32.dll' }).Count | Should -Be 1
            $k = @($ml.Modules | Where-Object { $_.Name -eq 'kernel32.dll' })[0]
            $k.Start | Should -Be 0x76E00000
            $k.End | Should -Be (0x76E00000 + 0xF0000)
            Should -Invoke -ModuleName TCPK Get-TcpkModuleListEx -Times 1 -Exactly
        }

        It 'marks the list incomplete when the extended list is unreadable' -Skip:(-not $script:is64) {
            Mock -ModuleName TCPK Get-TcpkWow64State { 1 }
            Mock -ModuleName TCPK Get-TcpkModuleListEx { }
            $p = New-FakeProcess -Id 4242 -Modules @(
                (New-FakeModule 'app32.exe' 0x00400000 0x20000)
                (New-FakeModule 'ntdll.dll' 0x7FFC10000000 0x1F8000)
                (New-FakeModule 'wow64.dll' 0x7FFC0F000000 0x59000)
            )
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeFalse
            $ml.Reason | Should -Match '32-bit'
        }

        # The stub-view check goes by module names only, so it runs on every host. The
        # addresses stay below 0x80000000 because [IntPtr] of anything wider throws
        # OverflowException in a 32-bit host.
        It 'marks the 64-bit stub view incomplete even when the bitness probe failed' {
            Mock -ModuleName TCPK Get-TcpkWow64State { -1 }
            Mock -ModuleName TCPK Get-TcpkModuleListEx { }
            $p = New-FakeProcess -Id 4242 -Modules @(
                (New-FakeModule 'app32.exe' 0x00400000 0x20000)
                (New-FakeModule 'ntdll.dll' 0x7FFC1000 0x1F8000)
                (New-FakeModule 'wow64.dll' 0x7FFA0000 0x59000)
                (New-FakeModule 'wow64cpu.dll' 0x77100000 0xA000)
            )
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeFalse
            $ml.Reason | Should -Match 'wow64'
        }

        # 64-bit host only: it is the bitness probe of a 64-bit host that is under test, and
        # the native 64-bit addresses above 4 GB must come through unchanged.
        It 'keeps Process.Modules for a native target and never calls the extended list' -Skip:(-not $script:is64) {
            Mock -ModuleName TCPK Get-TcpkWow64State { 0 }
            Mock -ModuleName TCPK Get-TcpkModuleListEx { throw 'must not be called' }
            $p = New-FakeProcess -Id 4242 -Modules @(
                (New-FakeModule 'app64.exe' 0x7FF600000000 0x30000)
                (New-FakeModule 'ntdll.dll' 0x7FFC10000000 0x1F8000)
                (New-FakeModule 'kernel32.dll' 0x7FFC0E000000 0xC0000)
            )
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeTrue
            $ml.Source | Should -Be 'Process.Modules'
            @($ml.Modules).Count | Should -Be 3
            @($ml.Modules | Where-Object { $_.Name -eq 'app64.exe' })[0].Start | Should -Be 0x7FF600000000
            Should -Invoke -ModuleName TCPK Get-TcpkWow64State -Times 1 -Exactly
            Should -Invoke -ModuleName TCPK Get-TcpkModuleListEx -Times 0 -Exactly
        }

        It 'marks an unreadable module list incomplete' {
            Mock -ModuleName TCPK Get-TcpkWow64State { 0 }
            $p = [pscustomobject]@{ Id = 4242; Name = 'fake' }
            $p | Add-Member -MemberType ScriptProperty -Name Modules -Value { throw 'Access is denied' }
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeFalse
            @($ml.Modules).Count | Should -Be 0
        }
    }

    Context 'live 32-bit process on Windows' -Skip:(-not $script:wowLive) {
        BeforeAll {
            $exe = Join-Path $env:windir 'SysWOW64\cmd.exe'
            $script:live32 = Start-Process -FilePath $exe -ArgumentList '/k' -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 2
        }
        AfterAll {
            if ($script:live32) { try { Stop-Process -Id $script:live32.Id -Force -ErrorAction SilentlyContinue } catch { } }
        }

        It 'reads the 32-bit DLLs of the WOW64 target' {
            $p = Get-Process -Id $script:live32.Id
            $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
            $ml.Complete | Should -BeTrue
            $ml.Source | Should -Be 'EnumProcessModulesEx'
            @($ml.Modules | Where-Object { $_.Name -eq 'kernel32.dll' }).Count | Should -BeGreaterThan 0
        }

        It 'reports no MEDIUM unbacked thread for a clean 32-bit cmd.exe' {
            $r = @(Test-TcpkThreadStart -ProcessId $script:live32.Id |
                Where-Object { $_.RuleId -eq 'thread.unbacked-start' -and $_.Severity -ne 'INFO' })
            $r.Count | Should -Be 0
        }
    }
}

Describe 'S22#14 Test-TcpkMemoryRegions: JIT detection in a WOW64 target from a 64-bit host' {

    Context 'real cmdlet, Win32 primitives faked in a child host' -Skip:(-not $script:is64) {
        BeforeAll {
            $mr = Invoke-WowScenario -Cmdlet 'MemoryRegions' -Scenario 'wow64-jit', 'unreadable', 'wow64', 'native'
            $script:mrJit    = $mr['wow64-jit']
            $script:mrUnread = $mr['unreadable']
            $script:mrWow    = $mr['wow64']
            $script:mrNative = $mr['native']
        }

        It 'sees clr.dll in a 32-bit .NET target and rates its RWX pages INFO' {
            $rwx = @($script:mrJit | Where-Object RuleId -eq 'memregion.rwx')
            $rwx.Count | Should -Be 1
            $rwx[0].Severity | Should -Be 'INFO'
            $rwx[0].Evidence | Should -Match 'jit=clr\.dll'
            $rwx[0].Description | Should -Not -Match 'No JIT runtime was detected'
            @($script:mrJit | Where-Object RuleId -eq 'memregion.private-exec')[0].Severity | Should -Be 'INFO'
        }

        It 'does not rate HIGH or claim "no JIT" when the 32-bit module list is unreadable' {
            $rwx = @($script:mrUnread | Where-Object RuleId -eq 'memregion.rwx')
            $rwx.Count | Should -Be 1
            $rwx[0].Severity | Should -Not -Be 'HIGH'
            $rwx[0].Confidence | Should -Be 'Inferred'
            $rwx[0].Evidence | Should -Match 'jit=unknown'
            $rwx[0].Description | Should -Not -Match 'No JIT runtime was detected'
            $pe = @($script:mrUnread | Where-Object RuleId -eq 'memregion.private-exec')
            $pe[0].Severity | Should -Not -Be 'MEDIUM'
            $pe[0].Confidence | Should -Be 'Inferred'
        }

        It 'still rates RWX HIGH in a 32-bit native target whose full module list has no JIT' {
            $rwx = @($script:mrWow | Where-Object RuleId -eq 'memregion.rwx')
            $rwx[0].Severity | Should -Be 'HIGH'
            $rwx[0].Confidence | Should -Be 'Confirmed'
            $rwx[0].Evidence | Should -Match 'jit=none'
        }

        It 'still rates RWX HIGH in a native 64-bit target with no JIT' {
            $rwx = @($script:mrNative | Where-Object RuleId -eq 'memregion.rwx')
            $rwx[0].Severity | Should -Be 'HIGH'
            $rwx[0].Confidence | Should -Be 'Confirmed'
        }
    }

    Context 'live 32-bit .NET process on Windows' -Skip:(-not $script:wowLive) {
        BeforeAll {
            $exe = Join-Path $env:windir 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
            $script:live32ps = Start-Process -FilePath $exe -ArgumentList '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 120' -WindowStyle Hidden -PassThru
            # Wait for the CLR to load in the child before reading it.
            $deadline = (Get-Date).AddSeconds(20)
            while ((Get-Date) -lt $deadline) {
                $p = Get-Process -Id $script:live32ps.Id -ErrorAction SilentlyContinue
                if (-not $p) { break }
                $ml = & (Get-Module TCPK) { param($x) Get-TcpkProcessModuleList -Process $x } $p
                if (@($ml.Modules | Where-Object { $_.Name -eq 'clr.dll' }).Count) { break }
                Start-Sleep -Milliseconds 500
            }
        }
        AfterAll {
            if ($script:live32ps) { try { Stop-Process -Id $script:live32ps.Id -Force -ErrorAction SilentlyContinue } catch { } }
        }

        It 'reports the 32-bit CLR as the JIT runtime and never rates RWX HIGH' {
            $r = @(Test-TcpkMemoryRegions -ProcessId $script:live32ps.Id -NoEntropy)
            $sum = @($r | Where-Object RuleId -eq 'memregion.summary')
            $sum.Count | Should -Be 1
            $sum[0].Evidence | Should -Match 'jit=[^;]*clr\.dll'
            foreach ($f in ($r | Where-Object RuleId -eq 'memregion.rwx')) { $f.Severity | Should -Not -Be 'HIGH' }
        }
    }
}

Describe 'Get-TcpkProcessModulePaths: files of the modules, for the checks of where they came from' {

    BeforeAll {
        function script:New-PathModule([string]$Path, [int64]$Base) {
            [pscustomobject]@{ FileName = $Path; BaseAddress = [IntPtr]$Base }
        }
        function script:Get-Paths($Process) { & (Get-Module TCPK) { param($x) Get-TcpkProcessModulePaths -Process $x } $Process }
        $script:stub32 = @(
            (New-PathModule 'C:\App\app32.exe' 0x00400000)
            (New-PathModule 'C:\Windows\SYSTEM32\ntdll.dll' 0x7FFC1000)
            (New-PathModule 'C:\Windows\System32\wow64.dll' 0x7FFA0000)
        )
    }

    It 'has a reader that compiles' {
        & (Get-Module TCPK) { if (-not ('Tcpk.ModulePathReader' -as [type])) { Add-Type -TypeDefinition $script:TcpkModulePathSrc -ErrorAction Stop } }
        ('Tcpk.ModulePathReader' -as [type]) | Should -Not -BeNullOrEmpty
    }

    It 'reads the 32-bit modules of a WOW64 target, each path once' -Skip:(-not $script:is64) {
        Mock -ModuleName TCPK Get-TcpkWow64State { 1 }
        Mock -ModuleName TCPK Get-TcpkModulePathListEx {
            foreach ($e in @(@('C:\App\app32.exe', 0x400000), @('C:\Windows\SYSTEM32\ntdll.dll', 0x7FFC1000), @('C:\Windows\System32\wow64.dll', 0x7FFA0000),
                    @('C:\APP\app32.exe', 0x400000), @('C:\Windows\System32\KERNEL32.DLL', 0x76E00000), @('', 0x70000000), @('C:\App\plug.dll', 0x71000000))) {
                [pscustomobject]@{ Path = $e[0]; Base = [long]$e[1] }
            }
        }
        Mock -ModuleName TCPK Get-TcpkModuleDeviceNames { foreach ($a in $Address) { "\Device\HarddiskVolume3\at-$($a.ToString('x'))" } }
        $r = Get-Paths (New-FakeProcess -Id 4242 -Modules $script:stub32)
        $r.Complete | Should -BeTrue
        $r.Source | Should -Be 'EnumProcessModulesEx'
        $r.Wow64 | Should -Be 1
        $r.NoPath | Should -Be 1
        $r.Modules.Name | Should -Be @('app32.exe', 'ntdll.dll', 'wow64.dll', 'KERNEL32.DLL', 'plug.dll')
        # The name belongs to the module at that address, also after one that was left out.
        $r.Modules[4].Device | Should -Be '\Device\HarddiskVolume3\at-71000000'
    }

    It 'returns what Process.Modules has and calls it incomplete when the full list failed' -Skip:(-not $script:is64) {
        Mock -ModuleName TCPK Get-TcpkWow64State { 1 }
        Mock -ModuleName TCPK Get-TcpkModulePathListEx { }
        Mock -ModuleName TCPK Get-TcpkModuleDeviceNames { }
        $r = Get-Paths (New-FakeProcess -Id 4242 -Modules $script:stub32)
        $r.Complete | Should -BeFalse
        $r.Source | Should -Be 'Process.Modules'
        @($r.Modules).Count | Should -Be 3
        $r.Reason | Should -Match '32-bit DLLs are missing'
        $r.Modules[0].Device | Should -Be ''
    }

    It 'does not use device names that do not match the list' {
        Mock -ModuleName TCPK Get-TcpkWow64State { 0 }
        Mock -ModuleName TCPK Get-TcpkModuleDeviceNames { '\Device\Mup\a\b\c.dll' }
        $r = Get-Paths (New-FakeProcess -Id 4242 -Modules @((New-PathModule 'C:\App\a.exe' 0x400000), (New-PathModule 'C:\App\b.dll' 0x500000)))
        $r.Modules.Device | Should -Be @('', '')
    }

    It 'is incomplete, with a reason, for <Case>' -ForEach @(
        @{ Case = 'a refused list'; Refused = $true }
        @{ Case = 'a list that is empty'; Refused = $false }
    ) {
        Mock -ModuleName TCPK Get-TcpkWow64State { 0 }
        $x = [pscustomobject]@{ Id = 4242; Name = 'fake' }
        if ($Refused) { $x | Add-Member -MemberType ScriptProperty -Name Modules -Value { throw 'Access is denied' } }
        $r = Get-Paths $x
        $r.Complete | Should -BeFalse
        @($r.Modules).Count | Should -Be 0
        $r.Reason | Should -Match 'could not be read'
    }

    It 'takes no current directory that is not a rooted path' -Skip:($script:isWin) {
        # Off Windows the reader is not called at all.
        & (Get-Module TCPK) { Get-TcpkProcessCurrentDirectory -ProcessId 4242 -Wow64 0 } | Should -Be ''
        & (Get-Module TCPK) { Get-TcpkProcessOwnerSid -ProcessId 4242 } | Should -Be ''
    }

    Context 'live <Bits>-bit process on Windows' -Skip:(-not $script:wowLive) -ForEach @(@{ Bits = 32; Dir = 'SysWOW64' }, @{ Bits = 64; Dir = 'System32' }) {
        BeforeAll {
            $script:liveCwd = Join-Path $script:tmpDir "cwd$Bits"
            New-Item -ItemType Directory -Path $script:liveCwd -Force | Out-Null
            $script:liveCmd = Start-Process -FilePath (Join-Path $env:windir "$Dir\cmd.exe") -ArgumentList '/k' -WorkingDirectory $script:liveCwd -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 2
            $script:livePaths = Get-Paths (Get-Process -Id $script:liveCmd.Id)
        }
        AfterAll {
            if ($script:liveCmd) { try { Stop-Process -Id $script:liveCmd.Id -Force -ErrorAction SilentlyContinue; $script:liveCmd.WaitForExit(5000) | Out-Null } catch { } }
        }
        It 'lists kernel32.dll by path and the device behind every module' {
            $script:livePaths.Complete | Should -BeTrue
            $k = @($script:livePaths.Modules | Where-Object { $_.Name -eq 'kernel32.dll' })
            $k.Count | Should -Be 1
            $k[0].Device | Should -Match "(?i)\\$Dir\\kernel32\.dll$"
            @($script:livePaths.Modules | Where-Object { $_.Device -notlike '\Device\*' }).Count | Should -Be 0
        }
        It 'reads its current directory and its account' {
            $d = & (Get-Module TCPK) { param($i, $w) Get-TcpkProcessCurrentDirectory -ProcessId $i -Wow64 $w } $script:liveCmd.Id $script:livePaths.Wow64
            # The end only: the temp folder can have a short name.
            $d | Should -BeLike "*\cwd$Bits\"
            $s = & (Get-Module TCPK) { param($i) Get-TcpkProcessOwnerSid -ProcessId $i } $script:liveCmd.Id
            $s | Should -Be ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        }
        It 'gives nothing above INFO for a clean cmd.exe' {
            @(Test-TcpkLoadedModulePaths -ProcessId $script:liveCmd.Id | Where-Object { "$($_.Severity)" -ne 'INFO' }) | Should -BeNullOrEmpty
        }
    }
}
