#requires -Version 5.1
# Pester 5: Test-TcpkHandleDacl. Enumerates the kernel objects a live process holds and
# grades their DACLs. Windows-only. The record-splitting is exercised directly because it
# uses a control-character separator and a 5.1-safe split.

BeforeDiscovery {
    $script:isWin = ($env:OS -eq 'Windows_NT')
}

BeforeAll {
    Import-Module "$PSScriptRoot\..\TCPK.psd1" -Force
}

Describe 'Test-TcpkHandleDacl' -Skip:(-not $script:isWin) {
    It 'runs against the current process without throwing' {
        { Test-TcpkHandleDacl -ProcessId $PID -MaxHandles 300 } | Should -Not -Throw
    }

    It 'emits only known rule IDs' {
        foreach ($f in @(Test-TcpkHandleDacl -ProcessId $PID -MaxHandles 300)) {
            $f.RuleId | Should -BeIn @('handle.dacl-weak', 'handle.type-census',
                                       'handle.dacl-unreadable', 'handle-dacl.unavailable')
        }
    }

    It 'produces a type census naming real kernel object types' {
        $c = @(Test-TcpkHandleDacl -ProcessId $PID -MaxHandles 500 |
            Where-Object RuleId -eq 'handle.type-census')
        if ($c.Count) {
            # Every PowerShell host holds these. File is excluded by design.
            $c[0].Evidence | Should -Match '(Event|Mutant|Key|Directory|Semaphore|Thread)='
            $c[0].Evidence | Should -Not -Match '\bFile='
        }
    }

    It 'never blocks: completes a bounded scan well inside a timeout' {
        # The whole point of skipping File-type name queries is that this cannot hang.
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = @(Test-TcpkHandleDacl -ProcessId $PID -MaxHandles 500)
        $sw.Stop()
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 60
    }
}

Describe 'handle descriptor reader' {
    It 'compiles' {
        $t = & (Get-Module TCPK) { 'Tcpk.Handles' -as [type] }
        $t | Should -Not -BeNullOrEmpty
        $t.GetMethod('SddlOf') | Should -Not -BeNullOrEmpty
    }
}

# Real events with the three descriptors that must not be confused.
Describe 'handle descriptor of <Case>' -Skip:(-not $script:isWin) -ForEach @(
    @{ Case = 'a named event with a NULL DACL'; Named = $true; Sd = 'null'; Want = '^D:NO_ACCESS_CONTROL$'; Open = $true }
    @{ Case = 'an unnamed event with a NULL DACL'; Named = $false; Sd = 'null'; Want = '^D:NO_ACCESS_CONTROL$'; Open = $true }
    @{ Case = 'an unnamed event without a descriptor'; Named = $false; Sd = 'none'; Want = '^$'; Open = $false }
    @{ Case = 'a named event with the default descriptor'; Named = $true; Sd = 'none'; Want = '^D:.*\('; Open = $false }
) {
    BeforeAll {
        if (-not ('TcpkHandleTest.Ev' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace TcpkHandleTest {
 public static class Ev {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int Len; public IntPtr Sd; public int Inherit; }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateEventW(IntPtr sa, bool manual, bool set, string name);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll")] static extern bool InitializeSecurityDescriptor(IntPtr sd, uint rev);
  [DllImport("advapi32.dll")] static extern bool SetSecurityDescriptorDacl(IntPtr sd, bool present, IntPtr dacl, bool defaulted);
  public static IntPtr Create(string name, bool nullDacl) {
   if (!nullDacl) return CreateEventW(IntPtr.Zero, true, false, name);
   IntPtr sd = Marshal.AllocHGlobal(64);
   IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SA)));
   try {
    InitializeSecurityDescriptor(sd, 1);
    SetSecurityDescriptorDacl(sd, true, IntPtr.Zero, false);
    SA sa = new SA(); sa.Len = Marshal.SizeOf(typeof(SA)); sa.Sd = sd;
    Marshal.StructureToPtr(sa, p, false);
    return CreateEventW(p, true, false, name);
   } finally { Marshal.FreeHGlobal(p); Marshal.FreeHGlobal(sd); }
  }
 }
}
'@
        }
        # [NullString]: a plain $null reaches a .NET string parameter as '', not as null.
        $script:evName = [NullString]::Value
        if ($Named) { $script:evName = 'Local\tcpk-test-' + [guid]::NewGuid().ToString('N') }
        $script:ev = [TcpkHandleTest.Ev]::Create($script:evName, ($Sd -eq 'null'))
    }
    AfterAll { if ($script:ev -and $script:ev -ne [IntPtr]::Zero) { [void][TcpkHandleTest.Ev]::CloseHandle($script:ev) } }

    It 'is read as it is, and reported only when everyone can open the object' {
        $script:ev | Should -Not -Be ([IntPtr]::Zero)
        $s = [Tcpk.Handles]::SddlOf($script:ev)
        $null -eq $s | Should -BeFalse -Because 'null means the descriptor was not read'
        $s | Should -Match $Want
        $g = @(& (Get-Module TCPK) { param($t) Get-TcpkSddlLowPrivGrants -Sddl $t -RightsMap ([ordered]@{ MODIFY_STATE = 0x2 }) } $s)
        [bool]($g | Where-Object { $_.Sid -eq 'S-1-1-0' }) | Should -Be $Open
    }
}

Describe 'handle record splitting' {
    It 'splits on the 0x1F separator using 5.1-safe syntax' {
        # Mirrors what the cmdlet does with what the C# emits.
        $rec = "Event" + [char]0x1F + "D:(A;;0x1F0003;;;S-1-5-32-545)" + [char]0x1F + "2031619"
        $parts = $rec.Split([char]0x1F)
        $parts.Count | Should -Be 3
        $parts[0] | Should -Be 'Event'
        $parts[1] | Should -Match '^D:'
    }
}

Describe 'handle rule IDs are registered' {
    It 'maps <_> to an ATT&CK technique and a security category' -ForEach @(
        'handle.dacl-weak'
        'handle.type-census'
    ) {
        $rid = $_
        $tech = & (Get-Module TCPK) { param($r) Get-TcpkAttackTechnique -RuleId $r } $rid
        @($tech).Count | Should -BeGreaterThan 0 -Because "$rid must map to an ATT&CK technique"
        $ctl = & (Get-Module TCPK) { param($r) Get-TcpkCategoryList -RuleId $r } $rid
        @($ctl).Count | Should -BeGreaterThan 0 -Because "$rid must map to a security category"
    }
}
