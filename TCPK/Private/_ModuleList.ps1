# Module list of a live process, correct for 32-bit (WOW64) targets.
#
# Why this exists: on Windows PowerShell 5.1, Process.Modules is built on EnumProcessModules.
# From a 64-bit host against a WOW64 target that returns the 64-bit view only: the exe,
# ntdll.dll and the wow64 stubs (wow64.dll, wow64win.dll, wow64cpu.dll). Every 32-bit DLL
# is missing, clr.dll and jvm.dll included. A check that compares addresses against that
# list, or looks for a JIT runtime in it, gets a wrong answer it cannot tell is wrong.
# EnumProcessModulesEx with LIST_MODULES_ALL returns both views, so a WOW64 target is read
# through it on both editions and the result does not depend on the host.
#
# New type name on purpose: a type already loaded in a session cannot be redefined.

$script:TcpkModuleListExSrc = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace Tcpk {
 public class ModuleListEntry {
  public string Name;
  public long Base;
  public long Size;
 }
 public static class ModuleListEx {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool inh, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsWow64Process(IntPtr h, out bool wow);
  [DllImport("psapi.dll", SetLastError=true)] static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods, int cb, out int needed, uint filter);
  [DllImport("psapi.dll", SetLastError=true)] static extern bool GetModuleInformation(IntPtr h, IntPtr mod, out MODULEINFO mi, int cb);
  [DllImport("psapi.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="GetModuleBaseNameW")] static extern int GetModuleBaseName(IntPtr h, IntPtr mod, StringBuilder name, int size);

  [StructLayout(LayoutKind.Sequential)] struct MODULEINFO { public IntPtr lpBaseOfDll; public uint SizeOfImage; public IntPtr EntryPoint; }

  const uint PROCESS_VM_READ = 0x0010;
  const uint PROCESS_QUERY_INFORMATION = 0x0400;
  const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
  const uint LIST_MODULES_ALL = 0x03;

  // 1 = WOW64, 0 = native, -1 = cannot tell. LIMITED first: it is granted on more processes.
  public static int IsWow64(int pid) {
     IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
     if (h == IntPtr.Zero) h = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
     if (h == IntPtr.Zero) return -1;
     try {
        bool wow;
        if (!IsWow64Process(h, out wow)) return -1;
        return wow ? 1 : 0;
     } catch {
        return -1;
     } finally {
        CloseHandle(h);
     }
  }

  // Every module, 32-bit and 64-bit, of the process. null when the list cannot be read.
  // Read-only: query and VM_READ rights, the same ones Process.Modules asks for.
  public static ModuleListEntry[] Enumerate(int pid) {
     IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
     if (h == IntPtr.Zero) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid);
     if (h == IntPtr.Zero) return null;
     try {
        IntPtr[] mods = new IntPtr[512];
        int needed = 0;
        bool ok = false;
        // The loader list can change mid-call (ERROR_PARTIAL_COPY), and a list longer than
        // the buffer needs a second pass, so allow a few tries.
        for (int attempt = 0; attempt < 5 && !ok; attempt++) {
           if (!EnumProcessModulesEx(h, mods, mods.Length * IntPtr.Size, out needed, LIST_MODULES_ALL)) continue;
           int n = needed / IntPtr.Size;
           if (n <= mods.Length) { ok = true; }
           else { mods = new IntPtr[n + 64]; }
        }
        if (!ok) return null;
        int count = needed / IntPtr.Size;
        List<ModuleListEntry> list = new List<ModuleListEntry>();
        for (int i = 0; i < count; i++) {
           MODULEINFO mi;
           if (!GetModuleInformation(h, mods[i], out mi, Marshal.SizeOf(typeof(MODULEINFO)))) continue;
           StringBuilder sb = new StringBuilder(260);
           GetModuleBaseName(h, mods[i], sb, sb.Capacity);
           ModuleListEntry e = new ModuleListEntry();
           e.Name = sb.ToString();
           e.Base = mi.lpBaseOfDll.ToInt64();
           e.Size = (long)mi.SizeOfImage;
           list.Add(e);
        }
        return list.ToArray();
     } catch {
        return null;
     } finally {
        CloseHandle(h);
     }
  }
 }
}
'@

if (-not ('Tcpk.ModuleListEx' -as [type])) {
    try { Add-Type -TypeDefinition $script:TcpkModuleListExSrc -ErrorAction Stop } catch { }
}

# 1 = WOW64 target, 0 = native, -1 = cannot tell. Kept as a wrapper so tests can mock it.
function Get-TcpkWow64State {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId)
    if (-not ('Tcpk.ModuleListEx' -as [type])) { return -1 }
    $w = -1
    try { $w = [int][Tcpk.ModuleListEx]::IsWow64($ProcessId) } catch { $w = -1 }
    return $w
}

# Raw EnumProcessModulesEx(LIST_MODULES_ALL) entries (Name, Base, Size). Writes nothing on
# failure rather than $null, so @(...) around the call is empty instead of holding one null.
function Get-TcpkModuleListEx {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId)
    if (-not ('Tcpk.ModuleListEx' -as [type])) { return }
    $arr = $null
    try { $arr = [Tcpk.ModuleListEx]::Enumerate($ProcessId) } catch { $arr = $null }
    if ($null -eq $arr) { return }
    foreach ($e in $arr) { $e }
}

function Get-TcpkProcessModuleList {
<#
Module ranges of a live process: Modules is a list of { Name, Start, End }.

Complete is $false when the list cannot be trusted as the whole picture, and Reason says
why: it could not be read at all, or the target is WOW64 and only its 64-bit view came
back. A caller must not read absence from an incomplete list (no JIT, no backing module).
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][object]$Process)

    $res = [pscustomobject]@{
        Modules  = @()
        Complete = $true
        Source   = 'Process.Modules'
        Wow64    = -1
        Reason   = ''
    }
    if ($null -eq $Process) {
        $res.Complete = $false
        $res.Reason = 'No process object.'
        return $res
    }

    $procId = 0
    try { $procId = [int]$Process.Id } catch { $procId = 0 }

    # Only a 64-bit host needs this. A 32-bit host already sees a WOW64 target's 32-bit view,
    # and cannot read a 64-bit target at all.
    if ([IntPtr]::Size -eq 8 -and $procId) {
        $res.Wow64 = Get-TcpkWow64State -ProcessId $procId
    }

    $acc = New-Object 'System.Collections.Generic.List[object]'
    if ($res.Wow64 -eq 1) {
        $res.Source = 'EnumProcessModulesEx'
        foreach ($e in @(Get-TcpkModuleListEx -ProcessId $procId)) {
            if ($null -eq $e) { continue }
            $b = [int64]0; $sz = [int64]0
            try { $b = [int64]$e.Base; $sz = [int64]$e.Size } catch { $b = 0 }
            if ($b -le 0 -or $sz -le 0) { continue }
            $acc.Add([pscustomobject]@{ Name = "$($e.Name)"; Start = $b; End = ($b + $sz) })
        }
    } else {
        try {
            foreach ($m in $Process.Modules) {
                # 0 is the "unusable" sentinel, set in the catch and tested after, so no loop
                # flow control runs from inside a catch block.
                $b = 0
                try { $b = $m.BaseAddress.ToInt64() } catch { $b = 0 }
                # On a 32-bit host ToInt64 sign-extends an address above 2 GB.
                if ([IntPtr]::Size -eq 4 -and $b -lt 0) { $b = $b + 4294967296 }
                $sz = 0
                try { $sz = [int64]$m.ModuleMemorySize } catch { $sz = 0 }
                if ($b -le 0 -or $sz -le 0) { continue }
                $acc.Add([pscustomobject]@{ Name = "$($m.ModuleName)"; Start = $b; End = ($b + $sz) })
            }
        } catch { }
    }
    $res.Modules = $acc.ToArray()

    $res.Reason = Get-TcpkModuleListGap -Name @($res.Modules | ForEach-Object { "$($_.Name)" }) -Wow64 $res.Wow64
    $res.Complete = (-not $res.Reason)
    return $res
}

# Why a list of module names is not the whole picture, '' when nothing speaks against it.
function Get-TcpkModuleListGap {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Name, [int]$Wow64 = -1)
    $names = @($Name | ForEach-Object { "$_".ToLowerInvariant() })
    if ($names.Count -eq 0) {
        if ($Wow64 -eq 1) {
            return 'Target is a 32-bit (WOW64) process and its 32-bit module list could not be read from this 64-bit host (EnumProcessModulesEx failed: access denied, process exiting, or protected).'
        }
        return 'The module list could not be read (access denied, process exiting, or protected).'
    }
    # wow64.dll is only mapped in a WOW64 process, and every Win32 process has a kernel32.dll.
    # One without the other is the 64-bit stub view, whatever the bitness probe said: the
    # 32-bit DLLs are missing.
    if (($names -contains 'wow64.dll') -and -not ($names -contains 'kernel32.dll')) {
        return 'The module list holds only the 64-bit WOW64 layer of this 32-bit process (wow64.dll and no kernel32.dll); its 32-bit DLLs are missing from it.'
    }
    return ''
}

# =====================================================================================
# Full paths. Get-TcpkProcessModuleList above gives names and address ranges; the checks of
# where a module came from need the file. Another type name, for the reason given at the top.
# =====================================================================================
#
#   Modules           GetModuleFileNameEx for every module of EnumProcessModulesEx(ALL)
#   Devices           GetMappedFileName: the file behind a mapped module as the kernel knows it,
#                     '\Device\HarddiskVolume3\...' or '\Device\Mup\server\share\...'. A drive letter
#                     means something only in the logon session that mapped it, and a local path
#                     can lead to a share through a link. The device name is free of both.
#   CurrentDirectory  ProcessParameters.CurrentDirectory of the PEB. A 32-bit process keeps the
#                     live value in its 32-bit PEB (ProcessWow64Information). The offsets are those
#                     every 64-bit and 32-bit Windows since Vista uses; they are not documented.
#   TokenUser         SID of the account the process token belongs to
# All of them open the process for query and VM_READ (TokenUser: limited query) and only read.

$script:TcpkModulePathSrc = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace Tcpk {
 public class ModulePathEntry {
  public string Path;
  public long Base;
 }
 public static class ModulePathReader {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool inh, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
  [DllImport("psapi.dll", SetLastError=true)] static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods, int cb, out int needed, uint filter);
  [DllImport("psapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern int GetModuleFileNameExW(IntPtr h, IntPtr mod, StringBuilder name, int size);
  [DllImport("psapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern int GetMappedFileNameW(IntPtr h, IntPtr addr, StringBuilder name, int size);
  [DllImport("ntdll.dll", EntryPoint="NtQueryInformationProcess")] static extern int QueryBasic(IntPtr h, int cls, ref PBI info, int len, out int ret);
  [DllImport("ntdll.dll", EntryPoint="NtQueryInformationProcess")] static extern int QueryPointer(IntPtr h, int cls, ref IntPtr info, int len, out int ret);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr proc, uint acc, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr tok, int cls, IntPtr buf, int len, out int ret);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr text);

  [StructLayout(LayoutKind.Sequential)] struct PBI {
   public IntPtr ExitStatus; public IntPtr PebBaseAddress; public IntPtr AffinityMask;
   public IntPtr BasePriority; public IntPtr UniqueProcessId; public IntPtr InheritedFromUniqueProcessId;
  }

  const uint QUERY_AND_READ = 0x0400 | 0x0010;   // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
  const uint QUERY_LIMITED = 0x1000;             // PROCESS_QUERY_LIMITED_INFORMATION
  const int MAX_NAME = 32768;

  public static ModulePathEntry[] Modules(int pid) {
     IntPtr h = OpenProcess(QUERY_AND_READ, false, pid);
     if (h == IntPtr.Zero) return null;
     try {
        IntPtr[] mods = new IntPtr[512];
        int needed = 0;
        bool ok = false;
        // The loader list can change during the call, and a longer list needs a second pass.
        for (int attempt = 0; attempt < 5 && !ok; attempt++) {
           if (!EnumProcessModulesEx(h, mods, mods.Length * IntPtr.Size, out needed, 0x03)) continue;
           int n = needed / IntPtr.Size;
           if (n <= mods.Length) ok = true;
           else mods = new IntPtr[n + 64];
        }
        if (!ok) return null;
        List<ModulePathEntry> list = new List<ModulePathEntry>();
        StringBuilder sb = new StringBuilder(MAX_NAME);
        for (int i = 0; i < needed / IntPtr.Size; i++) {
           sb.Length = 0;
           int len = GetModuleFileNameExW(h, mods[i], sb, MAX_NAME);
           ModulePathEntry e = new ModulePathEntry();
           e.Path = len > 0 ? sb.ToString() : "";
           e.Base = mods[i].ToInt64();            // a module handle is its load address
           list.Add(e);
        }
        return list.ToArray();
     } finally { CloseHandle(h); }
  }

  // One name per address, "" where there is none.
  public static string[] Devices(int pid, long[] addresses) {
     string[] names = new string[addresses.Length];
     for (int i = 0; i < names.Length; i++) names[i] = "";
     IntPtr h = OpenProcess(QUERY_AND_READ, false, pid);
     if (h == IntPtr.Zero) return names;
     try {
        StringBuilder sb = new StringBuilder(MAX_NAME);
        for (int i = 0; i < names.Length; i++) {
           if (addresses[i] <= 0) continue;
           sb.Length = 0;
           // A 32-bit caller cannot hold an address above 2 GB in a signed IntPtr.
           IntPtr at = IntPtr.Size == 4 ? new IntPtr(unchecked((int)addresses[i])) : new IntPtr(addresses[i]);
           if (GetMappedFileNameW(h, at, sb, MAX_NAME) > 0) names[i] = sb.ToString();
        }
        return names;
     } finally { CloseHandle(h); }
  }

  static byte[] Read(IntPtr h, long addr, int size) {
     byte[] buf = new byte[size];
     IntPtr got;
     if (!ReadProcessMemory(h, new IntPtr(addr), buf, new IntPtr(size), out got) || got.ToInt64() != size) return null;
     return buf;
  }

  // For a 64-bit caller. null when it was not read.
  public static string CurrentDirectory(int pid, bool wow64) {
     if (IntPtr.Size != 8) return null;
     IntPtr h = OpenProcess(QUERY_AND_READ, false, pid);
     if (h == IntPtr.Zero) return null;
     try {
        int ret;
        long peb;
        if (wow64) {
           IntPtr p32 = IntPtr.Zero;
           if (QueryPointer(h, 26, ref p32, IntPtr.Size, out ret) != 0) return null;   // ProcessWow64Information
           peb = p32.ToInt64();
        } else {
           PBI pbi = new PBI();
           if (QueryBasic(h, 0, ref pbi, Marshal.SizeOf(typeof(PBI)), out ret) != 0) return null;   // ProcessBasicInformation
           peb = pbi.PebBaseAddress.ToInt64();
        }
        if (peb == 0) return null;
        byte[] b = Read(h, peb + (wow64 ? 0x10 : 0x20), wow64 ? 4 : 8);                // PEB.ProcessParameters
        if (b == null) return null;
        long pars = wow64 ? (long)BitConverter.ToUInt32(b, 0) : BitConverter.ToInt64(b, 0);
        if (pars == 0) return null;
        b = Read(h, pars + (wow64 ? 0x24 : 0x38), wow64 ? 8 : 16);                     // CurrentDirectory.DosPath
        if (b == null) return null;
        int len = BitConverter.ToUInt16(b, 0);
        long text = wow64 ? (long)BitConverter.ToUInt32(b, 4) : BitConverter.ToInt64(b, 8);
        if (len == 0 || (len % 2) != 0 || text == 0) return null;
        b = Read(h, text, len);
        if (b == null) return null;
        return Encoding.Unicode.GetString(b);
     } finally { CloseHandle(h); }
  }

  public static string TokenUser(int pid) {
     IntPtr h = OpenProcess(QUERY_LIMITED, false, pid);
     if (h == IntPtr.Zero) return null;
     IntPtr tok = IntPtr.Zero;
     IntPtr buf = IntPtr.Zero;
     try {
        if (!OpenProcessToken(h, 0x0008, out tok)) return null;                        // TOKEN_QUERY
        int len = 0;
        GetTokenInformation(tok, 1, IntPtr.Zero, 0, out len);                          // TokenUser
        if (len <= 0) return null;
        buf = Marshal.AllocHGlobal(len);
        if (!GetTokenInformation(tok, 1, buf, len, out len)) return null;
        IntPtr text;
        if (!ConvertSidToStringSidW(Marshal.ReadIntPtr(buf), out text)) return null;
        string s = Marshal.PtrToStringUni(text);
        LocalFree(text);
        return s;
     } finally {
        if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
        if (tok != IntPtr.Zero) CloseHandle(tok);
        CloseHandle(h);
     }
  }
 }
}
'@

# Compile the reader on first use, not at module load. $false off Windows.
function Initialize-TcpkModulePathType {
    [CmdletBinding()]
    param()
    if (-not (Test-TcpkIsWindows)) { return $false }
    if ('Tcpk.ModulePathReader' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition $script:TcpkModulePathSrc -ErrorAction Stop
        return $true
    } catch {
        Write-Verbose "module paths: interop not available: $($_.Exception.Message)"
        return $false
    }
}

# { Path; Base } of every 32-bit and 64-bit module. Writes nothing when the list was not read.
function Get-TcpkModulePathListEx {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId)
    if (-not (Initialize-TcpkModulePathType)) { return }
    $arr = $null
    try { $arr = [Tcpk.ModulePathReader]::Modules($ProcessId) } catch {
        Write-Verbose "module paths: PID ${ProcessId}: $($_.Exception.Message)"
    }
    foreach ($e in @($arr)) { if ($null -ne $e) { $e } }
}

# Device names of the files mapped at these addresses, in the same order, '' for one that was not
# read. Writes nothing when no name could be asked for.
function Get-TcpkModuleDeviceNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][long[]]$Address)
    if (-not (Initialize-TcpkModulePathType)) { return }
    try { foreach ($n in [Tcpk.ModulePathReader]::Devices($ProcessId, $Address)) { "$n" } } catch {
        Write-Verbose "module device names: PID ${ProcessId}: $($_.Exception.Message)"
    }
}

# Current directory of a process, '' when it was not read. -Wow64 is the answer of
# Get-TcpkWow64State; without one the right PEB is not known and nothing is read.
function Get-TcpkProcessCurrentDirectory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [int]$Wow64 = -1)
    if ($Wow64 -lt 0 -or -not (Initialize-TcpkModulePathType)) { return '' }
    $d = ''
    try { $d = "$([Tcpk.ModulePathReader]::CurrentDirectory($ProcessId, ($Wow64 -eq 1)))" } catch {
        Write-Verbose "current directory: PID ${ProcessId}: $($_.Exception.Message)"
    }
    # The value changes while the process runs, so a torn read is possible: take rooted text only.
    if ($d -notmatch '^(?:[A-Za-z]:\\|\\\\)' -or $d.IndexOf([char]0) -ge 0) { return '' }
    return $d
}

function Get-TcpkProcessModulePaths {
<#
Files of the modules in a live process: Modules is a list of { Path; Name; Device }, each path once.

Device is the kernel's name of the mapped file, '' when it was not read. NoPath counts modules
whose file name could not be read. Complete and Reason are those of Get-TcpkProcessModuleList: an
incomplete list says nothing about the modules that are not in it.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][object]$Process)

    $res = [pscustomobject]@{ Modules = @(); Complete = $false; Source = 'Process.Modules'; Wow64 = -1; NoPath = 0; Reason = 'No process object.' }
    if ($null -eq $Process) { return $res }
    $procId = 0
    try { $procId = [int]$Process.Id } catch { $procId = 0 }
    if ([IntPtr]::Size -eq 8 -and $procId) { $res.Wow64 = Get-TcpkWow64State -ProcessId $procId }

    $raw = New-Object 'System.Collections.Generic.List[object]'
    if ($res.Wow64 -eq 1) {
        foreach ($e in @(Get-TcpkModulePathListEx -ProcessId $procId)) {
            if ($null -ne $e) { $raw.Add([pscustomobject]@{ Path = "$($e.Path)"; Base = [long]$e.Base }) }
        }
        if ($raw.Count) { $res.Source = 'EnumProcessModulesEx' }
    }
    if (-not $raw.Count) {
        # Also for a WOW64 target whose full list failed: the part that can be read is checked, and
        # Get-TcpkModuleListGap below tells that it is a part. PowerShell gives $null, not an error,
        # when the property getter throws, so a refused read ends up as an empty list.
        try {
            foreach ($m in $Process.Modules) {
                if ($null -eq $m) { continue }
                $b = [long]0
                try { $b = $m.BaseAddress.ToInt64() } catch { $b = [long]0 }
                if ([IntPtr]::Size -eq 4 -and $b -lt 0) { $b = $b + 4294967296 }
                $raw.Add([pscustomobject]@{ Path = "$($m.FileName)"; Base = $b })
            }
        } catch { Write-Verbose "module paths: PID ${procId}: $($_.Exception.Message)" }
    }

    $dev = @()
    if ($procId -and @($raw | Where-Object { $_.Base -gt 0 }).Count) {
        $dev = @(Get-TcpkModuleDeviceNames -ProcessId $procId -Address ([long[]]@($raw | ForEach-Object { $_.Base })))
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $acc = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $raw.Count; $i++) {
        $f = $raw[$i].Path
        if (-not $f) { $res.NoPath++; continue }
        # A WOW64 process lists its exe in both views.
        if (-not $seen.Add($f)) { continue }
        $d = ''
        if ($dev.Count -eq $raw.Count) { $d = "$($dev[$i])" }
        $acc.Add([pscustomobject]@{ Path = $f; Name = $f.Substring($f.LastIndexOfAny([char[]]'\/') + 1); Device = $d })
    }
    $res.Modules = $acc.ToArray()
    $res.Reason = Get-TcpkModuleListGap -Name @($res.Modules | ForEach-Object { $_.Name }) -Wow64 $res.Wow64
    $res.Complete = (-not $res.Reason)
    return $res
}
