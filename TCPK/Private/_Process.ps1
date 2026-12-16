# Shared process-resolution helpers for the Runtime bucket.

function Get-TcpkProcess {
<#
Resolves -ProcessName or -ProcessId into a list of Process objects.
Returns an empty array if neither is supplied or nothing matches.
#>
    [CmdletBinding()]
    param(
        [string]$ProcessName,
        [Nullable[int]]$ProcessId
    )
    if ($ProcessId) {
        $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        if ($p) { return @($p) }
        return @()
    }
    if ($ProcessName) {
        return @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
    }
    return @()
}

# Convenience for "this check returns Skipped if we're not admin and admin is required"
function New-TcpkSkippedFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleId,
        [Parameter(Mandatory)][string]$Title,
        [string]$Reason = 'Admin elevation required.'
    )
    New-TcpkFinding -Module 'runtime' -RuleId $RuleId `
        -Severity 'INFO' -Confidence 'Skipped' `
        -Title $Title -Evidence $Reason
}

# Image path of a running process, or $null when it cannot be read. MainModule needs
# VM_READ, which an elevated target or a 64-bit target seen from 32-bit PowerShell refuses;
# QueryFullProcessImageName only needs the limited-query right, so try that next.
$script:TcpkProcImageSrc = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace Tcpk {
  public static class ProcImageQuery {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder buf, ref int size);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    public static string Get(int pid) {
      IntPtr h = OpenProcess(0x1000, false, pid);
      if (h == IntPtr.Zero) return null;
      try {
        StringBuilder sb = new StringBuilder(32768);
        int n = sb.Capacity;
        if (QueryFullProcessImageName(h, 0, sb, ref n)) return sb.ToString(0, n);
        return null;
      } finally { CloseHandle(h); }
    }
  }
}
'@

function Get-TcpkProcessImagePath {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Process)
    $img = $null
    try { $img = "$($Process.MainModule.FileName)" } catch { }
    if (-not $img -and (Test-TcpkIsWindows)) {
        try {
            if (-not ('Tcpk.ProcImageQuery' -as [type])) { Add-Type -TypeDefinition $script:TcpkProcImageSrc -ErrorAction Stop }
            $img = [Tcpk.ProcImageQuery]::Get([int]$Process.Id)
        } catch { }
    }
    if ($img) { return "$img" }
    return $null
}

# True when ImagePath is inside the Root folder, or is Root itself when Root is a file
# (a single-exe target). The separator is appended so C:\App does not match C:\AppEvil.
function Test-TcpkImageUnderPath {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$ImagePath, [AllowNull()][AllowEmptyString()][string]$Root)
    if (-not $ImagePath -or -not $Root) { return $false }
    try {
        # A relative -Target is relative to $PWD, which GetFullPath alone does not know about.
        $img  = [IO.Path]::GetFullPath($ImagePath)
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Root))
        $cmp  = [StringComparison]::OrdinalIgnoreCase
        if ($img.Equals($full, $cmp)) { return $true }
        if (Test-Path -LiteralPath $full -PathType Leaf) { return $false }
        $dir = $full.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
        return $img.StartsWith($dir + [IO.Path]::DirectorySeparatorChar, $cmp)
    } catch { return $false }
}

# Split same-named processes into the ones whose image is under Root and a count of the
# rest. An unreadable image counts as outside: it cannot be tied to the target.
function Get-TcpkProcessScope {
    [CmdletBinding()]
    param([object[]]$Processes = @(), [Parameter(Mandatory)][string]$Root)
    $inside = New-Object System.Collections.Generic.List[object]
    $outside = 0
    foreach ($p in @($Processes)) {
        if (-not $p) { continue }
        $img = $null
        try { $img = Get-TcpkProcessImagePath -Process $p } catch { }
        if ($img -and (Test-TcpkImageUnderPath -ImagePath $img -Root $Root)) { $inside.Add($p) } else { $outside++ }
    }
    [pscustomobject]@{ Inside = $inside.ToArray(); OutsideCount = $outside }
}

# PID -> parent PID for the given processes. Windows PowerShell 5.1 has no Process.Parent,
# so this reads Win32_Process. Empty when it cannot be read.
function Get-TcpkParentProcessMap {
    [CmdletBinding()]
    param([int[]]$ProcessIds = @())
    $map = @{}
    $ids = @($ProcessIds)
    if (-not $ids.Count -or -not (Test-TcpkIsWindows)) { return $map }
    $filter = (@($ids | ForEach-Object { "ProcessId=$([int]$_)" }) -join ' OR ')
    try {
        foreach ($r in @(Get-TcpkCimSafe -ClassName Win32_Process -Filter $filter -Property ProcessId, ParentProcessId)) {
            if ($r) { $map[[int]$r.ProcessId] = [int]$r.ParentProcessId }
        }
    } catch { }
    return $map
}

# The instance whose parent is not another instance: the one that was started, not a helper.
# Electron and CEF apps start their GPU and renderer helpers from the same exe, and the main
# process is the one that owns the ports and the main window. Falls back to the first PID.
function Get-TcpkRootProcessId {
    [CmdletBinding()]
    param([int[]]$ProcessIds = @())
    $ids = @($ProcessIds)
    if (-not $ids.Count) { return $null }
    if ($ids.Count -eq 1) { return $ids[0] }
    $parent = @{}
    try { $parent = Get-TcpkParentProcessMap -ProcessIds $ids } catch { }
    if ($parent) {
        foreach ($id in $ids) {
            if ($parent.ContainsKey($id) -and ($ids -notcontains [int]$parent[$id])) { return $id }
        }
    }
    return $ids[0]
}

# Resolve which RUNNING process belongs to the audit target, so the live-process (Bucket E)
# checks can attach automatically when the caller did not pass -ProcessName. Read-only:
# enumerates the target's shipped *.exe basenames, intersects them with the running process
# list, and keeps only processes whose image is under $Path. A name alone is not enough: a
# target that ships python.exe or node.exe would otherwise attach to the operator's own copy.
# Never starts, stops, or modifies any process. Returns $null if none match.
#   ProcId     - the root verified instance (see Get-TcpkRootProcessId)
#   ProcIds    - every verified PID with that name
#   SharedName - a process with the same name runs from outside $Path, so a by-name check
#                would inspect it too; the audit then runs each check once per ProcIds entry
function Resolve-TcpkTargetProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$IdTerms = @()
    )

    # exes shipped under the install dir -> candidate process base names
    $exeBases = @()
    try {
        $exeBases = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.BaseName } | Sort-Object -Unique)
    } catch { }
    if (-not $exeBases.Count) { return $null }

    # currently-running processes, grouped by lowercased name
    $running = @{}
    try {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $n = "$($p.ProcessName)"
            if (-not $n) { continue }
            $lk = $n.ToLowerInvariant()
            if (-not $running.ContainsKey($lk)) { $running[$lk] = New-Object System.Collections.Generic.List[object] }
            $running[$lk].Add($p)
        }
    } catch { }
    if (-not $running.Count) { return $null }

    # candidate = a shipped exe with at least one running instance whose image is under $Path
    $scopes = @{}
    $candidates = @()
    foreach ($b in $exeBases) {
        $lk = $b.ToLowerInvariant()
        if (-not $running.ContainsKey($lk)) { continue }
        $sc = Get-TcpkProcessScope -Processes $running[$lk].ToArray() -Root $Path
        if (@($sc.Inside).Count) { $scopes[$lk] = $sc; $candidates += $b }
    }
    if (-not $candidates.Count) { return $null }

    # prefer the target's main exe, then an identity-term match, else the first running one
    $best = $null
    $main = $null; try { $main = Get-TcpkMainExePath -Dir $Path } catch { }
    if ($main) { $mainName = [IO.Path]::GetFileNameWithoutExtension($main); $best = $candidates | Where-Object { $_ -ieq $mainName } | Select-Object -First 1 }
    if (-not $best) { foreach ($c in $candidates) {
        foreach ($t in @($IdTerms)) {
            $tt = "$t"
            if (-not $tt) { continue }
            if ($c -like "*$tt*" -or $tt -like "*$c*") { $best = $c; break }
        }
        if ($best) { break }
    } }
    if (-not $best) { $best = $candidates[0] }

    $sc = $scopes[$best.ToLowerInvariant()]
    $ids = @($sc.Inside | ForEach-Object { [int]$_.Id })
    [pscustomobject]@{
        Name       = $best
        ProcId     = (Get-TcpkRootProcessId -ProcessIds $ids)
        ProcIds    = $ids
        SharedName = [bool]($sc.OutsideCount -gt 0)
        Count      = @($candidates).Count
        Candidates = @($candidates)
    }
}

# Process name for the GUIs' Auto-detect: the target's running process, else its main exe.
function Get-TcpkProcessNameGuess {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Path)
    $name = ''; $running = $false
    $live = $null; try { $live = Resolve-TcpkTargetProcess -Path $Path } catch { }
    if ($live -and $live.Name) { $name = "$($live.Name)"; $running = $true }
    else {
        $exe = $null; try { $exe = Get-TcpkMainExePath -Dir $Path } catch { }
        if ($exe) { $name = [IO.Path]::GetFileNameWithoutExtension($exe) }
    }
    [pscustomobject]@{ Name = $name; Running = $running }
}

# How the live-process checks are called. By name covers every instance of a multi-process
# app, so it stays the default. When TCPK picked the process itself (auto-attach or
# -LaunchTarget) and another process with that name runs from outside the target, a by-name
# check would inspect that one too, so each check runs once per verified instance by PID.
# An explicit -ProcessName is the operator's choice and is left alone.
#   ById - the by-PID route is in use
#   Each - one splat per call: a single by-name splat, or one per verified PID, root first
#   Root - one splat for a check that should run once (the activity trace follows children)
function Get-TcpkLiveProcessPlan {
    [CmdletBinding()]
    param(
        [string]$ProcessName,
        [string]$Path,
        $AutoProcess,
        $LaunchedProc
    )
    $root = 0
    $ids = @()
    if ($AutoProcess -and $AutoProcess.SharedName -and $AutoProcess.ProcId) {
        $root = [int]$AutoProcess.ProcId
        $ids = @($AutoProcess.ProcIds)
    } elseif ($LaunchedProc -and $ProcessName -and $Path) {
        # The launched instance came from the target's own exe, so it is in scope whatever its
        # image path reads as. Only the other same-named processes need sorting.
        $others = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $LaunchedProc.Id })
        $sc = Get-TcpkProcessScope -Processes $others -Root $Path
        if ($sc.OutsideCount -gt 0) {
            $root = [int]$LaunchedProc.Id
            $ids = @($sc.Inside | ForEach-Object { [int]$_.Id })
        }
    }
    if ($root) {
        $each = New-Object System.Collections.Generic.List[hashtable]
        $each.Add(@{ ProcessId = $root })
        foreach ($i in $ids) { if ([int]$i -ne $root) { $each.Add(@{ ProcessId = [int]$i }) } }
        return [pscustomobject]@{ ById = $true; Each = $each.ToArray(); Root = @{ ProcessId = $root } }
    }
    [pscustomobject]@{ ById = $false; Each = @(@{ ProcessName = $ProcessName }); Root = @{ ProcessName = $ProcessName } }
}
