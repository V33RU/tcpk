#requires -Version 5.1
# Windows Installer packages read as databases. Used by Test-TcpkMsiCustomActions and
# Test-TcpkMsiRepairSurface. No findings live here. Nothing is installed, repaired or run: msiexec is never
# started, and the tables are read through the database functions of msi.dll.
#
#   Read-TcpkMsiDatabase        some tables of one package, read-only
#   Read-TcpkMsiBinary          one stream of the Binary table
#   Get-TcpkMsiPackage          the tables the checks need, indexed
#   ConvertFrom-TcpkMsiActionType  what the Type column of a custom action says
#   Get-TcpkMsiSystemActions    the custom actions that run in the system context
#   Get-TcpkMsiActionCommands   the programs, DLLs and scripts such an action starts
#   Get-TcpkMsiPassable         the properties a standard user can hand to an elevated run
#   Get-TcpkMsiPropertyReach    which of them get into a system action, and where
#   Resolve-TcpkMsiCondition    a condition of a sequence table: T, F or U (not known)
#   Get-TcpkMsiActionRuns       does an action run when an installed product is repaired or removed
#   Get-TcpkMsiActionDllPlants  DLL names an action imports that a writable PATH directory can supply
#
# INSTALLER FACTS (documented for the CustomAction table unless noted):
#   * Type is a sum. 0x007 is the kind (1 DLL, 2 EXE, 3 text, 5 JScript, 6 VBScript, 7 nested
#     install), 0x030 the place (0 Binary table, 0x10 installed file, 0x20 directory, 0x30 property).
#   * 0x400 queues the action in the install script (deferred). Only with it do 0x100 and 0x200 mean
#     rollback and commit; without it they say how often an immediate action runs.
#   * 0x800 with 0x400 runs the action without impersonating the user, in the system context. Without
#     0x400 it has no effect.
#   * 0x1000 is a 64-bit script, 0x2000 hides the Target in the log, 0x4000 is Terminal Server
#     awareness. None of them says when or as whom the action runs.
#   * A deferred DLL or script gets its input in CustomActionData: the property that has the name of
#     the action. A type 51 action (set a property) normally fills it.
#   * When a user who is no administrator starts a run that is elevated, only the restricted public
#     properties reach it. SecureCustomProperties ADDS names to that list, and EnableUserControl, as a
#     property of the package or a policy of the machine, lets every public property through. An
#     administrator can always set all of them, which crosses no boundary.

# The default list of restricted public properties (documented).
$script:TcpkMsiRestricted = @(
    'ACTION', 'AFTERREBOOT', 'ALLUSERS', 'EXECUTEACTION', 'EXECUTEMODE', 'FILEADDDEFAULT', 'FILEADDLOCAL', 'FILEADDSOURCE',
    'INSTALLLEVEL', 'LIMITUI', 'LOGACTION', 'NOCOMPANYNAME', 'NOUSERNAME', 'MSIENFORCEUPGRADECOMPONENTRULES', 'MSIINSTANCEGUID',
    'MSINEWINSTANCE', 'MSIPATCHREMOVE', 'PATCH', 'PRIMARYFOLDER', 'PROMPTROLLBACKCOST', 'REBOOT', 'REINSTALL', 'REINSTALLMODE',
    'RESUME', 'SEQUENCE', 'SHORTFILENAMES', 'TRANSFORMS', 'TRANSFORMSATSOURCE')

$script:TcpkMsiPolicyKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'

# Rows kept per table. A File table of a very large product has some ten thousand.
$script:TcpkMsiMaxRows = 200000

$script:TcpkMsiSrc = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace Tcpk {
 public sealed class MsiRead {
  public uint Error;
  public string Where = "";
  public int WordCount = -1;
  public bool Capped;
  public byte[] Data;
  public Dictionary<string, List<string[]>> Tables = new Dictionary<string, List<string[]>>();
 }
 // Every handle is opened and closed in one call: an MSIHANDLE belongs to the thread that made it.
 public static class MsiReader {
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out uint db);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int MsiDatabaseIsTablePersistentW(uint db, string table);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiDatabaseOpenViewW(uint db, string sql, out uint view);
  [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiViewExecute(uint view, uint rec);
  [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiViewFetch(uint view, out uint rec);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiRecordGetStringW(uint rec, uint field, StringBuilder buf, ref uint len);
  [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiRecordReadStream(uint rec, uint field, [Out] byte[] buf, ref uint len);
  [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiCreateRecord(uint fields);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiRecordSetStringW(uint rec, uint field, string value);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiGetSummaryInformationW(uint db, string path, uint updates, out uint info);
  [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint MsiSummaryInfoGetPropertyW(uint info, uint prop, out uint type, out int value, IntPtr time, StringBuilder buf, ref uint len);
  [DllImport("msi.dll", ExactSpelling=true)] static extern uint MsiCloseHandle(uint h);

  static string Text(uint rec, uint field) {
   StringBuilder sb = new StringBuilder(512);
   uint len = (uint)sb.Capacity;
   uint e = MsiRecordGetStringW(rec, field, sb, ref len);
   if (e == 234) { len++; sb = new StringBuilder((int)len); e = MsiRecordGetStringW(rec, field, sb, ref len); }
   return e == 0 ? sb.ToString() : "";
  }
  // columns[i] holds the comma-joined columns of tables[i]. A table the package does not have gets no
  // entry in Tables and is no error.
  public static MsiRead Read(string path, string[] tables, string[] columns, int maxRows) {
   MsiRead r = new MsiRead();
   uint db;
   r.Error = MsiOpenDatabaseW(path, IntPtr.Zero, out db);   // a null persist mode opens read-only
   if (r.Error != 0) { r.Where = "open"; return r; }
   try {
    for (int i = 0; i < tables.Length; i++) {
     int there = MsiDatabaseIsTablePersistentW(db, tables[i]);
     if (there == 2) continue;
     if (there == 3) { r.Error = 1627; r.Where = tables[i]; return r; }
     string[] cols = columns[i].Split(',');
     uint view;
     r.Error = MsiDatabaseOpenViewW(db, "SELECT `" + string.Join("`,`", cols) + "` FROM `" + tables[i] + "`", out view);
     if (r.Error != 0) { r.Where = tables[i]; return r; }
     try {
      r.Error = MsiViewExecute(view, 0);
      if (r.Error != 0) { r.Where = tables[i]; return r; }
      List<string[]> rows = new List<string[]>();
      while (true) {
       uint rec;
       uint e = MsiViewFetch(view, out rec);
       if (e == 259) break;
       if (e != 0) { r.Error = e; r.Where = tables[i]; return r; }
       string[] row = new string[cols.Length];
       for (uint c = 0; c < cols.Length; c++) row[c] = Text(rec, c + 1);
       MsiCloseHandle(rec);
       if (rows.Count >= maxRows) { r.Capped = true; break; }
       rows.Add(row);
      }
      r.Tables[tables[i]] = rows;
     } finally { MsiCloseHandle(view); }
    }
    uint info;
    if (MsiGetSummaryInformationW(db, null, 0, out info) == 0) {
     uint type; int value; uint len = 16;
     if (MsiSummaryInfoGetPropertyW(info, 15, out type, out value, IntPtr.Zero, new StringBuilder(16), ref len) == 0 && type == 3) r.WordCount = value;
     MsiCloseHandle(info);
    }
   } finally { MsiCloseHandle(db); }
   return r;
  }
  public static MsiRead Binary(string path, string name, int maxBytes) {
   MsiRead r = new MsiRead();
   uint db, view, rec;
   r.Error = MsiOpenDatabaseW(path, IntPtr.Zero, out db);
   if (r.Error != 0) { r.Where = "open"; return r; }
   try {
    r.Where = "Binary";
    r.Error = MsiDatabaseOpenViewW(db, "SELECT `Data` FROM `Binary` WHERE `Name`=?", out view);
    if (r.Error != 0) return r;
    uint arg = MsiCreateRecord(1);
    try {
     MsiRecordSetStringW(arg, 1, name);
     r.Error = MsiViewExecute(view, arg);
     if (r.Error != 0) return r;
     r.Error = MsiViewFetch(view, out rec);
     if (r.Error != 0) return r;
     try {
      List<byte[]> parts = new List<byte[]>();
      int total = 0;
      while (true) {
       byte[] buf = new byte[65536];
       uint len = (uint)buf.Length;
       r.Error = MsiRecordReadStream(rec, 1, buf, ref len);
       if (r.Error != 0) return r;
       if (len == 0) break;
       total += (int)len;
       if (total > maxBytes) { r.Capped = true; return r; }
       if (len < buf.Length) Array.Resize(ref buf, (int)len);
       parts.Add(buf);
      }
      byte[] all = new byte[total];
      int at = 0;
      foreach (byte[] x in parts) { Buffer.BlockCopy(x, 0, all, at, x.Length); at += x.Length; }
      r.Data = all;
     } finally { MsiCloseHandle(rec); }
    } finally { MsiCloseHandle(arg); MsiCloseHandle(view); }
   } finally { MsiCloseHandle(db); }
   return r;
  }
 }
}
'@

# Compile the reader on first use (not at module load), Windows only.
function Initialize-TcpkMsiReader {
    if (-not ('Tcpk.MsiReader' -as [type])) { Add-Type -TypeDefinition $script:TcpkMsiSrc -Language CSharp -ErrorAction Stop }
}

# Some tables of one package.
#   -Tables  ordered table name -> column names
# Returns [pscustomobject]@{ Ok; Error; Tables; Capped; WordCount }. Tables maps a table name to a list
# of string[] rows in the order of the columns; a table the package does not have is not in it. Ok=$false:
# the package was not read, which is not an empty package. WordCount is -1 when it was not read.
function Read-TcpkMsiDatabase {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Tables)
    $res = [pscustomobject]@{ Ok = $false; Error = 'not-windows'; Tables = @{}; Capped = $false; WordCount = -1 }
    if (-not (Test-TcpkIsWindows)) { return $res }
    try {
        Initialize-TcpkMsiReader
        $names = [string[]]@($Tables.Keys)
        $cols = [string[]]@($names | ForEach-Object { @($Tables[$_]) -join ',' })
        $r = [Tcpk.MsiReader]::Read($Path, $names, $cols, $script:TcpkMsiMaxRows)
        $res.Error = ''
        if ($r.Error) { $res.Error = "Windows Installer error $($r.Error) ($($r.Where))"; return $res }
        foreach ($n in @($r.Tables.Keys)) { $res.Tables[$n] = $r.Tables[$n] }
        $res.Capped = [bool]$r.Capped
        $res.WordCount = [int]$r.WordCount
        $res.Ok = $true
    } catch {
        $res.Error = "$($_.Exception.Message)"
    }
    return $res
}

# One stream of the Binary table: { Ok; Error; Data }.
function Read-TcpkMsiBinary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, [int]$MaxBytes = 33554432)
    $res = [pscustomobject]@{ Ok = $false; Error = 'not-windows'; Data = $null }
    if (-not (Test-TcpkIsWindows)) { return $res }
    try {
        Initialize-TcpkMsiReader
        $r = [Tcpk.MsiReader]::Binary($Path, $Name, $MaxBytes)
        $res.Error = ''
        if ($r.Error) { $res.Error = "Windows Installer error $($r.Error) ($($r.Where))" }
        elseif ($r.Capped) { $res.Error = "larger than $MaxBytes bytes" }
        else { $res.Data = $r.Data; $res.Ok = $true }
    } catch {
        $res.Error = "$($_.Exception.Message)"
    }
    return $res
}

# A dictionary with case-sensitive keys: property names and table keys are case-sensitive.
function New-TcpkMsiMap { New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal) }

# What the Type column of a custom action says. Returns { Kind = 'dll'|'exe'|'text'|'script'|'install'|
# 'other'; From = 'binary'|'file'|'directory'|'property'|'inline'; Phase = 'immediate'|'deferred'|
# 'rollback'|'commit'; System }. System: it is code and it runs in the system context.
function ConvertFrom-TcpkMsiActionType {
    param([Parameter(Mandatory)][int]$Type)
    $t = $Type -band 0xFFFF
    $kind = 'other'
    switch ($t -band 0x7) { 1 { $kind = 'dll' } 2 { $kind = 'exe' } 3 { $kind = 'text' } 5 { $kind = 'script' } 6 { $kind = 'script' } 7 { $kind = 'install' } }
    $from = 'binary'
    switch ($t -band 0x30) { 0x10 { $from = 'file' } 0x20 { $from = 'directory' } 0x30 { $from = 'property' } }
    # Types 37 and 38 keep the script in the Target column.
    if ($kind -eq 'script' -and $from -eq 'directory') { $from = 'inline' }
    $phase = 'immediate'
    if ($t -band 0x400) {
        $phase = 'deferred'
        if ($t -band 0x100) { $phase = 'rollback' } elseif ($t -band 0x200) { $phase = 'commit' }
    }
    $sys = ($phase -ne 'immediate' -and ($t -band 0x800) -ne 0 -and @('dll', 'exe', 'script') -contains $kind)
    [pscustomobject]@{ Kind = $kind; From = $from; Phase = $phase; System = $sys }
}

# The tables the checks need. Returns [pscustomobject]@{ Ok; Error; Path; Capped; PerUser; Actions; Seq;
# Props; Dirs; Comps; DirComps; Files; Setters; Fixed }:
#   Actions   { Name; Type; Source; Target } per row of CustomAction
#   Seq       action -> { Condition; Number } from InstallExecuteSequence
#   Dirs      key -> { Parent; DefaultDir }        Comps  key -> { Id; Dir; KeyPath }
#   DirComps  directory key -> component keys      Files  key -> { Component; Name }, the long name
#   Setters   property or directory key -> the texts that type 51 and 35 actions give it
#   Fixed     the same keys -> the sequence number from which on an action without a condition has given
#             them a value: what the command line said is gone then
#   PerUser   the package says that it needs no elevation (bit 3 of the word count in the summary
#             information) and does not ask for a per-machine installation. Nothing in it then runs
#             in the system context.
function Get-TcpkMsiPackage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $want = [ordered]@{
        CustomAction = @('Action', 'Type', 'Source', 'Target')
        InstallExecuteSequence = @('Action', 'Condition', 'Sequence')
        Property = @('Property', 'Value')
        Directory = @('Directory', 'Directory_Parent', 'DefaultDir')
        Component = @('Component', 'ComponentId', 'Directory_', 'KeyPath')
        File = @('File', 'Component_', 'FileName')
    }
    $r = Read-TcpkMsiDatabase -Path $Path -Tables $want
    $res = [pscustomobject]@{
        Ok = [bool]$r.Ok; Error = "$($r.Error)"; Path = $Path; Capped = [bool]$r.Capped; PerUser = $false
        Actions = (New-Object 'System.Collections.Generic.List[object]'); Seq = (New-TcpkMsiMap); Props = (New-TcpkMsiMap); Dirs = (New-TcpkMsiMap)
        Comps = (New-TcpkMsiMap); DirComps = (New-TcpkMsiMap); Files = (New-TcpkMsiMap); Setters = (New-TcpkMsiMap); Fixed = (New-TcpkMsiMap)
    }
    if (-not $r.Ok) { return $res }
    foreach ($x in $r.Tables['InstallExecuteSequence']) {
        if (-not $x) { continue }
        $n = 0
        [void][int]::TryParse("$($x[2])", [ref]$n)
        $res.Seq["$($x[0])"] = [pscustomobject]@{ Condition = "$($x[1])".Trim(); Number = $n }
    }
    foreach ($x in $r.Tables['CustomAction']) {
        if (-not $x) { continue }
        $n = 0
        if (-not [int]::TryParse("$($x[1])", [ref]$n)) { Write-Verbose "Get-TcpkMsiPackage: $Path : action $($x[0]) has no numeric type"; continue }
        $res.Actions.Add([pscustomobject]@{ Name = "$($x[0])"; Type = $n; Source = "$($x[2])"; Target = "$($x[3])" })
        # 51 and 35: the kind is text and the place is a property or a directory.
        if (@(0x33, 0x23) -contains ($n -band 0x37) -and $x[2]) {
            if (-not $res.Setters.ContainsKey("$($x[2])")) { $res.Setters["$($x[2])"] = New-Object 'System.Collections.Generic.List[string]' }
            if (-not $res.Setters["$($x[2])"].Contains("$($x[3])")) { $res.Setters["$($x[2])"].Add("$($x[3])") }
            # 0x100 and 0x200 of an immediate action: it can be left out in the execute sequence. A text that
            # refers to the property itself keeps what the command line said.
            if (($n -band 0x300) -eq 0 -and "$($x[3])".IndexOf("[$($x[2])]", [System.StringComparison]::Ordinal) -lt 0 -and $res.Seq.ContainsKey("$($x[0])")) {
                $q = $res.Seq["$($x[0])"]
                if ($q.Number -gt 0 -and -not $q.Condition -and (-not $res.Fixed.ContainsKey("$($x[2])") -or $q.Number -lt $res.Fixed["$($x[2])"])) { $res.Fixed["$($x[2])"] = $q.Number }
            }
        }
    }
    foreach ($x in $r.Tables['Property']) { if ($x) { $res.Props["$($x[0])"] = "$($x[1])" } }
    foreach ($x in $r.Tables['Directory']) { if ($x) { $res.Dirs["$($x[0])"] = [pscustomobject]@{ Parent = "$($x[1])"; DefaultDir = "$($x[2])" } } }
    foreach ($x in $r.Tables['Component']) {
        if (-not $x) { continue }
        $res.Comps["$($x[0])"] = [pscustomobject]@{ Id = "$($x[1])"; Dir = "$($x[2])"; KeyPath = "$($x[3])" }
        if (-not $res.DirComps.ContainsKey("$($x[2])")) { $res.DirComps["$($x[2])"] = New-Object 'System.Collections.Generic.List[string]' }
        $res.DirComps["$($x[2])"].Add("$($x[0])")
    }
    foreach ($x in $r.Tables['File']) { if ($x) { $res.Files["$($x[0])"] = [pscustomobject]@{ Component = "$($x[1])"; Name = @("$($x[2])".Split([char]'|'))[-1] } } }
    $all = ''
    if ($res.Props.ContainsKey('ALLUSERS')) { $all = "$($res.Props['ALLUSERS'])" }
    $res.PerUser = ($r.WordCount -ge 0 -and ($r.WordCount -band 8) -ne 0 -and -not $all)
    return $res
}

# The custom actions of a package that run in the system context. Writes { Name; Type; Kind; From; Phase;
# Source; Target; Data; Condition; InSequence; Number }.
#   Data        the texts the package puts into CustomActionData of this action
#   InSequence  $false when no row of InstallExecuteSequence starts it. Another action can still do so
#               at run time, under a condition that is not in a table.
function Get-TcpkMsiSystemActions {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package)
    foreach ($a in $Package.Actions) {
        $d = ConvertFrom-TcpkMsiActionType -Type $a.Type
        if (-not $d.System) { continue }
        $data = @()
        if ($Package.Setters.ContainsKey($a.Name)) { $data = @($Package.Setters[$a.Name].ToArray()) }
        $seq = $null
        if ($Package.Seq.ContainsKey($a.Name)) { $seq = $Package.Seq[$a.Name] }
        $in = ($null -ne $seq -and $seq.Number -gt 0)
        [pscustomobject]@{
            Name = $a.Name; Type = $a.Type; Kind = $d.Kind; From = $d.From; Phase = $d.Phase; Source = $a.Source; Target = $a.Target
            Data = $data; Condition = $(if ($in) { "$($seq.Condition)" } else { '' }); InSequence = $in
            Number = $(if ($in) { $seq.Number } else { 0 })
        }
    }
}

# A command in the formatted text of a table, cut into program and arguments. The property and file
# references in it stay as they are.
function Split-TcpkMsiCommand {
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $c = Split-TcpkLoadPointCommand -Command "$Text"
    $p = "$($c.Image)"
    # '.exe' is added to a name without an extension. A reference such as [#tool] is not a name.
    if ($p.EndsWith('].exe') -and "$Text".IndexOf($p, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { $p = $p.Substring(0, $p.Length - 4) }
    [pscustomobject]@{ Program = $p; Arguments = "$($c.Arguments)" }
}

# What a system action starts, as text of the package. Writes { Role = 'program'|'dll'|'script'; Program;
# Arguments; FromData }. Program is '' for a file in the Binary table: the installer unpacks that into its own
# protected directory. FromData: the command is the text a type 51 action puts into CustomActionData. The
# quiet-exec functions of the WiX toolset take a command line there and start it (documented by the
# toolset); they are told by the name of the DLL function.
function Get-TcpkMsiActionCommands {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Action)
    $mk = { param([string]$Role, [string]$Program, [string]$Arguments, [bool]$FromData) [pscustomobject]@{ Role = $Role; Program = $Program; Arguments = $Arguments; FromData = $FromData } }
    if ($Action.Kind -eq 'exe') {
        switch ($Action.From) {
            'directory' { $c = Split-TcpkMsiCommand $Action.Target; & $mk 'program' $c.Program $c.Arguments }
            'property'  { & $mk 'program' "[$($Action.Source)]" $Action.Target }
            'file'      { & $mk 'program' "[#$($Action.Source)]" $Action.Target }
            default     { & $mk 'program' '' $Action.Target }
        }
        return
    }
    if ($Action.From -eq 'file') { & $mk $Action.Kind "[#$($Action.Source)]" ''; return }
    if ($Action.Kind -eq 'dll' -and $Action.Target -match '(?i)^(CA|Wix)(Quiet|Silent)Exec(64)?$') {
        foreach ($d in @($Action.Data)) { if ("$d".Trim()) { $c = Split-TcpkMsiCommand $d; & $mk 'program' $c.Program $c.Arguments $true } }
    }
}

# Which properties a standard user can set for a run of this package that is elevated.
# Returns [pscustomobject]@{ All; By; Names; Unread }: Names maps a name to 'default-list' or
# 'secure-custom-properties'. All: every public property, By says why ('package-property' or
# 'machine-policy'). Unread names a registry value that could not be read.
function Get-TcpkMsiPassable {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package)
    $names = New-TcpkMsiMap
    foreach ($n in $script:TcpkMsiRestricted) { $names[$n] = 'default-list' }
    if ($Package.Props.ContainsKey('SecureCustomProperties')) {
        foreach ($n in "$($Package.Props['SecureCustomProperties'])".Split([char]';')) { if ($n.Trim()) { $names[$n.Trim()] = 'secure-custom-properties' } }
    }
    $res = [pscustomobject]@{ All = $false; By = ''; Names = $names; Unread = '' }
    if ($Package.Props.ContainsKey('EnableUserControl') -and "$($Package.Props['EnableUserControl'])" -eq '1') { $res.All = $true; $res.By = 'package-property'; return $res }
    $v = Get-TcpkRegValueRaw -Key $script:TcpkMsiPolicyKey -Name 'EnableUserControl' -View '64'
    if (-not $v.Ok) { $res.Unread = "$($script:TcpkMsiPolicyKey)\EnableUserControl" }
    elseif ($v.Found -and "$($v.Value)" -eq '1') { $res.All = $true; $res.By = 'machine-policy' }
    return $res
}

# The properties a formatted text refers to, followed through the texts of type 51 and 35 actions.
function Get-TcpkMsiTextProperties {
    param([Parameter(Mandatory)]$Package, [AllowEmptyString()][AllowNull()][string]$Text)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $todo = New-Object 'System.Collections.Generic.Queue[string]'
    $todo.Enqueue("$Text")
    while ($todo.Count) {
        # [#file], [$component], [!file], [%variable], [\x] and [~] are no properties.
        foreach ($m in [regex]::Matches($todo.Dequeue(), '\[([A-Za-z_][A-Za-z0-9_.]*)\]')) {
            $n = $m.Groups[1].Value
            if (-not $seen.Add($n)) { continue }
            $n
            if ($Package.Setters.ContainsKey($n)) { foreach ($t in $Package.Setters[$n].ToArray()) { $todo.Enqueue("$t") } }
        }
    }
}

# Where a property a standard user can set gets into a system action. Writes { Property; By; Use; Directory }, the
# strongest use per property. Directory is true for a key of the Directory table, which names a place and
# no text. Use is
#   program         it decides which program is started
#   shell-argument  it is part of the command cmd.exe or PowerShell runs
#   argument        it is an argument of another program
#   data            it is in the input of a DLL or script that SecureCustomProperties or EnableUserControl
#                   opens. What the code does with it is not known.
# The Target of a DLL or script action is the name of a function or the script itself, so brackets in it
# are no properties.
function Get-TcpkMsiPropertyReach {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package, [Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Passable)
    $rank = @{ 'program' = 0; 'shell-argument' = 1; 'argument' = 2; 'data' = 3 }
    $hits = New-TcpkMsiMap
    $add = {
        param([string]$Text, [string]$Use)
        foreach ($n in @(Get-TcpkMsiTextProperties -Package $Package -Text $Text)) {
            # A public property has no lower-case letter in its name.
            if ($n -cmatch '[a-z]') { continue }
            if ($Action.InSequence -and $Package.Fixed.ContainsKey($n) -and $Package.Fixed[$n] -lt $Action.Number) { continue }
            $by = ''
            if ($Passable.Names.ContainsKey($n)) { $by = "$($Passable.Names[$n])" }
            if ((-not $by -or $by -eq 'default-list') -and $Passable.All) { $by = $Passable.By }
            if (-not $by -or ($Use -eq 'data' -and $by -eq 'default-list')) { continue }
            if ($hits.ContainsKey($n) -and $rank[$hits[$n].Use] -le $rank[$Use]) { continue }
            $hits[$n] = [pscustomobject]@{ Property = $n; By = $by; Use = $Use; Directory = $Package.Dirs.ContainsKey($n) }
        }
    }
    $cmds = @(Get-TcpkMsiActionCommands -Action $Action)
    foreach ($c in $cmds) {
        & $add $c.Program 'program'
        $use = 'argument'
        # The program as the package names it: [SystemFolder]cmd.exe, [%ComSpec], or a property that is set to one.
        $prog = "$($c.Program)"
        $m = [regex]::Match($prog, '^\[([A-Za-z_][A-Za-z0-9_.]*)\]$')
        if ($m.Success) {
            $k = $m.Groups[1].Value
            if ($Package.Setters.ContainsKey($k)) { $prog = $Package.Setters[$k].ToArray() -join ' ' } elseif ($Package.Props.ContainsKey($k)) { $prog = "$($Package.Props[$k])" }
        }
        if ($prog -match '(?i)(^|[\\/\]\s"])(cmd|powershell|pwsh)(\.exe)?(["\s]|$)' -or $prog -match '(?i)\[%ComSpec\]') { $use = 'shell-argument' }
        & $add $c.Arguments $use
    }
    if ($Action.Kind -ne 'exe' -and -not @($cmds | Where-Object { $_.Role -eq 'program' }).Count) { foreach ($d in @($Action.Data)) { & $add $d 'data' } }
    foreach ($k in @($hits.Keys | Sort-Object)) { $hits[$k] }
}

# A condition of a sequence table, for a run in which some properties are known.
#   -Known  property -> value; '' is a property that is not set. Any other name is not known.
# Returns 'T', 'F' or 'U' (it depends on something that is not known, or the text does not parse).
# Syntax and precedence are the documented ones: comparison, NOT, AND, OR, XOR, EQV, IMP. An operator with
# '~' ignores case, and a number compared with a text that is none gives false, or true for '<>'.
function Resolve-TcpkMsiCondition {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][System.Collections.IDictionary]$Known)
    if ([string]::IsNullOrWhiteSpace($Text)) { return 'T' }
    $rx = '\G\s*(?:(?<lit>"[^"]*")|(?<num>-?\d+(?![\w.]))|(?<sym>[$?&!%]?[A-Za-z_][\w.]*)|(?<op>~?(?:<>|><|<=|>=|<<|>>|=|<|>))|(?<par>[()]))'
    $toks = New-Object 'System.Collections.Generic.List[object]'
    $at = 0
    $end = $Text.TrimEnd().Length
    while ($at -lt $end) {
        $m = [regex]::new($rx).Match($Text, $at)
        if (-not $m.Success) { Write-Verbose "Resolve-TcpkMsiCondition: '$Text' not understood at $at"; return 'U' }
        foreach ($g in 'lit', 'num', 'sym', 'op', 'par') {
            if (-not $m.Groups[$g].Success) { continue }
            $v = $m.Groups[$g].Value
            $kind = $g
            if ($g -eq 'sym' -and $v -match '^(NOT|AND|OR|XOR|EQV|IMP)$') { $kind = 'log'; $v = $v.ToUpperInvariant() }
            $toks.Add([pscustomobject]@{ Kind = $kind; Text = $v })
        }
        $at = $m.Index + $m.Length
    }
    $s = @{ At = 0; Bad = $false }
    $peek = { if ($s.At -lt $toks.Count) { $toks[$s.At] } else { $null } }
    # A value: { Known; Text }.
    $value = {
        $t = & $peek
        if (-not $t -or @('lit', 'num', 'sym') -notcontains $t.Kind) { $s.Bad = $true; return $null }
        $s.At++
        if ($t.Kind -eq 'lit') { return [pscustomobject]@{ Known = $true; Text = $t.Text.Substring(1, $t.Text.Length - 2); Number = $false } }
        if ($t.Kind -eq 'num') { return [pscustomobject]@{ Known = $true; Text = $t.Text; Number = $true } }
        $k = $false
        $x = ''
        foreach ($n in $Known.Keys) { if ($n -ceq $t.Text) { $k = $true; $x = "$($Known[$n])" } }
        [pscustomobject]@{ Known = $k; Text = $x; Number = $false }
    }
    $compare = {
        param($L, [string]$Op, $R)
        if (-not $L.Known -or -not $R.Known) { return 'U' }
        $cmp = [System.StringComparison]::Ordinal
        if ($Op.StartsWith('~')) { $cmp = [System.StringComparison]::OrdinalIgnoreCase; $Op = $Op.Substring(1) }
        $a = 0; $b = 0
        $ai = [int]::TryParse($L.Text, [ref]$a)
        $bi = [int]::TryParse($R.Text, [ref]$b)
        $ok = $false
        if ($ai -and $bi) {
            switch ($Op) {
                '=' { $ok = ($a -eq $b) } '<>' { $ok = ($a -ne $b) } '<' { $ok = ($a -lt $b) } '>' { $ok = ($a -gt $b) } '<=' { $ok = ($a -le $b) } '>=' { $ok = ($a -ge $b) }
                '><' { $ok = (($a -band $b) -ne 0) } '<<' { $ok = ((($a -shr 16) -band 0xFFFF) -eq $b) } '>>' { $ok = (($a -band 0xFFFF) -eq $b) }
            }
        } elseif ($L.Number -or $R.Number) {
            $ok = ($Op -eq '<>')
        } else {
            $c = [string]::Compare($L.Text, $R.Text, $cmp)
            switch ($Op) {
                '=' { $ok = ($c -eq 0) } '<>' { $ok = ($c -ne 0) } '<' { $ok = ($c -lt 0) } '>' { $ok = ($c -gt 0) } '<=' { $ok = ($c -le 0) } '>=' { $ok = ($c -ge 0) }
                '><' { $ok = ($L.Text.IndexOf($R.Text, $cmp) -ge 0) } '<<' { $ok = $L.Text.StartsWith($R.Text, $cmp) } '>>' { $ok = $L.Text.EndsWith($R.Text, $cmp) }
            }
        }
        if ($ok) { 'T' } else { 'F' }
    }
    $not = { param($x) if ($x -eq 'T') { 'F' } elseif ($x -eq 'F') { 'T' } else { 'U' } }
    $join = {
        param([string]$Op, [string]$A, [string]$B)
        switch ($Op) {
            'AND' { if ($A -eq 'F' -or $B -eq 'F') { return 'F' }; if ($A -eq 'U' -or $B -eq 'U') { return 'U' }; return 'T' }
            'OR'  { if ($A -eq 'T' -or $B -eq 'T') { return 'T' }; if ($A -eq 'U' -or $B -eq 'U') { return 'U' }; return 'F' }
            'IMP' { if ($A -eq 'F' -or $B -eq 'T') { return 'T' }; if ($A -eq 'U' -or $B -eq 'U') { return 'U' }; return 'F' }
        }
        if ($A -eq 'U' -or $B -eq 'U') { return 'U' }
        if (($A -eq $B) -eq ($Op -eq 'EQV')) { return 'T' }
        return 'F'
    }
    $order = @('IMP', 'EQV', 'XOR', 'OR', 'AND')
    $expr = {
        param([int]$Level)
        if ($s.Bad) { return 'U' }
        if ($Level -lt $order.Count) {
            $l = & $expr ($Level + 1)
            while (-not $s.Bad) {
                $t = & $peek
                if (-not $t -or $t.Kind -ne 'log' -or $t.Text -ne $order[$Level]) { break }
                $s.At++
                $r = & $expr ($Level + 1)
                $l = & $join $order[$Level] $l $r
            }
            return $l
        }
        $t = & $peek
        if ($t -and $t.Kind -eq 'log' -and $t.Text -eq 'NOT') { $s.At++; return (& $not (& $expr $Level)) }
        if ($t -and $t.Kind -eq 'par' -and $t.Text -eq '(') {
            $s.At++
            $x = & $expr 0
            $c = & $peek
            if (-not $c -or $c.Text -ne ')') { $s.Bad = $true; return 'U' }
            $s.At++
            return $x
        }
        $a = & $value
        if ($s.Bad) { return 'U' }
        $o = & $peek
        if ($o -and $o.Kind -eq 'op') {
            $s.At++
            $b = & $value
            if ($s.Bad) { return 'U' }
            return (& $compare $a $o.Text $b)
        }
        if (-not $a.Known) { return 'U' }
        # As text: the number can be longer than any integer type.
        if ($a.Number) { if ($a.Text.Trim('-', '0')) { return 'T' } else { return 'F' } }
        if ($a.Text) { return 'T' }
        return 'F'
    }
    $res = & $expr 0
    if ($s.Bad -or $s.At -ne $toks.Count) { Write-Verbose "Resolve-TcpkMsiCondition: '$Text' not understood"; return 'U' }
    return $res
}

# Does a system action run again once the product is installed? Returns { Repair; Remove }, each 'T', 'F'
# or 'U'. The values are those of msiexec /f (REINSTALL=ALL) and msiexec /x (REMOVE=ALL) on a product that
# is installed. An action no sequence row starts is 'U'.
function Get-TcpkMsiActionRuns {
    param([Parameter(Mandatory)]$Action)
    if (-not $Action.InSequence) { return [pscustomobject]@{ Repair = 'U'; Remove = 'U' } }
    $both = @{ Installed = '00:00:00'; ACTION = 'INSTALL'; ADDLOCAL = ''; ADDSOURCE = ''; ADVERTISE = ''; PATCH = ''; MSIPATCHREMOVE = ''; UPGRADINGPRODUCTCODE = '' }
    $fix = @{ REINSTALL = 'ALL'; REMOVE = '' }
    $del = @{ REINSTALL = ''; REMOVE = 'ALL' }
    foreach ($k in @($both.Keys)) { $fix[$k] = $both[$k]; $del[$k] = $both[$k] }
    [pscustomobject]@{ Repair = (Resolve-TcpkMsiCondition -Text $Action.Condition -Known $fix); Remove = (Resolve-TcpkMsiCondition -Text $Action.Condition -Known $del) }
}

# DLL names that the Binary table DLLs of some system actions import, that Windows finds in no system
# directory, and that a standard user can put into a directory of the machine PATH.
# LOADER FACT: the installer loads such a DLL in a msiexec.exe from System32 or SysWOW64, so the
# application directory is a system directory, and what is found nowhere there goes on to the current
# directory and PATH (documented search order). With which flags msiexec.exe loads the DLL is not
# documented, so a caller reports a lead.
# Nothing is read when no directory of the machine PATH takes a file of a standard user. The stream is
# written to the work folder of the tool to read its import table, under a name no loader looks for
# (image.bin), is never loaded, and is deleted again.
#   -Open  takes what was not read, one line each
# Writes { Binary; Actions; Names = string[]; Dir; By; Bitness; GapBefore }. GapBefore: a PATH directory
# before this one was not looked into and may hold the file.
function Get-TcpkMsiActionDllPlants {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package, [AllowNull()][AllowEmptyCollection()][object[]]$Actions, [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [int]$Max = 12)
    $dlls = @(@($Actions | Where-Object { $_ -and $_.Kind -eq 'dll' -and $_.From -eq 'binary' -and $_.Source }) | Group-Object -Property Source -CaseSensitive)
    if (-not $dlls.Count) { return }
    $plants = @(Get-TcpkMachinePathPlantDirs)
    if (-not $plants.Count) { return }
    $gaps = @(Get-TcpkMachinePathGaps)
    $n = 0
    foreach ($g in $dlls) {
        $n++
        if ($n -gt $Max -or (Test-TcpkCheckBudgetExpired)) { $Open.Add("$($Package.Path): imports of $($dlls.Count - $n + 1) custom action DLLs (limit of the check reached)"); break }
        $b = Read-TcpkMsiBinary -Path $Package.Path -Name $g.Name
        if (-not $b.Ok) { $Open.Add("$($Package.Path): custom action DLL $($g.Name) ($($b.Error))"); continue }
        $dir = ''
        $file = ''
        $hits = [ordered]@{}
        $bits = '64'
        try {
            $dir = Get-TcpkWorkDir -Kind extract -Leaf ('msi-' + [guid]::NewGuid().ToString('N'))
            $file = [System.IO.Path]::Combine($dir, 'image.bin')
            [System.IO.File]::WriteAllBytes($file, $b.Data)
            $info = Read-TcpkPe -Path $file
            if (-not $info) { $Open.Add("$($Package.Path): custom action DLL $($g.Name) (its import table was not read)"); continue }
            if (-not $info.IsPE32Plus) { $bits = '32' }
            $sys = Get-TcpkLoadPointSystemDir -Bitness $bits
            foreach ($kind in 'import', 'delay') {
                $list = $info.Imports
                if ($kind -eq 'delay') { $list = $info.DelayImports }
                foreach ($imp in @($list | Where-Object { $_ })) {
                    $v = Resolve-TcpkDllPlantability -Name "$imp" -LoadKind $kind -ImporterPath $file -ImporterInfo $info -AppDir $sys
                    if ($v.Class -ne 'phantom' -or $v.DependentLoadNoCwdPath) { continue }
                    $holder = Get-TcpkPathFirstHolder -Stem $v.Stem -Bitness $bits
                    $d = @($plants | Where-Object { $holder -lt 0 -or $_.Index -lt $holder }) | Select-Object -First 1
                    if (-not $d) { continue }
                    if (-not $hits.Contains($d.Dir)) { $hits[$d.Dir] = [pscustomobject]@{ Plant = $d; Names = (New-Object 'System.Collections.Generic.List[string]') } }
                    if (-not $hits[$d.Dir].Names.Contains($v.Stem)) { $hits[$d.Dir].Names.Add($v.Stem) }
                }
            }
        } catch {
            $Open.Add("$($Package.Path): custom action DLL $($g.Name) ($($_.Exception.Message))")
        } finally {
            try {
                if ($file -and [System.IO.File]::Exists($file)) { [System.IO.File]::Delete($file) }
                if ($dir -and [System.IO.Directory]::Exists($dir)) { [System.IO.Directory]::Delete($dir) }
            } catch { Write-Verbose "Get-TcpkMsiActionDllPlants: $dir not removed: $($_.Exception.Message)" }
        }
        foreach ($k in @($hits.Keys)) {
            $x = $hits[$k]
            [pscustomobject]@{
                Binary = $g.Name; Actions = @($g.Group | ForEach-Object { $_.Name }); Names = $x.Names.ToArray(); Dir = $x.Plant.Dir; By = "$($x.Plant.By)"
                Bitness = $bits; GapBefore = (@($gaps | Where-Object { $_.Index -lt $x.Plant.Index }).Count -gt 0)
            }
        }
    }
}

# What the two checks say about a property of the user in one system action. Returns $null when there is
# none, else { Severity; Use; Evidence; Text; Fix; Cwe }.
#   HIGH    it decides the program, or is part of a cmd or PowerShell command
#   MEDIUM  it is an argument of another program
# Input of a DLL or script and directory keys give no finding: an installer needs both to let the user
# choose a port or a folder, and what the code does with them is not in the tables.
function Get-TcpkMsiPropertyFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package, [Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Passable)
    $rank = @{ 'program' = 0; 'shell-argument' = 1; 'argument' = 2 }
    $hits = @(Get-TcpkMsiPropertyReach -Package $Package -Action $Action -Passable $Passable | Where-Object { $_.Use -ne 'data' -and -not $_.Directory } |
        Sort-Object -Property @{ Expression = { $rank[$_.Use] } }, Property)
    if (-not $hits.Count) { return $null }
    $top = $hits[0]
    $what = @{
        'program'        = 'decides which program it starts'
        'shell-argument' = 'is part of the command it gives to cmd or PowerShell, so it can hold further commands'
        'argument'       = 'is in the arguments of the program it starts'
    }[$top.Use]
    $by = @{
        'default-list'             = 'It is on the fixed list of properties Windows Installer takes from any user.'
        'secure-custom-properties' = 'The package lists it in SecureCustomProperties, which lets any user pass it to an elevated run.'
        'package-property'         = 'The package sets EnableUserControl, which lets any user pass every public property to an elevated run.'
        'machine-policy'           = 'The policy EnableUserControl is set on this host, which lets any user pass every public property to an elevated run.'
    }[$top.By]
    $props = @($hits | Select-Object -First 10 | ForEach-Object { "$($_.Property)($($_.Use)/$($_.By))" }) -join ','
    if ($hits.Count -gt 10) { $props = "$props,(+$($hits.Count - 10) more)" }
    $ev = "$(Format-TcpkMsiAction -Action $Action); user-properties=$props; target=$(ConvertTo-TcpkEvidenceText $Action.Target 200)"
    if ($Action.Data.Count) { $ev = "$ev; action-data=$(ConvertTo-TcpkEvidenceText (@($Action.Data) -join ' // ') 200)" }
    [pscustomobject]@{
        Severity = $(if ($top.Use -eq 'argument') { 'MEDIUM' } else { 'HIGH' }); Use = $top.Use; Evidence = $ev
        Cwe = $(if ($top.Use -eq 'argument') { @('CWE-269', 'CWE-88') } else { @('CWE-269', 'CWE-78') })
        Text = "The custom action '$($Action.Name)' runs in the system context, and the property $($top.Property) $what. $by"
        Fix = 'Take the property out of the command line of the system action, or out of SecureCustomProperties when a standard user does not have to set it: the list opens a property, it does not protect it. Do not set EnableUserControl. Check the value inside the action against what is allowed.'
    }
}

# The evidence tokens of a system action.
function Format-TcpkMsiAction {
    param([Parameter(Mandatory)]$Action)
    $n = $Action.Name -replace '[,;|=:]', '_'
    $c = 'none'
    if (-not $Action.InSequence) { $c = 'not-in-sequence' } elseif ($Action.Condition) { $c = ConvertTo-TcpkEvidenceText $Action.Condition 160 }
    "action=$n; action-type=0x$('{0:X}' -f ($Action.Type -band 0xFFFF)); kind=$($Action.Kind); source=$($Action.From); phase=$($Action.Phase); condition=$c; loader=msi-action:${n}:LocalSystem; loader-class=system"
}

# Evidence, text and fix for one record of Get-TcpkMsiActionDllPlants.
function Format-TcpkMsiDllPlant {
    param([Parameter(Mandatory)]$Plant)
    $why = 'search-flags-of-msiexec'
    if ($Plant.GapBefore) { $why = "$why,an-earlier-directory-was-not-looked-at" }
    $acts = @($Plant.Actions | Select-Object -First 8 | ForEach-Object { $_ -replace '[,;|=:]', '_' }) -join ','
    [pscustomobject]@{
        Evidence = "binary=$(ConvertTo-TcpkEvidenceText $Plant.Binary); names=$(@($Plant.Names | Select-Object -First 12) -join ','); actions=$acts; importer-bitness=$($Plant.Bitness); plant-dir=$(ConvertTo-TcpkEvidenceText $Plant.Dir); item=dir; writable-by=$(ConvertTo-TcpkEvidenceText $Plant.By); loader=msi-action:$(@($Plant.Actions)[0] -replace '[,;|=:]', '_'):LocalSystem; loader-class=system; unverified=$why"
        Text = "The DLL '$($Plant.Binary)' in the Binary table runs in the system context. It imports $(@($Plant.Names | Select-Object -First 5) -join ', '), which is in no system directory of this host, so the search goes on along PATH. The machine PATH has $($Plant.Dir), where a standard user can create files: $($Plant.By). A DLL of that name there is loaded by the SYSTEM process the next time the package is installed, repaired or removed. Not verified: the flags msiexec.exe loads the DLL with, which can take PATH out of the search."
        Fix = 'Link the custom action DLL statically, so that it imports system DLLs only. On this host, take write access for standard users from the PATH directory.'
    }
}
