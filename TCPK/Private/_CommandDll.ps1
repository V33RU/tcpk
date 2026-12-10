#requires -Version 5.1
# DLLs that a scheduled task or a service names without starting them as a program: the argument of
# rundll32.exe and regsvr32.exe, and the COM handler of a task. No findings are created here.
#
#   Add-TcpkTaskDllAction       one task action into the list of the host index (_DllLoader.ps1)
#   Resolve-TcpkCommandDll      the DLL a rundll32 or regsvr32 command loads
#   Get-TcpkTargetCommandDlls   the DLLs of that kind that are in the audited tree
#   Add-TcpkLoaderCommandDlls   the same as loader contexts, for the import checks
#
# LOADER FACTS
#   * Documented: 'rundll32 <dll>,<entry> [arguments]' and 'regsvr32 [switches] <dll>' load the DLL into
#     their own process, which runs as the principal of the task or the account of the service.
#   * Documented: a COM handler action (TASK_ACTION_COM_HANDLER, 5) names a class, and the task scheduler
#     starts it under the principal of the task. An in-process class is loaded by the process that asks
#     for it. NOT documented: which process that is. taskhostw.exe is what is seen, so what follows from
#     its import tables is a lead.
#   * A DLL given without a directory is searched for like any other LoadLibrary name: the folder of the
#     host program (System32), the current directory, PATH.
# The folder of such a DLL is not an application directory. The contexts carry HostImage, and
# _DllLoader.ps1 treats the DLL like the ServiceDll of a shared service.

# One entry of the DllCommands list in the host index.
#   Source   task | service
#   How      command | handler
#   Error    why the action was not read, '' when it was
#   Wrapper  the service wrapper that starts the command, '' when the service control manager does
function New-TcpkDllCommand {
    param(
        [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$How, [string]$Name = '', [string]$Account = '', [string]$Class = '',
        [string]$Image = '', [string]$Arguments = '', [string]$StartIn = '', [string]$Clsid = '', [string]$Wrapper = '', [string]$Problem = ''
    )
    [pscustomobject]@{
        Source = $Source; How = $How; Name = $Name; Account = $Account; Class = $Class; Image = $Image; Arguments = $Arguments
        StartIn = $StartIn; Clsid = $Clsid; Wrapper = $Wrapper; Error = $Problem
    }
}

# Cheap text test: does this name rundll32 or regsvr32 at all?
function Test-TcpkDllHostText {
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $oic = [System.StringComparison]::OrdinalIgnoreCase
    return ("$Text".IndexOf('rundll32', $oic) -ge 0 -or "$Text".IndexOf('regsvr32', $oic) -ge 0)
}

# Keep a task action that loads a DLL. Called for every action of a task with a privileged principal
# while the tasks are enumerated, so the task list is read once.
function Add-TcpkTaskDllAction {
    param(
        [AllowNull()][AllowEmptyCollection()]$List, [AllowNull()]$Action, [int]$Type,
        [string]$Name, [string]$Account, [string]$Class
    )
    if ($null -eq $List -or $null -eq $Action -or ($Type -ne 0 -and $Type -ne 5)) { return }
    $at = @{ Source = 'task'; Name = $Name; Account = $Account; Class = $Class }
    try {
        if ($Type -eq 5) {
            $id = "$($Action.ClassId)".Trim()
            if ($id -and -not $id.StartsWith('{')) { $id = "{$id}" }
            if ($id) { $List.Add((New-TcpkDllCommand @at -How 'handler' -Clsid $id)) }
            return
        }
        if (-not (Test-TcpkDllHostText "$($Action.Path)")) { return }
        $List.Add((New-TcpkDllCommand @at -How 'command' -Image "$($Action.Path)" -Arguments "$($Action.Arguments)" -StartIn "$($Action.WorkingDirectory)"))
    } catch {
        Write-Verbose "loader context: action of task $Name not read: $($_.Exception.Message)"
        $List.Add((New-TcpkDllCommand @at -How 'command' -Problem 'task action not read'))
    }
}

# The DLL a rundll32 or regsvr32 command loads.
#   -Image, -Arguments  the program and its arguments as stored
#   -Identity           loader class of the account, for %VAR%
#   -StartIn            working directory as stored, '' for System32
# Returns $null when the image is neither program, else [pscustomobject]@{ How = 'rundll32'|'regsvr32';
# HostImage; Raw; Path; Status; Unsure }. Status:
#   local      Path is on a local volume. Unsure says when the directory was taken from -StartIn
#   search     a name without a directory that System32 has, or with no start directory to look in
#   unparsed   no DLL file name was read from the arguments
#   not-windows-host  a program of that name outside the Windows directory
#   anything else     Resolve-TcpkServiceDllPath: network, mapped-drive, other-drive, unresolved-variable
# No file is opened, except the links on a local start directory.
function Resolve-TcpkCommandDll {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Image, [AllowEmptyString()][AllowNull()][string]$Arguments,
        [string]$Identity = 'system', [AllowEmptyString()][AllowNull()][string]$StartIn = ''
    )
    $bits = '64'
    if (-not (Test-TcpkDllResolveOs64)) { $bits = '32' }
    $img = "$((Expand-TcpkLoaderEnvString -Value "$Image".Trim().Trim('"').Trim() -Identity $Identity -Bitness $bits).Value)"
    $how = (Get-TcpkWinPathLeaf $img).ToLowerInvariant()
    if ($how.EndsWith('.exe')) { $how = $how.Substring(0, $how.Length - 4) }
    if (@('rundll32', 'regsvr32') -notcontains $how) { return $null }
    $res = [pscustomobject]@{ How = $how; HostImage = ''; Raw = ''; Path = ''; Status = 'unparsed'; Unsure = '' }

    $dir = (Get-TcpkWinPathDir $img).TrimEnd('\')
    if ($dir) {
        $sr = Get-TcpkLoadPointSystemRoot
        $in = @('System32', 'Sysnative', 'SysWOW64' | Where-Object { $sr -and $dir -ieq "$sr\$_" })
        if (-not $in.Count) { $res.Status = 'not-windows-host'; return $res }
        if ($in[0] -eq 'SysWOW64') { $bits = '32' }
    }
    $res.HostImage = Get-TcpkWindowsHostExe -Name "$how.exe" -Bitness $bits

    $argText = "$((Expand-TcpkLoaderEnvString -Value "$Arguments" -Identity $Identity -Bitness $bits).Value)"
    $c = Resolve-TcpkUninstallCommand -CommandLine "$how.exe $argText"
    if ($c.Kind -eq 'unresolved') { $res.Status = 'unresolved-variable'; return $res }
    if (-not $c.Dll) { return $res }
    $res.Raw = "$($c.Dll)"
    $f = Resolve-TcpkServiceDllPath -Raw $res.Raw -Kind 'ExpandString' -Bitness $bits
    $res.Status = "$($f.Status)"
    $res.Path = "$($f.Path)"
    if ($res.Status -ne 'unrooted') { return $res }

    # 'x.dll' or 'bin\x.dll'. 'C:x.dll' and '\x.dll' depend on the current drive and stay unrooted.
    $res.Path = ''
    if ($res.Raw.IndexOf(':') -ge 0 -or $res.Raw[0] -eq '\' -or $res.Raw[0] -eq '/') { return $res }
    $res.Status = 'search'
    $bare = ($res.Raw.IndexOfAny([char[]]@('\', '/')) -lt 0)
    if ($bare -and (Test-TcpkDllInSystemDirs -Stem $res.Raw.ToLowerInvariant() -Bitness $bits)) { return $res }
    $sd = Resolve-TcpkTaskStartDir -Raw $StartIn -Bitness $bits
    if ($sd.Status -eq 'default') { return $res }
    if ($sd.Status -ne 'local') { $res.Status = "$($sd.Status)"; return $res }
    $f = Resolve-TcpkServiceDllPath -Raw ($sd.Dir.TrimEnd('\') + '\' + $res.Raw) -Kind 'ExpandString' -Bitness $bits
    $res.Status = "$($f.Status)"
    $res.Path = "$($f.Path)"
    $res.Unsure = 'dll-taken-from-the-start-directory'
    return $res
}

# The DLLs in the audited tree that a task or service loads this way.
#   -Root    audited directory
#   -Source  'task' or 'service', '' for both
# Returns [pscustomobject]@{ State; Items; Unread }.
#   State   evaluated | not-evaluated (off Windows, or a directory that holds the whole machine)
#   Items   { Source; Name; Account; Class; How = 'rundll32'|'regsvr32'|'com-handler'; HostImage; Path;
#           Clsid; Wrapper; Unsure; HostUnsure }. Path is on a local volume. Unsure: what is not
#           established about the file being loaded. HostUnsure: the same about the process.
#   Unread  commands that name the tree and whose DLL was not looked at
# A command whose DLL is elsewhere belongs to another product and is not in the list, whatever the task
# or service is called. Task handlers are joined with the classes the target registers
# (_ComTarget.ps1), so no class of Windows or of another product is read.
function Get-TcpkTargetCommandDlls {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Root, [ValidateSet('', 'task', 'service')][string]$Source = '',
        [AllowNull()]$HostIndex = $null
    )
    $res = [pscustomobject]@{ State = 'not-evaluated'; Items = @(); Unread = @() }
    if (-not $Root -or -not (Test-TcpkDllResolveOnWindows)) { return $res }
    if ($null -eq $HostIndex) { $HostIndex = Get-TcpkLoaderHostIndex }
    $cmds = @()
    if ($HostIndex.PSObject.Properties['DllCommands']) { $cmds = @($HostIndex.DllCommands | Where-Object { $_ -and (-not $Source -or $_.Source -eq $Source) }) }
    $res.State = 'evaluated'
    if (-not $cmds.Count) { return $res }
    if (Test-TcpkLoadPointRootTooBroad -Root $Root) {
        $res.State = 'not-evaluated'
        $res.Unread = @("commands that load a DLL (the audited path '$Root' is a system-wide directory, so a DLL below it is not necessarily the target's)")
        return $res
    }
    $items = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $names = @(Get-TcpkRootNames -Root $Root)
    $add = {
        param($Cmd, [string]$How, [string]$HostImage, [string]$File, [string]$Unsure, [string]$HostUnsure)
        $items.Add([pscustomobject]@{
            Source = $Cmd.Source; Name = $Cmd.Name; Account = $Cmd.Account; Class = $Cmd.Class; How = $How; HostImage = $HostImage
            Path = $File; Clsid = $Cmd.Clsid; Wrapper = $Cmd.Wrapper; Unsure = $Unsure; HostUnsure = $HostUnsure
        })
    }

    foreach ($c in @($cmds | Where-Object { $_.How -eq 'command' })) {
        $label = "$($c.Source) $($c.Name)"
        if ($c.Error) { $unread.Add("$label ($($c.Error))"); continue }
        $r = Resolve-TcpkCommandDll -Image $c.Image -Arguments $c.Arguments -Identity $c.Class -StartIn $c.StartIn
        if (-not $r) { continue }
        $in = ConvertTo-TcpkTreePath -Path $r.Path -Names $names
        if ($in) {
            if ($r.Status -eq 'local') { & $add $c $r.How $r.HostImage $in $r.Unsure '' }
            else { $unread.Add("${label}: $($r.Path) ($($r.Status), not opened)") }
            continue
        }
        if (@('unparsed', 'unresolved-variable', 'not-windows-host', 'unrooted', 'search') -notcontains $r.Status) { continue }
        # No DLL file was found. The command is the target's when its text holds the audited directory.
        $x = Expand-TcpkLoaderEnvString -Value "$($c.Image) $($c.Arguments)" -Identity $c.Class
        if ($x.Value.Replace('/', '\').IndexOf($Root.TrimEnd('\', '/').Replace('/', '\'), [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $unread.Add("${label}: $($r.How) $($c.Arguments) ($($r.Status))")
        }
    }

    $handlers = @($cmds | Where-Object { $_.How -eq 'handler' })
    if ($handlers.Count) {
        $t = Get-TcpkComTargetClasses -Root $Root
        if (@($t.Unread).Count) { $unread.Add("COM handlers of $($handlers.Count) tasks: the classes the target registers were not all read ($(@($t.Unread)[0]))") }
        # taskhostw.exe has the bitness of Windows, and an in-process class is taken from that view only.
        $byId = @{}
        foreach ($k in @($t.Classes)) { if ("$($k.View)" -ne '32') { $byId["$($k.Clsid)"] = $k } }
        $exe = ''
        if ($byId.Count) { $exe = Get-TcpkWindowsHostExe -Name 'taskhostw.exe' }
        foreach ($h in $handlers) {
            $k = $byId[$h.Clsid]
            if (-not $k) { continue }
            $open = @()
            if ($k.TreatAs -and $k.TreatAs -ine $k.Clsid) { $open += 'class-redirected-by-treatas' }
            # With a program beside the DLL, COM may start the program instead.
            if (@($k.Servers | Where-Object { $_.SubKey -eq 'LocalServer32' }).Count) { $open += 'class-also-has-a-program' }
            $dll = @($k.Servers | Where-Object { $_.SubKey -eq 'InprocServer32' -and $_.InTree })
            if (-not $dll.Count) { $unread.Add("task $($h.Name): COM handler $($h.Clsid) is a program of the target, not a DLL"); continue }
            foreach ($s in $dll) {
                if ("$($s.Target.Status)" -ne 'resolved') { $unread.Add("task $($h.Name): $($s.Target.Path) ($($s.Target.Status), not opened)"); continue }
                $why = $open
                if (-not $s.Verified) { $why = @($open) + 'server-file-not-verified' }
                & $add $h 'com-handler' $exe "$($s.Target.Path)" ($why -join ',') 'process-of-the-task-handler'
            }
        }
    }
    $res.Items = $items.ToArray()
    $res.Unread = @($unread.ToArray() | Select-Object -Unique)
    return $res
}

# Those DLLs as loader contexts: file key -> contexts with the host program as HostImage. Returns
# 'partial' when the DLL of a command was not looked at, 'evaluated' otherwise.
function Add-TcpkLoaderCommandDlls {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Map, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$HostIndex)
    $t = Get-TcpkTargetCommandDlls -Root $Root -HostIndex $HostIndex
    foreach ($i in @($t.Items)) {
        if (-not $i.HostImage) { continue }
        Add-TcpkLoaderEntry -Map $Map -Key (ConvertTo-TcpkLoaderKey $i.Path) -Context (New-TcpkCommandDllContext -Item $i -WithHost)
    }
    if (@($t.Unread).Count) { return 'partial' }
    return 'evaluated'
}

# The loader context of one item.
#   -WithHost  for the imports of the DLL: what is not known about the process counts too
function New-TcpkCommandDllContext {
    param([Parameter(Mandatory)]$Item, [switch]$WithHost)
    $open = @($Item.Unsure | Where-Object { $_ })
    if ($WithHost) { $open = @($Item.Unsure, $Item.HostUnsure | Where-Object { $_ }) }
    New-TcpkLoaderContext -Kind $Item.Source -Name $Item.Name -Account $Item.Account -Class $Item.Class -HostImage $Item.HostImage `
        -Wrapper $Item.Wrapper -Unsure ($open -join ',')
}

# Items grouped by file: { Path; Items; Top }. Items with every fact read come alone when there are any,
# strongest account first; Top is the first.
#   -Only  one file, '' for all
function Get-TcpkCommandDllFiles {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Items, [AllowEmptyString()][string]$Only = '')
    $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
    $files = [ordered]@{}
    $ok = ConvertTo-TcpkLoaderKey $Only
    foreach ($i in @($Items | Where-Object { $_ })) {
        $k = ConvertTo-TcpkLoaderKey $i.Path
        if (-not $k -or ($ok -and $k -ne $ok)) { continue }
        if (-not $files.Contains($k)) { $files[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $files[$k].Add($i)
    }
    foreach ($k in @($files.Keys)) {
        $use = @($files[$k] | Where-Object { -not $_.Unsure })
        if (-not $use.Count) { $use = @($files[$k].ToArray()) }
        $use = @($use | Sort-Object -Property @{ Expression = { [int]$rank["$($_.Class)"] }; Descending = $true }, Name)
        [pscustomobject]@{ Path = $use[0].Path; Items = $use; Top = $use[0] }
    }
}

# What the two checks for such DLLs say about one file.
#   -Group  Get-TcpkCommandDllFiles
#   -Facts  Get-TcpkStartedFileFacts
# Returns [pscustomobject]@{ Leaf; Severity; Confidence; Observed; Basis; Evidence; Runs; Tail }.
function Get-TcpkCommandDllReport {
    param([Parameter(Mandatory)]$Group, [Parameter(Mandatory)]$Facts, [Parameter(Mandatory)][string]$Root, [string]$HostToken = '')
    $top = $Group.Top
    $ldr = Get-TcpkLoaderContextSummary -Contexts @($Group.Items | Select-Object -First 5 | ForEach-Object { New-TcpkCommandDllContext -Item $_ })
    $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $Group.Path + '"') -TargetRoot $Root -MatchDetail "$($top.Source) $($top.Name)" -ActionableSeverity 'HIGH'
    $gaps = @("$($top.Unsure)".Split([char]',') | Where-Object { $_ })
    $sure = (-not $gaps.Count)
    $ev = New-Object 'System.Collections.Generic.List[string]'
    foreach ($x in $Facts.Tokens) { $ev.Add($x) }
    $ev.Add("loaded-by=$($top.How)")
    if ($top.Clsid) { $ev.Add("clsid=$($top.Clsid)") }
    $ev.Add("commands=$(@($Group.Items).Count)")
    $ev.Add("loader=$($ldr.Token)")
    $ev.Add("loader-class=$($ldr.Class)")
    $ev.Add("loader-host=$HostToken")
    if (-not $sure) { $ev.Add("unverified=$($gaps -join ',')") }
    elseif ($b.Established) { $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $Facts.Dir)"); $ev.Add('boundary=true') }
    $runs = "It runs as $($top.Account), so the code of whoever wrote the file runs with that account."
    if ($ldr.Class -eq 'elevated') { $runs = "It runs as $($top.Account): with an administrator's token when an administrator is logged on, and the code of whoever wrote the file gets that token." }
    $tail = ''
    if (-not $sure) { $tail = " Not established: $($gaps -join ', '). Confirm with a load trace of the process." }
    $conf = 'Confirmed'
    $obs = 'Measured'
    if (-not $sure) { $conf = 'Inferred'; $obs = 'Inferred' }
    [pscustomobject]@{
        Leaf = (Get-TcpkWinPathLeaf $Group.Path); Severity = $b.Severity; Confidence = $conf; Observed = $obs; Basis = $b.Basis
        Evidence = ($ev.ToArray() -join '; '); Runs = $runs; Tail = $tail
    }
}
