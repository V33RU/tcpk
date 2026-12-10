#requires -Version 5.1
# Native libraries that managed code loads by a call instead of a P/Invoke declaration
# (Test-TcpkManagedNativeLoad). Reading the calls from IL, and judging a name or a path.
#
# LOADER FACTS (Microsoft Learn: NativeLibrary, LoadLibraryEx, AssemblyLoadContext).
#   LoadLibrary(Ex), NativeLibrary.Load(name)
#       a bare name is searched for from the directory of the PROCESS image; the directory of the calling
#       assembly is not searched. A full path is the only place. A relative path is appended to each
#       directory of the search.
#   NativeLibrary.Load(name, assembly, searchPath)
#       searched for like a P/Invoke of that assembly. searchPath null: the attribute of the assembly.
#   AssemblyLoadContext.LoadUnmanagedDllFromPath(path)
#       takes a full path.
#   LoadLibraryEx flags: 0x2, 0x20 and 0x40 map the file as data or resources, and no code of it runs.
#       0x80 takes only a file that is signed. 0x100 to 0x1000 name the directories of the search.
#   LoadLibrary appends .dll to a name without an extension.
#
# An argument is used only when it is a literal in the same stretch of code as the call: one that comes
# from a variable, a field or two branches that meet says nothing here.

$script:TcpkNativeLoadEntryRx = '^LoadLibrary(?:Ex)?[AW]?$'

# The instruction that puts a value on the stack for the call -Ins. -Depth 0 is the last argument.
# $null when the value comes out of a branch, or an instruction is not known.
function Get-TcpkIlArgumentSource {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Ins, [int]$Depth, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[int]]$Targets)
    if ($Targets.Contains([int]$Ins.Offset)) { return $null }       # two branches meet at the call
    $left = $Depth
    $cur = $Ins.Previous
    for ($n = 0; $null -ne $cur -and $n -lt 200; $n++) {
        $fx = Get-TcpkIlStackEffect -Ins $cur
        if ("$($cur.OpCode.Name)" -eq 'initobj') { $fx = @(1, 0) }        # 'null' for a Nullable argument
        if ($null -eq $fx) { return $null }
        if ($left -lt $fx[1]) { return $cur }
        if ($Targets.Contains([int]$cur.Offset)) { return $null }
        $left = $left - $fx[1] + $fx[0]
        $cur = $cur.Previous
    }
    return $null
}

# Offsets that a branch or a switch of a method jumps to.
function Get-TcpkIlTargets {
    param([Parameter(Mandatory)]$Body)
    $set = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($i in $Body.Instructions) {
        if ($null -eq $i.Operand) { continue }
        if ($i.Operand -is [Mono.Cecil.Cil.Instruction]) { [void]$set.Add([int]$i.Operand.Offset) }
        elseif ($i.Operand -is [Mono.Cecil.Cil.Instruction[]]) { foreach ($t in $i.Operand) { [void]$set.Add([int]$t.Offset) } }
    }
    return ,$set
}

# An optional number: the LoadLibraryEx flags, or a DllImportSearchPath? argument.
# Returns @{ Known; Value }. Value $null with Known: the argument is null.
function Get-TcpkIlNumberArgument {
    param([Parameter(Mandatory)]$Ins, [int]$Depth, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[int]]$Targets)
    $res = [pscustomobject]@{ Known = $false; Value = $null }
    $src = Get-TcpkIlArgumentSource -Ins $Ins -Depth $Depth -Targets $Targets
    if ($null -eq $src) { return $res }
    $op = "$($src.OpCode.Name)"
    if ($op -eq 'newobj' -and "$($src.Operand.DeclaringType.FullName)".StartsWith('System.Nullable`1')) {
        $src = Get-TcpkIlArgumentSource -Ins $src -Depth 0 -Targets $Targets
        if ($null -eq $src) { return $res }
    } elseif ($op -like 'ldloc*' -and $src.Previous -and "$($src.Previous.OpCode.Name)" -eq 'initobj' -and
        "$($src.Previous.Operand.FullName)".StartsWith('System.Nullable`1') -and -not $Targets.Contains([int]$src.Offset)) {
        # 'ldloca x; initobj Nullable; ldloc x' is how a compiler passes null.
        $res.Known = $true
        return $res
    }
    $n = Get-TcpkIlI4Value -Ins $src
    if ($null -ne $n) { $res.Known = $true; $res.Value = [int]$n }
    return $res
}

# What a called method loads. Returns @{ Api; Form; NameAt; NumberAt } or $null. Form: os, assembly,
# path, hook. NameAt and NumberAt count from the last argument, -1 for none.
function Get-TcpkNativeLoadApi {
    param([Parameter(Mandatory)]$Method)
    $type = "$($Method.DeclaringType.FullName)"
    $name = "$($Method.Name)"
    $api = ''; $form = ''
    if ($type -eq 'System.Runtime.InteropServices.NativeLibrary') {
        if ($name -eq 'SetDllImportResolver') { return [pscustomobject]@{ Api = 'NativeLibrary.SetDllImportResolver'; Form = 'hook'; NameAt = -1; NumberAt = -1 } }
        if ($name -ne 'Load' -and $name -ne 'TryLoad') { return $null }
        $api = "NativeLibrary.$name"
        $form = 'os'
        if (@($Method.Parameters | Where-Object { "$($_.ParameterType.FullName)" -eq 'System.Reflection.Assembly' }).Count) { $form = 'assembly' }
    } elseif ($type -eq 'System.Runtime.Loader.AssemblyLoadContext') {
        if ($name -eq 'add_ResolvingUnmanagedDll') { return [pscustomobject]@{ Api = 'AssemblyLoadContext.ResolvingUnmanagedDll'; Form = 'hook'; NameAt = -1; NumberAt = -1 } }
        if ($name -ne 'LoadUnmanagedDllFromPath') { return $null }
        $api = "AssemblyLoadContext.$name"
        $form = 'path'
    } else {
        $d = $Method -as [Mono.Cecil.MethodDefinition]
        if ($null -eq $d -or -not $d.IsPInvokeImpl -or -not $d.PInvokeInfo -or -not $d.PInvokeInfo.Module) { return $null }
        $api = "$($d.PInvokeInfo.EntryPoint)"
        if (-not $api) { $api = $name }
        if ($api -notmatch $script:TcpkNativeLoadEntryRx) { return $null }
        if (@('kernel32.dll', 'kernelbase.dll') -notcontains (ConvertTo-TcpkDllStem -Name "$($d.PInvokeInfo.Module.Name)")) { return $null }
        $form = 'os'
    }
    $nameAt = -1; $numAt = -1
    $last = $Method.Parameters.Count - 1
    for ($i = 0; $i -le $last; $i++) {
        $t = "$($Method.Parameters[$i].ParameterType.FullName)"
        if ($t -eq 'System.String' -and $nameAt -lt 0) { $nameAt = $last - $i }
        elseif ($t.StartsWith('System.Nullable`1')) { $numAt = $last - $i }
    }
    # LoadLibraryEx(name, file, flags): the flags are last, as a number or an enum.
    if ($api -like 'LoadLibraryEx*' -and $last -eq 2) { $numAt = 0 }
    if ($nameAt -lt 0) { return $null }
    return [pscustomobject]@{ Api = $api; Form = $form; NameAt = $nameAt; NumberAt = $numAt }
}

# The calls of one assembly.
# Returns @{ Ok; Error; Hardened (imports SetDefaultDllDirectories); Calls = @({ Api; Form; Name; Number;
# NumberKnown; Where; Il }); Hooks = string[]; Dynamic (calls whose name is no literal) }.
# Number: LoadLibraryEx flags or the DllImportSearchPath value that applies, $null for none.
function Read-TcpkNativeLoadCalls {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Hardened = $false; Calls = @(); Hooks = @(); Dynamic = 0 }
    if (-not (Initialize-TcpkCecil)) { $res.Error = 'Mono.Cecil is not available'; return $res }
    $calls = New-Object 'System.Collections.Generic.List[object]'
    $hooks = New-Object 'System.Collections.Generic.List[string]'
    $asm = $null
    try {
        $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($Path)
        $mod = $asm.MainModule
        $use = $false
        foreach ($r in $mod.GetMemberReferences()) {
            $m = $r -as [Mono.Cecil.MethodReference]
            if ($null -ne $m -and (Get-TcpkNativeLoadApi -Method $m)) { $use = $true; break }
        }
        foreach ($t in $mod.GetTypes()) {
            foreach ($m in $t.Methods) {
                if ($m.IsPInvokeImpl) {
                    if ($m.PInvokeInfo -and "$($m.PInvokeInfo.EntryPoint)$($m.Name)" -like '*SetDefaultDllDirectories*') { $res.Hardened = $true }
                    if (-not $use -and (Get-TcpkNativeLoadApi -Method $m)) { $use = $true }
                } elseif ($m.Name -eq 'LoadUnmanagedDll' -and $m.IsVirtual -and "$($t.BaseType.FullName)" -eq 'System.Runtime.Loader.AssemblyLoadContext') {
                    $hooks.Add("AssemblyLoadContext.LoadUnmanagedDll overridden in $($t.FullName)")
                }
            }
        }
        if ($use) {
            $attr = @($asm.CustomAttributes | Where-Object { "$($_.AttributeType.FullName)" -eq 'System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute' })
            $own = $null
            if ($attr.Count -and $attr[0].ConstructorArguments.Count) { $own = [int]$attr[0].ConstructorArguments[0].Value }
            foreach ($t in $mod.GetTypes()) {
                if (Test-TcpkCheckBudgetExpired) { $res.Error = 'time ran out'; break }
                foreach ($m in $t.Methods) { if ($m.HasBody) { Add-TcpkNativeLoadCalls -Result $res -Calls $calls -Hooks $hooks -Method $m -AssemblySearch $own } }
            }
        }
        $res.Ok = (-not $res.Error)
    } catch {
        $res.Error = $_.Exception.Message
        Write-Verbose "Read-TcpkNativeLoadCalls: $Path : $($res.Error)"
    } finally { if ($asm) { $asm.Dispose() } }
    $res.Calls = $calls.ToArray()
    $res.Hooks = @($hooks | Select-Object -Unique)
    return $res
}

function Add-TcpkNativeLoadCalls {
    param(
        [Parameter(Mandatory)]$Result, [Parameter(Mandatory)][AllowEmptyCollection()]$Calls, [Parameter(Mandatory)][AllowEmptyCollection()]$Hooks,
        [Parameter(Mandatory)]$Method, [Nullable[int]]$AssemblySearch = $null
    )
    $targets = $null
    foreach ($i in $Method.Body.Instructions) {
        if ($i.OpCode.Name -ne 'call' -and $i.OpCode.Name -ne 'callvirt') { continue }
        $ref = $i.Operand -as [Mono.Cecil.MethodReference]
        if ($null -eq $ref) { continue }
        $api = Get-TcpkNativeLoadApi -Method $ref
        if ($null -eq $api) { continue }
        $where = "$($Method.DeclaringType.FullName)::$($Method.Name)"
        if ($api.Form -eq 'hook') { $Hooks.Add("$($api.Api) in $where"); continue }
        if ($null -eq $targets) { $targets = Get-TcpkIlTargets -Body $Method.Body }
        $src = Get-TcpkIlArgumentSource -Ins $i -Depth $api.NameAt -Targets $targets
        if ($null -eq $src -or "$($src.OpCode.Name)" -ne 'ldstr') { $Result.Dynamic++; continue }
        $num = [pscustomobject]@{ Known = $true; Value = $null }
        if ($api.NumberAt -ge 0) { $num = Get-TcpkIlNumberArgument -Ins $i -Depth $api.NumberAt -Targets $targets }
        if ($api.Form -eq 'assembly' -and $num.Known -and $null -eq $num.Value) { $num.Value = $AssemblySearch }
        $Calls.Add([pscustomobject]@{
            Api = $api.Api; Form = $api.Form; Name = "$($src.Operand)"; Number = $num.Value; NumberKnown = $num.Known
            Where = $where; Il = ('IL_{0:X4}: {1}' -f $i.Offset, $i.OpCode.Name)
        })
    }
}

# What kind of name a call hands over.
#   bare      searched for
#   full      a full local path
#   relative  appended to each directory of the search
#   none      a data or resource load, a load that takes signed files only, a share or a device (Why)
function Get-TcpkNativeLoadName {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Call)
    $res = [pscustomobject]@{ Kind = 'none'; Path = ''; Why = ''; Open = '' }
    $n = "$($Call.Name)".Trim()
    if (-not $n -or $n.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0 -or $n.IndexOfAny([char[]]'*?"<>|') -ge 0) { $res.Why = 'no file name'; return $res }
    if ($Call.Api -like 'LoadLibraryEx*' -and $Call.NumberKnown -and $null -ne $Call.Number) {
        if (($Call.Number -band 0x62) -ne 0) { $res.Why = 'loaded as data or resources, no code runs'; return $res }
        if (($Call.Number -band 0x80) -ne 0) { $res.Why = 'only a signed file is taken'; return $res }
    }
    if ($n.IndexOfAny([char[]]'\/:') -lt 0) { $res.Kind = 'bare'; return $res }
    $loc = Get-TcpkPathLocality -Path $n
    if ($loc.IsNetwork) { $res.Why = 'share'; $res.Open = "$n is on a share, which is not opened"; return $res }
    if (@('local', 'missing-drive') -contains "$($loc.Class)") { $res.Kind = 'full'; $res.Path = "$($loc.Normalized)"; return $res }
    # '\dir\x.dll' starts at the root of the current drive, 'C:x.dll' in its current directory.
    if ("$($loc.Class)" -ne 'relative' -or $n.StartsWith('\') -or $n.StartsWith('/') -or $n.Contains(':')) { $res.Open = "where '$n' leads depends on the current directory of the process"; $res.Why = 'drive-relative'; return $res }
    if ($Call.Form -eq 'path') { $res.Why = 'the call takes a full path only'; return $res }
    $res.Kind = 'relative'
    $res.Path = $n.Replace('/', '\')
    return $res
}

# A literal path, and whether a standard user decides what is there. Returns the best graded hit over the
# programs that load the assembly, or $null: @{ Risk; Grade; ManagedHost; Open; Rank }.
#   A relative path is judged in the application directory, the first place it is appended to. A file that
#   is not there is looked for in the system directories, the current directory and PATH afterwards.
function Resolve-TcpkNativeLoadPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Unit, [Parameter(Mandatory)]$Call, [Parameter(Mandatory)]$Name)
    $best = $null
    foreach ($j in $Unit.Judge) {
        $h = $j.Item
        $full = $Name.Path
        $bits = '64'
        if ($Unit.Bitness -eq '32') { $bits = '32' }
        if ($h -and $h.Bitness) { $bits = "$($h.Bitness)" }
        if ($Name.Kind -eq 'relative') {
            if (-not $h -or -not $h.Dir) { continue }
            $full = Join-TcpkDotnetPath -Base $h.Dir -Rel ($Name.Path -replace '^(?:\.\\)+', '')
            if (-not $full) { Add-TcpkDotnetSkip -Run $Map.Run -Text "'$($Call.Name)' in $($Call.Where) leaves the directory of the program"; continue }
        }
        $risk = Get-TcpkDotnetFileRisk -Target (Resolve-TcpkLoadPointDll -Value $full -Bitness $bits) -Root $Map.Root
        if ($risk.Skip) { Add-TcpkDotnetSkip -Run $Map.Run -Text "$($Call.Where): $($risk.Skip)"; continue }
        if (-not $risk.How) { continue }
        $open = @()
        $loader = $null
        if ($h) {
            $loader = $h.Loader
            if ($h.Link -ne 'references') { $open += "whether $(Get-TcpkWinPathLeaf $h.Image) loads the assembly (no reference leads to it)" }
            if ($h.Doubt) { $open += $h.Doubt }
        } else { $open += 'which program loads the assembly' }
        if ($null -eq $loader) { $loader = Get-TcpkImporterLoaderContext -ImporterPath $Unit.As -Root $Map.Root -IncludeUnverified }
        if (@($loader.Contexts | Where-Object { $_.PSObject.Properties['Unsure'] -and $_.Unsure }).Count) { $open += 'the registration of the service, task or COM class' }
        # A file of the target that can be replaced is the finding of the install directory check. With a
        # privileged loader it is more than that.
        if (-not $risk.Adds -and -not $loader.Privileged) { continue }
        if (-not $Call.NumberKnown) { $open += 'the flags of the call' }
        if ($Name.Kind -eq 'relative') { $open += 'that the directory of the program is the first place the relative path is looked for' }
        $need = @('services', 'tasks', 'service-dlls', 'com')
        if ($loader.PSObject.Properties['Need']) { $need = @($loader.Need) }
        $asked = [pscustomobject]@{ Contexts = $loader.Contexts; Class = $loader.Class; Privileged = $loader.Privileged; Token = $loader.Token; HostToken = $loader.HostToken; Need = $need }
        $g = Get-TcpkDotnetGrade -Loader $asked -Sure (-not $open.Count) -Exists ($risk.State -eq 'present') -PlantDir (Get-TcpkWinPathDir $risk.Path)
        if ($null -eq $best -or $g.Rank -gt $best.Rank) { $best = [pscustomobject]@{ Risk = $risk; Grade = $g; ManagedHost = $h; Open = $open; Rank = $g.Rank } }
    }
    return $best
}

# INFO, one per assembly: which native libraries it loads by a call, and where code decides the name.
function New-TcpkNativeLoadSurfaceFinding {
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)]$Read)
    $leaf = [System.IO.Path]::GetFileName($File)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $names = @($Read.Calls | ForEach-Object { "$($_.Api) '$($_.Name)'" } | Select-Object -Unique)
    if ($names.Count) {
        $t = (@($names | Select-Object -First 12) | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ', '
        if ($names.Count -gt 12) { $t = "$t (+$($names.Count - 12) more)" }
        $parts.Add("literal-loads=$t")
    }
    if ($Read.Dynamic) { $parts.Add("computed-names=$($Read.Dynamic)") }
    if ($Read.Hooks.Count) {
        $t = (@($Read.Hooks | Select-Object -First 8) | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ', '
        if ($Read.Hooks.Count -gt 8) { $t = "$t (+$($Read.Hooks.Count - 8) more)" }
        $parts.Add("hooks=$t")
    }
    $more = ''
    if ($Read.Dynamic) { $more += ' The names in computed-names are worked out at run time and were not judged.' }
    if ($Read.Hooks.Count) { $more += ' A hook decides where a library comes from before or after the usual search, so what is said about a P/Invoke of this assembly holds only as far as the hook leaves the name to the runtime.' }
    New-TcpkFinding -Module 'static' -RuleId 'pinvoke.native-load-surface' -Severity 'INFO' -Confidence 'Confirmed (IL)' `
        -Title "Native libraries loaded by code: $leaf" -File $File -Evidence ($parts.ToArray() -join '; ') `
        -AttributionBasis 'established-code' -Subject $File -Dimension 'native-load-surface' -ObsValue "$($names.Count)/$($Read.Dynamic)/$($Read.Hooks.Count)" `
        -Description "The assembly loads native libraries by a call, not only by P/Invoke declarations.$more" `
        -Fix 'No action from this entry alone. Load a library by a full path below the application directory, or with a search limited to System32.'
}

# The findings of one assembly: one per bare name, one per literal path.
function Get-TcpkNativeLoadFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Unit, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)]$Read)
    $leaf = [System.IO.Path]::GetFileName($File)
    $bare = [ordered]@{}
    $paths = [ordered]@{}
    foreach ($c in $Read.Calls) {
        $n = Get-TcpkNativeLoadName -Call $c
        if ($n.Open) { Add-TcpkDotnetSkip -Run $Map.Run -Text "$leaf, $($c.Where): $($n.Open)" }
        if ($n.Kind -eq 'none') { Write-Verbose "native load: $leaf '$($c.Name)' in $($c.Where): $($n.Why)"; continue }
        $set = $paths
        $k = "$($n.Kind)|$($n.Path)".ToLowerInvariant()
        if ($n.Kind -eq 'bare') { $set = $bare; $k = ConvertTo-TcpkDllStem -Name $c.Name }
        if (-not $k) { continue }
        if (-not $set.Contains($k)) { $set[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $set[$k].Add([pscustomobject]@{ Call = $c; Name = $n })
    }
    foreach ($k in @($bare.Keys)) { New-TcpkNativeLoadNameFinding -Map $Map -Unit $Unit -File $File -Stem $k -Uses $bare[$k].ToArray() -Hardened $Read.Hardened }
    foreach ($k in @($paths.Keys)) { New-TcpkNativeLoadPathFinding -Map $Map -Unit $Unit -File $File -Uses $paths[$k].ToArray() }
}

function New-TcpkNativeLoadNameFinding {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Unit, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$Stem, [Parameter(Mandatory)][object[]]$Uses, [bool]$Hardened)
    $leaf = [System.IO.Path]::GetFileName($File)
    $loads = foreach ($u in $Uses) {
        $c = $u.Call
        $open = @()
        $num = $c.Number
        if (-not $c.NumberKnown) { $num = $null; $open = @("the $(if ($c.Form -eq 'assembly') { 'searchPath' } else { 'flags' }) argument of the call") }
        foreach ($j in $Unit.Judge) {
            $l = Resolve-TcpkManagedLoad -Name $c.Name -AssemblyPath $Unit.As -SearchPaths $num -Os:($c.Form -ne 'assembly') -ManagedHost $j.Item -Map $Map `
                -Bitness $Unit.Bitness -Hardened $Hardened -Doubts $open -ByCall
            if ($l) { $l | Add-Member -NotePropertyName Call -NotePropertyValue $c; $l }
        }
    }
    $load = Select-TcpkManagedLoad -Loads @($loads)
    if (-not (Test-TcpkManagedLoadReported -Load $load -Run $Map.Run -What "$leaf`: $Stem")) { return }
    $c = $load.Call
    $said = Format-TcpkManagedLoad -Load $load
    $flags = 'none'
    if (-not $c.NumberKnown) { $flags = 'not-known' } elseif ($null -ne $c.Number) { $flags = '0x{0:X}' -f $c.Number }
    $ev = @("module=$Stem", "api=$($c.Api)", "called-in=$(ConvertTo-TcpkEvidenceText $c.Where)", "flags=$flags", "verdict=$($load.Result.Verdict)", "class=$($load.Result.Class)")
    if ($Hardened) { $ev += 'default-dll-directories=imported' }
    $ev += $said.Tokens
    if ($Uses.Count -gt 1) { $ev += "calls=$($Uses.Count)" }
    $where = 'The search starts in the directory of the program, not in that of the assembly.'
    if ($c.Form -eq 'assembly') { $where = 'The call names an assembly, so the library is searched for like a P/Invoke of that assembly.' }
    $state = 'No copy ships with the target and none is in the system directory.'
    if ("$($load.Result.Class)" -eq 'system32-name') { $state = 'The name exists in the system directory of this host and is not a KnownDLL, so the directories in front of it decide.' }
    elseif ($load.Holder) { $state = "The copy that loads now is in $($load.Holder)." }
    elseif ("$($load.Result.ReasonText)".Contains('system-probe=skipped')) { $state = 'No copy ships with the target. The system directory was not looked into here.' }
    New-TcpkFinding -Module 'static' -RuleId 'pinvoke.dynamic-load-bare-name' -Severity $load.Severity -Confidence $load.Confidence `
        -Title "Native library loaded by bare name: $leaf`: $Stem" -File $File -Evidence ($ev -join '; ') `
        -AttributionBasis 'established-code' -Subject $File -Dimension "native-load:$Stem" -ObsValue "$($load.Result.Verdict)/$($load.State)" -Cwe @('CWE-427') `
        -Description ("The code calls $($c.Api) with the name '$($c.Name)'. $where $state $($said.Note)".Trim()) `
        -Fix 'Load the library by a full path below the application directory, or call LoadLibraryEx with LOAD_LIBRARY_SEARCH_SYSTEM32 for a system DLL. Keep the install directory writable by administrators only.'
}

function New-TcpkNativeLoadPathFinding {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Unit, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][object[]]$Uses)
    if (-not $Map.OnWindows) { Write-Verbose "native load: '$($Uses[0].Call.Name)' not judged, the permissions can be read on Windows only"; return }
    $best = $null
    foreach ($u in $Uses) {
        $h = Resolve-TcpkNativeLoadPath -Map $Map -Unit $Unit -Call $u.Call -Name $u.Name
        if ($h -and ($null -eq $best -or $h.Rank -gt $best.Rank)) { $best = $h; $best | Add-Member -NotePropertyName Call -NotePropertyValue $u.Call -Force }
    }
    if ($null -eq $best) { return }
    $c = $best.Call
    $img = 'not-known'
    $link = ''
    if ($best.ManagedHost) { $img = ConvertTo-TcpkEvidenceText "$($best.ManagedHost.Image)"; $link = "; app-link=$($best.ManagedHost.Link)" }
    $open = ''
    $tail = ''
    if (@($best.Open).Count) { $open = "; open=$(ConvertTo-TcpkEvidenceText (@($best.Open) -join ', ') -Max 300)"; $tail = " This is a lead. Not established: $(@($best.Open) -join '; ')." }
    $leaf = [System.IO.Path]::GetFileName($File)
    New-TcpkFinding -Module 'static' -RuleId 'pinvoke.dynamic-load-path-writable' -Severity $best.Grade.Severity -Confidence $best.Grade.Confidence `
        -Title "A standard user decides over a library that code loads by path: $leaf`: $($best.Risk.Path)" -File $File `
        -Evidence ("file=$(ConvertTo-TcpkEvidenceText $best.Risk.Path); state=$($best.Risk.State); how=$($best.Risk.How); grants: $(@($best.Risk.Grants) -join ', '); item=$($best.Risk.Item); " +
            "api=$($c.Api); literal=$(ConvertTo-TcpkEvidenceText $c.Name); called-in=$(ConvertTo-TcpkEvidenceText $c.Where); app-image=$img$link; $(@($best.Grade.Evidence) -join '; ')$open") `
        -AttributionBasis 'established-code' -Subject $best.Risk.Path -Dimension "native-load-path:$(ConvertTo-TcpkLoaderKey $File)" -ObsValue $best.Risk.How -Cwe @('CWE-427', 'CWE-732') `
        -Description ("The code calls $($c.Api) with the path '$($c.Name)', and the file there runs in the process. $(Format-TcpkLoadTargetHow -Grants $best.Risk) $($best.Grade.Note)$tail") `
        -Fix 'Load the library from the application directory, and give write access to that place to administrators only.'
}
