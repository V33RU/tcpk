# Module-internal P/Invoke helpers shared by Test-TcpkPInvokeSurface, Test-TcpkPInvokeImportMap and
# Test-TcpkManagedNativeLoad. They live in Private/ so they are not exported (the module exports only
# the function named after each Public file) and they resolve at call time, so the load order of the
# Public files does not matter.
#
# Get-TcpkPInvokeModuleVerdicts groups Get-TcpkPInvokeImportVerdicts import rows by module and resolves each group through
# Resolve-TcpkDllPlantability -Managed. A bare name is keyed on its stem (kernel32 and
# kernel32.dll are one module); a path-qualified name is keyed on its full lower-case string and
# marked IsPath. Declarations of one module can carry different DefaultDllImportSearchPaths
# values (the method attribute wins over the assembly one), so the resolver runs once per
# distinct value and the most plantable verdict is the group's Result; the others are listed in
# Others. Rank: phantom-lead, then app-dir-lead, then not-plantable / host-resolved, then skip;
# ties keep the first declaration's verdict. SpValues holds the distinct values as numbers, $null for a
# declaration without the attribute.
#   -AppDir, -Bitness  the program that loads the assembly, when it is known (_ManagedHost.ps1)
function Get-TcpkPInvokeModuleVerdicts {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(),
        [AllowNull()][AllowEmptyString()][string]$ImporterPath = '',
        [AllowNull()][AllowEmptyString()][string]$AppDir = '',
        [ValidateSet('', '32', '64')][string]$Bitness = ''
    )
    $rank = @{ 'phantom-lead' = 4; 'app-dir-lead' = 3; 'not-plantable' = 2; 'host-resolved' = 2; 'skip' = 1 }
    $groups = New-Object 'System.Collections.Specialized.OrderedDictionary'
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $kp = $r.PSObject.Properties['Kind']
        if ($kp -and "$($kp.Value)" -ne 'import') { continue }
        $raw = "$($r.Module)".Trim()
        if (-not $raw) { continue }
        $isPath = ($raw.IndexOf('\') -ge 0 -or $raw.IndexOf('/') -ge 0 -or ($raw.Length -ge 2 -and $raw[1] -eq ':'))
        $key = ''
        if ($isPath) { $key = $raw.ToLowerInvariant() } else { $key = ConvertTo-TcpkDllStem -Name $raw }
        if (-not $key) { continue }
        if (-not $groups.Contains($key)) {
            $groups[$key] = [pscustomobject]@{
                Key     = $key
                Raw     = $raw
                IsPath  = $isPath
                Names   = New-Object 'System.Collections.Generic.List[string]'
                Entries = New-Object 'System.Collections.Generic.List[string]'
                BySp    = New-Object 'System.Collections.Specialized.OrderedDictionary'
                Decls   = 0
            }
        }
        $g = $groups[$key]
        $g.Decls = $g.Decls + 1
        if (-not $g.Names.Contains($raw)) { $g.Names.Add($raw) }
        $entry = ''
        $ep = $r.PSObject.Properties['EntryPoint']
        if ($ep) { $entry = "$($ep.Value)" }
        if ($entry -and -not $g.Entries.Contains($entry)) { $g.Entries.Add($entry) }
        $sp = $null
        $spp = $r.PSObject.Properties['SearchPaths']
        if ($spp -and $null -ne $spp.Value) {
            try { $sp = [int]$spp.Value } catch { $sp = $null }
        }
        $spKey = 'none'
        if ($null -ne $sp) { $spKey = '0x{0:X}' -f $sp }
        if (-not $g.BySp.Contains($spKey)) { $g.BySp[$spKey] = $sp }
    }

    foreach ($key in @($groups.Keys)) {
        $g = $groups[$key]
        $best = $null
        $bestKey = ''
        $bestRank = -1
        $all = New-Object 'System.Collections.Generic.List[object]'
        foreach ($spKey in @($g.BySp.Keys)) {
            $sp = $g.BySp[$spKey]
            $res = $null
            try {
                $res = Resolve-TcpkDllPlantability -Name $g.Raw -LoadKind 'import' -ImporterPath $ImporterPath -SearchPaths $sp -Managed -AppDir $AppDir -Bitness $Bitness
            } catch {
                Write-Verbose "Get-TcpkPInvokeModuleVerdicts: resolver failed for '$($g.Raw)' ($($_.Exception.Message))"
                $res = $null
            }
            if ($null -eq $res) { continue }
            $all.Add([pscustomobject]@{ SpKey = $spKey; Result = $res })
            $rv = 0
            if ($rank.ContainsKey("$($res.Verdict)")) { $rv = $rank["$($res.Verdict)"] }
            if ($null -eq $best -or $rv -gt $bestRank) { $best = $res; $bestKey = $spKey; $bestRank = $rv }
        }
        $others = New-Object 'System.Collections.Generic.List[string]'
        foreach ($a in $all) {
            if ($a.SpKey -eq $bestKey) { continue }
            $others.Add("DefaultDllImportSearchPaths=$($a.SpKey) -> $($a.Result.Verdict) ($($a.Result.Reason))")
        }
        $stem = $key
        if ($null -ne $best -and "$($best.Stem)") { $stem = "$($best.Stem)" }
        [pscustomobject]@{
            Stem        = $stem
            Key         = $g.Key
            IsPath      = [bool]$g.IsPath
            Names       = [string[]]$g.Names.ToArray()
            Entries     = [string[]]$g.Entries.ToArray()
            Decls       = [int]$g.Decls
            SearchPaths = [string[]]@($g.BySp.Keys)
            SpValues    = [object[]]@($g.BySp.Values)
            Result      = $best
            Others      = [string[]]$others.ToArray()
        }
    }
}

# =====================================================================================
# Where one name is looked for, and whether a standard user can put a file there.
# =====================================================================================
#
# LOADER FACTS (Microsoft Learn: native library loading, DllImportSearchPath, LoadLibraryEx).
#   P/Invoke, and NativeLibrary.Load with an assembly:
#     1. the native library directories of the host (deps.json), by full path. .NET only
#     2. the directory of the assembly, by full path, when the declaration has no
#        DefaultDllImportSearchPaths or a value with AssemblyDirectory (0x2)
#     3. LoadLibraryEx with the bare name and the other bits of the value as flags
#   LoadLibrary, LoadLibraryEx, and NativeLibrary.Load with a name only: step 3 alone.
#   Step 3 without flags searches the directory of the PROCESS IMAGE, the system directories, the
#   current directory and PATH. With any LOAD_LIBRARY_SEARCH_* flag (0x100 to 0x1000) only the
#   directories the flags name: the current directory and PATH are left out.
#   From .NET 10 on, AssemblyDirectory as the only value ends the search after step 2.
#   SetDefaultDllDirectories changes step 3 only: steps 1 and 2 use a full path.

# The places one load searches. -Os: step 3 alone, -SearchPaths are then the LoadLibraryEx flags.
# -Framework: a program of the .NET Framework, which has no step 1.
function Get-TcpkManagedSearch {
    [CmdletBinding()]
    param([Nullable[int]]$SearchPaths = $null, [switch]$Os, [AllowEmptyString()][string]$Tfm = '', [switch]$Framework)
    $v = 0
    if ($null -ne $SearchPaths) { $v = [int]$SearchPaths }
    $flags = $v -band 0x1F00
    $res = [pscustomobject]@{
        AssemblyDir = (-not $Os -and ($null -eq $SearchPaths -or ($v -band 0x2) -ne 0))
        AppDir = ($flags -eq 0 -or ($flags -band 0x1200) -ne 0); System32 = ($flags -eq 0 -or ($flags -band 0x1800) -ne 0)
        CwdPath = ($flags -eq 0); Text = ''
    }
    if (-not $Os -and $v -eq 0x2) {
        $m = [regex]::Match($Tfm, '^net(\d+)\.')
        if ($m.Success -and [int]$m.Groups[1].Value -ge 10) { $res.AppDir = $false; $res.System32 = $false; $res.CwdPath = $false }
    }
    $t = @()
    if (-not $Os -and -not $Framework) { $t += 'native-library-dirs' }
    if ($res.AssemblyDir) { $t += 'assembly-dir' }
    if ($res.AppDir) { $t += 'application-dir' }
    if ($res.System32) { $t += 'system-dirs' }
    if ($res.CwdPath) { $t += 'current-dir'; $t += 'path' }
    $res.Text = $t -join ','
    return $res
}

# Which P/Invoke modules the code of an assembly calls into: a declaration nobody calls loads nothing.
# Returns @{ Modules (a name set of stems); Resolver }, or $null when the code was not read. Asked only
# before a boundary or HIGH is claimed, because it walks every method.
#   Resolver  the code calls NativeLibrary.SetDllImportResolver. The runtime asks that function first and
#             searches only when it gives nothing back
function Get-TcpkCalledPInvokeModules {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Initialize-TcpkCecil)) { return $null }
    $set = New-TcpkDllNameSet
    $resolver = $false
    $asm = $null
    try {
        $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($Path)
        foreach ($r in $asm.MainModule.GetMemberReferences()) {
            if ($r.Name -eq 'SetDllImportResolver' -and "$($r.DeclaringType.FullName)" -eq 'System.Runtime.InteropServices.NativeLibrary') { $resolver = $true; break }
        }
        foreach ($t in $asm.MainModule.GetTypes()) {
            if (Test-TcpkCheckBudgetExpired) { Write-Verbose "Get-TcpkCalledPInvokeModules: time ran out in $Path"; return $null }
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($i in $m.Body.Instructions) {
                    $d = $i.Operand -as [Mono.Cecil.MethodDefinition]
                    if ($null -ne $d -and $d.IsPInvokeImpl -and $d.PInvokeInfo -and $d.PInvokeInfo.Module) {
                        [void]$set.Add((ConvertTo-TcpkDllStem -Name "$($d.PInvokeInfo.Module.Name)"))
                    }
                }
            }
        }
    } catch {
        Write-Verbose "Get-TcpkCalledPInvokeModules: $Path : $($_.Exception.Message)"
        return $null
    } finally { if ($asm) { $asm.Dispose() } }
    return [pscustomobject]@{ Modules = $set; Resolver = $resolver }
}

# The name of a library that only Unix systems have. Code for several systems declares such a module and
# calls it behind a test for the system, so a call in the code does not show that Windows looks for it.
function Test-TcpkUnixLibraryName {
    param([AllowEmptyString()][string]$Stem)
    return ($Stem -match '\.(?:so(?:\.[0-9.]+)?|dylib)(?:\.dll)?$' -or $Stem -match '^lib(?:c|m|dl|rt|pthread|util|crypt|resolv|objc|system|x11|udev|systemd)\.dll$')
}

# A file of this name anywhere in the target, '' without one. A module that ships in a folder nobody
# searches (x64\, bin\native\) is loaded by the program itself, by path. From then on Windows answers the
# bare name with that module and searches no directory.
function Get-TcpkManagedOtherCopy {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$Stem)
    if (-not $Map.Whole) { return '' }
    if ($null -eq $Map.Copies) {
        $Map.Copies = @{}
        foreach ($f in @(Get-TcpkChildItemSafe -Path $Map.Root -File)) { if (-not $Map.Copies.ContainsKey("$($f.Name)")) { $Map.Copies["$($f.Name)"] = "$($f.FullName)" } }
    }
    return "$($Map.Copies[$Stem])"
}

# The plant context of a load directory, for a program of the target and for dotnet.exe.
# Returns @{ Plant = 'dir'|'path'|''; Severity; Boundary; Blocked; Suppress; Unknown; Tokens; Note }.
#   Plant     where a standard user can place the file: the load directory, or a machine PATH directory
#   Unknown   accounts that can write, of which it is not known whether they are a standard user's
# A program of the target is judged by Get-TcpkDllPlantContext. dotnet.exe is outside the target, so
# the loader index does not know who starts it: the account comes from the command that named the
# application, and the grade is that of the other checks of such commands (Get-TcpkDotnetGrade).
function Get-TcpkManagedPlant {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Verdict, [AllowNull()]$ManagedHost, [Parameter(Mandatory)][string]$AssemblyPath,
        [Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$ReplaceFile = ''
    )
    $image = $AssemblyPath
    if ($ManagedHost -and $ManagedHost.Image) { $image = $ManagedHost.Image }
    $pc = Get-TcpkDllPlantContext -Verdict $Verdict -ImporterPath $image -Root $Root -ReplaceFile $ReplaceFile
    $res = [pscustomobject]@{
        Plant = ''; Severity = "$($pc.Severity)"; Boundary = [bool]$pc.Boundary; Blocked = [bool]$pc.Blocked; Suppress = "$($pc.Suppress)"
        Unknown = @($pc.NamedUnknown | Where-Object { $_ }); Loader = $pc.Loader; Tokens = @($pc.Evidence); Note = "$($pc.Note)"
    }
    if ($pc.Writable -or $pc.NamedUser) { $res.Plant = 'dir' } elseif (@($pc.PathPlant).Count) { $res.Plant = 'path' }
    if (-not $ManagedHost -or $ManagedHost.Kind -ne 'dotnet' -or $pc.Suppress) { return $res }

    $res.Loader = $ManagedHost.Loader
    # A PATH entry on a share in front of the writable one may hold the file already.
    $sure = (-not ($res.Plant -eq 'path' -and @($pc.PathTokens | Where-Object { "$_".StartsWith('path-network=') }).Count))
    $at = ''
    if ($res.Plant -eq 'dir') { $at = "$($Verdict.LoadDir)" }
    # A writable PATH directory is a property of the host: without a privileged loader it is LOW, also when
    # the lookup was incomplete, as for a program of the target. That is the grade of a file that is missing.
    $g = Get-TcpkDotnetGrade -Loader $ManagedHost.Loader -Sure ([bool]$sure) -Exists ($res.Plant -ne 'path') -PlantDir $at
    $res.Severity = $g.Severity
    $res.Boundary = ([bool]$g.Boundary -and $res.Plant -ne '')
    $keep = @($res.Tokens | Where-Object { "$_" -notmatch '^(?:loader|loader-class|loader-host|loader-lookup|plant-dir|boundary)=' })
    $res.Tokens = @($keep) + @($g.Evidence)
    $res.Note = "$($g.Note)"
    if ($pc.Blocked) {
        $res.Severity = 'LOW'
        $res.Boundary = $false
        $res.Note = "$(Format-TcpkLoaderText -Loader $ManagedHost.Loader -Lead) An image-load policy of this host refuses the plant (plant-blocked in Evidence), so severity is LOW."
    }
    if ($res.Plant -eq 'path') { $res.Note = "$($res.Note) The search reaches the machine PATH, and a standard user can place a file in a directory on it (path-plant in Evidence). The writable PATH directory is a property of this host." }
    return $res
}

# One name, loaded by one assembly in one program: where the search finds it, which directories come
# before that, and who can write there.
#   -Os            LoadLibrary or NativeLibrary.Load(name): -SearchPaths are the LoadLibraryEx flags
#   -CodePath      the file to read when it is not -AssemblyPath (unpacked from a single-file program)
#   -ByCall        a call in the code loads it, so it needs no look for code that uses a declaration
#   -Hardened      the assembly imports SetDefaultDllDirectories
#   -Doubts        what the caller could not establish about the load
# Returns $null when the resolver says the name cannot be planted, else
# @{ Result; ManagedHost; Search; State; Dir; File; Severity; Confidence; Boundary; Open; Tokens; Note; Rank; Plant }.
# State:
#   not-evaluated  the permissions were not read (a copy, not Windows, a share)
#   closed         no directory of the search takes a file from a standard user
#   dir, path      a file can be added to a directory in front of the copy that loads, or on PATH
#   replace        the copy that loads can be replaced
#   suppressed     a package of which nothing was measured, or which is closed
function Resolve-TcpkManagedLoad {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$AssemblyPath, [Nullable[int]]$SearchPaths = $null, [switch]$Os,
        [AllowNull()]$ManagedHost = $null, [Parameter(Mandatory)]$Map, [AllowEmptyString()][string]$Bitness = '', [bool]$Hardened,
        [AllowEmptyString()][string]$CodePath = '', [AllowEmptyCollection()][string[]]$Doubts = @(), [switch]$ByCall
    )
    $tfm = ''; $appDir = ''; $image = ''
    if ($ManagedHost) {
        $tfm = "$($ManagedHost.Tfm)"; $appDir = "$($ManagedHost.Dir)"; $image = "$($ManagedHost.Image)"
        if ($ManagedHost.Bitness) { $Bitness = "$($ManagedHost.Bitness)" }
    }
    $search = Get-TcpkManagedSearch -SearchPaths $SearchPaths -Os:$Os -Tfm $tfm -Framework:($ManagedHost -and $ManagedHost.Runtime -eq 'framework')
    $r = $null
    try {
        if ($Os) {
            # LoadKind delay: a load at run time is not governed by the DependentLoadFlags of the image.
            $pe = [pscustomobject]@{ IsPE32Plus = ($Bitness -ne '32'); Subsystem = 3 }
            $r = Resolve-TcpkDllPlantability -Name $Name -LoadKind 'delay' -ImporterPath $image -ImporterInfo $pe -AppDir $appDir
        } else {
            $r = Resolve-TcpkDllPlantability -Name $Name -LoadKind 'import' -ImporterPath $AssemblyPath -SearchPaths $SearchPaths -Managed -AppDir $appDir -Bitness $Bitness
        }
    } catch { Write-Verbose "Resolve-TcpkManagedLoad: resolver failed for '$Name' ($($_.Exception.Message))" }
    if ($null -eq $r -or ($r.Verdict -ne 'phantom-lead' -and $r.Verdict -ne 'app-dir-lead') -or $r.Class -eq 'absolute') { return $null }
    $stem = "$($r.Stem)"
    if ($ManagedHost -and $ManagedHost.Carried -and $ManagedHost.Carried.Contains($stem)) { return $null }
    if (-not ($search.AssemblyDir -or $search.AppDir -or $search.CwdPath)) { return $null }

    # The directories in search order, up to the one that holds the name.
    $asmDir = Get-TcpkManagedDir $AssemblyPath
    $native = @()
    if (-not $Os -and -not ($ManagedHost -and $ManagedHost.Runtime -eq 'framework')) { $native = @(Get-TcpkManagedNativeDirs -ImporterPath $AssemblyPath -AppDir $appDir -Bitness $Bitness | Where-Object { $_ }) }
    $order = @($native)
    if ($search.AssemblyDir) { $order += $asmDir }
    if ($search.AppDir -and $appDir) { $order += $appDir }
    if ("$($r.Class)" -eq 'sxs-private-missing') { $order = @("$($r.LoadDir)") }      # the manifest fixes the folder
    $front = New-Object 'System.Collections.Generic.List[string]'
    $holder = ''
    $seen = New-TcpkDllNameSet
    foreach ($d in $order) {
        if (-not $d -or -not $seen.Add($d.TrimEnd('\', '/'))) { continue }
        if ((Get-TcpkDllDirNameSet -Dir $d).Contains($stem)) { $holder = $d; break }
        $front.Add($d)
    }
    $res = [pscustomobject]@{
        Result = $r; ManagedHost = $ManagedHost; Search = $search; State = 'not-evaluated'; Dir = ''; File = ''; Severity = 'LOW'; Confidence = 'Inferred'
        Boundary = $false; Open = @(); Tokens = @(); Note = ''; Rank = 0; Plant = $null; Holder = $holder; SearchPaths = $SearchPaths
    }
    $pathOpen = ($search.CwdPath -and -not $holder -and "$($r.Class)" -eq 'phantom' -and -not $Hardened)
    $pick = Select-TcpkPlantSearchDir -Dirs $front.ToArray()
    $res.Dir = "$($pick.Dir)"
    $pickRead = ($null -ne $pick.Writable -and $pick.Writable.Evaluated)
    $canWrite = ($pickRead -and $pick.Writable.Writable)

    $cand = New-Object 'System.Collections.Generic.List[object]'
    $privileged = ($ManagedHost -and $ManagedHost.Loader -and $ManagedHost.Loader.Privileged)
    $program = ($null -ne $ManagedHost -or @($Map.Exes).Count -gt 0)        # else a library on its own
    if ($Map.OnWindows) {
        $class = 'managed-dir'
        if ($pathOpen) { $class = 'phantom' } elseif ("$($r.Class)" -eq 'system32-name') { $class = 'system32-name' }
        $ask = ($canWrite -or ($pickRead -and $privileged) -or ($pathOpen -and $program -and @(Get-TcpkMachinePathPlantDirs).Count))
        if ($ask) {
            $v = New-TcpkManagedVerdict -Result $r -Class $class -Dir $pick.Dir -Writable $pick.Writable
            $cand.Add([pscustomobject]@{ How = 'add'; Dir = "$($pick.Dir)"; File = ''; Plant = (Get-TcpkManagedPlant -Verdict $v -ManagedHost $ManagedHost -AssemblyPath $AssemblyPath -Root $Map.Root) })
        }
    }
    $holderRead = $true
    if ($holder -and $Map.OnWindows) {
        $file = [System.IO.Path]::Combine($holder, $stem)
        $g = Get-TcpkManagedReplace -Path $file
        if (-not $g.Evaluated) { $holderRead = $false; $res.Open += $g.Why }
        elseif ($g.Writable -or $privileged) {
            $v = New-TcpkManagedVerdict -Result $r -Class 'managed-dir' -Dir $holder -Writable $g
            $cand.Add([pscustomobject]@{ How = 'replace'; Dir = $holder; File = $file; Plant = (Get-TcpkManagedPlant -Verdict $v -ManagedHost $ManagedHost -AssemblyPath $AssemblyPath -Root $Map.Root -ReplaceFile $file) })
        }
    } elseif ($holder) { $holderRead = $false }

    foreach ($c in $cand) {
        $p = $c.Plant
        if ($p.Suppress) {
            $res.State = 'suppressed'
            if ($p.Suppress -eq 'packaged-not-evaluated') { $res.Open += 'the folders of the package were not read' }
            return $res
        }
        if (-not $p.Plant) {
            foreach ($u in $p.Unknown) { $res.Open += "whether $u, who can write $(@($c.File, $c.Dir | Where-Object { $_ })[0]), is a standard user" }
            continue
        }
        $sev = $p.Severity
        # A writable PATH directory is a property of the host. Without a privileged program it is no more.
        if ($p.Plant -eq 'path' -and $sev -ne 'HIGH') { $sev = 'LOW' }
        $n = @{ 'HIGH' = 30; 'MEDIUM' = 20; 'LOW' = 10 }["$sev"] + [int]$p.Boundary
        if ($n -le $res.Rank) { continue }
        $res.Rank = $n
        $res.Severity = $sev
        $res.Plant = $p
        $res.Dir = $c.Dir
        $res.File = $c.File
        $res.State = $p.Plant
        if ($c.How -eq 'replace') { $res.State = 'replace' }
    }
    # A library with such a name that ships is one for Windows.
    $unix = (-not $holder -and (Test-TcpkUnixLibraryName $stem) -and -not (Get-TcpkManagedOtherCopy -Map $Map -Stem $stem))
    if ($null -ne $res.Plant) {
        $open = @($Doubts | Where-Object { $_ })
        if (-not $ManagedHost) { $open += 'which program loads the assembly' }
        elseif ($ManagedHost.Link -ne 'references') { $open += "whether $(Get-TcpkWinPathLeaf $image) loads the assembly (no reference leads to it)" }
        if ($ManagedHost -and $ManagedHost.Kind -eq 'dotnet' -and -not $image) { $open += 'which dotnet.exe runs the application' }
        if ($ManagedHost -and $ManagedHost.Doubt) { $open += $ManagedHost.Doubt }
        if ($native -contains $res.Dir) { $open += 'whether the host takes native libraries from that directory of the deps.json' }
        $viaOs = ($res.State -ne 'path' -and $native -notcontains $res.Dir -and -not ($search.AssemblyDir -and (ConvertTo-TcpkLoaderKey $res.Dir) -eq (ConvertTo-TcpkLoaderKey $asmDir)))
        if ($Hardened -and $viaOs) { $open += 'whether SetDefaultDllDirectories leaves the application directory in the search' }
        $was = $res.Severity
        # Only when the search finds no copy of its own: else that copy is the one that loads.
        if ($res.Plant.Boundary -and -not $holder -and ($viaOs -or $res.State -eq 'path')) {
            $other = Get-TcpkManagedOtherCopy -Map $Map -Stem $stem
            if ($other) { $open += "whether the program has loaded its own copy by then ($other)" }
        }
        # Also for HIGH without a known loader: it must not outrank the same declaration in a SYSTEM process.
        if (($res.Plant.Boundary -or $res.Severity -eq 'HIGH') -and -not $ByCall) {
            $code = $AssemblyPath
            if ($CodePath) { $code = $CodePath }
            if (-not $Map.Called.ContainsKey($code)) { $Map.Called[$code] = Get-TcpkCalledPInvokeModules -Path $code }
            if ($null -eq $Map.Called[$code]) { $open += 'whether the assembly calls into the module' }
            else {
                if (-not $Map.Called[$code].Modules.Contains($stem)) {
                    $open += 'whether anything calls into the module (no code of this assembly does)'
                    if ($res.Severity -eq 'HIGH') { $res.Severity = 'MEDIUM' }
                }
                if ($Map.Called[$code].Resolver) { $open += 'what the resolver that the assembly installs (SetDllImportResolver) does with the name' }
            }
        }
        if ($unix) {
            $open += 'whether the code asks for it on Windows (it is the name of a Unix library)'
            $res.Severity = 'LOW'
        }
        $res.Open = $open
        $res.Boundary = ($res.Plant.Boundary -and -not $open.Count)
        if ($res.Boundary) { $res.Confidence = 'Confirmed' }
        $res.Tokens = @($res.Plant.Tokens)
        $res.Note = $res.Plant.Note
        if (-not $res.Boundary) {
            $res.Tokens = @($res.Tokens | Where-Object { "$_" -notmatch '^(?:boundary|plant-dir)=' })
            # The text of the plant context states a boundary, or gives the reason for a severity; a lead
            # and a lowered severity do not.
            if ($res.Plant.Boundary -or $res.Severity -ne $was) { $res.Note = (Format-TcpkLoaderText -Loader $res.Plant.Loader -Lead) }
        }
        $res.Rank = @{ 'HIGH' = 30; 'MEDIUM' = 20; 'LOW' = 10 }["$($res.Severity)"] + 2 * [int]$res.Boundary
        return $res
    }
    if ($holderRead -and $Map.OnWindows -and ($pickRead -or (-not $front.Count -and $holder))) { $res.State = 'closed' }
    if ($res.State -eq 'closed' -and -not $holder -and $program) {
        if (-not $ManagedHost) { $res.Open += 'which program loads the assembly, and whether its folder is writable' }
        elseif ($search.AppDir -and -not $appDir) { $res.Open += 'the folder of the dotnet.exe that runs the application' }
        if ($pathOpen) {
            $gap = @(Get-TcpkMachinePathGaps | Where-Object { $_ } | ForEach-Object { "$($_.Dir)" })
            if ($gap.Count) { $res.Open += "$($gap.Count) machine PATH entries that were not read ($(@($gap | Select-Object -First 3) -join ', '))" }
        }
    }
    Set-TcpkManagedLeadSeverity -Load $res -Hardened $Hardened -Program $program -Unix $unix
    return $res
}

# A copy of the resolver's verdict for the plant context, with the directory that decides. Confidence:
# which facts are open is tracked by the caller.
function New-TcpkManagedVerdict {
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$Class, [AllowEmptyString()][string]$Dir, [AllowNull()]$Writable)
    $v = [ordered]@{}
    foreach ($p in $Result.PSObject.Properties) { $v[$p.Name] = $p.Value }
    $v['Class'] = $Class
    $v['LoadDir'] = "$Dir"
    $v['Writable'] = $Writable
    $v['Confidence'] = 'Confirmed'
    $v['LoadKind'] = 'import'            # 'delay' asks for the search controls in the import table, which a managed image does not have
    $v['DependentLoadFlags'] = 0         # they govern static imports only
    $v['Addon'] = $null
    if (-not $v.Contains('Package')) { $v['Package'] = $null }
    return [pscustomobject]$v
}

# Can a standard user change the file that loads? Not the same as adding a file beside it. In the form
# of Get-TcpkDllLoadDirWritable. A link to a share is not followed.
function Get-TcpkManagedReplace {
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Writable = $false; By = ''; Evaluated = $false; Why = '' }
    if (Get-TcpkServiceDllRemoteLink -Path $Path) { $res.Why = "$Path (a link to a share, not opened)"; return $res }
    $g = Get-TcpkFileReplaceGrants -Path $Path
    $who = @(@($g.Overwrite) + @($g.Swap) | Where-Object { $_ })
    $res.Evaluated = ($who.Count -gt 0 -or [bool]$g.Ok)
    $res.Writable = ($who.Count -gt 0)
    $res.By = $who -join '; '
    if (-not $res.Evaluated) { $res.Why = "the permissions of $Path were not read" }
    return $res
}

# Severity when no place for a plant was measured.
#   not evaluated   phantom MEDIUM, a name whose copy is in the application or system directory LOW: the
#                   install the user has may differ from this copy
#   closed          INFO when the target has programs: on this host no place for the plant was found. For a
#                   library on its own the application directory is not part of the target: as above
#   hardened        LOW at most: the current directory and PATH are not searched after the call
#   a Unix library  LOW at most, as where a place for the plant was measured
function Set-TcpkManagedLeadSeverity {
    param([Parameter(Mandatory)]$Load, [bool]$Hardened, [bool]$Program, [bool]$Unix)
    $sev = 'LOW'
    if ("$($Load.Result.Verdict)" -eq 'phantom-lead' -and $Load.Search.CwdPath) { $sev = 'MEDIUM' }
    if ($Hardened -or $Unix -or $Load.Result.DependentLoadSystem32) { $sev = 'LOW' }
    if ($Load.State -eq 'closed' -and $Program) { $sev = 'INFO' }
    $Load.Severity = $sev
    $Load.Rank = @{ 'MEDIUM' = 20; 'LOW' = 10; 'INFO' = 1 }[$sev]
}

# The strongest of several loads of one name; the first of equals.
function Select-TcpkManagedLoad {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Loads = @())
    $best = $null
    foreach ($l in @($Loads)) { if ($null -ne $l -and ($null -eq $best -or $l.Rank -gt $best.Rank)) { $best = $l } }
    return $best
}

# Does a load give a finding? A copy that ships with the target and that nobody can replace, with no
# writable directory in front of it, is how it should be. What stays open about it goes to -Run.
function Test-TcpkManagedLoadReported {
    param([Parameter(Mandatory)][AllowNull()]$Load, [Parameter(Mandatory)]$Run, [string]$What = '')
    if ($null -eq $Load) { return $false }
    if ($Load.State -ne 'suppressed' -and -not ($Load.State -eq 'closed' -and $Load.Holder)) { return $true }
    foreach ($o in @($Load.Open)) { Add-TcpkDotnetSkip -Run $Run -Text "$What`: $o" }
    return $false
}

# The bitness an assembly asks for: '32', '64', or '' for one that runs as either (AnyCPU).
function Get-TcpkAssemblyBitness {
    param([Parameter(Mandatory)]$Header)
    if (-not $Header.Ok -or -not $Header.Managed) { return '' }
    if ($Header.Plus) { return '64' }
    if (($Header.CorFlags -band 2) -ne 0) { return '32' }
    return ''
}

# What a check of managed code could not read. Nothing when everything was. Two checks use the rule, each
# of them also for unpacked files: the text after the colon of the title has to differ, because the
# aggregation keeps one of several findings with the same text.
function New-TcpkManagedSkipFinding {
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Dimension)
    $o = Get-TcpkOpenItemFields -Open $Map.Run.Skipped -Caller $What
    if (-not $o) { return }
    $in = "$($Map.Root)"
    if ($Map.CarveRoot) { $in = "$($Map.CarveRoot)" }
    New-TcpkFinding -Module 'static' -RuleId 'pinvoke.not-evaluated' -Severity $o.Severity -Confidence $o.Confidence `
        -Title "Managed code, not everything could be evaluated: $What in $in" -File $in -Evidence $o.Evidence `
        -AttributionBasis 'established-code' -Subject $in -Dimension $Dimension -ObsValue $o.ObsValue `
        -Description "These parts of the $What were not decided. That is not a clean result for them." `
        -Fix 'Run the audit elevated on the Windows host where the application is installed, and check the named items by hand.'
}

# The Evidence tokens and the sentences that the findings of one load share.
function Format-TcpkManagedLoad {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Load)
    $h = $Load.ManagedHost
    $ev = New-Object 'System.Collections.Generic.List[string]'
    if ($h) {
        $img = 'dotnet.exe(not-known)'
        if ($h.Image) { $img = ConvertTo-TcpkEvidenceText $h.Image }
        $ev.Add("app-image=$img")
        if ($h.Kind -eq 'dotnet') { $ev.Add("app-entry=$(ConvertTo-TcpkEvidenceText $h.Entry)") }
        $ev.Add("app-link=$($h.Link)")
        if ($h.Bitness) { $ev.Add("bitness=$($h.Bitness)") }
    } else { $ev.Add('app-image=not-known') }
    $ev.Add("searched=$($Load.Search.Text)")
    $ev.Add("plant=$($Load.State)")
    if ($Load.State -eq 'replace') { $ev.Add("replace-file=$(ConvertTo-TcpkEvidenceText $Load.File)") }
    elseif ($Load.Dir) { $ev.Add("load-dir=$(ConvertTo-TcpkEvidenceText $Load.Dir)") }
    foreach ($t in @($Load.Tokens)) { $ev.Add("$t") }
    if (@($Load.Open).Count) { $ev.Add("open=$(ConvertTo-TcpkEvidenceText (@($Load.Open) -join ', ') -Max 300)") }
    $note = ''
    if ($Load.State -eq 'dir') { $note = "A standard user can place a file of this name in $($Load.Dir), which is searched before any copy that exists now. " }
    elseif ($Load.State -eq 'replace') { $note = "A standard user can replace $($Load.File), the copy that loads. " }
    elseif ($Load.State -eq 'closed' -and $Load.Severity -eq 'INFO') { $note = 'On this host a standard user can write none of the directories of the target that are searched for it, and no directory of the machine PATH in front of a copy, so the name is listed and not scored. ' }
    $note += "$($Load.Note)"
    if ($null -ne $Load.Plant -and @($Load.Open).Count) { $note = "$note This is a lead." }
    if (@($Load.Open).Count) { $note = "$note Not established: $(@($Load.Open) -join '; ')." }
    [pscustomobject]@{ Tokens = $ev.ToArray(); Note = $note.Trim() }
}
