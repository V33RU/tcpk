function Test-TcpkInterpreterNativePaths {
<#
.SYNOPSIS
    Embedded Lua runtimes of the target whose module search reaches a folder a standard user can
    create files in, before the module a script requires is found.

.DESCRIPTION
    A program that embeds Lua finds the modules its scripts require through package.path (Lua
    files) and package.cpath (C libraries, which are DLLs). The default templates are compiled into
    the Lua library: '!' stands for the folder of the program, '.\' for the current directory, and
    5.3 and later also search '!\..\share\lua\5.x' and '!\..\lib\lua\5.x', a folder beside the
    program's folder. LUA_PATH and LUA_CPATH (or their 5.x-versioned names) in the environment
    replace the defaults. Whoever can put a file under the required name in a folder that is
    searched before the real module runs code in that program: a Lua file runs as script, a DLL is
    loaded (T1574).

    Examined: Lua libraries of the target (lua*.dll, luajit*.dll) and, when the tree holds .lua
    scripts, programs and libraries that link Lua statically; the templates and variable names
    compiled into them (read from the file, nothing is run); the module names the shipped .lua files
    require; the machine environment and the Environment value of each service that runs the
    program; the 'Start in' folder of each task that runs it, for entries relative to the current
    directory. A service starts in System32. A path on a share is not opened.

    Rules:
      interp.native-path-plant  A standard user can create a file in a folder of the Lua search
                                that comes before the module a shipped script requires (any folder
                                when no script names one). Inferred: the program can set its own
                                search path in code, which is not read.
      interp.not-evaluated      What was not read or was not judged. INFO, Skipped.

    SEVERITY follows who runs the program (Get-TcpkImporterLoaderContext): HIGH for a service, a
    privileged task, a privileged COM server or an elevation manifest, and HIGH as a lead when that
    lookup was not complete; MEDIUM otherwise (the folder is shared by every user who runs the
    program); INFO for the grant Windows sets in that place (the root of a drive, a ProgramData
    subfolder) without a privileged program. Writability is decided by SID and access mask.

    Perl, Tcl and Ruby are not examined: their library folders are computed at run time from the
    location of their DLL or from the registry, and Perl adds only folders that exist.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkInterpreterNativePaths -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $open = New-Object 'System.Collections.Generic.List[string]'
    $report = {
        $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkInterpreterNativePaths'
        if ($rec) {
            New-TcpkFinding @rec -Module 'static' -RuleId 'interp.not-evaluated' `
                -Title 'Embedded Lua module search: part of it was not evaluated' -File $root `
                -Subject $root -Dimension 'interp-not-evaluated' -Basis 'Measured' `
                -Description 'These libraries, scripts, environments, folders or permissions were not read, or name a place that is not judged (a share, a relative path). Nothing is known about them; that is not a clean result. Nothing on a share is opened.' `
                -Fix 'Run the scan elevated, and look at the items named here by hand.'
        }
    }

    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkInterpreterNativePaths: permissions and environments are read on Windows only; nothing was judged'
        return
    }

    # ---- the files that carry Lua --------------------------------------------------------------------
    $files = @(Get-TcpkChildItemSafe -Path $root -File)
    $hasScripts = (@($files | Where-Object { $_ -and $_.Extension -ieq '.lua' } | Select-Object -First 1).Count -gt 0)
    $named = New-Object 'System.Collections.Generic.List[object]'
    $other = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        if (-not $pe) { continue }
        $isNamed = $false
        foreach ($w in $script:TcpkLuaNames) { if ("$($pe.Name)" -like $w) { $isNamed = $true; break } }
        if ($isNamed) { $named.Add($pe) }
        elseif (@('.exe', '.dll') -contains "$($pe.Extension)".ToLowerInvariant() -and $pe.Length -ge $script:TcpkLuaStaticMin) { $other.Add($pe) }
    }
    $carriers = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in $named) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while reading the Lua libraries'); break }
        if ($carriers.Count -ge $script:TcpkLuaLibCap) { $open.Add("Lua libraries: $($named.Count) found, the first $($script:TcpkLuaLibCap) read"); break }
        $b = Get-TcpkLuaBuild -Path $pe.FullName
        if ($b.Found) { $carriers.Add([pscustomobject]@{ File = $pe; Build = $b }) }
        else { Write-Verbose "Test-TcpkInterpreterNativePaths: no Lua search template in '$($pe.FullName)'" }
    }
    # A static Lua is looked for only when the tree ships Lua scripts: reading every large program
    # for it costs as much as the OpenSSL check, and a Lua host without scripts is rare.
    if ($hasScripts) {
        $n = 0
        foreach ($pe in $other) {
            if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while looking for a static Lua'); break }
            if (++$n -gt $script:TcpkLuaScanCap -or $carriers.Count -ge $script:TcpkLuaLibCap) { $open.Add("programs read for a static Lua: stopped after $($n - 1) of $($other.Count)"); break }
            $b = Get-TcpkLuaBuild -Path $pe.FullName
            if ($b.Found) { $carriers.Add([pscustomobject]@{ File = $pe; Build = $b }) }
        }
    } else { Write-Verbose 'Test-TcpkInterpreterNativePaths: the tree has no .lua script; programs were not read for a static Lua' }
    if (-not $carriers.Count) { & $report; return }

    $requires = @(Get-TcpkLuaRequires -Files $files -Open $open)
    $machine = Get-TcpkMachineEnvironment
    $menv = @{}
    if (-not $machine.Ok) { $open.Add("$($machine.Key) ($($machine.Error)): whether LUA_PATH or LUA_CPATH replace the compiled search was not read") }
    else {
        foreach ($v in @($machine.Vars)) {
            if ("$($v.Name)" -notlike 'LUA_*') { continue }
            $menv["$($v.Name)".ToUpperInvariant()] = "$((Expand-TcpkLoaderEnvString -Value "$($v.Value)" -Identity 'system' -Bitness '64').Value)"
        }
    }
    $sys32 = ''
    $sr = Get-TcpkLoadPointSystemRoot
    if ($sr) { $sys32 = [System.IO.Path]::Combine($sr, 'System32') }

    $hits = [ordered]@{}
    # One walk of the search for one program, environment and current directory. Records the
    # plantable entries before the first one that holds the name.
    $walk = {
        param($Carrier, [string]$Exe, [hashtable]$EnvMap, [string]$Cwd, $Loader, [string]$Label, [bool]$RelativeOnly)
        if (-not $Carrier.Build.Version -and @($EnvMap.Keys | Where-Object { "$_" -like 'LUA_*PATH_5_*' }).Count) {
            $open.Add("$($Carrier.File.FullName): Lua version not read, so whether it reads $(@($EnvMap.Keys | Where-Object { "$_" -like 'LUA_*PATH_5_*' }) -join ', ') is not known")
        }
        $entries = @(Get-TcpkLuaSearchEntries -Build $Carrier.Build -Env $EnvMap)
        $exeDir = [System.IO.Path]::GetDirectoryName($Exe)
        $list = @($requires)
        if (-not $list.Count) { $list = @('') }
        foreach ($name in $list) {
            $probe = $name
            if (-not $probe) { $probe = 'tcpk_probe_module' }
            foreach ($e in $entries) {
                $r = Resolve-TcpkLuaEntry -Template $e.Template -Name $probe -ExeDir $exeDir -Cwd $Cwd
                $relative = -not ($e.Template.StartsWith('!') -or [System.IO.Path]::IsPathRooted($e.Template))
                if ($r.Problem) {
                    if ($r.Problem -ne 'current directory not known') { $open.Add("Lua search entry '$($e.Template)' of $([System.IO.Path]::GetFileName($Exe)): $($r.Problem)") }
                    continue
                }
                $bar = Get-TcpkSearchPathBar -Path $r.Path
                if ($bar) { $open.Add("Lua search entry $($r.Base) of $([System.IO.Path]::GetFileName($Exe)) is not opened ($bar)"); break }
                if ([System.IO.File]::Exists($r.Path)) { break }
                if ($RelativeOnly -and -not $relative) { continue }
                $pl = Get-TcpkSearchPlace -File $r.Path
                if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)"); continue }
                if ($pl.State -ne 'missing') { continue }
                $g = Get-TcpkSearchPlaceGrade -Loader $Loader -Sure $false -Stock ([bool]$pl.Stock)
                $nm = $name
                if (-not $nm) { $nm = '(no require found)' }
                $hit = [pscustomobject]@{ Names = @($nm); Consumers = @($Label); Place = $pl; Entry = $e; Base = $r.Base; File = $r.Path; Runtime = $Carrier.File.FullName; Build = $Carrier.Build; Cwd = $Cwd }
                Add-TcpkSearchHit -Hits $hits -Key "$(ConvertTo-TcpkLoaderKey $r.Base)" -Grade $g -Hit $hit
            }
        }
    }

    foreach ($c in $carriers) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while judging Lua searches'); break }
        $progs = @()
        if ("$($c.File.Extension)" -ieq '.exe') { $progs = @($c.File.FullName) }
        else {
            $pi = Get-TcpkImporterProcessImages -ImporterPath $c.File.FullName -Root $root
            $progs = @($pi.Paths | Where-Object { $_ })
            if (-not $progs.Count) {
                # Loaded at run time (LoadLibrary): the programs beside it are the ones that can load it.
                $dir = [System.IO.Path]::GetDirectoryName($c.File.FullName)
                $progs = @($files | Where-Object { $_ -and $_.Extension -ieq '.exe' -and [System.IO.Path]::GetDirectoryName($_.FullName) -eq $dir } | ForEach-Object { $_.FullName } | Select-Object -First 8)
                if (-not $progs.Count) { Write-Verbose "Test-TcpkInterpreterNativePaths: no program of the target is known to load '$($c.File.FullName)'"; continue }
            }
        }
        foreach ($exe in @($progs | Select-Object -First 8)) {
            $ldr = Get-TcpkImporterLoaderContext -ImporterPath $exe -Root $root
            $leaf = [System.IO.Path]::GetFileName($exe)
            # A context that rests on something not established gives no severity here.
            $ctxs = @($ldr.Contexts | Where-Object { $_ -and -not $_.Unsure })
            $nonSvc = @($ctxs | Where-Object { $_.Kind -ne 'service' })
            $sum = New-TcpkLoaderSummary -Contexts $nonSvc -HostToken $ldr.HostToken
            & $walk $c $exe $menv '' $sum $leaf $false
            foreach ($x in @($ctxs | Where-Object { $_.Kind -eq 'service' })) {
                $le = Get-TcpkLoaderEnvironment -ServiceName "$($x.Name)"
                if (-not $le.Ok) { $open.Add("Environment value of service '$($x.Name)' not read") }
                $e2 = @{}
                foreach ($k in $menv.Keys) { $e2[$k] = $menv[$k] }
                foreach ($v in @($le.Vars)) {
                    if (-not $v.Effective -or "$($v.Name)" -notlike 'LUA_*' -or $v.Ambient) { continue }
                    $e2["$($v.Name)".ToUpperInvariant()] = "$((Expand-TcpkLoaderEnvString -Value "$($v.Value)" -Identity "$($x.Class)" -Bitness '64').Value)"
                }
                $s1 = New-TcpkLoaderSummary -Contexts @($x) -HostToken $ldr.HostToken
                & $walk $c $exe $e2 $sys32 $s1 "$leaf (service $($x.Name))" $false
            }
            # Entries relative to the current directory: the 'Start in' folder of each task.
            foreach ($x in @($ctxs | Where-Object { $_.Kind -eq 'task' })) {
                foreach ($si in @($x.StartIn | Where-Object { "$_".Trim() })) {
                    $d = Resolve-TcpkTaskStartDir -Raw "$si" -Bitness '64'
                    if ($d.Status -ne 'local') { if ($d.Status -ne 'default') { $open.Add("'Start in' of task $($x.Name) ($($d.Status))") }; continue }
                    $s1 = New-TcpkLoaderSummary -Contexts @($x) -HostToken $ldr.HostToken
                    & $walk $c $exe $menv "$($d.Dir)" $s1 "$leaf (task $($x.Name))" $true
                }
            }
        }
    }

    # ---- findings -------------------------------------------------------------------------------------
    foreach ($h in @($hits.Values)) {
        $g = $h.Grade
        $pl = $h.Place
        $who = (@($pl.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $names = (@($h.Names | Select-Object -First 8) -join ',')
        $kind = 'package.path (Lua files)'
        if ($h.Entry.Kind -eq 'c') { $kind = 'package.cpath (C libraries, DLLs)' }
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($pl.Item)")
        $ev.Add("state=$($pl.State)")
        $ev.Add("dir=$($h.Base)")
        $ev.Add("entry=$(ConvertTo-TcpkEvidenceText $h.Entry.Template)")
        $ev.Add("search=$($h.Entry.Kind)")
        $ev.Add("from=$($h.Entry.From)")
        $ev.Add("module=$(ConvertTo-TcpkEvidenceText $names)")
        $ev.Add("runtime=$($h.Runtime)")
        if ($h.Build.Version) { $ev.Add("lua-version=$($h.Build.Version)") }
        $ev.Add("program=$(ConvertTo-TcpkEvidenceText (@($h.Consumers | Select-Object -First 5) -join ','))")
        if ($h.Cwd) { $ev.Add("cwd=$($h.Cwd)") }
        $ev.Add("plant-dir=$($pl.Anchor)")
        if ($pl.Stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        foreach ($x in $g.Evidence) { $ev.Add($x) }
        $creat = ''
        if ($pl.Anchor -and (ConvertTo-TcpkLoaderKey $pl.Anchor) -ne (ConvertTo-TcpkLoaderKey ([System.IO.Path]::GetDirectoryName($h.File)))) { $creat = " ($($pl.Anchor) is the nearest existing folder and accepts it)" }
        $req = "the module $names that a shipped script requires, before the folder that has it"
        if ($names -eq '(no require found)') { $req = 'any module name: no shipped script was found that requires one, so which names the program asks for is not known' }
        $src = "the template '$($h.Entry.Template)' compiled into $([System.IO.Path]::GetFileName($h.Runtime))"
        if ($h.Entry.From -ne 'compiled') { $src = "the template '$($h.Entry.Template)' from $($h.Entry.From)" }
        New-TcpkFinding -Module 'static' -RuleId 'interp.native-path-plant' -Severity $g.Severity -Confidence $g.Confidence `
            -Title "Non-admin can plant a Lua module in $($h.Base), searched by $($h.Consumers[0])" -File $h.Runtime `
            -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') -AttributionBasis 'established-footprint' `
            -Subject $h.Base -Dimension 'lua-search-plant' -ObsValue $pl.State -Basis 'Measured' `
            -Description ("$($h.Consumers -join ', ') embeds Lua, and its $kind search goes through $($h.Base) ($src) for $req. A standard user can create $($h.File)$creat`: $who. require() then runs that file, or loads it as a DLL. The program can set package.path or package.cpath itself, which is not read here, so this is a lead. $($g.Note)$($pl.Stock)") `
            -Fix 'Set package.path and package.cpath in the program to folders under the protected install folder only, and clear LUA_PATH and LUA_CPATH for its service; or give the folders the templates name the permissions of Program Files.'
    }
    & $report
}
