function Test-TcpkPwshModulePath {
<#
.SYNOPSIS
    PowerShell modules that a service or scheduled task of the target imports by name, where a
    standard user can put a module of that name first in the search, or replace the module's files.

.DESCRIPTION
    A service or scheduled task that runs powershell.exe or pwsh.exe imports modules by name
    (Import-Module, #Requires -Modules, using module) or through command auto-loading. PowerShell
    looks for each name in the PSModulePath folders in order and loads the first module it finds.
    A module can hold a DLL (a binary module, RequiredAssemblies, NestedModules) or script code, so
    whoever can put a module of that name in an earlier folder, or change the files of the module
    that is found, runs code in that service or task (T1574).

    Examined: the command lines of enabled services and scheduled tasks that start PowerShell, the
    script each one runs (-File) or the command text (-Command, -EncodedCommand) and the scripts
    that text calls by path, parsed with the PowerShell parser (nothing is run); PSModulePath as
    that process gets it (the per-account folder, the machine environment or the service's own
    Environment value, and the default folders); and the manifest of the module that is found.
    The bitness of the PowerShell program is read from its PE header (a %VAR% in its path is
    expanded first, as the 64-bit service control manager or task scheduler does): a 32-bit one
    adds the Program Files (x86) module folder and reads System32 as SysWOW64. When the program
    is not read (a bare name such as powershell.exe, or a variable that does not resolve), the
    64-bit folders are taken and the evidence says host-bitness=assumed-64. A finding shared by
    several commands lists the bitness of each (host-bitness=32,assumed-64).
    A command is about the target when its command line names a path in -Path, or when the module
    it imports, or the folder a plant would go in, is in -Path. A path on a share is not opened.

    Rules:
      pwsh.module-path-plant     A standard user can create a module under a name the command
                                 imports, in a PSModulePath folder searched before the folder that
                                 has it (any folder when none has it). Inferred when only command
                                 auto-loading reaches it, or when the plant is a new version folder
                                 inside the module's own folder.
      pwsh.module-file-replaceable A standard user can replace or create a file the imported module
                                 loads: its manifest, root module, nested modules, required
                                 assemblies or scripts to process.
      pwsh.module-not-evaluated  What was not read or was not judged. INFO, Skipped.

    SEVERITY follows who runs the command: HIGH with boundary=true when it is a service or a
    privileged task and every fact was measured (the command, the script, an explicit import by
    name, PSModulePath and the permissions). HIGH as a lead (Inferred) when part of it rests on an
    assumption. A task that runs as the user who starts it is no boundary and is not reported. A
    grant that Windows sets in that place (the root of a drive, a ProgramData subfolder) counts like
    any other for a privileged command. Writability is decided by SID and access mask.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkPwshModulePath -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $open = New-Object 'System.Collections.Generic.List[string]'
    $report = {
        $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkPwshModulePath'
        if ($rec) {
            New-TcpkFinding @rec -Module 'os' -RuleId 'pwsh.module-not-evaluated' `
                -Title 'PowerShell module search: part of it was not evaluated' -File $root `
                -Subject $root -Dimension 'pwsh-module-not-evaluated' -Basis 'Measured' `
                -Description 'These service or task lists, scripts, environments, folders or permissions were not read, or name a place that is not judged (a share, a relative path). Nothing is known about them; that is not a clean result. Nothing on a share is opened.' `
                -Fix 'Run the scan elevated so every scheduled task is listed, and look at the items named here by hand.'
        }
    }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkPwshModulePath: services, tasks, environments and permissions are read on Windows only; nothing was judged'
        return
    }

    $hc = Get-TcpkJavaHostCommands
    foreach ($n in 'Services', 'Tasks') {
        if ("$($hc.$n)" -ne 'evaluated') { $open.Add("$($n.ToLowerInvariant()) list: $($hc.$n) (a PowerShell command one of them runs may be missing)") }
    }
    $hostToken = "services:$($hc.Services),tasks:$($hc.Tasks)"
    $machine = Get-TcpkMachineEnvironment
    if (-not $machine.Ok) { $open.Add("$($machine.Key) ($($machine.Error)): machine PSModulePath not read") }

    $hits = [ordered]@{}
    # One finding per rule, question and place: the strongest reading wins, every consumer is named.
    $keep = {
        param([string]$Rule, [string]$Dim, [string]$Subject, $Grade, $Hit)
        $Hit | Add-Member -NotePropertyName Rule -NotePropertyValue $Rule -Force
        $Hit | Add-Member -NotePropertyName Dim -NotePropertyValue $Dim -Force
        $Hit | Add-Member -NotePropertyName Subject -NotePropertyValue $Subject -Force
        $k = "$Rule|$Dim|$(ConvertTo-TcpkLoaderKey $Subject)"
        # The bitness of every consumer, whichever record Add-TcpkSearchHit keeps.
        $hb = @($Hit.HostBits)
        if ($hits.Contains($k)) { $hb = @(@($hits[$k].HostBits) + $hb) }
        Add-TcpkSearchHit -Hits $hits -Key $k -Grade $Grade -Hit $Hit
        $hits[$k].HostBits = @($hb | Select-Object -Unique)
    }

    $n = 0
    $bitsOf = @{}
    foreach ($cmd in @($hc.Commands)) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while reading PowerShell commands'); break }
        $parts = Get-TcpkPwshCommandParts -CommandLine "$($cmd.CommandLine)"
        if (-not $parts) { continue }
        if (++$n -gt 200) { $open.Add('PowerShell commands of services and tasks: more than 200, the first 200 read'); break }
        $label = "$($cmd.Kind):$($cmd.Name)"
        $ctxAll = @($cmd.Contexts | Where-Object { $_ })
        if (-not $ctxAll.Count) { Write-Verbose "Test-TcpkPwshModulePath: $label runs as the user who starts it, or its account was not classified; no boundary"; continue }
        $ctxSure = @($ctxAll | Where-Object { -not $_.Unsure })
        $ctxUse = $ctxAll
        if ($ctxSure.Count) { $ctxUse = $ctxSure }
        $loader = New-TcpkLoaderSummary -Contexts $ctxUse -HostToken $hostToken
        $identity = "$($loader.Class)"
        if (@('system', 'service-account', 'elevated') -notcontains $identity) { $identity = 'system' }
        # The whole folder name: 'C:\Program Files\Acme' is not named by 'C:\Program Files\Acme Tools\x.ps1'.
        $tiedCmd = ((Test-TcpkTextNamesTree -Text "$($cmd.CommandLine)" -Root $root) -or (Test-TcpkTextNamesTree -Text "$($cmd.WorkDir)" -Root $root))

        $code = Read-TcpkPwshCommandCode -Parts $parts -Command $cmd -Identity $identity
        foreach ($s in @($code.Scripts)) { if (Test-TcpkUnderDir -Path $s -Dir $root) { $tiedCmd = $true } }
        $codeSure = (@($code.Problems).Count -eq 0)
        if (-not $codeSure -and $tiedCmd) { foreach ($x in $code.Problems) { $open.Add($x) } }
        if (-not @($code.Imports).Count -and -not $code.Commands) { continue }

        # PSModulePath of this process.
        $inh = Get-TcpkPwshInheritedModulePath -Command $cmd -Machine $machine
        if (-not $inh.Ok -and $tiedCmd) { $open.Add("$label`: $($inh.Problem)") }
        $img = "$($parts.Image)"
        # The program as the 64-bit service control manager or task scheduler starts it: %VAR% expanded.
        $bitsImg = $img
        if ($img.Contains('%')) {
            $x = Expand-TcpkLoaderEnvString -Value $img -Identity $identity -Bitness '64'
            if ($x.Complete) { $bitsImg = "$($x.Value)" } else { $bitsImg = '' }
        }
        $pwshDir = ''
        if (Test-TcpkLocalRootedPath $img) { $pwshDir = [System.IO.Path]::GetDirectoryName($img) }
        elseif ($parts.Edition -eq 'desktop') {
            # Where the variable points, else where Windows installs it. A pwsh.exe folder stays unknown.
            if (Test-TcpkLocalRootedPath $bitsImg) { $pwshDir = [System.IO.Path]::GetDirectoryName($bitsImg) }
            else { $pwshDir = "$(Get-TcpkLoadPointSystemRoot)\System32\WindowsPowerShell\v1.0" }
        }
        # '' when the program is not read: the 64-bit folders are taken, as for a bare name.
        $bits = ''
        if (Test-TcpkLocalRootedPath $bitsImg) {
            $ik = ConvertTo-TcpkLoaderKey $bitsImg
            if (-not $bitsOf.ContainsKey($ik)) { $bitsOf[$ik] = Get-TcpkPwshHostBitness -Image $bitsImg }
            $bits = $bitsOf[$ik]
        }
        $acct = "$(@($ctxUse)[0].Account)"
        $profDir = Get-TcpkPwshProfileModuleDir -Account $acct -Edition $parts.Edition
        $dirs = @(Get-TcpkPwshModulePathDirs -Edition $parts.Edition -ProfileDir $profDir -EnvValue $inh.Value -HostDir $pwshDir -Identity $identity -Bitness $bits)
        # A fact that every claim of this command rests on.
        $baseSure = ($codeSure -and $inh.Ok -and -not $code.SetsModulePath -and $ctxSure.Count -gt 0 -and $pwshDir -and $profDir)
        $doubts = @()
        if (-not $codeSure) { $doubts += 'not every script of the command was read' }
        if (-not $inh.Ok) { $doubts += 'PSModulePath was not read' }
        if ($code.SetsModulePath) { $doubts += 'a script of the command changes PSModulePath' }
        if (-not $ctxSure.Count) { $doubts += 'the account of the command rests on something not established' }
        if (-not $pwshDir) { $doubts += 'the PowerShell folder is not known' }
        if (-not $profDir) { $doubts += "the profile module folder of $acct is not known" }

        # Folders this command already has an explicit-import plant in: the auto-load lead adds nothing.
        $planted = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $mkHit = {
            param([string]$Name, [string]$How, $Place, [string]$Entry, [string]$Holder)
            [pscustomobject]@{ Names = @($Name); How = $How; Place = $Place; Entry = $Entry; Holder = $Holder; Consumers = @($label); Edition = $parts.Edition; HostBits = $bits; Doubts = @() }
        }

        # ---- explicit imports -----------------------------------------------------------------------
        foreach ($imp in @($code.Imports)) {
            $name = "$($imp.Name)"
            # 'using assembly' with a bare name loads from the global assembly cache, not a file here.
            if ($imp.How -eq 'using-assembly' -and -not (Test-TcpkPwshImportIsPath $name)) { continue }
            $holder = $null; $holderDir = ''; $reachSure = $true
            if (Test-TcpkPwshImportIsPath $name) {
                $pp = Resolve-TcpkPwshScriptPath -Text $name -WorkDir '' -Kind 'service' -Identity $identity
                if ($pp.Problem) { if ($tiedCmd) { $open.Add("$label imports '$name': $($pp.Problem)") }; continue }
                $bar = Get-TcpkSearchPathBar -Path $pp.Path
                if ($bar) { if ($tiedCmd) { $open.Add("$label imports $($pp.Path): not opened ($bar)") }; continue }
                if ([System.IO.File]::Exists($pp.Path)) { $holder = [pscustomobject]@{ Base = [System.IO.Path]::GetDirectoryName($pp.Path); Entry = $pp.Path; Unread = $false } }
                else { $holder = Find-TcpkPwshModuleBase -Dir ([System.IO.Path]::GetDirectoryName($pp.Path)) -Name ([System.IO.Path]::GetFileName($pp.Path)) }
                if (-not $holder) { Write-Verbose "Test-TcpkPwshModulePath: $label imports $($pp.Path), which does not exist"; continue }
                if ($holder.Unread) { if ($tiedCmd) { $open.Add("$label imports $($pp.Path): $($holder.Base) not listed") }; continue }
            } else {
                foreach ($d in $dirs) {
                    if ($d.Problem) { $reachSure = $false; if ($tiedCmd) { $open.Add("$label`: PSModulePath entry '$($d.Raw)': $($d.Problem)") }; continue }
                    $bar = Get-TcpkSearchPathBar -Path $d.Dir
                    if ($bar) { $reachSure = $false; if ($tiedCmd) { $open.Add("$label`: PSModulePath entry $($d.Dir) is not opened ($bar)") }; continue }
                    $b = Find-TcpkPwshModuleBase -Dir $d.Dir -Name $name
                    if ($b -and $b.Unread) { $reachSure = $false; if ($tiedCmd) { $open.Add("$label`: $($b.Base) not listed") }; continue }
                    if ($b) { $holder = $b; $holderDir = $d.Dir; break }
                    $file = [System.IO.Path]::Combine([System.IO.Path]::Combine($d.Dir, $name), "$name.psm1")
                    $pl = Get-TcpkSearchPlace -File $file
                    if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)"); continue }
                    if ($pl.State -ne 'missing') { continue }
                    if (-not ($tiedCmd -or (Test-TcpkUnderDir -Path $d.Dir -Dir $root))) { Write-Verbose "Test-TcpkPwshModulePath: $($d.Dir) of $label is not tied to the target"; continue }
                    $sure = ($baseSure -and $reachSure)
                    $h = & $mkHit $name $imp.How $pl $d.Dir ''
                    if (-not $reachSure) { $h.Doubts += 'a PSModulePath entry before it was not looked into' }
                    $h.Doubts += $doubts
                    $g = Get-TcpkSearchPlaceGrade -Loader $loader -Need @('services', 'tasks') -Sure $sure -Stock ([bool]$pl.Stock)
                    & $keep 'pwsh.module-path-plant' 'pwsh-module-plant' $d.Dir $g $h
                    [void]$planted.Add((ConvertTo-TcpkLoaderKey $d.Dir))
                }
            }
            if (-not $holder) { continue }
            $tiedHolder = ($tiedCmd -or (Test-TcpkUnderDir -Path $holder.Base -Dir $root))
            if (-not $tiedHolder) { continue }
            # ---- the files of the module that is found ------------------------------------------------
            $mf = Get-TcpkPwshModuleFiles -Entry $holder.Entry
            if (-not $mf.Ok) { $open.Add("manifest $($holder.Entry) not parsed ($($mf.Error))") }
            if ($mf.Computed) { $open.Add("manifest $($holder.Entry): $($mf.Computed) entries are not literal text") }
            $fileHit = $false
            foreach ($f in @($mf.Files)) {
                $pl = Get-TcpkSearchPlace -File $f
                if ($pl.Bar) { $open.Add("$f is not opened ($($pl.Bar))"); continue }
                if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)"); continue }
                if (-not $pl.State) { continue }
                $fileHit = $true
                $h = & $mkHit $name $imp.How $pl $holderDir $holder.Base
                $h.Doubts += $doubts
                if (-not $reachSure) { $h.Doubts += 'a PSModulePath entry before it was not looked into' }
                $g = Get-TcpkSearchPlaceGrade -Loader $loader -Need @('services', 'tasks') -Sure ($baseSure -and $reachSure -and $mf.Ok) -Stock ([bool]$pl.Stock)
                & $keep 'pwsh.module-file-replaceable' 'pwsh-module-file' $f $g $h
            }
            # A new version folder inside the module's folder comes first (source knowledge): a lead.
            if (-not $fileHit -and $holderDir) {
                $mod = [System.IO.Path]::Combine($holderDir, $name)
                $pl = Get-TcpkSearchPlace -File ([System.IO.Path]::Combine([System.IO.Path]::Combine($mod, '65535.0'), "$name.psd1"))
                if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)") }
                elseif ($pl.State -eq 'missing') {
                    $h = & $mkHit $name $imp.How $pl $holderDir $holder.Base
                    $h.Doubts += @('that a new version folder is taken before the installed module is source knowledge') + $doubts
                    $g = Get-TcpkSearchPlaceGrade -Loader $loader -Need @('services', 'tasks') -Sure $false -Stock ([bool]$pl.Stock)
                    & $keep 'pwsh.module-path-plant' 'pwsh-module-holder-plant' $mod $g $h
                }
            }
        }

        # ---- command auto-loading: a folder searched before the Windows module folders ----------------
        if ($code.Commands -gt 0) {
            $last = -1
            for ($j = 0; $j -lt $dirs.Count; $j++) { if ($dirs[$j].Default) { $last = $j } }
            for ($j = 0; $j -lt $last; $j++) {
                $d = $dirs[$j]
                if ($d.Default -or $d.Source -ne 'environment' -or $d.Problem -or $planted.Contains((ConvertTo-TcpkLoaderKey $d.Dir))) { continue }
                if (Get-TcpkSearchPathBar -Path $d.Dir) { continue }
                if (-not ($tiedCmd -or (Test-TcpkUnderDir -Path $d.Dir -Dir $root))) { continue }
                $pl = Get-TcpkSearchPlace -File ([System.IO.Path]::Combine([System.IO.Path]::Combine($d.Dir, 'TcpkProbeModule'), 'TcpkProbeModule.psd1'))
                if ($pl.Unread) { $open.Add("permissions of $($pl.Unread)"); continue }
                if ($pl.State -ne 'missing') { continue }
                $h = & $mkHit '(auto-loaded commands)' 'autoload' $pl $d.Dir ''
                $h.Doubts += @('which commands are auto-loaded from PSModulePath depends on the session') + $doubts
                $g = Get-TcpkSearchPlaceGrade -Loader $loader -Need @('services', 'tasks') -Sure $false -Stock ([bool]$pl.Stock)
                & $keep 'pwsh.module-path-plant' 'pwsh-module-autoload' $d.Dir $g $h
            }
        }
    }

    # ---- findings -------------------------------------------------------------------------------------
    foreach ($h in @($hits.Values)) {
        $g = $h.Grade
        $pl = $h.Place
        $who = (@($pl.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $names = (@($h.Names | Select-Object -First 8) -join ',')
        $cons = (@($h.Consumers | Select-Object -First 5) -join ',')
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$($pl.Item)")
        $ev.Add("state=$($pl.State)")
        if ($h.Rule -eq 'pwsh.module-file-replaceable') { $ev.Add("file=$($h.Subject)") } else { $ev.Add("psmodulepath-entry=$($h.Entry)") }
        $ev.Add("plant-dir=$($pl.Anchor)")
        $ev.Add("module=$(ConvertTo-TcpkEvidenceText $names)")
        $ev.Add("import=$($h.How)")
        if ($h.Holder) { $ev.Add("found-in=$($h.Holder)") }
        $ev.Add("consumer=$(ConvertTo-TcpkEvidenceText $cons)")
        $ev.Add("edition=$($h.Edition)")
        # One value per consumer bitness: 32, 64, assumed-64 (the program was not read).
        $hb = @(@($h.HostBits) | ForEach-Object { if ("$_") { "$_" } else { 'assumed-64' } } | Sort-Object -Unique)
        if (-not $hb.Count) { $hb = @('assumed-64') }
        $ev.Add("host-bitness=$($hb -join ',')")
        if ($pl.Stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        foreach ($x in $g.Evidence) { $ev.Add($x) }
        $doubt = ''
        $dl = @($h.Doubts | Where-Object { $_ } | Select-Object -Unique)
        if ($g.Confidence -ne 'Confirmed' -and $dl.Count) { $doubt = " This is a lead: $($dl -join '; ')." }
        $creat = ''
        if ($pl.State -eq 'missing' -and $pl.Anchor) { $creat = " ($($pl.Anchor) is the nearest existing folder and accepts it)" }
        $file = $root
        if ($h.Rule -eq 'pwsh.module-file-replaceable') {
            $what = 'replace'
            if ($pl.State -eq 'missing') { $what = 'create' }
            New-TcpkFinding -Module 'os' -RuleId 'pwsh.module-file-replaceable' -Severity $g.Severity -Confidence $g.Confidence `
                -Title "Non-admin can $what a file of PowerShell module '$($h.Names[0])' that $($h.Consumers[0]) imports: $($h.Subject)" -File $h.Subject `
                -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-732') -AttributionBasis 'established-footprint' `
                -Subject $h.Subject -Dimension $h.Dim -ObsValue $pl.State -Basis 'Measured' `
                -Description ("$cons imports the PowerShell module $names, and PowerShell loads it from $($h.Holder). A standard user can $what $($h.Subject)$creat`: $who. That file is loaded or run when the module is imported, so its content runs in that process. $($g.Note)$($pl.Stock)$doubt") `
                -Fix 'Give the module folder and its files the permissions of Program Files (administrators and SYSTEM write, users read), or install the module under %ProgramFiles%\WindowsPowerShell\Modules.'
            continue
        }
        $title = "Non-admin can plant a PowerShell module that $($h.Consumers[0]) imports, in $($h.Subject)"
        $desc = "$cons imports the PowerShell module $names by name. PowerShell searches the PSModulePath folders in order and loads the first module of that name; $($h.Entry) is searched before the folder that has it (or no folder has it). A standard user can create $($h.Names[0])\$($h.Names[0]).psm1 there$creat`: $who."
        if ($h.Dim -eq 'pwsh-module-autoload') {
            $title = "Non-admin can plant a PowerShell module in $($h.Subject), searched before the Windows modules by $($h.Consumers[0])"
            $desc = "$cons runs PowerShell code, and $($h.Entry) comes before the Windows module folders in its PSModulePath. A module created there that exports a command the code calls is loaded by command auto-loading before the Windows module. A standard user can create a module folder there$creat`: $who."
        } elseif ($h.Dim -eq 'pwsh-module-holder-plant') {
            $title = "Non-admin can add a version folder to PowerShell module '$($h.Names[0])' that $($h.Consumers[0]) imports: $($h.Subject)"
            $desc = "$cons imports the PowerShell module $names from $($h.Holder). A standard user can create a new version folder in $($h.Subject)$creat`: $who; the module loader takes the highest version folder first."
        }
        New-TcpkFinding -Module 'os' -RuleId 'pwsh.module-path-plant' -Severity $g.Severity -Confidence $g.Confidence `
            -Title $title -File $file -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') -AttributionBasis 'established-footprint' `
            -Subject $h.Subject -Dimension $h.Dim -ObsValue $pl.State -Basis 'Measured' `
            -Description ("$desc A module can hold a DLL or script code, so it runs in that process. $($g.Note)$($pl.Stock)$doubt") `
            -Fix 'Keep only folders that administrators alone can write in the machine and service PSModulePath, put them after the Windows module folders, and import vendor modules by full path from the protected install folder.'
    }
    & $report
}
