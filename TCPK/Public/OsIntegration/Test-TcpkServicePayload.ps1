function Test-TcpkServicePayload {
<#
.SYNOPSIS
    What a service of the audited application runs behind its own image: wrapper configuration, DLL
    arguments, and the PATH and start directory given to the program.

.DESCRIPTION
    Many services do not start the vendor's program directly. NSSM, srvany and WinSW are wrappers that
    start another program under the service account, and rundll32.exe or regsvr32.exe load a DLL. The
    service can also give the program a PATH of its own. The check asks what a standard user can change
    behind the image:

      service.dllarg-plantable         the DLL in a rundll32 or regsvr32 command can be replaced, or is
                                       missing and can be created
      service.wrapper-config-writable  the file or registry key that tells the wrapper which program to
                                       start can be changed
      service.env-path-plant           a directory in the PATH of the service, or of the wrapper, takes a
                                       DLL the program imports and Windows finds nowhere earlier
      service.startdir-plant           the same for the start directory the wrapper sets

    The program itself, and the directory it is in, are judged by Test-TcpkServiceBinaryAcl and the import
    checks: what a wrapper starts is part of the loader context they use ('under nssm' in Evidence).

    Only services whose image, configuration, program or DLL is inside -Path are looked at. Disabled
    services and per-user services, which run with the token of the logged-on user, are left out.

    WHAT IS MEASURED. The service account and start type, the wrapper configuration, the environment values
    of the service, the imports and where each name resolves, and permissions by SID and access mask. Each
    name is followed through the directories in order and stops at the first file of that name.

    SEVERITY
      HIGH, with boundary=true in Evidence. Confirmed for a DLL argument, a wrapper configuration and a PATH
      set by a wrapper. Inferred for a PATH in the Environment value of the service (that it replaces the
      machine PATH is seen, not documented), for a start directory (that the current directory is searched
      for static imports was not verified), and for an image with a wrapper's registry values that is not
      recognised as one; the last one carries no boundary.
      LOW when a setting of this host keeps the DLL from loading, or when every name is a delay import of a
      process that imports a function which takes the directory out of the search.
      service.payload-not-evaluated  INFO. What was not read or not opened.

    DEFAULT PERMISSIONS. Windows lets standard users create files below ProgramData and folders in a volume
    root. A DLL name that is searched for there is reported with acl=windows-default in Evidence. Without
    such a name the directory is no finding.

    LIMITS
      * Other wrappers, and WinSW configurations in YAML, are not read.
      * A program the wrapper starts by name through PATH is listed as not evaluated.
      * Names asked for with LoadLibrary at run time are not in the import table and are not seen.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one program or DLL.

.EXAMPLE
    Test-TcpkServicePayload -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkServicePayload')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    $only = ''
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName; $only = $item.FullName }
    $onlyKey = ConvertTo-TcpkLoaderKey $only

    $open = New-Object 'System.Collections.Generic.List[string]'
    $idx = Get-TcpkLoaderHostIndex
    $broad = (Test-TcpkLoadPointRootTooBroad -Root $root)
    if ("$($idx.Services)" -ne 'evaluated') { $open.Add("services: list $($idx.Services)") }
    if ($broad) { $open.Add("services (the audited path '$root' is a system-wide directory, so a service below it is not necessarily the target's)") }
    $names = @()
    if (-not $broad) { $names = @(Get-TcpkRootNames -Root $root) }
    $hostTok = "loader-host=services:$($idx.Services)"

    # ---- DLL arguments --------------------------------------------------------------
    $t = [pscustomobject]@{ Items = @(); Unread = @() }
    if (-not $broad) { $t = Get-TcpkTargetCommandDlls -Root $root -Source 'service' -HostIndex $idx }
    foreach ($u in @($t.Unread)) { if ($u) { $open.Add("$u") } }
    foreach ($grp in @(Get-TcpkCommandDllFiles -Items $t.Items -Only $only)) {
        $f = Get-TcpkStartedFileFacts -Path $grp.Path -What "service $($grp.Top.Name)" -Open $open
        if (-not $f) { continue }
        $r = Get-TcpkCommandDllReport -Group $grp -Facts $f -Root $root -HostToken "services:$($idx.Services)"
        $title = "Service loads a DLL a standard user can replace: $($r.Leaf)"
        if ($f.State -eq 'missing') { $title = "Service loads a missing DLL a standard user can create: $($r.Leaf)" }
        New-TcpkFinding -Module 'os' -RuleId 'service.dllarg-plantable' -Severity $r.Severity -Confidence $r.Confidence `
            -Title $title -File $grp.Path -Evidence $r.Evidence -Cwe @('CWE-732', 'CWE-427') `
            -Description "The command of service '$($grp.Top.Name)' loads $($grp.Path) with $($grp.Top.How).exe. $($f.Text) $($r.Runs) That happens when the service starts.$($f.Stock)$($r.Tail)" `
            -Fix 'Install the DLL in a directory only administrators can write (Program Files) and name it in the service command by its full path, in quotes. Remove write access for standard users from the file and its directory.' `
            -AttributionBasis $r.Basis -Subject $grp.Path -Dimension 'service-dllarg' -ObsValue $f.State -Basis $r.Observed
    }

    # ---- wrapper configuration ------------------------------------------------------
    $payloads = @(Get-TcpkTargetServicePayloads -HostIndex $idx -Names $names)
    $seenCfg = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $payloads) {
        $rec = $p.Record
        if ($rec.Error) { $open.Add("service $($rec.Service): $($rec.Error)"); continue }
        if ($rec.Status -ne 'local') { $open.Add("service $($rec.Service): program '$($rec.Program)' started by $($rec.Wrapper) ($($rec.Status), not opened)") }
        if ($onlyKey -and @($p.Wrapper, $p.Program, $p.Config | ForEach-Object { ConvertTo-TcpkLoaderKey $_ }) -notcontains $onlyKey) { continue }
        if (-not $seenCfg.Add($rec.Config)) { continue }
        $tok = @()
        $who = ''
        if ($rec.ConfigKind -eq 'file') {
            $f = Get-TcpkStartedFileFacts -Path $rec.Config -What "configuration of service $($rec.Service)" -Open $open
            if (-not $f) { continue }
            $tok = $f.Tokens
            $who = $f.Who
        } else {
            $k = Get-TcpkKeyWriteGrants -Key $rec.Config -Need 'SetValue'
            if (-not $k.Ok) { $open.Add("permissions of $($rec.Config) ($($k.Error))"); continue }
            $who = (@($k.Grants | Where-Object { $_ } | Select-Object -Unique) -join ', ')
            if (-not $who) { continue }
            $tok = @('item=key', "writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        }
        # The tie is a file of the service in the tree: the key or the file that was measured can be
        # somewhere else.
        $tie = @($p.Wrapper, $p.Program, $p.Config | Where-Object { $_ })[0]
        $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $tie + '"') -TargetRoot $root -MatchDetail "service $($rec.Service)" -ActionableSeverity 'HIGH' -Subject $rec.Config
        $wrap = $rec.Wrapper
        if (-not $wrap) { $wrap = Get-TcpkWinPathLeaf $rec.WrapperImage }
        $ctx = New-TcpkLoaderContext -Kind 'service' -Name $rec.Service -Account $rec.Account -Class $rec.Class -Wrapper $wrap
        $ev = New-Object 'System.Collections.Generic.List[string]'
        foreach ($x in $tok) { $ev.Add($x) }
        $ev.Add("wrapper=$(ConvertTo-TcpkEvidenceText $rec.WrapperImage)")
        $ev.Add("starts=$(ConvertTo-TcpkEvidenceText $rec.Program)")
        $ev.Add("loader=$($ctx.Tag)")
        $ev.Add("loader-class=$($rec.Class)")
        $ev.Add($hostTok)
        $conf = 'Confirmed'
        $obs = 'Measured'
        $tail = ''
        if ($rec.Unsure) {
            $conf = 'Inferred'
            $obs = 'Inferred'
            $ev.Add("unverified=$($rec.Unsure)")
            $tail = " Not established: $($rec.Unsure). Check that the service takes its program from there."
        } elseif ($b.Established) { $ev.Add('boundary=true') }
        New-TcpkFinding -Module 'os' -RuleId 'service.wrapper-config-writable' -Severity $b.Severity -Confidence $conf `
            -Title "Service wrapper configuration can be changed by a standard user: $($rec.Service)" `
            -File $rec.Config -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-732', 'CWE-269') `
            -Description "Service '$($rec.Service)' is started through $wrap, which reads the program to run from $($rec.Config). A standard user can change that: $who. The program named there runs as $($rec.Account) at the next start of the service.$tail" `
            -Fix 'Remove write access for standard users from the configuration. Keep a configuration file beside the wrapper in a directory only administrators can write, and leave the registry key with the permissions it inherits from the service key.' `
            -AttributionBasis $b.Basis -Subject $rec.Config -Dimension 'service-wrapper-config' -ObsValue 'writable' -Basis $obs
    }

    # ---- search directories of the programs -----------------------------------------
    # Every service program in the tree, with the wrapper record when one starts it.
    $progs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in @($idx.Map.Keys | Sort-Object)) {
        if (-not $names.Count) { break }
        $in = ConvertTo-TcpkTreePath -Path $k -Names $names
        if (-not $in -or ($onlyKey -and (ConvertTo-TcpkLoaderKey $in) -ne $onlyKey)) { continue }
        foreach ($c in @($idx.Map[$k] | Where-Object { $_.Kind -eq 'service' })) {
            $rec = $null
            if ($c.Wrapper) { $rec = @($payloads | Where-Object { $_.Record.Service -ieq $c.Name -and -not $_.Record.Error } | ForEach-Object { $_.Record } | Select-Object -First 1)[0] }
            $envPath = Get-TcpkServicePathText -Service $c.Name -Record $rec -Open $open
            $cwd = ''
            if ($rec) { $cwd = "$($rec.StartIn)" }
            if (-not $envPath -and -not $cwd) { continue }
            $progs.Add([pscustomobject]@{ Path = $in; Context = $c; Record = $rec; PathText = $envPath; StartIn = $cwd })
        }
    }
    if ($progs.Count) {
        $safeOff = [bool](Get-TcpkCwdSearchPolicy).SafeModeOff
        $byProg = Get-TcpkProgramSearchNames -Root $root -Programs @($progs | ForEach-Object { $_.Path }) -SafeModeOff:$safeOff -Open $open
        foreach ($g in $progs) {
            $all = @($byProg[(ConvertTo-TcpkLoaderKey $g.Path)] | Where-Object { $_ })
            if (-not $all.Count) { continue }
            $g.Path = Resolve-TcpkPathCase -Path $g.Path
            $exe = Get-TcpkWinPathLeaf $g.Path
            $appDir = Get-TcpkWinPathDir $g.Path
            $svc = $g.Context.Name
            $bits = '64'
            $pe = Read-TcpkPe -Path $g.Path
            if ($pe -and -not $pe.IsPE32Plus) { $bits = '32' }
            foreach ($step in 'path', 'cwd') {
                $dirs = @()
                $why = @()
                $use = $all
                if ($step -eq 'path') {
                    if (-not $g.PathText) { continue }
                    $use = @($all | Where-Object { -not $_.InSystem32 })
                    $free = @($use | Where-Object { -not $_.NoPath })
                    $dirs = @(Get-TcpkSearchPathDirs -Text $g.PathText.Text -Identity $g.Context.Class -Bitness $bits -Overrides $g.PathText.Overrides -Literal:(-not $g.PathText.Expands))
                    if (-not $g.PathText.Expands) { $why += 'service-environment-replaces-the-machine-path' }
                    # The start directory is searched before PATH: a file there ends the search. Who can
                    # write it is the question of the other step, unless it is on this PATH too.
                    if ($g.StartIn -and (Get-TcpkCwdSearchPolicy -ImagePath $g.Path).Cwd -ne 'removed') {
                        $sd = Resolve-TcpkTaskStartDir -Raw $g.StartIn -Bitness $bits
                        $first = @($dirs | Where-Object { -not $_.Machine -and $_.Dir -and (ConvertTo-TcpkLoaderKey $_.Dir) -eq (ConvertTo-TcpkLoaderKey "$($sd.Dir)") } | Select-Object -First 1)
                        if (-not $first.Count) { $first = @([pscustomobject]@{ Raw = $g.StartIn; Dir = "$($sd.Dir)"; Status = "$($sd.Status)"; Machine = $true; Unsure = '' }) }
                        $dirs = $first + $dirs
                    }
                } else {
                    if (-not $g.StartIn) { continue }
                    $free = @($all | Where-Object { -not $_.NoCwd })
                    $sd = Resolve-TcpkTaskStartDir -Raw $g.StartIn -Bitness $bits
                    $dirs = @([pscustomobject]@{ Raw = $g.StartIn; Dir = "$($sd.Dir)"; Status = "$($sd.Status)"; Machine = $false; Unsure = '' })
                    $why += 'current-directory-step-for-this-import'
                }
                if ($free.Count) { $use = $free }
                foreach ($x in @($dirs | Where-Object { $_.Status -ne 'local' -and -not $_.Machine })) { $open.Add("service ${svc}: directory '$($x.Raw)' ($($x.Status), not opened)") }
                foreach ($h in @(Find-TcpkSearchDirPlants -Names $use -Dirs $dirs -AppDir $appDir -What "service $svc" -Open $open)) {
                    $cap = Get-TcpkPlantCaps -Program $g.Path -Names (@($h.Plant.ToArray()) + @($h.Swap.ToArray())) -Cwd:($step -eq 'cwd')
                    foreach ($x in $cap.NotRead) { $open.Add("registry value $x") }
                    $fmt = Format-TcpkSearchDirPlant -Hit $h
                    $gaps = @($why) + @($h.Unsure.ToArray())
                    $sev = 'HIGH'
                    if ($cap.Caps.Count) { $sev = 'LOW' }
                    $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $g.Path + '"') -TargetRoot $root -MatchDetail "service $svc" -ActionableSeverity $sev
                    $ev = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($x in $fmt.Tokens) { $ev.Add($x) }
                    $from = 'start-directory'
                    if ($step -eq 'path') { $from = $g.PathText.From }
                    $ev.Add("directory-from=$from")
                    foreach ($x in $cap.Tokens) { $ev.Add($x) }
                    $ev.Add("loader=$($g.Context.Tag)")
                    $ev.Add("loader-class=$($g.Context.Class)")
                    $ev.Add($hostTok)
                    if ($gaps.Count) { $ev.Add("unverified=$($gaps -join ',')") }
                    if (-not $cap.Caps.Count -and -not $h.Unsure.Count -and $b.Established) { $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $h.Dir)"); $ev.Add('boundary=true') }
                    $conf = 'Confirmed'
                    $obs = 'Measured'
                    if ($gaps.Count -or $cap.Caps.Count) { $conf = 'Inferred'; $obs = 'Inferred' }
                    $tail = ''
                    if ($h.Stock) { $tail += ' Windows sets this permission in that place by default; what exposes the service is the choice of the directory.' }
                    if ($gaps.Count) { $tail += " Not established: $($gaps -join ', '). Confirm with a load trace of the service." }
                    if ($cap.Caps.Count) { $tail += " Severity is LOW: $($cap.Caps -join ' ')" }
                    $common = @{
                        Module = 'os'; Severity = $b.Severity; Confidence = $conf; File = $g.Path; Evidence = ($ev.ToArray() -join '; ')
                        Cwe = @('CWE-427', 'CWE-426'); AttributionBasis = $b.Basis; Subject = "$($g.Path)|$($h.Dir)|$svc"; Basis = $obs
                    }
                    if ($step -eq 'path') {
                        $src = "the Environment value of the service"
                        if ($g.PathText.Expands) { $src = "the configuration of the wrapper ($($g.Context.Wrapper))" }
                        New-TcpkFinding @common -RuleId 'service.env-path-plant' -Dimension 'service-env-path' -ObsValue 'plantable' `
                            -Title "PATH of a service has a directory a standard user can plant a DLL in: $exe" `
                            -Description "Service '$svc' runs $exe as $($g.Context.Account) with a PATH from ${src}, and $($h.Dir) is in it. The program imports DLLs that Windows finds neither beside it nor in the system directories, so the search goes on along PATH. $($fmt.Text) The DLL runs with the account of the service.$tail" `
                            -Fix 'Take the directory out of the PATH of the service, or let only administrators write to it. Ship the DLLs beside the program. Link with /DEPENDENTLOADFLAG:0x800 when a DLL belongs in System32.'
                    } else {
                        New-TcpkFinding @common -RuleId 'service.startdir-plant' -Dimension 'service-startdir' -ObsValue 'plantable' `
                            -Title "Service wrapper starts a program in a directory a standard user can plant a DLL in: $exe" `
                            -Description "$($g.Context.Wrapper) starts $exe for service '$svc' as $($g.Context.Account) in $($h.Dir). The program imports DLLs that Windows finds nowhere before the current directory. $($fmt.Text) The DLL runs with the account of the service.$tail" `
                            -Fix 'Let the wrapper start the program in its own directory, or in one only administrators can write. Ship the DLLs beside the program.'
                    }
                }
            }
        }
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkServicePayload'
    if ($rec) {
        New-TcpkFinding @rec -Module 'os' -RuleId 'service.payload-not-evaluated' `
            -Title 'What the services of the application run: not everything could be evaluated' -File $root `
            -Description 'These services, configurations, directories or permissions were not read, so nothing is known about what is behind them. That is not a clean result. Nothing on a share is opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on.' `
            -Subject $root -Dimension 'service-payload-coverage'
    }
}
