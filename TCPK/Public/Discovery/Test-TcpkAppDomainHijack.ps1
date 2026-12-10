function Test-TcpkAppDomainHijack {
<#
.SYNOPSIS
    AppDomainManager loading in .NET Framework programs: who decides what runs before Main.

.DESCRIPTION
    When a .NET Framework program starts, the runtime reads <program>.exe.config. The elements
    appDomainManagerAssembly and appDomainManagerType in it name a class that the runtime loads and
    runs inside the process before any code of the program. Whoever writes that file, or the
    assembly it names, decides what runs with the program's token (T1574.014).

    Examined: every exe under -Path that is a .NET Framework assembly. Native programs and the start
    programs of .NET (Core) applications are left out: they do not read the file.

    Rules:
      appdomain.config-plantable    The .config file does not exist and a standard user can create it.
      appdomain.config-writable     The .config file exists and a standard user can overwrite it, or
                                    remove it and create another.
      appdomain.manager-configured  The .config file sets both elements. The assembly is looked up
                                    the way the runtime does it (global assembly cache, codeBase,
                                    application directory and its privatePath directories) and the
                                    finding is about who can write what the lookup finds first.
      appdomain.env-manager         APPDOMAIN_MANAGER_ASM and APPDOMAIN_MANAGER_TYPE are set in the
                                    environment of a service of the target or of the machine. INFO.
      appdomain.unread              What could not be read or parsed. INFO, Skipped.

    SEVERITY follows who runs the program (Get-TcpkImporterLoaderContext): HIGH with boundary=true
    when an enabled service, a privileged scheduled task or an elevation manifest runs it. INFO when
    none was found: the code then runs as whoever starts the program, and the write access itself is
    the finding install-dir.user-writable. When the services or the scheduled tasks could not all be
    read, HIGH as a lead (Inferred) with loader-lookup=incomplete. A manager that no standard user
    can write is INFO: monitoring agents use this feature. With a strong-named manager assembly, one
    that a codeBase names, one that is nowhere to be found, or a program not built for .NET
    Framework 4, the finding stays a lead.

    Writability is decided by SID and access mask, for the well-known groups of standard users.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkAppDomainHijack -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkAppDomainHijack')) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }

    $root = Get-TcpkLoadPointRoot $Path
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $services = [ordered]@{}
    $programs = 0
    $common = @{ Module = 'static'; Cwe = @('CWE-427', 'CWE-732'); AttributionBasis = 'established-footprint' }

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if ($pe.Extension -ne '.exe' -or (Test-TcpkIsFrameworkFile $pe.Name)) { continue }
        $exe = Get-TcpkNetFxExeInfo -Path $pe.FullName
        if ($exe.Error) { $unread.Add("$($pe.FullName) ($($exe.Error))") }
        if (-not $exe.NetFx) { continue }
        $programs++
        $config = "$($pe.FullName).config"
        $built = $exe.TargetFramework
        if (-not $built) { $built = 'not stated' }
        $ldr = Get-TcpkImporterLoaderContext -ImporterPath $pe.FullName -Root $root
        foreach ($c in @($ldr.Contexts)) { if ($c.Kind -eq 'service' -and $c.Name -and -not $services.Contains("$($c.Name)")) { $services["$($c.Name)"] = $pe.FullName } }

        # ---- the .config file itself ------------------------------------------------------------
        # A standard user who writes it needs nothing else: the assembly it names can sit beside it,
        # or, signed with a key of one's own, at any local codeBase.
        $risk = Get-TcpkStartedFileRisk -Path $config
        if ($risk.State) {
            $g = Get-TcpkNetFxLoadGrade -Loader $ldr
            $rule = 'appdomain.config-plantable'; $item = 'dir'
            $title = "Non-admin can create $($pe.Name).config, which decides what $($pe.Name) loads"
            $how = "$($pe.Name) has no .config file, and a standard user can create one"
            if ($risk.State -eq 'replaceable') {
                $rule = 'appdomain.config-writable'; $item = 'file'
                $title = "Non-admin can change $($pe.Name).config, which decides what $($pe.Name) loads"
                $how = "A standard user can put other content at $($pe.Name).config"
            }
            New-TcpkFinding @common -RuleId $rule -Severity $g.Severity -Confidence $g.Confidence `
                -Title $title -File $config `
                -Evidence "state=$($risk.State); item=$item; plant-dir=$($risk.Dir); $(@($risk.Grants | Select-Object -First 4) -join '; '); target-framework=$built; $($g.Evidence)" `
                -Subject $config -Dimension 'appdomain-config-write' -ObsValue $risk.State -Basis 'Measured' `
                -Description ("$how. The .NET Framework runtime reads this file when the program starts, and loads the " +
                    'class that appDomainManagerAssembly and appDomainManagerType name in it before any code of the ' +
                    'program runs. No DLL of the program has to be replaced. The write access as such is reported by ' +
                    "install-dir.user-writable; this record is about what it decides and for whom. $($g.Note)") `
                -Fix 'Let only administrators and SYSTEM write to the program directory and the .config file in it.'
        } elseif ($risk.Unread) { $unread.Add("$($risk.Unread) (ACL)") }

        # ---- a manager that is configured already -------------------------------------------------
        if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { continue }
        $cfg = Get-TcpkNetFxConfig -Path $config
        if (-not $cfg.Ok) { $unread.Add("$config ($($cfg.Error))"); continue }
        if (-not $cfg.ManagerAssembly -and -not $cfg.ManagerType) { continue }

        $sev = 'INFO'; $conf = 'Confirmed'; $file = ''; $tail = ''
        $title = "AppDomainManager configured: $($pe.Name)"
        $fix = 'Confirm that the manager is intended (monitoring agents use one). Remove both elements if it is not.'
        $slots = Get-TcpkAssemblySlots -DisplayName $cfg.ManagerAssembly -BaseDir $pe.DirectoryName -PrivatePath $cfg.PrivatePath
        $base = @($cfg.CodeBases | Where-Object { $_.Name -ieq $slots.Name -and $_.Token -ieq $slots.Token } | Select-Object -First 1)
        # A relative codeBase is a file in the program directory, the only kind that is allowed for an
        # assembly without a strong name. The runtime takes that file and does not search (documented
        # for assemblies in general, not tried out for a manager, so a finding stays a lead).
        $inside = $false
        if ($base.Count -and -not $slots.Error -and $base[0].Href.IndexOfAny($script:TcpkNoPathChars) -lt 0 -and
            (Get-TcpkPathLocality -Path $base[0].Href).Class -eq 'relative' -and -not (Test-TcpkPrivatePathOutside $base[0].Href)) {
            $inside = $true
            $slots.Slots = @([System.IO.Path]::Combine($pe.DirectoryName, $base[0].Href.Replace('/', '\').Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)))
        }
        if ($slots.Token) { $file = Find-TcpkGacAssembly -Name $slots.Name -Token $slots.Token -Version $slots.Version }
        if (-not $cfg.ManagerAssembly -or -not $cfg.ManagerType) {
            $state = 'incomplete'
            $note = 'Only one of the two elements is set. The runtime needs both and ignores one alone.'
        } elseif ($slots.Error) {
            $state = 'unresolved'
            $note = "Where the assembly is loaded from was not established: $($slots.Error)."
        } elseif ($file) {
            $state = 'global-assembly-cache'
            $note = 'The assembly is in the global assembly cache of this host, which is searched first and which only administrators write by default.'
        } elseif ($base.Count -and $slots.Token -and -not $inside) {
            $state = 'codebase'; $file = $base[0].Href
            $note = 'The same file gives a codeBase for the strong-named assembly. Outside the program directory the runtime checks its signature.'
        } else {
            $m = Resolve-TcpkAssemblySlotRisk -Slots $slots.Slots
            $state = $m.State; $file = $m.File
            foreach ($u in $m.Unread) { $unread.Add("$u (ACL)") }
            switch ($state) {
                'protected' { $note = 'A standard user cannot write the assembly, nor a place that is searched before it.' }
                'not-found' { $note = 'The assembly is not in the program directory, and a standard user cannot create it there.' }
                'not-read'  { $note = 'At least one ACL on the way to the assembly was not read, so who can write it is not known.' }
                default {
                    # A strong-named assembly below the program directory is loaded without a check of
                    # its signature, unless the host turned that bypass off: not measured. Runtimes
                    # before 4 ignore both elements.
                    $sure = (-not $slots.Token -and -not $inside -and $m.Present -and $exe.TargetFramework)
                    $g = Get-TcpkNetFxLoadGrade -Loader $ldr -Sure ([bool]$sure)
                    $sev = $g.Severity; $conf = $g.Confidence
                    $item = 'file'
                    $what = 'replace the assembly'
                    if ($state -eq 'missing') { $item = 'dir'; $what = 'create a file that is searched first' }
                    $title = "Non-admin can decide which AppDomainManager $($pe.Name) loads"
                    $tail = "; item=$item; plant-dir=$($m.Dir); $(@($m.Grants | Select-Object -First 4) -join '; '); $($g.Evidence)"
                    $note = "A standard user can $what. $($g.Note)"
                    if ($slots.Token) { $note = "$note The assembly is strong-named. Below the program directory the runtime does not check the signature by default; whether this host does was not measured." }
                    if ($inside) { $note = "$note The file is the one a codeBase element names; that the runtime follows it for a manager was not tried out." }
                    if (-not $m.Present) { $note = "$note No such assembly exists today, and the program cannot start without it, so how it runs on this host is not clear." }
                    if (-not $exe.TargetFramework) { $note = "$note The program does not state that it was built for .NET Framework 4, and older runtimes ignore both elements." }
                    $fix = 'Let only administrators and SYSTEM write to the program directory, the directories privatePath names and the assembly. Remove both elements if the manager is not intended.'
                }
            }
        }
        New-TcpkFinding @common -RuleId 'appdomain.manager-configured' -Severity $sev -Confidence $conf `
            -Title $title -File $config `
            -Evidence ("manager-assembly=$(ConvertTo-TcpkEvidenceText $cfg.ManagerAssembly); manager-type=$(ConvertTo-TcpkEvidenceText $cfg.ManagerType); " +
                "state=$state; resolved=$(ConvertTo-TcpkEvidenceText $file); target-framework=$built$tail") `
            -Subject $config -Dimension 'appdomain-manager' -ObsValue $state -Basis 'Measured' `
            -Description ('The .config file names an AppDomainManager. The .NET Framework runtime loads that assembly and ' +
                "runs the class before any code of the program. $note") `
            -Fix $fix
    }

    # ---- the same setting in an environment --------------------------------------------------------
    # INFO only: the value is an assembly name that binds like the one in the .config file, and by
    # default only an administrator writes either environment.
    if ($programs) {
        $sets = @([pscustomobject]@{ Env = (Get-TcpkMachineEnvironment); Service = ''; Exe = '' }) +
            @(foreach ($n in @($services.Keys)) { [pscustomobject]@{ Env = (Get-TcpkServiceEnvironment -ServiceName $n); Service = $n; Exe = $services[$n] } })
        foreach ($s in $sets) {
            if (-not $s.Env.Ok) { $unread.Add("$($s.Env.Key) ($($s.Env.Error))"); continue }
            $asm = "$(@($s.Env.Vars | Where-Object { $_.Name -ieq 'APPDOMAIN_MANAGER_ASM' } | Select-Object -Last 1 | ForEach-Object { $_.Value }))"
            $type = "$(@($s.Env.Vars | Where-Object { $_.Name -ieq 'APPDOMAIN_MANAGER_TYPE' } | Select-Object -Last 1 | ForEach-Object { $_.Value }))"
            if (-not $asm -or -not $type) { continue }
            $who = "the service $($s.Service), which runs $($s.Exe)"; $scope = "service:$($s.Service)"
            if (-not $s.Service) { $who = 'every process of this host, the .NET Framework programs of the target among them'; $scope = 'machine' }
            $sa = Resolve-TcpkHostStateBasis -ImagePath $s.Exe -TargetRoot $root -ActionableSeverity 'INFO' -Subject $s.Env.Key
            New-TcpkFinding -Module 'static' -RuleId 'appdomain.env-manager' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "AppDomainManager set in the environment ($scope)" -File $s.Env.Key `
                -Evidence "scope=$scope; manager-assembly=$(ConvertTo-TcpkEvidenceText $asm); manager-type=$(ConvertTo-TcpkEvidenceText $type); read-on=scan-host" `
                -Cwe @('CWE-427') -AttributionBasis $sa.Basis -Subject $sa.Subject -Dimension 'appdomain-env-manager' -ObsValue $scope -Basis 'Measured' `
                -Description ("APPDOMAIN_MANAGER_ASM and APPDOMAIN_MANAGER_TYPE are set for $who. The .NET Framework runtime " +
                    'loads that class before any code of the program. By default only administrators can set them; the ' +
                    'rights on the registry key were not read here.') `
                -Fix 'Confirm that the manager is intended. Remove both variables if it is not, and find out what set them.'
        }
    }

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'appdomain.unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "AppDomainManager check: $($u.Count) item(s) that could not be read" `
            -File $u[0] -Evidence "count=$($u.Count); $(@($u | Select-Object -First 5) -join '; ')" `
            -Subject $Path -Dimension 'appdomain-unread' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These programs, .config files, ACLs or environments could not be read or parsed with the rights of this scan, so they were not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated. A .config file that is not well-formed XML has to be repaired by the vendor.'
    }
}
