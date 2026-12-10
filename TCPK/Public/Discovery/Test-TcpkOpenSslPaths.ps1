function Test-TcpkOpenSslPaths {
<#
.SYNOPSIS
    OpenSSL builds of the target whose compiled configuration or module directory a standard user can write.

.DESCRIPTION
    An OpenSSL library has its directories compiled in: OPENSSLDIR, where it reads openssl.cnf,
    and ENGINESDIR and MODULESDIR, where it looks for engines and providers loaded by name. A
    configuration file can make the process load any DLL (an engine through dynamic_path, a
    provider through module). When a standard user can create or replace openssl.cnf at the
    compiled place, every process that uses the library runs what that user chose (T1574).

    Examined: libcrypto*.dll and libeay32*.dll under -Path, and other programs and libraries of the
    tree that link OpenSSL statically (they carry the same texts). The compiled texts are read
    from the files; nothing is run.

    A path without a drive letter ('/usr/local/ssl', the MinGW and 1.0.2 default) is taken on the
    current drive of the process: the system drive for a service, the drive of the program
    (assumed) for anything else. A path on a share is not opened.

    Rules:
      dllsearch.openssl-conf-plantable     A standard user can create or replace openssl.cnf in
                                           the compiled OPENSSLDIR.
      dllsearch.openssl-modules-plantable  A standard user can add or replace files in the compiled
                                           ENGINESDIR or MODULESDIR. A lead (Inferred): only an
                                           engine or provider loaded by name comes from there.
      dllsearch.openssl-not-evaluated      What could not be read or was not judged. INFO, Skipped.

    SEVERITY follows who uses the library (Get-TcpkImporterLoaderContext): HIGH with boundary=true
    when an enabled service, a privileged scheduled task, a COM registration or an elevation
    manifest runs a program that reads the file for sure: version 3 (read at start), or 1.1.1 with
    libssl (read when libssl starts), and a drive that process lands on for sure. HIGH as a lead
    when such a process exists but the read rests on an assumption, or when services, tasks or COM
    registrations were not all read. MEDIUM otherwise: the grant is to a group of ordinary users,
    so whoever runs the program reads what another user put there. A grant that is the one Windows
    sets in that place (the root of a drive, a ProgramData subfolder) gives INFO while no
    privileged process was found. ENGINESDIR and MODULESDIR are leads: MEDIUM with a privileged
    process or an incomplete lookup, LOW without. OPENSSL_CONF in the machine
    environment, or in the environment of the service, replaces the compiled place and is honoured.
    Writability is decided by SID and access mask. Publicly known advisories exist for this class;
    run the CVE lookup for the version before treating a finding as new.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkOpenSslPaths -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $open = New-Object 'System.Collections.Generic.List[string]'
    # What was not read or not judged: one INFO record, never silence.
    $report = {
        if (-not $open.Count) { return }
        $u = @($open | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'dllsearch.openssl-not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "OpenSSL paths check: $($u.Count) item(s) not read or not judged" -File $root `
            -Evidence "count=$($u.Count); $(ConvertTo-TcpkEvidenceText (@($u | Select-Object -First 5) -join '; '))" `
            -Subject $root -Dimension 'openssl-not-evaluated' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These permissions, environments or compiled places could not be read, or name a place that is not judged (a share, a relative path). This is not a clean result.' `
            -Fix 'Run the scan elevated, and look at a compiled place on a share where it is.'
    }

    # ---- the files that carry OpenSSL ---------------------------------------------------------------
    $named = New-Object 'System.Collections.Generic.List[object]'
    $other = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in @(Get-TcpkPeFiles -Path $Path)) {
        $isNamed = $false
        foreach ($w in $script:TcpkOpenSslNames) { if ("$($pe.Name)" -like $w) { $isNamed = $true; break } }
        # A static libcrypto adds more than a megabyte to a program, so smaller files are not read
        # for it (an assumption on size, stated so a smaller custom build is known to be missed).
        if ($isNamed) { $named.Add($pe) }
        elseif (@('.exe', '.dll') -contains "$($pe.Extension)".ToLowerInvariant() -and $pe.Length -ge $script:TcpkOpenSslStaticMin) { $other.Add($pe) }
    }
    $carriers = New-Object 'System.Collections.Generic.List[object]'
    foreach ($pe in $named) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while reading the OpenSSL libraries'); break }
        if ($carriers.Count -ge $script:TcpkOpenSslLibCap) { $open.Add("OpenSSL libraries: $($named.Count) found, the first $($script:TcpkOpenSslLibCap) read"); break }
        $b = Get-TcpkOpenSslBuild -Path $pe.FullName
        if ($b.Found) { $carriers.Add([pscustomobject]@{ File = $pe; Build = $b }) }
        else { Write-Verbose "Test-TcpkOpenSslPaths: no OPENSSLDIR text in '$($pe.FullName)'" }
    }
    $n = 0
    foreach ($pe in $other) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('time budget used up while looking for a static OpenSSL'); break }
        if (++$n -gt $script:TcpkOpenSslScanCap -or $carriers.Count -ge $script:TcpkOpenSslLibCap) { $open.Add("programs read for a static OpenSSL: stopped after $($n - 1) of $($other.Count)"); break }
        $b = Get-TcpkOpenSslBuild -Path $pe.FullName
        if ($b.Found) { $carriers.Add([pscustomobject]@{ File = $pe; Build = $b }) }
    }
    if (-not $carriers.Count) { & $report; return }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkOpenSslPaths: permissions and environments are read on Windows only; nothing was judged'
        return
    }

    # ---- OPENSSL_CONF / OPENSSL_ENGINES / OPENSSL_MODULES in the machine environment ---------------
    # Every process gets the machine environment, so a variable set there replaces the compiled place.
    $machine = @{}
    $m = Get-TcpkMachineEnvironment
    if (-not $m.Ok) { $open.Add("$($m.Key) ($($m.Error)): whether OPENSSL_CONF replaces the compiled places was not read") }
    else { foreach ($v in @($m.Vars)) { if (@('OPENSSL_CONF', 'OPENSSL_ENGINES', 'OPENSSL_MODULES') -contains "$($v.Name)".ToUpperInvariant()) { $machine["$($v.Name)".ToUpperInvariant()] = "$($v.Value)" } } }
    $svcEnv = @{}
    $envOf = {
        param([string]$Name)
        if (-not $svcEnv.ContainsKey($Name)) {
            $le = Get-TcpkLoaderEnvironment -ServiceName $Name
            if (-not $le.Ok) { $open.Add("environment of service $Name") }
            $svcEnv[$Name] = $le
        }
        $svcEnv[$Name]
    }

    # ---- one record per place, the programs that read it merged ------------------------------------
    $places = [ordered]@{}
    $loaders = @{}
    foreach ($c in $carriers) {
        $b = $c.Build
        $f = $c.File
        $k = ConvertTo-TcpkLoaderKey $f.FullName
        if (-not $loaders.ContainsKey($k)) { $loaders[$k] = Get-TcpkImporterLoaderContext -ImporterPath $f.FullName -Root $root }
        $ldr = $loaders[$k]
        $libssl = [bool]$b.Ssl
        # 1.1.1 reads the file when libssl starts: with libssl in a DLL of its own, only the
        # processes that load that DLL read it. $null: every process of the library does.
        $sslKeys = $null
        if (-not $libssl) {
            $sslDll = @(Get-ChildItem -LiteralPath $f.DirectoryName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'libssl*.dll' -or $_.Name -like 'ssleay32*.dll' } | Select-Object -First 1)
            $libssl = ($sslDll.Count -gt 0)
            if ($libssl -and $b.Major -eq 1 -and $b.Minor -eq 1) {
                $sk = ConvertTo-TcpkLoaderKey $sslDll[0].FullName
                if (-not $loaders.ContainsKey($sk)) { $loaders[$sk] = Get-TcpkImporterLoaderContext -ImporterPath $sslDll[0].FullName -Root $root }
                $sslKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($x in @($loaders[$sk].Contexts)) { if ($x) { [void]$sslKeys.Add("$($x.Kind)|$($x.Name)|$($x.Account)") } }
            }
        }
        $load = Get-TcpkOpenSslConfLoad -Build $b -Libssl $libssl
        $drives = Get-TcpkOpenSslDriveRoots -Program $f.FullName
        $want = @(
            @{ Kind = 'conf'; Var = 'OPENSSL_CONF'; Text = $b.OpensslDir; Name = 'OPENSSLDIR' }
            @{ Kind = 'modules'; Var = 'OPENSSL_ENGINES'; Text = $b.EnginesDir; Name = 'ENGINESDIR' }
            @{ Kind = 'modules'; Var = 'OPENSSL_MODULES'; Text = $b.ModulesDir; Name = 'MODULESDIR' }
        )
        foreach ($w in $want) {
            if (-not $w.Text) { continue }
            if ($machine.ContainsKey($w.Var)) { Write-Verbose "Test-TcpkOpenSslPaths: $($w.Var) is set in the machine environment, so the compiled $($w.Name) of '$($f.Name)' is not used"; continue }
            # A service with the variable in its own environment does not use the compiled place.
            $ctx = New-Object 'System.Collections.Generic.List[object]'
            $over = New-Object 'System.Collections.Generic.List[string]'
            foreach ($x in @($ldr.Contexts)) {
                if (-not $x) { continue }
                if ("$($x.Kind)" -eq 'service' -and "$($x.Name)") {
                    $le = & $envOf "$($x.Name)"
                    if ($le.Ok -and (Get-TcpkLoaderEnvValue -LoaderEnv $le -Name $w.Var)) { $over.Add("service:$($x.Name)"); continue }
                }
                $ctx.Add($x)
            }
            foreach ($r in @(Resolve-TcpkOpenSslDir -Value $w.Text -Drives $drives)) {
                if ($r.State -eq 'network') { $open.Add("$($w.Name) of $($f.Name) is $($r.Path), on a share ($($r.Detail)): not opened"); continue }
                if ($r.State -ne 'local') { $open.Add("$($w.Name) of $($f.Name) is '$($w.Text)', not a place that was judged ($($r.Detail))"); continue }
                $target = $r.Path
                if ($w.Kind -eq 'conf') { $target = [System.IO.Path]::Combine($r.Path, 'openssl.cnf') }
                $pk = "$($w.Kind)|$((ConvertTo-TcpkLoaderKey $target))"
                if (-not $places.Contains($pk)) {
                    $places[$pk] = [pscustomobject]@{ Kind = $w.Kind; Name = $w.Name; Target = $target; Dir = $r.Path; Compiled = $w.Text; Drives = (New-Object 'System.Collections.Generic.List[string]')
                        Uses = (New-Object 'System.Collections.Generic.List[object]'); Override = (New-Object 'System.Collections.Generic.List[string]') }
                }
                $pl = $places[$pk]
                if (-not $pl.Drives.Contains($r.Drive)) { $pl.Drives.Add($r.Drive) }
                if ($r.Also -and -not $pl.Drives.Contains('program-drive')) { $pl.Drives.Add('program-drive') }
                foreach ($o in $over) { if (-not $pl.Override.Contains($o)) { $pl.Override.Add($o) } }
                $pl.Uses.Add([pscustomobject]@{ File = $f.FullName; Build = $b; Load = $load; Drive = $r.Drive; Contexts = $ctx.ToArray(); HostToken = "$($ldr.HostToken)"; SslKeys = $sslKeys })
            }
        }
    }

    # ---- what a standard user can do there ----------------------------------------------------------
    $n = 0
    foreach ($pl in @($places.Values)) {
        if (++$n -gt 32) { $open.Add("OpenSSL places: $($places.Count) found, the first 32 measured"); break }
        if (Get-TcpkServiceDllRemoteLink -Path $pl.Dir) { $open.Add("$($pl.Dir) leads to a share through a link: not opened"); continue }
        $state = ''; $grants = @(); $anchor = ''; $item = 'dir'; $file = $pl.Target
        if ($pl.Kind -eq 'conf') {
            $risk = Get-TcpkStartedFileRisk -Path $pl.Target
            if ($risk.Unread) { $open.Add("permissions of $($risk.Unread)"); continue }
            $state = "$($risk.State)"; $grants = @($risk.Grants); $anchor = "$($risk.Dir)"
            if ($state -eq 'replaceable') { $item = 'file' }
        } else {
            # A new DLL in the directory, or one that is there replaced.
            $g = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($pl.Dir, 'tcpk-plant-probe.dll'))
            if (-not $g.Ok) { $open.Add("permissions of $($g.Anchor)"); continue }
            if (@($g.Grants | Where-Object { $_ }).Count) { $state = 'missing'; $grants = @($g.Grants | Where-Object { $_ }); $anchor = "$($g.Anchor)"; $file = '' }
            elseif ([System.IO.Directory]::Exists($pl.Dir)) {
                foreach ($d in @(Get-ChildItem -LiteralPath $pl.Dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -ieq '.dll' } | Select-Object -First 16)) {
                    $r = Get-TcpkFileReplaceGrants -Path $d.FullName
                    $hit = @(@($r.Overwrite) + @($r.Swap) | Where-Object { $_ })
                    if ($hit.Count) { $state = 'replaceable'; $grants = $hit; $anchor = $pl.Dir; $item = 'file'; $file = $d.FullName; break }
                    if (-not $r.Ok) { $open.Add("permissions of $($d.FullName)") }
                }
            }
        }
        if (-not $state) { continue }

        $uses = $pl.Uses.ToArray()
        $all = New-Object 'System.Collections.Generic.List[object]'
        $sureCtx = New-Object 'System.Collections.Generic.List[object]'
        $token = ''
        foreach ($u in $uses) {
            foreach ($x in @($u.Contexts)) {
                $all.Add($x)
                if (-not $u.Load.Sure -or -not (Test-TcpkOpenSslSureContext -Context $x -Drive $u.Drive)) { continue }
                if ($null -ne $u.SslKeys -and -not $u.SslKeys.Contains("$($x.Kind)|$($x.Name)|$($x.Account)")) { continue }
                $sureCtx.Add($x)
            }
            $probe = [pscustomobject]@{ HostToken = $u.HostToken }
            if (-not $token -or -not (Test-TcpkLoaderLookupComplete -Loader $probe)) { $token = $u.HostToken }
        }
        $allLdr = New-TcpkLoaderSummary -Contexts $all.ToArray() -HostToken $token
        $sureLdr = New-TcpkLoaderSummary -Contexts $sureCtx.ToArray() -HostToken $token
        # Without a privileged process the place is read for sure when the build reads it by default
        # and the drive is named in the text.
        $readSure = (@($uses | Where-Object { $_.Load.Sure -and $_.Drive -eq 'compiled' }).Count -gt 0)
        $creat = ''
        $stock = ''
        if ($state -eq 'missing') {
            $need = 0x2
            if ((ConvertTo-TcpkLoaderKey $anchor) -ne (ConvertTo-TcpkLoaderKey $pl.Dir)) { $need = 0x4; $creat = " (the folder does not exist and can be created under $anchor)" }
            $stock = Get-TcpkStockAclNote -Dir $anchor -Need $need
        }
        $proven = ($pl.Kind -eq 'conf' -and ($readSure -or $sureLdr.Privileged))
        $g = Get-TcpkOpenSslGrade -Sure $sureLdr -All $allLdr -Proven $proven -Lead:($pl.Kind -ne 'conf') -Stock ([bool]$stock)

        $who = (@($grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $libs = @($uses | ForEach-Object { [System.IO.Path]::GetFileName($_.File) } | Select-Object -Unique)
        $vers = @($uses | ForEach-Object { if ($_.Build.Version) { $_.Build.Version } else { 'unknown' } } | Select-Object -Unique)
        # The strongest reading first: a build that reads the file by default decides the sentence.
        $loads = @(@('init', 'libssl-init', 'on-request', 'unknown') | Where-Object { @($uses | ForEach-Object { $_.Load.When }) -contains $_ })
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("item=$item")
        $ev.Add("state=$state")
        if ($pl.Kind -eq 'conf') { $ev.Add("config=$($pl.Target)") } else { $ev.Add("dir=$($pl.Dir)"); if ($file) { $ev.Add("file=$file") } }
        $ev.Add("$($pl.Name.ToLowerInvariant())=$(ConvertTo-TcpkEvidenceText $pl.Compiled)")
        $ev.Add("drive=$($pl.Drives -join ',')")
        $ev.Add("version=$($vers -join ',')")
        if ($pl.Kind -eq 'conf') { $ev.Add("config-load=$($loads -join ',')") }
        $ev.Add("plant-dir=$anchor")
        if ($creat) { $ev.Add("creatable-under=$anchor") }
        if ($stock) { $ev.Add('acl=windows-default') }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        $ev.Add("library=$(ConvertTo-TcpkEvidenceText ($libs -join ','))")
        if ($pl.Override.Count) { $ev.Add("conf-override=$($pl.Override -join ',')") }
        foreach ($x in $g.Evidence) { $ev.Add($x) }

        $drv = ''
        if ($pl.Drives -contains 'program-drive' -or $pl.Drives -contains 'system-drive') {
            $drv = " The compiled text '$($pl.Compiled)' has no drive: Windows takes it on the current drive of the process, which is the system drive for a service and is assumed to be the drive of the program otherwise."
        }
        $novel = ' Advisories for this class exist from OpenSSL and from vendors; check the CVE lookup for this version and product before calling it new.'
        if ($pl.Kind -eq 'conf') {
            $what = 'replace'
            if ($state -eq 'missing') { $what = 'create' }
            $readText = switch ($loads[0]) {
                'init'        { 'This build (OpenSSL 3) reads that file when the library starts.' }
                'libssl-init' { 'This build (OpenSSL 1.1.1) reads that file when libssl starts.' }
                'on-request'  { 'This build reads that file only when the application asks for it (OpenSSL 1.1.0 and earlier, or 1.1.1 without libssl), which was not measured.' }
                default       { 'The version was not read, so whether the library reads that file by default is not known.' }
            }
            New-TcpkFinding -Module 'static' -RuleId 'dllsearch.openssl-conf-plantable' -Severity $g.Severity -Confidence $g.Confidence `
                -Title "Non-admin can $what the OpenSSL configuration file of $($libs[0]): $($pl.Target)" -File $uses[0].File `
                -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-15') -AttributionBasis 'established-footprint' `
                -Subject $pl.Target -Dimension 'openssl-conf-write' -ObsValue $state -Basis 'Measured' `
                -Description ("The OpenSSL library $($libs -join ', ') reads its default configuration from $($pl.Target), the OPENSSLDIR compiled into it. A standard user can $what that file$creat`: $who. " +
                    "A configuration file can make the process load any DLL (an engine through dynamic_path, a provider through module). $readText$drv $($g.Note)$stock$novel") `
                -Fix 'Build OpenSSL with OPENSSLDIR, ENGINESDIR and MODULESDIR under a folder only administrators can write (the install folder under Program Files), or set OPENSSL_CONF for the service to a protected file.'
        } else {
            $did = 'add a DLL to'
            if ($state -eq 'replaceable') { $did = "replace $([System.IO.Path]::GetFileName($file)) in" }
            New-TcpkFinding -Module 'static' -RuleId 'dllsearch.openssl-modules-plantable' -Severity $g.Severity -Confidence $g.Confidence `
                -Title "Non-admin can $did the OpenSSL $($pl.Name) of $($libs[0]): $($pl.Dir)" -File $uses[0].File `
                -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') -AttributionBasis 'established-footprint' `
                -Subject $pl.Dir -Dimension 'openssl-modules-write' -ObsValue $state -Basis 'Measured' `
                -Description ("The OpenSSL library $($libs -join ', ') looks for engines or providers loaded by name in $($pl.Dir), the $($pl.Name) compiled into it. A standard user can $did that folder$creat`: $who. " +
                    "Whether the application or its configuration loads an engine or a provider by name was not read, so this is a lead.$drv $($g.Note)$stock$novel") `
                -Fix 'Build OpenSSL with ENGINESDIR and MODULESDIR under a folder only administrators can write.'
        }
    }

    & $report
}
