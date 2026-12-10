function Test-TcpkJavaLoadLibraryNames {
<#
.SYNOPSIS
    Java library names that the application's classes pass to System.loadLibrary, ship nowhere in the
    install, and reach a directory a standard user can write on the JVM's default search path.

.DESCRIPTION
    A Java class loads native code with System.loadLibrary("name"). The JVM looks for name.dll in
    java.home\bin, then in each java.library.path entry, and loads the first file that exists. When
    no launch option sets java.library.path, the JVM builds it from the directory of the program that
    started it, %SystemRoot%\Sun\Java\bin, the system directory, %SystemRoot%, every PATH entry and
    the working directory. A name the application does not ship is then looked for on PATH, and a
    standard user who can create a file in a PATH directory decides what the JVM loads.

    WHAT IS READ

      1. Every .class entry of the shipped .jar / .war archives and every loose .class file, as bytes.
         Only the constant pool and the method code are decoded, and only for a class whose bytes
         name loadLibrary. A name is taken when the instruction right before a call of
         java.lang.System.loadLibrary or java.lang.Runtime.loadLibrary pushes it as a string
         constant. A name computed at run time is counted, not guessed at.
      2. The names of the .dll entries in each archive: libraries that unpack their own native code
         when they run.
      3. The launch configuration, as Test-TcpkJavaNativeLoad reads it (launcher scripts, .vmoptions,
         .cfg, .ini, wrapper.conf, and on Windows the services and scheduled tasks tied to the
         target): which JVM runs an archive, under which account, and whether it sets
         java.library.path.

    WHAT IS REPORTED

      jni.loadlibrary-path-plant   a directory on the default library search path, before any
                                   directory that holds the name, in which a standard user can create
                                   the file: a machine PATH directory, or %SystemRoot%\Sun\Java\bin,
                                   the system directory or %SystemRoot% (only with permissions
                                   Windows does not set there). One finding per directory, with the
                                   names that reach it.
      jni.embedded-native          INFO. Archives that carry .dll entries. Where such a library
                                   unpacks them, under which name, and whether it reuses a file that
                                   is already there differs per library and version and is not
                                   decided here.
      jni.loadlibrary-unevaluated  INFO, Skipped. What could not be read or followed.

    SEVERITY follows who runs the JVM (Get-TcpkJavaPlantGrade, as for the other jni.* rules). HIGH
    with boundary=true when a service, a privileged scheduled task or an elevated launcher runs the
    archive from a configuration without java.library.path. MEDIUM for an existing directory and LOW
    for one that has to be created when no such JVM was found: the file loads as whoever runs the
    application next. A PATH entry before the plant directory that was not looked into (a share, an
    ACL that was not read) takes boundary=true away.

    CONFIDENCE is always Inferred. The call is in the class file, but whether the code that makes it
    runs on Windows is not known: many libraries name the library of each platform in branches only
    one of which runs.

    NOT REPORTED
      * A name that a file anywhere in the audited tree has: the directory of the launcher and the
        bundled JRE, which the JVM searches before PATH, are where a shipped name is.
      * An archive whose JVM sets java.library.path: the default path is not used, and
        Test-TcpkJavaNativeLoad judges the configured directories. When some launcher of the target
        sets it and the JVM of an archive is not known, the archive is left out as well.
      * A name the system directory or a PATH directory before the plant directory already holds.
      * A library of the JDK itself (jawt, awt, net, ...): every JRE has it in java.home\bin, which the
        JVM searches before java.library.path.
      * Archives and classes in the lib directory of a bundled JRE (the one beside bin\server\jvm.dll):
        the JRE's own classes load the JRE's own libraries from its bin directory, which is in the tree.

    LIMITS
      * The working directory, the last default entry, is not followed.
      * JNA (Native.load), System.load with a full path, and a class loader of the application that
        answers findLibrary itself (OSGi bundles with Bundle-NativeCode) are not modelled.
      * Classes inside archives nested in an archive are not read.
      * The PATH a service adds in its own Environment value, and the user PATH of an interactive
        JVM, are not read: only the machine PATH.
      * Bounded: -MaxArchives, -MaxClassFiles, -MaxNames, entries and bytes per archive and the time
        budget of the check. Whatever a bound left out is listed in the Skipped finding.

    Off Windows the archives are read and the names are listed in the Skipped finding; nothing about
    permissions or loaders is claimed. Reads only: nothing is extracted, started or written.

.PARAMETER Path
    Install directory of the application, or one file in it.

.PARAMETER MaxArchives
    Archives read (default 250).

.PARAMETER MaxClassFiles
    Loose .class files read (default 5000).

.PARAMETER MaxNames
    Distinct library names followed on the search path (default 100).

.PARAMETER MaxConfigFiles
    Launcher and configuration files read for launch options (default 300).

.EXAMPLE
    Test-TcpkJavaLoadLibraryNames -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxArchives = 250,
        [int]$MaxClassFiles = 5000,
        [int]$MaxNames = 100,
        [int]$MaxConfigFiles = 300
    )

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    if (-not $root) { return }
    $onWindows = Test-TcpkIsWindows

    # ------------------------------------------------------------------ inventory ----
    $archives = New-Object 'System.Collections.Generic.List[object]'
    $classFiles = New-Object 'System.Collections.Generic.List[object]'
    $configs = New-Object 'System.Collections.Generic.List[object]'
    $jvms = New-Object 'System.Collections.Generic.List[string]'
    $shipped = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $open = New-Object 'System.Collections.Generic.List[string]'
    $archivesOver = 0
    $classesOver = 0
    $configsOver = 0
    $files = @(Get-TcpkChildItemSafe -Path $root -File)
    # A bundled JRE is <home>\bin\server\jvm.dll (or client). Its own archives, in <home>\lib, load its
    # own libraries from <home>\bin, which is in the tree, so they are not read.
    $jreHomes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $files) {
        if ("$($f.Name)" -ine 'jvm.dll') { continue }
        $jvms.Add($f.FullName)
        $h = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName($f.FullName)))
        if ($h) { $jreHomes.Add((ConvertTo-TcpkLoaderKey $h) + '\lib') }
    }
    $inJre = 0
    foreach ($f in $files) {
        $nm = "$($f.Name)"
        [void]$shipped.Add($nm)
        $ext = "$($f.Extension)".ToLowerInvariant()
        if ($ext -eq '.jar' -or $ext -eq '.war' -or $ext -eq '.class') {
            $fk = ConvertTo-TcpkLoaderKey $f.FullName
            if (@($jreHomes | Where-Object { $_ -and $fk.StartsWith("$_\") }).Count) { $inJre++; continue }
        }
        if ($ext -eq '.jar' -or $ext -eq '.war') {
            if ($archives.Count -lt $MaxArchives) { $archives.Add($f) } else { $archivesOver++ }
        } elseif ($ext -eq '.class') {
            if ($classFiles.Count -lt $MaxClassFiles) { $classFiles.Add($f) } else { $classesOver++ }
        } elseif ($ext -eq '.conf' -or $script:TcpkJavaConfigExts -contains $ext) {
            if ($configs.Count -lt $MaxConfigFiles) { $configs.Add($f) } else { $configsOver++ }
        }
    }
    if ($inJre) { Write-Verbose "Test-TcpkJavaLoadLibraryNames: $inJre archive(s) or class file(s) of a bundled JRE not read" }
    if (-not $archives.Count -and -not $classFiles.Count) { return }
    if ($archivesOver) { $open.Add("$archivesOver archive(s) past -MaxArchives ($MaxArchives)") }
    if ($classesOver) { $open.Add("$classesOver class file(s) past -MaxClassFiles ($MaxClassFiles)") }
    if ($configsOver) { $open.Add("$configsOver launcher or configuration file(s) past -MaxConfigFiles ($MaxConfigFiles)") }

    # ------------------------------------------------------------- 1. the names ------
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
    $zipOk = ($null -ne ('System.IO.Compression.ZipFile' -as [type]))
    if (-not $zipOk -and $archives.Count) { $open.Add("$($archives.Count) archive(s): System.IO.Compression.ZipFile is not available, no archive was read") }

    $names = [ordered]@{}        # file name -> { File; Raw; Uses }
    $natives = New-Object 'System.Collections.Generic.List[object]'
    $count = @{ Computed = 0; Odd = 0; Shipped = 0; Dropped = 0; TooBig = 0; Bad = 0; Nested = 0; Budget = 0; Jdk = 0 }
    $addCalls = {
        param($Scan, [string]$Origin, [bool]$IsClass)
        $count.Computed += $Scan.Computed
        $count.TooBig += $Scan.TooBig
        $count.Bad += $Scan.Bad
        $count.Nested += $Scan.Nested
        if ($Scan.Stopped) { $open.Add("$Origin (stopped by the $($Scan.Stopped) bound)") }
        foreach ($c in $Scan.Calls) {
            if (-not (Test-TcpkJavaLibraryName -Name $c.Name)) { $count.Odd++; continue }
            # A library of the JDK itself is found in java.home\bin before java.library.path is searched.
            if ($script:TcpkJdkNativeNames.Contains($c.Name)) { $count.Jdk++; continue }
            # System.mapLibraryName on Windows appends .dll to every name.
            $file = "$($c.Name).dll"
            if ($shipped.Contains($file)) { $count.Shipped++; continue }
            if (-not $names.Contains($file.ToLowerInvariant())) {
                if ($names.Count -ge $MaxNames) { $count.Dropped++; continue }
                $names[$file.ToLowerInvariant()] = [pscustomobject]@{ File = $file; Raw = $c.Name; Uses = (New-Object 'System.Collections.Generic.List[object]') }
            }
            $names[$file.ToLowerInvariant()].Uses.Add([pscustomobject]@{ Origin = $Origin; IsClass = $IsClass; Class = $c.Class })
        }
    }
    if ($zipOk) {
        foreach ($a in $archives) {
            if (Test-TcpkCheckBudgetExpired) { $count.Budget++; continue }
            $scan = Get-TcpkJavaArchiveNatives -Path $a.FullName
            if ($scan.State -ne 'ok') { $open.Add("archive $($a.FullName) ($($scan.Error))"); continue }
            if ($scan.Dlls.Count) { $natives.Add([pscustomobject]@{ Archive = $a.FullName; Dlls = $scan.Dlls.ToArray() }) }
            & $addCalls $scan $a.FullName $false
        }
    }
    foreach ($c in $classFiles) {
        if (Test-TcpkCheckBudgetExpired) { $count.Budget++; continue }
        $scan = Get-TcpkJavaClassFileNames -Path $c.FullName
        if ($scan.State -ne 'ok') { $open.Add("class file $($c.FullName) ($($scan.Error))"); continue }
        & $addCalls $scan $c.FullName $true
    }
    if ($count.Budget) { $open.Add("$($count.Budget) archive(s) or class file(s) not read: the time budget of the check ran out") }
    if ($count.TooBig) { $open.Add("$($count.TooBig) class(es) over 1 MB not read") }
    if ($count.Bad) { $open.Add("$($count.Bad) class(es) that name loadLibrary could not be decoded") }
    if ($count.Nested) { $open.Add("$($count.Nested) archive(s) nested inside archives: their classes were not read") }
    if ($count.Computed) { $open.Add("$($count.Computed) loadLibrary call(s) with a name computed at run time") }
    if ($count.Odd) { $open.Add("$($count.Odd) loadLibrary constant(s) that are not a bare library name") }
    if ($count.Dropped) { $open.Add("$($count.Dropped) library name(s) past -MaxNames ($MaxNames)") }
    if ($count.Jdk) { Write-Verbose "Test-TcpkJavaLoadLibraryNames: $($count.Jdk) call(s) of a JDK library, which java.home\bin holds" }

    # ------------------------------------------------- 2. who runs which archive -----
    $launch = Get-TcpkJavaTargetLaunch -Root $root -ConfigFiles $configs.ToArray() -OnWindows $onWindows
    if ($launch.Unreadable) { $open.Add("$($launch.Unreadable) launcher or configuration file(s) could not be read") }
    if ($launch.TooBig) { $open.Add("$($launch.TooBig) launcher or configuration file(s) over 1 MB not read") }
    foreach ($pr in $launch.Problems) { $open.Add("$pr") }
    $maps = [pscustomobject]@{ Default = @{}; Configured = @{}; AnyLibPath = $false }
    if ($names.Count -or $natives.Count) {
        $edges = Get-TcpkJavaManifestEdges -Archives $archives.ToArray()
        foreach ($u in $edges.Unread) { $open.Add("$u") }
        $maps = Get-TcpkJavaLoaderMaps -Launch $launch -Root $root -ArchiveKeys $edges.ArchiveKeys -Edges $edges.Edges
    }

    # ------------------------------------------------ 3. archives with native code ---
    if ($natives.Count) {
        $dllTotal = 0
        $fam = New-Object 'System.Collections.Generic.HashSet[string]'
        $priv = New-Object 'System.Collections.Generic.List[string]'
        $sample = New-Object 'System.Collections.Generic.List[string]'
        foreach ($n in $natives) {
            $dllTotal += $n.Dlls.Count
            foreach ($d in $n.Dlls) { [void]$fam.Add((Get-TcpkJavaNativeFamily -Entry $d)) }
            if ($sample.Count -lt 5) { $sample.Add("$([System.IO.Path]::GetFileName($n.Archive)): $(@($n.Dlls | Select-Object -First 3) -join ',')") }
            $h = Find-TcpkJavaLoaderHit -Maps $maps -Path $n.Archive
            if ($h.Hit) { foreach ($c in @($h.Hit.Contexts)) { if ($c -and -not $priv.Contains("$($c.Tag)")) { $priv.Add("$($c.Tag)") } } }
        }
        $pl = 'none-found'
        if (-not $onWindows) { $pl = 'not-evaluated' }
        if ($priv.Count) { $pl = (@($priv | Select-Object -First 5) -join ',') }
        $famText = (@($fam | Sort-Object) -join ',')
        New-TcpkFinding -Module 'static' -RuleId 'jni.embedded-native' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "Java archives carry native libraries that are unpacked at run time ($($natives.Count) archive(s))" `
            -File $root `
            -Evidence ("archives=$($natives.Count); dll-entries=$dllTotal; families=$famText; privileged-loader=$(ConvertTo-TcpkEvidenceText $pl); loader-host=$($launch.HostToken); sample=" +
                (ConvertTo-TcpkEvidenceText ($sample -join ' | ') 600)) `
            -AttributionBasis 'established-footprint' -Subject $root -Dimension 'java-embedded-native' -ObsValue "$dllTotal" `
            -Cwe @('CWE-427') `
            -Description ('These archives hold Windows DLLs. Libraries that do this (JNA, sqlite-jdbc, netty, LWJGL, ' +
                'jSerialComm, SWT and others) write the DLL to a directory at run time, by default the temporary ' +
                'directory of the account that runs the JVM, and load it from there. Whether the file name is ' +
                'random, whether a file that is already there is used again, and which system property moves the ' +
                'directory differs per library and version, so no weakness is claimed here. The JVMs that run ' +
                'these archives as a service or a privileged task are listed in privileged-loader: for those, check ' +
                'where the library unpacks and whether a standard user can put a file there first.') `
            -Fix 'Prefer a build that ships the DLL in the protected install directory and points the library at it (for JNA jna.boot.library.path with jna.nounpack=true, for sqlite-jdbc org.sqlite.lib.path), so nothing is unpacked into a shared temporary directory.'
    }

    # --------------------------------------------------------- 4. the search path ----
    if (-not $onWindows) {
        if ($names.Count) {
            $list = @($names.Values | Select-Object -First 10 | ForEach-Object { $_.File }) -join ','
            $open.Add("not Windows: the search path, its permissions and the loaders were not read for $($names.Count) library name(s): $list")
        }
        $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkJavaLoadLibraryNames'
        if ($rec) {
            New-TcpkFinding @rec -Module 'static' -RuleId 'jni.loadlibrary-unevaluated' `
                -Title 'Java loadLibrary names: some items were not evaluated' -File $root `
                -Description 'These archives, classes, names or settings were not read or not followed, so nothing is known about where the JVM finds those libraries. That is not a clean result.' `
                -Subject $root -Dimension 'java-loadlibrary-coverage'
        }
        return
    }
    if (-not (Test-TcpkLoaderLookupComplete -Loader ([pscustomobject]@{ HostToken = $launch.HostToken }) -Need @('services', 'tasks'))) {
        $open.Add("list of services and tasks that start the target ($($launch.HostToken)): a JVM they run with more rights is not known")
    }

    # A 32-bit JVM gets SysWOW64 as its system directory. With no bundled JVM a 64-bit one is assumed.
    $bits = '64'
    $bitsNote = 'jvm-bitness=assumed-64'
    if ($jvms.Count) {
        $pe = @(foreach ($j in $jvms) { try { Read-TcpkPe -Path $j } catch { $null } })
        $kn = @($pe | Where-Object { $_ -and $_.PSObject.Properties['IsPE32Plus'] })
        if ($kn.Count -eq $jvms.Count -and @($kn | Where-Object { -not $_.IsPE32Plus }).Count -eq $kn.Count) { $bits = '32' }
        if ($kn.Count -eq $jvms.Count) { $bitsNote = "jvm-bitness=$bits" }
    }

    # The first java.library.path entry is the directory of the program that started the JVM, and
    # java.home\bin comes before every entry. A service or task image outside the tree is such a
    # program; for java.exe that directory is java.home\bin too. A JRE bundled in the tree, or a
    # java.exe image, tells where java.home is; otherwise it is not known.
    $before = New-Object 'System.Collections.Generic.List[string]'
    $homeKnown = [bool]$jvms.Count
    $rk = ConvertTo-TcpkLoaderKey $root
    foreach ($c in @($launch.Commands)) {
        $img = "$($c.Image)"
        if (-not $img) { continue }
        $leaf = Get-TcpkWinPathLeaf $img
        if ($leaf -ieq 'java.exe' -or $leaf -ieq 'javaw.exe') { $homeKnown = $true }
        $dir = Get-TcpkWinPathDir $img
        $dk = ConvertTo-TcpkLoaderKey $dir
        if (-not $dk -or $dk -eq $rk -or $dk.StartsWith("$rk\") -or $before.Contains($dir)) { continue }
        $loc = Get-TcpkPathLocality -Path $dir
        if ($loc.Class -ne 'local') { $open.Add("directory of $img ($($loc.Class), not opened)"); continue }
        $before.Add($dir)
    }

    # Who runs each name: the JVMs of the archives and class files it comes from. A JVM that sets
    # java.library.path does not search the default path.
    $graded = @{}
    $leftOut = 0
    foreach ($k in @($names.Keys)) {
        $rec = $names[$k]
        $held = ''
        foreach ($d in $before) { if (Test-TcpkLoadPointFile "$($d.TrimEnd('\'))\$($rec.File)") { $held = $d; break } }
        if ($held) { Write-Verbose "Test-TcpkJavaLoadLibraryNames: $($rec.File) is in $held, which the JVM searches first"; continue }
        $best = $null
        foreach ($u in $rec.Uses) {
            $h = Find-TcpkJavaLoaderHit -Maps $maps -Path $u.Origin -Root $root -ClassFile:$u.IsClass
            if ($h.Where -eq 'configured') { continue }
            if ($h.Where -eq 'none' -and $maps.AnyLibPath) { continue }
            $ctx = @()
            $sure = $true
            if ($h.Hit) { $ctx = @($h.Hit.Contexts); $sure = [bool]$h.Hit.Sure }
            $ldr = New-TcpkJavaLoader -Contexts $ctx -HostToken $launch.HostToken
            $g = Get-TcpkJavaPlantGrade -Loader $ldr -Sure $sure -Exists $true
            # A privileged JVM comes first: without one the finding is INFO whatever its grade, so a
            # Confirmed grade of nobody's JVM must not hide a privileged one whose link is assumed.
            $rank = 100 * [int][bool]$ldr.Privileged + $g.Rank
            if (-not $best -or $rank -gt $best.Rank) { $best = [pscustomobject]@{ Rank = $rank; Loader = $ldr; Sure = $sure; Use = $u } }
        }
        if (-not $best) { $leftOut++; continue }
        $graded[$k] = $best
    }
    if ($leftOut) { Write-Verbose "Test-TcpkJavaLoadLibraryNames: $leftOut name(s) only in archives whose JVM sets java.library.path (or may)" }

    # Windows directories of the default path, in order.
    $winDirs = @(Get-TcpkJvmWindowsDirs -Bitness $bits)
    if (-not $winDirs.Count -and $graded.Count) { $open.Add('the system root of this host was not read, so the Windows part of the JVM library path was not followed') }
    $recs = @(foreach ($k in @($graded.Keys)) {
        [pscustomobject]@{ Name = $names[$k].File; Delay = $false; Module = [System.IO.Path]::GetFileName($graded[$k].Use.Origin) }
    })
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $taken = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($winDirs.Count -and $recs.Count) {
        foreach ($h in @(Find-TcpkSearchDirPlants -Names $recs -Dirs $winDirs -What 'JVM default library path' -Open $open)) {
            $all = @(@($h.Plant.ToArray()) + @($h.Swap.ToArray()))
            foreach ($x in $all) { [void]$taken.Add($x.Name) }
            $hits.Add([pscustomobject]@{
                Dir = $h.Dir; Kind = 'search'; Exists = (Test-Path -LiteralPath $h.Dir -PathType Container); Names = @($all | ForEach-Object { $_.Name })
                Tokens = @((Format-TcpkSearchDirPlant -Hit $h -Token 'search-dir').Tokens | Where-Object { $_ -notlike 'imported-by=*' -and $_ -notlike 'names=*' })
                Text = (Format-TcpkSearchDirPlant -Hit $h).Text; Gaps = @(); Unsure = @($h.Unsure.ToArray())
            })
        }
    }

    # The machine PATH, for the names nothing before it holds. A directory of the step above that is
    # also on PATH gets no second record: every name that reaches it there was taken above.
    $byDir = [ordered]@{}
    foreach ($k in @($graded.Keys)) {
        $file = $names[$k].File
        if ($taken.Contains($file)) { continue }
        $held = $false
        foreach ($d in $winDirs) { if (Test-TcpkLoadPointFile "$($d.Dir.TrimEnd('\'))\$file") { $held = $true; break } }
        if ($held) { continue }
        $pp = Find-TcpkJavaPathPlant -Stem $file -Bitness $bits
        if (-not $pp.Plant) {
            foreach ($g in $pp.Gaps) { $open.Add("machine PATH entry $($g.Dir) ($($g.Why)), searched for $file") }
            continue
        }
        $dk = ConvertTo-TcpkLoaderKey "$($pp.Plant.Dir)"
        if (-not $byDir.Contains($dk)) {
            $byDir[$dk] = [pscustomobject]@{ Plant = $pp.Plant; Names = (New-Object 'System.Collections.Generic.List[string]'); Gaps = (New-Object 'System.Collections.Generic.List[object]') }
        }
        $byDir[$dk].Names.Add($file)
        foreach ($g in $pp.Gaps) { if (-not @($byDir[$dk].Gaps | Where-Object { $_.Dir -eq $g.Dir }).Count) { $byDir[$dk].Gaps.Add($g) } }
    }
    foreach ($k in @($byDir.Keys)) {
        $b = $byDir[$k]
        $tok = @("path-plant=$(ConvertTo-TcpkEvidenceText "$($b.Plant.Dir)")", "writable-by=$(ConvertTo-TcpkEvidenceText "$($b.Plant.By)")")
        $txt = "A standard user can create files in this machine PATH directory: $($b.Plant.By)."
        if (-not $b.Plant.Exists) {
            $tok += "creatable-under=$(ConvertTo-TcpkEvidenceText "$($b.Plant.Anchor)")"
            $txt = "This machine PATH directory does not exist, and a standard user can create it under $($b.Plant.Anchor): $($b.Plant.By)."
        }
        foreach ($x in @(@('network', 'path-network'), @('missing-drive', 'path-drive-missing'), @('acl', 'path-acl-not-read'))) {
            $these = @($b.Gaps | Where-Object { $_.Why -eq $x[0] } | Select-Object -First 3 | ForEach-Object { ConvertTo-TcpkEvidenceText "$($_.Dir)" })
            if ($these.Count) { $tok += "$($x[1])=$($these -join ',')" }
        }
        $unsure = @()
        if ($b.Gaps.Count) { $unsure = @('an-earlier-path-entry-was-not-looked-at') }
        $hits.Add([pscustomobject]@{
            Dir = "$($b.Plant.Dir)"; Kind = 'path'; Exists = [bool]$b.Plant.Exists; Names = $b.Names.ToArray(); Tokens = $tok; Text = $txt
            Gaps = $b.Gaps.ToArray(); Unsure = $unsure
        })
    }

    # ------------------------------------------------------------------- report ------
    # The writable directory is state of this host. What the target adds is a privileged JVM that
    # searches it for a name the target does not ship: only that raises the finding above INFO, the
    # rule the import-table checks follow for PATH.
    foreach ($h in $hits) {
        $unsure = @(@($h.Unsure) + @($(if (-not $homeKnown) { 'java-home-not-known' })) | Where-Object { $_ })
        $best = $null
        foreach ($n in $h.Names) {
            $gr = $graded[$n.ToLowerInvariant()]
            if (-not $gr) { continue }
            $g = Get-TcpkJavaPlantGrade -Loader $gr.Loader -Sure ($gr.Sure -and -not $unsure.Count) -Exists $h.Exists -PlantDir $h.Dir
            $rank = 100 * [int][bool]$gr.Loader.Privileged + $g.Rank
            if (-not $best -or $rank -gt $best.Rank) { $best = [pscustomobject]@{ Rank = $rank; Grade = $g; Use = $gr.Use; Sure = $gr.Sure } }
        }
        if (-not $best) { continue }
        $g = $best.Grade
        $priv = [bool]$g.Loader.Privileged
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $nameList = @($h.Names | Select-Object -First 12) -join ','
        if ($h.Names.Count -gt 12) { $nameList = "$nameList,(+$($h.Names.Count - 12) more)" }
        $ev.Add("names=$(ConvertTo-TcpkEvidenceText $nameList)")
        $from = @(foreach ($n in @($h.Names | Select-Object -First 3)) {
            $u = $names[$n.ToLowerInvariant()].Uses[0]
            "$n<-$([System.IO.Path]::GetFileName($u.Origin))!$($u.Class)"
        }) -join ','
        $ev.Add("called-from=$(ConvertTo-TcpkEvidenceText $from 400)")
        $ev.Add('call-reach=not-established')
        if ($h.Kind -eq 'path') { if ($h.Exists) { $ev.Add('item=dir') } else { $ev.Add('item=missing-dir') } }
        foreach ($t in $h.Tokens) { $ev.Add("$t") }
        $ev.Add($bitsNote)
        if ($jvms.Count) { $ev.Add('jre=bundled') } else { $ev.Add('jre=not-bundled') }
        if ($unsure.Count) { $ev.Add("unverified=$($unsure -join ',')") }
        foreach ($t in $g.Evidence) { $ev.Add("$t") }
        if (-not (Test-TcpkLoaderLookupComplete -Loader $g.Loader -Need @('services', 'tasks'))) { $ev.Add('loader-lookup=incomplete') }
        $where = 'a machine PATH directory'
        if ($h.Kind -ne 'path') { $where = 'a Windows directory of the default library path' }
        $sev = $g.Severity
        $basis = 'established-code'
        $tail = $g.Note
        if (-not $priv) {
            $sev = 'INFO'
            $basis = 'unproven'
            $ev.Add('attribution=host-state')
            $tail = 'No service, privileged task or elevated launcher was found that runs these classes, so the plant runs as whoever starts the application. The writable directory is a property of this host, not of the application, and does not raise the severity on its own.'
        } elseif ($best.Sure -and $unsure.Count) {
            $tail = "$tail Whether the JVM reaches this directory rests on facts that were not measured ($($unsure -join ', ')), so no privilege boundary is claimed."
        }
        New-TcpkFinding -Module 'static' -RuleId 'jni.loadlibrary-path-plant' -Severity $sev -Confidence 'Inferred' `
            -Title "Java library names not shipped by the application reach ${where}: $($h.Dir)" `
            -File $best.Use.Origin `
            -Evidence ($ev.ToArray() -join '; ') `
            -AttributionBasis $basis -Subject $h.Dir -Dimension 'java-loadlibrary-search' -ObsValue (@($h.Names) -join ',') `
            -Cwe @('CWE-427', 'CWE-426') `
            -Description ("Classes of the application call System.loadLibrary with $(@($h.Names).Count) library name(s) that no file in the install has: $nameList. " +
                'No launch configuration of this JVM sets java.library.path, so the JVM looks for <name>.dll in its default ' +
                'library path, which takes in %SystemRoot%\Sun\Java\bin, the system directory, %SystemRoot% and then every PATH ' +
                "directory, and loads the first file it finds. Nothing before this directory holds the names. $($h.Text) " +
                'A DLL created here under one of these names runs in the JVM process. The call is in the class file, but whether ' +
                'the code that makes it runs on Windows is not established, so this is a lead: confirm it with a load trace of the JVM. ' +
                $tail) `
            -Fix 'Ship the library in the protected install directory and set -Djava.library.path to that directory in every launcher, or load it with System.load and a full path inside the install directory. Remove write access for standard users from the directory.'
    }

    $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkJavaLoadLibraryNames'
    if ($rec) {
        New-TcpkFinding @rec -Module 'static' -RuleId 'jni.loadlibrary-unevaluated' `
            -Title 'Java loadLibrary names: some items were not evaluated' -File $root `
            -Description 'These archives, classes, names, lists or permissions were not read or not followed, so nothing is known about where the JVM finds those libraries. That is not a clean result. Run elevated on the machine the application is installed on, and decompile the listed classes to see the names they compute.' `
            -Subject $root -Dimension 'java-loadlibrary-coverage'
    }
}
