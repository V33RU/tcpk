function Test-TcpkJavaNativeLoad {
<#
.SYNOPSIS
    A46. Java native load paths: java.library.path entries, JVM agents and JAR manifest
    Class-Path entries that a standard user can write or create.

.DESCRIPTION
    Java thick clients load native code through JNI. System.loadLibrary() looks for the library
    in each java.library.path entry in order, -agentpath: and -javaagent: load a DLL or JAR by
    path before the application starts, and the class loader follows the Class-Path header of
    each JAR manifest. A standard user who can place or replace a file at one of those places
    runs code in the JVM, with the identity of whoever runs it.

    WHAT IS READ

      1. Launcher scripts (.bat .cmd .ps1 .vbs) and config files (.vmoptions .cfg .ini, which
         covers *.l4j.ini, and .conf files with wrapper.java.* keys) for
         -Djava.library.path=, -agentpath:, -agentlib: and -javaagent:. A script is followed
         statement by statement without running it: comments and branches the script itself rules
         out give nothing, a variable has every value the script can give it, and both sides of a
         condition the script does not decide are followed. %~dp0, $PSScriptRoot, jpackage's $APPDIR,
         $ROOTDIR and $BINDIR, and launch4j's %EXEDIR% are substituted.
      2. On Windows, for each enabled service and scheduled task whose image or command line
         points into the audited directory: the same options on its command line, in
         JAVA_TOOL_OPTIONS, _JAVA_OPTIONS and JDK_JAVA_OPTIONS of the service's own Environment
         value, and in the registry parameters of Apache Commons Daemon (procrun).
      3. META-INF/MANIFEST.MF of shipped .jar / .war files, read without extracting. Class-Path
         entries are read as the class loader reads them: URLs relative to the JAR's directory,
         a directory only when the entry ends with '/' or '\'. Who loads a JAR comes from -jar,
         the class path and -javaagent of the sources above; a JAR that is only copied or hashed
         by a script or task is not loaded by it.
      4. Loose .dll files beside .jar files, the usual JNI layout, reported once at INFO.

    WHAT IS REPORTED

      jni.library-path-writable        an existing java.library.path directory a standard user
                                       can add a file to
      jni.library-path-creatable       a java.library.path directory that does not exist and
                                       that a standard user can create. Always a lead: which
                                       library name reaches it is not known here.
      jni.agent-plantable              an agent DLL or JAR a standard user can overwrite, or can
                                       create because it is missing
      jni.manifest-classpath-writable  a JAR a standard user can overwrite, or a class directory
                                       a standard user can add to, named by a manifest
      jni.manifest-classpath-plantable JARs or class directories a manifest names that are
                                       missing and that a standard user can create, one finding
                                       per directory. Always a lead, for the same reason.
      jni.machine-env-options          INFO: the machine environment gives every JVM on this
                                       host an agent or a library path (host state)

    SEVERITY follows who runs the JVM. HIGH with boundary=true when a service, a privileged
    scheduled task or an elevated launcher runs it from the configuration that names the path.
    MEDIUM when no such loader was found: the plant runs as whichever user starts the
    application next. LOW for a missing path with no such loader.

    CONFIDENCE is Confirmed only when the path was fully determined, what starts the JVM from
    that configuration is known, the JVM gets the option every time, and the ACL was read. A
    relative path whose working directory had to be assumed, a %VAR% in a file that is not known
    to expand it, and an option a script passes only on some of its paths (a debug or profiling
    switch), holds on a line nothing in it leads to, keeps in a variable no java command uses,
    writes to the registry, or puts behind the JAR name (an argument of the application) give
    Inferred and never boundary=true.

    LIMITS, stated because silence here is not a clean result:

      * TCPK DOES NOT DECOMPILE .class FILES. Which library names the application loads, a
        System.load() with a hard-coded path, and a path set through System.setProperty are not
        seen. Use a decompiler (Jadx, CFR, Procyon) for the code itself.
      * A relative path is resolved against the working directory only where that is known: after
        an unconditional 'cd' in the script, from the Start in directory of the task that runs the
        command or script, or beside wrapper.exe. Otherwise the audited directory is tried, then
        the config file's own directory, and a missing relative path is only counted.
      * Following a script is a reading of its text, not an interpreter. Delayed expansion
        (!NAME!), arguments, and what a called script sets are not evaluated. Option text on a line
        the reader did not get to is kept as a lead.
      * A token that cannot be resolved (another $NAME, a per-user %VAR%, %PATH%, a script
        argument, a value computed in VBScript) is not guessed at. It is counted in the Skipped
        finding.
      * A library path with spaces and no quotes on a command line is put together again when the
        result names something, and kept a lead: the JVM does not start from such a command line
        as it is written.
      * A network path is counted in the Skipped finding. No ACL is read across the network.
      * The value is split on ';' only, the Windows separator.
      * Options given to WinSW or NSSM service wrappers, in @argfiles, in -Xbootclasspath/a and on
        the class path itself are not checked. HKCU environment variables are not read: they reach
        only that user's own processes.
      * A class directory is judged by its own ACL. A package directory below it with a weaker
        ACL is not looked for.
      * -agentlib:<name> is followed only when a JRE is bundled, since the JRE's bin directory is
        searched first.
      * The JVM's DEFAULT native search path (JRE bin directories, system directories, %PATH%) is
        not enumerated here.
      * Writability is decided by SID and access mask for the groups every standard user is in
        (Everyone, Authenticated Users, Users, INTERACTIVE, Domain Users) and for ANONYMOUS LOGON,
        Guests, Power Users and the two all-AppContainer SIDs. A grant to another principal, or to
        the scanning user by name, is not counted. Neither is an append-only grant on a JAR.
      * The ACL read is the ACL of the COPY being scanned. If the target was extracted or copied
        to a staging directory rather than installed, the inherited permissions are the auditor's,
        not the vendor's; inside-target-dir= in the Evidence makes this visible.
      * ACL, service and task reads are Windows-only. Off Windows the parsing still runs and a
        Skipped finding says writability was not evaluated.
      * The scan is bounded (see the -Max* parameters). Whatever a bound removed is reported in
        the Skipped finding with exact counts.

    Silent when the target shows no Java signal at all (no .jar/.war, no .class, no jvm.dll, no
    java/javaw/javaws launcher, no .vmoptions or .l4j.ini). A bare .ini, .cfg or .conf does not
    count as Java evidence.

    Static and read-only: nothing is extracted, launched, or modified.

.PARAMETER Path
    File or directory to scan.

.PARAMETER MaxConfigFiles
    Cap on launcher/config files read as text (default 300). Files past the cap are counted
    and disclosed through the Skipped finding.

.PARAMETER MaxArchives
    Cap on .jar/.war archives whose manifest is read (default 250). Archives past the cap
    are counted and disclosed through the Skipped finding.

.PARAMETER MaxAclChecks
    Cap on DISTINCT resolved paths kept for ACL evaluation, per source (default 400). One
    Get-Acl per path is the expensive part of this check, and a hostile or generated
    launcher can name an unbounded number of entries. Paths past the cap are counted and
    disclosed through the Skipped finding.

.EXAMPLE
    Test-TcpkJavaNativeLoad -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxConfigFiles = 300,
        [int]$MaxArchives = 250,
        [int]$MaxAclChecks = 400
    )

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $dir = $item.FullName
    if (-not $item.PSIsContainer) { $dir = $item.DirectoryName }
    if (-not $dir) { return }

    $onWindows = Test-TcpkIsWindows

    # ------------------------------------------------------------------ inventory ----
    $files = @(Get-TcpkChildItemSafe -Path $dir -File)
    if (-not $files.Count) { return }

    $archives  = New-Object 'System.Collections.Generic.List[object]'
    $configs   = New-Object 'System.Collections.Generic.List[object]'
    $confFiles = New-Object 'System.Collections.Generic.List[object]'
    $jreBins   = New-Object 'System.Collections.Generic.List[string]'
    $jarDirs  = New-Object 'System.Collections.Generic.HashSet[string]'
    $dllByDir = @{}
    $jarByDir = @{}
    $classCount = 0
    $javaRuntimeSignal = ''
    # Every bound this check applies keeps an exact count of what it dropped. A silently
    # truncated scan reads as a clean scan, which is the failure mode this check is for.
    $configsSkipped  = 0
    $archivesSkipped = 0

    foreach ($f in $files) {
        $ext = ''
        try { $ext = $f.Extension.ToLowerInvariant() } catch { }
        $nm = ''
        try { $nm = $f.Name.ToLowerInvariant() } catch { }
        $fdir = "$($f.DirectoryName)"

        if ($ext -eq '.jar' -or $ext -eq '.war') {
            if ($archives.Count -lt $MaxArchives) { $archives.Add($f) } else { $archivesSkipped++ }
            [void]$jarDirs.Add($fdir.ToLowerInvariant())
            if (-not $jarByDir.ContainsKey($fdir)) { $jarByDir[$fdir] = 0 }
            $jarByDir[$fdir] = $jarByDir[$fdir] + 1
            continue
        }
        if ($ext -eq '.class') { $classCount++; continue }
        if ($ext -eq '.dll') {
            if (-not $dllByDir.ContainsKey($fdir)) { $dllByDir[$fdir] = 0 }
            $dllByDir[$fdir] = $dllByDir[$fdir] + 1
            if ($nm -eq 'jvm.dll') {
                # <java.home>\bin\server\jvm.dll: agents named by -agentlib are looked for in bin.
                if ($f.Directory.Parent) { $jreBins.Add($f.Directory.Parent.FullName) }
                if (-not $javaRuntimeSignal) { $javaRuntimeSignal = "jvm.dll: $($f.FullName)" }
            }
            continue
        }
        if ($nm -eq 'java.exe' -or $nm -eq 'javaw.exe' -or $nm -eq 'javaws.exe') {
            if (-not $javaRuntimeSignal) { $javaRuntimeSignal = "launcher: $($f.FullName)" }
            continue
        }
        if ($ext -eq '.conf') { $confFiles.Add($f); continue }
        if ($script:TcpkJavaConfigExts -contains $ext) {
            if ($configs.Count -lt $MaxConfigFiles) { $configs.Add($f) } else { $configsSkipped++ }
            # The Java-signal assignment is deliberately OUTSIDE the cap: a .vmoptions past
            # the cap still proves the target is Java even though its text is not read.
            if (($ext -eq '.vmoptions' -or $nm.EndsWith('.l4j.ini')) -and -not $javaRuntimeSignal) {
                $javaRuntimeSignal = "jvm options file: $($f.FullName)"
            }
        }
    }
    # .conf last, so unrelated .conf files cannot push a launcher past the cap.
    foreach ($f in $confFiles) {
        if ($configs.Count -lt $MaxConfigFiles) { $configs.Add($f) } else { $configsSkipped++ }
    }

    # Java-signal gate. .ini and .cfg alone do NOT count -- they are ubiquitous in native
    # applications, and treating them as Java evidence would run this check everywhere.
    $isJava = ($archives.Count -gt 0 -or $classCount -gt 0 -or $javaRuntimeSignal -ne '')
    if (-not $isJava) { return }

    # ------------------------------------------------------- 1. launch sources -------
    $sources = New-Object 'System.Collections.Generic.List[object]'
    $libFilesSkippedBig = 0
    $libFilesUnreadable = 0
    foreach ($cf in $configs) {
        if ($cf.Length -gt 1048576) { $libFilesSkippedBig++; continue }   # a >1MB launcher is not a launcher
        $src = $null
        try { $src = Get-TcpkJavaConfigSource -File $cf } catch {
            $libFilesUnreadable++
            Write-Verbose "java launch: '$($cf.FullName)' not read: $($_.Exception.Message)"
            continue
        }
        if ($src -and $src.Options.Count) { $sources.Add($src) }
    }
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $commands = @()
    $hostToken = 'services:not-evaluated,tasks:not-evaluated'
    $machineSources = @()
    $hostGaps = @()
    if ($onWindows) {
        $hc = Get-TcpkJavaHostCommands
        $hostToken = "services:$($hc.Services),tasks:$($hc.Tasks)"
        $commands = @(Get-TcpkJavaTargetCommands -Root $dir -HostCommands $hc)
        $byStart = @(foreach ($s in $sources) { Split-TcpkJavaSourceByStart -Source $s -Commands $commands })
        $sources.Clear()
        foreach ($s in $byStart) { $sources.Add($s) }
        foreach ($s in @(Get-TcpkJavaCommandSources -Root $dir -Commands $commands -Problems $problems)) {
            if ($s -and $s.Options.Count) { $sources.Add($s) }
        }
        foreach ($n in 'Services', 'Tasks') {
            if ($hc.$n -ne 'evaluated') { $hostGaps += "$($n.ToLowerInvariant().TrimEnd('s')) enumeration $($hc.$n)" }
        }
        $menv = Get-TcpkMachineEnvironment
        if (-not $menv.Ok) { $problems.Add("machine environment ($($menv.Error))") }
        $machineSources = @(foreach ($v in @($menv.Vars)) {
            if ($script:TcpkJavaEnvNames -contains $v.Name) { New-TcpkJavaEnvSource -Var $v -Kind 'machine-env' -File $dir }
        })
    }

    # ------------------------------------ 2. options -> paths on this host -----------
    # Resolved path -> record, so one directory named by ten launchers is one finding. Each record
    # keeps every source that names it, because they can run under different accounts.
    $libResolved = @{}       # java.library.path directory that exists
    $libMissing  = @{}       # ... that does not exist, path fully determined
    $agentFiles  = @{}       # agent DLL or JAR, existing or missing
    $agentPathPlant = New-Object 'System.Collections.Generic.List[object]'
    $libAbsent = 0
    $libUnresolved = 0
    $libNetwork = 0
    $libDropped = 0        # entries a bound stopped this check from evaluating at all
    $agentOptions = 0
    $libUnresolvedSample = New-Object 'System.Collections.Generic.List[string]'
    $networkSample = New-Object 'System.Collections.Generic.List[string]'

    $rootKey = ConvertTo-TcpkLoaderKey $dir
    $isInside = {
        param([string]$P)
        $k = ConvertTo-TcpkLoaderKey $P
        return ($k -eq $rootKey -or $k.StartsWith($rootKey + '\'))
    }
    $addUse = {
        param([hashtable]$Map, [string]$Full, $Src, $Opt, $Res)
        $k = ConvertTo-TcpkLoaderKey $Full
        if (-not $Map.ContainsKey($k)) {
            if ($Map.Count -ge $MaxAclChecks) { return $false }
            $Map[$k] = [pscustomobject]@{ Full = $Full; Uses = (New-Object 'System.Collections.Generic.List[object]') }
        }
        $Map[$k].Uses.Add([pscustomobject]@{ Source = $Src; Option = $Opt; Text = $Res.Text; Determined = $Res.Determined; Note = $Res.Note })
        return $true
    }

    foreach ($s in @($sources.ToArray()) + @($machineSources)) {
        if (-not $s) { continue }
        # A wrapper configuration resolves against the directory of the service image that names it.
        $imgDir = ''
        if ($s.ImageBase) { $imgDir = (Get-TcpkJavaSourceLoader -Source $s -Root $dir -Commands $commands -HostToken $hostToken).ImageDir }
        $ambient = New-Object 'System.Collections.Generic.List[string]'
        # The options of a script started in a known directory are also in the source for the start
        # without one; they are counted there.
        $count = 1
        if ($s.StartDir) { $count = 0 }
        foreach ($o in $s.Options) {
            $libDropped += ($count * $o.Dropped)
            if ($o.Type -eq 'jar' -or $o.Type -eq 'none') { continue }
            $isLib = ($o.Type -eq 'library-path')
            if (-not $isLib) { $agentOptions += $count }
            $r = $null
            if ($o.Type -eq 'agentlib') {
                if ($s.Kind -eq 'machine-env') { $ambient.Add("-agentlib:$($o.Value)"); continue }
                $al = Resolve-TcpkJavaAgentLib -Name $o.Value -JreBins $jreBins.ToArray() -Exe $s.Exe
                if ($al.State -eq 'system') { continue }
                if ($al.State -eq 'path-plant') {
                    $agentPathPlant.Add([pscustomobject]@{ Source = $s; Option = $o; PathPlant = $al.PathPlant })
                    continue
                }
                $r = [pscustomobject]@{ State = 'unresolved'; Full = $al.Full; Text = $o.Value; Determined = $true; Note = '' }
                if ($al.State -eq 'file') { $r.State = 'ok' }
            } else {
                $r = Resolve-TcpkJavaLoadPath -Source $s -Option $o -Root $dir -ImageDir $imgDir
            }
            if ($r.State -eq 'none' -or ($r.State -ne 'ok' -and -not $count)) { continue }
            if ($s.Kind -eq 'machine-env' -and -not ($r.State -eq 'ok' -and (& $isInside $r.Full))) {
                $ambient.Add("$($o.Type):$($o.Value)")
                continue
            }
            $label = "$($s.Origin): $($o.Value)"
            if ($s.Kind -eq 'config') { $label = "$([System.IO.Path]::GetFileName($s.File)): $($o.Value)" }
            if ($r.State -eq 'network') {
                $libNetwork++
                if ($networkSample.Count -lt 5) { $networkSample.Add($label) }
                continue
            }
            if ($r.State -ne 'ok') {
                $libUnresolved++
                if ($libUnresolvedSample.Count -lt 5) { $libUnresolvedSample.Add($label) }
                continue
            }
            $kept = $true
            if ($isLib) {
                if (Test-Path -LiteralPath $r.Full -PathType Container) { $kept = & $addUse $libResolved $r.Full $s $o $r }
                else {
                    $libAbsent += $count
                    # Creating a directory at an assumed place proves nothing about the load path,
                    # and where a file has the name (an entry that names a DLL) none can be created.
                    if ($r.Determined -and -not (Test-Path -LiteralPath $r.Full)) { $kept = & $addUse $libMissing $r.Full $s $o $r }
                }
            } else {
                $af = $r.Full
                # LoadLibrary appends .dll to a name without an extension.
                if ($o.Type -eq 'agentpath' -and -not [System.IO.Path]::HasExtension($af)) { $af = "$af.dll" }
                $kept = & $addUse $agentFiles $af $s $o $r
            }
            if (-not $kept) { $libDropped++ }
        }
        if ($ambient.Count) {
            New-TcpkFinding -Module 'static' -RuleId 'jni.machine-env-options' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "Machine environment variable $($s.EnvName) adds JVM load options to every Java process on this host" `
                -File $dir `
                -Evidence ("source=$($s.Origin); options=" + (Get-TcpkRedact ((@($ambient | Select-Object -First 5) -join ', ') -replace '[;|]', ','))) `
                -AttributionBasis 'unproven' -Subject "$($script:TcpkMachineEnvKey)\$($s.EnvName)" `
                -Cwe @('CWE-427') `
                -Description ('A JVM reads this variable at start, so the agent or library path in it applies to ' +
                    'every Java process on this host, the audited application included. Only an administrator ' +
                    'can change the machine environment, and nothing ties this value to the target: it is host ' +
                    'state, reported because it changes what the target loads here.') `
                -Fix 'Remove the variable unless a host-wide JVM agent is intended, and keep the named file in a directory only administrators can write.'
        }
    }

    # ---------------------------------------------- 3. JAR manifest Class-Path -------
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }

    $cpResolved = @{}        # entry that exists
    $cpMissing  = @{}        # parent directory -> missing entries in it
    $cpEdges    = @{}        # archive key -> entry keys, to follow who loads what
    $archiveKeys = @{}
    $cpAbsent = 0
    $manifestsRead = 0
    $archivesUnreadable = 0
    $cpDropped = 0
    $manifestsOversize = 0

    # If the ZIP API is not present, NO manifest is read at all. That is a check that could
    # not run, not a check that found nothing, so it is recorded and surfaced as Skipped.
    $zipAvailable = (('System.IO.Compression.ZipFile' -as [type]) -ne $null)

    if ($zipAvailable) {
        foreach ($arc in $archives) {
            $arcKey = ConvertTo-TcpkLoaderKey $arc.FullName
            $archiveKeys[$arcKey] = ConvertTo-TcpkLoaderKey $arc.DirectoryName
            $mf = Read-TcpkJarManifest -Path $arc.FullName
            if ($mf.State -eq 'unreadable') { $archivesUnreadable++; continue }
            if ($mf.State -eq 'oversize') { $manifestsOversize++; continue }
            if (-not $mf.Text) { continue }
            $manifestsRead++
            $cpEntries = @(Get-TcpkJarClassPathEntries -ManifestText $mf.Text)
            if ($cpEntries.Count -gt 60) {
                $cpDropped += ($cpEntries.Count - 60)
                $cpEntries = @($cpEntries | Select-Object -First 60)
            }
            $cpEdges[$arcKey] = New-Object 'System.Collections.Generic.List[string]'
            $named = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($cpe in $cpEntries) {
                $ce = Resolve-TcpkJarClassPathEntry -Entry $cpe -JarDir $arc.DirectoryName
                if (-not $ce) { continue }
                $isContainer = Test-Path -LiteralPath $ce.Full -PathType Container
                $exists = ($isContainer -or (Test-Path -LiteralPath $ce.Full -PathType Leaf))
                # The class loader opens an entry without a trailing '/' as a JAR and one with it as
                # a directory, so an entry of the other kind is never searched.
                if ($exists -and $isContainer -ne $ce.IsDir) { continue }
                $key = ConvertTo-TcpkLoaderKey $ce.Full
                $first = $named.Add($key)
                if (-not $exists) {
                    $cpAbsent++
                    if (-not $first) { continue }
                    # Every file missing from one directory has the same answer, so one ACL read.
                    $parent = $ce.Full
                    if (-not $ce.IsDir) { $parent = [System.IO.Path]::GetDirectoryName($ce.Full) }
                    if (-not $parent) { continue }
                    $pk = ConvertTo-TcpkLoaderKey $parent
                    if (-not $cpMissing.ContainsKey($pk)) {
                        if ($cpMissing.Count -ge $MaxAclChecks) { $cpDropped++; continue }
                        $cpMissing[$pk] = [pscustomobject]@{
                            Parent = $parent; Names = (New-Object 'System.Collections.Generic.List[string]')
                            Archives = (New-Object 'System.Collections.Generic.List[string]')
                        }
                    }
                    if (-not $cpMissing[$pk].Names.Contains($cpe)) { $cpMissing[$pk].Names.Add($cpe) }
                    if (-not $cpMissing[$pk].Archives.Contains($arc.FullName)) { $cpMissing[$pk].Archives.Add($arc.FullName) }
                    continue
                }
                if (-not $first) { continue }
                $cpEdges[$arcKey].Add($key)
                if (-not $cpResolved.ContainsKey($key)) {
                    if ($cpResolved.Count -ge $MaxAclChecks) { $cpDropped++; continue }
                    $cpResolved[$key] = [pscustomobject]@{
                        Full = $ce.Full; Raw = $cpe; IsDir = $isContainer
                        Archives = (New-Object 'System.Collections.Generic.List[string]')
                    }
                }
                $cpResolved[$key].Archives.Add($arc.FullName)
            }
        }
    }

    # ------------------------------------------------------ 4. native libs (INFO) ----
    # Loose .dll beside .jar is the standard JNI layout. Context only: it says where native
    # code lives, not that anything is wrong.
    $jniDirs = New-Object 'System.Collections.Generic.List[string]'
    $jniDllTotal = 0
    $jniDirTotal = 0
    foreach ($k in @($dllByDir.Keys)) {
        if (-not $jarDirs.Contains("$k".ToLowerInvariant())) { continue }
        $jniDirTotal++
        $jniDllTotal += [int]$dllByDir[$k]
        $jars = 0
        if ($jarByDir.ContainsKey($k)) { $jars = [int]$jarByDir[$k] }
        if ($jniDirs.Count -lt 10) { $jniDirs.Add("$k (jars=$jars, dlls=$($dllByDir[$k]))") }
    }

    if ($jniDllTotal -gt 0) {
        # dirs-with-jar-and-dll and dlls are EXACT totals. The directory list after them is a
        # capped SAMPLE, and says so, so nobody reads 10 as the count.
        $jniSample = ($jniDirs -join '; ')
        if ($jniDirTotal -gt $jniDirs.Count) {
            $jniSample = "showing first $($jniDirs.Count) of $jniDirTotal -- " + $jniSample
        }
        New-TcpkFinding -Module 'static' -RuleId 'jni.native-libs' `
            -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "Native libraries ship beside Java archives ($jniDllTotal DLL(s))" `
            -File $dir `
            -Evidence ("dirs-with-jar-and-dll=$jniDirTotal; dlls=$jniDllTotal; " + $jniSample) `
            -Cwe @('CWE-427') `
            -Description ('Loose .dll files sit in the same directories as .jar files, which is the ' +
                'usual layout for JNI native libraries. This is context, not a defect: it identifies ' +
                'the native attack surface a Java front end reaches through System.loadLibrary. Note ' +
                'that TCPK does not decompile .class files, so which of these libraries the ' +
                'application actually loads, and with what arguments, is not determined here.') `
            -Fix 'No action required for the layout itself. Ensure the directories holding these libraries are writable only by SYSTEM and Administrators, and that the DLLs are signed and version-pinned.'
    }

    # ------------------------------------------------------------------ report ------
    # Parse counts, always stated, so the caller can tell "nothing on the load path" from
    # "the load path was never evaluated".
    # NOTE the exact wording of $parseCounts is asserted by JavaNativeLoad.Tests.ps1, which
    # uses it to test the parser off Windows. Do not reword it without updating those tests.
    $agentAbsent = @($agentFiles.Values | Where-Object { -not (Test-Path -LiteralPath $_.Full -PathType Leaf) }).Count
    $parseCounts = ("existing java.library.path directories=$($libResolved.Count) " +
        "(absent=$libAbsent, unresolved-token=$libUnresolved); " +
        "manifests read=$manifestsRead; existing Class-Path entries=$($cpResolved.Count) " +
        "(absent=$cpAbsent, unreadable archives=$archivesUnreadable); " +
        "agent options=$agentOptions (distinct files=$($agentFiles.Count), absent files=$agentAbsent)")

    # Anything a BOUND removed from the scan. Kept separate from $parseCounts (whose wording
    # is pinned by the tests) and reported on BOTH platforms: a truncated scan that says
    # nothing is indistinguishable from a clean scan, which is the one outcome this check
    # must never produce.
    $limitNotes = @()
    if (-not $zipAvailable) {
        $limitNotes += ("System.IO.Compression.ZipFile is unavailable, so NO manifest was read at " +
            "all: $($archives.Count) archive(s) unexamined")
    }
    if ($configsSkipped -gt 0) {
        $limitNotes += "$configsSkipped launcher/config file(s) past -MaxConfigFiles ($MaxConfigFiles) were not read"
    }
    if ($archivesSkipped -gt 0) {
        $limitNotes += "$archivesSkipped archive(s) past -MaxArchives ($MaxArchives) had no manifest read"
    }
    if ($libFilesSkippedBig -gt 0) {
        $limitNotes += "$libFilesSkippedBig config file(s) over 1MB were not read"
    }
    if ($libFilesUnreadable -gt 0) {
        $limitNotes += "$libFilesUnreadable config file(s) could not be read (locked or denied)"
    }
    if ($manifestsOversize -gt 0) {
        $limitNotes += "$manifestsOversize manifest(s) over 512KB were not parsed"
    }
    if ($libDropped -gt 0) {
        $limitNotes += "$libDropped java.library.path or agent entr(ies) or launcher script part(s) were dropped by a per-value, per-script or -MaxAclChecks ($MaxAclChecks) bound"
    }
    if ($cpDropped -gt 0) {
        $limitNotes += "$cpDropped Class-Path entr(ies) were dropped by the 60-per-manifest or -MaxAclChecks ($MaxAclChecks) bound"
    }
    $limitText = ''
    if ($limitNotes.Count -gt 0) { $limitText = 'BOUNDED SCAN: ' + ($limitNotes -join '; ') + '.' }

    if (-not $onWindows) {
        $samples = @()
        foreach ($v in @($libResolved.Values | Select-Object -First 4)) { $samples += "library.path: $($v.Full)" }
        foreach ($v in @($agentFiles.Values | Select-Object -First 4)) { $samples += "agent: $($v.Full)" }
        foreach ($v in @($cpResolved.Values | Select-Object -First 4)) { $samples += "class-path: $($v.Full)" }
        foreach ($u in @($libUnresolvedSample)) { $samples += "unresolved: $u" }
        foreach ($u in @($networkSample)) { $samples += "network: $u" }
        $reason = ("ACL evaluation is Windows-only and this host is not Windows, so WRITABILITY WAS " +
            "NOT EVALUATED for any resolved path. Parsing did run: " + $parseCounts + ". " +
            "Sampled paths (at most 4 per source): " + ($samples -join '; ') + " " + $limitText)
        New-TcpkSkippedFinding -RuleId 'jni.load-path-unevaluated' `
            -Title 'JNI native load path: writability not evaluated (not Windows)' `
            -Reason $reason.Trim()
        return
    }

    $aclDenied = 0
    $copyNote = (' Verify against a real installation before filing: the permissions read here are those ' +
        'of the copy that was scanned, so a target extracted or copied into a staging directory ' +
        'inherits the auditor''s ACL rather than the vendor''s.')

    # Severity, confidence and Evidence tokens for one path. Each use (source naming the path) is
    # graded on its own and the strongest one is reported: the account that loads it and the proof
    # that this path is what it loads have to come from the same source.
    $grade = {
        param([object[]]$Uses, [bool]$Exists, [string]$PlantDir)
        $best = $null
        foreach ($u in $Uses) {
            $ldr = Get-TcpkJavaSourceLoader -Source $u.Source -Root $dir -Commands $commands -HostToken $hostToken
            $sure = ($u.Determined -and $u.Source.ConsumerKnown -and -not $u.Source.Unverified -and -not $u.Option.Doubt)
            $g = Get-TcpkJavaPlantGrade -Loader $ldr -Sure $sure -Exists $Exists -PlantDir $PlantDir
            $g | Add-Member -NotePropertyName Use -NotePropertyValue $u
            $g | Add-Member -NotePropertyName Sure -NotePropertyValue $sure
            if (-not $best -or $g.Rank -gt $best.Rank) { $best = $g }
        }
        $why = @($best.Use.Note, $best.Use.Source.Unverified, $best.Use.Option.Doubt | Where-Object { $_ })
        if (-not $best.Use.Source.ConsumerKnown) { $why += 'nothing that starts a JVM from this file was found' }
        $inT = 'no'
        if (& $isInside $PlantDir) { $inT = 'yes' }
        $ev = @("inside-target-dir=$inT") + @($best.Evidence) + @("named-by=$(@($Uses | ForEach-Object { $_.Source.Origin } | Select-Object -Unique).Count)",
            ('source=' + ("$($best.Use.Source.Origin)" -replace '[;|]', ',')))
        if ($why.Count) { $ev += ('assumed=' + (($why -join ', ') -replace '[;|]', ',')) }
        if ($best.Use.Option.Line -gt 0) { $ev += "config line: $($best.Use.Option.Line)" }
        $best | Add-Member -NotePropertyName Tail -NotePropertyValue ($ev -join '; ')
        return $best
    }

    foreach ($rec in @($libResolved.Values)) {
        # loadLibrary needs <name>.dll in this directory itself, so only FILE_ADD_FILE counts.
        $res = Get-TcpkItemWriteGrants -Path $rec.Full -Directory
        if (-not $res.Ok) { $aclDenied++; continue }
        if (@($res.Grants).Count -eq 0) { continue }
        $g = & $grade $rec.Uses.ToArray() $true $rec.Full
        New-TcpkFinding -Module 'static' -RuleId 'jni.library-path-writable' `
            -Severity $g.Severity -Confidence $g.Confidence `
            -Title "java.library.path entry is user-writable: $($rec.Full)" `
            -File $g.Use.Source.File `
            -Evidence ("entry '$($g.Use.Text)' resolves to $($rec.Full); grants: " + (@($res.Grants) -join ', ') +
                       "; item=dir; $($g.Tail)") `
            -AttributionBasis 'established-footprint' -Subject $rec.Full -Dimension 'java-library-path' `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ('This directory is on the JVM native library search path configured for the ' +
                'application, and a standard user can add files to it. ' +
                'System.loadLibrary resolves an unqualified library name against java.library.path in ' +
                'order, so a DLL dropped here under a name the application loads, and that no earlier ' +
                'entry holds, is loaded into the JVM. The JVM does not verify JNI libraries. ' +
                $g.Note + $copyNote) `
            -Fix 'Restrict the directory ACL so only SYSTEM and Administrators can write to it, and point java.library.path at an absolute path inside the protected install directory. Do not include the working directory or any per-user path on the native library search path.'
    }

    foreach ($rec in @($libMissing.Values)) {
        $res = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($rec.Full, 'tcpk-plant-probe.dll'))
        if (-not $res.Ok) { $aclDenied++; continue }
        if (@($res.Grants | Where-Object { $_ }).Count -eq 0) { continue }
        $g = & $grade $rec.Uses.ToArray() $false $rec.Full
        New-TcpkFinding -Module 'static' -RuleId 'jni.library-path-creatable' `
            -Severity $g.Severity -Confidence 'Inferred' `
            -Title "Missing java.library.path directory can be created by a standard user: $($rec.Full)" `
            -File $g.Use.Source.File `
            -Evidence ("entry '$($g.Use.Text)' is missing at $($rec.Full); creatable under $($res.Anchor); grants: " +
                       (@($res.Grants) -join ', ') + "; item=missing-dir; $($g.Tail)") `
            -AttributionBasis 'established-footprint' -Subject $rec.Full -Dimension 'java-library-path' `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ('The JVM native library search path names a directory that does not exist, and a ' +
                'standard user can create it and so own what is in it. System.loadLibrary looks there for ' +
                'any library no earlier entry holds. This is a lead: which library names reach this entry ' +
                'is not known without the application''s class files. ' + $g.Note) `
            -Fix 'Remove the entry from java.library.path, or have the installer create the directory with an ACL that lets only SYSTEM and Administrators write.'
    }

    foreach ($rec in @($agentFiles.Values)) {
        $exists = Test-Path -LiteralPath $rec.Full -PathType Leaf
        $uses = $rec.Uses.ToArray()
        if ($exists) { $res = Get-TcpkItemWriteGrants -Path $rec.Full }
        else {
            $uses = @($uses | Where-Object { $_.Determined })
            if (-not $uses.Count) { continue }
            $res = Get-TcpkPlantGrants -Path $rec.Full
        }
        if (-not $res.Ok) { $aclDenied++; continue }
        if (@($res.Grants | Where-Object { $_ }).Count -eq 0) { continue }
        $g = & $grade $uses $exists ([System.IO.Path]::GetDirectoryName($rec.Full))
        $what = 'can be overwritten by a standard user'
        $how = "resolves to $($rec.Full); grants: "
        $tok = 'file'
        $txt = 'A standard user can overwrite it.'
        if (-not $exists) {
            $what = 'is missing and can be created by a standard user'
            $how = "is missing at $($rec.Full); creatable under $($res.Anchor); grants: "
            $tok = 'missing-file'
            $txt = 'It does not exist, and a standard user can create it. The JVM refuses to start without it, so this configuration does not work on this host until the file is there.'
            if (-not $g.Sure) { $txt = 'It does not exist, and a standard user can create it. A JVM that gets this option does not start without it.' }
        }
        New-TcpkFinding -Module 'static' -RuleId 'jni.agent-plantable' `
            -Severity $g.Severity -Confidence $g.Confidence `
            -Title "JVM agent ${what}: $($rec.Full)" `
            -File $g.Use.Source.File `
            -Evidence ("-$($g.Use.Option.Type):$($g.Use.Option.Value) $how" + (@($res.Grants) -join ', ') + "; item=$tok; $($g.Tail)") `
            -AttributionBasis 'established-footprint' -Subject $rec.Full -Dimension 'java-agent' `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ('The JVM loads this agent at start, before the application''s own code, because a ' +
                "launch option names it (-$($g.Use.Option.Type)). $txt Its code then runs in the JVM process. " +
                $g.Note + $copyNote) `
            -Fix 'Keep agent files in the protected install directory, writable only by SYSTEM and Administrators, and remove agent options that are not needed in production.'
    }

    # -agentlib: a name found neither in the bundled JRE nor in the system directories, with a
    # plantable machine PATH directory. The writable PATH entry is host state, so this is reported
    # only where a privileged JVM reaches it (the same rule as the import-table checks).
    foreach ($ap in $agentPathPlant) {
        $ldr = Get-TcpkJavaSourceLoader -Source $ap.Source -Root $dir -Commands $commands -HostToken $hostToken
        if (-not $ldr.Privileged -or $ap.Source.Unverified -or $ap.Option.Doubt) { $libUnresolved++; $libUnresolvedSample.Add("-agentlib:$($ap.Option.Value)"); continue }
        $pp = @($ap.PathPlant | Select-Object -First 3 | ForEach-Object { if ($_.Exists) { "$($_.Dir)" } else { "$($_.Dir)(missing)" } }) -join ','
        New-TcpkFinding -Module 'static' -RuleId 'jni.agent-plantable' -Severity 'HIGH' -Confidence 'Inferred' `
            -Title "JVM agent library is searched for on PATH and not shipped: $($ap.Option.Value).dll" `
            -File $ap.Source.File `
            -Evidence ("-agentlib:$($ap.Option.Value) is not in the bundled JRE or the system directories; item=path-search; " +
                "loader=$($ldr.Token); loader-class=$($ldr.Class); loader-host=$($ldr.HostToken); path-plant=$pp; boundary=true; " +
                ('source=' + ("$($ap.Source.Origin)" -replace '[;|]', ','))) `
            -AttributionBasis 'established-footprint' -Subject "$($ap.Source.Origin)|$($ap.Option.Value).dll" -Dimension 'java-agent' `
            -Cwe @('CWE-427') `
            -Description ('A launch option names a JVM agent library without a path. It is in neither the ' +
                'bundled JRE nor the system directories, so the JVM falls back to the Windows search, which ' +
                'reaches the machine PATH, and a standard user can place a file in a PATH directory that is ' +
                'searched before any copy is found. The writable PATH directory is a property of this host. ' +
                (Format-TcpkLoaderText -Loader $ldr)) `
            -Fix 'Ship the agent in the JRE bin directory or name it with -agentpath and an absolute path inside the protected install directory. Remove the option if the agent is not needed.'
    }

    # ---- manifest Class-Path: who loads an archive is worked out once, when something is writable.
    $cpState = @{ Loaders = $null }
    $cpGrade = {
        param([string[]]$ArchivePaths, [string]$SelfKey, [bool]$Exists, [string]$PlantDir)
        if ($null -eq $cpState.Loaders) {
            $cpState.Loaders = Get-TcpkJavaArchiveLoaders -Sources $sources.ToArray() -Root $dir -Commands $commands `
                -HostToken $hostToken -ArchiveKeys $archiveKeys -Edges $cpEdges
        }
        $hits = @()
        foreach ($k in @($ArchivePaths | ForEach-Object { ConvertTo-TcpkLoaderKey $_ }) + @($SelfKey)) {
            if ($k -and $cpState.Loaders.ContainsKey($k)) { $hits += $cpState.Loaders[$k] }
        }
        $sure = (@($hits | Where-Object { $_.Sure }).Count -gt 0)
        if ($sure) { $hits = @($hits | Where-Object { $_.Sure }) }
        $ldr = New-TcpkJavaLoader -Contexts @($hits | ForEach-Object { $_.Contexts }) -HostToken $hostToken
        # The Class-Path entry itself is always determined (relative to the JAR); only who runs
        # the JAR can be an assumption, and that must not raise the severity.
        $g = Get-TcpkJavaPlantGrade -Loader $ldr -Sure ($sure -or -not $hits.Count) -Exists $Exists -PlantDir $PlantDir
        if ($Exists) { $g.Confidence = 'Confirmed' }
        return $g
    }

    foreach ($key in @($cpResolved.Keys)) {
        $rec = $cpResolved[$key]
        $kind = 'file'
        $what = 'JAR on the class path'
        if ($rec.IsDir) {
            $kind = 'dir'
            $what = 'directory on the class path'
            $res = Get-TcpkItemWriteGrants -Path $rec.Full -Directory
            # Classes live in package subdirectories, so the right to create a subdirectory is
            # enough here: com\vendor\X.class or META-INF\services\... can be added with it.
            if ($res.Ok -and @($res.Grants).Count -eq 0) {
                $res = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($rec.Full, 'tcpk-plant-probe', 'X.class'))
                $kind = 'subdirs'      # not 'dir': a DLL cannot be dropped beside an image there
            }
        } else {
            $res = Get-TcpkItemWriteGrants -Path $rec.Full
        }
        if (-not $res.Ok) { $aclDenied++; continue }
        if (@($res.Grants | Where-Object { $_ }).Count -eq 0) { continue }
        $pd = $rec.Full
        if (-not $rec.IsDir) { $pd = [System.IO.Path]::GetDirectoryName($rec.Full) }
        $g = & $cpGrade $rec.Archives.ToArray() $key $true $pd
        $title = 'directory'
        $act = ('A class file or a META-INF/services entry added there is found by the class loader for any ' +
            'class the JARs before it do not hold. ')
        if (-not $rec.IsDir) { $title = 'file'; $act = 'Replacing it replaces the classes the application loads from it. ' }
        New-TcpkFinding -Module 'static' -RuleId 'jni.manifest-classpath-writable' `
            -Severity $g.Severity -Confidence $g.Confidence `
            -Title "Manifest Class-Path $title is user-writable: $($rec.Full)" `
            -File $rec.Archives[0] `
            -Evidence ("Class-Path entry '$($rec.Raw)' in $(Split-Path -Leaf $rec.Archives[0]) resolves to " +
                       "$($rec.Full) ($kind); referenced by $($rec.Archives.Count) archive(s); grants: " +
                       (@($res.Grants) -join ', ') + "; item=$kind; " + ($g.Evidence -join '; ')) `
            -AttributionBasis 'established-footprint' -Subject $rec.Full -Dimension 'java-class-path' `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ("The JAR manifest Class-Path header extends the class loader's search to this " +
                "$what, and a standard user can write to it. " + $act +
                'Java code can load native libraries, so this is code execution in the JVM process. ' +
                $g.Note + $copyNote) `
            -Fix 'Restrict the ACL on the referenced path to SYSTEM and Administrators. Where possible remove the Class-Path header and pass an explicit, fully qualified class path at launch from a protected location.'
    }

    foreach ($rec in @($cpMissing.Values)) {
        $res = Get-TcpkPlantGrants -Path ([System.IO.Path]::Combine($rec.Parent, 'tcpk-plant-probe.jar'))
        if (-not $res.Ok) { $aclDenied++; continue }
        if (@($res.Grants | Where-Object { $_ }).Count -eq 0) { continue }
        $g = & $cpGrade $rec.Archives.ToArray() '' $false $rec.Parent
        $names = (@($rec.Names | Select-Object -First 5) -join ', ') -replace '[;|]', ','
        New-TcpkFinding -Module 'static' -RuleId 'jni.manifest-classpath-plantable' `
            -Severity $g.Severity -Confidence 'Inferred' `
            -Title "Missing manifest Class-Path entries can be created by a standard user in $($rec.Parent)" `
            -File $rec.Archives[0] `
            -Evidence ("missing=$names; missing-count=$($rec.Names.Count); referenced by $($rec.Archives.Count) archive(s); " +
                       "creatable under $($res.Anchor); grants: " + (@($res.Grants) -join ', ') + '; item=missing; ' +
                       ($g.Evidence -join '; ')) `
            -AttributionBasis 'established-footprint' -Subject $rec.Parent -Dimension 'java-class-path-missing' `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ('JAR manifests name class path entries that are not shipped, and a standard user can ' +
                'create them. The class loader skips a missing entry without an error and uses it once it ' +
                'exists, for any class or META-INF/services entry the JARs before it do not hold. This is a ' +
                'lead: which class would be taken from it is not known without the application''s class files. ' +
                $g.Note) `
            -Fix 'Remove entries that are not shipped from the Class-Path header, and restrict the directory ACL to SYSTEM and Administrators.'
    }

    # Anything the check could not decide is stated rather than dropped: an ACL it could not
    # read, and a configured entry whose path token it refused to guess at. Both leave a
    # real load-path entry unevaluated, which is not the same as evaluating it as clean.
    if ($aclDenied -gt 0 -or $libUnresolved -gt 0 -or $libNetwork -gt 0 -or $archivesUnreadable -gt 0 -or
        $problems.Count -gt 0 -or $hostGaps.Count -gt 0 -or $limitNotes.Count -gt 0) {
        $bits = @()
        if ($aclDenied -gt 0) {
            $bits += ("$aclDenied resolved path(s) on the JVM native library search path or manifest " +
                'Class-Path could not have their ACL read, so their writability is UNKNOWN rather ' +
                'than clean. Re-run elevated, or check those paths manually with icacls.')
        }
        if ($libUnresolved -gt 0) {
            $bits += ("$libUnresolved java.library.path or agent entr(ies) could not be resolved (a launcher " +
                'placeholder, a per-user or undefined environment variable, a variable that holds a list ' +
                'such as %PATH%, a value computed at run time, or an -agentlib name not found in a ' +
                'bundled JRE). They were NOT resolved and NOT ' +
                'ACL-checked: ' + (@($libUnresolvedSample | Select-Object -First 5) -join '; '))
        }
        if ($libNetwork -gt 0) {
            $bits += ("$libNetwork entr(ies) point at a network path. No ACL is read across the network, so " +
                'who can write there is UNKNOWN: ' + (@($networkSample) -join '; '))
        }
        if ($archivesUnreadable -gt 0) {
            $bits += ("$archivesUnreadable archive(s) could not be opened as a ZIP or their manifest " +
                'could not be read, so any Class-Path they declare is UNKNOWN rather than absent.')
        }
        if ($problems.Count -gt 0) {
            $bits += ("$($problems.Count) registry read(s) for JVM options failed: " + (@($problems | Select-Object -First 5) -join '; '))
        }
        if ($hostGaps.Count -gt 0) {
            $bits += (($hostGaps -join ', ') + '. JVM options held only by a service or scheduled task that was ' +
                'not listed are UNKNOWN rather than absent, and so is whether such an entry runs a ' +
                'configuration found here with more rights. Re-run elevated.')
        }
        $bits += $parseCounts
        if ($limitText) { $bits += $limitText }
        New-TcpkSkippedFinding -RuleId 'jni.load-path-unevaluated' `
            -Title 'JNI native load path: some entries could not be evaluated' `
            -Reason ($bits -join ' | ')
    }
}
