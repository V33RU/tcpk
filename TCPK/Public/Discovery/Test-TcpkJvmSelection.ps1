function Test-TcpkJvmSelection {
<#
.SYNOPSIS
    The jvm.dll (and the java.exe of procrun java mode) that a service or a scheduled task of the
    target loads, when a standard user can replace or create it.

.DESCRIPTION
    A Java service does not always run the JRE in its install directory. An Apache Commons Daemon
    (procrun) service, such as the Windows service of Tomcat, names the jvm.dll it loads in its
    registry settings, or picks one from the JavaSoft registry keys (Jvm=auto). A service or task
    that runs java.exe loads the jvm.dll of that Java home. Whoever can put a file at that path runs
    code in the service process.

    WHAT IS READ (Windows)
      * The enabled services and scheduled tasks tied to the target, as Test-TcpkJavaNativeLoad reads
        them (image or a path on the command line in the tree).
      * For a service: HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\<service>\Parameters,
        Java\Jvm, Java\JavaHome and Start\Mode, the 32-bit view first. No procrun key: not a procrun
        service.
      * For Jvm=auto: HKLM\SOFTWARE\JavaSoft\Java Runtime Environment, JRE and JDK, CurrentVersion
        and then RuntimeLib or JavaHome of that version.
      * For an image named java.exe or javaw.exe: the jvm.dll of its Java home (bin\server or
        bin\client).
    Each path is judged with the shared evaluator: can a standard user replace the file, or create
    it (missing directories included).

    WHAT IS REPORTED
      jni.jvm-plantable                 a JVM file a standard user can replace or create.
          HIGH, boundary=true            the service or task runs as SYSTEM, a service account or
                                         elevated, and the path is the one it loads.
          MEDIUM / LOW                   the path is one of several candidates (Jvm=auto, start mode
                                         not set, both server and client jvm.dll present), or no
                                         privileged account runs it. MEDIUM for an existing file,
                                         LOW for one that has to be created.
          INFO                           the command is not tied to a file in the tree.
        Confidence is Confirmed only for procrun Mode=jvm with a Jvm path and for the java.exe of
        procrun java mode, which the procrun reference documents; the jvm.dll a java launcher picks
        is from source knowledge, so those findings are Inferred.
      jni.jvm-selection-unevaluated     INFO, Skipped. Registry keys, permissions or settings that
                                         were not read or not followed.

    NOT REPORTED
      * A JVM file only administrators can write: Program Files, System32 and every other place with
        the permissions Windows sets there.
      * procrun exe mode: the program it starts is not a JVM.
      * A Jvm value on a share or a mapped drive is listed in the Skipped finding and not opened.
      * Disabled services: the shared service list holds enabled services only.

    LIMITS
      * jvm.cfg is not read, so with both server and client jvm.dll present no path is sure.
      * procrun keeps its settings in the 32-bit registry view whatever the bitness of the service,
        so that bitness is read from the service image. When the image is not read, 64-bit is
        assumed, Jvm=auto is followed in both JavaSoft views, and a path that holds %ProgramFiles%
        or a similar variable is a candidate.
      * JAVA_HOME of the service environment (procrun java mode without JavaHome, and what Jvm=auto
        may read first) is not followed.
      * launch4j, exe4j and install4j launchers keep their JRE search in the executable and are not
        read.
      * Bounded by -MaxCommands and the time budget of the check.

    Off Windows nothing is read and only a Skipped record is written for a Java target. Reads only:
    nothing is started or written.

.PARAMETER Path
    Install directory of the application, or one file in it.

.PARAMETER MaxCommands
    Services and tasks tied to the target that are followed (default 50).

.EXAMPLE
    Test-TcpkJvmSelection -Path 'C:\Program Files\Apache Software Foundation\Tomcat 9.0'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxCommands = 50
    )

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName }
    if (-not $root) { return }

    # Only a Java target: an archive, a class, a JRE, a Java launcher or a procrun service runner.
    $sig = ''
    foreach ($f in @(Get-TcpkChildItemSafe -Path $root -File)) {
        $n = "$($f.Name)".ToLowerInvariant()
        $ext = "$($f.Extension)".ToLowerInvariant()
        if ($ext -eq '.jar' -or $ext -eq '.war' -or $ext -eq '.class' -or $ext -eq '.vmoptions' -or $n -eq 'jvm.dll' -or
            $n -eq 'java.exe' -or $n -eq 'javaw.exe' -or $n.EndsWith('.l4j.ini') -or ($n.StartsWith('prunsrv') -and $ext -eq '.exe')) { $sig = $n; break }
    }
    if (-not $sig) { return }

    $open = New-Object 'System.Collections.Generic.List[string]'
    $closing = {
        $rec = Get-TcpkOpenItemFields -Open $open -Caller 'Test-TcpkJvmSelection'
        if ($rec) {
            New-TcpkFinding @rec -Module 'static' -RuleId 'jni.jvm-selection-unevaluated' `
                -Title 'JVM selection: some items were not evaluated' -File $root `
                -Description 'These services, registry keys, settings or permissions were not read or not followed, so which JVM they load, and who can change it, is not known. That is not a clean result. Run elevated on the machine the application is installed on.' `
                -Subject $root -Dimension 'jvm-selection-coverage'
        }
    }
    if (-not (Test-TcpkIsWindows)) {
        $open.Add('not Windows: the services, tasks and registry settings that choose the JVM were not read')
        & $closing
        return
    }

    $hc = Get-TcpkJavaHostCommands
    $hostToken = "services:$($hc.Services),tasks:$($hc.Tasks)"
    if (-not (Test-TcpkLoaderLookupComplete -Loader ([pscustomobject]@{ HostToken = $hostToken }) -Need @('services', 'tasks'))) {
        $open.Add("list of services and tasks ($hostToken): a JVM they start is not known")
    }
    $cmds = @(Get-TcpkJavaTargetCommands -Root $root -HostCommands $hc)
    if ($cmds.Count -gt $MaxCommands) {
        $open.Add("$($cmds.Count - $MaxCommands) service(s) or task(s) past -MaxCommands ($MaxCommands)")
        $cmds = @($cmds | Select-Object -First $MaxCommands)
    }

    # Every path, once, with each command that loads it.
    $byPath = [ordered]@{}
    $rk = ConvertTo-TcpkLoaderKey $root
    foreach ($c in $cmds) {
        if (Test-TcpkCheckBudgetExpired) { $open.Add('services and tasks after the time budget of the check ran out'); break }
        foreach ($s in @(Get-TcpkJvmSelections -Command $c -Open $open)) {
            $k = ConvertTo-TcpkLoaderKey $s.Path
            if (-not $k) { continue }
            if (-not $byPath.Contains($k)) { $byPath[$k] = [pscustomobject]@{ Path = $s.Path; Uses = (New-Object 'System.Collections.Generic.List[object]') } }
            $byPath[$k].Uses.Add([pscustomobject]@{ Command = $c; Sel = $s })
        }
    }

    foreach ($k in @($byPath.Keys)) {
        $p = $byPath[$k]
        $loc = Get-TcpkPathLocality -Path $p.Path
        if ($loc.Class -ne 'local' -and $loc.Class -ne 'missing-drive') { $open.Add("$($p.Path) ($($loc.Class), not opened)"); continue }
        $f = Get-TcpkStartedFileFacts -Path $p.Path -What 'JVM of a service or task' -Open $open
        if (-not $f) { continue }
        $best = $null
        foreach ($u in $p.Uses) {
            $ldr = New-TcpkJavaLoader -Contexts @($u.Command.Contexts) -HostToken $hostToken
            $g = Get-TcpkJavaPlantGrade -Loader $ldr -Sure $u.Sel.Sure -Exists ($f.State -eq 'replaceable') -PlantDir $f.Dir
            $rank = 4 * $g.Rank + 2 * [int][bool]$u.Sel.Documented + [int][bool]$ldr.Privileged
            if (-not $best -or $rank -gt $best.Rank) { $best = [pscustomobject]@{ Rank = $rank; Grade = $g; Use = $u } }
        }
        $g = $best.Grade
        $c = $best.Use.Command
        $sel = $best.Use.Sel
        # The tie to the target: the image of the command, or a path it names, in the tree.
        $tie = "$($c.Image)"
        $ik = ConvertTo-TcpkLoaderKey $tie
        if (-not ($ik -eq $rk -or $ik.StartsWith("$rk\"))) {
            $tie = @($c.PathKeys | Where-Object { $_ -eq $rk -or "$_".StartsWith("$rk\") } | Select-Object -First 1)
            if ($tie.Count) { $tie = "$($tie[0])" } else { $tie = '' }
        }
        $b = Resolve-TcpkHostStateBasis -ImagePath ('"' + $tie + '"') -TargetRoot $root -MatchDetail "$($c.Kind) $($c.Name)" -ActionableSeverity $g.Severity -Subject $p.Path
        $conf = $g.Confidence
        if (-not $sel.Documented -and $conf -eq 'Confirmed') { $conf = 'Inferred' }
        $what = 'jvm.dll'
        if ((Get-TcpkWinPathLeaf $p.Path) -ieq 'java.exe') { $what = 'java.exe' }
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add("jvm=$(ConvertTo-TcpkEvidenceText $p.Path)")
        $ev.Add("selected-by=$($sel.By)")
        $ev.Add("source=$(ConvertTo-TcpkEvidenceText $sel.Origin)")
        $ev.Add("command=$(ConvertTo-TcpkEvidenceText "$($c.Kind) $($c.Name)")")
        if ($p.Uses.Count -gt 1) { $ev.Add("other-commands=$($p.Uses.Count - 1)") }
        foreach ($t in $f.Tokens) { $ev.Add("$t") }
        if (-not $sel.Sure) { $ev.Add('selection=candidate') }
        if ("$($sel.Why)" -eq 'bitness-not-read') { $ev.Add('service-bitness=not-read') }
        if (-not $sel.Documented) { $ev.Add('selection-rule=source-knowledge') }
        foreach ($t in $g.Evidence) { if ($t -ne 'boundary=true' -or $b.Established) { $ev.Add("$t") } }
        if (-not $b.Established) { $ev.Add("attribution=$($b.Basis)") }
        $how = @{
            'procrun-jvm'       = "Its procrun settings name this $what in Jvm, and the service loads it into its own process (start mode jvm)."
            'procrun-auto'      = 'Its procrun settings leave Jvm at auto, and this is one of the JVMs the JavaSoft registry keys name. Which one procrun takes is not established.'
            'procrun-java-mode' = "Its procrun settings start Java in a separate process (start mode java) from JavaHome; this is the $what of that Java home."
            'launcher-image'    = "It runs $(Get-TcpkWinPathLeaf "$($c.Image)"), which loads the jvm.dll of its Java home from bin\server or bin\client."
        }[$sel.By]
        if ("$($sel.Why)" -eq 'bitness-not-read') { $how = "$how The path holds a variable whose value depends on the bitness of the service (%ProgramFiles% and the like), and the bitness of its image was not read." }
        elseif (-not $sel.Sure -and $sel.By -eq 'procrun-jvm') { $how = "$how The start mode is not set, and the procrun reference does not state its default." }
        elseif (-not $sel.Sure -and $sel.By -ne 'procrun-auto') { $how = "$how More than one jvm.dll is there, or none, and jvm.cfg, which decides, is not read." }
        # A candidate is one of several paths: that the process loads it is not established.
        $title = "The $what a $($c.Kind) of the application loads can be changed by a standard user: $($p.Path)"
        if (-not $sel.Sure) { $title = "A $what that a $($c.Kind) of the application may load can be changed by a standard user: $($p.Path)" }
        New-TcpkFinding -Module 'static' -RuleId 'jni.jvm-plantable' -Severity $b.Severity -Confidence $conf `
            -Title $title `
            -File $p.Path -Evidence ($ev.ToArray() -join '; ') `
            -AttributionBasis $b.Basis -Subject $p.Path -Dimension 'jvm-selection' -ObsValue $f.State `
            -Cwe @('CWE-427', 'CWE-732') `
            -Description ("$($c.Kind) '$($c.Name)' starts Java. $how $($f.Text) Code in a file put there runs in the Java process of the $($c.Kind). " +
                "$($g.Note)$($f.Stock)") `
            -Fix 'Point the service at a JRE in a directory only administrators can write (procrun: set Jvm to the full path of that jvm.dll and StartMode to jvm, or JavaHome for java mode), and remove write access for standard users from the JRE directory.'
    }
    & $closing
}
