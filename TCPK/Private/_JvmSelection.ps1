#requires -Version 5.1
# Which jvm.dll (and, in procrun java mode, which java.exe) a service or a scheduled task of the target
# starts. Used by Test-TcpkJvmSelection. No findings live here.
#
#   Read-TcpkProcrunJvm      the JVM settings of one procrun service
#   Get-TcpkJvmOfJavaHome    the jvm.dll the java launcher of one Java home loads
#   Get-TcpkJvmAutoHomes     the Java homes the JavaSoft registry keys name (procrun Jvm=auto)
#   Get-TcpkJvmSelections    every file one command loads as its JVM, with how sure that is
#
# LOADER FACTS
#   Apache Commons Daemon (procrun), documented in its reference for prunsrv: the settings of service
#   <name> are kept in HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\<name>\Parameters. In the
#   Java subkey, Jvm is 'auto' or the full path of jvm.dll ("You can use environment variable expansion
#   here"); JavaHome replaces JAVA_HOME. In the Start subkey, Mode is jvm (the service loads jvm.dll
#   in its own process), java (it starts %JAVA_HOME%\bin\java.exe, or <JavaHome>\bin\java.exe), or exe
#   (it starts another program). The value names JavaHome and Mode, and the 32-bit view first, are from
#   the prunsrv source (option table of prunsrv.c), not run here.
#     Documented and measured: Mode=jvm with a Jvm path. That path is what the service loads.
#     Not established: Mode not set (the default is not stated in the reference), and Jvm=auto,
#     which "finds the JVM from the Windows registry": the keys read for that
#     (HKLM\SOFTWARE\JavaSoft\Java Runtime Environment|JRE|JDK, CurrentVersion, then RuntimeLib or
#     JavaHome) and whether JAVA_HOME is used first are from source knowledge.
#   The java launcher (java.exe, javaw.exe; java_md.c, source knowledge, not run here): java.home is
#   the parent of the launcher's bin directory when bin\java.dll is there, else <parent>\jre. The JVM
#   is <java.home>\bin\<type>\jvm.dll, and <type> is the first known entry of jvm.cfg, server on
#   every current 64-bit JDK. jvm.cfg is not read: when exactly one of server\jvm.dll and
#   client\jvm.dll exists, that is the JVM; when both exist the choice is not established.

$script:TcpkProcrunRoot = 'HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0'

# The JVM settings of a procrun service, $null when no procrun key of that name exists. Returns
# [pscustomobject]@{ Key; View; Mode; Jvm; JvmKind; JavaHome; JavaHomeKind; Error }. Error: the key
# exists and was not read.
function Read-TcpkProcrunJvm {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Service)
    if (-not $Service -or $Service.IndexOfAny([char[]]@('\', '/')) -ge 0) { return $null }
    $key = "$script:TcpkProcrunRoot\$Service\Parameters"
    foreach ($view in '32', '64') {
        $r = Read-TcpkRegKeyRaw -Key "$key\Java" -View $view -ValueName @('Jvm', 'JavaHome')
        $res = [pscustomobject]@{ Key = $key; View = $view; Mode = ''; Jvm = ''; JvmKind = 'String'; JavaHome = ''; JavaHomeKind = 'String'; Error = '' }
        if (-not $r.Ok) {
            if ($r.Exists) { $res.Error = "$key\Java ($($r.Error))"; return $res }
            continue
        }
        if (-not $r.Exists) { continue }
        foreach ($v in @($r.Values)) {
            if ($v.Name -ieq 'Jvm') { $res.Jvm = "$($v.Value)".Trim(); $res.JvmKind = "$($v.Kind)" }
            elseif ($v.Name -ieq 'JavaHome') { $res.JavaHome = "$($v.Value)".Trim(); $res.JavaHomeKind = "$($v.Kind)" }
        }
        $m = Get-TcpkRegValueRaw -Key "$key\Start" -Name 'Mode' -View $view
        if (-not $m.Ok) { $res.Error = "$key\Start ($($m.Error))"; return $res }
        if ($m.Found) { $res.Mode = "$($m.Value)".Trim().ToLowerInvariant() }
        return $res      # a 32-bit OS shows the same key in both views
    }
    return $null
}

# The jvm.dll a java launcher of this Java home loads. Returns [pscustomobject]@{ Paths; Sure }:
# the existing candidates, or the server one when none exists; Sure when exactly one exists. No
# paths when neither bin\java.dll nor jre\bin\java.dll is there: the launcher then takes its JRE from
# somewhere else (the JavaSoft registry keys, or the directory of jli.dll), as a stub such as the
# java.exe of Oracle's javapath directory does.
function Get-TcpkJvmOfJavaHome {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$JavaHome)
    $h = $JavaHome.TrimEnd('\')
    $jre = ''
    if (Test-TcpkLoadPointFile "$h\bin\java.dll") { $jre = $h }
    elseif (Test-TcpkLoadPointFile "$h\jre\bin\java.dll") { $jre = "$h\jre" }
    if (-not $jre) { return [pscustomobject]@{ Paths = @(); Sure = $false } }
    $all = @("$jre\bin\server\jvm.dll", "$jre\bin\client\jvm.dll")
    $have = @($all | Where-Object { Test-TcpkLoadPointFile $_ })
    if (-not $have.Count) { return [pscustomobject]@{ Paths = @($all[0]); Sure = $false } }
    return [pscustomobject]@{ Paths = $have; Sure = ($have.Count -eq 1) }
}

# Java homes the JavaSoft keys name, for procrun Jvm=auto. Returns [pscustomobject]@{ Jvm; Home;
# Key } records: Jvm when the key gives RuntimeLib, else Home. Read in one view.
function Get-TcpkJvmAutoHomes {
    [CmdletBinding()]
    param([ValidateSet('64', '32')][string]$View = '64', [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    foreach ($prod in 'Java Runtime Environment', 'JRE', 'JDK') {
        $k = "HKLM\SOFTWARE\JavaSoft\$prod"
        $cv = Get-TcpkRegValueRaw -Key $k -Name 'CurrentVersion' -View $View
        if (-not $cv.Ok) { $Open.Add("$k ($($cv.Error))"); continue }
        if (-not $cv.Found -or -not "$($cv.Value)" -or "$($cv.Value)".IndexOfAny([char[]]@('\', '/')) -ge 0) { continue }
        $vk = "$k\$($cv.Value)"
        $r = Read-TcpkRegKeyRaw -Key $vk -View $View -ValueName @('RuntimeLib', 'JavaHome')
        if (-not $r.Ok) { if ($r.Exists) { $Open.Add("$vk ($($r.Error))") }; continue }
        $lib = @($r.Values | Where-Object { $_.Name -ieq 'RuntimeLib' } | Select-Object -First 1)
        $jh = @($r.Values | Where-Object { $_.Name -ieq 'JavaHome' } | Select-Object -First 1)
        if ($lib.Count -and "$($lib[0].Value)") { [pscustomobject]@{ Jvm = "$($lib[0].Value)"; Kind = "$($lib[0].Kind)"; Home = ''; Key = $vk } }
        elseif ($jh.Count -and "$($jh[0].Value)") { [pscustomobject]@{ Jvm = ''; Kind = "$($jh[0].Kind)"; Home = "$($jh[0].Value)"; Key = $vk } }
    }
}

# A registry value that names one file, resolved the way a service expands it. Returns the path, or
# '' after adding to -Open why it was not followed.
function Resolve-TcpkJvmValue {
    param([string]$Value, [string]$Kind, [string]$What, [ValidateSet('64', '32')][string]$Bitness = '64', [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    # procrun expands environment references in Jvm itself, so a REG_SZ with %VAR% is expanded too.
    if ($Kind -eq 'String' -and "$Value".Contains('%')) { $Kind = 'ExpandString' }
    $r = Resolve-TcpkLoadPointDll -Value $Value -Kind $Kind -Identity 'system' -Bitness $Bitness -DefaultExtension ''
    if ($r.Status -eq 'resolved' -and -not $r.IsBare) { return "$($r.Path)" }
    $Open.Add("$What '$Value' ($($r.Status): $($r.Detail), not followed)")
    return ''
}

# The files one service or task command loads as its JVM. Writes [pscustomobject]@{ Path; By;
# Origin; Sure; Documented; Why }:
#   By          procrun-jvm, procrun-auto, procrun-java-mode, launcher-image
#   Sure        the path is the one the process loads, not one of several candidates
#   Documented  the vendor documents how the path is chosen (procrun Mode=jvm with a Jvm path, and
#               the java.exe of procrun java mode)
#   Why         '' or why a procrun path is not sure: mode-not-set, bitness-not-read
function Get-TcpkJvmSelections {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Command, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = {
        param($P, $By, $Origin, $Sure, $Doc, $Why = '')
        # Both registry views can name one JVM: it is one selection.
        if (@($out | Where-Object { "$($_.Path)" -ieq "$P" }).Count) { return }
        $out.Add([pscustomobject]@{ Path = $P; By = $By; Origin = $Origin; Sure = [bool]$Sure; Documented = [bool]$Doc; Why = "$Why" })
    }
    $leaf = Get-TcpkWinPathLeaf "$($Command.Image)"
    $noHome = "the launcher takes its JRE from somewhere else (no bin\java.dll or jre\bin\java.dll there), not followed"
    # 'java' by name is found on the PATH of the account that runs it, and 'C:\x\java' gets an
    # extension the way the starter adds one. Neither is followed: the JVM it loads is not known.
    if ($leaf -ieq 'java' -or $leaf -ieq 'javaw' -or (($leaf -ieq 'java.exe' -or $leaf -ieq 'javaw.exe') -and -not (Get-TcpkWinPathDir "$($Command.Image)"))) {
        $Open.Add("$($Command.Kind) '$($Command.Name)' starts '$($Command.Image)' without a full path to java.exe: the JVM it loads is not followed")
        return $out.ToArray()
    }
    if ($leaf -ieq 'java.exe' -or $leaf -ieq 'javaw.exe') {
        $jhome = Get-TcpkWinPathDir (Get-TcpkWinPathDir "$($Command.Image)")
        $loc = Get-TcpkPathLocality -Path $jhome
        if ($jhome -and $loc.Class -ne 'local') { $Open.Add("Java home $jhome of $($Command.Kind) '$($Command.Name)' ($($loc.Class), not opened)"); $jhome = '' }
        elseif (-not $jhome) { $Open.Add("$($Command.Kind) '$($Command.Name)' starts '$($Command.Image)', which names no Java home: the JVM it loads is not followed") }
        if ($jhome) {
            $j = Get-TcpkJvmOfJavaHome -JavaHome $jhome
            if (-not @($j.Paths).Count) { $Open.Add("Java home $jhome of $($Command.Kind) '$($Command.Name)': $noHome") }
            foreach ($p in $j.Paths) { & $add $p 'launcher-image' "$($Command.Kind) '$($Command.Name)' image" $j.Sure $false }
        }
        return $out.ToArray()
    }
    if ($Command.Kind -ne 'service') { return $out.ToArray() }
    $pr = Read-TcpkProcrunJvm -Service "$($Command.Name)"
    if (-not $pr) { return $out.ToArray() }
    if ($pr.Error) { $Open.Add($pr.Error); return $out.ToArray() }
    $origin = "$($pr.Key) (view $($pr.View))"
    # procrun keeps its settings in the 32-bit view on 64-bit Windows whatever its own bitness (procrun
    # reference), so the view of the key says nothing about the service. %ProgramFiles% in Jvm and the
    # JavaSoft keys of Jvm=auto follow the bitness of the process, which its image gives.
    $bits = '64'
    $bitsKnown = $false
    $img = "$($Command.Image)"
    if ($img -and (Get-TcpkPathLocality -Path $img).Class -eq 'local') {
        $pe = $null
        try { $pe = Read-TcpkPe -Path $img } catch { $pe = $null }
        if ($pe) { $bitsKnown = $true; if (-not $pe.IsPE32Plus) { $bits = '32' } }
    }
    if (-not $bitsKnown) { Write-Verbose "procrun service '$($Command.Name)': bitness of '$img' not read, 64-bit assumed" }
    if ($pr.Mode -eq 'exe') { return $out.ToArray() }
    if ($pr.Mode -eq 'java') {
        if (-not $pr.JavaHome) {
            $Open.Add("service '$($Command.Name)': procrun java mode without JavaHome takes java.exe from JAVA_HOME or the registry, not followed")
            return $out.ToArray()
        }
        # A directory: 'C:\Java\jre\' names the same one as 'C:\Java\jre'.
        $h = Resolve-TcpkJvmValue -Value $pr.JavaHome.TrimEnd('\') -Kind $pr.JavaHomeKind -What "procrun JavaHome of service '$($Command.Name)'" -Bitness $bits -Open $Open
        if (-not $h) { return $out.ToArray() }
        $homeSure = ($bitsKnown -or -not (Test-TcpkEnvBitnessDependent -Value $pr.JavaHome))
        $why = ''
        if (-not $homeSure) { $why = 'bitness-not-read' }
        & $add "$($h.TrimEnd('\'))\bin\java.exe" 'procrun-java-mode' $origin $homeSure $true $why
        $j = Get-TcpkJvmOfJavaHome -JavaHome $h
        if (-not @($j.Paths).Count) { $Open.Add("procrun JavaHome $h of service '$($Command.Name)', for its jvm.dll: $noHome") }
        foreach ($p in $j.Paths) { & $add $p 'procrun-java-mode' $origin ($j.Sure -and $homeSure) $false $why }
        return $out.ToArray()
    }
    $known = ($pr.Mode -eq 'jvm')
    if ($pr.Mode -and -not $known) { $Open.Add("service '$($Command.Name)': procrun start mode '$($pr.Mode)' is not one this check knows"); return $out.ToArray() }
    if ($pr.Jvm -and $pr.Jvm -ine 'auto') {
        $p = Resolve-TcpkJvmValue -Value $pr.Jvm -Kind $pr.JvmKind -What "procrun Jvm of service '$($Command.Name)'" -Bitness $bits -Open $Open
        # With the bitness assumed, a path from %ProgramFiles% and its kin is not the measured one.
        $sure = ($known -and ($bitsKnown -or -not (Test-TcpkEnvBitnessDependent -Value $pr.Jvm)))
        $why = ''
        if (-not $known) { $why = 'mode-not-set' } elseif (-not $sure) { $why = 'bitness-not-read' }
        if ($p) { & $add $p 'procrun-jvm' $origin $sure $known $why }
        return $out.ToArray()
    }
    # Jvm=auto: every Java home the registry names is a candidate, none of them sure. Both views when
    # the bitness of the service was not read.
    $views = @($bits)
    if (-not $bitsKnown) { $views = @('64', '32') }
    foreach ($a in @(foreach ($v in $views) { Get-TcpkJvmAutoHomes -View $v -Open $Open })) {
        if ($a.Jvm) {
            $p = Resolve-TcpkJvmValue -Value $a.Jvm -Kind $a.Kind -What "RuntimeLib in $($a.Key)" -Bitness $bits -Open $Open
            if ($p) { & $add $p 'procrun-auto' "$origin; $($a.Key)" $false $false }
            continue
        }
        $h = Resolve-TcpkJvmValue -Value $a.Home.TrimEnd('\') -Kind $a.Kind -What "JavaHome in $($a.Key)" -Bitness $bits -Open $Open
        if (-not $h) { continue }
        $j = Get-TcpkJvmOfJavaHome -JavaHome $h
        if (-not @($j.Paths).Count) { $Open.Add("JavaHome $h in $($a.Key): $noHome") }
        foreach ($p in $j.Paths) { & $add $p 'procrun-auto' "$origin; $($a.Key)" $false $false }
    }
    return $out.ToArray()
}
