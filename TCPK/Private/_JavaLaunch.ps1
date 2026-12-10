#requires -Version 5.1
# How the target's JVMs are started: which native search path, native agent and Java agent each
# launch configuration names, and who runs it. No findings live here; Test-TcpkJavaNativeLoad
# judges writability and severity from what these functions return. Launcher scripts are read in
# _JavaLaunchScript.ps1.
#
# SOURCES (one New-TcpkJavaSource record each)
#   config       a file in the target: .bat .cmd .ps1 .vbs, .vmoptions .cfg .ini (also *.l4j.ini),
#                and a .conf that holds 'wrapper.java.' keys (Java Service Wrapper)
#   command      the command line of an enabled service or scheduled task tied to the target
#   service-env  JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS in such a service's own
#                Environment value
#   procrun      the JVM options Apache Commons Daemon keeps in the registry for such a service
#   machine-env  the same three variables in the machine environment (host state)
# A service or task is tied to the target when its image, or a path on its command line, is
# inside the audited directory. A name match is not used.
#
# LOADER FACTS (all from documentation or JDK source knowledge, none measured here)
#   * System.loadLibrary(name) probes <entry>\name.dll for each java.library.path entry in order.
#   * -agentpath:<path>[=options] loads the library at that path, -javaagent:<jar>[=options] loads
#     that JAR. The path ends at the first '='. The JVM does not start when either is missing.
#   * -agentlib:<name> is looked for in the JRE's own bin directory, then by the Windows search
#     (the Java documentation names PATH).
#   * Every JVM reads JAVA_TOOL_OPTIONS. _JAVA_OPTIONS is a HotSpot extension. JDK_JAVA_OPTIONS is
#     read only by the java.exe / javaw.exe launcher of JDK 9 and later.
#   * The launcher ends an unquoted argument at a space, and takes a class path only after -cp,
#     -classpath, --class-path or -jar, or from CLASSPATH when none of them is there. What follows
#     the JAR of -jar goes to the application, not to the JVM.
#   * A child process inherits the batch file's current directory, so an unconditional
#     'cd /d "%~dp0"' fixes what a relative path means. Without one it is the directory the script
#     was started in: the 'Start in' directory of a task, else a guess (Determined=$false).
#   * jpackage replaces $APPDIR with the directory of the .cfg file, and $ROOTDIR and $BINDIR with
#     the directory of the launcher exe (Windows layout: <root>\App.exe, <root>\app\App.cfg).
#   * launch4j replaces %EXEDIR% in an .l4j.ini with the exe's directory.
#   * The Java Service Wrapper starts with the directory of wrapper.exe as its working directory.

$script:TcpkJavaOptionRx  = '(?<!-)(-Djava\.library\.path=|-agentpath:|-agentlib:|-javaagent:)'
# The argument after one of these is a class path or the main JAR ('/a' and '/p' are install4j's
# append and prepend forms, -startup is the Eclipse launcher's).
$script:TcpkJavaClassPathRx = '^(?:-(?:jar|cp|classpath|startup|-class-path)|-(?:cp|classpath)/[ap])$'
$script:TcpkJavaEnvNames  = @('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS')
$script:TcpkJavaScriptExts = @('.bat', '.cmd', '.ps1', '.vbs')
$script:TcpkJavaConfigExts = @('.bat', '.cmd', '.ps1', '.vbs', '.cfg', '.vmoptions', '.ini')
$script:TcpkJavaMaxEntries = 200      # entries kept from one ';'-separated value
$script:TcpkJavaHostCommandCache = $null
$script:TcpkJavaHostCommandTime  = [datetime]::MinValue

function Clear-TcpkJavaLaunchCache {
    [CmdletBinding()]
    param()
    $script:TcpkJavaHostCommandCache = $null
    $script:TcpkJavaHostCommandTime  = [datetime]::MinValue
}

# =====================================================================================
# Option text.
# =====================================================================================

# One argument. Quoted: it had quotes, or comes from a place that holds one option per entry, so it
# is complete as it stands.
function New-TcpkJavaToken {
    param([AllowEmptyString()][string]$Text, [bool]$Quoted = $true)
    [pscustomobject]@{ Text = $Text; Quoted = $Quoted }
}

# Command-line text split at unquoted white space into New-TcpkJavaToken records, quotes removed.
#   -SingleQuote  a single quote also quotes (JAVA_TOOL_OPTIONS, PowerShell)
#   -PowerShell   '(', ')', '{', '}', ',' and ';' outside quotes also separate; a backtick and a
#                 doubled quote put the next character into the argument
function Split-TcpkJavaCommandLine {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [switch]$SingleQuote, [switch]$PowerShell)
    if (-not $Text) { return }
    $sb = New-Object System.Text.StringBuilder
    $q = [char]0
    $has = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($PowerShell -and $i + 1 -lt $Text.Length -and (($c -eq '`' -and $q -ne "'") -or ($c -eq $q -and $Text[$i + 1] -eq $q))) {
            $i++
            [void]$sb.Append($Text[$i])
            continue
        }
        if ($q -ne [char]0) {
            if ($c -eq $q) { $q = [char]0 } else { [void]$sb.Append($c) }
            continue
        }
        if ($c -eq '"' -or (($SingleQuote -or $PowerShell) -and $c -eq "'")) { $q = $c; $has = $true; continue }
        $sep = [char]::IsWhiteSpace($c)
        if (-not $sep -and $PowerShell) { $sep = ('(){},;'.IndexOf($c) -ge 0) }
        if ($sep) {
            if ($has -or $sb.Length) { New-TcpkJavaToken -Text $sb.ToString() -Quoted $has }
            [void]$sb.Clear()
            $has = $false
            continue
        }
        [void]$sb.Append($c)
    }
    if ($has -or $sb.Length) { New-TcpkJavaToken -Text $sb.ToString() -Quoted $has }
}

# One parsed item.
#   Type      library-path (one entry), agentpath, agentlib, javaagent, jar (a JAR or 'dir\*' on a
#             class path), or none: no option, only a count in Dropped
#   Base      the working directory a relative Value resolves against, '' when it is not known. In
#             a script also '.' or '.\x': relative to where the script is started.
#   Dropped   entries a cap removed (on the first entry)
#   Cut       $null, or the two readings of a library path with spaces and no quotes:
#             @{ Literal; Joined; WholeLine }, the entry the first space is in, up to that space and
#             with the text after it. WholeLine: the place holds one option per line, so the joined
#             reading is the exact one; on a command line the literal one is.
#   Literal   with Cut: this entry in the literal reading, '' when it is only in the joined one
#   Doubt     why it is not certain that the JVM gets this option, '' when it is
# The rest of the source line is not kept: it can hold credentials (-Ddb.password=...).
function New-TcpkJavaOption {
    param([string]$Type, [string]$Value, [string]$Base, [int]$Line, [int]$Dropped = 0, $Cut = $null, [string]$Literal = '')
    [pscustomobject]@{
        Type = $Type; Value = $Value; Base = "$Base"; Line = $Line; Dropped = $Dropped
        Cut = $Cut; Literal = $Literal; Doubt = ''
    }
}

# '-Djava.library.path=%~dp0native' without quotes, installed in C:\Program Files (x86)\App, is
# split into '...=C:\Program', 'Files' and '(x86)\App\native'. The number of tokens after -Index
# that can belong to the path: up to the last one with a separator, or all of them when a launcher
# option follows. A quoted argument, another option, a variable reference, an @argfile, a
# redirection, an absolute path and a dotted main class are not part of it.
function Get-TcpkJavaCutPieces {
    param([object[]]$Tokens, [int]$Index)
    if ($Tokens[$Index].Quoted) { return 0 }
    $last = 0
    for ($i = $Index + 1; $i -lt $Tokens.Count; $i++) {
        $t = $Tokens[$i].Text
        if ([regex]::IsMatch($t, '^-(?:jar$|cp$|classpath$|m$|[DX]|agent|javaagent:)')) { return ($i - $Index - 1) }
        if ($Tokens[$i].Quoted -or [regex]::IsMatch($t, '^[-+%$!@/\\<>|&]|>|(?<!;[A-Za-z]):|^\w+(?:\.\w+)+$')) { break }
        if ($t.IndexOfAny([char[]]@('\', '/')) -ge 0) { $last = $i - $Index }
    }
    return $last
}

# The JARs and 'dir\*' entries of a class path.
function ConvertFrom-TcpkJavaClassPath {
    param([AllowEmptyString()][AllowNull()][string]$Value, [AllowEmptyString()][string]$Base = '', [int]$Line = 0)
    foreach ($e in "$Value".Split(';')) {
        $e = $e.Trim().Trim('"').Trim("'")
        if ([regex]::IsMatch($e, '(?i)\.[jw]ar$|[\\/]\*$')) { New-TcpkJavaOption -Type 'jar' -Value $e -Base $Base -Line $Line }
    }
}

# The library-path items of one value. -Quoted: the spaces in it belong to it. -Joined: the rest of
# it was separate arguments on a command line.
function ConvertFrom-TcpkJavaLibraryPath {
    param([AllowEmptyString()][string]$Value, [bool]$Quoted, [bool]$Joined, [AllowEmptyString()][string]$Base = '', [int]$Line = 0)
    $split = { param([string]$V) foreach ($e in $V.Split(';')) { $e = $e.Trim().Trim('"').Trim("'"); if ($e) { $e } } }
    $parts = @(& $split $Value)
    $short = @()
    $cut = $null
    $ws = [regex]::Match($Value.TrimEnd(), '\s')
    if ($ws.Success -and -not $Quoted) {
        $short = @(& $split $Value.Substring(0, $ws.Index))
        if ($short.Count) { $cut = @{ Literal = $short[$short.Count - 1]; Joined = $parts[$short.Count - 1]; WholeLine = (-not $Joined) } }
    }
    $drop = 0
    if ($parts.Count -gt $script:TcpkJavaMaxEntries) {
        $drop = $parts.Count - $script:TcpkJavaMaxEntries
        $parts = @($parts | Select-Object -First $script:TcpkJavaMaxEntries)
    }
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $lit = ''
        if ($cut -and $i -lt $short.Count) { $lit = $short[$i] }
        New-TcpkJavaOption -Type 'library-path' -Value $parts[$i] -Base $Base -Line $Line -Dropped $drop -Cut $cut -Literal $lit
        $drop = 0
    }
}

# The items named by option tokens. An option can sit inside a longer token
# ('--JvmOptions=-Xmx1g;-Djava.library.path=lib', '-J-Djava.library.path=lib', 'key:-agentpath:x.dll'),
# and it ends where the next '-option' starts after ';', ',', '#' or white space. Option names are
# case-sensitive, as they are to the JVM. A '.jar' name counts only where a class path is expected:
# copying or hashing a JAR does not load it. An option behind the JAR of -jar gets a Doubt.
function ConvertFrom-TcpkJavaTokens {
    [CmdletBinding()]
    param([object[]]$Tokens, [AllowEmptyString()][string]$Base = '', [int]$Line = 0)
    $all = @($Tokens | Where-Object { $_ -and $_.Text })
    $next = ''      # the class path option a value is expected for (-cp, -jar ...)
    $doubt = ''
    for ($n = 0; $n -lt $all.Count; $n++) {
        $at = $n
        $tok = $all[$n].Text
        if ([regex]::IsMatch($tok, $script:TcpkJavaClassPathRx)) { $next = $tok; continue }
        if ([regex]::IsMatch($tok, '^[&|]')) { $next = ''; $doubt = '' }      # another command
        $take = ($next -and -not $tok.StartsWith('-'))      # 'java -jar -Xmx1g app.jar' is valid
        if ($take) {
            if ($next -ceq '-jar') { $doubt = 'the option is behind the JAR name, where it is an argument of the application and not of the JVM' }
            $next = ''
        }
        $ms = [regex]::Matches($tok, $script:TcpkJavaOptionRx)
        # A whole command line in one argument: cmd /c "java -cp lib\* Main". All of it is read
        # again when the option is not at its start, else only the class path behind the option.
        $inner = @()
        if ([regex]::IsMatch($tok, '(?:^|\s)-(?:jar|cp|classpath|-class-path)\s') -or ($ms.Count -and [regex]::IsMatch($tok.Substring(0, $ms[0].Index), '\s'))) {
            $inner = @(ConvertFrom-TcpkJavaTokens -Tokens @(Split-TcpkJavaCommandLine -Text $tok) -Base $Base -Line $Line)
        }
        if ($ms.Count -eq 0 -or [regex]::IsMatch($tok.Substring(0, $ms[0].Index), '\s')) {
            $inner
            if ($inner.Count) { continue }
            $m = [regex]::Match($tok, '^(?!-D)[\w.-]*(?:class[._-]?path|main[._-]?jar)[\w.-]*\s*[=:]\s*(.+)$', 'IgnoreCase')
            if ($m.Success) { $tok = $m.Groups[1].Value; $take = $true }
            if ($take) { ConvertFrom-TcpkJavaClassPath -Value $tok -Base $Base -Line $Line }
            continue
        }
        $inner | Where-Object { $_ -and $_.Type -eq 'jar' }
        foreach ($m in $ms) {
            $name = $m.Groups[1].Value
            $val = $tok.Substring($m.Index + $m.Length)
            $end = [regex]::Match($val, '(?:[;,#]|\s+["'']?-?)-[A-Za-z]')
            if ($end.Success) { $val = $val.Substring(0, $end.Index) }
            if ($name -like '-D*') {
                $more = 0
                if (-not $end.Success) { $more = Get-TcpkJavaCutPieces -Tokens $all -Index $at }
                if ($more) {
                    $val = (@($val) + @($all[($at + 1)..($at + $more)] | ForEach-Object { $_.Text })) -join ' '
                    $n = $at + $more
                }
                foreach ($o in @(ConvertFrom-TcpkJavaLibraryPath -Value $val -Quoted $all[$at].Quoted -Joined ([bool]$more) -Base $Base -Line $Line)) {
                    if (-not $o) { continue }
                    $o.Doubt = $doubt
                    $o
                }
                continue
            }
            $eq = $val.IndexOf('=')
            if ($eq -ge 0) { $val = $val.Substring(0, $eq) }
            $val = $val.Trim().Trim('"').Trim("'")
            if (-not $val) { continue }
            $o = New-TcpkJavaOption -Type $name.Trim('-', ':') -Value $val -Base $Base -Line $Line
            $o.Doubt = $doubt
            $o
        }
    }
}

# .vmoptions, .cfg and .ini: one option per line, so an unquoted value may hold spaces. The value
# ends at the closing quote when the option is quoted, else before the next ' -option', else at
# the end of the line. The value of -cp or -startup can be on the next line (eclipse.ini).
# -SpaceSeparated is the .l4j.ini form, where white space separates options.
function ConvertFrom-TcpkJavaLineText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [switch]$SpaceSeparated)
    if (-not $Text) { return }
    $ln = 0
    $prev = ''
    foreach ($line in ($Text -split "`r?`n")) {
        $ln++
        $trim = $line.Trim()
        if (-not $trim -or $trim.StartsWith('#') -or $trim.StartsWith(';') -or $trim.StartsWith('//')) { continue }
        if ($SpaceSeparated) {
            ConvertFrom-TcpkJavaTokens -Tokens @(Split-TcpkJavaCommandLine -Text $trim) -Line $ln
            continue
        }
        $tokens = New-Object 'System.Collections.Generic.List[object]'
        $ms = [regex]::Matches($trim, $script:TcpkJavaOptionRx)
        if ($ms.Count -eq 0) {
            $words = @($trim.Replace('"', ''))
            $first = [regex]::Match($words[0], '^\S+(?=\s)').Value
            if ($prev) { $words = @($prev) + $words }
            elseif ([regex]::IsMatch($first, $script:TcpkJavaClassPathRx)) { $words = @($first, $words[0].Substring($first.Length).Trim()) }
            foreach ($w in $words) { $tokens.Add((New-TcpkJavaToken -Text $w)) }
            $prev = ''
            if ([regex]::IsMatch($trim, $script:TcpkJavaClassPathRx)) { $prev = $trim }
        }
        foreach ($m in $ms) {
            $prev = ''
            $rest = $trim.Substring($m.Index + $m.Length)
            $q = [char]0
            if ($m.Index -gt 0) { $q = $trim[$m.Index - 1] }
            $quoted = ($rest.StartsWith('"') -or $q -eq '"' -or $q -eq "'")
            if ($q -eq '"' -or $q -eq "'") {
                $end = $rest.IndexOf($q)
                if ($end -ge 0) { $rest = $rest.Substring(0, $end) }
            } else {
                $next = [regex]::Match($rest, '["'']?\s+["'']?--?[A-Za-z]')
                if ($next.Success) { $rest = $rest.Substring(0, $next.Index) }
            }
            $tokens.Add((New-TcpkJavaToken -Text ($m.Value + $rest.Replace('"', '').Trim()) -Quoted $quoted))
        }
        # One at a time: the options of a line are complete, none continues in the next one.
        if ($ms.Count) { foreach ($t in $tokens) { ConvertFrom-TcpkJavaTokens -Tokens @($t) -Line $ln } }
        else { ConvertFrom-TcpkJavaTokens -Tokens $tokens.ToArray() -Line $ln }
    }
}

# Java Service Wrapper configuration (wrapper.conf under any name). Returns
# [pscustomobject]@{ Options; Vars; WorkDir } or $null when the text has no 'wrapper.java.' key.
# wrapper.java.additional.N is one JVM option, wrapper.java.library.path.N one search entry,
# set.NAME / set.default.NAME an environment variable of the wrapper.
function ConvertFrom-TcpkJavaWrapperText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not $Text -or -not [regex]::IsMatch($Text, '(?im)^\s*wrapper\.java\.')) { return $null }
    $vars = @{}
    $work = ''
    $opts = New-Object 'System.Collections.Generic.List[object]'
    $ln = 0
    foreach ($line in ($Text -split "`r?`n")) {
        $ln++
        $m = [regex]::Match($line, '^\s*([A-Za-z][\w.]*)\s*=\s*(.*?)\s*$')
        if (-not $m.Success) { continue }      # comments start with '#'
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.Replace('"', '')
        if (-not $v) { continue }
        $x = [regex]::Match($k, '^(?i)set\.(?:default\.)?(\w+)$')
        if ($x.Success) { $vars[$x.Groups[1].Value] = $v; continue }
        if ($k -ieq 'wrapper.working.dir') { $work = $v; continue }
        if ([regex]::IsMatch($k, '^(?i)wrapper\.java\.library\.path\.\d+$')) {
            foreach ($o in @(ConvertFrom-TcpkJavaTokens -Tokens @(New-TcpkJavaToken -Text "-Djava.library.path=$v") -Line $ln)) { $opts.Add($o) }
        } elseif ([regex]::IsMatch($k, '^(?i)wrapper\.java\.additional\.\d+$')) {
            foreach ($o in @(ConvertFrom-TcpkJavaTokens -Tokens @(New-TcpkJavaToken -Text $v) -Line $ln)) { $opts.Add($o) }
        } elseif ([regex]::IsMatch($k, '^(?i)wrapper\.java\.classpath\.\d+$')) {
            foreach ($o in @(ConvertFrom-TcpkJavaClassPath -Value $v -Line $ln)) { $opts.Add($o) }
        }
    }
    [pscustomobject]@{ Options = $opts.ToArray(); Vars = $vars; WorkDir = $work }
}

# =====================================================================================
# Sources.
# =====================================================================================

# One launch source.
#   Kind, Origin      see the top of this file; Origin is the file, registry value or command
#   File              what a finding points at
#   EnvName           the variable the options were read from (service-env, machine-env)
#   Options           New-TcpkJavaOption records, without repeats (of two with the same value the
#                     certain one is kept, then the one read whole)
#   Exe               the exe that reads a config file, '' when none was found
#   ConsumerKnown     what starts a JVM from this source is known (a script, a matching exe, a
#                     service or task); $false for a stray file that only holds option text
#   Contexts          loader contexts known up front (service, task)
#   Overrides         literal replacements ($APPDIR ...)
#   EnvOverrides      %NAME% values the launcher defines itself (EXEDIR, wrapper set.NAME)
#   PercentExpands    whatever reads this source is known to expand %NAME%
#   WorkDir           wrapper.working.dir as written; ImageBase: a relative path resolves against
#                     it, or against the directory of the image that runs the config
#   Unverified        why a value read here stays a lead, '' when nothing does
#   StartDir, Runs    set by Split-TcpkJavaSourceByStart: the directory a script is started in and
#                     the commands that start it there ($null: every command that names the file)
function New-TcpkJavaSource {
    param(
        [string]$Kind, [string]$Origin, [string]$File, [object[]]$Options = @(), [string]$Exe = '',
        [bool]$ConsumerKnown = $true, [object[]]$Contexts = @(), [hashtable]$Overrides = @{},
        [hashtable]$EnvOverrides = @{}, [bool]$PercentExpands = $true, [string]$WorkDir = '',
        [bool]$ImageBase = $false, [string]$Unverified = '', [string]$EnvName = ''
    )
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = @($Options | Where-Object { $_ -and -not $_.Doubt -and -not $_.Cut }) + @($Options | Where-Object { $_ -and -not $_.Doubt -and $_.Cut }) +
        @($Options | Where-Object { $_ -and $_.Doubt })
    $opts = @(foreach ($o in $list) { if ($seen.Add("$($o.Type)|$($o.Value)|$($o.Base)")) { $o } })
    [pscustomobject]@{
        Kind = $Kind; Origin = $Origin; File = $File; Options = $opts; Exe = $Exe
        ConsumerKnown = $ConsumerKnown; Contexts = @($Contexts); Overrides = $Overrides
        EnvOverrides = $EnvOverrides; PercentExpands = $PercentExpands; WorkDir = $WorkDir
        ImageBase = $ImageBase; Unverified = $Unverified; EnvName = $EnvName; StartDir = ''; Runs = $null; Loader = $null
    }
}

# The exe that reads a config file, '' when none is there: App.l4j.ini, App.vmoptions,
# App.exe.vmoptions, App.ini and App.cfg beside App.exe, and jpackage's <root>\app\App.cfg for
# <root>\App.exe.
function Get-TcpkJavaConfigExe {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    $stem = [regex]::Replace([System.IO.Path]::GetFileName($Path), '(?i)(\.l4j\.ini|\.vmoptions|\.ini|\.cfg)$', '')
    $stem = [regex]::Replace($stem, '(?i)\.exe$', '')
    if (-not $dir -or -not $stem) { return '' }
    $cands = @([System.IO.Path]::Combine($dir, "$stem.exe"))
    if ($Path.EndsWith('.cfg', [System.StringComparison]::OrdinalIgnoreCase) -and [System.IO.Path]::GetFileName($dir) -ieq 'app') {
        $up = [System.IO.Path]::GetDirectoryName($dir)
        if ($up) { $cands += [System.IO.Path]::Combine($up, "$stem.exe") }
    }
    foreach ($c in $cands) { if ([System.IO.File]::Exists($c)) { return $c } }
    return ''
}

# Text of a launcher or config file: UTF-8 or a byte order mark first, and for bytes that are not
# UTF-8 the code page its reader uses (OEM for cmd.exe, ANSI otherwise). A path decoded wrongly
# does not exist, and a path that does not exist can be taken for one a user could create.
function Read-TcpkJavaConfigText {
    param([Parameter(Mandatory)][string]$Path)
    $t = [System.IO.File]::ReadAllText($Path)
    if ($t.IndexOf([char]0xFFFD) -lt 0) { return $t }
    $cp = 0      # the system ANSI code page
    if ([regex]::IsMatch($Path, '(?i)\.(bat|cmd)$')) { $cp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage }
    try { return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::GetEncoding($cp)) } catch {
        Write-Verbose "java launch: code page $cp not available, '$Path' kept as UTF-8"
        return $t
    }
}

# A config file in the target as a source, $null for a .conf that is not a service-wrapper
# configuration. Throws when the file cannot be read.
function Get-TcpkJavaConfigSource {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.IO.FileInfo]$File)
    $p = $File.FullName
    $ext = $File.Extension.ToLowerInvariant()
    $text = Read-TcpkJavaConfigText -Path $p
    if ($script:TcpkJavaScriptExts -contains $ext) {
        $o = @()
        if ($ext -eq '.ps1') { $o = @(ConvertFrom-TcpkJavaPsText -Text $text -ScriptPath $p) }
        elseif ($ext -eq '.vbs') { $o = @(ConvertFrom-TcpkJavaVbsText -Text $text -ScriptPath $p) }
        else { $o = @(ConvertFrom-TcpkJavaBatchText -Text $text -ScriptPath $p) }
        return (New-TcpkJavaSource -Kind 'config' -Origin $p -File $p -Options $o)
    }
    if ($ext -eq '.conf') {
        $w = ConvertFrom-TcpkJavaWrapperText -Text $text
        if (-not $w) { return $null }
        return (New-TcpkJavaSource -Kind 'config' -Origin $p -File $p -Options $w.Options -ConsumerKnown $false `
            -EnvOverrides $w.Vars -WorkDir $w.WorkDir -ImageBase $true)
    }
    $exe = Get-TcpkJavaConfigExe -Path $p
    $l4j = $p.EndsWith('.l4j.ini', [System.StringComparison]::OrdinalIgnoreCase)
    $over = @{}
    $env2 = @{}
    if ($l4j) { $env2['EXEDIR'] = $File.DirectoryName }
    if ($exe -and $ext -eq '.cfg' -and $File.Directory.Name -ieq 'app' -and $File.Directory.Parent) {
        $root = $File.Directory.Parent.FullName
        $over = @{ '$APPDIR' = $File.DirectoryName; '$ROOTDIR' = $root; '$BINDIR' = $root }
    }
    return (New-TcpkJavaSource -Kind 'config' -Origin $p -File $p -Exe $exe -ConsumerKnown ([bool]$exe) `
        -Options @(ConvertFrom-TcpkJavaLineText -Text $text -SpaceSeparated:$l4j) `
        -Overrides $over -EnvOverrides $env2 -PercentExpands $l4j)
}

# Command lines of enabled services and scheduled tasks. Returns [pscustomobject]@{ Services;
# Tasks ('evaluated', 'partial', 'failed', 'not-evaluated'); Commands }. Each command: Kind;
# Name; Image; CommandLine; WorkDir; Contexts. The account is classified by the shared loader
# index and joined by kind and name: no context means the index found no privilege boundary for
# it (for example a task that runs as whoever is logged on). Cached for the index lifetime.
function Get-TcpkJavaHostCommands {
    [CmdletBinding()]
    param()
    $now = [datetime]::UtcNow
    if ($null -ne $script:TcpkJavaHostCommandCache -and
        ($now - $script:TcpkJavaHostCommandTime).TotalSeconds -lt $script:TcpkLoaderHostTtlSec) {
        return $script:TcpkJavaHostCommandCache
    }
    $res = [pscustomobject]@{ Services = 'not-evaluated'; Tasks = 'not-evaluated'; Commands = @() }
    if (-not (Test-TcpkIsWindows)) { return $res }
    $idx = Get-TcpkLoaderHostIndex
    $byName = @{}
    foreach ($list in @($idx.Map.Values)) {
        foreach ($c in $list) {
            $k = "$($c.Kind)|$($c.Name)".ToLowerInvariant()
            if (-not $byName.ContainsKey($k)) { $byName[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $byName[$k].Add($c)
        }
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = {
        param([string]$Kind, [string]$Name, [string]$Image, [string]$Cmd, [string]$Work)
        $ctx = @()
        $k = "$Kind|$Name".ToLowerInvariant()
        if ($byName.ContainsKey($k)) { $ctx = $byName[$k].ToArray() }
        $out.Add([pscustomobject]@{ Kind = $Kind; Name = $Name; Image = $Image; CommandLine = $Cmd; WorkDir = $Work; Contexts = $ctx })
    }
    try {
        foreach ($s in @(Get-TcpkCimSafe -ClassName Win32_Service -Property @('Name', 'PathName', 'StartMode') -Strict)) {
            if (-not $s -or "$($s.StartMode)" -ieq 'Disabled') { continue }
            & $add 'service' "$($s.Name)" (Get-TcpkCommandImagePath -CommandLine "$($s.PathName)") "$($s.PathName)" ''
        }
        $res.Services = 'evaluated'
    } catch {
        $res.Services = 'failed'
        Write-Verbose "java launch: service enumeration failed: $($_.Exception.Message)"
    }
    try {
        $ts = New-TcpkTaskSchedulerClient
        $ts.Connect()
        $stack = New-Object System.Collections.Stack
        $stack.Push($ts.GetFolder('\'))
        $res.Tasks = 'evaluated'
        while ($stack.Count -gt 0) {
            $fo = $stack.Pop()
            $tasks = @()
            try { $tasks = @($fo.GetTasks(1)) } catch { $res.Tasks = 'partial' }      # 1 = TASK_ENUM_HIDDEN
            foreach ($t in $tasks) {
                try {
                    if (-not $t -or -not $t.Enabled) { continue }
                    $def = $t.Definition
                    if ($null -eq $def) { throw "no definition for $($t.Path)" }
                    foreach ($a in @($def.Actions)) {
                        if (-not $a -or [int]$a.Type -ne 0) { continue }   # 0 = TASK_ACTION_EXEC
                        $img = "$($a.Path)".Trim().Trim('"')
                        & $add 'task' "$($t.Path)" $img ('"' + $img + '" ' + "$($a.Arguments)") "$($a.WorkingDirectory)".Trim().Trim('"')
                    }
                } catch {
                    $res.Tasks = 'partial'
                    Write-Verbose "java launch: a task could not be read: $($_.Exception.Message)"
                }
            }
            try { foreach ($sub in @($fo.GetFolders(0))) { if ($sub) { $stack.Push($sub) } } } catch { $res.Tasks = 'partial' }
        }
    } catch {
        $res.Tasks = 'failed'
        Write-Verbose "java launch: task scheduler unavailable: $($_.Exception.Message)"
    }
    # A failure in either reading leaves commands or their accounts out.
    $order = @('evaluated', 'partial', 'not-evaluated', 'failed')
    foreach ($n in 'Services', 'Tasks') {
        if ([array]::IndexOf($order, "$($idx.$n)") -gt [array]::IndexOf($order, $res.$n)) { $res.$n = "$($idx.$n)" }
    }
    $res.Commands = $out.ToArray()
    $script:TcpkJavaHostCommandCache = $res
    $script:TcpkJavaHostCommandTime  = $now
    return $res
}

# The service and task commands tied to the target, with the comparison keys of the paths each
# one names (PathKeys) and its split command line (Tokens).
function Get-TcpkJavaTargetCommands {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$HostCommands)
    $rk = ConvertTo-TcpkLoaderKey $Root
    if (-not $rk) { return }
    foreach ($c in @($HostCommands.Commands)) {
        $exp = @{}
        foreach ($n in 'Image', 'CommandLine', 'WorkDir') {
            $exp[$n] = "$($c.$n)"
            if ($exp[$n].Contains('%')) { $exp[$n] = (Expand-TcpkLoaderEnvString -Value $exp[$n] -Identity 'system').Value }
        }
        # Cheap filter before any splitting: the target has to appear somewhere in the text.
        $flat = ($exp['Image'] + '|' + $exp['CommandLine'] + '|' + $exp['WorkDir']).Replace('/', '\').ToLowerInvariant()
        if ($flat.IndexOf($rk, [System.StringComparison]::Ordinal) -lt 0) { continue }

        $imgDir = ''
        try { $imgDir = "$([System.IO.Path]::GetDirectoryName($exp['Image']))" } catch { $imgDir = '' }
        $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        [void]$keys.Add((ConvertTo-TcpkLoaderKey $exp['Image']))
        $tokens = @(Split-TcpkJavaCommandLine -Text $exp['CommandLine'])
        # cmd /c "java -jar C:\App\app.jar": the words of a quoted command line count as well.
        $words = @(foreach ($t in @($tokens | Select-Object -First 200)) {
            $t.Text
            if ([regex]::IsMatch($t.Text, '\s')) { foreach ($x in @(Split-TcpkJavaCommandLine -Text $t.Text)) { $x.Text } }
        })
        foreach ($t in $words) {
            $body = [regex]::Replace($t, '^-(?:agentpath|javaagent):', '')
            foreach ($p in @($t, $body, $t.Substring($t.IndexOf('=') + 1)) | Select-Object -Unique) {
                foreach ($one in $p.Split(';')) {
                    $one = [regex]::Replace($one, '[\\/]\*$', '')      # 'C:\App\lib\*' on a class path
                    if ($one.IndexOfAny([char[]]@('\', '/', '.')) -lt 0) { continue }
                    foreach ($b in @($exp['WorkDir'], $imgDir)) {
                        $full = Join-TcpkJavaBase -Base $b -Path $one
                        if ($full) { [void]$keys.Add((ConvertTo-TcpkLoaderKey $full)) }
                    }
                }
            }
        }
        # An unquoted path with spaces splits into pieces; find the script or config it names by text.
        foreach ($m in [regex]::Matches($flat, [regex]::Escape($rk) + '\\[^"|;]*?\.(?:bat|cmd|ps1|vbs|conf|jar|exe)(?=$|[\s"|;])')) { [void]$keys.Add($m.Value) }
        $tied = $false
        foreach ($k in $keys) { if ($k -and ($k -eq $rk -or $k.StartsWith($rk + '\', [System.StringComparison]::OrdinalIgnoreCase))) { $tied = $true; break } }
        if (-not $tied) { continue }
        [pscustomobject]@{
            Kind = $c.Kind; Name = $c.Name; Image = $exp['Image']; CommandLine = $c.CommandLine
            WorkDir = $exp['WorkDir']; Contexts = @($c.Contexts); PathKeys = $keys; Tokens = $tokens
        }
    }
}

# Sources from the services and tasks tied to the target. A read that failed is added to
# -Problems (a List[string]) so the caller can report it instead of a clean result. It is compared
# with $null because an empty list is false.
function Get-TcpkJavaCommandSources {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [object[]]$Commands, $Problems)
    foreach ($c in @($Commands)) {
        if (-not $c) { continue }
        $file = $Root
        if ((ConvertTo-TcpkLoaderKey $c.Image).StartsWith((ConvertTo-TcpkLoaderKey $Root) + '\')) { $file = $c.Image }
        $base = Join-TcpkJavaBase -Base '' -Path $c.WorkDir
        $label = "$($c.Kind) '$($c.Name)' command line"
        New-TcpkJavaSource -Kind 'command' -Origin $label -File $file -Contexts $c.Contexts `
            -Options @(ConvertFrom-TcpkJavaTokens -Tokens $c.Tokens -Base $base)
        if ($c.Kind -ne 'service') { continue }

        $e = Get-TcpkServiceEnvironment -ServiceName $c.Name
        if (-not $e.Ok -and $null -ne $Problems) { $Problems.Add("Environment value of service '$($c.Name)' ($($e.Error))") }
        foreach ($v in @($e.Vars)) {
            if (-not $v.Effective -or $script:TcpkJavaEnvNames -notcontains $v.Name) { continue }
            New-TcpkJavaEnvSource -Var $v -Kind 'service-env' -File $file -Contexts $c.Contexts -Image $c.Image
        }
        foreach ($s in @(Get-TcpkJavaProcrunSource -Command $c -File $file -Problems $Problems)) { $s }
    }
}

# Why the options in one of the JVM-options variables stay a lead, '' for any other name.
function Get-TcpkJavaEnvDoubt {
    param([string]$Name, [AllowEmptyString()][string]$Image = '')
    if ($Name -ieq '_JAVA_OPTIONS') { return '_JAVA_OPTIONS is a HotSpot extension, not a documented JVM interface' }
    if ($Name -ieq 'JDK_JAVA_OPTIONS' -and @('java.exe', 'javaw.exe') -notcontains [System.IO.Path]::GetFileName($Image.Replace('\', '/'))) {
        return 'JDK_JAVA_OPTIONS is read only by the java.exe / javaw.exe launcher of JDK 9 and later'
    }
    return ''
}

# A source from one JVM-options environment variable.
function New-TcpkJavaEnvSource {
    param($Var, [string]$Kind, [string]$File, [object[]]$Contexts = @(), [string]$Image = '')
    $why = Get-TcpkJavaEnvDoubt -Name "$($Var.Name)" -Image $Image
    New-TcpkJavaSource -Kind $Kind -Origin "$($Var.Origin): $($Var.Name)" -File $File -Contexts $Contexts -Unverified $why `
        -EnvName "$($Var.Name)" -PercentExpands (-not $Var.ExpansionUnverified) `
        -Options @(ConvertFrom-TcpkJavaTokens -Tokens @(Split-TcpkJavaCommandLine -Text $Var.Value -SingleQuote))
}

# Apache Commons Daemon (procrun) keeps a service's JVM options in
# HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\<service>\Parameters\Java: Options and
# Options9 (REG_MULTI_SZ, one option per string) and Classpath; Parameters\Start holds
# WorkingPath. Documented for the 32-bit registry view; both views are read.
function Get-TcpkJavaProcrunSource {
    param([Parameter(Mandatory)]$Command, [string]$File, $Problems)
    if ($Command.Name.IndexOfAny([char[]]@('\', '/')) -ge 0) { return }
    $key = "HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\$($Command.Name)\Parameters"
    foreach ($view in '32', '64') {
        $r = Read-TcpkRegKeyRaw -Key "$key\Java" -View $view -ValueName @('Options', 'Options9', 'Classpath')
        if (-not $r.Ok) {
            if ($r.Exists -and $null -ne $Problems) { $Problems.Add("$key\Java ($($r.Error))") }
            continue
        }
        if (-not $r.Exists) { continue }
        $base = ''
        $w = Get-TcpkRegValueRaw -Key "$key\Start" -Name 'WorkingPath' -View $view
        if ($w.Ok -and $w.Found) { $base = Join-TcpkJavaBase -Base '' -Path "$($w.Value)" }
        $opts = @(foreach ($v in @($r.Values)) {
            foreach ($s in @($v.Value)) {
                if (-not "$s") { continue }
                if ($v.Name -ieq 'Classpath') { ConvertFrom-TcpkJavaClassPath -Value "$s" -Base $base }
                else { ConvertFrom-TcpkJavaTokens -Tokens @(New-TcpkJavaToken -Text ("$s".Replace('"', ''))) -Base $base }
            }
        })
        New-TcpkJavaSource -Kind 'procrun' -Origin "$key\Java" -File $File -Contexts $Command.Contexts -Options $opts -PercentExpands $false
        return      # a 32-bit OS shows the same key in both views
    }
}

# =====================================================================================
# Paths and loader context.
# =====================================================================================

# Fully qualified: X:\... or \\server\..., and /... where that is the host's own form.
function Test-TcpkJavaAbsolutePath {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return $false }
    if ([regex]::IsMatch($Path, '^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])')) { return $true }
    return ([System.IO.Path]::DirectorySeparatorChar -eq '/' -and $Path.StartsWith('/'))
}

# An absolute path in the form the other checks put in Subject and plant-dir=: '.' and '..'
# resolved and no trailing separator ('%~dp0native\' and 'classes/' are written with one). A
# drive or file-system root keeps its separator. '' when the text is not a path.
function Get-TcpkJavaFullPath {
    param([AllowEmptyString()][string]$Path)
    $f = $Path
    # Off Windows GetFullPath would prefix a drive-letter path with the current directory.
    if ([System.IO.Path]::DirectorySeparatorChar -ne '/' -or $Path.StartsWith('/')) {
        try { $f = [System.IO.Path]::GetFullPath($Path) } catch { return '' }
    }
    $t = $f.TrimEnd('\', '/')
    if (-not $t -or $t.EndsWith(':')) { return $f }
    return $t
}

# $Path made absolute against $Base, '' when it cannot be (no base, an unexpanded %VAR% or $VAR,
# a character the file was not decoded for, a drive-relative 'C:x' or root-relative '\x' path).
function Join-TcpkJavaBase {
    param([AllowEmptyString()][AllowNull()][string]$Base, [AllowEmptyString()][AllowNull()][string]$Path)
    $p = "$Path".Trim()
    if (-not $p -or $p.IndexOfAny([char[]]@('%', '$', '!', '"', '*', '?', '<', '>', '|', [char]0xFFFD)) -ge 0) { return '' }
    if (-not (Test-TcpkJavaAbsolutePath $p)) {
        if (-not $Base -or $p.StartsWith('\') -or $p.StartsWith('/') -or $p.IndexOf(':') -ge 0) { return '' }
        try { $p = Join-Path $Base $p -ErrorAction Stop } catch { return '' }
    }
    return (Get-TcpkJavaFullPath $p)
}

# One path text as a path on this host. Returns [pscustomobject]@{ State; Full; Text; Determined;
# Note }.
#   State       'ok', 'unresolved' (a token this module does not expand) or 'network' (no ACL is
#               read across the network: a remote Users group is not this host's)
#   Determined  $false when the working directory or an expansion had to be assumed
# For an assumed working directory the audited directory is tried first, then the directory of
# the config file (the other way round for a service-wrapper configuration, which sits beside
# bin\ in conf\), and the first one holding the path is used.
function Resolve-TcpkJavaPathText {
    param($Source, [AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$Base, [string]$Root, [AllowEmptyString()][string]$ImageDir)
    $res = [pscustomobject]@{ State = 'unresolved'; Full = ''; Text = $Value; Determined = $true; Note = '' }
    $expand = {
        param([string]$V)
        foreach ($k in @($Source.Overrides.Keys)) { $V = $V.Replace($k, "$($Source.Overrides[$k])") }
        if ($V.Contains('$') -or [regex]::IsMatch($V, '![^!]+!')) { return $null }
        if (-not $V.Contains('%')) { return $V }
        $bits = '64'
        if ($Source.Exe -and (Test-TcpkEnvBitnessDependent -Value $V)) {
            $pe = $null
            try { $pe = Read-TcpkPe -Path $Source.Exe } catch { $pe = $null }
            if ($pe -and $pe.PSObject.Properties['IsPE32Plus'] -and -not $pe.IsPE32Plus) { $bits = '32' }
        }
        $e = Expand-TcpkLoaderEnvString -Value $V -Identity 'none-found' -Bitness $bits -Overrides $Source.EnvOverrides
        # A ';' that came out of a variable (%PATH%) makes the entry a list, not a path.
        if (-not $e.Complete -or $e.Value.Contains('%') -or $e.Value.Contains(';')) { return $null }
        if (-not $Source.PercentExpands) {
            $res.Determined = $false
            $res.Note = 'whether %NAME% is expanded in this place is not verified'
        }
        return $e.Value
    }
    $v = & $expand $Value
    if (-not $v) { return $res }
    if ((Get-TcpkPathLocality -Path $v).IsNetwork) { $res.State = 'network'; $res.Full = $v; return $res }

    # A script's directory can be relative to where the script is started ('.' or '.\x').
    $from = ''
    if ($Base.StartsWith('.')) { $from = $Base; $Base = Join-TcpkJavaBase -Base $Source.StartDir -Path $from }
    if ($Source.ImageBase) {
        $Base = $ImageDir
        if ($Source.WorkDir) { $Base = Join-TcpkJavaBase -Base $ImageDir -Path "$(& $expand $Source.WorkDir)" }
    }
    $full = Join-TcpkJavaBase -Base $Base -Path $v
    if (-not $full) {
        $cfgDir = ''
        if ($Source.Kind -eq 'config') { $cfgDir = [System.IO.Path]::GetDirectoryName($Source.File) }
        $bases = @($Root, $cfgDir)
        if ($Source.ImageBase) { $bases = @($cfgDir, $Root) }
        foreach ($b in $bases) {
            if ($from) { $b = Join-TcpkJavaBase -Base $b -Path $from }
            $f = Join-TcpkJavaBase -Base $b -Path $v
            if (-not $f) { continue }
            if (-not $full) { $full = $f }
            if (Test-Path -LiteralPath $f) { $full = $f; break }
        }
        if (-not $full) { return $res }
        $res.Determined = $false
        $res.Note = 'relative path; the JVM working directory is not known and was assumed'
    }
    $res.State = 'ok'
    $res.Full = $full
    return $res
}

# Whether a library path with spaces and no quotes means the whole text (see New-TcpkJavaOption,
# Cut). The reading that exists on this host is taken. When neither does, the whole text, unless the
# directory its first space is in is missing too: '-Djava.library.path=C:\App\native Launcher in\x'
# does not mean C:\App\native Launcher in\x, and a path below C:\Program Files does not mean
# C:\Program, which a standard user could create in the drive root.
function Test-TcpkJavaWholePath {
    param([hashtable]$Cut, [hashtable]$Common)
    if ($Cut.Literal -ceq $Cut.Joined) { return $true }
    $there = { param([string]$V) $r = Resolve-TcpkJavaPathText -Value $V @Common; return ($r.State -eq 'ok' -and (Test-Path -LiteralPath $r.Full)) }
    if (& $there $Cut.Joined) { return $true }
    if (& $there $Cut.Literal) { return $false }
    $sep = $Cut.Joined.IndexOfAny([char[]]@('\', '/'), $Cut.Literal.Length)
    return ($Cut.WholeLine -or $sep -lt 0 -or (& $there $Cut.Joined.Substring(0, $sep)))
}

# One option value as a path, in the form Resolve-TcpkJavaPathText returns. State can also be
# 'none': the reading that holds on this host has no such entry.
function Resolve-TcpkJavaLoadPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)]$Option, [Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$ImageDir = '')
    $common = @{ Source = $Source; Base = "$($Option.Base)"; Root = $Root; ImageDir = $ImageDir }
    if (-not $Option.Cut) { return (Resolve-TcpkJavaPathText -Value "$($Option.Value)" @common) }
    $value = "$($Option.Value)"
    $whole = Test-TcpkJavaWholePath -Cut $Option.Cut -Common $common
    if (-not $whole) {
        $value = "$($Option.Literal)"
        if (-not $value) { return [pscustomobject]@{ State = 'none'; Full = ''; Text = ''; Determined = $true; Note = '' } }
    }
    $res = Resolve-TcpkJavaPathText -Value $value @common
    if ($whole -eq $Option.Cut.WholeLine) { return $res }
    $res.Determined = $false
    $res.Note = 'path with spaces and no quotes; the command line as written does not start the JVM with it'
    if (-not $whole) { $res.Note = 'value with spaces and no quotes; only the text up to the first space names something on this host' }
    return $res
}

# One source per directory a script is started in, so its relative paths resolve: the 'Start in'
# directory of each task that runs it, and one for the start without a known directory. Options with
# absolute paths, and any other source, stay as they are.
function Split-TcpkJavaSourceByStart {
    param([Parameter(Mandatory)]$Source, [object[]]$Commands)
    $rel = @($Source.Options | Where-Object { $_.Base.StartsWith('.') -and -not (Test-TcpkJavaAbsolutePath $_.Value) })
    $runs = @()
    if ($rel.Count) {
        $k = ConvertTo-TcpkLoaderKey $Source.File
        $runs = @($Commands | Where-Object { $_ -and $_.PathKeys.Contains($k) } | ForEach-Object {
            [pscustomobject]@{ Command = $_; Start = (Join-TcpkJavaBase -Base '' -Path $_.WorkDir) }
        })
    }
    $dirs = @($runs | Where-Object { $_.Start } | ForEach-Object { $_.Start } | Select-Object -Unique)
    if (-not $dirs.Count) { return $Source }
    $rest = @($Source.Options | Where-Object { $rel -notcontains $_ })
    if ($rest.Count) {
        $s = $Source.PSObject.Copy()
        $s.Options = $rest
        $s
    }
    foreach ($w in @('') + $dirs) {
        $s = $Source.PSObject.Copy()
        $s.Options = $rel
        $s.StartDir = $w
        $s.Runs = @($runs | Where-Object { $_.Start -eq $w } | ForEach-Object { $_.Command })
        $s
    }
}

# Who starts a JVM from a source, in the shape of Get-TcpkImporterLoaderContext plus ImageDir
# (the directory of the service or task image that names the config file, '' when none does):
#   * the contexts of the service or task the source was read from
#   * services, tasks and elevation manifest of the exe that reads the config file
#   * services and tasks whose command line names the config file
function Get-TcpkJavaSourceLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)][string]$Root, [object[]]$Commands = @(), [string]$HostToken = 'services:not-evaluated,tasks:not-evaluated')
    if ($Source.Loader) { return $Source.Loader }
    $ctxs = New-Object 'System.Collections.Generic.List[object]'
    $tags = New-Object 'System.Collections.Generic.HashSet[string]'
    $add = { param($List) foreach ($c in @($List)) { if ($c -and $tags.Add("$($c.Tag)")) { $ctxs.Add($c) } } }
    & $add $Source.Contexts
    $imgDir = ''
    if ($Source.Kind -eq 'config') {
        if ($Source.Exe) { & $add (Get-TcpkImporterLoaderContext -ImporterPath $Source.Exe -Root $Root).Contexts }
        $k = ConvertTo-TcpkLoaderKey $Source.File
        $runs = $Commands
        if ($null -ne $Source.Runs) { $runs = $Source.Runs }
        foreach ($c in @($runs)) {
            if (-not $c -or -not $c.PathKeys.Contains($k)) { continue }
            & $add $c.Contexts
            $Source.ConsumerKnown = $true
            if (-not $imgDir) { try { $imgDir = "$([System.IO.Path]::GetDirectoryName($c.Image))" } catch { $imgDir = '' } }
        }
    }
    $Source.Loader = New-TcpkJavaLoader -Contexts $ctxs.ToArray() -HostToken $HostToken -ImageDir $imgDir
    return $Source.Loader
}

function New-TcpkJavaLoader {
    param([object[]]$Contexts = @(), [string]$HostToken, [string]$ImageDir = '')
    $ctxs = @($Contexts | Where-Object { $_ })
    $class = 'none-found'
    foreach ($want in @('system', 'service-account', 'elevated')) {
        if (@($ctxs | Where-Object { $_.Class -eq $want }).Count) { $class = $want; break }
    }
    $token = 'none-found'
    if ($ctxs.Count) { $token = (@($ctxs | ForEach-Object { $_.Tag }) | Select-Object -Unique) -join ',' }
    [pscustomobject]@{
        Contexts = $ctxs; Class = $class; Privileged = ($class -ne 'none-found'); Token = $token
        HostToken = $HostToken; ImageDir = $ImageDir
    }
}

# Severity and Evidence tokens for a path a standard user can write (Exists) or create.
#   HIGH    a privileged loader (service, privileged task, elevated launcher) and Sure: the path
#           and the link between it and that loader are measured. Evidence boundary=true.
#   MEDIUM  an existing path otherwise: the grant is to a group every user is in, so the plant
#           runs as whichever user starts the application next
#   LOW     a missing path otherwise
# Confidence is Confirmed when Sure and the path exists, or when the boundary is measured. Rank
# orders grades of the same path, severity first.
function Get-TcpkJavaPlantGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [bool]$Sure, [bool]$Exists, [AllowEmptyString()][string]$PlantDir = '')
    $boundary = ($Sure -and $Loader.Privileged)
    $sev = 'LOW'
    if ($Exists) { $sev = 'MEDIUM' }
    if ($boundary) { $sev = 'HIGH' }
    $conf = 'Inferred'
    if ($boundary -or ($Sure -and $Exists)) { $conf = 'Confirmed' }
    $rank = @{ 'HIGH' = 30; 'MEDIUM' = 20; 'LOW' = 10 }[$sev]
    if ($conf -eq 'Confirmed') { $rank++ }
    $ev = @("loader=$($Loader.Token)", "loader-class=$($Loader.Class)", "loader-host=$($Loader.HostToken)")
    if ($PlantDir) { $ev += "plant-dir=$PlantDir" }
    if ($boundary) { $ev += 'boundary=true' }
    $note = ''
    if ($Loader.Privileged -and -not $boundary) {
        $note = "Loader context: $($Loader.Token). The link between that process and this path rests on an assumption, so no privilege boundary is claimed; confirm which path the process uses."
    } else { $note = Format-TcpkLoaderText -Loader $Loader }
    [pscustomobject]@{ Severity = $sev; Confidence = $conf; Boundary = $boundary; Rank = $rank; Loader = $Loader; Evidence = $ev; Note = $note }
}

# =====================================================================================
# JAR manifests.
# =====================================================================================

# One manifest Class-Path entry the way the JVM's class loader reads it: a URL relative to the
# JAR's own directory. Returns $null for an entry the JVM ignores or that is not a local path:
#   * any scheme other than file:, which includes 'C:/x.jar' (read as the unknown scheme 'c')
#   * a file: URL with a host name (a network path)
# otherwise [pscustomobject]@{ Full; IsDir }. IsDir follows the documented rule: an entry that ends
# with '/' is a directory of classes, anything else is opened as a JAR file. On Windows the JDK's
# file: URL handler turns '\' into '/' before that, so 'classes\' is a directory (JDK 22 source,
# sun.net.www.protocol.file.Handler.parseURL; not run). '.' and '..' end with '/' after URL
# normalisation. Full has no trailing separator, so IsDir is the only record of it.
function Resolve-TcpkJarClassPathEntry {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Entry, [Parameter(Mandatory)][string]$JarDir)
    $e = "$Entry".Trim()
    if (-not $e) { return $null }
    $e = $e.Replace('\', '/')
    $isDir = ($e.EndsWith('/') -or [regex]::IsMatch($e, '(?:^|[/:])\.\.?$'))
    if ($e.IndexOf(':') -ge 0 -and -not $e.StartsWith('/')) {
        if (-not $e.StartsWith('file:', [System.StringComparison]::OrdinalIgnoreCase)) { return $null }
        $e = $e.Substring(5)
        if ($e.StartsWith('//') -and -not $e.StartsWith('///')) { return $null }
        if ($e.StartsWith('///')) { $e = $e.Substring(2) }
    } elseif ($e.StartsWith('//')) { return $null }
    if ($e.Contains('%')) { try { $e = [System.Uri]::UnescapeDataString($e) } catch { return $null } }
    if ([regex]::IsMatch($e, '^/[A-Za-z]:/')) { $e = $e.Substring(1) }
    $full = ''
    if (Test-TcpkJavaAbsolutePath $e) { $full = $e }
    elseif ($e.StartsWith('/')) { return $null }      # root of whatever drive the JVM runs on
    else { try { $full = Join-Path $JarDir $e -ErrorAction Stop } catch { return $null } }
    $full = Get-TcpkJavaFullPath $full
    if (-not $full) { return $null }
    [pscustomobject]@{ Full = $full; IsDir = $isDir }
}

# META-INF/MANIFEST.MF of an archive, read without extracting anything. Returns
# [pscustomobject]@{ State; Text }: 'ok', 'none' (no manifest), 'oversize' or 'unreadable'.
# ZipArchiveEntry.Length is the size DECLARED in the archive directory. A crafted JAR can declare
# a small manifest that decompresses to gigabytes, so the read itself is capped as well.
function Read-TcpkJarManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxChars = 524288)
    $res = [pscustomobject]@{ State = 'unreadable'; Text = '' }
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $entry = $zip.GetEntry('META-INF/MANIFEST.MF')
        if (-not $entry) {      # the JVM ignores the case of the name
            foreach ($e in $zip.Entries) { if ("$($e.FullName)" -ieq 'META-INF/MANIFEST.MF') { $entry = $e; break } }
        }
        if (-not $entry) { $res.State = 'none'; return $res }
        if ($entry.Length -gt $MaxChars) { $res.State = 'oversize'; return $res }
        $sr = New-Object System.IO.StreamReader($entry.Open())
        try {
            $sb = New-Object System.Text.StringBuilder
            $buf = New-Object char[] 8192
            # Read can return less than asked for on a decompressing stream, so loop.
            while ($sb.Length -lt $MaxChars) {
                $got = $sr.Read($buf, 0, $buf.Length)
                if ($got -le 0) { break }
                [void]$sb.Append($buf, 0, $got)
            }
            $res.Text = $sb.ToString()
            $res.State = 'ok'
        } finally { $sr.Dispose() }
    } catch {
        $res.State = 'unreadable'
        Write-Verbose "java manifest: '$Path' not read: $($_.Exception.Message)"
    } finally {
        if ($zip) { $zip.Dispose() }
    }
    return $res
}

# The Class-Path entries of manifest text. A continuation line starts with one space and belongs
# to the line before it; without joining them a value over 72 bytes is read cut in half.
function Get-TcpkJarClassPathEntries {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ManifestText)
    if (-not $ManifestText) { return }
    $joined = [regex]::Replace($ManifestText, '(?:\r\n|\n|\r) ', '')
    $m = [regex]::Match($joined, '(?im)^Class-Path[ \t]*:[ \t]*([^\r\n]*)')
    if (-not $m.Success) { return }
    foreach ($e in ($m.Groups[1].Value -split '\s+')) { if ($e) { $e } }
}

# Who loads each archive: JAR key -> [pscustomobject]@{ Contexts; Sure }. Seeded from the class
# path, -jar and -javaagent items of every source that has a privileged loader, then followed
# through the manifest Class-Path edges, because the class loader follows them too.
#   -ArchiveKeys  key -> directory key of every archive found in the target
#   -Edges        archive key -> keys its manifest Class-Path names
function Get-TcpkJavaArchiveLoaders {
    [CmdletBinding()]
    param([object[]]$Sources, [string]$Root, [object[]]$Commands, [string]$HostToken, [hashtable]$ArchiveKeys, [hashtable]$Edges)
    $map = @{}
    foreach ($s in @($Sources)) {
        if (-not $s) { continue }
        $items = @($s.Options | Where-Object { $_.Type -eq 'jar' -or $_.Type -eq 'javaagent' })
        if (-not $items.Count) { continue }
        $ldr = Get-TcpkJavaSourceLoader -Source $s -Root $Root -Commands $Commands -HostToken $HostToken
        if (-not $ldr.Privileged) { continue }
        $q = New-Object System.Collections.Queue
        foreach ($o in $items) {
            $wild = [regex]::IsMatch($o.Value, '[\\/]\*$')
            $one = New-TcpkJavaOption -Type $o.Type -Value ([regex]::Replace($o.Value, '[\\/]\*$', '')) -Base $o.Base -Line $o.Line
            $r = Resolve-TcpkJavaLoadPath -Source $s -Option $one -Root $Root -ImageDir $ldr.ImageDir
            if ($r.State -ne 'ok') { continue }
            $k = ConvertTo-TcpkLoaderKey $r.Full
            $sure = ($r.Determined -and -not $s.Unverified -and -not $o.Doubt)
            if (-not $wild) { $q.Enqueue(@($k, $sure)); continue }
            foreach ($a in @($ArchiveKeys.Keys)) { if ($ArchiveKeys[$a] -eq $k) { $q.Enqueue(@($a, $sure)) } }
        }
        $done = @{}
        while ($q.Count -gt 0) {
            $cur = $q.Dequeue()
            $k = $cur[0]
            if ($done.ContainsKey($k) -and ($done[$k] -or -not $cur[1])) { continue }
            $done[$k] = $cur[1]
            foreach ($n in @($Edges[$k])) { if ($n) { $q.Enqueue(@($n, $cur[1])) } }
        }
        foreach ($k in @($done.Keys)) {
            # A measured path beats an assumed one; the contexts of the weaker kind are not mixed in.
            if (-not $map.ContainsKey($k) -or ($done[$k] -and -not $map[$k].Sure)) {
                $map[$k] = [pscustomobject]@{ Contexts = @($ldr.Contexts); Sure = $done[$k] }
            } elseif ($done[$k] -eq $map[$k].Sure) {
                $map[$k].Contexts = @($map[$k].Contexts) + @($ldr.Contexts)
            }
        }
    }
    return $map
}

# Where the JVM finds -agentlib:<name>. Returns [pscustomobject]@{ State; Full; PathPlant }:
#   file        <name>.dll is in a bundled JRE's bin directory or beside the launcher exe (Full)
#   path-plant  it is in neither, nor in the system directories, and the PATH search reaches a
#               machine PATH directory a standard user can write or create (PathPlant)
#   system      it is in a system directory, which the search reaches before PATH
#   unresolved  no JRE is bundled, so the first place searched is not known, or nothing above holds
function Resolve-TcpkJavaAgentLib {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [string[]]$JreBins = @(), [AllowEmptyString()][string]$Exe = '')
    $res = [pscustomobject]@{ State = 'unresolved'; Full = ''; PathPlant = @() }
    if ($Name.IndexOfAny([char[]]@('\', '/', ':', '%', '$', '!', '"', '*')) -ge 0) { return $res }
    $file = "$Name.dll"
    $dirs = @($JreBins | Where-Object { $_ })
    if ($Exe) { $dirs += [System.IO.Path]::GetDirectoryName($Exe) }
    foreach ($d in $dirs) {
        $f = [System.IO.Path]::Combine($d, $file)
        if ([System.IO.File]::Exists($f)) { $res.State = 'file'; $res.Full = $f; return $res }
    }
    if (-not @($JreBins | Where-Object { $_ }).Count) { return $res }
    $sys = Test-TcpkDllInSystemDirs -Stem $file
    if ($null -eq $sys) { return $res }
    if ($sys) { $res.State = 'system'; return $res }
    $hold = Get-TcpkPathFirstHolder -Stem $file
    $pp = @(Get-TcpkMachinePathPlantDirs | Where-Object { $hold -lt 0 -or [int]$_.Index -lt $hold })
    if ($pp.Count) { $res.State = 'path-plant'; $res.PathPlant = $pp }
    return $res
}
