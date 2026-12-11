#requires -Version 5.1
# Which JVM options a launcher script (.bat .cmd .ps1 .vbs) passes, read without running it.
#
# The script is followed the way its interpreter follows it: statement by statement, through goto,
# call and its own functions, and down both sides of a condition the text does not decide. For each
# variable the values it can hold at that point are kept, so after
#     set DIRNAME=%~dp0
#     if "%DIRNAME%"=="" set DIRNAME=.
# DIRNAME is still the script's directory, and a variable set in an if / else has both values.
#
# An option is CERTAIN when every way through the script that starts a JVM passes it. The others
# carry the reason in Doubt and stay leads: an option on one branch only, in a variable no java
# command uses, in a command that stores it (reg add, sc create), or on a line nothing leads to.
#
# Each front end turns its language into nodes (hashtables, T = kind):
#   cmd    Text (and Raw, carets kept)        set   Name, Text, Append (.ps1, .vbs)
#   if     Cond ('' = undecided), Then, Else   for   Body, Same (zero or more rounds)
#   label / goto / call  Name                  exit  Whole (ends the script), Fail (constant code)
# and Invoke-TcpkJavaFlowRun walks them with a state:
#   Vars   name -> values. Batch and environment names as they are, .ps1 and .vbs variables with a
#          leading '$'. A name that is not there has the value the script inherited.
#   Cwd    current directory: absolute, '.' or '.\x' relative to where the script was started, or
#          '' when it is not known
#   Must   keys of the options every JVM-starting way to this point has passed, $null when no such
#          way leads here; Plain is $true while a way without a JVM start leads here
#   Open   another script was called and can have changed the environment
#   Wide   variables with more values than are kept
#
# Not modelled: delayed expansion (!NAME!), expansion of a whole block when it is parsed, setlocal /
# endlocal, arguments given to a label or function, and a condition that depends on the host. A value
# that needs one of them stays unresolved, or the option a lead.

$script:TcpkJavaFlowMaxSteps    = 3000      # statements followed per script, repeats included; 100
                                            # characters of text after expansion count as one more
$script:TcpkJavaFlowMaxLength   = 8191      # longest command line cmd.exe takes
$script:TcpkJavaFlowMaxNest     = 100       # conditions inside one another, an else-if chain included
$script:TcpkJavaFlowMaxValues   = 8         # values kept per variable
$script:TcpkJavaFlowMaxVariants = 64        # readings of one command line

$script:TcpkJavaDoubtBranch = 'the script passes the option only on some of its paths'
$script:TcpkJavaDoubtStored = 'the command that holds the option stores it and starts no JVM itself'
$script:TcpkJavaDoubtLost   = 'no path from the start of the script to this line was found'

# Commands that only search or print text, and commands that take a JVM option to store it or to
# hand it to something that runs later.
$script:TcpkJavaTextCommands  = @('find', 'findstr', 'wmic', 'tasklist', 'taskkill', 'select-string', 'msgbox')
$script:TcpkJavaStoreCommands = @('reg', 'sc', 'schtasks', 'nssm', 'setx', 'jpackage', 'javac', 'javadoc', 'jar', 'jdeps',
    'set-content', 'add-content', 'out-file', 'new-service', 'set-service', 'set-itemproperty', 'new-itemproperty',
    'new-scheduledtaskaction', 'register-scheduledtask')

$script:TcpkBatchBlankRx    = New-Object regex '\G(?:[ \t@]|\^\r?\n)+'
$script:TcpkBatchOpRx       = New-Object regex '\G(?:&&|\|\|?)'
$script:TcpkBatchElseRx     = New-Object regex '\G[ \t]*else(?=[\s(])', 'IgnoreCase'
$script:TcpkBatchRedirectRx = New-Object regex '\G(?:[ \t]*\d?(?:>>?|<)[ \t]*(?:&[ \t]*\d|"[^"\r\n]*"?|[^\s"&|<>)]+))+'
$script:TcpkBatchPieceRx    = New-Object regex '\G(?:(?<t>[^"^&|<>)\r\n]+)|(?<q>"[^"\r\n]*"?)|(?<n>\^\r?\n)|\^(?<e>.?)|(?<r>(?:>>?|<)[ \t]*(?:&[ \t]*\d|"[^"\r\n]*"?|[^\s"&|<>)]+)?)|(?<p>\)))'

# =====================================================================================
# State.
# =====================================================================================

function New-TcpkJavaFlowState {
    param([string]$Lang)
    @{
        Lang = $Lang; Cwd = '.'; Must = $null; Plain = $true; Open = $false; Wide = @()
        Vars = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase))
    }
}

# Must and the value arrays are replaced, never changed in place, so a copy can share them.
function Copy-TcpkJavaFlowState {
    param([hashtable]$State)
    $c = $State.Clone()
    $c.Vars = [System.Collections.Generic.Dictionary[string, object]]::new($State.Vars, [System.StringComparer]::OrdinalIgnoreCase)
    return $c
}

# What a variable holds when the script has not set it: the reference itself, which a later
# expansion in the loader's environment can resolve, or a token that never resolves.
function Get-TcpkJavaInheritedValue {
    param([string]$Lang, [string]$Name)
    if ($Lang -eq 'vbs') { return '%vbs-expression%' }
    if ($Name.StartsWith('$')) { return "T$Name" }
    if ($Lang -eq 'ps') { return "S%$Name%" }
    return "%$Name%"
}

function Set-TcpkJavaFlowValue {
    param([hashtable]$State, [string]$Name, [object[]]$Values)
    $v = @($Values | Select-Object -Unique)
    if (@($v | Where-Object { "$_".Length -gt $script:TcpkJavaFlowMaxLength }).Count) {
        Write-Verbose "java launch: a value of '$Name' is longer than a command line can be and is left out"
        $v = @(Get-TcpkJavaInheritedValue -Lang $State.Lang -Name $Name)
        $State.Wide = @($State.Wide) + @($Name)
    }
    if ($v.Count -gt $script:TcpkJavaFlowMaxValues) {
        Write-Verbose "java launch: more than $($script:TcpkJavaFlowMaxValues) values for '$Name', the first ones are kept"
        $v = @($v | Select-Object -First $script:TcpkJavaFlowMaxValues)
        $State.Wide = @($State.Wide) + @($Name)
    }
    $State.Vars[$Name] = $v
}

# The state where two ways meet: every value either one can have, options only when both passed them.
function Merge-TcpkJavaFlowState {
    param($A, $B)
    if ($null -eq $A) { return $B }
    if ($null -eq $B) { return $A }
    $m = Copy-TcpkJavaFlowState -State $A
    $m.Wide = @(@($A.Wide) + @($B.Wide) | Where-Object { $_ } | Select-Object -Unique)
    foreach ($k in @($B.Vars.Keys) + @($A.Vars.Keys | Where-Object { -not $B.Vars.ContainsKey($_) })) {
        if (-not $k) { continue }
        $x = $null
        $y = $null
        if ($A.Vars.ContainsKey($k)) { $x = $A.Vars[$k] }
        if ($B.Vars.ContainsKey($k)) { $y = $B.Vars[$k] }
        if ([object]::ReferenceEquals($x, $y)) { continue }      # not assigned since the ways parted
        if ($null -eq $x) { $x = Get-TcpkJavaInheritedValue -Lang $A.Lang -Name $k }
        if ($null -eq $y) { $y = Get-TcpkJavaInheritedValue -Lang $A.Lang -Name $k }
        Set-TcpkJavaFlowValue -State $m -Name $k -Values (@($x) + @($y))
    }
    if ($A.Cwd -ne $B.Cwd) { $m.Cwd = '' }
    $m.Plain = ($A.Plain -or $B.Plain)
    $m.Open = ($A.Open -or $B.Open)
    if ($null -eq $A.Must) { $m.Must = $B.Must }
    elseif ($null -ne $B.Must) { $m.Must = @($A.Must | Where-Object { @($B.Must) -ccontains $_ }) }
    return $m
}

# The values of one variable as plain text, none when the script did not set it.
function Get-TcpkJavaFlowValues {
    param([hashtable]$State, [string]$Name)
    if (-not $State.Vars.ContainsKey($Name)) { return }
    foreach ($v in @($State.Vars[$Name])) { if ($State.Lang -eq 'ps') { "$v".Substring(1) } else { "$v" } }
}

function Join-TcpkJavaCwd {
    param([AllowEmptyString()][string]$Cwd, [AllowEmptyString()][string]$Path)
    if (Test-TcpkJavaAbsolutePath $Path) { return (Join-TcpkJavaBase -Base '' -Path $Path) }
    if (-not $Cwd.StartsWith('.')) { return (Join-TcpkJavaBase -Base $Cwd -Path $Path) }
    if ($Path.Trim() -eq '.') { return $Cwd }
    # Start-relative: kept as text. The probe only checks that the path is a plain relative one.
    if (-not (Join-TcpkJavaBase -Base ([System.IO.Path]::GetTempPath()) -Path $Path)) { return '' }
    return "$Cwd\$($Path.Trim())"
}

# %NAME:~from,count%, %NAME:old=new% and %NAME:unquoted% (see ConvertFrom-TcpkJavaBatchText). Without
# a known value the reference stays.
function Get-TcpkBatchModified {
    param([string]$Name, [string]$Modifier, $Known)
    $v = '%' + $Name + '%'
    if ($Known.ContainsKey($Name)) { $v = $Known[$Name] }
    if ($Modifier -eq 'unquoted') { return $v.Replace('"', '') }
    if ($v.IndexOf('%') -lt 0) {
        $m = [regex]::Match($Modifier, '^~(-?\d{1,5})(?:,(-?\d{1,5}))?$')
        if ($m.Success) {
            $from = [int]$m.Groups[1].Value
            if ($from -lt 0) { $from = [Math]::Max(0, $v.Length + $from) }
            $to = $v.Length
            if ($m.Groups[2].Success) {
                $n = [int]$m.Groups[2].Value
                if ($n -lt 0) { $to = $v.Length + $n } else { $to = [Math]::Min($v.Length, $from + $n) }
            }
            if ($to -le $from) { return '' }
            return $v.Substring($from, $to - $from)
        }
        $m = [regex]::Match($Modifier, '^([^~*=][^=]*)=(.*)$')
        if ($m.Success) { return [regex]::Replace($v, [regex]::Escape($m.Groups[1].Value), $m.Groups[2].Value.Replace('$', '$$'), 'IgnoreCase') }
    }
    return ('%' + $Name + ':' + $Modifier + '%')
}

# Each reading of -Text, with every combination of the values its variables can have. Returns
# [pscustomobject]@{ Values; Partial }: Partial when a bound left a combination out.
function Expand-TcpkJavaFlowText {
    param([hashtable]$Ctx, [hashtable]$State, [AllowEmptyString()][string]$Text)
    $known = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $many = @()
    $partial = $false
    foreach ($k in $State.Vars.Keys) {
        if ($Text.IndexOf($k.TrimStart('$'), [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $v = @($State.Vars[$k])
        $known[$k] = "$($v[0])"
        if ($v.Count -gt 1) { $many += $k }
        if (@($State.Wide) -contains $k) { $partial = $true }
    }
    $mods = @()
    if ($Ctx.Lang -eq 'batch') {
        $mods = @([regex]::Matches($Text, '%([^%:=\s]+):([^%]+)%'))
        if (-not $known.ContainsKey('CD') -and (Test-TcpkJavaAbsolutePath $State.Cwd)) { $known['CD'] = $State.Cwd }
    }
    $total = 1
    foreach ($k in $many) { $total = $total * @($State.Vars[$k]).Count; if ($total -gt $script:TcpkJavaFlowMaxVariants) { break } }
    if ($total -gt $script:TcpkJavaFlowMaxVariants) {
        $total = $script:TcpkJavaFlowMaxVariants
        $partial = $true
        Write-Verbose "java launch: '$($Ctx.Path)' has a command with more than $total readings, the first ones are kept"
    }
    if ($partial) { $Ctx.Cut = $true }
    $out = New-Object 'System.Collections.Generic.List[string]'
    for ($n = 0; $n -lt $total; $n++) {
        $r = $n
        foreach ($k in $many) {
            $v = @($State.Vars[$k])
            $known[$k] = "$($v[$r % $v.Count])"
            $r = [Math]::Floor($r / $v.Count)
        }
        # 'NAME:modifier' is what the reader looks up between the two percent signs.
        foreach ($m in $mods) { $known[$m.Groups[1].Value + ':' + $m.Groups[2].Value] = Get-TcpkBatchModified -Name $m.Groups[1].Value -Modifier $m.Groups[2].Value -Known $known }
        $t = ''
        if ($Ctx.Lang -eq 'ps') { $t = Resolve-TcpkJavaPsText -Text $Text -Known $known -Dir $Ctx.Dir }
        elseif ($Ctx.Lang -eq 'vbs') { $t = Resolve-TcpkJavaVbsText -Text $Text -Known $known }
        else { $t = (Resolve-TcpkBatchValue -Value $Text -ScriptPath $Ctx.Path -Known $known).Resolved }
        $Ctx.Steps += [int][Math]::Floor($t.Length / 100)
        if (-not $out.Contains($t)) { $out.Add($t) }
    }
    [pscustomobject]@{ Values = $out.ToArray(); Partial = $partial }
}

# =====================================================================================
# Following the nodes.
# =====================================================================================

function Add-TcpkJavaFlowLines {
    param([hashtable]$Ctx, $Nodes)
    foreach ($n in $Nodes) {
        if (-not $n) { continue }
        if ($n.T -eq 'cmd' -or $n.T -eq 'set') { for ($l = $n.Line; $l -le $n.End; $l++) { [void]$Ctx.Lines.Add($l) } }
        foreach ($k in 'Then', 'Else', 'Body') { if ($n[$k]) { Add-TcpkJavaFlowLines -Ctx $Ctx -Nodes $n[$k] } }
    }
}

# A way that reaches the label at -Index. It is followed (again) only when it brings something new.
function Join-TcpkJavaFlowLabel {
    param([hashtable]$Frame, [int]$Index, [hashtable]$State)
    $old = $Frame.In[$Index]
    $m = Merge-TcpkJavaFlowState -A $old -B $State
    # 'set ARGS=%ARGS% %1' in a loop gives a new value every round. After three rounds every
    # assignment of the loop has been seen, so later values of a known variable are left out.
    if ($old -and $Frame.Visits[$Index] -ge 3) {
        foreach ($k in @($m.Vars.Keys)) { if ($old.Vars.ContainsKey($k)) { $m.Vars[$k] = $old.Vars[$k] } }
    }
    $sig = @($m.Cwd, $m.Plain, $m.Open, ($null -eq $m.Must), (@($m.Must | Sort-Object) -join "`t"), (@($m.Wide | Sort-Object) -join "`t"))
    foreach ($k in @($m.Vars.Keys | Sort-Object)) { $sig += "$k=" + (@($m.Vars[$k]) -join "`t") }
    $sig = $sig -join "`n"
    if ($old -and $Frame.Sig[$Index] -ceq $sig) { return }
    $Frame.In[$Index] = $m
    $Frame.Sig[$Index] = $sig
    if (-not $Frame.Queue.Contains($Index)) { $Frame.Queue.Add($Index) }
}

# Follows -Nodes from -From. Returns the state after the last one, $null when no way gets there.
# -Depth counts calls, -Nest conditions and loops inside one another.
function Invoke-TcpkJavaFlowList {
    param([hashtable]$Ctx, [hashtable]$Frame, $Nodes, [int]$From, $State, [int]$Depth, [int]$Nest = 0)
    for ($i = $From; $i -lt $Nodes.Count; $i++) {
        $n = $Nodes[$i]
        $Ctx.Steps++
        if ($Ctx.Stopped -or $Ctx.Steps -gt $script:TcpkJavaFlowMaxSteps -or $Nest -gt ($script:TcpkJavaFlowMaxNest + 1)) {
            if (-not $Ctx.Stopped) { Write-Verbose "java launch: '$($Ctx.Path)' has more statements or nesting than is followed" }
            $Ctx.Stopped = $true
            $Ctx.Cut = $true
            [void]$Ctx.Again.Add([int]$n.Line)
            return $null
        }
        if ($n.T -eq 'cmd' -or $n.T -eq 'set') {
            Add-TcpkJavaFlowLines -Ctx $Ctx -Nodes $n
            if ($Ctx.Lang -eq 'ps') { Invoke-TcpkJavaPsCommand -Ctx $Ctx -State $State -Node $n }
            elseif ($Ctx.Lang -eq 'vbs') { Invoke-TcpkJavaVbsCommand -Ctx $Ctx -State $State -Node $n }
            else { Invoke-TcpkJavaBatchCommand -Ctx $Ctx -State $State -Node $n }
        } elseif ($n.T -eq 'if') {
            $known = $null
            if ($n.Cond) { $known = Test-TcpkBatchCondition -Ctx $Ctx -State $State -Cond $n.Cond }
            if ($null -eq $known) {
                $a = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $Frame -Nodes $n.Then -From 0 -State (Copy-TcpkJavaFlowState $State) -Depth $Depth -Nest ($Nest + 1)
                $b = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $Frame -Nodes $n.Else -From 0 -State $State -Depth $Depth -Nest ($Nest + 1)
                $State = Merge-TcpkJavaFlowState -A $b -B $a
            } else {
                $run = $n.Then
                $skip = $n.Else
                if (-not $known) { $run = $n.Else; $skip = $n.Then }
                Add-TcpkJavaFlowLines -Ctx $Ctx -Nodes $skip      # known not to run: not a lead either
                $State = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $Frame -Nodes $run -From 0 -State $State -Depth $Depth -Nest ($Nest + 1)
            }
        } elseif ($n.T -eq 'for') {
            $was = $Ctx.Same
            $Ctx.Same = "$($n.Same)"
            $a = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $Frame -Nodes $n.Body -From 0 -State (Copy-TcpkJavaFlowState $State) -Depth $Depth -Nest ($Nest + 1)
            $Ctx.Same = $was
            $State = Merge-TcpkJavaFlowState -A $State -B $a
        } elseif ($n.T -eq 'label') {
            Join-TcpkJavaFlowLabel -Frame $Frame -Index $i -State $State
            return $null
        } elseif ($n.T -eq 'goto') {
            $ix = $Ctx.Labels[$n.Name]
            if ($n.Eof -or ($null -eq $ix -and $n.Name -ieq 'eof')) { $Frame.Exit = Merge-TcpkJavaFlowState -A $Frame.Exit -B $State }
            elseif ($null -ne $ix) { Join-TcpkJavaFlowLabel -Frame $Frame -Index $ix -State $State }
            elseif ($n.Name.IndexOfAny([char[]]@('%', '!')) -ge 0) {
                foreach ($ix in @($Ctx.Labels.Values)) { Join-TcpkJavaFlowLabel -Frame $Frame -Index $ix -State (Copy-TcpkJavaFlowState $State) }
            }
            return $null      # a label that does not exist ends the script with an error
        } elseif ($n.T -eq 'exit') {
            $f = $Frame
            if ($n.Whole) { $f = $Ctx.Main }
            if ($n.Fail) { $f.Fail = Merge-TcpkJavaFlowState -A $f.Fail -B $State } else { $f.Exit = Merge-TcpkJavaFlowState -A $f.Exit -B $State }
            return $null
        } elseif ($n.T -eq 'call' -and $Depth -lt 8) {
            $list = $Ctx.Functions[$n.Name]
            $at = 0
            if ($null -eq $list -and $Ctx.Labels.ContainsKey($n.Name)) { $list = $Ctx.Nodes; $at = $Ctx.Labels[$n.Name] + 1 }
            if ($null -ne $list) {
                $f = Invoke-TcpkJavaFlowRun -Ctx $Ctx -Nodes $list -Start $at -State $State -Depth ($Depth + 1)
                $State = Merge-TcpkJavaFlowState -A $f.Exit -B $f.Fail
            }
        }
        if ($null -eq $State) { return $null }
    }
    return $State
}

# Follows a script, or one of its subroutines, to its ends. Returns the frame: Exit holds the state
# of the ways that end normally, Fail of those that end with a constant error code.
function Invoke-TcpkJavaFlowRun {
    param([hashtable]$Ctx, $Nodes, [int]$Start, [hashtable]$State, [int]$Depth = 0)
    $f = @{ Exit = $null; Fail = $null; In = @{}; Sig = @{}; Visits = @{}; Queue = (New-Object 'System.Collections.Generic.List[int]') }
    if ($Depth -eq 0) { $Ctx.Main = $f }
    $s = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $f -Nodes $Nodes -From $Start -State $State -Depth $Depth
    $f.Exit = Merge-TcpkJavaFlowState -A $f.Exit -B $s
    while ($f.Queue.Count -gt 0 -and -not $Ctx.Stopped) {
        $f.Queue.Sort()      # in file order, so a label is mostly reached once by all its gotos
        $ix = $f.Queue[0]
        $f.Queue.RemoveAt(0)
        $f.Visits[$ix] = 1 + [int]$f.Visits[$ix]
        $s = Invoke-TcpkJavaFlowList -Ctx $Ctx -Frame $f -Nodes $Nodes -From ($ix + 1) -State (Copy-TcpkJavaFlowState $f.In[$ix]) -Depth $Depth
        $f.Exit = Merge-TcpkJavaFlowState -A $f.Exit -B $s
    }
    return $f
}

# =====================================================================================
# What one command line gives the JVM.
# =====================================================================================

# One command line. Returns [pscustomobject]@{ Kind; Options; Base }: Kind is 'launch' (it starts a
# JVM, or passes JVM options to what does), 'store' or 'none'. Base is the directory it starts in.
function Read-TcpkJavaCommand {
    param([object[]]$Tokens, [AllowEmptyString()][string]$Cwd, [int]$Line, [string]$Lang = 'batch')
    $res = [pscustomobject]@{ Kind = 'none'; Options = @(); Base = $Cwd }
    $t = @($Tokens | Where-Object { $_ -and $_.Text })
    $leaf = ''
    $i = 0
    $joins = $false
    while ($i -lt $t.Count) {
        $leaf = [regex]::Replace($t[$i].Text, '^.*[\\/](?=[^\\/])', '').ToLowerInvariant()
        $leaf = [regex]::Replace($leaf, '\.exe$', '')
        $i++
        if ($leaf -eq 'start-process' -or $leaf -eq 'saps') { $joins = $true }
        if (@('call', '&', '.', 'start-process', 'saps', '-filepath') -contains $leaf) { continue }
        if ($leaf -eq 'start') {
            if ($Lang -eq 'batch' -and $i -lt $t.Count -and $t[$i].Quoted) { $i++ }      # the window title
            while ($i -lt $t.Count -and $t[$i].Text.StartsWith('/')) {
                $m = [regex]::Match($t[$i].Text, '^(?i)/d(.*)$')
                $i++
                if (-not $m.Success) { continue }
                $to = $m.Groups[1].Value
                if (-not $to -and $i -lt $t.Count) { $to = $t[$i].Text; $i++ }
                $res.Base = Join-TcpkJavaCwd -Cwd $Cwd -Path $to
            }
            continue
        }
        if ($leaf -eq 'cmd') { while ($i -lt $t.Count -and $t[$i].Text.StartsWith('/')) { $i++ }; continue }
        break
    }
    if ($script:TcpkJavaTextCommands -contains $leaf) { return $res }
    if ($Lang -eq 'ps') {
        for ($n = 0; $n -lt $t.Count - 1; $n++) {
            if ($t[$n].Text -ieq '-WorkingDirectory') { $res.Base = Join-TcpkJavaCwd -Cwd $Cwd -Path $t[$n + 1].Text }
        }
    }
    # Start-Process puts its arguments on one command line without quoting them again.
    if ($joins) { $t = @($t | Select-Object -First $i) + @($t | Select-Object -Skip $i | ForEach-Object { Split-TcpkJavaCommandLine -Text $_.Text }) }
    $res.Options = @(ConvertFrom-TcpkJavaTokens -Tokens $t -Base $res.Base -Line $Line)
    # //IS// and //US// install and update a procrun service.
    $stores = ($script:TcpkJavaStoreCommands -contains $leaf -or @($t | Where-Object { [regex]::IsMatch($_.Text, '^(?i)//[IU]S//') }).Count)
    if ($stores) { if ($res.Options.Count) { $res.Kind = 'store' }; return $res }
    if ($res.Options.Count) { $res.Kind = 'launch'; return $res }
    if ($leaf -ne 'java' -and $leaf -ne 'javaw') { return $res }
    # 'java -version' tests for a JVM and runs nothing.
    if (@($t | Select-Object -Skip $i | Where-Object { -not [regex]::IsMatch($_.Text, '^(?i)--?(?:version|showversion|help|[?hx])$') }).Count) { $res.Kind = 'launch' }
    return $res
}

function Get-TcpkJavaOptionKey { param($Option) return "$($Option.Type)|$($Option.Value)|$($Option.Literal)|$($Option.Base)" }

# Adds the options of one reading to Ctx.Found and returns their keys. An option written in a 'set'
# keeps the line of that 'set'.
function Add-TcpkJavaFoundOptions {
    param([hashtable]$Ctx, [object[]]$Options)
    foreach ($o in @($Options)) {
        if (-not $o) { continue }
        $k = Get-TcpkJavaOptionKey $o
        $k
        if ($Ctx.Found.Contains($k)) {
            if (-not $o.Doubt) { $Ctx.Found[$k].Doubt = '' }
            continue
        }
        foreach ($v in @($o.Value, $o.Literal)) {
            if (-not $v) { continue }
            [void]$Ctx.Used.Add("$($o.Type)|$v")
            if ($Ctx.SetLine.ContainsKey("$($o.Type)|$v")) { $o.Line = $Ctx.SetLine["$($o.Type)|$v"] }
        }
        $Ctx.Found[$k] = $o
    }
}

# One command node, in all its readings (token lists). A JVM started by it also reads
# JAVA_TOOL_OPTIONS, and CLASSPATH when the command line has no class path.
function Add-TcpkJavaFlowCommand {
    param([hashtable]$Ctx, [hashtable]$State, [object[]]$Readings, [bool]$Partial, [int]$Line)
    $all = $null
    $base = $State.Cwd
    $starts = $false
    $hasPath = $false
    $both = { param($A, $B) if ($null -eq $A) { return , @($B) }; return , @($A | Where-Object { @($B) -ccontains $_ }) }
    foreach ($rd in @($Readings)) {
        $r = Read-TcpkJavaCommand -Tokens $rd.Tokens -Cwd $State.Cwd -Line $Line -Lang $Ctx.Lang
        if ($r.Kind -eq 'store') { foreach ($o in $r.Options) { $o.Doubt = $script:TcpkJavaDoubtStored; $Ctx.Leads.Add($o) } }
        if ($r.Kind -ne 'launch') { $all = @(); continue }
        $starts = $true
        $base = $r.Base
        if (@($r.Options | Where-Object { $_.Type -eq 'jar' }).Count) { $hasPath = $true }
        $all = & $both $all @(Add-TcpkJavaFoundOptions -Ctx $Ctx -Options $r.Options)
    }
    if (-not $starts) { return }
    if ($Partial) { $all = @() }
    foreach ($name in 'JAVA_TOOL_OPTIONS', 'CLASSPATH') {
        if ($name -eq 'CLASSPATH' -and $hasPath) { continue }
        $env2 = $null
        foreach ($v in @(Get-TcpkJavaFlowValues -State $State -Name $name)) {
            $o = @(ConvertFrom-TcpkJavaEnvValue -Name $name -Value $v -Base $base -Line $Line)
            $env2 = & $both $env2 @(Add-TcpkJavaFoundOptions -Ctx $Ctx -Options $o)
        }
        if ($env2) { $all = @($all) + @($env2) }
    }
    # A way that had not started a JVM yet has passed exactly these options; any other way has
    # passed them on top of its earlier ones.
    if (-not $State.Plain) { $all = @(@($State.Must) + @($all) | Where-Object { $_ } | Select-Object -Unique) }
    $State.Must = @($all)
    $State.Plain = $false
}

# The items in the value of an environment variable: JVM options, or the entries of CLASSPATH.
function ConvertFrom-TcpkJavaEnvValue {
    param([string]$Name, [AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$Base = '', [int]$Line = 0)
    if ($Name -ieq 'CLASSPATH') { ConvertFrom-TcpkJavaClassPath -Value $Value -Base $Base -Line $Line; return }
    ConvertFrom-TcpkJavaTokens -Tokens @(Split-TcpkJavaCommandLine -Text $Value -SingleQuote:($script:TcpkJavaEnvNames -contains $Name)) -Base $Base -Line $Line
}

# Remembers the options in a value the script assigns, for their line and for the case that no
# command uses the variable.
function Add-TcpkJavaFlowAssignment {
    param([hashtable]$Ctx, [hashtable]$State, [string]$Name, [string[]]$Values, [int]$Line, [switch]$Persistent)
    foreach ($v in @($Values)) {
        if ($Name -ine 'CLASSPATH' -and -not [regex]::IsMatch("$v", $script:TcpkJavaOptionRx)) { continue }
        foreach ($o in @(ConvertFrom-TcpkJavaEnvValue -Name $Name -Value $v -Base $State.Cwd -Line $Line)) {
            if (-not $o) { continue }
            foreach ($x in @($o.Value, $o.Literal)) {
                if ($x -and -not $Persistent -and -not $Ctx.SetLine.ContainsKey("$($o.Type)|$x")) { $Ctx.SetLine["$($o.Type)|$x"] = $Line }
            }
            if ($Persistent) { $o.Doubt = $script:TcpkJavaDoubtStored; $Ctx.Leads.Add($o); continue }
            $o.Doubt = Get-TcpkJavaEnvDoubt -Name $Name
            if (-not $o.Doubt) { $o.Doubt = "the option is in the variable $Name, which no java command found in the script uses" }
            $Ctx.Assigned.Add($o)
        }
    }
}

# The options of a whole script. -Lines is the text the fallback reads: comments already blanked.
function Get-TcpkJavaFlowOptions {
    param([hashtable]$Ctx, [string[]]$Lines)
    $f = Invoke-TcpkJavaFlowRun -Ctx $Ctx -Nodes $Ctx.Nodes -Start 0 -State (New-TcpkJavaFlowState -Lang $Ctx.Lang)
    # A way that ends with an error code is not how the application runs, unless all do.
    $end = $f.Exit
    if ($null -eq $end -or $null -eq $end.Must) { $end = Merge-TcpkJavaFlowState -A $f.Exit -B $f.Fail }
    # When a part was not read, a way through the script can be missing or a block end misplaced.
    $must = @()
    if ($Ctx.Again.Count) { $Ctx.Cut = $true } elseif ($end) { $must = @($end.Must) }
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in @($Ctx.Found.Keys)) {
        $o = $Ctx.Found[$k]
        if ($must -cnotcontains $k) { $o.Doubt = $script:TcpkJavaDoubtBranch }
        $out.Add($o)
    }
    $seen = @{}
    foreach ($o in @($Ctx.Assigned.ToArray()) + @($Ctx.Leads.ToArray())) {
        if (-not $o -or $Ctx.Used.Contains("$($o.Type)|$($o.Value)") -or $seen.ContainsKey("$($o.Type)|$($o.Value)")) { continue }
        $seen["$($o.Type)|$($o.Value)"] = 1
        $out.Add($o)
    }
    # Option text on a line nothing above has read: code no way leads to, or a construct the front
    # end does not know. It is kept as a lead, so a reading error never looks like a clean script.
    $fresh = New-TcpkJavaFlowState -Lang $Ctx.Lang
    for ($n = 1; $n -le $Lines.Count; $n++) {
        $text = $Lines[$n - 1]
        if (($Ctx.Lines.Contains($n) -and -not $Ctx.Again.Contains($n)) -or -not [regex]::IsMatch($text, $script:TcpkJavaOptionRx)) { continue }
        # VBScript: the argument list without the method in front of it.
        if ($Ctx.Lang -eq 'vbs' -and $text.IndexOf('"') -ge 0) { $text = $text.Substring($text.IndexOf('"')).Trim().TrimEnd(')') }
        foreach ($v in (Expand-TcpkJavaFlowText -Ctx $Ctx -State $fresh -Text $text).Values) {
            foreach ($o in @(ConvertFrom-TcpkJavaTokens -Tokens @(Split-TcpkJavaCommandLine -Text $v -PowerShell:($Ctx.Lang -eq 'ps')) -Line $n)) {
                if (-not $o -or $o.Type -eq 'jar' -or $Ctx.Used.Contains("$($o.Type)|$($o.Value)")) { continue }
                $o.Doubt = $script:TcpkJavaDoubtLost
                $out.Add($o)
            }
        }
    }
    if ($Ctx.Cut) { $out.Add((New-TcpkJavaOption -Type 'none' -Value '' -Base '' -Line 0 -Dropped 1)) }
    return $out.ToArray()
}

function New-TcpkJavaFlowContext {
    param([string]$Lang, [string]$Path)
    @{
        Lang = $Lang; Path = $Path; Dir = (Get-TcpkScriptDir -ScriptPath $Path)
        Nodes = (New-Object 'System.Collections.Generic.List[object]'); Labels = @{}; Functions = @{}; Main = $null
        Steps = 0; Stopped = $false; Cut = $false; Same = ''
        Lines = (New-Object 'System.Collections.Generic.HashSet[int]')                 # read, or known not to run
        Again = (New-Object 'System.Collections.Generic.HashSet[int]')                 # of those, not read to the end
        Found = (New-Object System.Collections.Specialized.OrderedDictionary)          # key -> option a JVM start passes
        Used = (New-Object 'System.Collections.Generic.HashSet[string]')               # 'type|value' of those
        SetLine = @{}                                                                  # 'type|value' -> line of the 'set'
        Assigned = (New-Object 'System.Collections.Generic.List[object]')
        Leads = (New-Object 'System.Collections.Generic.List[object]')
    }
}

# =====================================================================================
# .bat / .cmd
# =====================================================================================

# The reader works on $P = @{ S text; I position; L line; N nesting; Again lines not read to their
# end } and adds nodes to the list -Out.
function Skip-TcpkBatchBlank {
    param([hashtable]$P)
    $m = $script:TcpkBatchBlankRx.Match($P.S, $P.I)
    if (-not $m.Success) { return }
    $P.I += $m.Length
    $P.L += ($m.Value.Split("`n").Count - 1)
}

# Statements up to the ')' that closes the block (-Depth above 0) or the end of the text.
function Read-TcpkBatchBlock {
    param([hashtable]$P, [int]$Depth, $Out)
    while ($P.I -lt $P.S.Length) {
        $c = $P.S[$P.I]
        if ($c -eq "`n") { $P.L++ }
        if ([char]::IsWhiteSpace($c) -or '@&|'.IndexOf($c) -ge 0) { $P.I++; continue }
        if ($c -eq ')') { $P.I++; if ($Depth -gt 0) { return }; continue }
        $at = $P.I
        Read-TcpkBatchSequence -P $P -Depth $Depth -Out $Out
        if ($P.I -eq $at) { $P.I++ }
    }
}

# The commands of one line, separated by '&'.
function Read-TcpkBatchSequence {
    param([hashtable]$P, [int]$Depth, $Out)
    while ($true) {
        Read-TcpkBatchChain -P $P -Depth $Depth -Out $Out
        Skip-TcpkBatchBlank -P $P
        if ($P.I -ge $P.S.Length -or $P.S[$P.I] -ne '&') { return }
        $P.I++
    }
}

# 'a && b', 'a || b' and 'a | b'. What follows '&&' or '||' depends on how the command before ended.
function Read-TcpkBatchChain {
    param([hashtable]$P, [int]$Depth, $Out)
    while ($true) {
        Skip-TcpkBatchBlank -P $P
        if ($P.I -ge $P.S.Length -or "`r`n&|".IndexOf($P.S[$P.I]) -ge 0 -or ($P.S[$P.I] -eq ')' -and $Depth -gt 0)) { return }
        Read-TcpkBatchCommand -P $P -Depth $Depth -Out $Out
        Skip-TcpkBatchBlank -P $P
        $m = $script:TcpkBatchOpRx.Match($P.S, $P.I)
        if (-not $m.Success) { return }
        $P.I += $m.Length
        if ($m.Value -eq '|') { continue }
        $line = $P.L
        $body = New-Object 'System.Collections.Generic.List[object]'
        if (-not (Enter-TcpkBatchNest -P $P)) { return }
        Read-TcpkBatchChain -P $P -Depth $Depth -Out $body
        $P.N--
        $Out.Add(@{ T = 'if'; Line = $line; Cond = ''; Then = $body; Else = @() })
        return
    }
}

# $false, and the rest of the line skipped, when the text is nested deeper than is followed. Options
# on such a line are found by the fallback in Get-TcpkJavaFlowOptions.
function Enter-TcpkBatchNest {
    param([hashtable]$P)
    if ($P.N -lt $script:TcpkJavaFlowMaxNest) { $P.N++; return $true }
    Write-Verbose "java launch: line $($P.L) is nested too deeply and is not followed"
    [void]$P.Again.Add([int]$P.L)
    $P.I = $P.S.IndexOf("`n", $P.I)
    if ($P.I -lt 0) { $P.I = $P.S.Length }
    return $false
}

# The body of if, else and for: a block in parentheses, or the rest of the line.
function Read-TcpkBatchBody {
    param([hashtable]$P, [int]$Depth, $Out)
    Skip-TcpkBatchBlank -P $P
    if (-not (Enter-TcpkBatchNest -P $P)) { return }
    if ($P.I -lt $P.S.Length -and $P.S[$P.I] -eq '(') { Read-TcpkBatchCommand -P $P -Depth $Depth -Out $Out }
    else { Read-TcpkBatchSequence -P $P -Depth $Depth -Out $Out }
    $P.N--
}

function Read-TcpkBatchCommand {
    param([hashtable]$P, [int]$Depth, $Out)
    $s = $P.S
    $line = $P.L
    if ($s[$P.I] -eq '(' -and $Depth -lt 40) {
        $P.I++
        Read-TcpkBatchBlock -P $P -Depth ($Depth + 1) -Out $Out
        $m = $script:TcpkBatchRedirectRx.Match($s, $P.I)
        if ($m.Success) { $P.I += $m.Length }
        return
    }
    if ($s[$P.I] -eq '(') { [void]$P.Again.Add([int]$line) }      # too deep: read as if the block were not there
    $eol = $s.IndexOf("`n", $P.I)
    if ($eol -lt 0) { $eol = $s.Length }
    $rest = $s.Substring($P.I, $eol - $P.I).TrimEnd("`r")
    if ($rest.StartsWith(':')) {
        $m = [regex]::Match($rest, '^:\s*([^\s:+&|<>()]+)')
        if ($m.Success -and $Depth -eq 0) { $Out.Add(@{ T = 'label'; Line = $line; Name = $m.Groups[1].Value }) }
        $P.I = $eol
        return
    }
    if ([regex]::IsMatch($rest, '^(?i)rem(?:[\s.]|$)')) { $P.I = $eol; return }

    if ([regex]::IsMatch($rest, '^(?i)if\s')) {
        $m = [regex]::Match($rest, $script:TcpkBatchIfRx)
        $cond = ''
        if ($m.Success) { $cond = $m.Value; $P.I += $m.Length } else { $P.I += 2 }
        $then = New-Object 'System.Collections.Generic.List[object]'
        $else = New-Object 'System.Collections.Generic.List[object]'
        Read-TcpkBatchBody -P $P -Depth $Depth -Out $then
        $m = $script:TcpkBatchElseRx.Match($s, $P.I)
        if ($m.Success) { $P.I += $m.Length; Read-TcpkBatchBody -P $P -Depth $Depth -Out $else }
        $Out.Add(@{ T = 'if'; Line = $line; Cond = $cond; Then = $then; Else = $else })
        return
    }
    $m = [regex]::Match($rest, $script:TcpkBatchForRx)
    if ($m.Success) {
        $P.I += $m.Length
        # for /f ... in ('command') runs that command.
        $x = [regex]::Match($m.Value, '^(?i)for\s+/f\s.*\sin\s*\(\s*([''`])(.+)\1\s*\)\s*do\s+$')
        if ($x.Success) {
            Read-TcpkBatchBlock -P @{ S = [regex]::Replace($x.Groups[2].Value, '\^(.)', '$1'); I = 0; L = $line; N = $P.N; Again = $P.Again } -Depth 0 -Out $Out
        }
        $x = [regex]::Match($m.Value, '(?i)\sin\s*\(\s*"?%([^%:]+)%"?\s*\)')
        $body = New-Object 'System.Collections.Generic.List[object]'
        Read-TcpkBatchBody -P $P -Depth $Depth -Out $body
        $Out.Add(@{ T = 'for'; Line = $line; Body = $body; Same = $x.Groups[1].Value })
        return
    }

    $text = New-Object System.Text.StringBuilder
    $raw = New-Object System.Text.StringBuilder
    while ($P.I -lt $s.Length) {
        $m = $script:TcpkBatchPieceRx.Match($s, $P.I)
        if (-not $m.Success -or ($m.Groups['p'].Success -and $Depth -gt 0)) { break }
        $P.I += $m.Length
        if ($m.Groups['n'].Success) { $P.L++; continue }
        if ($m.Groups['e'].Success) { [void]$text.Append($m.Groups['e'].Value); [void]$raw.Append($m.Value); continue }
        if ($m.Groups['r'].Success) {
            # '2>' : the digit before the sign is the handle, not an argument.
            if ([regex]::IsMatch($text.ToString(), '(?:^|\s)\d$')) { $text.Length--; $raw.Length-- }
            continue
        }
        [void]$text.Append($m.Value)
        [void]$raw.Append($m.Value)
    }
    $t = $text.ToString().Trim()
    if (-not $t) { return }
    $m = [regex]::Match($t, '^(?i)goto(\s*:\s*|\s+)(\S+)')
    if ($m.Success) {
        $name = $m.Groups[2].Value
        $Out.Add(@{ T = 'goto'; Line = $line; Name = $name; Eof = ($name -ieq 'eof' -and $m.Groups[1].Value.Contains(':')) })
        return
    }
    $m = [regex]::Match($t, '^(?i)exit(?=[\s/]|$)\s*(/b)?\s*(\S*)')
    if ($m.Success) {
        $Out.Add(@{ T = 'exit'; Line = $line; Whole = (-not $m.Groups[1].Success); Fail = [regex]::IsMatch($m.Groups[2].Value, '^-?[1-9]\d*$') })
        return
    }
    $m = [regex]::Match($t, '^(?i)call\s+:([^\s&|<>()]+)')
    $node = @{ T = 'cmd'; Line = $line; End = $P.L; Text = $t; Raw = $raw.ToString() }
    if (-not $m.Success -or [regex]::IsMatch($t, $script:TcpkJavaOptionRx)) { $Out.Add($node) }
    if ($m.Success) { $Out.Add(@{ T = 'call'; Line = $line; Name = $m.Groups[1].Value }) }
}

# A batch condition on what the script itself has set: $true, $false, or $null when the text does
# not decide it (an inherited variable, an argument, exist, errorlevel).
function Test-TcpkBatchCondition {
    param([hashtable]$Ctx, [hashtable]$State, [string]$Cond)
    if ($State.Open) { return $null }
    $m = [regex]::Match($Cond, '^(?i)if\s+(/i\s+)?(not\s+)?(.*?)\s*$')
    $body = $m.Groups[3].Value
    $refs = '%~\w*\d|%[\d*]|%[^%]*%|![^!]*!'      # what is not known inside a value
    $votes = @()
    $d = [regex]::Match($body, '^(?i)defined\s+(\S+)$')
    $c = [regex]::Match($body, '^("[^"]*"|[^\s=]+)\s*==\s*("[^"]*"|\S+)$')
    if ($d.Success) {
        if (-not $State.Vars.ContainsKey($d.Groups[1].Value)) { return $null }
        $votes = @(foreach ($v in @($State.Vars[$d.Groups[1].Value])) {
            if (-not $v) { 'no' } elseif ([regex]::Replace($v, $refs, '')) { 'yes' } else { '?' }
        })
    } elseif ($c.Success) {
        # Both sides in one text, so a variable has the same value on both.
        $e = Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text ($c.Groups[1].Value + "`n" + $c.Groups[2].Value)
        if ($e.Partial) { return $null }
        $votes = @(foreach ($v in $e.Values) {
            $l, $r = $v.Split("`n")
            if ("$l$r".IndexOfAny([char[]]@('%', '!')) -lt 0) {
                $same = ($l -ceq $r)
                if ($m.Groups[1].Success) { $same = ($l -ieq $r) }
                if ($same) { 'yes' } else { 'no' }
            } elseif (($l -eq '""' -and [regex]::Replace($r, $refs, '').Trim('"')) -or ($r -eq '""' -and [regex]::Replace($l, $refs, '').Trim('"'))) { 'no' }
            else { '?' }
        })
    }
    $votes = @($votes | Select-Object -Unique)
    if ($votes.Count -ne 1 -or $votes[0] -eq '?') { return $null }
    return (($votes[0] -eq 'yes') -ne $m.Groups[2].Success)
}

function Invoke-TcpkJavaBatchCommand {
    param([hashtable]$Ctx, [hashtable]$State, [hashtable]$Node)
    $t = $Node.Text
    if ([regex]::IsMatch($t, '^(?i)(?:echo|title)(?![A-Za-z0-9_\-])')) { return }
    if ([regex]::IsMatch($t, '^(?i)setx?(?=[\s"])')) {
        $m = [regex]::Match($t, '^(?i)set\s+"?/[ap]\s+"?([^=+*/%&^|<>!~"-]+?)\s*[-+*/%&^|]?=')
        if ($m.Success) { Set-TcpkJavaFlowValue -State $State -Name $m.Groups[1].Value -Values @('%run-time-value%'); return }
        foreach ($a in @(ConvertFrom-TcpkBatchEnvText -Text $Node.Raw -ScriptPath $Ctx.Path)) {
            if (-not $a) { continue }
            # for %%i in ("%HOME%") do set HOME=%%~fi only makes the path canonical.
            if ($Ctx.Same -and $a.Name -ieq $Ctx.Same -and [regex]::IsMatch($a.Value, '^%%~f\w$')) { continue }
            $v = [regex]::Replace($a.Value, '%%(?:~[A-Za-z]*(?=[A-Za-z]))?\S', '%for-variable%')
            $e = Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text $v
            $process = ($a.Scope -eq 'process')
            if ($process) {
                Set-TcpkJavaFlowValue -State $State -Name $a.Name -Values $e.Values
                if ($e.Partial) { $State.Wide = @($State.Wide) + @($a.Name) }
            }
            Add-TcpkJavaFlowAssignment -Ctx $Ctx -State $State -Name $a.Name -Values $e.Values -Line $Node.Line -Persistent:(-not $process)
        }
        return
    }
    $m = [regex]::Match($t, '^(?i)(?:cd|chdir|pushd)(?![A-Za-z0-9_\-])\s*(?:/d\s+)?(.*)$')
    if ($m.Success) {
        if (-not $m.Groups[1].Value.Trim()) { return }      # 'cd' alone prints the directory
        $to = @((Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text $m.Groups[1].Value.Trim().Trim('"')).Values)
        if ($to.Count -eq 1 -and $to[0]) { $State.Cwd = Join-TcpkJavaCwd -Cwd $State.Cwd -Path $to[0] } else { $State.Cwd = '' }
        return
    }
    if ([regex]::IsMatch($t, '^(?i)popd\b')) { $State.Cwd = ''; return }
    $e = Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text $t
    Add-TcpkJavaFlowCommand -Ctx $Ctx -State $State -Partial $e.Partial -Line $Node.Line `
        -Readings @($e.Values | ForEach-Object { @{ Tokens = @(Split-TcpkJavaCommandLine -Text $_) } })
    # A called script can set or clear any variable, so nothing is decided from them after it.
    if ([regex]::IsMatch($t, '^(?i)call\s') -and -not [regex]::IsMatch($e.Values[0], '(?i)^call\s+(?::|"?[^"]*\.exe\b)')) { $State.Open = $true }
}

function ConvertFrom-TcpkJavaBatchText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$ScriptPath)
    if (-not (Test-TcpkJavaScriptText -Text $Text)) { return }
    $ctx = New-TcpkJavaFlowContext -Lang 'batch' -Path $ScriptPath
    # cmd replaces variables before it looks at quotes, this reader does it after. The quote in
    # 'set JAVA_HOME=%JAVA_HOME:"=%' must not pair with the next one in the line.
    $Text = [regex]::Replace($Text, '%([^%:=\s]+):"=%', '%$1:unquoted%')
    Read-TcpkBatchBlock -P @{ S = $Text; I = 0; L = 1; N = 0; Again = $ctx.Again } -Depth 0 -Out $ctx.Nodes
    for ($i = 0; $i -lt $ctx.Nodes.Count; $i++) {
        $n = $ctx.Nodes[$i]
        if ($n.T -eq 'label' -and -not $ctx.Labels.ContainsKey($n.Name)) { $ctx.Labels[$n.Name] = $i }
    }
    $lines = @($Text -split "`r?`n" | ForEach-Object { if ([regex]::IsMatch($_, '^(?i)[\s@(]*(?::|(?:rem|echo|title)(?![A-Za-z0-9_\-]))')) { '' } else { $_ } })
    Get-TcpkJavaFlowOptions -Ctx $ctx -Lines $lines
}

# Most scripts of an installation have nothing to do with a JVM; those are not followed at all.
function Test-TcpkJavaScriptText {
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not $Text) { return $false }
    return [regex]::IsMatch($Text, '(?i)-Djava\.library\.path=|-agent(?:path|lib):|-javaagent:|-jar\b|-cp\b|class-?path')
}

# =====================================================================================
# .ps1
# =====================================================================================

# $PSScriptRoot, $env:NAME and the script's own variables replaced in PowerShell source text. A
# value is 'S' + string content or 'T' + source text (an array, or something computed). Inside a
# double-quoted string the content is put in as it is, elsewhere as a quoted string, so the result
# splits into the same arguments. Anything else keeps its '$' and is reported as unresolved.
function Resolve-TcpkJavaPsText {
    param([AllowEmptyString()][string]$Text, $Known, [string]$Dir)
    $value = {
        param([string]$Name)
        if ($Name -ieq 'PSScriptRoot') { return "S$Dir" }
        if ($Name -like 'env:*') {
            $n = $Name.Substring(4)
            if ($Known.ContainsKey($n)) { return $Known[$n] }
            return "S%$n%"
        }
        if ($Known.ContainsKey('$' + $Name)) { return $Known['$' + $Name] }
        return 'T$' + $Name
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($m in [regex]::Matches($Text, '''(?:[^'']|'''')*''|"(?:[^"`]|`[\s\S]|"")*"|[^''"]+|[''"]')) {
        $p = $m.Value
        if ($p.StartsWith("'")) { [void]$sb.Append($p); continue }
        $quoted = ($p.Length -gt 1 -and $p.StartsWith('"'))
        $pos = 0
        $rx = '(?<![\w$@])[$@](?:\{([^}]+)\}|((?:env:)?(?>\w+)))(?![\[(]|\.\w)'
        if ($quoted) { $rx = '(?<!`)\$(?:\{([^}]+)\}|((?:env:)?\w+))' }
        foreach ($v in [regex]::Matches($p, $rx, 'IgnoreCase')) {
            [void]$sb.Append($p.Substring($pos, $v.Index - $pos))
            $pos = $v.Index + $v.Length
            $x = & $value ($v.Groups[1].Value + $v.Groups[2].Value)
            $c = $x.Substring(1)
            if ($quoted) {
                if ($x[0] -eq 'T' -and -not $c.StartsWith('$')) { $c = @(Split-TcpkJavaCommandLine -Text $c -PowerShell | ForEach-Object { $_.Text } | Where-Object { $_ -ne '@' }) -join ' ' }
                [void]$sb.Append($c.Replace('"', '""'))
            } elseif ($x[0] -eq 'S') { [void]$sb.Append('"' + $c.Replace('"', '""') + '"') }
            else { [void]$sb.Append($c) }
        }
        [void]$sb.Append($p.Substring($pos))
    }
    # '-jar', (Join-Path $PSScriptRoot 'app.jar'): the call is one argument.
    $one = '(''[^'']*''|"[^"$]*"|[^\s''"()$]+)'
    return [regex]::Replace($sb.ToString(), "(?i)\(\s*Join-Path\s+(?:-Path\s+)?$one\s+(?:-ChildPath\s+)?$one\s*\)", {
        param($j)
        '"' + $j.Groups[1].Value.Trim('"', "'").TrimEnd('\', '/') + '\' + $j.Groups[2].Value.Trim('"', "'") + '"'
    })
}

# The value of an expression whose variables are already replaced, in the 'S' / 'T' form.
function ConvertTo-TcpkJavaPsValue {
    param([AllowEmptyString()][string]$Text, [string]$Dir)
    $tok = $null
    $err = $null
    try {
        $safe = ConvertTo-TcpkPwshParseSafeText -Text $Text
        $st = @([System.Management.Automation.Language.Parser]::ParseInput($safe.Text, [ref]$tok, [ref]$err).EndBlock.Statements)
        # A using statement PowerShell refuses is a parse error of the text, as before blanking.
        if ($st.Count -eq 1 -and -not $err.Count -and -not @($safe.Rejected | Where-Object { $_ }).Count) {
            $r = Resolve-TcpkPsLauncherExpr -Ast (Get-TcpkPsRhsExpression $st[0]) -ScriptDir $Dir -Known $null
            if ($r.Ok) { return "S$($r.Value)" }
        }
    } catch { Write-Verbose "java launch: expression not parsed: $($_.Exception.Message)" }
    return "T$Text"
}

function Invoke-TcpkJavaPsCommand {
    param([hashtable]$Ctx, [hashtable]$State, [hashtable]$Node)
    $e = Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text $Node.Text
    if ($Node.T -eq 'set') {
        $new = @($e.Values | ForEach-Object { ConvertTo-TcpkJavaPsValue -Text $_ -Dir $Ctx.Dir })
        if ($Node.Append) {
            $old = @(Get-TcpkJavaInheritedValue -Lang 'ps' -Name $Node.Name)
            if ($State.Vars.ContainsKey($Node.Name)) { $old = @($State.Vars[$Node.Name]) }
            $new = @(foreach ($a in $old) { foreach ($b in $new) {
                if ($a[0] -eq 'S' -and $b[0] -eq 'S') { $a + $b.Substring(1) }
                else {
                    $x = foreach ($y in $a, $b) { if ($y[0] -eq 'S') { '"' + $y.Substring(1).Replace('"', '""') + '"' } else { $y.Substring(1) } }
                    'T' + ($x -join ', ')
                }
            } })
        }
        Set-TcpkJavaFlowValue -State $State -Name $Node.Name -Values $new
        if ($e.Partial) { $State.Wide = @($State.Wide) + @($Node.Name) }
        Add-TcpkJavaPsAssignment -Ctx $Ctx -State $State -Name $Node.Name -Values $new -Line $Node.Line
        return
    }
    if ($Node.Text.IndexOf('SetEnvironmentVariable', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
        [regex]::IsMatch($Node.Text, '^(?i)(?:Set-Item|New-Item|si|ni)\s.*env:')) {
        foreach ($a in @(ConvertFrom-TcpkPsEnvText -Text $e.Values[0] -ScriptPath $Ctx.Path)) {
            if (-not $a) { continue }
            $v = "S$($a.Resolved)"
            if ($a.Computed) { $v = "T$($a.Value)" }
            if ($a.Scope -eq 'process') { Set-TcpkJavaFlowValue -State $State -Name $a.Name -Values @($v) }
            Add-TcpkJavaPsAssignment -Ctx $Ctx -State $State -Name $a.Name -Values @($v) -Line $Node.Line -Persistent:($a.Scope -ne 'process')
        }
        return
    }
    $m = [regex]::Match($e.Values[0], '^(?i)(?:Set-Location|Push-Location|cd|chdir|sl|pushd)\s+(?:-(?:Literal)?Path\s+)?(.+)$')
    if ($m.Success) {
        $to = ConvertTo-TcpkJavaPsValue -Text $m.Groups[1].Value -Dir $Ctx.Dir
        if ($e.Values.Count -eq 1) { $State.Cwd = Join-TcpkJavaCwd -Cwd $State.Cwd -Path $to.Substring(1) } else { $State.Cwd = '' }
        return
    }
    if ([regex]::IsMatch($Node.Text, '^(?i)(?:Pop-Location|popd)\b')) { $State.Cwd = ''; return }
    Add-TcpkJavaFlowCommand -Ctx $Ctx -State $State -Partial $e.Partial -Line $Node.Line `
        -Readings @($e.Values | ForEach-Object { @{ Tokens = @(Split-TcpkJavaCommandLine -Text $_ -PowerShell) } })
}

# An array of arguments is source text, so it is put on one command line before it is read.
function Add-TcpkJavaPsAssignment {
    param([hashtable]$Ctx, [hashtable]$State, [string]$Name, [string[]]$Values, [int]$Line, [switch]$Persistent)
    $plain = @(foreach ($v in $Values) {
        $c = $v.Substring(1)
        if ($v[0] -eq 'T') { $c = @(Split-TcpkJavaCommandLine -Text $c -PowerShell | ForEach-Object { '"' + $_.Text + '"' }) -join ' ' }
        $c
    })
    Add-TcpkJavaFlowAssignment -Ctx $Ctx -State $State -Name $Name -Values $plain -Line $Line -Persistent:$Persistent
}

# Nodes from the statements of a parse tree. -Src is the source text with its comments blanked.
function ConvertTo-TcpkPsNodes {
    param($Statements, [string]$Src, [hashtable]$Functions, $Out)
    $ns = 'System.Management.Automation.Language.'
    $sub = {
        param($List)
        $l = New-Object 'System.Collections.Generic.List[object]'
        if ($List) { ConvertTo-TcpkPsNodes -Statements $List -Src $Src -Functions $Functions -Out $l }
        return , $l
    }
    $text = { param($A) [regex]::Replace($Src.Substring($A.Extent.StartOffset, $A.Extent.EndOffset - $A.Extent.StartOffset), '`\r?\n', ' ').Trim() }
    foreach ($st in @($Statements)) {
        if (-not $st) { continue }
        $kind = $st.GetType().FullName.Replace($ns, '')
        $line = [int]$st.Extent.StartLineNumber
        $end = [int]$st.Extent.EndLineNumber
        if ($kind -eq 'IfStatementAst' -or $kind -eq 'SwitchStatementAst') {
            $else = New-Object 'System.Collections.Generic.List[object]'
            $last = $st.ElseClause
            if ($kind -eq 'SwitchStatementAst') { $last = $st.Default }
            if ($last) { $else = & $sub $last.Statements }
            $cl = @($st.Clauses)
            for ($i = $cl.Count - 1; $i -ge 0; $i--) {
                $n = @{ T = 'if'; Line = $line; Cond = ''; Then = (& $sub $cl[$i].Item2.Statements); Else = $else }
                $else = New-Object 'System.Collections.Generic.List[object]'
                $else.Add($n)
            }
            foreach ($n in $else) { $Out.Add($n) }
        } elseif ($st -is [System.Management.Automation.Language.LoopStatementAst]) {
            $Out.Add(@{ T = 'for'; Line = $line; Body = (& $sub $st.Body.Statements); Same = '' })
        } elseif ($kind -eq 'TryStatementAst') {
            foreach ($n in (& $sub $st.Body.Statements)) { $Out.Add($n) }
            foreach ($c in @($st.CatchClauses)) { if ($c) { $Out.Add(@{ T = 'if'; Line = $line; Cond = ''; Then = (& $sub $c.Body.Statements); Else = @() }) } }
            if ($st.Finally) { foreach ($n in (& $sub $st.Finally.Statements)) { $Out.Add($n) } }
        } elseif ($kind -eq 'FunctionDefinitionAst') {
            $b = $st.Body
            $Functions[$st.Name] = & $sub @(foreach ($x in $b.BeginBlock, $b.ProcessBlock, $b.EndBlock) { if ($x) { $x.Statements } })
        } elseif ($kind -eq 'ExitStatementAst' -or $kind -eq 'ReturnStatementAst' -or $kind -eq 'ThrowStatementAst') {
            if ($st.Pipeline) { $Out.Add(@{ T = 'cmd'; Line = $line; End = $end; Text = (& $text $st.Pipeline) }) }
            $fail = ($kind -eq 'ThrowStatementAst' -or ($kind -eq 'ExitStatementAst' -and $st.Pipeline -and [regex]::IsMatch($st.Pipeline.Extent.Text, '^-?[1-9]\d*$')))
            $Out.Add(@{ T = 'exit'; Line = $line; Whole = ($kind -ne 'ReturnStatementAst'); Fail = $fail })
        } elseif ($kind -eq 'AssignmentStatementAst') {
            $left = $st.Left
            while ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
            $run = @($st.Right.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) |
                Where-Object { @('Join-Path', 'Split-Path', 'Resolve-Path') -notcontains "$($_.GetCommandName())" })
            # $p = Start-Process java ...: a command first, and a value that is not known.
            if ($run.Count) { ConvertTo-TcpkPsNodes -Statements @($st.Right) -Src $Src -Functions $Functions -Out $Out }
            if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $name = $left.VariablePath.UserPath
                if ($name -like 'env:*') { $name = $name.Substring(4) } else { $name = '$' + [regex]::Replace($name, '^(?i)(?:script|global|local|private):', '') }
                $set = { param([string]$T) @{ T = 'set'; Line = $line; End = $end; Name = $name; Text = $T; Append = ("$($st.Operator)" -eq 'PlusEquals') } }
                $either = { param($A, $B) @{ T = 'if'; Line = $line; Cond = ''; Then = @(, $A); Else = @(, $B) } }
                $hidden = @($st.Right.FindAll({ param($a) @('IfStatementAst', 'SwitchStatementAst', 'TernaryExpressionAst') -contains $a.GetType().Name }, $true))
                if ($run.Count) { $Out.Add((& $set '$(run-time)')) }
                elseif (-not $hidden.Count) { $Out.Add((& $set (& $text $st.Right))) }
                elseif ($hidden.Count -eq 1 -and $st.Right -is [System.Management.Automation.Language.IfStatementAst]) {
                    # $x = if (...) { 'a' } else { 'b' }: one of the two.
                    $value = { param($Block) if ($Block -and $Block.Statements.Count) { & $text $Block.Statements[$Block.Statements.Count - 1] } else { "''" } }
                    $n = & $set (& $value $st.Right.ElseClause)
                    for ($i = $st.Right.Clauses.Count - 1; $i -ge 0; $i--) { $n = & $either (& $set (& $value $st.Right.Clauses[$i].Item2)) $n }
                    $Out.Add($n)
                } else { $Out.Add((& $either (& $set (& $text $st.Right)) (& $set '$(run-time)'))) }
            } elseif (-not $run.Count) { $Out.Add(@{ T = 'cmd'; Line = $line; End = $end; Text = (& $text $st.Right) }) }
        } else {
            $name = ''
            if ($kind -eq 'PipelineAst' -and $st.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst]) { $name = "$($st.PipelineElements[0].GetCommandName())" }
            $t = & $text $st
            $n = @{ T = 'cmd'; Line = $line; End = $end; Text = $t }
            if ([regex]::IsMatch($name, '^(?i)(?:Write-\w+|echo)$')) { $n.Text = '' }
            if ($name -and $Functions.ContainsKey($name)) {
                if ([regex]::IsMatch($t, $script:TcpkJavaOptionRx)) { $Out.Add($n) }
                $Out.Add(@{ T = 'call'; Line = $line; Name = $name })
            } else { $Out.Add($n) }
        }
    }
}

function ConvertFrom-TcpkJavaPsText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$ScriptPath)
    if (-not (Test-TcpkJavaScriptText -Text $Text)) { return }
    $tok = $null
    $err = $null
    # 'using module' / 'using assembly' blanked first: the parser would resolve them. The safe text
    # has the same length and line ends as $Text, so line numbers stay those of $Text. $src is
    # built from the safe text: a comment inside a blanked statement has no token to blank.
    $safe = ConvertTo-TcpkPwshParseSafeText -Text $Text
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($safe.Text, [ref]$tok, [ref]$err)
    $chars = $safe.Text.ToCharArray()
    foreach ($c in @($tok | Where-Object { "$($_.Kind)" -eq 'Comment' })) {
        for ($i = $c.Extent.StartOffset; $i -lt $c.Extent.EndOffset; $i++) { if ("`r`n".IndexOf($chars[$i]) -lt 0) { $chars[$i] = [char]' ' } }
    }
    $src = -join $chars
    $ctx = New-TcpkJavaFlowContext -Lang 'ps' -Path $ScriptPath
    # Names first: a function can be called inside another one that is defined before it.
    foreach ($f in @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
        if ($f) { $ctx.Functions[$f.Name] = New-Object 'System.Collections.Generic.List[object]' }
    }
    $st = @(foreach ($b in $ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock) { if ($b) { $b.Statements } })
    ConvertTo-TcpkPsNodes -Statements $st -Src $src -Functions $ctx.Functions -Out $ctx.Nodes
    Get-TcpkJavaFlowOptions -Ctx $ctx -Lines @($src -split "`r?`n")
}

# =====================================================================================
# .vbs
# =====================================================================================

# -Text cut at each -At that is outside string literals and parentheses.
function Split-TcpkVbsText {
    param([AllowEmptyString()][string]$Text, [char]$At)
    $start = 0
    $depth = 0
    $quoted = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($c -eq '"') { $quoted = -not $quoted; continue }
        if ($quoted) { continue }
        if ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth-- }
        elseif ($c -eq $At -and $depth -le 0) { $Text.Substring($start, $i - $start).Trim(); $start = $i + 1 }
    }
    $Text.Substring($start).Trim()
}

# The text a VBScript argument list builds: literals, Chr(34) and the script's own variables joined
# by '&', arguments separated by a space. Anything computed becomes a token that never resolves, so
# a computed path is reported as unresolved instead of being read as a path.
function Resolve-TcpkJavaVbsText {
    param([AllowEmptyString()][string]$Text, $Known)
    $words = @(foreach ($arg in @(Split-TcpkVbsText -Text $Text -At ',')) {
        $any = $false
        $sb = New-Object System.Text.StringBuilder
        foreach ($part in @(Split-TcpkVbsText -Text $arg -At '&')) {
            $m = [regex]::Match($part, '^"((?:[^"]|"")*)"$')
            if ($m.Success) { [void]$sb.Append($m.Groups[1].Value.Replace('""', '"')); $any = $true }
            elseif ([regex]::IsMatch($part, '^(?i)Chr\(\s*34\s*\)$')) { [void]$sb.Append('"'); $any = $true }
            elseif ($Known.ContainsKey('$' + $part)) { [void]$sb.Append($Known['$' + $part]); $any = $true }
            elseif ($part.StartsWith('(') -and $part.EndsWith(')')) { [void]$sb.Append((Resolve-TcpkJavaVbsText -Text $part.Substring(1, $part.Length - 2) -Known $Known)); $any = $true }
            else { [void]$sb.Append('%vbs-expression%') }
        }
        if ($any) { $sb.ToString() }
    })
    if (-not $words.Count) { return '%vbs-expression%' }
    return ($words -join ' ')
}

function Invoke-TcpkJavaVbsCommand {
    param([hashtable]$Ctx, [hashtable]$State, [hashtable]$Node)
    $e = Expand-TcpkJavaFlowText -Ctx $Ctx -State $State -Text $Node.Text
    if ($Node.T -eq 'set') {
        Set-TcpkJavaFlowValue -State $State -Name $Node.Name -Values $e.Values
        if ($e.Partial) { $State.Wide = @($State.Wide) + @($Node.Name) }
        Add-TcpkJavaFlowAssignment -Ctx $Ctx -State $State -Name $Node.Name.Substring(1) -Values $e.Values -Line $Node.Line
        return
    }
    if ($Node.Cwd) { $State.Cwd = ''; if ($e.Values.Count -eq 1) { $State.Cwd = Join-TcpkJavaCwd -Cwd '' -Path $e.Values[0] }; return }
    Add-TcpkJavaFlowCommand -Ctx $Ctx -State $State -Partial $e.Partial -Line $Node.Line `
        -Readings @($e.Values | ForEach-Object { @{ Tokens = @(Split-TcpkJavaCommandLine -Text $_) } })
}

# One VBScript statement as a node, or none when it holds nothing to follow.
function ConvertTo-TcpkVbsNode {
    param([string]$Statement, [int]$Line, [int]$End, [hashtable]$Functions, $Out)
    $s = $Statement.Trim()
    if (-not $s -or [regex]::IsMatch($s, '^(?i)(?:Dim|Const|Option|On\s+Error|MsgBox|WScript\.Echo)\b')) { return }
    $m = [regex]::Match($s, '^(?i)WScript\.Quit\b\s*\(?\s*(-?\d*)')
    if ($m.Success) { $Out.Add(@{ T = 'exit'; Line = $Line; Whole = $true; Fail = [regex]::IsMatch($m.Groups[1].Value, '[1-9]') }); return }
    if ([regex]::IsMatch($s, '^(?i)Exit\s+(?:Sub|Function)\b')) { $Out.Add(@{ T = 'exit'; Line = $Line; Whole = $false; Fail = $false }); return }
    $m = [regex]::Match($s, '^(?i)(?:Call\s+)?(\w+)\b')
    if ($m.Success -and $Functions.ContainsKey($m.Groups[1].Value) -and -not [regex]::IsMatch($s, '^\w+\s*=')) {
        if ([regex]::IsMatch($s, $script:TcpkJavaOptionRx)) { $Out.Add(@{ T = 'cmd'; Line = $Line; End = $End; Text = $s.Substring($m.Length).Trim() }) }
        $Out.Add(@{ T = 'call'; Line = $Line; Name = $m.Groups[1].Value })
        return
    }
    $m = [regex]::Match($s, '^(?i)[\w.]+\.CurrentDirectory\s*=\s*(.+)$')
    if ($m.Success) { $Out.Add(@{ T = 'cmd'; Line = $Line; End = $End; Text = $m.Groups[1].Value; Cwd = $true }); return }
    $run = [regex]::Match($s, '(?i)\.(?:Run|Exec|ShellExecute)\b\s*(.*)$')
    $m = [regex]::Match($s, '^(?i)(?:Set\s+)?(\w+)\s*=\s*(.+)$')
    if ($m.Success -and -not $run.Success) { $Out.Add(@{ T = 'set'; Line = $Line; End = $End; Name = '$' + $m.Groups[1].Value; Text = $m.Groups[2].Value }); return }
    $t = $s
    if ($run.Success) { $t = $run.Groups[1].Value }
    elseif ($s.IndexOf('"') -gt 0) { $t = $s.Substring($s.IndexOf('"')) }
    # sh.Run("java ...", 0, True): the parentheses of the call.
    if ($t.StartsWith('(') -and $t.EndsWith(')')) { $t = $t.Substring(1, $t.Length - 2) }
    elseif (-not $run.Success) { $t = $t.TrimEnd(')') }
    $Out.Add(@{ T = 'cmd'; Line = $Line; End = $End; Text = $t })
}

function ConvertFrom-TcpkJavaVbsText {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [Parameter(Mandatory)][string]$ScriptPath)
    if (-not (Test-TcpkJavaScriptText -Text $Text)) { return }
    $ctx = New-TcpkJavaFlowContext -Lang 'vbs' -Path $ScriptPath
    $new = { return , (New-Object 'System.Collections.Generic.List[object]') }
    foreach ($m in [regex]::Matches($Text, '(?im)^\s*(?:Public\s+|Private\s+)?(?:Sub|Function)\s+(\w+)')) { $ctx.Functions[$m.Groups[1].Value] = & $new }

    # Comments off, outside string literals.
    $lines = @($Text -split "`r?`n" | ForEach-Object {
        if ([regex]::IsMatch($_, '^(?i)\s*rem(?:\s|$)')) { '' } else { [regex]::Match($_, '^(?:[^"'']|"[^"]*"?)*').Value }
    })
    $cur = $ctx.Nodes
    $stack = New-Object System.Collections.Stack      # @{ Up = list to go back to; If = innermost if node }
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $at = $i + 1
        $s = $lines[$i]
        while ([regex]::IsMatch($s, '\s_\s*$') -and $i + 1 -lt $lines.Count) { $i++; $s = [regex]::Replace($s, '_\s*$', '') + $lines[$i] }
        foreach ($st in @(Split-TcpkVbsText -Text $s -At ':')) {
            if (-not $st) { continue }
            $m = [regex]::Match($st, '^(?i)(Else)?If\b.*?\bThen\b\s*(.*)$')
            if ($m.Success) {
                $n = @{ T = 'if'; Line = $at; Cond = ''; Then = (& $new); Else = (& $new) }
                if ($m.Groups[1].Success -and $stack.Count) {
                    if ($stack.Peek().If) { $stack.Peek().If.Else.Add($n) }
                    $stack.Peek().If = $n
                    $cur = $n.Then
                } elseif ($m.Groups[2].Value) {
                    $two = [regex]::Split($m.Groups[2].Value, '(?i)\s+Else\s+')
                    ConvertTo-TcpkVbsNode -Statement $two[0] -Line $at -End ($i + 1) -Functions $ctx.Functions -Out $n.Then
                    if ($two.Count -gt 1) { ConvertTo-TcpkVbsNode -Statement $two[1] -Line $at -End ($i + 1) -Functions $ctx.Functions -Out $n.Else }
                    $cur.Add($n)
                } else { $cur.Add($n); $stack.Push(@{ Up = $cur; If = $n }); $cur = $n.Then }
                continue
            }
            if ([regex]::IsMatch($st, '^(?i)Else$') -and $stack.Count -and $stack.Peek().If) { $cur = $stack.Peek().If.Else; continue }
            if ([regex]::IsMatch($st, '^(?i)(?:End\s+(?:If|Select|With|Sub|Function)|Next|Loop|Wend)\b')) {
                if ($stack.Count) { $cur = $stack.Pop().Up }
                continue
            }
            if ([regex]::IsMatch($st, '^(?i)Case\b') -and $stack.Count -and $null -ne $stack.Peek().Case) {
                $n = @{ T = 'if'; Line = $at; Cond = ''; Then = (& $new); Else = @() }
                $stack.Peek().Case.Add($n)
                $cur = $n.Then
                continue
            }
            $m = [regex]::Match($st, '^(?i)(?:Public\s+|Private\s+)?(?:Sub|Function)\s+(\w+)')
            if ($m.Success) { $stack.Push(@{ Up = $cur }); $cur = $ctx.Functions[$m.Groups[1].Value]; continue }
            if ([regex]::IsMatch($st, '^(?i)(?:For|Do|While|Select\s+Case)\b')) {
                $n = @{ T = 'for'; Line = $at; Body = (& $new); Same = '' }
                $cur.Add($n)
                $stack.Push(@{ Up = $cur; Case = $n.Body })
                $cur = $n.Body
                continue
            }
            if ([regex]::IsMatch($st, '^(?i)With\b')) { $stack.Push(@{ Up = $cur }); continue }
            ConvertTo-TcpkVbsNode -Statement $st -Line $at -End ($i + 1) -Functions $ctx.Functions -Out $cur
        }
    }
    Get-TcpkJavaFlowOptions -Ctx $ctx -Lines $lines
}
