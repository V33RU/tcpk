#requires -Version 5.1
# How a PowerShell command that a service or scheduled task runs finds the modules it imports by
# name. Used by Test-TcpkPwshModulePath. No findings are created here and nothing is run: scripts
# and manifests are read with the PowerShell parser only.
#
#   Get-TcpkPwshCommandParts     the PowerShell host a command line starts, and what it runs
#   Get-TcpkPwshImports          the modules a script text imports, from its parse tree
#   Get-TcpkPwshProfileModuleDir the per-account module folder of a well-known service account
#   Get-TcpkPwshHostBitness      the bitness of the PowerShell program, from its PE header
#   Get-TcpkPwshModulePathDirs   PSModulePath of that process, in search order
#   Find-TcpkPwshModuleBase      the folder of one PSModulePath entry that holds a module
#   Get-TcpkPwshModuleFiles      the code files a module loads, from its manifest
#
# LOADER FACTS (PowerShell documentation, about_PSModulePath and about_Modules; source knowledge
# where marked; nothing is measured by running PowerShell):
#   - Import-Module <name>, '#Requires -Modules <name>' and 'using module <name>' look for the
#     module in the PSModulePath folders in order and take the first folder that has it.
#   - Command auto-loading (a command that is not loaded yet) searches the same folders in the same
#     order for a module that exports it. Which commands of a script are auto-loaded depends on
#     the session, so a plant reached only this way is a lead.
#   - Windows PowerShell 5.1 builds PSModulePath from the per-user folder
#     (Documents\WindowsPowerShell\Modules of the account), then the PSModulePath environment
#     variable it inherits (machine environment, or the service's own Environment value), and
#     adds %ProgramFiles%\WindowsPowerShell\Modules and $PSHOME\Modules when they are missing.
#   - PowerShell 7 puts Documents\PowerShell\Modules of the account, %ProgramFiles%\PowerShell\Modules
#     and $PSHOME\Modules first, then the inherited entries, and adds the Windows PowerShell module
#     folder when it is missing.
#   - A 32-bit PowerShell on 64-bit Windows: %ProgramFiles% of a 32-bit process is Program Files
#     (x86), so that is the Program Files module folder it adds itself, and WOW64 redirects System32
#     to SysWOW64 for every folder it reads (WOW64 file system redirection). The inherited entries
#     keep the expansion of the 64-bit program that built its environment (service control manager,
#     task scheduler). 5.1 reads its $PSHOME under SysWOW64 as System32 when it looks for the
#     $PSHOME\Modules entry (source knowledge), so its Program Files folder goes in front of the
#     System32 module entry.
#   - Inside one folder <entry>\<name>, a version subfolder with <name>.psd1 is preferred (highest
#     version first), then <name>.psd1, .psm1, .cdxml, .xaml, .dll (source knowledge of the module
#     loader, not documented): a lead when a plant relies on it.
#   - powershell.exe treats the first argument that is not a parameter as the start of -Command;
#     pwsh.exe treats it as -File. -File takes the next argument as the script, -Command the rest
#     of the line, -EncodedCommand a base64 UTF-16LE text. Parameter names may be shortened.
#   - A script with parse errors does not run.
#   - The SCM starts a service in %SystemRoot%\System32, so a relative script path of a service
#     points there.
$script:TcpkPwshModuleExts = @('.psd1', '.psm1', '.cdxml', '.xaml', '.dll')
# Extensions of the files a manifest entry can load. 'System.Drawing' is an assembly name, not a file.
$script:TcpkPwshCodeExts = @('.psd1', '.psm1', '.ps1', '.cdxml', '.xaml', '.dll', '.exe', '.ps1xml')
$script:TcpkPwshManifestKeys = @('RootModule', 'ModuleToProcess', 'NestedModules', 'RequiredAssemblies', 'ScriptsToProcess')
$script:TcpkPwshSwitches = @('noprofile', 'nologo', 'noninteractive', 'noexit', 'sta', 'mta', 'login', 'interactive', 'noprofileloadtime', 'help', '?', 'l', 'i', 'h', 'nop', 'noni', 'nol', 'noe')
$script:TcpkPwshImportSwitches = @('force', 'global', 'passthru', 'ascustomobject', 'disablenamechecking', 'noclobber', 'skipeditioncheck', 'usewindowspowershell', 'verbose', 'debug', 'whatif', 'confirm')

# Is -Short an abbreviation of one of -Names (PowerShell accepts any unambiguous prefix)?
function Test-TcpkPwshParamName {
    param([string]$Short, [string[]]$Names)
    if (-not $Short) { return $false }
    foreach ($n in $Names) { if ($n.StartsWith($Short, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

# The PowerShell host a command line starts and what it runs. $null when no word of the command is
# powershell(.exe) or pwsh(.exe). A quoted word with spaces (cmd /c "powershell -File x.ps1") is
# split again. Returns [pscustomobject]@{ Edition 'desktop'|'core'; Image; Mode 'file'|'command'|'none';
# Script; Text; WorkDir; Problem }.
function Get-TcpkPwshCommandParts {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    $flat = New-Object 'System.Collections.Generic.List[object]'
    foreach ($t in @(Split-TcpkJavaCommandLine -Text $CommandLine | Select-Object -First 200)) {
        if ($t.Quoted -and $t.Text -match '\s' -and $t.Text -match '(?i)(^|[\\/\s])(powershell|pwsh)(\.exe)?(\s|$)') {
            foreach ($x in @(Split-TcpkJavaCommandLine -Text $t.Text)) { $flat.Add($x) }
        } else { $flat.Add($t) }
    }
    $at = -1; $ed = ''
    for ($i = 0; $i -lt $flat.Count; $i++) {
        $leaf = "$(Get-TcpkWinPathLeaf $flat[$i].Text)".ToLowerInvariant()
        if ($leaf -eq 'powershell.exe' -or $leaf -eq 'powershell') { $ed = 'desktop'; $at = $i; break }
        if ($leaf -eq 'pwsh.exe' -or $leaf -eq 'pwsh') { $ed = 'core'; $at = $i; break }
    }
    if ($at -lt 0) { return $null }
    $res = [pscustomobject]@{ Edition = $ed; Image = $flat[$at].Text; Mode = 'none'; Script = ''; Text = ''; WorkDir = ''; Problem = '' }
    $i = $at + 1
    while ($i -lt $flat.Count) {
        $tx = "$($flat[$i].Text)"
        if (-not $flat[$i].Quoted -and ($tx.StartsWith('-') -or $tx.StartsWith('/')) -and $tx.Length -gt 1) {
            $n = $tx.TrimStart('-', '/').ToLowerInvariant()
            if ($script:TcpkPwshSwitches -contains $n -or @($script:TcpkPwshSwitches | Where-Object { $_.StartsWith($n) -and $n.Length -ge 3 }).Count) { $i++; continue }
            if ($n -eq 'f' -or ((Test-TcpkPwshParamName -Short $n -Names @('file')) -and $n.Length -ge 2)) {
                $res.Mode = 'file'
                if ($i + 1 -lt $flat.Count) { $res.Script = "$($flat[$i + 1].Text)" } else { $res.Problem = '-File without a script' }
                return $res
            }
            if ($n -eq 'c' -or ((Test-TcpkPwshParamName -Short $n -Names @('command')) -and $n.Length -ge 2)) {
                $res.Mode = 'command'
                $res.Text = (@($flat | Select-Object -Skip ($i + 1) | ForEach-Object { $_.Text }) -join ' ')
                return $res
            }
            if ($n -eq 'e' -or $n -eq 'ec' -or ($n.Length -ge 2 -and $n.StartsWith('en') -and 'encodedcommand'.StartsWith($n))) {
                $res.Mode = 'command'
                if ($i + 1 -ge $flat.Count) { $res.Problem = '-EncodedCommand without a value'; return $res }
                try { $res.Text = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("$($flat[$i + 1].Text)")) }
                catch { $res.Problem = "-EncodedCommand value is not base64: $($_.Exception.Message)" }
                return $res
            }
            if ($n -eq 'wd' -or ($n.Length -ge 2 -and 'workingdirectory'.StartsWith($n))) {
                if ($i + 1 -lt $flat.Count) { $res.WorkDir = "$($flat[$i + 1].Text)" }
            }
            # Any other parameter takes one value (ExecutionPolicy, WindowStyle, Version, ...).
            $i += 2
            continue
        }
        # The first word that is not a parameter.
        if ($ed -eq 'core') { $res.Mode = 'file'; $res.Script = $tx }
        else { $res.Mode = 'command'; $res.Text = (@($flat | Select-Object -Skip $i | ForEach-Object { $_.Text }) -join ' ') }
        return $res
    }
    return $res
}

# The literal string values of one argument of a command, or $null when it is computed.
function Get-TcpkPwshLiteralValues {
    param($Ast)
    $L = [System.Management.Automation.Language.StringConstantExpressionAst]
    if ($Ast -is $L) { return @($Ast.Value) }
    if ($Ast -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        if (@($Ast.NestedExpressions).Count) { return $null }
        return @($Ast.Value)
    }
    if ($Ast -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        $out = @()
        foreach ($e in $Ast.Elements) { if ($e -isnot $L) { return $null }; $out += $e.Value }
        return $out
    }
    return $null
}

# The word 'using' in any letter case, also inside a longer word. Windows PowerShell 5.1 compares
# keywords with .NET Framework rules, which may fold the long s and the dotless i as well.
$script:TcpkPwshUsingWordRx = New-Object regex '[uU][sS\u017F][iI\u0131\u0130][nN][gG]'
$script:TcpkPwshUsingKindRx = New-Object regex '^(?:[mM][oO][dD][uU][lL][eE]|[aA][sS\u017F][sS\u017F][eE][mM][bB][lL][yY])$'
$script:TcpkPwshUsingNsRx = New-Object regex '^[nN][aA][mM][eE][sS\u017F][pP][aA][cC][eE]$'

# Script text the parser may read without resolving anything. The PowerShell parser resolves
# 'using module' while it parses (it looks the module up), and Windows PowerShell 5.1 can load the
# assembly of 'using assembly' while it parses. The scanner must not load code of the target, so
# every such statement is blanked before the real parse.
# A line pattern misses forms the parser still resolves: '<# c #>using ...', a lone CR line end, a
# backtick line break, ';using ...', a using inside braces or "$(...)". So the statements are found
# in the parse tree of a copy in which every 'using' is 'usin_' (no keyword there, nothing is
# resolved): a command 'usin_' whose next word is module or assembly is one. Its text is replaced
# with spaces, line ends kept. Text has the same length and line ends as -Text, so offsets and line
# numbers in its parse tree are those of -Text; 'using' in a string or comment is left as it is.
# Using lists the statements on lines that start with one (names as written); a statement in
# another form is blanked but not listed.
# Rejected: one line per blanked statement PowerShell refuses whatever it finds: not among the
# using statements at the start of the script, or not one item after module/assembly. The real
# script does not parse then, so a reader that judges what the script runs must not read it.
# Returns [pscustomobject]@{ Text; Using = @({ Kind 'module'|'assembly'; Name; Computed });
# Rejected = string[] }.
function ConvertTo-TcpkPwshParseSafeText {
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $Text = "$Text"
    $found = New-Object 'System.Collections.Generic.List[object]'
    # '\r?' before '$': in multiline mode '$' matches before '\n' only, so a CRLF line (the Windows
    # default) would not match at all.
    $rx = [regex]'(?im)^([ \t]*)using([ \t]+)(module|assembly)[ \t]+([^\r\n]*)\r?$'
    foreach ($m in $rx.Matches($Text)) {
        $arg = $m.Groups[4].Value.Trim()
        $cut = $arg.IndexOf(' #')
        if ($cut -ge 0) { $arg = $arg.Substring(0, $cut).Trim() }
        $computed = ($arg.StartsWith('@') -or $arg.StartsWith('$') -or $arg.StartsWith('('))
        $found.Add([pscustomobject]@{ Kind = $m.Groups[3].Value.ToLowerInvariant(); Name = $arg.Trim('"', "'"); Computed = $computed })
    }
    $res = [pscustomobject]@{ Text = $Text; Using = $found.ToArray(); Rejected = @() }
    $word = $script:TcpkPwshUsingWordRx
    if (-not $word.IsMatch($Text)) { return $res }
    $probe = $word.Replace($Text, { param($x) $x.Value.Substring(0, 4) + '_' })
    $tk = $null; $errs = $null; $ast = $null
    try { $ast = [System.Management.Automation.Language.Parser]::ParseInput($probe, [ref]$tk, [ref]$errs) }
    catch { $res.Text = $probe; return $res }
    $chars = $Text.ToCharArray()
    # Using statements of every kind, so the ones at the start of the script can be told apart.
    $stmts = New-Object 'System.Collections.Generic.List[object]'
    foreach ($c in @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true))) {
        $els = @($c.CommandElements)
        if ("$($c.InvocationOperator)" -ne 'Unknown' -or $els.Count -lt 2) { continue }
        $w = $els[0].Extent
        $k = $els[1].Extent
        if ($w.EndOffset - $w.StartOffset -ne 5 -or -not $word.IsMatch($Text.Substring($w.StartOffset, 5))) { continue }
        $kind = $Text.Substring($k.StartOffset, $k.EndOffset - $k.StartOffset)
        $blank = $script:TcpkPwshUsingKindRx.IsMatch($kind)
        if (-not $blank -and -not $script:TcpkPwshUsingNsRx.IsMatch($kind)) { continue }
        $stmts.Add([pscustomobject]@{ Ast = $c; Blank = $blank; Items = $els.Count - 2 })
        if (-not $blank) { continue }
        for ($i = $c.Extent.StartOffset; $i -lt $c.Extent.EndOffset; $i++) {
            if ($chars[$i] -ne "`r" -and $chars[$i] -ne "`n") { $chars[$i] = ' ' }
        }
    }
    $res.Text = -join $chars
    # PowerShell takes using statements only before any other token of the script but comments
    # and line ends, with ';' only between them; it reports any other one and does not run the
    # script. One item must follow the kind.
    $rej = New-Object 'System.Collections.Generic.List[string]'
    $toks = @($tk)
    $ti = 0; $lead = $true; $seen = $false; $end = -1
    foreach ($s in @($stmts | Sort-Object { $_.Ast.Extent.StartOffset })) {
        $e = $s.Ast.Extent
        while ($lead -and $ti -lt $toks.Count -and $toks[$ti].Extent.StartOffset -lt $e.StartOffset) {
            $tn = "$($toks[$ti].Kind)"
            if (@('Comment', 'NewLine', 'LineContinuation') -notcontains $tn -and -not ($tn -eq 'Semi' -and $seen)) { $lead = $false }
            $ti++
        }
        $ok = ($lead -and $e.StartOffset -ge $end)
        if ($ok) {
            while ($ti -lt $toks.Count -and $toks[$ti].Extent.StartOffset -lt $e.EndOffset) { $ti++ }
            $seen = $true
            $end = $e.EndOffset
        }
        if (-not $s.Blank) { continue }
        if (-not $ok) { $rej.Add("line $($e.StartLineNumber): a 'using' statement must appear before any other statements in a script") }
        elseif ($s.Items -ne 1) { $rej.Add("line $($e.StartLineNumber): a 'using' statement takes one module or assembly") }
    }
    $res.Rejected = $rej.ToArray()
    return $res
}

# The modules a script text imports, read from its parse tree.
# Returns [pscustomobject]@{ Ok; Error; Imports = @({ Name; How }); Computed; Scripts; Commands;
# SetsModulePath }.
#   Imports   How: import-module, requires, using, using-assembly (a DLL path the script loads).
#             Name is a module name or a path, as written.
#   Computed  imports whose name is not in the text (a variable, an expression, -FullyQualifiedName)
#   Scripts   .ps1 paths the text runs, as written
#   Commands  number of commands the text calls by name (for command auto-loading); paths,
#             programs (a name with a dot) and Import-Module are not counted
#   SetsModulePath  statements that change $env:PSModulePath
#   HiddenScripts   scripts the text runs by a path that is not literal text ('. $f',
#                   '& "$PSScriptRoot\x.ps1"'): not read
# Ok=$false: the text does not parse, so PowerShell does not run it either.
function Get-TcpkPwshImports {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Imports = @(); Computed = 0; Scripts = @(); Commands = 0; SetsModulePath = 0; HiddenScripts = 0 }
    $safe = ConvertTo-TcpkPwshParseSafeText -Text $Text
    $tk = $null; $errs = $null; $ast = $null
    try { $ast = [System.Management.Automation.Language.Parser]::ParseInput($safe.Text, [ref]$tk, [ref]$errs) }
    catch { $res.Error = "$($_.Exception.Message)"; return $res }
    if (@($errs).Count) { $res.Error = "parse error: $(@($errs)[0].Message)"; return $res }
    # A using statement PowerShell refuses: the script does not parse, as with a parse error.
    $rej = @($safe.Rejected | Where-Object { $_ })
    if ($rej.Count) { $res.Error = "parse error: $($rej[0])"; return $res }
    $res.Ok = $true
    $imp = New-Object 'System.Collections.Generic.List[object]'
    if ($ast.ScriptRequirements) {
        foreach ($m in @($ast.ScriptRequirements.RequiredModules)) { if ($m -and $m.Name) { $imp.Add([pscustomobject]@{ Name = "$($m.Name)"; How = 'requires' }) } }
    }
    foreach ($u in @($safe.Using)) {
        if ($u.Computed -or -not $u.Name) { $res.Computed++; continue }
        $how = 'using'
        if ($u.Kind -eq 'assembly') { $how = 'using-assembly' }
        $imp.Add([pscustomobject]@{ Name = $u.Name; How = $how })
    }
    # $env:PSModulePath = / += ..., [Environment]::SetEnvironmentVariable('PSModulePath', ...), and
    # Set-Item env:PSModulePath: a later import may see another order.
    foreach ($a in @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))) {
        $l = $a.Left
        if ($l -is [System.Management.Automation.Language.ConvertExpressionAst]) { $l = $l.Child }
        if ($l -is [System.Management.Automation.Language.VariableExpressionAst] -and "$($l.VariablePath.UserPath)" -ieq 'env:PSModulePath') { $res.SetsModulePath++ }
    }
    foreach ($a in @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
        if ("$($a.Member.Extent.Text)" -ine 'SetEnvironmentVariable') { continue }
        $a0 = @($a.Arguments)[0]
        if ($a0 -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $a0.Value -ieq 'PSModulePath') { $res.SetsModulePath++ }
        elseif ($a0 -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { $res.SetsModulePath++ }
    }
    $cmds = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true))
    # Commands that auto-loading can resolve: by name, not a path, a program or the import itself.
    $res.Commands = @($cmds | Where-Object {
        $cn = "$($_.GetCommandName())"
        $cn -and $cn.IndexOfAny([char[]]@('\', '/', '.')) -lt 0 -and @('import-module', 'ipmo') -notcontains $cn.ToLowerInvariant()
    }).Count
    $scripts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $cmds) {
        $name = "$($c.GetCommandName())"
        if (-not $name) {
            $e0 = @($c.CommandElements)[0]
            if ($e0 -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
                ("$($c.InvocationOperator)" -eq 'Dot' -or "$($e0.Extent.Text)" -match '(?i)\.ps1\b')) { $res.HiddenScripts++ }
            continue
        }
        if ($name -like '*.ps1') { $scripts.Add($name); continue }
        if (@('set-item', 'si', 'set-content', 'sc', 'new-item', 'ni') -contains $name.ToLowerInvariant() -and $c.Extent.Text -match '(?i)env:[\\/]?PSModulePath') { $res.SetsModulePath++; continue }
        if ($name -ine 'Import-Module' -and $name -ine 'ipmo') { continue }
        $el = @($c.CommandElements)
        $vals = $null; $skip = $false; $positional = $null
        for ($i = 1; $i -lt $el.Count; $i++) {
            $e = $el[$i]
            if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
                $pn = "$($e.ParameterName)".ToLowerInvariant()
                if (@($script:TcpkPwshImportSwitches | Where-Object { $_.StartsWith($pn) }).Count -and $pn.Length -ge 2) { continue }
                $val = $e.Argument
                if (-not $val -and $i + 1 -lt $el.Count) { $i++; $val = $el[$i] }
                if ($pn.Length -ge 1 -and 'name'.StartsWith($pn)) { $vals = Get-TcpkPwshLiteralValues $val; if ($null -eq $vals) { $skip = $true } }
                elseif ((Test-TcpkPwshParamName -Short $pn -Names @('fullyqualifiedname', 'assembly', 'moduleinfo')) -and $pn.Length -ge 2) { $skip = $true }
                continue
            }
            if ($null -eq $positional) { $positional = $e }
        }
        if ($null -eq $vals -and -not $skip -and $null -ne $positional) {
            $vals = Get-TcpkPwshLiteralValues $positional
            if ($null -eq $vals) { $skip = $true }
        }
        if ($skip -or $null -eq $vals) { $res.Computed++; continue }
        foreach ($v in @($vals)) { if ("$v".Trim()) { $imp.Add([pscustomobject]@{ Name = "$v".Trim(); How = 'import-module' }) } }
    }
    $res.Imports = $imp.ToArray()
    $res.Scripts = $scripts.ToArray()
    return $res
}

# Is an import a path rather than a name to look up? PowerShell treats a name with a directory
# separator or a module file extension as a path.
function Test-TcpkPwshImportIsPath {
    param([string]$Name)
    if ($Name.IndexOfAny([char[]]@('\', '/')) -ge 0) { return $true }
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension($Name).ToLowerInvariant() } catch { $ext = '' }
    return ($script:TcpkPwshModuleExts -contains $ext)
}

# The per-account module folder of the accounts whose profile is in a fixed place:
# LocalSystem, LocalService and NetworkService. '' for any other account: its profile is
# not looked up here.
function Get-TcpkPwshProfileModuleDir {
    param([AllowEmptyString()][string]$Account, [ValidateSet('desktop', 'core')][string]$Edition)
    $sr = Get-TcpkLoadPointSystemRoot
    if (-not $sr) { return '' }
    $acct = ("$Account" -replace '\s*\((highest|limited)\)\s*$', '').Trim()
    $sid = ''
    if (-not $acct -or $acct -ieq 'LocalSystem') { $sid = 'S-1-5-18' }
    else { try { $sid = "$((Get-TcpkLoaderAccountClass -Name $acct).Sid)" } catch { $sid = '' } }
    $base = switch ($sid) {
        'S-1-5-18' { [System.IO.Path]::Combine($sr, 'System32\config\systemprofile') }
        'S-1-5-19' { [System.IO.Path]::Combine($sr, 'ServiceProfiles\LocalService') }
        'S-1-5-20' { [System.IO.Path]::Combine($sr, 'ServiceProfiles\NetworkService') }
        default    { '' }
    }
    if (-not $base) { return '' }
    $leaf = 'Documents\WindowsPowerShell\Modules'
    if ($Edition -eq 'core') { $leaf = 'Documents\PowerShell\Modules' }
    return [System.IO.Path]::Combine($base, $leaf)
}

# The bitness of the PowerShell program a command starts, read from the PE header of -Image: '64',
# '32', or '' when it is not read (a bare name, a path that is not local, a file that is not there
# or is no program). What starts a service or a task is 64-bit on 64-bit Windows, so System32 in
# the path is the 64-bit folder; a 32-bit scan reads it through Sysnative (Get-TcpkLoaderViewDir).
function Get-TcpkPwshHostBitness {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Image)
    if (-not (Test-TcpkLocalRootedPath $Image)) { return '' }
    if (Get-TcpkSearchPathBar -Path $Image) { return '' }
    $p = $Image
    try {
        $d = [System.IO.Path]::GetDirectoryName($Image)
        $v = Get-TcpkLoaderViewDir -Dir $d -Bitness '64'
        if ($v -and $v -ne $d) { $p = [System.IO.Path]::Combine($v, [System.IO.Path]::GetFileName($Image)) }
    } catch { return '' }
    $pe = $null
    try { $pe = Read-TcpkPe -Path $p } catch { $pe = $null }
    if (-not $pe) { return '' }
    if ($pe.IsPE32Plus) { return '64' }
    return '32'
}

# PSModulePath of the process, in search order (see LOADER FACTS above).
#   -EnvValue   the PSModulePath text the process inherits, unexpanded; $null when it has none
#   -HostDir     the folder of the PowerShell program, '' when not known
#   -Identity   loader identity for %VAR% expansion
#   -Bitness    of the PowerShell program (Get-TcpkPwshHostBitness): '32' or '64'; '' when not
#               known, which is taken as 64-bit. For '32' the Program Files folders PowerShell adds
#               itself are those of a 32-bit process, and System32 is read as SysWOW64.
# Writes { Dir; Source; Raw; Problem; Default }. Source: profile, default, environment. Default: the
# folder is one of the folders Windows or PowerShell installs modules in (Program Files, $PSHOME,
# System32), wherever it stands. Problem is set for an entry that is not a local absolute path
# after expansion (it is not looked into).
function Get-TcpkPwshModulePathDirs {
    [CmdletBinding()]
    param(
        [ValidateSet('desktop', 'core')][string]$Edition,
        [AllowEmptyString()][string]$ProfileDir = '',
        [AllowNull()][AllowEmptyString()][string]$EnvValue,
        [AllowEmptyString()][string]$HostDir = '',
        [string]$Identity = 'system',
        [AllowEmptyString()][string]$Bitness = ''
    )
    $own = '64'
    if ($Bitness -eq '32') { $own = '32' }
    # -Bits: the bitness %ProgramFiles% is expanded for. Inherited entries keep '64' (LOADER FACTS).
    $exp = {
        param([string]$Raw, [string]$Bits = '64')
        $txt = "$Raw".Trim().Trim('"').TrimEnd('\', '/')
        $prob = ''
        if ($txt.Contains('%')) {
            $x = Expand-TcpkLoaderEnvString -Value $txt -Identity $Identity -Bitness $Bits
            $txt = "$($x.Value)"
            if (-not $x.Complete) { $prob = "unresolved variable ($(@($x.Unresolved) -join ','))" }
        }
        if ($txt -match '^[A-Za-z]:$') { $txt = $txt + '\' }
        # The folder a 32-bit process reads for System32.
        if ($own -eq '32' -and -not $prob) { $txt = "$(Get-TcpkLoaderViewDir -Dir $txt -Bitness '32')" }
        if (-not $prob -and -not (Test-TcpkLocalRootedPath $txt)) { $prob = 'not a local absolute path' }
        [pscustomobject]@{ Dir = $txt; Problem = $prob; Key = "$(ConvertTo-TcpkLoaderKey $txt)".TrimEnd('\') }
    }
    $pfWin = (& $exp '%ProgramFiles%\WindowsPowerShell\Modules' $own)
    $winHome = (& $exp '%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules')
    $pfCore = (& $exp '%ProgramFiles%\PowerShell\Modules' $own)
    $psMods = $null
    if ($HostDir) { $psMods = (& $exp ([System.IO.Path]::Combine($HostDir, 'Modules'))) }
    $defaults = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $more = @()
    # The 64-bit Program Files folders stay folders Windows installs modules in, inherited or not.
    if ($own -eq '32') { $more = @((& $exp '%ProgramFiles%\WindowsPowerShell\Modules'), (& $exp '%ProgramFiles%\PowerShell\Modules')) }
    foreach ($d in @(@($pfWin, $winHome, $pfCore, $psMods) + $more)) { if ($d -and $d.Key) { [void]$defaults.Add($d.Key) } }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = {
        param([string]$Raw, [string]$Source)
        if (-not "$Raw".Trim()) { return }
        $e = & $exp $Raw
        if ($e.Key -and -not $seen.Add($e.Key)) { return }
        $out.Add([pscustomobject]@{ Dir = $e.Dir; Source = $Source; Raw = "$Raw"; Problem = $e.Problem; Default = ($e.Key -and $defaults.Contains($e.Key)) })
    }
    if ($ProfileDir) { & $add $ProfileDir 'profile' }
    if ($Edition -eq 'core') {
        & $add $pfCore.Dir 'default'
        if ($psMods) { & $add $psMods.Dir 'default' }
    }
    $envList = @()
    if ($null -ne $EnvValue) { $envList = @("$EnvValue".Split([char]';') | Where-Object { "$_".Trim() }) }
    $hasPf = $false
    foreach ($e in $envList) {
        $k = (& $exp "$e").Key
        if ($k -and $k -eq $pfWin.Key) { $hasPf = $true }
        # 5.1 puts the Program Files folder in front of $PSHOME\Modules when it is missing.
        if ($Edition -eq 'desktop' -and -not $hasPf -and $psMods -and $k -and $k -eq $psMods.Key) { & $add $pfWin.Dir 'default'; $hasPf = $true }
        & $add "$e" 'environment'
    }
    if ($Edition -eq 'desktop') {
        & $add $pfWin.Dir 'default'
        if ($psMods) { & $add $psMods.Dir 'default' }
    } else {
        & $add $winHome.Dir 'default'
    }
    $out.ToArray()
}

# The folder of PSModulePath entry -Dir that holds module -Name, or $null.
# Returns [pscustomobject]@{ Base; Entry; Unread } where Entry is the file the loader takes
# (<name>.psd1 in the highest version folder, else the first of <name>.psd1, .psm1, .cdxml, .xaml,
# .dll). Unread: the folder could not be listed, so it may hold the module.
function Find-TcpkPwshModuleBase {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$Name)
    $folder = [System.IO.Path]::Combine($Dir, $Name)
    if (-not [System.IO.Directory]::Exists($folder)) {
        # Exists is also $false for a folder the scan may not open (the profile of LocalSystem in an
        # audit that is not elevated): that folder may hold the module.
        if ((Get-TcpkServiceDllFileState -Path $folder) -eq 'unreadable') { return [pscustomobject]@{ Base = $folder; Entry = ''; Unread = $true } }
        return $null
    }
    $best = $null; $bestV = $null
    try {
        foreach ($sd in [System.IO.Directory]::GetDirectories($folder)) {
            $v = $null
            if (-not [version]::TryParse([System.IO.Path]::GetFileName($sd), [ref]$v)) { continue }
            $m = [System.IO.Path]::Combine($sd, "$Name.psd1")
            if (-not [System.IO.File]::Exists($m)) { continue }
            if ($null -eq $bestV -or $v -gt $bestV) { $bestV = $v; $best = [pscustomobject]@{ Base = $sd; Entry = $m; Unread = $false } }
        }
    } catch {
        Write-Verbose "Find-TcpkPwshModuleBase: '$folder' not listed: $($_.Exception.Message)"
        return [pscustomobject]@{ Base = $folder; Entry = ''; Unread = $true }
    }
    if ($best) { return $best }
    foreach ($x in $script:TcpkPwshModuleExts) {
        $f = [System.IO.Path]::Combine($folder, "$Name$x")
        if ([System.IO.File]::Exists($f)) { return [pscustomobject]@{ Base = $folder; Entry = $f; Unread = $false } }
    }
    return $null
}

# The code files a module loads: the manifest itself and the RootModule (ModuleToProcess),
# NestedModules, RequiredAssemblies and ScriptsToProcess it names, read from the manifest's parse
# tree (nothing in it is run). Names without a file extension are loaded by name, not from a file
# of the module, and are left out. A value that is not literal text is counted in Computed.
# Returns [pscustomobject]@{ Ok; Files = string[]; Computed; Error }.
function Get-TcpkPwshModuleFiles {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Entry, [int]$Max = 32)
    $res = [pscustomobject]@{ Ok = $true; Files = @($Entry); Computed = 0; Error = '' }
    if (-not $Entry.EndsWith('.psd1', [System.StringComparison]::OrdinalIgnoreCase)) { return $res }
    $base = [System.IO.Path]::GetDirectoryName($Entry)
    $tk = $null; $errs = $null; $ast = $null
    try {
        $safe = ConvertTo-TcpkPwshParseSafeText -Text ([System.IO.File]::ReadAllText($Entry))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($safe.Text, [ref]$tk, [ref]$errs)
    } catch { $res.Ok = $false; $res.Error = "$($_.Exception.Message)"; return $res }
    if (@($errs).Count) { $res.Ok = $false; $res.Error = "parse error: $(@($errs)[0].Message)"; return $res }
    $rej = @($safe.Rejected | Where-Object { $_ })
    if ($rej.Count) { $res.Ok = $false; $res.Error = "parse error: $($rej[0])"; return $res }
    $ht = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.HashtableAst] }, $false)
    if (-not $ht) { $res.Ok = $false; $res.Error = 'no hashtable in the manifest'; return $res }
    $files = New-Object 'System.Collections.Generic.List[string]'
    $files.Add($Entry)
    foreach ($pair in $ht.KeyValuePairs) {
        $key = "$($pair.Item1.Extent.Text)".Trim().Trim("'", '"')
        if ($script:TcpkPwshManifestKeys -notcontains $key) { continue }
        $expr = $pair.Item2
        if ($expr -is [System.Management.Automation.Language.PipelineAst]) { $expr = $expr.GetPureExpression() }
        $vals = $null
        if ($expr) { $vals = Get-TcpkPwshLiteralValues $expr }
        if ($expr -is [System.Management.Automation.Language.ArrayExpressionAst]) {
            $vals = @()
            foreach ($s in @($expr.SubExpression.Statements)) {
                $pe = $null
                if ($s -is [System.Management.Automation.Language.PipelineAst]) { $pe = $s.GetPureExpression() }
                $v = $null
                if ($pe) { $v = Get-TcpkPwshLiteralValues $pe }
                if ($null -eq $v) { $vals = $null; break }
                $vals += $v
            }
        }
        if ($null -eq $vals) { $res.Computed++; continue }
        foreach ($v in @($vals)) {
            $t = "$v".Trim()
            if (-not $t) { continue }
            # Windows takes '/' and '\' alike; off Windows (tests) the separator of the host is used.
            if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { $t = $t.Replace('/', '\') } else { $t = $t.Replace('\', '/') }
            $ext = ''
            try { $ext = [System.IO.Path]::GetExtension($t).ToLowerInvariant() } catch { $ext = '' }
            if ($script:TcpkPwshCodeExts -notcontains $ext) { continue }
            if (-not [System.IO.Path]::IsPathRooted($t)) { $t = [System.IO.Path]::Combine($base, $t) }
            if (-not $files.Contains($t)) { $files.Add($t) }
            if ($files.Count -ge $Max) { Write-Verbose "Get-TcpkPwshModuleFiles: '$Entry' names more than $Max files; the first $Max are judged"; break }
        }
    }
    $res.Files = $files.ToArray()
    return $res
}

# A script path from a command line as the process sees it: %VAR% expanded for the account, a
# relative path joined to the working directory of a task. Returns [pscustomobject]@{ Path; Problem }.
function Resolve-TcpkPwshScriptPath {
    param([AllowEmptyString()][string]$Text, [AllowEmptyString()][string]$WorkDir, [string]$Kind, [string]$Identity = 'system')
    $t = "$Text".Trim().Trim('"')
    if ($t.Contains('%')) {
        $x = Expand-TcpkLoaderEnvString -Value $t -Identity $Identity -Bitness '64'
        if (-not $x.Complete) { return [pscustomobject]@{ Path = ''; Problem = "script path '$Text' has an unresolved variable" } }
        $t = "$($x.Value)"
    }
    if (Test-TcpkLocalRootedPath $t) { return [pscustomobject]@{ Path = $t; Problem = '' } }
    if ($Kind -eq 'task' -and $WorkDir -and (Test-TcpkLocalRootedPath $WorkDir) -and -not [System.IO.Path]::IsPathRooted($t)) {
        return [pscustomobject]@{ Path = [System.IO.Path]::Combine($WorkDir, $t); Problem = '' }
    }
    return [pscustomobject]@{ Path = ''; Problem = "script path '$Text' is not a local absolute path" }
}

# The text of one local script, or why it was not read. A share is never opened.
# Returns [pscustomobject]@{ Ok; Text; Problem }.
function Read-TcpkPwshScriptText {
    param([Parameter(Mandatory)][string]$Path, [long]$MaxBytes = 1MB)
    $bar = Get-TcpkSearchPathBar -Path $Path
    if ($bar) { return [pscustomobject]@{ Ok = $false; Text = ''; Problem = "$Path is not opened ($bar)" } }
    try {
        $fi = New-Object System.IO.FileInfo $Path
        if (-not $fi.Exists) { return [pscustomobject]@{ Ok = $false; Text = ''; Problem = "$Path does not exist" } }
        if ($fi.Length -gt $MaxBytes) { return [pscustomobject]@{ Ok = $false; Text = ''; Problem = "$Path is larger than $MaxBytes bytes and was not read" } }
        return [pscustomobject]@{ Ok = $true; Text = [System.IO.File]::ReadAllText($Path); Problem = '' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Text = ''; Problem = "$Path not read: $($_.Exception.Message)" }
    }
}

# Everything one PowerShell command runs, as parsed texts: the -File script, the -Command text and
# the .ps1 files these call by a local path, at most 8 texts.
# Returns [pscustomobject]@{ Imports; Commands; Scripts = string[]; Problems = string[];
# SetsModulePath }. Imports
# carries Origin (the script or 'command line'). Problems lists what was not read or parsed.
function Read-TcpkPwshCommandCode {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Parts, [Parameter(Mandatory)]$Command, [string]$Identity = 'system')
    $res = [pscustomobject]@{ Imports = @(); Commands = 0; Scripts = @(); Problems = @(); SetsModulePath = 0 }
    $imports = New-Object 'System.Collections.Generic.List[object]'
    $scripts = New-Object 'System.Collections.Generic.List[string]'
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $label = "$($Command.Kind) '$($Command.Name)'"
    $work = "$($Command.WorkDir)"
    if ($Parts.WorkDir) { $work = "$($Parts.WorkDir)" }
    $texts = New-Object 'System.Collections.Generic.List[object]'
    if ($Parts.Problem) { $problems.Add("$label`: $($Parts.Problem)") }
    if ($Parts.Mode -eq 'file' -and $Parts.Script) {
        $sp = Resolve-TcpkPwshScriptPath -Text $Parts.Script -WorkDir $work -Kind "$($Command.Kind)" -Identity $Identity
        if ($sp.Problem) { $problems.Add("$label`: $($sp.Problem)") }
        else { $texts.Add([pscustomobject]@{ Path = $sp.Path; Text = $null; Origin = $sp.Path }) }
    } elseif ($Parts.Mode -eq 'command' -and $Parts.Text) {
        $texts.Add([pscustomobject]@{ Path = ''; Text = $Parts.Text; Origin = 'command line' })
    }
    $i = 0
    while ($i -lt $texts.Count -and $i -lt 8) {
        $t = $texts[$i]; $i++
        $body = $t.Text
        if ($t.Path) {
            $r = Read-TcpkPwshScriptText -Path $t.Path
            if (-not $r.Ok) { $problems.Add("$label`: $($r.Problem)"); continue }
            $body = $r.Text
            $scripts.Add($t.Path)
        }
        $p = Get-TcpkPwshImports -Text $body
        if (-not $p.Ok) { $problems.Add("$label`: $($t.Origin) not parsed ($($p.Error))"); continue }
        if ($p.Computed) { $problems.Add("$label`: $($t.Origin) imports $($p.Computed) module(s) by a name that is not in the text") }
        if ($p.HiddenScripts) { $problems.Add("$label`: $($t.Origin) runs $($p.HiddenScripts) script(s) by a path that is not in the text") }
        $res.Commands += $p.Commands
        $res.SetsModulePath += $p.SetsModulePath
        foreach ($m in $p.Imports) { $imports.Add([pscustomobject]@{ Name = $m.Name; How = $m.How; Origin = $t.Origin; Script = $t.Path }) }
        # Scripts the command line or a script calls by path: a script it runs can change
        # PSModulePath or import modules too.
        foreach ($s in $p.Scripts) {
            $sp = Resolve-TcpkPwshScriptPath -Text $s -WorkDir $work -Kind "$($Command.Kind)" -Identity $Identity
            if ($sp.Problem) { $problems.Add("$label`: $($sp.Problem)"); continue }
            if (@($texts | Where-Object { "$($_.Path)" -eq $sp.Path }).Count) { continue }
            $texts.Add([pscustomobject]@{ Path = $sp.Path; Text = $null; Origin = $sp.Path })
        }
    }
    if ($texts.Count -gt $i) { $problems.Add("$label`: more than $i scripts, $($texts.Count - $i) not read") }
    $res.Imports = $imports.ToArray()
    $res.Scripts = $scripts.ToArray()
    $res.Problems = $problems.ToArray()
    return $res
}

# The PSModulePath text a command inherits: the service's own Environment value when it sets one,
# else the machine environment. (The scripts it runs may change it again: Read-TcpkPwshCommandCode
# counts that in SetsModulePath.)
# Returns [pscustomobject]@{ Ok; Value; Source; Problem }. Value $null: no PSModulePath.
function Get-TcpkPwshInheritedModulePath {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Command, $Machine)
    $res = [pscustomobject]@{ Ok = $true; Value = $null; Source = 'machine'; Problem = '' }
    if (-not $Machine -or -not $Machine.Ok) { $res.Ok = $false; $res.Problem = 'machine environment not read' }
    else { foreach ($v in @($Machine.Vars)) { if ("$($v.Name)" -ieq 'PSModulePath') { $res.Value = "$($v.Value)" } } }
    if ("$($Command.Kind)" -eq 'service') {
        $se = Get-TcpkServiceEnvironment -ServiceName "$($Command.Name)"
        if (-not $se.Ok) { $res.Ok = $false; $res.Problem = "Environment value of service '$($Command.Name)' not read ($($se.Error))" }
        elseif ($se.Found -and "$($se.Kind)" -ne 'MultiString') {
            # Not parsed (Get-TcpkServiceEnvironment): what the SCM makes of it is not known.
            $res.Ok = $false; $res.Problem = "Environment value of service '$($Command.Name)': $($se.Note)"
        } else {
            foreach ($v in @($se.Vars)) {
                if ("$($v.Name)" -ieq 'PSModulePath' -and $v.Effective) { $res.Value = "$($v.Value)"; $res.Source = 'service' }
            }
        }
    }
    return $res
}
