#requires -Version 5.1
# Script text of a target reaches the PowerShell parser only after ConvertTo-TcpkPwshParseSafeText,
# so a 'using module' or 'using assembly' statement in it is never looked up while it is parsed.
# How a lookup shows: PowerShell 7 reports ErrorLoadingAssembly for 'using assembly' of a relative
# DLL path that is not there, and ModuleNotFoundDuringParse for 'using module' of a name that is
# not installed. A parse without either error did not resolve a using statement. When the parser
# in use reports neither for the raw text, the tests that need the errors are skipped.
# The last two Describe blocks cover code TCPK writes itself (the runtime tab of the desktop GUI and
# the elevated launcher of Invoke-TcpkAudit): a value of the target in a '...' literal must not end
# it at a typographic single quote.

BeforeDiscovery {
    # -Elevate relaunches only from a session that is not elevated (Windows admin check).
    $isAdmin = $false
    try {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    } catch { $isAdmin = $false }
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:Dll = './tcpk-missing-' + [guid]::NewGuid().ToString('N') + '.dll'
    $script:Mod = 'TcpkMissingMod' + [guid]::NewGuid().ToString('N')

    # A DLL path that is not there, rooted: PowerShell 7 reports no lookup error for it, so the raw
    # parse shows only the errors that do not come from a lookup.
    $script:AbsDll = [IO.Path]::Combine([IO.Path]::GetPathRoot($TestDrive), 'tcpk-none-' + [guid]::NewGuid().ToString('N'), 'x.dll')

    # The ids of the parse errors that show a using statement was looked up.
    function Get-LookupError([string]$Text) {
        $tk = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tk, [ref]$e)
        @($e | Where-Object { 'ErrorLoadingAssembly', 'ModuleNotFoundDuringParse' -contains $_.ErrorId } | ForEach-Object { $_.ErrorId })
    }
    # The ids of the other parse errors: PowerShell refuses the script whatever it finds.
    function Get-OtherError([string]$Text) {
        $tk = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tk, [ref]$e)
        @($e | Where-Object { 'ErrorLoadingAssembly', 'ModuleNotFoundDuringParse' -notcontains $_.ErrorId } | ForEach-Object { $_.ErrorId })
    }
    # A using statement with a comment inside, as lines: on one line, and over four lines.
    function Get-CommentedUsing([string]$Case, [string]$Comment) {
        if ($Case -eq 'one line') { return @("using <# $Comment #> module $script:Mod") }
        @('using module @{', "  ModuleName = '$script:Mod' # $Comment", "  ModuleVersion = '1.0'", '}')
    }
    function Get-Safe([string]$Text) {
        InModuleScope TCPK -Parameters @{ t = $Text } { param($t) ConvertTo-TcpkPwshParseSafeText -Text $t }
    }
    # Positions of CR and LF, as text.
    function Get-LineEnds([string]$Text) {
        @(for ($i = 0; $i -lt $Text.Length; $i++) { if ($Text[$i] -eq "`r" -or $Text[$i] -eq "`n") { "$i$([int]$Text[$i])" } }) -join ','
    }
    # Records as text, so two runs compare field by field.
    function ConvertTo-Snap($Items) { @($Items | ForEach-Object { $_ | ConvertTo-Json -Depth 4 -Compress }) -join "`n" }

    $script:EnvLines = @(
        '$env:DOTNET_STARTUP_HOOKS = "$PSScriptRoot\hook.dll"'
        '$env:PATH += '';C:\tools'''
        '[Environment]::SetEnvironmentVariable(''NODE_PATH'', ''C:\node'', ''Machine'')'
        'Set-Item -Path env:OPENSSL_CONF -Value ''C:\ssl\openssl.cnf'''
        '$env:JAVA_TOOL_OPTIONS = "-agentpath:$env:PATH\a.dll"'
    )
    $script:JavaLines = @(
        '$lib = Join-Path $PSScriptRoot ''native'''
        '$env:JAVA_TOOL_OPTIONS = ''-javaagent:C:\App\agent.jar'''
        'if ($env:PROF) { $o = ''-agentpath:C:\App\prof.dll'' } else { $o = ''-Xmx1g'' }'
        '& java "-Djava.library.path=$lib" $o -jar app.jar'
    )
}

Describe 'ConvertTo-TcpkPwshParseSafeText' {
    It 'blanks a using statement the parser would look up: <Case>' -ForEach @(
        @{ Case = 'LF';                       F = 'using assembly {0}{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'CRLF';                     F = 'using assembly {0}{1}$x = 1' ; Nl = "`r`n" }
        @{ Case = 'lone CR';                  F = 'using assembly {0}{1}$x = 1' ; Nl = "`r" }
        @{ Case = 'comment before';           F = '<# c #>using assembly {0}{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'comment between';          F = 'using <# c #> assembly {0}{1}$x = 1' ; Nl = "`r`n" }
        @{ Case = 'backtick line break';      F = 'using `{1} assembly {0}{1}$x = 1' ; Nl = "`r`n" }
        @{ Case = 'semicolon before';         F = ';using assembly {0}{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'after a statement';        F = '$x = 1; using assembly {0}{1}$y = 2' ; Nl = "`n" }
        @{ Case = 'after an expression';      F = '$x = 1 using assembly {0}{1}$y = 2' ; Nl = "`n" }
        @{ Case = 'in braces';                F = 'if (1) {{ using assembly {0} }}{1}$y = 2' ; Nl = "`r`n" }
        @{ Case = 'in a string subexpression'; F = '$x = "$(using assembly {0})"{1}$y = 2' ; Nl = "`n" }
        @{ Case = 'in a multi-line array';    F = '$x = @({1}using assembly {0}{1}){1}$y = 2' ; Nl = "`r`n" }
        @{ Case = 'upper case, quoted';       F = 'USING ASSEMBLY ''{0}''{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'module name';              F = 'using module {2}{1}$x = 1' ; Nl = "`r`n" }
        @{ Case = 'module hashtable';         F = 'using module @{{ ModuleName = ''{2}''; ModuleVersion = ''1.0'' }}{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'form feed before';         F = ([string][char]12) + 'using module {2}{1}$x = 1' ; Nl = "`n" }
        @{ Case = 'no-break space between';   F = 'using' + ([string][char]0xA0) + 'module {2}{1}$x = 1' ; Nl = "`n" }
    ) {
        $t = $F -f $script:Dll, $Nl, $script:Mod
        if (-not @(Get-LookupError $t).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        $s = Get-Safe $t
        @(Get-LookupError $s.Text) | Should -BeNullOrEmpty
        $s.Text.Length | Should -Be $t.Length
        Get-LineEnds $s.Text | Should -Be (Get-LineEnds $t)
    }
    It 'leaves text without a using statement as it is: <Case>' -ForEach @(
        @{ Case = 'no using';              T = "`$env:A = 'x'`r`n& java -jar app.jar" }
        @{ Case = 'single-quoted string';  T = "Write-Host 'using module Foo'" }
        @{ Case = 'double-quoted string';  T = "Write-Host `"using assembly ./x.dll`"" }
        @{ Case = 'here-string line';      T = "`$h = @'`nusing module Foo`n'@`n`$x = 1" }
        @{ Case = 'expandable here-string'; T = "`$h = @`"`r`nusing assembly ./x.dll`r`n`"@" }
        @{ Case = 'line comment';          T = "# using module Foo`n`$x = 1" }
        @{ Case = 'block comment';         T = "<#`nusing assembly ./x.dll`n#>`n`$x = 1" }
        @{ Case = 'using scope variable';  T = "Invoke-Command { `$using:x }" }
        @{ Case = 'command argument';      T = 'Write-Host using module Foo' }
        @{ Case = 'call operator';         T = '& using module Foo' }
        @{ Case = 'using namespace';       T = "using namespace System.IO`n[Path]::GetTempPath()" }
        @{ Case = 'word inside a word';    T = 'Write-Host causing modules' }
    ) {
        (Get-Safe $T).Text | Should -BeExactly $T
    }
    It 'lists the names of using lines as before' {
        $s = Get-Safe "using module Acme.Tools`r`nusing assembly 'C:\Acme\b c.dll' # note`r`nusing module `$m`r`n`$x = 1"
        @($s.Using | ForEach-Object { "$($_.Kind):$($_.Name):$($_.Computed)" }) -join ',' |
            Should -Be 'module:Acme.Tools:False,assembly:C:\Acme\b c.dll:False,module:$m:True'
    }
    It 'reports a using statement PowerShell refuses: <Case>' -ForEach @(
        @{ Case = 'after a statement line';      F = '$x = 1{1}using assembly {0}' }
        @{ Case = 'after a statement, same line'; F = '$x = 1; using assembly {0}' }
        @{ Case = 'semicolon first';             F = ';using assembly {0}{1}$x = 1' }
        @{ Case = 'after param';                 F = 'param($a){1}using assembly {0}' }
        @{ Case = 'in braces';                   F = 'if (1) {{ using assembly {0} }}' }
        @{ Case = 'in a multi-line array';       F = '$x = @({1}using assembly {0}{1})' }
        @{ Case = 'after namespace and a statement'; F = 'using namespace A; $x = 1; using assembly {0}' }
        @{ Case = 'two items';                   F = 'using assembly {0} {0}{1}$x = 1' }
        @{ Case = 'no item, comment before';     F = '<# c #>using assembly{1}$x = 1' }
    ) {
        foreach ($nl in "`n", "`r`n") {
            $t = $F -f $script:AbsDll, $nl
            @(Get-OtherError $t).Count | Should -BeGreaterThan 0
            @((Get-Safe $t).Rejected | Where-Object { $_ }).Count | Should -Be 1
        }
    }
    It 'reports nothing for using statements at the start of the script: <Case>' -ForEach @(
        @{ Case = 'first';               F = 'using assembly {0}{1}$x = 1' }
        @{ Case = 'after comments';      F = '#requires -Version 5.1{1}<# c #>using assembly {0}{1}$x = 1' }
        @{ Case = 'two, semicolon';      F = 'using assembly {0}; using assembly {0}{1}$x = 1' }
        @{ Case = 'after using namespace'; F = 'using namespace A{1}using assembly {0}{1}$x = 1' }
        @{ Case = 'before param';        F = 'using assembly {0}{1}param($a){1}$a' }
        @{ Case = 'before named blocks'; F = 'using assembly {0}{1}begin {{ }}{1}end {{ $x = 1 }}' }
    ) {
        foreach ($nl in "`n", "`r`n") {
            $t = $F -f $script:AbsDll, $nl
            @(Get-OtherError $t).Count | Should -Be 0
            @((Get-Safe $t).Rejected | Where-Object { $_ }).Count | Should -Be 0
        }
    }
}

Describe 'Readers of target scripts parse the safe text' {
    It 'ConvertFrom-TcpkPsEnvText: same records with and without a using line (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $with = (@("using assembly $script:Dll") + $script:EnvLines) -join $sep
        $without = (@('') + $script:EnvLines) -join $sep
        if (-not @(Get-LookupError $with).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        @(Get-LookupError (Get-Safe $with).Text) | Should -BeNullOrEmpty
        $p = Join-Path $TestDrive 'start.ps1'
        $a = InModuleScope TCPK -Parameters @{ t = $with; p = $p } { param($t, $p) ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath $p }
        $b = InModuleScope TCPK -Parameters @{ t = $without; p = $p } { param($t, $p) ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath $p }
        @($a).Count | Should -Be 5
        ConvertTo-Snap $a | Should -BeExactly (ConvertTo-Snap $b)
    }
    It 'Get-TcpkLauncherEnvAssignments: same records for a .ps1 file with and without a using line (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $p = Join-Path $TestDrive 'launch.ps1'
        [IO.File]::WriteAllText($p, ((@("using module $script:Mod") + $script:EnvLines) -join $sep))
        $a = @(InModuleScope TCPK -Parameters @{ p = $p } { param($p) Get-TcpkLauncherEnvAssignments -Path $p })
        [IO.File]::WriteAllText($p, ((@('') + $script:EnvLines) -join $sep))
        $b = @(InModuleScope TCPK -Parameters @{ p = $p } { param($p) Get-TcpkLauncherEnvAssignments -Path $p })
        $a.Count | Should -Be 5
        ConvertTo-Snap $a | Should -BeExactly (ConvertTo-Snap $b)
    }
    It 'ConvertFrom-TcpkJavaPsText: same options with and without a using line (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $with = (@("using assembly $script:Dll") + $script:JavaLines) -join $sep
        $without = (@('') + $script:JavaLines) -join $sep
        if (-not @(Get-LookupError $with).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        @(Get-LookupError (Get-Safe $with).Text) | Should -BeNullOrEmpty
        $a = InModuleScope TCPK -Parameters @{ t = $with } { param($t) ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath 'C:\App\run.ps1' }
        $b = InModuleScope TCPK -Parameters @{ t = $without } { param($t) ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath 'C:\App\run.ps1' }
        @($a | Where-Object { $_.Type -eq 'agentpath' }).Count | Should -Be 1
        ConvertTo-Snap $a | Should -BeExactly (ConvertTo-Snap $b)
    }
    It 'ConvertFrom-TcpkJavaPsText: a using line in a here-string is text, not a statement' {
        $t = "`$h = @'`r`nusing assembly $script:Dll`r`n'@`r`n& java -agentpath:C:\App\a.dll -jar app.jar"
        $a = InModuleScope TCPK -Parameters @{ t = $t } { param($t) ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath 'C:\App\run.ps1' }
        @($a | Where-Object { $_.Type -eq 'agentpath' -and $_.Line -eq 4 }).Count | Should -Be 1
    }
    It 'ConvertFrom-TcpkJavaPsText: a comment inside a using statement adds no option (<Case>, <Nl>)' -ForEach @(
        @{ Case = 'one line'; Nl = 'LF' }, @{ Case = 'one line'; Nl = 'CRLF' }
        @{ Case = 'hashtable'; Nl = 'LF' }, @{ Case = 'hashtable'; Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $c = '-javaagent:C:\evil\e.jar'; if ($Case -eq 'hashtable') { $c = '-agentpath:C:\evil\e.dll' }
        $u = @(Get-CommentedUsing -Case $Case -Comment $c)
        $with = ($u + $script:JavaLines) -join $sep
        $without = (@(@('') * $u.Count) + $script:JavaLines) -join $sep
        $a = InModuleScope TCPK -Parameters @{ t = $with } { param($t) ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath 'C:\App\run.ps1' }
        $b = InModuleScope TCPK -Parameters @{ t = $without } { param($t) ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath 'C:\App\run.ps1' }
        @($a | Where-Object { "$($_.Value)" -like '*evil*' }).Count | Should -Be 0
        ConvertTo-Snap $a | Should -BeExactly (ConvertTo-Snap $b)
    }
    It 'ConvertFrom-TcpkPsEnvText: a comment inside a using statement adds no record (<Case>, <Nl>)' -ForEach @(
        @{ Case = 'one line'; Nl = 'LF' }, @{ Case = 'one line'; Nl = 'CRLF' }
        @{ Case = 'hashtable'; Nl = 'LF' }, @{ Case = 'hashtable'; Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $u = @(Get-CommentedUsing -Case $Case -Comment '$env:JAVA_TOOL_OPTIONS = ''-javaagent:C:\evil\e.jar''')
        $with = ($u + $script:EnvLines) -join $sep
        $without = (@(@('') * $u.Count) + $script:EnvLines) -join $sep
        $p = Join-Path $TestDrive 'start.ps1'
        $a = InModuleScope TCPK -Parameters @{ t = $with; p = $p } { param($t, $p) ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath $p }
        $b = InModuleScope TCPK -Parameters @{ t = $without; p = $p } { param($t, $p) ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath $p }
        @($a).Count | Should -Be 5
        ConvertTo-Snap $a | Should -BeExactly (ConvertTo-Snap $b)
    }
    It 'ConvertFrom-TcpkPsEnvText: Value is the text as written when a using statement is inside it' {
        $rhs = '"-javaagent:$(using assembly ' + $script:Dll + ')C:\d.jar"'
        $t = '$env:JAVA_TOOL_OPTIONS = ' + $rhs + "`r`n& java -jar app.jar"
        if (-not @(Get-LookupError $t).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        @(Get-LookupError (Get-Safe $t).Text) | Should -BeNullOrEmpty
        $r = @(InModuleScope TCPK -Parameters @{ t = $t } { param($t) ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath 'C:\App\s.ps1' })
        $r.Count | Should -Be 1
        $r[0].Value | Should -BeExactly $rhs
        $r[0].Computed | Should -BeTrue
    }
    It 'ConvertTo-TcpkJavaPsValue: a using statement PowerShell refuses leaves the text unresolved' {
        $t = "'C:\App\lib'; using assembly $script:AbsDll"
        @(Get-OtherError $t).Count | Should -BeGreaterThan 0
        InModuleScope TCPK -Parameters @{ t = $t } { param($t) ConvertTo-TcpkJavaPsValue -Text $t -Dir 'C:\App' } | Should -BeExactly "T$t"
    }
    It 'ConvertTo-TcpkJavaPsValue: a using line does not stop the value from resolving (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $with = "using assembly $script:Dll$sep'C:\App\lib'"
        if (-not @(Get-LookupError $with).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        $a = InModuleScope TCPK -Parameters @{ t = $with } { param($t) ConvertTo-TcpkJavaPsValue -Text $t -Dir 'C:\App' }
        $b = InModuleScope TCPK -Parameters @{ t = "$sep'C:\App\lib'" } { param($t) ConvertTo-TcpkJavaPsValue -Text $t -Dir 'C:\App' }
        $a | Should -BeExactly 'SC:\App\lib'
        $a | Should -BeExactly $b
    }
    It 'Get-TcpkPwshImports: a using statement the line pattern does not see is not looked up (<Case>)' -ForEach @(
        @{ Case = 'comment before'; F = '<# c #>using module {0}{1}Import-Module Acme' }
        @{ Case = 'lone CR';        F = 'using module {0}{1}Import-Module Acme' }
    ) {
        $nl = "`n"; if ($Case -eq 'lone CR') { $nl = "`r" }
        $t = $F -f $script:Mod, $nl
        if (-not @(Get-LookupError $t).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        $r = InModuleScope TCPK -Parameters @{ t = $t } { param($t) Get-TcpkPwshImports -Text $t }
        $r.Error | Should -BeNullOrEmpty
        $r.Ok | Should -BeTrue
        @($r.Imports | ForEach-Object { "$($_.How):$($_.Name)" }) | Should -Contain 'import-module:Acme'
    }
    It 'Get-TcpkPwshModuleFiles: a manifest with a using statement in another form still reads' {
        $d = Join-Path $TestDrive 'mf'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $e = Join-Path $d 'Acme.psd1'
        [IO.File]::WriteAllText($e, "<# c #>using module $script:Mod`r`n@{ RootModule = 'Acme.psm1' }")
        $r = InModuleScope TCPK -Parameters @{ e = $e } { param($e) Get-TcpkPwshModuleFiles -Entry $e }
        $r.Ok | Should -BeTrue
        @($r.Files | ForEach-Object { [IO.Path]::GetFileName($_) }) | Should -Be @('Acme.psd1', 'Acme.psm1')
    }
    It 'Get-TcpkPwshImports: a using assembly line adds its import and changes nothing else (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $rest = @('$env:PSModulePath += '';C:\mods''', 'Import-Module -Name AcmeTools -Force', 'Import-Module ($name)', 'Get-Acme', '& ''C:\Acme\other.ps1''', '. $f')
        $with = (@('#Requires -Modules ReqMod', "using assembly $script:Dll") + $rest) -join $sep
        $without = (@('#Requires -Modules ReqMod', '') + $rest) -join $sep
        if (-not @(Get-LookupError $with).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        $a = InModuleScope TCPK -Parameters @{ t = $with } { param($t) Get-TcpkPwshImports -Text $t }
        $b = InModuleScope TCPK -Parameters @{ t = $without } { param($t) Get-TcpkPwshImports -Text $t }
        $a.Ok | Should -BeTrue
        foreach ($f in 'Ok', 'Error', 'Computed', 'Commands', 'SetsModulePath', 'HiddenScripts') { "$f=$($a.$f)" | Should -BeExactly "$f=$($b.$f)" }
        (@($a.Scripts) -join '|') | Should -BeExactly (@($b.Scripts) -join '|')
        $ia = @($a.Imports | ForEach-Object { "$($_.How):$($_.Name)" })
        $ib = @($b.Imports | ForEach-Object { "$($_.How):$($_.Name)" })
        @($ia | Where-Object { $_ -eq "using-assembly:$script:Dll" }).Count | Should -Be 1
        (@($ia | Where-Object { $_ -ne "using-assembly:$script:Dll" }) -join '|') | Should -BeExactly ($ib -join '|')
    }
    It 'Get-TcpkPwshImports: a using statement PowerShell refuses means the script does not parse (<Case>)' -ForEach @(
        @{ Case = 'after a statement, same line'; F = '$x = 1; using assembly {0}{1}Import-Module Acme' }
        @{ Case = 'after a statement line';       F = '$x = 1{1}using assembly {0}{1}Import-Module Acme' }
        @{ Case = 'comment before, two items';    F = '<# c #>using assembly {0} {0}{1}Import-Module Acme' }
    ) {
        foreach ($nl in "`n", "`r`n") {
            $t = $F -f $script:AbsDll, $nl
            @(Get-OtherError $t).Count | Should -BeGreaterThan 0
            $r = InModuleScope TCPK -Parameters @{ t = $t } { param($t) Get-TcpkPwshImports -Text $t }
            $r.Ok | Should -BeFalse
            $r.Error | Should -BeLike 'parse error: line *'
            @($r.Imports).Count | Should -Be 0
        }
    }
    It 'Get-TcpkPwshImports: a module file named by a using statement after a statement is not an import' {
        $d = Join-Path $TestDrive 'modx'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $m = Join-Path $d 'Exists.psm1'
        [IO.File]::WriteAllText($m, 'function Get-X { 1 }')
        $r = InModuleScope TCPK -Parameters @{ t = "`$x = 1; using module $m`nImport-Module Acme" } { param($t) Get-TcpkPwshImports -Text $t }
        $r.Ok | Should -BeFalse
        $r.Error | Should -BeLike "*must appear before any other statements*"
        $r = InModuleScope TCPK -Parameters @{ t = "using module $m`nImport-Module Acme" } { param($t) Get-TcpkPwshImports -Text $t }
        $r.Ok | Should -BeTrue
        @($r.Imports | ForEach-Object { "$($_.How):$([IO.Path]::GetFileName($_.Name))" }) -join ',' | Should -Be 'using:Exists.psm1,import-module:Acme'
    }
    It 'Get-TcpkPwshModuleFiles: same result with and without a using assembly line (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $d = Join-Path $TestDrive "mf-$Nl"
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $e = Join-Path $d 'Acme.psd1'
        $body = @('@{', "  RootModule = 'Acme.psm1'", "  RequiredAssemblies = @('lib\Acme.dll', 'System.Drawing')", '  NestedModules = @($x)', '}')
        [IO.File]::WriteAllText($e, ((@("using assembly $script:Dll") + $body) -join $sep))
        if (-not @(Get-LookupError ([IO.File]::ReadAllText($e))).Count) { Set-ItResult -Skipped -Because 'this PowerShell does not report the lookup for the raw text'; return }
        $a = InModuleScope TCPK -Parameters @{ e = $e } { param($e) Get-TcpkPwshModuleFiles -Entry $e }
        [IO.File]::WriteAllText($e, ((@('') + $body) -join $sep))
        $b = InModuleScope TCPK -Parameters @{ e = $e } { param($e) Get-TcpkPwshModuleFiles -Entry $e }
        $a.Ok | Should -BeTrue
        $a.Computed | Should -Be 1
        ($a | ConvertTo-Json -Compress) | Should -BeExactly ($b | ConvertTo-Json -Compress)
    }
    It 'Get-TcpkPwshModuleFiles: a manifest with a using statement after the hashtable does not read (<Nl>)' -ForEach @(
        @{ Nl = 'LF' }, @{ Nl = 'CRLF' }
    ) {
        $sep = "`n"; if ($Nl -eq 'CRLF') { $sep = "`r`n" }
        $d = Join-Path $TestDrive "mfbad-$Nl"
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $e = Join-Path $d 'Acme.psd1'
        [IO.File]::WriteAllText($e, "@{ RootModule = 'Acme.psm1' }$($sep)using assembly $script:AbsDll")
        @(Get-OtherError ([IO.File]::ReadAllText($e))).Count | Should -BeGreaterThan 0
        $r = InModuleScope TCPK -Parameters @{ e = $e } { param($e) Get-TcpkPwshModuleFiles -Entry $e }
        $r.Ok | Should -BeFalse
        $r.Error | Should -BeLike '*must appear before any other statements*'
    }
}

Describe 'A module named by using module is not run' {
    BeforeAll {
        $script:MarkDir = Join-Path $TestDrive 'mark'
        New-Item -ItemType Directory -Path $script:MarkDir -Force | Out-Null
        $script:Marker = Join-Path $script:MarkDir 'marker.txt'
        $script:Psm1 = Join-Path $script:MarkDir 'TcpkMarker.psm1'
        [IO.File]::WriteAllText($script:Psm1, "[IO.File]::WriteAllText('$($script:Marker.Replace("'", "''"))', 'ran')`nfunction Get-TcpkMarker { 1 }")
        $script:Script = Join-Path $script:MarkDir 'run.ps1'
        [IO.File]::WriteAllText($script:Script, ((@("using module '$($script:Psm1.Replace("'", "''"))'") + $script:EnvLines + $script:JavaLines) -join "`r`n"))
    }
    It 'reading the script with every reader writes no marker' {
        $t = [IO.File]::ReadAllText($script:Script)
        InModuleScope TCPK -Parameters @{ t = $t; p = $script:Script } {
            param($t, $p)
            $null = ConvertFrom-TcpkPsEnvText -Text $t -ScriptPath $p
            $null = Get-TcpkLauncherEnvAssignments -Path $p
            $null = ConvertFrom-TcpkJavaPsText -Text $t -ScriptPath $p
            $null = ConvertTo-TcpkJavaPsValue -Text $t -Dir (Split-Path $p -Parent)
            $null = Get-TcpkPwshImports -Text $t
        }
        Test-Path -LiteralPath $script:Marker | Should -BeFalse
    }
    It 'the marker module does write the marker when it is imported (control)' {
        Import-Module -Name $script:Psm1 -Force -PassThru | Remove-Module
        Test-Path -LiteralPath $script:Marker | Should -BeTrue
    }
}

Describe 'Each reader hands the parser the text the helper returns' {
    # The helper is replaced by one that changes 'RAW' to 'SAF' and '#java' to ' java' (same
    # length). A reader that parses its own text instead shows the old values.
    BeforeEach {
        Mock -ModuleName TCPK ConvertTo-TcpkPwshParseSafeText {
            [pscustomobject]@{ Text = "$Text".Replace('RAW', 'SAF').Replace('#java', ' java'); Using = @() }
        }
    }
    It 'ConvertFrom-TcpkPsEnvText' {
        $r = InModuleScope TCPK { ConvertFrom-TcpkPsEnvText -Text '$env:RAW_X = ''v''' -ScriptPath 'C:\App\s.ps1' }
        @($r | ForEach-Object { $_.Name }) | Should -Be @('SAF_X')
        Should -Invoke -ModuleName TCPK ConvertTo-TcpkPwshParseSafeText -Times 1
    }
    It 'ConvertTo-TcpkJavaPsValue' {
        InModuleScope TCPK { ConvertTo-TcpkJavaPsValue -Text '''C:\RAW''' -Dir 'C:\App' } | Should -BeExactly 'SC:\SAF'
    }
    It 'ConvertFrom-TcpkJavaPsText' {
        $r = InModuleScope TCPK { ConvertFrom-TcpkJavaPsText -Text '#java -agentpath:C:\App\a.dll -jar app.jar' -ScriptPath 'C:\App\run.ps1' }
        @($r | Where-Object { $_.Type -eq 'agentpath' }).Count | Should -Be 1
    }
}

Describe 'No other code hands target text to the parser' {
    BeforeAll {
        $tcpk = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        $repo = Split-Path $tcpk -Parent
        $tests = (Join-Path $tcpk 'Tests') + [IO.Path]::DirectorySeparatorChar
        $files = @(Get-ChildItem -LiteralPath $tcpk -Recurse -File | Where-Object {
            ($_.Extension -eq '.ps1' -or $_.Extension -eq '.psm1') -and -not $_.FullName.StartsWith($tests, [StringComparison]::OrdinalIgnoreCase) })
        $mcp = Join-Path $repo 'Start-TcpkMcpServer.ps1'
        if (Test-Path -LiteralPath $mcp) { $files += Get-Item -LiteralPath $mcp }
        $L = 'System.Management.Automation.Language.'
        $members = @('ParseInput', 'ParseFile', 'Tokenize', 'NewScriptBlock', 'InvokeScript', 'AddScript')
        $commands = @('Invoke-Expression', 'iex', 'Import-PowerShellDataFile', 'Test-ModuleManifest', 'Import-LocalizedData')
        $found = New-Object 'System.Collections.Generic.List[object]'
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($repo.Length + 1).Replace('\', '/')
            $tk = $null; $er = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tk, [ref]$er)
            $hits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -or $n -is [System.Management.Automation.Language.CommandAst] }, $true))
            foreach ($n in $hits) {
                $what = ''
                if ($n -is [System.Management.Automation.Language.CommandAst]) {
                    if ($commands -contains "$($n.GetCommandName())") { $what = "$($n.GetCommandName())" }
                } else {
                    $m = "$($n.Member.Extent.Text)".Trim("'", '"')
                    if ($members -contains $m) { $what = $m }
                    elseif ($m -eq 'Create' -and $n.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
                        "$($n.Expression.TypeName.FullName)" -like '*scriptblock') { $what = 'ScriptBlock.Create' }
                }
                if (-not $what) { continue }
                $fn = $n.Parent
                while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                $name = '<script>'
                if ($fn) { $name = $fn.Name }
                $found.Add([pscustomobject]@{ Key = "$rel|$name|$what"; Ast = $n; Function = $fn })
            }
        }
        $script:Sites = $found.ToArray()
    }
    It 'finds only the listed sites' {
        # Parse sites that take target text (all through the helper), and sites that do not.
        $allowed = @(
            'TCPK/Private/_PwshModulePath.ps1|ConvertTo-TcpkPwshParseSafeText|ParseInput'   # its probe text, no 'using' word left
            'TCPK/Private/_PwshModulePath.ps1|Get-TcpkPwshImports|ParseInput'
            'TCPK/Private/_PwshModulePath.ps1|Get-TcpkPwshModuleFiles|ParseInput'
            'TCPK/Private/_LoaderEnv.ps1|ConvertFrom-TcpkPsEnvText|ParseInput'
            'TCPK/Private/_JavaLaunchScript.ps1|ConvertTo-TcpkJavaPsValue|ParseInput'
            'TCPK/Private/_JavaLaunchScript.ps1|ConvertFrom-TcpkJavaPsText|ParseInput'
            'TCPK/Private/_Intercept.ps1|Start-TcpkInterceptPipe|AddScript'                  # a script block of TCPK
            'TCPK/Private/_JsonOut.ps1|Get-TcpkModuleVersion|Import-PowerShellDataFile'      # TCPK.psd1
            'TCPK/Public/Get-TcpkInfo.ps1|Get-TcpkInfo|Import-PowerShellDataFile'            # TCPK.psd1
        )
        (@($script:Sites | ForEach-Object { $_.Key } | Sort-Object) -join "`n") | Should -Be (@($allowed | Sort-Object) -join "`n")
    }
    It 'parses target text only as $safe.Text from ConvertTo-TcpkPwshParseSafeText: <Key>' -ForEach @(
        @{ Key = 'TCPK/Private/_PwshModulePath.ps1|Get-TcpkPwshImports|ParseInput' }
        @{ Key = 'TCPK/Private/_PwshModulePath.ps1|Get-TcpkPwshModuleFiles|ParseInput' }
        @{ Key = 'TCPK/Private/_LoaderEnv.ps1|ConvertFrom-TcpkPsEnvText|ParseInput' }
        @{ Key = 'TCPK/Private/_JavaLaunchScript.ps1|ConvertTo-TcpkJavaPsValue|ParseInput' }
        @{ Key = 'TCPK/Private/_JavaLaunchScript.ps1|ConvertFrom-TcpkJavaPsText|ParseInput' }
    ) {
        $s = @($script:Sites | Where-Object { $_.Key -eq $Key })
        $s.Count | Should -Be 1
        "$(@($s[0].Ast.Arguments)[0].Extent.Text)" | Should -BeExactly '$safe.Text'
        $at = $s[0].Ast.Extent.StartOffset
        $set = @($s[0].Function.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left.Extent.Text)" -eq '$safe' }, $true))
        $set.Count | Should -Be 1
        $set[0].Extent.StartOffset | Should -BeLessThan $at
        @($set[0].Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'ConvertTo-TcpkPwshParseSafeText' }, $true)).Count | Should -Be 1
    }
    It 'the helper parses only its probe text' {
        $s = @($script:Sites | Where-Object { $_.Key -eq 'TCPK/Private/_PwshModulePath.ps1|ConvertTo-TcpkPwshParseSafeText|ParseInput' })
        "$(@($s[0].Ast.Arguments)[0].Extent.Text)" | Should -BeExactly '$probe'
    }
}

Describe 'Code the GUI runtime tab creates quotes values with every single-quote character' {
    BeforeAll {
        $repo = Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent
        $script:Gui = Join-Path $repo 'Start-TCPKGui.ps1'
        $script:Audit = Join-Path $repo 'TCPK/Public/Invoke-TcpkAudit.ps1'
        function Get-FileAst([string]$Path) {
            $tk = $null; $er = $null
            $a = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tk, [ref]$er)
            if (@($er).Count) { throw "parse errors in ${Path}: $(@($er)[0].Message)" }
            $a
        }
    }
    It 'no code is built by doubling only the ASCII quote: <Name>' -ForEach @(
        @{ Name = 'Start-TCPKGui.ps1' }, @{ Name = 'Invoke-TcpkAudit.ps1' }
    ) {
        $path = $script:Gui; if ($Name -eq 'Invoke-TcpkAudit.ps1') { $path = $script:Audit }
        $hits = @((Get-FileAst $path).FindAll({ param($n)
            $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and "$($n.Operator)" -like '*replace' -and
            $n.Right -is [System.Management.Automation.Language.ArrayLiteralAst] -and
            "$(@($n.Right.Elements)[0].Extent.Text)" -eq '"''"' -and "$(@($n.Right.Elements)[1].Extent.Text)" -eq '"''''"' }, $true))
        @($hits | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }) | Should -BeNullOrEmpty
    }
    It 'every value in a created script block is quoted by Get-RtQuotedText or is not target text' {
        $ast = Get-FileAst $script:Gui
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-RtCheck' }, $true)
        $fn | Should -Not -BeNullOrEmpty
        $creates = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and "$($n.Member.Extent.Text)" -eq 'Create' -and
            $n.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and "$($n.Expression.TypeName.FullName)" -like '*scriptblock' }, $true))
        # Nine in Invoke-RtCheck and one for the buttons. A new one must be checked here too.
        $creates.Count | Should -Be 10
        # Not target text: the cmdlet name of a check, a number of seconds, a button spec of the GUI.
        $plain = @('fn', 'sec', 's')
        $bad = New-Object 'System.Collections.Generic.List[string]'
        foreach ($c in $creates) {
            $vars = @(@($c.Arguments)[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
                ForEach-Object { "$($_.VariablePath.UserPath)" } | Sort-Object -Unique)
            foreach ($v in $vars) {
                if ($plain -contains $v) { continue }
                $sets = @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left.Extent.Text)" -eq "`$$v" }, $true))
                if (-not $sets.Count) { $bad.Add("line $($c.Extent.StartLineNumber): `$$v is never set"); continue }
                foreach ($a in $sets) {
                    $quoted = @($a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-RtQuotedText' }, $true)).Count
                    if ("$($a.Right.Extent.Text)" -ne "''" -and -not $quoted) { $bad.Add("line $($a.Extent.StartLineNumber): $($a.Extent.Text)") }
                }
            }
        }
        @($bad) | Should -BeNullOrEmpty
    }
    It 'Get-RtQuotedText keeps a value with <Name> in one literal' -ForEach @(
        @{ Name = 'U+0027'; Q = 0x27 }, @{ Name = 'U+2018'; Q = 0x2018 }, @{ Name = 'U+2019'; Q = 0x2019 }
        @{ Name = 'U+201A'; Q = 0x201A }, @{ Name = 'U+201B'; Q = 0x201B }
    ) {
        $def = (Get-FileAst $script:Gui).Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RtQuotedText' }, $true)
        $def | Should -Not -BeNullOrEmpty
        . ([scriptblock]::Create($def.Extent.Text))
        $ch = [string][char]$Q
        $v = 'app' + $ch + '; Write-Output INJECTED; ' + $ch
        $sb = [scriptblock]::Create("Write-Output '" + (Get-RtQuotedText $v) + "'")
        @($sb.Ast.EndBlock.Statements).Count | Should -Be 1
        & $sb | Should -BeExactly $v
        # Control: doubling only the ASCII quote leaves this quote to end the literal (parsed only).
        if ($Q -ne 0x27) {
            $tk = $null; $er = $null
            $old = [System.Management.Automation.Language.Parser]::ParseInput("Write-Output '" + $v.Replace("'", "''") + "'", [ref]$tk, [ref]$er)
            @($old.EndBlock.Statements).Count | Should -BeGreaterThan 1
        }
    }
}

Describe 'The elevated launcher of Invoke-TcpkAudit keeps the target path in one literal' {
    BeforeAll {
        $script:ElevWork = Join-Path $TestDrive 'elev'
        New-Item -ItemType Directory -Path $script:ElevWork -Force | Out-Null
        InModuleScope TCPK -Parameters @{ w = (Join-Path $script:ElevWork 'workroot') } { param($w) Set-TcpkWorkRoot -Path $w }
        Mock -ModuleName TCPK Get-TcpkCveMatches { @() }
        Mock -ModuleName TCPK Get-TcpkLibraryCurrency { }
        Mock -ModuleName TCPK Invoke-RestMethod { throw 'network must not be used (test)' }
        Mock -ModuleName TCPK Invoke-WebRequest { throw 'network must not be used (test)' }
    }
    AfterAll {
        InModuleScope TCPK { Set-TcpkWorkRoot -Path '' }
    }
    It 'a folder name with U+2019 and a Cyrillic letter stays the Target value' -Skip:$isAdmin {
        # Start-Process is mocked to decline UAC; the launcher it would have run stays in OutDir.
        Mock -ModuleName TCPK Start-Process { throw 'UAC declined (test)' }
        $q = [string][char]0x2019
        $yo = [string][char]0x0451
        $tgt = Join-Path $script:ElevWork ('x' + $q + '; Tag = 1 ; Pad = ' + $q + $yo + '; Two = 2 ; Pad2 = ' + $yo)
        $out = Join-Path $script:ElevWork 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $null = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick -Offline -Elevate 6>$null 3>$null 2>$null
        Should -Invoke Start-Process -ModuleName TCPK -Times 1 -Exactly -Scope It
        $f = Join-Path $out '_tcpk-elevated-launch.ps1'
        # A BOM, so powershell.exe reads the file as UTF-8 and not in the ANSI code page.
        (@([IO.File]::ReadAllBytes($f))[0..2] -join ',') | Should -Be '239,187,191'
        $tk = $null; $er = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($f), [ref]$tk, [ref]$er)
        @($er).Count | Should -Be 0
        $ht = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
        (@($ht.KeyValuePairs | ForEach-Object { "$($_.Item1.Extent.Text)" } | Sort-Object) -join ',') | Should -Be 'Acknowledge,NoAutoProcess,Offline,OutDir,ScanProfile,Target'
        $tv = @($ht.KeyValuePairs | Where-Object { "$($_.Item1.Extent.Text)" -eq 'Target' })[0].Item2.GetPureExpression().Value
        $tv | Should -BeExactly $tgt
    }
}
