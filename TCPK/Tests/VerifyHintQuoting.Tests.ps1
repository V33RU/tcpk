#requires -Version 5.1
# Get-TcpkVerifyHint builds the paste-and-run block shown in the HTML, Excel, Markdown and
# intel reports. File and Evidence come from the audited target: file names, manifest
# aliases, URLs, pipe names, CLSIDs. These tests parse every generated block with the
# PowerShell parser and check that no such value adds a command, ends a '#' comment line
# or leaves its string literal. Nothing generated is ever run.
#
# Offline and Windows-free: the helper file is dot-sourced, no module import.

BeforeAll {
    . (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Private/_VerifyHint.ps1')

    $script:Marker = 'Invoke-TcpkHintMarker'

    # One RuleId for every branch of the switch, so a new branch that writes a raw value
    # into its command is caught too.
    $script:Rules = @(
        'pe.missing-mitigations', 'pe-imports.phantom', 'dllsearch.phantom-dll', 'pe-exports.x',
        'authenticode.pe-not-signed', 'codeintegrity.x', 'strongname.x', 'secrets.x',
        'app-config.connstring', 'session.x', 'tls-bypass.cert-callback-accepts-all', 'tls-bypass.x',
        'callsites.disabled-cert-validation', 'deser.idunno-anticsrf-module', 'deser.x', 'xxe.x',
        'webview2.x', 'callsites.x', 'csv.x', 'backend.endpoint', 'endpoints.x', 'scheme.x',
        'update.x', 'tls.x', 'ports.x', 'pipe.x', 'pipe-dacl', 'com.x', 'msix.com-server',
        'registry.weak-dacl', 'registry.footprint', 'acl.x', 'install-dir.x', 'scheduled-task.x',
        'driver.x', 'uac.x', 'wmi.x', 'dpapi.x', 'cve.CVE-2026-1', 'log.x', 'named-object.x',
        'antidebug.x', 'wer.x', 'window.exists', 'wcf.x', 'entropy.x', 'crypto.x', 'jwt.x',
        'keymaterial.x', 'truststore.x', 'aiserver.local-server', 'aiserver.engine-library',
        'aiserver.unauth-reachable', 'selfhost.x', 'zipslip.x', 'debugflags.x', 'firewall.x',
        'avexclusion.x', 'servicebin.x', 'taskbin.x', 'process.dacl', 'memsecret.x',
        'attacksurface.x', 'chain.x', 'protocol.sink-reachable', 'msix.alias-shadowing', 'mcp.x',
        'no-such-family.x'
    )

    # Each payload tries a different way out of the spot it is written into. PowerShell
    # closes a single-quoted string on the curly and low-9 quotes as well as on '.
    $m = $script:Marker
    $script:Payloads = [ordered]@{
        'single quote'    = "x';$m;'x"
        'curly quote'     = 'x' + [char]0x2019 + ";$m;" + [char]0x2018 + 'x'
        'low-9 quote'     = 'x' + [char]0x201A + ";$m;" + [char]0x201B + 'x'
        'line feed'       = 'x' + [char]10 + "$m;#"
        'carriage return' = 'x' + [char]13 + "$m;#"
        'subexpression'   = '$(' + $m + ')'
        'double quote'    = 'x";' + $m + ';"x'
        'bare semicolon'  = "x;$m"
    }

    function Get-HintParse([string]$Text) {
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
        [pscustomobject]@{ Ast = $ast; Errors = @($err) }
    }

    function Get-HintCommandName([string]$Text) {
        $p = Get-HintParse $Text
        @($p.Ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() })
    }

    function Get-HintStringValue([string]$Text) {
        $p = Get-HintParse $Text
        @($p.Ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) |
            ForEach-Object { $_.Value })
    }

    # Lines a PowerShell paste would run: anything that is not blank and not a '#' comment.
    # CR alone ends a line for the PowerShell tokenizer, so split on it as well.
    function Get-HintCodeLine([string]$Text) {
        @(($Text -split "`r`n|`r|`n") | Where-Object { $_.Trim() -ne '' -and $_ -notmatch '^\s*#' })
    }

    # Every (rule, File, Evidence) block the matrix produces.
    function Get-HintMatrix {
        foreach ($r in $script:Rules) {
            foreach ($k in $script:Payloads.Keys) {
                $p = $script:Payloads[$k]
                $cases = @(
                    @{ Where = 'File';            File = "C:\app\$p\a.dll"; Evidence = 'benign' },
                    @{ Where = 'Evidence';        File = 'C:\app\a.dll';    Evidence = $p },
                    @{ Where = 'Evidence URL';    File = 'C:\app\a.dll';    Evidence = "http://$p/a" },
                    @{ Where = 'Evidence (Node)'; File = 'C:\app\a.dll';    Evidence = "$p (Node.js version string read from the runtime executable)" }
                )
                foreach ($c in $cases) {
                    [pscustomobject]@{
                        Label = "$r / $($c.Where) / $k"
                        Hint  = [string](Get-TcpkVerifyHint -RuleId $r -File $c.File -Evidence $c.Evidence)
                    }
                }
            }
        }
    }
}

Describe 'S11#0 target-controlled File and Evidence cannot inject PowerShell into a verify hint' {

    BeforeAll {
        $script:Matrix = @(Get-HintMatrix)
    }

    It 'no File or Evidence value adds a command to any branch' {
        $bad = foreach ($x in $script:Matrix) {
            if ((Get-HintCommandName $x.Hint) -contains $script:Marker) { $x.Label }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'every block parses and has at most one line that a paste would run' {
        $bad = foreach ($x in $script:Matrix) {
            $p = Get-HintParse $x.Hint
            if ($p.Errors.Count) { "$($x.Label): parse error $($p.Errors[0].Message)" }
            $code = @(Get-HintCodeLine $x.Hint)
            if ($code.Count -gt 1) { "$($x.Label): $($code.Count) code lines" }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'a File holding quotes, brackets, $ and backticks reaches the command as the same literal' {
        $dir  = 'C:\app\it''s ' + [char]0x2019 + 's [x] $(y) `z'
        $file = $dir + '\[Content_Types].xml'
        # Split-Path turns \ into / on Linux, so take the expected folder the same way.
        $dir  = Split-Path -Parent $file
        $usesFile = 'pe.missing-mitigations', 'pe-imports.phantom', 'pe-exports.x', 'authenticode.pe-not-signed',
                    'strongname.x', 'secrets.x', 'session.x', 'callsites.x', 'registry.weak-dacl',
                    'registry.footprint', 'acl.x', 'driver.x', 'uac.x', 'dpapi.x', 'cve.CVE-2026-1', 'entropy.x',
                    'keymaterial.x', 'debugflags.x', 'servicebin.x', 'protocol.sink-reachable', 'mcp.x'
        $usesDir  = 'tls-bypass.x', 'deser.x', 'xxe.x', 'webview2.x', 'update.x', 'tls.x', 'log.x',
                    'aiserver.engine-library'
        $bad = @(
            foreach ($r in $usesFile) {
                $h = [string](Get-TcpkVerifyHint -RuleId $r -File $file -Evidence 'benign')
                if ((Get-HintStringValue $h) -notcontains $file) { "$r (File)" }
            }
            foreach ($r in $usesDir) {
                $h = [string](Get-TcpkVerifyHint -RuleId $r -File $file -Evidence 'benign')
                if ((Get-HintStringValue $h) -notcontains $dir) { "$r (dir)" }
            }
        )
        $bad | Should -BeNullOrEmpty
    }

    It 'an Evidence value with a quote reaches the command as the same literal' {
        $ev = 'name''s ' + [char]0x2018 + 'x'
        $bad = foreach ($r in 'pipe.x', 'com.x', 'jwt.x', 'debugflags.x', 'msix.alias-shadowing') {
            $h = [string](Get-TcpkVerifyHint -RuleId $r -File 'C:\app\a.dll' -Evidence $ev)
            if ((Get-HintStringValue $h) -notcontains $ev) { $r }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'the host taken from an endpoint URL is passed as one quoted literal' {
        $h = [string](Get-TcpkVerifyHint -RuleId 'endpoints.x' -File 'C:\app\a.dll' -Evidence ('http://a;' + $script:Marker + '/x'))
        (Get-HintCommandName $h) | Should -Not -Contain $script:Marker
        (Get-HintStringValue $h) | Should -Contain ('a;' + $script:Marker)
    }

    It 'the cmdlets that read the file take it as -LiteralPath, so [ ] in a name is not a wildcard' {
        $file = 'C:\app\[Content_Types].xml'
        $readers = 'Select-String', 'Get-Acl', 'Get-ItemProperty', 'Get-Item', 'Get-Content', 'Get-AuthenticodeSignature'
        $bad = foreach ($r in $script:Rules) {
            $h = [string](Get-TcpkVerifyHint -RuleId $r -File $file -Evidence 'benign')
            $p = Get-HintParse $h
            $cmds = $p.Ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true)
            foreach ($c in $cmds) {
                if ($readers -notcontains $c.GetCommandName()) { continue }
                # Only commands that are handed the file matter, not e.g. Select-String on a pipe list.
                $vals = @($c.FindAll({ param($a) $a -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
                if ($vals -notcontains $file) { continue }
                $named = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
                if ($named -notcontains 'LiteralPath') { "$r ($($c.GetCommandName()))" }
            }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'a line break in a comment field cannot start a code line' {
        $m = $script:Marker
        $h = Format-TcpkVerifyHint -What ("a" + [char]10 + "$m;#") -Manual @("b" + [char]13 + "$m;#") `
            -Vulnerable ("c" + [char]10 + $m) -Ok ("d" + [char]13 + [char]10 + $m) -Note ("e" + [char]10 + $m) -Tool ("f" + [char]10 + $m)
        (Get-HintCommandName $h) | Should -Not -Contain $m
        @(Get-HintCodeLine $h).Count | Should -Be 0

        # The fallback branch writes the RuleId into a comment line.
        $d = [string](Get-TcpkVerifyHint -RuleId ("no-such-family.x" + [char]10 + "$m;#") -File 'C:\app\a.dll' -Evidence 'e')
        (Get-HintCommandName $d) | Should -Not -Contain $m
        @(Get-HintCodeLine $d).Count | Should -Be 0
    }

    It 'ConvertTo-TcpkHintLiteral quotes, doubles every quote form and drops line breaks' {
        ConvertTo-TcpkHintLiteral -Value "it's" | Should -BeExactly "'it''s'"
        $c = [char]0x2019
        ConvertTo-TcpkHintLiteral -Value ("a$c" + 'b') | Should -BeExactly ("'a$c$c" + "b'")
        ConvertTo-TcpkHintLiteral -Value ("a" + [char]13 + [char]10 + "b") | Should -Not -Match "[`r`n]"
        ConvertTo-TcpkHintLiteral -Value '' -Placeholder '<file>' | Should -BeExactly "'<file>'"
        ConvertTo-TcpkHintLiteral -Value $null -Placeholder '<host>' | Should -BeExactly "'<host>'"
    }
}
