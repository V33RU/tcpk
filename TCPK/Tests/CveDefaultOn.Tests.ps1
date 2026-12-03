#requires -Version 5.1
# Pester 5: the online CVE lookup is on by default, with -Offline for a host without internet.
#   a) a plain Invoke-TcpkAudit calls Get-TcpkCveMatches; -Offline does not, and the console, the
#      HTML report, the SBOM and coverage.json say the lookup was skipped because -Offline was set
#   b) -OnlineCve is still accepted, changes nothing, and loses to -Offline with a warning; an
#      explicit -OnlineCve:$false is the old opt-out and still skips the lookup, with a warning
#   c) -RefreshCve reaches Get-TcpkCveMatches
#   d) front ends: the desktop GUI sends -Offline only when "Online CVE" is unticked, the web API
#      only for onlineCve=false, the MCP tcpk_audit tool only for offline=true
#   e) no user-facing string still tells the user to run with -OnlineCve
#   f) the console line of a complete lookup counts cached advisory records as records, not as
#      components answered from the cache
#
# No network: Get-TcpkCveMatches and Get-TcpkLibraryCurrency are mocked inside the module, and
# Invoke-RestMethod / Invoke-WebRequest throw if anything else reaches for them.

BeforeDiscovery {
    # -Elevate relaunches only from a session that is not elevated (Windows admin check), so the
    # relaunch test is skipped in an elevated session. Read here because -Skip is decided at discovery.
    $isAdmin = $false
    try {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    } catch { $isAdmin = $false }
}

BeforeAll {
    $script:modRoot  = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
    $script:repoRoot = Split-Path $script:modRoot -Parent
    Import-Module (Join-Path $script:modRoot 'TCPK.psd1') -Force

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-cvedefault-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    # Anything the module writes under its work folder lands in this temp tree instead.
    InModuleScope TCPK -Parameters @{ w = (Join-Path $script:work 'workroot') } { param($w) Set-TcpkWorkRoot -Path $w }

    # Audit a one-file tree with the given extra parameters; return the console text and the
    # CVE parts of every artifact the audit writes.
    function Invoke-TcpkTestAudit {
        param([hashtable]$Extra = @{})
        $dir = Join-Path $script:work ('audit-' + [guid]::NewGuid().ToString('N'))
        $tgt = Join-Path $dir 'tgt'; $out = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $p = @{ Target = $tgt; OutDir = $out; Acknowledge = $true; NoAutoProcess = $true; ScanProfile = 'Quick' }
        foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
        $con = Invoke-TcpkAudit @p 6>&1 3>&1 2>$null | Out-String
        $html = [IO.File]::ReadAllText((Join-Path $out 'index.html'))
        $bom = Get-Content -LiteralPath (Join-Path $out 'sbom.cdx.json') -Raw | ConvertFrom-Json
        $prop = @{}
        foreach ($x in @($bom.metadata.properties)) { if ($x) { $prop["$($x.name)"] = "$($x.value)" } }
        [pscustomobject]@{
            Console  = $con
            CveHtml  = [regex]::Match($html, "<section class='card cve'>.*?</section>", [Text.RegularExpressions.RegexOptions]::Singleline).Value
            SbomProp = $prop
            Coverage = (Get-Content -LiteralPath (Join-Path $out 'coverage.json') -Raw | ConvertFrom-Json)
        }
    }

    function Get-TcpkTestAst {
        param([string]$Path)
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
        if (@($errs).Count) { throw "parse errors in ${Path}: $(@($errs)[0].Message)" }
        $ast
    }
}

AfterAll {
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkOsvSession }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { [IO.Directory]::Delete($script:work, $true) }
}

Describe 'a) Invoke-TcpkAudit runs the CVE lookup unless -Offline is set' {
    BeforeAll {
        Mock -ModuleName TCPK Get-TcpkCveMatches { @() }
        Mock -ModuleName TCPK Get-TcpkLibraryCurrency { }
        Mock -ModuleName TCPK Invoke-RestMethod { throw 'network must not be used (test)' }
        Mock -ModuleName TCPK Invoke-WebRequest { throw 'network must not be used (test)' }
    }

    It 'a plain audit calls Get-TcpkCveMatches and records the lookup as on' {
        $r = Invoke-TcpkTestAudit
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 1 -Exactly -Scope It
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It -ParameterFilter { [bool]$RefreshCve }
        $r.Console | Should -Match 'Online CVE:'
        $r.Console | Should -Not -Match 'CVE matching: NOT run'
        $r.Coverage.onlineCve | Should -BeTrue
        $r.SbomProp['tcpk:cve-lookup'] | Should -Not -Be 'not-run'
        $r.CveHtml | Should -Not -Match 'CVE matching was not run'
    }

    It '-Offline does not call it, and the console, report, SBOM and coverage say why' {
        $r = Invoke-TcpkTestAudit @{ Offline = $true }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
        Should -Invoke Get-TcpkLibraryCurrency -ModuleName TCPK -Times 0 -Exactly -Scope It
        $r.Console | Should -Match 'CVE matching: NOT run, skipped because -Offline was set'
        $r.Console | Should -Match 'Re-run without -Offline'
        $r.CveHtml | Should -Match 'CVE matching was not run'
        $r.CveHtml | Should -Match 'skipped because -Offline was set'
        $r.CveHtml | Should -Match 'Re-run the audit without -Offline'
        $r.SbomProp['tcpk:cve-lookup'] | Should -Be 'not-run'
        $r.SbomProp['tcpk:cve-lookup-note'] | Should -Match 'skipped because -Offline was set'
        $r.SbomProp['tcpk:cve-lookup-note'] | Should -Match 'Re-run the audit without -Offline'
        $r.Coverage.onlineCve | Should -BeFalse
        foreach ($t in @($r.Console, $r.CveHtml, $r.SbomProp['tcpk:cve-lookup-note'])) { $t | Should -Not -Match 'OnlineCve' }
    }
}

Describe 'b) -OnlineCve is accepted for old scripts' {
    BeforeAll {
        Mock -ModuleName TCPK Get-TcpkCveMatches { @() }
        Mock -ModuleName TCPK Get-TcpkLibraryCurrency { }
        Mock -ModuleName TCPK Invoke-RestMethod { throw 'network must not be used (test)' }
        Mock -ModuleName TCPK Invoke-WebRequest { throw 'network must not be used (test)' }
    }

    It '-OnlineCve with -Offline warns once and stays offline' {
        $r = Invoke-TcpkTestAudit @{ OnlineCve = $true; Offline = $true }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
        [regex]::Matches($r.Console, '-OnlineCve and -Offline were both set: -Offline wins').Count | Should -Be 1
        $r.Console | Should -Match 'skipped because -Offline was set'
        $r.Coverage.onlineCve | Should -BeFalse
    }

    It '-OnlineCve alone changes nothing, does not warn, and its help says so' {
        $r = Invoke-TcpkTestAudit @{ OnlineCve = $true }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 1 -Exactly -Scope It
        $r.Console | Should -Not -Match '-Offline wins'
        $r.Console | Should -Not -Match 'OnlineCve:\$false'
        $r.Coverage.onlineCve | Should -BeTrue
        $h = Get-Help Invoke-TcpkAudit -Parameter OnlineCve
        $txt = (@($h.description) | ForEach-Object { "$($_.Text)" }) -join ' '
        $txt | Should -Match 'no effect'
        $txt | Should -Match 'unless -Offline is set'
        $txt | Should -Match '-OnlineCve:\$false'
    }

    It 'an explicit -OnlineCve:$false is the old opt-out: no lookup, nothing sent, and a warning says to use -Offline' {
        # As in a script written for the opt-in switch: -OnlineCve:$useNet with $useNet = $false.
        $useNet = $false
        $r = Invoke-TcpkTestAudit @{ OnlineCve = $useNet }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
        Should -Invoke Get-TcpkLibraryCurrency -ModuleName TCPK -Times 0 -Exactly -Scope It
        [regex]::Matches($r.Console, '-OnlineCve:\$false is read as -Offline').Count | Should -Be 1
        $r.Console | Should -Match 'Use -Offline instead'
        $r.Console | Should -Match 'CVE matching: NOT run'
        $r.Coverage.onlineCve | Should -BeFalse
        $r.SbomProp['tcpk:cve-lookup'] | Should -Be 'not-run'
    }

    It '-Elevate forwards -OnlineCve:$false to the elevated audit as -Offline' -Skip:$isAdmin {
        # The relaunch writes only present switches into its launcher, so the explicit false was
        # dropped and the elevated child ran the lookup. Start-Process is mocked to decline UAC;
        # the launcher it would have run stays in OutDir.
        Mock -ModuleName TCPK Start-Process { throw 'UAC declined (test)' }
        $dir = Join-Path $script:work ('elev-' + [guid]::NewGuid().ToString('N'))
        $tgt = Join-Path $dir 'tgt'; $out = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $tgt, $out -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $tgt 'readme.txt'), 'plain text (test)', [Text.Encoding]::ASCII)
        $null = Invoke-TcpkAudit -Target $tgt -OutDir $out -Acknowledge -NoAutoProcess -ScanProfile Quick -OnlineCve:$false -Elevate 6>$null 3>$null 2>$null
        Should -Invoke Start-Process -ModuleName TCPK -Times 1 -Exactly -Scope It
        $launch = [IO.File]::ReadAllText((Join-Path $out '_tcpk-elevated-launch.ps1'))
        $launch | Should -Match 'Offline = \$true'
        $launch | Should -Not -Match 'OnlineCve'
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
    }

    It '-OnlineCve:$false with -Offline stays offline without an extra warning' {
        $r = Invoke-TcpkTestAudit @{ OnlineCve = $false; Offline = $true }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 0 -Exactly -Scope It
        $r.Console | Should -Not -Match 'OnlineCve:\$false is read as'
        $r.Console | Should -Not -Match '-Offline wins'
        $r.Coverage.onlineCve | Should -BeFalse
    }
}

Describe 'c) -RefreshCve reaches Get-TcpkCveMatches' {
    BeforeAll {
        Mock -ModuleName TCPK Get-TcpkCveMatches { @() }
        Mock -ModuleName TCPK Get-TcpkLibraryCurrency { }
        Mock -ModuleName TCPK Invoke-RestMethod { throw 'network must not be used (test)' }
        Mock -ModuleName TCPK Invoke-WebRequest { throw 'network must not be used (test)' }
    }

    It 'passes -RefreshCve through' {
        $null = Invoke-TcpkTestAudit @{ RefreshCve = $true }
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 1 -Exactly -Scope It -ParameterFilter { [bool]$RefreshCve }
    }
}

Describe 'd) front ends send -Offline only when the user turns the lookup off' {

    It 'desktop GUI: Online CVE <Label> sends <Expect>' -TestCases @(
        @{ Label = 'ticked';   Checked = $true;  Expect = 'nothing (the default)' }
        @{ Label = 'unticked'; Checked = $false; Expect = 'Offline' }
    ) {
        param($Label, $Checked, $Expect)
        $ast = Get-TcpkTestAst (Join-Path $script:repoRoot 'Start-TCPKGui.ps1')
        $ifs = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text -match '\$chkOnlineCve\.Checked' -and
            $n.Clauses[0].Item2.Extent.Text -match '\$params\.' }, $true))
        $ifs.Count | Should -Be 1 -Because 'one statement turns the checkbox into an audit parameter'
        # Run that statement as written, against a stand-in checkbox.
        $stmt = [scriptblock]::Create($ifs[0].Extent.Text)
        $params = & { param($c, $s) $chkOnlineCve = [pscustomobject]@{ Checked = $c }; $params = @{}; . $s; $params } $Checked $stmt
        $params.ContainsKey('OnlineCve') | Should -BeFalse
        if ($Checked) { $params.ContainsKey('Offline') | Should -BeFalse }
        else          { $params['Offline'] | Should -BeTrue }
    }

    It 'desktop GUI: the box is ticked by default and its tooltip says unticked means -Offline' {
        $src = [IO.File]::ReadAllText((Join-Path $script:repoRoot 'Start-TCPKGui.ps1'))
        $src | Should -Match '\$chkOnlineCve\.Checked = \$true'
        $tip = [regex]::Match($src, '\$ttOnlineCve\.SetToolTip\(\$chkOnlineCve, "([^"]*)"\)')
        $tip.Success | Should -BeTrue
        $tip.Groups[1].Value | Should -Match 'on by default'
        $tip.Groups[1].Value | Should -Match '-Offline'
    }

    It 'web API: <Why> gives Offline=<Offline>' -TestCases @(
        @{ Why = 'onlineCve false';            Field = ',"onlineCve":false';   Offline = $true }
        @{ Why = 'onlineCve "false" (string)'; Field = ',"onlineCve":"false"'; Offline = $true }
        @{ Why = 'onlineCve true';             Field = ',"onlineCve":true';    Offline = $false }
        @{ Why = 'a missing field';            Field = '';                     Offline = $false }
        @{ Why = 'onlineCve null';             Field = ',"onlineCve":null';    Offline = $false }
    ) {
        param($Why, $Field, $Offline)
        $tgt = Join-Path $script:work 'webtgt'
        New-Item -ItemType Directory -Path $tgt -Force | Out-Null
        $body = '{"target":' + ($tgt | ConvertTo-Json) + $Field + '}'
        $state = @{ Jobs = @{}; Psd1 = 'unused.psd1'; ChkTotal = 1; OutRoot = (Join-Path $script:work 'webout') }
        InModuleScope TCPK -Parameters @{ body = $body; state = $state } {
            param($body, $state)
            # The job object the handler stores carries the parameters it would start the audit with.
            Mock Start-Job { [pscustomobject]@{ Id = 0; AuditParams = $ArgumentList[1] } }
            $resp = Start-TcpkWebAuditJob -Request @{ Body = $body } -State $state
            $resp.Status | Should -Be 200
        }
        @($state.Jobs.Values).Count | Should -Be 1
        $sent = @($state.Jobs.Values)[0].Job.AuditParams
        $sent.ContainsKey('OnlineCve') | Should -BeFalse
        [bool]$sent['Offline'] | Should -Be $Offline
    }

    It 'agentic workbench: the checkbox says unticked means -Offline and still posts its state' {
        $src = [IO.File]::ReadAllText((Join-Path $script:modRoot 'Private/_Agentic.ps1'))
        $lbl = [regex]::Match($src, '<label class="chk" title="([^"]*)"><input type="checkbox" id="onlineCve" checked/>')
        $lbl.Success | Should -BeTrue
        $lbl.Groups[1].Value | Should -Match '-Offline'
        $lbl.Groups[1].Value | Should -Not -Match 'offline catalog'
        $src | Should -Match "onlineCve:\`$\('onlineCve'\)\.checked"
    }

    It 'MCP tcpk_audit: offline=<Value> gives Offline=<Offline>' -TestCases @(
        @{ Value = 'true (bool)';     Arg = $true;   Offline = $true }
        @{ Value = 'true (string)';   Arg = 'true';  Offline = $true }
        @{ Value = 'false (string)';  Arg = 'false'; Offline = $false }
        @{ Value = 'false (bool)';    Arg = $false;  Offline = $false }
        @{ Value = 'missing';         Arg = $null;   Offline = $false }
    ) {
        param($Value, $Arg, $Offline)
        $mcp = Join-Path $script:repoRoot 'Start-TcpkMcpServer.ps1'
        $ast = Get-TcpkTestAst $mcp
        $fns = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Get-Arg', 'Get-BoolArg') }, $true))
        $fns.Count | Should -Be 2
        $ifs = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text -match "Get-BoolArg \`$a 'offline'" }, $true))
        $ifs.Count | Should -Be 1 -Because 'the tcpk_audit handler maps offline to -Offline in one place'
        # The server's own argument helpers plus that statement, run against a stand-in request.
        $code = 'param($a)' + "`n" + ((@($fns) | ForEach-Object { $_.Extent.Text }) -join "`n") + "`n" +
                '$params = @{}' + "`n" + $ifs[0].Extent.Text + "`n" + '$params'
        $a = New-Object psobject
        if ($null -ne $Arg) { $a | Add-Member -NotePropertyName 'offline' -NotePropertyValue $Arg }
        $params = & ([scriptblock]::Create($code)) $a
        [bool]$params['Offline'] | Should -Be $Offline

        # The schema offers it as an optional boolean.
        $src = [IO.File]::ReadAllText($mcp)
        $tool = [regex]::Match($src, "name = 'tcpk_audit'.*?required = @\('target'\)", [Text.RegularExpressions.RegexOptions]::Singleline).Value
        $tool | Should -Match "offline = @\{ type = 'boolean'"
    }
}

Describe 'e) no user-facing text still says to run with -OnlineCve' {

    It 'no string in the module, the two Start scripts or TCPK/Data names -OnlineCve as the way to get CVE matching' {
        $rx = '(?i)with -OnlineCve|-OnlineCve (was )?not set|offline catalog only'
        $files = @(Get-ChildItem -LiteralPath $script:modRoot -Recurse -File -Include '*.ps1', '*.psm1' |
                   Where-Object { $_.FullName -notmatch '[\\/]Tests[\\/]' })
        $files += Get-Item -LiteralPath (Join-Path $script:repoRoot 'Start-TCPKGui.ps1')
        $files += Get-Item -LiteralPath (Join-Path $script:repoRoot 'Start-TcpkMcpServer.ps1')
        $hits = New-Object 'System.Collections.Generic.List[string]'
        $strKinds = @('StringLiteral', 'StringExpandable', 'HereStringLiteral', 'HereStringExpandable')
        foreach ($f in $files) {
            $tokens = $null; $errs = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
            foreach ($t in @($tokens)) {
                if ("$($t.Kind)" -in $strKinds -and $t.Text -match $rx) { $hits.Add("$($f.Name):$($t.Extent.StartLineNumber)") }
            }
        }
        foreach ($j in @(Get-ChildItem -LiteralPath (Join-Path $script:modRoot 'Data') -Recurse -File -Filter '*.json')) {
            if ([IO.File]::ReadAllText($j.FullName) -match 'OnlineCve') { $hits.Add("Data/$($j.Name)") }
        }
        ($hits -join ', ') | Should -BeNullOrEmpty
    }
}

Describe 'f) the console line of a complete lookup says what the cache count is' {
    BeforeAll {
        # A complete lookup of one OSV component whose six advisory records were reused from the
        # cache after the live list showed them unchanged (what a warm-cache second run records).
        Mock -ModuleName TCPK Get-TcpkCveMatches {
            & (Get-Module TCPK) {
                $s = Get-TcpkOsvSession
                $s.Attempted = $true
                $s.Inventory = 1
                $s.OsvCached = 6
            }
            @()
        }
        Mock -ModuleName TCPK Get-TcpkLibraryCurrency { }
        Mock -ModuleName TCPK Invoke-RestMethod { throw 'network must not be used (test)' }
        Mock -ModuleName TCPK Invoke-WebRequest { throw 'network must not be used (test)' }
    }

    It 'counts cached advisory records as records and says the lists were queried live' {
        $r = Invoke-TcpkTestAudit
        Should -Invoke Get-TcpkCveMatches -ModuleName TCPK -Times 1 -Exactly -Scope It
        $line = @($r.Console -split "`r?`n" | Where-Object { $_ -match 'Online CVE: lookup complete' })
        $line.Count | Should -Be 1
        $line[0] | Should -Match ([regex]::Escape('lookup complete (1 component(s): 1 OSV, 0 NVD).'))
        $line[0] | Should -Match ([regex]::Escape('OSV lists queried live for every component; 6 advisory record(s) reused from the CVE cache'))
        # Six "answered from the cache" inside a one-component count was the wrong statement.
        $line[0] | Should -Not -Match 'answered from the CVE cache'
    }
}
