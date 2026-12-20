# TCPK Hybrid GUI - web UI checks (Pester 5 or later).
#
# Static checks on web/index.html, web/css and web/js, a scan of web/js for
# forbidden DOM, script and network sinks, then the node page tests in
# render.test.js (skipped with a reason when node is not on PATH).
#
#   Invoke-Pester -Path GUI-Hybrid\tests\WebUi.Tests.ps1 -Output Detailed
#
# Plain ASCII. Runs on Windows PowerShell 5.1 and PowerShell 7.

BeforeDiscovery {
    $jsDir = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'web') 'js'
    $jsCases = @(Get-ChildItem -LiteralPath $jsDir -Filter '*.js' -File | ForEach-Object {
        @{ Name = $_.Name; FilePath = $_.FullName }
    })
}

BeforeAll {
    $script:HybridRoot = Split-Path -Parent $PSScriptRoot
    $script:WebRoot = Join-Path $script:HybridRoot 'web'
    $script:IndexPath = Join-Path $script:WebRoot 'index.html'
    $script:IndexText = [System.IO.File]::ReadAllText($script:IndexPath)
    $script:WebFiles = @(Get-ChildItem -LiteralPath $script:WebRoot -Recurse -File)
    $script:Csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'"
    $script:Commands = @('getAiProviders', 'getInstalledApps', 'testAi', 'pickTarget', 'detectProcess', 'startScan', 'pauseScan', 'cancelScan', 'getFindings', 'getFinding', 'explainFinding', 'narrateFinding', 'deobfuscateFinding', 'remediateFinding', 'queryFindings', 'aiSummary', 'openOutputFolder', 'exportReport', 'getRunData', 'exportEvidence', 'decompile', 'searchCode', 'listTypes', 'listAssemblies', 'toolJwtDecode', 'toolJwtCrack', 'toolHash', 'toolEncode', 'toolCert', 'procList', 'procSnapshot', 'pcapAnalyze', 'pcapSearch', 'asarAnalyze', 'asarReadFile', 'asarHex', 'asarSearch', 'asarNpmAudit', 'depScanDir', 'depTree', 'runtimeCatalog', 'runtimeCheck', 'decompileMethods', 'decompileIl', 'decompilePe')
    $script:Events = @('state', 'progress', 'finding', 'log', 'slow', 'done', 'enriched', 'identity', 'aiTest', 'aiReply')

    # Case-sensitive patterns, matched line by line.
    $script:Sinks = @(
        @{ Name = 'innerHTML'; Pattern = '\binnerHTML\b' }
        @{ Name = 'outerHTML'; Pattern = '\bouterHTML\b' }
        @{ Name = 'insertAdjacentHTML'; Pattern = '\binsertAdjacentHTML\b' }
        @{ Name = 'document.write'; Pattern = '\bdocument\s*\.\s*write' }
        @{ Name = 'eval'; Pattern = '\beval\s*\(' }
        @{ Name = 'new Function'; Pattern = '\bnew\s+Function\b' }
        @{ Name = 'Function constructor'; Pattern = '\bFunction\s*\(' }
        @{ Name = 'string timer'; Pattern = '\bset(Timeout|Interval)\s*\(\s*[''"`]' }
        @{ Name = 'javascript: URL'; Pattern = '(?i)javascript\s*:' }
        @{ Name = 'href'; Pattern = '\bhref\b' }
        @{ Name = 'src assignment'; Pattern = '\.\s*src\s*=' }
        @{ Name = 'src/srcdoc/style attribute name'; Pattern = '[''"](src|srcdoc|style)[''"]' }
        @{ Name = 'style property'; Pattern = '\.\s*style\b' }
        @{ Name = 'on* attribute'; Pattern = '(?i)setAttribute\s*\(\s*[''"]on' }
        @{ Name = 'fetch'; Pattern = '\bfetch\s*\(' }
        @{ Name = 'XMLHttpRequest'; Pattern = '\bXMLHttpRequest\b' }
        @{ Name = 'WebSocket'; Pattern = '\bWebSocket\b' }
        @{ Name = 'EventSource'; Pattern = '\bEventSource\b' }
        @{ Name = 'sendBeacon'; Pattern = '\bsendBeacon\b' }
        @{ Name = 'importScripts'; Pattern = '\bimportScripts\b' }
        @{ Name = 'window.open'; Pattern = '\bwindow\s*\.\s*open\s*\(' }
        @{ Name = 'location'; Pattern = '\blocation\b' }
        @{ Name = 'script dialog'; Pattern = '\b(alert|confirm|prompt)\s*\(' }
        @{ Name = 'HTML parsing'; Pattern = '\b(DOMParser|createContextualFragment|srcdoc)\b' }
        @{ Name = 'URL with a scheme'; Pattern = '(?i)[a-z]+://' }
    )
}

Describe 'index.html' {

    It 'declares utf-8' {
        $script:IndexText | Should -Match '<meta charset="utf-8">'
    }

    It 'carries the CSP meta tag exactly once, with the exact policy' {
        $tag = '<meta http-equiv="Content-Security-Policy" content="' + $script:Csp + '">'
        $script:IndexText.Contains($tag) | Should -BeTrue
        ([regex]::Matches($script:IndexText, '(?i)Content-Security-Policy')).Count | Should -Be 1
    }

    It 'has no inline script: every script tag has src and an empty body' {
        $open = [regex]::Matches($script:IndexText, '(?i)<script\b')
        $full = [regex]::Matches($script:IndexText, '(?is)<script\b([^>]*)>(.*?)</script>')
        $open.Count | Should -Be $full.Count
        $full.Count | Should -Be 10
        foreach ($m in $full) {
            $m.Groups[1].Value | Should -Match '^\s+src="js/[a-z0-9]+\.js"\s*$'
            $m.Groups[2].Value.Trim() | Should -BeNullOrEmpty
        }
    }

    It 'loads render.js, bridge.js, sha256.js, evidence.js, compare.js, workspace.js, hex.js, dashboard.js, graphs.js and app.js in that order at the end of body' {
        $srcs = @([regex]::Matches($script:IndexText, '(?i)<script\s+src="([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
        ($srcs -join ',') | Should -Be 'js/render.js,js/bridge.js,js/sha256.js,js/evidence.js,js/compare.js,js/workspace.js,js/hex.js,js/dashboard.js,js/graphs.js,js/app.js'
        $tail = $script:IndexText.Substring($script:IndexText.LastIndexOf('</script>') + 9)
        $tail.Trim() | Should -Match '^</body>\s*</html>$'
    }

    It 'has no inline event handler attributes' {
        $script:IndexText | Should -Not -Match '(?i)<[^>]*[\s"''/]on[a-z]+\s*='
    }

    It 'has no style attributes and no style blocks' {
        $script:IndexText | Should -Not -Match '(?i)<[^>]*\sstyle\s*='
        $script:IndexText | Should -Not -Match '(?i)<style\b'
    }

    It 'refers only to local css and js files' {
        $refs = @([regex]::Matches($script:IndexText, '(?i)\s(?:src|href)\s*=\s*"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        $refs.Count | Should -Be 12
        foreach ($r in $refs) { $r | Should -Match '^(css|js)/[A-Za-z0-9._-]+$' }
        $script:IndexText | Should -Not -Match '(?i)<(iframe|object|embed|base|form|img|a)\b'
    }

    It 'has all views in nav order, each with a focusable heading' {
        $nav = @([regex]::Matches($script:IndexText, 'id="nav-([a-z]+)"') | ForEach-Object { $_.Groups[1].Value })
        ($nav -join ',') | Should -Be 'dashboard,target,scan,triage,prove,report,logs,recon,sbom,hardening,signing,runtime,graph,dependencies,outdated,exploits,procmon,hex,asar,pcap,edit,decompile,toolbox'
        foreach ($v in $nav) {
            $script:IndexText | Should -Match ('<section id="view-' + $v + '"')
            $script:IndexText | Should -Match ('<h2 id="h-' + $v + '" tabindex="-1">')
        }
    }

    It 'uses an in-page dialog for the cancel confirmation' {
        $script:IndexText | Should -Match '<dialog id="cancel-dialog"'
        $script:IndexText | Should -Match '<progress id="scan-progress" max="100"'
    }
}

Describe 'web files' {

    It 'contain no unsafe-inline or unsafe-eval' {
        foreach ($f in $script:WebFiles) {
            $t = [System.IO.File]::ReadAllText($f.FullName)
            $t | Should -Not -Match '(?i)unsafe-(inline|eval)' -Because $f.Name
        }
    }

    It 'contain no remote URL (only https://tcpk.local/ would be allowed)' {
        foreach ($f in $script:WebFiles) {
            $t = [System.IO.File]::ReadAllText($f.FullName)
            foreach ($m in [regex]::Matches($t, '(?i)https?://')) {
                $t.Substring($m.Index).StartsWith('https://tcpk.local/') | Should -BeTrue -Because ($f.Name + ' at ' + $m.Index)
            }
            $t | Should -Not -Match '(?i)\b(ftp|wss?|file|blob)://' -Because $f.Name
            $t | Should -Not -Match '(?i)\bdata:[a-z]*[/,;]' -Because $f.Name
        }
    }

    It 'css loads nothing: no import, no url(), no font-face' {
        foreach ($f in @($script:WebFiles | Where-Object { $_.Extension -eq '.css' })) {
            $t = [System.IO.File]::ReadAllText($f.FullName)
            $t | Should -Not -Match '(?i)@import|url\s*\(|@font-face' -Because $f.Name
            $t | Should -Match '"Segoe UI", system-ui, sans-serif'
            $t | Should -Match 'Consolas, "Cascadia Mono", monospace'
        }
    }

    It 'are plain ASCII (no em dashes or other non-ASCII bytes)' {
        foreach ($f in $script:WebFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            $bad = @($bytes | Where-Object { $_ -gt 127 }).Count
            $bad | Should -Be 0 -Because $f.Name
        }
    }
}

Describe 'web/js sink scan' {

    It '<Name> uses no forbidden sink' -ForEach $jsCases {
        $lines = [System.IO.File]::ReadAllLines($FilePath)
        $hits = New-Object System.Collections.Generic.List[string]
        for ($i = 0; $i -lt $lines.Length; $i++) {
            foreach ($s in $script:Sinks) {
                if ($lines[$i] -cmatch $s.Pattern) { $hits.Add(('{0}:{1} {2}: {3}' -f $Name, ($i + 1), $s.Name, $lines[$i].Trim())) }
            }
        }
        ($hits -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }
}

Describe 'host contract on the page side' {

    It 'midnight.css keeps its dark colours out of the light theme' {
        $css = [IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot -Parent) 'web/css/midnight.css'))
        $css | Should -Not -Match ':root'
    }

    It 'bridge.js allowlists exactly the known commands and events' {
        $t = [System.IO.File]::ReadAllText((Join-Path (Join-Path $script:WebRoot 'js') 'bridge.js'))
        $cmdBlock = [regex]::Match($t, '(?s)var COMMANDS = \[(.*?)\];').Groups[1].Value
        $cmds = @([regex]::Matches($cmdBlock, "'([A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value })
        ($cmds -join ',') | Should -Be ($script:Commands -join ',')
        $evBlock = [regex]::Match($t, '(?s)var EVENTS = \[(.*?)\];').Groups[1].Value
        $evs = @([regex]::Matches($evBlock, "'([A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value })
        ($evs -join ',') | Should -Be ($script:Events -join ',')
    }

    It 'the viewer and app only send allowlisted commands and listen to known events' {
        $t = (@('app.js','hex.js','evidence.js','compare.js','workspace.js','dashboard.js','graphs.js') | ForEach-Object {
            [System.IO.File]::ReadAllText((Join-Path (Join-Path $script:WebRoot 'js') $_))
        }) -join [Environment]::NewLine
        $sent = @([regex]::Matches($t, "request\('([A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $sent.Count | Should -BeGreaterThan 0
        foreach ($c in $sent) { $script:Commands | Should -Contain $c }
        $heard = @([regex]::Matches($t, "bridge\.on\('([A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        (($heard | Sort-Object) -join ',') | Should -Be ((@($script:Events) | Sort-Object) -join ',')
    }
}

Describe 'node page tests (render.test.js)' {

    It 'pass: hostile finding text renders as text, bridge and page flows work' {
        $node = Get-Command -Name 'node' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $node) {
            Set-ItResult -Skipped -Because 'node is not on PATH; install Node.js or add it to PATH to run render.test.js'
            return
        }
        $testFile = Join-Path $PSScriptRoot 'render.test.js'
        $out = @(& $node.Source $testFile 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
        $text = $out -join [Environment]::NewLine
        $code | Should -Be 0 -Because $text
        $text | Should -Match '(?m)^PASS \d+'
    }
}
