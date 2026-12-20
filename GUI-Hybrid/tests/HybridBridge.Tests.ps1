#requires -Version 5.1
#
# Tests for the hybrid GUI host side: the message bridge (HybridBridge.ps1) and the scan
# runner (HybridScan.ps1). Neither needs WebView2 or WinForms, so this runs on Windows
# PowerShell 5.1, PowerShell 7, and on the Linux test host.
#
# The page renders finding text through textContent; that half of the <script> round trip
# is render.test.js, run from WebUi.Tests.ps1.
#
# Two tests start a real worker with Start-Job against a fake TCPK module in TestDrive, so
# the job script, the tagging, Receive-Job and the cancel path are exercised end to end.

Describe 'TCPK hybrid GUI bridge and scan runner' {

    BeforeAll {
        $script:TestsDir = Split-Path -Parent $PSCommandPath
        $script:GuiDir   = Split-Path -Parent $script:TestsDir
        $script:RepoDir  = Split-Path -Parent $script:GuiDir
        . (Join-Path $script:GuiDir 'HybridBridge.ps1')
        . (Join-Path $script:GuiDir 'HybridScan.ps1')

        $script:Origin = 'https://tcpk.local/index.html'
        $script:Xss = '<script>alert(1)</script><img src=x onerror=alert(2)>'
        $script:BridgeLog = New-Object System.Collections.Generic.List[string]
        # NB: the Log scriptblock runs inside Invoke-HybridMessage, whose own parameter is
        # also called $Log; a bare $log here would resolve to that. Hence $script:.
        $script:LogSink = { param($line) $script:BridgeLog.Add([string]$line) }

        $script:Send = {
            param([string]$Json, $Handlers, $Context, [string]$Source = $script:Origin)
            $script:BridgeLog.Clear()
            $r = Invoke-HybridMessage -Json $Json -Source $Source -Handlers $Handlers -Log $script:LogSink -Context $Context
            if ($null -eq $r) { return $null }
            # Through the real serialiser and back, as the page would see it.
            return (ConvertTo-HybridJson $r | ConvertFrom-Json)
        }

        # A tool folder with two runs, built from scratch for each Describe run.
        $script:NewTool = {
            param([string]$Name)
            $root = Join-Path $TestDrive $Name
            $out = [IO.Path]::Combine($root, 'work', 'out')
            [void][IO.Directory]::CreateDirectory($out)
            return $root
        }
        $script:NewRun = {
            param([string]$Root, [string]$Run, $Findings, [string[]]$Extra = @())
            $dir = [IO.Path]::Combine($Root, 'work', 'out', $Run)
            [void][IO.Directory]::CreateDirectory($dir)
            if ($null -ne $Findings) {
                $json = ConvertTo-Json -InputObject @($Findings) -Depth 6
                [IO.File]::WriteAllText([IO.Path]::Combine($dir, 'findings.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
            }
            foreach ($x in $Extra) { [IO.File]::WriteAllText([IO.Path]::Combine($dir, $x), 'report') }
            return $dir
        }
        $script:XssFinding = [pscustomobject]@{
            Module = 'Test-TcpkFake'; RuleId = 'fake.rule'; Severity = 'HIGH'; Confidence = 'Inferred'
            Title = $script:Xss; Description = $script:Xss; File = $script:Xss; Evidence = $script:Xss
            Affected = @('a.dll'); Cwe = @('CWE-79'); Impact = 'i'; Fix = 'f'; AttributionBasis = 'b'
            Origin = 'o'; Subject = 's'
        }
    }

    Context 'Installed apps' {
        It 'lists installed apps in the background with folders that exist' {
            $ctx = @{}; $handlers = Get-HybridHandlerTable
            $r = & $handlers.getInstalledApps @{} $ctx
            $r.pending | Should -BeTrue
            $end = [datetime]::UtcNow.AddSeconds(60)
            while ($r.pending -and [datetime]::UtcNow -lt $end) { Start-Sleep -Milliseconds 200; $r = & $handlers.getInstalledApps @{} $ctx }
            $r.pending | Should -BeFalse
            $ctx.AppSearch | Should -BeNullOrEmpty
            foreach ($app in $r.apps) {
                [IO.Directory]::Exists($app.path) | Should -BeTrue
                $app.name | Should -Not -Match '^ms-resource:'
            }
        }
    }

    Context 'Installed package family' {
        It 'prefers an exact name and never guesses between several' {
            $names = 'Demo.App_1.0.0.0_x64__abc', 'Demo.App_1.1.0.0_x64__abc', 'Demo.App.Beta_1.0.0.0_x64__abc', 'Other_1.0.0.0_x64_en_zzz'
            Get-HybridPackageFamily 'demo.app' $names | Should -Be 'Demo.App_abc'
            Get-HybridPackageFamily 'Beta' $names | Should -Be 'Demo.App.Beta_abc'
            Get-HybridPackageFamily 'Demo' $names | Should -Be ''
            Get-HybridPackageFamily 'Missing' $names | Should -Be ''
            Get-HybridPackageFamily '' $names | Should -Be ''
        }
        It 'passes the family to the audit' {
            [void][IO.Directory]::CreateDirectory("$TestDrive/fam/TCPK")
            [IO.File]::WriteAllText("$TestDrive/fam/TCPK/TCPK.psd1", '')
            Mock Get-HybridPackageFamily { 'Demo.App_abc' }
            Mock Get-HybridCheckTotal { 10 }
            $s = Start-HybridScan -Root "$TestDrive/fam" -Target $TestDrive -PackageName 'Demo.App' -JobStarter { param($sb, $mp, $pp) [pscustomobject]@{ State = 'Running' } }
            $s.Params.PackageFamilyName | Should -Be 'Demo.App_abc'
        }
    }

    Context 'AI settings' {
        BeforeAll {
            function Get-TcpkLlmProvider {
                [pscustomobject]@{ Provider = 'ollama'; NeedsKey = $false; Cloud = $false; BaseUrl = 'http://localhost:11434/v1' }
                [pscustomobject]@{ Provider = 'claude'; NeedsKey = $true; Cloud = $true; BaseUrl = 'https://api.example.test' }
            }
        }
        It 'accepts a local model without a key or consent' {
            $c = Get-HybridAiConfig @{ aiProvider = 'ollama'; aiModel = 'm' }
            $c.baseUrl | Should -Be 'http://localhost:11434/v1'
            $c.allowCloud | Should -BeFalse
        }
        It 'requires consent, a key and HTTPS for a remote service' {
            { Get-HybridAiConfig @{ aiProvider = 'claude'; aiModel = 'm'; aiKey = 'k' } } | Should -Throw '*Allow sending*'
            { Get-HybridAiConfig @{ aiProvider = 'ollama'; aiModel = 'm'; aiUrl = 'http://10.0.0.5/v1' } } | Should -Throw '*Allow sending*'
            { Get-HybridAiConfig @{ aiProvider = 'claude'; aiModel = 'm'; aiConsent = $true } } | Should -Throw '*API key*'
            { Get-HybridAiConfig @{ aiProvider = 'claude'; aiModel = 'm'; aiConsent = $true; aiKey = 'k'; aiUrl = 'http://10.0.0.5' } } | Should -Throw '*HTTPS*'
        }
        It 'uses a saved key only for its own provider and endpoint' {
            $saved = [pscustomobject]@{ provider = 'claude'; baseUrl = ''; apiKey = 'saved' }
            (Get-HybridAiConfig @{ aiProvider = 'claude'; aiModel = 'm'; aiConsent = $true } $saved).apiKey | Should -Be 'saved'
            { Get-HybridAiConfig @{ aiProvider = 'claude'; aiModel = 'm'; aiConsent = $true; aiUrl = 'https://other.test' } $saved } | Should -Throw '*API key*'
            (Get-HybridAiConfig @{ aiProvider = 'ollama'; aiModel = 'm' } $saved).apiKey | Should -Be ''
        }
    }

    Context 'AI replies' {
        It 'runs the command off this thread with the page settings, and masks the key' {
            New-Item -ItemType Directory -Path "$TestDrive/fake" | Out-Null
            $path = "$TestDrive/fake/TCPK.psm1"
            [IO.File]::WriteAllText($path, 'function Invoke-TcpkLlmExplain { param($Finding) Start-Sleep -Milliseconds 600; "$Finding $($script:TcpkLlmConfig.model) $($script:TcpkLlmCloudEnabled) $($script:TcpkLlmConfig.apiKey)" }')
            $ctx = New-HybridContext -Root $TestDrive -EnrichModulePath $path
            $script:aiEvent = $null
            $ctx.Post = { param($e) $script:aiEvent = $e }
            $ai = @{ aiProvider = 'claude'; aiModel = 'panel-model'; aiKey = 'k-123'; aiConsent = $true }
            try {
                $reply = Start-HybridAiReply $ctx $ai 'Invoke-TcpkLlmExplain' @{ Finding = 'f1' }
                $script:aiEvent | Should -BeNullOrEmpty
                Invoke-HybridTick $ctx | Should -BeTrue
                for ($i = 0; $i -lt 200 -and !$script:aiEvent; $i++) { Start-Sleep -Milliseconds 50; [void](Invoke-HybridTick $ctx) }
                $script:aiEvent.type | Should -Be 'aiReply'
                $script:aiEvent.data.ticket | Should -Be $reply.ticket
                $script:aiEvent.data.ok | Should -BeTrue
                $script:aiEvent.data.text | Should -Be 'f1 panel-model True [key]'
                $ctx.AiReplies.Count | Should -Be 0
            } finally { [void](Close-HybridContext $ctx) }
        }
        It 'needs consent for a cloud service' {
            $ctx = New-HybridContext -Root $TestDrive -EnrichModulePath 'unused'
            { Start-HybridAiReply $ctx @{ aiProvider = 'claude'; aiModel = 'm'; aiKey = 'k' } 'Invoke-TcpkLlmExplain' @{} } | Should -Throw '*Allow sending*'
            $ctx.AiReplies.Count | Should -Be 0
        }
    }

    Context 'Application identity before scanning' {
        It 'returns manifest metadata asynchronously without unpacking a package' {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $source = New-Item -ItemType Directory -Path "$TestDrive/previewFiles"
            $xml = '<Package xmlns="urn:test"><Identity Name="Local.App" Version="2.0.0.0" ProcessorArchitecture="x64" Publisher="CN=Fixture"/><Applications><Application Executable="Local.exe"/></Applications></Package>'
            [IO.File]::WriteAllText("$source/AppxManifest.xml", $xml)
            $path = "$TestDrive/renamed.msix"
            [IO.Compression.ZipFile]::CreateFromDirectory($source.FullName, $path)
            $ctx = New-HybridContext -Root $TestDrive -EnrichModulePath 'unused'
            $script:previewEvent = $null
            $ctx.Post = { param($e) $script:previewEvent = $e }
            $handlers = Get-HybridHandlerTable
            try {
                $reply = & $handlers.detectProcess @{target=$path} $ctx
                for ($i=0; $i -lt 200 -and !$script:previewEvent; $i++) {
                    Start-Sleep -Milliseconds 50
                    [void](Invoke-HybridTick $ctx)
                }
                $script:previewEvent.type | Should -Be 'identity'
                $script:previewEvent.data.ticket | Should -Be $reply.ticket
                $script:previewEvent.data.package | Should -Be 'Local.App'
                $script:previewEvent.data.fields.MainExecutable | Should -Be 'Local.exe'
                $script:previewEvent.data.fields.Architecture | Should -Be 'x64'
                $script:previewEvent.data.fields.ContainsKey('Signer') | Should -BeFalse
                $ctx.Scan | Should -BeNullOrEmpty
                $ctx.Preview | Should -BeNullOrEmpty
            } finally { [void](Close-HybridContext $ctx) }
        }
        It 'does not fall back to parent folder metadata for invalid packages' {
            $path = "$TestDrive/broken.appx"
            [IO.File]::WriteAllText($path, 'invalid')
            $preview = Get-HybridIdentityPreview 'unused' $path
            $preview.fields.Count | Should -Be 0
            $preview.note | Should -Match 'No readable'
        }
    }

    Context 'saved report views' {
        It 'reads known artifacts only from a completed run' {
            $folder = Join-Path (Get-HybridOutRoot $TestDrive) 'Example'
            [void][IO.Directory]::CreateDirectory($folder)
            [IO.File]::WriteAllText((Join-Path $folder 'profile.json'), '{"Name":"Demo"}')
            { Read-HybridRunData $TestDrive Example recon } | Should -Throw '*incomplete*'
            [IO.File]::WriteAllText((Join-Path $folder 'findings.json'), '[]')
            (Read-HybridRunData $TestDrive Example recon).text | Should -BeExactly '{"Name":"Demo"}'
            [IO.File]::WriteAllText((Join-Path $folder 'strings.json'), '{"Urls":["x"]}')
            (Read-HybridRunData $TestDrive Example strings).text | Should -BeExactly '{"Urls":["x"]}'
            { Read-HybridRunData $TestDrive Example '../profile' } | Should -Throw '*unknown section*'
            { Read-HybridRunData $TestDrive Example signing } | Should -Throw '*signing.json*'
            { Read-HybridRunData $TestDrive '../Example' recon } | Should -Throw
        }
        It 'allows a relocated (junctioned) output tree but refuses a link that escapes it' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            $root = Join-Path $TestDrive 'reloc'
            $realOut = Join-Path $TestDrive 'realout'
            [void][IO.Directory]::CreateDirectory((Join-Path $root 'work'))
            [void][IO.Directory]::CreateDirectory($realOut)
            New-Item -ItemType Junction -Path (Join-Path $root 'work\out') -Target $realOut | Out-Null
            $run = Join-Path $realOut 'J'
            [void][IO.Directory]::CreateDirectory($run)
            [IO.File]::WriteAllText((Join-Path $run 'findings.json'), '[]')
            [IO.File]::WriteAllText((Join-Path $run 'profile.json'), '{"Name":"Reloc"}')
            (Read-HybridRunData $root J recon).text | Should -BeExactly '{"Name":"Reloc"}'

            $outside = Join-Path $TestDrive 'outside'
            [void][IO.Directory]::CreateDirectory($outside)
            [IO.File]::WriteAllText((Join-Path $outside 'findings.json'), '[]')
            [IO.File]::WriteAllText((Join-Path $outside 'profile.json'), '{"Name":"Escape"}')
            New-Item -ItemType Junction -Path (Join-Path $realOut 'E') -Target $outside | Out-Null
            { Read-HybridRunData $root E recon } | Should -Throw '*Linked report paths*'
        }
        It 'returns only elapsed time from the audit event and tolerates missing logs' {
            $folder = Join-Path (Get-HybridOutRoot $TestDrive) 'Timing'
            [void][IO.Directory]::CreateDirectory($folder)
            foreach ($name in 'coverage.json','findings.json') { [IO.File]::WriteAllText((Join-Path $folder $name), '{}') }
            (Read-HybridRunData $TestDrive Timing runtime).durationMs | Should -BeNullOrEmpty
            $log = Join-Path $folder 'run.jsonl'
            [IO.File]::WriteAllText($log, '{"component":"nuget.outdated","message":"NuGet version check: checked 30 of 151 package id(s)"}')
            $packages = (Read-HybridRunData $TestDrive Timing runtime).packageChecks
            $packages.Count | Should -Be 1
            $packages[0] | Should -Match 'checked 30 of 151'
            [IO.File]::WriteAllText($log, ('X' * 70000) + [Environment]::NewLine + '{"component":"audit","message":"Audit complete in 12s","durationMs":12500}')
            $result = Read-HybridRunData $TestDrive Timing runtime
            $result.durationMs | Should -Be 12500
            $result.text | Should -BeExactly '{}'
            [IO.File]::WriteAllText($log, '{"component":"audit","message":"Audit complete","durationMs":-1}')
            (Read-HybridRunData $TestDrive Timing runtime).durationMs | Should -BeNullOrEmpty
        }

        It 'passes the package name as a validated value' {
            (New-HybridAuditParams -Target demo -OutDir out -PauseFlag flag -PackageName 'Demo.App').PackageName | Should -BeExactly 'Demo.App'
            { New-HybridAuditParams -Target demo -OutDir out -PauseFlag flag -PackageName 'Bad/name' } | Should -Throw
        }
    }
    Context 'command allowlist' {
        It 'rejects an unknown command: error reply, handler not called, one log line' {
            $script:Called = 0
            $h = @{ getFindings = { param($a, $c) $script:Called++; @{} }; nope = { param($a, $c) $script:Called++; @{} } }
            $r = & $script:Send '{"id":"r1","cmd":"nope","args":{}}' $h $null
            $r.type | Should -BeExactly 'error'
            $r.id | Should -BeExactly 'r1'
            $r.data.message | Should -BeExactly 'unknown command'
            $script:Called | Should -Be 0
            $script:BridgeLog.Count | Should -Be 1
            $script:BridgeLog[0] | Should -Match "unknown command 'nope'"
        }

        It 'matches command names case-sensitively' {
            $r = & $script:Send '{"id":"r2","cmd":"GETFINDINGS"}' @{} $null
            $r.data.message | Should -BeExactly 'unknown command'
        }

        It 'sanitises and truncates the command name in the log line' {
            $long = ('A' * 100) + '\r\nINJECTED'
            $r = & $script:Send ('{"id":"r3","cmd":"' + $long + '"}') @{} $null
            $r.data.message | Should -BeExactly 'unknown command'
            $script:BridgeLog.Count | Should -Be 1
            $script:BridgeLog[0] | Should -Not -Match "[\r\n]"
            $script:BridgeLog[0] | Should -Not -Match 'INJECTED'
        }

        It 'has a handler for every allowlisted command and nothing else' {
            $names = @(Get-HybridCommandNames)
            $names | Should -Be @('aiSummary', 'asarAnalyze', 'asarHex', 'asarNpmAudit', 'asarReadFile', 'asarSearch', 'cancelScan', 'decompile', 'decompileIl', 'decompileMethods', 'decompilePe', 'deobfuscateFinding', 'depScanDir', 'depTree', 'detectProcess', 'explainFinding', 'exportEvidence', 'exportReport', 'getAiProviders', 'getFinding', 'getFindings', 'getInstalledApps', 'getRunData', 'listAssemblies', 'listTypes', 'narrateFinding', 'openOutputFolder', 'pauseScan', 'pcapAnalyze', 'pcapSearch', 'pickTarget', 'procList', 'procSnapshot', 'queryFindings', 'remediateFinding', 'runtimeCatalog', 'runtimeCheck', 'searchCode', 'startScan', 'testAi', 'toolCert', 'toolEncode', 'toolHash', 'toolJwtCrack', 'toolJwtDecode')
            @((Get-HybridHandlerTable).Keys | Sort-Object) | Should -Be $names
        }

        It 'decompile and searchCode are deterministic and take no AI model arg' {
            $spec = Get-HybridCommandSpec
            $spec['decompile'].ContainsKey('aiModel')  | Should -BeFalse
            $spec['decompile'].ContainsKey('aiProvider') | Should -BeFalse
            $spec['searchCode'].ContainsKey('aiModel') | Should -BeFalse
            $spec['searchCode'].ContainsKey('aiProvider') | Should -BeFalse
        }

        It 'aiSummary takes the merged AI args and routes to a handler' {
            $spec = Get-HybridCommandSpec
            $spec.ContainsKey('aiSummary') | Should -BeTrue
            foreach ($k in 'aiProvider', 'aiModel', 'aiKey', 'aiUrl', 'aiConsent') {
                $spec['aiSummary'].ContainsKey($k) | Should -BeTrue
            }
            $h = @{ aiSummary = { param($a, $c) [ordered]@{ ok = $true; run = $a['run'] } } }
            $r = & $script:Send '{"id":"sum1","cmd":"aiSummary","args":{"run":"a_2026-12-11_10-00-01","aiProvider":"ollama","aiModel":"m"}}' $h $null
            $r.type | Should -BeExactly 'result'
            $r.data.ok | Should -BeTrue
            $r.data.run | Should -BeExactly 'a_2026-12-11_10-00-01'
        }

        It 'deobfuscateFinding takes the merged AI args and routes to a handler' {
            $spec = Get-HybridCommandSpec
            $spec.ContainsKey('deobfuscateFinding') | Should -BeTrue
            foreach ($k in 'aiProvider', 'aiModel', 'aiKey', 'aiUrl', 'aiConsent') {
                $spec['deobfuscateFinding'].ContainsKey($k) | Should -BeTrue
            }
            $h = @{ deobfuscateFinding = { param($a, $c) [ordered]@{ ok = $true; index = $a['index'] } } }
            $r = & $script:Send '{"id":"deob1","cmd":"deobfuscateFinding","args":{"index":2,"run":"a_2026-12-11_10-00-01","aiProvider":"ollama","aiModel":"m"}}' $h $null
            $r.type | Should -BeExactly 'result'
            $r.data.ok | Should -BeTrue
            $r.data.index | Should -Be 2
        }

        It 'remediateFinding takes the merged AI args and routes to a handler' {
            $spec = Get-HybridCommandSpec
            $spec.ContainsKey('remediateFinding') | Should -BeTrue
            foreach ($k in 'aiProvider', 'aiModel', 'aiKey', 'aiUrl', 'aiConsent') {
                $spec['remediateFinding'].ContainsKey($k) | Should -BeTrue
            }
            $h = @{ remediateFinding = { param($a, $c) [ordered]@{ ok = $true; index = $a['index'] } } }
            $r = & $script:Send '{"id":"rem1","cmd":"remediateFinding","args":{"index":4,"run":"a_2026-12-11_10-00-01","aiProvider":"ollama","aiModel":"m"}}' $h $null
            $r.type | Should -BeExactly 'result'
            $r.data.ok | Should -BeTrue
            $r.data.index | Should -Be 4
        }

        It 'runs the handler for a valid message and returns its data' {
            $h = @{ pauseScan = { param($a, $c) [ordered]@{ paused = $a['paused'] } } }
            $r = & $script:Send '{"id":"ok-1","cmd":"pauseScan","args":{"paused":true}}' $h $null
            $r.type | Should -BeExactly 'result'
            $r.id | Should -BeExactly 'ok-1'
            $r.data.paused | Should -BeTrue
        }

        It 'turns a handler exception into an error reply' {
            $h = @{ cancelScan = { param($a, $c) throw 'no scan is running' } }
            $r = & $script:Send '{"id":"e1","cmd":"cancelScan"}' $h $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'no scan is running'
        }
    }

    Context 'message validation' {
        BeforeAll {
            $script:Fake = @{}
            foreach ($n in @(Get-HybridCommandNames)) { $script:Fake[$n] = { param($a, $c) $script:Called++; [ordered]@{ ok = $true } } }
        }
        BeforeEach { $script:Called = 0 }

        It 'refuses malformed JSON without echoing it' {
            $r = & $script:Send '{"id":"m1","cmd":"getFindings",' $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'malformed JSON'
            $r.id | Should -BeExactly 'm1'
            $script:Called | Should -Be 0
        }

        It 'refuses a message that is not a JSON object' {
            foreach ($j in @('[{"id":"m2","cmd":"getFindings"}]', '"text"', '42', 'null')) {
                $r = & $script:Send $j $script:Fake $null
                $r.type | Should -BeExactly 'error'
            }
            $script:Called | Should -Be 0
        }

        It 'refuses a bad id: <_>' -ForEach @(
            '{"id":"has space","cmd":"getFindings"}'
            '{"id":"","cmd":"getFindings"}'
            '{"id":5,"cmd":"getFindings"}'
            '{"cmd":"getFindings"}'
            '{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cmd":"getFindings"}'
            '{"id":"x<y","cmd":"getFindings"}'
            '{"id":"abc\n","cmd":"getFindings"}'
            '{"id":"abc\r\n","cmd":"getFindings"}'
        ) {
            $r = & $script:Send $_ $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'bad id'
            $r.id | Should -BeNullOrEmpty
            $script:Called | Should -Be 0
        }

        It 'refuses non-object args: <_>' -ForEach @(
            '{"id":"a1","cmd":"getFindings","args":[1,2]}'
            '{"id":"a1","cmd":"getFindings","args":"run"}'
            '{"id":"a1","cmd":"getFindings","args":7}'
            '{"id":"a1","cmd":"getFindings","args":true}'
        ) {
            $r = & $script:Send $_ $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'args must be a JSON object'
            $script:Called | Should -Be 0
        }

        It 'refuses an unknown argument key and does not echo it' {
            $r = & $script:Send '{"id":"k1","cmd":"getFindings","args":{"run":"x","evil<b>":1}}' $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'unknown argument'
            $r.data.message | Should -Not -Match 'evil'
            $script:Called | Should -Be 0
        }

        It 'refuses an argument key that differs only in case' {
            $r = & $script:Send '{"id":"k2","cmd":"pauseScan","args":{"Paused":true}}' $script:Fake $null
            $r.data.message | Should -BeExactly 'unknown argument'
        }

        It 'refuses an unknown top-level key' {
            $r = & $script:Send '{"id":"k3","cmd":"getFindings","extra":1}' $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $script:Called | Should -Be 0
        }

        It 'refuses an oversize message before parsing it' {
            $pad = 'x' * 70000
            $r = & $script:Send ('{"id":"big1","cmd":"getFindings","args":{"run":"' + $pad + '"}}') $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -BeExactly 'message too large'
            $r.id | Should -BeExactly 'big1'
            $script:Called | Should -Be 0
        }

        It 'drops a message from the wrong source: <_>' -ForEach @(
            'https://evil.example/'
            'https://tcpk.local.evil/x'
            'http://tcpk.local/index.html'
            'file:///C:/x.html'
            ''
        ) {
            $r = & $script:Send '{"id":"s1","cmd":"getFindings"}' $script:Fake $null $_
            $r | Should -BeNullOrEmpty
            $script:Called | Should -Be 0
            $script:BridgeLog.Count | Should -Be 1
            $script:BridgeLog[0] | Should -Match 'dropped message'
        }

        It 'type-checks each argument: <j>' -ForEach @(
            @{ j = '{"id":"t1","cmd":"pickTarget","args":{"kind":"drive"}}' }
            @{ j = '{"id":"t1","cmd":"pickTarget","args":{"kind":"Folder"}}' }
            @{ j = '{"id":"t1","cmd":"pickTarget"}' }
            @{ j = '{"id":"t1","cmd":"pauseScan","args":{"paused":"true"}}' }
            @{ j = '{"id":"t1","cmd":"getFinding","args":{"index":-1}}' }
            @{ j = '{"id":"t1","cmd":"getFinding","args":{"index":1.5}}' }
            @{ j = '{"id":"t1","cmd":"getFinding","args":{"index":"1"}}' }
            @{ j = '{"id":"t1","cmd":"getFinding","args":{"index":99999999999}}' }
            @{ j = '{"id":"t1","cmd":"startScan","args":{"target":"C:\\x","profile":"quick"}}' }
            @{ j = '{"id":"t1","cmd":"startScan","args":{"target":"C:\\x","onlineCve":1}}' }
            @{ j = '{"id":"t1","cmd":"startScan","args":{"target":"C:\\x","processName":"a;b"}}' }
            @{ j = '{"id":"t1","cmd":"startScan","args":{"target":"C:\\x","processName":"app\n"}}' }
            @{ j = '{"id":"t1","cmd":"getFindings","args":{"run":"abc\n"}}' }
            @{ j = '{"id":"t1","cmd":"getFinding","args":{"index":0,"run":"good_1\n"}}' }
            @{ j = '{"id":"t1","cmd":"startScan","args":{"target":5}}' }
            @{ j = '{"id":"t1","cmd":"exportReport","args":{"format":"pdf"}}' }
            @{ j = '{"id":"t1","cmd":"decompile","args":{"index":-1}}' }
            @{ j = '{"id":"t1","cmd":"decompile","args":{"search":"a\n"}}' }
            @{ j = '{"id":"t1","cmd":"decompile","args":{"path":"a<b"}}' }
            @{ j = '{"id":"t1","cmd":"decompile","args":{"type":"Bad Name!"}}' }
            @{ j = '{"id":"t1","cmd":"searchCode","args":{}}' }
            @{ j = '{"id":"t1","cmd":"searchCode","args":{"pattern":"a\n"}}' }
            @{ j = '{"id":"t1","cmd":"searchCode","args":{"pattern":"x","path":"a<b"}}' }
            @{ j = '{"id":"t1","cmd":"searchCode","args":{"pattern":"x","regex":"yes"}}' }
        ) {
            $r = & $script:Send $j $script:Fake $null
            $r.type | Should -BeExactly 'error'
            $r.id | Should -BeExactly 't1'
            $script:Called | Should -Be 0
        }

        It 'anchors the allowlist patterns at the very end (a trailing line feed does not pass)' {
            foreach ($n in @('IdPattern', 'RunPattern', 'ProcessNamePattern')) {
                'abc' | Should -Match (Get-HybridConstant $n)
                "abc`n" | Should -Not -Match (Get-HybridConstant $n)
            }
            Get-HybridRunNameProblem "good_1`n" | Should -Not -BeNullOrEmpty
        }

        It 'fills defaults for startScan' {
            $m = ConvertFrom-HybridMessage -Json '{"id":"d1","cmd":"startScan","args":{"target":"C:\\x"}}'
            $m.Args['profile'] | Should -BeExactly 'Standard'
            $m.Args['onlineCve'] | Should -BeTrue
            $m.Args.ContainsKey('processName') | Should -BeFalse
        }

        It 'accepts args that are absent or null' {
            (ConvertFrom-HybridMessage -Json '{"id":"n1","cmd":"cancelScan"}').Cmd | Should -BeExactly 'cancelScan'
            (ConvertFrom-HybridMessage -Json '{"id":"n1","cmd":"cancelScan","args":null}').Cmd | Should -BeExactly 'cancelScan'
        }

        It 'fills search toggle defaults for searchCode' {
            $m = ConvertFrom-HybridMessage -Json '{"id":"s1","cmd":"searchCode","args":{"pattern":"needle"}}'
            $m.Args['pattern'] | Should -BeExactly 'needle'
            $m.Args['regex'] | Should -BeFalse
            $m.Args['caseSensitive'] | Should -BeFalse
        }
    }

    Context 'target path validation' {
        It 'rejects <_>' -ForEach @(
            '\\host\share\x'
            '//host/share/x'
            '\\?\C:\x'
            '\\.\pipe\x'
            '/\host\x'
            '\/host\x'
            'relative\folder'
            'C:relative'
            'C:\x:stream'
            'C:\x\file.txt:hidden:$DATA'
            'C:\x\a*b'
            'C:\x\a"b'
            'C:\x\a|b'
            'C:\x\NUL'
            'C:\x\con.txt'
            'C:\COM1\x'
            ''
            '   '
        ) {
            { Assert-HybridTargetPath $_ } | Should -Throw
        }

        It 'rejects a missing path' {
            { Assert-HybridTargetPath (Join-Path $TestDrive 'no-such-folder') } | Should -Throw '*not found*'
        }

        It 'rejects a path with a control character' {
            { Assert-HybridTargetPath ($TestDrive + [char]9 + 'x') } | Should -Throw '*control*'
            { Assert-HybridTargetPath ($TestDrive + [char]10) } | Should -Throw '*control*'
        }

        It 'rejects a path longer than 4096 characters' {
            { Assert-HybridTargetPath ($TestDrive + ('a' * 5000)) } | Should -Throw '*too long*'
        }

        It 'rejects a non-string target' {
            { Assert-HybridTargetPath 5 } | Should -Throw
            { Assert-HybridTargetPath $null } | Should -Throw
        }

        It 'never puts the path in the reason' {
            $msg = $null
            try { Assert-HybridTargetPath '\\attacker.example\share\secret' } catch { $msg = $_.Exception.Message }
            $msg | Should -Not -BeNullOrEmpty
            $msg | Should -Not -Match 'attacker'
        }

        It 'accepts an existing folder and returns its full path' {
            $d = Join-Path $TestDrive 'app folder'
            [void][IO.Directory]::CreateDirectory($d)
            Assert-HybridTargetPath $d | Should -BeExactly ([IO.Path]::GetFullPath($d))
        }

        It 'accepts an existing file' {
            $f = Join-Path $TestDrive 'app.exe'
            [IO.File]::WriteAllText($f, 'MZ')
            Assert-HybridTargetPath $f | Should -BeExactly ([IO.Path]::GetFullPath($f))
        }

        It 'flags every two-separator prefix as UNC or device' {
            foreach ($p in @('\\a', '//a', '/\a', '\/a')) { Test-HybridUncOrDevice $p | Should -BeTrue }
            foreach ($p in @('C:\a', '/a', 'a', '')) { Test-HybridUncOrDevice $p | Should -BeFalse }
        }
    }

    Context 'run folder confinement' {
        BeforeAll {
            $script:RunRoot = & $script:NewTool 'confine'
            [void](& $script:NewRun $script:RunRoot 'good_2026-12-11_10-00-00' @($script:XssFinding))
            [IO.File]::WriteAllText([IO.Path]::Combine($script:RunRoot, 'work', 'out', 'plainfile'), 'x')
            [void][IO.Directory]::CreateDirectory([IO.Path]::Combine($script:RunRoot, 'work', 'outside'))
        }

        It 'resolves a run directly inside work\out' {
            $d = Resolve-HybridRunDir -Root $script:RunRoot -Run 'good_2026-12-11_10-00-00'
            $d | Should -BeExactly ([IO.Path]::GetFullPath([IO.Path]::Combine($script:RunRoot, 'work', 'out', 'good_2026-12-11_10-00-00')))
        }

        It 'refuses run name <_>' -ForEach @(
            '..'
            '.'
            'a..b'
            '..\outside'
            '../outside'
            'a\b'
            'a/b'
            'C:\Windows'
            '/etc'
            'x:y'
            ''
            'bad<name>'
        ) {
            { Resolve-HybridRunDir -Root $script:RunRoot -Run $_ } | Should -Throw
        }

        It 'refuses a run that does not exist or is a file' {
            { Resolve-HybridRunDir -Root $script:RunRoot -Run 'missing_run' } | Should -Throw
            { Resolve-HybridRunDir -Root $script:RunRoot -Run 'plainfile' } | Should -Throw
        }

        It 'refuses traversal through the bridge without calling the handler body' {
            $ctx = New-HybridContext -Root $script:RunRoot
            $r = & $script:Send '{"id":"tr1","cmd":"getFindings","args":{"run":".."}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -Not -Match 'outside'
        }

        It 'builds run folder names that pass the run pattern' {
            Get-HybridRunLeaf 'C:\Program Files (x86)\Some App' | Should -Match (Get-HybridConstant 'RunPattern')
            Get-HybridRunLeaf '/opt/app..name/' | Should -BeExactly 'app.name'
            Get-HybridRunLeaf 'C:\' | Should -Not -BeNullOrEmpty
            Get-HybridRunLeaf '' | Should -BeExactly 'audit'
        }
    }

    Context 'finding text reaches the page unchanged as data' {
        BeforeAll {
            $script:XRoot = & $script:NewTool 'xss'
            [void](& $script:NewRun $script:XRoot 'xss_2026-12-11_10-00-00' @($script:XssFinding) @('index.html', 'report.sarif'))
            $script:XCtx = New-HybridContext -Root $script:XRoot
        }

        It 'round-trips <script> through getFindings' {
            $r = & $script:Send '{"id":"x1","cmd":"getFindings","args":{"run":"xss_2026-12-11_10-00-00"}}' (Get-HybridHandlerTable) $script:XCtx
            $r.type | Should -BeExactly 'result'
            $r.data.complete | Should -BeTrue
            @($r.data.findings).Count | Should -Be 1
            $r.data.findings[0].title | Should -BeExactly $script:Xss
            $r.data.findings[0].file | Should -BeExactly $script:Xss
            $r.data.findings[0].evidence | Should -BeExactly $script:Xss
            $r.data.findings[0].index | Should -Be 0
        }

        It 'round-trips <script> through getFinding' {
            $r = & $script:Send '{"id":"x2","cmd":"getFinding","args":{"index":0,"run":"xss_2026-12-11_10-00-00"}}' (Get-HybridHandlerTable) $script:XCtx
            $r.type | Should -BeExactly 'result'
            foreach ($k in @('title', 'description', 'file', 'evidence')) { $r.data.finding.$k | Should -BeExactly $script:Xss }
        }

        It 'keeps a one-element list as a JSON array' {
            $j = ConvertTo-HybridJson ([ordered]@{ findings = @([ordered]@{ category = @('one') }) ; none = @() })
            $j | Should -BeExactly '{"findings":[{"category":["one"]}],"none":[]}'
        }

        It 'serialises nulls, booleans, numbers and nested objects' {
            $j = ConvertTo-HybridJson (New-HybridReply -Id 'q1' -Data ([ordered]@{ a = $null; b = $true; c = 7.5; d = [pscustomobject]@{ e = 'f' } }))
            $j | Should -BeExactly '{"id":"q1","type":"result","data":{"a":null,"b":true,"c":7.5,"d":{"e":"f"}}}'
        }
    }

    Context 'findings, details and recent runs' {
        BeforeAll {
            $script:FRoot = & $script:NewTool 'findings'
            $rows = @(
                [pscustomobject]@{ RuleId = 'rule.high'; Severity = 'HIGH'; Confidence = 'Confirmed'; Title = 't1'; File = 'C:\a\b.dll'; Evidence = @('e1', 'e2'); Affected = 'single.dll'; Cwe = @('CWE-1'); Origin = 'Test-A' }
                [pscustomobject]@{ RuleId = 'boom'; Severity = 'MEDIUM'; Confidence = 'Inferred'; Title = 't2' }
                [pscustomobject]@{ RuleId = 'rule.info'; Severity = 'INFO'; Confidence = 'Unverified'; Title = 't3' }
            )
            $script:FDir = & $script:NewRun $script:FRoot 'b_2026-12-11_10-00-02' $rows @('index.html', 'report.md')
            [void](& $script:NewRun $script:FRoot 'a_2026-12-11_10-00-01' @($rows[0]))
            [void](& $script:NewRun $script:FRoot 'noresult_2026-12-11_10-00-03' $null)
            [void](& $script:NewRun $script:FRoot 'bad(name)_2026' @($rows[0]))
            [IO.File]::SetLastWriteTimeUtc([IO.Path]::Combine($script:FRoot, 'work', 'out', 'a_2026-12-11_10-00-01', 'findings.json'), [datetime]::UtcNow.AddHours(-2))
            [IO.File]::SetLastWriteTimeUtc([IO.Path]::Combine($script:FDir, 'findings.json'), [datetime]::UtcNow.AddHours(-1))

            # Stand-in for the engine module: the three functions are private (not exported),
            # so they are only reachable through the module scope, like the real ones.
            $script:FakeModule = New-Module -Name 'FakeTcpkEnrich' -ScriptBlock {
                function Get-TcpkCategoryList { param([AllowEmptyString()][string]$RuleId) if ($RuleId -eq 'boom') { throw 'category failed' }; @('area-x', 'da-y') }
                function Get-TcpkCvssVector {
                    param($Finding)
                    if ("$($Finding.Severity)" -eq 'INFO') { return [pscustomobject]@{ Score = $null; Rating = 'None'; Vector = ''; Display = 'N/A (informational)'; Assurance = 'Proven' } }
                    [pscustomobject]@{ Score = 7.5; Rating = 'High'; Vector = 'CVSS:3.1/AV:L/AC:L'; Display = '7.5 High'; Assurance = 'Lead' }
                }
                function Get-TcpkVerifyHint { param([string]$RuleId, [string]$File, [string]$Evidence) "verify $RuleId in $File" }
                Export-ModuleMember -Function @()
            }
        }

        It 'uses final coverage instead of treating the estimated check count as exact' {
            $root = & $script:NewTool 'coverage'
            $run = 'sample_2026-12-11_10-00-01'
            $dir = & $script:NewRun $root $run @([pscustomobject]@{ Severity='INFO'; Title='sample' })
            $path = Join-Path $dir 'coverage.json'
            $scan = New-HybridScanState -Run $run -OutDir $dir -Total 9
            $scan['Root'] = $root
            $scan['Done'] = 2
            $json = '{"totals":{"ran":1,"gated":1,"gatedNoCecil":1,"skippedQuick":0,"needsElevation":1,"notImplemented":0,"failed":0,"total":3},"checks":[{},{},{}]}'
            [IO.File]::WriteAllText($path, $json)
            $events = @(Complete-HybridScan -Scan $scan -JobState Completed)
            $events[-1].data.coverage.total | Should -Be 3
            $events[-1].data.coverage.ran | Should -Be 1
            $events[-1].data.coverage.needsElevation | Should -Be 1
            foreach ($bad in @('{', $json.Replace('"total":3','"total":6'), $json.Replace('"ran":1','"ran":-1'), $json.Replace('[{},{},{}]','[]'))) {
                [IO.File]::WriteAllText($path, $bad)
                Get-HybridFinalCoverage $scan | Should -BeNullOrEmpty
            }
        }

        It 'returns run null and no findings when nothing is loaded' {
            $ctx = New-HybridContext -Root $script:FRoot
            $r = & $script:Send '{"id":"g0","cmd":"getFindings"}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $r.data.run | Should -BeNullOrEmpty
            @($r.data.findings).Count | Should -Be 0
        }

        It 'aiSummary refuses a run with no findings before starting a reply' {
            $ctx = New-HybridContext -Root $script:FRoot
            $handler = (Get-HybridHandlerTable)['aiSummary']
            { & $handler @{ run = 'noresult_2026-12-11_10-00-03' } $ctx } | Should -Throw '*no findings to summarize*'
        }

        It 'deobfuscateFinding refuses when no run is loaded' {
            $ctx = New-HybridContext -Root $script:FRoot
            $handler = (Get-HybridHandlerTable)['deobfuscateFinding']
            { & $handler @{ index = 0 } $ctx } | Should -Throw '*no run is loaded*'
        }

        It 'remediateFinding refuses when no run is loaded' {
            $ctx = New-HybridContext -Root $script:FRoot
            $handler = (Get-HybridHandlerTable)['remediateFinding']
            { & $handler @{ index = 0 } $ctx } | Should -Throw '*no run is loaded*'
        }

        It 'uses the last run when no run is named' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['LastRun'] = 'b_2026-12-11_10-00-02'
            $r = & $script:Send '{"id":"g1","cmd":"getFindings"}' (Get-HybridHandlerTable) $ctx
            $r.data.run | Should -BeExactly 'b_2026-12-11_10-00-02'
            @($r.data.findings).Count | Should -Be 3
            $r.data.reports.html | Should -BeTrue
            $r.data.reports.excel | Should -BeFalse
        }

        It 'reports complete false for a run without findings.json' {
            $ctx = New-HybridContext -Root $script:FRoot
            $r = & $script:Send '{"id":"g2","cmd":"getFindings","args":{"run":"noresult_2026-12-11_10-00-03"}}' (Get-HybridHandlerTable) $ctx
            $r.data.complete | Should -BeFalse
            @($r.data.findings).Count | Should -Be 0
        }

        It 'enriches through the module scope, each value on its own' {
            # Get-HybridEnrichment runs in the background runspace; here it is called directly.
            $raw = ConvertFrom-HybridFindingsText -Text ([IO.File]::ReadAllText([IO.Path]::Combine($script:FDir, 'findings.json')))
            $rows = Get-HybridEnrichment -Module $script:FakeModule -Findings $raw
            $rows.Count | Should -Be 3
            @($rows[0].Category) | Should -Be @('area-x', 'da-y')
            $rows[0].Score | Should -Be 7.5
            $rows[0].Cvss -is [hashtable] | Should -BeTrue     # plain data, no engine objects
            $rows[0].Cvss['Assurance'] | Should -BeExactly 'Lead'
            @($rows[1].Category).Count | Should -Be 0          # category threw, CVSS still there
            $rows[1].Score | Should -Be 7.5
            $rows[2].Score | Should -BeNullOrEmpty             # INFO has no score
            $rows[2].Cvss['Display'] | Should -BeExactly 'N/A (informational)'
            $p = ConvertTo-HybridEnrichPatch -Rows $rows
            @($p.Names) | Should -Be @('area-x', 'da-y')
            $p.Cats | Should -BeExactly '0,1;;0,1'
            $p.Scores | Should -BeExactly '7.5;7.5;'
        }

        It 'reads findings without working out category or CVSS' {
            $s = Get-HybridFindings -RunDir $script:FDir -Cache @{} -EnrichOn $true
            $s.Count | Should -Be 3
            @($s[0]['category']).Count | Should -Be 0
            $s[0]['cvss'] | Should -BeNullOrEmpty
            $set = Get-HybridFindingSet -RunDir $script:FDir -Cache @{} -EnrichOn $true
            $set.EnrichState | Should -BeExactly 'pending'
            $set.Text | Should -Not -BeNullOrEmpty
            (Get-HybridEnrichStatus $set).state | Should -BeExactly 'pending'
            (Get-HybridFindingSet -RunDir $script:FDir -Cache @{}).EnrichState | Should -BeExactly 'off'
        }

        It 'puts evidence in the summary row, joined and capped, so search can cover it' {
            $s = Get-HybridFindings -RunDir $script:FDir -Cache @{}
            $s[0]['evidence'] | Should -BeExactly "e1`ne2"
            $s[1]['evidence'] | Should -BeExactly ''
            $long = New-HybridFindingSummary -Finding ([pscustomobject]@{ RuleId = 'r'; Evidence = ('x' * 5000) + 'TAIL' }) -Index 0 -Enrich $null
            $long['evidence'].Length | Should -Be 4004
            $long['evidence'] | Should -Not -Match 'TAIL'
            @($long.Keys) | Should -Be @('index', 'severity', 'confidence', 'ruleId', 'title', 'file', 'evidence', 'category', 'cvss', 'origin')
        }

        It 'builds the detail object with CVSS and the verification hint' {
            $cache = @{}
            $set = Get-HybridFindingSet -RunDir $script:FDir -Cache $cache -EnrichOn $true
            $set['Enrich'] = Get-HybridEnrichment -Module $script:FakeModule -Findings $set.Raw
            $set['EnrichState'] = 'ready'
            $d = Get-HybridFindingDetail -RunDir $script:FDir -Index 0 -Module $script:FakeModule -Cache $cache -EnrichOn $true
            $d['enrichment'] | Should -BeExactly 'ready'
            @($d['category']) | Should -Be @('area-x', 'da-y')
            $d['ruleId'] | Should -BeExactly 'rule.high'
            $d['evidence'] | Should -BeExactly "e1`ne2"
            @($d['affected']) | Should -Be @('single.dll')
            @($d['cwe']) | Should -Be @('CWE-1')
            $d['cvss']['score'] | Should -Be 7.5
            $d['cvss']['assurance'] | Should -BeExactly 'Lead'
            $d['verifyHint'] | Should -BeExactly 'verify rule.high in C:\a\b.dll'
            $j = ConvertTo-HybridJson $d
            $j | Should -Match '"affected":\["single.dll"\]'
        }

        It 'leaves enrichment null without the module' {
            $d = Get-HybridFindingDetail -RunDir $script:FDir -Index 0 -Module $null -Cache @{}
            $d['cvss'] | Should -BeNullOrEmpty
            $d['verifyHint'] | Should -BeNullOrEmpty
            @($d['category']).Count | Should -Be 0
            $d['enrichment'] | Should -BeExactly 'off'
        }

        It 'refuses an index past the end' {
            { Get-HybridFindingDetail -RunDir $script:FDir -Index 3 -Module $null -Cache @{} } | Should -Throw '*no finding*'
        }

        It 'exports a comparison with 64-bit offsets and rejects inconsistent totals' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['SaveFile'] = { param($dir,$name,$format) Join-Path $TestDrive $name }
            $diff = @{schema='tcpk.hex.diff.v1'
                a=@{name='a';size=4294967296L;sha256=('a' * 64)}
                b=@{name='b';size=4294967297L;sha256=('b' * 64)}
                equal=4294967296L;changed=0;onlyA=0;onlyB=1;differences=1;rangeCount=1
                first=4294967296L;last=4294967296L;rangesTruncated=$false
                ranges=@(@{start=4294967296L;end=4294967296L})}
            $handler = (Get-HybridHandlerTable)['exportEvidence']
            $record = ConvertTo-Json $diff -Depth 5
            $reply = & $handler @{report=$record} $ctx
            $reply.saved | Should -Match 'hex-diff-aaaaaaaa-bbbbbbbb.json$'
            [IO.File]::ReadAllText($reply.saved) | Should -BeExactly $record
            { & $handler @{report=$record} $ctx } | Should -Throw
            $diff.onlyB = 0
            { Assert-HybridComparison (ConvertFrom-HybridJsonText (ConvertTo-Json $diff -Depth 5)) } | Should -Throw '*summary*'
            $diff.onlyB = 1
            $diff.ranges[0].end = 4294967297L
            { Assert-HybridComparison (ConvertFrom-HybridJsonText (ConvertTo-Json $diff -Depth 5)) } | Should -Throw '*range*'
        }

        It 'accepts empty and truncated comparisons and handles cancellation' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['SaveFile'] = { return $null }
            $diff = @{schema='tcpk.hex.diff.v1'
                a=@{name='a';size=0;sha256=('a' * 64)}
                b=@{name='b';size=0;sha256=('a' * 64)}
                equal=0;changed=0;onlyA=0;onlyB=0;differences=0;rangeCount=0
                first=$null;last=$null;rangesTruncated=$false;ranges=@()}
            $handler = (Get-HybridHandlerTable)['exportEvidence']
            (& $handler @{report=(ConvertTo-Json $diff -Depth 5)} $ctx).saved | Should -BeNullOrEmpty
            $diff.a.size = $diff.b.size = 300
            $diff.b.sha256 = 'b' * 64
            $diff.equal = $diff.changed = $diff.differences = $diff.rangeCount = 150
            $diff.first = 0
            $diff.last = 298
            $diff.rangesTruncated = $true
            $diff.ranges = @(0..127 | ForEach-Object { @{start=$_ * 2;end=$_ * 2} })
            (& $handler @{report=(ConvertTo-Json $diff -Depth 5)} $ctx).saved | Should -BeNullOrEmpty
        }

        It 'saves a verified range to a new JSON file and refuses overwrite' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['SaveFile'] = { param($dir, $name, $format) Join-Path $TestDrive 'review.json' }
            $review = @{schema='tcpk.hex.v1'; sha256=('a' * 64); size=4294967303L; fileName='test.bin'
                selection=@{start=4294967296L; end=4294967302L}; bookmarks=@(@{start=1; end=2; note='sample'})}
            $record = ConvertTo-Json $review -Depth 5
            $msg = ConvertTo-Json @{id='e1';cmd='exportEvidence';args=@{report=$record}}
            $reply = & $script:Send $msg (Get-HybridHandlerTable) $ctx
            $reply.type | Should -BeExactly 'result'
            [IO.File]::ReadAllText($reply.data.saved) | Should -BeExactly $record
            $again = & $script:Send $msg (Get-HybridHandlerTable) $ctx
            $again.type | Should -BeExactly 'error'
        }

        It 'supports cancelled evidence exports and rejects out-of-file bookmarks and non-JSON paths' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['SaveFile'] = { return $null }
            $review = @{schema='tcpk.hex.v1'; sha256=('b' * 64); size=1; fileName='test.bin'
                selection=@{start=0; end=0}; bookmarks=@()}
            $args1 = @{report=(ConvertTo-Json $review -Depth 5)}
            $handler = (Get-HybridHandlerTable)['exportEvidence']
            (& $handler $args1 $ctx).saved | Should -BeNullOrEmpty
            $ctx['SaveFile'] = { Join-Path $TestDrive 'review.txt' }
            { & $handler $args1 $ctx } | Should -Throw '*.json*'
            $review.bookmarks = @(@{start=0;end=1})
            { & $handler @{report=(ConvertTo-Json $review -Depth 5)} $ctx } | Should -Throw '*range*'
        }

        It 'exports a generated report through the save dialog and refuses a missing one' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['LastRun'] = 'b_2026-12-11_10-00-02'
            $dest = Join-Path $TestDrive 'exported.md'
            $ctx['SaveFile'] = { param($dir, $name, $format) $script:SaveArgs = @($dir, $name, $format); return (Join-Path $TestDrive 'exported.md') }
            $r = & $script:Send '{"id":"x1","cmd":"exportReport","args":{"format":"markdown"}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $r.data.saved | Should -BeExactly ([IO.Path]::GetFullPath($dest))
            [IO.File]::Exists($dest) | Should -BeTrue
            $script:SaveArgs[1] | Should -BeExactly 'report.md'
            $r = & $script:Send '{"id":"x2","cmd":"exportReport","args":{"format":"excel"}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -Match 'not generated'
        }

        It 'returns saved null when the dialog is cancelled' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['LastRun'] = 'b_2026-12-11_10-00-02'
            $ctx['SaveFile'] = { param($dir, $name, $format) return $null }
            $r = & $script:Send '{"id":"x3","cmd":"exportReport","args":{"format":"html"}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $r.data.saved | Should -BeNullOrEmpty
        }

        It 'passes the run folder to the folder opener' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['OpenFolder'] = { param($dir) $script:Opened = $dir }
            $r = & $script:Send '{"id":"o1","cmd":"openOutputFolder","args":{"run":"a_2026-12-11_10-00-01"}}' (Get-HybridHandlerTable) $ctx
            $r.data.opened | Should -BeTrue
            $script:Opened | Should -BeExactly ([IO.Path]::GetFullPath([IO.Path]::Combine($script:FRoot, 'work', 'out', 'a_2026-12-11_10-00-01')))
        }

        It 'tells a reloaded page about the running scan' {
            $run = 'a_2026-12-11_10-00-01'
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['Scan'] = New-HybridScanState -Run $run -OutDir ([IO.Path]::Combine($script:FRoot, 'work', 'out', $run)) -Total 9
            $ctx.Scan['State'] = 'running'
            $ctx.Scan.Counts['HIGH'] = 4
            $script:Evs = New-Object System.Collections.Generic.List[object]
            $ctx['Post'] = { param($ev) $script:Evs.Add($ev) }
            $null = & $script:Send '{"id":"g1","cmd":"getFindings","args":{}}' (Get-HybridHandlerTable) $ctx
            @($script:Evs | ForEach-Object { $_['type'] })[0..1] | Should -Be @('state', 'progress')
            $script:Evs[0]['data']['counts']['HIGH'] | Should -Be 4
            $script:Evs.Clear()
            $null = & $script:Send ('{"id":"g2","cmd":"getFindings","args":{"run":"' + $run + '"}}') (Get-HybridHandlerTable) $ctx
            @($script:Evs | Where-Object { $_['type'] -eq 'state' }).Count | Should -Be 0
        }

        It 'returns path null when the picker is cancelled' {
            $ctx = New-HybridContext -Root $script:FRoot
            $ctx['PickPath'] = { param($kind) $script:PickedKind = $kind; return $null }
            $r = & $script:Send '{"id":"p1","cmd":"pickTarget","args":{"kind":"folder"}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $r.data.path | Should -BeNullOrEmpty
            $script:PickedKind | Should -BeExactly 'folder'
        }
    }

    Context 'progress parsing' {
        BeforeAll {
            # The three result shapes, rendered from the real format strings in the audit.
            $auditSrc = [IO.File]::ReadAllText([IO.Path]::Combine($script:RepoDir, 'TCPK', 'Public', 'Invoke-TcpkAudit.ps1'))
            $script:FmtFind = [regex]::Match($auditSrc, '"(\s*\{0,-\d+\} \{1,\d+\} findings[^"]*)"').Groups[1].Value
            $script:FmtFail = [regex]::Match($auditSrc, '"(\s*\{0,-\d+\}\s+FAILED after[^"]*)"').Groups[1].Value
            $script:FmtSkip = [regex]::Match($auditSrc, '"(\s*\{0,-\d+\}\s+skipped \(Quick profile\))"').Groups[1].Value
            $reparse = [IO.File]::ReadAllText([IO.Path]::Combine($script:RepoDir, 'TCPK', 'Private', '_Reparse.ps1'))
            $script:FmtBeat = [regex]::Match($reparse, '\$msg = "(\{0,-\d+\} \{1,\d+\}s  \{2\}\{3\})"').Groups[1].Value
            $script:NewScan = { New-HybridScanState -Run 'r_1' -OutDir (Join-Path $TestDrive 'r_1') -Target 'C:\app' -Total 10 }
            $script:Types = { param($ev) @($ev | ForEach-Object { $_['type'] }) }
        }

        It 'found the emitter formats in the engine source' {
            $script:FmtFind | Should -Not -BeNullOrEmpty
            $script:FmtFail | Should -Not -BeNullOrEmpty
            $script:FmtSkip | Should -Not -BeNullOrEmpty
            $script:FmtBeat | Should -Not -BeNullOrEmpty
        }

        It 'counts all three completed-check shapes' {
            $s = & $script:NewScan
            $lines = @(
                ($script:FmtFind -f 'Test-TcpkSecrets', 3, 'C1 H2', '412ms')
                ($script:FmtFind -f 'Test-TcpkReflectionLoading (bundle)', 0, '', '35ms')
                ($script:FmtFail -f 'Test-TcpkKernelDrivers', '3.1s', 'Access is denied')
                ($script:FmtSkip -f 'Test-TcpkRegistryAcl')
            )
            foreach ($l in $lines) {
                $ev = @(Read-HybridLogLine -Line ("LOG`t" + $l) -Scan $s)
                (& $script:Types $ev) | Should -Contain 'progress'
            }
            $s.Done | Should -Be 4
            $s.Percent | Should -Be ([int][Math]::Round(88.0 * 4 / 10))
        }

        It 'does not count <_>' -ForEach @(
            '  [warn] cim: Win32_Service failed after 30s: timed out'
            '  [error] strings: extract failed after 12s on C:\app\big.dll -- aborted'
            '  Get-TcpkSigningMatrix                   stopped at the 30s budget (partial)'
            "  [PAUSED] audit held before 'Test-TcpkSecrets' -- make your changes, then click Resume."
            '[TCPK] Target C:\app returned 812 files'
            '[job error] 3 findings were lost'
        ) {
            $s = & $script:NewScan
            [void](Read-HybridLogLine -Line ("LOG`t" + $_) -Scan $s)
            $s.Done | Should -Be 0
        }

        It 'turns a heartbeat into a slow event' {
            $s = & $script:NewScan
            $beat = '  [heartbeat] ' + ($script:FmtBeat -f 'Test-TcpkStrings', 120, '412/638', '  current: xul.dll (130 MB)')
            $ev = @(Read-HybridLogLine -Line ("LOG`t" + $beat) -Scan $s)
            $slow = @($ev | Where-Object { $_['type'] -eq 'slow' })
            $slow.Count | Should -Be 1
            $slow[0]['data']['check'] | Should -BeExactly 'Test-TcpkStrings'
            $slow[0]['data']['seconds'] | Should -Be 120
            $slow[0]['data']['progress'] | Should -BeExactly '412/638'
            $slow[0]['data']['file'] | Should -BeExactly 'xul.dll (130 MB)'
            $s.Done | Should -Be 0
        }

        It 'does not count a heartbeat whose file name looks like a check line: <_>' -ForEach @(
            'setup 2 findings fix.dll (130 MB)'
            'Setup skipped (x86).log (12 MB)'
            'Patch FAILED after update.msi (40 MB)'
        ) {
            $s = & $script:NewScan
            $beat = '  [heartbeat] ' + ($script:FmtBeat -f 'Test-TcpkStrings', 120, '412/638', ('  current: ' + $_))
            $ev = @(Read-HybridLogLine -Line ("LOG`t" + $beat) -Scan $s)
            (& $script:Types $ev) | Should -Be @('log', 'slow')
            $s.Done | Should -Be 0
            $s.Percent | Should -Be 0
            @($ev | Where-Object { $_['type'] -eq 'slow' })[0]['data']['file'] | Should -BeExactly $_
        }

        It 'reads a heartbeat without a current file' {
            $beat = '  [heartbeat] ' + ($script:FmtBeat -f 'sbom', 15, '7', '')
            $hb = ConvertFrom-HybridHeartbeat $beat
            $hb['check'] | Should -BeExactly 'sbom'
            $hb['file'] | Should -BeNullOrEmpty
        }

        It 'turns an FND line into a finding event and counts it' {
            $s = & $script:NewScan
            $ev = @(Read-HybridLogLine -Line ("FND`tHIGH`tInferred`trule.x`t" + $script:Xss) -Scan $s)
            $ev.Count | Should -Be 1
            $ev[0]['type'] | Should -BeExactly 'finding'
            $ev[0]['data']['severity'] | Should -BeExactly 'HIGH'
            $ev[0]['data']['ruleId'] | Should -BeExactly 'rule.x'
            $ev[0]['data']['title'] | Should -BeExactly $script:Xss
            $s.Counts['HIGH'] | Should -Be 1
            $s.Streamed | Should -Be 1
        }

        It 'ignores a short FND line' {
            $s = & $script:NewScan
            @(Read-HybridLogLine -Line "FND`tHIGH`tx" -Scan $s).Count | Should -Be 0
        }

        It 'moves through running, pausing, paused and running again' {
            $s = & $script:NewScan
            $s['PauseFlag'] = Join-Path $TestDrive 'pause-test.flag'
            $ev = @(Read-HybridLogLine -Line "WPID`t4242" -Scan $s)
            $s.WorkerPid | Should -Be 4242
            $ev[0]['data']['state'] | Should -BeExactly 'running'

            $ev = @(Set-HybridScanPaused -Scan $s -Paused $true)
            $ev[0]['data']['state'] | Should -BeExactly 'pausing'
            [IO.File]::Exists($s.PauseFlag) | Should -BeTrue

            $ev = @(Read-HybridLogLine -Line "LOG`t  [PAUSED] audit held before 'Test-TcpkSecrets' -- make your changes, then click Resume." -Scan $s)
            @($ev | Where-Object { $_['type'] -eq 'state' })[0]['data']['state'] | Should -BeExactly 'paused'

            $ev = @(Set-HybridScanPaused -Scan $s -Paused $false)
            $ev[0]['data']['state'] | Should -BeExactly 'running'
            [IO.File]::Exists($s.PauseFlag) | Should -BeFalse

            # The audit's own [RESUMED] line arrives later and changes nothing.
            $ev = @(Read-HybridLogLine -Line "LOG`t  [RESUMED] continuing audit." -Scan $s)
            @($ev | Where-Object { $_['type'] -eq 'state' }).Count | Should -Be 0
        }

        It 'refuses a pause once the post-check phase has started' {
            $s = & $script:NewScan
            $s['PauseFlag'] = Join-Path $TestDrive 'pause-post.flag'
            $s['State'] = 'running'
            [void](Read-HybridLogLine -Line "LOG`tTriaging via Resolve-TcpkFindings..." -Scan $s)
            { Set-HybridScanPaused -Scan $s -Paused $true } | Should -Throw '*cannot pause*'
            [IO.File]::Exists($s.PauseFlag) | Should -BeFalse
            $s.State | Should -BeExactly 'running'
            # Resume stays allowed.
            @(Set-HybridScanPaused -Scan $s -Paused $false).Count | Should -Be 0
        }

        It 'refuses pauseScan in the post phase through the bridge' {
            $ctx = New-HybridContext -Root (& $script:NewTool 'postpause')
            $s = & $script:NewScan
            $s['PauseFlag'] = Join-Path $TestDrive 'pause-post2.flag'
            $s['State'] = 'running'
            $s['Phase'] = 'post'
            $ctx['Scan'] = $s
            $r = & $script:Send '{"id":"pp1","cmd":"pauseScan","args":{"paused":true}}' (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'error'
            $r.data.message | Should -Match 'cannot pause'
        }

        It 'withdraws a pending pause when the post-check phase starts' {
            $s = & $script:NewScan
            $s['PauseFlag'] = Join-Path $TestDrive 'pause-late.flag'
            $s['State'] = 'running'
            [void](Set-HybridScanPaused -Scan $s -Paused $true)
            $s.State | Should -BeExactly 'pausing'
            [IO.File]::Exists($s.PauseFlag) | Should -BeTrue
            @(Undo-HybridLatePause -Scan $s).Count | Should -Be 0          # still in the checks phase
            [void](Read-HybridLogLine -Line "LOG`tTriaging via Resolve-TcpkFindings..." -Scan $s)
            $ev = @(Undo-HybridLatePause -Scan $s)
            (& $script:Types $ev) | Should -Be @('log', 'state')
            $ev[0]['data']['line'] | Should -Match 'pause not taken'
            $ev[1]['data']['state'] | Should -BeExactly 'running'
            [IO.File]::Exists($s.PauseFlag) | Should -BeFalse
            @(Undo-HybridLatePause -Scan $s).Count | Should -Be 0
        }

        It 'withdraws it from the timer tick' {
            $s = & $script:NewScan
            $s['PauseFlag'] = Join-Path $TestDrive 'pause-tick.flag'
            $s['State'] = 'pausing'
            $s['Phase'] = 'post'
            [IO.File]::WriteAllText($s.PauseFlag, 'x')
            # A stand-in job: Receive-Job refuses it (one '[job error]' log line), State reads Running.
            $s['Job'] = [pscustomobject]@{ State = 'Running'; ChildJobs = @() }
            $ev = @(Step-HybridScan -Scan $s)
            @($ev | Where-Object { $_['type'] -eq 'state' } | ForEach-Object { $_['data']['state'] }) | Should -Be @('running')
            [IO.File]::Exists($s.PauseFlag) | Should -BeFalse
            $s.Finished | Should -BeFalse
        }

        It 'switches to paused and back from the audit lines alone' {
            $s = & $script:NewScan
            $s['State'] = 'running'
            $ev = @(Read-HybridLogLine -Line "LOG`t  [PAUSED] audit held before 'X' -- make your changes, then click Resume." -Scan $s)
            @($ev | Where-Object { $_['type'] -eq 'state' })[0]['data']['state'] | Should -BeExactly 'paused'
            $ev = @(Read-HybridLogLine -Line "LOG`t  [RESUMED] continuing audit." -Scan $s)
            @($ev | Where-Object { $_['type'] -eq 'state' })[0]['data']['state'] | Should -BeExactly 'running'
        }

        It 'moves to the post phase on milestones and never goes backwards' {
            $s = & $script:NewScan
            [void](Read-HybridLogLine -Line "LOG`tTriaging via Resolve-TcpkFindings..." -Scan $s)
            $s.Phase | Should -BeExactly 'post'
            $s.Percent | Should -Be 90
            [void](Read-HybridLogLine -Line "LOG`t[TCPK] Excel written: C:\x\report.xlsx" -Scan $s)
            $s.Percent | Should -Be 97
            [void](Read-HybridLogLine -Line ("LOG`t" + ($script:FmtFind -f 'Test-TcpkLate', 1, 'L1', '1ms')) -Scan $s)
            $s.Percent | Should -Be 97
        }

        It 'counts pauses in elapsed time only and resets usage per run' {
            $t = [datetime]'2026-12-11T10:00:00'
            $s = New-HybridScanState -Run 'sample' -OutDir 'x' -Now $t
            [void](Set-HybridScanState $s paused $t.AddSeconds(8))
            $data = (New-HybridProgressEvent $s $t.AddSeconds(12)).data
            $data.elapsedSec | Should -Be 12
            $data.activeSec | Should -Be 8
            $data.cpuPercent | Should -BeNullOrEmpty
            $data.ramMiB | Should -BeNullOrEmpty
            $data.peakMiB | Should -BeNullOrEmpty
            [void](Set-HybridScanState $s running $t.AddSeconds(15))
            (New-HybridProgressEvent $s $t.AddSeconds(20)).data.activeSec | Should -Be 13
        }

        It 'samples the PowerShell working set and throttles consecutive reads' {
            $process = Get-Process -Id $PID
            if ($process.ProcessName -notin 'pwsh','powershell') { return }
            $s = New-HybridScanState -Run 'sample' -OutDir 'x' -Now $process.StartTime
            $s.WorkerPid = $PID
            Update-HybridWorkerUsage $s
            $tick = $s.UsageTick
            Update-HybridWorkerUsage $s
            $s.UsageTick | Should -Be $tick
            $s.CpuPercent | Should -BeNullOrEmpty
            $s.RamMiB | Should -BeGreaterThan 0
            $s.PeakMiB | Should -Be $s.RamMiB
            $s.UsageTick -= [Diagnostics.Stopwatch]::Frequency
            Update-HybridWorkerUsage $s
            $s.CpuPercent | Should -BeGreaterOrEqual 0
            $s.CpuPercent | Should -BeLessOrEqual 100
            $s.UsageTick -= [Diagnostics.Stopwatch]::Frequency
            $s.WorkerPid = [int]::MaxValue
            Update-HybridWorkerUsage $s
            $s.RamMiB | Should -BeNullOrEmpty
            $s.PeakMiB | Should -BeGreaterThan 0
        }

        It 'gives no ETA before three checks and none in the post phase' {
            $t0 = [datetime]'2026-12-11T10:00:00'
            $s = New-HybridScanState -Run 'r' -OutDir 'x' -Total 10 -Now $t0
            $s['Done'] = 2
            (New-HybridProgressEvent -Scan $s -Now $t0.AddSeconds(20))['data']['etaSec'] | Should -BeNullOrEmpty
            $s['Done'] = 4
            $p = (New-HybridProgressEvent -Scan $s -Now $t0.AddSeconds(40))['data']
            $p['elapsedSec'] | Should -Be 40
            $p['etaSec'] | Should -Be 60
            $s['Phase'] = 'post'
            (New-HybridProgressEvent -Scan $s -Now $t0.AddSeconds(40))['data']['etaSec'] | Should -BeNullOrEmpty
        }

        It 'caps log events per tick and folds progress into one event' {
            $s = & $script:NewScan
            $lines = New-Object System.Collections.Generic.List[string]
            for ($i = 0; $i -lt 450; $i++) { $lines.Add("LOG`tline $i") }
            $lines.Add("LOG`t" + ($script:FmtFind -f 'Test-TcpkA', 1, 'H1', '1ms'))
            $ev = @(ConvertFrom-HybridJobLines -Scan $s -Lines $lines.ToArray() -MaxLogEvents 400)
            $logs = @($ev | Where-Object { $_['type'] -eq 'log' })
            $logs.Count | Should -Be 401
            $logs[-1]['data']['line'] | Should -BeExactly '... 51 more lines, see run.log'
            @($ev | Where-Object { $_['type'] -eq 'progress' }).Count | Should -Be 0
            $s.ProgressDirty | Should -BeTrue
            $s.Done | Should -Be 1
        }

        It 'reads the current check from the newest progress record and empties the collection' {
            $col = New-Object 'System.Management.Automation.PSDataCollection[System.Management.Automation.ProgressRecord]'
            $r1 = New-Object System.Management.Automation.ProgressRecord(1, 'TCPK audit', 'running Test-TcpkFirst ...')
            $r2 = New-Object System.Management.Automation.ProgressRecord(1, 'TCPK audit', 'building sbom.inventory ...')
            $r3 = New-Object System.Management.Automation.ProgressRecord(77, 'Strings', '412/638')
            $col.Add($r1); $col.Add($r2); $col.Add($r3)
            $job = [pscustomobject]@{ ChildJobs = @([pscustomobject]@{ Progress = $col }) }
            Read-HybridJobProgress -Job $job | Should -BeExactly 'sbom.inventory'
            $col.Count | Should -Be 0
            Read-HybridJobProgress -Job $job | Should -BeNullOrEmpty
        }
    }

    Context 'check total' {
        BeforeAll {
            $script:AuditFixture = Join-Path $TestDrive 'Invoke-TcpkAudit.ps1'
            $fixture = @(
                '    function _RunCheck([string]$Name, [scriptblock]$Block) { }'
                "    _RunCheck 'Test-A'           { Test-A -Path `$expanded }"
                "    _RunCheck 'Test-B'           { Test-B -Path `$expanded }"
                "    _RunCheck 'Test-C'           { Test-C -Path `$expanded }"
                "        _RunCheck 'Test-Ui'      { Test-Ui      -ProcessName `$ProcessName -Path `$expanded }"
                "        _RunCheck 'Test-Gui'     { Test-Gui     -ProcessName `$ProcessName }"
                "    else { _RunCheck 'Test-Dump' { Test-Dump    -ProcessName `$ProcessName } }"
                "    # _RunCheck 'Commented'"
            )
            [IO.File]::WriteAllLines($script:AuditFixture, [string[]]$fixture)
        }

        It 'counts _RunCheck lines and subtracts the runtime ones without a process' {
            Get-HybridCheckTotal -AuditFile $script:AuditFixture -HasProcessName $true | Should -Be 5
            Get-HybridCheckTotal -AuditFile $script:AuditFixture -HasProcessName $false | Should -Be 2
        }

        It 'never goes below 1' {
            $f = Join-Path $TestDrive 'only-runtime.ps1'
            [IO.File]::WriteAllLines($f, [string[]]@("  _RunCheck 'A' { A -ProcessName `$ProcessName }", "  else { _RunCheck 'B' { B -ProcessName `$ProcessName } }"))
            Get-HybridCheckTotal -AuditFile $f -HasProcessName $false | Should -Be 1
        }

        It 'falls back to 110 for a missing or empty file' {
            Get-HybridCheckTotal -AuditFile (Join-Path $TestDrive 'nope.ps1') | Should -Be 110
            $e = Join-Path $TestDrive 'empty.ps1'
            [IO.File]::WriteAllText($e, '# nothing')
            Get-HybridCheckTotal -AuditFile $e | Should -Be 110
        }

        It 'reads a sensible total from the real audit' {
            $real = [IO.Path]::Combine($script:RepoDir, 'TCPK', 'Public', 'Invoke-TcpkAudit.ps1')
            $with = Get-HybridCheckTotal -AuditFile $real -HasProcessName $true
            $without = Get-HybridCheckTotal -AuditFile $real -HasProcessName $false
            $with | Should -BeGreaterThan 50
            $without | Should -BeLessThan $with
        }
    }

    Context 'worker parameters and job script' {
        It 'passes only discovery parameters' {
            $p = New-HybridAuditParams -Target 'C:\app' -OutDir 'C:\o' -PauseFlag 'C:\f' -ScanProfile Quick -OnlineCve $true
            @($p.Keys | Sort-Object) | Should -Be @('Acknowledge', 'InformationAction', 'OutDir', 'PauseSignalPath', 'ScanProfile', 'Target')
            $p['Acknowledge'] | Should -BeTrue
            $p['InformationAction'] | Should -BeExactly 'Continue'
        }

        It 'adds Offline only when online CVE lookup is off, ProcessName only when given' {
            $p = New-HybridAuditParams -Target 'C:\app' -OutDir 'C:\o' -PauseFlag 'C:\f' -OnlineCve $false -ProcessName 'app.exe'
            $p['Offline'] | Should -BeTrue
            $p['ProcessName'] | Should -BeExactly 'app'
            $p['ScanProfile'] | Should -BeExactly 'Standard'
            foreach ($k in @('EnableLlm', 'AllowCloudLlm', 'PackageName', 'PackageFamilyName', 'EnableDeepRuntime', 'Exploit')) { $p.ContainsKey($k) | Should -BeFalse }
        }

        It 'accepts Windows image names and preserves dots in the process stem' {
            $argsForTest = @{ Target='C:\app'; OutDir='C:\o'; PauseFlag='C:\f' }
            foreach ($name in 'Synthetic.Desk','Synthetic.Desk.EXE',' Synthetic.Desk.exe ') {
                (New-HybridAuditParams @argsForTest -ProcessName $name).ProcessName | Should -BeExactly 'Synthetic.Desk'
            }
            { New-HybridAuditParams @argsForTest -ProcessName '.exe' } | Should -Throw
        }

        It 'tags worker output with the finding, log and pid prefixes' {
            # Self-contained: the worker must tag both a plain string and an
            # InformationRecord, emit FND/LOG prefixes, drop already-tagged LOGX lines,
            # and announce its PID. (Formerly cross-checked against the removed web UI.)
            $mine = (Get-HybridJobScript).ToString()
            $mine | Should -Match '\$_ -is \[string\]'
            $mine | Should -Match '\$_ -is \[System\.Management\.Automation\.InformationRecord\]'
            $mine | Should -Match 'TCPKFND'
            $mine | Should -Match 'FND`t'
            $mine | Should -Match 'LOG`t'
            $mine | Should -Match 'LOGX'
            $mine | Should -Match 'WPID`t\$PID'
        }

        It 'starts the worker with the module path and the splat, and refuses a second scan' {
            $root = & $script:NewTool 'start'
            $mod = [IO.Path]::Combine($root, 'TCPK')
            [void][IO.Directory]::CreateDirectory($mod)
            [IO.File]::WriteAllText([IO.Path]::Combine($mod, 'TCPK.psd1'), '@{}')
            $target = Join-Path $TestDrive 'Some App (x86)'
            [void][IO.Directory]::CreateDirectory($target)
            $ctx = New-HybridContext -Root $root
            $script:Posted = New-Object System.Collections.Generic.List[object]
            $ctx['Post'] = { param($ev) $script:Posted.Add($ev) }
            $ctx['JobStarter'] = { param($sb, $mp, $pp) $script:StartArgs = @($sb, $mp, $pp); [pscustomobject]@{ State = 'Running'; ChildJobs = @() } }
            $j = '{"id":"s1","cmd":"startScan","args":{"target":' + (ConvertTo-Json -InputObject $target) + ',"profile":"Quick","onlineCve":false}}'
            $r = & $script:Send $j (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $r.data.run | Should -Match '^Some App _x86__\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$'
            $r.data.total | Should -Be 110
            [IO.Directory]::Exists($r.data.outDir) | Should -BeTrue
            $script:StartArgs[1] | Should -BeExactly ([IO.Path]::Combine($root, 'TCPK', 'TCPK.psd1'))
            $script:StartArgs[2]['Offline'] | Should -BeTrue
            $script:StartArgs[2]['ScanProfile'] | Should -BeExactly 'Quick'
            $script:StartArgs[2]['Target'] | Should -BeExactly ([IO.Path]::GetFullPath($target))
            $script:StartArgs[2]['PauseSignalPath'] | Should -BeLike "*hybrid-pause-$PID.flag"
            $script:Posted[0]['data']['state'] | Should -BeExactly 'starting'

            $r2 = & $script:Send $j (Get-HybridHandlerTable) $ctx
            $r2.type | Should -BeExactly 'error'
            $r2.data.message | Should -Match 'already running'
        }

        It 'Start-HybridScan refuses a process name with a trailing line feed itself' {
            $root = & $script:NewTool 'start-lf'
            $mod = [IO.Path]::Combine($root, 'TCPK')
            [void][IO.Directory]::CreateDirectory($mod)
            [IO.File]::WriteAllText([IO.Path]::Combine($mod, 'TCPK.psd1'), '@{}')
            $script:LfStarted = $false
            $starter = { param($sb, $mp, $pp) $script:LfStarted = $true; [pscustomobject]@{ State = 'Running'; ChildJobs = @() } }
            { Start-HybridScan -Root $root -Target $TestDrive -ProcessName "app`n" -JobStarter $starter } | Should -Throw '*processName*'
            $script:LfStarted | Should -BeFalse
        }

        It 'refuses pause and cancel when no scan runs' {
            $ctx = New-HybridContext -Root (& $script:NewTool 'idle')
            (& $script:Send '{"id":"p","cmd":"pauseScan","args":{"paused":true}}' (Get-HybridHandlerTable) $ctx).type | Should -BeExactly 'error'
            (& $script:Send '{"id":"c","cmd":"cancelScan"}' (Get-HybridHandlerTable) $ctx).type | Should -BeExactly 'error'
        }
    }

    Context 'worker end to end (Start-Job, fake engine module)' {
        BeforeAll {
            $script:E2ERoot = & $script:NewTool 'e2e'
            $mod = [IO.Path]::Combine($script:E2ERoot, 'TCPK')
            [void][IO.Directory]::CreateDirectory([IO.Path]::Combine($mod, 'Public'))
            [IO.File]::WriteAllText([IO.Path]::Combine($mod, 'TCPK.psd1'), "@{ RootModule = 'TCPK.psm1'; ModuleVersion = '0.0.1'; GUID = '4f6d3c2a-1b2c-4d5e-8f90-123456789abc'; FunctionsToExport = @('Invoke-TcpkAudit') }")
            [IO.File]::WriteAllLines([IO.Path]::Combine($mod, 'Public', 'Invoke-TcpkAudit.ps1'), [string[]]@("  _RunCheck 'Test-TcpkFake' { }", "  _RunCheck 'Test-TcpkOther' { }"))
            $psm = @'
function Invoke-TcpkAudit {
    [CmdletBinding()]
    param($Target, [switch]$Acknowledge, $OutDir, $PauseSignalPath, $ScanProfile, [switch]$Offline, $ProcessName)
    $keys = @($PSBoundParameters.Keys | Sort-Object) -join ','
    [IO.File]::WriteAllText((Join-Path $OutDir 'params.txt'), $keys)
    Write-Progress -Id 1 -Activity 'TCPK audit' -Status 'running Test-TcpkFake ...'
    if ($Target -like '*sleepy*') { [Threading.Thread]::Sleep(120000) }
    Write-Information -MessageData ('  {0,-36} {1,4} findings   {2,-20} {3,8}' -f 'Test-TcpkFake', 1, 'H1', '12ms') -InformationAction Continue
    Write-Information -MessageData ("TCPKFND`t{0}`t{1}`t{2}`t{3}" -f 'HIGH', 'Inferred', 'fake.rule', '<script>alert(1)</script>')
    Write-Information -MessageData "LOGX`t10:00:00`tDEBUG`tx`t-1`tdropped trace"
    Write-Information -MessageData '  [heartbeat] Test-TcpkStrings                 120s  412/638  current: xul.dll (130 MB)' -InformationAction Continue
    Write-Information -MessageData ('  {0,-36}  skipped (Quick profile)' -f 'Test-TcpkOther') -InformationAction Continue
    Write-Information -MessageData 'Triaging via Resolve-TcpkFindings...' -InformationAction Continue
    Write-Warning 'fake engine warning'
    $f = @([pscustomobject]@{ RuleId = 'fake.rule'; Severity = 'HIGH'; Confidence = 'Inferred'; Title = '<script>alert(1)</script>' })
    [IO.File]::WriteAllText((Join-Path $OutDir 'findings.json'), (ConvertTo-Json -InputObject $f -Depth 4))
    Write-Information -MessageData '[TCPK] HTML written: index.html (1 findings)' -InformationAction Continue
    , $f
}
'@
            [IO.File]::WriteAllText([IO.Path]::Combine($mod, 'TCPK.psm1'), $psm)
            $script:E2ETarget = Join-Path $TestDrive 'e2e-target'
            [void][IO.Directory]::CreateDirectory($script:E2ETarget)
            $script:SleepyTarget = Join-Path $TestDrive 'sleepy-target'
            [void][IO.Directory]::CreateDirectory($script:SleepyTarget)
            $script:Pump = {
                param($Scan, [double]$Seconds, [scriptblock]$Until)
                $all = New-Object System.Collections.Generic.List[object]
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
                    foreach ($e in @(Step-HybridScan -Scan $Scan)) { $all.Add($e) }
                    if (& $Until) { break }
                    Start-Sleep -Milliseconds 150
                }
                return , $all.ToArray()
            }
        }

        It 'runs a scan to done and streams log, finding, slow, state and progress events' {
            $scan = Start-HybridScan -Root $script:E2ERoot -Target $script:E2ETarget -ScanProfile Quick -OnlineCve $false
            $scan.Total | Should -Be 2
            $ev = & $script:Pump $scan 90 { $scan.Finished }
            $scan.Finished | Should -BeTrue
            $done = @($ev | Where-Object { $_['type'] -eq 'done' })
            $done.Count | Should -Be 1
            $done[0]['data']['state'] | Should -BeExactly 'done'
            $done[0]['data']['findingsCount'] | Should -Be 1
            $done[0]['data']['counts']['HIGH'] | Should -Be 1
            $fnd = @($ev | Where-Object { $_['type'] -eq 'finding' })
            $fnd.Count | Should -Be 1
            $fnd[0]['data']['title'] | Should -BeExactly '<script>alert(1)</script>'
            @($ev | Where-Object { $_['type'] -eq 'slow' }).Count | Should -Be 1
            $logs = @($ev | Where-Object { $_['type'] -eq 'log' } | ForEach-Object { $_['data']['line'] })
            ($logs -join "`n") | Should -Not -Match 'LOGX|dropped trace'
            ($logs -join "`n") | Should -Match '\[warning\] fake engine warning'
            $states = @($ev | Where-Object { $_['type'] -eq 'state' } | ForEach-Object { $_['data']['state'] })
            $states | Should -Contain 'running'
            $states[-1] | Should -BeExactly 'done'
            $scan.Done | Should -Be 2
            $scan.Percent | Should -Be 100
            $scan.Job | Should -BeNullOrEmpty
            [IO.File]::Exists($scan.PauseFlag) | Should -BeFalse
            [IO.File]::ReadAllText((Join-Path $scan.OutDir 'params.txt')) | Should -BeExactly 'Acknowledge,InformationAction,Offline,OutDir,PauseSignalPath,ScanProfile,Target'
        }

        It 'cancels a scan stuck in a long .NET call within seconds' {
            $scan = Start-HybridScan -Root $script:E2ERoot -Target $script:SleepyTarget -ScanProfile Quick
            [void](& $script:Pump $scan 60 { $scan.WorkerPid -gt 0 })
            $scan.WorkerPid | Should -BeGreaterThan 0
            $worker = $scan.WorkerPid
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $ev = @(Stop-HybridScan -Scan $scan)
            $ev[0]['data']['state'] | Should -BeExactly 'cancelling'
            $ev2 = & $script:Pump $scan 30 { $scan.Finished }
            $sw.Stop()
            $scan.Finished | Should -BeTrue
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 15
            $done = @($ev2 | Where-Object { $_['type'] -eq 'done' })
            $done[0]['data']['state'] | Should -BeExactly 'cancelled'
            Test-HybridProcessAlive -Id $worker | Should -BeFalse
            # The job object may not have noticed the dead worker yet; it is parked, not waited on.
            if ($null -ne $scan.ParkedJob) { $script:ParkedForCleanup = $scan.ParkedJob }
        }
    }

    Context 'background enrichment' {
        BeforeAll {
            $script:ERoot = & $script:NewTool 'enrich'
            $quick = @(
                [pscustomobject]@{ RuleId = 'a'; Severity = 'HIGH'; Confidence = 'Confirmed'; Title = 'qa' }
                [pscustomobject]@{ RuleId = 'b'; Severity = 'LOW'; Confidence = 'Inferred'; Title = 'qb' }
            )
            $script:QuickRun = 'quick_2026-12-11_11-00-01'
            $script:SlowRun = 'slow_2026-12-11_11-00-02'
            $script:QuickDir = & $script:NewRun $script:ERoot $script:QuickRun $quick
            [void](& $script:NewRun $script:ERoot $script:SlowRun @([pscustomobject]@{ RuleId = 'slow'; Severity = 'HIGH'; Title = 's' }))

            # Engine stand-ins on disk, imported by the runspace like the real module. The
            # functions are private. A 'slow' rule keeps the runspace busy until stopped.
            $engDir = Join-Path $TestDrive 'fake-engine'
            [void][IO.Directory]::CreateDirectory($engDir)
            $script:EngineOk = Join-Path $engDir 'FakeEngine.psm1'
            [IO.File]::WriteAllText($script:EngineOk, (@(
                'function Get-TcpkCategoryList { param([AllowEmptyString()][string]$RuleId) if ($RuleId -eq ''slow'') { Start-Sleep -Seconds 60 }; @(''cat-'' + $RuleId) }'
                'function Get-TcpkCvssVector { param($Finding) [pscustomobject]@{ Score = 6.1; Rating = ''Medium''; Vector = ''CVSS:3.1/AV:L''; Display = ''6.1 Medium''; Assurance = ''Lead'' } }'
                'Export-ModuleMember -Function @()'
            ) -join "`n"))
            $script:EngineBroken = Join-Path $engDir 'BrokenEngine.psm1'
            [IO.File]::WriteAllText($script:EngineBroken, "throw 'engine import failed on purpose <b>'")

            # A context whose events and runspace handles the test can see.
            $script:NewEnrichCtx = {
                param([string]$EnginePath)
                $script:EEvents = New-Object System.Collections.Generic.List[object]
                $script:EHandles = New-Object System.Collections.Generic.List[object]
                $script:ELog = New-Object System.Collections.Generic.List[string]
                $c = New-HybridContext -Root $script:ERoot -EnrichModulePath $EnginePath
                $c['Post'] = { param($ev) $script:EEvents.Add($ev) }
                $c['Log'] = { param($line) $script:ELog.Add([string]$line) }
                $c['EnrichStarter'] = { param($mp, $tx) $hd = New-HybridEnrichRunner -ModulePath $mp -Text $tx; $script:EHandles.Add($hd); $hd }
                return $c
            }
            # Ticks like the host timer until the tick lets the timer stop, or $Until is true.
            $script:Pump = {
                param($C, [int]$Seconds = 60, [scriptblock]$Until)
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
                    $keep = Invoke-HybridTick -Context $C
                    if ($null -ne $Until) { if (& $Until) { return $true } } elseif (-not $keep) { return $true }
                    Start-Sleep -Milliseconds 50
                }
                return $false
            }
            # Closes like the window does, then waits for the parked runspaces to go.
            $script:Finish = {
                param($C)
                [void](Close-HybridContext -Context $C)
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ((Remove-HybridParkedEnrichment -Context $C) -gt 0 -and $sw.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 50 }
                $C.EnrichParked.Count | Should -Be 0
            }
            $script:Enriched = { @($script:EEvents | Where-Object { $_['type'] -eq 'enriched' }) }
            $script:GetRun = {
                param($C, [string]$Run, [string]$Id = 'e')
                $j = '{"id":"' + $Id + '","cmd":"getFindings","args":{"run":"' + $Run + '"}}'
                return (& $script:Send $j (Get-HybridHandlerTable) $C)
            }
        }

        It 'answers pending at once, then posts ready with category and score and disposes the runspace' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $r = & $script:GetRun $ctx $script:QuickRun 'e1'
            $r.type | Should -BeExactly 'result'
            $r.data.enrichment.state | Should -BeExactly 'pending'
            $r.data.enrichment.version | Should -Match '^[0-9a-f]{32}$'
            @($r.data.findings).Count | Should -Be 2
            @($r.data.findings[0].category).Count | Should -Be 0
            $r.data.findings[0].cvss | Should -BeNullOrEmpty
            $null -ne $ctx.Enrich | Should -BeTrue
            Invoke-HybridTick -Context $ctx | Should -BeTrue          # the timer keeps going

            & $script:Pump $ctx | Should -BeTrue
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 1
            $e = (ConvertTo-HybridJson $ev[0]) | ConvertFrom-Json
            $e.data.run | Should -BeExactly $script:QuickRun
            $e.data.state | Should -BeExactly 'ready'
            $e.data.version | Should -BeExactly $r.data.enrichment.version
            @($e.data.names) | Should -Be @('cat-a', 'cat-b')
            $e.data.cats | Should -BeExactly '0;1'
            $e.data.scores | Should -BeExactly '6.1;6.1'
            $e.data.error | Should -BeNullOrEmpty
            $script:EHandles.Count | Should -Be 1
            $script:EHandles[0].Disposed | Should -BeTrue
            $ctx.Enrich | Should -BeNullOrEmpty
            $ctx.EnrichParked.Count | Should -Be 0
            Invoke-HybridTick -Context $ctx | Should -BeFalse         # and may stop now

            $r2 = & $script:GetRun $ctx $script:QuickRun 'e2'
            $r2.data.enrichment.state | Should -BeExactly 'ready'
            $r2.data.enrichment.version | Should -BeNullOrEmpty
            @($r2.data.findings[0].category) | Should -Be @('cat-a')
            $r2.data.findings[1].cvss | Should -Be 6.1
            $script:EHandles.Count | Should -Be 1                    # not started again
            $d = & $script:Send ('{"id":"e3","cmd":"getFinding","args":{"run":"' + $script:QuickRun + '","index":1}}') (Get-HybridHandlerTable) $ctx
            $d.data.finding.enrichment | Should -BeExactly 'ready'
            $d.data.finding.cvss.score | Should -Be 6.1
            $d.data.finding.cvss.assurance | Should -BeExactly 'Lead'
            & $script:Finish $ctx
        }

        It 'shows the detail as pending while the work runs, and getFinding never starts it' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $d = & $script:Send ('{"id":"p0","cmd":"getFinding","args":{"run":"' + $script:SlowRun + '","index":0}}') (Get-HybridHandlerTable) $ctx
            $d.data.finding.enrichment | Should -BeExactly 'pending'
            $script:EHandles.Count | Should -Be 0
            $r = & $script:GetRun $ctx $script:SlowRun 'p1'
            $r.data.enrichment.state | Should -BeExactly 'pending'
            & $script:Pump $ctx 30 { $null -ne $script:EHandles[0].Async } | Should -BeTrue
            $d = & $script:Send ('{"id":"p2","cmd":"getFinding","args":{"run":"' + $script:SlowRun + '","index":0}}') (Get-HybridHandlerTable) $ctx
            $d.data.finding.enrichment | Should -BeExactly 'pending'
            @($d.data.finding.category).Count | Should -Be 0
            $d.data.finding.cvss | Should -BeNullOrEmpty
            $null -ne $ctx.Enrich | Should -BeTrue                  # still the same work
            $script:EHandles.Count | Should -Be 1
            & $script:Finish $ctx
            $script:EHandles[0].Disposed | Should -BeTrue
        }

        It 'switching runs stops the old work: cancelled event, its result never applied, its runspace disposed' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $rA = & $script:GetRun $ctx $script:SlowRun 's1'
            $vA = $rA.data.enrichment.version
            & $script:Pump $ctx 30 { $null -ne $script:EHandles[0].Async } | Should -BeTrue
            $setA = $ctx.Enrich.Set
            $rB = & $script:GetRun $ctx $script:QuickRun 's2'
            $rB.data.enrichment.state | Should -BeExactly 'pending'
            $rB.data.enrichment.version | Should -Not -Be $vA
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 1                                 # posted before the reply
            $ev[0]['data']['run'] | Should -BeExactly $script:SlowRun
            $ev[0]['data']['state'] | Should -BeExactly 'cancelled'
            $ev[0]['data']['version'] | Should -BeExactly $vA
            $ctx.Enrich.Run | Should -BeExactly $script:QuickRun
            @($ctx.Cache.Values | Where-Object { [object]::ReferenceEquals($_, $setA) }).Count | Should -Be 0

            & $script:Pump $ctx | Should -BeTrue
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 2
            $ev[1]['data']['run'] | Should -BeExactly $script:QuickRun
            $ev[1]['data']['state'] | Should -BeExactly 'ready'
            @($ev | Where-Object { $_['data']['run'] -eq $script:SlowRun -and $_['data']['state'] -ne 'cancelled' }).Count | Should -Be 0
            $setA.Enrich | Should -BeNullOrEmpty
            $setA.EnrichState | Should -Not -Be 'ready'
            $script:EHandles[0].Disposed | Should -BeTrue
            $script:EHandles[0].PowerShell.InvocationStateInfo.State | Should -Be 'Stopped'
            $script:EHandles[1].Disposed | Should -BeTrue
            $ctx.EnrichParked.Count | Should -Be 0

            # Back to the stopped run: read again and started over with a new version.
            $rA2 = & $script:GetRun $ctx $script:SlowRun 's3'
            $rA2.data.enrichment.state | Should -BeExactly 'pending'
            $rA2.data.enrichment.version | Should -Not -Be $vA
            $script:EHandles.Count | Should -Be 3
            & $script:Finish $ctx
        }

        It 'drops a result whose run was read again, and starts over on the new findings' {
            $root = & $script:NewTool 'enrich-stale'
            $run = 'stale_2026-12-11_11-00-03'
            $dir = & $script:NewRun $root $run @([pscustomobject]@{ RuleId = 'a'; Severity = 'HIGH'; Title = 'x' })
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $ctx['Root'] = [IO.Path]::GetFullPath($root)
            $r = & $script:GetRun $ctx $run 'd1'
            $v1 = $r.data.enrichment.version
            $old = $ctx.Enrich.Set
            # findings.json changes while the work runs; getFinding reads it again.
            [void](& $script:NewRun $root $run @(
                [pscustomobject]@{ RuleId = 'c'; Severity = 'HIGH'; Title = 'x2' }
                [pscustomobject]@{ RuleId = 'c'; Severity = 'LOW'; Title = 'y2' }
            ))
            [IO.File]::SetLastWriteTimeUtc([IO.Path]::Combine($dir, 'findings.json'), [datetime]::UtcNow.AddMinutes(1))
            $d = & $script:Send ('{"id":"d2","cmd":"getFinding","args":{"run":"' + $run + '","index":1}}') (Get-HybridHandlerTable) $ctx
            $d.data.finding.title | Should -BeExactly 'y2'
            $d.data.finding.enrichment | Should -BeExactly 'pending'

            & $script:Pump $ctx | Should -BeTrue
            @($script:ELog | Where-Object { $_ -like '*dropped*' }).Count | Should -Be 1
            $old.Enrich | Should -BeNullOrEmpty                     # never written into
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 2
            # The page still waits on v1: it is told to read the run again.
            $ev[0]['data']['state'] | Should -BeExactly 'reread'
            $ev[0]['data']['version'] | Should -BeExactly $v1
            $ev[0]['data']['run'] | Should -BeExactly $run
            $ev[0]['data'].Contains('cats') | Should -BeFalse
            $ev[1]['data']['state'] | Should -BeExactly 'ready'
            $ev[1]['data']['version'] | Should -Not -Be $v1
            $ev[1]['data']['count'] | Should -Be 2
            $ev[1]['data']['cats'] | Should -BeExactly '0;0'
            @($ev[1]['data']['names']) | Should -Be @('cat-c')
            $script:EHandles.Count | Should -Be 2
            @($script:EHandles | Where-Object { -not $_.Disposed }).Count | Should -Be 0
            & $script:Finish $ctx
        }

        It 'a restarted enrichment that fails still reaches the page, through the reread event' {
            $root = & $script:NewTool 'enrich-stale-fail'
            $run = 'stalef_2026-12-11_11-00-04'
            $dir = & $script:NewRun $root $run @([pscustomobject]@{ RuleId = 'a'; Severity = 'HIGH'; Title = 'x' })
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $ctx['Root'] = [IO.Path]::GetFullPath($root)
            $r = & $script:GetRun $ctx $run 'h1'
            $v1 = $r.data.enrichment.version
            [void](& $script:NewRun $root $run @(
                [pscustomobject]@{ RuleId = 'c'; Severity = 'HIGH'; Title = 'x2' }
                [pscustomobject]@{ RuleId = 'c'; Severity = 'LOW'; Title = 'y2' }
            ))
            [IO.File]::SetLastWriteTimeUtc([IO.Path]::Combine($dir, 'findings.json'), [datetime]::UtcNow.AddMinutes(1))
            [void](& $script:Send ('{"id":"h2","cmd":"getFinding","args":{"run":"' + $run + '","index":0}}') (Get-HybridHandlerTable) $ctx)
            # The restart imports an engine that throws.
            $ctx['EnrichModulePath'] = $script:EngineBroken
            & $script:Pump $ctx | Should -BeTrue
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 2
            $ev[0]['data']['state'] | Should -BeExactly 'reread'
            $ev[0]['data']['version'] | Should -BeExactly $v1
            $ev[1]['data']['state'] | Should -BeExactly 'failed'
            $ev[1]['data']['version'] | Should -Not -Be $v1
            # What the page gets when it reads the run again after 'reread'.
            $r2 = & $script:GetRun $ctx $run 'h3'
            $r2.data.enrichment.state | Should -BeExactly 'failed'
            $r2.data.enrichment.error | Should -BeLike '*engine import failed on purpose*'
            @($r2.data.findings).Count | Should -Be 2
            $script:EHandles.Count | Should -Be 2
            & $script:Finish $ctx
            @($script:EHandles | Where-Object { -not $_.Disposed }).Count | Should -Be 0
        }

        It 'a run read again with no findings left still tells the page to read it again' {
            $root = & $script:NewTool 'enrich-stale-empty'
            $run = 'stalee_2026-12-11_11-00-05'
            $dir = & $script:NewRun $root $run @([pscustomobject]@{ RuleId = 'a'; Severity = 'HIGH'; Title = 'x' })
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $ctx['Root'] = [IO.Path]::GetFullPath($root)
            $r = & $script:GetRun $ctx $run 'k1'
            $v1 = $r.data.enrichment.version
            [IO.File]::WriteAllText([IO.Path]::Combine($dir, 'findings.json'), '[]')
            [IO.File]::SetLastWriteTimeUtc([IO.Path]::Combine($dir, 'findings.json'), [datetime]::UtcNow.AddMinutes(1))
            $d = & $script:Send ('{"id":"k2","cmd":"getFinding","args":{"run":"' + $run + '","index":0}}') (Get-HybridHandlerTable) $ctx
            $d.type | Should -BeExactly 'error'
            & $script:Pump $ctx | Should -BeTrue
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 1
            $ev[0]['data']['state'] | Should -BeExactly 'reread'
            $ev[0]['data']['version'] | Should -BeExactly $v1
            $script:EHandles.Count | Should -Be 1                    # nothing left to work out
            $r2 = & $script:GetRun $ctx $run 'k3'
            $r2.data.enrichment.state | Should -BeExactly 'ready'
            @($r2.data.findings).Count | Should -Be 0
            & $script:Finish $ctx
        }

        It 'stops the work when a new scan starts' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $mod = [IO.Path]::Combine($script:ERoot, 'TCPK')
            [void][IO.Directory]::CreateDirectory($mod)
            [IO.File]::WriteAllText([IO.Path]::Combine($mod, 'TCPK.psd1'), '@{}')
            $target = Join-Path $TestDrive 'enrich-target'
            [void][IO.Directory]::CreateDirectory($target)
            $ctx['JobStarter'] = { param($sb, $mp, $pp) [pscustomobject]@{ State = 'Running'; ChildJobs = @() } }
            [void](& $script:GetRun $ctx $script:SlowRun 'n1')
            $j = '{"id":"n2","cmd":"startScan","args":{"target":' + (ConvertTo-Json -InputObject $target) + ',"profile":"Quick","onlineCve":false}}'
            $r = & $script:Send $j (Get-HybridHandlerTable) $ctx
            $r.type | Should -BeExactly 'result'
            $ctx.Enrich | Should -BeNullOrEmpty
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 1
            $ev[0]['data']['state'] | Should -BeExactly 'cancelled'
            $ev[0]['data']['run'] | Should -BeExactly $script:SlowRun
            @($script:ELog | Where-Object { $_ -like '*a new scan started*' }).Count | Should -Be 1
            $ctx['Scan'] = $null
            & $script:Finish $ctx
            $script:EHandles[0].Disposed | Should -BeTrue
        }

        It 'an engine that fails to load ends as failed, with the message for the page' {
            $ctx = & $script:NewEnrichCtx $script:EngineBroken
            $r = & $script:GetRun $ctx $script:QuickRun 'f1'
            $r.data.enrichment.state | Should -BeExactly 'pending'
            & $script:Pump $ctx | Should -BeTrue
            $ev = @(& $script:Enriched)
            $ev.Count | Should -Be 1
            $ev[0]['data']['state'] | Should -BeExactly 'failed'
            $ev[0]['data']['error'] | Should -BeLike '*engine import failed on purpose <b>*'
            $ev[0]['data'].Contains('cats') | Should -BeFalse
            $r2 = & $script:GetRun $ctx $script:QuickRun 'f2'
            $r2.data.enrichment.state | Should -BeExactly 'failed'
            $r2.data.enrichment.error | Should -BeLike '*engine import failed on purpose*'
            @($r2.data.findings).Count | Should -Be 2               # the list still shows
            $script:EHandles.Count | Should -Be 1                    # no retry loop
            $script:EHandles[0].Disposed | Should -BeTrue
            $d = & $script:Send ('{"id":"f3","cmd":"getFinding","args":{"run":"' + $script:QuickRun + '","index":0}}') (Get-HybridHandlerTable) $ctx
            $d.data.finding.enrichment | Should -BeExactly 'failed'
            & $script:Finish $ctx
        }

        It 'a starter that throws marks the run failed in the same reply' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $ctx['EnrichStarter'] = { param($mp, $tx) throw 'no runspace for you' }
            $r = & $script:GetRun $ctx $script:QuickRun 'g1'
            $r.type | Should -BeExactly 'result'
            $r.data.enrichment.state | Should -BeExactly 'failed'
            $r.data.enrichment.error | Should -BeLike 'the background work did not start: *no runspace for you*'
            $ctx.Enrich | Should -BeNullOrEmpty
            Invoke-HybridTick -Context $ctx | Should -BeFalse
        }

        It 'refuses a result with the wrong number of rows' {
            $text = [IO.File]::ReadAllText([IO.Path]::Combine($script:QuickDir, 'findings.json'))
            $hd = New-HybridEnrichRunner -ModulePath $script:EngineOk -Text $text
            $res = $null
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($null -eq $res -and $sw.Elapsed.TotalSeconds -lt 30) {
                $res = Receive-HybridEnrichResult -Handle $hd -Count 3
                if ($null -eq $res) { Start-Sleep -Milliseconds 50 }
            }
            $res.Error | Should -BeExactly 'the enrichment returned 2 results for 3 findings'
            $res.Rows | Should -BeNullOrEmpty
            Remove-HybridEnrichHandle -Handle $hd | Should -BeTrue
        }

        It 'closing the window stops the work without waiting and disposes the runspace' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            [void](& $script:GetRun $ctx $script:SlowRun 'c1')
            & $script:Pump $ctx 30 { $null -ne $script:EHandles[0].Async } | Should -BeTrue
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $force = Close-HybridContext -Context $ctx
            $sw.ElapsedMilliseconds | Should -BeLessThan 5000         # the sleep is 60 s
            # The host ends its own process exactly when a runspace is still stopping.
            $force | Should -BeOfType [bool]
            $force | Should -Be ($ctx.EnrichParked.Count -gt 0)
            $ctx.Enrich | Should -BeNullOrEmpty
            @(& $script:Enriched).Count | Should -Be 0                # no event while closing
            & $script:Finish $ctx
            $script:EHandles[0].Disposed | Should -BeTrue
            $script:EHandles[0].PowerShell.InvocationStateInfo.State | Should -Be 'Stopped'
        }

        It 'closing while a runspace is still stopping returns true, so the host ends the process' {
            # A handle whose pipeline does not stop at once (BeginStop is not there, the state
            # stays Running): Close-HybridContext has to park it and say so.
            $ctx = New-HybridContext -Root $script:ERoot -EnrichModulePath $script:EngineOk
            $state = [pscustomobject]@{ State = 'Running' }
            $busy = @{ Async = 1; PowerShell = [pscustomobject]@{ InvocationStateInfo = $state }; Runspace = $null; Disposed = $false }
            $set = @{ Key = 'k'; EnrichState = 'running'; Token = 't1' }
            $ctx.Cache['k'] = $set
            $ctx['Enrich'] = @{ Token = 't1'; Key = 'k'; Run = $script:SlowRun; Set = $set; Handle = $busy; Count = 1; StartedAt = [datetime]::Now }
            $force = Close-HybridContext -Context $ctx
            $force | Should -BeOfType [bool]
            $force | Should -BeTrue
            $ctx.Enrich | Should -BeNullOrEmpty
            $ctx.EnrichParked.Count | Should -Be 1
            $ctx.Cache.ContainsKey('k') | Should -BeFalse
            $busy.Disposed | Should -BeFalse
            # Once it has stopped, the next close (or tick) disposes it and the host may wait.
            $state.State = 'Stopped'
            Close-HybridContext -Context $ctx | Should -BeFalse
            $ctx.EnrichParked.Count | Should -Be 0
            $busy.Disposed | Should -BeTrue
        }

        It 'gives up after the time limit and says so' {
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $ctx['EnrichTimeoutSec'] = 5
            [void](& $script:GetRun $ctx $script:SlowRun 't1')
            $ev = @(Step-HybridEnrichment -Context $ctx -Now ([datetime]::Now.AddSeconds(10)))
            @($ev).Count | Should -Be 1
            $ev[0]['data']['state'] | Should -BeExactly 'failed'
            $ev[0]['data']['error'] | Should -BeExactly 'did not finish within 5 s'
            $ctx.Enrich | Should -BeNullOrEmpty
            & $script:Finish $ctx
            $script:EHandles[0].Disposed | Should -BeTrue
        }

        It 'only the runspace script calls Get-HybridEnrichment' {
            foreach ($f in @('HybridScan.ps1', 'HybridBridge.ps1', 'Start-TcpkHybrid.ps1')) {
                $tok = $null; $err = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:GuiDir $f), [ref]$tok, [ref]$err)
                $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-HybridEnrichment' }, $true))
                foreach ($c in $calls) {
                    $p = $c.Parent
                    while ($null -ne $p -and -not ($p -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $p = $p.Parent }
                    $p.Name | Should -BeExactly 'Get-HybridEnrichScript' -Because "$f line $($c.Extent.StartLineNumber)"
                }
                if ($f -eq 'HybridScan.ps1') { $calls.Count | Should -Be 1 }
            }
        }

        It 'never calls Get-HybridEnrichment on this thread while the handlers and the timer run' {
            Mock Get-HybridEnrichment { throw 'called on the UI thread' }
            $ctx = & $script:NewEnrichCtx $script:EngineOk
            $r = & $script:GetRun $ctx $script:QuickRun 'u1'
            $r.data.enrichment.state | Should -BeExactly 'pending'
            [void](& $script:Send ('{"id":"u2","cmd":"getFinding","args":{"run":"' + $script:QuickRun + '","index":0}}') (Get-HybridHandlerTable) $ctx)
            & $script:Pump $ctx | Should -BeTrue
            @(& $script:Enriched)[0]['data']['state'] | Should -BeExactly 'ready'   # it ran in the runspace
            [void](& $script:GetRun $ctx $script:QuickRun 'u3')
            [void](& $script:Send ('{"id":"u4","cmd":"getFinding","args":{"run":"' + $script:QuickRun + '","index":1}}') (Get-HybridHandlerTable) $ctx)
            & $script:Finish $ctx
            Should -Invoke Get-HybridEnrichment -Times 0 -Exactly
        }

        It 'stays off without an engine path: no runspace, state off' {
            $ctx = New-HybridContext -Root $script:ERoot
            $r = & $script:GetRun $ctx $script:QuickRun 'o1'
            $r.data.enrichment.state | Should -BeExactly 'off'
            $ctx.Enrich | Should -BeNullOrEmpty
        }
    }

    Context 'shipped files' {
        BeforeAll {
            $script:OwnFiles = @(
                [IO.Path]::Combine($script:RepoDir, 'TCPK-Hybrid.bat')
                [IO.Path]::Combine($script:GuiDir, 'Start-TcpkHybrid.ps1')
                [IO.Path]::Combine($script:GuiDir, 'HybridBridge.ps1')
                [IO.Path]::Combine($script:GuiDir, 'HybridScan.ps1')
                [IO.Path]::Combine($script:GuiDir, 'tests', 'HybridBridge.Tests.ps1')
                [IO.Path]::Combine($script:GuiDir, 'README.md')
            )
        }

        It 'are plain ASCII: <_>' -ForEach @('TCPK-Hybrid.bat', 'Start-TcpkHybrid.ps1', 'HybridBridge.ps1', 'HybridScan.ps1', 'HybridBridge.Tests.ps1', 'README.md') {
            $name = $_
            $path = @($script:OwnFiles | Where-Object { [IO.Path]::GetFileName($_) -eq $name })[0]
            $bytes = [IO.File]::ReadAllBytes($path)
            @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        }

        It 'never uses Invoke-Expression or Add-Type with source code' {
            foreach ($f in @($script:OwnFiles | Where-Object { $_ -like '*.ps1' })) {
                $tok = $null; $err = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
                @($err).Count | Should -Be 0 -Because "$f must parse"
                $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
                foreach ($c in $cmds) {
                    $name = $c.GetCommandName()
                    @('Invoke-Expression', 'iex') | Should -Not -Contain $name -Because "$f line $($c.Extent.StartLineNumber)"
                    if ($name -eq 'Add-Type') { $c.Extent.Text | Should -Match '-AssemblyName|-LiteralPath' }
                }
            }
        }

        It 'starts PowerShell by absolute path in the launcher' {
            $bat = [IO.File]::ReadAllText([IO.Path]::Combine($script:RepoDir, 'TCPK-Hybrid.bat'))
            $code = @($bat -split "`r`n" | Where-Object { $_ -notmatch '^::' })
            ($code -join "`n") | Should -Match '(?m)^set "PSEXE=%SystemRoot%\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe"$'
            ($code -join "`n") | Should -Match '"%PSEXE%" -NoLogo -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%SCRIPT%"'
            @($code | Where-Object { $_ -match '^\s*(powershell|pwsh)(\.exe)?\s' }).Count | Should -Be 0
        }

        It 'picks the 64-bit PowerShell when started from a 32-bit program (WOW64)' {
            $bat = [IO.File]::ReadAllText([IO.Path]::Combine($script:RepoDir, 'TCPK-Hybrid.bat'))
            $code = (@($bat -split "`r`n" | Where-Object { $_ -notmatch '^::' }) -join "`n")
            $code | Should -Match '(?m)^if defined PROCESSOR_ARCHITEW6432 set "PSEXE=%SystemRoot%\\Sysnative\\WindowsPowerShell\\v1\.0\\powershell\.exe"$'
            $code | Should -Match '(?m)^set "PF64=%ProgramFiles%"$'
            $code | Should -Match '(?m)^if defined ProgramW6432 set "PF64=%ProgramW6432%"$'
            $code | Should -Match '(?m)^if "%~1"=="7" set "PSEXE=%PF64%\\PowerShell\\7\\pwsh\.exe"$'
            # The 64-bit choices come after the defaults they override.
            $code.IndexOf('Sysnative') | Should -BeGreaterThan $code.IndexOf('System32')
            $code.IndexOf('%PF64%\PowerShell') | Should -BeGreaterThan $code.IndexOf('ProgramW6432%"')
        }

        It 'the launcher is CRLF throughout' {
            $b = [IO.File]::ReadAllBytes([IO.Path]::Combine($script:RepoDir, 'TCPK-Hybrid.bat'))
            $lf = @($b | Where-Object { $_ -eq 10 }).Count
            $crlf = 0
            for ($i = 1; $i -lt $b.Length; $i++) { if ($b[$i] -eq 10 -and $b[$i - 1] -eq 13) { $crlf++ } }
            $crlf | Should -Be $lf
            $b[-1] | Should -Be 10
        }
    }

    AfterAll {
        if ($script:ParkedForCleanup) {
            # Only remove it once it has reached a final state; Remove-Job -Force on a job
            # whose worker was killed can wait for a minute.
            if (@('Completed', 'Failed', 'Stopped') -contains [string]$script:ParkedForCleanup.State) {
                Remove-Job -Job $script:ParkedForCleanup -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'TCPK hybrid decompile target resolution' {

    BeforeAll {
        $script:GuiDir = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
        . (Join-Path $script:GuiDir 'HybridBridge.ps1')
        . (Join-Path $script:GuiDir 'HybridScan.ps1')
    }

    Context 'Get-HybridDllFromFinding' {
        It 'keeps a .dll path and drops a trailing line suffix' {
            Get-HybridDllFromFinding 'C:\app\Foo.dll:42' | Should -BeExactly 'C:\app\Foo.dll'
            Get-HybridDllFromFinding 'C:\app\Foo.dll:42:7' | Should -BeExactly 'C:\app\Foo.dll'
        }
        It 'keeps a .exe path with no suffix' {
            Get-HybridDllFromFinding 'plugins/Bar.exe' | Should -BeExactly 'plugins/Bar.exe'
        }
        It 'returns null for a non-assembly or empty file' {
            Get-HybridDllFromFinding 'src/File.cs:10' | Should -BeNullOrEmpty
            Get-HybridDllFromFinding 'notes.txt' | Should -BeNullOrEmpty
            Get-HybridDllFromFinding '' | Should -BeNullOrEmpty
            Get-HybridDllFromFinding $null | Should -BeNullOrEmpty
        }
    }

    Context 'Assert-HybridFileUnderRoot' {
        It 'returns the resolved path for a file inside the root' {
            $root = Join-Path $TestDrive 'app'
            [void][IO.Directory]::CreateDirectory($root)
            $dll = [IO.Path]::Combine($root, 'Inside.dll')
            [IO.File]::WriteAllText($dll, 'x')
            $got = Assert-HybridFileUnderRoot -Root $root -File $dll
            $got.TrimEnd('\','/') | Should -BeExactly ((Resolve-HybridFinalPath $dll).TrimEnd('\','/'))
        }
        It 'refuses a path that escapes the root' {
            $root = Join-Path $TestDrive 'app2'
            [void][IO.Directory]::CreateDirectory($root)
            # A real file that sits beside the root (outside it), reached without a link.
            $outside = Join-Path $TestDrive 'Evil.dll'
            [IO.File]::WriteAllText($outside, 'MZ')
            { Assert-HybridFileUnderRoot -Root $root -File $outside } | Should -Throw '*outside*'
        }
        # Symlink creation needs elevation on Windows; the Windows junction path is covered by
        # the relocated-output-tree test above. Here the logic is exercised with symlinks.
        It 'follows a symlinked root and still contains a file inside it' -Skip:([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $real = Join-Path $TestDrive 'realapp'
            [void][IO.Directory]::CreateDirectory($real)
            [IO.File]::WriteAllText([IO.Path]::Combine($real, 'In.dll'), 'MZ')
            $link = Join-Path $TestDrive 'applink'
            New-Item -ItemType SymbolicLink -Path $link -Target $real | Out-Null
            $got = Assert-HybridFileUnderRoot -Root $link -File ([IO.Path]::Combine($link, 'In.dll'))
            $got | Should -BeExactly ([IO.Path]::Combine((Resolve-HybridFinalPath $real), 'In.dll'))
        }
        It 'refuses a symlink inside the root that escapes it' -Skip:([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $real = Join-Path $TestDrive 'realapp2'
            [void][IO.Directory]::CreateDirectory($real)
            $outside = Join-Path $TestDrive 'elsewhere'
            [void][IO.Directory]::CreateDirectory($outside)
            [IO.File]::WriteAllText([IO.Path]::Combine($outside, 'Evil.dll'), 'MZ')
            New-Item -ItemType SymbolicLink -Path ([IO.Path]::Combine($real, 'evil.dll')) -Target ([IO.Path]::Combine($outside, 'Evil.dll')) | Out-Null
            { Assert-HybridFileUnderRoot -Root $real -File ([IO.Path]::Combine($real, 'evil.dll')) } | Should -Throw '*outside*'
        }
    }
}
