#requires -Version 5.1
# Pester 5: the MCP server's JSON-RPC surface (Start-TcpkMcpServer.ps1).
# The server speaks newline-delimited JSON-RPC 2.0 over stdio, so these tests drive it as a
# real child process: write requests to stdin, parse the responses off stdout. One process
# spawn covers every case (module import makes each launch slow), so BeforeAll sends the
# whole batch and the It blocks assert on individual response ids.

BeforeAll {
    $root = Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent
    $script:Server = Join-Path $root 'Start-TcpkMcpServer.ps1'
    # Prefer the in-module location; fall back to the legacy sibling. See NOTICE and
    # TCPK/Private/_Decompile.ps1 for why the DLLs moved into the module.
    $script:Cecil  = if (Test-Path (Join-Path $root 'TCPK\lib\Cecil\Mono.Cecil.dll')) {
        Join-Path $root 'TCPK\lib\Cecil\Mono.Cecil.dll'
    } else {
        Join-Path $root 'tools\ILSpy\Mono.Cecil.dll'
    }

    # A synthetic "completed audit" outDir: findings.json in the shape Invoke-TcpkAudit writes.
    $script:OutDir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-mcp-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
    @(
        [ordered]@{ Severity = 'HIGH'; Confidence = 'Confirmed (IL)'; RuleId = 'tls.accept-all-certs'
                    Title = 'TLS cert validation accepts ALL certificates'; File = 'App.dll'
                    Evidence = 'callback returns true'; Description = 'd'; Cwe = @('CWE-295') }
        [ordered]@{ Severity = 'LOW'; Confidence = 'Inferred'; RuleId = 'pe.no-aslr'
                    Title = 'DLL without ASLR'; File = 'legacy.dll'
                    Evidence = 'DYNAMICBASE missing'; Description = 'd'; Cwe = @('CWE-119') }
    ) | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $script:OutDir 'findings.json') -Encoding UTF8

    # A file that merely IS named .msi. The gate must refuse it on extension alone, before
    # anything reads or executes it, so an empty file is a sufficient and safe fixture.
    $script:MsiFixture = Join-Path $script:OutDir 'fixture.msi'
    Set-Content -LiteralPath $script:MsiFixture -Value '' -Encoding UTF8

    # Findings and code that hold secrets: the client is a model, so none may reach it.
    $script:SecretDir = Join-Path $script:OutDir 'secret'
    New-Item -ItemType Directory -Path $script:SecretDir -Force | Out-Null
    ConvertTo-Json -InputObject @([ordered]@{ Severity = 'HIGH'; Confidence = 'Confirmed'; RuleId = 'secrets.config'; Title = 'Password in config'
        File = 'app.config'; Evidence = 'line 3: password=S3cr3tV4lue; server=db01'; Description = 'd'; Cwe = @('CWE-798') }) -Depth 6 |
        Set-Content -LiteralPath (Join-Path $script:SecretDir 'findings.json') -Encoding UTF8
    $script:SecretDll = Join-Path $script:SecretDir 'McpMask.dll'
    $src = 'public class McpMask { public string password; public string who; public void Run() { password = "S3cr3tV4lue"; who = "plainvalue"; } public bool Check(string password) { return password == "S3cr3tV4lue"; } }'
    $cmd = "`$ProgressPreference = 'SilentlyContinue'; Add-Type -TypeDefinition '$src' -OutputAssembly '$($script:SecretDll)'"
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd)))

    $reqs = @(
        @{ jsonrpc = '2.0'; id = 1; method = 'initialize'; params = @{} }
        @{ jsonrpc = '2.0'; id = 2; method = 'tools/list'; params = @{} }
        @{ jsonrpc = '2.0'; id = 3; method = 'tools/call'; params = @{ name = 'tcpk_get_findings'; arguments = @{ outDir = $script:OutDir } } }
        @{ jsonrpc = '2.0'; id = 4; method = 'tools/call'; params = @{ name = 'tcpk_get_findings'; arguments = @{ outDir = $script:OutDir; severity = 'HIGH' } } }
        @{ jsonrpc = '2.0'; id = 5; method = 'tools/call'; params = @{ name = 'tcpk_generate_poc'; arguments = @{ module = 'New-TcpkFridaTlsBypass' } } }
        @{ jsonrpc = '2.0'; id = 6; method = 'tools/call'; params = @{ name = 'tcpk_not_a_real_tool'; arguments = @{} } }
        @{ jsonrpc = '2.0'; id = 7; method = 'tools/call'; params = @{ name = 'tcpk_decompile'; arguments = @{ dll = $script:Cecil; method = 'Mono.Cecil.AssemblyDefinition::get_Name' } } }
        @{ jsonrpc = '2.0'; id = 8; method = 'tools/call'; params = @{ name = 'tcpk_recon_profile'; arguments = @{} } }
        @{ jsonrpc = '2.0'; id = 9; method = 'tools/call'; params = @{ name = 'tcpk_decompile'; arguments = @{ dll = $script:Cecil } } }
        # id 10: the gate must NOT open when 'authorized' arrives as the STRING "false"
        # (a JSON boolean coerced to a string) -- [bool]"false" is $true, the bug the gate hardening fixes.
        @{ jsonrpc = '2.0'; id = 10; method = 'tools/call'; params = @{ name = 'tcpk_generate_poc'; arguments = @{ module = 'New-TcpkFridaTlsBypass'; authorized = 'false' } } }
        # id 11: a dir with NO findings.json must return zero findings, not one blank phantom.
        @{ jsonrpc = '2.0'; id = 11; method = 'tools/call'; params = @{ name = 'tcpk_get_findings'; arguments = @{ outDir = ([IO.Path]::GetTempPath()) } } }
        # id 12: a UNC outDir must be refused BEFORE the path is opened. Opening it would make
        # Windows perform SMB session setup and leak Net-NTLMv2 to the named host, and the tool
        # would then answer with an ordinary empty result showing nothing happened.
        @{ jsonrpc = '2.0'; id = 12; method = 'tools/call'; params = @{ name = 'tcpk_get_findings'; arguments = @{ outDir = '\\127.0.0.1\share' } } }
        # id 13: an .msi target must be refused without runInstaller=true. Unpacking an .msi
        # runs `msiexec /a`, which executes the installer's own custom actions on this machine.
        @{ jsonrpc = '2.0'; id = 13; method = 'tools/call'; params = @{ name = 'tcpk_audit'; arguments = @{ target = $script:MsiFixture } } }
        # id 14: same trap as 'authorized' -- the STRING "false" must not open the gate.
        @{ jsonrpc = '2.0'; id = 14; method = 'tools/call'; params = @{ name = 'tcpk_audit'; arguments = @{ target = $script:MsiFixture; runInstaller = 'false' } } }
        # id 15: a wildcard processName would attach the live-process checks to whatever else
        # happens to be running.
        @{ jsonrpc = '2.0'; id = 15; method = 'tools/call'; params = @{ name = 'tcpk_audit'; arguments = @{ target = $script:OutDir; processName = '*' } } }
        # id 16: a write tool must not be steerable outside the tool folder.
        @{ jsonrpc = '2.0'; id = 16; method = 'tools/call'; params = @{ name = 'tcpk_generate_poc'; arguments = @{ module = 'New-TcpkFridaTlsBypass'; authorized = $true; outDir = ([IO.Path]::GetTempPath()) } } }
        # id 17-20: secrets in findings, code and error text.
        @{ jsonrpc = '2.0'; id = 17; method = 'tools/call'; params = @{ name = 'tcpk_get_findings'; arguments = @{ outDir = $script:SecretDir; verbose = $true } } }
        @{ jsonrpc = '2.0'; id = 18; method = 'tools/call'; params = @{ name = 'tcpk_decompile'; arguments = @{ dll = $script:SecretDll; method = 'McpMask::Run' } } }
        @{ jsonrpc = '2.0'; id = 19; method = 'tools/call'; params = @{ name = 'tcpk_decompile'; arguments = @{ dll = $script:SecretDll; method = 'McpMask::Check' } } }
        @{ jsonrpc = '2.0'; id = 20; method = 'tools/call'; params = @{ name = 'tcpk_recon_profile'; arguments = @{ target = '\\127.0.0.1\x?password=S3cr3tV4lue' } } }
    )
    $script:ReqCount = @($reqs).Count
    $reqFile = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-mcp-req-" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.jsonl')
    ($reqs | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 10 }) | Set-Content -LiteralPath $reqFile -Encoding UTF8

    # stderr carries the server's diagnostics; swallow it so it is not treated as failure.
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $raw = Get-Content -LiteralPath $reqFile | & powershell -NoProfile -ExecutionPolicy Bypass -File $script:Server 2>$null
    $ErrorActionPreference = $prevEap
    Remove-Item -LiteralPath $reqFile -Force -ErrorAction SilentlyContinue

    $script:R = @{}
    foreach ($line in @($raw)) {
        if (-not "$line".Trim().StartsWith('{')) { continue }
        $o = $null; try { $o = $line | ConvertFrom-Json } catch { continue }
        if ($null -ne $o.id) { $script:R["$($o.id)"] = $o }
    }
}

AfterAll {
    if ($script:OutDir -and (Test-Path -LiteralPath $script:OutDir)) {
        Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'MCP protocol handshake' {
    It 'answers every request in the batch' {
        # compare against what was actually sent, so adding a request never breaks this
        @($script:R.Keys).Count | Should -Be $script:ReqCount
    }
    It 'initialize returns a protocol version and serverInfo' {
        $r = $script:R['1'].result
        $r.protocolVersion | Should -Not -BeNullOrEmpty
        $r.serverInfo.name | Should -Be 'tcpk'
        $r.serverInfo.version | Should -Not -BeNullOrEmpty
    }
}

Describe 'secrets in replies' {
    It 'are masked in findings, and the rest of the evidence is kept' {
        $t = $script:R['17'].result.content[0].text
        $t | Should -Not -Match 'S3cr3tV4lue'
        ($t | ConvertFrom-Json).findings[0] | ConvertTo-Json -Depth 6 | Should -Match 'server=db01'
    }
    It 'are masked in decompiled code, and an ordinary string is kept' {
        $il = @(($script:R['18'].result.content[0].text | ConvertFrom-Json).il)
        @($il | Where-Object { $_.op -eq 'ldstr' } | ForEach-Object { $_.arg }) | Should -Be @('<REDACTED>', 'plainvalue')
        $script:R['19'].result.isError | Should -BeFalse
        $script:R['19'].result.content[0].text | Should -Not -Match 'S3cr3tV4lue'
    }
    It 'are masked in error text' {
        $script:R['20'].result.isError | Should -BeTrue
        $script:R['20'].result.content[0].text | Should -Not -Match 'S3cr3tV4lue'
    }
}

Describe 'tools/list' {
    It 'advertises the decompiler tools alongside the audit tools' {
        $names = @($script:R['2'].result.tools | ForEach-Object { $_.name })
        $names | Should -Contain 'tcpk_list_modules'
        $names | Should -Contain 'tcpk_decompile'
        $names | Should -Contain 'tcpk_audit'
        $names | Should -Contain 'tcpk_get_findings'
    }
    It 'gives every tool a description and an inputSchema' {
        foreach ($t in @($script:R['2'].result.tools)) {
            $t.description | Should -Not -BeNullOrEmpty
            $t.inputSchema.type | Should -Be 'object'
        }
    }
    It 'annotates the gated PoC tool as destructive and the rest as read-only' {
        $tools = @($script:R['2'].result.tools)
        $destructive = @($tools | Where-Object { $_.annotations.destructiveHint } | ForEach-Object { $_.name })
        # tcpk_audit is also destructive: an .msi target dispatches 'msiexec /a', which runs the
        # installer's AdminExecuteSequence (vendor code), so prompt-skipping MCP clients must confirm.
        $destructive | Should -Be @('tcpk_audit', 'tcpk_generate_poc')
        ($tools | Where-Object { $_.name -eq 'tcpk_generate_poc' }).annotations.readOnlyHint | Should -BeFalse
        ($tools | Where-Object { $_.name -eq 'tcpk_decompile' }).annotations.readOnlyHint | Should -BeTrue
    }
    It 'flags the CVE tool and the audit (online CVE lookup by default) as reaching the network' {
        $net = @($script:R['2'].result.tools | Where-Object { $_.annotations.openWorldHint } | ForEach-Object { $_.name } | Sort-Object)
        # tcpk_audit sends package and CPE identifiers to OSV, NVD and CISA KEV unless offline=true,
        # so a client that skips prompts for closed-world tools must still ask before it runs.
        $net | Should -Be @('tcpk_audit', 'tcpk_cve_match')
    }
}

Describe 'tcpk_get_findings is enriched by the intel model' {
    It 'returns the computed CVSS / CWE / category / verify-hint, not just the raw finding' {
        $d = $script:R['3'].result.content[0].text | ConvertFrom-Json
        $script:R['3'].result.isError | Should -BeFalse
        $d.total | Should -Be 2
        $top = $d.findings[0]
        $top.sev  | Should -Be 'HIGH'          # intel model sorts most-severe first
        $top.rule | Should -Be 'tls.accept-all-certs'
        $top.cvss | Should -Match '^\d+\.\d'   # e.g. "8.5 (High) CVSS:4.0/..."
        $top.cvss | Should -Match 'CVSS:4\.0'
        $top.verify | Should -Not -BeNullOrEmpty
        $top.category  | Should -Not -BeNullOrEmpty
    }
    It 'applies the severity filter against the enriched shape' {
        $d = $script:R['4'].result.content[0].text | ConvertFrom-Json
        $d.count | Should -Be 1
        $d.findings[0].rule | Should -Be 'tls.accept-all-certs'
    }
}

Describe 'tcpk_decompile returns real IL' {
    # Regression guard: the shared engine returns the sink list as 'interesting' and uses
    # 'methods' for a COUNT. The MCP layer republishes it with self-describing names so an
    # agent reading the schema finds the list where the description says it is.
    It 'lists sink-bearing methods under a self-describing sinkMethods array' {
        $d = $script:R['9'].result.content[0].text | ConvertFrom-Json
        $script:R['9'].result.isError | Should -BeFalse
        $d.PSObject.Properties['sinkMethods']     | Should -Not -BeNullOrEmpty
        $d.PSObject.Properties['sinkMethodCount'] | Should -Not -BeNullOrEmpty
        $d.PSObject.Properties['typeCount']       | Should -Not -BeNullOrEmpty
        $d.PSObject.Properties['methodCount']     | Should -Not -BeNullOrEmpty
        # the ambiguous engine field names must NOT leak through this API
        $d.PSObject.Properties['interesting']     | Should -BeNullOrEmpty
        $d.typeCount   | Should -BeGreaterThan 0
        $d.methodCount | Should -BeGreaterThan 0
        $listed = if ($null -eq $d.sinkMethods) { 0 } else { @($d.sinkMethods).Count }
        $listed | Should -Be $d.sinkMethodCount
    }

    It 'disassembles a named method with per-instruction sink flags' {
        $d = $script:R['7'].result.content[0].text | ConvertFrom-Json
        $script:R['7'].result.isError | Should -BeFalse
        $d.method | Should -Be 'Mono.Cecil.AssemblyDefinition::get_Name'
        @($d.il).Count | Should -BeGreaterThan 0
        $d.il[0].off | Should -Match '^IL_[0-9A-F]{4}$'
        $d.il[0].PSObject.Properties['sink'] | Should -Not -BeNullOrEmpty
    }
}

Describe 'safety + error handling' {
    It 'refuses the gated PoC generator without authorized=true' {
        $script:R['5'].result.isError | Should -BeTrue
        "$($script:R['5'].result.content[0].text)" | Should -Match 'authorized'
    }
    It 'does NOT open the gate when authorized arrives as the string "false"' {
        # regression: [bool]"false" is $true, so a mistyped/quoted boolean must not bypass the gate
        $script:R['10'].result.isError | Should -BeTrue
        "$($script:R['10'].result.content[0].text)" | Should -Match 'authorized'
    }
    It 'returns zero findings (no phantom blank) when findings.json is absent' {
        $d = $script:R['11'].result.content[0].text | ConvertFrom-Json
        $script:R['11'].result.isError | Should -BeFalse
        $d.total | Should -Be 0
        $d.count | Should -Be 0
    }
    It 'reports an unknown tool as an error instead of crashing' {
        $script:R['6'].result.isError | Should -BeTrue
        "$($script:R['6'].result.content[0].text)" | Should -Match 'Unknown tool'
    }
    It 'refuses a UNC outDir before opening it (Net-NTLMv2 leak)' {
        $r = $script:R['12']
        $r | Should -Not -BeNullOrEmpty
        "$($r.result.content[0].text)" | Should -Match '(?i)UNC and device paths'
    }

    It 'refuses an .msi target without runInstaller=true' {
        $r = $script:R['13']
        $r | Should -Not -BeNullOrEmpty
        "$($r.result.content[0].text)" | Should -Match '(?i)msiexec /a'
    }

    It 'does NOT open the .msi gate when runInstaller arrives as the string "false"' {
        $r = $script:R['14']
        $r | Should -Not -BeNullOrEmpty
        "$($r.result.content[0].text)" | Should -Match '(?i)msiexec /a'
    }

    It 'refuses a wildcard processName' {
        $r = $script:R['15']
        $r | Should -Not -BeNullOrEmpty
        "$($r.result.content[0].text)" | Should -Match '(?i)wildcard'
    }

    It 'refuses a write outDir outside the tool folder, even when authorized' {
        $r = $script:R['16']
        $r | Should -Not -BeNullOrEmpty
        "$($r.result.content[0].text)" | Should -Match '(?i)outside the tool folder'
    }

    It 'reports a missing required argument as an error instead of crashing' {
        $script:R['8'].result.isError | Should -BeTrue
        "$($script:R['8'].result.content[0].text)" | Should -Match 'target'
    }
}
