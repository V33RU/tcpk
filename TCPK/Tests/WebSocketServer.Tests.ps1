#requires -Version 5.1
# F13 Test-TcpkWebSocketServer -- a loopback WebSocket server is reachable by any web page the
# user visits, because the WebSocket handshake is not subject to same-origin policy or CORS
# (CWE-1385). The check reads the server-accept markers and the bind URL from the strings in a
# managed PE, so the fixtures are managed assemblies whose embedded literals carry those strings.
# The first-party gate is mocked so the Add-Type fixtures are treated as the app's own. Runs on
# any host (no live listener).

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-wss-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    function New-StrDll([string]$Name, [string]$Literal) {
        $src = "public class $Name { public string A(){ return `"$Literal`"; } }"
        Add-Type -TypeDefinition $src -OutputAssembly (Join-Path $script:work "$Name.dll") -OutputType Library
    }
    New-StrDll 'WsExposed'   'server AcceptWebSocketAsync bind ws://0.0.0.0:9100 loop'
    New-StrDll 'WsLoopback'  'app.UseWebSockets listen ws://127.0.0.1:9101 handler'
    New-StrDll 'WsWithOrigin' 'WebSocketBehavior OriginValidator ws://127.0.0.1:9102 ok'
    New-StrDll 'WsWeak'      'references Fleck type only no accept'
    New-StrDll 'WsClient'    'new ClientWebSocket ConnectAsync ws://example:80 client'
    New-StrDll 'WsClean'     'nothing to see'
}
AfterAll { if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force -ErrorAction SilentlyContinue } }

Describe 'Test-TcpkWebSocketServer' {
    BeforeEach {
        Mock -ModuleName TCPK Test-TcpkIsFirstParty { $true }
        $script:all = @(Test-TcpkWebSocketServer -Path $script:work)
    }

    It 'flags a bind-all WebSocket server as HIGH (selfhost.websocket-exposed)' {
        $r = @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsExposed.dll' })
        $r.Count       | Should -Be 1
        $r[0].RuleId   | Should -Be 'selfhost.websocket-exposed'
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Confidence | Should -Be 'Inferred'
        $r[0].Cwe      | Should -Contain 'CWE-1385'
        $r[0].Evidence | Should -Match 'ws://0\.0\.0\.0:9100'
    }

    It 'flags a loopback WebSocket server as MEDIUM and notes the missing Origin check' {
        $r = @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsLoopback.dll' })
        $r.Count       | Should -Be 1
        $r[0].RuleId   | Should -Be 'selfhost.websocket-loopback'
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Evidence | Should -Match 'ws://127\.0\.0\.1:9101'
        $r[0].Description | Should -Match 'No Origin-check marker'
    }

    It 'notes when an Origin-check marker is present (still MEDIUM, verify it is applied)' {
        $r = @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsWithOrigin.dll' })
        $r.Count       | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Description | Should -Match 'Origin-check marker is present'
    }

    It 'does not fire on a single weak marker (Fleck type reference only)' {
        @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsWeak.dll' }).Count | Should -Be 0
    }

    It 'does not fire on client-only WebSocket use' {
        @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsClient.dll' }).Count | Should -Be 0
    }

    It 'stays silent on a binary with no WebSocket markers' {
        @($script:all | Where-Object { (Split-Path $_.File -Leaf) -eq 'WsClean.dll' }).Count | Should -Be 0
    }

    It 'skips non-first-party binaries' {
        Mock -ModuleName TCPK Test-TcpkIsFirstParty { $false }
        @(Test-TcpkWebSocketServer -Path $script:work).Count | Should -Be 0
    }
}
