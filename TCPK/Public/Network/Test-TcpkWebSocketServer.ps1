function Test-TcpkWebSocketServer {
<#
.SYNOPSIS
    F13. Loopback WebSocket server surface. A thick client that accepts WebSocket
    connections on localhost is reachable by any web page the user visits: a browser
    opens `ws://127.0.0.1:<port>` cross-origin, and the WebSocket handshake is NOT
    subject to same-origin policy or CORS. Only an explicit Origin-header check in the
    handshake defends it.

.DESCRIPTION
    This is distinct from Test-TcpkSelfHostedServer (F07). That check looks for HTTP
    self-hosting frameworks (Kestrel, HttpListener, Nancy, EmbedIO) and treats CORS and
    anti-forgery tokens as cross-origin defences. Those defences do not apply to a
    WebSocket upgrade: the browser same-origin policy and CORS govern `fetch`/`XHR`, not
    the WebSocket handshake. A page on any origin can open a socket to a loopback
    WebSocket server; unless the server reads the `Origin` request header during the
    handshake and rejects foreign origins, that page drives the socket with the user's
    local privileges (CWE-1385). A pure-WebSocket server (Fleck, websocket-sharp,
    vtortola) also carries none of F07's HTTP markers, so F07 does not see it at all.

    This check looks, in first-party assemblies only, for server-side WebSocket accept
    markers and the bind address:

      selfhost.websocket-exposed   HIGH    Inferred  WS server marker + a bind to
                                                     0.0.0.0 / + / * (reachable off-host).
      selfhost.websocket-loopback  MEDIUM  Inferred  WS server marker (loopback or an
                                                     undetermined bind).

    Inferred, not Confirmed: the markers and bind are strings in the binary, not a traced
    data flow, and absence of an Origin check cannot be proven from strings. Confirm by
    opening a socket to the running listener with a foreign `Origin` header and seeing
    whether the handshake is accepted. Client-only WebSocket use (ClientWebSocket,
    ConnectAsync) does not match these server markers.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    # Server-side accept markers only. AcceptWebSocketAsync and HttpListenerWebSocketContext
    # are the framework server-accept calls; UseWebSockets is the ASP.NET Core middleware;
    # the rest name server types in the common third-party WS libraries. None of these is a
    # client-side name (ClientWebSocket / ConnectAsync), which keeps client use from matching.
    $wsServerMarkers = @(
        'AcceptWebSocketAsync', 'HttpListenerWebSocketContext', 'UseWebSockets',
        'WebSocketBehavior', 'IWebSocketConnection', 'WebSocketListener',
        'WebSocketServer', 'Fleck'
    )
    # An Origin check in the handshake is the ONLY cross-origin defence for a WebSocket.
    # These are the named signals one is present; CORS / anti-forgery markers are deliberately
    # NOT here because they do not govern the WebSocket upgrade.
    $originMarkers = @('OriginValidator', 'CheckOrigin', 'ValidateOrigin', 'AllowedOrigins', 'OriginAllowed')

    $rxBindAny   = [regex]'(?i)(https?|wss?)://(\+|0\.0\.0\.0|\*|\[::\]):\d{2,5}'
    $rxBindLocal = [regex]'(?i)(https?|wss?)://(localhost|127\.0\.0\.1|\[::1\]):\d{2,5}'

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if ($pe.Extension -notin '.dll', '.exe') { continue }
        if (-not (Test-TcpkIsFirstParty -Name $pe.Name -SizeBytes $pe.Length -Path $pe.FullName)) { continue }
        $text = Read-TcpkAllText -Path $pe.FullName
        if (-not $text) { continue }

        $hit = @()
        foreach ($m in $wsServerMarkers) {
            if ($text.IndexOf($m, [StringComparison]::Ordinal) -ge 0) { $hit += $m }
        }
        if ($hit.Count -eq 0) { continue }
        # 'WebSocketServer' / 'Fleck' alone are weak; require a true accept call or a second
        # marker so a stray type reference in an unrelated library does not fire.
        $strong = @('AcceptWebSocketAsync', 'HttpListenerWebSocketContext', 'UseWebSockets', 'WebSocketBehavior', 'IWebSocketConnection', 'WebSocketListener')
        $hasStrong = @($hit | Where-Object { $_ -in $strong }).Count -gt 0
        if (-not $hasStrong -and $hit.Count -lt 2) { continue }

        $anyBind   = $rxBindAny.Match($text)
        $localBind = $rxBindLocal.Match($text)

        $hasOrigin = $false
        foreach ($o in $originMarkers) {
            if ($text.IndexOf($o, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hasOrigin = $true; break }
        }
        $originNote = if ($hasOrigin) { ' An Origin-check marker is present; verify it rejects foreign origins in the handshake.' }
                      else { ' No Origin-check marker found in this assembly (CORS / anti-forgery do not protect a WebSocket).' }

        if ($anyBind.Success) {
            New-TcpkFinding -Module 'network' -RuleId 'selfhost.websocket-exposed' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "WebSocket server bound to all interfaces in $($pe.Name)" `
                -File $pe.FullName `
                -Evidence ("ws markers: " + (($hit | Select-Object -First 4) -join ', ') + " | bind: $($anyBind.Value)") `
                -Cwe @('CWE-1385', 'CWE-346') `
                -Description ('The app accepts WebSocket connections on a socket bound to 0.0.0.0 / + / *, so any ' +
                    'host on the network can connect. A WebSocket handshake is not subject to same-origin policy ' +
                    'or CORS, so a browser page on any origin can open the socket as well.' + $originNote) `
                -Fix 'Bind the WebSocket listener to 127.0.0.1, validate the Origin header in the handshake against an allow-list, and require a per-session token. Prefer a named pipe for local IPC.'
        } else {
            $ev = "ws markers: " + (($hit | Select-Object -First 4) -join ', ')
            if ($localBind.Success) { $ev += " | bind: $($localBind.Value)" }
            New-TcpkFinding -Module 'network' -RuleId 'selfhost.websocket-loopback' `
                -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "Loopback WebSocket server in $($pe.Name)" `
                -File $pe.FullName -Evidence $ev -Cwe @('CWE-1385', 'CWE-346') `
                -Description ('The app accepts WebSocket connections (likely on localhost). A WebSocket handshake ' +
                    'is not governed by same-origin policy or CORS, so any web page the user visits can open ' +
                    '`ws://127.0.0.1:<port>` and drive the socket with the user''s local privileges unless the ' +
                    'server validates the Origin header in the handshake.' + $originNote) `
                -Fix 'Validate the Origin header in the WebSocket handshake against an allow-list, require a per-session token, and keep the listener on 127.0.0.1. Anti-forgery tokens and CORS policy do not defend a WebSocket -- the Origin check must be in the handshake itself.'
        }
    }
}
