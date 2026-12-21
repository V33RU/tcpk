# Interactive agent (the Agent chat tab) -- tool registry + dispatch, split from the
# autonomous loop in _Agent.ps1. READ tools reuse the autonomous agent's analysis tools and
# add finding lookup over the loaded run. ACTION tools wrap cmdlets that probe or change a
# target; the loop in Invoke-TcpkAgentConverse only ever calls Invoke-TcpkAgentChatTool with
# -Confirmed for those, after the analyst approves.

# Compact a tool observation for the transcript / the model (cap length).
function Compress-TcpkObs {
    param($Obs)
    $j = ($Obs | ConvertTo-Json -Depth 6 -Compress)
    if ($j.Length -gt 1500) { $j = $j.Substring(0, 1500) + '...' }
    $j
}

# Action tools: each wraps an existing TCPK cmdlet behind a fixed arg schema. class='action'
# so the loop gates it. The run block executes only after the analyst confirms. Params are
# taken from the wrapped cmdlet verbatim -- never invented. The exploit-bucket cmdlets are
# session-gated (Assert-TcpkExploitEnabled), so the confirmed run block flips the gate on
# first with Enable-TcpkExploit -- the analyst has already approved the action by that point.
function Get-TcpkAgentActionTools {
    @(
        @{
            name='dynamic_confirm'; class='action'
            desc='Launch the target executable and dynamically observe whether it connects to a CLI-supplied host (Invoke-TcpkDynamicConfirm -ConfirmDynamic). args: {"target":"<exe to launch>"}. Active: starts a process.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkDynamicConfirm -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkDynamicConfirm not available' } }
                $t = if ($ToolArgs.target) { "$($ToolArgs.target)" } else { "$($Ctx.Target)" }
                try { return (Invoke-TcpkDynamicConfirm -Target $t -ConfirmDynamic) }
                catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='pipe_probe'; class='action'
            desc='Connect to a named pipe and send a payload, reporting the response or an ACL rejection (Invoke-TcpkPipeProbe). args: {"pipe":"<name or \\.\pipe\name>","payload":"<text, optional>","payloadHex":"<hex, optional>"}. Active: opens an IPC connection.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkPipeProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkPipeProbe not available' } }
                if (-not $ToolArgs.pipe) { return @{ error='pipe arg (pipe name) required' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{ PipeName = "$($ToolArgs.pipe)" }
                if ($ToolArgs.payload)    { $p.Payload    = "$($ToolArgs.payload)" }
                if ($ToolArgs.payloadHex) { $p.PayloadHex = "$($ToolArgs.payloadHex)" }
                try { return @(Invoke-TcpkPipeProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='rpc_probe'; class='action'
            desc='Enumerate local RPC endpoints, optionally filtered to one interface UUID (Invoke-TcpkRpcProbe). Windows only. args: {"uuid":"<interface uuid, optional>","localOnly":true|false}. Active: queries the RPC endpoint mapper.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkRpcProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkRpcProbe not available' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{}
                if ($ToolArgs.uuid)      { $p.Uuid = "$($ToolArgs.uuid)" }
                if ($ToolArgs.localOnly) { $p.LocalOnly = $true }
                try { return @(Invoke-TcpkRpcProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='com_probe'; class='action'
            desc='Instantiate a COM server and enumerate its callable members (Invoke-TcpkComProbe). Windows only. args: {"clsid":"<CLSID, optional>","progid":"<ProgId, optional>"} -- supply one. Active: creates a COM instance.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkComProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkComProbe not available' } }
                if (-not $ToolArgs.clsid -and -not $ToolArgs.progid) { return @{ error='clsid or progid required' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $p = @{}
                if ($ToolArgs.clsid)  { $p.Clsid  = "$($ToolArgs.clsid)" }
                if ($ToolArgs.progid) { $p.ProgId = "$($ToolArgs.progid)" }
                try { return @(Invoke-TcpkComProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='replay_request'; class='action'
            desc='Replay a captured HTTP request against its live host and compare the response (Invoke-TcpkReplay -ConfirmActive). args: {"request":"<raw HTTP request text>","target":"<host or URL to allow>"} OR {"url":"<url>","method":"GET","target":"<host>"}. Active: sends a REAL request. target is required for the host allowlist.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkReplay -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkReplay not available' } }
                $p = @{ ConfirmActive = $true }
                if ($ToolArgs.request)  { $p.RequestText = "$($ToolArgs.request)" }
                elseif ($ToolArgs.url)  { $p.Url = "$($ToolArgs.url)"; if ($ToolArgs.method) { $p.Method = "$($ToolArgs.method)" } }
                else { return @{ error='request (raw HTTP) or url required' } }
                if ($ToolArgs.target)    { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.allowHost) { $p.AllowHost = @($ToolArgs.allowHost) }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkReplay @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='idor_probe'; class='action'
            desc='Swap an object id in a captured request and check whether another identity''s data comes back (Invoke-TcpkIdorProbe -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","swapId":"<replacement id, optional>","autoMutate":true|false}. Active: sends REAL requests. target is required.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkIdorProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkIdorProbe not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.target)     { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.swapId)     { $p.SwapId = "$($ToolArgs.swapId)" }
                if ($ToolArgs.autoMutate) { $p.AutoMutate = $true }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkIdorProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='param_tamper'; class='action'
            desc='Tamper one parameter in a captured request and check whether the backend accepts the change (Invoke-TcpkParamTamper -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","location":"<param name, optional>","value":"<new value, optional>"}. Active: sends REAL requests. target is required.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkParamTamper -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkParamTamper not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.target)   { $p.Target   = "$($ToolArgs.target)" }
                if ($ToolArgs.location) { $p.Location = "$($ToolArgs.location)" }
                if ($ToolArgs.PSObject.Properties['value']) { $p.Value = "$($ToolArgs.value)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkParamTamper @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='jwt_attack'; class='action'
            desc='Forge and replay JWT attack variants (alg:none, alg-confusion, kid injection, jwk/jku/x5u, exp/nbf, claim escalation) against a live endpoint (Invoke-TcpkJwtAttack -ConfirmActive). args: {"target":"<host or URL to allow>","token":"<JWT>","attacks":["none","algconfusion"] (optional),"method":"GET" (optional),"allowMutating":true|false}. Active: sends REAL requests. target and token required.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkJwtAttack -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkJwtAttack not available' } }
                if (-not $ToolArgs.target) { return @{ error='target (host or URL to allow) required' } }
                if (-not $ToolArgs.token)  { return @{ error='token (a JWT) required' } }
                $p = @{ ConfirmActive = $true; Target = "$($ToolArgs.target)"; Token = "$($ToolArgs.token)" }
                if ($ToolArgs.attacks)       { $p.Attacks = @($ToolArgs.attacks | ForEach-Object { "$_" }) }
                if ($ToolArgs.method)        { $p.Method = "$($ToolArgs.method)" }
                if ($ToolArgs.allowMutating) { $p.AllowMutating = $true }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkJwtAttack @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='auth_matrix'; class='action'
            desc='Replay one captured request as each of several identities and flag where a lower-privileged role gets a higher role''s data (Invoke-TcpkAuthMatrix -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","roles":[{"name":"admin","header":"Cookie: session=A"},{"name":"user","header":"Cookie: session=B"}]}. At least two roles, most privileged first. Active: one REAL request per role.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkAuthMatrix -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkAuthMatrix not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                if (-not $ToolArgs.roles -or @($ToolArgs.roles).Count -lt 2) { return @{ error='at least two roles required, most privileged first' } }
                $roles = @()
                foreach ($r in @($ToolArgs.roles)) {
                    $h = @{}
                    if ($r.name)   { $h.Name   = "$($r.name)" }
                    if ($r.header) { $h.Header = "$($r.header)" }
                    if ($r.cookie) { $h.Cookie = "$($r.cookie)" }
                    $roles += $h
                }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)"; Role = [hashtable[]]$roles }
                if ($ToolArgs.target) { $p.Target = "$($ToolArgs.target)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkAuthMatrix @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='logout_probe'; class='action'
            desc='Log the captured session out, then replay the original request to check whether the server really revoked it (Invoke-TcpkLogoutProbe -ConfirmActive). args: {"request":"<raw HTTP, authenticated>","logoutRequest":"<raw HTTP logout, optional>","target":"<host>","sessionModel":"ServerSide|Stateless|Unknown" (optional)}. Active: REALLY logs the session out and cannot undo it.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkLogoutProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkLogoutProbe not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.logoutRequest) { $p.LogoutRequestText = "$($ToolArgs.logoutRequest)" }
                if ($ToolArgs.target)        { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.sessionModel)  { $p.SessionModel = "$($ToolArgs.sessionModel)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkLogoutProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='expiry_probe'; class='action'
            desc='Replay a captured request after its token should have expired, to check whether the server still honours it (Invoke-TcpkExpiryProbe -ConfirmActive). args: {"request":"<raw HTTP>","target":"<host>","graceSeconds":600 (optional)}. Active: sends REAL requests.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkExpiryProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkExpiryProbe not available' } }
                if (-not $ToolArgs.request) { return @{ error='request (raw HTTP) required' } }
                $p = @{ ConfirmActive = $true; RequestText = "$($ToolArgs.request)" }
                if ($ToolArgs.target)       { $p.Target = "$($ToolArgs.target)" }
                if ($ToolArgs.graceSeconds) { $p.GraceSeconds = [int]$ToolArgs.graceSeconds }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkExpiryProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='tls_handshake'; class='action'
            desc='Probe which TLS protocol versions an endpoint negotiates and flag weak ones (Test-TcpkTlsHandshake). Windows only. args: {"endpoint":"host:443" or ["host1:443","host2:8443"]}. Active: opens TLS connections to the endpoint(s).'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Test-TcpkTlsHandshake -ErrorAction SilentlyContinue)) { return @{ error='Test-TcpkTlsHandshake not available' } }
                if (-not $ToolArgs.endpoint) { return @{ error='endpoint (host:port) required' } }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                $eps = @($ToolArgs.endpoint | ForEach-Object { "$_" })
                try { return @(Test-TcpkTlsHandshake -Endpoint $eps) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='pipe_tamper'; class='action'
            desc='Send one-field-at-a-time tampered messages to a named pipe and watch a file/process oracle for whether the server acted (Invoke-TcpkPipeTamper -ConfirmActive). Windows only. args: {"pipe":"<name or \\.\pipe\name>","seedJson":"<a valid JSON message the server accepts>","watchPath":"<file it may touch, optional>","watchProcess":"<process it may spawn, optional>"}. Supply watchPath or watchProcess. Active: writes to a live IPC endpoint.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkPipeTamper -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkPipeTamper not available' } }
                if (-not $ToolArgs.pipe)     { return @{ error='pipe (pipe name) required' } }
                if (-not $ToolArgs.seedJson) { return @{ error='seedJson (a valid JSON message) required' } }
                if (-not $ToolArgs.watchPath -and -not $ToolArgs.watchProcess) { return @{ error='watchPath or watchProcess required (a side-effect oracle)' } }
                $p = @{ ConfirmActive = $true; PipeName = "$($ToolArgs.pipe)"; SeedJson = "$($ToolArgs.seedJson)" }
                if ($ToolArgs.watchPath)    { $p.WatchPath = "$($ToolArgs.watchPath)" }
                if ($ToolArgs.watchProcess) { $p.WatchProcess = "$($ToolArgs.watchProcess)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkPipeTamper @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='firmware_plant'; class='action'
            desc='Launch the updater and trace whether it reads an attacker-plantable firmware file (Invoke-TcpkFirmwarePlantProbe -ConfirmActive). Windows + admin. args: {"firmwarePath":"<firmware image>","updaterPath":"<updater exe>","mode":"None|AppendMarker" (optional, None default)}. Active: LAUNCHES the updater on this machine.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command Invoke-TcpkFirmwarePlantProbe -ErrorAction SilentlyContinue)) { return @{ error='Invoke-TcpkFirmwarePlantProbe not available' } }
                if (-not $ToolArgs.firmwarePath) { return @{ error='firmwarePath required' } }
                if (-not $ToolArgs.updaterPath)  { return @{ error='updaterPath required' } }
                $p = @{ ConfirmActive = $true; FirmwarePath = "$($ToolArgs.firmwarePath)"; UpdaterPath = "$($ToolArgs.updaterPath)" }
                if ($ToolArgs.mode) { $p.Mode = "$($ToolArgs.mode)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(Invoke-TcpkFirmwarePlantProbe @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='proxy_dll'; class='action'
            desc='Generate a DLL-sideload proxy scaffold (forwards real exports, adds a lab-safe marker) for a hijackable DLL (New-TcpkProxyDll). Writes source + build.bat. args: {"path":"<legit DLL to proxy>","outDir":"<folder, optional>"}. Active: writes PoC files.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command New-TcpkProxyDll -ErrorAction SilentlyContinue)) { return @{ error='New-TcpkProxyDll not available' } }
                if (-not $ToolArgs.path) { return @{ error='path (DLL to proxy) required' } }
                $outDir = if ($ToolArgs.outDir) { "$($ToolArgs.outDir)" } else { Get-TcpkWorkDir -Kind out -Leaf 'agent-poc' }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(New-TcpkProxyDll -Path "$($ToolArgs.path)" -OutDir $outDir) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='com_hijack'; class='action'
            desc='Generate a proxy-COM scaffold for a CLSID (New-TcpkComHijackTemplate). args: {"clsid":"<CLSID>","interfaceName":"IUnknown" (optional),"outDir":"<folder, optional>"}. Active: writes PoC files.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command New-TcpkComHijackTemplate -ErrorAction SilentlyContinue)) { return @{ error='New-TcpkComHijackTemplate not available' } }
                if (-not $ToolArgs.clsid) { return @{ error='clsid required' } }
                $outDir = if ($ToolArgs.outDir) { "$($ToolArgs.outDir)" } else { Get-TcpkWorkDir -Kind out -Leaf 'agent-poc' }
                $p = @{ Clsid = "$($ToolArgs.clsid)"; OutDir = $outDir }
                if ($ToolArgs.interfaceName) { $p.InterfaceName = "$($ToolArgs.interfaceName)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(New-TcpkComHijackTemplate @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='registry_hijack'; class='action'
            desc='Generate a registry-persistence/hijack .reg template with a revert command (New-TcpkRegistryHijackTemplate). args: {"mode":"Ifeo|RunKey|AppInitDlls","targetExe":"<exe>","payloadPath":"<payload, optional>","outDir":"<folder, optional>"}. Active: writes PoC files.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command New-TcpkRegistryHijackTemplate -ErrorAction SilentlyContinue)) { return @{ error='New-TcpkRegistryHijackTemplate not available' } }
                if (-not $ToolArgs.mode)      { return @{ error='mode (Ifeo|RunKey|AppInitDlls) required' } }
                if (-not $ToolArgs.targetExe) { return @{ error='targetExe required' } }
                $outDir = if ($ToolArgs.outDir) { "$($ToolArgs.outDir)" } else { Get-TcpkWorkDir -Kind out -Leaf 'agent-poc' }
                $p = @{ Mode = "$($ToolArgs.mode)"; TargetExe = "$($ToolArgs.targetExe)"; OutDir = $outDir }
                if ($ToolArgs.payloadPath) { $p.PayloadPath = "$($ToolArgs.payloadPath)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(New-TcpkRegistryHijackTemplate @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='il_patch'; class='action'
            desc='Patch a managed assembly method to neutralise a check (ReturnTrue/ReturnFalse/ReturnNull/Nop/FlipBranch) or strip its strong name (StripSn), writing a .patched copy (New-TcpkIlPatch). args: {"dllPath":"<assembly>","mode":"ReturnTrue|ReturnFalse|ReturnNull|Nop|FlipBranch|StripSn","typeName":"Namespace.Type" (not for StripSn),"methodName":"Method" (not for StripSn),"outDir":"<folder, optional>"}. Active: writes a patched DLL.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command New-TcpkIlPatch -ErrorAction SilentlyContinue)) { return @{ error='New-TcpkIlPatch not available' } }
                if (-not $ToolArgs.dllPath) { return @{ error='dllPath required' } }
                if (-not $ToolArgs.mode)    { return @{ error='mode required (ReturnTrue|ReturnFalse|ReturnNull|Nop|FlipBranch|StripSn)' } }
                $outDir = if ($ToolArgs.outDir) { "$($ToolArgs.outDir)" } else { Get-TcpkWorkDir -Kind out -Leaf 'agent-poc' }
                $p = @{ DllPath = "$($ToolArgs.dllPath)"; Mode = "$($ToolArgs.mode)"; OutDir = $outDir }
                if ($ToolArgs.typeName)   { $p.TypeName = "$($ToolArgs.typeName)" }
                if ($ToolArgs.methodName) { $p.MethodName = "$($ToolArgs.methodName)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(New-TcpkIlPatch @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
        @{
            name='poisoned_update'; class='action'
            desc='Write an unsigned/poisoned update-manifest PoC template for a supply-chain write-up (New-TcpkPoisonedUpdateManifest). args: {"outFile":"<path, optional>","productName":"<name, optional>","operatorUrl":"<url, optional>"}. Active: writes a PoC file.'
            run={ param($ToolArgs,$Ctx)
                if (-not (Get-Command New-TcpkPoisonedUpdateManifest -ErrorAction SilentlyContinue)) { return @{ error='New-TcpkPoisonedUpdateManifest not available' } }
                $outFile = if ($ToolArgs.outFile) { "$($ToolArgs.outFile)" } else { Join-Path (Get-TcpkWorkDir -Kind out -Leaf 'agent-poc') 'poisoned-update.json' }
                $p = @{ OutFile = $outFile }
                if ($ToolArgs.productName) { $p.ProductName = "$($ToolArgs.productName)" }
                if ($ToolArgs.operatorUrl) { $p.OperatorUrl = "$($ToolArgs.operatorUrl)" }
                try { Enable-TcpkExploit -Acknowledge 6>$null } catch { }
                try { return @(New-TcpkPoisonedUpdateManifest @p) } catch { return @{ error=$_.Exception.Message } }
            }
        }
    )
}

# The full interactive tool registry: read-only analysis + finding lookup + action tools.
function Get-TcpkAgentChatTools {
    $read = @(
        @{ name='list_sink_methods'; class='read'; desc='List candidate sink-bearing methods across the target modules. No args.' }
        @{ name='inspect_method';    class='read'; desc='Decompile ONE method to IL with its reachability + sinks. args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_taint_trace';   class='read'; desc='Deterministic source->sink taint verdict for a method from the IL prover. args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_callers';       class='read'; desc='Methods that CALL this one (walk UP toward an entry point). args: {"method":"Namespace.Type::Method"}' }
        @{ name='get_callees';       class='read'; desc='Methods this one calls, sinks flagged (drill DOWN). args: {"method":"Namespace.Type::Method"}' }
        @{ name='list_findings';     class='read'; desc='List the loaded run findings: index, ruleId, severity, confidence, title, file. No args.' }
        @{ name='get_finding';       class='read'; desc='Full detail of one finding (evidence, file, description, fix) so you can locate its method/file. args: {"index":<n>}' }
    )
    @($read + (Get-TcpkAgentActionTools))
}

# Dispatch one interactive tool. Read tools run directly; analysis tools delegate to the
# autonomous agent's Invoke-TcpkAgentTool. Action tools run ONLY with -Confirmed (the loop
# never passes an action here otherwise).
function Invoke-TcpkAgentChatTool {
    [CmdletBinding()] param([string]$Name, $ToolArgs, $Ctx, [switch]$Confirmed)

    switch ($Name) {
        'list_findings' {
            $i = -1
            $rows = @($Ctx.RunFindings | Select-Object -First 60 | ForEach-Object {
                $i++
                [ordered]@{ index=$i; ruleId="$($_.RuleId)"; severity="$($_.Severity)"; confidence="$($_.Confidence)"; title="$($_.Title)"; file="$($_.File)" } })
            return @{ count=@($Ctx.RunFindings).Count; shown=$rows.Count; findings=$rows }
        }
        'get_finding' {
            $idx = -1; try { $idx = [int]$ToolArgs.index } catch { return @{ error='index arg (integer) required' } }
            $all = @($Ctx.RunFindings)
            if ($idx -lt 0 -or $idx -ge $all.Count) { return @{ error="index out of range (0..$($all.Count-1))" } }
            $f = $all[$idx]
            return [ordered]@{
                index=$idx; ruleId="$($f.RuleId)"; severity="$($f.Severity)"; confidence="$($f.Confidence)"
                title="$($f.Title)"; file="$($f.File)"; evidence="$($f.Evidence)"; cwe=@($f.Cwe)
                description="$($f.Description)"; fix="$($f.Fix)"
            }
        }
        default {
            # Analysis tools delegate to the autonomous agent's dispatcher.
            if ($Name -in @('list_sink_methods','inspect_method','get_taint_trace','get_callers','get_callees')) {
                return (Invoke-TcpkAgentTool -Name $Name -ToolArgs $ToolArgs -Ctx $Ctx)
            }
            # Action tool: execute only when confirmed.
            $def = @(Get-TcpkAgentActionTools | Where-Object { $_.name -eq $Name })[0]
            if ($def) {
                if (-not $Confirmed) { return @{ error='action not confirmed'; needsConfirmation=$true } }
                return (& $def.run $ToolArgs $Ctx)
            }
            return @{ error="unknown tool: $Name" }
        }
    }
}
