# LLM client -- multi-provider, model-agnostic.
# Two API dialects are supported:
#   * 'openai'    -> POST {baseUrl}/chat/completions   (Ollama, OpenAI, DeepSeek, Gemini, Grok/xAI, Azure, any OpenAI-compatible gateway)
#   * 'anthropic' -> POST {baseUrl}/v1/messages        (Claude)
# Provider, model, key and dialect all come from Data\llm-config.json, which the
# GUI writes when the operator picks a backend. The MODEL is free-text -- you can
# type ANY model the provider exposes (no hardcoded model list); 'custom' lets you
# point at any other OpenAI-compatible endpoint by setting baseUrl in the config.

$script:TcpkLlmConfig = $null

# Built-in provider presets. The GUI exposes these by name; 'custom' = bring-your-own URL.
# Gemini and Grok both expose an OpenAI-compatible surface (Bearer auth, /chat/completions,
# /models), so they use the 'openai' dialect.
$script:TcpkLlmProviders = @{
    'ollama'    = @{ dialect='openai';    baseUrl='http://localhost:11434/v1'; needsKey=$false; cloud=$false; defaultModel='qwen2.5-coder:7b' }
    'claude'    = @{ dialect='anthropic'; baseUrl='https://api.anthropic.com';  needsKey=$true;  cloud=$true;  defaultModel='claude-sonnet-5' }
    'openai'    = @{ dialect='openai';    baseUrl='https://api.openai.com/v1';  needsKey=$true;  cloud=$true;  defaultModel='gpt-4o' }
    'gemini'    = @{ dialect='openai';    baseUrl='https://generativelanguage.googleapis.com/v1beta/openai'; needsKey=$true; cloud=$true; defaultModel='gemini-2.0-flash' }
    'grok'      = @{ dialect='openai';    baseUrl='https://api.x.ai/v1';        needsKey=$true;  cloud=$true;  defaultModel='grok-2-latest' }
    'deepseek'  = @{ dialect='openai';    baseUrl='https://api.deepseek.com';   needsKey=$true;  cloud=$true;  defaultModel='deepseek-chat' }
    # GLM (Zhipu AI). OpenAI-compatible: Bearer auth, /chat/completions, /models, so the
    # openai dialect covers it and the GUI's Test AI button can load the live model list.
    # baseUrl is the international endpoint. The mainland-China endpoint is
    # https://open.bigmodel.cn/api/paas/v4 -- set baseUrl in llm-config.json to switch,
    # which is why that field exists rather than hard-coding one region.
    'glm'       = @{ dialect='openai';    baseUrl='https://api.z.ai/api/paas/v4'; needsKey=$true; cloud=$true; defaultModel='glm-4-plus' }
    # GitHub Copilot via the copilot-api proxy (github.com/ericc-ch/copilot-api).
    # For orgs that hold Copilot licences but issue no direct model API key. The proxy
    # runs locally (default port 4141) and re-exposes Copilot on both wire formats;
    # the openai dialect is used here because it also gives GET /v1/models, which the
    # GUI's "Test AI" button uses to load the live model list.
    #
    # cloud = $true DELIBERATELY. The endpoint is localhost, but the proxy FORWARDS to
    # GitHub's servers, so decompiled IL still leaves this machine. Treating it as local
    # would silently bypass the confidentiality gate that exists for exactly that reason.
    #
    # needsKey = $false: the proxy authenticates to GitHub itself and ignores the
    # client's Authorization header. Start it with: npx copilot-api@latest start
    'copilot'   = @{ dialect='openai';    baseUrl='http://localhost:4141/v1';   needsKey=$false; cloud=$true;  defaultModel='gpt-4o' }
    # OpenCode Console gateway (opencode.ai), one API key for many model families.
    # Every paid text model is served on the Chat Completions path (the gateway
    # translates for models whose native API is Responses or Messages), and
    # {baseUrl}/models returns the live list, so the openai dialect covers it.
    # Two plans, two base URLs: pay-as-you-go at /inference, the Go subscription at
    # /inference/go. Go refuses a request with no x-opencode-session header (HTTP 400
    # MissingSessionID) before it even checks the key, which is why these presets set
    # sessionHeader and why 'custom' cannot reach Go. Free-tier models answer 403 to
    # any client other than OpenCode itself, even with a valid key.
    'opencode'    = @{ dialect='openai'; baseUrl='https://opencode.ai/inference/openai/v1';    needsKey=$true; cloud=$true; defaultModel='kimi-k3'; sessionHeader=$true }
    'opencode-go' = @{ dialect='openai'; baseUrl='https://opencode.ai/inference/go/openai/v1'; needsKey=$true; cloud=$true; defaultModel='kimi-k3'; sessionHeader=$true }
    'custom'    = @{ dialect='openai';    baseUrl='';                           needsKey=$true;  cloud=$true;  defaultModel='' }
}

# One session id per process, sent as x-opencode-session to the OpenCode presets. The
# gateway uses it to route and prompt-cache a conversation; Go requires it. Created
# lazily so a module load that never talks to OpenCode does not mint one.
$script:TcpkLlmSessionId = $null
function Get-TcpkLlmSessionId {
    if (-not $script:TcpkLlmSessionId) { $script:TcpkLlmSessionId = 'ses_' + [guid]::NewGuid().ToString('N') }
    return $script:TcpkLlmSessionId
}

function Get-TcpkLlmConfigPath { Join-Path $script:TcpkRoot 'Data\llm-config.json' }

function Get-TcpkLlmConfig {
    [CmdletBinding()] param([switch]$Force)
    if ($script:TcpkLlmConfig -and -not $Force) { return $script:TcpkLlmConfig }
    $path = Get-TcpkLlmConfigPath
    if (Test-Path -LiteralPath $path) {
        $script:TcpkLlmConfig = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    } else {
        $script:TcpkLlmConfig = [pscustomobject]@{
            enabled = $false; provider = 'ollama'; model = 'qwen2.5-coder:7b'
            baseUrl = ''; apiKey = ''; temperature = 0.1; timeoutSeconds = 120
            redactSecrets = $true; onlyEnrichSeverityAtLeast = 'MEDIUM'
        }
    }
    return $script:TcpkLlmConfig
}

# Clean a value a human typed or pasted into a config box: strip surrounding whitespace and
# one layer of matching quotes. Paste artifacts -- a trailing newline, or quotes copied along
# with the value -- are a common reason a correct key or URL is rejected.
function Format-TcpkLlmInput {
    param([AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if ($v.Length -ge 2) {
        $a = $v[0]; $b = $v[$v.Length - 1]
        if (($a -eq '"' -and $b -eq '"') -or ($a -eq "'" -and $b -eq "'")) { $v = $v.Substring(1, $v.Length - 2).Trim() }
    }
    $v
}

# Write config (called by the GUI when the operator picks a backend / enters a key).
function Set-TcpkLlmConfig {
    [CmdletBinding()]
    param(
        [string]$Provider, [string]$Model, [string]$BaseUrl, [string]$ApiKey,
        [bool]$Enabled, [double]$Temperature
    )
    $cfg = Get-TcpkLlmConfig

    # Normalise anything a human may have typed or pasted so stray whitespace, quotes or a
    # missing scheme never cause a spurious auth or connection failure.
    if ($PSBoundParameters.ContainsKey('ApiKey')) {
        $ApiKey = Format-TcpkLlmInput $ApiKey
        $ApiKey = $ApiKey -replace '^(?i)bearer\s+', ''   # a pasted "Bearer <key>" -> just the key
        $ApiKey = $ApiKey -replace '\s', ''               # API keys never contain whitespace
    }
    if ($PSBoundParameters.ContainsKey('Model')) {
        $Model = Format-TcpkLlmInput $Model
    }
    if ($PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = Format-TcpkLlmInput $BaseUrl
        if ($BaseUrl) {
            if ($BaseUrl -notmatch '^(?i)https?://') { $BaseUrl = 'https://' + $BaseUrl }
            $BaseUrl = $BaseUrl.TrimEnd('/')
        }
    }

    # Switching provider drops the previous provider's baseUrl, key and model unless the
    # caller passes new ones. Both front ends save a provider without a baseUrl, and the
    # web UI leaves the key out when its box is blank, so without this the next request
    # went to the OLD endpoint (a saved 'custom' URL) carrying the NEW provider's key, or
    # to the new provider carrying the old one's key. Re-saving the SAME provider keeps
    # its baseUrl, so a regional override (GLM mainland endpoint) survives. Switching TO
    # 'custom' keeps it too: custom has no preset URL, and the GUI's documented way to
    # give it one is to write baseUrl into llm-config.json before picking custom.
    if ($PSBoundParameters.ContainsKey('Provider') -and "$($cfg.provider)" -ne $Provider) {
        if (-not $PSBoundParameters.ContainsKey('BaseUrl') -and $Provider -ne 'custom') { $cfg | Add-Member baseUrl '' -Force }
        if (-not $PSBoundParameters.ContainsKey('ApiKey'))  { $cfg | Add-Member apiKey  '' -Force }
        if (-not $PSBoundParameters.ContainsKey('Model'))   { $cfg | Add-Member model   '' -Force }
    }
    if ($PSBoundParameters.ContainsKey('Provider'))    { $cfg | Add-Member provider $Provider -Force }
    if ($PSBoundParameters.ContainsKey('Model'))       { $cfg | Add-Member model $Model -Force }
    if ($PSBoundParameters.ContainsKey('BaseUrl'))     { $cfg | Add-Member baseUrl $BaseUrl -Force }
    if ($PSBoundParameters.ContainsKey('ApiKey'))      { $cfg | Add-Member apiKey $ApiKey -Force }
    if ($PSBoundParameters.ContainsKey('Enabled'))     { $cfg | Add-Member enabled $Enabled -Force }
    if ($PSBoundParameters.ContainsKey('Temperature')) { $cfg | Add-Member temperature $Temperature -Force }
    Save-TcpkJson -Value $cfg -Path (Get-TcpkLlmConfigPath) -Depth 6
    $script:TcpkLlmConfig = $cfg
    return $cfg
}

# Resolve effective backend settings: dialect, url, model, headers, auth.
function Resolve-TcpkLlmBackend {
    [CmdletBinding()] param()
    $cfg = Get-TcpkLlmConfig
    $providerName = if ($cfg.provider) { $cfg.provider } else { 'ollama' }
    $preset = $script:TcpkLlmProviders[$providerName]
    if (-not $preset) { throw "Unknown LLM provider '$providerName'." }

    # cloud providers require the cloud gate + a key
    if ($preset.cloud) {
        if (-not $script:TcpkLlmCloudEnabled) {
            throw "Provider '$providerName' is a cloud backend. Run Enable-TcpkLlmCloud -Acknowledge (the GUI does this when you pick a cloud provider)."
        }
    }

    $baseUrl = if ($cfg.baseUrl) { $cfg.baseUrl } else { $preset.baseUrl }
    $model   = if ($cfg.model)   { $cfg.model }   else { $preset.defaultModel }
    $key     = $cfg.apiKey

    if ($preset.needsKey -and -not $key) {
        throw "Provider '$providerName' needs an API key. Enter it in the GUI (AI panel) or set llm-config.json apiKey."
    }

    $headers = @{ 'Content-Type' = 'application/json' }
    if ($preset.dialect -eq 'anthropic') {
        if ($key) { $headers['x-api-key'] = $key }
        $headers['anthropic-version'] = '2023-06-01'
    } elseif ($key) {
        $headers['Authorization'] = "Bearer $key"
    }

    # OpenCode asks clients to send a stable session id and to name themselves in the
    # User-Agent instead of a generic HTTP-library string. The User-Agent cannot go in
    # $headers: Windows PowerShell 5.1 throws when -Headers carries it, so callers pass
    # it through -UserAgent (see Get-TcpkLlmRestArgs).
    $userAgent = $null
    if ($preset.sessionHeader) {
        $headers['x-opencode-session'] = Get-TcpkLlmSessionId
        $userAgent = "TCPK/$(Get-TcpkModuleVersion)"
    }

    return @{
        Provider  = $providerName
        Dialect   = $preset.dialect
        BaseUrl   = if ($baseUrl) { "$baseUrl".TrimEnd('/') } else { '' }
        Model     = $model
        Headers   = $headers
        UserAgent = $userAgent
    }
}

# Extra Invoke-RestMethod arguments for a resolved backend. Splat it next to -Headers.
function Get-TcpkLlmRestArgs {
    param([Parameter(Mandatory)][hashtable]$Backend)
    $a = @{}
    if ($Backend.UserAgent) { $a['UserAgent'] = $Backend.UserAgent }
    return $a
}

# Is the CONFIGURED provider a cloud backend? Used to keep -EnableLlm local-only by
# default: cloud means the decompiled IL would leave the machine, which can breach a
# confidential engagement, so the audit requires an explicit -AllowCloudLlm to proceed.
function Test-TcpkLlmIsCloud {
    [CmdletBinding()] param()
    $cfg = Get-TcpkLlmConfig
    $name = if ($cfg.provider) { $cfg.provider } else { 'ollama' }
    $preset = $script:TcpkLlmProviders[$name]
    return [bool]($preset -and $preset.cloud)
}

function Test-TcpkLlmAvailable {
    [CmdletBinding()] param()
    try {
        $b = Resolve-TcpkLlmBackend
        if ($b.Dialect -eq 'anthropic') {
            # Anthropic has no public model-list ping; do a tiny messages call.
            $null = Invoke-TcpkLlm -System 'ping' -User 'reply ok' -MaxRetries 0
            return $true
        } else {
            $ra = Get-TcpkLlmRestArgs -Backend $b
            $r = Invoke-RestMethod -Uri "$($b.BaseUrl)/models" -Headers $b.Headers -TimeoutSec 8 -ErrorAction Stop @ra
            return $true
        }
    } catch {
        return $false
    }
}

# Names that label a secret, and the few more that do so only for a member or string in code.
$script:TcpkSecretName = '(?:(?<!by|com)pass(?:word|wd|phrase|code)?|pwd|secret|(?<!PublicKey|Cancellation)token|credential|(?:api|access|private|account|encryption|decryption|master|shared|signing|auth|aes|hmac|crypto|license|subscription|symmetric|storage|session)[_\-]?key)'
$script:TcpkSecretCodeName = "(?:$($script:TcpkSecretName)|conn(?:ection)?_?str(?:ing)?|(?-i:(?<![A-Za-z])pin(?![a-z])|Pin(?:Code)?(?![a-z])|(?<![A-Za-z])PIN(?![A-Za-z])))"

# Masks labelled credentials and known token formats in text that goes to a model: findings,
# config and IL (a string stored in, compared with or passed as a secret). On unless
# redactSecrets is false. A bare secret with no label and no known format is not recognised.
function Protect-TcpkLlmText {
    param([AllowEmptyString()][string]$Text)
    if (-not $Text -or (Get-TcpkLlmConfig).redactSecrets -eq $false) { return $Text }
    $name = $script:TcpkSecretName
    $t = Get-TcpkRedact -Text $Text
    $t = [regex]::Replace($t, '(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)', '<REDACTED>')
    $t = [regex]::Replace($t, '\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|sk-[\w\-]{16,}|xox[abprs]-[\w\-]{10,}|AIza[\w\-]{30,})', '<REDACTED>')
    $t = [regex]::Replace($t, '(://[^/\s:@]+:)[^/\s@]+@', '$1<REDACTED>@')
    $t = [regex]::Replace($t, '(?i)([?&;](?:sig|signature|key|code|auth)=)[^&\s"''<>]+', '$1<REDACTED>')
    $t = [regex]::Replace($t, "(?i)((?:key|name)\s*=\s*[""'][^""']*$name[^""']*[""']\s+value\s*=\s*)(""[^""]*""|'[^']*')", '$1<REDACTED>')
    if ($t -match '\bldstr\s') { $t = Protect-TcpkLlmIl $t }
    # "the password is Abc123": quoted, or with a digit and not a word about how it is stored.
    $t = [regex]::Replace($t, "(?i)(\b\w*$name\s+(?:is|was)\s+)(""[^""]+""|'[^']+'|(?!(?:md\d|sha|aes|rsa|base\d|utf|\d+[\s\-]?(?:bit|byte|char|day|hour|min|sec)))(?=\S*\d)[^\s""'<]{4,})", '$1<REDACTED>')
    return [regex]::Replace($t, "(?i)(\b[\w.\-]*$name\w*[""']?\s*(?:={1,3}|:(?!:))\s*)(?![=\s]*(?:true|false|null|none|0x0[0-9a-f]{7})\b)(""[^""]*""|'[^']*'|[^\s;,&""'<>]+)", '$1<REDACTED>')
}

# The IL part of Protect-TcpkLlmText: ldstr operands that a nearby instruction shows are secrets.
function Protect-TcpkLlmIl {
    param([string]$Text)
    $n = $script:TcpkSecretCodeName
    $nl = '[^\r\n]'
    $arg = "$nl*\bld(?:c|arg|loc|null|sfld|fld)\b$nl*\r?\n"
    # Stored in, or passed to, a secret-named member (one instruction may sit between).
    $store = "(?:stfld\s$nl*::\S*$n|stsfld\s$nl*::\S*$n|call(?:virt)?\s$nl*::set_(?:Key\(|\w*$n)|newobj\s$nl*(?:Credential|SymmetricSecurityKey|HMAC\w*|\w*$n\w*)::\.ctor)"
    $t = [regex]::Replace($Text, "(?im)^($nl*\bldstr\s+)$nl+?(?=\r?\n(?:$nl*\r?\n)?$nl*\b$store)", '$1<REDACTED>')
    # The last string given to a login, encrypt or decrypt call.
    $t = [regex]::Replace($t, "(?im)^($nl*\bldstr\s+)$nl+?(?=\r?\n(?:$arg){0,4}$nl*\bcall(?:virt)?\s$nl*::\w*(?:Log[io]n|SignIn|Authenticate|Encrypt|Decrypt)\w*\()", '$1<REDACTED>')
    # Right after a secret-named value or key string: a comparison, or a dictionary or header value.
    $load = "(?:ld(?:arg|loc|fld|sfld)\S*\s$nl*$n\S*|call(?:virt)?\s$nl*::get_\w*$n\S*|ldstr\s+(?:[\w.:\-]*$n[\w.:\-]*|(?:Proxy-)?Authorization|Cookie))"
    $t = [regex]::Replace($t, "(?im)^($nl*\b$load[ \t]*\r?\n$nl*\bldstr\s+)$nl+", '$1<REDACTED>')
    # The same comparison with the string first.
    return [regex]::Replace($t, "(?im)^($nl*\bldstr\s+)$nl+?(?=\r?\n(?:$nl*\bldarg\.0\b$nl*\r?\n)?$nl*\b$load[ \t]*\r?\n$nl*::(?:op_(?:Ine|E)quality|Equals|Compare\w*)\()", '$1<REDACTED>')
}

# Protect-TcpkLlmText on every string value of a JSON text, with the property name as the label.
# The structure and all other values stay byte for byte.
function Protect-TcpkLlmJson {
    param([AllowEmptyString()][string]$Json)
    if (-not $Json -or (Get-TcpkLlmConfig).redactSecrets -eq $false) { return $Json }
    if ($Json -notmatch '^\s*[\[{"]') { return (Protect-TcpkLlmText $Json) }
    $sb = New-Object Text.StringBuilder
    $at = 0; $key = ''; $keyEnd = -1
    foreach ($m in [regex]::Matches($Json, '"((?:[^"\\]|\\.)*)"(\s*:\s*)?')) {
        if ($m.Groups[2].Success) { $key = $m.Groups[1].Value; $keyEnd = $m.Index + $m.Length; continue }
        if (-not $m.Groups[1].Length) { continue }
        $old = [regex]::Unescape($m.Groups[1].Value)
        $new = if ($m.Index -eq $keyEnd -and $key -match $script:TcpkSecretName) { '<REDACTED>' } else { Protect-TcpkLlmText $old }
        if ($new -ceq $old) { continue }
        [void]$sb.Append($Json, $at, $m.Index - $at).Append((ConvertTo-Json $new -Compress))
        $at = $m.Index + $m.Length
    }
    return $sb.Append($Json, $at, $Json.Length - $at).ToString()
}

# Masks the decompiler's instruction rows as one method, so a string is seen next to its use.
function Protect-TcpkLlmIlRows {
    param([object[]]$Rows)
    $lines = @($Rows | ForEach-Object { "$($_.op) $((Protect-TcpkLlmText "$($_.arg)") -replace '[\r\n]+', ' ')" })
    $masked = @((Protect-TcpkLlmText ($lines -join "`n")) -split "`n")
    if ($masked.Count -ne $lines.Count) { throw 'could not mask the decompiled code' }
    for ($i = 0; $i -lt $lines.Count; $i++) { $Rows[$i].arg = ($masked[$i] -split ' ', 2)[1] }
}

# One finding as labelled prompt text. Works on a TcpkFinding or the GUI's detail object.
function Get-TcpkLlmFindingText {
    param([Parameter(Mandatory)][object]$Finding)
    $lines = foreach ($name in 'Title', 'Severity', 'Confidence', 'RuleId', 'File', 'Cwe', 'Impact', 'Description', 'Evidence', 'Affected', 'Fix') {
        $value = (@($Finding.$name) | Select-Object -First 10) -join '; '
        if (-not $value) { continue }
        if ($value.Length -gt 2000) { $value = $value.Substring(0, 2000) + ' [cut]' }
        "${name}: $value"
    }
    return Protect-TcpkLlmText ($lines -join "`n")
}

# Prompt characters that fit one request. Ollama drops the start of a longer prompt
# without an error, so local models get small requests.
function Get-TcpkLlmPromptBudget {
    $b = Resolve-TcpkLlmBackend
    if ($b.Provider -ne 'copilot' -and ([uri]$b.BaseUrl).IsLoopback) { return 9000 }
    return 60000
}

function Invoke-TcpkLlm {
<#
.SYNOPSIS Send a chat prompt to the configured provider; return text (or parsed JSON with -AsJson).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$System,
        [Parameter(Mandatory)][string]$User,
        [switch]$AsJson,
        [int]$MaxRetries = 2
    )
    $cfg = Get-TcpkLlmConfig
    $b = Resolve-TcpkLlmBackend
    $User = Protect-TcpkLlmText $User

    if ($b.Dialect -eq 'anthropic') {
        $uri = "$($b.BaseUrl)/v1/messages"
        # Do NOT send `temperature`: the newest Claude models (Opus 4.6/4.7/4.8,
        # Sonnet 4.6, ...) reject a custom temperature with HTTP 400
        # "temperature is deprecated for this model". Omitting it works across ALL
        # models, and the JSON-verdict prompt is already tightly constrained.
        $body = @{
            model      = $b.Model
            max_tokens = 1024
            system     = $System
            messages   = @(@{ role='user'; content=$User })
        }
    } else {
        $uri = "$($b.BaseUrl)/chat/completions"
        $body = @{
            model    = $b.Model
            messages = @(
                @{ role='system'; content=$System },
                @{ role='user';   content=$User }
            )
        }
        # Reasoning / GPT-5 models reject sampling params with HTTP 400
        # ("temperature is not supported / only the default (1) is supported"):
        # OpenAI o-series (o1/o3/o4/...), GPT-5 and later, and DeepSeek-reasoner.
        # Claude is skipped too: a gateway on this dialect (OpenCode, copilot-api,
        # custom) passes the value through, and the newest Claude models reject it
        # (see the anthropic branch above). Leaving temperature out is accepted by
        # every model, so this list can only remove a 400, never cause one.
        # Only send temperature for models that accept it (gpt-4o/4.1, ollama,
        # deepseek-chat, other local models).
        if ($b.Model -notmatch '(?i)^(o\d|gpt-([5-9]|\d{2,}))' -and $b.Model -notmatch '(?i)reasoner|^claude-') {
            $body.temperature = [double]$cfg.temperature
        }
        if ($AsJson) { $body.response_format = @{ type = 'json_object' } }
    }
    $json = $body | ConvertTo-Json -Depth 8

    $attempt = 0
    while ($true) {
        $attempt++
        try {
            $ra = Get-TcpkLlmRestArgs -Backend $b
            $resp = Invoke-RestMethod -Uri $uri -Method Post -Headers $b.Headers -Body $json `
                -TimeoutSec $cfg.timeoutSeconds -ErrorAction Stop @ra
            $text = if ($b.Dialect -eq 'anthropic') {
                # Collect EVERY text block. Newer Claude models can return a non-text block
                # (e.g. a thinking block) first, so content[0].text alone was sometimes null,
                # which surfaced as an empty answer in the GUI. Joining all text blocks is
                # robust to block order.
                (@($resp.content) | Where-Object { $_.type -eq 'text' -and $_.text } | ForEach-Object { $_.text }) -join "`n"
            } else { $resp.choices[0].message.content }
            if (-not $AsJson) {
                # An empty 200 is an error the operator should see, not a blank window.
                if ([string]::IsNullOrWhiteSpace("$text")) {
                    $stop = if ($b.Dialect -eq 'anthropic') { "$($resp.stop_reason)" } else { "$($resp.choices[0].finish_reason)" }
                    # A safety refusal is the model declining THIS content; it is deterministic, so
                    # do not retry it (the NORETRY marker tells the catch to re-throw at once).
                    if ("$stop" -match '(?i)refus') {
                        throw ("TCPK_NORETRY: The $($b.Provider) model declined this request (safety refusal). " +
                               'Nothing was sent to any target. Try a different model or provider for this action ' +
                               '(a local ollama model has no cloud refusal filter), or run a less sensitive action.')
                    }
                    throw "The model returned an empty response$(if ($stop) { " (stop reason: $stop)" } else { '' })."
                }
                return $text
            }

            $clean = $text -replace '(?s)^\s*```(?:json)?\s*','' -replace '(?s)\s*```\s*$',''
            try { return ($clean | ConvertFrom-Json) }
            catch {
                $m = [regex]::Match($clean, '(?s)\{.*\}')
                if ($m.Success) { try { return ($m.Value | ConvertFrom-Json) } catch {} }
                return $null
            }
        } catch {
            # Terminal errors (e.g. a safety refusal) carry the NORETRY marker: surface them at once.
            if ("$($_.Exception.Message)" -like 'TCPK_NORETRY:*') {
                throw ("$($_.Exception.Message)" -replace '^TCPK_NORETRY:\s*', '')
            }
            if ($attempt -gt $MaxRetries) { throw "LLM call failed after $attempt attempts: $($_.Exception.Message)" }
            Start-Sleep -Seconds ([Math]::Min(5, $attempt * 2))
        }
    }
}

# Adversarial N-vote skeptic. Runs the same refute prompt up to $Votes times and requires a
# MAJORITY of 'real' verdicts to promote -- the precision engine for lead triage. Policy is
# default-refuted-if-uncertain: a model throw, an unparseable reply ($null), or an 'uncertain'
# verdict is an ABSTAIN that counts toward neither side, so it can never create a 'real'
# majority. Early-stops once either side locks a majority (bounds calls). Returns the tier plus
# the tallies and the reasons, so the caller records an honest, auditable verdict.
#   Tier: 'Confirmed (LLM)' (real majority) | 'Likely-FP (LLM)' (not-real majority) | 'Uncertain (LLM)'
function Invoke-TcpkLlmSkepticVote {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$System,
        [Parameter(Mandatory)][string]$User,
        [int]$Votes = 3
    )
    if ($Votes -lt 1) { $Votes = 1 }
    $majority = [int][Math]::Floor($Votes / 2) + 1
    $real = 0; $notReal = 0; $abstain = 0
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $Votes; $i++) {
        $v = $null
        try { $v = Invoke-TcpkLlm -System $System -User $User -AsJson } catch { $v = $null }
        if ($null -eq $v -or -not $v.verdict) {
            $abstain++   # throw / unparseable reply = abstain (default-refuted: never supports 'real')
        } else {
            switch ("$($v.verdict)".Trim().ToLower()) {
                'real'     { $real++;    if ($v.reason) { $reasons.Add("real: $($v.reason)") } }
                'not-real' { $notReal++; if ($v.reason) { $reasons.Add("not-real: $($v.reason)") } }
                default    { $abstain++; if ($v.reason) { $reasons.Add("uncertain: $($v.reason)") } }
            }
        }
        if ($real -ge $majority -or $notReal -ge $majority) { break }   # majority locked, stop early
    }
    $tier = if     ($real    -ge $majority) { 'Confirmed (LLM)' }
            elseif ($notReal -ge $majority) { 'Likely-FP (LLM)' }
            else                            { 'Uncertain (LLM)' }
    [pscustomobject]@{
        Tier     = $tier
        Real     = $real
        NotReal  = $notReal
        Abstain  = $abstain
        Cast     = ($real + $notReal + $abstain)
        Majority = $majority
        Reasons  = $reasons.ToArray()
    }
}

# The useful part of an HTTP failure is the RESPONSE BODY, and PowerShell 5.1 does not put
# it in the exception message: Invoke-RestMethod raises "The remote server returned an
# error: (403) Forbidden." and leaves the body on the response stream. For a GitHub org
# behind SAML SSO that body is the entire diagnosis, because it names the SSO grant the
# token is missing and is the difference between a 30-second fix and an afternoon.
function Get-TcpkHttpErrorText {
    [CmdletBinding()] param([Parameter(Mandatory)]$ErrorRecord)

    $msg = "$($ErrorRecord.Exception.Message)"
    $body = ''

    # PowerShell 7 pre-reads the body into ErrorDetails; 5.1 does not.
    try { if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $body = "$($ErrorRecord.ErrorDetails.Message)" } } catch { }

    if (-not $body) {
        try {
            $resp = $ErrorRecord.Exception.Response
            if ($resp) {
                $st = $resp.GetResponseStream()
                if ($st) {
                    $sr = New-Object IO.StreamReader($st)
                    try { $body = $sr.ReadToEnd() } finally { $sr.Dispose() }
                }
            }
        } catch { }
    }

    if ($body) {
        $body = ($body -replace '\s+', ' ').Trim()
        if ($body.Length -gt 400) { $body = $body.Substring(0, 400) + '...' }
        $msg = "$msg -- $body"
    }

    # One recognised case gets an actionable hint appended. Matched loosely and ALWAYS
    # alongside the raw text above, never replacing it: GitHub's exact wording has changed
    # before, so a miss must degrade to showing the real body rather than to silence.
    if ($msg -match '(?i)saml|single.sign.on|\bSSO\b') {
        $msg += "  [hint: this token is not authorised for the organisation. In GitHub, open the token, Configure SSO, and Authorize it for the org.]"
    }
    return $msg
}

