#requires -Version 5.1
# Pester 5: LLM Stage-2 wiring into Invoke-TcpkAudit. Deterministic only - no network
# calls (does not require a reachable backend). Verifies the opt-in switches exist and
# the local-only cloud gate classifies providers correctly.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # Deterministic baseline: Pester shares the module instance across files via
    # `& (Get-Module TCPK)`, so another file can leave a cloud provider / open gate
    # cached. Reset to local ollama so the cloud-gate classification tests are stable.
    & (Get-Module TCPK) {
        Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
        $script:TcpkLlmCloudEnabled = $false
    }
}

AfterAll {
    # Leave a clean baseline for test files that run after this one (these tests set
    # cloud providers + open the gate to exercise the multi-provider wiring).
    & (Get-Module TCPK) {
        Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
        $script:TcpkLlmCloudEnabled = $false
    }
}

Describe 'Invoke-TcpkAudit LLM opt-in' {
    It 'exposes -EnableLlm and -AllowCloudLlm' {
        $p = (Get-Command Invoke-TcpkAudit).Parameters
        $p.ContainsKey('EnableLlm')     | Should -BeTrue
        $p.ContainsKey('AllowCloudLlm') | Should -BeTrue
        $p['EnableLlm'].SwitchParameter     | Should -BeTrue
        $p['AllowCloudLlm'].SwitchParameter | Should -BeTrue
    }
}

Describe 'LLM local-only cloud gate' {
    It 'classifies the default (ollama) provider as NOT cloud' {
        $isCloud = & (Get-Module TCPK) { Test-TcpkLlmIsCloud }
        $isCloud | Should -BeFalse
    }
    It 'knows ollama is local and claude/openai/gemini/grok/deepseek/glm are cloud' {
        $r = & (Get-Module TCPK) {
            [pscustomobject]@{
                ollama   = $script:TcpkLlmProviders['ollama'].cloud
                claude   = $script:TcpkLlmProviders['claude'].cloud
                openai   = $script:TcpkLlmProviders['openai'].cloud
                gemini   = $script:TcpkLlmProviders['gemini'].cloud
                grok     = $script:TcpkLlmProviders['grok'].cloud
                deepseek = $script:TcpkLlmProviders['deepseek'].cloud
                glm      = $script:TcpkLlmProviders['glm'].cloud
            }
        }
        $r.ollama   | Should -BeFalse
        $r.claude   | Should -BeTrue
        $r.openai   | Should -BeTrue
        $r.gemini   | Should -BeTrue
        $r.grok     | Should -BeTrue
        $r.deepseek | Should -BeTrue
        # Not optional. GLM is a hosted endpoint, so decompiled IL leaves the machine and
        # the confidentiality gate must apply. cloud=$false here would silently bypass it.
        $r.glm      | Should -BeTrue
    }

    It 'gives every provider a dialect, a baseUrl and a default model' {
        $bad = & (Get-Module TCPK) {
            @($script:TcpkLlmProviders.Keys | Where-Object {
                # 'custom' is bring-your-own: baseUrl/defaultModel are intentionally blank and set
                # via config, so the universal dialect+baseUrl+model invariant does not apply.
                if ($_ -eq 'custom') { return $false }
                $p = $script:TcpkLlmProviders[$_]
                -not $p.dialect -or -not $p.baseUrl -or -not $p.defaultModel
            })
        }
        $bad -join ', ' | Should -BeNullOrEmpty
    }

    It 'offers every provider in BOTH front ends' {
        # A provider that exists in the table but not in a dropdown is unreachable from
        # that UI. Adding one means touching three files, and this is the ratchet that
        # catches the one you forget.
        $root = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
        $names = & (Get-Module TCPK) { @($script:TcpkLlmProviders.Keys) }
        $gui     = [IO.File]::ReadAllText((Join-Path (Split-Path $root -Parent) 'Start-TCPKGui.ps1'))
        $agentic = [IO.File]::ReadAllText((Join-Path $root 'Private\_Agentic.ps1'))
        foreach ($n in $names) {
            # copilot is a proxy preset shown under its own label, not a plain option.
            if ($n -eq 'copilot') { continue }
            $gui     | Should -Match ([regex]::Escape("'$n'")) -Because "WinForms GUI should offer $n"
            $agentic | Should -Match ([regex]::Escape("value=`"$n`"")) -Because "agentic workbench should offer $n"
        }
    }

    It 'lets the config override baseUrl, so a regional endpoint does not need a new preset' {
        # GLM ships the international URL; the mainland-China endpoint differs. The
        # override is why that is a config change rather than a second provider entry.
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Private\_Llm.ps1'))
        $src | Should -Match '\$baseUrl\s*=\s*if \(\$cfg\.baseUrl\)'
    }
}

Describe 'Multi-provider / free-text model wiring' {
    It 'resolves gemini and grok to their OpenAI-compatible chat endpoints with Bearer auth' {
        $res = & (Get-Module TCPK) {
            $out = @{}
            foreach ($prov in 'gemini','grok') {
                Set-TcpkLlmConfig -Provider $prov -Model '' -BaseUrl '' -ApiKey 'sk-test' -Enabled $true | Out-Null
                $script:TcpkLlmCloudEnabled = $true
                $b = Resolve-TcpkLlmBackend
                $out[$prov] = [pscustomobject]@{
                    Dialect = $b.Dialect
                    Chat    = "$($b.BaseUrl)/chat/completions"
                    Auth    = $b.Headers['Authorization']
                }
            }
            # restore safe local default + blank key
            Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
            [pscustomobject]$out
        }
        $res.gemini.Dialect | Should -Be 'openai'
        $res.gemini.Chat    | Should -Be 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions'
        $res.gemini.Auth    | Should -Be 'Bearer sk-test'
        $res.grok.Dialect   | Should -Be 'openai'
        $res.grok.Chat      | Should -Be 'https://api.x.ai/v1/chat/completions'
        $res.grok.Auth      | Should -Be 'Bearer sk-test'
    }

    It 'lets a custom provider point at any OpenAI-compatible endpoint with a free-text model' {
        $res = & (Get-Module TCPK) {
            Set-TcpkLlmConfig -Provider 'custom' -Model 'my-local-model' -BaseUrl 'http://10.0.0.5:8000/v1' -ApiKey 'k' -Enabled $true | Out-Null
            $script:TcpkLlmCloudEnabled = $true
            $b = Resolve-TcpkLlmBackend
            Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
            [pscustomobject]@{ Model = $b.Model; Chat = "$($b.BaseUrl)/chat/completions" }
        }
        $res.Model | Should -Be 'my-local-model'
        $res.Chat  | Should -Be 'http://10.0.0.5:8000/v1/chat/completions'
    }
}

Describe 'Cloud consent is keyed off cloud, not off needsKey' {
    # copilot is the provider where those two diverge: the proxy holds the GitHub auth so
    # no key is typed, but it forwards to GitHub so the target's code does leave the box.
    # Keying the GUI consent off needsKey meant picking copilot never set the gate,
    # Resolve-TcpkLlmBackend threw "is a cloud backend", and the GUI reported
    # Reachable=False having never opened a socket. The proxy log stayed empty, which is
    # what made it look like the proxy was broken.
    It 'copilot is a cloud provider that needs no key' {
        InModuleScope TCPK {
            $p = $script:TcpkLlmProviders['copilot']
            $p.cloud | Should -BeTrue
            $p.needsKey | Should -BeFalse
        }
    }

    It 'refuses copilot until cloud is enabled, even with no key required' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $false
            Set-TcpkLlmConfig -Provider 'copilot' -Model 'gpt-4o' -ApiKey '' -Enabled $true | Out-Null
            { Resolve-TcpkLlmBackend } | Should -Throw -ExpectedMessage '*cloud backend*'
        }
    }

    It 'resolves copilot with NO key once cloud is enabled' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'copilot' -Model 'gpt-4o' -ApiKey '' -Enabled $true | Out-Null
            $b = Resolve-TcpkLlmBackend
            $b.Provider | Should -Be 'copilot'
            $b.BaseUrl | Should -Be 'http://localhost:4141/v1'
            # no key typed, so no Authorization header is sent; the proxy supplies its own
            $b.Headers.ContainsKey('Authorization') | Should -BeFalse
            $script:TcpkLlmCloudEnabled = $false
        }
    }
}

Describe 'Get-TcpkHttpErrorText' {
    It 'returns the exception message when there is no response body' {
        InModuleScope TCPK {
            $rec = $null
            try { throw 'plain failure' } catch { $rec = $_ }
            Get-TcpkHttpErrorText $rec | Should -Match 'plain failure'
        }
    }

    It 'appends an actionable hint when the body names SAML SSO' {
        InModuleScope TCPK {
            $rec = $null
            try { throw 'Resource protected by organization SAML enforcement' } catch { $rec = $_ }
            $t = Get-TcpkHttpErrorText $rec
            $t | Should -Match 'Configure SSO'
            # the raw text must survive alongside the hint, never be replaced by it
            $t | Should -Match 'SAML enforcement'
        }
    }

    It 'does not add the hint to an unrelated failure' {
        InModuleScope TCPK {
            $rec = $null
            try { throw 'connection refused' } catch { $rec = $_ }
            Get-TcpkHttpErrorText $rec | Should -Not -Match 'Configure SSO'
        }
    }
}

Describe 'Test-TcpkLlm carries the reason' {
    It 'returns Error when the backend cannot even be resolved' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $false
            Set-TcpkLlmConfig -Provider 'copilot' -Model 'gpt-4o' -ApiKey '' -Enabled $true | Out-Null
            $r = Test-TcpkLlm -WarningAction SilentlyContinue
            $r.Reachable | Should -BeFalse
            $r.Error | Should -Match 'cloud backend'
        }
    }
}


Describe 'OpenCode presets' {
    # Wire facts these pin (opencode.ai Console docs, and probed 2026-12-02 without a key):
    # chat at {base}/openai/v1/chat/completions with Bearer auth, the model list at
    # {base}/openai/v1/models, pay-as-you-go base /inference and Go base /inference/go.
    # Go answers HTTP 400 MissingSessionID to a request with no x-opencode-session,
    # before it checks the key, so the header is what makes Go reachable at all.
    AfterEach {
        InModuleScope TCPK {
            Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
            $script:TcpkLlmCloudEnabled = $false
        }
    }

    It 'has both plans as cloud, key-required, openai-dialect presets that send a session header' {
        InModuleScope TCPK {
            foreach ($n in 'opencode', 'opencode-go') {
                $p = $script:TcpkLlmProviders[$n]
                $p | Should -Not -BeNullOrEmpty -Because "$n should be a preset"
                $p.dialect       | Should -Be 'openai'
                $p.cloud         | Should -BeTrue -Because 'the gateway is hosted; the IL leaves the machine'
                $p.needsKey      | Should -BeTrue
                $p.sessionHeader | Should -BeTrue
            }
        }
    }

    It 'resolves pay-as-you-go and Go to their own base URLs with Bearer auth, a session id and a TCPK User-Agent' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'opencode' -Model '' -BaseUrl '' -ApiKey 'oc-test' -Enabled $true | Out-Null
            $a = Resolve-TcpkLlmBackend
            Set-TcpkLlmConfig -Provider 'opencode-go' -Model '' -BaseUrl '' -ApiKey 'oc-test' -Enabled $true | Out-Null
            $g = Resolve-TcpkLlmBackend

            "$($a.BaseUrl)/chat/completions" | Should -Be 'https://opencode.ai/inference/openai/v1/chat/completions'
            "$($g.BaseUrl)/chat/completions" | Should -Be 'https://opencode.ai/inference/go/openai/v1/chat/completions'
            "$($a.BaseUrl)/models"           | Should -Be 'https://opencode.ai/inference/openai/v1/models'
            $a.Headers['Authorization'] | Should -Be 'Bearer oc-test'
            $a.Model | Should -Be 'kimi-k3'
            $a.Headers['x-opencode-session'] | Should -Match '^ses_[0-9a-f]{32}$'
            # stable for the process, so the gateway can route and cache consistently
            $g.Headers['x-opencode-session'] | Should -Be $a.Headers['x-opencode-session']
            $a.UserAgent | Should -Match '^TCPK/'
            # PS 5.1 throws if User-Agent is in -Headers; it must travel via -UserAgent
            $a.Headers.ContainsKey('User-Agent') | Should -BeFalse
        }
    }

    It 'sends no OpenCode header or User-Agent override to other providers' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'openai' -Model 'gpt-4o' -BaseUrl '' -ApiKey 'sk-test' -Enabled $true | Out-Null
            $b = Resolve-TcpkLlmBackend
            $b.Headers.ContainsKey('x-opencode-session') | Should -BeFalse
            $b.UserAgent | Should -BeNullOrEmpty
            (Get-TcpkLlmRestArgs -Backend $b).Count | Should -Be 0
        }
    }

    It 'passes the session header and User-Agent on the chat call and the model-list call' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'opencode-go' -Model 'kimi-k3' -BaseUrl '' -ApiKey 'oc-test' -Enabled $true | Out-Null
            Mock Invoke-RestMethod {
                if ($Uri -like '*/models') { return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'kimi-k3' }, [pscustomobject]@{ id = 'glm-5.3' }) } }
                [pscustomobject]@{ choices = @([pscustomobject]@{ message = [pscustomobject]@{ content = 'ok' } }) }
            }
            Invoke-TcpkLlm -System 's' -User 'u' -MaxRetries 0 | Should -Be 'ok'
            @(Get-TcpkLlmModels) | Should -Be @('glm-5.3', 'kimi-k3')
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://opencode.ai/inference/go/openai/v1/chat/completions' -and
                $UserAgent -like 'TCPK/*' -and $Headers['x-opencode-session'] -match '^ses_'
            }
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://opencode.ai/inference/go/openai/v1/models' -and
                $UserAgent -like 'TCPK/*' -and $Headers['x-opencode-session'] -match '^ses_'
            }
        }
    }

    It 'leaves temperature out for GPT-5-and-later and Claude models behind the gateway, keeps it for others' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            $script:bodies = @{}
            Mock Invoke-RestMethod {
                $m = ($Body | ConvertFrom-Json)
                $script:bodies[$m.model] = [bool]$m.PSObject.Properties['temperature']
                [pscustomobject]@{ choices = @([pscustomobject]@{ message = [pscustomobject]@{ content = 'ok' } }) }
            }
            foreach ($model in 'gpt-6-sol', 'gpt-5.5', 'gpt-10-test', 'claude-sonnet-5-5', 'kimi-k3', 'gpt-4o') {
                Set-TcpkLlmConfig -Provider 'opencode' -Model $model -BaseUrl '' -ApiKey 'oc-test' -Enabled $true | Out-Null
                $null = Invoke-TcpkLlm -System 's' -User 'u' -MaxRetries 0
            }
            $script:bodies['gpt-6-sol']         | Should -BeFalse
            $script:bodies['gpt-5.5']           | Should -BeFalse
            $script:bodies['gpt-10-test']       | Should -BeFalse
            $script:bodies['claude-sonnet-5-5'] | Should -BeFalse
            $script:bodies['kimi-k3']           | Should -BeTrue
            $script:bodies['gpt-4o']            | Should -BeTrue
        }
    }
}

Describe 'Switching provider does not carry the old endpoint or key across' {
    AfterEach {
        InModuleScope TCPK {
            Set-TcpkLlmConfig -Provider 'ollama' -Model 'qwen2.5-coder:7b' -BaseUrl '' -ApiKey '' -Enabled $true | Out-Null
            $script:TcpkLlmCloudEnabled = $false
        }
    }

    It 'drops a saved custom baseUrl when the GUI switches to opencode, so the OpenCode key goes to OpenCode' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'custom' -Model 'm' -BaseUrl 'http://10.0.0.5:8000/v1' -ApiKey 'k-old' -Enabled $true | Out-Null
            # exactly what Set-AiConfigFromGui sends: no -BaseUrl
            Set-TcpkLlmConfig -Provider 'opencode' -Model 'kimi-k3' -ApiKey 'oc-test' -Enabled $true | Out-Null
            $b = Resolve-TcpkLlmBackend
            $b.BaseUrl | Should -Be 'https://opencode.ai/inference/openai/v1'
            $b.Headers['Authorization'] | Should -Be 'Bearer oc-test'
        }
    }

    It 'drops the previous key when the web UI switches provider with a blank key box' {
        InModuleScope TCPK {
            $script:TcpkLlmCloudEnabled = $true
            Set-TcpkLlmConfig -Provider 'openai' -Model 'gpt-4o' -ApiKey 'sk-old' -Enabled $true | Out-Null
            # what Set-TcpkWebLlmConfig sends when model, key and baseUrl are blank
            Set-TcpkLlmConfig -Provider 'opencode' -Enabled $true | Out-Null
            { Resolve-TcpkLlmBackend } | Should -Throw '*needs an API key*'
            (Get-TcpkLlmConfig).model | Should -BeNullOrEmpty
        }
    }

    It 'keeps a baseUrl override when the same provider is saved again' {
        InModuleScope TCPK {
            Set-TcpkLlmConfig -Provider 'glm' -Model 'glm-4-plus' -BaseUrl 'https://open.bigmodel.cn/api/paas/v4' -ApiKey 'k' -Enabled $true | Out-Null
            Set-TcpkLlmConfig -Provider 'glm' -Model 'glm-4-plus' -ApiKey 'k' -Enabled $true | Out-Null
            (Get-TcpkLlmConfig).baseUrl | Should -Be 'https://open.bigmodel.cn/api/paas/v4'
        }
    }

    It 'keeps baseUrl when switching to custom, which has no preset URL of its own' {
        InModuleScope TCPK {
            Set-TcpkLlmConfig -Provider 'ollama' -BaseUrl 'http://10.0.0.5:8000/v1' -Enabled $true | Out-Null
            Set-TcpkLlmConfig -Provider 'custom' -Model 'm' -ApiKey 'k' -Enabled $true | Out-Null
            (Get-TcpkLlmConfig).baseUrl | Should -Be 'http://10.0.0.5:8000/v1'
        }
    }
}
