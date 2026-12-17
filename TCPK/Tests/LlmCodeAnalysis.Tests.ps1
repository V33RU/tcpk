#requires -Version 5.1
# Pester 5: Invoke-TcpkLlmCodeAnalysis. Invoke-TcpkLlm is mocked: no model, no network.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    function Set-Ai {
        & (Get-Module TCPK) {
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $true; provider = 'ollama'; model = 'm'; baseUrl = ''; apiKey = ''; temperature = 0.1; timeoutSeconds = 5; redactSecrets = $true }
        }
    }
}

AfterAll { & (Get-Module TCPK) { [void](Get-TcpkLlmConfig -Force) } }

Describe 'Invoke-TcpkLlmCodeAnalysis' {
    BeforeEach { Set-Ai }

    It 'is exported' {
        Get-Command Invoke-TcpkLlmCodeAnalysis -Module TCPK | Should -Not -BeNullOrEmpty
    }

    It 'throws when AI is not enabled' {
        & (Get-Module TCPK) { $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $false } }
        { Invoke-TcpkLlmCodeAnalysis -Code 'x' -Mode explain } | Should -Throw '*not enabled*'
    }

    It 'rejects an unknown mode' {
        { Invoke-TcpkLlmCodeAnalysis -Code 'x' -Mode bogus } | Should -Throw
    }

    It 'throws on empty code' {
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm { 'text' }
            { Invoke-TcpkLlmCodeAnalysis -Code '   ' -Mode explain } | Should -Throw '*no code*'
        }
    }

    It 'sends a mode-specific system prompt and the code as user text' {
        InModuleScope TCPK {
            $script:sys = ''; $script:usr = ''
            Mock Invoke-TcpkLlm { $script:sys = $System; $script:usr = $User; 'ok' }
            Invoke-TcpkLlmCodeAnalysis -Code 'var x = 1;' -Mode vulnscan -MethodName 'CheckLogin' | Should -Be 'ok'
            $script:sys | Should -Match 'security auditor'
            $script:sys | Should -Match 'CWE'
            $script:usr | Should -Match 'CheckLogin'
            $script:usr | Should -Match 'var x = 1;'
        }
    }

    It 'gives each mode its own distinct system prompt' {
        InModuleScope TCPK {
            $seen = @{}
            Mock Invoke-TcpkLlm { $seen[$System] = 1; 'ok' }
            foreach ($m in 'explain', 'vulnscan', 'dataflow', 'deobfuscate', 'attack', 'crypto-audit', 'remediate') {
                Invoke-TcpkLlmCodeAnalysis -Code 'x' -Mode $m | Out-Null
            }
            $seen.Keys.Count | Should -Be 7
        }
    }

    It 'names no third-party security brand and masks secrets' {
        InModuleScope TCPK {
            $script:sys = ''; $script:usr = ''
            Mock Invoke-TcpkLlm { $script:sys = $System; $script:usr = $User; 'ok' }
            Invoke-TcpkLlmCodeAnalysis -Code 'var p = "Password=hunter2abc;Server=x";' -Mode remediate | Out-Null
            $script:sys | Should -Not -Match '(?i)owasp'
            $script:usr | Should -Not -Match 'hunter2abc'
        }
    }

    It 'trims code to the prompt budget' {
        InModuleScope TCPK {
            $script:usr = ''
            Mock Invoke-TcpkLlm { $script:usr = $User; 'ok' }
            $big = 'A' * ((Get-TcpkLlmPromptBudget) + 5000)
            Invoke-TcpkLlmCodeAnalysis -Code $big -Mode explain | Out-Null
            $script:usr | Should -Match '\[cut\]'
        }
    }
}
