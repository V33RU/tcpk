#requires -Version 5.1
# Pester 5: explain, narrative and query over findings. Invoke-TcpkLlm is mocked: no model, no network.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    function Set-Ai([string]$Url = '') {
        & (Get-Module TCPK) { param($u)
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $true; provider = 'ollama'; model = 'm'; baseUrl = $u; apiKey = ''; temperature = 0.1; timeoutSeconds = 5; redactSecrets = $true }
        } $Url
    }
    function New-Rows([int]$Count) {
        1..$Count | ForEach-Object { @{ Severity = @('INFO', 'CRITICAL')[$_ % 2]; RuleId = "rule.$_."; Title = 'T' * 150; File = "C:\App\$_.dll"; Confidence = 'Inferred' } }
    }
}

AfterAll { & (Get-Module TCPK) { [void](Get-TcpkLlmConfig -Force) } }

Describe 'Finding AI commands' {
    BeforeEach { Set-Ai }

    It 'are exported' {
        foreach ($n in 'Invoke-TcpkLlmDeobfuscate', 'Invoke-TcpkLlmExplain', 'Invoke-TcpkLlmNarrative', 'Invoke-TcpkLlmQuery', 'Invoke-TcpkLlmRemediate', 'Invoke-TcpkLlmSummary', 'Invoke-TcpkLlmTriage') { Get-Command $n -Module TCPK | Should -Not -BeNullOrEmpty }
    }

    It 'masks <Text>' -ForEach @(
        @{ Text = '"password": "hunter2abc"' }, @{ Text = '<add key="DbPassword" value="hunter2abc"/>' }
        @{ Text = 'Password=hunter2abc;Server=x' }, @{ Text = 'https://bob:hunter2abc@host/x' }, @{ Text = 'sk-hunter2abchunter2abc' }
    ) {
        InModuleScope TCPK -Parameters @{ Text = $Text } { Protect-TcpkLlmText $Text | Should -Not -Match 'hunter2abc' }
    }

    It 'keeps registry paths and public key tokens' {
        InModuleScope TCPK {
            foreach ($t in 'missing key=HKLM\Software\App', 'PublicKeyToken=b77a5c561934e089') { Protect-TcpkLlmText $t | Should -BeExactly $t }
        }
    }

    It 'explain and narrative send masked evidence' {
        InModuleScope TCPK {
            $script:sent = @()
            Mock Invoke-TcpkLlm { $script:sent += $User; 'text' }
            $f = @{ Title = 'Config secret'; Evidence = 'password=hunter2abc' }
            Invoke-TcpkLlmExplain -Finding $f | Should -Be 'text'
            Invoke-TcpkLlmNarrative -Finding $f | Should -Be 'text'
            $script:sent.Count | Should -Be 2
            $script:sent | ForEach-Object { $_ | Should -Match 'Config secret'; $_ | Should -Not -Match 'hunter2abc' }
        }
    }
}

Describe 'Invoke-TcpkLlmQuery coverage' {

    It 'uses one request when the findings fit' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 5) } {
            Mock Invoke-TcpkLlm { 'answer' }
            Invoke-TcpkLlmQuery -Question q -Findings $Rows | Should -Match 'Read all 5 findings; answered from 5\.'
            Should -Invoke Invoke-TcpkLlm -Times 1 -Exactly
        }
    }

    It 'shows every finding to the model and answers from the selected ones' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 200) } {
            $script:seen = ''; $script:final = ''
            Mock Invoke-TcpkLlm {
                if ($AsJson) { $script:seen += $User; return [pscustomobject]@{ ids = @(1, '2') } }
                $script:final = $User; 'answer'
            }
            Invoke-TcpkLlmQuery -Question q -Findings $Rows | Should -Match 'Read all 200 findings; answered from 2\.'
            foreach ($r in $Rows) { $script:seen.Contains($r.RuleId) | Should -BeTrue }
            $script:final | Should -Match '200 findings: CRITICAL 100, HIGH 0, MEDIUM 0, LOW 0, INFO 100'
        }
    }

    It 'says so when the relevant findings do not all fit, most severe first' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 200) } {
            $script:final = ''
            Mock Invoke-TcpkLlm { if ($AsJson) { return $null }; $script:final = $User; 'answer' }
            Invoke-TcpkLlmQuery -Question q -Findings $Rows | Should -Match '200 looked relevant but only the \d+ most severe fit'
            $script:final | Should -Not -Match '\[INFO\]'
        }
    }

    It 'sends the repeated folder once as ~ and restores it in the answer' {
        Set-Ai
        InModuleScope TCPK {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'see ~\a.dll' }
            $rows = 'a', 'b' | ForEach-Object { @{ Severity = 'LOW'; RuleId = 'r'; Title = 't'; File = "C:\Program Files\App\$_.dll"; Confidence = 'x' } }
            Invoke-TcpkLlmQuery -Question q -Findings $rows | Should -Match ([regex]::Escape('see C:\Program Files\App\a.dll'))
            $script:final | Should -Match ([regex]::Escape('| ~\a.dll |'))
            $script:final | Should -Not -Match 'Program Files'
        }
    }

    It 'sends larger requests to a remote model' {
        Set-Ai 'https://models.example.test/v1'
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 200) } {
            Mock Invoke-TcpkLlm { 'answer' }
            [void](Invoke-TcpkLlmQuery -Question q -Findings $Rows)
            Should -Invoke Invoke-TcpkLlm -Times 1 -Exactly
        }
    }
}

Describe 'Invoke-TcpkLlmSummary coverage' {

    It 'throws when AI is not enabled' {
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 3) } {
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $false }
            { Invoke-TcpkLlmSummary -Findings $Rows } | Should -Throw '*not enabled*'
        }
    }

    It 'uses one request when the findings fit and reports the count read and used' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 5) } {
            Mock Invoke-TcpkLlm { 'summary' }
            Invoke-TcpkLlmSummary -Findings $Rows | Should -Match 'Read all 5 findings; summarized from 5\.'
            Should -Invoke Invoke-TcpkLlm -Times 1 -Exactly
        }
    }

    It 'anchors the totals line on the real severity counts' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 10) } {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'summary' }
            [void](Invoke-TcpkLlmSummary -Findings $Rows)
            $script:final | Should -Match '10 findings: CRITICAL 5, HIGH 0, MEDIUM 0, LOW 0, INFO 5'
        }
    }

    It 'makes the totals header equal the sum of the severity buckets when a severity is off-list' {
        Set-Ai
        InModuleScope TCPK {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'summary' }
            $rows = @(
                @{ Severity = 'WEIRD'; RuleId = 'r1'; Title = 't'; File = 'C:\App\a.dll'; Confidence = 'x' }
                @{ Severity = 'CRITICAL'; RuleId = 'r2'; Title = 't2'; File = 'C:\App\b.dll'; Confidence = 'y' }
            )
            [void](Invoke-TcpkLlmSummary -Findings $rows)
            $line = ($script:final -split "`n")[0]
            if ($line -notmatch '(\d+) findings:') { throw "no totals header: $line" }
            $header = [int]$Matches[1]
            $sum = ([regex]::Matches($line, '[A-Z]+ (\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Sum).Sum
            $header | Should -Be 2
            $sum | Should -Be $header
        }
    }

    It 'keeps the most severe that fit on a local model and says the rest were not read' {
        Set-Ai
        InModuleScope TCPK -Parameters @{ Rows = (New-Rows 200) } {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'summary' }
            Invoke-TcpkLlmSummary -Findings $Rows | Should -Match 'only the \d+ most severe fit, so the rest were not read'
            $script:final | Should -Not -Match '\[INFO\]'
        }
    }

    It 'masks a secret in a finding before it reaches the model' {
        Set-Ai
        InModuleScope TCPK {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'summary' }
            $rows = @(@{ Severity = 'CRITICAL'; RuleId = 'r'; Title = 'password=hunter2abc'; File = 'C:\App\x.dll'; Confidence = 'Proven' })
            [void](Invoke-TcpkLlmSummary -Findings $rows)
            $script:final | Should -Not -Match 'hunter2abc'
        }
    }

    It 'sends the repeated folder once as ~ and restores it in the answer' {
        Set-Ai
        InModuleScope TCPK {
            $script:final = ''
            Mock Invoke-TcpkLlm { $script:final = $User; 'see ~\a.dll' }
            $rows = 'a', 'b' | ForEach-Object { @{ Severity = 'LOW'; RuleId = 'r'; Title = 't'; File = "C:\Program Files\App\$_.dll"; Confidence = 'x' } }
            Invoke-TcpkLlmSummary -Findings $rows | Should -Match ([regex]::Escape('see C:\Program Files\App\a.dll'))
            $script:final | Should -Not -Match 'Program Files'
        }
    }
}

Describe 'Invoke-TcpkLlmDeobfuscate coverage' {

    It 'throws when AI is not enabled' {
        InModuleScope TCPK {
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $false }
            { Invoke-TcpkLlmDeobfuscate -Code 'abc' } | Should -Throw '*not enabled*'
        }
    }

    It 'sends the snippet with the deobfuscation sections and masks secrets in it' {
        Set-Ai
        InModuleScope TCPK {
            $script:sys = ''; $script:usr = ''
            Mock Invoke-TcpkLlm { $script:sys = $System; $script:usr = $User; 'hints' }
            Invoke-TcpkLlmDeobfuscate -Code 'var s = "password=hunter2abc";' | Should -Be 'hints'
            Should -Invoke Invoke-TcpkLlm -Times 1 -Exactly
            $script:sys | Should -Match 'TECHNIQUE'
            $script:sys | Should -Match 'MANUAL STEPS'
            $script:usr | Should -Match 'OBFUSCATED CODE:'
            $script:usr | Should -Not -Match 'hunter2abc'
        }
    }

    It 'reads a finding and sends its masked evidence' {
        Set-Ai
        InModuleScope TCPK {
            $script:usr = ''
            Mock Invoke-TcpkLlm { $script:usr = $User; 'hints' }
            $f = @{ Title = 'Packed assembly'; Evidence = 'token=hunter2abc' }
            Invoke-TcpkLlmDeobfuscate -Finding $f | Should -Be 'hints'
            $script:usr | Should -Match 'Packed assembly'
            $script:usr | Should -Not -Match 'hunter2abc'
        }
    }

    It 'throws on an empty snippet' {
        Set-Ai
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm { 'hints' }
            { Invoke-TcpkLlmDeobfuscate -Code '   ' } | Should -Throw '*no code*'
            Should -Invoke Invoke-TcpkLlm -Times 0 -Exactly
        }
    }

    It 'trims a snippet longer than the budget' {
        Set-Ai
        InModuleScope TCPK {
            $script:usr = ''
            Mock Invoke-TcpkLlm { $script:usr = $User; 'hints' }
            [void](Invoke-TcpkLlmDeobfuscate -Code ('A' * ((Get-TcpkLlmPromptBudget) + 500)))
            $script:usr | Should -Match '\[cut\]'
        }
    }
}

Describe 'Invoke-TcpkLlmRemediate coverage' {

    It 'throws when AI is not enabled' {
        InModuleScope TCPK {
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $false }
            { Invoke-TcpkLlmRemediate -Finding @{ Title = 'x' } } | Should -Throw '*not enabled*'
        }
    }

    It 'sends the finding with the remediation sections and the CWE, and masks secrets' {
        Set-Ai
        InModuleScope TCPK {
            $script:sys = ''; $script:usr = ''
            Mock Invoke-TcpkLlm { $script:sys = $System; $script:usr = $User; 'advice' }
            $f = @{ Title = 'Hardcoded key'; RuleId = 'secret.literal'; Severity = 'HIGH'; Cwe = 'CWE-798'; Evidence = 'apiKey=hunter2abc' }
            Invoke-TcpkLlmRemediate -Finding $f | Should -Be 'advice'
            Should -Invoke Invoke-TcpkLlm -Times 1 -Exactly
            $script:sys | Should -Match 'WHAT TO FIX'
            $script:sys | Should -Match 'SECURE PATTERN'
            $script:usr | Should -Match 'CWE-798'
            $script:usr | Should -Match 'Hardcoded key'
            $script:usr | Should -Not -Match 'hunter2abc'
        }
    }

    It 'does not name a security organisation in its instructions' {
        Set-Ai
        InModuleScope TCPK {
            $script:sys = ''
            Mock Invoke-TcpkLlm { $script:sys = $System; 'advice' }
            [void](Invoke-TcpkLlmRemediate -Finding @{ Title = 'x'; Cwe = 'CWE-89' })
            $script:sys | Should -Not -Match '(?i)owasp|sans|nist|mitre'
        }
    }
}

Describe 'Invoke-TcpkLlmTriage coverage' {

    It 'throws when AI is not enabled' {
        InModuleScope TCPK {
            $script:TcpkLlmConfig = [pscustomobject]@{ enabled = $false }
            { Invoke-TcpkLlmTriage -Findings @(@{ Confidence = 'Inferred'; RuleId = 'r'; Title = 't' }) } | Should -Throw '*not enabled*'
        }
    }

    It 'triages only Inferred/Unverified leads and returns a row each' {
        Set-Ai
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm {
                $res = foreach ($m in [regex]::Matches($User, '(?m)^(\d+)\.([^\r\n]*)')) {
                    $id = [int]$m.Groups[1].Value
                    $dismiss = $m.Groups[2].Value -match 'NOISE'
                    [pscustomobject]@{ id = $id; decision = $(if ($dismiss) { 'dismiss' } else { 'keep' }); confidence = 80; reason = "row $id" }
                }
                [pscustomobject]@{ results = $res }
            }
            $find = @(
                @{ Confidence = 'Inferred';      RuleId = 'dllsearch.x'; Severity = 'HIGH';   Title = 'lead one';    File = 'a.dll'; Evidence = 'e1' }
                @{ Confidence = 'Unverified';    RuleId = 'scheme.y';    Severity = 'MEDIUM'; Title = 'lead NOISE';  File = 'b.exe'; Evidence = 'e2' }
                @{ Confidence = 'Confirmed (IL)';RuleId = 'crypto.z';    Severity = 'HIGH';   Title = 'proven';      File = 'c.dll'; Evidence = 'e3' }
            )
            $r = @(Invoke-TcpkLlmTriage -Findings $find)
            $r.Count | Should -Be 2
            ($r | Where-Object { $_.RuleId -eq 'crypto.z' }) | Should -BeNullOrEmpty
            ($r | Where-Object { $_.RuleId -eq 'dllsearch.x' }).Decision | Should -Be 'keep'
            ($r | Where-Object { $_.RuleId -eq 'scheme.y' }).Decision | Should -Be 'dismiss'
            ($r | Where-Object { $_.RuleId -eq 'dllsearch.x' }).Confidence | Should -Be 80
        }
    }

    It 'returns empty when there are no leads' {
        Set-Ai
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm { throw 'should not be called' }
            @(Invoke-TcpkLlmTriage -Findings @(@{ Confidence = 'Confirmed (IL)'; RuleId = 'r'; Title = 't' })).Count | Should -Be 0
            Should -Invoke Invoke-TcpkLlm -Times 0 -Exactly
        }
    }

    It 'keeps every lead by default when the batch call fails' {
        Set-Ai
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm { throw 'backend down' }
            $r = @(Invoke-TcpkLlmTriage -Findings @(
                @{ Confidence = 'Inferred'; RuleId = 'pe-imports.a'; Severity = 'LOW'; Title = 't1'; File = 'x.dll'; Evidence = 'e' }
                @{ Confidence = 'Inferred'; RuleId = 'devcomm.b';    Severity = 'LOW'; Title = 't2'; File = 'y.dll'; Evidence = 'e' }
            ))
            $r.Count | Should -Be 2
            ($r | ForEach-Object { $_.Decision }) | Should -Not -Contain 'dismiss'
            ($r[0].Reason) | Should -Match 'triage unavailable'
        }
    }

    It 'keeps a lead the model omits from the results' {
        Set-Ai
        InModuleScope TCPK {
            Mock Invoke-TcpkLlm { [pscustomobject]@{ results = @([pscustomobject]@{ id = 0; decision = 'dismiss'; confidence = 90; reason = 'fp' }) } }
            $r = @(Invoke-TcpkLlmTriage -Findings @(
                @{ Confidence = 'Inferred'; RuleId = 'callsites.a'; Severity = 'LOW'; Title = 't1'; File = 'x.dll'; Evidence = 'e' }
                @{ Confidence = 'Inferred'; RuleId = 'callsites.b'; Severity = 'LOW'; Title = 't2'; File = 'y.dll'; Evidence = 'e' }
            ))
            $r[0].Decision | Should -Be 'dismiss'
            $r[1].Decision | Should -Be 'keep'
            $r[1].Reason | Should -Match 'triage unavailable'
        }
    }

    It 'splits into multiple batches when the rows exceed the budget' {
        Set-Ai
        InModuleScope TCPK {
            Mock Get-TcpkLlmPromptBudget { 90 }
            Mock Invoke-TcpkLlm {
                $res = foreach ($m in [regex]::Matches($User, '(?m)^(\d+)\.([^\r\n]*)')) {
                    $id = [int]$m.Groups[1].Value
                    $dismiss = $m.Groups[2].Value -match 'NOISE'
                    [pscustomobject]@{ id = $id; decision = $(if ($dismiss) { 'dismiss' } else { 'keep' }); confidence = 80; reason = "row $id" }
                }
                [pscustomobject]@{ results = $res }
            }
            $find = 1..4 | ForEach-Object { @{ Confidence = 'Inferred'; RuleId = "fam$_.rule"; Severity = 'HIGH'; Title = ('T' * 60); File = "f$_.dll"; Evidence = 'e' } }
            $r = @(Invoke-TcpkLlmTriage -Findings $find)
            $r.Count | Should -Be 4
            ($r | Where-Object { $_.RuleId -eq 'fam1.rule' }).Decision | Should -Be 'keep'
            Should -Invoke Invoke-TcpkLlm -Times 2 -Because 'rows over the budget must split into more than one batch'
        }
    }

    It 'masks a secret in a lead before it is sent' {
        Set-Ai
        InModuleScope TCPK {
            $script:usr = ''
            Mock Invoke-TcpkLlm { $script:usr = $User; [pscustomobject]@{ results = @() } }
            [void](Invoke-TcpkLlmTriage -Findings @(@{ Confidence = 'Inferred'; RuleId = 'secret.x'; Severity = 'HIGH'; Title = 'k'; File = 'x.dll'; Evidence = 'password=hunter2abc' }))
            $script:usr | Should -Not -Match 'hunter2abc'
        }
    }
}

Describe 'Secrets in code sent to a model' {

    BeforeAll {
        $script:Dll = Join-Path $TestDrive 'MaskFixture.dll'
        $src = 'public class MaskFixture { public string password; public string Who; public void Run() { password = "S3cr3tV4lue"; Who = "plainvalue"; System.Diagnostics.Process.Start("tool.exe"); } public bool Check(string password) { return password == "S3cr3tV4lue"; } public bool Reversed(string password) { return "S3cr3tV4lue" == password; } public string Password { get; set; } public bool Property() { return Password == "S3cr3tV4lue"; } public bool Mode(string mode) { return mode == "plainvalue"; } }'
        # Windows PowerShell compiles it: that gives a plain .NET Framework DLL in both editions.
        $cmd = "`$ProgressPreference = 'SilentlyContinue'; Add-Type -TypeDefinition '$src' -OutputAssembly '$($script:Dll)'"
        & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd)))
        function Mock-Send {
            Mock Invoke-RestMethod -ModuleName TCPK {
                if ($Body) { & (Get-Module TCPK) { param($b) $script:SentBodies += $b } $Body }
                [pscustomobject]@{ choices = @([pscustomobject]@{ message = [pscustomobject]@{ content = '{"verdict":"uncertain"}' } }) }
            }
            & (Get-Module TCPK) { $script:SentBodies = @() }
        }
        function Get-Sent { (& (Get-Module TCPK) { $script:SentBodies }) -join "`n" }
    }
    BeforeEach { Set-Ai; Mock-Send }
    AfterAll { & (Get-Module TCPK) { Clear-TcpkCecilCache } }

    It 'are masked in the scan-time judgment' {
        $f = & (Get-Module TCPK) { param($d) New-TcpkFinding -Module static -RuleId 'callsites.command-execution' -Severity HIGH -Title t -File $d -Confidence 'Inferred' } $script:Dll
        [void]($f | Invoke-TcpkLlmCodeJudgment -Votes 1)
        Get-Sent | Should -Match 'tool\.exe'
        Get-Sent | Should -Match 'plainvalue'
        Get-Sent | Should -Not -Match 'S3cr3tV4lue'
    }

    It 'are masked in the workbench review of <_>' -ForEach 'Run', 'Check', 'Reversed', 'Property' {
        $r = & (Get-Module TCPK) { param($d, $m) Get-TcpkAgentReview -Dll $d -Method "MaskFixture::$m" } $script:Dll $_
        $r.error | Should -BeNullOrEmpty
        Get-Sent | Should -Match 'MaskFixture'
        Get-Sent | Should -Not -Match 'S3cr3tV4lue'
    }

    It 'keeps an ordinary compared string, and names arguments only for the model' {
        $r = & (Get-Module TCPK) { param($d) Get-TcpkAgentReview -Dll $d -Method 'MaskFixture::Mode' } $script:Dll
        $r.il | Should -Match 'ldarg\.1 mode'
        Get-Sent | Should -Match 'plainvalue'
        $plain = & (Get-Module TCPK) { param($d) (Get-TcpkMethodIl -DllPath $d -SymbolHint '^Mode$').Il } $script:Dll
        $plain | Should -Match '(?m)ldarg\.1\s*$'
    }

    It 'are masked when the saved settings have no redactSecrets, and kept only when it is false' {
        InModuleScope TCPK {
            $script:TcpkLlmConfig.PSObject.Properties.Remove('redactSecrets')
            Protect-TcpkLlmText 'password=hunter2abc' | Should -Not -Match 'hunter2abc'
            $script:TcpkLlmConfig | Add-Member redactSecrets $false -Force
            Protect-TcpkLlmText 'password=hunter2abc' | Should -Match 'hunter2abc'
        }
    }

    It 'masks <Case>' -ForEach @(
        @{ Case = 'a dictionary value'; Text = "ldstr password`nldstr S3cr3tV4lue`ncallvirt System.Void D::Add(System.String,System.String)" }
        @{ Case = 'a header value'; Text = "ldstr Authorization`nldstr S3cr3tV4lue`ncallvirt System.Void H::Add(System.String,System.String)" }
        @{ Case = 'a pin field'; Text = "ldstr S3cr3tV4lue`nstfld System.String App.X::userPin" }
        @{ Case = 'a connection string field'; Text = "ldstr S3cr3tV4lue`nstsfld System.String App.X::connString" }
        @{ Case = 'a login call'; Text = "ldstr sa`nldstr S3cr3tV4lue`nldc.i4.1`ncall System.Void App.Db::Login(System.String,System.String,System.Boolean)" }
        @{ Case = 'a SAS signature'; Text = 'https://x.blob.core.windows.net/c?sv=2020&sig=S3cr3tV4lue%3D' }
        @{ Case = 'a sentence'; Text = 'The default password is S3cr3tV4lue' }
    ) {
        InModuleScope TCPK -Parameters @{ Text = $Text } {
            $r = Protect-TcpkLlmText $Text
            $r | Should -Not -Match 'S3cr3tV4lue'
            $r | Should -Match '<REDACTED>'
        }
    }

    It 'masks JSON values by their property name and keeps the rest as it was' {
        InModuleScope TCPK {
            $j = '{"a":"password=S3cr3tV4lue;\"q\"","Password":"S3cr3tV4lue","when":"2026-01-02T03:04:05","n":[5,true,null],"path":"C:\\token.dll"}'
            $r = Protect-TcpkLlmJson $j
            $r | Should -Not -Match 'S3cr3tV4lue'
            $r | Should -Match ([regex]::Escape('"when":"2026-01-02T03:04:05","n":[5,true,null],"path":"C:\\token.dll"}'))
            ($r | ConvertFrom-Json).Password | Should -Be '<REDACTED>'
        }
    }

    It 'leaves code and prose alone: <_>' -ForEach @(
        'MD token : 0x06000123', 'HasPrivateKey=True', 'The password is stored in cleartext', 'the key is 1024 bit'
        "ldstr S`nstfld System.Object App.X::spinner", "ldstr Enter password`nldstr OK`ncall System.Void App.X::Show(System.String,System.String)"
        'call System.Threading.CancellationToken System.Threading.CancellationToken::get_None()'
        "ldstr cmd.exe`nnewobj System.Void System.Diagnostics.ProcessStartInfo::.ctor(System.String)"
        "ldc.i4.1`nret", 'TLS bypass: callback returns true'
    ) {
        InModuleScope TCPK -Parameters @{ Text = $_ } { Protect-TcpkLlmText $Text | Should -BeExactly $Text }
    }
}
