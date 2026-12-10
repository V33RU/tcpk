#requires -Version 5.1
# Pester 5: NVD requests that fail in the TLS handshake or the connection, and TLS 1.2 on
# Windows PowerShell 5.1 (_Nvd.ps1, Add-TcpkTls12Protocol in _Osv.ps1).
#   a) a request that fails with no HTTP answer and no timeout is sent once more, after 5 s or
#      the rate-limit gap when that is longer; only a second failure counts, its reason names the
#      inner cause, and a name that still does not resolve marks NVD down as before
#   b) a timeout (5.1 connect timeout included), an HTTP error and an answer that is not a CVE
#      result are not sent again; after two retries in a row failed again, later requests of the
#      run are not retried until NVD answers
#   c) TLS 1.2 is added to the allowed protocols, never replacing them, and SystemDefault is
#      left alone; NVD and the CISA KEV fetch add it before their request
#
# Offline. Invoke-RestMethod and Start-Sleep are mocked. The failures are built in the shapes
# the two runtimes throw: pwsh 7 HttpRequestException ("The SSL connection could not be
# established, see inner exception.") over an AuthenticationException or IOException, and
# Windows PowerShell 5.1 WebException with a Status. NVD answers are minimal CVE API 2.0
# objects; CVE-2099-* ids are synthetic. Enum values are written as numbers (Tls 192, Tls11 768,
# Tls12 3072, SystemDefault 0): the names Tls13 and SystemDefault are missing from older .NET
# Framework builds that run Windows PowerShell 5.1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch { Write-Verbose "System.Net.Http: $($_.Exception.Message)" }
    # The real Add-TcpkTls12Protocol runs in the NVD tests and changes this process-wide value.
    $script:savedProtocol = [Net.ServicePointManager]::SecurityProtocol

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-nvdretry-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    & (Get-Module TCPK) {
        function script:New-TcpkTestNvdFailure {
            param([Parameter(Mandatory)][string]$Kind)
            switch ($Kind) {
                'tls7'    { return New-Object System.Net.Http.HttpRequestException('The SSL connection could not be established, see inner exception. (test)',
                                (New-Object System.Security.Authentication.AuthenticationException('Authentication failed because the remote party sent a TLS alert: ProtocolVersion (test)'))) }
                'tls51'   { return New-Object System.Net.WebException('The underlying connection was closed: An unexpected error occurred on a send. (test)',
                                [System.Net.WebExceptionStatus]::SendFailure) }
                'reset'   { return New-Object System.Net.Http.HttpRequestException('An error occurred while sending the request. (test)',
                                (New-Object System.IO.IOException('Unable to read data from the transport connection: Connection reset by peer. (test)'))) }
                'dns'     { return New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure) }
                'connto51' { return New-Object System.Net.WebException('Unable to connect to the remote server (test)',
                                (New-Object System.Net.Sockets.SocketException([int][System.Net.Sockets.SocketError]::TimedOut)),
                                [System.Net.WebExceptionStatus]::ConnectFailure, $null) }
                'untrusted' { return New-Object System.Net.Http.HttpRequestException('The SSL connection could not be established, see inner exception. (test)',
                                (New-Object System.Security.Authentication.AuthenticationException('The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot (test)'))) }
                'timeout' { return New-Object System.Threading.Tasks.TaskCanceledException('canceled after 25 seconds (test)', (New-Object System.TimeoutException('timeout (test)'))) }
                'http503' { return [Microsoft.PowerShell.Commands.HttpResponseException]::new('Response status code does not indicate success: 503 (test)',
                                [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::ServiceUnavailable)) }
            }
            throw "unknown failure kind $Kind"
        }
        # One CPE per component, sent as-is (no file-name mapping).
        function script:New-TcpkTestNvdComponents {
            param([int]$Count = 1)
            @(1..$Count | ForEach-Object { @{ Name = "test$_.dll"; Version = '1.0.0'; File = "test$_.dll"; Cpe = @('testvendor', "testprod$_") } })
        }
        function script:Reset-TcpkTestNvd {
            $script:TcpkTestNvd = @{ Calls = 0; Uris = (New-Object 'System.Collections.Generic.List[string]')
                                     Sleeps = (New-Object 'System.Collections.Generic.List[int]'); Fail = @{} }
        }
        # The mocked Invoke-RestMethod: throws Fail[call number] when set, else an empty CVE answer.
        function script:Invoke-TcpkTestNvdFake {
            param($Uri)
            $f = $script:TcpkTestNvd
            $f.Calls++
            $f.Uris.Add("$Uri")
            if ($f.Fail.ContainsKey($f.Calls)) {
                $x = $f.Fail[$f.Calls]
                if ($x -is [scriptblock]) { return (& $x) }
                throw $x
            }
            [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
        }
    }
}

AfterAll {
    try { [Net.ServicePointManager]::SecurityProtocol = $script:savedProtocol } catch { Write-Warning "could not restore SecurityProtocol: $($_.Exception.Message)" }
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkOsvSession; Clear-TcpkKevCache }
    & (Get-Module TCPK) {
        foreach ($fn in 'New-TcpkTestNvdFailure', 'New-TcpkTestNvdComponents', 'Reset-TcpkTestNvd', 'Invoke-TcpkTestNvdFake') {
            Remove-Item -LiteralPath "function:$fn" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Name TcpkTestNvd -Scope Script -ErrorAction SilentlyContinue
    }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [IO.Directory]::Delete($script:work, $true) } catch { Write-Warning "could not remove $($script:work): $($_.Exception.Message)" }
    }
}

Describe 'NVD retry and TLS 1.2' {

    BeforeEach {
        $root = Join-Path $script:work ('root-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        InModuleScope TCPK -Parameters @{ root = $root } {
            param($root)
            Set-TcpkWorkRoot -Path $root
            Reset-TcpkOsvSession
            Reset-TcpkCveHostState
            Reset-TcpkTestNvd
        }
    }

    Describe 'a) a TLS or connection failure is sent once more' {

        It 'answers on the second try (<Label>): one retry after 5 s, nothing counted as failed' -ForEach @(
            @{ Label = 'pwsh 7 SSL connection could not be established'; Kind = 'tls7' }
            @{ Label = 'Windows PowerShell 5.1 send failure'; Kind = 'tls51' }
            @{ Label = 'connection reset'; Kind = 'reset' }
            @{ Label = 'name not resolved'; Kind = 'dns' }
        ) {
            $r = InModuleScope TCPK -Parameters @{ Kind = $Kind } {
                param($Kind)
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure $Kind
                $w = $null
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 1) -ApiKey 'test' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Sleeps = @($script:TcpkTestNvd.Sleeps); Lookup = $lk
                                   Down = (Get-TcpkCveHostDown -Name 'nvd'); Warn = (@($w) -join ' ') }
            }
            $r.Calls | Should -Be 2
            $r.Sleeps | Should -Be @(5)
            $r.Lookup.NvdQueried | Should -Be 1
            $r.Lookup.NvdFailures | Should -Be 0
            $r.Down | Should -Be ''
            $r.Warn | Should -BeNullOrEmpty
        }

        It 'without an API key the retry waits the 6 s rate-limit gap instead' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'tls7'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 1) -ApiKey '' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Sleeps = @($script:TcpkTestNvd.Sleeps)
                                   Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures }
            }
            $r.Calls | Should -Be 2
            $r.Sleeps | Should -Be @(6)
            $r.Failures | Should -Be 0
        }

        It 'fails twice: the CPE is failed once, the reason says it was sent twice, and the next CPE is still sent' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'tls7'
                $script:TcpkTestNvd.Fail[2] = New-TcpkTestNvdFailure 'tls7'
                $w = $null
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 2) -ApiKey 'test' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Uris = @($script:TcpkTestNvd.Uris); Sleeps = @($script:TcpkTestNvd.Sleeps)
                                   Lookup = $lk; Reasons = ($lk.Reasons -join ' '); Down = (Get-TcpkCveHostDown -Name 'nvd'); Warn = (@($w) -join ' ') }
            }
            $r.Calls | Should -Be 3
            $r.Uris[0] | Should -Be $r.Uris[1] -Because 'the retry is the same request'
            $r.Uris[2] | Should -Match 'testprod2'
            $r.Sleeps | Should -Be @(5, 1) -Because 'the retry wait, then the rate-limit gap before the next CPE'
            $r.Lookup.NvdQueried | Should -Be 2
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Reasons | Should -Match ([regex]::Escape('The SSL connection could not be established'))
            $r.Reasons | Should -Match ([regex]::Escape('(failed again when sent once more 5 s later)'))
            $r.Reasons | Should -Match ([regex]::Escape('(Authentication failed because the remote party sent a TLS alert: ProtocolVersion (test))')) -Because 'the inner exception names the cause'
            $r.Warn | Should -Match 'testprod1@1.0.0 failed'
            $r.Down | Should -Be '' -Because 'a TLS failure is not a connection-level failure: it loses this CPE only'
        }

        It 'a name that still does not resolve marks NVD down, and the later CPEs are not sent' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'dns'
                $script:TcpkTestNvd.Fail[2] = New-TcpkTestNvdFailure 'dns'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 3) -ApiKey 'test' -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Lookup = $lk; Reasons = ($lk.Reasons -join ' ')
                                   Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 2 -Because 'one request and its retry; CPEs 2 and 3 are not sent'
            $r.Down | Should -Match 'could not be resolved'
            $r.Lookup.NvdFailures | Should -Be 3
            $r.Reasons | Should -Match 'not sent after an NVD connection failure or timeout earlier in this run'
        }

        It 'a later page that fails is sent once more too, and every page is read' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $f = $script:TcpkTestNvd
                $f.Fail[1] = { [pscustomobject]@{ totalResults = 2; vulnerabilities = @([pscustomobject]@{ cve = [pscustomobject]@{ id = 'CVE-2099-0001'; configurations = @() } }) } }
                $f.Fail[2] = New-TcpkTestNvdFailure 'reset'
                $f.Fail[3] = { [pscustomobject]@{ totalResults = 2; vulnerabilities = @([pscustomobject]@{ cve = [pscustomobject]@{ id = 'CVE-2099-0002'; configurations = @() } }) } }
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 1) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $f.Calls; Uris = @($f.Uris); Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures }
            }
            $r.Calls | Should -Be 3
            $r.Uris[1] | Should -Match 'startIndex=1'
            $r.Uris[2] | Should -Be $r.Uris[1]
            $r.Failures | Should -Be 0
        }
    }

    Describe 'b) not sent again' {

        It 'a Windows PowerShell 5.1 connect timeout (ConnectFailure over SocketException TimedOut): it already waited' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'connto51'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 2) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Sleeps = @($script:TcpkTestNvd.Sleeps); Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 1
            $r.Sleeps | Should -Not -Contain 5
            $r.Down | Should -Match 'Unable to connect' -Because 'a connect failure still marks NVD down at once'
        }

        It 'after two retries in a row failed again, the later CPEs are not retried' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                foreach ($i in 1..6) { $script:TcpkTestNvd.Fail[$i] = New-TcpkTestNvdFailure 'untrusted' }
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 4) -ApiKey 'test' -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Sleeps = @($script:TcpkTestNvd.Sleeps); Lookup = $lk
                                   Reasons = @($lk.Reasons); Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 6 -Because 'CPEs 1 and 2 are sent twice, CPEs 3 and 4 once'
            $r.Sleeps | Should -Be @(5, 1, 5, 1, 1)
            $r.Lookup.NvdFailures | Should -Be 4
            ($r.Reasons -match 'testprod3@1.0.0') | Should -Match ([regex]::Escape('(not sent again: the last 2 retries in this run failed too)'))
            ($r.Reasons -match 'testprod3@1.0.0') | Should -Match 'UntrustedRoot'
            $r.Down | Should -Be ''
        }

        It 'an NVD answer starts retrying again' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                # CPE 1: fail, fail. CPE 2: fail, fail. CPE 3: fails, not retried. CPE 4: answers.
                # CPE 5: fails, retried (the answer reset the count), answers.
                foreach ($i in 1..5) { $script:TcpkTestNvd.Fail[$i] = New-TcpkTestNvdFailure 'reset' }
                $script:TcpkTestNvd.Fail[7] = New-TcpkTestNvdFailure 'reset'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 5) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Uris = @($script:TcpkTestNvd.Uris)
                                   Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures }
            }
            $r.Calls | Should -Be 8
            $r.Uris[7] | Should -Be $r.Uris[6]
            $r.Uris[7] | Should -Match 'testprod5'
            $r.Failures | Should -Be 3
        }

        It 'a timeout: it already waited -TimeoutSec' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'timeout'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 2) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Sleeps = @($script:TcpkTestNvd.Sleeps); Down = (Get-TcpkCveHostDown -Name 'nvd') }
            }
            $r.Calls | Should -Be 1 -Because 'a timeout before NVD answered still stops the run as before'
            $r.Sleeps | Should -Not -Contain 5
            $r.Down | Should -Match 'canceled after 25 seconds'
        }

        It 'an HTTP error: NVD answered' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = New-TcpkTestNvdFailure 'http503'
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 2) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Uris = @($script:TcpkTestNvd.Uris); Sleeps = @($script:TcpkTestNvd.Sleeps)
                                   Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures }
            }
            $r.Calls | Should -Be 2
            $r.Uris[1] | Should -Match 'testprod2'
            $r.Sleeps | Should -Be @(1)
            $r.Failures | Should -Be 1
        }

        It 'an answer that is not a CVE result (a proxy page)' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkTestNvdFake -Uri $Uri }
                Mock Start-Sleep { $script:TcpkTestNvd.Sleeps.Add([int]$Seconds) }
                Mock Add-TcpkScanSkip { }
                $script:TcpkTestNvd.Fail[1] = { '<html><body>proxy login (test)</body></html>' }
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 1) -ApiKey 'test' -WarningAction SilentlyContinue)
                [pscustomobject]@{ Calls = $script:TcpkTestNvd.Calls; Failures = (Get-TcpkCveLookupSummary -Requested $true).NvdFailures }
            }
            $r.Calls | Should -Be 1
            $r.Failures | Should -Be 1
        }
    }

    Describe 'c) TLS 1.2 for Windows PowerShell 5.1' {

        It 'the failure text names the innermost cause, as pwsh 7 nests it three deep' {
            $t = InModuleScope TCPK {
                # The chain pwsh 7.7 throws for a certificate from an untrusted root.
                $x = New-Object System.Net.Http.HttpRequestException('The SSL connection could not be established, see inner exception.',
                    (New-Object System.Security.Authentication.AuthenticationException('Authentication failed, see inner exception.',
                        (New-Object System.Security.Authentication.AuthenticationException('The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot')))))
                Get-TcpkNvdFailureText $x
            }
            $t | Should -Be 'The SSL connection could not be established, see inner exception. (The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot)'
        }

        It 'is added to a protocol set without it, and the others are kept' {
            $r = InModuleScope TCPK {
                $saved = [Net.ServicePointManager]::SecurityProtocol
                try {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](192 -bor 768)
                    Add-TcpkTls12Protocol
                    [int][Net.ServicePointManager]::SecurityProtocol
                } finally { [Net.ServicePointManager]::SecurityProtocol = $saved }
            }
            $r | Should -Be (192 -bor 768 -bor 3072)
        }

        It 'leaves SystemDefault (0) alone, so the OS can still pick TLS 1.3' {
            $r = InModuleScope TCPK {
                $saved = [Net.ServicePointManager]::SecurityProtocol
                try {
                    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]0 }
                    catch { return 'unsupported' }   # .NET Framework before 4.7 has no SystemDefault
                    Add-TcpkTls12Protocol
                    [int][Net.ServicePointManager]::SecurityProtocol
                } finally { [Net.ServicePointManager]::SecurityProtocol = $saved }
            }
            if ("$r" -eq 'unsupported') { Set-ItResult -Skipped -Because 'this .NET does not accept SystemDefault (0)'; return }
            $r | Should -Be 0
        }

        It 'leaves a set that already has TLS 1.2 alone' {
            $r = InModuleScope TCPK {
                $saved = [Net.ServicePointManager]::SecurityProtocol
                try {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](768 -bor 3072)
                    Add-TcpkTls12Protocol
                    [int][Net.ServicePointManager]::SecurityProtocol
                } finally { [Net.ServicePointManager]::SecurityProtocol = $saved }
            }
            $r | Should -Be (768 -bor 3072)
        }

        It 'NVD, the CISA KEV fetch and the npm audit add it before their request' {
            $r = InModuleScope TCPK {
                $script:TcpkTestSeq = New-Object 'System.Collections.Generic.List[string]'
                Mock Add-TcpkTls12Protocol { $script:TcpkTestSeq.Add('tls') }
                Mock Invoke-RestMethod {
                    if ("$Uri" -like '*cisa.gov*') {
                        $script:TcpkTestSeq.Add('kev')
                        return [pscustomobject]@{ vulnerabilities = @([pscustomobject]@{ cveID = 'CVE-2099-0003' }) }
                    }
                    $script:TcpkTestSeq.Add('nvd')
                    [pscustomobject]@{ totalResults = 0; vulnerabilities = @() }
                }
                Mock Start-Sleep { }
                Clear-TcpkKevCache
                $null = @(Get-TcpkNvdMatches -Components (New-TcpkTestNvdComponents 1) -ApiKey 'test')
                $kev = Get-TcpkKevSet -Force
                Clear-TcpkKevCache
                [pscustomobject]@{ Seq = @($script:TcpkTestSeq); Kev = $kev.Contains('CVE-2099-0003')
                                   Npm = ((Get-Command Get-TcpkAsarNpmAudit -ErrorAction SilentlyContinue).ScriptBlock.ToString() -match 'Add-TcpkTls12Protocol')
                                   NpmReplace = ((Get-Command Get-TcpkAsarNpmAudit -ErrorAction SilentlyContinue).ScriptBlock.ToString() -match 'SecurityProtocol\s*=') }
            }
            $r.Seq | Should -Be @('tls', 'nvd', 'tls', 'kev')
            $r.Kev | Should -BeTrue
            $r.Npm | Should -BeTrue
            $r.NpmReplace | Should -BeFalse -Because 'the npm audit used to replace the protocol set with TLS 1.2 only'
        }
    }
}
