#requires -Version 5.1
# Pester 6: regression tests for three pcap rule defects (audit 2026-12-03, chunk S09).
#   S09#1  -RsaKeyFile. A backslash is an escape inside tshark's quoted UAT string, so a Windows
#          key path never loaded. Windows PowerShell 5.1 also drops the string's quotes, tshark
#          rejects the option, and the leftover it prints on stdout ("C:\") was read as a row
#          by every rule, which made up FTP, Telnet, VNC... findings for host "C:\".
#   S09#8  With TLS keys, decrypted HTTPS dissects as http and was reported as cleartext HTTP.
#          SMTP AUTH on 465 and FTP USER after AUTH TLS had the same fault.
#   S09#13 The Zigbee rules filtered on field names tshark does not have, so they never fired.
#          Once they did, the unsecured NWK Rejoin commands of a secured network must not count.
# Tests that need tshark skip when Wireshark is not installed. The cleartext and Zigbee captures
# are built here; the TLS sessions are embedded (throwaway 1024-bit key, RFC1918 addresses,
# .test hosts). Credentials and tokens are assembled at run time, never written as literals.

BeforeDiscovery {
    $script:hasTshark = [bool](Get-Command tshark -ErrorAction SilentlyContinue) `
        -or (Test-Path 'C:\Program Files\Wireshark\tshark.exe' -ErrorAction SilentlyContinue) `
        -or (Test-Path 'C:\Program Files (x86)\Wireshark\tshark.exe' -ErrorAction SilentlyContinue)
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:tshark = & (Get-Module TCPK) { Get-TcpkTshark }
    $script:dir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-pcapfix-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $script:dir -Force)

    # Classic little-endian pcap: global header, then one record per frame.
    function New-TestPcap {
        param([int]$LinkType, [object[]]$Frames, [string]$Path)
        $ms = New-Object IO.MemoryStream
        $bw = New-Object IO.BinaryWriter($ms)
        $bw.Write([byte[]](0xd4, 0xc3, 0xb2, 0xa1))
        $bw.Write([uint16]2); $bw.Write([uint16]4); $bw.Write([int32]0); $bw.Write([uint32]0)
        $bw.Write([uint32]65535); $bw.Write([uint32]$LinkType)
        $ts = 1700000000
        foreach ($f in $Frames) {
            $b = [byte[]]$f
            $bw.Write([uint32]$ts); $bw.Write([uint32]0); $bw.Write([uint32]$b.Length); $bw.Write([uint32]$b.Length)
            $bw.Write($b)
            $ts++
        }
        $bw.Flush()
        [IO.File]::WriteAllBytes($Path, $ms.ToArray())
    }

    # One Ethernet/IPv4/TCP frame (PSH|ACK) carrying an ASCII payload. tshark does not verify
    # IP or TCP checksums by default, so they stay zero.
    function New-TestTcpFrame {
        param([string]$Src, [string]$Dst, [int]$SPort, [int]$DPort, [string]$Payload)
        $data = [Text.Encoding]::ASCII.GetBytes($Payload)
        $ipLen = 40 + $data.Length
        $eth = [byte[]](2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0)
        $ip = [byte[]](0x45, 0, ($ipLen -shr 8), ($ipLen -band 0xff), 0, 1, 0x40, 0, 64, 6, 0, 0)
        $ip += [Net.IPAddress]::Parse($Src).GetAddressBytes()
        $ip += [Net.IPAddress]::Parse($Dst).GetAddressBytes()
        $tcp = [byte[]](($SPort -shr 8), ($SPort -band 0xff), ($DPort -shr 8), ($DPort -band 0xff),
                        0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0)
        return , [byte[]]($eth + $ip + $tcp + $data)
    }

    function ConvertFrom-TestHex {
        param([string]$Hex)
        $b = New-Object byte[] ($Hex.Length / 2)
        for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
        return , $b
    }

    function ConvertTo-TestB64Url {
        param([string]$Text)
        return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }

    # Run a block with PowerShell's native argument passing forced to Legacy (what Windows
    # PowerShell 5.1 always does), then put the setting back.
    function Invoke-WithLegacyArgs {
        param([scriptblock]$Body)
        $had = Test-Path Variable:\global:PSNativeCommandArgumentPassing
        $old = if ($had) { $global:PSNativeCommandArgumentPassing } else { $null }
        try {
            $global:PSNativeCommandArgumentPassing = 'Legacy'
            & $Body
        } finally {
            if ($had) { $global:PSNativeCommandArgumentPassing = $old }
            else { Remove-Variable -Name PSNativeCommandArgumentPassing -Scope Global -ErrorAction SilentlyContinue }
        }
    }

    # cleartext HTTP on port 80: Basic auth plus a password form, NTLM with a token in the URL,
    # a Bearer JWT, and a Set-Cookie without flags
    $basic = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('user' + ':' + 'pass'))
    $ntlmMsg = [Text.Encoding]::ASCII.GetBytes('NTLMSSP') + [byte[]](0, 1, 0, 0, 0, 7, 0x82, 8, 0xa2) + (New-Object byte[] 24)
    $ntlm = 'NTLM ' + [Convert]::ToBase64String([byte[]]$ntlmMsg)
    $jwt = (ConvertTo-TestB64Url '{"alg":"HS256","typ":"JWT"}') + '.' + (ConvertTo-TestB64Url '{"sub":"test"}') + '.' + (ConvertTo-TestB64Url 'signature-test')
    $crlf = "`r`n"
    $script:httpPcap = Join-Path $script:dir 'http80.pcap'
    New-TestPcap -LinkType 1 -Path $script:httpPcap -Frames @(
        (New-TestTcpFrame '10.2.2.2' '10.1.1.1' 50003 80 ('POST /login HTTP/1.1' + $crlf + 'Host: a.test' + $crlf + 'Authorization: ' + $basic + $crlf + 'Content-Length: 13' + $crlf + $crlf + 'password=pw12')),
        (New-TestTcpFrame '10.2.2.2' '10.1.1.4' 50004 80 ('GET /x?token=abcdefgh HTTP/1.1' + $crlf + 'Host: b.test' + $crlf + 'Authorization: ' + $ntlm + $crlf + $crlf)),
        (New-TestTcpFrame '10.2.2.2' '10.1.1.4' 50005 80 ('GET /y HTTP/1.1' + $crlf + 'Host: b.test' + $crlf + 'Authorization: Bearer ' + $jwt + $crlf + $crlf)),
        (New-TestTcpFrame '10.1.1.4' '10.2.2.2' 80 50005 ('HTTP/1.1 200 OK' + $crlf + 'Set-Cookie: sid=abc' + $crlf + 'Content-Length: 0' + $crlf + $crlf))
    )

    # TLS 1.2 ECDHE session on 2443 (a default tshark TLS port that is not 443), ALPN http/1.1:
    #   GET /api/me?token=... with Basic auth  -> Set-Cookie: sid=abc
    #   GET /x with NTLM                       -> Set-Cookie: sid2=zz; Secure; HttpOnly
    #   GET /y with a Bearer JWT
    $script:tlsPcap = Join-Path $script:dir 'tls-keylog.pcap'
    $tlsB64 = @'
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
PMDOGxDvKs9EvlbT/Yamqyt79OOwoHzWkA==
'@
    [IO.File]::WriteAllBytes($script:tlsPcap, [Convert]::FromBase64String(($tlsB64 -replace '\s', '')))
    $script:keylog = Join-Path $script:dir 'keys.log'
    $klLine = 'CLIENT_' + 'RANDOM ' + '766e4a808238a1b12caea9bbb1557d7e' + '6939219e55a8ce10ae3b66774ef49bb6' + ' ' + 'ebf7acc54f6eaed8caa0d3617d9ef5ecdfa1d884cdfff6c4' + '0b6c1ce49ec0a2c2071f9ccb60c0b4a991e885f9cc048e0d'
    [IO.File]::WriteAllText($script:keylog, $klLine + "`n")

    # TLS 1.2 session with RSA key exchange (AES128-GCM-SHA256) on 443: GET /rsa, Host c.test
    $script:rsaPcap = Join-Path $script:dir 'tls-rsa.pcap'
    $rsaB64 = @'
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
'@
    [IO.File]::WriteAllBytes($script:rsaPcap, [Convert]::FromBase64String(($rsaB64 -replace '\s', '')))
    $keyA = @'
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBANQcDcaUxG+1tM4vQ+VFi3hvlYAVGBfSep6kvnlX0HTHcwFIxGgF
1HcUvype9S6SWBJHoplfRJcMZnsNCEHzBKgo2fkRZGY7+5LdonPv2P9JXVOS+/ikqyo7F1//j0dzLNIG+EebnXZlfj2eblrkPKHj
T4MkbdyS3k8eFhKzsdavAgMBAAECgYB/rRdZtoj72TupdOgApTkL2Nb7zza+eDLZNb912TcgZEJEvqGDICdBOtrLTXd2fh7HehlV
CvSFm7BAV5rl37unyLuzdGqdf4n71+898RHVZQbtJrgeEl7C6B+GXXy0AvL11PC2jgn2rUWSYjBhNUK54p8RDuA8zocCs/hZFsC+
+QJBAO5rImh4bg7QIRFHqEES
'@
    $keyB = @'
NJCKC99Hqxau/sV4eaZsRGom7+Spik0ChxgSRdPsMyNMIBREy0VGVgFP5HeerXwYuksCQQDjwEJ69qN4K8Q6H0aW+zxzD/EXIg2K
RIf6vcREDWLO1THh/oIHL6QaEdAkdZvU7V8qh5UsXP5qixReEFzo/JatAkEAmqbV7+xGf8dT29CefG8ht6xEHTZw7UrgKhmG14Qd
MLpHHA05j9CW7u9Tai8p0LidimhBbpM8UKeRLGK6Z+fmVwJBAIyWVrNe4kPBCI00VzfF+GeylIlKHP+YFDRkxe2YMcEpe3Rczdkv
wGXTTx/idYI30QII1b2f3fDYz4bNJP0xRrUCQHuu6uUjeVQc0ron8EPUoipku3zkW7MI3K5bvL95Swyt7v0P2XtTy4aFQQfRazKh
YNx1eSqaA8Ghsp2zx2J3Ios=
'@
    $keyBody = (($keyA + $keyB) -replace '\s', '')
    $lines = for ($i = 0; $i -lt $keyBody.Length; $i += 64) { $keyBody.Substring($i, [Math]::Min(64, $keyBody.Length - $i)) }
    $script:keyPem = ('-----BEGIN ' + 'PRIVATE KEY-----') + "`n" + ($lines -join "`n") + "`n" + ('-----END ' + 'PRIVATE KEY-----') + "`n"
    $script:keyFile = Join-Path $script:dir 'server.pem'
    [IO.File]::WriteAllText($script:keyFile, $script:keyPem)

    # IEEE 802.15.4 (no FCS) Zigbee frames:
    #   1  NWK data, no NWK security, APS data with no APS security (ZCL On/Off)
    #   2  NWK data with NWK security
    #   3  NWK data without NWK security, APS command with APS security (transport-key style)
    #   4  NWK Rejoin Request command, no NWK security (trust-center rejoin, unsecured by design)
    #   5  NWK Rejoin Response command, no NWK security
    $script:zbPcap = Join-Path $script:dir 'zb.pcap'
    New-TestPcap -LinkType 230 -Path $script:zbPcap -Frames @(
        (ConvertFrom-TestHex '4188013412000001000800000001001e010001060004010101010101'),
        (ConvertFrom-TestHex '4188013412000001000802000001001e022801000000776655443322110000aaaaaaaaaaaaaaaabbbbbbbb'),
        (ConvertFrom-TestHex '4188013412000001000800000001001e03210130010000007766554433221100ccccccccccccccccdddddddd'),
        (ConvertFrom-TestHex '4188013412000001000900000001001e04068e'),
        (ConvertFrom-TestHex '4188013412010000000900010000001e0507010000')
    )

    # Two TLS 1.2 ECDHE sessions:
    #   10.1.1.9:465  implicit TLS SMTP, client sends AUTH LOGIN inside TLS
    #   10.1.1.7:21   explicit FTPS: 220, AUTH TLS and 234 in the clear, then USER inside TLS
    $script:mailPcap = Join-Path $script:dir 'tls-mail.pcap'
    $mailB64 = @'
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
'@
    [IO.File]::WriteAllBytes($script:mailPcap, [Convert]::FromBase64String(($mailB64 -replace '\s', '')))
    $script:mailKeylog = Join-Path $script:dir 'keys-mail.log'
    [IO.File]::WriteAllText($script:mailKeylog, ('CLIENT_' + 'RANDOM ' + '76d2ebb76d3ee1a3356f8bed8ebfce9c' + '0461992ee44f9582475cc085b854c6d9' + ' ' + '9f4832de8bd1ab2f967193101669d8dfd13e1c145b16d116' + '63d86ead03e77b451491769f768336350e5fd93717670710') + "`n" +
        ('CLIENT_' + 'RANDOM ' + 'dd8c7f27603f04a9b6d6cd8cb3cf738d' + '6e172a43401d62833ef061a5b83a34cc' + ' ' + 'e2bc7ae1f649460339c4420ea5e5aaea338b5b7df1d24ccb' + '3cb6a0ca5e2716b9170081b83327267ccf71c5fc306ae0d7') + "`n")

    # the same commands in the clear: SMTP AUTH on 25, FTP USER/PASS on 21
    $script:mailClearPcap = Join-Path $script:dir 'mail-clear.pcap'
    New-TestPcap -LinkType 1 -Path $script:mailClearPcap -Frames @(
        (New-TestTcpFrame '10.2.2.2' '10.1.1.9' 50020 25 ('AUTH ' + 'LOGIN' + $crlf)),
        (New-TestTcpFrame '10.2.2.2' '10.1.1.7' 50021 21 ('USER ' + 'alice' + $crlf)),
        (New-TestTcpFrame '10.2.2.2' '10.1.1.7' 50021 21 ('PASS ' + 'pw' + '12' + $crlf))
    )
}

AfterAll {
    if ($script:dir -and (Test-Path -LiteralPath $script:dir)) { Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'S09#1 - the RSA key option survives Windows paths and Windows PowerShell 5.1' {
    It 'writes backslash, quote, space and control characters in a UAT string as \xNN' {
        InModuleScope TCPK {
            ConvertTo-TcpkUatString ('C:\Program Files\k"ey' + "`t" + '.pem') |
                Should -BeExactly '"C:\x5cProgram\x20Files\x5ck\x22ey\x09.pem"'
            ConvertTo-TcpkUatString '/home/u/k.pem' | Should -BeExactly '"/home/u/k.pem"'
        }
    }

    It 'knows when native arguments go out the legacy way' {
        InModuleScope TCPK {
            Test-TcpkLegacyNativeArgs -PSVersion ([version]'5.1') -Mode $null | Should -BeTrue
            Test-TcpkLegacyNativeArgs -PSVersion ([version]'7.2') -Mode $null | Should -BeTrue
            Test-TcpkLegacyNativeArgs -PSVersion ([version]'7.4') -Mode 'Legacy' | Should -BeTrue
            Test-TcpkLegacyNativeArgs -PSVersion ([version]'7.4') -Mode 'Windows' | Should -BeFalse
            Test-TcpkLegacyNativeArgs -PSVersion ([version]'7.4') -Mode 'Standard' | Should -BeFalse
        }
    }

    It 'escapes embedded quotes the way the Windows argv parser reads them back' {
        InModuleScope TCPK {
            ConvertTo-TcpkLegacyNativeArg 'uat:rsa_keys:"C:\x5ck.pem",""' | Should -BeExactly 'uat:rsa_keys:\"C:\x5ck.pem\",\"\"'
            # backslashes right before a quote double, others stay as they are
            ConvertTo-TcpkLegacyNativeArg 'frame matches "a\.b\\"' | Should -BeExactly 'frame matches \"a\.b\\\\\"'
            ConvertTo-TcpkLegacyNativeArg 'tcp.dstport == 23' | Should -BeExactly 'tcp.dstport == 23'
            # it will be wrapped in quotes, so a trailing backslash must not eat the closing one
            ConvertTo-TcpkLegacyNativeArg 'a b\' | Should -BeExactly 'a b\\'
        }
    }

    It 'decrypts an RSA-key-exchange session when the key path is written with backslashes' -Skip:(-not $script:hasTshark) {
        $keyDir = Join-Path $script:dir 'key dir'
        [void](New-Item -ItemType Directory -Path $keyDir -Force)
        [IO.File]::WriteAllText((Join-Path $keyDir 'k.pem'), $script:keyPem)
        # on Windows this is the native form; pwsh on Linux reads backslashes as separators too
        $keyPath = (Join-Path $keyDir 'k.pem') -replace '/', '\'
        $rows = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:rsaPcap; k = $keyPath } {
            param($t, $p, $k)
            Invoke-TcpkTsharkQuery -Tshark $t -Pcap $p -Filter 'http.request' -Fields @('http.host', 'http.request.uri') -RsaKeyFile $k
        })
        $rows.Count | Should -Be 1
        $rows[0].'http.host' | Should -Be 'c.test'
        $rows[0].'http.request.uri' | Should -Be '/rsa'
    }

    It 'keeps the RSA option and quoted filters intact under legacy argument passing' -Skip:(-not $script:hasTshark) {
        $res = Invoke-WithLegacyArgs {
            InModuleScope TCPK -Parameters @{ t = $script:tshark; r = $script:rsaPcap; h = $script:httpPcap; k = $script:keyFile } {
                param($t, $r, $h, $k)
                @{
                    Rsa  = @(Invoke-TcpkTsharkQuery -Tshark $t -Pcap $r -Filter 'http.request' -Fields @('http.request.uri') -RsaKeyFile $k)
                    Form = @(Invoke-TcpkTsharkQuery -Tshark $t -Pcap $h -Filter 'frame matches "password="' -Fields @('http.host'))
                    Find = @(Get-TcpkPcapFindings -Tshark $t -Pcap $h -RsaKeyFile $k)
                }
            }
        }
        @($res.Rsa).Count | Should -Be 1
        $res.Rsa[0].'http.request.uri' | Should -Be '/rsa'
        @($res.Form).Count | Should -Be 1
        $res.Form[0].'http.host' | Should -Be 'a.test'
        # nothing in this capture is FTP, Telnet, MQTT, LDAP or VNC: those came from tshark's error leftovers
        $ids = @($res.Find | ForEach-Object { $_.RuleId })
        foreach ($bogus in 'pcap.ftp-cleartext-cred', 'pcap.telnet-cleartext', 'pcap.mqtt-cleartext', 'pcap.ldap-cleartext', 'pcap.vnc-cleartext', 'pcap.dns-queries') {
            $ids | Should -Not -Contain $bogus
        }
        $ids | Should -Contain 'pcap.http-basic-cleartext'
    }
}

Describe 'S09#8 - TLS-decrypted HTTP is not reported as cleartext' {
    BeforeAll {
        $script:withKeys = @()
        $script:clear = @()
        if ($script:tshark) {
            $script:withKeys = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:tlsPcap; k = $script:keylog } {
                param($t, $p, $k)
                Get-TcpkPcapFindings -Tshark $t -Pcap $p -KeylogFile $k
            })
            $script:clear = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:httpPcap } {
                param($t, $p)
                Get-TcpkPcapFindings -Tshark $t -Pcap $p
            })
        }
    }

    It 'the keylog really decrypts the session, so the checks below are not vacuous' -Skip:(-not $script:hasTshark) {
        $rows = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:tlsPcap; k = $script:keylog } {
            param($t, $p, $k)
            Invoke-TcpkTsharkQuery -Tshark $t -Pcap $p -Filter 'http.request' -Fields @('http.host', 'http.request.uri') -KeylogFile $k
        })
        $rows.Count | Should -Be 3
    }

    It 'raises no cleartext-transport finding for HTTP that was TLS on the wire' -Skip:(-not $script:hasTshark) {
        $ids = @($script:withKeys | ForEach-Object { $_.RuleId })
        foreach ($r in 'pcap.http-basic-cleartext', 'pcap.cleartext-http', 'pcap.ntlm-http', 'pcap.jwt-cleartext') {
            $ids | Should -Not -Contain $r
        }
    }

    It 'judges cookies on TLS by the TLS layer, not by port 443' -Skip:(-not $script:hasTshark) {
        $ck = @($script:withKeys | Where-Object { $_.RuleId -eq 'pcap.insecure-cookie' })
        # sid2 has Secure and HttpOnly and rode TLS on 2443: nothing to report
        @($ck | Where-Object { $_.Title -match "'sid2'" }).Count | Should -Be 0
        # sid lacks both flags: still reported, but not as set over cleartext HTTP
        $sid = @($ck | Where-Object { $_.Title -match "'sid'" })
        $sid.Count | Should -Be 1
        $sid[0].Title | Should -Not -Match 'cleartext'
        $sid[0].Title | Should -Match 'Secure flag missing'
    }

    It 'keeps a credential name in an HTTPS URL as a lead without the cleartext CWE' -Skip:(-not $script:hasTshark) {
        $u = @($script:withKeys | Where-Object { $_.RuleId -eq 'pcap.secret-in-url' })
        $u.Count | Should -Be 1
        @($u[0].Cwe) | Should -Contain 'CWE-598'
        @($u[0].Cwe) | Should -Not -Contain 'CWE-319'
    }

    It 'still reports the same requests sent as cleartext HTTP' -Skip:(-not $script:hasTshark) {
        $ids = @($script:clear | ForEach-Object { $_.RuleId })
        foreach ($r in 'pcap.http-basic-cleartext', 'pcap.cleartext-http', 'pcap.ntlm-http', 'pcap.jwt-cleartext', 'pcap.secret-in-url') {
            $ids | Should -Contain $r
        }
        $ck = @($script:clear | Where-Object { $_.RuleId -eq 'pcap.insecure-cookie' })
        $ck.Count | Should -Be 1
        $ck[0].Title | Should -Match 'set over cleartext HTTP'
        $u = @($script:clear | Where-Object { $_.RuleId -eq 'pcap.secret-in-url' })
        @($u[0].Cwe) | Should -Contain 'CWE-319'
    }

    It 'does not report SMTP AUTH or FTP USER sent inside TLS as cleartext credentials' -Skip:(-not $script:hasTshark) {
        $res = InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:mailPcap; k = $script:mailKeylog } {
            param($t, $p, $k)
            @{
                # guard: both sessions decrypt, so the check below is not vacuous
                Smtp = @(Invoke-TcpkTsharkQuery -Tshark $t -Pcap $p -Filter 'smtp.req.command == "AUTH"' -Fields @('ip.dst', 'smtp.req.parameter') -KeylogFile $k)
                Ftp  = @(Invoke-TcpkTsharkQuery -Tshark $t -Pcap $p -Filter 'ftp.request.command == "USER"' -Fields @('ip.dst') -KeylogFile $k)
                Find = @(Get-TcpkPcapFindings -Tshark $t -Pcap $p -KeylogFile $k)
            }
        }
        @($res.Smtp).Count | Should -Be 1
        $res.Smtp[0].'smtp.req.parameter' | Should -Be 'LOGIN'
        @($res.Ftp).Count | Should -Be 1
        $res.Ftp[0].'ip.dst' | Should -Be '10.1.1.7'
        $ids = @($res.Find | ForEach-Object { $_.RuleId })
        $ids | Should -Not -Contain 'pcap.smtp-cleartext-auth'
        $ids | Should -Not -Contain 'pcap.ftp-cleartext-cred'
    }

    It 'still reports SMTP AUTH and FTP USER/PASS sent in the clear' -Skip:(-not $script:hasTshark) {
        $f = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:mailClearPcap; k = $script:mailKeylog } {
            param($t, $p, $k)
            # with the keylog loaded too: !tls must not hide frames that never had a TLS layer
            Get-TcpkPcapFindings -Tshark $t -Pcap $p -KeylogFile $k
        })
        $smtp = @($f | Where-Object { $_.RuleId -eq 'pcap.smtp-cleartext-auth' })
        $smtp.Count | Should -Be 1
        $smtp[0].Title | Should -Match '10\.1\.1\.9$'
        $ftp = @($f | Where-Object { $_.RuleId -eq 'pcap.ftp-cleartext-cred' })
        $ftp.Count | Should -Be 1
        $ftp[0].Evidence | Should -Match "user 'alice'"
    }

    It 'does not call RSA-decrypted HTTPS cleartext either' -Skip:(-not $script:hasTshark) {
        $f = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:rsaPcap; k = $script:keyFile } {
            param($t, $p, $k)
            # guard: the key loads and the request is visible
            @(Invoke-TcpkTsharkQuery -Tshark $t -Pcap $p -Filter 'http.request' -Fields @('http.host') -RsaKeyFile $k).Count | Should -Be 1
            Get-TcpkPcapFindings -Tshark $t -Pcap $p -RsaKeyFile $k
        })
        @($f | ForEach-Object { $_.RuleId }) | Should -Not -Contain 'pcap.cleartext-http'
    }
}

Describe 'S09#13 - Zigbee frames without NWK security are reported' {
    BeforeAll {
        $script:zb = @()
        if ($script:tshark) {
            $script:zb = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $script:zbPcap } {
                param($t, $p)
                Get-TcpkZigbeePcapFindings -Tshark $t -Pcap $p
            })
        }
    }

    It 'flags the NWK data frame that carries neither NWK nor APS security' -Skip:(-not $script:hasTshark) {
        $u = @($script:zb | Where-Object { $_.RuleId -eq 'pcap.zigbee-unencrypted' })
        $u.Count | Should -Be 1
        $u[0].Evidence | Should -Match '^sample: frame 1 '
    }

    It 'does not count the NWK-secured frame, the APS-secured transport-key style frame or the rejoin commands' -Skip:(-not $script:hasTshark) {
        $u = @($script:zb | Where-Object { $_.RuleId -eq 'pcap.zigbee-unencrypted' })
        $u.Count | Should -Be 1
        $u[0].Title | Should -Match ': 1 observed$'
    }

    It 'raises nothing for a secured network whose only unsecured NWK frames are rejoin commands' -Skip:(-not $script:hasTshark) {
        $p = Join-Path $script:dir 'zb-rejoin.pcap'
        New-TestPcap -LinkType 230 -Path $p -Frames @(
            (ConvertFrom-TestHex '4188013412000001000802000001001e022801000000776655443322110000aaaaaaaaaaaaaaaabbbbbbbb'),
            (ConvertFrom-TestHex '4188013412000001000900000001001e04068e'),
            (ConvertFrom-TestHex '4188013412010000000900010000001e0507010000')
        )
        $f = @(InModuleScope TCPK -Parameters @{ t = $script:tshark; p = $p } {
            param($t, $p)
            Get-TcpkZigbeePcapFindings -Tshark $t -Pcap $p
        })
        # guard: the rejoin frames dissect as Zigbee NWK
        @($f | Where-Object { $_.RuleId -eq 'pcap.zigbee-summary' })[0].Evidence | Should -Match 'zbee_nwk=3;'
        @($f | ForEach-Object { $_.RuleId }) | Should -Not -Contain 'pcap.zigbee-unencrypted'
    }

    It 'reports measured counts in the summary instead of a fixed zero' -Skip:(-not $script:hasTshark) {
        $s = @($script:zb | Where-Object { $_.RuleId -eq 'pcap.zigbee-summary' })
        $s.Count | Should -Be 1
        $s[0].Evidence | Should -Match 'zbee_nwk=5;'
        $s[0].Evidence | Should -Match 'unencrypted=1;'
        $s[0].Evidence | Should -Match 'wpan-unsecured=5$'
    }
}
