#requires -Version 5.1
# Pester 5: which NVD cpeMatch entries Get-TcpkNvdMatches turns into matches (_Nvd.ps1), and how
# the OSV query names a failed advisory record or a failed list request (_Osv.ps1).
#   a) OpenSSL letter releases sort after their number (1.0.1 < 1.0.1f < 1.0.1g < 1.0.2,
#      1.1.1z < 1.1.1za), pre-release tags sort before the release, plain numbers as before
#   b) a vulnerable=true cpeMatch with no bounds that names the shipped version is a hit
#   c) a vulnerable=false cpeMatch (the platform node of an AND configuration) is never a hit
#   d) end to end on trimmed captured NVD responses for OpenSSL 1.0.1f, 1.0.2k, 1.1.1f, 1.1.1w, 3.3.0
#   e) the OpenSSL banner keeps a two-letter release (1.1.1za)
#   f) an advisory record GET that fails is named: one warning, a session reason, a scan skip
#   g) a component answered from the saved list names why the list request failed
#   h) an NVD answer that is not a CVE API result (HTML, JSON without vulnerabilities) is a failed query
#   i) advisory records not sent after OSV went down are counted with the failed records
#   j) an NVD match with no fixed release says so instead of "(fixed in )"
#
# Offline. Invoke-RestMethod is mocked in every test that reaches it. The NVD fixtures below are
# trimmed copies of live NVD CVE API 2.0 cpeName responses saved on 2026-12-02 under
# ~/tcpk/cve-nomiss-2026-12-02 (source file and its sha256 next to each). Trimming kept, per
# record: id, vulnStatus, the first 100 characters of the English description, the first CVSS
# v3.1 / v3.0 severity and score, and each configuration holding an openssl:openssl entry; in
# those, the openssl entries with a version bound, the '*' entries, the entries naming the
# shipped version or a neighbour, and up to two entries of the other product of an AND
# configuration. Values are copied unchanged. OSV advisory ids are synthetic TEST-OSV-* ids.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-nvdmatch-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    # Trimmed NVD cpeName responses (see the header for the trimming rule).
    $script:NvdFx = @{}
    # cpeName openssl 1.0.1f: find-matching/nvd-openssl-1.0.1f.json sha256 3438cb7a0c43ddf0f7a8a98798da4b179cc3cbff465434575abf713d08e4ed42
    $script:NvdFx['101f'] = @'
{"totalResults":6,"vulnerabilities":[{"cve":{"id":"CVE-2014-0160","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before 1.0.1g do not properly handle Heart"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.1","versionEndExcluding":"1.0.1g"}]}]}]}},{"cve":{"id":"CVE-2014-0224","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h does not properly restrict proc"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.4,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionEndExcluding":"0.9.8za"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.0","versionEndExcluding":"1.0.0m"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.1","versionEndExcluding":"1.0.1h"}]}]}]}},{"cve":{"id":"CVE-2014-3566","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"The SSL protocol 3.0, as used in OpenSSL through 1.0.1i and other products, uses nondeterministic CB"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":3.4,"baseSeverity":"LOW"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1e:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1g:*:*:*:*:*:*:*"}]}]}]}},{"cve":{"id":"CVE-2016-0800","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"The SSLv2 protocol, as used in OpenSSL before 1.0.1s and 1.0.2 before 1.0.2g and other products, req"}],"metrics":{"cvssMetricV30":[{"cvssData":{"baseScore":5.9,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1e:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.1g:*:*:*:*:*:*:*"}]}]}]}},{"cve":{"id":"CVE-2020-7041","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"An issue was discovered in openfortivpn 1.11.0 when used with OpenSSL 1.0.2 or later. tunnel.c misha"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},"configurations":[{"operator":"AND","nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openfortivpn_project:openfortivpn:*:*:*:*:*:*:*:*","versionEndExcluding":"1.12.0"}]},{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionEndIncluding":"1.0.2"}]}]}]}},{"cve":{"id":"CVE-2020-7043","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"An issue was discovered in openfortivpn 1.11.0 when used with OpenSSL before 1.0.2. tunnel.c mishand"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.1,"baseSeverity":"CRITICAL"}}]},"configurations":[{"operator":"AND","nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openfortivpn_project:openfortivpn:*:*:*:*:*:*:*:*","versionEndExcluding":"1.12.0"}]},{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionEndExcluding":"1.0.2"}]}]}]}}]}
'@
    # cpeName openssl 1.0.2k: find-limits/nvd-cpe-openssl-1.0.2k.json sha256 5d43f2d68ddd1b3b313b2e79825636b5cbec12ee21689d386cfc50bef31fad75
    $script:NvdFx['102k'] = @'
{"totalResults":4,"vulnerabilities":[{"cve":{"id":"CVE-2017-3735","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"While parsing an IPAddressFamily extension in an X.509 certificate, it is possible to do a one-byte "}],"metrics":{"cvssMetricV30":[{"cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.2j:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.2l:*:*:*:*:*:*:*"}]}]}]}},{"cve":{"id":"CVE-2022-0778","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"The BN_mod_sqrt() function, which computes a modular square root, contains a bug that can cause it t"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zd"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.0","versionEndExcluding":"1.1.1n"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.2"}]}]}]}},{"cve":{"id":"CVE-2023-0286","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"There is a type confusion vulnerability relating to X.400 address processing\ninside an X.509 General"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.4,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zg"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1t"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.8"}]}]}]}},{"cve":{"id":"CVE-2009-3765","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"mutt_ssl.c in mutt 1.5.19 and 1.5.20, when OpenSSL is used, does not properly handle a '\\0' characte"}],"metrics":{},"configurations":[{"operator":"AND","nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mutt:mutt:1.5.19:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:mutt:mutt:1.5.20:*:*:*:*:*:*:*"}]},{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}]}]}]}}]}
'@
    # cpeName openssl 1.1.1f: find-matching/nvd-openssl-1.1.1f.json sha256 4ac53278c42c86387753913c6fa7a690949b9160bc90d367453c18b7eea354a6
    $script:NvdFx['111f'] = @'
{"totalResults":4,"vulnerabilities":[{"cve":{"id":"CVE-2021-3449","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"An OpenSSL TLS server may crash if sent a maliciously crafted renegotiation ClientHello message from"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.9,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1k"}]}]}]}},{"cve":{"id":"CVE-2022-0778","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"The BN_mod_sqrt() function, which computes a modular square root, contains a bug that can cause it t"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zd"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.0","versionEndExcluding":"1.1.1n"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.2"}]}]}]}},{"cve":{"id":"CVE-2023-0286","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"There is a type confusion vulnerability relating to X.400 address processing\ninside an X.509 General"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.4,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zg"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1t"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.8"}]}]}]}},{"cve":{"id":"CVE-2023-3817","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"Issue summary: Checking excessively long DH keys or parameters may be very slow.\n\nImpact summary: Ap"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.10"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.2"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.1.1e:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.1.1f:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.1.1g:*:*:*:*:*:*:*"}]}]}]}}]}
'@
    # cpeName openssl 1.1.1w: find-matching/nvd-openssl-1.1.1w.json sha256 0f6bb9cb4671cff8a5529227fabda8aab3edee44ea73519fa018350b340d1c2f
    $script:NvdFx['111w'] = @'
{"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2024-5535","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Issue summary: Calling the OpenSSL API function SSL_select_next_proto with an\nempty supported client"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.1,"baseSeverity":"CRITICAL"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zk"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1za"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.15"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.7"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.2.0","versionEndExcluding":"3.2.3"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.3.0","versionEndExcluding":"3.3.2"}]}]}]}},{"cve":{"id":"CVE-2023-5678","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"Issue summary: Generating excessively long X9.42 DH keys or checking\nexcessively long X9.42 DH keys "}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zj"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1x"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.13"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.5"}]}]}]}},{"cve":{"id":"CVE-2024-9143","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Issue summary: Use of the low-level GF(2^m) elliptic curve APIs with untrusted\nexplicit values for t"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.8,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zl"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1zb"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.16"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.8"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.2.0","versionEndExcluding":"3.2.4"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.3.0","versionEndExcluding":"3.3.3"}]}]}]}}]}
'@
    # cpeName openssl 3.3.0: find-matching/nvd-openssl-3.3.0.json sha256 b0b36f20b36648b09d84dc3cdfbbbc7afb883bec1b846e6305a18d169a5f2fee
    $script:NvdFx['330'] = @'
{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-4741","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Issue summary: Calling the OpenSSL API function SSL_free_buffers may cause\nmemory to be accessed tha"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1y"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.14"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.6"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.2.0","versionEndExcluding":"3.2.2"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:3.3.0:*:*:*:*:*:*:*"}]}]}]}},{"cve":{"id":"CVE-2024-4603","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Issue summary: Checking excessively long DSA keys or parameters may be very\nslow.\n\nImpact summary: A"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.14"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.6"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.2.0","versionEndExcluding":"3.2.2"},{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.3.0","versionEndExcluding":"3.3.1"}]}]}]}}]}
'@

    # Get-TcpkNvdMatches for one OpenSSL version over a saved response. Returns the matches and
    # the CVE lookup summary of that call.
    function Get-NvdmMatches([string]$Json, [string]$Version) {
        InModuleScope TCPK -Parameters @{ body = $Json; ver = $Version } {
            param($body, $ver)
            $script:TcpkNvdmBody = $body
            Mock Invoke-RestMethod { $script:TcpkNvdmBody | ConvertFrom-Json }
            Mock Start-Sleep { }
            Mock Add-TcpkScanSkip { }
            Reset-TcpkOsvSession
            $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'libcrypto.dll'; Version = $ver; File = 'libcrypto.dll'; Cpe = @('openssl', 'openssl') }) -ApiKey 'test' -WarningAction SilentlyContinue)
            [pscustomobject]@{ Matches = $m; Lookup = (Get-TcpkCveLookupSummary -Requested $true) }
        }
    }
    # Test-TcpkNvdInRange for one cpeMatch given as a hashtable.
    function Test-NvdmRange([string]$Shipped, [hashtable]$Match) {
        InModuleScope TCPK -Parameters @{ s = $Shipped; m = ([pscustomobject]$Match) } {
            param($s, $m)
            [bool](Test-TcpkNvdInRange -Shipped $s -CpeMatch $m)
        }
    }

    # Fake OSV (POST /v1/querybatch, GET /v1/vulns/{id}), in module scope so the mocks reach it.
    & (Get-Module TCPK) {
        function script:Reset-TcpkNvdmOsvFake {
            $script:TcpkNvdmOsv = @{
                Lists       = @{}    # 'eco|name|version' -> List of @{ id; modified }
                Records     = @{}    # advisory id -> record
                Posts       = (New-Object 'System.Collections.Generic.List[string]')
                Gets        = (New-Object 'System.Collections.Generic.List[string]')
                FailPost    = $null  # thrown on POST when set
                FailPostEco = ''     # when set, FailPost applies only to a POST for this ecosystem
                FailGetIds  = @{}    # advisory id -> thrown on the GET of that id
                EmptyGetIds = @{}    # advisory id -> the GET answers with no body
            }
        }
        function script:Add-TcpkNvdmOsvAdvisory {
            param([string]$Name, [string]$Version, [string]$Id, [string]$Ecosystem = 'npm')
            $f = $script:TcpkNvdmOsv
            $k = "$Ecosystem|$($Name.ToLowerInvariant())|$Version"
            if (-not $f.Lists.ContainsKey($k)) { $f.Lists[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $f.Lists[$k].Add(@{ id = $Id; modified = '2026-11-01T10:00:00Z' })
            $f.Records[$Id] = [pscustomobject]@{
                id = $Id; modified = '2026-11-01T10:00:00Z'; aliases = @()
                summary = "Synthetic test advisory $Id"
                database_specific = [pscustomobject]@{ severity = 'HIGH' }
                affected = @([pscustomobject]@{
                    package = [pscustomobject]@{ name = $Name; ecosystem = $Ecosystem }
                    ranges  = @([pscustomobject]@{ type = 'SEMVER'; events = @(
                        [pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '99.0.0' }) }) })
                references = @()
            }
        }
        function script:Invoke-TcpkNvdmOsvFake {
            param($Method, $Uri, $Body)
            $f = $script:TcpkNvdmOsv
            if ("$Method" -eq 'Post') {
                $f.Posts.Add("$Body")
                $q = @(($Body | ConvertFrom-Json).queries)
                if ($null -ne $f.FailPost -and (-not $f.FailPostEco -or "$($q[0].package.ecosystem)" -eq $f.FailPostEco)) { throw $f.FailPost }
                $res = @(foreach ($x in $q) {
                    $k = "$($x.package.ecosystem)|$("$($x.package.name)".ToLowerInvariant())|$($x.version)"
                    $all = @()
                    if ($f.Lists.ContainsKey($k)) { $all = $f.Lists[$k].ToArray() }
                    [pscustomobject]@{ vulns = @($all | ForEach-Object { [pscustomobject]@{ id = $_.id; modified = $_.modified } }) }
                })
                return [pscustomobject]@{ results = $res }
            }
            $id = ("$Uri" -split '/')[-1]
            $f.Gets.Add($id)
            if ($f.FailGetIds.ContainsKey($id)) { throw $f.FailGetIds[$id] }
            if ($f.EmptyGetIds.ContainsKey($id)) { return $null }
            if ($f.Records.ContainsKey($id)) { return $f.Records[$id] }
            throw "HTTP 404 (test): $id"
        }
    }
}

AfterAll {
    InModuleScope TCPK { Set-TcpkWorkRoot -Path ''; Reset-TcpkOsvSession }
    & (Get-Module TCPK) {
        foreach ($fn in 'Reset-TcpkNvdmOsvFake', 'Add-TcpkNvdmOsvAdvisory', 'Invoke-TcpkNvdmOsvFake') {
            Remove-Item -LiteralPath "function:$fn" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Name TcpkNvdmOsv, TcpkNvdmBody, TcpkNvdmSkips -Scope Script -ErrorAction SilentlyContinue
    }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [IO.Directory]::Delete($script:work, $true) } catch { Write-Warning "could not remove $($script:work): $($_.Exception.Message)" }
    }
}

Describe 'NVD cpeMatch filtering and OSV gap wording' {

    BeforeEach {
        $script:root = Join-Path $script:work ([guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $script:root -Force | Out-Null
        InModuleScope TCPK -Parameters @{ root = $script:root } {
            param($root)
            Set-TcpkWorkRoot -Path $root
            Reset-TcpkOsvSession
            Reset-TcpkNvdmOsvFake
            $script:TcpkNvdmSkips = New-Object 'System.Collections.Generic.List[string]'
        }
        # Nothing in this file may reach the network.
        Mock Invoke-RestMethod -ModuleName TCPK { throw 'network must not be used (test)' }
        Mock Invoke-WebRequest -ModuleName TCPK { throw 'network must not be used (test)' }
    }

    AfterEach {
        InModuleScope TCPK { Set-TcpkWorkRoot -Path '' }
    }

    Describe 'a) range order' {

        It 'Heartbleed CVE-2014-0160 [1.0.1, 1.0.1g) holds 1.0.1f' {
            $cm = @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*'; versionStartIncluding = '1.0.1'; versionEndExcluding = '1.0.1g' }
            Test-NvdmRange '1.0.1f' $cm | Should -BeTrue
            Test-NvdmRange '1.0.1a' $cm | Should -BeTrue
            Test-NvdmRange '1.0.1'  $cm | Should -BeTrue
            Test-NvdmRange '1.0.1g' $cm | Should -BeFalse
            Test-NvdmRange '1.0.2'  $cm | Should -BeFalse
            Test-NvdmRange '1.0.0t' $cm | Should -BeFalse
        }

        It '<Low> sorts before <High>' -TestCases @(
            @{ Low = '1.1.1f'; High = '1.1.1k' }
            @{ Low = '1.0.1f'; High = '1.0.1g' }
            @{ Low = '1.0.2u'; High = '1.0.2za' }
            @{ Low = '1.1.1';  High = '1.1.1a' }
            @{ Low = '1.1.1w'; High = '1.1.1za' }
            @{ Low = '1.1.1z'; High = '1.1.1za' }
            @{ Low = '1.1.1za'; High = '1.1.1zb' }
            @{ Low = '1.0.2k'; High = '1.0.2zh' }
        ) {
            Test-NvdmRange $Low  @{ versionEndExcluding = $High } | Should -BeTrue
            Test-NvdmRange $High @{ versionEndExcluding = $Low }  | Should -BeFalse
            Test-NvdmRange $High @{ versionStartIncluding = $Low; versionEndIncluding = $High } | Should -BeTrue
            Test-NvdmRange $Low  @{ versionStartExcluding = $Low; versionEndIncluding = $High } | Should -BeFalse
        }

        It 'a letter release past an inclusive end bound is outside (1.0.2zz is not <= 1.0.2n)' {
            Test-NvdmRange '1.0.2zz' @{ versionStartIncluding = '1.0.2'; versionEndIncluding = '1.0.2n' } | Should -BeFalse
            Test-NvdmRange '1.0.2n'  @{ versionStartIncluding = '1.0.2'; versionEndIncluding = '1.0.2n' } | Should -BeTrue
        }

        It 'a pre-release sorts before its release' {
            Test-NvdmRange '1.0.0-rc1'  @{ versionEndExcluding = '1.0.0' } | Should -BeTrue
            Test-NvdmRange '3.12.0b1'   @{ versionEndExcluding = '3.12.0' } | Should -BeTrue
            Test-NvdmRange '1.0.0-beta' @{ versionStartIncluding = '1.0.0'; versionEndExcluding = '2.0.0' } | Should -BeFalse
            Test-NvdmRange '1.0.0-beta.2' @{ versionEndExcluding = '1.0.0-beta.11' } | Should -BeTrue
        }

        It 'guard (unchanged): a release is not below its own pre-release, nor an OpenSSL release below itself' {
            Test-NvdmRange '1.0.0'  @{ versionEndExcluding = '1.0.0-rc1' } | Should -BeFalse
            Test-NvdmRange '1.1.1f' @{ versionEndExcluding = '1.1.1f' } | Should -BeFalse
            Test-NvdmRange '1.1.1w' @{ versionEndExcluding = '3.0.0' } | Should -BeTrue
        }

        It 'guard (unchanged): plain numeric versions keep their order' {
            Test-NvdmRange '3.0.8'  @{ versionEndExcluding = '3.0.21' } | Should -BeTrue
            Test-NvdmRange '3.0.21' @{ versionEndExcluding = '3.0.8' }  | Should -BeFalse
            Test-NvdmRange '1.2.13' @{ versionEndExcluding = '1.2.13.1' } | Should -BeTrue
            Test-NvdmRange '1.2.13' @{ versionEndIncluding = '1.2.13.0' } | Should -BeTrue
            Test-NvdmRange '152.0.7977.130' @{ versionEndExcluding = '152.0.7977.99' } | Should -BeFalse
            Test-NvdmRange '1.2.3-4' @{ versionStartExcluding = '1.2.3'; versionEndExcluding = '1.2.4' } | Should -BeTrue
            Test-NvdmRange '3.0.21' @{ versionStartIncluding = '1.1.1' } | Should -BeFalse -Because 'a start bound alone is still dropped'
        }
    }

    Describe 'b) a cpeMatch naming the shipped version' {

        It 'CVE-2024-4741 lists the 3.3 line only as ...:openssl:3.3.0, and OpenSSL 3.3.0 gets it' {
            $r = Get-NvdmMatches $script:NvdFx['330'] '3.3.0'
            $ids = @($r.Matches | ForEach-Object { $_.Cve } | Sort-Object)
            $ids | Should -Be @('CVE-2024-4603', 'CVE-2024-4741')
            $m = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2024-4741' })[0]
            $m.FixedVersion | Should -Be '' -Because 'an exact-version entry names no fixed release'
            $m.Severity | Should -Be 'CRITICAL'
            @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2024-4603' })[0].FixedVersion | Should -Be '3.3.1'
            $r.Lookup.State | Should -Be 'complete'
        }

        It 'guard: the exact 3.3.0 entry does not match 3.3.1, and wildcard or pre-release entries stay dropped' {
            Test-NvdmRange '3.3.1' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:3.3.0:*:*:*:*:*:*:*' } | Should -BeFalse
            Test-NvdmRange '3.0.21' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*' } | Should -BeFalse
            Test-NvdmRange '3.0.21' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:-:*:*:*:*:*:*:*' } | Should -BeFalse
            Test-NvdmRange '1.1.1' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:1.1.1:pre1:*:*:*:*:*:*' } | Should -BeFalse
            Test-NvdmRange '16.10.3' @{ vulnerable = $true; criteria = 'cpe:2.3:o:ricon:s9922l_firmware:16.10.3\(3794\):*:*:*:*:*:*:*' } | Should -BeFalse
        }

        It 'an exact entry with update - is the plain release' {
            Test-NvdmRange '1.0.2' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:1.0.2:-:*:*:*:*:*:*' } | Should -BeTrue
            Test-NvdmRange '1.0.2k' @{ vulnerable = $true; criteria = 'cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*' } | Should -BeTrue
        }
    }

    Describe 'c) vulnerable=false entries' {

        It 'CVE-2020-7041 / CVE-2020-7043 (openfortivpn AND openssl platform) do not make OpenSSL 1.0.1f affected' {
            $r = Get-NvdmMatches $script:NvdFx['101f'] '1.0.1f'
            $ids = @($r.Matches | ForEach-Object { $_.Cve })
            $ids | Should -Not -Contain 'CVE-2020-7041'
            $ids | Should -Not -Contain 'CVE-2020-7043'
        }

        It 'guard: the same record with the openssl entry vulnerable=true gives one row with FixedVersion 1.0.2' {
            $j = $script:NvdFx['101f'] | ConvertFrom-Json
            $v = @($j.vulnerabilities | Where-Object { $_.cve.id -eq 'CVE-2020-7043' })[0]
            foreach ($n in @($v.cve.configurations[0].nodes)) { foreach ($cm in @($n.cpeMatch)) {
                if ($cm.criteria -match ':openssl:openssl:') { $cm.vulnerable = $true }
            }}
            $body = [pscustomobject]@{ totalResults = 1; vulnerabilities = @($v) } | ConvertTo-Json -Depth 20 -Compress
            $r = Get-NvdmMatches $body '1.0.1f'
            @($r.Matches).Count | Should -Be 1
            $r.Matches[0].Cve | Should -Be 'CVE-2020-7043'
            $r.Matches[0].FixedVersion | Should -Be '1.0.2'
        }

        It 'guard: an entry with no vulnerable field still counts' {
            Test-NvdmRange '1.0.1f' @{ criteria = 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*'; versionEndExcluding = '1.0.2' } | Should -BeTrue
        }
    }

    Describe 'd) trimmed captured NVD responses, end to end' {

        It 'OpenSSL <Version>: <Expect>' -TestCases @(
            @{ Tag = '101f'; Version = '1.0.1f'; Expect = 'CVE-2014-0160=1.0.1g CVE-2014-0224=1.0.1h CVE-2014-3566= CVE-2016-0800=' }
            @{ Tag = '102k'; Version = '1.0.2k'; Expect = 'CVE-2017-3735= CVE-2022-0778=1.0.2zd CVE-2023-0286=1.0.2zg' }
            @{ Tag = '111f'; Version = '1.1.1f'; Expect = 'CVE-2021-3449=1.1.1k CVE-2022-0778=1.1.1n CVE-2023-0286=1.1.1t CVE-2023-3817=' }
            @{ Tag = '111w'; Version = '1.1.1w'; Expect = 'CVE-2023-5678=1.1.1x CVE-2024-5535=1.1.1za CVE-2024-9143=1.1.1zb' }
            @{ Tag = '330';  Version = '3.3.0';  Expect = 'CVE-2024-4603=3.3.1 CVE-2024-4741=' }
        ) {
            $r = Get-NvdmMatches $script:NvdFx[$Tag] $Version
            $got = @($r.Matches | Sort-Object Cve | ForEach-Object { "$($_.Cve)=$($_.FixedVersion)" }) -join ' '
            $got | Should -Be $Expect
            $r.Lookup.State | Should -Be 'complete'
            $r.Lookup.NvdQueried | Should -Be 1
        }

        It 'Heartbleed keeps its NVD severity' {
            $r = Get-NvdmMatches $script:NvdFx['101f'] '1.0.1f'
            @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2014-0160' })[0].Severity | Should -Be 'HIGH'
        }
    }

    Describe 'e) OpenSSL version banner' {

        It 'reads <Expect> from "<Banner>"' -TestCases @(
            @{ Banner = 'OpenSSL 1.1.1za  (test banner)'; Expect = '1.1.1za' }
            @{ Banner = 'OpenSSL 1.0.2zh (test banner)';  Expect = '1.0.2zh' }
        ) {
            $f = Join-Path $script:root 'libcrypto-test.dll'
            [IO.File]::WriteAllText($f, "MZ`0`0 padding $Banner padding")
            $v = InModuleScope TCPK -Parameters @{ p = $f } { param($p) Get-TcpkNativeLibVersionString -Path $p -Product 'openssl' }
            $v | Should -Be $Expect
        }

        It 'guard: reads <Expect> from "<Banner>"' -TestCases @(
            @{ Banner = 'OpenSSL 1.0.2k  26 Jan 2017'; Expect = '1.0.2k' }
            @{ Banner = 'OpenSSL 1.0.2k-fips  (test banner)'; Expect = '1.0.2k' }
            @{ Banner = 'OpenSSL 3.3.0 9 Apr 2024'; Expect = '3.3.0' }
            @{ Banner = 'OpenSSL 1.1.1w  (test banner)'; Expect = '1.1.1w' }
        ) {
            $f = Join-Path $script:root 'libcrypto-test.dll'
            [IO.File]::WriteAllText($f, "MZ`0`0 padding $Banner padding")
            $v = InModuleScope TCPK -Parameters @{ p = $f } { param($p) Get-TcpkNativeLibVersionString -Path $p -Product 'openssl' }
            $v | Should -Be $Expect
        }
    }

    Describe 'f) a failed advisory record is named' {

        It 'one record GET error after the list was answered: one warning, a reason, a scan skip, incomplete' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id 'TEST-OSV-9101'
                Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id 'TEST-OSV-9102'
                $script:TcpkNvdmOsv.FailGetIds['TEST-OSV-9102'] = 'HTTP 500 Internal Server Error (test)'
                $w = $null
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0'; File = 'package.json' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve }); Warn = @($w | ForEach-Object { "$_" }); Lookup = $lk
                                   Reasons = ($lk.Reasons -join ' | '); Skips = $script:TcpkNvdmSkips.ToArray()
                                   Note = (Get-TcpkOsvQueryStatus).RecordNote; Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Ids | Should -Be @('TEST-OSV-9101')
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.OsvIncomplete | Should -Be 1
            $r.Down | Should -Be '' -Because 'an error answer does not mark OSV down'
            @($r.Warn).Count | Should -Be 1
            $r.Warn[0] | Should -Match 'TEST-OSV-9102'
            $r.Warn[0] | Should -Match 'not marked answered'
            $r.Reasons | Should -Match 'npm: 1 advisory record\(s\) could not be fetched \(TEST-OSV-9102: HTTP 500 Internal Server Error \(test\)\)'
            @($r.Skips | Where-Object { $_ -like 'CveLookupFailed|*TEST-OSV-9102*' }).Count | Should -Be 1
            $r.Note | Should -Not -BeNullOrEmpty
        }

        It 'several failed records in one call give one warning that names each' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                foreach ($i in 1..3) { Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id ('TEST-OSV-920{0}' -f $i) }
                $script:TcpkNvdmOsv.FailGetIds['TEST-OSV-9201'] = 'HTTP 502 Bad Gateway (test)'
                $script:TcpkNvdmOsv.FailGetIds['TEST-OSV-9203'] = 'HTTP 502 Bad Gateway (test)'
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                [pscustomobject]@{ Warn = @($w | ForEach-Object { "$_" }); Skips = $script:TcpkNvdmSkips.ToArray()
                                   State = (Get-TcpkCveLookupSummary -Requested $true).State }
            }
            @($r.Warn).Count | Should -Be 1
            $r.Warn[0] | Should -Match '2 advisory record\(s\)'
            $r.Warn[0] | Should -Match 'TEST-OSV-9201'
            $r.Warn[0] | Should -Match 'TEST-OSV-9203'
            @($r.Skips | Where-Object { $_ -like 'CveLookupFailed|*' }).Count | Should -Be 1
            $r.State | Should -Be 'incomplete'
        }

        It 'a record timeout after OSV answered is named and does not mark OSV down' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                Add-TcpkNvdmOsvAdvisory -Name 'Pkg.N' -Version '1.0.0' -Id 'TEST-OSV-9301' -Ecosystem 'NuGet'
                $script:TcpkNvdmOsv.FailGetIds['TEST-OSV-9301'] = New-Object System.Threading.Tasks.TaskCanceledException(
                    'The request was canceled due to the configured HttpClient.Timeout of 20 seconds elapsing (test)',
                    (New-Object System.TimeoutException('The operation was canceled (test)')))
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'Pkg.N'; Version = '1.0.0' }) -Ecosystem 'NuGet' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Warn = (@($w | ForEach-Object { "$_" }) -join ' | '); Reasons = ($lk.Reasons -join ' | '); State = $lk.State
                                   Skips = $script:TcpkNvdmSkips.ToArray(); Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Down | Should -Be ''
            $r.State | Should -Be 'incomplete'
            $r.Warn | Should -Match 'TEST-OSV-9301'
            $r.Reasons | Should -Match 'NuGet: 1 advisory record\(s\) could not be fetched \(TEST-OSV-9301: '
            @($r.Skips | Where-Object { $_ -like 'CveLookupFailed|*TEST-OSV-9301*' }).Count | Should -Be 1
        }

        It 'a record GET answered with no body is named too' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id 'TEST-OSV-9401'
                $script:TcpkNvdmOsv.EmptyGetIds['TEST-OSV-9401'] = $true
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Warn = (@($w | ForEach-Object { "$_" }) -join ' | '); Reasons = ($lk.Reasons -join ' | '); State = $lk.State }
            }
            $r.State | Should -Be 'incomplete'
            $r.Warn | Should -Match 'TEST-OSV-9401: OSV answered with no record'
            $r.Reasons | Should -Match 'TEST-OSV-9401'
        }
    }

    Describe 'g) a saved-list answer names the cause of the failed list request' {

        # Run 1 answers npm demo-pkg@1.0.0 (and NuGet Pkg.A@1.0.0) live, so both lists are saved.
        # Run 2 starts a new session and fails the list request as each test sets it up.
        BeforeEach {
            InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id 'TEST-OSV-9501'
                Add-TcpkNvdmOsvAdvisory -Name 'Pkg.A' -Version '1.0.0' -Id 'TEST-OSV-9502' -Ecosystem 'NuGet'
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm')
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'Pkg.A'; Version = '1.0.0' }) -Ecosystem 'NuGet')
                Reset-TcpkOsvSession
            }
        }

        It 'an HTTP 429 from OSV reads "OSV returned an error (HTTP 429)", never unreachable' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkNvdmOsv.FailPost = [Microsoft.PowerShell.Commands.HttpResponseException]::new(
                    'Response status code does not indicate success: 429 (Too Many Requests). (test)',
                    [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]429))
                $w = $null
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve }); Warn = (@($w | ForEach-Object { "$_" }) -join ' | ')
                                   Reasons = ($lk.Reasons -join ' | '); Lookup = $lk; Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Ids | Should -Be @('TEST-OSV-9501') -Because 'the saved list still names it'
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.OsvStaleServed | Should -Be 1
            $r.Down | Should -Be ''
            $r.Reasons | Should -Match 'npm: OSV returned an error \(HTTP 429\), 1 component\(s\) answered from the saved list dated '
            $r.Warn | Should -Match 'OSV returned an error \(HTTP 429\): 1 npm component\(s\) answered from the saved list'
            foreach ($t in @($r.Reasons, $r.Warn)) { $t | Should -Not -Match 'unreachable' }
        }

        It 'a list timeout after OSV answered in this run reads "OSV list query timed out", never unreachable' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                # NuGet is answered live first; then the npm list request runs out of time.
                $script:TcpkNvdmOsv.FailPostEco = 'npm'
                $script:TcpkNvdmOsv.FailPost = New-Object System.Threading.Tasks.TaskCanceledException('canceled after 20 seconds (test)',
                    (New-Object System.TimeoutException('timeout (test)')))
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'Pkg.A'; Version = '1.0.0' }) -Ecosystem 'NuGet' -WarningAction SilentlyContinue)
                $w = $null
                $m = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Ids = @($m | ForEach-Object { $_.Cve }); Warn = (@($w | ForEach-Object { "$_" }) -join ' | ')
                                   Reasons = ($lk.Reasons -join ' | '); Lookup = $lk; Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Ids | Should -Be @('TEST-OSV-9501')
            $r.Down | Should -Be '' -Because 'one timeout after an answer does not mark OSV down'
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Reasons | Should -Match 'npm: OSV list query timed out, 1 component\(s\) answered from the saved list dated '
            $r.Warn | Should -Match 'OSV list query timed out: 1 npm component\(s\) answered from the saved list'
            foreach ($t in @($r.Reasons, $r.Warn)) { $t | Should -Not -Match 'unreachable' }
        }

        It 'guard: a connection failure still reads "OSV unreachable"' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { }
                $script:TcpkNvdmOsv.FailPost = New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure)
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Warn = (@($w | ForEach-Object { "$_" }) -join ' | '); Reasons = ($lk.Reasons -join ' | '); State = $lk.State }
            }
            $r.State | Should -Be 'incomplete'
            $r.Reasons | Should -Match 'npm: OSV unreachable, 1 component\(s\) answered from the saved list dated '
            $r.Warn | Should -Match 'OSV unreachable: 1 npm component\(s\) answered from the saved list'
        }
    }

    Describe 'h) an NVD answer that is not a CVE API result is a failed query' {

        # Get-TcpkNvdMatches for OpenSSL 1.1.1f; $Answer returns NVD's answer for request $n.
        BeforeAll {
            function Invoke-NvdmOddAnswer([scriptblock]$Answer) {
                InModuleScope TCPK -Parameters @{ answer = $Answer } {
                    param($answer)
                    $script:TcpkNvdmAnswer = [scriptblock]::Create($answer.ToString())
                    $script:TcpkNvdmN = 0
                    Mock Invoke-RestMethod { $script:TcpkNvdmN++; & $script:TcpkNvdmAnswer $script:TcpkNvdmN }
                    Mock Start-Sleep { }
                    Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                    $w = $null
                    $m = @(Get-TcpkNvdMatches -Components @(@{ Name = 'libcrypto.dll'; Version = '1.1.1f'; File = 'libcrypto.dll'; Cpe = @('openssl', 'openssl') }) -ApiKey 'test' -WarningVariable w -WarningAction SilentlyContinue)
                    $lk = Get-TcpkCveLookupSummary -Requested $true
                    [pscustomobject]@{ Ids = @($m | ForEach-Object { "$($_.Cve)" } | Sort-Object); Lookup = $lk; Requests = $script:TcpkNvdmN
                                       Reasons = ($lk.Reasons -join ' | '); Warn = (@($w | ForEach-Object { "$_" }) -join ' | ')
                                       Skips = $script:TcpkNvdmSkips.ToArray(); Down = (Get-TcpkCveHostDown -Name 'nvd') }
                }
            }
        }

        It 'HTTP 200 with an HTML body (proxy or captive page): incomplete, counted as a failed NVD query' {
            $r = Invoke-NvdmOddAnswer { param($n) '<html><body>Access denied by proxy (test)</body></html>' }
            $r.Ids.Count | Should -Be 0
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.NvdQueried | Should -Be 1
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Reasons | Should -Match 'NVD: openssl@1\.1\.1f: NVD answered with an HTML or XML body \(\d+ characters\), not a CVE result'
            $r.Warn | Should -Match 'NOT checked against any CVE source'
            @($r.Skips | Where-Object { $_ -like 'CveLookupFailed|NVD openssl@1.1.1f*not a CVE result*' }).Count | Should -Be 1
            $r.Down | Should -Be '' -Because 'NVD answered; only this answer could not be used'
        }

        It 'JSON with no totalResults and no vulnerabilities field: incomplete, counted as a failed NVD query' {
            $r = Invoke-NvdmOddAnswer { param($n) [pscustomobject]@{ message = 'service notice (test)' } }
            $r.Ids.Count | Should -Be 0
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Reasons | Should -Match 'NVD: openssl@1\.1\.1f: NVD answered without a CVE result \(no vulnerabilities field\)'
        }

        It 'an empty body is a failed query too' {
            $r = Invoke-NvdmOddAnswer { param($n) $null }
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Reasons | Should -Match 'empty body'
        }

        It 'a second page that is HTML keeps the first page and leaves the CPE failed' {
            $p1 = $script:NvdFx['111f'] | ConvertFrom-Json
            $page1 = [pscustomobject]@{ totalResults = 4; vulnerabilities = @(@($p1.vulnerabilities)[0], @($p1.vulnerabilities)[1]) }
            $r = InModuleScope TCPK -Parameters @{ p = $page1 } { param($p) $script:TcpkNvdmPage1 = $p }
            $r = Invoke-NvdmOddAnswer { param($n) if ($n -eq 1) { $script:TcpkNvdmPage1 } else { '<html>gateway notice (test)</html>' } }
            $r.Requests | Should -Be 2
            ($r.Ids -join ' ') | Should -Be 'CVE-2021-3449 CVE-2022-0778'
            $r.Lookup.State | Should -Be 'incomplete'
            $r.Lookup.NvdFailures | Should -Be 1
            $r.Reasons | Should -Match 'only 2 of the NVD results were read \(NVD answered with an HTML or XML body'
        }

        It 'guard: a CVE API answer with no totalResults still reads as answered' {
            $r = Invoke-NvdmOddAnswer { param($n) [pscustomobject]@{ vulnerabilities = @() } }
            $r.Lookup.State | Should -Be 'complete'
            $r.Lookup.NvdFailures | Should -Be 0
        }

        It 'guard: the captured 1.1.1f answer is unchanged' {
            $r = InModuleScope TCPK -Parameters @{ b = $script:NvdFx['111f'] } { param($b) $script:TcpkNvdmBody = $b }
            $r = Invoke-NvdmOddAnswer { param($n) $script:TcpkNvdmBody | ConvertFrom-Json }
            ($r.Ids -join ' ') | Should -Be 'CVE-2021-3449 CVE-2022-0778 CVE-2023-0286 CVE-2023-3817'
            $r.Lookup.State | Should -Be 'complete'
            $r.Lookup.NvdFailures | Should -Be 0
        }
    }

    Describe 'i) advisory records not sent after OSV went down are named with the failed ones' {

        It 'a connection failure on the first record GET: the reason and the scan skip count all 3 records' {
            $r = InModuleScope TCPK {
                Mock Invoke-RestMethod { Invoke-TcpkNvdmOsvFake -Method $Method -Uri $Uri -Body $Body }
                Mock Add-TcpkScanSkip { $script:TcpkNvdmSkips.Add("$Kind|$ItemPath") }
                foreach ($i in 1..3) { Add-TcpkNvdmOsvAdvisory -Name 'demo-pkg' -Version '1.0.0' -Id ('TEST-OSV-960{0}' -f $i) }
                $script:TcpkNvdmOsv.FailGetIds['TEST-OSV-9601'] = New-Object System.Net.WebException('Unable to connect to the remote server (test)', [System.Net.WebExceptionStatus]::ConnectFailure)
                $w = $null
                $null = @(Get-TcpkOsvMatches -Components @(@{ Name = 'demo-pkg'; Version = '1.0.0' }) -Ecosystem 'npm' -WarningVariable w -WarningAction SilentlyContinue)
                $lk = Get-TcpkCveLookupSummary -Requested $true
                [pscustomobject]@{ Gets = $script:TcpkNvdmOsv.Gets.ToArray(); Reasons = ($lk.Reasons -join ' | '); State = $lk.State
                                   Skips = @($script:TcpkNvdmSkips | Where-Object { $_ -like 'CveLookupFailed|*' })
                                   Note = (Get-TcpkOsvQueryStatus).RecordNote; Down = (Get-TcpkCveHostDown -Name 'osv') }
            }
            $r.Gets | Should -Be @('TEST-OSV-9601') -Because 'OSV is down after the first GET'
            $r.Down | Should -Not -Be ''
            $r.State | Should -Be 'incomplete'
            $r.Note | Should -Match '^3 advisory record\(s\) could not be fetched'
            $r.Reasons | Should -Match 'npm: 3 advisory record\(s\) could not be fetched'
            foreach ($id in 'TEST-OSV-9601', 'TEST-OSV-9602', 'TEST-OSV-9603') { $r.Note | Should -Match $id }
            $r.Note | Should -Match 'TEST-OSV-9602: not sent after an OSV connection failure earlier in this run'
            @($r.Skips).Count | Should -Be 1
            $r.Skips[0] | Should -Match '3 advisory record\(s\)'
        }
    }

    Describe 'j) an NVD match with no fixed release says so in its summary' {

        It 'OpenSSL 3.3.0 banner: CVE-2024-4741 (exact-version entry) reads "NVD names no fixed release", never "(fixed in )"' {
            $dir = Join-Path $script:root 'App'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $dir 'libcrypto-3-x64.dll'), "MZ`0`0 padding OpenSSL 3.3.0 9 Apr 2024 padding")
            $m = InModuleScope TCPK -Parameters @{ dir = $dir; body = $script:NvdFx['330'] } {
                param($dir, $body)
                $script:TcpkNvdmBody = $body
                Mock Invoke-RestMethod {
                    if ("$Uri" -like 'https://services.nvd.nist.gov/*openssl%3Aopenssl%3A3.3.0%3A*') { return ($script:TcpkNvdmBody | ConvertFrom-Json) }
                    throw "network must not be used (test): $Uri"
                }
                Mock Start-Sleep { }
                Mock Add-TcpkScanSkip { }
                Mock Get-TcpkOsvMatches { @() }
                Mock Get-TcpkKevSet { , (New-Object 'System.Collections.Generic.HashSet[string]') }
                @(Get-TcpkCveMatches -Path $dir -WarningAction SilentlyContinue)
            }
            $a = @($m | Where-Object { $_.Cve -eq 'CVE-2024-4741' })
            $a.Count | Should -Be 1
            $a[0].FixedVersion | Should -Be ''
            $a[0].Summary | Should -Match '^NVD reports openssl 3\.3\.0 is affected by CVE-2024-4741 \(NVD names no fixed release for this version\); '
            $a[0].Summary | Should -Not -Match 'fixed in \)'
            $g = @($m | Where-Object { $_.Cve -eq 'CVE-2024-4603' })
            $g[0].Summary | Should -Match 'is affected by CVE-2024-4603 \(fixed in 3\.3\.1\); '
        }
    }
}
