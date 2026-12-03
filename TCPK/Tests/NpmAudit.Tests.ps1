#requires -Version 5.1
# Asar-tab "npm audit": Get-TcpkAsarNpmAudit orchestrates the bundled-npm inventory
# through the shared OSV engine (CVEs) and the npm registry (deprecations), and
# Format-TcpkNpmAuditReport renders it. The formatter is pure (no network), so it is
# tested directly; the orchestrator is tested with the three I/O helpers mocked, so
# the whole file is offline + deterministic.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
}

Describe 'Format-TcpkNpmAuditReport (pure formatter)' {
    It 'renders vulnerabilities, deprecations, counts and the target name' {
        $result = [ordered]@{
            packages = 3; uniqueNames = 3
            vulns = @(
                [pscustomobject]@{ Package = 'minimist'; ShippedVersion = '1.2.0'; FixedVersion = '1.2.6'; Severity = 'high';     Cve = 'CVE-2021-44906'; Title = 'prototype pollution' }
                [pscustomobject]@{ Package = 'lodash';   ShippedVersion = '4.17.4'; FixedVersion = '4.17.21'; Severity = 'critical'; Cve = 'CVE-2019-10744'; Title = 'prototype pollution' }
            )
            deprecated = @(
                [pscustomobject]@{ Name = 'request'; Version = '2.88.0'; Message = 'request has been deprecated, see https://github.com/request/request/issues/3142' }
            )
            deprecatedChecked = 3; deprecatedCapped = $false
        }
        $txt = InModuleScope TCPK -Parameters @{ r = $result } { param($r) Format-TcpkNpmAuditReport -Result $r -TargetName 'MyApp.exe' }
        $txt | Should -Match 'target: MyApp\.exe'
        $txt | Should -Match 'bundled npm packages: 3'
        $txt | Should -Match 'VULNERABILITIES \(2\)'
        $txt | Should -Match 'CVE-2019-10744'
        $txt | Should -Match 'fixed in 4\.17\.21'
        # critical must sort above high
        $iCrit = $txt.IndexOf('CVE-2019-10744'); $iHigh = $txt.IndexOf('CVE-2021-44906')
        $iCrit | Should -BeLessThan $iHigh
        $txt | Should -Match '2 vulnerabilities: 1 critical, 1 high'
        $txt | Should -Match 'DEPRECATED / UNMAINTAINED \(1\)'
        $txt | Should -Match 'request 2\.88\.0'
    }

    It 'states clean when there are no vulns and no deprecations' {
        $result = [ordered]@{ packages = 2; uniqueNames = 2; vulns = @(); deprecated = @(); deprecatedChecked = 2; deprecatedCapped = $false }
        $txt = InModuleScope TCPK -Parameters @{ r = $result } { param($r) Format-TcpkNpmAuditReport -Result $r }
        $txt | Should -Match 'VULNERABILITIES: none found'
        $txt | Should -Match 'DEPRECATED: none among'
    }

    It 'explains an empty inventory instead of showing zero-count sections' {
        $result = [ordered]@{ packages = 0; uniqueNames = 0; vulns = @(); deprecated = @(); deprecatedChecked = 0; deprecatedCapped = $false
            note = 'No bundled npm packages found -- not an Electron app.asar, or its node_modules were not packed into the asar.' }
        $txt = InModuleScope TCPK -Parameters @{ r = $result } { param($r) Format-TcpkNpmAuditReport -Result $r }
        $txt | Should -Match 'No bundled npm packages found'
        $txt | Should -Not -Match 'VULNERABILITIES'
    }

    It 'surfaces an error result plainly' {
        $txt = InModuleScope TCPK -Parameters @{ r = ([ordered]@{ error = 'path not found: X' }) } { param($r) Format-TcpkNpmAuditReport -Result $r }
        $txt | Should -Match 'error: path not found: X'
    }
}

Describe 'Get-TcpkAsarNpmAudit (orchestrator, mocked I/O)' {
    It 'combines OSV CVEs with registry deprecations for the bundled packages' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-npm-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            $res = InModuleScope TCPK -Parameters @{ dir = $dir } {
                param($dir)
                Mock Get-TcpkAsarNpmComponents {
                    @(
                        [pscustomobject]@{ Name = 'minimist'; Version = '1.2.0'; File = 'app.asar' }
                        [pscustomobject]@{ Name = 'request';  Version = '2.88.0'; File = 'app.asar' }
                        [pscustomobject]@{ Name = 'lodash';   Version = '4.17.21'; File = 'app.asar' }
                    )
                }
                Mock Get-TcpkOsvMatches {
                    @([pscustomobject]@{ Package = 'minimist'; ShippedVersion = '1.2.0'; FixedVersion = '1.2.6'; Severity = 'high'; Cve = 'CVE-2021-44906'; Title = 'prototype pollution' })
                }
                # only 'request' is flagged deprecated by the registry
                Mock Get-TcpkNpmDeprecation { param($Name, $Version, $TimeoutSec) if ($Name -eq 'request') { 'request has been deprecated' } else { $null } }
                Get-TcpkAsarNpmAudit -Path $dir
            }
            $res.packages | Should -Be 3
            @($res.vulns).Count | Should -Be 1
            $res.vulns[0].Cve | Should -Be 'CVE-2021-44906'
            @($res.deprecated).Count | Should -Be 1
            $res.deprecated[0].Name | Should -Be 'request'
            $res.deprecatedChecked | Should -Be 3
            $res.deprecatedCapped | Should -BeFalse
        } finally {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'returns an empty-inventory note (no network) when no packages are bundled' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-npm-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            $res = InModuleScope TCPK -Parameters @{ dir = $dir } {
                param($dir)
                Mock Get-TcpkAsarNpmComponents { @() }
                Mock Get-TcpkOsvMatches { throw 'OSV must not be called for an empty inventory' }
                Mock Get-TcpkNpmDeprecation { throw 'registry must not be called for an empty inventory' }
                Get-TcpkAsarNpmAudit -Path $dir
            }
            $res.packages | Should -Be 0
            # Wording widened when the inventory stopped being asar-only: the audit now also
            # reads app.asar.unpacked, loose node_modules and lockfiles, so "no bundled npm
            # packages" would understate what was actually searched.
            $res.note | Should -Match 'No npm packages found'
            Should -Invoke -CommandName Get-TcpkOsvMatches -ModuleName TCPK -Times 0 -Exactly
        } finally {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'caps the deprecation checks at MaxDeprecatedChecks' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-npm-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            $res = InModuleScope TCPK -Parameters @{ dir = $dir } {
                param($dir)
                Mock Get-TcpkAsarNpmComponents { 1..5 | ForEach-Object { [pscustomobject]@{ Name = "pkg$_"; Version = '1.0.0'; File = 'app.asar' } } }
                Mock Get-TcpkOsvMatches { @() }
                Mock Get-TcpkNpmDeprecation { $null }
                Get-TcpkAsarNpmAudit -Path $dir -MaxDeprecatedChecks 2
            }
            $res.deprecatedChecked | Should -Be 2
            $res.deprecatedCapped | Should -BeTrue
        } finally {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# Each npm audit click is its own run. The GUI tab calls Get-TcpkAsarNpmAudit in its long-lived
# module, so an OSV host marked down by an offline click used to keep every later click from
# sending anything for 10 minutes, and the label then read "done ... 0 vulnerabilities".
# Offline: Invoke-RestMethod is mocked by a fake OSV (querybatch + one record). The advisory id
# TEST-OSV-0901 is synthetic. The OSV cache goes to a temp work root.
Describe 'Get-TcpkAsarNpmAudit: OSV host state and an incomplete lookup' {
    BeforeAll {
        $script:npmWork = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-npmrun-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $script:npmFx = Join-Path $script:npmWork 'fx'
        New-Item -ItemType Directory -Path (Join-Path (Join-Path $script:npmFx 'node_modules') 'left-pad') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path (Join-Path (Join-Path $script:npmFx 'node_modules') 'left-pad') 'package.json'), '{"name":"left-pad","version":"1.1.0"}')
        $script:guiPath = Join-Path (Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent) 'Start-TCPKGui.ps1'
    }
    BeforeEach {
        InModuleScope TCPK -Parameters @{ w = (Join-Path $script:npmWork ('workroot-' + [guid]::NewGuid().ToString('N').Substring(0, 8))) } {
            param($w)
            Set-TcpkWorkRoot -Path $w
            Reset-TcpkOsvSession
            $script:TcpkTestNpmOsv = @{ Offline = $false; Calls = 0 }
        }
    }
    AfterAll {
        InModuleScope TCPK {
            Set-TcpkWorkRoot -Path ''
            Reset-TcpkOsvSession
            Remove-Variable -Name TcpkTestNpmOsv -Scope Script -ErrorAction SilentlyContinue
        }
        if ($script:npmWork -and (Test-Path -LiteralPath $script:npmWork)) { Remove-Item -LiteralPath $script:npmWork -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'a click after an offline click queries OSV again' {
        $r = InModuleScope TCPK -Parameters @{ d = $script:npmFx } {
            param($d)
            Mock Invoke-RestMethod {
                $script:TcpkTestNpmOsv.Calls++
                if ($script:TcpkTestNpmOsv.Offline) {
                    throw (New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure))
                }
                if ("$Uri" -like '*querybatch*') {
                    return [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'TEST-OSV-0901'; modified = '2026-11-01T10:00:00Z' }) }) }
                }
                [pscustomobject]@{ id = 'TEST-OSV-0901'; modified = '2026-11-01T10:00:00Z'; aliases = @(); summary = 'Synthetic test advisory TEST-OSV-0901'
                    affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'left-pad'; ecosystem = 'npm' }
                        ranges = @([pscustomobject]@{ type = 'SEMVER'; events = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '1.3.0' }) }) }) }
            }
            Mock Add-TcpkScanSkip { }
            $script:TcpkTestNpmOsv.Offline = $true
            $first = Get-TcpkAsarNpmAudit -Path $d -SkipDeprecated 3>$null
            # Network back, well inside the 10 minute host-down window.
            $script:TcpkTestNpmOsv.Offline = $false
            $script:TcpkTestNpmOsv.Calls = 0
            $second = Get-TcpkAsarNpmAudit -Path $d -SkipDeprecated 3>$null
            [pscustomobject]@{ First = $first; Second = $second; Calls = $script:TcpkTestNpmOsv.Calls }
        }
        @($r.First.vulns).Count | Should -Be 0
        $r.Calls | Should -Be 2 -Because 'the second click sends the list query and the record fetch'
        @($r.Second.vulns | ForEach-Object { $_.Cve }) | Should -Be @('TEST-OSV-0901')
        $r.Second.osvComplete | Should -BeTrue
        $r.Second.osvAnswered | Should -Be 1
    }

    It 'a click whose OSV lookup failed is reported incomplete, not clean' {
        $r = InModuleScope TCPK -Parameters @{ d = $script:npmFx } {
            param($d)
            Mock Invoke-RestMethod {
                throw (New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure))
            }
            Mock Add-TcpkScanSkip { }
            $res = Get-TcpkAsarNpmAudit -Path $d -SkipDeprecated 3>$null
            [pscustomobject]@{ Res = $res; Text = (Format-TcpkNpmAuditReport -Result $res) }
        }
        $r.Res.osvComplete | Should -BeFalse
        $r.Res.osvQueried | Should -Be 1
        $r.Res.osvAnswered | Should -Be 0
        $r.Res.osvReason | Should -Match 'could not be resolved'
        $r.Text | Should -Match 'CVE LOOKUP INCOMPLETE'
        $r.Text | Should -Match 'OSV answered 0 of 1 package\(s\) live'
        $r.Text | Should -Match 'UNKNOWN, NOT CLEAN'
        $r.Text | Should -Not -Match 'none found \(matched live'
    }

    It 'GUI label for osvOk=<Ok>: <Expect>' -TestCases @(
        @{ Ok = $false; Expect = 'npm audit INCOMPLETE: OSV answered 0 of 1 package' }
        @{ Ok = $true;  Expect = 'npm audit done: 1 packages, 0 vulnerabilities' }
        @{ Ok = $null;  Expect = 'npm audit done: 1 packages, 0 vulnerabilities' }
    ) {
        param($Ok, $Expect)
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:guiPath, [ref]$tokens, [ref]$errs)
        $ifs = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$out.blind' }, $true))
        $ifs.Count | Should -Be 1 -Because 'one statement builds the npm audit status line'
        # Run that statement as written, against a stand-in result and label.
        $stmt = [scriptblock]::Create($ifs[0].Extent.Text)
        $o = [pscustomobject]@{ pkgs = 1; vulns = 0; dep = 0; blind = ''; unver = 0; ver = 1; capped = $false
                                osvOk = $Ok; osvAns = 0; osvQ = 1 }
        $text = & { param($o, $s) $out = $o; $atLeast = ''; $lblAsar = [pscustomobject]@{ Text = '' }; . $s; $lblAsar.Text } $o $stmt
        $text | Should -Match ([regex]::Escape($Expect))
    }
}
