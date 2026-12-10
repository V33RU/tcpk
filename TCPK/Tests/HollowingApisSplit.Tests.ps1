#requires -Version 5.1
# Test-TcpkHollowingApis counts "sandbox" / "crashpad" markers to decide whether a PE is a
# Chromium runtime, and a Chromium runtime gets its injection findings dropped to INFO.
#
# The count used $text.Split('sandbox'). .NET Framework has no Split(string) overload, so
# Windows PowerShell 5.1 binds the argument to Split(params char[]) and splits on any of the
# letters s,a,n,d,b,o,x. The "count" became a letter count, every real PE passed the
# threshold, and HIGH injection findings came out as INFO on 5.1 only.
#
# pwsh 7 has Split(string), so to reproduce the 5.1 result here the fixture text carries a
# Split method that calls String.Split(char[]) directly, which is the overload 5.1 picks for
# a single string argument. On 5.1 itself the real string already behaves that way.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Runs the cmdlet on one fake PE whose text and import table we control.
    function Invoke-HollowFixture {
        param(
            [Parameter(Mandatory)][string]$Text,
            [bool]$Emulate51 = $true,
            [string[]]$Imports = @('VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread')
        )
        InModuleScope TCPK -Parameters @{ t = $Text; e = $Emulate51; imp = $Imports } {
            param($t, $e, $imp)
            if ($e) {
                $t = Add-Member -InputObject $t -MemberType ScriptMethod -Name Split -Force -PassThru -Value {
                    param($sep)
                    # Call the char[] overload by reflection so the PS binder is not involved.
                    $mi = [string].GetMethod('Split', [type[]]@([char[]]))
                    , $mi.Invoke($this.PSObject.BaseObject, @(, [char[]][string]$sep))
                }
            }
            $script:HollowSplitText    = $t
            $script:HollowSplitImports = $imp
            Mock Assert-TcpkWindows { return $true }
            Mock Test-TcpkIsFrameworkFile { return $false }
            Mock Get-TcpkPeFiles { [pscustomobject]@{ Name = 'tool.exe'; FullName = 'C:\lab\tool.exe' } }
            Mock Read-TcpkAllText { $script:HollowSplitText }
            Mock Get-TcpkPeFunctionImports {
                @{ Imported = @{ 'kernel32.dll' = $script:HollowSplitImports }; DelayImported = @{} }
            }
            @(Test-TcpkHollowingApis -Path 'C:\lab')
        }
    }

    # Ordinary first-party text: no "sandbox", no "crashpad", but plenty of the letters.
    $script:PlainText = 'MZ This program cannot be run in DOS mode. ' +
        ('Loaded application settings from disk and saved the backup data. ' * 6) +
        'VirtualAllocEx WriteProcessMemory CreateRemoteThread KERNEL32.dll'
}

Describe 'S14#0 Chromium marker count is a real substring count on every host' {
    It 'the emulation reproduces the 5.1 char[] binding' {
        $t = Add-Member -InputObject 'xsandboxysandbox' -MemberType ScriptMethod -Name Split -Force -PassThru -Value {
            param($sep)
            $mi = [string].GetMethod('Split', [type[]]@([char[]]))
            , $mi.Invoke($this.PSObject.BaseObject, @(, [char[]][string]$sep))
        }
        @($t.Split('sandbox')).Count | Should -Be 16
    }

    It 'rates a non-Chromium DLL-inject import sequence HIGH under 5.1 binding' {
        $plain = $script:PlainText
        ($plain.ToCharArray() | Where-Object { 'sandbox'.IndexOf($_) -ge 0 }).Count | Should -BeGreaterThan 50
        $f = Invoke-HollowFixture -Text $plain
        $hit = @($f | Where-Object { $_.RuleId -eq 'injection.dll-inject-apis' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'HIGH'
        $hit[0].Title | Should -Not -Match 'suppressed'
    }

    It 'reports the true marker counts and still suppresses a real Chromium runtime under 5.1 binding' {
        $chrome = $script:PlainText + (' sandbox' * 55) + (' crashpad' * 12)
        $f = Invoke-HollowFixture -Text $chrome
        $hit = @($f | Where-Object { $_.RuleId -eq 'injection.dll-inject-apis' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'INFO'
        $hit[0].Description | Should -Match 'sandbox=55 occurrences'
    }

    It 'counts crashpad exactly under 5.1 binding' {
        $f = Invoke-HollowFixture -Text ($script:PlainText + ' QueueUserAPC' + (' crashpad' * 12)) -Imports @('QueueUserAPC', 'VirtualAllocEx')
        $apc = @($f | Where-Object { $_.RuleId -eq 'injection.apc-inject-apis' })
        $apc.Count | Should -Be 1
        $apc[0].Severity | Should -Be 'INFO'
        $apc[0].Description | Should -Match 'sandbox=0, crashpad=12 occurrences'
    }

    It 'keeps the 50-occurrence threshold and case-sensitive match on the native host' {
        $below = Invoke-HollowFixture -Text ($script:PlainText + (' sandbox' * 49) + (' SANDBOX' * 5)) -Emulate51 $false
        @($below | Where-Object { $_.RuleId -eq 'injection.dll-inject-apis' })[0].Severity | Should -Be 'HIGH'
        $at = Invoke-HollowFixture -Text ($script:PlainText + (' sandbox' * 50)) -Emulate51 $false
        @($at | Where-Object { $_.RuleId -eq 'injection.dll-inject-apis' })[0].Severity | Should -Be 'INFO'
    }
}
