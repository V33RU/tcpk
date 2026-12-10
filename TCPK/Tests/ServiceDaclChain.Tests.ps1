#requires -Version 5.1
# The privileged-binary chain raises CRITICAL by rule name. service.weak-dacl is graded by its own check,
# INFO when the service is not the target's, so it must not start that chain.

BeforeAll {
    Import-Module (Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1') -Force
}

Describe 'service.weak-dacl and the privileged binary chain' {
    It 'raises no chain from a <Sev> finding' -ForEach @(@{ Sev = 'INFO' }, @{ Sev = 'HIGH' }) {
        $r = & (Get-Module TCPK) {
            param($sev)
            $f = New-TcpkFinding -Module 'os' -RuleId 'service.weak-dacl' -Severity $sev -Confidence 'Confirmed' -Title 'AcmeSvc' -File 'AcmeSvc' -Evidence 'BUILTIN\Users -> ChangeConfig'
            @($f | Get-TcpkExploitChains)
        } $Sev
        @($r | Where-Object { $_.RuleId -eq 'chain.writable-privileged-binary' }).Count | Should -Be 0
    }
}
