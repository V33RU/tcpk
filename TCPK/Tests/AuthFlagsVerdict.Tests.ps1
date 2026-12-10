#requires -Version 5.1
# Confirm-TcpkAuthFlags used to cast the prover's result object to [bool], which is always
# true, so every gate it resolved came out HIGH "returns true unconditionally". It also took
# any method whose name merely contained the flag (IsPro matched IsProxyEnabled) or that only
# called the gate. The gate methods here are compiled at run time and read back through Cecil.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:cecil = $false
    try { $script:cecil = [bool](& (Get-Module TCPK) { Test-TcpkCecilAvailable }) } catch { }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-afv-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    $sfx = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $script:ns = "AfvFixture$sfx"

    $src = @"
namespace $($script:ns) {
    public class Gate {
        private int _days;
        public Gate(int d) { _days = d; }
        // Decided in-process from state: a real check, not a constant.
        public bool IsLicensed() { return _days > 0; }
        // Shares a prefix with the IsPro flag but is not a licence gate.
        public bool IsProxyEnabled() { return true; }
        // A gate that cannot fail.
        public bool IsTrial { get { return true; } }
        // Only calls the gate; never the decider.
        public void ShowBanner() { if (IsLicensed()) { System.Console.WriteLine("ok"); } }
    }
}
"@
    $script:dll = Join-Path $script:work 'gate.dll'
    try { Add-Type -TypeDefinition $src -OutputAssembly $script:dll -OutputType Library -ErrorAction Stop } catch { $script:dll = $null }

    function script:Resolve([string]$flag) {
        $f = & (Get-Module TCPK) { param($p, $e)
            New-TcpkFinding -Module 'static' -RuleId 'authflags.client-side-gate' -Severity 'MEDIUM' `
                -Confidence 'Inferred' -Title 'gate' -File $p -Evidence $e
        } $script:dll $flag
        @($f | Confirm-TcpkAuthFlags)[0]
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [IO.Directory]::Delete($script:work, $true) } catch { }
    }
}

Describe 'Confirm-TcpkAuthFlags reads the prover verdict per gate method' {
    BeforeEach {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available' }
        elseif (-not $script:dll) { Set-ItResult -Skipped -Because 'fixture assembly did not compile' }
    }

    It 'a gate that branches on state is a local decision, not hardcoded open' {
        $r = Resolve 'IsLicensed'
        $r.Severity   | Should -Be 'MEDIUM'
        $r.Confidence | Should -Be 'Confirmed (IL)'
        $r.Evidence   | Should -Match 'bool decided in-process'
        $r.Evidence   | Should -Not -Match 'returns true unconditionally'
        $r.Evidence   | Should -Match ([regex]::Escape("$($script:ns).Gate::IsLicensed"))
    }

    It 'a gate that always returns true is hardcoded open and raised to HIGH' {
        $r = Resolve 'IsTrial'
        $r.Severity   | Should -Be 'HIGH'
        $r.Confidence | Should -Be 'Confirmed (IL)'
        $r.Evidence   | Should -Match 'returns true unconditionally'
        $r.Evidence   | Should -Match ([regex]::Escape("$($script:ns).Gate::get_IsTrial"))
    }

    It 'a method that only shares a prefix with the flag is not taken as the gate' {
        $r = Resolve 'IsPro'
        $r.Severity    | Should -Be 'MEDIUM'
        $r.Confidence  | Should -Be 'Inferred'
        $r.Description | Should -Match 'no bool-returning method matched'
    }
}
