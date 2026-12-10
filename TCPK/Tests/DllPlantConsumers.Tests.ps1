#requires -Version 5.1
# Pester 5: the DLL-plant consumers must treat a phantom DLL as a hijack primitive whichever
# check found it. Test-TcpkPhantomDlls emits dllsearch.phantom-dll / dllsearch.delayload-phantom
# and Test-TcpkPeImports emits pe-imports.phantom for the same condition. Before the widening
# only pe-imports.phantom reached the attack graph, checklist TC24, the New-TcpkProxyDll exploit
# map entry and the dumpbin verify hint, so correctness depended on which check survived the
# redundancy fold. These tests pin the widened recognisers and the one-item-per-importer rule
# in the exploit plan.
#
# Offline, reasons over findings only, so no Windows-only skips are needed.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force -ErrorAction Stop

    # Finding shapes the consumers read: RuleId / Severity / Confidence / Title / File.
    function New-PlantFinding {
        param([string]$RuleId, [string]$Severity = 'MEDIUM', [string]$File = 'C:\App\app.exe')
        [pscustomobject]@{
            RuleId     = $RuleId
            Module     = 'static'
            Severity   = $Severity
            Confidence = 'Confirmed'
            Title      = "Phantom DLL plantable: foo.dll (in app.exe)"
            File       = $File
        }
    }
}

Describe 'exploit-map.json New-TcpkProxyDll entry recognises the dllsearch rules' {

    It 'links dllsearch.phantom-dll to New-TcpkProxyDll' {
        $plan = @(Get-TcpkExploitPlan -Findings @((New-PlantFinding 'dllsearch.phantom-dll')))
        ($plan | ForEach-Object { $_.Module }) | Should -Contain 'New-TcpkProxyDll'
    }

    It 'links dllsearch.delayload-phantom to New-TcpkProxyDll' {
        $plan = @(Get-TcpkExploitPlan -Findings @((New-PlantFinding 'dllsearch.delayload-phantom')))
        ($plan | ForEach-Object { $_.Module }) | Should -Contain 'New-TcpkProxyDll'
    }

    It 'still links the native pe-imports.phantom rule (regression)' {
        $plan = @(Get-TcpkExploitPlan -Findings @((New-PlantFinding 'pe-imports.phantom')))
        ($plan | ForEach-Object { $_.Module }) | Should -Contain 'New-TcpkProxyDll'
    }

    It 'the ProxyDll match is a valid regex and names both dllsearch rules' {
        $mapPath = Join-Path $PSScriptRoot '..\Data\exploit-map.json'
        $map = (Get-Content -LiteralPath $mapPath -Raw | ConvertFrom-Json).mappings
        $proxy = $map | Where-Object { $_.module -eq 'New-TcpkProxyDll' }
        $proxy | Should -Not -BeNullOrEmpty
        { [regex]::new($proxy.match) } | Should -Not -Throw
        'dllsearch.phantom-dll'      | Should -Match $proxy.match
        'dllsearch.delayload-phantom'| Should -Match $proxy.match
        'pe-imports.phantom'         | Should -Match $proxy.match
    }
}

Describe 'Get-TcpkExploitPlan lists one proxy-DLL item per importer, no duplicate' {

    It 'collapses pe-imports.phantom and dllsearch.phantom-dll for the same importer to one item' {
        $findings = @(
            (New-PlantFinding 'pe-imports.phantom'   'MEDIUM' 'C:\App\app.exe'),
            (New-PlantFinding 'dllsearch.phantom-dll' 'MEDIUM' 'C:\App\app.exe')
        )
        $plan = @(Get-TcpkExploitPlan -Findings $findings)
        @($plan | Where-Object { $_.Module -eq 'New-TcpkProxyDll' }).Count | Should -Be 1
    }

    It 'keeps a separate proxy-DLL item for each distinct importer' {
        $findings = @(
            (New-PlantFinding 'dllsearch.phantom-dll' 'MEDIUM' 'C:\App\app.exe'),
            (New-PlantFinding 'pe-imports.phantom'    'MEDIUM' 'C:\App\other.exe')
        )
        $plan = @(Get-TcpkExploitPlan -Findings $findings)
        @($plan | Where-Object { $_.Module -eq 'New-TcpkProxyDll' }).Count | Should -Be 2
    }
}

Describe 'Get-TcpkAttackGraph joins the dllsearch rules relationally' {

    It 'raises a privileged-loader goal from <_> when the finding records boundary=true' -ForEach @(
        'dllsearch.phantom-dll', 'dllsearch.delayload-phantom', 'pe-imports.phantom'
    ) {
        $f = New-PlantFinding $_
        $f | Add-Member -NotePropertyName Evidence -NotePropertyValue 'load-dir writable=true; loader=service:Acme:LocalSystem; loader-class=system; boundary=true'
        $g = @(@($f) | Get-TcpkAttackGraph)
        ($g | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' }) | Should -Not -BeNullOrEmpty
    }

    It 'raises nothing from <_> next to an unrelated writable dir' -ForEach @(
        'dllsearch.phantom-dll', 'dllsearch.delayload-phantom', 'pe-imports.phantom'
    ) {
        $g = @(@(
            (New-PlantFinding $_),
            (New-PlantFinding 'install-dir.user-writable' 'MEDIUM' 'C:\App')
        ) | Get-TcpkAttackGraph)
        ($g | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' -or $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' }) | Should -BeNullOrEmpty
    }

    It 'a phantom name with no writable dir does not reach a goal' {
        $g = @(@((New-PlantFinding 'dllsearch.phantom-dll')) | Get-TcpkAttackGraph)
        ($g | Where-Object RuleId -eq 'attackgraph.reachable-goal') | Should -BeNullOrEmpty
    }
}

Describe 'Checklist TC24 REVIEWs on the dllsearch rules' {

    It 'TC24 REVIEWs on dllsearch.phantom-dll' {
        InModuleScope TCPK -Parameters @{ f = @((New-PlantFinding 'dllsearch.phantom-dll')) } {
            param($f)
            $rows = Get-TcpkChecklistStatus -Findings $f
            $tc24 = ($rows | Where-Object { $_.Id -eq 'TC24' })
            $tc24.AutoStatus | Should -Be 'REVIEW'
            $tc24.RuleIds    | Should -Match 'dllsearch\.phantom-dll'
        }
    }

    It 'TC24 REVIEWs on dllsearch.delayload-phantom' {
        InModuleScope TCPK -Parameters @{ f = @((New-PlantFinding 'dllsearch.delayload-phantom')) } {
            param($f)
            $rows = Get-TcpkChecklistStatus -Findings $f
            ($rows | Where-Object { $_.Id -eq 'TC24' }).AutoStatus | Should -Be 'REVIEW'
        }
    }

    It 'TC24 still REVIEWs on the native pe-imports.phantom rule (regression)' {
        InModuleScope TCPK -Parameters @{ f = @((New-PlantFinding 'pe-imports.phantom')) } {
            param($f)
            $rows = Get-TcpkChecklistStatus -Findings $f
            ($rows | Where-Object { $_.Id -eq 'TC24' }).AutoStatus | Should -Be 'REVIEW'
        }
    }
}

Describe 'Verify hint returns the dumpbin block for the dllsearch rules' {

    It 'dllsearch.phantom-dll gets the dumpbin /imports hint' {
        $h = & (Get-Module TCPK) { Get-TcpkVerifyHint -RuleId 'dllsearch.phantom-dll' -File 'C:\App\app.exe' -Evidence 'import=foo.dll' }
        $h | Should -Match 'dumpbin /imports'
    }

    It 'dllsearch.delayload-phantom gets the dumpbin /imports hint' {
        $h = & (Get-Module TCPK) { Get-TcpkVerifyHint -RuleId 'dllsearch.delayload-phantom' -File 'C:\App\app.exe' -Evidence 'import=foo.dll' }
        $h | Should -Match 'dumpbin /imports'
    }

    It 'pe-imports.phantom still gets the dumpbin /imports hint (regression)' {
        $h = & (Get-Module TCPK) { Get-TcpkVerifyHint -RuleId 'pe-imports.phantom' -File 'C:\App\app.exe' -Evidence 'import=foo.dll' }
        $h | Should -Match 'dumpbin /imports'
    }

    It 'the dllsearch hint is the import block, not the generic fallback' {
        $h = & (Get-Module TCPK) { Get-TcpkVerifyHint -RuleId 'dllsearch.phantom-dll' -File 'C:\App\app.exe' -Evidence 'import=foo.dll' }
        $h | Should -Not -Match 'Re-run the TCPK check for rule'
    }
}
