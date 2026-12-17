#requires -Version 5.1
# Recon improvement #2: endpoints are normalized + classified (first-party / telemetry /
# cloud-storage / cdn / auth / update) with risk flags (cleartext, raw-ip, private-ip,
# internal, non-prod), deduped into an EndpointMap, and the classification is folded into
# the endpoint Detail so existing report tables show it.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-recon-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    $script:Info = { param($hn,$raw) & (Get-Module TCPK) { param($h,$r) Get-TcpkEndpointInfo -HostName $h -Raw $r } $hn $raw }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { try { [System.IO.Directory]::Delete($script:work, $true) } catch {} }
}

Describe 'Get-TcpkEndpointInfo classification' {
    It 'classifies telemetry hosts'      { (& $script:Info 'o123.ingest.sentry.io' 'https://o123.ingest.sentry.io').Category | Should -Be 'telemetry' }
    It 'classifies cloud storage'        { (& $script:Info 'acme.blob.core.windows.net' 'https://acme.blob.core.windows.net/x').Category | Should -Be 'cloud-storage' }
    It 'first-party by default'          { (& $script:Info 'api.acme-internal-product.com' 'https://api.acme-internal-product.com').Category | Should -Be 'first-party' }
    It 'detects cleartext + http scheme' {
        $i = & $script:Info 'api.example.com' 'http://api.example.com/v1'
        $i.Cleartext | Should -BeTrue; $i.Scheme | Should -Be 'http'; $i.Flags | Should -Contain 'cleartext'
    }
    It 'flags a raw private IP' {
        $i = & $script:Info '10.0.0.5' 'http://10.0.0.5/api'
        $i.Flags | Should -Contain 'raw-ip'; $i.Flags | Should -Contain 'private-ip'
    }
    It 'flags non-prod hosts' { (& $script:Info 'staging.api.example.com' 'https://staging.api.example.com').Flags | Should -Contain 'non-prod' }
}

Describe 'EndpointMap in the target profile' {
    BeforeAll {
        $script:prof = & (Get-Module TCPK) { param($dir)
            $f = @(
                New-TcpkFinding -Module 'network' -RuleId 'backend.endpoint' -Severity 'INFO' -Confidence 'Inferred' -Title 'Backend host: o9.ingest.sentry.io' -Evidence 'https://o9.ingest.sentry.io/api/store' -File 'app.dll'
                New-TcpkFinding -Module 'network' -RuleId 'backend.endpoint' -Severity 'LOW'  -Confidence 'Inferred' -Title 'Backend host: 10.0.0.5' -Evidence 'http://10.0.0.5/telemetry' -File 'core.dll'
            )
            Get-TcpkTargetProfile -Path $dir -Findings $f
        } $script:work
    }
    It 'builds a deduped, classified EndpointMap' {
        $m = @($script:prof.EndpointMap)
        $m.Count | Should -BeGreaterThan 0
        ($m | Where-Object { $_.Host -eq 'o9.ingest.sentry.io' }).Category | Should -Be 'telemetry'
        ($m | Where-Object { $_.Host -eq '10.0.0.5' }).Cleartext         | Should -BeTrue
    }
    It 'folds the classification tag into the endpoint Detail' {
        ($script:prof.Endpoints | Where-Object { $_.Host -eq '10.0.0.5' }).Detail | Should -Match 'cleartext'
    }
}

Describe 'COM recon count excludes machine-wide DCOM defaults' {
    BeforeAll {
        $script:comProf = & (Get-Module TCPK) { param($dir)
            $f = @(
                # app-specific COM: a CLSID the app references / can host
                New-TcpkFinding -Module 'runtime'  -RuleId 'com.instantiable'  -Severity 'MEDIUM' -Confidence 'Confirmed' -Title 'COM class instantiable: {CLSID-1}' -Evidence 'HKCR\CLSID\{CLSID-1}\InprocServer32 -> app.dll' -File 'app.dll'
                New-TcpkFinding -Module 'runtime'  -RuleId 'com.method-surface' -Severity 'LOW'    -Confidence 'Confirmed' -Title 'COM method surface: {CLSID-1}' -Evidence 'IDispatch methods enumerated' -File 'app.dll'
                New-TcpkFinding -Module 'manifest' -RuleId 'msix.com-server'    -Severity 'INFO'   -Confidence 'Inferred'  -Title 'MSIX COM server: {CLSID-2}' -Evidence 'AppxManifest ComServer class' -File 'AppxManifest.xml'
                # machine-wide DCOM defaults (Test-TcpkComMachineDefaults): OS policy, not app COM
                New-TcpkFinding -Module 'os' -RuleId 'com.enable-dcom-network'        -Severity 'MEDIUM' -Confidence 'Confirmed' -Title 'EnableDCOM = Y' -Evidence 'HKLM\SOFTWARE\Microsoft\Ole\EnableDCOM' -File ''
                New-TcpkFinding -Module 'os' -RuleId 'com.machine-default-perms-weak' -Severity 'HIGH'   -Confidence 'Confirmed' -Title 'Weak machine-default COM permission: MachineLaunchRestriction' -Evidence 'HKLM\SOFTWARE\Microsoft\Ole\MachineLaunchRestriction' -File ''
                New-TcpkFinding -Module 'os' -RuleId 'com.machine-default-perms-weak' -Severity 'HIGH'   -Confidence 'Confirmed' -Title 'Weak machine-default COM permission: MachineAccessRestriction' -Evidence 'HKLM\SOFTWARE\Microsoft\Ole\MachineAccessRestriction' -File ''
                New-TcpkFinding -Module 'os' -RuleId 'com.machine-default-absent'     -Severity 'LOW'    -Confidence 'Confirmed' -Title 'No machine-default COM launch/access restriction is set' -Evidence 'HKLM\SOFTWARE\Microsoft\Ole' -File ''
            )
            Get-TcpkTargetProfile -Path $dir -Findings $f
        } $script:work
    }
    It 'counts only the app COM servers, not the machine-wide defaults' {
        $script:comProf.Counts.Com | Should -Be 3
    }
    It 'omits every machine-default rule id from the ComServers list' {
        $titles = @($script:comProf.ComServers | ForEach-Object { "$($_.Title)" })
        ($titles | Where-Object { $_ -match 'machine-default|EnableDCOM' }).Count | Should -Be 0
    }
    It 'keeps the app-registered and manifest COM servers' {
        $titles = @($script:comProf.ComServers | ForEach-Object { "$($_.Title)" })
        ($titles | Where-Object { $_ -match '\{CLSID-1\}' }).Count | Should -BeGreaterThan 0
        ($titles | Where-Object { $_ -match '\{CLSID-2\}' }).Count | Should -Be 1
    }
}
