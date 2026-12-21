#requires -Version 5.1
# G01 Test-TcpkWv2HostObjects -- the WebView2 native-to-JS bridges: AddHostObjectToScript
# (object exposure) and PostSharedBufferToScript (native memory exposure). The check reads the
# strings carried in a managed PE, so the fixtures are managed assemblies whose embedded string
# literals name the APIs. Runs on any host (no ACLs, no live WebView2).

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-wv2ho-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    function New-StrDll([string]$Name, [string]$Literal) {
        $src = "public class $Name { public string A(){ return `"$Literal`"; } }"
        Add-Type -TypeDefinition $src -OutputAssembly (Join-Path $script:work "$Name.dll") -OutputType Library
    }
    New-StrDll 'HostObj' 'frame.AddHostObjectToScript(name, obj)'
    New-StrDll 'HostObjOrigins' 'frame.AddHostObjectToScriptWithOrigins(name, obj, origins)'
    New-StrDll 'SharedRw' 'core.PostSharedBufferToScript buf CoreWebView2SharedBufferAccess ReadWrite'
    New-StrDll 'SharedRo' 'frame.PostSharedBufferToScript shared buffer only'
    New-StrDll 'CleanWv2' 'nothing interesting here'

    $script:all = @(Test-TcpkWv2HostObjects -Path $script:work)
}
AfterAll { if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force -ErrorAction SilentlyContinue } }

Describe 'PostSharedBufferToScript' {
    It 'flags the usage as a MEDIUM Confirmed finding' {
        $r = @($script:all | Where-Object { $_.RuleId -eq 'webview2.post-shared-buffer' })
        @($r).Count     | Should -Be 2
        ($r | ForEach-Object { $_.Severity } | Sort-Object -Unique) | Should -Be 'MEDIUM'
        ($r | ForEach-Object { $_.Confidence } | Sort-Object -Unique) | Should -Be 'Confirmed'
    }
    It 'notes ReadWrite shared-buffer access only when the binary references it' {
        $rw = @($script:all | Where-Object { $_.RuleId -eq 'webview2.post-shared-buffer' -and (Split-Path $_.File -Leaf) -eq 'SharedRw.dll' })[0]
        $ro = @($script:all | Where-Object { $_.RuleId -eq 'webview2.post-shared-buffer' -and (Split-Path $_.File -Leaf) -eq 'SharedRo.dll' })[0]
        $rw.Evidence | Should -Match 'ReadWrite'
        $ro.Evidence | Should -Not -Match 'ReadWrite'
    }
    It 'does not fire on a binary that never names the API' {
        @($script:all | Where-Object { $_.RuleId -eq 'webview2.post-shared-buffer' -and (Split-Path $_.File -Leaf) -eq 'CleanWv2.dll' }).Count | Should -Be 0
    }
}

Describe 'AddHostObjectToScript (unchanged)' {
    It 'still flags plain host-object exposure as HIGH' {
        $r = @($script:all | Where-Object { $_.RuleId -eq 'webview2.add-host-object' -and (Split-Path $_.File -Leaf) -eq 'HostObj.dll' })
        @($r).Count    | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
    }
    It 'does not report the plain rule on the origin-scoped variant' {
        @($script:all | Where-Object { $_.RuleId -eq 'webview2.add-host-object' -and (Split-Path $_.File -Leaf) -eq 'HostObjOrigins.dll' }).Count | Should -Be 0
    }
}

Describe 'AddHostObjectToScriptWithOrigins (origin-scoped bridge)' {
    It 'reports the origin-scoped variant as its own HIGH finding' {
        $r = @($script:all | Where-Object { $_.RuleId -eq 'webview2.host-object-origins' -and (Split-Path $_.File -Leaf) -eq 'HostObjOrigins.dll' })
        @($r).Count    | Should -Be 1
        $r[0].Severity | Should -Be 'HIGH'
        $r[0].Cwe      | Should -Contain 'CWE-942'
        $r[0].Description | Should -Match '"\*"'
    }
    It 'does not fire the origin-scoped rule on the plain variant' {
        @($script:all | Where-Object { $_.RuleId -eq 'webview2.host-object-origins' -and (Split-Path $_.File -Leaf) -eq 'HostObj.dll' }).Count | Should -Be 0
    }
}
