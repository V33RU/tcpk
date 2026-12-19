# Standalone smoke test. Does not load the TCPK engine or any real reports.
$ErrorActionPreference = 'Stop'
$dir = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString())).FullName
try {
    $reader = [IO.File]::ReadAllText("$PSScriptRoot/Read.ps1")
    $colors = [ordered]@{High='red'}
    function Check-Section($section,$json,$expected,$title) {
        [IO.File]::WriteAllText([IO.Path]::Combine($dir,'fixture.json'),$json)
        $ps = [PowerShell]::Create()
        try {
            $map = @{}
            $map[$section] = 'fixture.json'
            [void]$ps.AddScript($reader).AddArgument($dir).AddArgument($section).AddArgument($map).AddArgument($colors)
            $handle = $ps.BeginInvoke()
            $model = $ps.EndInvoke($handle)[0]
            if ($model.Rows.Count -ne $expected) { throw "$section count mismatch" }
            if ($expected -and $model.Rows[0].Title -ne $title) { throw "$section title mismatch" }
            if ($section -eq 'Findings' -and $expected -and $model.Counts['HIGH'] -ne $expected) { throw 'Severity count mismatch' }
            "$section passed ($expected rows)"
        } finally { $ps.Dispose() }
    }
    Check-Section Findings '[]' 0
    Check-Section Findings '[{"Title":"One","Severity":"High"}]' 1 One
    Check-Section Profile '{"Publisher":"Test"}' 1 Publisher
    Check-Section Components '{"components":[{"name":"Editor","version":"1"}]}' 1 Editor
    Check-Section Hardening '[{"DLL":"Test.dll","ASLR":true}]' 1 Test.dll
    Check-Section Signing '[{"DLL":"Test.dll","Status":"Valid"}]' 1 Test.dll
    Check-Section Logs ('{"message":"First"}' + [Environment]::NewLine + '{"message":"Second"}') 2 First
    $failed = $false
    try { Check-Section Findings '{broken' 0 } catch [Management.Automation.MethodInvocationException] { $failed = $true }
    if (!$failed) { throw 'Malformed JSON was accepted' }
    'Malformed JSON rejected'
    $many = '[' + ((@('{"Title":"Large","Severity":"HIGH"}') * 10000) -join ',') + ']'
    Check-Section Findings $many 10000 Large
} finally {
    [IO.Directory]::Delete($dir,$true)
}
