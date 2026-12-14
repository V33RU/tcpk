# PowerShell 7 Add-Type can omit the Win32 version resource on Windows.
# Compile the fixture with the framework compiler there and validate its metadata.
function Write-TcpkVersionStub {
    param([string]$Source, [string]$Path, [string]$Version)
    if ($env:OS -ne 'Windows_NT') {
        Add-Type -TypeDefinition $Source -OutputAssembly $Path -OutputType Library
        return
    }
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
    $sourcePath = [IO.Path]::ChangeExtension($Path, '.cs')
    [IO.File]::WriteAllText($sourcePath, $Source)
    $messages = & $compiler /nologo /target:library "/out:$Path" $sourcePath 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Version fixture compilation failed: $messages" }
    $actual = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileVersion
    if ($actual -ne $Version) { throw "Expected fixture FileVersion '$Version', got '$actual'." }
}
