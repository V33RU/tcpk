#requires -Version 5.1
# Pester 5: every named parameter the front ends pass to a TCPK command exists on that command.
# A parameter removed from a cmdlet leaves the caller failing at run time with a binding error
# (tcpk_cve_match kept passing -IncludePatched after Get-TcpkCveMatches dropped it in v2.2.0), and
# nothing else in the suite calls those code paths. Static: the files are parsed, not run.

BeforeAll {
    $script:repo = Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent
    Import-Module (Join-Path $script:repo 'TCPK/TCPK.psd1') -Force
    $script:common = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters) + @('ProgressAction')
    function Get-TestUnknownParams([string]$File) {
        $t = $null; $e = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$t, [ref]$e)
        foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $c.GetCommandName()
            if (-not $name -or $name -notlike '*-Tcpk*') { continue }
            $cmd = Get-Command -Name $name -Module TCPK -ErrorAction SilentlyContinue
            if (-not $cmd) { continue }
            foreach ($el in $c.CommandElements) {
                if ($el -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
                $p = $el.ParameterName
                if ($script:common -contains $p) { continue }
                $names = @($cmd.Parameters.Keys) + @($cmd.Parameters.Values | ForEach-Object { $_.Aliases })
                if (-not @($names | Where-Object { $_ -like "$p*" }).Count) { '{0}:{1} {2} -{3}' -f (Split-Path $File -Leaf), $el.Extent.StartLineNumber, $name, $p }
            }
        }
    }
}

Describe 'front ends pass only parameters that exist' {
    It '<_> names no parameter its TCPK command lacks' -ForEach @(
        'Start-TcpkMcpServer.ps1', 'Start-TCPKGui.ps1', 'GUI-Hybrid/HybridScan.ps1', 'GUI-Hybrid/Start-TcpkHybrid.ps1', 'GUI-Hybrid/HybridBridge.ps1'
    ) {
        $f = Join-Path $script:repo $_
        Test-Path -LiteralPath $f | Should -BeTrue
        @(Get-TestUnknownParams -File $f) | Should -BeNullOrEmpty
    }

    It 'catches a parameter the command does not have' {
        $tmp = Join-Path $script:repo 'work/test-frontendparams'
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        $probe = Join-Path $tmp 'probe.ps1'
        Set-Content -LiteralPath $probe -Value 'Get-TcpkCveMatches -Path x -IncludePatched' -Encoding ASCII
        try { @(Get-TestUnknownParams -File $probe) | Should -Be @('probe.ps1:1 Get-TcpkCveMatches -IncludePatched') }
        finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
