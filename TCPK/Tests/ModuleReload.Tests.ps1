#requires -Version 5.1
# A session that imports the module again after PowerShell dropped its cache of compiled scripts gets
# a new TcpkFinding class. A generic type that names the class, such as List[TcpkFinding], still
# resolves to the old one, and every Add to it throws.

BeforeAll {
    $script:ModuleRoot = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
    $script:Psd1 = Join-Path $script:ModuleRoot 'TCPK.psd1'
}

Describe 'Importing the module again in a long session' {
    It 'still resolves findings when the class was compiled anew' {
        # In a process of its own, because it empties the script cache.
        $child = Join-Path $TestDrive 'reload.ps1'
        Set-Content -LiteralPath $child -Encoding Ascii -Value @'
param([string]$Psd1)
$last = $null
foreach ($round in 1, 2) {
    Import-Module $Psd1 -Force -WarningAction SilentlyContinue
    $r = & (Get-Module TCPK) {
        $f = @('C:\a.dll', 'C:\b.dll') | ForEach-Object {
            New-TcpkFinding -Module 'static' -RuleId 'reload.test' -Severity 'LOW' -Confidence 'Inferred' -Title 'reload' -File $_ -Evidence 'e'
        }
        $n = try { "$(@($f | Resolve-TcpkFindings).Count)" } catch { "threw: $_" }
        [pscustomobject]@{ Type = $f[0].GetType(); Result = $n }
    }
    "round=$round new-class=$(-not [object]::ReferenceEquals($last, $r.Type)) result=$($r.Result)"
    $last = $r.Type
    for ($i = 0; $i -lt 1100; $i++) { [void][scriptblock]::Create("'$round-$i'") }
}
'@
        $exe = (Get-Process -Id $PID).Path
        $out = @(& $exe -NoProfile -File $child -Psd1 $script:Psd1 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -like 'round=*' })
        $out.Count | Should -Be 2
        $out[0] | Should -BeLike '*result=1'
        $out[1] | Should -BeLike '*result=1'
        if ($out[1] -notlike '*new-class=True*') { Set-ItResult -Inconclusive -Because 'this PowerShell kept the compiled class' }
    }

    It 'names no module class inside a generic type' {
        $hits = foreach ($file in (Get-ChildItem -LiteralPath $script:ModuleRoot -Recurse -File)) {
            if ($file.Extension -notin '.ps1', '.psm1' -or (Split-Path $file.DirectoryName -Leaf) -eq 'Tests') { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            $ast.FindAll({ param($n)
                (($n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst]) -and
                    "$($n.TypeName.FullName)" -match '\[.*\bTcpkFinding\b') -or
                ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match '^[\w.]+\[.*\bTcpkFinding\b.*\]$')
            }, $true) | ForEach-Object { "$($file.Name):$($_.Extent.StartLineNumber) $($_.Extent.Text)" }
        }
        @($hits) -join "`n" | Should -BeNullOrEmpty
    }
}
