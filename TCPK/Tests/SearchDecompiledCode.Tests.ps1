#requires -Version 5.1
# Search-TcpkDecompiledCode: cross-method search over IL (always, via Mono.Cecil) and over
# decompiled C# (only where ICSharpCode.Decompiler loads). The fixture uses only modern BCL
# types, so it compiles under both the .NET Framework and .NET Core. IL assertions run wherever
# Cecil is present; C# assertions are gated on the decompiler engine.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:cecil = $false
    try { $script:cecil = & (Get-Module TCPK) { Test-TcpkCecilAvailable } } catch { }
    $script:cs = $false

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ("tcpk-search-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    if ($script:cecil) {
        $code = @'
namespace Acme.Core {
    public class DbAccess {
        private string connString = "Server=db;Password=needleSECRET;";
        public string GetConn() { return connString; }
        public bool CheckLogin(string user) {
            string q = "SELECT * FROM users WHERE name='" + user + "'";
            return q.Length > 0;
        }
    }
}
'@
        $script:dll = Join-Path $script:work 'Acme.Core.dll'
        Add-Type -TypeDefinition $code -OutputAssembly $script:dll -OutputType Library
        $script:textFile = Join-Path $script:work 'notes.txt'
        [IO.File]::WriteAllText($script:textFile, 'this is not a PE')
        # Gate the C# tests on a real decompile working, not just the engine type resolving.
        # On a non-.NET-Framework host the type loads but DecompileTypeAsString throws, so the
        # C# path returns nothing; those tests then skip rather than fail.
        try {
            $probe = & (Get-Module TCPK) { param($d) Get-TcpkCSharpDecompile -Dll $d -TypeFullName 'Acme.Core.DbAccess' } $script:dll
            $script:cs = [bool]$probe
        } catch { $script:cs = $false }
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch {}
    }
}

Describe 'Search-TcpkDecompiledCode (IL)' {
    BeforeEach { if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil (ILSpy) not available' } }

    It 'finds a string literal in IL with full location fields' {
        $r = @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'needleSECRET')
        $r.Count | Should -BeGreaterThan 0
        $m = $r | Where-Object { $_.Source -eq 'IL' } | Select-Object -First 1
        $m | Should -Not -BeNullOrEmpty
        $m.Namespace | Should -BeExactly 'Acme.Core'
        $m.Type | Should -BeExactly 'Acme.Core.DbAccess'
        $m.Method | Should -BeExactly '.ctor'
        $m.Token | Should -BeGreaterThan 0
        $m.LineNumber | Should -BeGreaterThan 0
        $m.MatchedLine | Should -Match 'ldstr'
        $m.MatchedLine | Should -Match 'needleSECRET'
        $m.Source | Should -BeExactly 'IL'
        $m.Context.PSObject.Properties.Name | Should -Contain 'Before'
        $m.Context.PSObject.Properties.Name | Should -Contain 'After'
    }

    It 'finds a SQL string literal inside the method that builds it' {
        $r = @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'SELECT \* FROM')
        ($r | Where-Object { $_.Method -eq 'CheckLogin' }) | Should -Not -BeNullOrEmpty
    }

    It 'is case-insensitive by default and case-sensitive on request' {
        @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'needlesecret').Count | Should -BeGreaterThan 0
        @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'needlesecret' -CaseSensitive).Count | Should -Be 0
    }

    It 'treats the pattern as a regular expression' {
        @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'Password=\w+').Count | Should -BeGreaterThan 0
    }

    It 'caps the result count at MaxResults' {
        @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'IL_' -MaxResults 2).Count | Should -Be 2
    }

    It 'returns no C# matches when asked for Il only' {
        @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'needleSECRET' -Source Il |
            Where-Object { $_.Source -eq 'CSharp' }).Count | Should -Be 0
    }

    It 'throws on a missing file' {
        { Search-TcpkDecompiledCode -AssemblyPath (Join-Path $script:work 'nope.dll') -Pattern 'x' } | Should -Throw '*not found*'
    }

    It 'throws on a file that is not a managed assembly' {
        { Search-TcpkDecompiledCode -AssemblyPath $script:textFile -Pattern 'x' } | Should -Throw '*managed*'
    }

    It 'throws on an invalid regular expression' {
        { Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern '[' } | Should -Throw '*Invalid search pattern*'
    }
}

Describe 'Search-TcpkDecompiledCode (C#)' {
    BeforeEach {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil (ILSpy) not available' }
        elseif (-not $script:cs) { Set-ItResult -Skipped -Because 'the C# decompiler engine (ICSharpCode.Decompiler) is not loaded on this host' }
    }

    It 'finds a match in decompiled C# and attributes it to a member' {
        $r = @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'SELECT \* FROM' -Source CSharp)
        $r.Count | Should -BeGreaterThan 0
        $r[0].Source | Should -BeExactly 'CSharp'
        $r[0].Method | Should -BeExactly 'CheckLogin'
    }

    It 'Both returns IL and C# matches together' {
        $sources = @(Search-TcpkDecompiledCode -AssemblyPath $script:dll -Pattern 'SELECT' -Source Both | Select-Object -Expand Source -Unique)
        $sources | Should -Contain 'IL'
        $sources | Should -Contain 'CSharp'
    }
}
