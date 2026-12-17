function Search-TcpkDecompiledCode {
<#
.SYNOPSIS
    Search every method in a .NET assembly across its IL and, when the bundled decompiler
    engine is available, its decompiled C#.

.DESCRIPTION
    IL search is per method and precise. Each match carries the method's metadata token and
    the line number inside that method's IL listing. IL operands cover string literals
    (ldstr), type references (call / newobj / castclass / ...), field names (ldfld / stfld)
    and method calls, so a single IL pass covers method bodies, literals, type references and
    field names.

    C# search runs only when ICSharpCode.Decompiler has loaded. Each type is decompiled once
    and matches are reported with their line number inside that type's C# text, attributed to
    the nearest enclosing member whose name matches a real member of the type. Where no member
    can be identified the match is attributed to the type itself.

.PARAMETER AssemblyPath
    Path to the .NET assembly (.dll or .exe).

.PARAMETER Pattern
    Text or regular expression to find. Treated as a regular expression.

.PARAMETER CaseSensitive
    Match case. Off by default.

.PARAMETER MaxResults
    Stop after this many matches. Default 100.

.PARAMETER Source
    'Both' (default), 'Il', or 'CSharp'.

.OUTPUTS
    One [pscustomobject] per match with: Namespace, Type, Method, Token, LineNumber,
    MatchedLine, Context (Before / After arrays, two lines each), Source ('IL' | 'CSharp').
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AssemblyPath,
        [Parameter(Mandatory)][string]$Pattern,
        [switch]$CaseSensitive,
        [int]$MaxResults = 100,
        [ValidateSet('Both', 'Il', 'CSharp')][string]$Source = 'Both'
    )

    if (-not (Test-Path -LiteralPath $AssemblyPath)) { throw "Assembly not found: $AssemblyPath" }
    if ($MaxResults -lt 1) { $MaxResults = 1 }

    $opts = [Text.RegularExpressions.RegexOptions]::CultureInvariant
    if (-not $CaseSensitive) { $opts = $opts -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase }
    try { $rx = [regex]::new($Pattern, $opts) } catch { throw "Invalid search pattern: $($_.Exception.Message)" }

    $asm = Get-TcpkCecilAssembly -DllPath $AssemblyPath
    if ($null -eq $asm) { throw "Could not read '$AssemblyPath' as a managed .NET assembly." }

    $path = $AssemblyPath
    try { $path = (Resolve-Path -LiteralPath $AssemblyPath -ErrorAction Stop).Path } catch { }

    $wantIl = $Source -ne 'CSharp'
    $wantCs = ($Source -ne 'Il') -and (Test-TcpkDecompilerEngineAvailable)

    $results = New-Object 'System.Collections.Generic.List[object]'

    # Build one match record from a line array and the index of the matched line.
    $newMatch = {
        param($lines, $idx, $ns, $type, $method, $token, $src)
        $before = New-Object 'System.Collections.Generic.List[string]'
        for ($b = [Math]::Max(0, $idx - 2); $b -lt $idx; $b++) { $before.Add($lines[$b]) }
        $after = New-Object 'System.Collections.Generic.List[string]'
        for ($a = $idx + 1; $a -le [Math]::Min($lines.Count - 1, $idx + 2); $a++) { $after.Add($lines[$a]) }
        [pscustomobject]@{
            Namespace   = $ns
            Type        = $type
            Method      = $method
            Token       = $token
            LineNumber  = $idx + 1
            MatchedLine = $lines[$idx]
            Context     = [pscustomobject]@{ Before = $before.ToArray(); After = $after.ToArray() }
            Source      = $src
        }
    }

    foreach ($t in $asm.MainModule.GetTypes()) {
        if ($results.Count -ge $MaxResults) { break }
        $ns = [string]$t.Namespace
        $typeName = $t.FullName
        $typeToken = $t.MetadataToken.ToInt32()

        if ($wantIl) {
            foreach ($m in $t.Methods) {
                if ($results.Count -ge $MaxResults) { break }
                if (-not $m.HasBody) { continue }
                $mtoken = $m.MetadataToken.ToInt32()
                $il = New-Object 'System.Collections.Generic.List[string]'
                foreach ($ins in $m.Body.Instructions) {
                    $operand = if ($null -ne $ins.Operand) { ' ' + [string]$ins.Operand } else { '' }
                    $il.Add(("IL_{0:X4}: {1,-12}{2}" -f $ins.Offset, $ins.OpCode.Name, $operand))
                }
                $arr = $il.ToArray()
                for ($i = 0; $i -lt $arr.Count -and $results.Count -lt $MaxResults; $i++) {
                    if ($rx.IsMatch($arr[$i])) {
                        $results.Add((& $newMatch $arr $i $ns $typeName $m.Name $mtoken 'IL'))
                    }
                }
            }
        }

        if ($wantCs -and $results.Count -lt $MaxResults) {
            $cs = $null
            try { $cs = Get-TcpkCSharpDecompile -Dll $path -TypeFullName $typeName } catch { $cs = $null }
            if ($cs) {
                $csLines = @($cs -split '\r?\n')
                # Map a declared member name to its token so a C# match can name its method.
                $memberTokens = @{}
                foreach ($mm in $t.Methods) { if (-not $memberTokens.ContainsKey($mm.Name)) { $memberTokens[$mm.Name] = $mm.MetadataToken.ToInt32() } }
                foreach ($pp in $t.Properties) { if (-not $memberTokens.ContainsKey($pp.Name)) { $memberTokens[$pp.Name] = $pp.MetadataToken.ToInt32() } }
                $curMethod = ''
                $curToken = $typeToken
                for ($i = 0; $i -lt $csLines.Count -and $results.Count -lt $MaxResults; $i++) {
                    $line = $csLines[$i]
                    # A member name followed by '(' marks a declaration. Skip a name preceded
                    # by '.', which is an invocation (this.Foo(...)) not a declaration, so a
                    # call to a same-named method does not re-attribute the current member.
                    $decl = [regex]::Match($line, '(?<n>[A-Za-z_]\w*)\s*(?:<[^>]*>\s*)?\(')
                    if ($decl.Success -and $memberTokens.ContainsKey($decl.Groups['n'].Value) -and
                        -not ($decl.Index -gt 0 -and $line[$decl.Index - 1] -eq '.')) {
                        $curMethod = $decl.Groups['n'].Value
                        $curToken = $memberTokens[$curMethod]
                    }
                    if ($rx.IsMatch($line)) {
                        $results.Add((& $newMatch $csLines $i $ns $typeName $curMethod $curToken 'CSharp'))
                    }
                }
            }
        }
    }

    return $results.ToArray()
}
