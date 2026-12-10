#requires -Version 5.1
# Soundness of the IL provers that can demote or confirm a finding on their own:
#   - Test-TcpkIlReturnsTrueUnconditionally turns a cert callback into a CRITICAL
#     'Confirmed' accept-all, so it must only fire when the value returned is the
#     constant true.
#   - Get-TcpkIlNeutralizer turns a tainted sink into INFO 'Likely-FP (IL)', so a deny
#     check, a guard on another value, or ArgumentList next to a tainted file name must
#     never count as a neutralizer, while a real allow-list on the sink text still does.
# Fixtures are compiled at run time in a debug and a release build. ArgumentList only
# exists on .NET Core, so those cases skip on Windows PowerShell 5.1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:cecil = $false
    try { $script:cecil = [bool](& (Get-Module TCPK) { Test-TcpkCecilAvailable }) } catch { }

    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-ilns-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    # unique type names, in case a host loads the fixture assemblies
    $script:sfx = [guid]::NewGuid().ToString('N').Substring(0, 8)

    # Add-Type takes -CompilerOptions only on PowerShell 6+, so 5.1 builds the release
    # fixture through CodeDom (CodeDom itself throws on .NET Core).
    function script:Build([string]$name, [string]$src, [switch]$Release) {
        $p = Join-Path $script:work ($name + '.dll')
        try {
            if (-not $Release) {
                Add-Type -TypeDefinition $src -OutputAssembly $p -OutputType Library -ErrorAction Stop
            } elseif ($PSVersionTable.PSEdition -eq 'Core') {
                $opt = @{ CompilerOptions = '-optimize+' }
                Add-Type -TypeDefinition $src -OutputAssembly $p -OutputType Library -ErrorAction Stop @opt
            } else {
                $prov = New-Object Microsoft.CSharp.CSharpCodeProvider
                $cp = New-Object System.CodeDom.Compiler.CompilerParameters
                $cp.GenerateExecutable = $false
                $cp.OutputAssembly = $p
                $cp.CompilerOptions = '/optimize+'
                [void]$cp.ReferencedAssemblies.Add('System.dll')
                $res = $prov.CompileAssemblyFromSource($cp, $src)
                if ($res.Errors.HasErrors) { return $null }
            }
        } catch { return $null }
        if (Test-Path -LiteralPath $p) { return $p }
        return $null
    }

    # Why an It has to skip, or '' when its fixture is ready.
    function script:Missing($dll, [string]$what) {
        if (-not $script:cecil) { return 'Mono.Cecil not available' }
        if (-not $dll) { return "the $what fixture did not compile" }
        return ''
    }

    function script:Verdict([string]$il) {
        & (Get-Module TCPK) { param($x) Test-TcpkIlReturnsTrueUnconditionally -Il $x } $il
    }

    function script:Usage([string]$dll, [string]$frag, [string]$method) {
        & (Get-Module TCPK) { param($p, $f, $m)
            $gp = @{ DllPath = $p; TypeFragment = $f; Injection = $true }
            if ($m) { $gp.MethodName = $m }
            Get-TcpkCallsiteUsage @gp
        } $dll $frag $method
    }

    # Sites of one enclosing type whose argument is tainted.
    function script:TaintedSites($usage, [string]$typeName) {
        @($usage.Sites | Where-Object { $_.ArgKind -eq 'tainted' -and "$($_.Enclosing)" -like "$typeName::*" })
    }

    function script:Judge([string]$dll, [string]$rule) {
        & (Get-Module TCPK) { param($p, $r)
            $f = New-TcpkFinding -Module 'static' -RuleId $r -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title 'sink' -File $p -Evidence 'sink'
            ,($f | Confirm-TcpkCallsiteUsage)
        } $dll $rule
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        try { [System.IO.Directory]::Delete($script:work, $true) } catch { }
    }
}

Describe 'S05#0 cert callback prover: only a returned constant true is an accept-all' {
    BeforeAll {
        $s = $script:sfx
        $src = @"
using System; using System.Net.Security; using System.Security.Cryptography.X509Certificates;
public interface IV$s { bool Check(X509Certificate c, X509Chain ch, bool strict); }
public class Net$s {
    public IV$s _v;
    public static bool Static(X509Certificate c) { return c != null; }
    public bool Cb(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return _v.Check(c, ch, true); }
    public bool Revoke(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { ch.ChainPolicy.RevocationMode = X509RevocationMode.Online; return ch.Build(new X509Certificate2(c)); }
    public bool ThrowCheck(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { _v.Check(c, ch, true); return true; }
    public bool TryCatch(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { try { return Static(c); } catch { return true; } }
    public bool All(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }
    public bool LogAll(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { Console.WriteLine(e); return true; }
}
"@
        $script:tlsDll = @{}
        if ($script:cecil) {
            $script:tlsDll['D'] = Build "Tls${s}D" $src
            $script:tlsDll['R'] = Build "Tls${s}R" $src -Release
        }
    }

    # IL text exactly as Get-TcpkTlsCallbackVerdicts builds it (Add-Type debug output).
    It 'does not confirm a callback that returns a helper result' {
        $il = @'
// App.Net::Cb
// returns Boolean
nop
ldarg.0
ldfld IV App.Net::_v
ldarg.2
ldarg.3
ldc.i4.1
callvirt System.Boolean IV::Check(System.Security.Cryptography.X509Certificates.X509Certificate,System.Security.Cryptography.X509Certificates.X509Chain,System.Boolean)
stloc.0
br.s IL_0012: ldloc.0
ldloc.0
ret
'@
        (Verdict $il).Verdict | Should -Not -Be 'unconditional-true'
    }

    It 'does not confirm a callback that returns X509Chain.Build after setting RevocationMode' {
        $il = @'
// App.Net::Revoke
// returns Boolean
nop
ldarg.3
callvirt System.Security.Cryptography.X509Certificates.X509ChainPolicy System.Security.Cryptography.X509Certificates.X509Chain::get_ChainPolicy()
ldc.i4.1
callvirt System.Void System.Security.Cryptography.X509Certificates.X509ChainPolicy::set_RevocationMode(System.Security.Cryptography.X509Certificates.X509RevocationMode)
nop
ldarg.3
ldarg.2
newobj System.Void System.Security.Cryptography.X509Certificates.X509Certificate2::.ctor(System.Security.Cryptography.X509Certificates.X509Certificate)
callvirt System.Boolean System.Security.Cryptography.X509Certificates.X509Chain::Build(System.Security.Cryptography.X509Certificates.X509Certificate2)
stloc.0
br.s IL_001d: ldloc.0
ldloc.0
ret
'@
        (Verdict $il).Verdict | Should -Not -Be 'unconditional-true'
    }

    It 'does not confirm try { return Check(c); } catch { return true; }' {
        $il = @'
// App.Net::TryCatch
// returns Boolean
nop
nop
ldarg.2
call System.Boolean App.Net::Check(System.Security.Cryptography.X509Certificates.X509Certificate)
stloc.0
leave.s IL_0011: ldloc.0
pop
nop
ldc.i4.1
stloc.0
leave.s IL_0011: ldloc.0
ldloc.0
ret
'@
        (Verdict $il).Verdict | Should -Not -Be 'unconditional-true'
    }

    It 'does not confirm a callback that runs a validator and then returns true' {
        # the validator rejects by throwing; returning true afterwards is not accept-all
        $il = @'
// App.Net::ThrowCheck
// returns Boolean
nop
ldarg.0
ldfld IV App.Net::_v
ldarg.2
ldarg.3
ldc.i4.1
callvirt System.Boolean IV::Check(System.Security.Cryptography.X509Certificates.X509Certificate,System.Security.Cryptography.X509Certificates.X509Chain,System.Boolean)
pop
ldc.i4.1
stloc.0
br.s IL_0014: ldloc.0
ldloc.0
ret
'@
        (Verdict $il).Verdict | Should -Not -Be 'unconditional-true'
    }

    It 'does not confirm a listing that Get-TcpkMethodIl cut short' {
        # proves true up to the cut, so only the truncation check keeps it open
        $il = "// App.Net::Big`n// returns Boolean, 900 IL instructions`n  ldc.i4.1    `n  ret         `n  ... (truncated)`n"
        $v = Verdict $il
        $v.Verdict | Should -Be 'inconclusive'
        $v.Reason  | Should -BeLike '*truncated*'
    }

    It 'still confirms the real accept-all shapes' {
        (Verdict "// A::B`n// returns Boolean`nldc.i4.1`nret").Verdict | Should -Be 'unconditional-true'
        (Verdict "// A::B`n// returns Boolean`nnop`nldc.i4.1`nstloc.0`nbr.s IL_0005: ldloc.0`nldloc.0`nret").Verdict |
            Should -Be 'unconditional-true'
        $log = "// A::B`n// returns Boolean`nnop`nldarg.s e`nbox System.Net.Security.SslPolicyErrors`n" +
               "call System.Void System.Console::WriteLine(System.Object)`nnop`nldc.i4.1`nstloc.0`n" +
               "br.s IL_0012: ldloc.0`nldloc.0`nret"
        (Verdict $log).Verdict | Should -Be 'unconditional-true'
        # Get-TcpkMethodIl layout (padded opcode column)
        (Verdict "// A::B`n// returns Boolean, 2 IL instructions`n  ldc.i4.1    `n  ret         `n").Verdict |
            Should -Be 'unconditional-true'
    }

    It 'flags only the real accept-all callbacks in a compiled assembly (<build>)' -ForEach @(@{ build = 'D' }, @{ build = 'R' }) {
        $why = Missing $script:tlsDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $hits = @(& (Get-Module TCPK) { param($p) Get-TcpkTlsCallbackVerdicts -DllPath $p } $script:tlsDll[$build] |
                  Where-Object { $_.Kind -eq 'unconditional-true' } | ForEach-Object { $_.Method } | Sort-Object)
        ($hits -join ',') | Should -Be 'All,LogAll'
    }
}

Describe 'S05#1 regex neutralizer: only an allow-list on the sink value counts' {
    BeforeAll {
        $s = $script:sfx
        # FakeDb*.SqlCommand matches the 'SqlCommand' sink fragment without System.Data
        $script:rxSrc = @"
using System; using System.IO; using System.Diagnostics; using System.Text.RegularExpressions;
namespace FakeDb$s { public class SqlConnection {} public class SqlCommand { public SqlCommand(string s, SqlConnection c) {} public string CommandText { get; set; } } }
public class DenyEmpty$s { public void Run(string cmd) { if (Regex.IsMatch(cmd, "^$")) return; Process.Start(cmd, "x"); } }
public class DenyArg$s { public void Run(string arg) { if (Regex.IsMatch(arg, "^-.*$")) return; Process.Start("tool.exe", arg); } }
public class OtherVal$s { public void Run(string name, string arg) { if (!Regex.IsMatch(name, "^[a-z]+$")) return; Process.Start("tool.exe", arg); } }
public class AnyChar$s { public void Run(string arg) { if (!Regex.IsMatch(arg, "^-.*$")) return; Process.Start("tool.exe", arg); } }
public class FileName$s { public void Run(string exe) { if (!Regex.IsMatch(exe, "^[a-z]+$")) return; Process.Start(exe, "--version"); } }
public class Reassign$s { public void Run(string arg, string other) { if (!Regex.IsMatch(arg, "^[a-z]+$")) return; arg = other; Process.Start("tool.exe", arg); } }
public class FileField$s { public string Exe; public void Run(string arg) { if (!Regex.IsMatch(arg, "^[a-z]+$")) return; Process.Start(Exe, arg); } }
public class Combine$s { public string Root; public string Run(string name) { if (!Regex.IsMatch(name, "^[a-z]+$")) return null; return Path.Combine(Root, name); } }
public class SqlMix$s { public void Run(string id, string col, FakeDb$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeDb$s.SqlCommand("SELECT " + col + " FROM t WHERE id=" + id, conn); } }
public class SqlFmtMix$s { public void Run(string id, string col, FakeDb$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeDb$s.SqlCommand(string.Format("SELECT {0} FROM {1} WHERE {2}={3} {4}", new object[] { "a", col, "id", id, "" }), conn); } }
public class Allow$s { public void Run(string arg) { if (!Regex.IsMatch(arg, "^[a-z]+$")) return; Process.Start("tool.exe", arg); } }
public class Block$s { public void Run(string arg) { if (Regex.IsMatch(arg, "^[a-z]+$")) { Process.Start("tool.exe", arg); } } }
public class Throws$s { public void Run(string arg) { if (!Regex.IsMatch(arg, "^[a-z]+$")) throw new ArgumentException("bad"); Process.Start("tool.exe", "--name " + arg); } }
public class PsiArgs$s { public void Run(string arg, ProcessStartInfo psi) { if (!Regex.IsMatch(arg, "^[a-z]+$")) return; psi.Arguments = arg; } }
public class SqlCtor$s { public void Run(string id, FakeDb$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeDb$s.SqlCommand("SELECT * FROM t WHERE id=" + id, conn); } }
public class SqlText$s { public void Run(string id, FakeDb$s.SqlCommand cmd) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; cmd.CommandText = "SELECT * FROM t WHERE id=" + id; } }
public class SqlField$s { public FakeDb$s.SqlConnection Conn; public FakeDb$s.SqlCommand Cmd; public void Run(string id) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; Cmd.CommandText = "SELECT * FROM t WHERE id=" + id; new FakeDb$s.SqlCommand("SELECT * FROM t WHERE id=" + id, Conn); } }
public class SqlFmt$s { public void Run(string id, FakeDb$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeDb$s.SqlCommand(string.Format("SELECT {0} FROM {1} WHERE {2}={3} {4}", new object[] { "a", "t", "id", id, "" }), conn); } }
"@
        $script:rxDll = @{}
        $script:denyOnly = $null; $script:sqlOnly = $null
        if ($script:cecil) {
            $script:rxDll['D'] = Build "Rx${s}D" $script:rxSrc
            $script:rxDll['R'] = Build "Rx${s}R" $script:rxSrc -Release
            $script:denyOnly = Build "RxDeny$s" "using System.Diagnostics; using System.Text.RegularExpressions; public class DenyOnly$s { public void Run(string arg) { if (Regex.IsMatch(arg, `"^-.*$`")) return; Process.Start(`"tool.exe`", arg); } }"
            $script:sqlOnly = Build "RxSql$s" @"
using System.Text.RegularExpressions;
namespace FakeSql$s { public class SqlConnection {} public class SqlCommand { public SqlCommand(string s, SqlConnection c) {} public string CommandText { get; set; } } }
public class SqlOnly$s {
    public void ById(string id, FakeSql$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeSql$s.SqlCommand("SELECT * FROM t WHERE id=" + id, conn); }
    public void Text(string id, FakeSql$s.SqlCommand cmd) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; cmd.CommandText = "SELECT * FROM t WHERE id=" + id; }
}
"@
            # The legacy .NET Framework csc fills an array initializer through a temp local
            # instead of dup. Roslyn never emits that, so the bodies are rebuilt with Cecil:
            #   if (!IsMatch(id)) return; new SqlCommand(Format("{0}{1}", tmp = new object[2],
            #   tmp[0] = <"a" or col>, tmp[1] = id, tmp), conn)
            $tmpSrc = Build "RxTmp$s" @"
using System.Text.RegularExpressions;
namespace FakeTmp$s { public class SqlConnection {} public class SqlCommand { public SqlCommand(string s, SqlConnection c) {} } }
public class TmpFmt$s { public void Run(string id, string col, FakeTmp$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeTmp$s.SqlCommand(string.Format("{0}{1}", new object[] { "a", id }), conn); } }
public class TmpFmtMix$s { public void Run(string id, string col, FakeTmp$s.SqlConnection conn) { if (!Regex.IsMatch(id, "^[0-9]+$")) return; new FakeTmp$s.SqlCommand(string.Format("{0}{1}", new object[] { "a", id }), conn); } }
"@
            $script:tmpDll = $null
            if ($tmpSrc) {
                $out = Join-Path $script:work "RxTmpL$s.dll"
                try {
                    & (Get-Module TCPK) { param($in, $out)
                        $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($in)
                        try {
                            foreach ($t in $asm.MainModule.Types) {
                                if ($t.Name -notlike 'TmpFmt*') { continue }
                                $body = @($t.Methods | Where-Object { $_.Name -eq 'Run' })[0].Body
                                $old = @($body.Instructions)
                                $isMatch = @($old | Where-Object { "$($_.Operand)" -like '*::IsMatch(*' })[0].Operand
                                $fmt     = @($old | Where-Object { "$($_.Operand)" -like '*String::Format(*' })[0].Operand
                                $ctor    = @($old | Where-Object { $_.OpCode.Name -eq 'newobj' })[0].Operand
                                $objT    = @($old | Where-Object { $_.OpCode.Name -eq 'newarr' })[0].Operand
                                $body.Instructions.Clear(); $body.Variables.Clear()
                                $body.Variables.Add((New-Object Mono.Cecil.Cil.VariableDefinition ($asm.MainModule.ImportReference([object[]]))))
                                $il = $body.GetILProcessor(); $C = [Mono.Cecil.Cil.OpCodes]
                                $first = $il.Create($C::Ldstr, 'a')
                                if ($t.Name -like 'TmpFmtMix*') { $first = $il.Create($C::Ldarg_2) }
                                $go = $il.Create($C::Ldstr, '{0}{1}')
                                foreach ($x in @(
                                    $il.Create($C::Ldarg_1), $il.Create($C::Ldstr, '^[0-9]+$'), $il.Create($C::Call, $isMatch),
                                    $il.Create($C::Brtrue_S, $go), $il.Create($C::Ret), $go,
                                    $il.Create($C::Ldc_I4_2), $il.Create($C::Newarr, $objT), $il.Create($C::Stloc_0),
                                    $il.Create($C::Ldloc_0), $il.Create($C::Ldc_I4_0), $first, $il.Create($C::Stelem_Ref),
                                    $il.Create($C::Ldloc_0), $il.Create($C::Ldc_I4_1), $il.Create($C::Ldarg_1), $il.Create($C::Stelem_Ref),
                                    $il.Create($C::Ldloc_0), $il.Create($C::Call, $fmt), $il.Create($C::Ldarg_3),
                                    $il.Create($C::Newobj, $ctor), $il.Create($C::Pop), $il.Create($C::Ret))) { $il.Append($x) }
                            }
                            $asm.Write($out)
                        } finally { $asm.Dispose() }
                    } $tmpSrc $out
                    if (Test-Path -LiteralPath $out) { $script:tmpDll = $out }
                } catch { $script:tmpDll = $null }
            }
        }
    }

    It 'does not neutralize a sink guarded by a deny check (<cls>, <build>)' -ForEach @(
        @{ cls = 'DenyEmpty'; build = 'D' }, @{ cls = 'DenyEmpty'; build = 'R' },
        @{ cls = 'DenyArg';   build = 'D' }, @{ cls = 'DenyArg';   build = 'R' }
    ) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] 'System.Diagnostics.Process' $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'none' }).Count | Should -Be 0
    }

    It 'does not neutralize when the guard does not bound the sink text (<cls>, <build>)' -ForEach @(
        @{ cls = 'OtherVal';  build = 'D' }, @{ cls = 'OtherVal';  build = 'R' },
        @{ cls = 'Reassign';  build = 'D' }, @{ cls = 'Reassign';  build = 'R' },
        @{ cls = 'FileName';  build = 'D' }, @{ cls = 'FileName';  build = 'R' },
        @{ cls = 'AnyChar';   build = 'D' }, @{ cls = 'AnyChar';   build = 'R' },
        @{ cls = 'FileField'; build = 'D' }, @{ cls = 'FileField'; build = 'R' }
    ) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] 'System.Diagnostics.Process' $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'none' }).Count | Should -Be 0
    }

    It 'does not neutralize when another dynamic value reaches a text parameter (<cls>, <build>)' -ForEach @(
        @{ cls = 'Combine';   frag = 'System.IO.Path'; build = 'D' }, @{ cls = 'Combine';   frag = 'System.IO.Path'; build = 'R' },
        @{ cls = 'SqlMix';    frag = 'SqlCommand';     build = 'D' }, @{ cls = 'SqlMix';    frag = 'SqlCommand';     build = 'R' },
        @{ cls = 'SqlFmtMix'; frag = 'SqlCommand';     build = 'D' }, @{ cls = 'SqlFmtMix'; frag = 'SqlCommand';     build = 'R' }
    ) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] $frag $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'none' }).Count | Should -Be 0
    }

    It 'still neutralizes a real allow-list guard (<cls>, <build>)' -ForEach @(
        @{ cls = 'Allow';  build = 'D' }, @{ cls = 'Allow';  build = 'R' },
        @{ cls = 'Block';  build = 'D' }, @{ cls = 'Block';  build = 'R' },
        @{ cls = 'Throws'; build = 'D' }, @{ cls = 'Throws'; build = 'R' }
    ) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] 'System.Diagnostics.Process' $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'allowlist-regex' }).Count | Should -Be 0
    }

    # The receiver and a SqlConnection-style parameter carry no text, so a dynamic value
    # there must not cancel the guard on the text itself.
    It 'still neutralizes an allow-listed value next to a dynamic receiver or connection (<cls>, <build>)' -ForEach @(
        @{ cls = 'PsiArgs';  frag = 'System.Diagnostics.ProcessStartInfo'; build = 'D' },
        @{ cls = 'PsiArgs';  frag = 'System.Diagnostics.ProcessStartInfo'; build = 'R' },
        @{ cls = 'SqlCtor';  frag = 'SqlCommand'; build = 'D' }, @{ cls = 'SqlCtor';  frag = 'SqlCommand'; build = 'R' },
        @{ cls = 'SqlText';  frag = 'SqlCommand'; build = 'D' }, @{ cls = 'SqlText';  frag = 'SqlCommand'; build = 'R' },
        @{ cls = 'SqlFmt';   frag = 'SqlCommand'; build = 'D' }, @{ cls = 'SqlFmt';   frag = 'SqlCommand'; build = 'R' }
    ) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] $frag $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'allowlist-regex' }).Count | Should -Be 0
    }

    It 'credits the guard when the command and connection are fields read through this (<build>)' -ForEach @(@{ build = 'D' }, @{ build = 'R' }) {
        $why = Missing $script:rxDll[$build] "$build build"
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:rxDll[$build] 'SqlCommand' $null
        $t = TaintedSites $u "SqlField$($script:sfx)"
        @($t | ForEach-Object { $_.Target } | Sort-Object) -join ',' | Should -Be 'SqlCommand::.ctor,SqlCommand::set_CommandText'
        @($t | Where-Object { $_.NeutralizerKind -ne 'allowlist-regex' }).Count | Should -Be 0
    }

    It 'reads an array initializer filled through a temp local (<cls>)' -ForEach @(
        @{ cls = 'TmpFmt';    want = 'allowlist-regex' },
        @{ cls = 'TmpFmtMix'; want = 'none' }
    ) {
        $why = Missing $script:tmpDll 'temp-local array'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:tmpDll 'SqlCommand' $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne $want }).Count | Should -Be 0
    }

    It 'keeps a deny-guarded command execution finding at full strength end to end' {
        $why = Missing $script:denyOnly 'deny-only'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $r = Judge $script:denyOnly 'callsites.command-execution'
        $r.Confidence | Should -Not -Be 'Likely-FP (IL)'
        $r.Severity   | Should -Not -Be 'INFO'
    }

    It 'demotes a SQL finding whose only input is allow-listed to digits end to end' {
        $why = Missing $script:sqlOnly 'SQL allow-list'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $r = Judge $script:sqlOnly 'callsites.sql-command-construction'
        $r.Confidence | Should -Be 'Likely-FP (IL)'
        $r.Severity   | Should -Be 'INFO'
    }
}

Describe 'S05#3 ArgumentList neutralizer: never for the file name or another sink' {
    BeforeAll {
        $s = $script:sfx
        $src = @"
using System; using System.IO; using System.Diagnostics;
public class Ctor$s { public void Run(string exe) { var psi = new ProcessStartInfo(exe); psi.ArgumentList.Add("--flag"); Process.Start(psi); } }
public class SetName$s { public void Run(string exe) { var psi = new ProcessStartInfo(); psi.FileName = exe; psi.ArgumentList.Add("--flag"); Process.Start(psi); } }
public class OtherSink$s { public string Run(string name) { var psi = new ProcessStartInfo("tool.exe"); psi.ArgumentList.Add("--flag"); Process.Start(psi); return Path.Combine("/srv/data", name); } }
public class ArgEl$s { public void Run() { var a = File.ReadAllText("args.txt"); var psi = new ProcessStartInfo("tool.exe"); psi.ArgumentList.Add(a); Process.Start(psi); } }
"@
        $script:alDll = $null; $script:alCtorOnly = $null
        if ($script:cecil) {
            $script:alDll = Build "Al$s" $src
            $script:alCtorOnly = Build "AlCtor$s" "using System.Diagnostics; public class CtorOnly$s { public void Run(string exe) { var psi = new ProcessStartInfo(exe); psi.ArgumentList.Add(`"--flag`"); Process.Start(psi); } }"
        }
    }

    It 'does not neutralize a tainted file name (<cls>, <frag>)' -ForEach @(
        @{ cls = 'Ctor';    frag = 'System.Diagnostics.Process' },
        @{ cls = 'Ctor';    frag = 'System.Diagnostics.ProcessStartInfo' },
        @{ cls = 'SetName'; frag = 'System.Diagnostics.Process' },
        @{ cls = 'SetName'; frag = 'System.Diagnostics.ProcessStartInfo' }
    ) {
        $why = Missing $script:alDll 'ArgumentList (.NET Core 2.1 or later)'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:alDll $frag $null
        $t = TaintedSites $u "$cls$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'none' }).Count | Should -Be 0
    }

    It 'does not lend ArgumentList to an unrelated sink in the same method' {
        $why = Missing $script:alDll 'ArgumentList (.NET Core 2.1 or later)'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:alDll 'System.IO.Path' 'Combine'
        $t = TaintedSites $u "OtherSink$($script:sfx)"
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'none' }).Count | Should -Be 0
    }

    It 'still credits ArgumentList where the tainted value is a list element' {
        $why = Missing $script:alDll 'ArgumentList (.NET Core 2.1 or later)'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $u = Usage $script:alDll 'System.Diagnostics.ProcessStartInfo' $null
        $t = @(TaintedSites $u "ArgEl$($script:sfx)" | Where-Object { $_.Target -eq 'ProcessStartInfo::get_ArgumentList' })
        $t.Count | Should -BeGreaterThan 0
        @($t | Where-Object { $_.NeutralizerKind -ne 'arglist' }).Count | Should -Be 0
    }

    It 'keeps a tainted file name finding at full strength end to end' {
        $why = Missing $script:alCtorOnly 'ArgumentList (.NET Core 2.1 or later)'
        if ($why) { Set-ItResult -Skipped -Because $why; return }
        $r = Judge $script:alCtorOnly 'callsites.command-execution'
        $r.Confidence | Should -Not -Be 'Likely-FP (IL)'
        $r.Severity   | Should -Not -Be 'INFO'
    }
}
