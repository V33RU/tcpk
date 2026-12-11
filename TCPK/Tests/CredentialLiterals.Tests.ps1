#requires -Version 5.1
# Get-TcpkCredentialLiteralVerdicts and Test-TcpkCredentialLiterals.
# The fixture assembly is written with Mono.Cecil at run time, one type per IL shape, so the
# instructions in front of each credential call are exact. The literals are built at run time.

BeforeDiscovery {
    $base = Split-Path (Split-Path $PSCommandPath -Parent) -Parent
    $script:HasCecil = Test-Path (Join-Path (Join-Path (Join-Path $base 'lib') 'Cecil') 'Mono.Cecil.dll')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $null = InModuleScope TCPK { Initialize-TcpkCecil }

    $script:User = 'svc' + '_' + 'backup'
    $script:Pw = 'Wint' + 'er' + '2026' + '!q'
    $script:Pw2 = 'Sum' + 'mer' + '2027' + '!q'

    # Writes the fixture DLL. Ops are @(opcode, operand); @('label', name) marks the next
    # instruction as a branch target.
    function New-CredFixture {
        param([string]$Path)
        $n = [IO.Path]::GetFileNameWithoutExtension($Path)
        $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly((New-Object Mono.Cecil.AssemblyNameDefinition($n, [version]'1.0.0.0')), $n, [Mono.Cecil.ModuleKind]::Dll)
        $mod = $asm.MainModule
        $ts = $mod.TypeSystem
        $str = $ts.String
        $O = [Mono.Cecil.Cil.OpCodes]

        $nc = New-Object Mono.Cecil.TypeReference('System.Net', 'NetworkCredential', $mod, $ts.CoreLibrary)
        $cred = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $nc)
        $cred.HasThis = $true
        $cred.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($str)))
        $cred.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($str)))
        $db = New-Object Mono.Cecil.TypeReference('Contoso.Data', 'DbClient', $mod, $ts.CoreLibrary)
        $setPw = New-Object Mono.Cecil.MethodReference('set_Password', $ts.Void, $db)
        $setPw.HasThis = $true
        $setPw.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($str)))
        $con = New-Object Mono.Cecil.TypeReference('System', 'Console', $mod, $ts.CoreLibrary)
        $log = New-Object Mono.Cecil.MethodReference('WriteLine', $ts.Void, $con)
        $log.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($str)))
        $vault = New-Object Mono.Cecil.TypeReference('Contoso.Data', 'Vault', $mod, $ts.CoreLibrary)
        $read = New-Object Mono.Cecil.MethodReference('Read', $str, $vault)
        $fill = New-Object Mono.Cecil.MethodReference('Fill', $ts.Void, $vault)
        $fill.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition((New-Object Mono.Cecil.ByReferenceType($str)))))

        function Add-Type2([string]$Name) {
            $t = New-Object Mono.Cecil.TypeDefinition('Acme.Fx', $Name, ([Mono.Cecil.TypeAttributes]'Public, Class'), $ts.Object)
            $mod.Types.Add($t)
            return $t
        }
        function Add-Field($Type, [string]$Name, [switch]$ReadOnly) {
            $a = [Mono.Cecil.FieldAttributes]'Public, Static'
            if ($ReadOnly) { $a = $a -bor [Mono.Cecil.FieldAttributes]::InitOnly }
            $f = New-Object Mono.Cecil.FieldDefinition($Name, $a, $str)
            $Type.Fields.Add($f)
            return $f
        }
        function Add-Method($Type, [string]$Name, [object[]]$Ops, [object[]]$Locals = @(), [object[]]$Params = @(), [switch]$Generic) {
            $a = [Mono.Cecil.MethodAttributes]'Public, Static, HideBySig'
            if ($Name -eq '.cctor') { $a = [Mono.Cecil.MethodAttributes]'Private, Static, HideBySig, SpecialName, RTSpecialName' }
            $md = New-Object Mono.Cecil.MethodDefinition($Name, $a, $ts.Void)
            if ($Generic) { $md.GenericParameters.Add((New-Object Mono.Cecil.GenericParameter('T', $md))) }
            foreach ($p in $Params) { $md.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($p))) }
            foreach ($l in $Locals) { $md.Body.Variables.Add((New-Object Mono.Cecil.Cil.VariableDefinition($l))) }
            $md.Body.InitLocals = $true
            $il = $md.Body.GetILProcessor()
            $labels = @{}
            $pending = @()
            $fix = @()
            foreach ($op in $Ops) {
                $code = $op[0]
                $arg = $null
                if ($op.Count -gt 1) { $arg = $op[1] }
                if ($code -eq 'label') { $pending += $arg; continue }
                $v = $null
                if ($code -in 'ldloc', 'stloc', 'ldloca') { $v = $md.Body.Variables[[int]$arg] }
                $ins = switch ($code) {
                    'ldstr'   { $il.Create($O::Ldstr, [string]$arg) }
                    'ldc'     { $il.Create($O::Ldc_I4, [int]$arg) }
                    'ldarg'   { $il.Create($O::('Ldarg_' + $arg)) }
                    'ldloc'   { if ([int]$arg -le 3) { $il.Create($O::('Ldloc_' + $arg)) } else { $il.Create($O::Ldloc_S, $v) } }
                    'stloc'   { if ([int]$arg -le 3) { $il.Create($O::('Stloc_' + $arg)) } else { $il.Create($O::Stloc_S, $v) } }
                    'ldloca'  { $il.Create($O::Ldloca_S, $v) }
                    'ldsfld'  { $il.Create($O::Ldsfld, [Mono.Cecil.FieldReference]$arg) }
                    'stsfld'  { $il.Create($O::Stsfld, [Mono.Cecil.FieldReference]$arg) }
                    'call'    { $il.Create($O::Call, [Mono.Cecil.MethodReference]$arg) }
                    'callvirt' { $il.Create($O::Callvirt, [Mono.Cecil.MethodReference]$arg) }
                    'newobj'  { $il.Create($O::Newobj, [Mono.Cecil.MethodReference]$arg) }
                    'brtrue'  { $il.Create($O::Brtrue, $il.Create($O::Nop)) }
                    'brfalse' { $il.Create($O::Brfalse, $il.Create($O::Nop)) }
                    'br'      { $il.Create($O::Br, $il.Create($O::Nop)) }
                    'pop'     { $il.Create($O::Pop) }
                    'ret'     { $il.Create($O::Ret) }
                    default   { throw "fixture opcode $code" }
                }
                $il.Append($ins)
                foreach ($lb in $pending) { $labels[$lb] = $ins }
                $pending = @()
                if ($code -like 'br*') { $fix += , @($ins, $arg) }
            }
            foreach ($f in $fix) { $f[0].Operand = $labels[$f[1]] }
            $Type.Methods.Add($md)
            return $md
        }

        # Eight instructions with no string in them, so an earlier ldstr falls outside the
        # inline window of a two-argument call.
        $pad = @(@('ldc', 1), @('pop'), @('ldc', 2), @('pop'), @('ldc', 3), @('pop'), @('ldc', 4), @('pop'))
        $i4 = $ts.Int32
        $U = $script:User; $P = $script:Pw; $P2 = $script:Pw2

        # Found by the inline window, as before.
        $null = Add-Method (Add-Type2 'Inline') 'Run' @(@('ldstr', $U), @('ldstr', $P), @('newobj', $cred), @('pop'), @('ret'))

        # Local, operand form (ldloc.s 4), stored far above the call.
        $null = Add-Method (Add-Type2 'Local') 'Run' (@(@('ldstr', $P), @('stloc', 4)) + $pad + @(
            @('ldarg', 0), @('ldloc', 4), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($i4, $i4, $i4, $i4, $str) -Params @($str)

        # Debug-build shape: the password store sits in the inline window, the user store does not.
        $null = Add-Method (Add-Type2 'InlineAndLocal') 'Run' (@(@('ldstr', $U), @('stloc', 0)) + $pad + @(
            @('ldstr', $P), @('stloc', 1), @('ldloc', 0), @('ldloc', 1), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str, $str)

        # The same literal stored twice is still that literal.
        $null = Add-Method (Add-Type2 'LocalSameValue') 'Run' (@(@('ldstr', $P), @('stloc', 0)) + $pad + @(@('ldstr', $P), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)

        # new NetworkCredential(user, Vault.Read()): the literal local sits below a call result.
        $null = Add-Method (Add-Type2 'LocalBelowCall') 'Run' (@(@('ldstr', $U), @('stloc', 0)) + $pad + @(
            @('ldloc', 0), @('call', $read), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str)

        # static readonly string Secret = "..."; read from another type of the module.
        $cfg = Add-Type2 'Config'
        $sec = Add-Field $cfg 'Secret' -ReadOnly
        $null = Add-Method $cfg '.cctor' @(@('ldstr', $P), @('stsfld', $sec), @('ret'))
        $null = Add-Method (Add-Type2 'FieldUse') 'Run' @(@('ldarg', 0), @('ldsfld', $sec), @('callvirt', $setPw), @('ret')) -Params @($db)

        # static string Secret = "..."; not readonly, so anyone may change it.
        $mcfg = Add-Type2 'MutableConfig'
        $msec = Add-Field $mcfg 'Secret'
        $null = Add-Method $mcfg '.cctor' @(@('ldstr', $P), @('stsfld', $msec), @('ret'))
        $null = Add-Method (Add-Type2 'MutableUse') 'Run' @(@('ldarg', 0), @('ldsfld', $msec), @('callvirt', $setPw), @('ret')) -Params @($db)

        # readonly, but its only store is in an ordinary method.
        $lcfg = Add-Type2 'LateConfig'
        $lsec = Add-Field $lcfg 'Secret' -ReadOnly
        $null = Add-Method $lcfg 'Init' @(@('ldstr', $P), @('stsfld', $lsec), @('ret'))
        $null = Add-Method (Add-Type2 'LateUse') 'Run' @(@('ldarg', 0), @('ldsfld', $lsec), @('callvirt', $setPw), @('ret')) -Params @($db)

        # readonly, set in the .cctor and again in an ordinary method.
        $tcfg = Add-Type2 'TwiceConfig'
        $tsec = Add-Field $tcfg 'Secret' -ReadOnly
        $null = Add-Method $tcfg '.cctor' @(@('ldstr', $P), @('stsfld', $tsec), @('ret'))
        $null = Add-Method $tcfg 'Reset' @(@('ldstr', $P2), @('stsfld', $tsec), @('ret'))
        $null = Add-Method (Add-Type2 'TwiceUse') 'Run' @(@('ldarg', 0), @('ldsfld', $tsec), @('callvirt', $setPw), @('ret')) -Params @($db)

        # if (flag) p = A; else p = B;  two stores with different values.
        $null = Add-Method (Add-Type2 'LocalTwoValues') 'Run' (@(
            @('ldarg', 1), @('brfalse', 'L1'), @('ldstr', $P), @('stloc', 0), @('br', 'L2'),
            @('label', 'L1'), @('ldstr', $P2), @('stloc', 0), @('label', 'L2')) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str, $i4)

        # A literal store, then a store from a method call that reaches the credential call.
        $null = Add-Method (Add-Type2 'LocalFromCall') 'Run' (@(@('ldstr', $P), @('stloc', 0)) + $pad + @(@('call', $read), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)

        # The local's address is passed out, so the callee can overwrite it.
        $null = Add-Method (Add-Type2 'LocalAddressTaken') 'Run' (@(@('ldstr', $P), @('stloc', 0), @('ldloca', 0), @('call', $fill)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)

        # p = flag ? "..." : Vault.Read();  the only store is at a join, fed by two paths.
        $null = Add-Method (Add-Type2 'LocalJoin') 'Run' (@(
            @('ldarg', 1), @('brtrue', 'L1'), @('call', $read), @('br', 'L2'),
            @('label', 'L1'), @('ldstr', $P), @('label', 'L2'), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str, $i4)

        # A literal local feeds a different call just before; the credential arguments are parameters.
        $null = Add-Method (Add-Type2 'LocalOtherCall') 'Run' (@(@('ldstr', $P), @('stloc', 0)) + $pad + @(
            @('ldloc', 0), @('call', $log), @('ldarg', 0), @('ldarg', 1), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str, $str)

        # Two methods per type whose FullName match once case and generic arity are ignored. One
        # stores a literal in local 0, the other a call result. Each must be read on its own.
        $cp = Add-Type2 'CasePair'
        $null = Add-Method $cp 'Open' (@(@('ldstr', $P), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)
        $null = Add-Method $cp 'open' (@(@('call', $read), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)
        $gp = Add-Type2 'GenericPair'
        $null = Add-Method $gp 'Make' (@(@('call', $read), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str)
        $null = Add-Method $gp 'Make' (@(@('ldstr', $P), @('stloc', 0)) + $pad + @(
            @('ldarg', 0), @('ldloc', 0), @('newobj', $cred), @('pop'), @('ret'))) -Locals @($str) -Params @($str) -Generic

        # static readonly User and Pw set in the .cctor, which then builds the credential from
        # them. The Pw literal sits in the inline window too and must be counted once.
        $cc = Add-Type2 'CctorCred'
        $cu = Add-Field $cc 'User' -ReadOnly
        $cpw = Add-Field $cc 'Pw' -ReadOnly
        $null = Add-Method $cc '.cctor' @(@('ldstr', $U), @('stsfld', $cu), @('ldstr', $P), @('stsfld', $cpw),
            @('ldsfld', $cu), @('ldsfld', $cpw), @('newobj', $cred), @('pop'), @('ret'))

        # readonly Secret is never stored; static secret, the same name in another case, is.
        $fc = Add-Type2 'FieldCase'
        $fro = Add-Field $fc 'Secret' -ReadOnly
        $fmu = Add-Field $fc 'secret'
        $null = Add-Method $fc '.cctor' @(@('ldstr', $P), @('stsfld', $fmu), @('ret'))
        $null = Add-Method $fc 'Run' @(@('ldarg', 0), @('ldsfld', $fro), @('callvirt', $setPw), @('ret')) -Params @($db)

        # One local stored six times with the same literal, then read by three credential calls.
        $ops = @()
        foreach ($k in 1..6) { $ops += , @('ldstr', $P); $ops += , @('stloc', 0) }
        $ops += $pad
        foreach ($k in 1..3) { $ops += , @('ldarg', 0); $ops += , @('ldloc', 0); $ops += , @('callvirt', $setPw) }
        $ops += , @('ret')
        $null = Add-Method (Add-Type2 'ManyCalls') 'Each' $ops -Locals @($str) -Params @($db)

        # Control: literals and locals, no credential API.
        $null = Add-Method (Add-Type2 'NoCredential') 'Run' @(
            @('ldstr', $P), @('call', $log), @('ldstr', $P), @('stloc', 0), @('ldloc', 0), @('call', $log), @('ret')) -Locals @($str)

        $asm.Write($Path)
        $asm.Dispose()
    }
}

Describe 'Literals reaching a credential argument' -Skip:(-not $script:HasCecil) {
    BeforeAll {
        $script:Dir = Join-Path $TestDrive 'credlit'
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
        $script:Dll = Join-Path $script:Dir 'AcmeClient.dll'
        New-CredFixture -Path $script:Dll
        $a = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($script:Dll)
        try {
            $g = @($a.MainModule.GetType('Acme.Fx.GenericPair').Methods | Where-Object { $_.HasGenericParameters })
            $script:GenericMakeToken = '0x{0:X8}' -f $g[0].MetadataToken.ToInt32()
        } finally { $a.Dispose() }
        $script:V =@(InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkCredentialLiteralVerdicts -DllPath $p })
        function script:Of([string]$Name) { @($script:V | Where-Object { $_.Type -eq "Acme.Fx.$Name" }) }
    }

    It 'an inline literal pair is found as before' {
        $r = Of 'Inline'
        $r.Count | Should -Be 1
        $r[0].LiteralCount | Should -Be 2
        $r[0].Api | Should -Be 'System.Net.NetworkCredential::.ctor'
    }

    It 'names the inline shape' {
        @((Of 'Inline')[0].Shapes) | Should -Be @('inline')
    }

    It '<Case> is found' -ForEach @(
        @{ Case = 'a local stored from one literal far above the call'; Type = 'Local'; Count = 1; Shapes = @('local 4') }
        @{ Case = 'a local in the window plus one outside it, counted once each'; Type = 'InlineAndLocal'; Count = 2; Shapes = @('inline', 'local 0') }
        @{ Case = 'a local stored twice with the same literal'; Type = 'LocalSameValue'; Count = 1; Shapes = @('local 0') }
        @{ Case = 'a local whose slot sits below a call result'; Type = 'LocalBelowCall'; Count = 1; Shapes = @('local 0') }
        @{ Case = 'a static readonly field set from a literal in the .cctor'; Type = 'FieldUse'; Count = 1; Shapes = @('static readonly field Acme.Fx.Config::Secret') }
        @{ Case = 'a .cctor that sets static readonly fields and builds the credential, each literal once'; Type = 'CctorCred'; Count = 2; Shapes = @('inline', 'static readonly field Acme.Fx.CctorCred::User') }
    ) {
        $r = Of $Type
        $r.Count | Should -Be 1
        $r[0].LiteralCount | Should -Be $Count
        @($r[0].Shapes) | Should -Be $Shapes
    }

    It '<Case> is not claimed' -ForEach @(
        @{ Case = 'a static field that is not readonly'; Type = 'MutableUse' }
        @{ Case = 'a readonly field stored outside the .cctor'; Type = 'LateUse' }
        @{ Case = 'a readonly field stored in the .cctor and again elsewhere'; Type = 'TwiceUse' }
        @{ Case = 'a local stored with two different literals'; Type = 'LocalTwoValues' }
        @{ Case = 'a local whose last store is a method call result'; Type = 'LocalFromCall' }
        @{ Case = 'a local whose address is taken'; Type = 'LocalAddressTaken' }
        @{ Case = 'a local stored at a join of two paths'; Type = 'LocalJoin' }
        @{ Case = 'a literal local that feeds a different call'; Type = 'LocalOtherCall' }
        @{ Case = 'literals with no credential API'; Type = 'NoCredential' }
        @{ Case = 'a readonly field never stored, named like a stored one but for case'; Type = 'FieldCase' }
    ) {
        (Of $Type).Count | Should -Be 0
    }

    It 'methods whose names differ only in case are read apart' {
        $r = Of 'CasePair'
        $r.Count | Should -Be 1
        $r[0].Method | Should -BeExactly 'Open'
        @($r[0].Shapes) | Should -Be @('local 0')
    }

    It 'a generic overload with the same FullName is read apart' {
        $r = Of 'GenericPair'
        $r.Count | Should -Be 1
        $r[0].Token | Should -Be $script:GenericMakeToken
        @($r[0].Shapes) | Should -Be @('local 0')
    }

    It 'a literal local read by three calls is found at each, and the note lists four stores then the rest' {
        $r = Of 'ManyCalls'
        $r.Count | Should -Be 3
        foreach ($x in $r) {
            $x.LiteralCount | Should -Be 1
            @($x.Shapes) | Should -Be @('local 0')
            $x.Il | Should -Match 'at (IL_[0-9a-f]{4}, ){3}IL_[0-9a-f]{4} and 2 more; value withheld'
        }
    }

    It 'follows the stores of a local once per method, not once per call' {
        # A plain counter: a failed Should -Invoke formats the Cecil objects it was passed,
        # which takes minutes.
        $global:TcpkTestLocalLiteralCalls = 0
        try {
            Mock -ModuleName TCPK Get-TcpkIlLocalLiteral {
                if ($Local -eq 0 -and "$($Info.Method.DeclaringType.Name)" -eq 'ManyCalls') { $global:TcpkTestLocalLiteralCalls++ }
                $null
            }
            $null = InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkCredentialLiteralVerdicts -DllPath $p }
            $global:TcpkTestLocalLiteralCalls | Should -Be 1
        } finally {
            Remove-Variable -Name TcpkTestLocalLiteralCalls -Scope Global -ErrorAction SilentlyContinue
        }
    }

    It 'the cmdlet reports each site as a HIGH lead that names the shape, never the value' {
        $f = @(Test-TcpkCredentialLiterals -Path $script:Dir)
        $byType = @{}
        foreach ($x in $f) { if ($x.Title -match 'Acme\.Fx\.(\w+)::Run') { $byType[$Matches[1]] = $x } }
        @($byType.Keys | Sort-Object) | Should -Be @('FieldUse', 'Inline', 'InlineAndLocal', 'Local', 'LocalBelowCall', 'LocalSameValue')
        foreach ($x in $f) {
            $x.RuleId | Should -Be 'secrets.code-literal-credential'
            $x.Severity | Should -Be 'HIGH'
            $x.Confidence | Should -Be 'Inferred'
            $x.Evidence | Should -Not -Match ([regex]::Escape($script:Pw))
            $x.Description | Should -Not -Match ([regex]::Escape($script:Pw))
        }
        $byType['Inline'].Description | Should -Match 'ldstr\s+<value withheld, \d+ chars>'
        $byType['Inline'].Evidence | Should -Match 'shape: inline$'
        $byType['Local'].Evidence | Should -Match 'shape: local 4$'
        $byType['InlineAndLocal'].Evidence | Should -Match '^2 string literal\(s\) .* shape: inline; local 0$'
        $byType['FieldUse'].Evidence | Should -Match ([regex]::Escape('shape: static readonly field Acme.Fx.Config::Secret') + '$')
        $byType['FieldUse'].Description | Should -Match ([regex]::Escape('Acme.Fx.Config::.cctor'))
        $byType['FieldUse'].Description | Should -Not -Match ([regex]::Escape($script:Pw))
        $byType['Local'].Description | Should -Not -Match ([regex]::Escape($script:Pw))
    }
}
