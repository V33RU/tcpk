#requires -Version 5.1
# Opt-in scan of bundled third-party package code (Invoke-TcpkAudit -IncludeThirdParty).
# By default package code (Newtonsoft.*, log4net.*, libcrypto*, site-packages, node_modules) is
# skipped by the pattern checks; with the switch only the platform (System.*, Microsoft.*, C and
# browser runtimes) stays out, and every finding in package code names its package.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-3p-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    function script:Set-ThirdParty([bool]$On) { & (Get-Module TCPK) { param($v) $script:TcpkIncludeThirdParty = $v } $On }
    function script:Invoke-InModule([scriptblock]$Block, [object[]]$ArgList = @()) { & (Get-Module TCPK) $Block @ArgList }

    # A PE-named file whose bytes carry a full PEM private key block (Test-TcpkKeyMaterial's rule).
    $b64 = [Convert]::ToBase64String((1..400 | ForEach-Object { [byte]($_ % 251) }))
    $pem = "-----BEGIN RSA PRIVATE KEY-----`n" + (($b64 -split '(.{64})' | Where-Object { $_ }) -join "`n") + "`n-----END RSA PRIVATE KEY-----"
    $script:keyDir = Join-Path $script:work 'keys'
    New-Item -ItemType Directory -Path $script:keyDir -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $script:keyDir 'Newtonsoft.Fake.dll'), "MZ padding $pem trailer")
    [IO.File]::WriteAllText((Join-Path $script:keyDir 'System.Fake.dll'), "MZ padding $pem trailer")

    # A Python package in site-packages that shells out with a request value.
    $script:pyDir = Join-Path $script:work 'py'
    $pkg = Join-Path $script:pyDir 'Lib/site-packages/badpkg'
    New-Item -ItemType Directory -Path $pkg -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $pkg 'runner.py'), "import os`nimport subprocess`ndef run(cmd):`n    subprocess.call(cmd, shell=True)`n    os.system(cmd)`n")

    # A Cecil-written managed DLL whose public methods feed their parameter to
    # Process.Start(new ProcessStartInfo(arg)) and BinaryFormatter.Deserialize(arg), plus an
    # IsLicensed() that returns true. Written once under a package name and once under a vendor
    # name, so the same IL can be compared as package code and as the vendor's own code.
    $script:cecil = $false
    try { $script:cecil = [bool](& (Get-Module TCPK) { Test-TcpkCecilAvailable }) } catch { }
    function script:New-PkgFixture {
        param([Parameter(Mandatory)][string]$OutPath, [Parameter(Mandatory)][string]$AsmName)
        $an  = New-Object Mono.Cecil.AssemblyNameDefinition($AsmName, [version]'1.0.0.0')
        $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly($an, $AsmName, [Mono.Cecil.ModuleKind]::Dll)
        $mod = $asm.MainModule
        $ts  = $mod.TypeSystem
        $sys = New-Object Mono.Cecil.AssemblyNameReference('System', [version]'4.0.0.0')
        $mod.AssemblyReferences.Add($sys)
        $procT = New-Object Mono.Cecil.TypeReference('System.Diagnostics', 'Process', $mod, $sys)
        $psiT  = New-Object Mono.Cecil.TypeReference('System.Diagnostics', 'ProcessStartInfo', $mod, $sys)
        $bfT   = New-Object Mono.Cecil.TypeReference('System.Runtime.Serialization.Formatters.Binary', 'BinaryFormatter', $mod, $ts.CoreLibrary)
        $strmT = New-Object Mono.Cecil.TypeReference('System.IO', 'Stream', $mod, $ts.CoreLibrary)
        $psiCtor = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $psiT); $psiCtor.HasThis = $true
        $psiCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ts.String)))
        $start = New-Object Mono.Cecil.MethodReference('Start', $procT, $procT)
        $start.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($psiT)))
        $bfCtor = New-Object Mono.Cecil.MethodReference('.ctor', $ts.Void, $bfT); $bfCtor.HasThis = $true
        $deser = New-Object Mono.Cecil.MethodReference('Deserialize', $ts.Object, $bfT); $deser.HasThis = $true
        $deser.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($strmT)))

        $O = [Mono.Cecil.Cil.OpCodes]
        # Instance methods: the IL prover reads ldarg.1+ as a caller parameter (ldarg.0 is this).
        $pub = [Mono.Cecil.MethodAttributes]::Public -bor [Mono.Cecil.MethodAttributes]::HideBySig
        $t = New-Object Mono.Cecil.TypeDefinition('Fake', 'Runner', ([Mono.Cecil.TypeAttributes]::Public -bor [Mono.Cecil.TypeAttributes]::Class), $ts.Object)
        $mod.Types.Add($t)

        $run = New-Object Mono.Cecil.MethodDefinition('Run', $pub, $ts.Void)
        $run.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition('cmd', [Mono.Cecil.ParameterAttributes]::None, $ts.String)))
        $t.Methods.Add($run)
        $il = $run.Body.GetILProcessor()
        $il.Append($il.Create($O::Ldarg_1))
        $il.Append($il.Create($O::Newobj, [Mono.Cecil.MethodReference]$psiCtor))
        $il.Append($il.Create($O::Call, [Mono.Cecil.MethodReference]$start))
        $il.Append($il.Create($O::Pop))
        $il.Append($il.Create($O::Ret))

        $load = New-Object Mono.Cecil.MethodDefinition('Load', $pub, $ts.Object)
        $load.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition('s', [Mono.Cecil.ParameterAttributes]::None, $strmT)))
        $t.Methods.Add($load)
        $il = $load.Body.GetILProcessor()
        $il.Append($il.Create($O::Newobj, [Mono.Cecil.MethodReference]$bfCtor))
        $il.Append($il.Create($O::Ldarg_1))
        $il.Append($il.Create($O::Callvirt, [Mono.Cecil.MethodReference]$deser))
        $il.Append($il.Create($O::Ret))

        $lic = New-Object Mono.Cecil.MethodDefinition('IsLicensed', $pub, $ts.Boolean)
        $t.Methods.Add($lic)
        $il = $lic.Body.GetILProcessor()
        $il.Append($il.Create($O::Ldc_I4_1))
        $il.Append($il.Create($O::Ret))

        $asm.Write($OutPath)
        $asm.Dispose()
    }
    if ($script:cecil) {
        $script:pkgIlDir = Join-Path $script:work 'pkg-il'
        $script:venIlDir = Join-Path $script:work 'ven-il'
        New-Item -ItemType Directory -Path $script:pkgIlDir, $script:venIlDir -Force | Out-Null
        $script:pkgDll = Join-Path $script:pkgIlDir 'Newtonsoft.Fake.dll'
        $script:venDll = Join-Path $script:venIlDir 'Vendor.Fake.dll'
        New-PkgFixture -OutPath $script:pkgDll -AsmName 'Newtonsoft.Fake'
        New-PkgFixture -OutPath $script:venDll -AsmName 'Vendor.Fake'
    }
}

AfterAll {
    Set-ThirdParty $false
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { try { [IO.Directory]::Delete($script:work, $true) } catch { } }
}

Describe 'Third-party package scanning (-IncludeThirdParty)' {
    AfterEach { Set-ThirdParty $false }

    Context 'classifiers' {
        It 'by default a package and the platform are both framework files' {
            Invoke-InModule { Test-TcpkIsFrameworkFile 'Newtonsoft.Json.dll' } | Should -BeTrue
            Invoke-InModule { Test-TcpkIsFrameworkFile 'System.Text.Json.dll' } | Should -BeTrue
        }
        It 'with the switch only the platform stays a framework file' {
            Set-ThirdParty $true
            Invoke-InModule { Test-TcpkIsFrameworkFile 'Newtonsoft.Json.dll' } | Should -BeFalse
            Invoke-InModule { Test-TcpkIsFrameworkFile 'log4net.dll' } | Should -BeFalse
            Invoke-InModule { Test-TcpkIsFrameworkFile 'System.Text.Json.dll' } | Should -BeTrue
            Invoke-InModule { Test-TcpkIsFrameworkFile 'Microsoft.Identity.Client.dll' } | Should -BeTrue
        }
        It 'a vendor config named after a package is never a framework file' {
            Invoke-InModule { Test-TcpkIsFrameworkFile 'NLog.config' } | Should -BeFalse
            Set-ThirdParty $true
            Invoke-InModule { Test-TcpkIsFrameworkFile 'NLog.config' } | Should -BeFalse
        }
        It 'native packages are lifted with the switch, C and browser runtimes are not' {
            Invoke-InModule { Test-TcpkIsNativeNoise 'libcrypto-3-x64.dll' } | Should -BeTrue
            Set-ThirdParty $true
            Invoke-InModule { Test-TcpkIsNativeNoise 'libcrypto-3-x64.dll' } | Should -BeFalse
            Invoke-InModule { Test-TcpkIsNativeNoise 'libsodium.dll' } | Should -BeFalse
            Invoke-InModule { Test-TcpkIsNativeNoise 'vcruntime140.dll' } | Should -BeTrue
            Invoke-InModule { Test-TcpkIsNativeNoise 'libcef.dll' } | Should -BeTrue
        }
    }

    Context 'origin label' {
        It '<File> belongs to <Want>' -ForEach @(
            @{ File = 'C:\app\Newtonsoft.Json.dll';                                   Want = 'Newtonsoft.Json' }
            @{ File = 'C:\app\libsodium.dll';                                         Want = 'libsodium' }
            @{ File = 'C:\app\resources\app\node_modules\left-pad\index.js';          Want = 'left-pad' }
            @{ File = 'C:\app\resources\app\node_modules\@scope\pkg\lib\x.js';        Want = '@scope/pkg' }
            @{ File = 'C:\app\node_modules\a\node_modules\b\index.js';                Want = 'b' }
            @{ File = 'C:\app\python\Lib\site-packages\requests\api.py';              Want = 'requests' }
            @{ File = 'C:\app\python\Lib\site-packages\six.py';                       Want = 'six' }
            @{ File = 'C:\app\Vendor.Core.dll';                                       Want = '' }
            @{ File = 'C:\app\System.Text.Json.dll';                                  Want = '' }
            @{ File = 'C:\app\NLog.config';                                           Want = '' }
            @{ File = '';                                                             Want = '' }
        ) {
            Invoke-InModule { param($f) Get-TcpkCodeOrigin $f } @($File) | Should -Be $Want
        }

        It 'a finding records its origin in every run, but only an -IncludeThirdParty run tags the title' {
            $off = Invoke-InModule { New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Title 't' -File 'C:\app\Newtonsoft.Json.dll' }
            $off.Origin | Should -Be 'Newtonsoft.Json'
            $off.Title  | Should -Be 't'
            Set-ThirdParty $true
            $on = Invoke-InModule { New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Title 't' -File 'C:\app\Newtonsoft.Json.dll' }
            $on.Title       | Should -Be 't (third-party package Newtonsoft.Json)'
            $on.Title       | Should -Not -Match ': '
            $on.Description | Should -Match 'did not check whether the application''s own code reaches'
        }

        It 'cloning a tagged finding does not tag it twice' {
            Set-ThirdParty $true
            $once = Invoke-InModule { New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Title 't' -File 'C:\app\Newtonsoft.Json.dll' }
            $twice = Invoke-InModule { param($t, $d) New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Title $t -Description $d -File '2 files' -Origin 'Newtonsoft.Json' } @($once.Title, $once.Description)
            $twice.Title | Should -Be $once.Title
            ([regex]::Matches($twice.Description, 'scanned because -IncludeThirdParty')).Count | Should -Be 1
        }

        It 'a vendor file gets no origin and no tag' {
            Set-ThirdParty $true
            $f = Invoke-InModule { New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Title 't' -File 'C:\app\Vendor.Core.dll' }
            $f.Origin | Should -Be ''
            $f.Title  | Should -Be 't'
        }
    }

    Context 'checks' {
        It 'key material in a package DLL is skipped by default and reported, labelled, with the switch' {
            @(Test-TcpkKeyMaterial -Path $script:keyDir | Where-Object { $_.File -match 'Newtonsoft' }).Count | Should -Be 0
            Set-ThirdParty $true
            $f = @(Test-TcpkKeyMaterial -Path $script:keyDir | Where-Object { $_.File -match 'Newtonsoft' })
            $f.Count | Should -BeGreaterThan 0
            $f[0].Origin | Should -Be 'Newtonsoft.Fake'
            $f[0].Title  | Should -Match 'third-party package Newtonsoft\.Fake'
            # the platform stays excluded
            @(Test-TcpkKeyMaterial -Path $script:keyDir | Where-Object { $_.File -match 'System\.Fake' }).Count | Should -Be 0
        }

        It 'a Python package in site-packages is skipped by default and scanned with the switch' {
            @(Test-TcpkPythonCallsites -Path $script:pyDir).Count | Should -Be 0
            Set-ThirdParty $true
            $f = @(Test-TcpkPythonCallsites -Path $script:pyDir)
            $f.Count | Should -BeGreaterThan 0
            @($f | Where-Object { $_.Origin -ne 'badpkg' }).Count | Should -Be 0
        }
    }

    Context 'IL proof in package code is a lead' {
        It 'Confirmed (IL) in a package becomes an unscored Inferred lead that says why' {
            Set-ThirdParty $true
            $f = Invoke-InModule {
                New-TcpkFinding -Module static -RuleId 'crypto.weak-hash' -Severity LOW -Confidence 'Confirmed (IL)' -Title 't' -File 'C:\app\Newtonsoft.Json.dll' |
                    ConvertTo-TcpkThirdPartyLead
            }
            $f.Confidence | Should -Be 'Inferred'
            $f.Severity   | Should -Be 'LOW'
            $f.Description | Should -Match 'IL analysis shows this construct in the package''s code'
            @(@($f.AdjustmentLog) -match '^3P: Confirmed \(IL\)->Inferred; code in third-party package Newtonsoft\.Json').Count | Should -Be 1
            $cv = Invoke-InModule { param($x) Get-TcpkCvssVector -Finding $x } @($f)
            $cv.Score     | Should -BeNullOrEmpty
            $cv.Assurance | Should -Be 'lead'
            $cv.Display   | Should -Match '^Not scored \(unverified lead\)\. If confirmed: '
        }

        It 'without the switch the same finding stays proven' {
            $f = Invoke-InModule {
                New-TcpkFinding -Module static -RuleId 'crypto.weak-hash' -Severity LOW -Confidence 'Confirmed (IL)' -Title 't' -File 'C:\app\Newtonsoft.Json.dll' |
                    ConvertTo-TcpkThirdPartyLead
            }
            $f.Confidence | Should -Be 'Confirmed (IL)'
            @($f.AdjustmentLog).Count | Should -Be 0
        }

        It 'the vendor''s own IL finding stays proven with the switch on' {
            Set-ThirdParty $true
            $f = Invoke-InModule {
                New-TcpkFinding -Module static -RuleId 'crypto.weak-hash' -Severity LOW -Confidence 'Confirmed (IL)' -Title 't' -File 'C:\app\Vendor.Core.dll' |
                    ConvertTo-TcpkThirdPartyLead
            }
            $f.Confidence | Should -Be 'Confirmed (IL)'
        }

        It 'a package finding at <Conf> is left alone' -ForEach @(
            @{ Conf = 'Confirmed' }
            @{ Conf = 'Confirmed (OSV)' }
            @{ Conf = 'Confirmed (dynamic)' }
            @{ Conf = 'Likely-FP (IL)' }
            @{ Conf = 'Inferred' }
        ) {
            Set-ThirdParty $true
            $f = Invoke-InModule {
                param($c) New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Confidence $c -Title 't' -File 'C:\app\Newtonsoft.Json.dll' |
                    ConvertTo-TcpkThirdPartyLead
            } @($Conf)
            $f.Confidence | Should -Be $Conf
            @($f.AdjustmentLog).Count | Should -Be 0
        }

        It 'a plain-Confirmed code proof <Rule> in a package becomes a lead too' -ForEach @(
            @{ Rule = 'tls-bypass.cert-callback-accepts-all'; Sev = 'CRITICAL' }
            @{ Rule = 'crypto.iv-equals-key';                 Sev = 'HIGH' }
            @{ Rule = 'deser.binaryformatter';                Sev = 'HIGH' }
            @{ Rule = 'callsites.command-execution';          Sev = 'HIGH' }
        ) {
            Set-ThirdParty $true
            $f = Invoke-InModule {
                param($r, $s) New-TcpkFinding -Module static -RuleId $r -Severity $s -Confidence 'Confirmed' -Title 't' -File 'C:\app\Newtonsoft.Json.dll' |
                    ConvertTo-TcpkThirdPartyLead
            } @($Rule, $Sev)
            $f.Confidence | Should -Be 'Inferred'
            $f.Severity   | Should -Be $Sev
            @(@($f.AdjustmentLog) -match '^3P: Confirmed->Inferred; ').Count | Should -Be 1
            (Invoke-InModule { param($x) Get-TcpkCvssVector -Finding $x } @($f)).Score | Should -BeNullOrEmpty
        }

        It 'the Idunno.AntiCsrf published-hash identity stays proven even with a package origin' {
            Set-ThirdParty $true
            $f = Invoke-InModule {
                New-TcpkFinding -Module static -RuleId 'deser.idunno-anticsrf-module' -Severity CRITICAL -Confidence 'Confirmed' -Title 't' -File 'C:\site\bin\Idunno.AntiCsrf.dll' -Origin 'Idunno.AntiCsrf' |
                    ConvertTo-TcpkThirdPartyLead
            }
            $f.Confidence | Should -Be 'Confirmed'
            @($f.AdjustmentLog).Count | Should -Be 0
        }

        It 'a real audit of a library DLL reports its IL weak-hash proofs as leads, and only with the switch' {
            $mdb = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'lib/Cecil/Mono.Cecil.Mdb.dll'
            if (-not (Test-Path -LiteralPath $mdb)) { Set-ItResult -Skipped -Because 'bundled Mono.Cecil.Mdb.dll not present'; return }
            $tgt = Join-Path $script:work 'audit-target'
            New-Item -ItemType Directory -Path $tgt -Force | Out-Null
            Copy-Item -LiteralPath $mdb -Destination $tgt

            $on = Join-Path $script:work 'audit-on'
            Invoke-TcpkAudit -Target $tgt -OutDir $on -Acknowledge -NoAutoProcess -IncludeThirdParty -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null
            Invoke-InModule { [bool]$script:TcpkIncludeThirdParty } | Should -BeFalse
            $rows = @(Invoke-InModule { param($p) Read-TcpkFindingsJson -Path $p } @((Join-Path $on 'findings.json')))
            $weak = @($rows | Where-Object { $_.RuleId -eq 'crypto.weak-hash' -and $_.Origin -eq 'Mono.Cecil.Mdb' })
            $weak.Count | Should -BeGreaterThan 0
            foreach ($w in $weak) {
                $w.Confidence | Should -Be 'Inferred'
                @(@($w.AdjustmentLog) -match '^3P: ').Count | Should -BeGreaterThan 0
            }
            @($rows | Where-Object { $_.Origin -and $_.Confidence -eq 'Confirmed (IL)' }).Count | Should -Be 0

            $off = Join-Path $script:work 'audit-off'
            Invoke-TcpkAudit -Target $tgt -OutDir $off -Acknowledge -NoAutoProcess -Offline 6>$null 5>$null 4>$null 3>$null | Out-Null
            $rowsOff = @(Invoke-InModule { param($p) Read-TcpkFindingsJson -Path $p } @((Join-Path $off 'findings.json')))
            @($rowsOff | Where-Object { $_.RuleId -eq 'crypto.weak-hash' }).Count | Should -Be 0
            @($rowsOff | Where-Object { @($_.AdjustmentLog) -match '^3P: ' }).Count | Should -Be 0
        }
    }

    Context 'a third-party lead stays a lead' {
        It 'an IL taint proof in package code does not raise the severity; the same IL in vendor code still does' {
            if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
            Set-ThirdParty $true
            $pkg = @(Test-TcpkCallsites -Path $script:pkgIlDir | Where-Object RuleId -eq 'callsites.command-execution' |
                     Confirm-TcpkCallsiteUsage | ForEach-Object { Invoke-InModule { param($x) $x | ConvertTo-TcpkThirdPartyLead } @($_) })
            $pkg.Count | Should -Be 1
            $pkg[0].Severity   | Should -Be 'MEDIUM'
            $pkg[0].Confidence | Should -Be 'Inferred'
            Invoke-InModule { param($x) Test-TcpkThirdPartyLead $x } @($pkg[0]) | Should -BeTrue
            $pkg[0].Description | Should -Not -Match 'Treat as a real injectable path'
            $pkg[0].Description | Should -Match 'whether the application passes external input to it was not checked'

            $ven = @(Test-TcpkCallsites -Path $script:venIlDir | Where-Object RuleId -eq 'callsites.command-execution' | Confirm-TcpkCallsiteUsage)
            $ven.Count | Should -Be 1
            $ven[0].Severity   | Should -Be 'HIGH'
            $ven[0].Confidence | Should -Be 'Confirmed (IL)'
        }

        It 'triage after an -IncludeThirdParty audit holds the package leads; the same IL in vendor code is promoted' {
            if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
            $od = Join-Path $script:work 'audit-pkg-il'
            $out = Invoke-TcpkAudit -Target $script:pkgIlDir -OutDir $od -Acknowledge -NoAutoProcess -IncludeThirdParty -Offline 6>$null 5>$null 4>$null 3>$null
            $r = @($out)
            Invoke-InModule { [bool]$script:TcpkIncludeThirdParty } | Should -BeFalse
            $leads = @($r | Where-Object { Invoke-InModule { param($x) Test-TcpkThirdPartyLead $x } @($_) })
            @($leads.RuleId | Sort-Object -Unique) | Should -Contain 'callsites.command-execution'
            @($leads.RuleId | Sort-Object -Unique) | Should -Contain 'deser.binaryformatter'
            @($r | Where-Object { $_.Origin -and "$($_.Confidence)" -like 'Confirmed*' -and "$($_.Confidence)" -ne 'Confirmed' }).Count | Should -Be 0

            $t = $leads | Invoke-TcpkTriageAgent 6>$null
            $t.Summary.Promoted | Should -Be 0
            @($t.Findings | Where-Object { "$($_.Confidence)" -like 'Confirmed*' }).Count | Should -Be 0

            # Control: the same IL as the vendor's own lead is promoted by the triage agent.
            $ven = @(Test-TcpkDeserialization -Path $script:venIlDir | Where-Object RuleId -eq 'deser.binaryformatter')
            $ven.Count | Should -Be 1
            $ven[0].Confidence | Should -Be 'Inferred'
            $t2 = $ven | Invoke-TcpkTriageAgent 6>$null
            $t2.Summary.Promoted | Should -Be 1
        }

        It 'the LLM judge returns a third-party lead unchanged and still judges a plain lead' {
            if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
            InModuleScope TCPK -Parameters @{ dll = $script:pkgDll } {
                param($dll)
                Mock Test-TcpkLlmAvailable { $true }
                Mock Test-TcpkCecilAvailable { $true }
                Mock Get-TcpkMethodIl { @([pscustomobject]@{ Il = 'ldarg.1 / newobj ProcessStartInfo / call Process::Start' }) }
                Mock Invoke-TcpkLlmSkepticVote { [pscustomobject]@{ Tier = 'Confirmed (LLM)'; Real = 2; NotReal = 0; Abstain = 0; Cast = 2; Majority = 2; Reasons = @('real: param reaches Process.Start') } }
                $lead = New-TcpkFinding -Module static -RuleId 'callsites.command-execution' -Severity MEDIUM -Confidence 'Inferred' -Title t -File $dll
                $lead.AdjustmentLog = @('3P: Confirmed (IL)->Inferred; code in third-party package Newtonsoft.Fake, application reachability not proven')
                ($lead | Invoke-TcpkLlmCodeJudgment).Confidence | Should -Be 'Inferred'
                Should -Invoke Invoke-TcpkLlmSkepticVote -Times 0 -Exactly
                $plain = New-TcpkFinding -Module static -RuleId 'callsites.command-execution' -Severity MEDIUM -Confidence 'Inferred' -Title t -File $dll
                ($plain | Invoke-TcpkLlmCodeJudgment).Confidence | Should -Be 'Confirmed (LLM)'
            }
        }

        It 'Confirm-TcpkAuthFlags returns a third-party lead unchanged and still resolves a plain one' {
            if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
            $mk = { param($d) Invoke-InModule { param($p) New-TcpkFinding -Module static -RuleId 'authflags.client-side-gate' -Severity MEDIUM -Confidence 'Inferred' -Title t -File $p -Evidence 'IsLicensed' } @($d) }
            $plain = & $mk $script:pkgDll
            ($plain | Confirm-TcpkAuthFlags).Confidence | Should -Be 'Confirmed (IL)'
            $lead = & $mk $script:pkgDll
            $lead.AdjustmentLog = @('3P: Confirmed (IL)->Inferred; code in third-party package Newtonsoft.Fake, application reachability not proven')
            $out = $lead | Confirm-TcpkAuthFlags
            $out.Confidence | Should -Be 'Inferred'
            $out.Severity   | Should -Be 'MEDIUM'
        }

        It '<Cmd> returns a third-party lead untouched and still processes a plain one' -ForEach @(
            @{ Cmd = 'Confirm-TcpkDeserialization'; Rule = 'deser.binaryformatter';          Ev = '';                 Want = 'Confirmed' }
            @{ Cmd = 'Confirm-TcpkCallsites';       Rule = 'callsites.command-execution';    Ev = 'ProcessStartInfo'; Want = 'Confirmed' }
            @{ Cmd = 'Confirm-TcpkTlsBypass';       Rule = 'tls-bypass.custom-callback';     Ev = '';                 Want = 'Inferred' }
        ) {
            if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
            $mk = { param($r, $e, $d) Invoke-InModule { param($r, $e, $d) New-TcpkFinding -Module static -RuleId $r -Severity HIGH -Confidence 'Inferred' -Title 't' -Description 'base' -File $d -Evidence $e } @($r, $e, $d) }
            # Control: the confirmer acts on the plain lead (promotes it, or for TLS with no
            # callback in this DLL appends its note), so the pass-through below is not a no-op path.
            $plain = (& $mk $Rule $Ev $script:pkgDll) | & $Cmd
            $plain.Confidence | Should -Be $Want
            $plain.Description | Should -Not -Be 'base'
            $lead = & $mk $Rule $Ev $script:pkgDll
            $lead.AdjustmentLog = @('3P: Confirmed (IL)->Inferred; code in third-party package Newtonsoft.Fake, application reachability not proven')
            $out = $lead | & $Cmd
            $out.Confidence  | Should -Be 'Inferred'
            $out.Description | Should -Be 'base'
        }

        It 'a demoted lead does not merge with a plain lead of the same rule, so its 3P entry survives aggregation' {
            $list = Invoke-InModule {
                $a = New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Confidence 'Inferred' -Title 't' -File 'C:\app\Newtonsoft.Json.dll' -Evidence 'one'
                $b = New-TcpkFinding -Module static -RuleId 'x.y' -Severity LOW -Confidence 'Inferred' -Title 't' -File 'C:\app\Newtonsoft.Json.dll' -Evidence 'two'
                $b.AdjustmentLog = @('3P: Confirmed (IL)->Inferred; code in third-party package Newtonsoft.Json, application reachability not proven')
                @($a, $b)
            }
            $agg = @($list | Resolve-TcpkFindings -AggregateOnly)
            $agg.Count | Should -Be 2
            @($agg | Where-Object { Invoke-InModule { param($x) Test-TcpkThirdPartyLead $x } @($_) }).Count | Should -Be 1
        }

        It 'a findings.json row keeps its 3P entry when rebuilt' {
            $row = [pscustomobject]@{ Module = 'static'; RuleId = 'x.y'; Severity = 'LOW'; Confidence = 'Inferred'; Title = 't'; File = 'C:\app\Newtonsoft.Json.dll'
                                      Origin = 'Newtonsoft.Json'; AdjustmentLog = @('3P: Confirmed (IL)->Inferred; code in third-party package Newtonsoft.Json, application reachability not proven') }
            $f = @(Invoke-InModule { param($r) ConvertTo-TcpkFindingObject -Raw @($r) } @($row))
            $f.Count | Should -Be 1
            Invoke-InModule { param($x) Test-TcpkThirdPartyLead $x } @($f[0]) | Should -BeTrue
        }
    }

    Context 'aggregation and the audit switch' {
        It 'a package occurrence does not merge with the vendor''s own occurrence of the same rule' {
            $list = Invoke-InModule {
                @(
                    New-TcpkFinding -Module static -RuleId 'x.y' -Severity MEDIUM -Confidence Inferred -Title 't' -File 'C:\app\Vendor.Core.dll'
                    New-TcpkFinding -Module static -RuleId 'x.y' -Severity MEDIUM -Confidence Inferred -Title 't' -File 'C:\app\Vendor.Ui.dll'
                    New-TcpkFinding -Module static -RuleId 'x.y' -Severity MEDIUM -Confidence Inferred -Title 't' -File 'C:\app\Newtonsoft.Json.dll'
                )
            }
            $agg = @($list | Resolve-TcpkFindings -AggregateOnly)
            $agg.Count | Should -Be 2
            @($agg | Where-Object { $_.Origin -eq 'Newtonsoft.Json' }).Count | Should -Be 1
            @($agg | Where-Object { $_.Origin -eq '' }).Count | Should -Be 1
        }

        It 'Invoke-TcpkAudit has -IncludeThirdParty and the module flag is off by default' {
            (Get-Command Invoke-TcpkAudit).Parameters.ContainsKey('IncludeThirdParty') | Should -BeTrue
            Invoke-InModule { [bool]$script:TcpkIncludeThirdParty } | Should -BeFalse
        }
    }
}
