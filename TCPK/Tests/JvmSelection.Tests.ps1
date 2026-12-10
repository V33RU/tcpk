#requires -Version 5.1
# Which jvm.dll a service or task of the target loads (_JvmSelection.ps1) and Test-TcpkJvmSelection.
# The host is the model of TaskDllTargets.Tests.ps1: files, permissions, registry, services and tasks
# are text, and the evaluator that judges the permissions is the real one.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) 'TaskDllTargets.Tests.ps1'), [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-LaunchHost' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    $script:App = 'C:\Program Files\Acme Suite'
    $script:Runner = "$($script:App)\bin\acmesvc.exe"
    $script:Jar = "$($script:App)\lib\app.jar"
    $script:Pr = 'HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\Acme\Parameters'
    $script:Jvm = 'C:\Java\jre\bin\server\jvm.dll'

    # A procrun service of the target. -Java: values of Parameters\Java; -Mode: Start\Mode ('' none).
    function Procrun([hashtable]$Java = @{ Jvm = $script:Jvm }, [string]$Mode = 'jvm', [hashtable]$More = @{}) {
        $reg = @{ "32|$($script:Pr)\Java" = $Java }
        if ($Mode) { $reg["32|$($script:Pr)\Start"] = @{ Mode = $Mode } }
        $h = @{ Files = @($script:Runner, $script:Jar, $script:Jvm); Services = @(@{ Name = 'Acme'; PathName = "`"$($script:Runner)`" //RS//Acme" }); Reg = $reg
            Acl = @{ $script:Jvm = 'full' } }
        foreach ($k in $More.Keys) {
            if ($k -eq 'Files') { $h.Files = @($h.Files) + @($More.Files) }
            elseif ($k -eq 'Acl') { foreach ($a in $More.Acl.Keys) { $h.Acl[$a] = $More.Acl[$a] } }
            elseif ($k -eq 'Reg') { foreach ($a in $More.Reg.Keys) { $h.Reg[$a] = $More.Reg[$a] } }
            else { $h[$k] = $More[$k] }
        }
        return $h
    }
    function Invoke-Chk([hashtable]$H, [string]$Path = $script:App) {
        @(Invoke-LaunchHost -H $H -Arg @($Path) -Block {
            param($x)
            Clear-TcpkJavaLaunchCache
            # The tree is the files of the model under the target.
            Mock Get-TcpkChildItemSafe {
                foreach ($f in @($script:TT.Files)) {
                    if (-not "$f".StartsWith("$Path\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    $leaf = Get-TcpkWinPathLeaf "$f"
                    $ext = ''; $i = $leaf.LastIndexOf('.'); if ($i -ge 0) { $ext = $leaf.Substring($i) }
                    [pscustomobject]@{ FullName = "$f"; Name = $leaf; Extension = $ext; Length = 10; DirectoryName = (Get-TcpkWinPathDir "$f") }
                }
            }
            Test-TcpkJvmSelection -Path $x
        })
    }
    # Invoke-Chk with the image of every command read as a PE of -Bits bits.
    function Invoke-ChkPe([hashtable]$H, [string]$Bits, [string]$Path = $script:App) {
        @(Invoke-LaunchHost -H $H -Arg @($Path, $Bits) -Block {
            param($x, $bits)
            Clear-TcpkJavaLaunchCache
            $script:TT.Bits = $bits
            Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = ($script:TT.Bits -ne '32') } }
            Mock Get-TcpkChildItemSafe {
                foreach ($f in @($script:TT.Files)) {
                    if (-not "$f".StartsWith("$Path\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                    $leaf = Get-TcpkWinPathLeaf "$f"
                    $ext = ''; $i = $leaf.LastIndexOf('.'); if ($i -ge 0) { $ext = $leaf.Substring($i) }
                    [pscustomobject]@{ FullName = "$f"; Name = $leaf; Extension = $ext; Length = 10; DirectoryName = (Get-TcpkWinPathDir "$f") }
                }
            }
            Test-TcpkJvmSelection -Path $x
        })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    function Get-One([object[]]$F, [string]$Rule) { @($F | Where-Object { $_.RuleId -eq $Rule }) }
    $script:Hit = 'jni.jvm-plantable:HIGH:Confirmed'
}

Describe 'Test-TcpkJvmSelection' {
    It 'reports the jvm.dll a procrun service in jvm mode names, when a standard user can replace it' {
        $f = Invoke-Chk (Procrun)
        Get-Rules $f | Should -Be $script:Hit
        $x = Get-One $f 'jni.jvm-plantable'
        $x.Subject | Should -Be $script:Jvm
        $x.Dimension | Should -Be 'jvm-selection'
        $x.Evidence | Should -Match 'selected-by=procrun-jvm'
        $x.Evidence | Should -Match 'boundary=true'
        $x.Evidence | Should -Match 'file=replaceable'
        $x.AttributionBasis | Should -Match '^established'
    }
    It 'reports a missing jvm.dll a standard user can create' {
        $h = Procrun -More @{ Files = @('C:\Java\x.txt'); Acl = @{ 'C:\Java' = 'full' } }
        $h.Files = @($h.Files | Where-Object { $_ -ne $script:Jvm })
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-plantable:HIGH:Confirmed'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Match 'file=missing'
    }
    It 'takes a NULL DACL on the jvm.dll as everyone' {
        Get-Rules (Invoke-Chk (Procrun -More @{ Acl = @{ $script:Jvm = 'null' } })) | Should -Be $script:Hit
    }
    It 'reports nothing when a standard user can only add files beside an existing jvm.dll' {
        $h = Procrun -More @{ Acl = @{ $script:Jvm = 'read'; 'C:\Java\jre\bin\server' = 'add' } }
        Get-Rules (Invoke-Chk $h) | Should -Be ''
    }
    It 'expands an environment reference in Jvm' {
        $f = Invoke-Chk (Procrun -Java @{ Jvm = '%SystemDrive%\Java\jre\bin\server\jvm.dll' })
        (Get-One $f 'jni.jvm-plantable').Subject | Should -Be $script:Jvm
    }
    It 'claims no boundary when the start mode is not set' {
        $f = Invoke-Chk (Procrun -Mode '')
        Get-Rules $f | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Not -Match 'boundary=true'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Match 'selection=candidate'
    }
    It 'grades a JVM that Jvm=auto may pick from the JavaSoft keys as a candidate' {
        $jk = 'HKLM\SOFTWARE\JavaSoft\JRE'
        $h = Procrun -Java @{ Jvm = 'auto' } -More @{ Reg = @{ "32|$jk" = @{ CurrentVersion = '17' }; "32|$jk\17" = @{ RuntimeLib = $script:Jvm } } }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Match 'selected-by=procrun-auto'
    }
    It 'reports java.exe and its jvm.dll for procrun java mode' {
        $h = Procrun -Java @{ JavaHome = 'C:\Java\jre' } -Mode 'java' -More @{ Files = @('C:\Java\jre\bin\java.exe', 'C:\Java\jre\bin\java.dll'); Acl = @{ 'C:\Java\jre\bin\java.exe' = 'full' } }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-plantable:HIGH:Confirmed jni.jvm-plantable:HIGH:Inferred'
        @($f | ForEach-Object { $_.Subject } | Sort-Object) -join ',' | Should -Be 'C:\Java\jre\bin\java.exe,C:\Java\jre\bin\server\jvm.dll'
    }
    It 'reports the jvm.dll of a java.exe a SYSTEM task runs, as Inferred' {
        $h = @{ Files = @($script:Jar, 'C:\Java\bin\java.exe', 'C:\Java\bin\java.dll', 'C:\Java\bin\server\jvm.dll'); Acl = @{ 'C:\Java\bin\server\jvm.dll' = 'full' }
            Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = 'C:\Java\bin\java.exe'; Arguments = "-jar `"$($script:Jar)`"" }) }) }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-plantable:HIGH:Inferred'
        $x = Get-One $f 'jni.jvm-plantable'
        $x.Evidence | Should -Match 'selected-by=launcher-image'
        $x.Evidence | Should -Match 'selection-rule=source-knowledge'
        $x.Evidence | Should -Match 'boundary=true'
    }
    It 'claims no boundary when both server and client jvm.dll are there' {
        $h = @{ Files = @($script:Jar, 'C:\Java\bin\java.exe', 'C:\Java\bin\java.dll', 'C:\Java\bin\server\jvm.dll', 'C:\Java\bin\client\jvm.dll'); Acl = @{ 'C:\Java\bin\server\jvm.dll' = 'full' }
            Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = 'C:\Java\bin\java.exe'; Arguments = "-jar `"$($script:Jar)`"" }) }) }
        Get-Rules (Invoke-Chk $h) | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
    }
    It 'gives one finding for a path two services load' {
        $h = Procrun
        $h.Services = @($h.Services) + @(@{ Name = 'Acme2'; PathName = "`"$($script:Runner)`" //RS//Acme2" })
        $h.Reg["32|HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\Acme2\Parameters\Java"] = @{ Jvm = $script:Jvm }
        $h.Reg["32|HKLM\SOFTWARE\Apache Software Foundation\Procrun 2.0\Acme2\Parameters\Start"] = @{ Mode = 'jvm' }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be $script:Hit
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Match 'other-commands=1'
    }
    It 'reports nothing for a JVM with the permissions Windows sets: <What>' -TestCases @(
        @{ What = 'Program Files'; Jvm = 'C:\Program Files\Java\jre\bin\server\jvm.dll'; Exists = $true }
        @{ What = 'System32'; Jvm = 'C:\Windows\System32\jvm.dll'; Exists = $true }
        @{ What = 'a missing file at the drive root'; Jvm = 'C:\jvm.dll'; Exists = $false }
        @{ What = 'a profile only its owner can write (same user)'; Jvm = 'C:\Users\me\jre\bin\server\jvm.dll'; Exists = $true }
    ) {
        $h = Procrun -Java @{ Jvm = $Jvm }
        $h.Files = @($h.Files | Where-Object { $_ -ne $script:Jvm })
        if ($Exists) { $h.Files = @($h.Files) + @($Jvm) }
        $h.Acl = @{}
        Get-Rules (Invoke-Chk $h) | Should -Be ''
    }
    It 'follows %ProgramFiles% in Jvm for the bitness of a <Bits>-bit service image, not the 32-bit view of the procrun key' -TestCases @(
        @{ Bits = '64'; Want = 'C:\Program Files\Java\jre\bin\server\jvm.dll' }
        @{ Bits = '32'; Want = 'C:\Program Files (x86)\Java\jre\bin\server\jvm.dll' }
    ) {
        $h = Procrun -Java @{ Jvm = '%ProgramFiles%\Java\jre\bin\server\jvm.dll' } -More @{ Files = @($Want); Acl = @{ $Want = 'full' } }
        $f = Invoke-ChkPe $h $Bits
        Get-Rules $f | Should -Be $script:Hit
        (Get-One $f 'jni.jvm-plantable').Subject | Should -Be $Want
    }
    It 'grades a Jvm path that holds %ProgramFiles% as a candidate when the bitness of the service image was not read' {
        $jvm = 'C:\Program Files\Java\jre\bin\server\jvm.dll'
        $f = Invoke-Chk (Procrun -Java @{ Jvm = '%ProgramFiles%\Java\jre\bin\server\jvm.dll' } -More @{ Files = @($jvm); Acl = @{ $jvm = 'full' } })
        Get-Rules $f | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
        $x = Get-One $f 'jni.jvm-plantable'
        $x.Subject | Should -Be $jvm
        $x.Evidence | Should -Match 'service-bitness=not-read'
        $x.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'reads the JavaSoft keys of Jvm=auto in the view of a 64-bit service image' {
        $jk = 'HKLM\SOFTWARE\JavaSoft\JRE'
        $h = Procrun -Java @{ Jvm = 'auto' } -More @{ Reg = @{ "64|$jk" = @{ CurrentVersion = '17' }; "64|$jk\17" = @{ RuntimeLib = $script:Jvm } } }
        $f = Invoke-ChkPe $h '64'
        Get-Rules $f | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Match 'selected-by=procrun-auto'
    }
    It 'counts a JVM that both JavaSoft views name once, when the bitness of the service image was not read' {
        $jk = 'HKLM\SOFTWARE\JavaSoft\JRE'
        $f = Invoke-Chk (Procrun -Java @{ Jvm = 'auto' } -More @{ Reg = @{ $jk = @{ CurrentVersion = '17' }; "$jk\17" = @{ RuntimeLib = $script:Jvm } } })
        Get-Rules $f | Should -Be 'jni.jvm-plantable:MEDIUM:Inferred'
        (Get-One $f 'jni.jvm-plantable').Evidence | Should -Not -Match 'other-commands'
    }
    It 'lists a task that starts java.exe by a relative path' {
        $h = @{ Files = @($script:Jar); Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = 'bin\java.exe'; Arguments = "-jar `"$($script:Jar)`""; WorkingDirectory = 'C:\Java' }) }) }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'names no Java home'
    }
    It 'claims in the title only that a candidate may be loaded' {
        (Get-One (Invoke-Chk (Procrun -Mode '')) 'jni.jvm-plantable').Title | Should -Match '^A jvm\.dll that a service of the application may load '
        (Get-One (Invoke-Chk (Procrun)) 'jni.jvm-plantable').Title | Should -Match '^The jvm\.dll a service of the application loads '
    }
    It 'resolves a procrun JavaHome written with a trailing backslash' {
        $h = Procrun -Java @{ JavaHome = 'C:\Java\jre\' } -Mode 'java' -More @{ Files = @('C:\Java\jre\bin\java.exe', 'C:\Java\jre\bin\java.dll'); Acl = @{ 'C:\Java\jre\bin\java.exe' = 'full' } }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-plantable:HIGH:Confirmed jni.jvm-plantable:HIGH:Inferred'
        @($f | ForEach-Object { $_.Subject } | Sort-Object) -join ',' | Should -Be 'C:\Java\jre\bin\java.exe,C:\Java\jre\bin\server\jvm.dll'
    }
    It 'names no jvm.dll for a java.exe with no java.dll beside it, which finds its JRE elsewhere, and lists it' {
        # The javapath stub of the Oracle installer: the launcher takes its JRE from the registry or
        # from where jli.dll is, not from the parent of its own directory.
        $stub = 'C:\ProgramData\Oracle\Java\javapath\java.exe'
        $h = @{ Files = @($script:Jar, $stub); Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = $stub; Arguments = "-jar `"$($script:Jar)`"" }) }) }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'javapath|C:\\ProgramData\\Oracle\\Java'
    }
    It 'lists a task that starts java by bare name' {
        $h = @{ Files = @($script:Jar); Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = 'java'; Arguments = "-jar `"$($script:Jar)`"" }) }) }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'without a full path'
    }
    It 'reports nothing for procrun exe mode' {
        Get-Rules (Invoke-Chk (Procrun -Mode 'exe')) | Should -Be ''
    }
    It 'reports nothing for a disabled service' {
        $h = Procrun
        $h.Services = @(@{ Name = 'Acme'; PathName = "`"$($script:Runner)`" //RS//Acme"; StartMode = 'Disabled' })
        Get-Rules (Invoke-Chk $h) | Should -Be ''
    }
    It 'reports nothing for a service that is not tied to the target' {
        $h = Procrun
        $h.Services = @(@{ Name = 'Acme'; PathName = '"C:\Other\acmesvc.exe" //RS//Acme' })
        $h.Files = @($h.Files) + @('C:\Other\acmesvc.exe')
        Get-Rules (Invoke-Chk $h) | Should -Be ''
    }
    It 'does not open a Jvm on a share and lists it' {
        $f = Invoke-Chk (Procrun -Java @{ Jvm = '\\srv\share\jvm.dll' })
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'srv'
        @($script:Opened | Where-Object { "$_" -like '\\srv*' }).Count | Should -Be 0
    }
    It 'does not open the Java home of a java.exe on a share' {
        $h = @{ Files = @($script:Jar); Tasks = @(@{ Name = '\Acme\Run'; Acts = @(@{ Type = 0; Path = '\\srv\java\bin\java.exe'; Arguments = "-jar `"$($script:Jar)`"" }) }) }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        @($script:Opened | Where-Object { "$_" -like '\\srv*' }).Count | Should -Be 0
    }
    It 'does not open a JVM path on a share that a selection names' {
        $f = @(Invoke-LaunchHost -H (Procrun) -Arg @($script:App) -Block {
            param($x)
            Clear-TcpkJavaLaunchCache
            Mock Get-TcpkChildItemSafe { [pscustomobject]@{ FullName = "$Path\lib\app.jar"; Name = 'app.jar'; Extension = '.jar'; Length = 10; DirectoryName = "$Path\lib" } }
            Mock Get-TcpkJvmSelections { [pscustomobject]@{ Path = '\\srv\share\jvm.dll'; By = 'procrun-jvm'; Origin = 'x'; Sure = $true; Documented = $true } }
            Test-TcpkJvmSelection -Path $x
        })
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        @($script:Opened | Where-Object { "$_" -like '\\srv*' }).Count | Should -Be 0
    }
    It 'resolves a Jvm value on a share to nothing and lists it' {
        $r = Invoke-LaunchHost -Block {
            $o = New-Object 'System.Collections.Generic.List[string]'
            $p = Resolve-TcpkJvmValue -Value '\\srv\share\jvm.dll' -Kind 'String' -What 'Jvm' -Open $o
            [pscustomobject]@{ P = $p; O = $o.ToArray() }
        }
        $r.P | Should -Be ''
        ($r.O -join ' ') | Should -Match 'network'
    }
    It 'lists a procrun key that could not be read' {
        $h = Procrun
        $h.Reg = @{ "32|$($script:Pr)\Java" = '!denied' }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'access-denied'
    }
    It 'lists a JVM whose permissions were not read' {
        $f = Invoke-Chk (Procrun -More @{ Acl = @{ $script:Jvm = 'unread' } })
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
    }
    It 'lists the service list when it was not read' {
        $h = Procrun
        $h.Services = 'fail'
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'services:'
    }
    It 'off Windows writes only the Skipped record' {
        $h = Procrun -More @{ Off = $true }
        $f = Invoke-Chk $h
        Get-Rules $f | Should -Be 'jni.jvm-selection-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.jvm-selection-unevaluated').Evidence | Should -Match 'not Windows'
    }
    It 'stays silent on a tree without Java' {
        $h = Procrun
        $h.Files = @("$($script:App)\bin\acme.exe")
        Get-Rules (Invoke-Chk $h) | Should -Be ''
    }
}
