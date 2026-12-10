#requires -Version 5.1
# The loadLibrary names in class files (_JavaClass.ps1), the JVM default library path
# (_JavaNativeSearch.ps1) and Test-TcpkJavaLoadLibraryNames.
#
# The archives are real ZIP files in a temporary directory, with class files built byte by byte here.
# The host (permissions, PATH, services) is the model of TaskDllTargets.Tests.ps1; who runs which
# archive is given to the check through Get-TcpkJavaTargetLaunch and Get-TcpkJavaLoaderMaps, so no
# host list is read.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) 'TaskDllTargets.Tests.ps1'), [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-LaunchHost' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { throw 'System.IO.Compression.ZipFile is unavailable; the JAR fixtures cannot be built.' }

    # A class file with one static method whose code passes each of -Names to loadLibrary of -Owner.
    #   -Wide      push the names with ldc_w
    #   -Computed  one more call whose argument is not a constant (aconst_null)
    #   -Switch    a tableswitch first, so the instructions after it are found only when its padding
    #              is counted from the start of the code
    function New-TestClass {
        param([string]$ClassName = 'com/acme/Native', [string[]]$Names = @(), [string]$Owner = 'java/lang/System',
              [switch]$Wide, [switch]$Computed, [switch]$Switch, [string]$Method = 'loadLibrary')
        $out = New-Object 'System.Collections.Generic.List[byte]'
        $u1 = { param($v) $out.Add([byte]($v -band 0xff)) }
        $u2 = { param($v) & $u1 ($v -shr 8); & $u1 $v }
        $u4 = { param($v) & $u2 (($v -shr 16) -band 0xffff); & $u2 ($v -band 0xffff) }
        $pool = New-Object 'System.Collections.Generic.List[object]'
        $utf = { param($s) $pool.Add(@(1, $s)); return $pool.Count }
        $ref = { param($t, $a, $b) $pool.Add(@($t, $a, $b)); return $pool.Count }
        $cls = & $ref 7 (& $utf $ClassName) 0
        $obj = & $ref 7 (& $utf 'java/lang/Object') 0
        $sys = & $ref 7 (& $utf $Owner) 0
        $nat = & $ref 12 (& $utf $Method) (& $utf '(Ljava/lang/String;)V')
        $mref = & $ref 10 $sys $nat
        $codeN = & $utf 'Code'; $runN = & $utf 'run'; $vd = & $utf '()V'
        $strs = @(foreach ($n in $Names) { & $ref 8 (& $utf $n) 0 })
        $code = New-Object 'System.Collections.Generic.List[byte]'
        $c4 = { param($v) foreach ($s in 24, 16, 8, 0) { $code.Add([byte](($v -shr $s) -band 0xff)) } }
        if ($Switch) {
            $code.Add(0x03); $code.Add(0xaa); $code.Add(0); $code.Add(0)     # iconst_0; tableswitch at 1, padded to 4
            & $c4 16; & $c4 0; & $c4 0; & $c4 16                                # default, low, high, one offset
        }
        foreach ($s in $strs) {
            if ($Wide) { $code.Add(0x13); $code.Add([byte]($s -shr 8)); $code.Add([byte]($s -band 0xff)) } else { $code.Add(0x12); $code.Add([byte]$s) }
            $code.Add(0xb8); $code.Add([byte]($mref -shr 8)); $code.Add([byte]($mref -band 0xff))
        }
        if ($Computed) { $code.Add(0x01); $code.Add(0xb8); $code.Add([byte]($mref -shr 8)); $code.Add([byte]($mref -band 0xff)) }
        $code.Add(0xb1)
        & $u4 0xCAFEBABE; & $u2 0; & $u2 52; & $u2 ($pool.Count + 1)
        foreach ($e in $pool) {
            & $u1 $e[0]
            if ($e[0] -eq 1) { $bs = [System.Text.Encoding]::UTF8.GetBytes([string]$e[1]); & $u2 $bs.Length; foreach ($x in $bs) { $out.Add($x) } }
            elseif ($e[0] -eq 7 -or $e[0] -eq 8) { & $u2 $e[1] }
            else { & $u2 $e[1]; & $u2 $e[2] }
        }
        & $u2 0x21; & $u2 $cls; & $u2 $obj; & $u2 0; & $u2 0                    # access, this, super, interfaces, fields
        & $u2 1; & $u2 0x9; & $u2 $runN; & $u2 $vd; & $u2 1                      # one method with one attribute
        & $u2 $codeN; & $u4 (12 + $code.Count); & $u2 2; & $u2 1; & $u4 $code.Count
        foreach ($x in $code) { $out.Add($x) }
        & $u2 0; & $u2 0; & $u2 0
        return , $out.ToArray()
    }
    # A JAR with -Entries: name -> byte[] (or a string).
    function New-TestJar([string]$Path, [hashtable]$Entries) {
        $zip = [System.IO.Compression.ZipFile]::Open($Path, 'Create')
        try {
            foreach ($k in @($Entries.Keys)) {
                $b = $Entries[$k]
                if ($b -is [string]) { $b = [System.Text.Encoding]::ASCII.GetBytes($b) }
                $s = $zip.CreateEntry($k).Open()
                try { $s.Write([byte[]]$b, 0, $b.Length) } finally { $s.Dispose() }
            }
        } finally { $zip.Dispose() }
    }
    function New-TestTree {
        $d = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-jll-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        return [System.IO.Path]::GetFullPath($d)
    }
    $script:Full = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'

    # Runs the check on -Root. -Map: archive path -> 'system' (a SYSTEM service runs it from a
    # configuration without java.library.path), 'unsure' (the same, not measured), 'configured' (its
    # JVM sets java.library.path). -H: the host of Invoke-LaunchHost.
    function Invoke-Jll {
        param([string]$Root, [hashtable]$Map = @{}, [hashtable]$H = @{}, [object[]]$Commands = @(), [string]$HostToken = $script:Full,
              [switch]$AnyLib, [scriptblock]$More = {})
        $cfg = @{ Root = $Root; Map = $Map; Commands = $Commands; HostToken = $HostToken; AnyLib = [bool]$AnyLib; More = "$More" }
        if (-not $H['MachPath']) { $H['MachPath'] = 'C:\Windows\System32;C:\Windows;C:\Tools' }
        if (-not $H['Files']) { $H['Files'] = @() }
        $H['Files'] = @($H['Files']) + @('C:\Tools\readme.txt')
        if (-not $H['Acl']) { $H['Acl'] = @{} }
        if (-not $H['Acl'].ContainsKey('C:\Tools')) { $H['Acl']['C:\Tools'] = 'add' }
        @(Invoke-LaunchHost -H $H -Arg @($cfg) -Block {
            param($cfg)
            $script:TT.Cfg = $cfg
            Mock Get-Item { [pscustomobject]@{ FullName = "$LiteralPath"; PSIsContainer = $true; DirectoryName = '' } }
            Mock Get-TcpkChildItemSafe { Get-ChildItem -LiteralPath $Path -Recurse -File }
            Mock Get-TcpkJavaTargetLaunch {
                [pscustomobject]@{ Sources = (New-Object 'System.Collections.Generic.List[object]'); Commands = @($script:TT.Cfg.Commands); HostToken = $script:TT.Cfg.HostToken
                    Problems = (New-Object 'System.Collections.Generic.List[string]'); Unreadable = 0; TooBig = 0 }
            }
            Mock Get-TcpkJavaLoaderMaps {
                $def = @{}; $conf = @{}
                foreach ($p in @($script:TT.Cfg.Map.Keys)) {
                    $v = $script:TT.Cfg.Map[$p]
                    $rec = [pscustomobject]@{ Contexts = @(New-TcpkLoaderContext -Kind 'service' -Name 'Acme' -Account 'LocalSystem' -Class 'system'); Sure = ($v -ne 'unsure') }
                    if ($v -eq 'configured') { $conf[(ConvertTo-TcpkLoaderKey $p)] = $rec } else { $def[(ConvertTo-TcpkLoaderKey $p)] = $rec }
                }
                [pscustomobject]@{ Default = $def; Configured = $conf; AnyLibPath = [bool]$script:TT.Cfg.AnyLib }
            }
            # The PATH model asks the real file system whether a directory exists; the host model answers here.
            Mock Get-TcpkMachinePathPlantDirs { foreach ($x in @((Get-TcpkMachinePathState).Plant)) { $x.Exists = (TtIsDir "$($x.Dir)"); $x } }
            & ([scriptblock]::Create($cfg.More))
            Test-TcpkJavaLoadLibraryNames -Path $cfg.Root
        })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId):$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    function Get-One([object[]]$F, [string]$Rule) { @($F | Where-Object { $_.RuleId -eq $Rule }) }

    # The standard tree: one archive whose class loads 'acmefast', and a JRE in the tree.
    function New-Std([string]$Root, [string[]]$Names = @('acmefast'), [hashtable]$Extra = @{}, [switch]$NoJre) {
        $e = @{ 'META-INF/MANIFEST.MF' = "Manifest-Version: 1.0`r`n`r`n"; 'com/acme/Native.class' = (New-TestClass -Names $Names) }
        foreach ($k in $Extra.Keys) { $e[$k] = $Extra[$k] }
        $jar = Join-Path $Root 'app.jar'
        New-TestJar -Path $jar -Entries $e
        if (-not $NoJre) {
            $jvm = Join-Path (Join-Path (Join-Path (Join-Path $Root 'jre') 'bin') 'server') 'jvm.dll'
            New-Item -ItemType Directory -Path ([System.IO.Path]::GetDirectoryName($jvm)) -Force | Out-Null
            [System.IO.File]::WriteAllBytes($jvm, [byte[]](0x4D, 0x5A))
        }
        return $jar
    }
}

Describe 'Get-TcpkJavaClassLoadNames' {
    It 'takes the constant before System.loadLibrary, with ldc and ldc_w' {
        $b1 = New-TestClass -Names @('one', 'two')
        $b2 = New-TestClass -Names @('wide') -Wide
        $r = InModuleScope TCPK -Parameters @{ b1 = $b1; b2 = $b2 } { param($b1, $b2) @((Get-TcpkJavaClassLoadNames -Bytes $b1), (Get-TcpkJavaClassLoadNames -Bytes $b2)) }
        $r[0].Ok | Should -BeTrue
        ($r[0].Names -join ',') | Should -Be 'one,two'
        $r[0].Class | Should -Be 'com.acme.Native'
        ($r[1].Names -join ',') | Should -Be 'wide'
    }
    It 'takes Runtime.loadLibrary and not loadLibrary of another class' {
        $b1 = New-TestClass -Names @('rt') -Owner 'java/lang/Runtime'
        $b2 = New-TestClass -Names @('x') -Owner 'com/acme/Loader'
        $b3 = New-TestClass -Names @('y') -Method 'load'
        $r = InModuleScope TCPK -Parameters @{ a = $b1; b = $b2; c = $b3 } { param($a, $b, $c) @($a, $b, $c) | ForEach-Object { , (Get-TcpkJavaClassLoadNames -Bytes $_) } }
        ($r[0].Names -join ',') | Should -Be 'rt'
        $r[1].Names.Count | Should -Be 0
        $r[2].Names.Count | Should -Be 0
    }
    It 'counts a name computed at run time and does not guess it' {
        $b = New-TestClass -Names @('lit') -Computed
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) Get-TcpkJavaClassLoadNames -Bytes $b }
        ($r.Names -join ',') | Should -Be 'lit'
        $r.Computed | Should -Be 1
    }
    It 'decodes past a tableswitch whose padding counts from the start of the code' {
        $b = New-TestClass -Names @('afterswitch') -Switch
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) Get-TcpkJavaClassLoadNames -Bytes $b }
        $r.Ok | Should -BeTrue
        ($r.Names -join ',') | Should -Be 'afterswitch'
    }
    It 'refuses a file that is not a class or is cut off' {
        $b = New-TestClass -Names @('x')
        $cut = [byte[]]$b[0..30]
        $bad = [byte[]]@(0x50, 0x4B, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0)
        $r = InModuleScope TCPK -Parameters @{ c = $cut; d = $bad } { param($c, $d) @((Get-TcpkJavaClassLoadNames -Bytes $c), (Get-TcpkJavaClassLoadNames -Bytes $d)) }
        $r[0].Ok | Should -BeFalse
        $r[1].Ok | Should -BeFalse
        $r[1].Error | Should -Be 'not a class file'
    }
    It 'takes only a bare library name' -TestCases @(
        @{ N = 'acme'; Want = $true }, @{ N = 'acme-1.2'; Want = $true }, @{ N = 'sub/acme'; Want = $false }
        @{ N = 'C:\x\acme'; Want = $false }, @{ N = '..'; Want = $false }, @{ N = ''; Want = $false }
    ) {
        InModuleScope TCPK -Parameters @{ n = $N } { param($n) Test-TcpkJavaLibraryName -Name $n } | Should -Be $Want
    }
}

Describe 'Get-TcpkJavaArchiveNatives' {
    BeforeAll { $script:T = New-TestTree }
    AfterAll { Remove-Item -LiteralPath $script:T -Recurse -Force -ErrorAction SilentlyContinue }
    It 'reads the names, the .dll entries and the nested archives, and skips classes that do not name loadLibrary' {
        $jar = Join-Path $script:T 'a.jar'
        New-TestJar -Path $jar -Entries @{
            'com/acme/A.class' = (New-TestClass -Names @('alpha')); 'com/acme/B.class' = (New-TestClass -ClassName 'com/acme/B' -Names @() -Method 'other')
            'com/sun/jna/win32-x86-64/jnidispatch.dll' = 'MZ'; 'BOOT-INF/lib/inner.jar' = 'PK'
        }
        $r = InModuleScope TCPK -Parameters @{ j = $jar } { param($j) Get-TcpkJavaArchiveNatives -Path $j }
        $r.State | Should -Be 'ok'
        (@($r.Calls | ForEach-Object { $_.Name }) -join ',') | Should -Be 'alpha'
        $r.Classes | Should -Be 2
        $r.Matched | Should -Be 1
        (@($r.Dlls) -join ',') | Should -Be 'com/sun/jna/win32-x86-64/jnidispatch.dll'
        $r.Nested | Should -Be 1
        InModuleScope TCPK -Parameters @{ e = $r.Dlls[0] } { param($e) Get-TcpkJavaNativeFamily -Entry $e } | Should -Be 'jna'
    }
    It 'stops at the entry bound and says so' {
        $jar = Join-Path $script:T 'b.jar'
        $e = @{}
        foreach ($i in 1..5) { $e["x$i.txt"] = 'x' }
        New-TestJar -Path $jar -Entries $e
        $r = InModuleScope TCPK -Parameters @{ j = $jar } { param($j) Get-TcpkJavaArchiveNatives -Path $j -MaxEntries 2 }
        $r.Stopped | Should -Be 'entries'
    }
    It 'gives unreadable for a file that is not a ZIP' {
        $jar = Join-Path $script:T 'c.jar'
        [System.IO.File]::WriteAllText($jar, 'not a zip')
        (InModuleScope TCPK -Parameters @{ j = $jar } { param($j) Get-TcpkJavaArchiveNatives -Path $j }).State | Should -Be 'unreadable'
    }
}

Describe 'Test-TcpkJavaLoadLibraryNames' {
    BeforeEach { $script:T = New-TestTree }
    AfterEach { Remove-Item -LiteralPath $script:T -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reports a writable machine PATH directory a SYSTEM JVM searches for a name the install does not ship' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:HIGH:Inferred'
        $x = Get-One $f 'jni.loadlibrary-path-plant'
        $x.Subject | Should -Be 'C:\Tools'
        $x.Dimension | Should -Be 'java-loadlibrary-search'
        $x.Evidence | Should -Match 'names=acmefast\.dll'
        $x.Evidence | Should -Match 'boundary=true'
        $x.Evidence | Should -Match 'call-reach=not-established'
        $x.Evidence | Should -Match 'path-plant=C:\\Tools'
        $x.Evidence | Should -Match 'item=dir'
        $x.AttributionBasis | Should -Be 'established-code'
    }
    It 'reports a Windows directory of the default path that a standard user can write, before PATH' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H @{ Files = @('C:\Windows\Sun\Java\bin\x.txt'); Acl = @{ 'C:\Windows\Sun\Java\bin' = 'add' } }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:HIGH:Inferred'
        $x = Get-One $f 'jni.loadlibrary-path-plant'
        $x.Subject | Should -Be 'C:\Windows\Sun\Java\bin'
        $x.Evidence | Should -Match 'search-dir=C:\\Windows\\Sun\\Java\\bin'
    }
    It 'reports host state only, at INFO, when no privileged JVM runs the archive' {
        $null = New-Std $script:T
        $f = Invoke-Jll -Root $script:T
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:INFO:Inferred'
        $x = Get-One $f 'jni.loadlibrary-path-plant'
        $x.Evidence | Should -Match 'attribution=host-state'
        $x.Evidence | Should -Not -Match 'boundary=true'
        $x.AttributionBasis | Should -Be 'unproven'
    }
    It 'claims no boundary when the java.home of the JVM is not known' {
        $jar = New-Std $script:T -NoJre
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:MEDIUM:Inferred'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Match 'unverified=java-home-not-known'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Not -Match 'boundary=true'
    }
    It 'claims no boundary when who runs the archive is not measured' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'unsure' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:MEDIUM:Inferred'
    }
    It 'claims no boundary when a PATH entry before the plant was not looked at' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H @{ MachPath = 'C:\Windows\System32;S:\tools;C:\Tools' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:MEDIUM:Inferred'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Match 'path-network=S:\\tools'
    }
    It 'reports nothing for a name the install ships anywhere' {
        $jar = New-Std $script:T
        $d = Join-Path $script:T 'natives'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $d 'acmefast.dll'), [byte[]](0x4D, 0x5A))
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }) | Should -Be ''
    }
    It 'does not read the archives in the lib directory of a bundled JRE' {
        $jar = New-Std $script:T -Names @()
        $lib = Join-Path (Join-Path $script:T 'jre') 'lib'
        New-Item -ItemType Directory -Path $lib -Force | Out-Null
        $rt = Join-Path $lib 'rt.jar'
        New-TestJar -Path $rt -Entries @{ 'sun/x/N.class' = (New-TestClass -ClassName 'sun/x/N' -Names @('jreonly')) }
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system'; $rt = 'system' }) | Should -Be ''
    }
    It 'reports nothing when the JVM sets java.library.path' {
        $jar = New-Std $script:T
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'configured' }) | Should -Be ''
    }
    It 'reports nothing when the JVM of the archive is not known and a launcher of the target sets java.library.path' {
        $null = New-Std $script:T
        Get-Rules (Invoke-Jll -Root $script:T -AnyLib) | Should -Be ''
    }
    It 'reports nothing when the system directory holds the name' {
        $jar = New-Std $script:T
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H @{ Files = @('C:\Windows\System32\acmefast.dll') }) | Should -Be ''
    }
    It 'reports nothing when a PATH directory before the plant holds the name' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H @{ MachPath = 'C:\Hold;C:\Tools'; Files = @('C:\Hold\acmefast.dll') } -More { Mock Get-TcpkPathFirstHolder { if ($Stem -eq 'acmefast.dll') { 0 } else { -1 } } }
        Get-Rules $f | Should -Be ''
    }
    It 'reports nothing when the directory of the service image outside the tree holds the name' {
        $jar = New-Std $script:T -NoJre
        $cmd = [pscustomobject]@{ Kind = 'service'; Name = 'Acme'; Image = 'C:\Java\bin\java.exe'; Contexts = @(); PathKeys = @() }
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -Commands @($cmd) -H @{ Files = @('C:\Java\bin\java.exe', 'C:\Java\bin\acmefast.dll') }) | Should -Be ''
    }
    It 'knows java.home from a java.exe image and grades the plant HIGH' {
        $jar = New-Std $script:T -NoJre
        $cmd = [pscustomobject]@{ Kind = 'service'; Name = 'Acme'; Image = 'C:\Java\bin\java.exe'; Contexts = @(); PathKeys = @() }
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -Commands @($cmd) -H @{ Files = @('C:\Java\bin\java.exe') }) | Should -Be 'jni.loadlibrary-path-plant:HIGH:Inferred'
    }
    It 'keeps the privileged JVM of a name that an archive nobody runs as a service also uses' {
        # The archive nobody runs grades higher on its own (measured, no loader), but only a
        # privileged JVM raises the finding above host state.
        $jar = New-Std $script:T
        New-TestJar -Path (Join-Path $script:T 'other.jar') -Entries @{ 'com/acme/O.class' = (New-TestClass -ClassName 'com/acme/O' -Names @('acmefast')) }
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'unsure' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:MEDIUM:Inferred'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Match 'loader-class=system'
    }
    It 'grades a directory by the privileged JVM when another name in it comes from an archive nobody runs as a service' {
        $jar = New-Std $script:T
        New-TestJar -Path (Join-Path $script:T 'other.jar') -Entries @{ 'com/acme/O.class' = (New-TestClass -ClassName 'com/acme/O' -Names @('otherlib')) }
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'unsure' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:MEDIUM:Inferred'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Match 'names=acmefast\.dll,otherlib\.dll|names=otherlib\.dll,acmefast\.dll'
    }
    It 'leaves out a library of the JDK itself, which java.home\bin holds' {
        $jar = New-Std $script:T -Names @('jawt', 'acmefast')
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }
        Get-Rules $f | Should -Be 'jni.loadlibrary-path-plant:HIGH:Inferred'
        (Get-One $f 'jni.loadlibrary-path-plant').Evidence | Should -Not -Match 'jawt'
        Remove-Item -LiteralPath (Join-Path $script:T 'app.jar') -Force
        $jar = New-Std $script:T -Names @('jawt', 'NET')
        Get-Rules (Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }) | Should -Be ''
    }
    It 'reports nothing above INFO for a healthy install whose search path has the permissions Windows sets' -TestCases @(
        @{ What = 'System32, Windows, Program Files and the drive root'; MachPath = 'C:\Windows\System32;C:\Windows;C:\Program Files\Acme\bin;C:\' }
        @{ What = 'a PATH directory only the current user can write (same user)'; MachPath = 'C:\Windows\System32;C:\Users\me\bin' }
    ) {
        $jar = New-Std $script:T
        $h = @{ MachPath = $MachPath; Files = @('C:\Program Files\Acme\bin\x.exe', 'C:\Users\me\bin\x.exe'); Acl = @{ 'C:\Tools' = 'read' } }
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H $h
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        Get-Rules $f | Should -Be ''
    }
    It 'lists a PATH directory whose permissions were not read and reports nothing for it' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -H @{ MachPath = 'C:\Windows\System32;C:\Locked'; Files = @('C:\Locked\x.exe'); Acl = @{ 'C:\Locked' = 'unread' } }
        Get-Rules $f | Should -Be 'jni.loadlibrary-unevaluated:INFO:Skipped'
        (Get-One $f 'jni.loadlibrary-unevaluated').Evidence | Should -Match 'C:\\Locked'
    }
    It 'lists the loader lookup when the service list was not read' {
        $jar = New-Std $script:T
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' } -HostToken 'services:failed,tasks:evaluated,service-dlls:evaluated,com:evaluated'
        (Get-One $f 'jni.loadlibrary-unevaluated').Evidence | Should -Match 'services:failed'
    }
    It 'reports the archives with native code as INFO inventory' {
        $jar = New-Std $script:T -Names @() -Extra @{ 'org/sqlite/native/Windows/x86_64/sqlitejdbc.dll' = 'MZ' }
        $f = Invoke-Jll -Root $script:T -Map @{ $jar = 'system' }
        Get-Rules $f | Should -Be 'jni.embedded-native:INFO:Confirmed'
        $x = Get-One $f 'jni.embedded-native'
        $x.Evidence | Should -Match 'families=sqlite-jdbc'
        $x.Evidence | Should -Match 'privileged-loader=service:Acme:LocalSystem'
    }
    It 'off Windows lists the names it found and claims nothing about the host' {
        $null = New-Std $script:T -Names @('acmefast') -Extra @{ 'com/acme/C.class' = (New-TestClass -ClassName 'com/acme/C' -Names @('second') -Computed) }
        $f = Invoke-Jll -Root $script:T -H @{ Off = $true }
        Get-Rules $f | Should -Be 'jni.loadlibrary-unevaluated:INFO:Skipped'
        $e = (Get-One $f 'jni.loadlibrary-unevaluated').Evidence
        $e | Should -Match 'acmefast\.dll'
        $e | Should -Match 'second\.dll'
        $e | Should -Match '1 loadLibrary call\(s\) with a name computed at run time'
    }
    It 'stays silent on a tree without Java' {
        [System.IO.File]::WriteAllText((Join-Path $script:T 'readme.txt'), 'x')
        Get-Rules (Invoke-Jll -Root $script:T) | Should -Be ''
    }
}

Describe 'Get-TcpkJavaLoaderMaps' {
    It 'keeps the JVMs that set java.library.path apart from those that use the default path' {
        $r = InModuleScope TCPK {
            Mock Get-TcpkJavaArchiveLoaders { @{ 'k' = [pscustomobject]@{ Contexts = @(); Sure = $true; From = (@($Sources | ForEach-Object { $_.Origin }) -join ',') } } }
            $lib = [pscustomobject]@{ Origin = 'with'; Options = @([pscustomobject]@{ Type = 'library-path'; Value = 'C:\x' }) }
            $plain = [pscustomobject]@{ Origin = 'plain'; Options = @([pscustomobject]@{ Type = 'jar'; Value = 'C:\a.jar' }) }
            $launch = [pscustomobject]@{ Sources = @($lib, $plain); Commands = @(); HostToken = 'x' }
            Get-TcpkJavaLoaderMaps -Launch $launch -Root 'C:\App'
        }
        $r.Default['k'].From | Should -Be 'plain'
        $r.Configured['k'].From | Should -Be 'with'
        $r.AnyLibPath | Should -BeTrue
    }
}
