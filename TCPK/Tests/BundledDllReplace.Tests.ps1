#requires -Version 5.1
# Test-TcpkBundledDllReplace: a DLL the application ships, that a privileged program of it imports, and
# that a standard user can replace. Who can replace a file is decided by Get-TcpkFileReplaceGrants, which
# StandardUserAccess.Tests.ps1 covers; here its answers are given. Host state is mocked by Invoke-Ldr of
# DllLoaderContext.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    foreach ($x in @(@('DllPlantNative', @('New-TestPe')), @('DllLoaderContext', @('Imp', 'New-FixDir', 'Invoke-Ldr', 'Get-Utf8', 'New-LevelManifest')))) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) "$($x[0]).Tests.ps1"), [ref]$null, [ref]$null)
        foreach ($n in $x[1]) {
            $script:FnName = $n
            $fn = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $script:FnName }, $true)
            . ([scriptblock]::Create($fn.Extent.Text))
        }
    }
    $script:FixDir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-bundled-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:FixDir -Force | Out-Null
    $script:GrantNone = [pscustomobject]@{ Ok = $true; Anchor = 'x'; Needed = 'WriteData/AddFile'; Grants = @() }

    # svc.exe imports liba.dll (which imports libc.dll) and kernel32.dll, and delay-loads lazy.dll.
    # cli.exe imports libd.dll. Every DLL is shipped, a kernel32.dll too.
    $script:App = New-FixDir 'app'
    $script:Svc = Join-Path $script:App 'svc.exe'
    $null = New-TestPe -Path $script:Svc -Imports @((Imp 'liba.dll'), (Imp 'kernel32.dll'), (Imp 'tcpkghost.dll')) -DelayImports @((Imp 'lazy.dll'))
    $null = New-TestPe -Path (Join-Path $script:App 'cli.exe') -Imports @((Imp 'libd.dll'))
    $null = New-TestPe -Path (Join-Path $script:App 'liba.dll') -Imports @((Imp 'libc.dll'))
    foreach ($n in 'libc.dll', 'libd.dll', 'lazy.dll', 'kernel32.dll') { $null = New-TestPe -Path (Join-Path $script:App $n) }
    $script:SysSvc = @(@{ Path = $script:Svc; Name = 'Acme'; Account = 'LocalSystem'; Class = 'system' })

    function Rep([string[]]$Overwrite = @(), [string[]]$Swap = @(), [string[]]$AddOnly = @(), [bool]$Ok = $true) {
        @{ Ok = $Ok; Overwrite = $Overwrite; Swap = $Swap; AddOnly = $AddOnly }
    }
    $script:Wr = 'BUILTIN\Users -> WriteData/AddFile'
    # -Files  file name -> Rep. A name that is not in it is protected.
    function Run {
        param([hashtable]$Files = @{}, [string]$Path = $script:App, $Services = $script:SysSvc, [scriptblock]$More = { })
        InModuleScope TCPK -Parameters @{ f = $Files; m = $More } {
            param($f, $m)
            $script:TT_F = $f
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkFileReplaceGrants {
                $leaf = [IO.Path]::GetFileName($Path)
                $r = @{ Ok = $true; Overwrite = @(); Swap = @(); AddOnly = @() }
                if ($script:TT_F.ContainsKey($leaf)) { $r = $script:TT_F[$leaf] }
                [pscustomobject]@{ Ok = $r.Ok; Dir = [IO.Path]::GetDirectoryName($Path); Overwrite = $r.Overwrite; Swap = $r.Swap; AddOnly = $r.AddOnly }
            }
            Mock Get-TcpkFileAceList { [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @() } }
            & ([scriptblock]::Create($m.ToString()))
        }
        @(Invoke-Ldr -Path $Path -Win -Checks 'Test-TcpkBundledDllReplace' -Services $Services -Grants $script:GrantNone)
    }
}

AfterAll {
    if ($script:FixDir -and (Test-Path -LiteralPath $script:FixDir)) { Remove-Item -LiteralPath $script:FixDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'A DLL that a service imports' {
    It 'is HIGH with the boundary when a standard user can overwrite it' {
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.bundled-replaceable'
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be (Join-Path $script:App 'liba.dll')
        foreach ($t in 'item=file', 'dll=liba.dll', 'how=overwrite', "writable-by=$($script:Wr)", 'imported-by=svc.exe', 'load=static', 'loader=service:Acme:LocalSystem', 'loader-class=system', "plant-dir=$($script:App)", 'boundary=true') {
            $f[0].Evidence.Contains($t) | Should -BeTrue -Because $t
        }
        $f[0].Dimension | Should -Be 'bundled-dll-replace'
    }
    It 'is reported when it can be removed and created again' {
        $f = Run @{ 'liba.dll' = (Rep -Swap 'BUILTIN\Users -> AddFile,DeleteChild on the folder') }
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'how=swap'
        $f[0].Description | Should -Match 'remove it and create another file'
    }
    It 'is not reported when files can only be added beside it' {
        (Run @{ 'liba.dll' = (Rep -AddOnly $script:Wr) }).Count | Should -Be 0
    }
    It 'is not reported when nobody can change it' {
        (Run).Count | Should -Be 0
    }
    It 'counts when another shipped DLL imports it' {
        $f = Run @{ 'libc.dll' = (Rep -Overwrite $script:Wr) }
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'imported-by=liba\.dll'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'counts as a delay import' {
        $f = Run @{ 'lazy.dll' = (Rep -Overwrite $script:Wr) }
        $f[0].Evidence | Should -Match 'load=delay'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'does not count under the name of a KnownDLL' {
        $k = { Mock Get-TcpkKnownDllSet { $s = New-TcpkDllNameSet; [void]$s.Add('kernel32.dll'); [pscustomobject]@{ Set = $s; Source = 'live-knowndlls' } } }
        (Run @{ 'kernel32.dll' = (Rep -Overwrite $script:Wr) } -More $k).Count | Should -Be 0
    }
    It 'does not count when the application does not ship it' {
        (Run @{ 'tcpkghost.dll' = (Rep -Overwrite $script:Wr) }).Count | Should -Be 0
    }
    It 'counts in the folder of a private assembly' {
        $d = New-FixDir 'sxs'
        $asm = Join-Path $d 'Acme.Parts'
        New-Item -ItemType Directory -Path $asm -Force | Out-Null
        $ns = '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
        $id = '<assemblyIdentity type="win32" name="Acme.Parts" version="1.0.0.0" processorArchitecture="amd64"/>'
        $exe = Join-Path $d 'app.exe'
        $null = New-TestPe -Path $exe -Imports @((Imp 'vendor.dll')) -ManifestBytes (Get-Utf8 "$ns<dependency><dependentAssembly>$id</dependentAssembly></dependency></assembly>")
        [IO.File]::WriteAllText((Join-Path $asm 'Acme.Parts.manifest'), "$ns$id<file name=""vendor.dll""/></assembly>")
        $null = New-TestPe -Path (Join-Path $asm 'vendor.dll')
        $f = Run @{ 'vendor.dll' = (Rep -Overwrite $script:Wr) } -Path $d -Services @(@{ Path = $exe; Name = 'Acme'; Account = 'LocalSystem'; Class = 'system' })
        $f.Count | Should -Be 1
        $f[0].File | Should -Be (Join-Path $asm 'vendor.dll')
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'is one finding for files with the same permissions and loader, and two for different ones' {
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr); 'lazy.dll' = (Rep -Overwrite $script:Wr) }
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'files=2'
        $f[0].Title | Should -Match '\(\+1 more\)'
        (Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr); 'lazy.dll' = (Rep -Swap $script:Wr) }).Count | Should -Be 2
    }
}

Describe 'With the permissions of a real installation' {
    BeforeAll {
        # The directory and every file carry -Aces, the directory -DirOnly too. The shared rules decide.
        function Run-Acl([object[]]$Aces, [object[]]$DirOnly = @()) {
            InModuleScope TCPK -Parameters @{ a = $Aces; d = $DirOnly } {
                param($a, $d)
                $script:TT_A = @{ A = $a; D = $d }
                Mock Assert-TcpkWindows { $true }
                Mock Get-TcpkFileAceList {
                    $l = @($script:TT_A.A)
                    if ($Path -notlike '*.dll') { $l += @($script:TT_A.D) }
                    [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = $l }
                }
                Mock Get-TcpkLocalUsers { [pscustomobject]@{ Ok = $true; Standard = @{}; Other = @{}; Error = '' } }
            }
            @(Invoke-Ldr -Path $script:App -Win -Checks 'Test-TcpkBundledDllReplace' -Services $script:SysSvc -Grants $script:GrantNone)
        }
        function Ace([string]$Sid, [int]$Mask, [bool]$InheritOnly = $false) { [pscustomobject]@{ Type = 'allow'; Sid = $Sid; Mask = $Mask; InheritOnly = $InheritOnly } }
        $script:Admin = @((Ace 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' 0x1F01FF), (Ace 'S-1-5-18' 0x1F01FF), (Ace 'S-1-5-32-544' 0x1F01FF), (Ace 'S-1-3-0' 0x10000000 $true))
    }
    It 'reports nothing in Program Files' {
        (Run-Acl ($script:Admin + @((Ace 'S-1-5-32-545' 0x1200A9), (Ace 'S-1-15-2-1' 0x1200A9), (Ace 'S-1-15-2-2' 0x1200A9)))).Count | Should -Be 0
    }
    It 'reports nothing in ProgramData, where users may add files' {
        (Run-Acl ($script:Admin + @(Ace 'S-1-5-32-545' 0x1200A9)) -DirOnly @(Ace 'S-1-5-32-545' 0x116)).Count | Should -Be 0
    }
    It 'reports a folder where users may delete what it holds' {
        $f = Run-Acl ($script:Admin + @(Ace 'S-1-5-32-545' 0x1200A9)) -DirOnly @(Ace 'S-1-5-32-545' 0x42)
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'how=swap'
    }
    It 'reports a folder below the root of the drive, where users may change files' {
        $f = Run-Acl ($script:Admin + @((Ace 'S-1-5-32-545' 0x1200A9), (Ace 'S-1-5-11' 0x1301BF)))
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'files=3; how=overwrite'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
}

Describe 'Who loads it' {
    It 'is not reported for a program that runs as the user' {
        (Run @{ 'libd.dll' = (Rep -Overwrite $script:Wr) }).Count | Should -Be 0
        (Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -Services @()).Count | Should -Be 0
    }
    It 'is not reported for a task or service of an ordinary user' {
        (Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -Services @(@{ Path = $script:Svc; Name = 'Acme'; Account = 'PC\bob'; Class = 'user' })).Count | Should -Be 0
    }
    It 'is not reported for a driver' {
        # A driver takes its imports from the kernel, not from its folder.
        $d = New-FixDir 'drv'
        $sys = Join-Path $d 'acme.sys'
        $null = New-TestPe -Path $sys -Subsystem 1 -Imports @((Imp 'liba.dll'))
        $null = New-TestPe -Path (Join-Path $d 'liba.dll')
        (Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -Path $d -Services @(@{ Path = $sys; Name = 'AcmeDrv'; Account = ''; Class = 'system' })).Count | Should -Be 0
    }
    It 'counts an elevation manifest' {
        $d = New-FixDir 'elev'
        $null = New-TestPe -Path (Join-Path $d 'setup.exe') -Imports @((Imp 'liba.dll')) -ManifestBytes (Get-Utf8 (New-LevelManifest 'requireAdministrator'))
        $null = New-TestPe -Path (Join-Path $d 'liba.dll')
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -Path $d -Services @()
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'loader-class=elevated'
    }
    It 'is a lead without the boundary when the account of the loader is not established' {
        $m = { Mock Get-TcpkImporterLoaderContext { New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'com+' -Name 'Acme' -Account 'LocalSystem' -Class 'system' -Unsure 'identity') -HostToken 'x' } }
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -More $m
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'takes the strongest process when several load it' {
        $d = New-FixDir 'two'
        foreach ($n in 'a.exe', 'b.exe') { $null = New-TestPe -Path (Join-Path $d $n) -Imports @((Imp 'liba.dll')) }
        $null = New-TestPe -Path (Join-Path $d 'liba.dll')
        $s = @(@{ Path = (Join-Path $d 'a.exe'); Name = 'Low'; Account = 'LocalService'; Class = 'service-account' }, @{ Path = (Join-Path $d 'b.exe'); Name = 'High'; Account = 'LocalSystem'; Class = 'system' })
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -Path $d -Services $s
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'loader=service:High:LocalSystem'
        $f[0].Evidence | Should -Match 'imported-by=a\.exe,b\.exe'
    }
    It 'is LOW when an image-load policy refuses the file' {
        $m = { Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = $true; PreferSystem32 = $false; NoRemoteImages = $false; Token = 'microsoft-signed-only(ifeo)' } } }
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -More $m
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'reports no delay import of a DLL that a Windows process hosts' {
        # The search for it starts at the host program, not in this folder.
        $m = { Mock Get-TcpkDllPlantContext { [pscustomobject]@{ Loader = [pscustomobject]@{ Privileged = $true; Class = 'system'; Token = 'x' }; Writable = $Verdict.Writable.Writable; NamedUser = ''; HostedDir = $true; Boundary = $false; Severity = 'HIGH'; Confidence = 'Inferred'; Evidence = @(); Note = '' } } }
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr); 'lazy.dll' = (Rep -Overwrite $script:Wr) } -More $m
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'dll=liba\.dll'
    }
    It 'counts one named user who can replace the file' {
        $m = {
            Mock Get-TcpkFileAceList { [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($(if ($Path -like '*liba.dll') { [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-21-1-2-3-1001'; Mask = 0x2; InheritOnly = $false } })) } }
            Mock Get-TcpkLocalUsers { [pscustomobject]@{ Ok = $true; Standard = @{ 'S-1-5-21-1-2-3-1001' = 'bob' }; Other = @{}; Error = '' } }
        }
        $f = Run -More $m
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'dll=liba\.dll; files=1; how=named-user'
        $f[0].Evidence | Should -Match 'writable-by-user=bob'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
}

Describe 'What was not read' {
    It 'names an account that can replace the file and may be a standard user' {
        $m = {
            Mock Get-TcpkFileAceList { [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($(if ($Path -like '*liba.dll') { [pscustomobject]@{ Type = 'allow'; Sid = 'S-1-5-21-9-9-9-1107'; Mask = 0x2; InheritOnly = $false } })) } }
            Mock Get-TcpkLocalUsers { [pscustomobject]@{ Ok = $true; Standard = @{}; Other = @{}; Error = '' } }
            Mock Get-TcpkSidDisplayName { 'CORP\jane' }
        }
        $f = Run -More $m
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.bundled-not-evaluated'
        $f[0].Evidence | Should -Match 'liba\.dll \(can be replaced by CORP\\jane, which may be a standard user\)'
    }
    It 'names a file whose permissions were not readable' {
        $f = Run @{ 'liba.dll' = (Rep -Ok $false) }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.bundled-not-evaluated'
        $f[0].Confidence | Should -Be 'Skipped'
        $f[0].Evidence.Contains("permissions of $(Join-Path $script:App 'liba.dll')") | Should -BeTrue
    }
    It 'reports what was measured when the rest was not readable' {
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr -Ok $false) }
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.bundled-replaceable'
    }
    It 'does not open a file behind a link to a share' {
        $m = { Mock Get-TcpkServiceDllRemoteLink { [pscustomobject]@{ Path = '\\filesrv\x'; Locality = 'unc'; Server = 'filesrv'; Share = 'x' } } }
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -More $m
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'liba\.dll \(a link to a share, not opened\)'
    }
    It 'says that services were not listed' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:App } {
            param($p)
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkLoaderRootIndex { [pscustomobject]@{ Map = @{}; Services = 'failed'; Tasks = 'partial'; Com = 'evaluated'; Capped = $true } }
            @(Test-TcpkBundledDllReplace -Path $p)
        }
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match 'services \(failed\); scheduled tasks \(partial\); imports beyond the first'
    }
    It 'says that <Want> were not read' -ForEach @(
        @{ Prop = 'ServiceDlls'; Want = 'service DLLs' }
        @{ Prop = 'Wrappers'; Want = 'programs started by a service wrapper' }
        @{ Prop = 'Commands'; Want = 'services and tasks that start rundll32, regsvr32 or a COM handler' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ p = $script:App; n = $Prop } {
            param($p, $n)
            $script:TT_Idx = [pscustomobject]@{ Map = @{}; Services = 'evaluated'; Tasks = 'evaluated'; Com = 'evaluated'; ServiceDlls = 'evaluated'; Wrappers = 'evaluated'; Commands = 'evaluated'; Capped = $false }
            $script:TT_Idx.$n = 'partial'
            Mock Assert-TcpkWindows { $true }
            Mock Get-TcpkLoaderRootIndex { $script:TT_Idx }
            @(Test-TcpkBundledDllReplace -Path $p)
        }
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'dllsearch.bundled-not-evaluated'
        $r[0].Evidence.Contains("$Want (partial)") | Should -BeTrue
    }
    It 'measures nothing in <Case>' -ForEach @(
        @{ Case = 'a copy unpacked for the scan'; M = { Mock Get-TcpkDllDirBar { 'copy' } }; Want = 'a copy unpacked for the scan' }
        @{ Case = 'a target on a share'; M = { Mock Get-TcpkDllDirBar { 'network' } }; Want = 'on a share' }
        @{ Case = 'a directory that holds many applications'; M = { Mock Test-TcpkLoadPointRootTooBroad { $true } }; Want = 'holds more than one application' }
    ) {
        $f = Run @{ 'liba.dll' = (Rep -Overwrite $script:Wr) } -More $M
        $f.Count | Should -Be 1
        $f[0].RuleId | Should -Be 'dllsearch.bundled-not-evaluated'
        $f[0].Evidence | Should -Match $Want
    }
    It 'returns nothing off Windows' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:App } { param($p) Mock Test-TcpkIsWindows { $false }; @(Test-TcpkBundledDllReplace -Path $p -WarningAction SilentlyContinue) }
        $r.Count | Should -Be 0
    }
}
