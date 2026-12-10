#requires -Version 5.1
# Test-TcpkShimCache and the .sdb reader in _SdbReader.ps1. The databases are built here, tag by tag.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')

    $script:Flags = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags'
    $script:Id = '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'
    $script:App = 'C:\Program Files\Acme'
    $script:Svc = 'C:\Program Files\Acme\acmesvc.exe'
    $script:Sys = "C:\Windows\AppPatch\Custom\$($script:Id).sdb"
    $script:Inj = 'C:\Program Files\Acme\hook.dll'
    $script:Wr = @(Ace $script:Users 0x2)

    function Join-Bytes { $l = New-Object 'System.Collections.Generic.List[byte]'; foreach ($a in $args) { $l.AddRange([byte[]]$a) }; return , $l.ToArray() }
    function Tag([int]$Tag, [byte[]]$Data = @()) {
        $b = [BitConverter]::GetBytes([uint16]$Tag)
        if (($Tag -shr 12) -ge 7) { $b = Join-Bytes $b ([BitConverter]::GetBytes([uint32]$Data.Length)) }
        $b = Join-Bytes $b $Data
        if ($Data.Length % 2) { $b = Join-Bytes $b ([byte[]]@(0)) }
        return , $b
    }
    # A string goes to the table; the tag holds its distance from the start of the table tag.
    function Str([int]$Tag, [string]$Text) {
        $ref = 6 + $script:Strings.Count
        $script:Strings.AddRange([byte[]](Tag 0x8801 ([Text.Encoding]::Unicode.GetBytes($Text + [char]0))))
        return , (Tag $Tag ([BitConverter]::GetBytes([uint32]$ref)))
    }
    function Shim([string]$Name, [string]$Cmd) {
        $b = Str 0x6001 $Name
        if ($Cmd) { $b = Join-Bytes $b (Str 0x6008 $Cmd) }
        return , (Tag 0x7009 $b)
    }
    # -Exe  list of @{ Name; Inject; Shim; Layer; Company; File; Wild }   -Layers name -> InjectDll line
    function New-Sdb([hashtable[]]$Exe, [hashtable]$Layers = @{}, [switch]$InLibrary, [switch]$InApp) {
        $script:Strings = New-Object 'System.Collections.Generic.List[byte]'
        $db = Join-Bytes (Tag 0x5001 ([byte[]](1..8))) (Str 0x6001 'Acme fixes') (Tag 0x9007 ([guid]$script:Id).ToByteArray()) (Tag 0x2001 ([byte[]]@(1))) (Tag 0x1001)
        foreach ($l in $Layers.Keys) {
            $x = Tag 0x700B (Join-Bytes (Str 0x6001 $l) (Shim 'InjectDll' $Layers[$l]))
            if ($InLibrary) { $x = Tag 0x7002 $x }
            $db = Join-Bytes $db $x
        }
        foreach ($e in $Exe) {
            $b = Str 0x6001 $e.Name
            if ($e.Wild) { $b = Join-Bytes $b (Str 0x600B $e.Wild) }
            $m = Str 0x6001 '*'
            if ($e.Company) { $m = Join-Bytes $m (Str 0x6009 $e.Company) }
            $b = Join-Bytes $b (Tag 0x7008 $m)
            if ($e.File) { $b = Join-Bytes $b (Tag 0x7008 (Str 0x6001 $e.File)) }
            if ($e.Inject) { $b = Join-Bytes $b (Shim 'InjectDll' $e.Inject) }
            if ($e.Shim) { $b = Join-Bytes $b (Shim $e.Shim 'C:\Program Files\Acme\hook.dll') }
            if ($e.Layer) { $b = Join-Bytes $b (Tag 0x700B (Str 0x6001 $e.Layer)) }
            $x = Tag 0x7007 $b
            if ($InApp) { $x = Tag 0x7006 $x }
            $db = Join-Bytes $db $x
        }
        $head = Join-Bytes ([BitConverter]::GetBytes([uint32]2)) ([BitConverter]::GetBytes([uint32]1)) ([Text.Encoding]::ASCII.GetBytes('sdbf'))
        return , (Join-Bytes $head (Tag 0x7001 $db) (Tag 0x7801 $script:Strings.ToArray()))
    }
    function Read-Sdb([byte[]]$Bytes) { InModuleScope TCPK -Parameters @{ b = $Bytes } { param($b) ConvertFrom-TcpkSdbBytes -Bytes $b } }

    function ShimReg([string]$DbPath = $script:Sys, [string[]]$Exe = @('acmesvc.exe')) {
        $r = @{ "$($script:Flags)\InstalledSDB\$($script:Id)" = [ordered]@{ 'DatabasePath' = @('String', $DbPath); 'DatabaseDescription' = @('String', 'Acme fixes') } }
        foreach ($e in $Exe) { $r["$($script:Flags)\Custom\$e"] = [ordered]@{ "$($script:Id).sdb" = @('QWord', 133) } }
        return $r
    }
    # -Who  loader class of acmesvc.exe
    function Invoke-Shim {
        param([hashtable]$Reg = (ShimReg), [byte[]]$Sdb, [string]$SdbPath = $script:Sys, [string[]]$Files = @(), [hashtable]$Acl = @{}, [string]$Who = '', [string[]]$Elevated = @(),
            [hashtable]$More = @{}, [string]$Path = $script:App, [string[]]$Like = @('Acme'))
        $m = @{ Reg = $Reg; Files = @($script:Svc) + $Files; Acl = $Acl; Elevated = $Elevated; Data = @($Path, $Like) }
        if ($Sdb) { $m.Files += $SdbPath; $m.Bytes = @{ $SdbPath = $Sdb } }
        if ($Who) { $m.Images = @{ $script:Svc = [pscustomobject]@{ Class = $Who; Tag = "service:AcmeSvc:$Who"; Via = '' } } }
        foreach ($k in $More.Keys) { $m[$k] = $More[$k] }
        @(Invoke-OnHost $m { Test-TcpkShimCache -Path $script:TT.Data[0] -NameLike $script:TT.Data[1] })
    }
}

Describe 'The .sdb reader' {
    It 'reads id, name, programs, conditions and InjectDll lines' {
        $r = Read-Sdb (New-Sdb @(
                @{ Name = 'a.exe'; Inject = 'C:\x y\h.dll' }, @{ Name = 'b.exe'; Company = 'Acme'; File = 'data.bin' }, @{ Name = 'c.exe'; Wild = 'c*.exe'; Shim = 'ForceAdminAccess' }))
        $r.Error | Should -Be ''
        $r.Ok | Should -BeTrue
        $r.Id | Should -Be $script:Id
        $r.Name | Should -Be 'Acme fixes'
        @($r.Exes | ForEach-Object { $_.Name }) | Should -Be @('a.exe', 'b.exe', 'c*.exe')
        @($r.Exes | ForEach-Object { $_.Conditions }) | Should -Be @(0, 2, 0)
        $r.Exes[0].Inject | Should -Be @('C:\x y\h.dll')
        $r.Exes[1].Inject.Count | Should -Be 0
        $r.Exes[2].Inject.Count | Should -Be 0 -Because 'only InjectDll names a DLL to load'
    }
    It 'follows a layer defined in the <Where>' -ForEach @(@{ Where = 'database'; Lib = $false }, @{ Where = 'library'; Lib = $true }) {
        $r = Read-Sdb (New-Sdb @(@{ Name = 'a.exe'; Layer = 'AcmeLayer' }, @{ Name = 'b.exe'; Layer = 'WinXpSp3' }) -Layers @{ AcmeLayer = 'C:\h.dll' } -InLibrary:$Lib)
        $r.Exes[0].Inject | Should -Be @('C:\h.dll')
        $r.Exes[1].Inject.Count | Should -Be 0
    }
    It 'finds a program listed under an application' {
        @((Read-Sdb (New-Sdb @(@{ Name = 'a.exe' }) -InApp)).Exes).Count | Should -Be 1
    }
    It 'does not understand <Why> and says so' -ForEach @(
        @{ Why = 'nothing'; Err = 'too-short'; Do = { , [byte[]]@() } }
        @{ Why = 'another format'; Err = 'no-sdbf-signature'; Do = { , (New-Object byte[] 64) } }
        @{ Why = 'a header alone'; Err = 'no-database-tag'; Do = { , [byte[]](New-Sdb @(@{ Name = 'a.exe' }))[0..11] } }
        @{ Why = 'a file that was cut'; Err = 'truncated'; Do = { $b = New-Sdb @(@{ Name = 'a.exe' }); , [byte[]]$b[0..($b.Length - 5)] } }
        @{ Why = 'a missing string table'; Err = 'no-string-table'; Do = { $b = New-Sdb @(@{ Name = 'a.exe' }); $n = 12 + 6 + [BitConverter]::ToUInt32($b, 14); , [byte[]]$b[0..($n - 1)] } }
        @{ Why = 'an unknown tag type'; Err = 'unknown-tag-type'; Do = { $b = New-Sdb @(@{ Name = 'a.exe' }); $b[19] = 0xF0; , $b } }
        @{ Why = 'a reference outside the string table'; Err = 'bad-string-reference'; Do = { $b = New-Sdb @(@{ Name = 'a.exe' }); $b[12 + 6 + 10 + 2 + 2] = 0x7F; , $b } }
    ) {
        $r = Read-Sdb (& $Do)
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be $Err
        $r.Exes.Count | Should -Be 0
    }
    It 'stops after a fixed number of tags and does not call that a clean database' {
        $b = New-Sdb @(@{ Name = 'a.exe' })
        $r = InModuleScope TCPK -Parameters @{ b = $b } {
            param($b)
            $keep = $script:TcpkSdbMaxTags
            try { $script:TcpkSdbMaxTags = 5; ConvertFrom-TcpkSdbBytes -Bytes $b } finally { $script:TcpkSdbMaxTags = $keep }
        }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be 'too-many-tags'
    }
    It 'pattern <P> and file <L>: <W>' -ForEach @(
        @{ P = 'a.exe'; L = 'A.EXE'; W = $true }, @{ P = 'a.exe'; L = 'ba.exe'; W = $false }, @{ P = 'set*.exe'; L = 'setup[1].exe'; W = $true }
        @{ P = 'a[b].exe'; L = 'ab.exe'; W = $false }, @{ P = 'a?.exe'; L = 'ab.exe'; W = $true }, @{ P = ''; L = 'a.exe'; W = $false }
    ) {
        InModuleScope TCPK -Parameters @{ p = $P; l = $L } { param($p, $l) Test-TcpkSdbNameMatch $p $l } | Should -Be $W
    }
    It 'splits an InjectDll line at semicolons, never at spaces' {
        InModuleScope TCPK { @(Split-TcpkInjectDllNames '"C:\Program Files\a.dll"; b.dll;;') } | Should -Be @('C:\Program Files\a.dll', 'b.dll')
    }
    It 'reads a file from disk and refuses one over the limit' {
        $f = Join-Path $TestDrive 'x.sdb'
        [IO.File]::WriteAllBytes($f, [byte[]](1..50))
        (InModuleScope TCPK -Parameters @{ f = $f } { param($f) Read-TcpkSdbFile -Path $f }).Bytes.Length | Should -Be 50
        $r = InModuleScope TCPK -Parameters @{ f = $f } { param($f) Read-TcpkSdbFile -Path $f -MaxBytes 49 }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Match 'larger than 49'
        (InModuleScope TCPK -Parameters @{ f = "$f.none" } { param($f) Read-TcpkSdbFile -Path $f }).Ok | Should -BeFalse
    }
}

Describe 'Registered values' {
    It 'lists what a name term matches as INFO, not as the target''s: <Like>' -ForEach @(@{ Like = 'acmesvc'; N = 1 }, @{ Like = 'Acme fixes'; N = 1 }, @{ Like = 'nothing'; N = 0 }, @{ Like = ''; N = 3 }) {
        $f = Only (Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -Path '' -Like $Like) 'shim.applied'
        $f.Count | Should -Be $N
        foreach ($x in $f) { $x.Severity | Should -Be 'INFO'; $x.AttributionBasis | Should -BeIn @('name-match-only', 'unproven') }
    }
    It 'walks the target <N> time(s) with <N> database(s) installed' -ForEach @(@{ N = 0 }, @{ N = 1 }) {
        $reg = @{}
        if ($N) { $reg = ShimReg }
        $null = Invoke-Shim -Reg $reg
        Should -Invoke Get-TcpkTreeFileIndex -ModuleName TCPK -Times $N -Exactly
    }
    It 'ties the entries of a database the target ships, whatever they are called' {
        $s = "$($script:App)\fixes.sdb"
        $b = New-Sdb @(@{ Name = 'acmesvc.exe' })
        $f = Only (Invoke-Shim -Sdb $b -Like 'nothing' -Files $s -More @{ Bytes = @{ $script:Sys = $b; $s = $b }; Hash = @{ $script:Sys = 'ab'; $s = 'ab' } }) 'shim.applied'
        $f.Count | Should -Be 3
        @($f | ForEach-Object { $_.AttributionBasis } | Select-Object -Unique) | Should -Be @('established-footprint')
    }
}

Describe 'shim.sdb-writable' {
    It 'is silent for a database under the stock ACL of the Windows directory' {
        $f = Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -Who 'system'
        @($f | Where-Object { $_.RuleId -ne 'shim.applied' }).Count | Should -Be 0
    }
    It 'grades by who runs the program: <Who> -> <Sev>' -ForEach @(
        @{ Who = 'system'; El = @(); Sev = 'HIGH'; B = $true }, @{ Who = 'service-account'; El = @(); Sev = 'HIGH'; B = $true }
        @{ Who = ''; El = @('C:\Program Files\Acme\acmesvc.exe'); Sev = 'MEDIUM'; B = $false }, @{ Who = ''; El = @(); Sev = 'LOW'; B = $false }
    ) {
        $f = Only (Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -Who $Who -Elevated $El -Acl @{ $script:Sys = $script:Wr }) 'shim.sdb-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be 'Inferred' -Because 'which file the shim engine opens is not documented'
        $f[0].Evidence | Should -Match 'attribution=target-exe'
        ($f[0].Evidence -match 'boundary=true') | Should -Be $B
    }
    It 'a service of another product with the same program name: tie <Tie> -> <Sev>' -ForEach @(
        @{ Tie = 'target-exe'; Sev = 'LOW'; B = $false; Ship = $false }, @{ Tie = 'sha256-twin'; Sev = 'HIGH'; B = $true; Ship = $true }
    ) {
        $db = New-Sdb @(@{ Name = 'acmesvc.exe' })
        $s = "$($script:App)\fixes.sdb"
        $more = @{ Images = @{ 'C:\Other\acmesvc.exe' = [pscustomobject]@{ Class = 'system'; Tag = 'service:Other'; Via = '' } } }
        $files = @('C:\Other\acmesvc.exe')
        if ($Ship) { $files += $s; $more.Bytes = @{ $script:Sys = $db; $s = $db }; $more.Hash = @{ $script:Sys = 'ab'; $s = 'ab' } }
        $f = Only (Invoke-Shim -Sdb $db -Files $files -Acl @{ $script:Sys = $script:Wr } -More $more) 'shim.sdb-writable'
        $f[0].Evidence | Should -Match "attribution=$Tie;"
        $f[0].Severity | Should -Be $Sev
        ($f[0].Evidence -match 'boundary=true') | Should -Be $B
        ($f[0].Evidence -match 'service:Other') | Should -Be $B
    }
    It 'is LOW without a boundary when no program is registered for the database' {
        $p = 'C:\Program Files\Acme\own.sdb'
        $f = Only (Invoke-Shim -Reg (ShimReg $p @()) -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -SdbPath $p -Who 'system' -Acl @{ $p = $script:Wr }) 'shim.sdb-writable'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].Evidence | Should -Match 'attribution=path'
        $f[0].Evidence | Should -Match 'loader=no-program-registered'
    }
    It 'reports a missing database a standard user can create' {
        $p = 'C:\Program Files\Acme\db\own.sdb'
        $f = Only (Invoke-Shim -Reg (ShimReg $p) -Who 'system' -Acl @{ $script:App = @(Ace $script:Users 0x4) }) 'shim.sdb-writable'
        $f[0].Title | Should -Match 'is missing and can be created'
        $f[0].Severity | Should -Be 'HIGH'
    }
    It 'is INFO when it is applied to a program the target does not have' {
        $f = Only (Invoke-Shim -Reg (ShimReg $script:Sys @('other.exe')) -Sdb (New-Sdb @(@{ Name = 'other.exe' })) -Acl @{ $script:Sys = $script:Wr } -More @{
                Images = @{ 'C:\Other\other.exe' = [pscustomobject]@{ Class = 'system'; Tag = 'service:Other'; Via = '' } } }) 'shim.sdb-writable'
        $f[0].Severity | Should -Be 'INFO'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
        $f[0].AttributionBasis | Should -Be 'unproven'
    }
    It 'does not tie a database that is applied to every program: <Name>' -ForEach @(@{ Name = '*' }, @{ Name = '*.exe' }) {
        $f = Invoke-Shim -Reg (ShimReg $script:Sys @($Name)) -Sdb (New-Sdb @(@{ Name = $Name })) -Who 'system' -Acl @{ $script:Sys = $script:Wr }
        (Only $f 'shim.sdb-writable')[0].Severity | Should -Be 'INFO'
        (Only $f 'shim.unread')[0].Evidence | Should -Match 'every program name'
    }
    It 'does not say that the target''s database is unused when <Why>' -ForEach @(
        @{ Why = 'it is registered for every program'; Exe = '*.exe'; Un = @(); Tok = 'every-program-name' }
        @{ Why = 'the list of programs was refused'; Exe = 'acmesvc.exe'; Un = @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom'); Tok = 'program-list-not-read' }
        @{ Why = 'the key of a program was refused'; Exe = 'acmesvc.exe'; Un = @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\acmesvc.exe'); Tok = 'program-list-not-read' }
    ) {
        $p = 'C:\Program Files\Acme\own.sdb'
        $f = Only (Invoke-Shim -Reg (ShimReg $p @($Exe)) -Sdb (New-Sdb @(@{ Name = $Exe })) -SdbPath $p -Acl @{ $p = $script:Wr } -More @{ Unread = $Un }) 'shim.sdb-writable'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Match "loader=$Tok;"
        $f[0].Description | Should -Not -Match 'does not apply it'
    }
    It 'does not take a file that is no program for one a pattern names' {
        $f = Only (Invoke-Shim -Reg (ShimReg $script:Sys @('notes*')) -Sdb (New-Sdb @(@{ Name = 'notes*' })) -Files "$($script:App)\notes.txt" -Acl @{ $script:Sys = $script:Wr }) 'shim.sdb-writable'
        $f[0].Severity | Should -Be 'INFO'
    }
    It 'ties nothing to a system-wide -Path' {
        (Only (Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -Who 'system' -Acl @{ $script:Sys = $script:Wr } -Path 'C:\Program Files') 'shim.sdb-writable')[0].Severity | Should -Be 'INFO'
    }
}

Describe 'shim.injectdll-plantable' {
    It 'is HIGH for a service, and silent while the DLL is protected' {
        $b = New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $script:Inj })
        (Only (Invoke-Shim -Sdb $b -Files $script:Inj -Who 'system') 'shim.injectdll-plantable').Count | Should -Be 0
        $f = Only (Invoke-Shim -Sdb $b -Files $script:Inj -Who 'system' -Acl @{ $script:Inj = $script:Wr }) 'shim.injectdll-plantable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Inferred'
        $f[0].File | Should -Be $script:Inj
        $f[0].Evidence | Should -Match 'attribution=path'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'a DLL outside the target: <Why> -> <Sev>' -ForEach @(
        @{ Why = 'the name of the target''s program decides'; Extra = @{}; Sev = 'HIGH' }
        @{ Why = 'a condition was not evaluated'; Extra = @{ Company = 'Somebody else' }; Sev = 'INFO' }
        @{ Why = 'another file has to exist'; Extra = @{ File = 'x.bin' }; Sev = 'INFO' }
    ) {
        $o = 'C:\Tools\h.dll'
        $f = Only (Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $o } + $Extra)) -Files $o -Who 'system' -Acl @{ $o = $script:Wr }) 'shim.injectdll-plantable'
        $f[0].Severity | Should -Be $Sev
    }
    It 'does not count an entry Windows has no lookup key for' {
        $f = Only (Invoke-Shim -Reg (ShimReg $script:Sys @('other.exe')) -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $script:Inj })) -Files $script:Inj -Who 'system' -Acl @{ $script:Inj = $script:Wr }) 'shim.injectdll-plantable'
        $f[0].Severity | Should -Be 'LOW'
        $f[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'looks for a bare name in the directory of the program' {
        $f = Only (Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = 'hook.dll' })) -Who 'system' -Acl @{ $script:App = $script:Wr }) 'shim.injectdll-plantable'
        @($f | ForEach-Object { $_.File }) | Should -Be @($script:Inj)
        $f[0].Evidence | Should -Match 'how=create'
    }
    It 'does not grade a line that holds two paths in one name' {
        $f = Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = 'C:\Tools\a.dll C:\Tools\b.dll' })) -Who 'system'
        (Only $f 'shim.injectdll-plantable').Count | Should -Be 0
        (Only $f 'shim.unread')[0].Evidence | Should -Match 'not understood: C:\\Tools\\a\.dll C:'
    }
    It 'names one DLL once when two programs get it' {
        $b = New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $script:Inj }, @{ Name = 'acmeui.exe'; Inject = $script:Inj })
        $f = Only (Invoke-Shim -Reg (ShimReg $script:Sys @('acmesvc.exe', 'acmeui.exe')) -Sdb $b -Files $script:Inj -Who 'system' -Acl @{ $script:Inj = $script:Wr }) 'shim.injectdll-plantable'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'applied-to=acmesvc\.exe,acmeui\.exe'
    }
    It 'never opens <What>' -ForEach @(@{ What = 'a database on a share'; Db = '\\srv\share\a.sdb'; Dll = '' }, @{ What = 'a DLL on a mapped drive'; Db = ''; Dll = 'S:\h.dll' }) {
        $reg = ShimReg
        if ($Db) { $reg = ShimReg $Db }
        $f = Invoke-Shim -Reg $reg -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $Dll }))
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
        (Only $f 'shim.unread')[0].Evidence | Should -Match 'not opened, network'
    }
}

Describe 'What was not read' {
    It 'names <Why>' -ForEach @(
        @{ Why = 'a refused list'; More = @{ Unread = @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB') }; Want = 'InstalledSDB \(access-denied\)' }
        @{ Why = 'a refused entry'; More = @{ Unread = @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\acmesvc.exe') }; Want = 'acmesvc\.exe \(access-denied\)' }
        @{ Why = 'a database that was refused'; More = @{ Bytes = @{} }; Want = '\.sdb \(refused\)' }
        @{ Why = 'a database that does not parse'; More = @{ Bytes = @{ 'C:\Windows\AppPatch\Custom\{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}.sdb' = (New-Object byte[] 40) } }; Want = 'not parsed: no-sdbf-signature' }
        @{ Why = 'an ACL'; More = @{ Acl = @{ 'C:\Windows\AppPatch\Custom\{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}.sdb' = 'denied' } }; Want = 'ACL of C:\\Windows' }
    ) {
        $f = Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -More $More
        $u = Only $f 'shim.unread'
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -Match $Want
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
    It 'names an injected DLL whose ACL was refused and claims nothing about it' {
        $f = Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe'; Inject = $script:Inj })) -Files $script:Inj -Who 'system' -Acl @{ $script:Inj = 'denied' }
        (Only $f 'shim.injectdll-plantable').Count | Should -Be 0
        (Only $f 'shim.unread')[0].Evidence | Should -Match 'ACL of C:\\Program Files\\Acme\\hook\.dll'
    }
    It 'says so when the services were not listed, because the grade rests on them' {
        $f = Invoke-Shim -Sdb (New-Sdb @(@{ Name = 'acmesvc.exe' })) -Acl @{ $script:Sys = $script:Wr } -More @{ Services = 'failed' }
        (Only $f 'shim.sdb-writable')[0].Severity | Should -Be 'LOW'
        (Only $f 'shim.unread')[0].Evidence | Should -Match 'list of services \(failed\)'
    }
    It 'emits nothing off Windows' -Skip:($env:OS -eq 'Windows_NT') {
        @(Test-TcpkShimCache -Path $TestDrive -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'runs on a real host and emits only its own rules' -Skip:($env:OS -ne 'Windows_NT') {
        @(Test-TcpkShimCache -Path $TestDrive | Where-Object { $_.RuleId -notlike 'shim.*' }).Count | Should -Be 0
    }
}
