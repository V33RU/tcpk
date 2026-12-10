#requires -Version 5.1
# Test-TcpkWinsockCatalog and the PackedCatalogItem parser in _WinsockCatalog.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    . (Join-Path (Split-Path $PSCommandPath -Parent) '_LoadPointHost.ps1')

    $script:Base = 'HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
    $script:App = 'C:\Program Files\Acme'
    $script:Dll = 'C:\Program Files\Acme\nsp.dll'

    # A PackedCatalogItem: path (260 bytes), WSAPROTOCOL_INFOW (628 bytes).
    function New-Pci([string]$Path, [int]$Id = 1001, [int]$ChainLen = 1, [uint32[]]$Chain = @(), [int]$Af = 2, [int]$Type = 1, [string]$Proto = 'MSAFD Tcpip [TCP/IP]', [byte[]]$PathBytes) {
        $b = New-Object byte[] 888
        if (-not $PathBytes) { $PathBytes = [Text.Encoding]::ASCII.GetBytes($Path) }
        [Array]::Copy($PathBytes, 0, $b, 0, $PathBytes.Length)
        [Array]::Copy([BitConverter]::GetBytes($Id), 0, $b, 260 + 36, 4)
        [Array]::Copy([BitConverter]::GetBytes($ChainLen), 0, $b, 260 + 40, 4)
        for ($i = 0; $i -lt $Chain.Count; $i++) { [Array]::Copy([BitConverter]::GetBytes($Chain[$i]), 0, $b, 260 + 44 + 4 * $i, 4) }
        [Array]::Copy([BitConverter]::GetBytes($Af), 0, $b, 260 + 76, 4)
        [Array]::Copy([BitConverter]::GetBytes($Type), 0, $b, 260 + 88, 4)
        [Array]::Copy([BitConverter]::GetBytes([int]6), 0, $b, 260 + 92, 4)
        $n = [Text.Encoding]::Unicode.GetBytes($Proto)
        [Array]::Copy($n, 0, $b, 260 + 116, $n.Length)
        return , $b
    }
    function Nsp([string]$Path, $Enabled = 1, [string]$Kind = 'ExpandString') {
        $v = [ordered]@{ 'LibraryPath' = @($Kind, $Path); 'DisplayString' = @('String', 'Acme names') }
        if ($null -ne $Enabled) { $v['Enabled'] = @('DWord', $Enabled) }
        return $v
    }
    function NspReg([string]$Path, $Enabled = 1, [string]$Sub = 'Catalog_Entries64', [string]$Kind = 'ExpandString') {
        return @{ "$($script:Base)\NameSpace_Catalog5\$Sub\000000000001" = (Nsp $Path $Enabled $Kind) }
    }
    function TpReg([hashtable]$Items, [string]$Sub = 'Catalog_Entries64') {
        $r = @{}
        foreach ($k in $Items.Keys) { $r["$($script:Base)\Protocol_Catalog9\$Sub\$k"] = [ordered]@{ 'PackedCatalogItem' = @('Binary', $Items[$k]) } }
        return $r
    }
    function Invoke-Wsc([hashtable]$Model, [string]$Path = $script:App) {
        $Model.Data = $Path
        @(Invoke-OnHost $Model { Test-TcpkWinsockCatalog -Path $script:TT.Data })
    }
    $script:Wr = @(Ace $script:Users 0x2)
}

Describe 'PackedCatalogItem' {
    It 'reads path, id, chain, address family and name' {
        $b = New-Pci '%SystemRoot%\system32\mswsock.dll' -Id 1007 -ChainLen 3 -Chain 1010, 1001, 1002 -Af 23 -Type 5 -Proto 'Acme over [TCP/IPv6]'
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) ConvertFrom-TcpkPackedCatalogItem -Bytes $b }
        $r.Ok | Should -BeTrue
        $r.Path | Should -Be '%SystemRoot%\system32\mswsock.dll'
        $r.CatalogId | Should -Be 1007
        $r.ChainLen | Should -Be 3
        $r.Chain | Should -Be @(1010, 1001, 1002)
        $r.AddressFamily | Should -Be 23
        $r.SocketType | Should -Be 5
        $r.ProtocolNumber | Should -Be 6
        $r.Protocol | Should -Be 'Acme over [TCP/IPv6]'
    }
    It 'decodes the path with the ANSI code page' {
        $b = New-Pci '' -PathBytes ([byte[]](@(0x43, 0x3A, 0x5C, 0xE9, 0x2E, 0x64, 0x6C, 0x6C)))
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) ConvertFrom-TcpkPackedCatalogItem -Bytes $b -CodePage 1252 }
        $r.Path | Should -Be ('C:\' + [char]0xE9 + '.dll')
    }
    It 'names the reason for <Why>' -ForEach @(
        @{ Why = 'nothing'; Len = 0; Fill = 0; Err = 'too-short' }
        @{ Why = 'a cut value'; Len = 100; Fill = 65; Err = 'too-short' }
        @{ Why = 'a path without an end'; Len = 888; Fill = 65; Err = 'path-not-terminated' }
        @{ Why = 'an empty path'; Len = 888; Fill = 0; Err = 'empty-path' }
        @{ Why = 'bytes that are no text'; Len = 888; Fill = 0; First = 7; Err = 'not-a-path' }
    ) {
        $b = New-Object byte[] $Len
        for ($i = 0; $i -lt $Len; $i++) { $b[$i] = $Fill }
        if ($First) { $b[0] = $First }
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) ConvertFrom-TcpkPackedCatalogItem -Bytes $b }
        $r.Ok | Should -BeFalse
        $r.Error | Should -Be $Err
    }
    It 'does not decode a path with bytes the code page has no character for' {
        $b = New-Pci '' -PathBytes ([byte[]](@(0x43, 0x3A, 0x5C, 0xE9, 0x2E)))
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) ConvertFrom-TcpkPackedCatalogItem -Bytes $b -CodePage 65001 }
        $r.Error | Should -Be 'path-not-decoded'
    }
    It 'keeps the path of an item whose second part is <Why>' -ForEach @(@{ Why = 'missing'; Len = 260; Chain = 1 }, @{ Why = 'out of range'; Len = 888; Chain = 900 }) {
        $b = [byte[]](New-Pci 'C:\x.dll' -ChainLen $Chain)[0..($Len - 1)]
        $r = InModuleScope TCPK -Parameters @{ b = $b } { param($b) ConvertFrom-TcpkPackedCatalogItem -Bytes $b }
        $r.Path | Should -Be 'C:\x.dll'
        $r.HasInfo | Should -BeFalse
        $r.ChainLen | Should -Be -1
    }
}

Describe 'Name space providers' {
    It 'an enabled one is MEDIUM, and no more under the stock Program Files ACL' {
        $f = Invoke-Wsc @{ Reg = (NspReg '%ProgramFiles%\Acme\nsp.dll'); Files = @($script:Dll) }
        $r = Only $f 'loadpoint.winsock-provider'
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM'
        $r[0].Subject | Should -Be $script:Dll
        $r[0].AttributionBasis | Should -Be 'established-footprint'
        (Only $f 'loadpoint.winsock-provider-writable').Count | Should -Be 0
        (Only $f 'loadpoint.winsock-unread').Count | Should -Be 0
    }
    It 'is HIGH with boundary=true when a standard user can overwrite the DLL' {
        $f = Only (Invoke-Wsc @{ Reg = (NspReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Confidence | Should -Be 'Confirmed'
        $f[0].File | Should -Be $script:Dll
        $f[0].Evidence | Should -Match 'how=overwrite; item=file;'
        $f[0].Evidence | Should -Match 'loader-class=system'
        $f[0].Evidence | Should -Match 'boundary=true'
    }
    It 'reports a missing DLL in a directory a standard user can create' {
        $f = Only (Invoke-Wsc @{ Reg = (NspReg 'C:\Acme\bin\nsp.dll') } -Path 'C:\Acme') 'loadpoint.winsock-provider-writable'
        $f.Count | Should -Be 1
        $f[0].Title | Should -Match 'is missing and can be created'
        $f[0].Evidence | Should -Match ([regex]::Escape('plant-dir=C:\; '))
    }
    It 'does not take a right to add files beside the DLL for one to replace it' {
        (Only (Invoke-Wsc @{ Reg = (NspReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:App = $script:Wr } }) 'loadpoint.winsock-provider-writable').Count | Should -Be 0
    }
    It 'Enabled=<En>, <Sub>: <Reg>, writable <Wr> <Conf>, boundary <Bound>' -ForEach @(
        @{ En = 0; Sub = 'Catalog_Entries64'; Reg = 'INFO'; Wr = 'LOW'; Conf = 'Confirmed'; Bound = $false }
        @{ En = $null; Sub = 'Catalog_Entries64'; Reg = 'MEDIUM'; Wr = 'HIGH'; Conf = 'Inferred'; Bound = $true }
        @{ En = 1; Sub = 'Catalog_Entries'; Reg = 'LOW'; Wr = 'MEDIUM'; Conf = 'Confirmed'; Bound = $false }
        @{ En = $null; Sub = 'Catalog_Entries'; Reg = 'LOW'; Wr = 'MEDIUM'; Conf = 'Inferred'; Bound = $false }
    ) {
        $f = Invoke-Wsc @{ Reg = (NspReg $script:Dll $En $Sub); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }
        (Only $f 'loadpoint.winsock-provider')[0].Severity | Should -Be $Reg
        $w = (Only $f 'loadpoint.winsock-provider-writable')[0]
        $w.Severity | Should -Be $Wr
        $w.Confidence | Should -Be $Conf
        ($w.Evidence -match 'boundary=true') | Should -Be $Bound
    }
    It 'takes Catalog_Entries for the native catalog on a 32-bit Windows' {
        $f = Only (Invoke-Wsc @{ Os64 = $false; Reg = (NspReg $script:Dll 1 'Catalog_Entries'); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f[0].Severity | Should -Be 'HIGH'
    }
    It 'expands a variable in a REG_SZ path without losing confidence: ws2_32 expands it' {
        $f = Only (Invoke-Wsc @{ Reg = (NspReg '%ProgramFiles%\Acme\nsp.dll' 1 'Catalog_Entries64' 'String'); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f[0].Confidence | Should -Be 'Confirmed'
    }
    It 'resolves %ProgramFiles% of the 32-bit catalog to the x86 directory' {
        $x = 'C:\Program Files (x86)\Acme\nsp.dll'
        $f = Only (Invoke-Wsc @{ Reg = (NspReg '%ProgramFiles%\Acme\nsp.dll' 1 'Catalog_Entries'); Files = @($x) } -Path 'C:\Program Files (x86)\Acme') 'loadpoint.winsock-provider'
        $f[0].Subject | Should -Be $x
    }
    It 'lets the enabled entry speak for a DLL that is also registered disabled, <Order> first' -ForEach @(@{ Order = 'disabled'; A = 0; B = 1 }, @{ Order = 'enabled'; A = 1; B = 0 }) {
        $reg = [ordered]@{}
        $reg["$($script:Base)\NameSpace_Catalog5\Catalog_Entries64\000000000001"] = (Nsp $script:Dll $A)
        $reg["$($script:Base)\NameSpace_Catalog5\Catalog_Entries64\000000000002"] = (Nsp $script:Dll $B)
        $f = Only (Invoke-Wsc @{ Reg = $reg; Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'HIGH'
        $f[0].Evidence | Should -Match 'catalog-entries=2'
    }
    It 'reads the catalog the registry says is in use' {
        $reg = @{
            $script:Base = [ordered]@{ 'Current_NameSpace_Catalog' = @('String', 'NameSpace_Catalog6') }
            "$($script:Base)\NameSpace_Catalog6\Catalog_Entries64\1" = (Nsp $script:Dll)
            "$($script:Base)\NameSpace_Catalog5\Catalog_Entries64\1" = (Nsp "$($script:App)\old.dll")
        }
        $f = Only (Invoke-Wsc @{ Reg = $reg; Files = @($script:Dll) }) 'loadpoint.winsock-provider'
        @($f | ForEach-Object { $_.Subject }) | Should -Be @($script:Dll)
    }
}

Describe 'Transport providers' {
    It 'a layered provider in a chain is LOW, writable MEDIUM without a boundary' {
        $f = Invoke-Wsc @{
            Reg = (TpReg @{ 'a' = (New-Pci $script:Dll -Id 1020 -ChainLen 0); 'b' = (New-Pci $script:Dll -Id 1021 -ChainLen 2 -Chain 1020, 1001) })
            Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr }
        }
        $r = Only $f 'loadpoint.winsock-provider'
        $r.Count | Should -Be 1 -Because 'one DLL in one catalog is one finding'
        $r[0].Severity | Should -Be 'LOW'
        $w = (Only $f 'loadpoint.winsock-provider-writable')[0]
        $w.Severity | Should -Be 'MEDIUM'
        $w.Confidence | Should -Be 'Confirmed'
        $w.Evidence | Should -Not -Match 'boundary=true'
    }
    It 'a layered provider is <Use> when <Why>' -ForEach @(
        @{ Why = 'a chain of another DLL names it'; Use = 'layered'; Chain = 1020; Sev = 'MEDIUM'; Conf = 'Confirmed' }
        @{ Why = 'no chain names it'; Use = 'layered-unused'; Chain = 1099; Sev = 'LOW'; Conf = 'Confirmed' }
        @{ Why = 'the chain could not be read'; Use = 'unknown'; Chain = 0; Sev = 'MEDIUM'; Conf = 'Inferred' }
    ) {
        $other = New-Pci 'C:\Other\lsp.dll' -Id 1021 -ChainLen 2 -Chain $Chain, 1001
        if (-not $Chain) { $other = [byte[]]$other[0..300] }
        $f = Only (Invoke-Wsc @{ Reg = (TpReg @{ 'a' = (New-Pci $script:Dll -Id 1020 -ChainLen 0); 'b' = $other }); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f[0].Evidence | Should -Match "use=$Use;"
        $f[0].Severity | Should -Be $Sev
        $f[0].Confidence | Should -Be $Conf
    }
    It 'a chain is <Use>, <Conf>, when <Why>' -ForEach @(
        @{ Why = 'it comes before the entry of Windows'; Win = '000000000009'; Type = 1; Cut = 0; Use = 'layered'; Conf = 'Confirmed' }
        @{ Why = 'the entry of Windows before it is for another kind of socket'; Win = '000000000001'; Type = 2; Cut = 0; Use = 'layered'; Conf = 'Confirmed' }
        @{ Why = 'the entry of Windows before it takes the same sockets'; Win = '000000000001'; Type = 1; Cut = 0; Use = 'layered-later'; Conf = 'Inferred' }
        @{ Why = 'an entry before it could not be read'; Win = '000000000001'; Type = 2; Cut = 300; Use = 'layered-later'; Conf = 'Inferred' }
    ) {
        $w = New-Pci '%SystemRoot%\system32\mswsock.dll' -Id 1001 -Type $Type
        if ($Cut) { $w = [byte[]]$w[0..$Cut] }
        $items = @{ $Win = $w; '000000000002' = (New-Pci $script:Dll -Id 1020 -ChainLen 0); '000000000003' = (New-Pci $script:Dll -Id 1021 -ChainLen 2 -Chain 1020, 1001) }
        $f = Only (Invoke-Wsc @{ Reg = (TpReg $items); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match "use=$Use;"
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be $Conf
    }
    It 'a writable base provider stays a lead' {
        $f = Only (Invoke-Wsc @{ Reg = (TpReg @{ 'a' = (New-Pci $script:Dll -Af 40) }); Files = @($script:Dll); Acl = @{ $script:Dll = $script:Wr } }) 'loadpoint.winsock-provider-writable'
        $f[0].Severity | Should -Be 'MEDIUM'
        $f[0].Confidence | Should -Be 'Inferred'
    }
    It 'keeps the 64-bit and the 32-bit registration of one DLL apart' {
        $reg = (TpReg @{ 'a' = (New-Pci $script:Dll -ChainLen 2 -Chain 5, 6) }) + (TpReg @{ 'a' = (New-Pci $script:Dll -ChainLen 2 -Chain 5, 6) } 'Catalog_Entries')
        $f = Only (Invoke-Wsc @{ Reg = $reg; Files = @($script:Dll) }) 'loadpoint.winsock-provider'
        @($f | ForEach-Object { $_.Title } | Select-Object -Unique).Count | Should -Be 2
    }
}

Describe 'What is not the target''s, and what was not read' {
    It 'counts the providers Windows ships and reports none' {
        $f = Invoke-Wsc @{
            Reg = (NspReg '%SystemRoot%\system32\napinsp.dll') + (TpReg @{ 'a' = (New-Pci '%SystemRoot%\system32\mswsock.dll') }) + (TpReg @{ 'a' = (New-Pci '%SystemRoot%\system32\mswsock.dll') } 'Catalog_Entries')
            Files = @('C:\Windows\System32\napinsp.dll', 'C:\Windows\System32\mswsock.dll', 'C:\Windows\SysWOW64\mswsock.dll')
        }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('loadpoint.winsock-census')
        $f[0].Severity | Should -Be 'INFO'
        $f[0].AttributionBasis | Should -Be 'unproven'
        $f[0].Evidence | Should -Match 'transport-64=1; transport-32=1; namespace-64=1; namespace-32=0; target-dlls=0; other-dlls=3'
    }
    It 'says nothing about a writable provider of another product' {
        $o = 'C:\Other\nsp.dll'
        $f = Invoke-Wsc @{ Reg = (NspReg $o); Files = @($o); Acl = @{ $o = $script:Wr } }
        @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
        $f[0].Evidence | Should -Match 'nsp\.dll'
    }
    It 'ties a System32 provider that is identical to a file the target ships' {
        $s = 'C:\Windows\System32\acmesock.dll'
        $f = Only (Invoke-Wsc @{ Reg = (TpReg @{ 'a' = (New-Pci '%windir%\system32\acmesock.dll' -Af 40) }); Files = @($s, "$($script:App)\acmesock.dll"); Hash = @{ $s = 'ab'; "$($script:App)\acmesock.dll" = 'ab' } }) 'loadpoint.winsock-provider'
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -Match 'attribution=sha256-twin'
    }
    It 'ties nothing to a system-wide -Path' {
        $f = Invoke-Wsc @{ Reg = (NspReg $script:Dll); Files = @($script:Dll) } -Path 'C:\Program Files'
        (Only $f 'loadpoint.winsock-provider').Count | Should -Be 0
        (Only $f 'loadpoint.winsock-census')[0].Evidence | Should -Match 'attribution-enabled=False'
    }
    It 'never opens a DLL on a share' {
        $null = Invoke-Wsc @{ Reg = (NspReg '\\srv\share\nsp.dll') + (TpReg @{ 'a' = (New-Pci 'S:\lsp.dll') }) }
        @($script:Opened | Where-Object { $_ -like '\\*' -or $_ -like 'S:*' }).Count | Should -Be 0
    }
    It 'names <Why> in a Skipped record' -ForEach @(
        @{ Why = 'the catalog key'; Unread = ''; Want = 'WinSock2\\Parameters \(access-denied\)' }
        @{ Why = 'a refused list'; Unread = '\NameSpace_Catalog5\Catalog_Entries64'; Want = 'Catalog_Entries64 \(access-denied\)' }
        @{ Why = 'a refused entry'; Unread = '\NameSpace_Catalog5\Catalog_Entries64\000000000001'; Want = '000000000001 \(access-denied\)' }
    ) {
        $f = Invoke-Wsc @{ Reg = (NspReg $script:Dll); Files = @($script:Dll); Unread = @("$($script:Base)$Unread") }
        $u = Only $f 'loadpoint.winsock-unread'
        $u[0].Confidence | Should -Be 'Skipped'
        $u[0].Evidence | Should -Match $Want
        (Only $f 'loadpoint.winsock-provider').Count | Should -Be 0
    }
    It 'names an item that does not parse and a path with a per-user variable' {
        $f = Invoke-Wsc @{ Reg = (TpReg @{ 'bad' = [byte[]](1, 2, 3) }) + (NspReg '%APPDATA%\nsp.dll') }
        $u = (Only $f 'loadpoint.winsock-unread')[0].Evidence
        $u | Should -Match 'bad \(PackedCatalogItem: too-short\)'
        $u | Should -Match 'APPDATA'
    }
    It 'names a DLL whose ACL was refused and claims nothing about it' {
        $f = Invoke-Wsc @{ Reg = (NspReg $script:Dll); Files = @($script:Dll); Acl = @{ $script:Dll = 'denied' } }
        (Only $f 'loadpoint.winsock-provider-writable').Count | Should -Be 0
        (Only $f 'loadpoint.winsock-provider')[0].Evidence | Should -Match 'acl=unread'
        (Only $f 'loadpoint.winsock-unread')[0].Evidence | Should -Match 'ACL of C:\\Program Files\\Acme\\nsp\.dll'
    }
    It 'emits nothing off Windows' -Skip:($env:OS -eq 'Windows_NT') {
        @(Test-TcpkWinsockCatalog -Path $TestDrive -WarningAction SilentlyContinue).Count | Should -Be 0
    }
    It 'reads the catalog of a real host' -Skip:($env:OS -ne 'Windows_NT') {
        $f = @(Test-TcpkWinsockCatalog -Path $TestDrive)
        $c = Only $f 'loadpoint.winsock-census'
        $c.Count | Should -Be 1
        $c[0].Evidence | Should -Not -Match 'transport-64=0; transport-32=0'
        (Only $f 'loadpoint.winsock-provider').Count | Should -Be 0
    }
}
