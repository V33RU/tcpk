#requires -Version 5.1
# The Winsock catalog: which provider DLLs ws2_32.dll loads, and into what. Reads the registry only.
# No findings are created here.
#
# HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters
#   Current_Protocol_Catalog, Current_NameSpace_Catalog   name of the subkey in use, by default
#                                                         Protocol_Catalog9 and NameSpace_Catalog5
#   <protocol catalog>\Catalog_Entries[64]\<n>    PackedCatalogItem (REG_BINARY)
#   <name space catalog>\Catalog_Entries[64]\<n>  LibraryPath, Enabled, DisplayString, ...
#
# Loader facts and where they come from
#   * Documented (WSCInstallProvider, WSCInstallNameSpace): ws2_32.dll expands environment strings in
#     the stored path and passes the result to LoadLibrary. So the registry kind of LibraryPath does
#     not matter, and a path inside a binary value is expanded too.
#   * Documented: a 64-bit and a 32-bit process have separate catalogs. Which subkey holds which is
#     not in the API documentation: Catalog_Entries64 is the 64-bit one on a 64-bit Windows and
#     Catalog_Entries the 32-bit one, as catalog listing tools read it. A 32-bit Windows has
#     Catalog_Entries only.
#   * Documented (WSAPROTOCOLCHAIN): ChainLen 0 is a layered provider on its own, which cannot open a
#     socket, 1 is a base provider, more than 1 is a chain of a layered provider over others.
#   * Documented (WSASocket): a program that names no entry gets the first one in the catalog that fits
#     the address family, socket type and protocol, a base provider or a chain. The order is that of
#     the numbered subkeys.
#   * Documented: a name lookup in all name spaces (NS_ALL) asks every enabled name space provider.
#     A provider that is disabled is not asked.
#   * Documented: a layered provider is kept out of processes whose permitted categories exclude it
#     (WSCSetApplicationCategory), which Windows sets for some of its own services, and Store apps do
#     not load layered providers at all.
#   * Not documented: the layout of PackedCatalogItem. It is the provider path as a NUL-terminated
#     string in the ANSI code page, MAX_PATH (260) bytes, then WSAPROTOCOL_INFOW (628 bytes).

$script:TcpkWinsockKey = 'HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'

# One PackedCatalogItem value. Pure: bytes in, record out.
#   -CodePage  0 is the ANSI code page of this host
# Returns [pscustomobject]@{ Ok; Error; Path; HasInfo; CatalogId; ChainLen; Chain; AddressFamily;
# SocketType; ProtocolNumber; Protocol }. Ok says that Path was read. HasInfo is $false when the part after the path is missing
# or cut, and ChainLen is then -1.
function ConvertFrom-TcpkPackedCatalogItem {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][byte[]]$Bytes, [int]$CodePage = 0)
    $r = [pscustomobject]@{
        Ok = $false; Error = ''; Path = ''; HasInfo = $false; CatalogId = [uint32]0; ChainLen = -1
        Chain = @(); AddressFamily = 0; SocketType = 0; ProtocolNumber = 0; Protocol = ''
    }
    $pathLen = 260
    if ($null -eq $Bytes -or $Bytes.Length -lt $pathLen) { $r.Error = 'too-short'; return $r }
    $end = [Array]::IndexOf($Bytes, [byte]0, 0, $pathLen)
    if ($end -lt 0) { $r.Error = 'path-not-terminated'; return $r }
    if ($end -eq 0) { $r.Error = 'empty-path'; return $r }
    $ascii = $true
    for ($i = 0; $i -lt $end; $i++) {
        if ($Bytes[$i] -lt 0x20) { $r.Error = 'not-a-path'; return $r }
        if ($Bytes[$i] -ge 0x80) { $ascii = $false }
    }
    $enc = [System.Text.Encoding]::ASCII
    if (-not $ascii) {
        # A path decoded with the wrong code page names a file that does not exist, which must not
        # be taken for a missing DLL.
        try { $enc = [System.Text.Encoding]::GetEncoding($CodePage) } catch { $r.Error = 'code-page-unavailable'; return $r }
    }
    $r.Path = $enc.GetString($Bytes, 0, $end)
    if ($r.Path.IndexOf([char]0xFFFD) -ge 0) { $r.Error = 'path-not-decoded'; $r.Path = ''; return $r }
    $r.Ok = $true

    # WSAPROTOCOL_INFOW: dwCatalogEntryId at 36, ProtocolChain (ChainLen, 7 entries) at 40,
    # iAddressFamily at 76, iSocketType at 88, iProtocol at 92, szProtocol (256 characters) at 116.
    if ($Bytes.Length -lt $pathLen + 628) { return $r }
    $chainLen = [BitConverter]::ToInt32($Bytes, $pathLen + 40)
    if ($chainLen -lt 0 -or $chainLen -gt 7) { return $r }
    $r.HasInfo = $true
    $r.ChainLen = $chainLen
    $r.CatalogId = [BitConverter]::ToUInt32($Bytes, $pathLen + 36)
    $r.Chain = @(for ($i = 0; $i -lt $chainLen; $i++) { [BitConverter]::ToUInt32($Bytes, $pathLen + 44 + 4 * $i) })
    $r.AddressFamily = [BitConverter]::ToInt32($Bytes, $pathLen + 76)
    $r.SocketType = [BitConverter]::ToInt32($Bytes, $pathLen + 88)
    $r.ProtocolNumber = [BitConverter]::ToInt32($Bytes, $pathLen + 92)
    $r.Protocol = [System.Text.Encoding]::Unicode.GetString($Bytes, $pathLen + 116, 512).Split([char]0)[0]
    return $r
}

# What a transport entry is used for, given all entries of its catalog in their order. Pure.
#   layered         a chain, or a layered provider that a chain names
#   layered-later   the same, but an earlier entry takes the same sockets, or one was not read
#   layered-unused  a layered provider no chain names: no socket reaches it
#   base            a base provider
#   unknown         the entry was not read far enough
function Get-TcpkWinsockTransportUse {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Item, [AllowEmptyCollection()][object[]]$Catalog = @())
    if (-not $Item.HasInfo) { return 'unknown' }
    if ($Item.ChainLen -eq 1) { return 'base' }
    $chains = @($Item)
    if ($Item.ChainLen -eq 0) { $chains = @($Catalog | Where-Object { $_.ChainLen -gt 1 -and @($_.Chain) -contains $Item.CatalogId }) }
    foreach ($c in $chains) {
        $first = $true
        foreach ($e in $Catalog) {
            if ($e.HasInfo -and $e.CatalogId -eq $c.CatalogId) { break }
            if (-not $e.HasInfo -or ($e.ChainLen -ge 1 -and $e.AddressFamily -eq $c.AddressFamily -and
                    $e.SocketType -eq $c.SocketType -and $e.ProtocolNumber -eq $c.ProtocolNumber)) { $first = $false; break }
        }
        if ($first) { return 'layered' }
    }
    if ($chains.Count) { return 'layered-later' }
    # A chain that could not be read may be the one that names it.
    if (@($Catalog | Where-Object { -not $_.HasInfo }).Count) { return 'unknown' }
    return 'layered-unused'
}

# Every provider entry of the catalogs in use.
#   -Unread  List[string] that gets each key or value that could not be read or parsed
# Writes [pscustomobject]@{ Family 'transport'|'namespace'; Bitness; Native; Key; Raw; Use; Label }.
# Native: the catalog of processes with the bitness of Windows. Use: see above for a transport;
# enabled, disabled or unknown for a name space.
function Get-TcpkWinsockEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $base = $script:TcpkWinsockKey
    $cur = @{ 'Current_Protocol_Catalog' = 'Protocol_Catalog9'; 'Current_NameSpace_Catalog' = 'NameSpace_Catalog5' }
    $pr = Read-TcpkRegKeyRaw -Key $base
    if (-not $pr.Ok) { $Unread.Add("$base ($($pr.Error))"); return }
    foreach ($v in @($pr.Values)) {
        # A key name, so anything with a separator in it is not one.
        if ($cur.ContainsKey("$($v.Name)") -and "$($v.Value)" -and "$($v.Value)".IndexOf('\') -lt 0) { $cur["$($v.Name)"] = "$($v.Value)" }
    }
    $lists = @(@{ Sub = 'Catalog_Entries'; Bitness = '32'; Native = $true })
    if (Test-TcpkDllResolveOs64) {
        $lists = @(@{ Sub = 'Catalog_Entries64'; Bitness = '64'; Native = $true }, @{ Sub = 'Catalog_Entries'; Bitness = '32'; Native = $false })
    }
    foreach ($fam in @(@('transport', 'Current_Protocol_Catalog'), @('namespace', 'Current_NameSpace_Catalog'))) {
        foreach ($l in $lists) {
            $key = "$base\$($cur[$fam[1]])\$($l.Sub)"
            $lr = Read-TcpkRegKeyRaw -Key $key -IncludeSubKeyNames
            if (-not $lr.Ok) { $Unread.Add("$key ($($lr.Error))"); continue }
            $rows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($n in @($lr.SubKeyNames | Sort-Object)) {
                $er = Read-TcpkRegKeyRaw -Key "$key\$n"
                if (-not $er.Ok) { $Unread.Add("$key\$n ($($er.Error))"); continue }
                $vals = @{}
                foreach ($v in @($er.Values)) { $vals["$($v.Name)"] = $v.Value }
                $row = [pscustomobject]@{
                    Family = $fam[0]; Bitness = $l.Bitness; Native = $l.Native; Key = "$key\$n"; Raw = ''; Use = 'unknown'; Label = ''; Item = $null
                }
                if ($fam[0] -eq 'namespace') {
                    $row.Raw = "$($vals['LibraryPath'])"
                    $row.Label = "$($vals['DisplayString'])"
                    if (-not $row.Raw) { $Unread.Add("$key\$n (no LibraryPath)"); continue }
                    if ($vals.ContainsKey('Enabled')) {
                        $row.Use = 'enabled'
                        if ("$($vals['Enabled'])" -eq '0') { $row.Use = 'disabled' }
                    }
                } else {
                    $b = $vals['PackedCatalogItem']
                    if ($b -isnot [byte[]]) { $b = $null }
                    $row.Item = ConvertFrom-TcpkPackedCatalogItem -Bytes $b
                    if (-not $row.Item.Ok) { $Unread.Add("$key\$n (PackedCatalogItem: $($row.Item.Error))") }
                    $row.Raw = $row.Item.Path
                    $row.Label = $row.Item.Protocol
                }
                $rows.Add($row)
            }
            $items = @($rows | Where-Object { $_.Item } | ForEach-Object { $_.Item })
            foreach ($row in $rows) {
                if ($row.Item) { $row.Use = Get-TcpkWinsockTransportUse -Item $row.Item -Catalog $items }
                if ($row.Raw) { $row }
            }
        }
    }
}
