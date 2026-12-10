#requires -Version 5.1
# Type library registrations, for Test-TcpkTypeLibHijack. No findings are created here.
#
#   Resolve-TcpkTypeLibValue   registered value -> file, or the moniker it is
#   Get-TcpkTypeLibEntries     every win32 and win64 path registered for one library
#
# Layout (documented): TypeLib\{LIBID}\<version>\<lcid>\win32|win64, the default value is the path.
#
# Loader facts, documented for LoadRegTypeLib and LoadTypeLib:
#   * LoadRegTypeLib takes the path from the registry and hands it to LoadTypeLib.
#   * LoadTypeLib reads a type library file, or the library resource of a DLL or EXE; '\<number>'
#     after the file name picks the resource. This is a data read: no code of the file runs
#     (documentation knowledge, not traced).
#   * Text that is neither is parsed as a moniker and bound. A 'script:' moniker runs a script in
#     the process that asked for the library.
# So whoever controls the registered VALUE gets code run. Whoever controls only the FILE decides
# what the library describes, which is a weaker thing.

# One registered value.
# Returns [pscustomobject]@{ Form; Target; Index; InTree }. Form:
#   file        Target (Resolve-TcpkLoadPointDll) names a local file; Index is the resource number
#   moniker     the text starts with a scheme ('script:', 'http:', 'new:')
#   network     a file on a share. Never opened.
#   unresolved  no file can be named
function Resolve-TcpkTypeLibValue {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Raw, [string]$Kind = 'String',
        [ValidateSet('64', '32')][string]$Bitness = '64', [AllowNull()][object[]]$RootNames
    )
    $res = [pscustomobject]@{ Form = 'unresolved'; Target = $null; Index = ''; InTree = $false }
    $s = "$Raw".Trim().Trim('"').Trim()
    # One letter before the colon is a drive.
    if ($s -match '^[A-Za-z][A-Za-z0-9+.-]+:') { $res.Form = 'moniker'; return $res }
    $m = [regex]::Match($s, '^(.*\.[^\\/.]+)[\\/](\d+)$')
    if ($m.Success) { $s = $m.Groups[1].Value; $res.Index = $m.Groups[2].Value }
    $t = Resolve-TcpkLoadPointDll -Value $s -Kind $Kind -Identity 'none-found' -Bitness $Bitness -DefaultExtension ''
    $res.Target = $t
    if ($t.Status -eq 'network') { $res.Form = 'network' }
    elseif ($t.Status -eq 'resolved') { $res.Form = 'file' }
    $long = ConvertTo-TcpkTreePath -Path $t.Path -Names $RootNames
    if ($long) { $t.Path = $long; $res.InTree = $true }
    return $res
}

# Every path registered for one library in one hive, both registry views. The TypeLib key is
# shared between the views on current Windows, so the same entry seen twice is returned once.
#   -Classes  'HKLM\SOFTWARE\Classes' or 'HKCU\Software\Classes'
# Returns [pscustomobject]@{ Entries; Unread }, Entries = @({ LibId; Slot ('1.0\0\win32'); Key; View;
# Raw; Kind; Value (Resolve-TcpkTypeLibValue) }).
function Get-TcpkTypeLibEntries {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LibId, [Parameter(Mandatory)][string]$Classes, [AllowNull()][object[]]$RootNames)
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $subs = {
        param([string]$Key, [string]$View, [string]$Rx)
        $r = Read-TcpkRegKeyRaw -Key $Key -View $View -ValueName @() -IncludeSubKeyNames
        if (-not $r.Ok) { $unread.Add("$(Format-TcpkRegKeyView $Key $View) ($($r.Error))"); return }
        @($r.SubKeyNames) | Where-Object { $_ -match $Rx }
    }
    $base = "$Classes\TypeLib\$LibId"
    foreach ($v in @(Get-TcpkComViews)) {
        foreach ($ver in @(& $subs $base $v '^[0-9A-Fa-f]+(\.[0-9A-Fa-f]+)?$')) {
            foreach ($lcid in @(& $subs "$base\$ver" $v '^[0-9A-Fa-f]+$')) {
                foreach ($plat in @(& $subs "$base\$ver\$lcid" $v '^win(32|64)$')) {
                    $slot = "$ver\$lcid\$plat"
                    $x = Get-TcpkRegValueRaw -Key "$base\$slot" -Name '' -View $v
                    if (-not $x.Ok) { $unread.Add("$(Format-TcpkRegKeyView "$base\$slot" $v) ($($x.Error))"); continue }
                    if (-not "$($x.Value)".Trim() -or -not $seen.Add("$slot|$($x.Value)")) { continue }
                    $bits = '64'
                    if ($plat -ieq 'win32') { $bits = '32' }
                    $entries.Add([pscustomobject]@{
                        LibId = $LibId; Slot = $slot; Key = "$base\$slot"; View = $v; Raw = "$($x.Value)"; Kind = "$($x.Kind)"
                        Value = (Resolve-TcpkTypeLibValue -Raw "$($x.Value)" -Kind "$($x.Kind)" -Bitness $bits -RootNames $RootNames)
                    })
                }
            }
        }
    }
    [pscustomobject]@{ Entries = $entries.ToArray(); Unread = $unread.ToArray() }
}
