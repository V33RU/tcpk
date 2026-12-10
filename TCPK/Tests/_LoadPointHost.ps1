#requires -Version 5.1
# A made-up Windows host for the load-point tests: registry keys, files, ACLs, services. Dot-source it
# in BeforeAll and run a check through Invoke-OnHost. Nothing reads the real registry or disk; what a
# standard user can do is decided by the module's own evaluator from the ACEs of the model.
#
#   Reg     key -> ordered value name -> @(kind, value); 'HKLM\X|32' is the key in the 32-bit view
#   Unread  keys whose read is refused
#   Files   paths of files (a directory exists when something is in it); Dirs adds empty ones
#   Acl     path -> array of ACE records (Ace), 'denied', or nothing: administrators only
#   Hash    path -> SHA256 text
#   Images  path -> loader contexts of a service or task image; Elevated: programs of the target
#           whose manifest asks for elevation
#   Bytes   path -> content of an .sdb
#   Pe      path -> '64' or '32'

function Ace([string]$Sid, [int]$Mask, [string]$Type = 'allow', [switch]$InheritOnly) {
    [pscustomobject]@{ Type = $Type; Sid = $Sid; Mask = $Mask; InheritOnly = [bool]$InheritOnly; ObjectInherit = $false }
}
$script:Users = 'S-1-5-32-545'
$script:AuthUsers = 'S-1-5-11'
# Stock ACLs of a clean installation, reduced to the entries for standard users.
$script:StockAcl = @{
    'C:\'                    = @((Ace 'S-1-5-11' 0x4), (Ace 'S-1-5-11' 0x1301BF -InheritOnly), (Ace 'S-1-5-32-545' 0x1200A9))
    'C:\Program Files'       = @((Ace 'S-1-5-32-545' 0x1200A9))
    'C:\Program Files (x86)' = @((Ace 'S-1-5-32-545' 0x1200A9))
    'C:\Windows'             = @((Ace 'S-1-5-32-545' 0x1200A9))
    'C:\Windows\System32'    = @((Ace 'S-1-5-32-545' 0x1200A9))
}

function Invoke-OnHost {
    param([hashtable]$Model, [scriptblock]$Run)
    $m = @{
        Reg = @{}; Unread = @(); Files = @(); Dirs = @(); Acl = @{}; Hash = @{}; Images = @{}; Elevated = @(); Bytes = @{}; Pe = @{}
        Os64 = $true; Services = 'evaluated'; Tasks = 'evaluated'; Data = $null
    }
    foreach ($k in $Model.Keys) { $m[$k] = $Model[$k] }
    $m.Opened = New-Object 'System.Collections.Generic.List[string]'
    $saved = @($env:SystemRoot, $env:WINDIR, $env:APPDATA)
    $script:Opened = $m.Opened
    try {
        InModuleScope TCPK -Parameters @{ m = $m; run = $Run; stock = $script:StockAcl } {
            param($m, $run, $stock)
            $script:TT = $m
            $script:TT.Stock = $stock
            $env:SystemRoot = 'C:\Windows'
            $env:WINDIR = 'C:\Windows'
            $env:APPDATA = 'C:\Users\me\AppData\Roaming'
            function script:TtIsDir([string]$d) {
                $x = $d.TrimEnd('\') + '\'
                if (@($script:TT.Dirs | Where-Object { "$_\".StartsWith($x, 'OrdinalIgnoreCase') }).Count) { return $true }
                if (@($script:TT.Stock.Keys | Where-Object { $_.TrimEnd('\') -ieq $d.TrimEnd('\') }).Count) { return $true }
                return [bool]@($script:TT.Files | Where-Object { "$_".StartsWith($x, 'OrdinalIgnoreCase') }).Count
            }
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkDllResolveOs64 { $script:TT.Os64 }
            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{
                    Ok = $true; Os64 = $script:TT.Os64; Sources = @{}
                    Values = @{
                        SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'
                        PUBLIC = 'C:\Users\Public'; ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
                        CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files'
                    }
                }
            }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = @(); Error = '' } }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Error = ''; Drives = @{ 'C' = '\Device\HarddiskVolume3'; 'S' = '\Device\LanmanRedirector\;S:0001\srv\share' } } }
            Mock Read-TcpkRegKeyRaw {
                $r = [pscustomobject]@{ Ok = $true; Exists = $false; Key = $Key; Display = $Key; View = $View; Values = @(); SubKeyNames = @(); Error = '' }
                if ($script:TT.Unread -contains $Key) { $r.Ok = $false; $r.Exists = $true; $r.Error = 'access-denied'; return $r }
                # HKCU\SOFTWARE is one key for both views; so is everything outside HKLM\SOFTWARE.
                $shared = -not ($Key -like 'HKLM\SOFTWARE\*' -or $Key -like 'HKCU\SOFTWARE\Classes\CLSID*')
                $want = '64'; if ("$View") { $want = "$View" }
                $subs = New-Object 'System.Collections.Generic.List[string]'
                foreach ($k in @($script:TT.Reg.Keys)) {
                    $p = $k.Split('|')
                    $kView = '64'; if ($p.Count -gt 1) { $kView = $p[1] }
                    if (-not $shared -and $want -ne 'Default' -and $kView -ne $want) { continue }
                    if ($p[0] -ieq $Key) {
                        $r.Exists = $true
                        $vals = $script:TT.Reg[$k]
                        $r.Values = @(foreach ($n in @($vals.Keys)) {
                            if ($ValueName -and $ValueName -notcontains $n) { continue }
                            [pscustomobject]@{ Name = $n; Kind = $vals[$n][0]; Value = $vals[$n][1] }
                        })
                    } elseif ($p[0].StartsWith("$Key\", 'OrdinalIgnoreCase')) {
                        $r.Exists = $true
                        $s = $p[0].Substring($Key.Length + 1).Split('\')[0]
                        if ($subs -notcontains $s) { $subs.Add($s) }
                    }
                }
                if ($IncludeSubKeyNames) { $r.SubKeyNames = $subs.ToArray() }
                $r
            }
            Mock Test-Path {
                $x = "$LiteralPath"
                $script:TT.Opened.Add($x)
                $isFile = ($script:TT.Files -contains $x)
                if ("$PathType" -eq 'Leaf') { return $isFile }
                if ("$PathType" -eq 'Container') { return (TtIsDir $x) }
                return ($isFile -or (TtIsDir $x))
            }
            Mock Get-Item { $null }
            Mock Get-TcpkFileAceList {
                $script:TT.Opened.Add($Path)
                $a = $null
                foreach ($k in @($script:TT.Acl.Keys)) { if ($k.TrimEnd('\') -ieq $Path.TrimEnd('\')) { $a = $script:TT.Acl[$k] } }
                if ($null -eq $a) { foreach ($k in @($script:TT.Stock.Keys)) { if ($k.TrimEnd('\') -ieq $Path.TrimEnd('\')) { $a = $script:TT.Stock[$k] } } }
                if ("$a" -eq 'denied') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @($a | Where-Object { $_ }) }
            }
            # The real one cuts paths with System.IO.Path, which knows no backslash off Windows. The
            # decision is the module's.
            Mock Get-TcpkPlantGrants {
                $leaf = Get-TcpkWinPathDir $Path
                $anchor = $leaf
                while ($anchor -and -not (TtIsDir $anchor)) { $up = Get-TcpkWinPathDir $anchor; if ($up -eq $anchor) { $anchor = ''; break }; $anchor = $up }
                if (-not $anchor) { return [pscustomobject]@{ Ok = $true; Anchor = $null; Needed = $null; Grants = @() } }
                $needed = 'AppendData/AddSubdirectory'
                if ($anchor -eq $leaf) { $needed = 'WriteData/AddFile' }
                $list = Get-TcpkFileAceList -Path $anchor
                $g = @()
                if ($list.Ok) { $g = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$needed])) }
                [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $anchor; Needed = $needed; Grants = $g }
            }
            Mock Get-TcpkFileSha256 { $script:TT.Opened.Add($Path); "$($script:TT.Hash[$Path])" }
            Mock Get-TcpkTreeFileIndex {
                $idx = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($f in @($script:TT.Files | Where-Object { "$_".StartsWith($Root.TrimEnd('\') + '\', 'OrdinalIgnoreCase') })) {
                    $n = Get-TcpkWinPathLeaf $f
                    if (-not $idx.ContainsKey($n)) { $idx[$n] = New-Object 'System.Collections.Generic.List[object]' }
                    $len = 10; if ($script:TT.Bytes.ContainsKey($f)) { $len = $script:TT.Bytes[$f].Length }
                    $idx[$n].Add([pscustomobject]@{ Path = $f; Length = [long]$len })
                }
                return , $idx
            }
            Mock Find-TcpkTreeTwin {
                $h = $script:TT.Hash[$SystemPath]
                $tw = @($script:TT.Files | Where-Object { $h -and $_ -like "$Root\*" -and $script:TT.Hash[$_] -eq $h })
                [pscustomobject]@{ Ok = $true; Found = [bool]$tw.Count; SystemPath = $SystemPath; Sha256 = "$h"; Twins = $tw; Candidates = 1; Reason = 'x' }
            }
            Mock Read-TcpkPe { if ($script:TT.Pe[$Path]) { [pscustomobject]@{ IsPE32Plus = ($script:TT.Pe[$Path] -eq '64') } } }
            Mock Read-TcpkSdbFile {
                $script:TT.Opened.Add($Path)
                $b = $script:TT.Bytes[$Path]
                if ($null -eq $b) { return [pscustomobject]@{ Ok = $false; Error = 'refused'; Bytes = $null; Length = [long]-1 } }
                [pscustomobject]@{ Ok = $true; Error = ''; Bytes = $b; Length = [long]$b.Length }
            }
            Mock Get-TcpkLoaderHostIndex {
                $map = @{}
                foreach ($k in @($script:TT.Images.Keys)) { $map[$k.ToLowerInvariant()] = @($script:TT.Images[$k]) }
                [pscustomobject]@{ Map = $map; Services = $script:TT.Services; Tasks = $script:TT.Tasks }
            }
            Mock Get-TcpkImporterLoaderContext {
                $c = @()
                if ($script:TT.Elevated -contains $ImporterPath) { $c = @(New-TcpkLoaderContext -Kind 'manifest' -Name 'requireAdministrator' -Class 'elevated') }
                [pscustomobject]@{ Contexts = $c; Class = 'x'; Token = 'x'; HostToken = 'x' }
            }
            & ([scriptblock]::Create("$run"))
        }
    } finally {
        $env:SystemRoot = $saved[0]; $env:WINDIR = $saved[1]; $env:APPDATA = $saved[2]
    }
}
function Only($Findings, [string]$RuleId) { return @($Findings | Where-Object { $_.RuleId -eq $RuleId }) }
