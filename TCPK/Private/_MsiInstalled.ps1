#requires -Version 5.1
# The installed products of Windows Installer on this host, and where the files of their packages are.
# Used by Test-TcpkMsiRepairSurface. No findings live here, and nothing is repaired or resolved by the
# installer: the registry and the tables of the cached package are read.
#
#   Get-TcpkMsiMachineProducts   the products installed for the machine
#   Get-TcpkMsiProductChanges    were patches or transforms applied to one of them
#   Get-TcpkMsiSources           where the installer looks for its package again
#   Get-TcpkMsiRepairPrompt      did an administrator switch the credential prompt of repairs off
#   New-TcpkMsiContext           a product and its package, for the functions below
#   Get-TcpkMsiComponentPath     where a component was installed
#   Get-TcpkMsiDirectoryPath     a directory key as a path
#   Get-TcpkMsiFilePath          a file key as a path
#   Resolve-TcpkMsiText          formatted text with the references replaced
#   Get-TcpkMsiShellStarts       what a command of cmd, PowerShell or the script host starts
#   Get-TcpkMsiStartedFiles      the files a system action starts or loads
#   Find-TcpkMsiComponentInTree  is a component of the product installed in the audited tree
#
# REGISTRY LAYOUT (the layout itself is not documented; observed and unchanged since Windows Installer 2).
# All of it is in the 64-bit view, for packages of either bitness. A GUID is written 'packed': without
# dashes and with the characters of each part turned round.
#   HKLM\...\Installer\UserData\S-1-5-18\Products\<product>\InstallProperties  LocalPackage (the cached
#       package in %SystemRoot%\Installer), InstallLocation, InstallSource, DisplayName, Publisher.
#       S-1-5-18 holds the products installed for the machine. A product installed for one user is under
#       the SID of that user and is not read: its actions run with the rights of that user.
#   HKLM\...\Installer\UserData\S-1-5-18\Components\<component>  value <product> = the key path of the
#       component on this host: a file, a directory with a trailing backslash, or a registry key that
#       starts with two digits. '?' in the place of the colon marks a shared file.
#   HKLM\SOFTWARE\Classes\Installer\Products\<product>  Transforms, and SourceList with PackageName,
#       LastUsedSource ('n;1;C:\dir\') and Net (further directories)

$script:TcpkMsiUserData = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18'
$script:TcpkMsiClasses = 'HKLM\SOFTWARE\Classes\Installer\Products'
$script:TcpkMsiMaxProducts = 3000
# Component paths read per product.
$script:TcpkMsiMaxComponentReads = 600

# Folders of the user whose session the installer serves (documented standard folder properties). Which
# account that is in an elevated repair is not documented for every case: normally the user who started it.
$script:TcpkMsiOtherFolders = @('AdminToolsFolder', 'DesktopFolder', 'FontsFolder', 'ProgramMenuFolder', 'StartMenuFolder', 'StartupFolder', 'TemplateFolder', 'System16Folder')
$script:TcpkMsiUserFolders = @('TempFolder', 'AppDataFolder', 'LocalAppDataFolder', 'PersonalFolder', 'MyPicturesFolder', 'FavoritesFolder', 'NetHoodFolder', 'PrintHoodFolder', 'RecentFolder', 'SendToFolder')

# {GUID} to the packed form and back: the same permutation. '' for anything else.
function ConvertTo-TcpkMsiPackedGuid {
    param([AllowEmptyString()][AllowNull()][string]$Guid)
    $h = "$Guid".Trim().Trim('{', '}').Replace('-', '').ToUpperInvariant()
    if ($h -notmatch '^[0-9A-F]{32}$') { return '' }
    $out = New-Object System.Text.StringBuilder
    $at = 0
    foreach ($n in 8, 4, 4, 2, 2, 2, 2, 2, 2, 2, 2) {
        $c = $h.Substring($at, $n).ToCharArray()
        [array]::Reverse($c)
        [void]$out.Append($c)
        $at += $n
    }
    return $out.ToString()
}
function ConvertFrom-TcpkMsiPackedGuid {
    param([AllowEmptyString()][AllowNull()][string]$Packed)
    $h = ConvertTo-TcpkMsiPackedGuid $Packed
    if (-not $h) { return '' }
    return '{' + $h.Substring(0, 8) + '-' + $h.Substring(8, 4) + '-' + $h.Substring(12, 4) + '-' + $h.Substring(16, 4) + '-' + $h.Substring(20) + '}'
}

# A string value of a Read-TcpkRegKeyRaw record, '' when it is not there.
function Get-TcpkMsiRegText {
    param($Read, [string]$Name)
    foreach ($v in @($Read.Values)) { if ($v -and "$($v.Name)" -ieq $Name -and $v.Value -is [string]) { return "$($v.Value)".Trim() } }
    return ''
}

# The products installed for the machine. Returns [pscustomobject]@{ State; Products; Unread }.
#   State     evaluated | not-read
#   Products  { Packed; Code; DisplayName; Publisher; InstallLocation; InstallSource; LocalPackage }
#   Unread    string[], keys that were not read and products left out by the limits of the check
function Get-TcpkMsiMachineProducts {
    [CmdletBinding()]
    param()
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $out = New-Object 'System.Collections.Generic.List[object]'
    $base = "$($script:TcpkMsiUserData)\Products"
    $root = Read-TcpkRegKeyRaw -Key $base -View '64' -ValueName @() -IncludeSubKeyNames
    if (-not $root.Ok) {
        $unread.Add("$base ($($root.Error))")
        return [pscustomobject]@{ State = 'not-read'; Products = @(); Unread = $unread.ToArray() }
    }
    $ids = @($root.SubKeyNames | Where-Object { $_ })
    $n = 0
    foreach ($id in $ids) {
        if ($n -ge $script:TcpkMsiMaxProducts -or (Test-TcpkCheckBudgetExpired)) { $unread.Add("$($ids.Count - $n) products in $base (limit of the check reached)"); break }
        $n++
        $k = Read-TcpkRegKeyRaw -Key "$base\$id\InstallProperties" -View '64' -ValueName @('DisplayName', 'Publisher', 'InstallLocation', 'InstallSource', 'LocalPackage')
        if (-not $k.Ok) { $unread.Add("$base\$id ($($k.Error))"); continue }
        # An advertised product has no InstallProperties: nothing of it is installed.
        if (-not $k.Exists) { continue }
        $out.Add([pscustomobject]@{
            Packed = "$id"; Code = (ConvertFrom-TcpkMsiPackedGuid $id); DisplayName = (Get-TcpkMsiRegText $k 'DisplayName'); Publisher = (Get-TcpkMsiRegText $k 'Publisher')
            InstallLocation = (Get-TcpkMsiRegText $k 'InstallLocation').Trim('"'); InstallSource = (Get-TcpkMsiRegText $k 'InstallSource'); LocalPackage = (Get-TcpkMsiRegText $k 'LocalPackage')
        })
    }
    return [pscustomobject]@{ State = 'evaluated'; Products = $out.ToArray(); Unread = $unread.ToArray() }
}

# What can make the tables of the running product differ from those of the cached package. Returns
# string[]: 'patches-applied', 'transforms-applied', or the same with '-not-read'.
function Get-TcpkMsiProductChanges {
    param([Parameter(Mandatory)]$Product)
    $p = Read-TcpkRegKeyRaw -Key "$($script:TcpkMsiUserData)\Products\$($Product.Packed)\Patches" -View '64' -ValueName @() -IncludeSubKeyNames
    if (-not $p.Ok) { 'patches-not-read' } elseif (@($p.SubKeyNames | Where-Object { $_ }).Count) { 'patches-applied' }
    $t = Get-TcpkRegValueRaw -Key "$($script:TcpkMsiClasses)\$($Product.Packed)" -Name 'Transforms' -View '64'
    if (-not $t.Ok) { 'transforms-not-read' } elseif ($t.Found -and "$($t.Value)".Trim()) { 'transforms-applied' }
}

# Where Windows Installer looks for the package when the cached copy is gone. Returns { PackageName; Dirs;
# Unread }. Dirs: the last used source, then the others. A source from a web address is in Dirs as text.
function Get-TcpkMsiSources {
    param([Parameter(Mandatory)]$Product)
    $key = "$($script:TcpkMsiClasses)\$($Product.Packed)\SourceList"
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $res = [pscustomobject]@{ PackageName = ''; Dirs = @(); Unread = @() }
    $add = { param([string]$d) $d = $d.Trim(); if ($d -and -not @($dirs | Where-Object { $_.TrimEnd('\') -ieq $d.TrimEnd('\') }).Count) { $dirs.Add($d) } }
    $s = Read-TcpkRegKeyRaw -Key $key -View '64' -ValueName @('PackageName', 'LastUsedSource')
    if ($s.Ok) {
        $res.PackageName = Get-TcpkMsiRegText $s 'PackageName'
        $m = [regex]::Match((Get-TcpkMsiRegText $s 'LastUsedSource'), '^[nmu];\d+;(.+)$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($m.Success) { & $add $m.Groups[1].Value }
    } else { $res.Unread += "$key ($($s.Error))" }
    $net = Read-TcpkRegKeyRaw -Key "$key\Net" -View '64'
    if ($net.Ok) { foreach ($v in @($net.Values)) { if ($v -and $v.Value -is [string]) { & $add "$($v.Value)" } } } else { $res.Unread += "$key\Net ($($net.Error))" }
    & $add "$($Product.InstallSource)"
    $res.Dirs = $dirs.ToArray()
    return $res
}

# Since the updates of September 2024, a repair that runs a system action asks for the credentials of an
# administrator. SecureRepairPolicy = 2 takes the prompt away for the products in a list
# (SecureRepairWhitelist, or SecureRepairAllowlist on Windows 11 24H2 and later). Documented by Microsoft.
# Returns 'off' for a listed product, 'not-read', or ''. '' says nothing about the updates of this host.
function Get-TcpkMsiRepairPrompt {
    param([AllowEmptyString()][string]$Code)
    $v = Get-TcpkRegValueRaw -Key $script:TcpkMsiPolicyKey -Name 'SecureRepairPolicy' -View '64'
    if (-not $v.Ok) { return 'not-read' }
    if (-not $Code -or -not $v.Found -or "$($v.Value)" -ne '2') { return '' }
    foreach ($k in 'SecureRepairAllowlist', 'SecureRepairWhitelist') {
        $l = Get-TcpkRegValueRaw -Key "$($script:TcpkMsiPolicyKey)\$k" -Name $Code -View '64'
        if (-not $l.Ok) { return 'not-read' }
        if ($l.Found) { return 'off' }
    }
    return ''
}

# A product, its package and what was looked up for them. Made new for every product: nothing is kept
# between two audits.
#   -Open  takes what was not read, one line each
function New-TcpkMsiContext {
    param([Parameter(Mandatory)]$Product, [Parameter(Mandatory)]$Package, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    [pscustomobject]@{ Product = $Product; Package = $Package; Open = $Open; CompPaths = (New-TcpkMsiMap); DirPaths = (New-TcpkMsiMap); Reads = 0 }
}

# Where the installer put a component. Returns { State; Path }.
#   file           Path is the key file
#   dir            Path is the directory, with a trailing backslash
#   not-installed  the product did not install this component
#   other          no file or directory is its key path
#   not-read       also named in Open
function Get-TcpkMsiComponentPath {
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$Key)
    if ($Ctx.CompPaths.ContainsKey($Key)) { return $Ctx.CompPaths[$Key] }
    $r = [pscustomobject]@{ State = 'other'; Path = '' }
    $id = ''
    if ($Ctx.Package.Comps.ContainsKey($Key)) { $id = ConvertTo-TcpkMsiPackedGuid $Ctx.Package.Comps[$Key].Id }
    if ($id) {
        if ($Ctx.Reads -ge $script:TcpkMsiMaxComponentReads) {
            $r.State = 'not-read'
            $more = "$($Ctx.Product.DisplayName): component paths after the first $($script:TcpkMsiMaxComponentReads)"
            if (-not $Ctx.Open.Contains($more)) { $Ctx.Open.Add($more) }
        } else {
            $Ctx.Reads++
            $v = Get-TcpkRegValueRaw -Key "$($script:TcpkMsiUserData)\Components\$id" -Name $Ctx.Product.Packed -View '64'
            $t = "$($v.Value)"
            if (-not $v.Ok) { $r.State = 'not-read'; $Ctx.Open.Add("$($Ctx.Product.DisplayName): path of component $Key ($($v.Error))") }
            elseif (-not $v.Found) { $r.State = 'not-installed' }
            # A share is kept as text: what asks for the path later does not open it.
            elseif ($t.StartsWith('\\')) { $r.Path = $t; $r.State = 'file'; if ($t.EndsWith('\')) { $r.State = 'dir' } }
            elseif ($t -match '^[A-Za-z][:?]\\') {
                $r.Path = $t.Substring(0, 1) + ':' + $t.Substring(2)
                $r.State = 'file'
                if ($t.EndsWith('\')) { $r.State = 'dir' }
            }
        }
    }
    $Ctx.CompPaths[$Key] = $r
    return $r
}

# A standard folder property: { Path; Fixed }, $null for any other name. A folder of the user is written
# '<user:TempFolder>'. ProgramFilesFolder, CommonFilesFolder and SystemFolder are the 32-bit folders. The
# folders that are a user's or the machine's by the kind of installation stay as they are named.
function Get-TcpkMsiStandardFolder {
    param([AllowEmptyString()][string]$Key)
    if ($script:TcpkMsiUserFolders -ccontains $Key) { return [pscustomobject]@{ Path = "<user:$Key>"; Fixed = $false } }
    if ($script:TcpkMsiOtherFolders -ccontains $Key) { return [pscustomobject]@{ Path = "<$Key>"; Fixed = $false } }
    $e = Get-TcpkMachineFixedEnv
    $sr = Get-TcpkFixedEnvValue -Name 'SystemRoot' -Fixed $e
    $t = ''
    switch -CaseSensitive ($Key) {
        'ProgramFilesFolder'   { $t = Get-TcpkFixedEnvValue -Name 'ProgramFiles' -Fixed $e -Bitness '32' }
        'ProgramFiles64Folder' { $t = Get-TcpkFixedEnvValue -Name 'ProgramFiles' -Fixed $e -Bitness '64' }
        'CommonFilesFolder'    { $t = Get-TcpkFixedEnvValue -Name 'CommonProgramFiles' -Fixed $e -Bitness '32' }
        'CommonFiles64Folder'  { $t = Get-TcpkFixedEnvValue -Name 'CommonProgramFiles' -Fixed $e -Bitness '64' }
        'CommonAppDataFolder'  { $t = Get-TcpkFixedEnvValue -Name 'ProgramData' -Fixed $e }
        'WindowsFolder'        { $t = $sr }
        'System64Folder'       { if ($sr) { $t = "$sr\System32" } }
        'SystemFolder'         { if ($sr) { $t = "$sr\System32"; if ($e.Os64) { $t = "$sr\SysWOW64" } } }
        'WindowsVolume'        { $t = Get-TcpkFixedEnvValue -Name 'SystemDrive' -Fixed $e }
        default                { return $null }
    }
    if (-not $t) { $t = "<$Key>" }
    return [pscustomobject]@{ Path = $t.TrimEnd('\'); Fixed = (-not $t.StartsWith('<')) }
}

# A key of the Directory table as a path without a trailing backslash. Returns { Path; Sure }.
# Sure: the path was read from this host, through a component the product installed there, or it is a
# standard folder of the machine. Otherwise it follows from the Directory table, and an installation can
# have been given another place. A part that is not known stays in the path as <NAME>.
function Get-TcpkMsiDirectoryPath {
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$Key, [int]$Depth = 0)
    if ($Ctx.DirPaths.ContainsKey($Key)) { return $Ctx.DirPaths[$Key] }
    $r = [pscustomobject]@{ Path = "<$Key>"; Sure = $false }
    # Entered before its parent is looked up, so a loop in the table ends here.
    $Ctx.DirPaths[$Key] = $r
    $std = Get-TcpkMsiStandardFolder $Key
    if ($std) { $r.Path = $std.Path; $r.Sure = $std.Fixed; return $r }
    if ($Ctx.Package.DirComps.ContainsKey($Key)) {
        foreach ($c in @($Ctx.Package.DirComps[$Key].ToArray() | Select-Object -First 8)) {
            $p = Get-TcpkMsiComponentPath -Ctx $Ctx -Key $c
            if (@('file', 'dir') -notcontains $p.State) { continue }
            $r.Path = (Get-TcpkWinPathDir $p.Path).TrimEnd('\')
            $r.Sure = $true
            return $r
        }
    }
    if ($Depth -gt 40) { return $r }
    if ($Ctx.Package.Setters.ContainsKey($Key) -and $Ctx.Package.Setters[$Key].Count -eq 1) {
        $t = Resolve-TcpkMsiText -Ctx $Ctx -Text $Ctx.Package.Setters[$Key][0] -Depth ($Depth + 1)
        $r.Path = $t.Text.Trim().TrimEnd('\')
        return $r
    }
    if (-not $Ctx.Package.Dirs.ContainsKey($Key)) { return $r }
    # No component of its own: an installed subdirectory says where this one is. Not read, so not Sure.
    $asked = 0
    foreach ($k in @($Ctx.Package.DirComps.Keys)) {
        if (-not $Ctx.Package.Dirs.ContainsKey($k) -or $Ctx.Package.Dirs[$k].Parent -cne $Key -or $k -ceq $Key) { continue }
        $tail = '\' + @($Ctx.Package.Dirs[$k].DefaultDir.Split([char]':')[0].Split([char]'|'))[-1].Trim()
        if ($tail.Length -lt 2 -or $tail -eq '\.' -or (Get-TcpkMsiStandardFolder $k)) { continue }
        $asked++
        if ($asked -gt 20) { Write-Verbose "Get-TcpkMsiDirectoryPath: $Key : 20 subdirectories do not say where it is"; break }
        foreach ($c in @($Ctx.Package.DirComps[$k].ToArray() | Select-Object -First 8)) {
            $p = Get-TcpkMsiComponentPath -Ctx $Ctx -Key $c
            if (@('file', 'dir') -notcontains $p.State) { continue }
            $at = (Get-TcpkWinPathDir $p.Path).TrimEnd('\')
            if (-not $at.EndsWith($tail, [System.StringComparison]::OrdinalIgnoreCase)) { break }
            $r.Path = $at.Substring(0, $at.Length - $tail.Length)
            return $r
        }
    }
    $row = $Ctx.Package.Dirs[$Key]
    if (-not $row.Parent -or $row.Parent -ceq $Key) { return $r }
    $up = Get-TcpkMsiDirectoryPath -Ctx $Ctx -Key $row.Parent -Depth ($Depth + 1)
    # DefaultDir is 'target:source', each 'short|long'; '.' is the parent itself.
    $leaf = @($row.DefaultDir.Split([char]':')[0].Split([char]'|'))[-1].Trim()
    $r.Path = $up.Path
    if ($leaf -and $leaf -ne '.') { $r.Path = $up.Path.TrimEnd('\') + '\' + $leaf }
    return $r
}

# A key of the File table as a path: { Path; Sure }. All files of a component are in one directory, so a
# component that was installed gives the path of each. A file the product did not install is
# '<not-installed:key>'.
function Get-TcpkMsiFilePath {
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$Key, [int]$Depth = 0)
    if (-not $Ctx.Package.Files.ContainsKey($Key)) { return [pscustomobject]@{ Path = "<file:$Key>"; Sure = $false } }
    $f = $Ctx.Package.Files[$Key]
    $c = Get-TcpkMsiComponentPath -Ctx $Ctx -Key $f.Component
    if ($c.State -eq 'not-installed') { return [pscustomobject]@{ Path = "<not-installed:$Key>"; Sure = $false } }
    if ($c.State -eq 'file' -and $Ctx.Package.Comps[$f.Component].KeyPath -ceq $Key) { return [pscustomobject]@{ Path = $c.Path; Sure = $true } }
    if (@('file', 'dir') -contains $c.State) { return [pscustomobject]@{ Path = ((Get-TcpkWinPathDir $c.Path).TrimEnd('\') + '\' + $f.Name); Sure = $true } }
    $dk = ''
    if ($Ctx.Package.Comps.ContainsKey($f.Component)) { $dk = $Ctx.Package.Comps[$f.Component].Dir }
    $d = Get-TcpkMsiDirectoryPath -Ctx $Ctx -Key $dk -Depth ($Depth + 1)
    return [pscustomobject]@{ Path = ($d.Path + '\' + $f.Name); Sure = $d.Sure }
}

# One reference of a formatted text: { Text; Sure }. A directory ends in a backslash, as the installer
# writes it. What the tables do not say stays as <NAME>.
function Get-TcpkMsiReference {
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$Name, [int]$Depth = 0)
    $mk = { param([string]$t, [bool]$s) [pscustomobject]@{ Text = $t; Sure = $s } }
    if (-not $Name) { return (& $mk '' $false) }
    if ($Name -eq '~') { return (& $mk ' ' $false) }
    $rest = $Name.Substring(1)
    if ($Name[0] -eq '#' -or $Name[0] -eq '!') { $f = Get-TcpkMsiFilePath -Ctx $Ctx -Key $rest -Depth $Depth; return (& $mk $f.Path $f.Sure) }
    if ($Name[0] -eq '$') {
        if (-not $Ctx.Package.Comps.ContainsKey($rest)) { return (& $mk "<$Name>" $false) }
        $d = Get-TcpkMsiDirectoryPath -Ctx $Ctx -Key $Ctx.Package.Comps[$rest].Dir -Depth $Depth
        return (& $mk ($d.Path + '\') $d.Sure)
    }
    if ($Name[0] -eq '%') {
        # The environment of the session the installer serves; a value of the machine is the likely one.
        if (@('TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA') -contains $rest) { return (& $mk "<user:$($rest.ToUpperInvariant())>" $false) }
        $x = Expand-TcpkLoaderEnvString -Value "%$rest%" -Identity 'system' -Bitness '64'
        if ($x.Complete) { return (& $mk "$($x.Value)" $false) }
        return (& $mk "<$Name>" $false)
    }
    if ($Ctx.Package.Dirs.ContainsKey($Name) -or (Get-TcpkMsiStandardFolder $Name)) {
        $d = Get-TcpkMsiDirectoryPath -Ctx $Ctx -Key $Name -Depth $Depth
        return (& $mk ($d.Path.TrimEnd('\') + '\') $d.Sure)
    }
    if ($Ctx.Package.Setters.ContainsKey($Name)) {
        if ($Ctx.Package.Setters[$Name].Count -ne 1 -or $Depth -gt 8) { return (& $mk "<$Name>" $false) }
        $t = Resolve-TcpkMsiText -Ctx $Ctx -Text $Ctx.Package.Setters[$Name][0] -Depth ($Depth + 1)
        return (& $mk $t.Text $false)
    }
    if ($Ctx.Package.Props.ContainsKey($Name) -and "$($Ctx.Package.Props[$Name])") { return (& $mk "$($Ctx.Package.Props[$Name])" $false) }
    return (& $mk "<$Name>" $false)
}

# Formatted text with its references replaced, from the inside out. Returns { Text; Sure }. Sure: every
# reference was read from this host.
function Resolve-TcpkMsiText {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][AllowNull()][string]$Text, [int]$Depth = 0)
    $open = [string][char]0xE001
    $close = [string][char]0xE002
    $sure = $true
    $t = "$Text"
    # [\x] is the character x. A bracket made this way, or one in a path, starts no reference.
    foreach ($m in @([regex]::Matches($t, '\[\\(.)[^\]]*\]') | Sort-Object -Property Index -Descending)) {
        $c = $m.Groups[1].Value.Replace('[', $open).Replace(']', $close)
        $t = $t.Remove($m.Index, $m.Length).Insert($m.Index, $c)
    }
    # {text [property]} is left out when the property is empty. Which one holds is not known here.
    if ($t -match '\{[^{}]*\[[^{}]*\}') { $sure = $false; $t = [regex]::Replace($t, '\{([^{}]*\[[^{}]*)\}', '$1') }
    for ($n = 0; $n -lt 100; $n++) {
        $m = [regex]::Match($t, '\[([^\[\]]*)\]')
        if (-not $m.Success) { break }
        $v = Get-TcpkMsiReference -Ctx $Ctx -Name $m.Groups[1].Value -Depth $Depth
        if (-not $v.Sure) { $sure = $false }
        $t = $t.Remove($m.Index, $m.Length).Insert($m.Index, $v.Text.Replace('[', $open).Replace(']', $close))
    }
    return [pscustomobject]@{ Text = $t.Replace($open, '[').Replace($close, ']'); Sure = $sure }
}

# Where a path from a table leads, without opening it. Returns { Status; Path; Why }.
#   local   Path is on a local volume
#   user    Why is the folder property: the file is in a folder of the user the installer serves
#   system  a program of Windows. %SystemRoot%\Temp is not one: every user can create files there
#   absent  the product did not install the file
#   open    not looked at, Why says the reason
function Resolve-TcpkMsiPath {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    $mk = { param([string]$s, [string]$p, [string]$w) [pscustomobject]@{ Status = $s; Path = $p; Why = $w } }
    $t = "$Path".Trim().Trim('"').Trim()
    if (-not $t) { return (& $mk 'open' '' 'no path') }
    $m = [regex]::Match($t, '^<user:(\w+)>\\*(.*)$')
    if ($m.Success -and $m.Groups[2].Value.IndexOf('<') -lt 0) { return (& $mk 'user' $t $m.Groups[1].Value) }
    if ($t.StartsWith('<not-installed:')) { return (& $mk 'absent' '' '') }
    $m = [regex]::Match($t, '<([^<>]*)>')
    if ($m.Success) { return (& $mk 'open' '' "the value of $($m.Groups[1].Value) is not in the package") }
    $f = Resolve-TcpkServiceDllPath -Raw $t -Kind 'ExpandString'
    if ($f.Status -eq 'unrooted') {
        # The installer runs from System32, which is searched first. powershell.exe is in a directory below it
        # that Windows has in PATH; a writable directory before that one is reported by the PATH check.
        if ($t.IndexOfAny([char[]]@('\', '/', ':')) -lt 0 -and ($t -match '(?i)^powershell(\.exe)?$' -or (Test-TcpkDllInSystemDirs -Stem $t.ToLowerInvariant() -Bitness '64'))) { return (& $mk 'system' $t '') }
        return (& $mk 'open' $t 'named without a directory')
    }
    if ($f.Status -ne 'local') { return (& $mk 'open' $t "$($f.Status), not opened") }
    $sr = (Get-TcpkLoadPointSystemRoot).TrimEnd('\')
    $in = { param([string]$d) $f.Path.StartsWith($d + '\', [System.StringComparison]::OrdinalIgnoreCase) }
    if ($sr -and (& $in $sr) -and -not (& $in "$sr\Temp")) { return (& $mk 'system' $f.Path '') }
    return (& $mk 'local' $f.Path '')
}

# What a command of cmd, PowerShell or the Windows script host starts. Writes { Role = 'program'|'script'; Path;
# First }. First: the shell starts this script before anything else, so it runs whatever the rest does. A file
# that a command only names (del, copy, echo, Remove-Item) is not started and is not in the list. Path is ''
# when the script host has a script that was not read from the arguments.
#   -Shell  cmd, powershell, pwsh, wscript, cscript or mshta
function Get-TcpkMsiShellStarts {
    param([Parameter(Mandatory)][string]$Shell, [AllowEmptyString()][AllowNull()][string]$Arguments)
    $mk = { param([string]$Role, [string]$Path, [bool]$First) [pscustomobject]@{ Role = $Role; Path = $Path; First = $First } }
    $a = "$Arguments".Trim()
    if (@('wscript', 'cscript', 'mshta') -contains $Shell) {
        # The first argument that is no option.
        $m = [regex]::Match($a, '^(?:/\S+\s+)*(?:"([^"]+)"|([^\s"/]\S*))')
        $t = $m.Groups[1].Value + $m.Groups[2].Value
        if ($t -notmatch '(?i)^(javascript|vbscript|about):') { & $mk 'script' $t $m.Success }
        return
    }
    if ($Shell -ne 'cmd') {
        $m = [regex]::Match($a, '(?i)(?:^|\s)-f(?:i|il|ile)?\s+(?:"([^"]+\.ps1)"|([^\s"]+\.ps1)(?=\s|$))')
        if ($m.Success) { & $mk 'script' ($m.Groups[1].Value + $m.Groups[2].Value) $true; return }
        foreach ($s in $a.Split([char[]]@(';', '|'))) {
            # A cmdlet or alias that does not start something takes the script as a file.
            if ($s -match '(?i)(?<![-\w\\/.])(?!(?:Start|Invoke)-)[a-z]+-[a-z]+(?![\w\\/.])' -or $s -match '(?i)(?<![-\w\\/.])(del|erase|rm|ri|copy|cp|cpi|move|mv|mi|ren|rni|type|cat|gc)\s') { continue }
            foreach ($m in [regex]::Matches($s, '(?i)''([^'']+\.ps1)''|"((?:[a-z]:|[\\<.])[^":]*\.ps1)"|(?<![^\s"])([^\s"'']+\.ps1)(?![^\s"])')) {
                & $mk 'script' ($m.Groups[1].Value + $m.Groups[2].Value + $m.Groups[3].Value) $false
            }
        }
        return
    }
    $m = [regex]::Match($a, '(?is)(?:^|\s)/[ck]\s*(.+)$')
    if (-not $m.Success) { return }
    $run = $m.Groups[1].Value.Trim()
    # cmd takes the first and the last quote off, unless the first pair holds the name of a program (cmd /?).
    $first = $true
    $q = [regex]::Match($run, '^"([^"]*)"')
    if ($q.Success -and ($q.Groups[1].Value -notmatch '(?i)\.(exe|com|bat|cmd)$' -or $q.Groups[1].Value -match '(?i)\.(exe|bat|cmd)\s')) {
        $run = $run.Substring(1)
        $run = $run.Remove($run.LastIndexOf('"'), 1).Trim()
    } elseif ($q.Success -and $run.Split([char]'"').Count -gt 3) {
        # With more than two quotes they are taken off all the same, which breaks the command up.
        $first = $false
    }
    foreach ($s in [regex]::Matches($run, '(?:"[^"]*"?|[^"&|])+')) {
        $t = ($s.Value.TrimStart(' ', '(', '@') -replace '(?i)^call\s+', '').Trim()
        $u = ($t -replace '(?i)^(?:start\s+(?:"[^"]*"\s+)?(?:/\S+\s+)*|if\s+(?:/i\s+)?(?:not\s+)?exist\s+(?:"[^"]*"|\S+)\s+\(?)+', '').Trim()
        if ($u -ne $t) { $first = $false }
        # Up to a redirection. '<' is the start of a part that is not known.
        $word = [regex]::Match($u, '^[^\s">]*').Value
        $leaf = ($word -replace '(?i)\.exe$', '').ToLowerInvariant()
        if ($u.StartsWith('"') -or $word.IndexOfAny([char[]]@('\', '<')) -ge 0 -or $word -match '(?i)\.(bat|cmd)$') {
            $c = Split-TcpkLoadPointCommand -Command $u
            # cmd ends a name without quotes at the first space.
            if (-not $u.StartsWith('"') -and "$($c.Image)" -match '\s') { $first = $false }
            if ("$($c.Image)" -match '(?i)\.(bat|cmd)$') { & $mk 'script' "$($c.Image)" $first } else { & $mk 'program' "$($c.Image)" $false }
        } elseif (@('powershell', 'pwsh', 'wscript', 'cscript', 'mshta') -contains $leaf) {
            foreach ($x in @(Get-TcpkMsiShellStarts -Shell $leaf -Arguments $u.Substring($word.Length))) { & $mk $x.Role $x.Path $false }
        }
        $first = $false
    }
}

# The files a system action starts or loads: the program, DLL or script of the action, the DLL of a
# rundll32 or regsvr32 command, and what a command of cmd, PowerShell or the script host starts.
# Writes { Role = 'program'|'dll'|'script'; Status; Path; Why; Sure } with the states of
# Resolve-TcpkMsiPath, programs of Windows left out. A file in the Binary table is not in the list.
function Get-TcpkMsiStartedFiles {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Action)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $emit = {
        param([string]$Role, [string]$Path, [bool]$Sure)
        # The installer does not expand %NAME%, only a shell does.
        if ($Path.IndexOf('%') -ge 0) { $Sure = $false }
        $p = Resolve-TcpkMsiPath -Path $Path
        if ($p.Status -eq 'system' -or -not $seen.Add("$($p.Status)|$($p.Path)|$($p.Why)")) { return }
        [pscustomobject]@{ Role = $Role; Status = $p.Status; Path = $p.Path; Why = $p.Why; Sure = $Sure }
    }
    $work = ''
    if ($Action.Kind -eq 'exe' -and $Action.From -eq 'directory') { $work = (Get-TcpkMsiDirectoryPath -Ctx $Ctx -Key $Action.Source).Path }
    if ($work.IndexOf('<') -ge 0) { $work = '' }
    foreach ($c in @(Get-TcpkMsiActionCommands -Action $Action)) {
        if (-not $c.Program) { continue }
        $x = Resolve-TcpkMsiText -Ctx $Ctx -Text $c.Program
        $y = Resolve-TcpkMsiText -Ctx $Ctx -Text $c.Arguments
        $img = $x.Text.Trim()
        $arg = $y.Text
        # Whether a type 51 action gave CustomActionData this text in a repair is not in the tables, and a
        # quiet-exec function is told by its name.
        $argSure = ($y.Sure -and -not $c.FromData)
        # A property can hold the whole command.
        if ($c.Program -match '^\[[A-Za-z_][\w.]*\]$' -and $img -notmatch '^<[^<>]*>$') {
            $cut = Split-TcpkLoadPointCommand -Command $img
            $img = "$($cut.Image)"
            $arg = "$($cut.Arguments) $arg".Trim()
            $argSure = ($argSure -and $x.Sure)
        }
        & $emit $c.Role $img ($x.Sure -and -not $c.FromData)
        if ($c.Role -ne 'program') { continue }
        $leaf = (Get-TcpkWinPathLeaf $img).ToLowerInvariant()
        if ($leaf.EndsWith('.exe')) { $leaf = $leaf.Substring(0, $leaf.Length - 4) }
        if ($leaf -eq 'rundll32' -or $leaf -eq 'regsvr32') {
            $d = Resolve-TcpkCommandDll -Image $img -Arguments $arg -StartIn $work
            if ($d -and $d.Status -eq 'local') { & $emit 'dll' $d.Path ($argSure -and -not $d.Unsure) }
            elseif ($d -and $d.Raw -and $d.Status -ne 'search') { & $emit 'dll' $d.Raw $false }
            elseif ($d -and $d.Status -eq 'unparsed') { [pscustomobject]@{ Role = 'dll'; Status = 'open'; Path = ''; Why = "no DLL was read from the arguments of $leaf"; Sure = $false } }
            continue
        }
        if (@('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta') -contains $leaf) {
            foreach ($s in @(Get-TcpkMsiShellStarts -Shell $leaf -Arguments $arg)) { & $emit $s.Role $s.Path ($s.First -and $argSure) }
        }
    }
}

# Is a component of the product installed in the audited tree? Returns { Path; Rest }: the first component
# found there, '' when there is none. Rest is the number of components that were not asked for.
function Find-TcpkMsiComponentInTree {
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Root, [int]$Max = 300)
    # Components with a file as key path first: the others are registry keys for the most part.
    $all = @(@($Ctx.Package.Comps.Keys | Where-Object { $Ctx.Package.Files.ContainsKey($Ctx.Package.Comps[$_].KeyPath) }) + @($Ctx.Package.Comps.Keys | Where-Object { -not $Ctx.Package.Files.ContainsKey($Ctx.Package.Comps[$_].KeyPath) }))
    $n = 0
    foreach ($k in $all) {
        if ($n -ge $Max -or (Test-TcpkCheckBudgetExpired)) { break }
        $n++
        $c = Get-TcpkMsiComponentPath -Ctx $Ctx -Key $k
        if ($c.Path -and (Test-TcpkPathUnderTarget -Value ('"' + $c.Path + '"') -InstallDir $Root)) { return [pscustomobject]@{ Path = $c.Path; Rest = 0 } }
    }
    return [pscustomobject]@{ Path = ''; Rest = ($all.Count - $n) }
}
