#requires -Version 5.1
# The commands Programs and Features runs for an installed product, and what they start. Used by
# Test-TcpkUninstallStringHijack. No findings live here.
#
#   Get-TcpkUninstallEntries       the machine-wide Uninstall keys, both registry views
#   Resolve-TcpkUninstallCommand   what one command starts: an image, a DLL through rundll32 or
#                                  regsvr32, Windows Installer, or a shell
#   Get-TcpkCommandPrefixSlots     the files CreateProcess tries before the real image of an
#                                  unquoted command line
#   Get-TcpkCommandMeantProgram    the program such a command names when a shorter reading of it
#                                  exists as a file and is started instead
#   Find-TcpkPlantablePrefix       which of those files a standard user can create or replace
#   Resolve-TcpkUninstallTie       is the entry tied to the audited target, and through what
#
# HKCU entries are not read: a per-user entry is written and run by the same user, so a plant
# there crosses no boundary.

$script:TcpkUninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$script:TcpkUninstallCommandValues = @('UninstallString', 'QuietUninstallString', 'ModifyPath')

# One record per Uninstall subkey: Key (HKEY_LOCAL_MACHINE\... with WOW6432Node written out for
# the 32-bit view); Id; DisplayName; InstallLocation; Commands = ordered name -> command text,
# with %VAR% expanded as the native-bitness shell that starts it would. Per-user variables have no
# fixed value for "whoever clicks Uninstall" and stay literal.
# A root key that cannot be read gives one record with Error set and no Commands.
function Get-TcpkUninstallEntries {
    [CmdletBinding()]
    param()
    $views = @('Default')
    $bits = '32'
    if (Test-TcpkDllResolveOs64) { $views = @('64', '32'); $bits = '64' }
    $want = @('DisplayName', 'InstallLocation') + $script:TcpkUninstallCommandValues
    foreach ($v in $views) {
        $shown = "HKEY_LOCAL_MACHINE\$($script:TcpkUninstallKey)"
        if ($v -eq '32') { $shown = $shown -replace '\\SOFTWARE\\', '\SOFTWARE\WOW6432Node\' }
        $root = Read-TcpkRegKeyRaw -Key "HKLM\$($script:TcpkUninstallKey)" -View $v -IncludeSubKeyNames
        if (-not $root.Ok) {
            [pscustomobject]@{ Key = $shown; Id = ''; DisplayName = ''; InstallLocation = ''; Commands = [ordered]@{}; Error = "$($root.Error)" }
            continue
        }
        foreach ($id in @($root.SubKeyNames | Where-Object { $_ })) {
            $k = Read-TcpkRegKeyRaw -Key "HKLM\$($script:TcpkUninstallKey)\$id" -View $v -ValueName $want
            if (-not $k.Ok -or -not $k.Exists) {
                Write-Verbose "Get-TcpkUninstallEntries: $shown\$id not read: $($k.Error)"
                continue
            }
            $vals = @{}
            foreach ($x in @($k.Values)) {
                $t = "$($x.Value)"
                if ("$($x.Kind)" -eq 'ExpandString') { $t = (Expand-TcpkLoaderEnvString -Value $t -Identity 'elevated' -Bitness $bits).Value }
                $vals["$($x.Name)"] = $t.Trim()
            }
            $cmds = [ordered]@{}
            foreach ($n in $script:TcpkUninstallCommandValues) { if ($vals[$n]) { $cmds[$n] = $vals[$n] } }
            [pscustomobject]@{
                Key             = "$shown\$id"
                Id              = "$id"
                DisplayName     = "$($vals['DisplayName'])"
                InstallLocation = "$($vals['InstallLocation'])".Trim('"')
                Commands        = $cmds
                Error           = ''
            }
        }
    }
}

# Every space-delimited prefix of a command line, shortest first. Writes records { Text; File }:
# File is Text with .exe appended when its file name has no extension. A prefix that ends in a
# separator names no file and is left out.
function Get-TcpkCommandPrefixes {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    $parts = "$CommandLine".Trim().Split(' ')
    $last = ''
    for ($i = 1; $i -le $parts.Count; $i++) {
        $pre = ($parts[0..($i - 1)] -join ' ').TrimEnd()
        if (-not $pre -or $pre -eq $last) { continue }
        $last = $pre
        $leaf = $pre.Substring([Math]::Max($pre.LastIndexOf('\'), $pre.LastIndexOf('/')) + 1)
        if (-not $leaf) { continue }
        $file = $pre
        if ($leaf.IndexOf('.') -lt 0) { $file = "$pre.exe" }
        [pscustomobject]@{ Text = $pre; File = $file }
    }
}

# The files CreateProcess tries before -Image when the command line is unquoted and no
# application name is given (documented for lpApplicationName = NULL): every space-delimited
# prefix, with .exe appended when its file name has no extension. -Image is the result of
# Get-TcpkCommandImagePath, the first prefix that exists as a file, so nothing after it is tried.
# Left out: a prefix that is a directory on this host, which cannot be planted, and a prefix in a
# folder that does not exist. In the second case -Image is missing too, and the whole path is
# judged by Get-TcpkStartedFileRisk.
function Get-TcpkCommandPrefixSlots {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$CommandLine,
        [AllowEmptyString()][AllowNull()][string]$Image
    )
    $c = "$CommandLine".Trim()
    if (-not $c -or -not $Image -or $c.StartsWith('"')) { return }
    $oic = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($p in @(Get-TcpkCommandPrefixes $c)) {
        $slot = $p.File
        if ($p.Text.Equals($Image, $oic) -or $slot.Equals($Image, $oic)) { return }
        if ($p.Text.Length -ge $Image.Length) { return }
        if (-not (Test-TcpkLocalRootedPath $slot)) { continue }
        if (Test-Path -LiteralPath $slot -PathType Container) { continue }
        $cut = [Math]::Max($slot.LastIndexOf('\'), $slot.LastIndexOf('/'))
        if (-not (Test-Path -LiteralPath $slot.Substring(0, $cut + 1) -PathType Container)) { continue }
        $slot
    }
}

# The program an unquoted command line was written to start, when -Image, the first prefix that
# exists as a file, is not it: with a file C:\Program.exe on the host, 'C:\Program Files\Acme\un.exe
# /S' starts C:\Program.exe and means C:\Program Files\Acme\un.exe. That is
#   * the next longer prefix that exists as a file, or
#   * when none does, the text up to the first .exe, .com, .scr, .bat or .cmd, provided the part
#     after -Image goes on as a path: it has a separator, so the space after -Image is inside a
#     folder name, and it has no switch, quote or character a path cannot hold.
# Returns '' when -Image is what the text names and the rest are its arguments.
function Get-TcpkCommandMeantProgram {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$CommandLine,
        [AllowEmptyString()][AllowNull()][string]$Image
    )
    $c = "$CommandLine".Trim()
    if (-not $c -or -not $Image -or $c.StartsWith('"')) { return '' }
    $oic = [System.StringComparison]::OrdinalIgnoreCase
    $end = -1
    foreach ($p in @(Get-TcpkCommandPrefixes $c)) {
        if ($end -lt 0) {
            if ($p.Text.Equals($Image, $oic) -or $p.File.Equals($Image, $oic)) { $end = $p.Text.Length }
            continue
        }
        foreach ($f in @($p.Text, $p.File | Select-Object -Unique)) {
            # The second test: Windows drops trailing dots and spaces from a name, so 'un.exe .' is
            # un.exe with an argument.
            if (-not (Test-TcpkLocalRootedPath $f) -or -not [System.IO.File]::Exists($f)) { continue }
            if ([System.IO.Path]::GetFullPath($f).Equals([System.IO.Path]::GetFullPath($Image), $oic)) { continue }
            return $f
        }
    }
    if ($end -lt 0) { return '' }
    $m = [regex]::Match($c, '(?i)^(.*?\.(?:exe|com|scr|bat|cmd))(?=\s|$)')
    if (-not $m.Success -or $m.Groups[1].Length -le $end) { return '' }
    $rest = $m.Groups[1].Value.Substring($end)
    if ($rest -notmatch '[\\/]' -or $rest -match '[:"<>|?*]' -or $rest -match '\s[/-]\S') { return '' }
    return $m.Groups[1].Value
}

# The first prefix of an unquoted command line a standard user can create, or, when -Taken names
# one that exists already, replace.
# Returns [pscustomobject]@{ Slot; Dir; Grants = string[]; Unread = string[] }. Slot is '' when none
# was measured as writable; Unread lists the paths whose ACL could not be read.
function Find-TcpkPlantablePrefix {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][string[]]$Slots,
        [AllowEmptyString()][AllowNull()][string]$Taken
    )
    $res = [pscustomobject]@{ Slot = ''; Dir = ''; Grants = @(); Unread = @() }
    # -Taken comes after the slots: CreateProcess tries it last, and starts it.
    foreach ($s in @(@($Slots) + $Taken | Where-Object { $_ })) {
        $g = Get-TcpkStartedFileRisk -Path $s
        if ($g.Unread) { $res.Unread = @($res.Unread) + "$($g.Unread)" }
        if (-not $g.State) { continue }
        $res.Slot = $s
        $res.Dir = "$($g.Dir)"
        $res.Grants = @($g.Grants)
        return $res
    }
    return $res
}

# What one uninstall command starts.
# Returns [pscustomobject]@{ Kind; Image; Dll; Quoted; Slots; Taken }:
#   image    Image is the program the text names, '' when it names none. Taken is the file that
#            CreateProcess starts instead when a shorter reading of an unquoted text exists, else
#            ''. Slots from Get-TcpkCommandPrefixSlots: the missing files tried before either.
#   dll      rundll32 or regsvr32; Dll is the library argument as written
#   msi      msiexec: the work is done by the Windows Installer service from its own cache
#   shell    cmd or a script host: what it runs is in its arguments, which are not parsed
#   unresolved  the path of the program or DLL still holds a per-user or undefined %VAR%, or the
#            command starts a network path
function Resolve-TcpkUninstallCommand {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    $c = "$CommandLine".Trim()
    $res = [pscustomobject]@{ Kind = 'image'; Image = ''; Dll = ''; Quoted = $c.StartsWith('"'); Slots = @(); Taken = '' }
    if (-not $c) { return $res }

    $first = ''
    $rest = ''
    $m = [regex]::Match($c, '^(?:"(?<t>[^"]*)"|(?<t>\S+))\s*(?<r>.*)$', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if ($m.Success) { $first = $m.Groups['t'].Value; $rest = $m.Groups['r'].Value }
    # %LOCALAPPDATA% and the like have no value for "whoever clicks Uninstall". Expanding them here
    # would name a path in the scanning user's profile. In the arguments of the program they do not
    # matter.
    $var = '%[^%\\/:\s]+%'
    # Every entry on the host passes through here, so looking for the file would contact servers
    # named by products that have nothing to do with the target.
    if ($first.StartsWith('\\') -or $first.StartsWith('//')) {
        Write-Verbose "Resolve-TcpkUninstallCommand: '$c' starts a network path; not resolved"
        $res.Kind = 'unresolved'
        return $res
    }
    # A host program is recognised by a bare name or a name ending in .exe. The first word of an
    # unquoted path with spaces is neither ('C:\cmd tools\u.exe' is not cmd.exe).
    $cut = [Math]::Max($first.LastIndexOf('\'), $first.LastIndexOf('/'))
    $leaf = $first.Substring($cut + 1).ToLowerInvariant()
    if ($leaf.EndsWith('.exe')) { $leaf = $leaf.Substring(0, $leaf.Length - 4) } elseif ($cut -ge 0) { $leaf = '' }

    if ($leaf -eq 'msiexec') { $res.Kind = 'msi'; return $res }
    if (@('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta') -contains $leaf) { $res.Kind = 'shell'; return $res }
    if ($leaf -eq 'rundll32' -or $leaf -eq 'regsvr32') {
        $res.Kind = 'dll'
        $dll = ''
        if ($leaf -eq 'rundll32') {
            # rundll32 <dll>,<entry> [args]: the DLL name ends at the first comma or space unless quoted.
            $d = [regex]::Match($rest, '^(?:"(?<d>[^",]+)"|(?<d>[^\s,"]+))')
            if ($d.Success) { $dll = $d.Groups['d'].Value.Trim() }
        } else {
            # regsvr32 [/u] [/s] [/n] [/i[:args]] <dll>: the first argument that is not a switch.
            foreach ($t in [regex]::Matches($rest, '"(?<a>[^"]*)"|(?<a>\S+)')) {
                $a = $t.Groups['a'].Value
                if ($a -and -not $a.StartsWith('/') -and -not $a.StartsWith('-')) { $dll = $a; break }
            }
        }
        # 'C:\Program' from an unquoted 'C:\Program Files\x.dll': the command does not name its DLL.
        $dleaf = $dll.Substring([Math]::Max($dll.LastIndexOf('\'), $dll.LastIndexOf('/')) + 1)
        if ($dll -match $var) {
            Write-Verbose "Resolve-TcpkUninstallCommand: the DLL path in '$c' holds a variable with no fixed value; not resolved"
            $res.Kind = 'unresolved'
        } elseif ($dleaf.IndexOf('.') -ge 0) { $res.Dll = $dll }
        else { Write-Verbose "Resolve-TcpkUninstallCommand: no DLL file name read from '$c'; not resolved" }
        return $res
    }
    # The part of the text the program path is read from: the quoted path, or everything before the
    # word that holds the first variable.
    $head = $c
    $v = [regex]::Match($c, $var)
    if ($res.Quoted) {
        $head = "`"$first`""
        if ($first -match $var) { $head = '' }
    } elseif ($v.Success) {
        $head = $c.Substring(0, [Math]::Max(0, $c.LastIndexOf(' ', $v.Index))).TrimEnd()
    }
    $res.Image = Get-TcpkCommandImagePath $head
    if (-not $res.Image -and -not $res.Quoted) {
        # A batch uninstaller that is not on this host: Get-TcpkCommandImagePath only guesses .exe.
        $b = [regex]::Match($head, '(?i)^(.*?\.(?:bat|cmd))(?=\s|$)')
        if ($b.Success) { $res.Image = $b.Groups[1].Value }
    }
    if (-not $res.Image -and $v.Success) {
        Write-Verbose "Resolve-TcpkUninstallCommand: the program path in '$c' holds a variable with no fixed value; not resolved"
        $res.Kind = 'unresolved'
        return $res
    }
    if (-not $res.Quoted) {
        $res.Slots = @(Get-TcpkCommandPrefixSlots -CommandLine $head -Image $res.Image)
        $meant = ''
        if (Test-TcpkLocalRootedPath $res.Image) { $meant = Get-TcpkCommandMeantProgram -CommandLine $head -Image $res.Image }
        if ($meant) { $res.Taken = $res.Image; $res.Image = $meant }
    }
    return $res
}

# What ties an Uninstall entry to the audited target. The entry is the target's when a program or
# DLL it starts or its InstallLocation lies under -TargetRoot, or when -TargetRoot lies inside its
# InstallLocation (the audit was pointed at a subfolder of the product). An InstallLocation that is
# a drive root or a shared system folder ties nothing. DisplayIcon is not used: it is a picture, and
# an add-in can show the icon of the application it extends.
# Returns [pscustomobject]@{ By; Path; Root }; By is '' when there is no tie. Path under Root is
# what Resolve-TcpkHostStateBasis is asked to confirm.
function Resolve-TcpkUninstallTie {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Entry,
        [AllowNull()][AllowEmptyCollection()][string[]]$Started,
        [AllowEmptyString()][AllowNull()][string]$TargetRoot
    )
    $none = [pscustomobject]@{ By = ''; Path = ''; Root = "$TargetRoot" }
    if (-not $TargetRoot) { return $none }
    # Quoted, so Test-TcpkPathUnderTarget takes the whole text as the path.
    $cands = New-Object 'System.Collections.Generic.List[object]'
    foreach ($s in @($Started | Where-Object { $_ })) { $cands.Add([pscustomobject]@{ By = 'command'; Path = "`"$s`"" }) }
    if ($Entry.InstallLocation) { $cands.Add([pscustomobject]@{ By = 'InstallLocation'; Path = "`"$($Entry.InstallLocation)`"" }) }
    foreach ($c in $cands) {
        if (Test-TcpkPathUnderTarget -Value $c.Path -InstallDir $TargetRoot) {
            return [pscustomobject]@{ By = $c.By; Path = $c.Path; Root = "$TargetRoot" }
        }
    }
    $loc = "$($Entry.InstallLocation)".TrimEnd('\', '/')
    if (-not $loc -or $loc -match '^[A-Za-z]:$') { return $none }
    foreach ($b in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData, $env:PUBLIC, "$env:SystemDrive\Users")) {
        if ($b -and $loc.Equals($b.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) { return $none }
    }
    $q = '"' + $TargetRoot + '"'
    if (Test-TcpkPathUnderTarget -Value $q -InstallDir $loc) {
        return [pscustomobject]@{ By = 'InstallLocation-parent'; Path = $q; Root = $loc }
    }
    return $none
}
