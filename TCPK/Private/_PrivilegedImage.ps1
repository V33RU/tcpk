#requires -Version 5.1
# The images that enabled services and privileged scheduled tasks start, for the checks that ask
# whether a standard user can write such an image or the directory it runs from.
#
# The list comes from the loader host index (Get-TcpkLoaderHostIndex in _DllLoader.ps1), which
# holds PRIVILEGED contexts only. Never in it, and so never reported by a consumer:
#   - a disabled service or task (it cannot start)
#   - a task that runs as the scanning user, or as a group of ordinary users, at the limited run
#     level (the planted file would run with the planter's own token: no boundary)
#   - a task action that is not an executable (COM handler, e-mail, message)

# Parent directory by the last \ or /, so a Windows path splits the same way on any host.
# 'C:\svc.exe' gives 'C:\', not 'C:' (which means the current directory on C:).
function Get-TcpkImageParentDir {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    $i = [Math]::Max($Path.LastIndexOf('\'), $Path.LastIndexOf('/'))
    if ($i -le 0) { return '' }
    $d = $Path.Substring(0, $i)
    if ($d.Length -eq 2 -and $d[1] -eq ':') { $d = $d + '\' }
    return $d
}

function Get-TcpkImageLeaf {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    $p = $Path.TrimEnd('\', '/')
    $i = [Math]::Max($p.LastIndexOf('\'), $p.LastIndexOf('/'))
    if ($i -lt 0) { return $p }
    return $p.Substring($i + 1)
}

# True when the image exists as a file. A function of its own so tests can supply the answer.
function Test-TcpkImageFileExists {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return $false }
    try { return [System.IO.File]::Exists($Path) } catch { return $false }
}

# The deepest directory at or above Dir that exists, '' when there is none (a drive that is gone).
function Get-TcpkNearestExistingDir {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    $cur = "$Dir"
    while ($cur) {
        if (Test-Path -LiteralPath $cur -PathType Container) { return $cur }
        $up = Get-TcpkImageParentDir -Path $cur
        if ($up -eq $cur) { return '' }
        $cur = $up
    }
    return ''
}

# The file an index entry starts, as { Image; Exists }, or $null when the entry is not a path this
# host can judge. A task action may name its program without an extension, and CreateProcess
# then appends .exe. A MISSING image is only believed when the text reads as one path to a
# program: a task with arguments left in its program field ('C:\Acme\agent.exe /run', or
# '... run') names no file, and its parent 'directory' would read as missing and creatable. The
# index turns '/' into '\', and path normalization may drop the space in front of it, so both
# 'agent.exe \run' and 'agent.exe\run' are refused. A directory named like a domain
# ('C:\ProgramData\acme.com\agent.exe') is a normal path.
function Resolve-TcpkRegisteredImage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Key)
    if (Test-TcpkImageFileExists -Path $Key) { return [pscustomobject]@{ Image = $Key; Exists = $true } }
    $img = $Key
    if ((Get-TcpkImageLeaf -Path $Key).IndexOf('.') -lt 0) {
        $img = "$Key.exe"
        if (Test-TcpkImageFileExists -Path $img) { return [pscustomobject]@{ Image = $img; Exists = $true } }
    }
    if ($img.IndexOf([char]'"') -ge 0) { return $null }
    if (-not [regex]::IsMatch($img, '(?i)\.(exe|com|scr|bat|cmd)$')) { return $null }
    if ([regex]::IsMatch($img, '(?i)\.(exe|com|scr|bat|cmd)\s+[-\\]|\.(exe|scr|bat|cmd)\\')) { return $null }
    return [pscustomobject]@{ Image = $img; Exists = $false }
}

# The loader index keys are lower case. For display, put back the case stored on disk, segment by
# segment. A segment that does not exist (and everything below it) stays as it came. Local
# drive-letter paths only; anything else is returned unchanged.
function Resolve-TcpkPathCase {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path -or -not [regex]::IsMatch($Path, '^[A-Za-z]:\\')) { return "$Path" }
    $cur = $Path.Substring(0, 1).ToUpperInvariant() + ':\'
    $found = $true
    foreach ($seg in @($Path.Substring(3).Split([char]'\') | Where-Object { $_ })) {
        $name = $seg
        if ($found) {
            $hit = $null
            try { $hit = @([System.IO.Directory]::GetFileSystemEntries($cur, $seg)) | Select-Object -First 1 } catch { $hit = $null }
            if ($hit) { $name = [System.IO.Path]::GetFileName($hit) } else { $found = $false }
        }
        $cur = $cur.TrimEnd('\') + '\' + $name
    }
    return $cur
}

# Strongest class and the Evidence token of a set of loader contexts, the same order and format
# as Get-TcpkImporterLoaderContext.
function Get-TcpkLoaderContextSummary {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Contexts = @())
    $class = 'none-found'
    foreach ($want in @('system', 'service-account', 'elevated')) {
        if (@($Contexts | Where-Object { $_.Class -eq $want }).Count) { $class = $want; break }
    }
    $token = 'none-found'
    if ($Contexts.Count) { $token = (@($Contexts | ForEach-Object { $_.Tag }) | Select-Object -Unique) -join ',' }
    [pscustomobject]@{ Class = $class; Token = $token }
}

# Images started by a service or privileged task that belong to this audit: the image is under
# TargetRoot, or a term matches the image path, the service or task name, or the service display
# name or command line. No terms means every image on the host (survey mode).
# Returns [pscustomobject]@{ HostToken; Images = @({ Image; Exists; UnderTarget; Contexts }) },
# images in path order, local drives only: a remote share's ACL names the server's groups, not
# this host's, and a mapped drive exists only in the scanning session. HostToken is
# services:<state>,tasks:<state> from the index, or partial for both when the time budget of the check
# ended the loop before the last image.
function Get-TcpkPrivilegedImages {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][string[]]$Terms = @(),
        [AllowEmptyString()][AllowNull()][string]$TargetRoot = ''
    )
    $idx = Get-TcpkLoaderHostIndex
    $svcText = @{}
    if ($Terms.Count) {
        # The index keeps the service name and image only.
        foreach ($s in @(Get-TcpkCimSafe -ClassName Win32_Service -Property @('Name', 'DisplayName', 'PathName'))) {
            if ($s -and $s.Name) { $svcText["$($s.Name)"] = "$($s.DisplayName) $($s.PathName)" }
        }
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    $hostToken = "services:$($idx.Services),tasks:$($idx.Tasks)"
    $keys = @($idx.Map.Keys | Sort-Object)
    $n = 0
    foreach ($key in $keys) {
        $n++
        if (Test-TcpkCheckBudgetExpired) {
            Write-Verbose "privileged images: stopped at the time budget, $($keys.Count - $n + 1) of $($keys.Count) images not looked at"
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "images of services and tasks (after $($n - 1) of $($keys.Count))"
            $hostToken = 'services:partial,tasks:partial'
            break
        }
        $ctxs = $idx.Map[$key].ToArray()
        if (-not $ctxs.Count) { continue }
        # Quoted: Test-TcpkPathUnderTarget cuts an unquoted value at the first '.com' or '.exe',
        # which is wrong for a directory such as 'C:\Acme.com Agent'.
        $under = [bool](Test-TcpkPathUnderTarget -Value ('"' + $key + '"') -InstallDir $TargetRoot)
        $pick = ($under -or -not $Terms.Count)
        if (-not $pick) { $pick = [bool](Test-TcpkTermMatch -Text $key -Terms $Terms) }
        if (-not $pick) {
            foreach ($c in $ctxs) {
                $text = "$($c.Name)"
                if ($c.Kind -eq 'service' -and $svcText.ContainsKey($text)) { $text = "$text $($svcText[$text])" }
                if (Test-TcpkTermMatch -Text $text -Terms $Terms) { $pick = $true; break }
            }
        }
        if (-not $pick) { continue }
        $loc = Get-TcpkPathLocality -Path $key
        if ($loc.Class -ne 'local') {
            Write-Verbose "privileged images: '$key' is not a path on a local drive ($($loc.Class)); skipped"
            continue
        }
        $ri = Resolve-TcpkRegisteredImage -Key $key
        if (-not $ri) { Write-Verbose "privileged images: '$key' does not name one file; skipped"; continue }
        $out.Add([pscustomobject]@{ Image = $ri.Image; Exists = $ri.Exists; UnderTarget = $under; Contexts = $ctxs })
    }
    [pscustomobject]@{ HostToken = $hostToken; Images = $out.ToArray() }
}
