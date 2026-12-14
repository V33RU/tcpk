#requires -Version 5.1
# The file a machine-wide load point names: where it is, whether a standard user can change it,
# and whether it belongs to the audited target. Shared by Test-TcpkPersistenceLoadPoints and
# Test-TcpkAppInitDlls, which both start from a registry value and ask the same three questions.
# No findings are created here.
#
#   Resolve-TcpkLoadPointDll       registry value -> file, as the loading process resolves it
#   Resolve-TcpkLoadPointCommand   registry command line -> the image it starts, its arguments
#   Get-TcpkLoadTargetGrants       can a standard user overwrite, replace or create that file
#   Resolve-TcpkLoadPointBasis     target tie by path, or by SHA256 for a copy in System32
#
# A DLL value is a file name and nothing else: 'C:\Program Files\Acme\tp.dll' is one path, so it
# is never cut at a space. Only a command line is parsed for arguments.

# Directory part of a Windows path, split on '\' or '/' by hand so it gives the same answer on
# any host. 'C:\x.dll' gives 'C:\'. '' when there is no directory part.
function Get-TcpkWinPathDir {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    $i = [Math]::Max($Path.LastIndexOf('\'), $Path.LastIndexOf('/'))
    if ($i -lt 0) { return '' }
    $d = $Path.Substring(0, $i)
    if ($d.Length -eq 2 -and $d[1] -eq ':') { $d = $d + '\' }
    return $d
}

# File name part of a Windows path.
function Get-TcpkWinPathLeaf {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    return $Path.Substring([Math]::Max($Path.LastIndexOf('\'), $Path.LastIndexOf('/')) + 1)
}

# %SystemRoot% of this host, '' when it cannot be read.
function Get-TcpkLoadPointSystemRoot {
    [CmdletBinding()]
    param()
    $sr = ''
    $fx = Get-TcpkMachineFixedEnv
    if ($fx -and $fx.Ok) { $sr = "$($fx.Values['SystemRoot'])" }
    if (-not $sr) { $sr = "$env:SystemRoot" }
    return $sr.TrimEnd('\')
}

# The System32 directory a process of this bitness gets, as this scanner can open it.
function Get-TcpkLoadPointSystemDir {
    [CmdletBinding()]
    param([ValidateSet('64', '32')][string]$Bitness = '64')
    $sr = Get-TcpkLoadPointSystemRoot
    if (-not $sr) { return '' }
    return (Get-TcpkLoaderViewDir -Dir "$sr\System32" -Bitness $Bitness)
}

# Resolve a registry value that names ONE DLL the way the loading process does.
#   -Value     the value as stored (Get-TcpkRegValueRaw / Read-TcpkRegKeyRaw: not expanded)
#   -Kind      its registry kind
#   -Identity  loader identity for %VAR% expansion (Expand-TcpkLoaderEnvString)
#   -Bitness   loader bitness: %ProgramFiles% and System32 follow it
#   -DefaultExtension  appended to a name without one; '' for an image that is taken as it is
# Returns [pscustomobject]@{ Raw; Kind; Path; Arguments; Status; IsBare; ExpansionUnverified; Detail }.
# Arguments is always '' here (Resolve-TcpkLoadPointCommand fills it). Status:
#   resolved    Path is a fully qualified local path (or one on a drive letter that is missing
#               in this session: Detail says missing-drive)
#   network     Path is on a share, a WebDAV host or a mapped drive. Nothing is read from it.
#   unresolved  no file can be named; Detail says why (empty, a per-user or undefined variable,
#               a relative path, a device path)
# Loader facts (documented for LoadLibrary): a name with no path is taken from System32 before
# the current directory and PATH, and '.dll' is appended when the name has no extension. IsBare
# marks such a name; when System32 does not hold it the real search goes on past System32.
# ExpansionUnverified: the value is REG_SZ but contains %VAR%. The registry API expands only
# REG_EXPAND_SZ, and whether this consumer expands the text itself is not known.
function Resolve-TcpkLoadPointDll {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Value,
        [AllowEmptyString()][AllowNull()][string]$Kind = 'String',
        [string]$Identity = 'system',
        [ValidateSet('64', '32')][string]$Bitness = '64',
        [AllowEmptyString()][string]$DefaultExtension = '.dll'
    )
    $res = [pscustomobject]@{
        Raw = "$Value"; Kind = "$Kind"; Path = ''; Arguments = ''; Status = 'unresolved'; IsBare = $false
        ExpansionUnverified = $false; Detail = 'empty'
    }
    $s = "$Value".Trim().Trim('"').Trim()
    if (-not $s) { return $res }

    if ($s.Contains('%')) {
        $x = Expand-TcpkLoaderEnvString -Value $s -Identity $Identity -Bitness $Bitness
        if (-not $x.Complete) {
            $res.Detail = "unresolved-variable:$(@($x.Unresolved) -join ',')"
            return $res
        }
        $s = "$($x.Value)"
        $res.ExpansionUnverified = ("$Kind" -ne 'ExpandString')
    }
    # Registry values are free text. GetFullPath and friends throw on these under .NET Framework.
    if ($s.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { $res.Detail = 'invalid-path'; return $res }
    if ($s.StartsWith('\SystemRoot\', [System.StringComparison]::OrdinalIgnoreCase)) {
        $sr = Get-TcpkLoadPointSystemRoot
        if (-not $sr) { $res.Detail = 'no-system-root'; return $res }
        $s = $sr + $s.Substring(11)
    }

    $loc = Get-TcpkPathLocality -Path $s
    if ($loc.IsNetwork) {
        $res.Status = 'network'
        $res.Path = "$($loc.Normalized)"
        $res.Detail = "$($loc.Class)"
        return $res
    }
    $p = "$($loc.Normalized)"
    if ("$($loc.Class)" -eq 'relative' -and "$($loc.Detail)" -eq 'bare-name') {
        $sys = Get-TcpkLoadPointSystemDir -Bitness $Bitness
        if (-not $sys) { $res.Detail = 'no-system-root'; return $res }
        $res.IsBare = $true
        $p = $sys + '\' + $p
    } elseif ("$($loc.Class)" -ne 'local' -and "$($loc.Class)" -ne 'missing-drive') {
        $res.Detail = "$($loc.Class):$($loc.Detail)"
        return $res
    }
    $dir = Get-TcpkWinPathDir $p
    $leaf = Get-TcpkWinPathLeaf $p
    if (-not $leaf -or -not $dir) { $res.Detail = 'no-file-name'; return $res }
    if ($leaf.IndexOf('.') -lt 0) { $leaf = $leaf + $DefaultExtension }
    $dir = Get-TcpkLoaderViewDir -Dir $dir -Bitness $Bitness
    $res.Path = $dir.TrimEnd('\') + '\' + $leaf
    $res.Status = 'resolved'
    $res.Detail = ''
    if ("$($loc.Class)" -eq 'missing-drive') { $res.Detail = 'missing-drive' }
    return $res
}

# True when the path is a file. Never throws: the text comes from the registry.
function Test-TcpkLoadPointFile {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path -or $Path.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $false }
    try { return [bool](Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop) } catch { return $false }
}

# A command line, already expanded for the loader, cut into the image it starts and the rest.
# Loader facts (documented for CreateProcess without an application name): a quoted image is
# taken as it is; without quotes each space-delimited prefix is tried in turn and the first that
# is a file wins; '.exe' is appended to a name without an extension; the image part is at most
# MAX_PATH characters.
# When no prefix is a file, any of them would be run once it is created, so the one the text
# means is taken: up to the first program extension, or else up to the first space after the
# last directory. The arguments start at a space followed by '/', '-x', a quote, a drive, a URL
# or a share, so a program named in them is not mistaken for the image.
# Get-TcpkCommandImagePath is not used here: it asks the server about an image on a share, looks
# for a bare name in the scanner's current directory, expands what is left of %VAR% from the
# scanning user's environment, and names no image for a missing .cmd or .bat.
# Returns [pscustomobject]@{ Image; Arguments }, Image '' when there is none.
function Split-TcpkLoadPointCommand {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Command)
    $mk = { param([string]$Image, [string]$Rest) [pscustomobject]@{ Image = $Image; Arguments = $Rest.Trim() } }
    $withExe = {
        param([string]$x)
        $leaf = Get-TcpkWinPathLeaf $x
        if ($leaf -and $leaf.IndexOf('.') -lt 0) { return "$x.exe" }
        return $x
    }
    $c = "$Command".Trim()
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    if (-not $c) { return (& $mk '' '') }
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -lt 0) { $end = $c.Length }
        return (& $mk (& $withExe $c.Substring(1, $end - 1).Trim()) $c.Substring([Math]::Min($end + 1, $c.Length)))
    }

    # Decided from the text and the drive table, so nothing on a share is opened.
    if ("$((Get-TcpkPathLocality -Path $c).Class)" -eq 'local') {
        foreach ($m in [regex]::Matches($c, '\s+|$')) {
            if ($m.Index -gt 260) { break }
            $cand = $c.Substring(0, $m.Index)
            foreach ($x in @(@($cand, (& $withExe $cand)) | Select-Object -Unique)) {
                if (Test-TcpkLoadPointFile $x) { return (& $mk $x $c.Substring($m.Index)) }
            }
        }
    }

    $head = $c
    $arg = [regex]::Match($c, '\s+(?=/|"|-\S|[\w+.-]+:|\\\\)')
    if ($arg.Success) { $head = $c.Substring(0, $arg.Index) }
    # '.com' followed by more of a path is a directory such as 'Acme.com Agent'.
    $hit = [regex]::Match($head, '(?is)^.*?\.(?:exe|scr|bat|cmd|pif|com(?!\s[^\\/]*[\\/]))(?=\s|$)')
    if (-not $hit.Success) { $hit = [regex]::Match($head, '(?s)^(?:.*[\\/])?[^\\/\s]*') }
    return (& $mk (& $withExe $hit.Value) $c.Substring($hit.Length))
}

# The image a registry COMMAND LINE starts, in the record shape of Resolve-TcpkLoadPointDll.
# Unlike a DLL value a command can carry arguments: Arguments holds the text after the image.
function Resolve-TcpkLoadPointCommand {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Command,
        [AllowEmptyString()][AllowNull()][string]$Kind = 'String',
        [string]$Identity = 'none-found'
    )
    $c = "$Command".Trim()
    $hadVar = $c.Contains('%')
    if ($hadVar) {
        # Expanded here, for the loader. An argument that stays unexpanded does not matter; a
        # variable left inside the image path makes Resolve-TcpkLoadPointDll call it unresolved.
        $c = "$((Expand-TcpkLoaderEnvString -Value $c -Identity $Identity -Bitness '64').Value)"
    }
    $cut = Split-TcpkLoadPointCommand -Command $c
    $r = Resolve-TcpkLoadPointDll -Value "$($cut.Image)" -Identity $Identity -Bitness '64' -DefaultExtension ''
    $r.Raw = "$Command"
    $r.Kind = "$Kind"
    $r.Arguments = "$($cut.Arguments)"
    $r.ExpansionUnverified = ($hadVar -and "$Kind" -ne 'ExpandString')
    return $r
}

# What a standard user can do to the file a load point names.
#   -Target  a record from Resolve-TcpkLoadPointDll or Resolve-TcpkLoadPointCommand
# Returns [pscustomobject]@{ State; AclOk; How; Item; Object; Grants }.
#   State   present | absent | not-a-file | network | unresolved
#   AclOk   $false when an ACL that decides the answer could not be read: not a clean result
#   How     overwrite       the file itself can be written
#           replace-in-dir  the file can be removed and re-created (Get-TcpkFileReplaceGrants)
#           create          the file is missing and can be created (Get-TcpkPlantGrants, which
#                           walks up to the nearest existing directory)
#           ''              none of these
#   Item    'file' or 'dir'; Object is the file or directory that carries the grant
# A network target is never opened: a server-side ACL names the server's groups, not this host's.
function Get-TcpkLoadTargetGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Target)
    $res = [pscustomobject]@{ State = "$($Target.Status)"; AclOk = $false; How = ''; Item = ''; Object = ''; Grants = @() }
    if ("$($Target.Status)" -ne 'resolved') { return $res }
    $p = "$($Target.Path)"

    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $res.State = 'present'
        $r = Get-TcpkFileReplaceGrants -Path $p
        $res.AclOk = ($r.Ok -or $r.Overwrite.Count -gt 0)
        if ($r.Overwrite.Count) {
            $res.How = 'overwrite'; $res.Item = 'file'; $res.Object = $p; $res.Grants = $r.Overwrite
        } elseif ($r.Swap.Count) {
            $res.How = 'replace-in-dir'; $res.Item = 'dir'; $res.Object = $r.Dir; $res.Grants = $r.Swap
        }
        return $res
    }
    if (Test-Path -LiteralPath $p) { $res.State = 'not-a-file'; return $res }

    $res.State = 'absent'
    $pg = Get-TcpkPlantGrants -Path $p
    $res.AclOk = [bool]$pg.Ok
    $g2 = @($pg.Grants | Where-Object { $_ })
    if ($g2.Count) {
        $res.How = 'create'; $res.Item = 'dir'; $res.Object = "$($pg.Anchor)"; $res.Grants = $g2
    }
    return $res
}

# One sentence for a finding: what the grant lets a standard user do.
function Format-TcpkLoadTargetHow {
    param($Grants)
    switch ("$($Grants.How)") {
        'overwrite'      { return 'A standard user can overwrite the file.' }
        'replace-in-dir' { return 'A standard user cannot write the file itself but can delete it and put another one in its place through the directory.' }
        'create'         { return "The file does not exist and a standard user can create it: $($Grants.Object) is the nearest existing directory and accepts it." }
    }
    return ''
}

# The directory of -Path (its parent for a file), or the text as given when it does not exist.
function Get-TcpkLoadPointRoot {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return '' }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return $Path }
    if ($item.PSIsContainer) { return "$($item.FullName)" }
    return "$($item.DirectoryName)"
}

# A root that holds the whole machine (a drive root, Windows, System32, Program Files,
# ProgramData) ties every load point on the host to the target, so it ties none. The same guard
# as Test-TcpkRegistryLoadPoints.
function Test-TcpkLoadPointRootTooBroad {
    param([AllowEmptyString()][AllowNull()][string]$Root)
    $r = "$Root".TrimEnd('\', '/')
    if (-not $r) { return $false }
    if ($r.Length -eq 2 -and $r[1] -eq ':') { return $true }
    $sr = Get-TcpkLoadPointSystemRoot
    $broad = @("$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:ProgramData")
    # In a 32-bit scanner both ProgramFiles variables name the (x86) directory.
    $fx = Get-TcpkMachineFixedEnv
    if ($fx) { $broad += @(foreach ($n in 'ProgramFiles64', 'ProgramFiles86', 'ProgramData') { "$($fx.Values[$n])" }) }
    if ($sr) { $broad += @($sr, "$sr\System32", "$sr\SysWOW64") }
    foreach ($b in $broad) {
        if ($b -and $r.Equals($b.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Target tie of a load point (Resolve-TcpkHostStateBasis) with one more way to establish it: a
# file in System32 that is byte-identical to a file the target ships (Find-TcpkTreeTwin, SHA256).
# Load points that take a bare name (LSA packages, time providers, AppInit_DLLs) keep their DLL
# in System32, never under the install directory, so the path alone can never tie them.
# Adds Via ('path', 'sha256-twin' or 'none') and Twin to the Resolve-TcpkHostStateBasis record.
function Resolve-TcpkLoadPointBasis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Target,
        [AllowEmptyString()][AllowNull()][string]$Root,
        [string]$ActionableSeverity = 'MEDIUM',
        [string]$MatchDetail = '',
        [ValidateSet('64', '32')][string]$Bitness = '64',
        [AllowEmptyString()][AllowNull()][string]$FallbackSubject = ''
    )
    $subject = "$($Target.Path)"
    if (-not $subject) { $subject = "$FallbackSubject" }
    $root2 = "$Root"
    if ($root2 -and (Test-TcpkLoadPointRootTooBroad -Root $root2)) {
        Write-Verbose "load point attribution off: -Path '$root2' is a system-wide directory"
        $root2 = ''
    }
    # Quoted, so a directory such as 'Acme.com Agent' is not cut at the '.com'. Empty when no
    # file was named: a relative text would resolve against the scanner's current directory.
    $img = ''
    if ("$($Target.Path)") { $img = '"' + "$($Target.Path)" + '"' }
    $sa = Resolve-TcpkHostStateBasis -ImagePath $img -TargetRoot $root2 -ActionableSeverity $ActionableSeverity -Subject $subject -MatchDetail $MatchDetail
    $via = 'none'
    $twin = ''
    if ($sa.Established) { $via = 'path' }
    elseif ($root2 -and "$($Target.Status)" -eq 'resolved') {
        $sys = Get-TcpkLoadPointSystemDir -Bitness $Bitness
        $dir = Get-TcpkWinPathDir "$($Target.Path)"
        if ($sys -and $dir.Equals($sys, [System.StringComparison]::OrdinalIgnoreCase)) {
            $t = Find-TcpkTreeTwin -SystemPath "$($Target.Path)" -Root $root2 -Bitness $Bitness
            if ($t.Ok -and $t.Found) {
                $twin = "$(@($t.Twins)[0])"
                $via = 'sha256-twin'
                $sa = Resolve-TcpkHostStateBasis -ImagePath ('"' + $twin + '"') -TargetRoot $root2 -ActionableSeverity $ActionableSeverity -Subject $subject -MatchDetail $MatchDetail
                if (-not $sa.Established) { $via = 'none'; $twin = '' }
            } elseif (-not $t.Ok) {
                Write-Verbose "tree twin of $($Target.Path) not compared: $($t.Reason)"
            }
        }
    }
    [pscustomobject]@{
        Basis = "$($sa.Basis)"; Subject = "$($sa.Subject)"; Severity = "$($sa.Severity)"
        Established = [bool]$sa.Established; Via = $via; Twin = $twin
    }
}

# Free text (a registry value, a path) made safe for a 'name=value; name=value' Evidence string:
# separators replaced, length bounded.
function ConvertTo-TcpkEvidenceText {
    param([AllowEmptyString()][AllowNull()][string]$Text, [int]$Max = 300, [switch]$KeepEnd)
    $t = ("$Text" -replace '[;|]', '_').Trim()
    if ($t.Length -gt $Max) {
        $tail = if ($KeepEnd) { $Max -shr 1 } else { 0 }
        $t = $t.Substring(0, $Max - $tail) + '...(cut)' + $t.Substring($t.Length - $tail)
    }
    return $t
}
