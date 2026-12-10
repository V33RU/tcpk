#requires -Version 5.1
# The download or staging directory of a privileged updater of the target, for Test-TcpkUpdaterStaging.
#
# A service or privileged task of the target that downloads a package into a directory and then starts or
# copies it gives a standard user who can add files to that directory a way into the privileged process. A
# DLL put beside a staged program loads into it when it starts: the directory of the program is searched
# first (documented for an unpackaged program, KnownDLLs excepted). A package that a standard user can
# replace between download and use runs as it is. Whether the updater starts or copies files from the
# directory is NOT read from its code, so every finding built from here is Inferred.
#
# TIE. A directory counts only when the privileged program itself, or a configuration file beside it, names
# its path:
#   absolute   C:\ProgramData\Acme\Updates, or with a variable: %ProgramData%\Acme\Updates
#   relative   Acme\Updates, for a directory that exists below %ProgramData%, %PUBLIC% or the audited tree,
#              at least two segments
# Generic words alone ('update', 'download') tie nothing: almost every updater contains them.
# STAGING. The named directory must be called like one: a segment whose words include update, download,
# staging, pending, patch or upgrade. A log or settings directory is another question.
#
# Every loop over host objects has a cap; what a cap or the time budget leaves out goes to -Open.

$script:TcpkStagingWords = @('update', 'updates', 'updater', 'updaters', 'download', 'downloads', 'downloader',
    'staging', 'staged', 'pending', 'patch', 'patches', 'upgrade', 'upgrades', 'upgrader')
$script:TcpkStagingConfigExts = @('.config', '.json', '.xml', '.ini', '.cfg', '.conf', '.yaml', '.yml', '.properties', '.settings', '.toml')
$script:TcpkStagingImageCap = 50
$script:TcpkStagingConfigCap = 20
$script:TcpkStagingConfigBytes = 4MB
$script:TcpkStagingCandidateCap = 40
$script:TcpkStagingKnownDirCap = 300
$script:TcpkStagingSampleCap = 200
$script:TcpkStagingPackageExts = @('.exe', '.dll', '.msi', '.msp', '.msix', '.zip', '.nupkg', '.7z', '.cab')

# An absolute path, or a path that starts with a %VARIABLE%, as a program stores it. A segment ends at a
# separator (one or two backslashes, as in JSON, or a slash) or at a character no file name holds. '%', '{'
# and '}' end it too: 'Updates\{0}' and 'Updates\%s' are format strings, whose fixed part is what counts.
$script:TcpkStagingPathRx = New-Object System.Text.RegularExpressions.Regex (
    '(?:%(?<var>[A-Za-z_][A-Za-z0-9_()]{0,39})%|(?<![A-Za-z0-9])(?<drive>[A-Za-z]):)(?<rest>(?:(?:\\{1,2}|/)[^\\/:*?"<>|\x00-\x1f%{}]{1,128})+)',
    [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')

# Is a directory directly below a path? A function of its own so tests can supply the answer.
function Test-TcpkDirPresent {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if (-not $Path) { return $false }
    try { return [System.IO.Directory]::Exists($Path) } catch { return $false }
}

# Names of the files (or with -Directory, the subdirectories) of one directory, at most -Cap of them, and
# whether the list was read. Returns [pscustomobject]@{ Ok; Names = string[]; Capped }.
function Get-TcpkDirChildNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir, [switch]$Directory, [int]$Cap = 1000)
    $res = [pscustomobject]@{ Ok = $false; Names = @(); Capped = $false }
    $names = New-Object 'System.Collections.Generic.List[string]'
    try {
        $items = $null
        if ($Directory) { $items = [System.IO.Directory]::EnumerateDirectories($Dir) } else { $items = [System.IO.Directory]::EnumerateFiles($Dir) }
        foreach ($i in $items) {
            if ($names.Count -ge $Cap) { $res.Capped = $true; break }
            $names.Add([System.IO.Path]::GetFileName($i))
        }
        $res.Ok = $true
    } catch {
        Write-Verbose "'$Dir' could not be listed: $($_.Exception.Message)"
    }
    $res.Names = $names.ToArray()
    return $res
}

# Is one path segment named like a download or update place? Its words are split at separators and at a
# change from lower to upper case ('AcmeUpdates' holds 'Updates'). A segment with a space is prose
# ('Updates is used'), not a directory name a program builds.
function Test-TcpkStagingSegment {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Segment)
    $s = "$Segment".TrimEnd('.')
    if (-not $s -or $s.Length -gt 64) { return $false }
    if ($s -notmatch '^[A-Za-z0-9._()\-]+$') { return $false }
    $split = [regex]::Replace($s, '([a-z0-9])([A-Z])', '$1 $2')
    foreach ($t in ($split -split '[^A-Za-z0-9]+')) {
        if ($t -and $script:TcpkStagingWords -contains $t.ToLowerInvariant()) { return $true }
    }
    return $false
}

# A segment that reads as a file name: a dot and an extension of 1 to 10 letters or digits that starts with
# a letter and is not itself a staging word ('Acme.Updates' is a directory).
function Test-TcpkStagingFileName {
    param([AllowEmptyString()][string]$Segment)
    $m = [regex]::Match("$Segment", '^.+\.(?<ext>[A-Za-z][A-Za-z0-9]{0,9})$')
    if (-not $m.Success) { return $false }
    return ($script:TcpkStagingWords -notcontains $m.Groups['ext'].Value.ToLowerInvariant())
}

# A segment of a path found in program text that can be a directory name: no control character, no
# space at either end, not only dots.
function Test-TcpkStagingPlainSegment {
    param([AllowEmptyString()][string]$Segment)
    if (-not $Segment -or $Segment.Length -gt 128) { return $false }
    if ($Segment.Trim() -ne $Segment -or $Segment.Trim('.') -eq '') { return $false }
    return ($Segment -match '^[\w .()\-+&#@!~'',$\[\]]+$')
}

# The loader identity a variable is expanded for, from the strongest loader class of a program.
function ConvertTo-TcpkStagingIdentity {
    param([AllowEmptyString()][string]$Class)
    if (@('system', 'service-account', 'elevated') -contains $Class) { return $Class }
    return 'system'
}

# A directory below C:\Users other than Public belongs to one account: a build path of the vendor
# (C:\Users\dev\source\...) or a per-user directory, neither of which is the place a service stages into.
function Test-TcpkStagingUserProfilePath {
    param([AllowEmptyString()][string]$Path)
    $segs = @("$Path".Split([char]'\') | Where-Object { $_ })
    return ($segs.Count -ge 3 -and $segs[1] -ieq 'Users' -and $segs[2] -ine 'Public')
}

# The staging directories one text names by an absolute path or a %VARIABLE% path. The directory is the
# path up to the first staging segment; what comes after it (a version folder, a file name) is left.
#   -Identity, -Bitness  how the loader expands a variable (Expand-TcpkLoaderEnvString)
#   -Where               the file the text came from, for -Open
# Writes [pscustomobject]@{ Dir; Named; Form = 'absolute'|'variable' }. A path with a variable the loader's
# value of is not known (a per-user variable for a service) goes to -Open.
function Get-TcpkStagingPathRefs {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Text, [string]$Identity = 'system', [string]$Bitness = '64',
        [string]$Where = '', [Parameter(Mandatory)][AllowEmptyCollection()]$Open
    )
    if (-not $Text) { return }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($m in $script:TcpkStagingPathRx.Matches($Text)) {
        $full = $m.Value
        if ($full -match '(?i)\.pdb$') { continue }
        $segs = @([regex]::Split($m.Groups['rest'].Value, '\\{1,2}|/') | Where-Object { $_ })
        $keep = New-Object 'System.Collections.Generic.List[string]'
        $hit = $false
        foreach ($s in $segs) {
            if (-not (Test-TcpkStagingPlainSegment -Segment $s)) { break }
            $keep.Add($s.TrimEnd('.'))
            if (Test-TcpkStagingSegment -Segment $s) { $hit = $true; break }
        }
        if (-not $hit) { continue }
        # The staging word in the last segment, with an extension: a file (AcmeUpdate.log, update.json,
        # Updater.exe), not a directory a package is staged in.
        if ($keep.Count -eq $segs.Count -and (Test-TcpkStagingFileName -Segment $keep[$keep.Count - 1])) {
            Write-Verbose "staging: '$full' named by $Where ends in a file name; left out"
            continue
        }
        $tail = $keep.ToArray() -join '\'
        $named = ConvertTo-TcpkEvidenceText $full
        if ($m.Groups['drive'].Success) {
            $dir = "$($m.Groups['drive'].Value.ToUpperInvariant()):\$tail"
            $form = 'absolute'
        } else {
            $raw = "%$($m.Groups['var'].Value)%\$tail"
            $x = Expand-TcpkLoaderEnvString -Value $raw -Identity $Identity -Bitness $Bitness
            if (-not $x.Complete) {
                $Open.Add("$raw named by $Where (the value of $(@($x.Unresolved) -join ', ') for the $Identity account is not known)")
                continue
            }
            $dir = "$($x.Value)".Replace('/', '\')
            $form = 'variable'
        }
        if (-not (Test-TcpkLocalRootedPath -Path $dir) -or $dir -notmatch '^[A-Za-z]:\\') { continue }
        if (Test-TcpkStagingUserProfilePath -Path $dir) {
            Write-Verbose "staging: '$dir' named by $Where is below one account's profile; left out"
            continue
        }
        if (-not $seen.Add($dir)) { continue }
        [pscustomobject]@{ Dir = $dir; Named = $named; Form = $form }
    }
}

# Directories that exist below %ProgramData% and %PUBLIC% (the first level found by a name term) and
# below the audited tree, whose own name is a staging name. Each with its path relative to that base,
# which a program can name instead of the absolute path. At least two segments: one segment ('Updates')
# is a word, not a path. Returns [pscustomobject]@{ Dir; Rel }.
function Get-TcpkStagingKnownDirs {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Root, [AllowEmptyCollection()][string[]]$Terms = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $bases = New-Object 'System.Collections.Generic.List[object]'
    $fixed = Get-TcpkMachineFixedEnv
    foreach ($n in 'ProgramData', 'Public') {
        $b = ''
        if ($fixed) { $b = "$($fixed.Values[$n])" }
        if (-not $b -or -not $Terms.Count -or -not (Test-TcpkDirPresent -Path $b)) { continue }
        $top = Get-TcpkDirChildNames -Dir $b -Directory -Cap 5000
        if (-not $top.Ok) { $Open.Add("subdirectories of $b"); continue }
        if ($top.Capped) { $Open.Add("subdirectories of $b after the first 5000") }
        foreach ($name in $top.Names) {
            if (Test-TcpkTermMatch -Text $name -Terms $Terms) { $bases.Add([pscustomobject]@{ Base = $b; Dir = "$($b.TrimEnd('\'))\$name"; Depth = 2 }) }
        }
    }
    if ($Root -and (Test-TcpkDirPresent -Path $Root)) { $bases.Add([pscustomobject]@{ Base = $Root; Dir = $Root; Depth = 3 }) }
    $n = 0
    foreach ($bs in $bases) {
        $baseKey = $bs.Base.TrimEnd('\')
        foreach ($d in @(Get-TcpkChildItemSafe -Path $bs.Dir -Directory -MaxDepth $bs.Depth | Select-Object -First ($script:TcpkStagingKnownDirCap + 1))) {
            if (-not $d) { continue }
            $n++
            if ($n -gt $script:TcpkStagingKnownDirCap -or (Test-TcpkCheckBudgetExpired)) {
                $Open.Add("directories below $($bs.Dir) after the first $($n - 1) (staging names)")
                Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($bs.Dir) (staging directories, after $($n - 1))"
                return
            }
            $full = "$($d.FullName)".Replace('/', '\')
            if (-not $full.StartsWith("$baseKey\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not (Test-TcpkStagingSegment -Segment (Get-TcpkWinPathLeaf $full))) { continue }
            $rel = $full.Substring($baseKey.Length + 1)
            if (@($rel.Split([char]'\') | Where-Object { $_ }).Count -lt 2) { continue }
            [pscustomobject]@{ Dir = $full; Rel = $rel }
        }
    }
}

# The known directories (Get-TcpkStagingKnownDirs) whose relative path one text names. The path has to
# stand on its own: no name character right before or after it, so 'Acme\UpdatesOld' does not name
# 'Acme\Updates'. One or two backslashes or a slash between the segments.
function Find-TcpkStagingRelativeRefs {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text, [AllowEmptyCollection()][object[]]$Known = @())
    if (-not $Text -or -not $Known.Count) { return }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $Known.Count; $i++) {
        $segs = @($Known[$i].Rel.Split([char]'\') | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) })
        $parts.Add("(?<k$i>$($segs -join '(?:\\{1,2}|/)'))")
    }
    # Nor may a path segment come right before it: in 'SOFTWARE\Acme\Updates', 'C:\Program Files\Acme\Updates',
    # '%LOCALAPPDATA%\Acme\Updates' or 'https://acme.example/Acme/Updates' the text names another base. A
    # separator after a quote, NUL or other non-path character ('\Acme\Updates' as a string of its own) is fine.
    $notInPath = '(?<![A-Za-z0-9._()\-%:~$!#&+@\[\]{}''](?:\\{1,2}|/))'
    $rx = New-Object System.Text.RegularExpressions.Regex (
        "(?<![A-Za-z0-9._()\-])$notInPath(?:$($parts.ToArray() -join '|'))(?![A-Za-z0-9._()\-])",
        [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
    $done = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($m in $rx.Matches($Text)) {
        for ($i = 0; $i -lt $Known.Count; $i++) {
            if (-not $m.Groups["k$i"].Success -or -not $done.Add($i)) { continue }
            [pscustomobject]@{ Dir = $Known[$i].Dir; Named = (ConvertTo-TcpkEvidenceText $m.Value); Form = 'relative' }
        }
        if ($done.Count -eq $Known.Count) { break }
    }
}

# The texts a privileged program of the target carries its paths in: the program and the configuration
# files in its directory. Writes [pscustomobject]@{ File; Text }. -Seen holds the configuration files
# already read in this run, so a directory with several programs is read once.
function Get-TcpkStagingTexts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][hashtable]$Seen, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $t = Read-TcpkAllText -Path $Image
    if ("$t".Trim()) { [pscustomobject]@{ File = $Image; Text = $t } } else { $Open.Add("text of $Image") }
    $dir = Get-TcpkWinPathDir $Image
    if (-not $dir) { return }
    $files = Get-TcpkDirChildNames -Dir $dir -Cap 5000
    if (-not $files.Ok) { $Open.Add("files beside $Image"); return }
    if ($files.Capped) { $Open.Add("files beside $Image after the first 5000") }
    $n = 0
    foreach ($name in $files.Names) {
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($name).ToLowerInvariant() } catch { continue }
        if ($script:TcpkStagingConfigExts -notcontains $ext) { continue }
        $path = "$($dir.TrimEnd('\'))\$name"
        if ($Seen.ContainsKey($path)) { continue }
        $Seen[$path] = $true
        $n++
        if ($n -gt $script:TcpkStagingConfigCap) { $Open.Add("configuration files beside $Image after the first $($script:TcpkStagingConfigCap)"); break }
        $len = Get-TcpkStagingFileLength -Path $path
        if ($len -lt 0) { $Open.Add("text of $path"); continue }
        if ($len -gt $script:TcpkStagingConfigBytes) { $Open.Add("text of $path (larger than $($script:TcpkStagingConfigBytes / 1MB) MB)"); continue }
        $c = Read-TcpkAllText -Path $path
        if ("$c".Trim()) { [pscustomobject]@{ File = $path; Text = $c } }
    }
}

# Length of a file in bytes, -1 when it cannot be read. A function of its own so tests can supply it.
function Get-TcpkStagingFileLength {
    param([Parameter(Mandatory)][string]$Path)
    try { return [long]([System.IO.FileInfo]::new($Path).Length) } catch { return [long]-1 }
}

# What a standard user can do to one staging directory. Returns [pscustomobject]@{
#   State   writable        a file can be added (plant beside a staged program)
#           files-writable  no file can be added, but files created there inherit write for a standard
#                           user, so a staged package can be overwritten after the download
#           creatable       the directory does not exist and a standard user can create it below Anchor,
#                           and then owns it
#           closed          measured: none of these
#           unread          an ACL that decides it was not read
#           skipped         not opened: a share, a link to one, a drive that does not exist, or nothing
#                           of the path exists below its drive root
#   Exists; Anchor; Grants = string[]; CanReplace; Stock; Why }
# Get-Acl follows links, so a link to a share is looked for before anything is opened.
function Get-TcpkStagingDirAccess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $res = [pscustomobject]@{ State = 'closed'; Exists = $false; Anchor = ''; Grants = @(); CanReplace = $false; Stock = $false; Why = '' }
    $far = Get-TcpkAclShareKind -Path $Dir
    if ($far) { $res.State = 'skipped'; $res.Why = 'on a share, not opened'; if ($far -eq 'link') { $res.Why = 'a link to a share, not opened' }; return $res }
    $bar = Get-TcpkDllDirBar -Dir $Dir
    if ($bar -eq 'missing-drive' -or $bar -eq 'network') { $res.State = 'skipped'; $res.Why = "$bar, not opened"; return $res }
    if (Test-TcpkDirPresent -Path $Dir) {
        $res.Exists = $true
        $w = Get-TcpkStandardUserWrites -Path $Dir -Need 'AddFile'
        if (-not $w.Ok) { $res.State = 'unread'; return $res }
        $g = @($w.Grants | Where-Object { $_ })
        if ($g.Count) {
            $res.State = 'writable'; $res.Grants = $g; $res.CanReplace = [bool]$w.CanReplace
            $res.Stock = [bool](Get-TcpkStockAclNote -Dir $Dir -Need 0x2)
            return $res
        }
        $fi = Get-TcpkInheritedFileWriteGrants -Path $Dir
        if (-not $fi.Ok) { $res.State = 'unread'; return $res }
        $fg = @($fi.Grants | Where-Object { $_ })
        if ($fg.Count) { $res.State = 'files-writable'; $res.Grants = $fg }
        return $res
    }
    $near = Get-TcpkNearestExistingDir -Dir $Dir
    if (-not $near -or "$near".TrimEnd('\').Length -le 2) {
        # A path of which nothing exists below the drive root is more often a build path of the vendor than
        # a place the program creates. Its creatability is not claimed.
        $res.State = 'skipped'; $res.Why = 'nothing of the path exists below the drive root'
        return $res
    }
    $p = Get-TcpkPlantGrants -Path "$($Dir.TrimEnd('\'))\tcpk-plant-probe.dll"
    if (-not $p.Ok) { $res.State = 'unread'; $res.Anchor = "$near"; return $res }
    $g = @($p.Grants | Where-Object { $_ })
    $res.Anchor = "$(if ($p.Anchor) { $p.Anchor } else { $near })"
    if ($g.Count) {
        $res.State = 'creatable'; $res.Grants = $g
        $res.Stock = [bool](Get-TcpkStockAclNote -Dir $res.Anchor -Need 0x4)
    }
    return $res
}

# Package and program files in a staging directory now, for evidence. Returns [pscustomobject]@{ Names; Count }.
function Get-TcpkStagingSample {
    param([Parameter(Mandatory)][string]$Dir)
    $l = Get-TcpkDirChildNames -Dir $Dir -Cap $script:TcpkStagingSampleCap
    $hits = @($l.Names | Where-Object { $script:TcpkStagingPackageExts -contains ([System.IO.Path]::GetExtension("$_").ToLowerInvariant()) })
    return [pscustomobject]@{ Names = $hits; Count = $hits.Count }
}

# Severity of a writable staging directory by the strongest account of the programs that name it. A
# service, or a task as SYSTEM or a service account, starts what it stages as that account: HIGH. A task
# at the highest run level of an administrator: MEDIUM.
function Get-TcpkStagingSeverity {
    param([AllowEmptyString()][string]$Class)
    if ($Class -eq 'system' -or $Class -eq 'service-account') { return 'HIGH' }
    if ($Class -eq 'elevated') { return 'MEDIUM' }
    return 'LOW'
}

# One finding for one staging directory, naming every program that names it.
function New-TcpkStagingFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Candidate, [Parameter(Mandatory)]$Access, [string]$HostToken = '')
    $ctxs = @($Candidate.Contexts.ToArray() | Where-Object { $_ })
    $sum = Get-TcpkLoaderContextSummary -Contexts $ctxs
    $sev = Get-TcpkStagingSeverity -Class $sum.Class
    $dir = $Candidate.Dir
    $leaves = @($Candidate.Images | ForEach-Object { Get-TcpkImageLeaf -Path $_ } | Select-Object -Unique)
    $runAs = switch ($sum.Class) {
        'system'          { 'LocalSystem' }
        'service-account' { 'a separate service or user account' }
        default           { "an administrator's token" }
    }
    $item = 'dir'
    if ($Access.State -eq 'files-writable') { $item = 'files' }
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("item=$item")
    $ev.Add("staging-dir=$(ConvertTo-TcpkEvidenceText $dir)")
    $ev.Add("dir-state=$(if ($Access.Exists) { 'exists' } else { 'missing' })")
    $ev.Add('tie=path-string')
    $ev.Add("named-by=$(ConvertTo-TcpkEvidenceText (@($Candidate.Named | Select-Object -First 3) -join ', ') 300)")
    $ev.Add("loader=$($sum.Token)")
    $ev.Add("loader-class=$($sum.Class)")
    $ev.Add("loader-host=$HostToken")
    $unsure = @($ctxs | ForEach-Object { $_.Unsure } | Where-Object { $_ } | Select-Object -Unique)
    if ($unsure.Count) { $ev.Add("unsure=$(ConvertTo-TcpkEvidenceText ($unsure -join ','))") }
    if ($item -eq 'dir') { $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $dir)") }
    if ($Access.State -eq 'creatable') { $ev.Add("create-under=$(ConvertTo-TcpkEvidenceText $Access.Anchor)") }
    if ($Access.CanReplace) { $ev.Add('files=replaceable') }
    if ($Access.Exists) {
        $s = Get-TcpkStagingSample -Dir $dir
        if ($s.Count) { $ev.Add("holds=$(ConvertTo-TcpkEvidenceText (@($s.Names | Select-Object -First 5) -join ',') 200)") }
    }
    if ($Access.Stock) { $ev.Add('acl=windows-default') }
    foreach ($g in $Access.Grants) { $ev.Add($g) }

    $who = "$(@($ctxs | ForEach-Object { $_.Tag } | Select-Object -Unique | Select-Object -First 1))"
    $how = switch ($Access.State) {
        'writable'       { 'can add files to' }
        'files-writable' { 'can overwrite the files created in' }
        default          { 'can create' }
    }
    $title = "Privileged updater names a staging directory a standard user $how`: $dir"
    $what = switch ($Access.State) {
        'writable' {
            $t = "A standard user can add files to $dir. A DLL put there loads into a program the updater stages and starts there, because Windows searches the directory of a program first."
            if ($Access.CanReplace) { $t += ' The grant also covers deleting files there, so a staged package can be swapped for another.' }
            $t
        }
        'files-writable' { "A standard user cannot add a file to $dir, but files created there inherit write access for a standard user, so a package the updater downloads there can be overwritten before it is used." }
        default { "$dir does not exist, and a standard user can create it below $($Access.Anchor). Who creates it owns it, so the updater would then stage into a directory the user controls." }
    }
    $desc = "$(@($leaves) -join ', ') runs as $runAs ($who) and names this directory in its own files ($(@($Candidate.Named | Select-Object -First 2) -join '; ')). $what Not established: that the updater downloads into this directory and starts or copies what it finds there without checking it; that is not read from its code, so this is a lead."
    if ($Access.Stock) { $desc += ' Windows sets this permission in that place by default; what exposes the updater is the choice of the directory.' }
    $file = $dir
    if ($Access.State -eq 'creatable' -and $Access.Anchor) { $file = $Access.Anchor }
    New-TcpkFinding -Module 'os' -RuleId 'acl.updater-staging-writable' -Severity $sev -Confidence 'Inferred' `
        -Title $title -File $file -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-732', 'CWE-427', 'CWE-367') `
        -Description $desc `
        -Fix 'Stage downloads in a directory below Program Files or one whose ACL allows writes by SYSTEM and administrators only, create it with that ACL before use, and verify the publisher signature of a package immediately before starting it from a location a standard user cannot write.' `
        -AttributionBasis 'established-code' -Subject $dir -Dimension 'updater-staging-write' `
        -ObsValue "$($Access.State) $(@($Access.Grants) -join ', ')" -Basis 'Inferred'
}
