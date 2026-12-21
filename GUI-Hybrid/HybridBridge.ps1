#requires -Version 5.1
# HybridBridge.ps1 - message bridge between the hybrid GUI page and the PowerShell host.
#
# Pure functions only: no WebView2, no WinForms, no module state. Start-TcpkHybrid.ps1 and
# the Pester tests dot-source this file. Everything the page sends is untrusted input, so
# each message is size-capped, parsed, checked against a fixed command allowlist and a
# per-command argument table before any handler runs. Error replies never echo the raw
# message back; log lines carry at most a sanitised, truncated command name.
#
# Page to host: { id, cmd, args } as a JSON object (read from WebMessageAsJson).
# Host to page: { id, type: 'result'|'error', data } or an event { id: null, type, data }.
# Event types: state, progress, finding, log, slow, done (scan) and enriched (category and
# CVSS of a run are ready, failed or were stopped, or the run has to be read again).

function Get-HybridConstant {
    param([Parameter(Mandatory)][string]$Name)
    switch ($Name) {
        'MaxMessageChars'    { return 65536 }
        'Origin'             { return 'https://tcpk.local/' }
        # \z, not $: in .NET, $ also matches before a final line feed, so 'abc`n' would pass.
        'IdPattern'          { return '^[A-Za-z0-9_-]{1,64}\z' }
        'RunPattern'         { return '^[A-Za-z0-9._ -]{1,200}\z' }
        'ProcessNamePattern' { return '^[A-Za-z0-9._ -]{1,128}\z' }
        'MaxPathChars'       { return 4096 }
    }
    throw "unknown constant: $Name"
}

# --- text hygiene -------------------------------------------------------------------------

# Control and format characters (CR, LF, NUL, bidi overrides, line separators) are replaced
# by one space and the result is cut to $Max characters. Used for every log line and for the
# command name in an "unknown command" log entry.
function Get-HybridSafeText {
    param([AllowNull()][AllowEmptyString()]$Text, [int]$Max = 500)
    if ($null -eq $Text) { return '' }
    $t = [regex]::Replace([string]$Text, '[\p{Cc}\p{Cf}\u2028\u2029]+', ' ')
    if ($Max -gt 0 -and $t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

# One line per call, appended to the daily host log. Never throws: a log write failure must
# not take a UI handler down with it.
function Write-HybridLogFile {
    param([Parameter(Mandatory)][string]$Path, [AllowNull()][AllowEmptyString()]$Text, [int]$Max = 500)
    try {
        $dir = [IO.Path]::GetDirectoryName($Path)
        if ($dir -and -not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir) }
        $line = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff') + '  ' + (Get-HybridSafeText -Text $Text -Max $Max) + "`r`n"
        [IO.File]::AppendAllText($Path, $line, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

# --- path rules ---------------------------------------------------------------------------

# A path is UNC or a device namespace if it starts with ANY two separators (\\ // /\ \/).
# Same rule as Start-TcpkMcpServer.ps1: Windows turns a mixed leading pair into a UNC, and
# touching \\host\share sends this machine's Net-NTLMv2 to the named host.
function Test-HybridUncOrDevice {
    param([AllowNull()][AllowEmptyString()][string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '^[\\/]{2}')
}

function Test-HybridIsWindows {
    return ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
}

# Returns the full path of an existing local file or folder, or throws a short reason.
# The reason never contains the path itself.
function Assert-HybridTargetPath {
    param([AllowNull()][AllowEmptyString()]$Path)
    if ($null -eq $Path -or $Path -isnot [string]) { throw 'target must be a string' }
    $p = [string]$Path
    if ($p.Trim().Length -eq 0) { throw 'target is empty' }
    if ($p.Length -gt (Get-HybridConstant 'MaxPathChars')) { throw 'target path is too long' }
    if ($p -match '[\x00-\x1F\x7F]') { throw 'target path contains control characters' }
    if (Test-HybridUncOrDevice $p) { throw 'UNC and device paths are refused (they authenticate this machine to the named host); use a local path' }
    if ($p.IndexOfAny([char[]]'"<>|*?') -ge 0) { throw 'target path contains a character that is not allowed in a path' }
    # A colon is only allowed as the drive separator. Anything after it names an alternate
    # data stream (C:\x:stream) or is not a path at all.
    $rest = $p
    if ($p -match '^[A-Za-z]:') { $rest = $p.Substring(2) }
    if ($rest.IndexOf(':') -ge 0) { throw 'target path contains a colon after the drive (alternate data stream)' }
    if (Test-HybridIsWindows) {
        if ($p -notmatch '^[A-Za-z]:[\\/]') { throw 'target must be a full path that starts with a drive letter, for example C:\Apps\Tool' }
    } else {
        if (-not [IO.Path]::IsPathRooted($p)) { throw 'target must be a full path' }
    }
    # C:\x\NUL or C:\x\con.txt opens a device, and .NET Framework turns C:\NUL into \\.\NUL.
    foreach ($seg in ($p -split '[\\/]')) {
        if ($seg -match '^(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]|CONIN\$|CONOUT\$)(\..*)?\s*$') { throw 'target path names a reserved device' }
    }
    if (-not (Test-Path -LiteralPath $p)) { throw 'target was not found' }
    $full = [IO.Path]::GetFullPath($p)
    if (Test-HybridUncOrDevice $full) { throw 'target path resolves to a device or network path' }
    return $full
}

# Pure name check for a run (output folder leaf). Returns $null when fine, else the reason.
function Get-HybridRunNameProblem {
    param([AllowNull()][AllowEmptyString()]$Run)
    if ($null -eq $Run -or $Run -isnot [string]) { return 'run must be a string' }
    if ($Run -notmatch (Get-HybridConstant 'RunPattern')) { return 'run name has characters that are not allowed' }
    if ($Run -eq '.' -or $Run -eq '..' -or $Run.Contains('..')) { return 'run name is not allowed' }
    return $null
}

# <root>\work\out, built one segment at a time so the same code works on the Linux test host.
function Get-HybridOutRoot {
    param([Parameter(Mandatory)][string]$Root)
    return [IO.Path]::GetFullPath([IO.Path]::Combine($Root, 'work', 'out'))
}

# Resolves a run name to its folder. The result must be an existing directory directly
# inside <root>\work\out; the comparison uses a trailing separator so a sibling such as
# 'out_evil' cannot pass a plain prefix test.
function Resolve-HybridRunDir {
    param([Parameter(Mandatory)][string]$Root, [AllowNull()][AllowEmptyString()]$Run)
    $why = Get-HybridRunNameProblem $Run
    if ($why) { throw $why }
    $outRoot = (Get-HybridOutRoot -Root $Root).TrimEnd('\', '/')
    $full = [IO.Path]::GetFullPath([IO.Path]::Combine($outRoot, [string]$Run))
    $prefix = $outRoot + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'run is outside the output folder' }
    $leaf = $full.Substring($prefix.Length).TrimEnd('\', '/')
    if (-not $leaf -or $leaf.IndexOfAny([char[]]'\/') -ge 0) { throw 'run is not directly inside the output folder' }
    if (-not [IO.Directory]::Exists($full)) { throw 'run was not found' }
    return $full.TrimEnd('\', '/')
}

# Canonical path of an existing file or directory, following every junction / symlink in it.
# Lets a reader confirm a linked path still resolves inside the output tree instead of
# rejecting all links outright.
function Resolve-HybridFinalPath {
    # Resolve a path to its real location, following directory junctions and symbolic links,
    # using only the file system provider (no code is compiled at runtime, per the host
    # hardening rule). The first linked component from the root is resolved and the walk
    # repeats, so nested links on the target side resolve too. Windows junctions/symlinks and
    # the test host's symlinks both expose their target through Get-Item -Force .Target.
    # Throws if the path cannot be resolved to something that exists, so callers fail closed.
    param([Parameter(Mandatory)][string]$Path)
    $cur = [IO.Path]::GetFullPath($Path)
    $sep = [IO.Path]::DirectorySeparatorChar
    for ($iter = 0; $iter -lt 64; $iter++) {
        $root = [IO.Path]::GetPathRoot($cur)
        $parts = $cur.Substring($root.Length).Split([char[]]('\', '/'), [StringSplitOptions]::RemoveEmptyEntries)
        $accum = $root
        $resolved = $false
        for ($k = 0; $k -lt $parts.Length; $k++) {
            $accum = [IO.Path]::Combine($accum, $parts[$k])
            if (-not (Test-Path -LiteralPath $accum)) { break }
            $item = Get-Item -LiteralPath $accum -Force -ErrorAction SilentlyContinue
            $target = if ($item -and $item.Target) { @($item.Target)[0] } else { $null }
            if (-not $target) { continue }
            if (-not [IO.Path]::IsPathRooted($target)) {
                $target = [IO.Path]::Combine([IO.Path]::GetDirectoryName($accum), $target)
            }
            $tail = if ($k + 1 -lt $parts.Length) { ($parts[($k + 1)..($parts.Length - 1)] -join $sep) } else { '' }
            $cur = [IO.Path]::GetFullPath(($target.TrimEnd('\', '/') + $sep + $tail).TrimEnd($sep))
            $resolved = $true
            break
        }
        if (-not $resolved) { break }
    }
    if (-not (Test-Path -LiteralPath $cur)) { throw "cannot resolve path: $Path" }
    return $cur
}

# Origin check for e.Source and for navigation / resource URIs. Ordinal, case-insensitive,
# and the trailing slash is part of the prefix, so https://tcpk.local.evil/ does not pass.
function Test-HybridAllowedUri {
    param([AllowNull()][AllowEmptyString()][string]$Uri)
    if (-not $Uri) { return $false }
    return $Uri.StartsWith((Get-HybridConstant 'Origin'), [StringComparison]::OrdinalIgnoreCase)
}

# --- command allowlist --------------------------------------------------------------------

function Test-HybridRunArg {
    param($Value)
    return (-not (Get-HybridRunNameProblem $Value))
}

# The one table of commands and their arguments. Type is string / bool / int / enum.
# Validator is an optional scriptblock that gets the typed value and returns $true when fine.
function Get-HybridCommandSpec {
    $run = @{ Type = 'string'; Required = $false; Validator = { param($v) Test-HybridRunArg $v }; Problem = 'run name is not allowed' }
    $ai = @{
        aiProvider = @{Type='string';Required=$false;Default='ollama';Validator={param($v) $v -match '^[a-z-]{1,32}$'};Problem='invalid AI provider'}
        aiModel = @{Type='string';Required=$false;Default='';Validator={param($v) $v.Length -le 200 -and $v -notmatch '[\x00-\x1f]'};Problem='invalid AI model'}
        aiKey = @{Type='string';Required=$false;Default='';Validator={param($v) $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]'};Problem='invalid API key'}
        aiUrl = @{Type='string';Required=$false;Default='';Validator={param($v) $v.Length -le 2048};Problem='invalid AI URL'}
        aiConsent = @{Type='bool';Required=$false;Default=$false}
    }
    $spec = @{
        getAiProviders = @{}
        getInstalledApps = @{}
        testAi = $ai
        pickTarget = @{
            kind = @{ Type = 'enum'; Required = $true; Values = @('folder', 'file') }
        }
        detectProcess = @{
            target = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'target must be 1 to 4096 characters' }
        }
        startScan = @{
            aiEnabled = @{Type='bool';Required=$false;Default=$false}
            packageName = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v -match (Get-HybridConstant 'ProcessNamePattern')) }; Problem = 'invalid package name' }
            target      = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'target must be 1 to 4096 characters' }
            profile     = @{ Type = 'enum'; Required = $false; Values = @('Quick', 'Standard', 'Full'); Default = 'Standard' }
            onlineCve   = @{ Type = 'bool'; Required = $false; Default = $true }
            processName = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v -match (Get-HybridConstant 'ProcessNamePattern')) }; Problem = 'processName has characters that are not allowed' }
        }
        pauseScan = @{
            paused = @{ Type = 'bool'; Required = $true }
        }
        cancelScan = @{}
        getRunData = @{
            run = @{ Type = 'string'; Required = $true; Validator = { param($v) Test-HybridRunArg $v }; Problem = 'invalid run name' }
            section = @{ Type = 'enum'; Required = $true; Values = @('recon','sbom','hardening','signing','runtime','strings','exploits') }
        }
        procList = @{}
        procSnapshot = @{
            pid = @{ Type = 'int'; Required = $true; Min = 1 }
            modFilter = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) $v.Length -le 200 -and $v -notmatch '[\x00-\x1f]' }; Problem = 'invalid module filter' }
        }
        pcapAnalyze = @{
            path   = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
            keylog = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid key file path' }
            rsa    = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid key file path' }
        }
        pcapSearch = @{
            path     = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
            query    = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Trim().Length -ge 1 -and $v.Length -le 400 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'query must be 1 to 400 characters' }
            regex    = @{ Type = 'bool'; Required = $false; Default = $false }
            protocol = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) $v -match '^[a-z_]{2,12}$' }; Problem = 'invalid protocol filter' }
            keylog   = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid key file path' }
            rsa      = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid key file path' }
        }
        asarAnalyze = @{
            path = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
        }
        asarReadFile = @{
            dir = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid extract dir' }
            rel = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid file path' }
        }
        asarHex = @{
            dir = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid extract dir' }
            rel = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid file path' }
            offset = @{ Type = 'int'; Required = $false; Min = 0 }
            length = @{ Type = 'int'; Required = $false; Min = 16 }
        }
        asarSearch = @{
            dir   = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid extract dir' }
            query = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Trim().Length -ge 1 -and $v.Length -le 400 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'query must be 1 to 400 characters' }
            regex = @{ Type = 'bool'; Required = $false; Default = $false }
        }
        asarNpmAudit = @{
            path = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
        }
        depScanDir = @{
            path = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
        }
        depTree = @{
            path  = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096) }; Problem = 'path must be 1 to 4096 characters' }
            depth = @{ Type = 'int'; Required = $false; Default = 3; Min = 1; Validator = { param($v) ($v -ge 1 -and $v -le 6) }; Problem = 'depth must be 1 to 6' }
        }
        runtimeCatalog = @{}
        runtimeCheck = @{
            check   = @{ Type = 'string'; Required = $true; Validator = { param($v) $v -match '^[a-z][a-z0-9-]{0,40}$' }; Problem = 'invalid check id' }
            target  = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 4096 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'invalid target' }
            seconds = @{ Type = 'int'; Required = $false; Default = 30; Min = 5; Validator = { param($v) ($v -ge 5 -and $v -le 300) }; Problem = 'trace seconds must be 5 to 300' }
        }
        getFindings = @{
            run = $run
        }
        getFinding = @{
            index = @{ Type = 'int'; Required = $true; Min = 0 }
            run   = $run
        }
        explainFinding = @{
            index = @{ Type = 'int'; Required = $true; Min = 0 }
            run   = $run
        }
        narrateFinding = @{
            index = @{ Type = 'int'; Required = $true; Min = 0 }
            run   = $run
        }
        deobfuscateFinding = @{
            index = @{ Type = 'int'; Required = $true; Min = 0 }
            run   = $run
        }
        remediateFinding = @{
            index = @{ Type = 'int'; Required = $true; Min = 0 }
            run   = $run
        }
        queryFindings = @{
            question = @{ Type = 'string'; Required = $true; Validator = { param($v) $v.Trim() -and $v.Length -le 2000 }; Problem = 'the question must be 1 to 2000 characters' }
            run      = $run
        }
        aiSummary = @{
            run = $run
        }
        agentConverse = @{
            message = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Trim().Length -ge 1 -and $v.Length -le 4000 -and $v -notmatch '[\x00-\x08\x0b\x0c\x0e-\x1f]') }; Problem = 'the message must be 1 to 4000 characters' }
            history = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) $v.Length -le 200000 }; Problem = 'conversation history is too large' }
            confirm = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) ($v.Length -le 8192 -and $v -notmatch '[\x00-\x08\x0b\x0c\x0e-\x1f]') }; Problem = 'the confirmed action is not valid' }
            run     = $run
        }
        openOutputFolder = @{
            run = $run
        }
        exportEvidence = @{
            report = @{ Type = 'string'; Required = $true; Validator = { param($v) $v.Length -ge 2 -and $v.Length -le 30000 }; Problem = 'invalid evidence size' }
        }
        exportReport = @{
            format = @{ Type = 'enum'; Required = $true; Values = @('html', 'intel', 'markdown', 'excel', 'sarif', 'json') }
            run    = $run
        }
        decompile = @{
            run    = $run
            index  = @{ Type = 'int'; Required = $false; Min = 0 }
            path   = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
            search = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 512 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'search has characters that are not allowed' }
            type   = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 512 -and $v -match '^[A-Za-z0-9_.`+<>, \[\]`:]*$') }; Problem = 'type name has characters that are not allowed' }
        }
        searchCode = @{
            run           = $run
            index         = @{ Type = 'int'; Required = $false; Min = 0 }
            path          = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
            pattern       = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 512 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'the search must be 1 to 512 characters' }
            regex         = @{ Type = 'bool'; Required = $false; Default = $false }
            caseSensitive = @{ Type = 'bool'; Required = $false; Default = $false }
        }
        listTypes = @{
            run   = $run
            index = @{ Type = 'int'; Required = $false; Min = 0 }
            path  = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
        }
        listAssemblies = @{ run = $run }
        decompileMethods = @{
            run   = $run
            index = @{ Type = 'int'; Required = $false; Min = 0 }
            path  = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
            type  = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 512 -and $v -match '^[A-Za-z0-9_.`+<>, \[\]`:]*$') }; Problem = 'type name has characters that are not allowed' }
        }
        decompileIl = @{
            run    = $run
            index  = @{ Type = 'int'; Required = $false; Min = 0 }
            path   = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
            type   = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 512 -and $v -match '^[A-Za-z0-9_.`+<>, \[\]`:]*$') }; Problem = 'type name has characters that are not allowed' }
            method = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 512 -and $v -match '^[A-Za-z0-9_.<>$]+$') }; Problem = 'method name has characters that are not allowed' }
        }
        decompilePe = @{
            path = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
        }
        toolJwtDecode = @{
            token = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 8192 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'token must be 1 to 8192 characters' }
        }
        toolJwtCrack = @{
            token = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -ge 1 -and $v.Length -le 8192 -and $v -notmatch '[\x00-\x1f]') }; Problem = 'token must be 1 to 8192 characters' }
        }
        toolHash = @{
            text = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) $v.Length -le 50000 }; Problem = 'text must be 50000 characters or fewer' }
            path = @{ Type = 'string'; Required = $false; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
        }
        toolEncode = @{
            text = @{ Type = 'string'; Required = $false; Default = ''; Validator = { param($v) $v.Length -le 50000 }; Problem = 'text must be 50000 characters or fewer' }
            op   = @{ Type = 'enum'; Required = $true; Values = @('Base64 decode', 'Base64 encode', 'Hex decode', 'Hex encode', 'URL decode', 'URL encode', 'ROT13') }
        }
        toolCert = @{
            path = @{ Type = 'string'; Required = $true; Validator = { param($v) ($v.Length -le 4096 -and $v.IndexOfAny([char[]]"`"<>|*?`t`r`n") -lt 0) }; Problem = 'path has characters that are not allowed' }
        }
    }
    foreach ($cmd in 'startScan', 'explainFinding', 'narrateFinding', 'deobfuscateFinding', 'remediateFinding', 'queryFindings', 'aiSummary', 'agentConverse') {
        foreach ($key in $ai.Keys) { $spec[$cmd][$key] = $ai[$key] }
    }
    return $spec
}

function Get-HybridCommandNames {
    return @((Get-HybridCommandSpec).Keys | Sort-Object)
}

# Throws a refusal. Message = what the page sees. Data['HybridLog'] = the local log text.
# Data['HybridId'] = the request id when it was already validated, so the reply can carry it.
function New-HybridRefusal {
    param([Parameter(Mandatory)][string]$Message, [string]$LogText, [string]$Id)
    $ex = New-Object System.InvalidOperationException($Message)
    if ($LogText) { $ex.Data['HybridLog'] = $LogText } else { $ex.Data['HybridLog'] = "refused message: $Message" }
    if ($Id) { $ex.Data['HybridId'] = $Id }
    return $ex
}

function Test-HybridIsJsonObject {
    param($Value)
    if ($null -eq $Value) { return $false }
    return ($Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject')
}

function Test-HybridIsInteger {
    param($Value)
    if ($null -eq $Value) { return $false }
    return ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte] -or
            $Value -is [sbyte] -or $Value -is [uint16] -or $Value -is [uint32])
}

# Checks one argument value against its spec. Returns the typed value or throws a refusal.
function ConvertFrom-HybridArgValue {
    param([string]$Name, [hashtable]$Spec, $Value, [string]$Id)
    switch ($Spec.Type) {
        'string' {
            if ($Value -isnot [string]) { throw (New-HybridRefusal -Message "argument '$Name' must be a string" -Id $Id) }
            $v = [string]$Value
        }
        'bool' {
            if ($Value -isnot [bool]) { throw (New-HybridRefusal -Message "argument '$Name' must be true or false" -Id $Id) }
            $v = [bool]$Value
        }
        'int' {
            if (-not (Test-HybridIsInteger $Value)) { throw (New-HybridRefusal -Message "argument '$Name' must be a whole number" -Id $Id) }
            $l = [long]$Value
            $min = 0
            if ($Spec.ContainsKey('Min')) { $min = [long]$Spec.Min }
            if ($l -lt $min -or $l -gt [int]::MaxValue) { throw (New-HybridRefusal -Message "argument '$Name' is out of range" -Id $Id) }
            $v = [int]$l
        }
        'enum' {
            if ($Value -isnot [string] -or -not (@($Spec.Values) -ccontains [string]$Value)) {
                throw (New-HybridRefusal -Message ("argument '$Name' must be one of: " + (@($Spec.Values) -join ', ')) -Id $Id)
            }
            $v = [string]$Value
        }
        default { throw (New-HybridRefusal -Message "argument '$Name' has no type" -Id $Id) }
    }
    if ($Spec.ContainsKey('Validator') -and $Spec.Validator) {
        $ok = $false
        try { $ok = [bool](& $Spec.Validator $v) } catch { $ok = $false }
        if (-not $ok) {
            $why = "argument '$Name' is not valid"
            if ($Spec.ContainsKey('Problem') -and $Spec.Problem) { $why = [string]$Spec.Problem }
            throw (New-HybridRefusal -Message $why -Id $Id)
        }
    }
    return $v
}

# Best-effort id from a message that could not be parsed or is too large. The page writes
# { id, cmd, args } in that order, so the id is at the start. Only an id that passes the
# strict pattern is ever used, so nothing else from the raw text can reach a reply.
function Get-HybridIdHint {
    param([AllowNull()][AllowEmptyString()][string]$Json)
    if (-not $Json) { return $null }
    $head = $Json
    if ($head.Length -gt 200) { $head = $head.Substring(0, 200) }
    $m = [regex]::Match($head, '^\s*\{\s*"id"\s*:\s*"([A-Za-z0-9_-]{1,64})"')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function ConvertFrom-HybridJsonText {
    param([Parameter(Mandatory)][string]$Json)
    # PowerShell 7 turns ISO date strings into DateTime unless told not to (-DateKind, 7.5+).
    # Windows PowerShell 5.1 has no such parameter and does not convert, so splat it only
    # where it exists.
    $p = @{ InputObject = $Json; ErrorAction = 'Stop' }
    $cmd = Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Parameters.ContainsKey('DateKind')) { $p['DateKind'] = 'String' }
    return (ConvertFrom-Json @p)
}

# Parses and validates one page message. Returns @{ Id; Cmd; Args } or throws a refusal
# (an exception whose Message is safe to show the page).
function ConvertFrom-HybridMessage {
    param([AllowNull()][AllowEmptyString()][string]$Json)
    if (-not $Json) { throw (New-HybridRefusal -Message 'empty message') }
    if ($Json.Length -gt (Get-HybridConstant 'MaxMessageChars')) {
        throw (New-HybridRefusal -Message 'message too large' -LogText ("refused message: too large ({0} characters)" -f $Json.Length) -Id (Get-HybridIdHint $Json))
    }
    # Checked on the text first: PowerShell 7 enumerates a top-level array, so '[{...}]'
    # would otherwise come out of ConvertFrom-Json looking like a single object.
    if ($Json -notmatch '^\s*\{') { throw (New-HybridRefusal -Message 'message must be a JSON object' -Id (Get-HybridIdHint $Json)) }
    $obj = $null
    try { $obj = ConvertFrom-HybridJsonText -Json $Json }
    catch { throw (New-HybridRefusal -Message 'malformed JSON' -Id (Get-HybridIdHint $Json)) }
    if (-not (Test-HybridIsJsonObject $obj)) { throw (New-HybridRefusal -Message 'message must be a JSON object') }

    $top = @($obj.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($k in $top) {
        if (-not (@('id', 'cmd', 'args') -ccontains $k)) { throw (New-HybridRefusal -Message 'unknown key in message' -LogText ('refused message: unknown top-level key ' + (Get-HybridSafeText $k 64))) }
    }

    $idProp = $obj.PSObject.Properties['id']
    $id = $null
    if ($idProp -and ($top -ccontains 'id')) { $id = $idProp.Value }
    if ($id -isnot [string] -or $id -notmatch (Get-HybridConstant 'IdPattern')) { throw (New-HybridRefusal -Message 'bad id') }

    $cmdProp = $obj.PSObject.Properties['cmd']
    $cmd = $null
    if ($cmdProp -and ($top -ccontains 'cmd')) { $cmd = $cmdProp.Value }
    $specs = Get-HybridCommandSpec
    $names = @($specs.Keys)
    if ($cmd -isnot [string] -or -not ($names -ccontains $cmd)) {
        $shown = ''
        if ($null -ne $cmd) { $shown = Get-HybridSafeText ([string]$cmd) 64 }
        throw (New-HybridRefusal -Message 'unknown command' -LogText ("refused message: unknown command '" + $shown + "'") -Id $id)
    }
    $spec = $specs[$cmd]

    $argsVal = $null
    $argsProp = $obj.PSObject.Properties['args']
    if ($argsProp -and ($top -ccontains 'args')) { $argsVal = $argsProp.Value }
    $out = @{}
    if ($null -ne $argsVal) {
        if (-not (Test-HybridIsJsonObject $argsVal)) { throw (New-HybridRefusal -Message 'args must be a JSON object' -Id $id) }
        $known = @($spec.Keys)
        foreach ($p in @($argsVal.PSObject.Properties)) {
            if (-not ($known -ccontains $p.Name)) {
                throw (New-HybridRefusal -Message 'unknown argument' -LogText ("refused message: unknown argument for $cmd`: " + (Get-HybridSafeText $p.Name 64)) -Id $id)
            }
            $as = $spec[$p.Name]
            # An optional argument sent as null (or an empty string) counts as not given.
            if (-not $as.Required -and ($null -eq $p.Value -or ($p.Value -is [string] -and $p.Value.Length -eq 0))) { continue }
            $out[$p.Name] = ConvertFrom-HybridArgValue -Name $p.Name -Spec $as -Value $p.Value -Id $id
        }
    }
    foreach ($name in @($spec.Keys)) {
        $as = $spec[$name]
        if ($out.ContainsKey($name)) { continue }
        if ($as.Required) { throw (New-HybridRefusal -Message "missing argument '$name'" -Id $id) }
        if ($as.ContainsKey('Default')) { $out[$name] = $as.Default }
    }
    return [pscustomobject]@{ Id = $id; Cmd = $cmd; Args = $out }
}

# --- replies and events -------------------------------------------------------------------

function New-HybridReply {
    param([AllowNull()][string]$Id, $Data, [string]$ErrorMessage)
    $r = [ordered]@{}
    if ($Id) { $r['id'] = $Id } else { $r['id'] = $null }
    if ($ErrorMessage) {
        $r['type'] = 'error'
        $r['data'] = [ordered]@{ message = $ErrorMessage }
    } else {
        $r['type'] = 'result'
        if ($null -eq $Data) { $r['data'] = [ordered]@{} } else { $r['data'] = $Data }
    }
    return $r
}

function New-HybridEvent {
    param([Parameter(Mandatory)][ValidateSet('state', 'progress', 'finding', 'log', 'slow', 'done', 'enriched', 'identity', 'aiTest', 'aiReply')][string]$Type, $Data)
    $e = [ordered]@{}
    $e['id'] = $null
    $e['type'] = $Type
    if ($null -eq $Data) { $e['data'] = [ordered]@{} } else { $e['data'] = $Data }
    return $e
}

# Turns any value into plain dictionaries, object[] and primitives before ConvertTo-Json, so
# both PowerShell editions serialise the same way: no PSObject-wrapped arrays (5.1 writes
# those as {"value":[...],"Count":n}), no note properties on strings, enums as names,
# dates as ISO 8601, NaN / Infinity as null.
function ConvertTo-HybridPlain {
    param($Value, [int]$Depth = 0)
    if ($null -eq $Value) { return $null }
    if ($Depth -gt 12) { return (Get-HybridSafeText ([string]$Value) 200) }
    if ($Value -is [string]) { return [string]$Value }
    if ($Value -is [char]) { return [string]$Value }
    if ($Value -is [bool]) { return [bool]$Value }
    if ($Value -is [enum]) { return $Value.ToString() }
    if ($Value -is [datetime]) { return ([datetime]$Value).ToString('o') }
    if ($Value -is [double] -or $Value -is [single]) {
        $d = [double]$Value
        if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
        return $d
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [int16] -or
        $Value -is [byte] -or $Value -is [sbyte] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) {
        return $Value.PSObject.BaseObject
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}
        foreach ($k in @($Value.Keys)) { $o[[string]$k] = (ConvertTo-HybridPlain -Value $Value[$k] -Depth ($Depth + 1)) }
        return $o
    }
    if ($Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
        $o = [ordered]@{}
        foreach ($p in @($Value.PSObject.Properties)) { $o[$p.Name] = (ConvertTo-HybridPlain -Value $p.Value -Depth ($Depth + 1)) }
        return $o
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($x in $Value) { $list.Add((ConvertTo-HybridPlain -Value $x -Depth ($Depth + 1))) }
        return , ($list.ToArray())
    }
    return [string]$Value
}

function ConvertTo-HybridJson {
    param($InputObject)
    $plain = ConvertTo-HybridPlain -Value $InputObject
    return (ConvertTo-Json -InputObject $plain -Depth 8 -Compress)
}

# --- dispatch -----------------------------------------------------------------------------

# Validates one message and runs its handler. Returns the reply object, or $null when the
# message is dropped (wrong Source: nothing is sent back to a page we did not load).
# Handlers is a hashtable cmd -> scriptblock param($Args, $Context); the host injects the
# real ones, tests pass fakes. Log is a scriptblock that takes one string.
function Invoke-HybridMessage {
    param(
        [AllowNull()][AllowEmptyString()][string]$Json,
        [AllowNull()][AllowEmptyString()][string]$Source,
        [Parameter(Mandatory)][hashtable]$Handlers,
        [scriptblock]$Log,
        $Context,
        [switch]$LogTraffic
    )
    $writeLog = {
        param([string]$Line)
        if ($Log) { try { & $Log $Line } catch { } }
    }
    if (-not (Test-HybridAllowedUri $Source)) {
        & $writeLog ('dropped message from source ' + (Get-HybridSafeText $Source 200))
        return $null
    }
    $msg = $null
    try { $msg = ConvertFrom-HybridMessage -Json $Json }
    catch {
        $ex = $_.Exception
        $logText = $null; $id = $null
        if ($ex.Data.Contains('HybridLog')) { $logText = [string]$ex.Data['HybridLog'] }
        if ($ex.Data.Contains('HybridId')) { $id = [string]$ex.Data['HybridId'] }
        $text = 'invalid message'
        if ($ex -is [System.InvalidOperationException] -and $logText) { $text = $ex.Message }
        if (-not $logText) { $logText = 'refused message: ' + (Get-HybridSafeText $ex.Message 200) }
        & $writeLog $logText
        return (New-HybridReply -Id $id -ErrorMessage $text)
    }
    $handler = $null
    if ($Handlers.ContainsKey($msg.Cmd)) { $handler = $Handlers[$msg.Cmd] }
    if ($handler -isnot [scriptblock]) {
        & $writeLog ("no handler registered for $($msg.Cmd)")
        return (New-HybridReply -Id $msg.Id -ErrorMessage 'command not available')
    }
    $reply = $null
    try {
        $data = & $handler $msg.Args $Context
        $reply = New-HybridReply -Id $msg.Id -Data $data
    } catch {
        $m = Get-HybridSafeText $_.Exception.Message 300
        if (-not $m.Trim()) { $m = 'command failed' }
        & $writeLog ("$($msg.Cmd) failed: $m")
        $reply = New-HybridReply -Id $msg.Id -ErrorMessage $m
    }
    if ($LogTraffic) { & $writeLog ("bridge: $($msg.Cmd) id=$($msg.Id) -> $($reply['type'])") }
    return $reply
}
