#requires -Version 5.1
# DLL paths that configuration of the target names: values under the target's HKLM key, text
# configuration files in the tree, and NLog configurations (an <extensions> entry with
# assemblyFile, and <include> files). Used by Test-TcpkConfigDllPaths. No findings are created
# here; nothing is loaded or run.
#
#   Get-TcpkConfigSearchTerms   names of the target folders, to find its HKLM key by name
#   Test-TcpkConfigKeyName      does a registry key name go with one of those names
#   Get-TcpkVendorRegKeys       HKLM\SOFTWARE keys whose name goes with one of those names
#   Get-TcpkRegSubtreeValues    the string values of one key and its subkeys (bounded)
#   Test-TcpkTextNamesTree      does a text name a path in the tree
#   Select-TcpkTiedRegValues    the values of a key subtree that belong to the target
#   Get-TcpkRegDllRefs          DLL files and plug-in folders the values of a key name
#   Get-TcpkConfigTextRefs      DLL files that text configuration files of the tree name
#   Read-TcpkNLogConfig         assemblyFile and include entries of one NLog configuration
#   Resolve-TcpkNLogPathText    one NLog path text as the program sees it
#
# LOADER FACTS:
#   - Which program reads a registry value or a configuration file is not seen here, and no
#     loader documents it (vendor code decides): a DLL path found there is a lead, whoever the
#     target's programs run as.
#   - NLog (documentation of the NLog configuration file): a program that does not set its
#     configuration in code reads NLog.config (or <name>.exe.nlog for the program <name>.exe, or
#     NLog.dll.nlog) from its base directory; another *.nlog file only when a configuration
#     includes it. '<extensions><add assemblyFile="..."/>' loads that assembly when the configuration
#     is read; '<include file="..."/>' reads another configuration file, which can hold its own
#     extensions. A relative assemblyFile or include path is taken from the folder of the
#     configuration file that names it (NLog source knowledge). Whether this program sets its
#     configuration in code is not read: every NLog claim is a lead.
#   - ${basedir} is the program's base directory, ${specialfolder:folder=CommonApplicationData}
#     is %ProgramData%, ${environment:NAME} the variable NAME of the process. Other layout
#     renderers are not resolved.
$script:TcpkCfgTextExts = @('.ini', '.json', '.xml', '.config', '.cfg', '.conf', '.yaml', '.yml', '.properties', '.toml', '.settings')
$script:TcpkCfgDllExts = @('.dll', '.ocx', '.node', '.pyd')
$script:TcpkCfgDirNameRx = '(?i)(?:^|[^a-z])(?:plug-?ins?|modules?|extensions?|add-?ins?|librar(?:y|ies)|providers?)(?:[ _-]?(?:dir|directory|folder|path|location|root))?s?$'
$script:TcpkCfgPathRx = '(?i)(?:[a-z]:|%[a-z_][a-z0-9_()]*%)(?:\\\\|\\|/)[^"''<>|*?\r\n;=,]{1,250}?\.(?:dll|ocx|node|pyd)(?![a-z0-9_])'
$script:TcpkCfgGenericNames = @('apps', 'bin32', 'bin64', 'current', 'common', 'client', 'server', 'tools', 'program', 'plugins', 'modules', 'release', 'latest', 'shared', 'runtime', 'resources', 'data')
$script:TcpkCfgSkipKeys = @('Classes', 'Microsoft', 'Policies', 'WOW6432Node', 'Clients', 'RegisteredApplications', 'Wow6432Node')

# The names of the target folders that are specific to it (not Program Files, ProgramData, the
# profile name, ...), each with its 8.3 name: the installer usually names the HKLM key after the
# vendor or the product.
function Get-TcpkConfigSearchTerms {
    param([AllowEmptyString()][string]$Root)
    $names = @(Get-TcpkRootNames -Root $Root)
    $out = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 1; $i -lt $names.Count; $i++) {
        foreach ($t in @(Get-TcpkRootSearchTerms -Names @($names[$i - 1], $names[$i]))) {
            # A short or generic folder name (bin, x64, Current) names no vendor.
            if ("$t".Length -lt 4 -or $script:TcpkCfgGenericNames -contains "$t" -or $out.Contains("$t")) { continue }
            $out.Add("$t")
        }
    }
    $out.ToArray()
}

# Does a registry key name go with one of -Terms? The name holds a term ('Acme' in 'Acme Corp'
# when the folder is 'Acme'), or a term holds the name ('Acme' when the folder is 'Acme Widget').
# A name of fewer than 4 letters only matches itself.
function Test-TcpkConfigKeyName {
    param([string]$Name, [string[]]$Terms)
    if (Test-TcpkTermMatch -Text $Name -Terms $Terms) { return $true }
    $n = "$Name".Trim()
    if ($n.Length -lt 4) { return $false }
    foreach ($t in $Terms) {
        if (-not $t) { continue }
        $at = "$t".IndexOf($n, [System.StringComparison]::OrdinalIgnoreCase)
        if ($at -lt 0) { continue }
        # A whole word of the term: 'Acme' in 'Acme Widget', not 'Acme' in 'Acmeware'.
        $end = $at + $n.Length
        $before = ($at -eq 0 -or -not [char]::IsLetterOrDigit("$t"[$at - 1]))
        $after = ($end -ge "$t".Length -or -not [char]::IsLetterOrDigit("$t"[$end]))
        if ($before -and $after) { return $true }
    }
    return $false
}

# HKLM\SOFTWARE keys of one view whose name, or whose parent's name, goes with one of -Terms:
# HKLM\SOFTWARE\<Vendor> and HKLM\SOFTWARE\<Vendor>\<Product>. Classes, Microsoft and Policies are
# not walked for the second level. Writes 'HKLM\SOFTWARE\...' texts; a key that was not read goes
# to -Open.
function Get-TcpkVendorRegKeys {
    [CmdletBinding()]
    param([string[]]$Terms, [string]$View = '64', [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [int]$MaxReads = 400)
    if (-not @($Terms).Count) { return }
    $top = Read-TcpkRegKeyRaw -Key 'HKLM\SOFTWARE' -View $View -ValueName @() -IncludeSubKeyNames
    if (-not $top.Ok) { $Open.Add("HKLM\SOFTWARE ($View-bit view): $($top.Error)"); return }
    $reads = 0
    foreach ($n in @($top.SubKeyNames)) {
        if (Test-TcpkConfigKeyName -Name "$n" -Terms $Terms) { "HKLM\SOFTWARE\$n"; continue }
        if ($script:TcpkCfgSkipKeys -contains "$n") { continue }
        if (++$reads -gt $MaxReads) { $Open.Add("HKLM\SOFTWARE ($View-bit view): more than $MaxReads vendor keys, the rest not looked into"); break }
        $sub = Read-TcpkRegKeyRaw -Key "HKLM\SOFTWARE\$n" -View $View -ValueName @() -IncludeSubKeyNames
        if (-not $sub.Ok) { continue }   # a vendor key a standard user may not open: not the target's by name
        foreach ($m in @($sub.SubKeyNames)) { if (Test-TcpkConfigKeyName -Name "$m" -Terms $Terms) { "HKLM\SOFTWARE\$n\$m" } }
    }
}

# The string values of one key and its subkeys, breadth first, at most -MaxKeys keys and -Depth
# levels. Writes { Key; View; Name; Kind; Text }: one record per string, a multi-string gives one per
# line. A key that was not read goes to -Open.
function Get-TcpkRegSubtreeValues {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Key, [string]$View = '64', [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [int]$MaxKeys = 150, [int]$Depth = 3)
    $q = New-Object System.Collections.Queue
    $q.Enqueue(@($Key, 0))
    $n = 0
    while ($q.Count -gt 0) {
        $it = $q.Dequeue()
        if (++$n -gt $MaxKeys) { $Open.Add("$Key ($View-bit view): more than $MaxKeys subkeys, the rest not read"); break }
        $r = Read-TcpkRegKeyRaw -Key $it[0] -View $View -IncludeSubKeyNames
        if (-not $r.Ok) { $Open.Add("$($it[0]) ($View-bit view): $($r.Error)"); continue }
        if (-not $r.Exists) { continue }
        foreach ($v in @($r.Values)) {
            if (@('String', 'ExpandString', 'MultiString') -notcontains "$($v.Kind)") { continue }
            $kind = "$($v.Kind)"
            if ($kind -eq 'MultiString') { $kind = 'String' }
            foreach ($line in @($v.Value)) {
                if ("$line".Trim()) { [pscustomobject]@{ Key = $it[0]; View = $View; Name = "$($v.Name)"; Kind = $kind; Text = "$line" } }
            }
        }
        if ($it[1] -lt $Depth) { foreach ($s in @($r.SubKeyNames)) { $q.Enqueue(@("$($it[0])\$s", ($it[1] + 1))) } }
    }
}

# Does a text name a path in the tree? A quoted path, a path with arguments after it and an
# unexpanded %VAR% are all looked at as text; nothing is opened.
function Test-TcpkTextNamesTree {
    param([AllowEmptyString()][string]$Text, [string]$Kind = 'String', [Parameter(Mandatory)][string]$Root)
    $t = "$Text"
    if ($t.Contains('%')) { $t = "$((Expand-TcpkLoaderEnvString -Value $t -Identity 'system' -Bitness '64').Value)" }
    $t = $t.Replace('/', '\').ToLowerInvariant()
    $rk = (ConvertTo-TcpkLoaderKey $Root).TrimEnd('\')
    if (-not $rk) { return $false }
    $at = $t.IndexOf($rk, [System.StringComparison]::Ordinal)
    while ($at -ge 0) {
        $end = $at + $rk.Length
        if ($end -ge $t.Length -or '\"'' ;,'.IndexOf($t[$end]) -ge 0) { return $true }
        $at = $t.IndexOf($rk, $end, [System.StringComparison]::Ordinal)
    }
    return $false
}

# The values of the subtree of -Key (Get-TcpkRegSubtreeValues records) that belong to the target,
# tied per product. The product of a value: -Key when -Key is a product key
# (HKLM\SOFTWARE\<Vendor>\<Product>); below a vendor key (HKLM\SOFTWARE\<Vendor>), the subkey of the
# vendor key it sits under, or the vendor key itself for its own values. A product is tied when a
# value anywhere in its subtree names a path in the tree; the vendor key only by its own values. A
# value counts when its product is tied, so the plug-in value of another product of the same vendor
# is not taken for the target's. When the vendor key is the only one tied, its subkeys cannot be
# told apart from the target's own (<Vendor>\Plugins) and all of them count. Writes the values that
# count, a subset of -Values.
function Select-TcpkTiedRegValues {
    param([AllowEmptyCollection()][object[]]$Values = @(), [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Root)
    $pre = 'HKLM\SOFTWARE\'
    $isVendor = ($Key.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase) -and $Key.Length -gt $pre.Length -and $Key.IndexOf([char]'\', $pre.Length) -lt 0)
    $prodOf = {
        param([string]$K)
        if (-not $isVendor -or $K.Length -le $Key.Length) { return $Key }
        $at = $K.IndexOf([char]'\', $Key.Length + 1)
        if ($at -lt 0) { return $K }
        return $K.Substring(0, $at)
    }
    $tied = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($Values)) { if ($x -and (Test-TcpkTextNamesTree -Text "$($x.Text)" -Root $Root)) { [void]$tied.Add((& $prodOf "$($x.Key)")) } }
    if (-not $tied.Count) { return }
    if ($isVendor -and $tied.Count -eq 1 -and $tied.Contains($Key)) { foreach ($x in @($Values)) { if ($x) { $x } }; return }
    foreach ($x in @($Values)) { if ($x -and $tied.Contains((& $prodOf "$($x.Key)"))) { $x } }
}

# One reference record, the same shape from every source.
#   Type    file (a DLL) or dir (a plug-in folder)
#   Origin  where it was read: 'HKLM\...\Key (64-bit view): Name' or 'file:line'
function New-TcpkCfgRef {
    param([string]$Type, [string]$Path, [string]$Origin, [string]$Source, [string]$Raw)
    [pscustomobject]@{ Type = $Type; Path = $Path; Origin = $Origin; Source = $Source; Raw = $Raw }
}

# Windows takes '/' and '\' alike in a path; off Windows (tests) the separator of the host is used.
function ConvertTo-TcpkCfgSeparators {
    param([AllowEmptyString()][string]$Text)
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { return "$Text".Replace('/', '\') }
    return "$Text".Replace('\', '/')
}

# A DLL path text resolved the way a program of -Bitness running as SYSTEM sees it, or why not.
# Returns [pscustomobject]@{ Path; Problem } (both '' for a bare name, which names no file).
function Resolve-TcpkCfgDllText {
    param([string]$Text, [string]$Kind = 'String', [string]$Bitness = '64')
    # JSON and some INI writers double every backslash; a share keeps its two leading ones.
    $raw = "$Text".Trim().Trim('"', "'")
    $lead = ''
    if ($raw.StartsWith('\\\\')) { $lead = '\\'; $raw = $raw.Substring(4) }
    elseif ($raw.StartsWith('\\')) { $lead = '\\'; $raw = $raw.Substring(2) }
    $t = $lead + (ConvertTo-TcpkCfgSeparators ($raw.Replace('\\', '\')))
    $kind = $Kind
    if ($t.Contains('%')) { $kind = 'ExpandString' }
    $r = Resolve-TcpkLoadPointDll -Value $t -Kind $kind -Identity 'system' -Bitness $Bitness -DefaultExtension ''
    if ($r.IsBare) { return [pscustomobject]@{ Path = ''; Problem = '' } }
    if ($r.Status -eq 'resolved') { return [pscustomobject]@{ Path = "$($r.Path)"; Problem = '' } }
    return [pscustomobject]@{ Path = ''; Problem = "$t is $($r.Status) ($($r.Detail))" }
}

# A path that is the target's own (the tree, whose permissions the install-tree checks judge) or
# Windows' own (%SystemRoot%) is not a configuration plant.
function Test-TcpkCfgPathOutOfScope {
    param([string]$Path, [string]$Root)
    if (Test-TcpkUnderDir -Path $Path -Dir $Root) { return 'in-tree' }
    $sr = Get-TcpkLoadPointSystemRoot
    if ($sr -and (Test-TcpkUnderDir -Path $Path -Dir $sr)) { return 'windows' }
    return ''
}

# The DLL files and plug-in folders the string values of one key subtree name. A value whose text
# ends in .dll, .ocx, .node or .pyd and holds a folder is a DLL file; a value named like a plug-in
# folder (PluginDir, ModulePath, Extensions, ...) whose text is an absolute path without an
# extension is a folder. Writes New-TcpkCfgRef records; problems go to -Open.
function Get-TcpkRegDllRefs {
    [CmdletBinding()]
    param([object[]]$Values, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    foreach ($v in @($Values)) {
        $t = "$($v.Text)".Trim().Trim('"')
        if (-not $t -or $t.IndexOfAny([char[]]@('\', '/')) -lt 0) { continue }
        $origin = "$($v.Key) ($($v.View)-bit view): $(if ($v.Name) { $v.Name } else { '(default)' })"
        $bits = '64'
        if ("$($v.View)" -eq '32') { $bits = '32' }
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($t).ToLowerInvariant() } catch { $ext = '' }
        if ($script:TcpkCfgDllExts -contains $ext) {
            $r = Resolve-TcpkCfgDllText -Text $t -Kind $v.Kind -Bitness $bits
            if ($r.Problem) { $Open.Add("$origin`: $($r.Problem)"); continue }
            if ($r.Path) { New-TcpkCfgRef -Type 'file' -Path $r.Path -Origin $origin -Source 'registry' -Raw $t }
            continue
        }
        if ($ext -or "$($v.Name)" -notmatch $script:TcpkCfgDirNameRx) { continue }
        $x = $t
        if ($x.Contains('%')) {
            $e = Expand-TcpkLoaderEnvString -Value $x -Identity 'system' -Bitness $bits
            if (-not $e.Complete) { $Open.Add("$origin`: '$t' has an unresolved variable"); continue }
            $x = "$($e.Value)"
        }
        if (-not (Test-TcpkLocalRootedPath $x)) { continue }
        New-TcpkCfgRef -Type 'dir' -Path $x.TrimEnd('\', '/') -Origin $origin -Source 'registry' -Raw $t
    }
}

# Is a file in the tree one this check reads as text configuration? .NET application
# configuration, the .NET host files, NLog configurations and OpenSSL files have checks of their own.
function Test-TcpkCfgTextFile {
    param([Parameter(Mandatory)][string]$Name)
    $l = $Name.ToLowerInvariant()
    $ext = [System.IO.Path]::GetExtension($l)
    if ($script:TcpkCfgTextExts -notcontains $ext) { return $false }
    foreach ($w in @('*.exe.config', '*.dll.config', 'web.config', 'machine.config', 'nlog.config', '*.deps.json', '*.runtimeconfig*.json', '*.vmoptions', '*.l4j.ini', 'openssl.cnf')) {
        if ($l -like $w) { return $false }
    }
    return $true
}

# The absolute DLL paths that text configuration files name, outside Java option lines
# (agentpath and javaagent belong to the Java checks). -Files: files of the tree from the loop-safe
# walker. At most -MaxFiles files of at most -MaxBytes each. Writes New-TcpkCfgRef records;
# problems and caps go to -Open.
function Get-TcpkConfigTextRefs {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Files = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [int]$MaxFiles = 400, [long]$MaxBytes = 512KB)
    $n = 0
    $rx = [regex]$script:TcpkCfgPathRx
    foreach ($f in @($Files)) {
        if (-not $f -or -not (Test-TcpkCfgTextFile -Name $f.Name)) { continue }
        if (Test-TcpkCheckBudgetExpired) { $Open.Add('time budget used up while reading configuration files'); break }
        if (++$n -gt $MaxFiles) { $Open.Add("configuration files: more than $MaxFiles, the rest not read"); break }
        if ($f.Length -gt $MaxBytes) { Write-Verbose "Get-TcpkConfigTextRefs: '$($f.FullName)' is larger than $MaxBytes bytes; not read"; continue }
        $text = ''
        try { $text = [System.IO.File]::ReadAllText($f.FullName) } catch { $Open.Add("$($f.FullName) not read: $($_.Exception.Message)"); continue }
        if ($text.IndexOf('.dll', [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -and $text.IndexOf('.node', [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            $text.IndexOf('.pyd', [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -and $text.IndexOf('.ocx', [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $lines = $text -split "`r?`n"
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '(?i)agentpath|javaagent|agentlib') { continue }
            # A commented-out line is an example, not a setting.
            if ($line -match '^\s*(#|;|//|<!--|\*|rem\s)') { continue }
            foreach ($m in $rx.Matches($line)) {
                $r = Resolve-TcpkCfgDllText -Text $m.Value
                $origin = "$($f.FullName):$($i + 1)"
                if ($r.Problem) { $Open.Add("$origin`: $($r.Problem)"); continue }
                if ($r.Path) { New-TcpkCfgRef -Type 'file' -Path $r.Path -Origin $origin -Source 'config-file' -Raw $m.Value }
            }
        }
    }
}

# One NLog path text as the program sees it (see LOADER FACTS). Returns [pscustomobject]@{ Path;
# Problem }.
function Resolve-TcpkNLogPathText {
    param([AllowEmptyString()][string]$Text, [string]$ConfigDir, [string]$AppDir, [string]$Identity = 'system')
    $t = "$Text".Trim()
    if (-not $t) { return [pscustomobject]@{ Path = ''; Problem = 'empty path' } }
    $t = [regex]::Replace($t, '(?i)\$\{basedir\}', $AppDir.TrimEnd('\').Replace('$', '$$'))
    $t = [regex]::Replace($t, '(?i)\$\{specialfolder:(?:folder=)?CommonApplicationData\}', '%ProgramData%')
    $t = [regex]::Replace($t, '(?i)\$\{environment:(?:variable=)?([A-Za-z_][A-Za-z0-9_()]*)\}', '%$1%')
    if ($t.Contains('${')) { return [pscustomobject]@{ Path = ''; Problem = "'$Text' uses a layout renderer that is not resolved here" } }
    if ($t.IndexOfAny([char[]]@('*', '?')) -ge 0) { return [pscustomobject]@{ Path = ''; Problem = "'$Text' is a wildcard" } }
    $t = ConvertTo-TcpkCfgSeparators $t
    if ($t.Contains('%')) {
        $e = Expand-TcpkLoaderEnvString -Value $t -Identity $Identity -Bitness '64'
        if (-not $e.Complete) { return [pscustomobject]@{ Path = ''; Problem = "'$Text' has an unresolved variable" } }
        $t = "$($e.Value)"
    }
    if (-not $t.StartsWith('\\') -and -not [System.IO.Path]::IsPathRooted($t)) { $t = [System.IO.Path]::Combine($ConfigDir, $t) }
    $bar = Get-TcpkSearchPathBar -Path $t
    if ($bar) { return [pscustomobject]@{ Path = ''; Problem = "'$Text' is not opened ($bar)" } }
    return [pscustomobject]@{ Path = $t; Problem = '' }
}

# The assemblyFile and include entries of one NLog configuration file.
# Returns [pscustomobject]@{ Ok; IsNLog; Error; AssemblyFiles = string[]; Includes = string[] } with
# the texts as written. IsNLog: the root element is <nlog>.
function Read-TcpkNLogConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; IsNLog = $false; Error = ''; AssemblyFiles = @(); Includes = @() }
    $x = Read-TcpkXmlFile -Path $Path
    if (-not $x.Ok) { $res.Error = "$($x.Error)"; return $res }
    $res.Ok = $true
    $doc = $x.Doc
    if (-not $doc.DocumentElement -or $doc.DocumentElement.LocalName -ine 'nlog') { return $res }
    $res.IsNLog = $true
    $res.AssemblyFiles = @(foreach ($n in @($doc.SelectNodes("//*[local-name()='extensions']/*[local-name()='add']"))) {
        $a = Get-TcpkXmlAttribute -Node $n -Name 'assemblyFile'
        if ($a) { $a }
    })
    $res.Includes = @(foreach ($n in @($doc.SelectNodes("//*[local-name()='include']"))) {
        $a = Get-TcpkXmlAttribute -Node $n -Name 'file'
        if ($a) { $a }
    })
    return $res
}
