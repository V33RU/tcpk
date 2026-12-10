#requires -Version 5.1
# Writable items of an application tree, for Test-TcpkInstallDirAcl, Test-TcpkFolderAcls and
# Test-TcpkProgramDataAcls: which items are measured, what a writable item is worth, and the record of
# what was not measured. Who can write is decided by _ObjSecurity.ps1 and _AceMasks.ps1, who runs or
# loads a file by _DllLoader.ps1 and, for scripts, by the service and task commands of _JavaLaunch.ps1.
#
# GRADE of an item a standard user can write:
#   HIGH    an enabled service, a privileged task, a COM server or an elevation manifest runs or loads
#           it. Confirmed with boundary=true when that is established. Inferred and without it when it
#           is not: the registration was not fully read (Unsure), a Windows process hosts the DLL and
#           may not search its folder, the file is the configuration of the program, or a library or
#           module that can be replaced lies where the program may load it at run time.
#   HIGH    code for which no such process was found, and the search was not complete
#           (loader-lookup=incomplete)
#   MEDIUM  code for which a complete search found none: it runs as whoever starts the application next
#   LOW     data: a file that nobody loads as code, and a directory that holds no code. Also a
#           directory whose privileged programs take no DLL from it (plant-blocked=, Inferred)
#   INFO    a directory that has the permissions Windows sets in that place (ProgramData, Windows\Temp,
#           the root of a data volume) and no privileged program was found in it
#
# ADDING IS NOT REPLACING. A directory that accepts new files lets a standard user put a DLL beside a
# program, which Windows looks for there before the system directories (documented for an unpackaged
# program, KnownDLLs excepted). A script takes nothing from its directory, so its directory counts as
# data unless the rights also cover deleting files there (files=replaceable).

$script:TcpkAclPackageExts = @('.msi', '.msp', '.msix', '.appx', '.msixbundle', '.appxbundle', '.zip')
# Code another program reads, and that can pull in more files from beside it.
$script:TcpkAclModuleExts = @('.jar', '.war', '.ear', '.class', '.asar', '.js', '.mjs', '.cjs', '.py', '.pyw', '.pyc', '.pyz', '.rb', '.lua', '.tcl', '.pl', '.pm', '.php', '.psm1')
# Files a command starts.
$script:TcpkAclScriptExts = @('.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.jse', '.wsf', '.hta', '.msi', '.msp')
# Programs that run the script a command line names.
$script:TcpkAclInterpreters = @('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'msiexec', 'java', 'javaw', 'python', 'pythonw', 'py', 'node', 'ruby', 'rubyw', 'perl', 'php', 'lua')
$script:TcpkAclSniffCap = 200

# =====================================================================================
# What is measured
# =====================================================================================

# The path as a full path, worked out from the text: nothing is opened.
function Get-TcpkAclFullPath {
    param([Parameter(Mandatory)][string]$Path)
    $p = $Path
    try { $p = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) } catch { Write-Verbose "'$Path' was taken as it is: $($_.Exception.Message)" }
    if ($p.Length -gt 3) { $p = $p.TrimEnd('\', '/') }
    return $p
}

# Does the path lead to a share, by its own text or through a link in it? Nothing on the share is opened.
# Links are followed for a path with a drive letter only, which is what Get-TcpkServiceDllRemoteLink reads.
# Returns '', 'share' or 'link'.
function Get-TcpkAclShareKind {
    param([Parameter(Mandatory)][string]$Path)
    $loc = Get-TcpkPathLocality -Path $Path
    if ($loc.IsNetwork) { return 'share' }
    if ($loc.Class -eq 'local' -and $loc.Letter -and (Get-TcpkServiceDllRemoteLink -Path $Path)) { return 'link' }
    return ''
}

# Why the permissions at -Path say nothing about the installed application, '' when they do. The same
# question as the import checks (Get-TcpkDllDirBar), and asked before anything there is opened.
function Get-TcpkAclPathBar {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $text = @{
        'copy'          = 'a copy unpacked for the scan, not the installed files'
        'network'       = 'on a share, where the permissions name accounts of the server'
        'missing-drive' = 'on a drive that does not exist'
    }
    $far = Get-TcpkAclShareKind -Path $Path
    if ($far -eq 'share') { return $text['network'] }
    if ($far) { return 'a link to a share, not opened' }
    $bar = Get-TcpkDllDirBar -Dir $Path
    if ($bar) { return "$($text[$bar])" }
    if ([System.IO.File]::Exists($Path) -and $script:TcpkAclPackageExts -contains [System.IO.Path]::GetExtension($Path).ToLowerInvariant()) {
        return 'an installation package, not the installed files'
    }
    return ''
}

# Where a link leads. Returns { Skip; LinkTo }. LinkTo is '' for an item that is no link.
#   -Root  the walked tree. A link into it is skipped, because its target is measured on its own.
# Get-Acl follows links, so a link to a share is looked for first and goes to -Open.
function Resolve-TcpkAclLink {
    param([Parameter(Mandatory)]$Item, [string]$Root = '', [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $res = [pscustomobject]@{ Skip = $false; LinkTo = '' }
    if (-not (Test-TcpkIsReparse $Item)) { return $res }
    $full = "$($Item.FullName)"
    $to = "$(Get-TcpkLinkTarget $Item)"
    if (-not $to) { return $res }                  # a placeholder or a compressed file, not a link
    if ((Get-TcpkAclShareKind -Path $to) -or (Get-TcpkAclShareKind -Path $full)) {
        $Open.Add("$full (a link to a share, not opened)")
        $res.Skip = $true
        return $res
    }
    try { $to = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($full), $to)) } catch {
        Write-Verbose "link target of '$full' is not a usable path: $($_.Exception.Message)"
    }
    $res.LinkTo = $to
    if ($Root) {
        $k = ConvertTo-TcpkLoaderKey $to
        $rk = ConvertTo-TcpkLoaderKey $Root
        if ($k -eq $rk -or $k.StartsWith("$rk\", [System.StringComparison]::Ordinal)) {
            Write-Verbose "'$full' leads to '$to' in the same tree, which is measured on its own"
            $res.Skip = $true
        }
    }
    return $res
}

# The items whose permissions are measured, the target itself first:
#   a directory  it and everything below it. Links are not followed (Get-TcpkChildItemSafe), so a loop
#                gives one record per real directory
#   a file       the directory it sits in, which is where the loader looks first, and the file
# Writes { Path; Name; Directory; LinkTo; Only }. Only: the one file of the directory that belongs to
# the target, '' for all of them. Directories that could not be listed go to -Open.
#   -DirectoryOnly  leaves the files out
#   -Max            ends the walk after this many items below the target. The caller says so.
function Get-TcpkAclTreeItems {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$DirectoryOnly, [int]$Max = [int]::MaxValue, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $top = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $top) { return }
    $one = {
        param($Item, [string]$Root, [string]$Only)
        $l = Resolve-TcpkAclLink -Item $Item -Root $Root -Open $Open
        if (-not $l.Skip) { [pscustomobject]@{ Path = "$($Item.FullName)"; Name = "$($Item.Name)"; Directory = [bool]$Item.PSIsContainer; LinkTo = $l.LinkTo; Only = $Only } }
    }
    if (-not $top.PSIsContainer) {
        $dir = $null
        if ($top.DirectoryName) { $dir = Get-Item -LiteralPath $top.DirectoryName -Force -ErrorAction SilentlyContinue }
        if ($dir) { & $one $dir '' "$($top.FullName)" }
        & $one $top '' ''
        return
    }
    & $one $top '' ''
    # The samples of the audit take 25 names from all checks together. This walk gets empty ones, so that
    # the names are there when earlier checks have filled them.
    $st = Get-TcpkScanStats
    $kinds = 'Unreadable', 'DepthSkipped'
    $was = @{}
    $new = @{}
    foreach ($k in $kinds) { $was[$k] = @($st."${k}Count", $st."${k}Sample"); $st."${k}Sample" = New-Object 'System.Collections.Generic.List[string]' }
    try { $all = @(Get-TcpkChildItemSafe -Path $top.FullName -Directory:$DirectoryOnly | Select-Object -First $Max) }
    finally {
        foreach ($k in $kinds) {
            $new[$k] = $st."${k}Sample".ToArray()
            $st."${k}Sample" = $was[$k][1]
            foreach ($x in $new[$k]) { if ($st."${k}Sample".Count -lt $script:TcpkScanSampleCap) { $st."${k}Sample".Add($x) } }
        }
    }
    foreach ($e in $all) { if ($e) { try { & $one $e "$($top.FullName)" '' } catch { $Open.Add("$($e.Name) ($($_.Exception.Message))") } } }
    foreach ($x in @(
            @(($st.UnreadableCount - $was['Unreadable'][0]), $new['Unreadable'], 'that could not be listed'),
            @(($st.DepthSkippedCount - $was['DepthSkipped'][0]), $new['DepthSkipped'], 'below the depth limit of the walk'))) {
        if ($x[0] -le 0) { continue }
        $names = @($x[1] | Select-Object -First 5) -join ', '
        $Open.Add("the content of $($x[0]) director$(if ($x[0] -eq 1) { 'y' } else { 'ies' }) $($x[2])$(if ($names) { ": $names" })")
    }
}

# The files of a writable directory, one level.
function Get-TcpkAclDirFiles {
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    if ($Item.Only) { return $Item.Only }
    try { return [System.IO.Directory]::GetFiles($Item.Path) } catch {
        $Open.Add("the content of $($Item.Path)")
        Write-Verbose "'$($Item.Path)' could not be listed: $($_.Exception.Message)"
    }
}

# =====================================================================================
# Who uses a file
# =====================================================================================

# The programs that read a configuration file at start, as paths of files that exist. Nothing for a
# file that is no such configuration, or whose program is not there.
function Get-TcpkAclConfigOwners {
    param([Parameter(Mandatory)][string]$Path)
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    $leaf = [System.IO.Path]::GetFileName($Path)
    $try = @()
    $m = [regex]::Match($leaf, '(?i)^(?<p>.+\.(exe|dll|ocx))\.(config|manifest|local|vmoptions)$')
    if ($m.Success) { $try = @($m.Groups['p'].Value) }
    else {
        $m = [regex]::Match($leaf, '(?i)^(?<p>.+?)\.(runtimeconfig(\.dev)?\.json|deps\.json|vmoptions|l4j\.ini)$')
        if ($m.Success) { $try = @("$($m.Groups['p'].Value).exe", "$($m.Groups['p'].Value).dll") }
        elseif ([regex]::IsMatch($leaf, '(?i)^(python\d*\._pth|qt\.conf|pyvenv\.cfg)$')) {
            try { $try = @([System.IO.Directory]::GetFiles($dir, '*.exe') | ForEach-Object { [System.IO.Path]::GetFileName($_) }) } catch { Write-Verbose "'$dir' could not be listed: $($_.Exception.Message)" }
        }
    }
    foreach ($n in $try) {
        $f = [System.IO.Path]::Combine($dir, $n)
        if ([System.IO.File]::Exists($f)) { $f }
    }
}

# What a file is to whoever can change it: program, library, module, script, load-config or data.
# -Sniff looks at the first two bytes of a file with another extension (plugin formats are DLLs). A file
# that is stored elsewhere and would be fetched by reading it is not opened.
function Get-TcpkAclFileRole {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Sniff)
    $name = $Path
    if ($name.EndsWith('.deploy', [System.StringComparison]::OrdinalIgnoreCase)) { $name = $name.Substring(0, $name.Length - 7) }    # ClickOnce
    $ext = [System.IO.Path]::GetExtension($name).ToLowerInvariant()
    if ($script:TcpkProcessImageExts -contains $ext) { return 'program' }
    if ($script:TcpkPeExtensions.Contains($ext)) { return 'library' }
    if ($script:TcpkAclModuleExts -contains $ext) { return 'module' }
    if ($script:TcpkAclScriptExts -contains $ext) { return 'script' }
    if (@(Get-TcpkAclConfigOwners -Path $Path).Count) { return 'load-config' }
    if ($Sniff) {
        $away = 0x400 -bor 0x1000 -bor 0x400000      # REPARSE_POINT, OFFLINE, RECALL_ON_DATA_ACCESS
        try { if (([int][System.IO.File]::GetAttributes($Path) -band $away) -eq 0 -and (Test-TcpkFileStartsMz -Path $Path)) { return 'library' } } catch {
            Write-Verbose "'$Path' was judged by its extension: $($_.Exception.Message)"
        }
    }
    return 'data'
}

# The program that takes DLLs from this folder because of its name (<program>.local), '' when there is
# none or its manifest switches that off. What it means for a privileged program is the subject of
# Test-TcpkDotLocalRedirection, which leaves the folder itself to the checks here.
function Get-TcpkAclLocalOwner {
    param([Parameter(Mandatory)][string]$Dir)
    if (-not $Dir.EndsWith('.exe.local', [System.StringComparison]::OrdinalIgnoreCase)) { return '' }
    foreach ($f in @(Get-TcpkAclConfigOwners -Path $Dir)) { if ((Get-TcpkDotLocalManifest -Path $f).State -ne 'no-dependency') { return $f } }
    return ''
}

# State of one run: the commands of the target are read when the first script is met.
function New-TcpkAclLookup {
    param([Parameter(Mandatory)][string]$Root)
    return @{ Root = $Root; Commands = $null; CommandHost = ''; Programs = @{} }
}

# The service and task commands that name a path of the tree.
function Get-TcpkAclCommands {
    param([Parameter(Mandatory)][hashtable]$Lookup)
    if ($null -eq $Lookup.Commands) {
        $hc = Get-TcpkJavaHostCommands
        $Lookup.CommandHost = "services:$($hc.Services),tasks:$($hc.Tasks)"
        $Lookup.Commands = @(Get-TcpkJavaTargetCommands -Root $Lookup.Root -HostCommands $hc)
    }
    return $Lookup.Commands
}

# Privileged processes that can load a library or module at run time. No import table and no command line
# names such a file: the assemblies of a .NET program, a plugin, the jars of a class path. Looked at are
#   the programs in the folder of the file and in the folders above it, up to the root of the tree
#   the commands that name one of these folders or a file in one
# That one of them loads this file is not established, so each context is marked Unsure. An elevation
# manifest counts for <program>.dll beside <program>.exe only, which is how a .NET program is built:
# many installations have an uninstaller with such a manifest, which has no use for the libraries.
function Get-TcpkAclRunTimeLoaders {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][hashtable]$Lookup)
    $mark = { param($Context, [string]$Via) $c = Copy-TcpkLoaderContext -Context $Context -Via $Via; $c.Unsure = (@($Context.Unsure, 'loading-at-run-time-not-read') | Where-Object { $_ }) -join ','; $c }
    $rk = ConvertTo-TcpkLoaderKey $Lookup.Root
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    for ($d = $dir; $d; $d = [System.IO.Path]::GetDirectoryName($d)) {
        if (-not $Lookup.Programs.ContainsKey($d)) {
            $files = @()
            try { $files = [System.IO.Directory]::GetFiles($d) } catch { Write-Verbose "'$d' could not be listed: $($_.Exception.Message)" }
            $Lookup.Programs[$d] = @(foreach ($f in $files) {
                if ($script:TcpkProcessImageExts -notcontains [System.IO.Path]::GetExtension($f)) { continue }
                $ctx = @((Get-TcpkImporterLoaderContext -ImporterPath $f -Root $Lookup.Root -IncludeUnverified).Contexts | Where-Object { $_ })
                if (-not $ctx.Count) { continue }
                $pol = Get-TcpkImageLoadPolicy -ImagePath $f
                if ($pol -and $pol.MicrosoftSignedOnly) { continue }
                foreach ($c in $ctx) { & $mark $c (Get-TcpkImageLeaf -Path $f) }
            })
        }
        foreach ($c in $Lookup.Programs[$d]) {
            if ($c.Kind -ne 'manifest' -or ($d -eq $dir -and [System.IO.Path]::GetFileNameWithoutExtension($c.Via) -eq $stem)) { $c }
        }
        if ((ConvertTo-TcpkLoaderKey $d) -eq $rk) { break }
    }
    $at = "$(ConvertTo-TcpkLoaderKey $dir)\"
    foreach ($c in @(Get-TcpkAclCommands -Lookup $Lookup)) {
        if (-not $c -or -not @($c.Contexts | Where-Object { $_ }).Count) { continue }
        $near = $false
        foreach ($k in $c.PathKeys) {
            # A name without a dot is a folder (C:\App\lib from C:\App\lib\*), any other can be a file in one.
            $in = @($k)
            if ("$k".IndexOf('.', "$k".LastIndexOf('\') + 1) -ge 0) { $in += (Get-TcpkWinPathDir $k) }
            foreach ($p in $in) {
                if ($p -and "$p\".StartsWith("$rk\", [System.StringComparison]::OrdinalIgnoreCase) -and $at.StartsWith("$p\", [System.StringComparison]::OrdinalIgnoreCase)) { $near = $true }
            }
        }
        if ($near) { foreach ($x in @($c.Contexts | Where-Object { $_ })) { & $mark $x (Get-TcpkImageLeaf -Path $c.Image) } }
    }
}

# Who runs or loads one file of the tree with more than the rights of a standard user.
# Returns { Path; Role; Sure; Lead; Refused; HostToken; Complete }:
#   Sure, Lead  loader contexts (_DllLoader.ps1) that are established, or not
#   Refused     programs that do not take a changed or added file, filled by the caller
#   Complete    every source that can name such a process was read
# A script or module is found through the command that names it. It counts as run when it is the program
# of the command or the program is an interpreter; in any other command the path may be an argument.
# When a complete search names nobody for a library or module, Get-TcpkAclRunTimeLoaders is asked who may
# load it at run time. Not with -Added: the file itself cannot be changed, only files beside it be added.
function Get-TcpkAclFileUse {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][hashtable]$Lookup, [switch]$Added)
    $u = [pscustomobject]@{ Path = $Path; Role = $Role; Sure = @(); Lead = @(); Refused = @(); HostToken = ''; Complete = $true }
    if ($Role -eq 'data') { return $u }
    $k = ConvertTo-TcpkLoaderKey $Path
    if (@('script', 'module') -contains $Role) {
        foreach ($c in @(Get-TcpkAclCommands -Lookup $Lookup)) {
            if (-not $c -or -not $c.PathKeys.Contains($k)) { continue }
            $by = [regex]::Replace((Get-TcpkImageLeaf -Path $c.Image), '(?i)\.exe$', '')
            $runs = ((ConvertTo-TcpkLoaderKey $c.Image) -eq $k -or $script:TcpkAclInterpreters -contains $by)
            foreach ($x in @($c.Contexts | Where-Object { $_ })) { if ($runs -and -not $x.Unsure) { $u.Sure += $x } else { $u.Lead += $x } }
        }
        $u.HostToken = $Lookup.CommandHost
        $u.Complete = Test-TcpkLoaderLookupComplete -Loader $u -Need 'services', 'tasks'
        if ($Role -eq 'module' -and $u.Complete -and -not $Added -and -not ($u.Sure.Count + $u.Lead.Count)) { $u.Lead = @(Get-TcpkAclRunTimeLoaders -Path $Path -Lookup $Lookup) }
        return $u
    }
    $of = @($Path)
    if ($Role -eq 'load-config') { $of = @(Get-TcpkAclConfigOwners -Path $Path) }
    foreach ($f in $of) {
        $ldr = Get-TcpkImporterLoaderContext -ImporterPath $f -Root $Lookup.Root -IncludeUnverified
        # What a program takes from its configuration is not read here: the .NET and Java checks say.
        foreach ($x in @($ldr.Contexts | Where-Object { $_ })) { if ($x.Unsure -or $Role -eq 'load-config') { $u.Lead += $x } else { $u.Sure += $x } }
        if (-not (Test-TcpkLoaderLookupComplete -Loader $ldr)) { $u.Complete = $false; $u.HostToken = "$($ldr.HostToken)" }
        elseif (-not $u.HostToken) { $u.HostToken = "$($ldr.HostToken)" }
    }
    if ($Role -eq 'library' -and $u.Complete -and -not $Added -and -not ($u.Sure.Count + $u.Lead.Count)) { $u.Lead = @(Get-TcpkAclRunTimeLoaders -Path $Path -Lookup $Lookup) }
    return $u
}

# Take out the contexts whose process does not load the file a standard user can supply:
#   image-load-policy     the process loads only images signed by Microsoft
#   dependent-load-flags  -Added only. The module asks for its static imports without the application
#                         directory and has no delay imports
# -Added: the file is a new one beside this module, not this module with other content. A Windows process
# that hosts a DLL may not search the folder of the DLL, and a module may not read what is added beside
# it, so both are leads then.
function Select-TcpkAclLoaders {
    param([Parameter(Mandatory)]$Use, [switch]$Added)
    if (-not ($Use.Sure.Count + $Use.Lead.Count)) { return }
    $dir = [System.IO.Path]::GetDirectoryName($Use.Path)
    $isPe = (@('program', 'library') -contains $Use.Role)
    $noDir = $false
    if ($Added -and $isPe) {
        $pe = Read-TcpkPe -Path $Use.Path
        if ($pe) { $noDir = ((Get-TcpkDependentLoadInfo -Flags ([int]$pe.DependentLoadFlags)).NoPlantDir -and -not @($pe.DelayImports | Where-Object { $_ }).Count) }
    }
    foreach ($n in 'Sure', 'Lead') {
        $keep = @()
        foreach ($c in @($Use.$n)) {
            $img = $Use.Path
            if ($c.HostImage) { $img = "$($c.HostImage)" } elseif ($c.Via) { $img = [System.IO.Path]::Combine($dir, "$($c.Via)") }
            if ($isPe -and ($Added -or $Use.Role -eq 'library')) {
                $pol = Get-TcpkImageLoadPolicy -ImagePath $img
                if ($pol -and $pol.MicrosoftSignedOnly) { $Use.Refused += "$(Get-TcpkImageLeaf -Path $img)(image-load-policy)"; continue }
            }
            if ($noDir) { $Use.Refused += "$(Get-TcpkImageLeaf -Path $Use.Path)(dependent-load-flags)"; continue }
            if ($Added -and $n -eq 'Sure' -and ($c.HostImage -or -not $isPe)) { $Use.Lead += $c; continue }
            $keep += $c
        }
        $Use.$n = $keep
    }
    $Use.Refused = @($Use.Refused | Select-Object -Unique)
}

# =====================================================================================
# Grade and finding
# =====================================================================================

# Contexts of several files of one directory, each process once.
function Select-TcpkAclContexts {
    param([AllowEmptyCollection()][object[]]$Contexts = @())
    $seen = @{}
    foreach ($c in $Contexts) {
        $k = "$($c.Kind)|$($c.Name)|$($c.Account)|$($c.HostImage)"
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $c
    }
}

# Severity, confidence, evidence tokens and text for what a set of files is to a standard user who can
# change them. -Uses: Get-TcpkAclFileUse records of code, at least one.
function Get-TcpkAclUseGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Uses)
    $g = [pscustomobject]@{ Severity = 'MEDIUM'; Confidence = 'Confirmed'; Boundary = $false; Privileged = $false; HoldsCode = $true; Tokens = @(); Text = '' }
    $sure = @(Select-TcpkAclContexts -Contexts @($Uses | ForEach-Object { $_.Sure }))
    $lead = @(Select-TcpkAclContexts -Contexts @($Uses | ForEach-Object { $_.Lead }))
    $refused = @($Uses | ForEach-Object { $_.Refused } | Where-Object { $_ } | Select-Object -Unique)
    $free = @($Uses | Where-Object { -not $_.Refused.Count })
    $open = @($Uses | Where-Object { -not $_.Complete })
    $src = "$(@(@($open) + @($Uses))[0].HostToken)"
    $names = @{ 'system' = 'LocalSystem'; 'service-account' = 'a separate service or user account'; 'elevated' = "an administrator's token" }
    $tok = New-Object 'System.Collections.Generic.List[string]'
    if ($sure.Count) {
        $l = New-TcpkLoaderSummary -Contexts $sure -HostToken $src
        $g.Severity = 'HIGH'; $g.Boundary = $true; $g.Privileged = $true
        $g.Text = "Used by $($l.Token), which runs as $($names[$l.Class]). What a standard user puts there runs in that process at its next start, which crosses a privilege boundary."
    } elseif ($lead.Count) {
        $l = New-TcpkLoaderSummary -Contexts $lead -HostToken $src
        $g.Severity = 'HIGH'; $g.Confidence = 'Inferred'; $g.Privileged = $true
        $why = @($lead | ForEach-Object { $_.Unsure } | Where-Object { $_ } | Select-Object -Unique) -join ', '
        $g.Text = "$($l.Token) runs as $($names[$l.Class]). That this process takes what a standard user puts there was not established$(if ($why) { " ($why)" })."
    } elseif ($refused.Count -and -not $free.Count) {
        $l = New-TcpkLoaderSummary -Contexts @() -HostToken $src
        $g.Severity = 'LOW'; $g.Confidence = 'Inferred'
        $g.Text = "The privileged programs found here do not take such a file: $($refused -join ', ')."
    } else {
        $l = New-TcpkLoaderSummary -Contexts @() -HostToken $src
        if ($open.Count) {
            $g.Severity = 'HIGH'
            $g.Text = "No service, scheduled task, COM registration or elevation manifest was found that uses it with more rights, but the search was incomplete ($src), so one can have been missed. Only an elevated audit sees every task."
        } else {
            $late = ''
            if (@($Uses | Where-Object { @('library', 'module') -contains $_.Role }).Count) { $late = ' A program that loads it by path at run time is not seen by this search.' }
            $g.Text = "No service, scheduled task, COM registration or elevation manifest was found that uses it with more rights ($src).$late Without one, what a standard user puts there runs as whoever starts the application next, which is a boundary only when that is another user."
        }
    }
    $tok.Add("loader=$($l.Token)")
    $tok.Add("loader-class=$($l.Class)")
    $tok.Add("loader-host=$src")
    if ($g.Severity -eq 'HIGH' -and -not $g.Privileged) { $tok.Add('loader-lookup=incomplete') }
    if ($refused.Count) {
        $n = 'loader-limited'
        if ($g.Severity -eq 'LOW') { $n = 'plant-blocked' }
        $tok.Add("$n=$(ConvertTo-TcpkEvidenceText ($refused -join ','))")
    }
    if ($g.Boundary) { $tok.Add('boundary=true') }
    $g.Tokens = $tok.ToArray()
    return $g
}

# Grade of one writable item.
#   -Item    Get-TcpkAclTreeItems record
#   -Shared  the directory is in a folder that Windows opens to every user (Users\Public)
function Get-TcpkAclItemGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][hashtable]$Lookup, [switch]$Shared, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $low = [pscustomobject]@{ Severity = 'LOW'; Confidence = 'Confirmed'; Boundary = $false; Privileged = $false; HoldsCode = $false; Tokens = @(); Text = '' }
    # A link out of the tree: the loader lookup covers the tree only.
    $outside = ("$($Item.LinkTo)" -and (ConvertTo-TcpkLoaderKey $Item.Path) -ne (ConvertTo-TcpkLoaderKey $Lookup.Root))
    $more = @()
    if ($Item.LinkTo) { $more += "link-to=$(ConvertTo-TcpkEvidenceText $Item.LinkTo)" }

    if (-not $Item.Directory) {
        $role = Get-TcpkAclFileRole -Path $Item.Path -Sniff
        $g = $low
        $g.Text = 'The file is data. Nothing loads it as code, so its content decides what a change is worth, which was not read.'
        if ($role -ne 'data') {
            $u = Get-TcpkAclFileUse -Path $Item.Path -Role $role -Lookup $Lookup
            if ($outside) { $u.Complete = $false; $u.HostToken += ',link-target:not-evaluated' }
            Select-TcpkAclLoaders -Use $u
            $g = Get-TcpkAclUseGrade -Uses @($u)
        }
        $g.Tokens = @("role=$role") + $g.Tokens + $more
        $g.Text = "A standard user can overwrite this file. $($g.Text)"
        return $g
    }

    $swap = [bool](Get-TcpkStandardUserWrites -Path $Item.Path -Need 'AddFile').CanReplace
    $uses = New-Object 'System.Collections.Generic.List[object]'
    $sniffed = 0
    foreach ($f in @(Get-TcpkAclDirFiles -Item $Item -Open $Open)) {
        $role = Get-TcpkAclFileRole -Path $f
        if ($role -eq 'data') {
            $sniffed++
            if ($sniffed -le $script:TcpkAclSniffCap) { $role = Get-TcpkAclFileRole -Path $f -Sniff }
            elseif ($sniffed -eq $script:TcpkAclSniffCap + 1) { $Open.Add("files in $($Item.Path) after the first $($script:TcpkAclSniffCap) without a known extension (whether they are DLLs)") }
        }
        if ($role -eq 'data' -or (-not $swap -and @('script', 'load-config') -contains $role)) { continue }
        $u = Get-TcpkAclFileUse -Path $f -Role $role -Lookup $Lookup -Added:(-not $swap)
        if ($outside) { $u.Complete = $false; $u.HostToken += ',link-target:not-evaluated' }
        Select-TcpkAclLoaders -Use $u -Added:(-not $swap)
        $uses.Add($u)
    }
    $owner = Get-TcpkAclLocalOwner -Dir $Item.Path
    if ($owner) { $uses.Add((Get-TcpkAclFileUse -Path $Item.Path -Role 'load-config' -Lookup $Lookup)) }
    $how = 'A standard user can add files to this directory.'
    if ($swap) { $how = 'A standard user can add files to this directory and delete or replace the files in it.'; $more += 'files=replaceable' }
    $g = $low
    if ($uses.Count) {
        $g = Get-TcpkAclUseGrade -Uses $uses.ToArray()
        $rank = @('program', 'library', 'module', 'script', 'load-config')
        $role = @($rank | Where-Object { $r = $_; @($uses | Where-Object { $_.Role -eq $r }).Count })[0]
        # Files behind the grade first.
        $show = @(@($uses | Where-Object { $_.Sure.Count }) + @($uses | Where-Object { $_.Lead.Count }) + @($uses | Where-Object { $_.Role -eq $role }) | Where-Object { $_.Path -ne $Item.Path } | ForEach-Object { Get-TcpkImageLeaf -Path $_.Path } | Select-Object -Unique)
        $txt = (@($show | Select-Object -First 5 | ForEach-Object { $_ -replace '[,;|=]', '_' }) -join ',')
        if ($show.Count -gt 5) { $txt = "$txt,(+$($show.Count - 5) more)" }
        $is = @("role=$role")
        if ($show.Count) { $is += "holds=$txt" }
        if ($owner) { $is += "redirects=$(ConvertTo-TcpkEvidenceText (Get-TcpkImageLeaf -Path $owner))" }
        $g.Tokens = $is + $g.Tokens
        if ($g.Boundary) { $g.Tokens += "plant-dir=$(ConvertTo-TcpkEvidenceText $Item.Path)" }
        if (-not $swap -and $role -eq 'program') { $how = "$how Windows looks there for the DLLs of a program in it before the system directories." }
        if ($owner) { $how = "$how Because of its name, $(Get-TcpkImageLeaf -Path $owner) looks for its DLLs in it first." }
        if ($show.Count) { $how = "$how It holds $((@($show | Select-Object -First 5)) -join ', ')." }
    } else {
        $g.Text = 'No program, library or module is in it, so a file added there is not loaded as code by what was found.'
    }
    $place = $Item.Path
    if ($Item.LinkTo) { $place = $Item.LinkTo }
    $stock = Get-TcpkStockAclNote -Dir $place -Need 0x2
    if ($stock) {
        $g.Tokens += 'acl=windows-default'
        $g.Text += $stock
        if (-not $g.Privileged) { $g.Severity = 'INFO' }
    } elseif ($Shared -and -not $uses.Count) {
        $g.Tokens += 'place=users-public'
        $g.Text += ' The folder is below Users\Public, which Windows opens to every user.'
        $g.Severity = 'INFO'
    }
    $g.Tokens = @($g.Tokens) + $more
    $g.Text = "$how $($g.Text)"
    return $g
}

# The finding for one writable item. Test-TcpkInstallDirAcl and Test-TcpkFolderAcls measure the same items
# and write the same Subject, Dimension and ObsValue, so the redundancy pass of the audit keeps one.
function New-TcpkWritableItemFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleId, [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string[]]$Grants, [Parameter(Mandatory)]$Grade
    )
    $kind = 'file'
    if ($Item.Directory) { $kind = 'dir' }
    $basis = 'Measured'
    if ($Grade.Confidence -ne 'Confirmed') { $basis = 'Inferred' }
    New-TcpkFinding -Module 'os' -RuleId $RuleId -Severity $Grade.Severity -Confidence $Grade.Confidence `
        -Title $Title -File $Item.Path -Evidence (@(@("item=$kind") + $Grants + @($Grade.Tokens)) -join '; ') `
        -Description $Grade.Text -Cwe @('CWE-732', 'CWE-276') `
        -Fix 'Remove the write access of standard users from the item and let it inherit the permissions of Program Files. Keep data the application writes in a directory of its own that holds no code.' `
        -AttributionBasis 'established-footprint' -Subject $Item.Path -Dimension 'install-tree-write' `
        -ObsValue "$kind $($Grants -join ', ')" -Basis $basis
}

# Names of items whose permissions were not read, for the closing record. A tree nobody may read can have
# thousands of them.
function Add-TcpkAclUnread {
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Open, [AllowNull()][AllowEmptyCollection()][string[]]$Paths)
    $all = @($Paths | Where-Object { $_ })
    foreach ($p in @($all | Select-Object -First 15)) { $Open.Add("permissions of $p") }
    if ($all.Count -le 15) { return }
    $Open.Add("permissions of $($all.Count - 15) more items")
    foreach ($p in $all) { Write-Verbose "permissions not read: $p" }
}

# The closing record of the tree checks: what was not measured. The same record from each of them, so a
# report has it once.
function New-TcpkAclOpenFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Open, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Caller)
    $o = Get-TcpkOpenItemFields -Open $Open -Caller $Caller
    if (-not $o) { return }
    New-TcpkFinding -Module 'os' -RuleId 'acl.not-evaluated' @o `
        -Title 'Permissions of the application files: not everything could be measured' -File $Root `
        -Description 'Whether a standard user can write these items of the installed application is not known. That is not a clean result. The files of a package that was unpacked for the scan carry the permissions of the copy, which say nothing about the installation. Install the application and run the check elevated with its install directory.' `
        -AttributionBasis 'established-footprint' -Subject $Root -Dimension 'install-tree-acl-coverage'
}
