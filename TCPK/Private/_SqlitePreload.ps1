#requires -Version 5.1
# Where System.Data.SQLite looks for its native library (Test-TcpkManagedNativeLoad). The provider does
# not leave that to the P/Invoke search: before the first call it looks through folders of its own and
# loads the first SQLite.Interop.dll it finds by full path.
#
# PROVIDER FACTS. They come from the source and the documentation of the provider, not from Windows, and
# were not traced here. So nothing in this file is Confirmed or carries boundary=true.
#   Directories, in order: PreLoadSQLite_BaseDirectory when it is set, the directory of the assembly, the
#   base directory of the application. In each of them, in order:
#     64-bit process   AMD64\   x64\   runtimes\win-x64\native\
#     32-bit process   x86\     Win32\ runtimes\win-x86\native\
#   The packages ship x64\ and x86\. So a 64-bit process asks for AMD64\SQLite.Interop.dll first, and that
#   folder normally does not exist.
#   That is the order since 1.0.119. Up to 1.0.118 PreLoadSQLite_BaseDirectory comes last: it is used only
#   when the two other directories hold no copy. There is no runtimes\ folder in that search.
#   A library in one of the directories itself ends the search of the provider when a folder below that
#   directory holds one too: the P/Invoke search then takes it.
#   A setting is an environment variable, else an appSettings key in System.Data.SQLite.dll.config in the
#   base directory of the application, else beside the assembly. No_PreLoadSQLite (any value) turns the
#   search off. PreLoadSQLite_ProcessorArchitecture replaces the first folder name.
#
# SCOPE. A folder of the target that takes files from a standard user, and a shipped copy that can be
# replaced, are findings of the install directory check. Two things are not:
#   architecture-folder  the missing folder can be created in a directory that takes new folders, but no
#                        new files, from a standard user
#   base-directory       PreLoadSQLite_BaseDirectory leads outside the target

$script:TcpkSqliteNames = @('No_PreLoadSQLite', 'PreLoadSQLite_BaseDirectory', 'PreLoadSQLite_ProcessorArchitecture')

# The interop library a provider assembly declares, or '' when the file is no provider that preloads: the
# declaration is in the metadata, and the setting name is a string in the code of the versions that search.
function Get-TcpkSqliteInterop {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $lib = @(Get-TcpkPInvokeImportVerdicts -DllPath $Path | Where-Object { $_.Kind -eq 'import' -and "$($_.Module)" -match '^sqlite\.interop(?:\.[\w.]+)?$' } | Select-Object -First 1)
    if (-not $lib.Count) { return '' }
    $hit = Find-TcpkByteMatches -Path $Path -Query 'PreLoadSQLite_BaseDirectory' -Kind 'utf16le' -MaxMatches 1
    if (-not @($hit.Matches).Count) { Write-Verbose "sqlite preload: $Path has no PreLoadSQLite_BaseDirectory setting"; return '' }
    $stem = ConvertTo-TcpkDllStem -Name "$($lib[0].Module)"
    if ($stem -eq 'sqlite.interop.dll') { return 'SQLite.Interop.dll' }        # the reader returns lower case
    return $stem
}

# The order in which a provider searches, from the methods it has: since 1.0.119 GetBaseDirectory takes an
# argument and there is a GetRuntimeName. Known is $false when the methods were not found.
function Get-TcpkSqliteSearchOrder {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Known = $false; BaseFirst = $true; Runtimes = $true }
    $mod = $null
    try {
        $mod = [Mono.Cecil.ModuleDefinition]::ReadModule($Path)
        $type = @($mod.GetTypes() | Where-Object { $_.Name -eq 'UnsafeNativeMethods' -and @($_.Methods | Where-Object { $_.Name -eq 'GetBaseDirectory' }).Count }) | Select-Object -First 1
        if ($type) {
            $res.Known = $true
            $res.BaseFirst = (@($type.Methods | Where-Object { $_.Name -eq 'GetBaseDirectory' -and $_.Parameters.Count }).Count -gt 0)
            $res.Runtimes = (@($type.Methods | Where-Object { $_.Name -eq 'GetRuntimeName' }).Count -gt 0)
        }
    } catch { Write-Verbose "sqlite preload: the methods of $Path were not read ($($_.Exception.Message))" } finally { if ($mod) { $mod.Dispose() } }
    return $res
}

# The settings one process sees. Returns name -> @{ Value; Source; Dir (of the configuration file) }.
function Get-TcpkSqliteSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$ProviderPath, [AllowEmptyString()][string]$BaseDir, [AllowNull()]$LoaderEnv, [AllowEmptyCollection()][object[]]$Scripts = @())
    $set = @{}
    $dirs = @(@($BaseDir, (Get-TcpkManagedDir $ProviderPath)) | Where-Object { $_ } | Select-Object -Unique)
    foreach ($d in $dirs) {
        $cfg = [System.IO.Path]::Combine($d, "$([System.IO.Path]::GetFileName($ProviderPath)).config")
        if (-not [System.IO.File]::Exists($cfg)) { continue }
        $x = Read-TcpkXmlFile -Path $cfg
        if (-not $x.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "$cfg was not read ($($x.Error))"; break }
        foreach ($n in $x.Doc.SelectNodes("/*[local-name()='configuration']/*[local-name()='appSettings']/*[local-name()='add']")) {
            $k = Get-TcpkXmlAttribute -Node $n -Name 'key'
            if ($script:TcpkSqliteNames -ccontains $k -and -not $set.ContainsKey($k)) { $set[$k] = [pscustomobject]@{ Value = (Get-TcpkXmlAttribute -Node $n -Name 'value'); Source = $cfg; Dir = $d } }
        }
        break          # the first file that exists is the only one read
    }
    foreach ($a in $Scripts) {
        if ("$($a.Scope)" -ne 'process') { continue }
        if ($a.Computed) { Add-TcpkDotnetSkip -Run $Run -Text "$($a.Name) in $($a.File) is worked out when the script runs"; continue }
        $set["$($a.Name)"] = [pscustomobject]@{ Value = "$($a.Resolved)"; Source = "$($a.File):$($a.Line)"; Dir = '' }
    }
    foreach ($name in $script:TcpkSqliteNames) {
        $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name $name
        if ($v -and "$($v.Value)") { $set[$name] = [pscustomobject]@{ Value = "$($v.Value)"; Source = "$($v.Origin)"; Dir = '' } }
    }
    return $set
}

# PreLoadSQLite_BaseDirectory as a local directory, or '' (named in the run) when it is not one.
function Resolve-TcpkSqliteBaseDir {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$Setting, [Parameter(Mandatory)][string]$ProviderPath, [string]$Identity = 'system', [string]$Bitness = '64', [AllowNull()]$LoaderEnv)
    $t = "$($Setting.Value)".Trim()
    if (-not $t) { return '' }
    $t = [regex]::Replace($t, '(?i)%PreLoadSQLite_AssemblyDirectory%', (Get-TcpkManagedDir $ProviderPath).Replace('$', '$$'))
    if ($Setting.Dir) { $t = [regex]::Replace($t, '(?i)%PreLoadSQLite_XmlConfigDirectory%', "$($Setting.Dir)".Replace('$', '$$')) }
    $what = "PreLoadSQLite_BaseDirectory '$($Setting.Value)' ($($Setting.Source))"
    if ($t.Contains('%')) {
        $x = Expand-TcpkLoaderEnvString -Value $t -Identity $Identity -Bitness $Bitness -LoaderEnv $LoaderEnv
        if (-not $x.Complete) { Add-TcpkDotnetSkip -Run $Run -Text "$what names $(@($x.Unresolved) -join ', '), which is not known for that account"; return '' }
        $t = "$($x.Value)"
    }
    $loc = Get-TcpkPathLocality -Path $t
    if ($loc.IsNetwork) { Add-TcpkDotnetSkip -Run $Run -Text "$what is on a share, which is not opened"; return '' }
    if (@('local', 'missing-drive') -notcontains "$($loc.Class)") { Add-TcpkDotnetSkip -Run $Run -Text "$what depends on the current directory of the process"; return '' }
    $dir = "$($loc.Normalized)".TrimEnd('\')
    $far = Get-TcpkServiceDllRemoteLink -Path $dir
    if ($far) { Add-TcpkDotnetSkip -Run $Run -Text "$what leads to a share ($($far.Path)), which is not opened"; return '' }
    return $dir
}

# The search of one process, and the slot a standard user can fill. $null when there is none of the two
# kinds above. Returns @{ Via; File; Dir; Grants; Source; Grade; Image; Open }.
function Resolve-TcpkSqlitePreload {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][string]$ProviderPath, [Parameter(Mandatory)][string]$Library, [AllowNull()]$ManagedHost, [Parameter(Mandatory)]$Loader, [AllowEmptyCollection()][object[]]$Scripts = @(), [string]$Bitness = '64')
    $base = ''
    $image = ''
    if ($ManagedHost) { $base = "$($ManagedHost.Base)"; $image = "$($ManagedHost.Image)" }
    $svc = @($Loader.Contexts | Where-Object { $_ -and $_.Kind -eq 'service' } | Select-Object -First 1)
    $name = ''
    if ($svc.Count) { $name = "$($svc[0].Name)" }
    $env1 = Get-TcpkLoaderEnvironment -ServiceName $name -IncludeMachine
    if (-not $env1.Ok) { Add-TcpkDotnetSkip -Run $Map.Run -Text "the environment of $(Get-TcpkWinPathLeaf $image) was not read" }
    $use = @($Scripts)
    if ($svc.Count) { $use = @() }        # the service manager starts the program, not a script of the target
    $set = Get-TcpkSqliteSettings -Run $Map.Run -ProviderPath $ProviderPath -BaseDir $base -LoaderEnv $env1 -Scripts $use
    if ($set.ContainsKey('No_PreLoadSQLite')) { Write-Verbose "sqlite preload: turned off by $($set['No_PreLoadSQLite'].Source)"; return $null }

    $order = Get-TcpkSqliteSearchOrder -Path $ProviderPath
    $subs = @('AMD64', 'x64', 'runtimes\win-x64\native')
    if ($Bitness -eq '32') { $subs = @('x86', 'Win32', 'runtimes\win-x86\native') }
    if (-not $order.Runtimes) { $subs = @($subs[0], $subs[1]) }
    if ($set.ContainsKey('PreLoadSQLite_ProcessorArchitecture')) {
        $a = "$($set['PreLoadSQLite_ProcessorArchitecture'].Value)"
        if ($a -notmatch '^\w{1,20}$') { Add-TcpkDotnetSkip -Run $Map.Run -Text "PreLoadSQLite_ProcessorArchitecture '$a' is no folder name"; return $null }
        $subs[0] = $a
    }
    $far = ''
    $identity = 'current-user'
    if ($Loader.Privileged) { $identity = "$($Loader.Class)" }
    if ($set.ContainsKey('PreLoadSQLite_BaseDirectory')) {
        $far = Resolve-TcpkSqliteBaseDir -Run $Map.Run -Setting $set['PreLoadSQLite_BaseDirectory'] -ProviderPath $ProviderPath -Identity $identity -Bitness $Bitness -LoaderEnv $env1
        if (-not $far -and "$($set['PreLoadSQLite_BaseDirectory'].Value)") { return $null }      # what it holds is not known, so nothing after it is
    }
    $root = ConvertTo-TcpkLoaderKey $Map.Root
    $dirs = @($far, (Get-TcpkManagedDir $ProviderPath), $base)
    if (-not $order.BaseFirst) { $dirs = @((Get-TcpkManagedDir $ProviderPath), $base, $far) }
    $slots = @()
    foreach ($d in @($dirs | Where-Object { $_ } | Select-Object -Unique)) {
        $below = @(foreach ($s in $subs) { Join-TcpkDotnetPath -Base $d -Rel "$s\$Library" })
        if (Test-TcpkLoadPointFile (Join-TcpkDotnetPath -Base $d -Rel $Library)) {
            # What is below this directory is not loaded by the provider, whoever puts it there.
            if (@($below | Where-Object { Test-TcpkLoadPointFile $_ }).Count) { break }
            continue
        }
        $slots += $below
    }
    $r = Resolve-TcpkAssemblySlotRisk -Slots $slots
    if ($r.State -eq 'not-read') { Add-TcpkDotnetSkip -Run $Map.Run -Text "the permissions of $(@($r.Unread) -join ', ') were not read"; return $null }
    if ($r.State -ne 'missing' -and $r.State -ne 'replaceable') { return $null }
    $fk = ConvertTo-TcpkLoaderKey $r.File
    $inside = $fk.StartsWith("$root\", [System.StringComparison]::OrdinalIgnoreCase)
    if ($inside) {
        # Only the folder that has to be created first, in a directory that takes no files.
        if ($r.State -ne 'missing' -or (ConvertTo-TcpkLoaderKey (Get-TcpkManagedDir $r.File)) -eq (ConvertTo-TcpkLoaderKey $r.Dir)) { return $null }
        $w = Get-TcpkDllLoadDirWritable -Dir $r.Dir
        if ($w.Writable) { Write-Verbose "sqlite preload: $($r.Dir) takes files from a standard user, left to the install directory check"; return $null }
    }
    $via = 'architecture-folder'; $src = 'default search'
    if (-not $inside) { $via = 'base-directory'; $src = $set['PreLoadSQLite_BaseDirectory'].Source }
    $need = @('services', 'tasks', 'service-dlls', 'com')
    if ($Loader.PSObject.Properties['Need']) { $need = @($Loader.Need) }
    $asked = [pscustomobject]@{ Contexts = $Loader.Contexts; Class = $Loader.Class; Privileged = $Loader.Privileged; Token = $Loader.Token; HostToken = $Loader.HostToken; Need = $need }
    $g = Get-TcpkDotnetGrade -Loader $asked -Sure $false -Exists $true -PlantDir (Get-TcpkManagedDir $r.File)
    $open = @('that the provider searches in the order of its source')
    if (-not $order.Known) { $open = @('that this version of the provider searches in the order of the current one') }
    if (-not $ManagedHost) { $open += 'which program loads the provider' }
    elseif ($ManagedHost.Link -ne 'references') { $open += "whether $(Get-TcpkWinPathLeaf $image) loads the provider (no reference leads to it)" }
    if (-not $svc.Count -and @($Scripts).Count -and $via -eq 'base-directory' -and $src -notlike '*.config') { $open += "whether the program is started by $src" }
    [pscustomobject]@{ Via = $via; File = $r.File; Dir = $r.Dir; State = $r.State; Grants = @($r.Grants); Source = $src; Grade = $g; Image = $image; Open = $open }
}

# Findings for every System.Data.SQLite.dll of the target. Windows only: the permissions decide.
function Get-TcpkSqlitePreloadFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Providers)
    if (-not $Map.OnWindows) { return }
    $scripts = $null
    $best = [ordered]@{}
    foreach ($p in $Providers) {
        if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Map.Run -Text "time ran out before $p was looked at"; break }
        $lib = Get-TcpkSqliteInterop -Path $p
        if (-not $lib) { continue }
        if ($null -eq $scripts) { $scripts = @(Get-TcpkTreeLauncherEnv -Root $Map.Root -Names $script:TcpkSqliteNames) }
        $unit = Get-TcpkManagedUnit -Map $Map -File $p
        foreach ($j in $unit.Judge) {
            $h = $j.Item
            $loader = $null
            if ($h) { $loader = $h.Loader }
            if ($null -eq $loader) { $loader = Get-TcpkImporterLoaderContext -ImporterPath $p -Root $Map.Root -IncludeUnverified }
            $bits = '64'
            if ($unit.Bitness -eq '32' -or ($h -and $h.Bitness -eq '32')) { $bits = '32' }
            $hit = Resolve-TcpkSqlitePreload -Map $Map -ProviderPath $p -Library $lib -ManagedHost $h -Loader $loader -Scripts $scripts -Bitness $bits
            if (-not $hit) { continue }
            $k = ConvertTo-TcpkLoaderKey $hit.File
            if (-not $best.Contains($k) -or $hit.Grade.Rank -gt $best[$k].Hit.Grade.Rank) { $best[$k] = [pscustomobject]@{ Hit = $hit; Provider = $p } }
        }
    }
    foreach ($b in $best.Values) { New-TcpkSqlitePreloadFinding -Hit $b.Hit -Provider $b.Provider }
}

function New-TcpkSqlitePreloadFinding {
    param([Parameter(Mandatory)]$Hit, [Parameter(Mandatory)][string]$Provider)
    $leaf = Get-TcpkWinPathLeaf $Hit.File
    $how = "PreLoadSQLite_BaseDirectory sends the search to a directory outside the target, where a standard user decides over the file ($($Hit.Source))."
    $fix = 'Remove PreLoadSQLite_BaseDirectory, or point it to a directory that only administrators can write.'
    if ($Hit.Via -eq 'architecture-folder') {
        $how = "The folder $(Get-TcpkWinPathLeaf (Get-TcpkManagedDir $Hit.File)) does not exist, it is looked into before the folder the library ships in, and a standard user can create it in $($Hit.Dir). That directory takes no new files from a standard user, so it does not look writable."
        $fix = 'Take the right to create folders (AppendData) in the application directory from standard users. Until then, ship the library in the folder that is searched first too.'
    }
    New-TcpkFinding -Module 'static' -RuleId 'pinvoke.sqlite-preload-plantable' -Severity $Hit.Grade.Severity -Confidence 'Inferred' `
        -Title "A standard user can supply the native SQLite library: $($Hit.File)" -File $Provider `
        -Evidence ("via=$($Hit.Via); file=$(ConvertTo-TcpkEvidenceText $Hit.File); state=$($Hit.State); source=$(ConvertTo-TcpkEvidenceText $Hit.Source); grants: $(@($Hit.Grants) -join ', '); item=dir; " +
            "app-image=$(ConvertTo-TcpkEvidenceText $Hit.Image); $(@($Hit.Grade.Evidence) -join '; '); open=$(ConvertTo-TcpkEvidenceText (@($Hit.Open) -join ', ') -Max 300)") `
        -AttributionBasis 'established-code' -Subject $Hit.File -Dimension 'sqlite-preload' -ObsValue $Hit.Via -Cwe @('CWE-427') `
        -Description ("System.Data.SQLite looks for $leaf in folders of its own before the P/Invoke search and loads the first one by full path. $how $($Hit.Grade.Note) " +
            "The order of the folders comes from the source of the provider and was not traced here. Not established: $(@($Hit.Open) -join '; ').") -Fix $fix
}
