#requires -Version 5.1
# DotLocal redirection: what a file or folder named <program>.local does to the DLL loads of that
# program, whether a standard user can decide what is in it, and the findings about both. The check
# is Test-TcpkDotLocalRedirection.
#
# DOCUMENTED (dynamic-link library redirection of the platform)
#   * The name is the program name with its extension: app.exe.local beside app.exe. It is keyed on
#     the program of the process, so <library>.dll.local does nothing.
#   * FILE of that name: a DLL the program loads is tried in the program folder first, also when
#     the program asks for it by full path. The content of the file is not read.
#   * FOLDER of that name: a DLL that is in the folder is loaded from there first.
#   * A KnownDLL is not redirected.
#   * A program with an application manifest ignores both forms, unless DevOverrideEnable=1 is set
#     under Image File Execution Options on that machine.
#   * Creating a folder takes FILE_ADD_SUBDIRECTORY on its parent, not FILE_ADD_FILE. Who creates it
#     owns it.
# OBSERVED BY OTHERS, not documented and not verified here
#   * When the manifest of the program names a side-by-side assembly, Windows looks for the folder of
#     that assembly in <program>.local\ before WinSxS, with default settings. A manifest therefore
#     does not make the folder form inert. Everything that rests on this is a lead.
# NOT KNOWN
#   * whether a load limited by DependentLoadFlags is redirected
#   * whether the mscoree.dll of a managed program is
#
# DevOverrideEnable is read on the scan host. It says nothing about the hosts the product is
# installed on, so it is written to the evidence and decides nothing.

# How many DLLs, and how many folders, inside one <program>.local have their ACL read.
$script:TcpkDotLocalEntryCap = 200

# The manifest that decides how a program treats <program>.local.
# Returns { State; Source; Assemblies; Info }:
#   State   none           the program was read and has no manifest: plain redirection applies
#           dependency     its manifest names side-by-side assemblies (Assemblies)
#           no-dependency  it has a manifest that names none: plain redirection is switched off
#           unread         not established
#   Source  none | embedded | sidecar | embedded-id-<n> | not-read
#   Info    the Read-TcpkPe record, $null when the program was not read
# An embedded manifest wins over <program>.manifest (documented).
function Get-TcpkDotLocalManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ State = 'unread'; Source = 'not-read'; Assemblies = @(); Info = $null }
    $res.Info = Read-TcpkPe -Path $Path
    if (-not $res.Info) { return $res }
    $text = ''
    $m = Get-TcpkPeManifestXml -Path $Path -ResourceId 1
    if ($m) {
        $res.Source = 'embedded'
        $text = "$($m.Text)"
    } elseif ([System.IO.File]::Exists("$Path.manifest")) {
        $res.Source = 'sidecar'
        try {
            $fi = New-Object System.IO.FileInfo("$Path.manifest")
            if ($fi.Length -le 1048576) { $text = [System.IO.File]::ReadAllText($fi.FullName) }
        } catch { Write-Verbose "Get-TcpkDotLocalManifest: '$Path.manifest' not read: $($_.Exception.Message)" }
    } else {
        # A manifest under another id: which one Windows takes for the process is not established.
        $other = Get-TcpkPeManifestXml -Path $Path
        if ($other) { $res.Source = "embedded-id-$($other.ResourceId)"; return $res }
        $res.Source = 'none'
        $res.State = 'none'
        return $res
    }
    if ([string]::IsNullOrWhiteSpace($text)) { return $res }
    $names = Get-TcpkManifestDependentNames -Text $text
    $res.Assemblies = @($names | Where-Object { $_ } | Select-Object -Unique)
    $res.State = 'no-dependency'
    if ($res.Assemblies.Count) { $res.State = 'dependency' }
    return $res
}

# DLL names in the import table that plain redirection applies to. Returns { Names; Source }, Source
# being where the KnownDLL list came from. Delay imports are left out: they may never be loaded.
function Get-TcpkDotLocalNames {
    [CmdletBinding()]
    param([AllowNull()]$Info)
    if (-not $Info) { return [pscustomobject]@{ Names = @(); Source = '' } }
    $bits = '64'
    if (-not $Info.IsPE32Plus) { $bits = '32' }
    $known = Get-TcpkKnownDllSet -Bitness $bits
    $names = @(foreach ($i in @($Info.Imports)) {
        if ([string]::IsNullOrWhiteSpace("$i") -or (Test-TcpkIsApiSetName -Name "$i")) { continue }
        $stem = ConvertTo-TcpkDllStem -Name "$i"
        if (-not $stem -or $stem -eq 'mscoree.dll' -or $known.Set.Contains($stem)) { continue }
        $stem
    })
    return [pscustomobject]@{ Names = @($names | Select-Object -Unique); Source = "$($known.Source)" }
}

# DevOverrideEnable on the scan host: its value, absent, not-read or not-evaluated (not Windows).
function Get-TcpkDevOverrideState {
    [CmdletBinding()]
    param()
    if (-not (Test-TcpkDllResolveOnWindows)) { return 'not-evaluated' }
    $r = Get-TcpkRegValueRaw -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -Name 'DevOverrideEnable'
    if (-not $r.Ok) { return 'not-read' }
    if (-not $r.Found) { return 'absent' }
    return (ConvertTo-TcpkEvidenceText -Text "$($r.Value)" -Max 20)
}

# Who runs this program: the Get-TcpkImporterLoaderContext record without per-user services, plus
# Sure. A per-user service (Type bit 0x40) runs with the token of the user who logs on, so it is no
# other account. Sure=$false: nothing that gives the strongest class was fully established (the Type
# of the service was not read, or the context says itself that its account is not certain).
# HostToken ends in ',programs:cut' when the time budget ran out during the lookup and nothing was
# found: the list of programs can be short, and the lookup then does not count as complete.
function Get-TcpkDotLocalLoader {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Root)
    $ldr = Get-TcpkImporterLoaderContext -ImporterPath $Path -Root $Root -IncludeUnverified
    $keep = New-Object 'System.Collections.Generic.List[object]'
    $sure = New-Object 'System.Collections.Generic.List[object]'
    foreach ($c in @($ldr.Contexts)) {
        if (-not $c) { continue }
        $ok = (-not "$($c.Unsure)")
        if ($c.Kind -eq 'service') {
            $t = Get-TcpkRegValueRaw -Key "HKLM\SYSTEM\CurrentControlSet\Services\$($c.Name)" -Name 'Type'
            if (-not $t.Ok -or -not $t.Found) { $ok = $false }
            elseif (([int]$t.Value -band 0x40) -ne 0) {
                Write-Verbose "Get-TcpkDotLocalLoader: '$($c.Name)' is a per-user service, not counted for '$Path'"
                continue
            }
        }
        $keep.Add($c)
        if ($ok) { $sure.Add($c) }
    }
    $sum = Get-TcpkLoaderContextSummary -Contexts $keep.ToArray()
    $hostToken = "$($ldr.HostToken)"
    if (-not $keep.Count -and (Test-TcpkCheckBudgetExpired)) { $hostToken += ',programs:cut' }
    [pscustomobject]@{
        Contexts = $keep.ToArray(); Class = $sum.Class; Privileged = ($sum.Class -ne 'none-found'); Token = $sum.Token; HostToken = $hostToken
        Sure = (@($sure | Where-Object { $_.Class -eq $sum.Class }).Count -gt 0)
    }
}

# Is this folder the root of a drive? A function of its own so tests can supply the answer.
function Test-TcpkDotLocalDriveRoot {
    param([Parameter(Mandatory)][string]$Path)
    return ("$([System.IO.Path]::GetPathRoot($Path))".TrimEnd('\', '/') -eq $Path.TrimEnd('\', '/'))
}

# What standard users may add to a program folder: { Ok; AddFile; AddFolder }, grants as text.
function Get-TcpkDotLocalFolderAccess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $sub = Get-TcpkStandardUserWrites -Path $Path -Need 'AddSubdirectory'
    $add = Get-TcpkStandardUserWrites -Path $Path -Need 'AddFile'
    return [pscustomobject]@{ Ok = ($sub.Ok -and $add.Ok); AddFile = @($add.Grants | Where-Object { $_ }); AddFolder = @($sub.Grants | Where-Object { $_ }) }
}

# An existing <program>.local: { Form; Modules; Writable }.
#   Form      file | dir | link. A link is not followed: its target can be on a share
#   Modules   names of the DLLs and folders in it
#   Writable  who may add a file where the redirection points, the folder itself or, for a file, the
#             program folder: grants as text, none, not-read, or not-evaluated without -Judge
function Get-TcpkDotLocalState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Item,
        [Parameter(Mandatory)][string]$ProgramDir,
        [bool]$Judge = $true,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    $res = [pscustomobject]@{ Form = 'file'; Modules = @(); Writable = 'not-evaluated' }
    if (Test-TcpkIsReparse $Item) {
        $res.Form = 'link'
        if ($Judge) { $res.Writable = 'not-read'; $Unread.Add("$($Item.FullName) (a link, not followed)") }
        return $res
    }
    $target = $ProgramDir
    if ($Item.PSIsContainer) {
        $res.Form = 'dir'
        $target = $Item.FullName
        try { $res.Modules = @(Get-ChildItem -LiteralPath $target -Force -ErrorAction Stop | Where-Object { $_.Extension -ieq '.dll' -or $_.PSIsContainer } | ForEach-Object { $_.Name }) }
        catch { $Unread.Add("$target (content)") }
    }
    if (-not $Judge) { return $res }
    $w = Get-TcpkStandardUserWrites -Path $target -Need 'AddFile'
    if ($w.Grants.Count) { $res.Writable = ConvertTo-TcpkEvidenceText (@($w.Grants) -join ', ') }
    elseif ($w.Ok) { $res.Writable = 'none' }
    else { $res.Writable = 'not-read'; $Unread.Add("$target (ACL)") }
    return $res
}

# How a standard user decides what one existing folder gives the loader. Writes one record per way
# { How; Item; Object; Grants; Names; Reported }:
#   How       add      a new file in the folder
#             replace  other content for a DLL that is in it
#   Object    the folder or file whose ACL says so
#   Names     those of -Names it reaches. A name that is there already is out of reach for 'add'
#             unless its file can be removed
#   Reported  $true: the checks for writable folders and files already list Object
# What could not be read is added to -Unread.
function Get-TcpkDotLocalPlaceRoute {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Dir,
        [AllowEmptyCollection()][string[]]$Names = @(),
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    $dlls = @()
    # An imported module can have another extension, such as winspool.drv.
    try {
        $dlls = @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop | Where-Object { -not $_.PSIsContainer -and ($_.Extension -ieq '.dll' -or $Names -contains $_.Name) })
    } catch { $Unread.Add("$Dir (content)") }
    $w = Get-TcpkStandardUserWrites -Path $Dir -Need 'AddFile'
    if (-not $w.Ok) { $Unread.Add("$Dir (ACL)") }
    if ($w.Grants.Count) {
        $there = @($dlls | ForEach-Object { $_.Name })
        if ($w.CanReplace) { $there = @() }
        [pscustomobject]@{ How = 'add'; Item = 'dir'; Object = $Dir; Grants = @($w.Grants); Reported = $true; Names = @($Names | Where-Object { $there -notcontains $_ }) }
    }
    # The imported ones first, so the cap does not cut them off.
    $n = 0
    foreach ($f in @(@($dlls | Where-Object { $Names -contains $_.Name }) + @($dlls | Where-Object { $Names -notcontains $_.Name }))) {
        $n++
        if ($n -gt $script:TcpkDotLocalEntryCap) { $Unread.Add("$Dir (only $($script:TcpkDotLocalEntryCap) of $($dlls.Count) DLLs)"); break }
        $r = Get-TcpkFileReplaceGrants -Path $f.FullName
        $g = @(@($r.Overwrite) + @($r.Swap) | Where-Object { $_ })
        if ($g.Count) {
            [pscustomobject]@{ How = 'replace'; Item = 'file'; Object = $f.FullName; Grants = $g; Reported = $true; Names = @($Names | Where-Object { $_ -eq $f.Name }) }
        } elseif (-not $r.Ok) { $Unread.Add("$($f.FullName) (ACL)") }
    }
}

# The same for an existing <program>.local folder, in the form the manifest of the program allows.
#   none        plain redirection: the DLLs that are directly in the folder
#   dependency  side-by-side: the DLLs in the assembly folders below it. One more way: add-folder, a
#               new assembly folder. It takes the right to add a folder only, which no other check
#               lists when the right to add a file is missing.
# Returns one record of Get-TcpkDotLocalPlaceRoute, one that reaches an imported name if there is
# one, or nothing.
function Get-TcpkDotLocalFolderRoute {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('none', 'dependency')][string]$State,
        [AllowEmptyCollection()][string[]]$Names = @(),
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread
    )
    if ($State -eq 'none') {
        $all = @(Get-TcpkDotLocalPlaceRoute -Dir $Path -Names $Names -Unread $Unread)
        $hit = @($all | Where-Object { $_.Names.Count })
        if ($hit.Count) { return $hit[0] }
        if ($all.Count) { return $all[0] }
        return
    }
    $w = Get-TcpkDotLocalFolderAccess -Path $Path
    if (-not $w.Ok) { $Unread.Add("$Path (ACL)") }
    if ($w.AddFolder.Count) {
        return [pscustomobject]@{ How = 'add-folder'; Item = 'dir'; Object = $Path; Grants = $w.AddFolder; Reported = ($w.AddFile.Count -gt 0); Names = @() }
    }
    $dirs = @()
    try { $dirs = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop | Where-Object { $_.PSIsContainer -and -not (Test-TcpkIsReparse $_) }) }
    catch { $Unread.Add("$Path (content)") }
    $n = 0
    foreach ($d in $dirs) {
        $n++
        if ($n -gt $script:TcpkDotLocalEntryCap) { $Unread.Add("$Path (only $($script:TcpkDotLocalEntryCap) of $($dirs.Count) folders)"); break }
        $all = @(Get-TcpkDotLocalPlaceRoute -Dir $d.FullName -Unread $Unread)
        if ($all.Count) { return $all[0] }
    }
}

# The programs of the target and every <name>.local item in its tree. Returns { Programs; Locals }:
# Programs full paths, Locals lower-case full path -> item. One walk for both. Windows compares the
# names without case.
function Get-TcpkDotLocalItems {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Unread)
    $programs = New-Object 'System.Collections.Generic.List[string]'
    $locals = @{}
    $res = [pscustomobject]@{ Programs = $programs; Locals = $locals }
    if (-not $Item.PSIsContainer) {
        if ($script:TcpkProcessImageExts -notcontains $Item.Extension) { return $res }
        $programs.Add($Item.FullName)
        foreach ($x in @(Get-ChildItem -LiteralPath $Item.DirectoryName -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq "$($Item.Name).local" })) {
            $locals[$x.FullName.ToLowerInvariant()] = $x
        }
        return $res
    }
    foreach ($x in (Get-TcpkChildItemSafe -Path $Item.FullName)) {
        if (Test-TcpkCheckBudgetExpired) {
            $Unread.Add("time budget used up while listing $($Item.FullName)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($Item.FullName) (DotLocal, after $($programs.Count) program(s))"
            break
        }
        if ($x.Extension -ieq '.local') { $locals[$x.FullName.ToLowerInvariant()] = $x }
        elseif (-not $x.PSIsContainer -and $script:TcpkProcessImageExts -contains $x.Extension) { $programs.Add($x.FullName) }
    }
    return $res
}

# Evidence tokens both findings share: the manifest, the host setting and who runs the program.
function Get-TcpkDotLocalTokens {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)
    "manifest=$($Record.Manifest.Source)"
    if ($Record.Manifest.Assemblies.Count) { "side-by-side=$(ConvertTo-TcpkEvidenceText (@($Record.Manifest.Assemblies) -join ','))" }
    "devoverride=$($Record.DevOverride)"
    "loader=$($Record.Loader.Token)"
    "loader-class=$($Record.Loader.Class)"
    "loader-host=$($Record.Loader.HostToken)"
}

# dllredirect.dotlocal: a redirection is present. Inventory, whatever the permissions are.
function New-TcpkDotLocalPresence {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [bool]$Tied = $true)
    $leaf = [System.IO.Path]::GetFileName($Record.Path)
    $what = switch ($Record.Form) {
        'file' { "The file $leaf.local asks Windows to try the folder of $leaf first for every DLL that is not a KnownDLL, also when the program loads it by full path." }
        'dir'  { "The folder $leaf.local asks Windows to load a DLL that is in it from there, before the folder of $leaf and the system folder. KnownDLLs are not redirected." }
        default { "$leaf.local is a link. It was not followed, so whether it leads to a file or a folder and who can write there is not established." }
    }
    $effect = switch ($Record.Manifest.State) {
        'none' { 'The program has no application manifest, so the redirection is in effect.' }
        'no-dependency' { 'The program has an application manifest, and Windows then ignores the redirection unless DevOverrideEnable=1 is set on the machine.' }
        'dependency' {
            $t = 'The program has an application manifest, and Windows then ignores redirection of plain DLL names unless DevOverrideEnable=1 is set on the machine.'
            if ($Record.Form -ne 'file') { $t += ' The manifest names a side-by-side assembly. Others have observed that Windows looks for the folder of such an assembly in the .local folder before WinSxS, with default settings. That is not documented and was not verified here.' }
            $t
        }
        default { 'The manifest of the program could not be read, so whether the redirection is in effect is not established.' }
    }
    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("form=$($Record.Form)")
    $ev.Add("image=$(ConvertTo-TcpkEvidenceText $Record.Path -Max 1000)")
    if ($Record.Modules.Count) {
        $m = @($Record.Modules | Select-Object -First 10) -join ','
        if ($Record.Modules.Count -gt 10) { $m = "$m (+$($Record.Modules.Count - 10) more)" }
        $ev.Add("content=$(ConvertTo-TcpkEvidenceText $m)")
    }
    $ev.Add("redirect-dir-writable=$($Record.Writable)")
    foreach ($t in @(Get-TcpkDotLocalTokens -Record $Record)) { $ev.Add($t) }
    $basis = 'established-footprint'
    if (-not $Tied) { $basis = 'unproven' }
    New-TcpkFinding -Module 'static' -RuleId 'dllredirect.dotlocal' -Severity 'INFO' -Confidence 'Confirmed' `
        -Title "DotLocal redirection present for $leaf ($($Record.Form))" `
        -File "$($Record.Path).local" -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427') `
        -Description "$what $effect DevOverrideEnable in the evidence is the setting of the scan host. This is an inventory entry: a weakness is reported on its own, as dllredirect.dotlocal-plantable or install-dir.user-writable." `
        -Fix 'Remove the .local item unless the product needs it. Load the DLL by full path, or name its version in a manifest.' `
        -AttributionBasis $basis -Subject "$($Record.Path).local" -Dimension 'dotlocal-presence' -ObsValue $Record.Form -Basis 'Measured'
}

# dllredirect.dotlocal-plantable for one program, or for the programs of one folder that nobody
# privileged runs (same manifest state and same way in).
function New-TcpkDotLocalPlant {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Records, [bool]$Tied = $true)
    $r = $Records[0]
    $leaf = [System.IO.Path]::GetFileName($r.Path)
    $state = $r.Manifest.State
    $how = $r.Route.How
    $flags = [int]$r.Manifest.Info.DependentLoadFlags
    $complete = Test-TcpkLoaderLookupComplete -Loader $r.Loader

    $sev = 'LOW'
    if ($r.Loader.Privileged -or -not $complete) { $sev = 'HIGH' }
    # Confirmed takes the documented form of the redirection, a DLL name it applies to, judged with
    # the KnownDLL sections of this host, and a privileged account that was read. The registry list
    # is not enough: Windows also takes the DLLs a KnownDLL depends on for known (documented), and
    # they are not in it.
    $conf = 'Inferred'
    if ($r.Loader.Privileged -and $r.Loader.Sure -and $state -eq 'none' -and $flags -eq 0 -and
        $r.Route.Names.Count -and $r.Names.Source -eq 'live-knowndlls') { $conf = 'Confirmed' }
    $boundary = ($conf -eq 'Confirmed' -and $Tied)
    $basis = 'established-footprint'
    if (-not $Tied) { $sev = 'INFO'; $basis = 'unproven' }

    $ev = New-Object 'System.Collections.Generic.List[string]'
    $ev.Add("how=$how")
    $ev.Add("item=$($r.Route.Item)")
    $img = @($Records | Select-Object -First 5 | ForEach-Object { ConvertTo-TcpkEvidenceText $_.Path -Max 1000 }) -join ','
    if ($Records.Count -gt 5) { $img = "$img (+$($Records.Count - 5) more)" }
    $ev.Add("image=$img")
    foreach ($t in @(Get-TcpkDotLocalTokens -Record $r)) { $ev.Add($t) }
    if (-not $r.Loader.Privileged -and -not $complete) { $ev.Add('loader-lookup=incomplete') }
    if ($state -eq 'none') {
        $n = 'none-found'
        if ($r.Route.Names.Count) { $n = @($r.Route.Names | Select-Object -First 5) -join ',' }
        $ev.Add("redirected-imports=$n")
        $ev.Add("set-source=$($r.Names.Source)")
    }
    if ($flags) { $ev.Add(('dependent-load-flags=0x{0:x}' -f $flags)) }
    $plant = "$($r.Path).local"
    if ($how -ne 'create' -and $r.Route.Item -eq 'dir') { $plant = $r.Route.Object }
    $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $plant -Max 1000)")
    if ($boundary) { $ev.Add('boundary=true') }
    $ev.Add("grants-on=$(ConvertTo-TcpkEvidenceText $r.Route.Object -Max 1000)")
    foreach ($g in $r.Route.Grants) { $ev.Add($g) }

    $but = 'The program folder accepts no new files from a standard user, but a'
    if (-not $r.DirRead) { $but = 'The permissions of the program folder were not read. A' }
    $can = switch ($how) {
        'create' {
            $title = "A standard user can create $leaf.local and redirect the DLL loads of $leaf"
            "The folder $leaf.local does not exist. A standard user can add a subfolder to '$($r.Dir)', so can create it, and then owns it and decides what is in it. The program folder accepts no new files from a standard user, which is why the checks for writable folders do not list it."
        }
        'replace' {
            $title = "A standard user can replace a DLL that $leaf takes from $leaf.local"
            "$but standard user can replace '$($r.Route.Object)'."
        }
        'add-folder' {
            $title = "A standard user can add an assembly folder to $leaf.local"
            "$but standard user can add a subfolder to '$($r.Route.Object)' and then decides what is in it."
        }
        default {
            $title = "A standard user can add a DLL to $leaf.local"
            "$but standard user can add files to '$($r.Route.Object)'."
        }
    }
    if ($Records.Count -gt 1) {
        # The state is in the title: Resolve-TcpkFindings drops a second finding with the same rule, file
        # and title, and one folder can have a group of each.
        $which = 'without a manifest'
        if ($state -ne 'none') { $which = 'with side-by-side assemblies' }
        $title = "A standard user can redirect the DLL loads of $($Records.Count) programs $which in $($r.Dir)"
        $can = "$can The same holds for the other programs in the evidence."
    }
    if ($state -eq 'none') {
        $why = 'The program has no application manifest, and for such a program Windows loads a DLL that is in <program>.local from there, before the program folder and the system folder. KnownDLLs are not redirected.'
        if ($r.Route.Names.Count) { $why += " The import table names a DLL this applies to: $($r.Route.Names[0])." }
        else { $why += ' No DLL in the import table that this way in reaches was found, so it takes a DLL the program loads later, which was not read.' }
        if ($flags) { $why += ' The program limits its DLL search with DependentLoadFlags, and whether a limited load is redirected was not established.' }
    } else {
        $why = 'The manifest of the program names a side-by-side assembly. Others have observed that Windows looks for the folder of such an assembly in <program>.local before WinSxS, with default settings. That is not documented and was not verified here, so this is a lead. A file system trace of a program start shows whether the folder is looked for.'
    }
    $fix = "Remove the right of standard users to change '$($r.Route.Object)': let its permissions inherit from Program Files."
    if ($state -eq 'none') { $fix += ' Give the program an application manifest, which switches off redirection of plain DLL names.' }
    $who = Format-TcpkLoaderText -Loader $r.Loader
    if ($Tied -and -not $r.Loader.Privileged -and -not $complete) { $who += ' Severity stays HIGH for that reason; it is LOW when nobody privileged runs the program.' }
    New-TcpkFinding -Module 'static' -RuleId 'dllredirect.dotlocal-plantable' -Severity $sev -Confidence $conf `
        -Title $title -File $r.Route.Object -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-427', 'CWE-732') `
        -Description "$can $why $who" `
        -Fix $fix `
        -AttributionBasis $basis -Subject "$($r.Path).local|$how|$state" -Dimension 'dotlocal-plant' -ObsValue $r.Loader.Class -Basis $(if ($conf -eq 'Confirmed') { 'Measured' } else { 'Inferred' })
}
