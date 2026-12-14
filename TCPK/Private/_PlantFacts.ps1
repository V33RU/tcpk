#requires -Version 5.1
# What a standard user can put where somebody else's program starts or searches. Shared by the checks
# that begin with a command or a registration: Test-TcpkTaskDllTargets, Test-TcpkServicePayload,
# Test-TcpkLogonLaunchers and Test-TcpkAppPaths. Permissions are judged by _ObjSecurity.ps1. No findings
# are created here.
#
#   Get-TcpkStartedFileFacts     one file that is started or loaded: can it be replaced or created
#   Get-TcpkProgramSearchNames   the DLL names of a program whose search gets past the system directories
#   Get-TcpkSearchPathDirs       a PATH text as directories
#   Find-TcpkSearchDirPlants     which directories take a DLL under one of those names
#   Get-TcpkPlantCaps            settings of this host that keep such a DLL from loading
#   Format-TcpkSearchDirPlant    the evidence tokens and the sentence for one directory
#
# LOADER FACTS (documented, unpackaged program): after the application directory and the system
# directories come the current directory and then the directories of PATH, in order. The search ends at
# the first file of the name. SetDefaultDllDirectories and DependentLoadFlags take both steps out,
# SetDllDirectory the current directory only.

# The names of a share-free path question that was not answered go to -Open, one line each.
# Returns $null when a standard user can do nothing to the file, else [pscustomobject]@{ State =
# 'replaceable'|'missing'; Dir; Who; Tokens; Text; Stock }. Stock is a sentence for permissions Windows
# sets in that place itself, '' for any other.
function Get-TcpkStartedFileFacts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$What = '', [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    # Existence tests and Get-Acl follow links, so a link to a share is looked for first.
    if (Get-TcpkServiceDllRemoteLink -Path $Path) { $Open.Add("$Path (a link to a share, not opened)"); return $null }
    $risk = Get-TcpkStartedFileRisk -Path $Path
    if (-not $risk.State) {
        if ($risk.Unread) { $Open.Add("permissions of $($risk.Unread) ($What)") }
        return $null
    }
    $leaf = Get-TcpkWinPathLeaf $Path
    $dir = Get-TcpkWinPathDir $Path
    $who = (@($risk.Grants | Select-Object -Unique) -join ', ')
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $tok.Add('item=file')
    $tok.Add("file=$($risk.State)")
    $tok.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
    $stock = ''
    $text = "A standard user can replace ${leaf}: $who."
    if ($risk.State -eq 'missing') {
        $text = "The file does not exist, and a standard user can create it under $($risk.Dir): $who."
        $need = 0x2
        if ((ConvertTo-TcpkLoaderKey $risk.Dir) -ne (ConvertTo-TcpkLoaderKey $dir)) { $need = 0x4; $tok.Add("creatable-under=$(ConvertTo-TcpkEvidenceText $risk.Dir)") }
        $stock = Get-TcpkStockAclNote -Dir $risk.Dir -Need $need
        if ($stock) { $tok.Add('acl=windows-default') }
    }
    [pscustomobject]@{ State = "$($risk.State)"; Dir = $dir; Who = $who; Tokens = $tok.ToArray(); Text = $text; Stock = $stock }
}

# Sentence for a directory that has the permissions Windows sets there, '' for any other.
#   -Need  0x2 to add a file, 0x4 to add a directory
function Get-TcpkStockAclNote {
    param([AllowEmptyString()][string]$Dir, [int]$Need = 0x2)
    if (-not $Dir) { return '' }
    $recs = @(Resolve-TcpkFileReplace -DirAces @((Get-TcpkFileAceList -Path $Dir).Aces))
    return "$(Get-TcpkServiceDllDefaultAclNote -Dir $Dir -Records $recs -Need $Need)"
}

# The imported names of some programs, and of the DLLs they bring with them, whose search gets to the
# current directory and PATH.
#   -Programs     paths of programs in the tree
#   -SafeModeOff  SafeDllSearchMode is 0: names System32 has get to the current directory too
# Returns a hashtable: program key -> @({ Name; Delay; InSystem32; NoCwd; NoPath; Module }). NoCwd and
# NoPath mark a delay import in a process that imports a function which takes that step out once it is
# called. A packaged program has neither step and gets no names.
function Get-TcpkProgramSearchNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root, [AllowNull()][AllowEmptyCollection()][string[]]$Programs, [switch]$SafeModeOff,
        [Parameter(Mandatory)][AllowEmptyCollection()]$Open
    )
    $want = @{}
    $image = @{}
    $dirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Programs | Where-Object { $_ })) {
        $k = ConvertTo-TcpkLoaderKey $p
        if (-not $k -or $want.ContainsKey($k)) { continue }
        if (Get-TcpkPackageFamilyFromPath -Path $p) { Write-Verbose "search names: packaged program left out: $p"; continue }
        $want[$k] = @{}
        $image[$k] = $p
        [void]$dirs.Add((ConvertTo-TcpkLoaderKey (Get-TcpkWinPathDir $p)))
    }
    $out = @{}
    if (-not $want.Count) { return $out }
    if ((Get-TcpkLoaderRootIndex -Root $Root).AppCapped) { $Open.Add('imports of DLLs: the import walk stopped at its cap') }
    foreach ($pe in @(Get-TcpkPeFiles -Path $Root)) {
        if (-not $pe -or -not $dirs.Contains((ConvertTo-TcpkLoaderKey $pe.DirectoryName))) { continue }
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $by = @(@((Get-TcpkImporterProcessImages -ImporterPath $pe.FullName -Root $Root).Paths) | ForEach-Object { ConvertTo-TcpkLoaderKey $_ } | Where-Object { $want.ContainsKey($_) })
        if (-not $by.Count) { continue }
        $ctl = $null
        foreach ($n in @(Get-TcpkCwdReachNames -ImporterPath $pe.FullName -Root $Root -SafeModeOff:$SafeModeOff)) {
            $noPath = $false
            if ($n.Restricted) {
                if ($null -eq $ctl) { $ctl = Get-TcpkDelaySearchControl -ImporterPath $pe.FullName -Root $Root }
                $noPath = ("$($ctl.DefaultDirs)" -ne '')
            }
            foreach ($k in $by) {
                $have = $want[$k][$n.Name]
                # Restricted speaks for all programs that load the module. This one can be the only one with
                # the call.
                $offCwd = [bool]$n.Restricted
                $offPath = $noPath
                if ($n.Delay -and -not $offPath) {
                    $own = Get-TcpkNativeSearchControls -Path $image[$k]
                    $offPath = $own.DefaultDirs
                    $offCwd = ($offCwd -or $own.DefaultDirs -or $own.SetDllDirectory)
                }
                # One module that gets there is enough.
                if ($have) { $have.NoCwd = ($have.NoCwd -and $offCwd); $have.NoPath = ($have.NoPath -and $offPath); continue }
                $want[$k][$n.Name] = [pscustomobject]@{ Name = $n.Name; Delay = $n.Delay; InSystem32 = $n.InSystem32; NoCwd = $offCwd; NoPath = $offPath; Module = $pe.Name }
            }
        }
    }
    foreach ($k in @($want.Keys)) { $out[$k] = @($want[$k].Values | Sort-Object Name) }
    return $out
}

# A PATH text as the directories a process goes through, in order. Writes { Raw; Dir; Status; Machine;
# Unsure }.
#   Status   local, or why the directory is not looked at (Resolve-TcpkTaskStartDir)
#   Machine  the directory comes from the machine PATH, which stands where the text says %PATH%. It
#            counts as a place that may hold the file already. Who can write it is asked by the import
#            checks and Test-TcpkWritablePath.
#   Unsure   what the directory rests on, '' when nothing is open
#   -Identity, -Bitness, -Overrides  Expand-TcpkLoaderEnvString
#   -Literal  whoever sets the variable is not known to expand %VAR% in it
function Get-TcpkSearchPathDirs {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$Text, [string]$Identity = 'system', [ValidateSet('64', '32')][string]$Bitness = '64',
        [AllowNull()][System.Collections.IDictionary]$Overrides = $null, [switch]$Literal
    )
    foreach ($e in "$Text".Split([char]';')) {
        $t = $e.Trim().Trim('"').Trim()
        if (-not $t) { continue }
        if ($t -ieq '%PATH%') {
            foreach ($m in @(Get-TcpkMachinePathDirs)) {
                $r = Resolve-TcpkTaskStartDir -Raw $m -Bitness $Bitness
                [pscustomobject]@{ Raw = $m; Dir = "$($r.Dir)"; Status = "$($r.Status)"; Machine = $true; Unsure = '' }
            }
            continue
        }
        $x = Expand-TcpkLoaderEnvString -Value $t -Identity $Identity -Bitness $Bitness -Overrides $Overrides
        if (-not $x.Complete) { [pscustomobject]@{ Raw = $t; Dir = ''; Status = 'unresolved-variable'; Machine = $false; Unsure = '' }; continue }
        $why = ''
        if ($Literal -and $t.Contains('%')) { $why = 'variable-in-the-directory-is-expanded' }
        $r = Resolve-TcpkTaskStartDir -Raw "$($x.Value)" -Bitness $Bitness
        # No directory can have such a name (C:\lib\*), so nobody can create it either.
        if ("$($r.Dir)".IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*')) -ge 0) { Write-Verbose "search path: '$t' names no directory"; continue }
        [pscustomobject]@{ Raw = $t; Dir = "$($r.Dir)"; Status = "$($r.Status)"; Machine = $false; Unsure = $why }
    }
}

# The directories in which a standard user decides what a program loads under one of -Names.
#   -Names  Get-TcpkProgramSearchNames
#   -Dirs   Get-TcpkSearchPathDirs, in search order
#   -AppDir  directory of the program: searched before either step, so the import checks judge it
#   -What   who searches, for -Open
# Every name is followed from the first directory on and stops at the first file of that name, protected
# or not, and at the first place where a standard user can create it.
# Writes one record per directory { Dir; Plant; Swap; Who; Under; Stock; Unsure }: Plant are names that
# can be created, Swap names of files that are there and can be replaced. Under is the existing directory
# above a missing one. Unsure: what is not established, for example that a directory before this one,
# which was not looked at, does not hold the file.
function Find-TcpkSearchDirPlants {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Names, [AllowNull()][AllowEmptyCollection()][object[]]$Dirs,
        [AllowEmptyString()][string]$AppDir = '', [string]$What = '', [Parameter(Mandatory)][AllowEmptyCollection()]$Open
    )
    $hits = [ordered]@{}
    $app = ConvertTo-TcpkLoaderKey $AppDir
    foreach ($n in @($Names | Where-Object { $_ })) {
        $skipped = $false
        foreach ($d in @($Dirs | Where-Object { $_ })) {
            if ($d.Status -ne 'local') { $skipped = $true; continue }
            if ($app -and (ConvertTo-TcpkLoaderKey $d.Dir) -eq $app) { continue }
            $file = $d.Dir.TrimEnd('\') + '\' + $n.Name
            if (Get-TcpkServiceDllRemoteLink -Path $file) { $Open.Add("$file (a link to a share, not opened)"); $skipped = $true; continue }
            if ($d.Machine) { if (Test-TcpkLoadPointFile $file) { break } else { continue } }
            $risk = Get-TcpkStartedFileRisk -Path $file
            if (-not $risk.State) {
                if (Test-TcpkLoadPointFile $file) {
                    if ($risk.Unread) { $Open.Add("permissions of $($risk.Unread) ($What)") }
                    break
                }
                if ($risk.Unread) { $Open.Add("permissions of $($risk.Unread) ($What)"); $skipped = $true }
                continue
            }
            $k = ConvertTo-TcpkLoaderKey $d.Dir
            if (-not $hits.Contains($k)) {
                $hits[$k] = [pscustomobject]@{
                    Dir = $d.Dir; Plant = (New-Object 'System.Collections.Generic.List[object]'); Swap = (New-Object 'System.Collections.Generic.List[object]')
                    Who = (New-Object 'System.Collections.Generic.List[string]'); Under = ''; Stock = ''; Unsure = (New-Object 'System.Collections.Generic.List[string]')
                }
            }
            $h = $hits[$k]
            foreach ($g in @($risk.Grants)) { if ($g -and -not $h.Who.Contains("$g")) { $h.Who.Add("$g") } }
            foreach ($u in @($(if ($skipped) { 'an-earlier-directory-was-not-looked-at' }), $d.Unsure)) { if ($u -and -not $h.Unsure.Contains($u)) { $h.Unsure.Add($u) } }
            if ($risk.State -eq 'replaceable') { $h.Swap.Add($n); break }
            if (-not $h.Plant.Count) {
                $need = 0x2
                if ((ConvertTo-TcpkLoaderKey $risk.Dir) -ne $k) { $need = 0x4; $h.Under = "$($risk.Dir)" }
                $h.Stock = Get-TcpkStockAclNote -Dir "$($risk.Dir)" -Need $need
            }
            $h.Plant.Add($n)
            break
        }
    }
    foreach ($k in @($hits.Keys)) { $hits[$k] }
}

# Settings of this host that keep a planted DLL from loading into a program, and its names that a
# function the process imports may take out of the search.
#   -Names  the names the lead rests on
#   -Cwd    the step is the current directory, otherwise PATH
# Returns [pscustomobject]@{ Caps; Tokens; NotRead }. A lead with a cap is LOW and carries no boundary.
function Get-TcpkPlantCaps {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Program, [AllowEmptyCollection()][object[]]$Names = @(), [switch]$Cwd)
    $caps = New-Object 'System.Collections.Generic.List[string]'
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $notRead = @()
    if ($Cwd) {
        $pol = Get-TcpkCwdSearchPolicy -ImagePath $Program
        foreach ($t in $pol.Tokens) { $tok.Add($t) }
        $notRead = @($pol.NotRead)
        if ($pol.Cwd -eq 'removed') { $caps.Add('CWDIllegalInDllSearch is 0xFFFFFFFF on this host for this program, which takes the current directory out of the DLL search.') }
    }
    $img = Get-TcpkImageLoadPolicy -ImagePath $Program
    if ($null -ne $img -and -not $img.Read) { $tok.Add('image-load-policy=not-read') }
    elseif ($null -ne $img -and $img.MicrosoftSignedOnly) {
        $tok.Add('image-load-policy=ms-signed-only(ifeo)')
        $caps.Add('An Image File Execution Options entry on this host lets a program of this name load only images signed by Microsoft.')
    }
    $free = @($Names | Where-Object { $_ -and -not $(if ($Cwd) { $_.NoCwd } else { $_.NoPath }) })
    if ($Names.Count -and -not $free.Count) {
        $caps.Add('The names are delay imports and the process imports a function that takes this step out of the search once it is called (SetDefaultDllDirectories, or SetDllDirectory for the current directory). The import does not show when that is.')
    }
    [pscustomobject]@{ Caps = $caps.ToArray(); Tokens = $tok.ToArray(); NotRead = $notRead }
}

# Evidence tokens and text for one record of Find-TcpkSearchDirPlants.
function Format-TcpkSearchDirPlant {
    param([Parameter(Mandatory)]$Hit, [string]$Token = 'search-dir')
    $list = {
        param([object[]]$Items)
        $t = @($Items | Select-Object -First 12 | ForEach-Object { $x = "$($_.Name)" -replace '[,;|=]', '_'; if ($_.Delay) { "$x(delay)" } else { $x } }) -join ','
        if ($Items.Count -gt 12) { $t = "$t,(+$($Items.Count - 12) more)" }
        $t
    }
    $who = ($Hit.Who.ToArray() -join ', ')
    $all = @($Hit.Plant.ToArray()) + @($Hit.Swap.ToArray())
    $tok = New-Object 'System.Collections.Generic.List[string]'
    $txt = ''
    if ($Hit.Plant.Count) {
        $tok.Add("names=$(& $list $Hit.Plant.ToArray())")
        $n = (@($Hit.Plant | ForEach-Object { $_.Name } | Select-Object -First 5) -join ', ')
        if ($Hit.Under) { $txt = "The directory does not exist, and a standard user can create it under $($Hit.Under) ($who) and put $n there." }
        else { $txt = "A standard user can create $n there: $who." }
    }
    if ($Hit.Swap.Count) {
        $tok.Add("replaceable=$(& $list $Hit.Swap.ToArray())")
        $txt = "$txt The directory holds $(@($Hit.Swap | ForEach-Object { $_.Name } | Select-Object -First 5) -join ', '), which a standard user can replace: $who.".Trim()
    }
    $tok.Add("imported-by=$(@($all | ForEach-Object { "$($_.Module)" -replace '[,;|=]', '_' } | Select-Object -Unique -First 12) -join ',')")
    $tok.Add("$Token=$(ConvertTo-TcpkEvidenceText $Hit.Dir)")
    if ($Hit.Under) { $tok.Add("creatable-under=$(ConvertTo-TcpkEvidenceText $Hit.Under)") }
    $tok.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
    if ($Hit.Stock) { $tok.Add('acl=windows-default') }
    [pscustomobject]@{ Tokens = $tok.ToArray(); Text = $txt }
}

# The closing record of a check: what was not looked at, as one INFO finding with confidence Skipped.
# Splatted into New-TcpkFinding by the caller, which adds RuleId, Title and Description.
function Get-TcpkOpenItemFields {
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Open, [Parameter(Mandatory)][string]$Caller)
    $items = @($Open | Where-Object { $_ } | Select-Object -Unique)
    if (-not $items.Count) { return $null }
    # Long paths often precede the reason for skipping an item. Keep both visible.
    $txt = @($items | Select-Object -First 20 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ -KeepEnd }) -join '; '
    if ($items.Count -gt 20) { $txt = "$txt; (+$($items.Count - 20) more)"; foreach ($x in $items) { Write-Verbose "${Caller}: not evaluated: $x" } }
    return @{ Severity = 'INFO'; Confidence = 'Skipped'; Evidence = "not evaluated ($($items.Count)): $txt"; ObsValue = 'not-evaluated' }
}
