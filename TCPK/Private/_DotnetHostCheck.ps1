#requires -Version 5.1
# The findings of Test-TcpkDotnetHostHijack, one function per question. Each takes the run state of
# New-TcpkDotnetRun. Reading and deciding is in _DotnetHost.ps1.
#
# SEVERITY (Get-TcpkDotnetGrade). Who runs the .NET program decides:
#   HIGH    a service, a privileged task or an elevated program. Confirmed with boundary=true when
#           every step was measured, else Inferred without it.
#   HIGH    a file that exists, when the list of services or tasks was incomplete: that nobody
#           privileged runs it is not established (loader-lookup=incomplete)
#   MEDIUM  a file that exists, no such loader: it runs as whichever user starts the program next
#   LOW     a missing file, no such loader
# A file inside the audited directory that a standard user can replace is left to the install
# directory check when a variable names it.

$script:TcpkDotnetMaxPrograms = 200
$script:TcpkDotnetMaxScripts  = 200
$script:TcpkDotnetMaxBundleFiles = 40

function Get-TcpkDotnetGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [bool]$Sure, [bool]$Exists, [AllowEmptyString()][string]$PlantDir = '')
    if ($Loader.PSObject.Properties['Known'] -and -not $Loader.Known) { $Sure = $false }
    $g = Get-TcpkJavaPlantGrade -Loader $Loader -Sure $Sure -Exists $Exists -PlantDir $PlantDir
    if ($Loader.Privileged) { $g.Severity = 'HIGH' }
    elseif ($Exists -and -not (Test-TcpkLoaderLookupComplete -Loader $Loader -Need $Loader.Need)) {
        $g.Severity = 'HIGH'
        $g.Evidence += 'loader-lookup=incomplete'
        $g.Note += ' Severity stays HIGH for that reason; it is MEDIUM when nothing privileged runs the program.'
    }
    $g.Rank = @{ 'HIGH' = 30; 'MEDIUM' = 20; 'LOW' = 10 }[$g.Severity]
    if ($g.Confidence -eq 'Confirmed') { $g.Rank++ }
    return $g
}

# One way to a file, kept per file: two services that load the same DLL give one finding, graded by
# the stronger of them, so the weaker one cannot take its place when findings are merged.
function Add-TcpkDotnetHit {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Hits, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)]$Risk,
          [Parameter(Mandatory)]$Loader, [bool]$Sure, [string]$Source, [string]$File, [string]$Text)
    $k = ConvertTo-TcpkLoaderKey $Subject
    if (-not $Hits.Contains($k)) { $Hits[$k] = New-Object 'System.Collections.Generic.List[object]' }
    $g = Get-TcpkDotnetGrade -Loader $Loader -Sure $Sure -Exists ($Risk.State -eq 'present') -PlantDir (Get-TcpkWinPathDir $Risk.Path)
    $Hits[$k].Add([pscustomobject]@{ Subject = $Subject; Risk = $Risk; Grade = $g; Source = $Source; File = $File; Text = $Text })
}

# The strongest hit per file, with the Evidence tail the findings share.
function Get-TcpkDotnetBestHits {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Hits)
    foreach ($list in @($Hits.Values)) {
        $b = @($list | Sort-Object { $_.Grade.Rank } -Descending)[0]
        $src = @($list | ForEach-Object { $_.Source } | Select-Object -Unique)
        $tail = "file=$(ConvertTo-TcpkEvidenceText $b.Risk.Path); state=$($b.Risk.State); grants: $(@($b.Risk.Grants) -join ', '); item=$($b.Risk.Item)"
        if ($src.Count -gt 1) { $tail += "; also=$(@($src | Where-Object { $_ -ne $b.Source } | Select-Object -First 5) -join ',')" }
        if (@($b.Risk.Doubts).Count) { $tail += "; open=$(ConvertTo-TcpkEvidenceText (@($b.Risk.Doubts) -join ', '))" }
        $note = (Format-TcpkLoadTargetHow -Grants $b.Risk) + ' ' + $b.Grade.Note
        if (@($b.Risk.Doubts).Count) { $note += " Not established: $(@($b.Risk.Doubts) -join '; ')." }
        [pscustomobject]@{ Subject = $b.Subject; File = $b.File; Text = $b.Text; Source = $b.Source; Risk = $b.Risk; Grade = $b.Grade; Evidence = "$tail; $(@($b.Grade.Evidence) -join '; ')"; Note = $note }
    }
}

# Fill the run state. Returns $false when the target holds no .NET code: the check then says
# nothing, host-wide .NET settings included.
function Initialize-TcpkDotnetRun {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [bool]$OnWindows)
    $Run.Files = Get-TcpkDotnetTargetFiles -Root $Run.Root
    $kinds = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($Run.Files.Configs.Count -or $Run.Files.Deps.Count) { [void]$kinds.Add('core') }
    $n = 0
    foreach ($e in @($Run.Files.Exes)) {
        if ($n -ge $script:TcpkDotnetMaxPrograms -or (Test-TcpkCheckBudgetExpired)) {
            Add-TcpkDotnetSkip -Run $Run -Text "$($Run.Files.Exes.Count - $n) of $($Run.Files.Exes.Count) programs were not looked at"
            break
        }
        $n++
        $i = Get-TcpkDotnetRunImage -Run $Run -Path $e
        if ($i) { [void]$kinds.Add($i.Runtime) }
    }
    if (-not $kinds.Count) {
        foreach ($pe in @(Get-TcpkPeFiles -Path $Run.Root)) {
            if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text 'time ran out before it was known whether the target holds .NET code'; break }
            # A managed library alone does not say which runtime loads it.
            if ((Read-TcpkClrHeader -Path $pe.FullName).Managed) { [void]$kinds.Add('core'); [void]$kinds.Add('framework'); break }
        }
    }
    $Run.Runtimes = @($kinds)
    if (-not $kinds.Count) { return $false }
    if (-not $OnWindows) { return $true }

    if (Test-TcpkLoadPointRootTooBroad -Root $Run.Root) {
        Add-TcpkDotnetSkip -Run $Run -Text "$($Run.Root) holds more than one product, so no service or task was tied to it"
        return $true
    }
    $hc = Get-TcpkJavaHostCommands
    $Run.HostToken = "services:$($hc.Services),tasks:$($hc.Tasks)"
    if ("$($hc.Services)" -ne 'evaluated') { Add-TcpkDotnetSkip -Run $Run -Text "the list of services was not read ($($hc.Services))" }
    $Run.Commands = @(Get-TcpkJavaTargetCommands -Root $Run.Root -HostCommands $hc)
    return $true
}

# runtimeconfig.json and deps.json a standard user can change.
function Get-TcpkDotnetConfigFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run)
    $sets = @(
        @{ Files = @($Run.Files.Configs) + @($Run.Files.DevConfigs); Rx = '\.runtimeconfig(?:\.dev)?\.json$'; Rule = 'dotnethost.runtimeconfig-writable'; Name = 'runtimeconfig.json'; Dim = 'dotnet-runtimeconfig-write'
           Text = 'The .NET host reads this file to choose the framework and the extra directories it takes assemblies from. Whoever can change it can name a directory of their own there.' }
        @{ Files = @($Run.Files.Deps); Rx = '\.deps\.json$'; Rule = 'dotnethost.deps-writable'; Name = 'deps.json'; Dim = 'dotnet-deps-write'
           Text = 'The .NET host reads this file to find the assemblies and native libraries of the application. Whoever can change it decides which files those are.' }
    )
    foreach ($s in $sets) {
        foreach ($f in $s.Files) {
            if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text "time ran out before every $($s.Name) was checked"; break }
            $g = Get-TcpkFileReplaceGrants -Path $f
            $how = 'overwrite'; $item = 'file'; $grants = @($g.Overwrite)
            if (-not $grants.Count) { $how = 'replace-in-dir'; $item = 'dir'; $grants = @($g.Swap) }
            if (-not $grants.Count) {
                if (-not $g.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "the permissions of $f were not read" }
                continue
            }
            $base = [regex]::Replace($f, $s.Rx, '', 'IgnoreCase')
            $loader = Get-TcpkDotnetAppLoader -Run $Run -Base $base
            # A library ships a deps.json too. No host reads it unless an application of that name is there.
            $app = ((Test-TcpkLoadPointFile "$base.dll") -and (Test-TcpkLoadPointFile "$base.runtimeconfig.json"))
            $gr = Get-TcpkDotnetGrade -Loader $loader -Sure $app -Exists $app -PlantDir (Get-TcpkWinPathDir $f)
            $more = ''
            if (-not $app) { $more = ' No application with this name is in the directory, so it is not known that a host reads the file.' }
            New-TcpkFinding -Module 'static' -RuleId $s.Rule -Severity $gr.Severity -Confidence $gr.Confidence `
                -Title "$($s.Name) can be changed by a standard user: $(Get-TcpkWinPathLeaf $f)" -File $f `
                -Evidence "how=$how; grants: $($grants -join ', '); item=$item; $(@($gr.Evidence) -join '; ')" `
                -AttributionBasis 'established-footprint' -Subject $f -Dimension $s.Dim -ObsValue $how -Cwe @('CWE-427', 'CWE-732') `
                -Description ("$($s.Text) " + (Format-TcpkLoadTargetHow -Grants ([pscustomobject]@{ How = $how; Object = $f })) + "$more $($gr.Note)") `
                -Fix 'Give write access to the application directory to SYSTEM and Administrators only.'
        }
    }
}

# One additionalProbingPaths entry as a directory. State: local, relative (the host starts at the
# current directory of the process), network, or unknown. The host does not expand %VAR%.
function Resolve-TcpkDotnetProbe {
    param([string]$Text, [string]$Arch, [string]$Tfm)
    $res = [pscustomobject]@{ Text = $Text; Dir = ''; State = 'unknown' }
    $t = $Text
    if ($t.Contains('|')) { $t = $t.Replace('|arch|', $Arch).Replace('|tfm|', $Tfm) }
    if ($t.Contains('|') -or ($Text.Contains('|tfm|') -and -not $Tfm) -or ($Text.Contains('|arch|') -and -not $Arch)) { return $res }
    $loc = Get-TcpkPathLocality -Path $t
    $res.Dir = "$($loc.Normalized)"
    if ($loc.IsNetwork) { $res.State = 'network' }
    elseif (@('local', 'missing-drive') -contains "$($loc.Class)") { $res.State = 'local' }
    elseif ("$($loc.Class)" -eq 'relative') { $res.State = 'relative'; $res.Dir = $t }
    return $res
}

# Follow each missing asset through the probing paths the way the host does: in order, up to the
# first one that holds it. Writes one object per file a standard user can supply: Dir; Text; Risk.
function Get-TcpkDotnetProbeHits {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][object[]]$Probes, [object[]]$Assets = @())
    foreach ($a in $Assets) {
        if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text 'time ran out before every missing assembly was followed'; break }
        $open = @()
        if ($a.Rid) { $open += "whether the host picks the $($a.Rid) file" }
        $way = New-Object 'System.Collections.Generic.List[object]'
        $found = $false
        foreach ($p in $Probes) {
            # What an entry holds that cannot be looked into is not known, so the ones after it are in doubt.
            if ($p.State -ne 'local') { $open += "whether '$($p.Text)' holds the file first"; continue }
            $full = Join-TcpkDotnetPath -Base $p.Dir -Rel $a.Probe
            if (-not $full) { Add-TcpkDotnetSkip -Run $Run -Text "'$($a.Probe)' in deps.json is not a path below a directory"; continue }
            $r = Get-TcpkDotnetFileRisk -Target (Resolve-TcpkLoadPointDll -Value $full -DefaultExtension '') -Root $Run.Root -Doubts $open
            if ($r.Skip) { Add-TcpkDotnetSkip -Run $Run -Text $r.Skip; $open += "whether '$($p.Text)' holds the file first"; continue }
            if ($r.How) { $way.Add([pscustomobject]@{ Dir = $p.Dir; Text = $p.Text; Risk = $r }) }
            if ($r.State -eq 'present') { $found = $true; break }
        }
        foreach ($h in $way) {
            # Found nowhere, the asset may come from the framework, or the application does not start here.
            if (-not $found) { $h.Risk.Doubts = @($h.Risk.Doubts) + 'whether the application gets as far as this directory, because no probing path holds the file now' }
            $h
        }
    }
}

# Probing paths of runtimeconfig.json and runtimeconfig.dev.json.
function Get-TcpkDotnetProbingFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [bool]$Measure)
    $hits = [ordered]@{}
    $bases = @(@($Run.Files.Configs) + @($Run.Files.DevConfigs) | ForEach-Object { [regex]::Replace($_, '\.runtimeconfig(?:\.dev)?\.json$', '', 'IgnoreCase') } | Select-Object -Unique)
    foreach ($base in $bases) {
        if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text 'time ran out before every runtimeconfig.json was read'; break }
        $main = @($Run.Files.Configs | Where-Object { $_ -ieq "$base.runtimeconfig.json" }) | Select-Object -First 1
        $dev = @($Run.Files.DevConfigs | Where-Object { $_ -ieq "$base.runtimeconfig.dev.json" }) | Select-Object -First 1
        $tfm = ''; $texts = @(); $devTexts = @()
        if ($main) { $c = Get-TcpkDotnetRunConfig -Run $Run -Path $main; $tfm = $c.Tfm; $texts = @($c.Probes) }
        if ($dev) { $devTexts = @((Get-TcpkDotnetRunConfig -Run $Run -Path $dev).Probes) }
        $all = @($texts) + @($devTexts)

        $arch = ''
        $exe = @($Run.Files.Exes | Where-Object { $_ -ieq "$base.exe" }) | Select-Object -First 1
        if ($exe) { $img = Get-TcpkDotnetRunImage -Run $Run -Path $exe; if ($img) { $arch = $img.Arch } }
        $absent = @(); $why = 'absent-assets=not-read'
        $deps = @($Run.Files.Deps | Where-Object { $_ -ieq "$base.deps.json" }) | Select-Object -First 1
        if ($all.Count -and $deps) {
            $want = $arch
            if (-not $want) { $want = 'x64' }
            $d = Get-TcpkDotnetAbsentAssets -DepsPath $deps -Arch $want
            if (-not $d.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "$deps could not be parsed ($($d.Error))" }
            else { $absent = @($d.Absent); $why = "absent-assets=$($absent.Count)" }
            if ($d.Capped) { Add-TcpkDotnetSkip -Run $Run -Text "only the first $($absent.Count) missing assemblies of $deps were followed" }
        } elseif ($all.Count) { $why = 'absent-assets=no-deps.json' }

        $mine = 0
        if ($Measure -and $absent.Count) {
            $probes = @($all | ForEach-Object { Resolve-TcpkDotnetProbe -Text $_ -Arch $arch -Tfm $tfm })
            foreach ($p in @($probes | Where-Object { $_.State -eq 'network' -or $_.State -eq 'unknown' })) { Add-TcpkDotnetSkip -Run $Run -Text "probing path '$($p.Text)' of $base ($($p.State))" }
            $found = @(Get-TcpkDotnetProbeHits -Run $Run -Probes $probes -Assets $absent)
            $loader = $null
            if ($found.Count) { $loader = Get-TcpkDotnetAppLoader -Run $Run -Base $base }
            foreach ($h in $found) {
                $mine++
                $cfg = $main
                if ($texts -notcontains $h.Text) { $cfg = $dev }
                Add-TcpkDotnetHit -Hits $hits -Subject $h.Dir -Risk $h.Risk -Loader $loader -Sure (-not @($h.Risk.Doubts).Count) -Source (Get-TcpkWinPathLeaf $cfg) -File $cfg -Text $h.Text
            }
        }
        $list = ConvertTo-TcpkEvidenceText (@($all | Select-Object -First 5) -join ', ')
        if ($texts.Count -and -not $mine) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnethost.probing-path-configured' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "runtimeconfig.json names extra assembly directories: $(Get-TcpkWinPathLeaf $main)" -File $main `
                -Evidence "additionalProbingPaths=$list; $why" -AttributionBasis 'established-footprint' -Subject $main -Dimension 'dotnet-probing-configured' -ObsValue "$($texts.Count)" -Cwe @('CWE-427') `
                -Description ('The .NET host looks in these directories only for files that deps.json lists and the application directory lacks. ' +
                    'No such file that a standard user can supply was found, so this is for information.') `
                -Fix 'Ship every assembly in the application directory and remove additionalProbingPaths.'
        }
        if ($dev) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnethost.runtimeconfig-dev-shipped' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "Development configuration shipped: $(Get-TcpkWinPathLeaf $dev)" -File $dev `
                -Evidence "additionalProbingPaths=$(ConvertTo-TcpkEvidenceText (@($devTexts | Select-Object -First 5) -join ', ')); $why" `
                -AttributionBasis 'established-footprint' -Subject $dev -Dimension 'dotnet-dev-config' -ObsValue "$($devTexts.Count)" -Cwe @('CWE-489') `
                -Description ('The build writes this file for the developer''s machine, and the .NET host reads it wherever it is present. It adds ' +
                    'the package directories of the build machine to the places the host takes assemblies from.') `
                -Fix 'Leave *.runtimeconfig.dev.json out of the installer. dotnet publish does not write it.'
        }
    }
    foreach ($h in @(Get-TcpkDotnetBestHits -Hits $hits)) {
        New-TcpkFinding -Module 'static' -RuleId 'dotnethost.probing-path-writable' -Severity $h.Grade.Severity -Confidence $h.Grade.Confidence `
            -Title "Assembly the .NET host takes from a probing path can be supplied by a standard user: $($h.Subject)" -File $h.File `
            -Evidence "additionalProbingPaths=$(ConvertTo-TcpkEvidenceText $h.Text); $($h.Evidence)" `
            -AttributionBasis 'established-footprint' -Subject $h.Subject -Dimension 'dotnet-probing-path' -ObsValue $h.Risk.How -Cwe @('CWE-427') `
            -Description ("deps.json lists $(Get-TcpkWinPathLeaf $h.Risk.Path), the application directory does not have it, and the .NET host looks for it at " +
                "$($h.Risk.Path). $($h.Note)") `
            -Fix 'Ship the assembly in the application directory and remove the probing path, or let only SYSTEM and Administrators write to it.'
    }
}

# Can a standard user decide a file that a single-file program unpacks and loads?
# Returns [pscustomobject]@{ State = 'plantable'|'add-only'|'closed'|'skipped'; Risk; Grants }.
function Get-TcpkDotnetExtractRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$Image, [Parameter(Mandatory)][string]$Dir)
    $res = [pscustomobject]@{ State = 'closed'; Risk = $null; Grants = @() }
    $code = @(Get-TcpkDotnetBundleCode -Bundle $Image.Bundle)
    if ($code.Count -gt $script:TcpkDotnetMaxBundleFiles) {
        Add-TcpkDotnetSkip -Run $Run -Text "only the first $script:TcpkDotnetMaxBundleFiles of $($code.Count) files that $($Image.Path) unpacks were checked"
        $code = @($code | Select-Object -First $script:TcpkDotnetMaxBundleFiles)
    }
    foreach ($e in $code) {
        $full = Join-TcpkDotnetPath -Base $Dir -Rel $e.Rel
        if (-not $full) { Add-TcpkDotnetSkip -Run $Run -Text "'$($e.Rel)' in $($Image.Path) is not a path below a directory"; continue }
        $r = Get-TcpkDotnetFileRisk -Target (Resolve-TcpkLoadPointDll -Value $full -DefaultExtension '') -Root $Run.Root
        if ($r.Skip) { Add-TcpkDotnetSkip -Run $Run -Text $r.Skip; $res.State = 'skipped'; $res.Risk = $r; return $res }
        if ($r.How) { $res.State = 'plantable'; $res.Risk = $r; return $res }
        if ($res.State -eq 'closed') {
            $res.Risk = $r
            if ($r.State -eq 'present') { $res.Grants = @((Get-TcpkFileReplaceGrants -Path $full).AddOnly) }
            if ($res.Grants.Count) { $res.State = 'add-only' }
        }
    }
    return $res
}

# The programs and libraries among the files a bundle unpacks.
function Get-TcpkDotnetBundleCode {
    param([Parameter(Mandatory)]$Bundle)
    @($Bundle.Extracted | Where-Object { $_.Type -eq 1 -or $_.Type -eq 2 -or [regex]::IsMatch("$($_.Rel)", '(?i)\.(?:dll|exe)$') })
}

# Extraction directory of single-file programs that a service or task runs as another account.
function Get-TcpkDotnetBundleFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($img in @($Run.Images.Values | Where-Object { $_ -and $_.Bundle })) {
        if (-not @(Get-TcpkDotnetBundleCode -Bundle $img.Bundle).Count) { continue }
        $key = ConvertTo-TcpkLoaderKey $img.Path
        $cmds = @($Run.Commands | Where-Object { (ConvertTo-TcpkLoaderKey $_.Image) -eq $key })
        if ($Run.HostToken -notlike '*,tasks:evaluated') { Add-TcpkDotnetSkip -Run $Run -Text "scheduled tasks that start a single-file program of the target ($($Run.HostToken))" }
        foreach ($c in $cmds) {
            if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text 'time ran out before every single-file program was checked'; return }
            $ctx = @((New-TcpkDotnetLoader -Run $Run -Contexts $c.Contexts).Contexts | Where-Object { @('system', 'service-account') -contains "$($_.Class)" }) | Select-Object -First 1
            if (-not $ctx) { continue }
            $svc = ''
            if ($c.Kind -eq 'service') { $svc = "$($c.Name)" }
            $env1 = Get-TcpkLoaderEnvironment -ServiceName $svc -IncludeMachine
            if (-not $env1.Ok) { Add-TcpkDotnetSkip -Run $Run -Text "environment of $($ctx.Tag) was not read"; continue }
            $x = Get-TcpkDotnetExtractDir -Image $img -Context $ctx -LoaderEnv $env1
            if ($x.Skip) { Add-TcpkDotnetSkip -Run $Run -Text $x.Skip; continue }
            if (-not $seen.Add("$(ConvertTo-TcpkLoaderKey $x.Dir)|$($img.Path)|$($x.Source)")) { continue }
            $r = $null
            if ($x.Dir) { $r = Get-TcpkDotnetExtractRisk -Run $Run -Image $img -Dir $x.Dir }
            if ($r -and $r.State -eq 'skipped') { continue }
            New-TcpkDotnetBundleFinding -Image $img -Context $ctx -Extract $x -Result $r -HostToken $Run.HostToken
        }
    }
}

function New-TcpkDotnetBundleFinding {
    param([Parameter(Mandatory)]$Image, [Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Extract, [AllowNull()]$Result, [string]$HostToken)
    $leaf = Get-TcpkWinPathLeaf $Image.Path
    $state = 'not-evaluated'
    if ($Result) { $state = $Result.State }
    $ev = "base=$(ConvertTo-TcpkEvidenceText $Extract.Text); base-source=$($Extract.Source); bundle-id=$(ConvertTo-TcpkEvidenceText $Image.Bundle.BundleId); extract-dir=$(ConvertTo-TcpkEvidenceText $Extract.Dir); extract-state=$state"
    $who = "loader=$($Context.Tag); loader-class=$($Context.Class); loader-host=$HostToken"
    $what = "$leaf is a .NET single-file program that unpacks libraries before it starts, and $($Context.Tag) runs it. "
    # A base set for the whole machine is host state, whoever can write to it.
    if ($Extract.Source -eq 'machine' -or @('plantable', 'add-only') -notcontains $state) {
        $say = "It unpacks to $($Extract.Dir), where a standard user can neither supply nor replace those files."
        if ($Extract.Source -eq 'account-temp') { $say = 'It unpacks below the temp directory in the profile of that account, which this check does not read.' }
        elseif ($Extract.Source -eq 'machine') { $say = "The machine environment sends it to $($Extract.Dir). That variable applies to every .NET program on this host and was not set by the target." }
        return (New-TcpkFinding -Module 'static' -RuleId 'dotnethost.bundle-extract-base' -Severity 'INFO' -Confidence 'Inferred' `
            -Title "Single-file program unpacks libraries when a service or task starts it: $leaf" -File $Image.Path -Evidence "$ev; $who" `
            -AttributionBasis 'established-footprint' -Subject $Image.Path -Dimension "dotnet-bundle-base:$($Context.Tag)" -ObsValue $state -Cwe @('CWE-377') `
            -Description ($what + $say) -Fix 'Publish without IncludeNativeLibrariesForSelfExtract, or keep the extraction directory writable only by the account that runs the program.')
    }
    $sev = 'HIGH'
    $grants = @($Result.Risk.Grants)
    $title = "Libraries of a privileged single-file program can be supplied by a standard user: $leaf"
    $say = "The host uses a directory that is already there and keeps the files it finds in it. $(Format-TcpkLoadTargetHow -Grants $Result.Risk)"
    if ($state -eq 'add-only') {
        $sev = 'LOW'
        $grants = @($Result.Grants)
        $title = "A standard user can add files beside the unpacked libraries of a privileged single-file program: $leaf"
        $say = 'The unpacked files are there and a standard user can neither overwrite nor remove them, but can add files to their directory. That matters only for a library name that is loaded from there and not part of the bundle.'
    }
    New-TcpkFinding -Module 'static' -RuleId 'dotnethost.bundle-extract-plantable' -Severity $sev -Confidence 'Inferred' -Title $title -File $Image.Path `
        -Evidence "$ev; file=$(ConvertTo-TcpkEvidenceText $Result.Risk.Path); state=$($Result.Risk.State); grants: $($grants -join ', '); item=$(if ($state -eq 'add-only') { 'dir' } else { $Result.Risk.Item }); $who; plant-dir=$(Get-TcpkWinPathDir $Result.Risk.Path)" `
        -AttributionBasis 'established-footprint' -Subject $Extract.Dir -Dimension 'dotnet-bundle-extract' -ObsValue $state -Cwe @('CWE-427', 'CWE-377') `
        -Description ($what + "It unpacks to $($Extract.Dir). $say This is a lead: which temp directory the host of this program uses on Windows, and that it " +
            'keeps files placed there beforehand, has to be confirmed on a test machine.') `
        -Fix 'Set DOTNET_BUNDLE_EXTRACT_BASE_DIR in the Environment value of the service to a directory only its account and administrators can write, or publish without IncludeNativeLibrariesForSelfExtract.'
}

# One thing an environment makes a .NET program load.
#   Settings  the variables as 'NAME=value'
#   Tied      a service or script sets one of them; $false when they all come from the machine
#   Off       why the setting has no effect, '' when it has one
#   Risks     Get-TcpkDotnetFileRisk of each file it names
function New-TcpkDotnetLoad {
    param([string]$Kind, [string]$Runtime = '.NET', [object[]]$Vars = @(), [string[]]$Doubts = @(), [string]$Off = '')
    [pscustomobject]@{
        Kind = $Kind; Runtime = $Runtime; Name = "$($Vars[0].Name)"; Settings = @($Vars | ForEach-Object { "$($_.Name)=$($_.RawValue)" })
        Tied = (@($Vars | Where-Object { -not $_.Ambient }).Count -gt 0); Computed = (@($Vars | Where-Object { $_.Computed }).Count -gt 0)
        Off = $Off; Risks = @(); Doubts = @($Doubts | Where-Object { $_ })
    }
}

# Active profilers, startup hooks and the runtime directory in one environment (New-TcpkDotnetLoad).
#   -App        Get-TcpkDotnetCommandApp, or $null when the program is not known
#   -NamesOnly  do not look at the files
function Get-TcpkDotnetEnvLoads {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$LoaderEnv, [AllowNull()]$App, [string]$Identity = 'system', [switch]$NamesOnly)
    $common = @{ LoaderEnv = $LoaderEnv; Identity = $Identity; Root = $Run.Root }
    $doubt = @()
    $archs = @('x64', 'x86')
    if ($App -and $App.Arch) { $archs = @($App.Arch) }
    if (-not $App) { $doubt += 'which .NET program gets this environment' }
    elseif (-not $App.Arch) { $doubt += 'whether the program runs as 64-bit or 32-bit' }
    elseif ($App.Arch -eq 'arm64') { $doubt += 'how the runtime reads these variables on ARM64' }
    if ($App -and $App.Doubt) { $doubt += $App.Doubt }
    $cfg = Get-TcpkDotnetAppConfig -Run $Run -App $App
    $major = 0
    if ($cfg -and "$($cfg.Tfm)" -match '^net([0-9]{1,4})\.') { $major = [int]$Matches[1] }
    $noDiag = Test-TcpkDotnetDiagnosticsOff -LoaderEnv $LoaderEnv -Major $major

    foreach ($set in $script:TcpkDotnetProfilerSets) {
        if ($App -and $App.Runtime -ne $set.Runtime) { continue }
        if ($set.Runtime -eq 'core' -and ($noDiag -or ($major -and $set.From -gt $major))) { continue }
        $vars = @(Get-TcpkDotnetProfilerSwitch -LoaderEnv $LoaderEnv -Set $set)
        if (-not $vars.Count) { continue }
        foreach ($s in '', '_64', '_32', '_ARM64') { $vars += @(Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name "$($set.Path)$s" | Where-Object { $_ }) }
        $out = New-TcpkDotnetLoad -Kind 'profiler' -Runtime $set.Label -Vars $vars -Doubts (@($doubt) + @($set.Doubt | Where-Object { $_ }))
        if ($App -and $set.Runtime -eq 'framework' -and -not $App.Clr4) { $out.Doubts += 'whether the program runs on .NET Framework 4 or later (earlier versions do not read the path variable)' }
        if ($NamesOnly) { $out; continue }
        $out.Tied = $false
        foreach ($a in $archs) {
            $found = Get-TcpkDotnetProfiler -LoaderEnv $LoaderEnv -Set $set -Arch $a
            if ($found.Tied) { $out.Tied = $true }
            if ($found.Skip) {
                # Kept with the files, so the setting does not read as one that names no file.
                if (-not @($out.Risks | Where-Object { $_.Skip -eq $found.Skip }).Count) {
                    $out.Risks += [pscustomobject]@{ Path = $found.Clsid; State = ''; How = ''; Item = ''; Grants = @(); Object = ''; InRoot = $false; Adds = $false; Doubts = @(); Skip = $found.Skip }
                }
                continue
            }
            if ($found.DllVar -and $found.DllVar.Computed) { continue }
            $r = Get-TcpkDotnetProfilerRisk -Found $found @common -Bitness $(if ($a -eq 'x86') { '32' } else { '64' })
            if ($r -and -not @($out.Risks | Where-Object { $_.Path -ieq $r.Path }).Count) { $out.Risks += $r }
            if ($found.Via -eq 'none') { $out.Off = 'no-dll-registered' }
        }
        if ($out.Risks.Count) { $out.Off = '' }
        $out
    }
    if ($App -and $App.Runtime -ne 'core') { return }

    $v = Get-TcpkLoaderEnvValue -LoaderEnv $LoaderEnv -Name 'DOTNET_STARTUP_HOOKS'
    if ($v -and ("$($v.Value)".Trim() -or $v.Computed)) {
        # The assembly is the same for both architectures.
        $out = New-TcpkDotnetLoad -Kind 'startup-hook' -Vars @($v) -Doubts @($doubt | Where-Object { $_ -notlike '*64-bit*' })
        if ($cfg -and $cfg.HooksOff) { $out.Off = 'switched-off-in-runtimeconfig' }
        if ($App -and (-not $cfg -or -not $cfg.Ok)) { $out.Doubts += 'whether the configuration of the program, which was not read, switches hooks off' }
        elseif ($cfg -and $cfg.Tfm -like 'netcoreapp[12].*') { $out.Doubts += "whether $($cfg.Tfm) has startup hooks (known from .NET Core 3.0 on)" }
        $h = Split-TcpkDotnetHooks -Value "$($v.Value)"
        if ($h.Broken.Count) { $out.Doubts += "whether the program starts, because '$($h.Broken[0])' is neither a full path nor an assembly name" }
        if (-not $out.Off -and -not $NamesOnly) { foreach ($f in $h.Files) { $out.Risks += Resolve-TcpkDotnetValue -Var $v -Value $f @common -Bitness '64' } }
        $out
    }

    # Only an apphost looks for the runtime; dotnet.exe uses its own directory.
    if ($App -and -not $App.AppHost) { return }
    foreach ($a in $archs) {
        $v = Get-TcpkDotnetRootVar -LoaderEnv $LoaderEnv -Arch $a
        if (-not $v) { continue }
        $out = New-TcpkDotnetLoad -Kind 'runtime-root' -Vars @($v) -Doubts $doubt
        if ($NamesOnly) { $out; break }
        if ($App -and (Test-TcpkLoadPointFile (Join-TcpkDotnetPath -Base (Get-TcpkWinPathDir $App.Path) -Rel 'hostfxr.dll'))) { $out.Off = 'self-contained' }
        if ($App -and $App.Bundle -and $cfg -and $cfg.OwnRuntime) { $out.Off = 'self-contained' }
        # .NET 5 does not know DOTNET_ROOT_<ARCH>, and from .NET 9 an apphost can be built to ignore the variable.
        if (-not $cfg -or $App.Bundle -or $cfg.Tfm -notmatch '^net[678]\.0') { $out.Doubts += 'whether the apphost of this .NET version follows the variable' }
        if (-not $out.Off -and -not $out.Computed) { $out.Risks += Get-TcpkDotnetRootRisk -Var $v @common -Bitness $(if ($a -eq 'x86') { '32' } else { '64' }) }
        $out
        break
    }
}

$script:TcpkDotnetLoadText = @{
    'profiler'     = @{ Dim = 'dotnet-profiler'; Title = 'CLR profiler DLL'; Inventory = 'CLR profiler is switched on'
        Text = 'The runtime loads the profiler DLL into the process before any managed code runs.'
        Fix = 'Remove the profiler variables from the service, or keep the DLL in a directory only SYSTEM and Administrators can write.' }
    'startup-hook' = @{ Dim = 'dotnet-startup-hook'; Title = '.NET startup hook'; Inventory = '.NET startup hook is set'
        Text = 'The runtime loads the startup hook assembly and runs it before the Main method of the application. Without the file the application does not start.'
        Fix = 'Remove DOTNET_STARTUP_HOOKS from the service, or keep the assembly in a directory only SYSTEM and Administrators can write.' }
    'runtime-root' = @{ Dim = 'dotnet-runtime-root'; Title = '.NET runtime directory'; Inventory = '.NET runtime directory is set'
        Text = 'The application takes hostfxr.dll from the highest version directory below host\fxr in this runtime directory, and that DLL starts the runtime. A missing 999.0.0 stands for any version above the installed ones.'
        Fix = 'Point DOTNET_ROOT at a runtime directory only SYSTEM and Administrators can write, or remove it and use the installed runtime.' }
}

# What an Off value of New-TcpkDotnetLoad means for a setting of a service.
$script:TcpkDotnetOffText = @{
    'no-dll-registered'             = 'No path is set and HKLM registers no DLL for the class, so none was found that the setting makes the service load.'
    'switched-off-in-runtimeconfig' = 'The configuration of the program switches startup hooks off, so the setting has no effect on it.'
    'self-contained'                = 'The program brings its own runtime, so the setting has no effect on it.'
}

# Variables in the Environment value of the services that run the target.
function Get-TcpkDotnetServiceFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [System.Collections.IDictionary]$Reach = @{})
    $hits = @{ 'profiler' = [ordered]@{}; 'startup-hook' = [ordered]@{}; 'runtime-root' = [ordered]@{} }
    foreach ($c in @($Run.Commands | Where-Object { $_.Kind -eq 'service' })) {
        if (Test-TcpkCheckBudgetExpired) { Add-TcpkDotnetSkip -Run $Run -Text 'time ran out before every service was checked'; break }
        $svc = Get-TcpkDotnetService -Run $Run -Name "$($c.Name)"
        $env1 = Get-TcpkLoaderEnvironment -ServiceName "$($c.Name)" -IncludeMachine
        foreach ($s in @($env1.Sources | Where-Object { -not $_.Ok })) { Add-TcpkDotnetSkip -Run $Run -Text "$($s.Source) environment of service $($c.Name) was not read ($($s.Error))" }
        $app = Get-TcpkDotnetCommandApp -Run $Run -Command $c
        $ident = 'service-account'
        if ("$($svc.Class)" -eq 'system') { $ident = 'system' }
        $loader = New-TcpkDotnetLoader -Run $Run -Contexts $c.Contexts
        $key = "HKLM\SYSTEM\CurrentControlSet\Services\$($c.Name)"
        foreach ($l in @(Get-TcpkDotnetEnvLoads -Run $Run -LoaderEnv $env1 -App $app -Identity $ident)) {
            if (-not $l.Tied) {
                # Host state: the service only inherits it (Get-TcpkDotnetAmbientFindings).
                if ($app) { $k = "$($l.Kind)|$($l.Runtime)"; $Reach[$k] = @($Reach[$k] | Where-Object { $_ }) + "$($c.Name)" }
                continue
            }
            $plant = 0
            foreach ($r in @($l.Risks)) {
                $r.Doubts = @($r.Doubts) + @($l.Doubts)
                if ($r.Skip) { Add-TcpkDotnetSkip -Run $Run -Text "service $($c.Name): $($r.Skip)"; continue }
                # A per-user service runs as the user who would place the file.
                if (-not $r.Adds -or $svc.PerUser) { continue }
                $plant++
                # The runtime directory itself: the version directory in the path is an example.
                $what = $r.Path
                if ($l.Kind -eq 'runtime-root') { $what = [regex]::Replace($r.Path, '\\host\\fxr\\[^\\]+\\hostfxr\.dll$', '') }
                Add-TcpkDotnetHit -Hits $hits[$l.Kind] -Subject $what -Risk $r -Loader $loader -Sure (-not @($r.Doubts).Count) -Source "service:$($c.Name)" -File $key -Text (Format-TcpkDotnetSettings $l.Settings)
            }
            if ($plant) { continue }
            $t = $script:TcpkDotnetLoadText[$l.Kind]
            $say = 'No file that a standard user can supply from outside the install directory was found, so this is for information.'
            if ($l.Off) { $say = $script:TcpkDotnetOffText[$l.Off] }
            elseif ($svc.PerUser) { $say = 'The service runs as the logged-on user, so a file that user supplies crosses no boundary.' }
            elseif ($l.Computed -or @($l.Risks | Where-Object { $_.Skip }).Count) { $say = 'Whether a standard user can supply the file was not established.' }
            New-TcpkFinding -Module 'static' -RuleId "dotnethost.$($l.Kind)-configured" -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$($t.Inventory) for service $($c.Name) ($($l.Runtime))" -File $key `
                -Evidence "source=service:$($c.Name); $(Format-TcpkDotnetSettings $l.Settings); $(Format-TcpkDotnetRisks -Load $l); loader=$($loader.Token); loader-class=$($loader.Class)" `
                -AttributionBasis 'established-footprint' -Subject "$key\Environment" -Dimension "$($t.Dim)-configured:$($l.Runtime)" -ObsValue $l.Kind -Cwe @('CWE-427') `
                -Description "The Environment value of the service sets it. $($t.Text) $say" `
                -Fix 'Check that the setting is wanted on a production system, and remove it if not.'
        }
    }
    foreach ($kind in 'profiler', 'startup-hook', 'runtime-root') {
        $t = $script:TcpkDotnetLoadText[$kind]
        foreach ($h in @(Get-TcpkDotnetBestHits -Hits $hits[$kind])) {
            New-TcpkFinding -Module 'static' -RuleId "dotnethost.$kind-plantable" -Severity $h.Grade.Severity -Confidence $h.Grade.Confidence `
                -Title "$($t.Title) of a service can be supplied by a standard user: $($h.Subject)" -File $h.File `
                -Evidence "source=$($h.Source); $($h.Text); $($h.Evidence)" `
                -AttributionBasis 'established-footprint' -Subject $h.Subject -Dimension $t.Dim -ObsValue $h.Risk.How -Cwe @('CWE-427', 'CWE-732') `
                -Description "The Environment value of $($h.Source) names it. $($t.Text) $($h.Note)" -Fix $t.Fix
        }
    }
}

# 'NAME=value; NAME=value' for an Evidence string.
function Format-TcpkDotnetSettings {
    param([string[]]$Settings)
    (@($Settings | ForEach-Object { ConvertTo-TcpkEvidenceText (Get-TcpkRedact $_) }) -join '; ')
}

# What was found out about the files of one setting, for an Evidence string.
function Format-TcpkDotnetRisks {
    param([Parameter(Mandatory)]$Load)
    if ($Load.Off) { return "effect=$($Load.Off)" }
    if ($Load.Computed) { return 'file=computed-at-run-time' }
    $r = @($Load.Risks | Select-Object -First 4 | ForEach-Object {
        $s = $_.State
        if ($_.Skip) { $s = 'not-evaluated' } elseif ($_.How) { $s = "$s,standard-user-can-$($_.How)" }
        "$(ConvertTo-TcpkEvidenceText $_.Path) ($s)"
    })
    if (-not $r.Count) { return 'file=none' }
    return "file=$($r -join ', ')"
}

# Why Get-TcpkLauncherEnvAssignments gives nothing for a script that is there, '' when it was read.
function Get-TcpkDotnetScriptGap {
    param([Parameter(Mandatory)][string]$Path)
    $fs = $null
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        if ($fs.Length -gt 1MB) { return 'over 1 MB' }      # its -MaxBytes
        return ''
    } catch [System.IO.FileNotFoundException] { return '' }
    catch [System.IO.DirectoryNotFoundException] { return '' }
    catch { return "$($_.Exception.Message)" }
    finally { if ($fs) { $fs.Dispose() } }
}

# Host variables in the scripts the target ships.
function Get-TcpkDotnetLauncherFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [bool]$Measure)
    $n = 0
    foreach ($f in @($Run.Files.Scripts)) {
        if ($n -ge $script:TcpkDotnetMaxScripts -or (Test-TcpkCheckBudgetExpired)) {
            Add-TcpkDotnetSkip -Run $Run -Text "$($Run.Files.Scripts.Count - $n) of $($Run.Files.Scripts.Count) launcher scripts were not read"
            break
        }
        $n++
        $gap = Get-TcpkDotnetScriptGap -Path $f
        if ($gap) { Add-TcpkDotnetSkip -Run $Run -Text "launcher script $f was not read ($gap)"; continue }
        if (-not @(Get-TcpkLauncherEnvAssignments -Path $f -Names $script:TcpkDotnetHostVars).Count) { continue }
        $env1 = Get-TcpkLoaderEnvironment -LauncherPath @($f)
        $k = ConvertTo-TcpkLoaderKey $f
        $runs = @(foreach ($c in @($Run.Commands)) { if ($c.PathKeys.Contains($k)) { $c.Contexts } })
        $loader = New-TcpkDotnetLoader -Run $Run -Contexts $runs
        $items = New-Object 'System.Collections.Generic.List[object]'
        foreach ($l in @(Get-TcpkDotnetEnvLoads -Run $Run -LoaderEnv $env1 -App $null -Identity $loader.Class -NamesOnly:(-not $Measure))) { $items.Add($l) }
        foreach ($name in 'DOTNET_ADDITIONAL_DEPS', 'DOTNET_BUNDLE_EXTRACT_BASE_DIR') {
            $v = Get-TcpkLoaderEnvValue -LoaderEnv $env1 -Name $name
            if (-not $v -or (-not "$($v.Value)".Trim() -and -not $v.Computed)) { continue }
            $it = New-TcpkDotnetLoad -Kind $name -Vars @($v)
            if ($Measure -and $name -eq 'DOTNET_BUNDLE_EXTRACT_BASE_DIR' -and -not $v.Computed) { $it.Risks = @(Get-TcpkDotnetLauncherExtract -Run $Run -LoaderEnv $env1 -Class $loader.Class) }
            $items.Add($it)
        }
        # setx and the like change later sessions, not what this script starts.
        foreach ($a in @($env1.Persistent | Where-Object { $script:TcpkDotnetHostVars -contains $_.Name })) {
            $v = New-TcpkLoaderEnvVar -Name $a.Name -Value $a.Resolved -RawValue $a.Value -Source 'launcher' -Origin $f -Computed ([bool]$a.Computed)
            $items.Add((New-TcpkDotnetLoad -Kind "$($a.Name) for the $($a.Scope)" -Vars @($v) -Off "written-for-the-$($a.Scope)"))
        }
        foreach ($it in $items) {
            if (-not $Measure -and -not $it.Off) { $it.Off = 'not-evaluated' }
            New-TcpkDotnetLauncherFinding -Run $Run -Script $f -Item $it -Loader $loader
        }
    }
}

# Files the single-file programs of the target unpack below the base directory a script sets.
function Get-TcpkDotnetLauncherExtract {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$LoaderEnv, [string]$Class)
    foreach ($img in @($Run.Images.Values | Where-Object { $_ -and $_.Bundle })) {
        if (-not @(Get-TcpkDotnetBundleCode -Bundle $img.Bundle).Count) { continue }
        $x = Get-TcpkDotnetExtractDir -Image $img -Context ([pscustomobject]@{ Class = $Class }) -LoaderEnv $LoaderEnv
        if ($x.Skip) { Add-TcpkDotnetSkip -Run $Run -Text $x.Skip; continue }
        $r = Get-TcpkDotnetExtractRisk -Run $Run -Image $img -Dir $x.Dir
        if ($r.State -eq 'plantable') { $r.Risk }
    }
}

# INFO for a setting that names nothing a standard user can supply, a lead otherwise. Never Confirmed
# above INFO: whether the script gets to the line, and what it starts after it, is not worked out.
function New-TcpkDotnetLauncherFinding {
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Script, [Parameter(Mandatory)]$Item, [Parameter(Mandatory)]$Loader)
    foreach ($r in @($Item.Risks | Where-Object { $_.Skip })) { Add-TcpkDotnetSkip -Run $Run -Text "$Script : $($r.Skip)" }
    $bad = @($Item.Risks | Where-Object { $_.Adds -and -not $_.Skip }) | Select-Object -First 1
    $sev = 'INFO'; $conf = 'Confirmed'; $note = ''; $tail = "loader=$($Loader.Token)"
    if ($bad) {
        $g = Get-TcpkDotnetGrade -Loader $Loader -Sure $false -Exists ($bad.State -eq 'present') -PlantDir (Get-TcpkWinPathDir $bad.Path)
        $sev = $g.Severity; $conf = $g.Confidence
        $note = " It names $($bad.Path). $(Format-TcpkLoadTargetHow -Grants $bad) $($g.Note) This is a lead: whether the script reaches the line, and which program it starts with the variable, has to be checked by hand."
        $tail = "grants: $(@($bad.Grants) -join ', '); item=$($bad.Item); $(@($g.Evidence) -join '; ')"
    }
    New-TcpkFinding -Module 'static' -RuleId 'dotnethost.launcher-sets-host-var' -Severity $sev -Confidence $conf `
        -Title "Shipped launcher sets $($Item.Name): $(Get-TcpkWinPathLeaf $Script)" -File $Script `
        -Evidence "$(Format-TcpkDotnetSettings $Item.Settings); $(Format-TcpkDotnetRisks -Load $Item); $tail" `
        -AttributionBasis 'established-footprint' -Subject "$Script|$($Item.Kind)|$($Item.Runtime)" -Dimension 'dotnet-launcher-env' -ObsValue $sev -Cwe @('CWE-427') `
        -Description "A script shipped with the application sets a variable that decides what the .NET host or runtime loads into the programs the script starts.$note" `
        -Fix 'Remove the variable from the script, or point it at a path inside the install directory that only administrators can write.'
}

# Profiler and startup hook set for the whole machine or for the scanning user: state of this host,
# not of the target. INFO, and only for a runtime the target uses.
function Get-TcpkDotnetAmbientFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [System.Collections.IDictionary]$Reach = @{})
    $scopes = @(@{ Name = 'machine'; Env = (Get-TcpkLoaderEnvironment -IncludeMachine); Key = $script:TcpkMachineEnvKey })
    if (-not $scopes[0].Env.Ok) { Add-TcpkDotnetSkip -Run $Run -Text 'the machine environment was not read' }
    $u = Read-TcpkRegKeyRaw -Key 'HKCU\Environment' -View '64'
    $vars = @(foreach ($v in @($u.Values)) {
        $x = New-TcpkLoaderEnvVar -Name "$($v.Name)" -Value "$($v.Value)" -RawValue "$($v.Value)" -Source 'user' -Origin 'HKCU\Environment' -Ambient $true
        $x.Effective = $true
        $x
    })
    if ($u.Ok) { $scopes += @{ Name = 'user'; Env = [pscustomobject]@{ Vars = $vars }; Key = 'HKCU\Environment' } }
    else { Add-TcpkDotnetSkip -Run $Run -Text "the environment of the scanning user was not read ($($u.Error))" }

    foreach ($s in $scopes) {
        foreach ($l in @(Get-TcpkDotnetEnvLoads -Run $Run -LoaderEnv $s.Env -App $null -NamesOnly)) {
            # A DOTNET_ROOT for everybody is how a runtime outside Program Files is installed.
            if ($l.Kind -eq 'runtime-root') { continue }
            $kind = 'core'
            if ($l.Runtime -eq '.NET Framework') { $kind = 'framework' }
            if ($Run.Runtimes -notcontains $kind) { continue }
            $t = $script:TcpkDotnetLoadText[$l.Kind]
            $who = 'none-found'
            if ($s.Name -eq 'machine') {
                $hit = @($Reach["$($l.Kind)|$($l.Runtime)"] | Where-Object { $_ } | Select-Object -First 5)
                if ($hit.Count) { $who = $hit -join ',' }
            }
            New-TcpkFinding -Module 'static' -RuleId "dotnethost.$($l.Kind)-configured" -Severity 'INFO' -Confidence 'Confirmed' `
                -Title "$($t.Inventory) in the $($s.Name) environment ($($l.Runtime))" -File $s.Key `
                -Evidence "scope=$($s.Name); $(Format-TcpkDotnetSettings $l.Settings); target-services=$(ConvertTo-TcpkEvidenceText $who)" `
                -AttributionBasis 'unproven' -Subject "$($s.Key)\$($l.Name)" -Dimension "$($t.Dim)-ambient" -ObsValue $s.Name -Cwe @('CWE-427') `
                -Description ("$($t.Text) The variable applies to every program that gets this environment, the audited one included. Nothing ties it to the " +
                    'target: it is state of this host, reported because it changes what the target loads here.') `
                -Fix 'Check that the profiler or hook belongs to a monitoring product installed on this host. If nobody installed it, find out how it was set.'
        }
    }
}

# One record for everything that was not read, so it does not pass as clean.
function New-TcpkDotnetSkipFinding {
    param([Parameter(Mandatory)]$Run)
    if (-not $Run.Skipped.Count) { return }
    New-TcpkFinding -Module 'static' -RuleId 'dotnethost.not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
        -Title "$($Run.Skipped.Count) .NET host load item(s) could not be evaluated" -File $Run.Root `
        -Evidence "count=$($Run.Skipped.Count); items=$(@($Run.Skipped | Select-Object -First 12) -join ' / ')" `
        -Subject $Run.Root -Dimension 'dotnet-not-evaluated' -ObsValue "$($Run.Skipped.Count)" `
        -Description 'These parts of the .NET host check were not decided. That is not a clean result for them.' `
        -Fix 'Run the audit elevated on the Windows host where the application is installed, and check the named items by hand.'
}
