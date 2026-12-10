#requires -Version 5.1
# Can a standard user put another directory in the place of a protected one? The permissions of a
# directory do not hold what the directory above it allows: whoever may rename the protected directory and
# create one in its parent decides what is at that path from then on, programs included.
#
# Both steps have to be open to the same person (documented access rights):
#   rename away   DELETE on the directory, or FILE_DELETE_CHILD on its parent
#   create again  FILE_ADD_SUBDIRECTORY on the parent
# WriteDAC or WriteOwner on the parent leads to both. Modify holds DELETE and not FILE_DELETE_CHILD.
#
# Windows refuses to rename a directory while a file below it is open, and a running service keeps its
# image open. Whether there is a moment without one was not measured, so this is a lead (Inferred) and
# claims no boundary.

$script:TcpkDirSwapBits = [ordered]@{
    'AddSubdirectory' = 0x00000002      # in the place of AddFile, see ConvertTo-TcpkDirSwapAces
    'DeleteChild'     = 0x00000040
    'WriteDAC'        = 0x00040000
    'WriteOwner'      = 0x00080000
}

# The entries of a parent directory with the right to add a directory in the place of the right to add a
# file. Resolve-TcpkFileReplace then answers the question for a directory: remove it and create another.
# It maps generic rights itself, and each of them holds both rights or neither.
function ConvertTo-TcpkDirSwapAces {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Aces)
    foreach ($a in @($Aces | Where-Object { $_ })) {
        $n = [int]$a.Mask -band (-bnot 0x2)
        if (($n -band 0x4) -ne 0) { $n = $n -bor 0x2 }
        [pscustomobject]@{ Type = $a.Type; Sid = $a.Sid; Mask = $n; InheritOnly = $a.InheritOnly }
    }
}

# Who can swap one directory. Returns { Ok; Parent; Grants; Unread }. Ok=$false: a DACL was not read
# (Unread names it). No grants for the root of a volume, which has no parent.
#   -Cache  hashtable kept by the caller for one run: path -> Get-TcpkFileAceList record
function Get-TcpkDirSwapGrants {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir, [hashtable]$Cache = @{})
    $up = "$([System.IO.Path]::GetDirectoryName($Dir.TrimEnd('\', '/')))"
    $res = [pscustomobject]@{ Ok = $true; Parent = $up; Grants = @(); Unread = '' }
    if (-not $up) { return $res }
    foreach ($x in $Dir, $up) {
        if (-not $Cache.ContainsKey($x)) { $Cache[$x] = Get-TcpkFileAceList -Path $x }
        if (-not $Cache[$x].Ok -and -not $res.Unread) { $res.Ok = $false; $res.Unread = $x }
    }
    if (-not $res.Ok) { return $res }
    $res.Grants = @(foreach ($r in @(Resolve-TcpkFileReplace -FileAces @($Cache[$Dir].Aces) -DirAces @(ConvertTo-TcpkDirSwapAces $Cache[$up].Aces))) {
        if (-not ($r.ViaDir -or $r.ViaDelete)) { continue }
        $who = Get-TcpkSidDisplayName $r.Sid
        $n = @(Get-TcpkMaskNames -Mask $r.Dir -Bits $script:TcpkDirSwapBits)
        if ($n.Count) { "$who -> $($n -join ',') on the parent" }
        if ($r.ViaDelete -and ($r.File -band 0x10000) -ne 0) { "$who -> Delete on the directory" }
    })
    return $res
}

# The nearest directory at or above -Dir that a standard user can swap, $null when there is none.
# Permissions that were not read go to -Open.
function Find-TcpkSwappableDir {
    param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][hashtable]$Cache, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $cur = $Dir
    while ($cur) {
        # Every directory of the tree has the same ones above it.
        $k = "swap|$cur"
        if (-not $Cache.ContainsKey($k)) { $Cache[$k] = Get-TcpkDirSwapGrants -Dir $cur -Cache $Cache }
        $s = $Cache[$k]
        if (-not $s.Ok) {
            $t = "permissions of $($s.Unread) (whether the directory below it can be replaced)"
            if (-not $Open.Contains($t)) { $Open.Add($t) }
        }
        if ($s.Grants.Count) { return [pscustomobject]@{ Dir = $cur; Parent = $s.Parent; Grants = $s.Grants } }
        $cur = $s.Parent
    }
    return $null
}

# One lead per directory that can be swapped and has code at or below it.
#   -Dirs  directories of the tree that hold code and that a standard user cannot write: { Path; Files }
function Get-TcpkDirSwapFindings {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Dirs = @(), [Parameter(Mandatory)][hashtable]$Lookup, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $cache = @{}
    $hits = [ordered]@{}
    $n = 0
    foreach ($d in $Dirs) {
        $n++
        if (Test-TcpkCheckBudgetExpired) {
            $Open.Add("whether protected directories can be replaced as a whole, $($Dirs.Count - $n + 1) of $($Dirs.Count) (time budget)")
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$($Lookup.Root) (directory swap, after $($n - 1) directories)"
            break
        }
        $s = Find-TcpkSwappableDir -Dir $d.Path -Cache $cache -Open $Open
        if (-not $s) { continue }
        if (-not $hits.Contains($s.Dir)) { $hits[$s.Dir] = [pscustomobject]@{ Swap = $s; Files = (New-Object 'System.Collections.Generic.List[string]') } }
        foreach ($f in $d.Files) { $hits[$s.Dir].Files.Add($f) }
    }
    foreach ($k in @($hits.Keys)) {
        $h = $hits[$k]
        $uses = @(foreach ($f in $h.Files) { Get-TcpkAclFileUse -Path $f -Role (Get-TcpkAclFileRole -Path $f) -Lookup $Lookup })
        $g = Get-TcpkAclUseGrade -Uses $uses
        $show = @(@($uses | Where-Object { $_.Sure.Count -or $_.Lead.Count }) + $uses | ForEach-Object { $_.Path } | Select-Object -Unique)
        $holds = @($show | Select-Object -First 5 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ','
        if ($show.Count -gt 5) { $holds = "$holds,(+$($show.Count - 5) more)" }
        $ev = @("swap-dir=$(ConvertTo-TcpkEvidenceText $k)", "parent=$(ConvertTo-TcpkEvidenceText $h.Swap.Parent)") + $h.Swap.Grants + "holds=$holds"
        $ev += @($g.Tokens | Where-Object { $_ -ne 'boundary=true' })
        $who = 'No privileged process was found that runs code below it.'
        if ($g.Privileged) { $who = "Code below it is used by $((New-TcpkLoaderSummary -Contexts @(Select-TcpkAclContexts -Contexts @($uses | ForEach-Object { $_.Sure; $_.Lead }))).Token), with more rights than a standard user has." }
        elseif ($g.Severity -eq 'HIGH') { $who = "$who The search was incomplete, so one can have been missed." }
        New-TcpkFinding -Module 'os' -RuleId 'install-dir.user-replaceable-dir' -Severity $g.Severity -Confidence 'Inferred' `
            -Title "Protected application directory can be replaced through its parent: $k" `
            -File $k -Evidence ($ev -join '; ') -Cwe @('CWE-732', 'CWE-276') `
            -Description ("A standard user cannot add a file to the directories that hold this code, but can rename $k and create another directory under that name: $($h.Swap.Grants -join '; '). " +
                "Programs started from that path afterwards are the ones the user put there. $who Windows refuses the rename while a file below the directory is open, and a running service keeps its image open, so it needs a moment when nothing runs from there. That was not tested.") `
            -Fix "Remove Delete, Delete subfolders and files, Change permissions and Take ownership for standard users from $($h.Swap.Parent) and the directory, or install below Program Files." `
            -AttributionBasis 'established-footprint' -Subject $k -Dimension 'install-dir-swap' -ObsValue "$($h.Swap.Grants -join ', ')" -Basis 'Inferred'
    }
}
