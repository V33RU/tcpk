#requires -Version 5.1
# Application compatibility (shim) databases: a reader for the .sdb format that gives the programs a
# database names and the DLLs its InjectDll fixes load. The parser is pure: bytes in, records out.
# Read-TcpkSdbFile is the only function that opens a file, and nothing is applied or written.
#
# Format (the tag types and tag names are documented, the file layout is not; it is the one public
# readers of the format agree on):
#   header   12 bytes: major version, minor version, 'sdbf'
#   tags     a WORD whose high four bits are the type, then the data, padded to an even length
#            1 no data   2 BYTE   3 WORD   4 DWORD   5 QWORD   6 string reference (DWORD)
#            7 list, 8 string, 9 binary: a DWORD length, then the data
#   strings  UTF-16 items in the list STRINGTABLE. A reference is the distance of the item from the
#            start of the STRINGTABLE tag.
#
# DATABASE holds one EXE list per program: NAME (or WILDCARD_NAME), MATCHING_FILE lists with further
# conditions, SHIM_REF lists (NAME of the fix, COMMAND_LINE for it) and LAYER lists that refer by NAME
# to a set of fixes defined in DATABASE or LIBRARY.

$script:TcpkSdbTag = @{
    Database = 0x7001; Library = 0x7002; App = 0x7006; Exe = 0x7007; MatchingFile = 0x7008; ShimRef = 0x7009; Layer = 0x700B
    StringTable = 0x7801; StringItem = 0x8801
    Name = 0x6001; CommandLine = 0x6008; WildcardName = 0x600B; DatabaseId = 0x9007
}
# A database made with the Windows tools is a few kilobytes. More tags than this is reported as not
# read, never as a database without InjectDll.
$script:TcpkSdbMaxTags = 100000

# The tags directly inside [Start, End). Throws on a layout that does not add up.
# -Budget is a one-element array with the number of tags that may still be read.
function Get-TcpkSdbTags {
    param([byte[]]$Bytes, [long]$Start, [long]$End, [int[]]$Budget)
    $off = $Start
    while ($off + 2 -le $End) {
        $Budget[0]--
        if ($Budget[0] -lt 0) { throw 'too-many-tags' }
        $tag = [int][BitConverter]::ToUInt16($Bytes, $off)
        $data = $off + 2
        $size = [long]0
        switch ($tag -shr 12) {
            1 { $size = 0 }
            2 { $size = 1 }
            3 { $size = 2 }
            4 { $size = 4 }
            5 { $size = 8 }
            6 { $size = 4 }
            { $_ -ge 7 -and $_ -le 9 } {
                if ($off + 6 -gt $End) { throw 'truncated' }
                $size = [long][BitConverter]::ToUInt32($Bytes, $off + 2)
                $data = $off + 6
            }
            default { throw 'unknown-tag-type' }
        }
        if ($data + $size -gt $End) { throw 'truncated' }
        [pscustomobject]@{ Tag = $tag; Offset = $off; Data = $data; Size = $size }
        $off = $data + $size + ($size % 2)
    }
}

# One database.
# Returns [pscustomobject]@{ Ok; Error; Id; Name; Exes }. Each Exe: { Name; Conditions; Inject }.
#   Name        file name or pattern ('*' and '?') of the program
#   Conditions  how many further conditions must hold (version, company, other files). 0: the name
#               alone decides.
#   Inject      command lines of its InjectDll fixes, direct or through a layer
# Ok=$false: the bytes were not understood, which says nothing about what the database does.
function ConvertFrom-TcpkSdbBytes {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][byte[]]$Bytes)
    $r = [pscustomobject]@{ Ok = $false; Error = ''; Id = ''; Name = ''; Exes = @() }
    if ($null -eq $Bytes -or $Bytes.Length -lt 12) { $r.Error = 'too-short'; return $r }
    if ([System.Text.Encoding]::ASCII.GetString($Bytes, 8, 4) -cne 'sdbf') { $r.Error = 'no-sdbf-signature'; return $r }
    $T = $script:TcpkSdbTag
    $budget = [int[]]@($script:TcpkSdbMaxTags)
    try {
        $top = @(Get-TcpkSdbTags $Bytes 12 $Bytes.Length $budget)
        $db = @($top | Where-Object { $_.Tag -eq $T.Database })
        $st = @($top | Where-Object { $_.Tag -eq $T.StringTable })
        if (-not $db.Count) { $r.Error = 'no-database-tag'; return $r }

        $kids = { param($x) @(Get-TcpkSdbTags $Bytes $x.Data ($x.Data + $x.Size) $budget) }
        # Text of the first child with this tag, '' without one.
        $text = {
            param($children, [int]$tag)
            $c = @($children | Where-Object { $_.Tag -eq $tag })
            if (-not $c.Count) { return '' }
            if (-not $st.Count) { throw 'no-string-table' }
            $item = [long]$st[0].Offset + [BitConverter]::ToUInt32($Bytes, $c[0].Data)
            $stEnd = $st[0].Data + $st[0].Size
            if ($item + 6 -gt $stEnd -or [BitConverter]::ToUInt16($Bytes, $item) -ne $T.StringItem) { throw 'bad-string-reference' }
            $n = [long][BitConverter]::ToUInt32($Bytes, $item + 2)
            if ($item + 6 + $n -gt $stEnd) { throw 'bad-string-reference' }
            return [System.Text.Encoding]::Unicode.GetString($Bytes, $item + 6, $n).Split([char]0)[0]
        }
        $inject = {
            param($children)
            foreach ($s in @($children | Where-Object { $_.Tag -eq $T.ShimRef })) {
                $sk = @(& $kids $s)
                if ((& $text $sk $T.Name) -ine 'InjectDll') { continue }
                $cl = & $text $sk $T.CommandLine
                if ($cl) { $cl }
            }
        }

        $exes = New-Object 'System.Collections.Generic.List[object]'
        $layers = @{}
        foreach ($d in $db) {
            $dk = @(& $kids $d)
            $id = @($dk | Where-Object { $_.Tag -eq $T.DatabaseId -and $_.Size -eq 16 })
            if ($id.Count -and -not $r.Id) {
                $g = New-Object byte[] 16
                [Array]::Copy($Bytes, $id[0].Data, $g, 0, 16)
                $r.Id = '{' + (New-Object guid (, $g)).ToString() + '}'
            }
            if (-not $r.Name) { $r.Name = & $text $dk $T.Name }
            foreach ($lib in @($dk | Where-Object { $_.Tag -eq $T.Library })) { $dk += @(& $kids $lib) }
            foreach ($app in @($dk | Where-Object { $_.Tag -eq $T.App })) { $dk += @(& $kids $app) }
            foreach ($l in @($dk | Where-Object { $_.Tag -eq $T.Layer })) {
                $lk = @(& $kids $l)
                $ln = & $text $lk $T.Name
                $li = @(& $inject $lk)
                if ($ln -and $li.Count) { $layers[$ln] = @($layers[$ln] | Where-Object { $_ }) + $li }
            }
            foreach ($e in @($dk | Where-Object { $_.Tag -eq $T.Exe })) { $exes.Add(@(& $kids $e)) }
        }

        $r.Exes = @(foreach ($ek in $exes) {
            $name = & $text $ek $T.WildcardName
            if (-not $name) { $name = & $text $ek $T.Name }
            $cond = 0
            foreach ($m in @($ek | Where-Object { $_.Tag -eq $T.MatchingFile })) {
                $mk = @(& $kids $m)
                # NAME '*' is the program itself; any other name is a file that has to exist.
                $cond += @($mk | Where-Object { $_.Tag -ne $T.Name }).Count
                if ((& $text $mk $T.Name) -ne '*') { $cond++ }
            }
            $inj = @(& $inject $ek)
            foreach ($l in @($ek | Where-Object { $_.Tag -eq $T.Layer })) {
                $ln = & $text (& $kids $l) $T.Name
                if ($ln -and $layers.ContainsKey($ln)) { $inj += $layers[$ln] }
            }
            [pscustomobject]@{ Name = $name; Conditions = $cond; Inject = @($inj | Where-Object { $_ } | Select-Object -Unique) }
        })
        $r.Ok = $true
    } catch {
        $r.Error = "$($_.Exception.Message)"
        $r.Exes = @()
    }
    return $r
}

# The DLLs in an InjectDll command line: names separated by ';'. A space is part of a name. Pure.
function Split-TcpkInjectDllNames {
    param([AllowEmptyString()][AllowNull()][string]$CommandLine)
    foreach ($x in "$CommandLine".Split(';')) {
        $n = $x.Trim().Trim('"').Trim()
        if ($n) { $n }
    }
}

# Does a program name of a database match a file name? Case does not matter, '*' and '?' are
# wildcards and nothing else is. Pure.
function Test-TcpkSdbNameMatch {
    param([AllowEmptyString()][AllowNull()][string]$Pattern, [AllowEmptyString()][AllowNull()][string]$Leaf)
    if (-not $Pattern -or -not $Leaf) { return $false }
    if ($Pattern.IndexOfAny([char[]]'*?') -lt 0) { return $Pattern.Equals($Leaf, [System.StringComparison]::OrdinalIgnoreCase) }
    $rx = '^' + [regex]::Escape($Pattern).Replace('\*', '.*').Replace('\?', '.') + '$'
    return [regex]::IsMatch($Leaf, $rx, [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
}

# The bytes of one .sdb on a local drive.
# Returns [pscustomobject]@{ Ok; Error; Bytes; Length }. A file over -MaxBytes is not read.
function Read-TcpkSdbFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [long]$MaxBytes = 16MB)
    $r = [pscustomobject]@{ Ok = $false; Error = ''; Bytes = $null; Length = [long]-1 }
    $fs = $null
    try {
        $share = [System.IO.FileShare]([int][System.IO.FileShare]::ReadWrite -bor [int][System.IO.FileShare]::Delete)
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $r.Length = $fs.Length
        if ($fs.Length -gt $MaxBytes) { $r.Error = "larger than $MaxBytes bytes"; return $r }
        $b = New-Object byte[] ([int]$fs.Length)
        $got = 0
        while ($got -lt $b.Length) {
            $n = $fs.Read($b, $got, $b.Length - $got)
            if ($n -le 0) { throw 'file ended early' }
            $got += $n
        }
        $r.Bytes = $b
        $r.Ok = $true
    } catch {
        $r.Error = "$($_.Exception.Message)"
    } finally {
        if ($fs) { $fs.Dispose() }
    }
    return $r
}
