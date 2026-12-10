# Export forwarders of a PE image, read from the file. Nothing is loaded or run.
#
# Format (documented in the PE format specification): an entry of the export address table whose
# RVA falls inside the export directory itself, [VirtualAddress, VirtualAddress + Size) of data
# directory 0, is not code. It points at a NUL-terminated ASCII string that names another DLL and
# an export of it: 'MYDLL.expfunc', or 'MYDLL.#27' for an ordinal. The loader resolves such an
# export by loading that DLL when a program binds the export, through an import of it or through
# GetProcAddress.
#
# Read-TcpkPe keeps export names only (the first 100), and Get-TcpkPeInfo reads forwarders on
# Windows only and for named exports only. This reader walks the whole address table on any host,
# so an ordinal-only forwarder is seen too.
#
# How the forwarder text is split is not documented for a module part that itself holds a dot
# (a path with a dotted folder). Wine splits at the last dot; that reading is used, and when the
# first dot gives another file name the record says Ambiguous.

# More functions than this in one export table are not read (Capped). A real table is far smaller.
$script:TcpkForwarderMaxFunctions = 65536
# A forwarder text longer than this is not understood (Unparsed).
$script:TcpkForwarderMaxText = 512
# The section table of a valid image has at most 96 entries.
$script:TcpkForwarderMaxSections = 96

# 'MODULE.Function' or 'MODULE.#ordinal' split into its parts.
# Returns [pscustomobject]@{ Ok; Module; Function; Ambiguous }. Ok=$false: no dot, or an empty part.
function Split-TcpkForwarderTarget {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Target)
    $bad = [pscustomobject]@{ Ok = $false; Module = ''; Function = ''; Ambiguous = $false }
    $t = "$Target"
    $last = $t.LastIndexOf('.')
    if ($last -le 0 -or $last -ge ($t.Length - 1)) { return $bad }
    $module = $t.Substring(0, $last)
    $fn = $t.Substring($last + 1)
    if (-not $module.Trim() -or -not $fn.Trim()) { return $bad }
    # 'MYDLL.dll.Func' gives mydll.dll whichever dot is taken. A path with a dotted folder does not.
    $amb = $false
    $first = $t.IndexOf('.')
    if ($first -ne $last) {
        $other = $t.Substring(0, $first)
        if ((ConvertTo-TcpkDllStem -Name $other) -ne (ConvertTo-TcpkDllStem -Name $module)) { $amb = $true }
    }
    return [pscustomobject]@{ Ok = $true; Module = $module; Function = $fn; Ambiguous = $amb }
}

# The forwarded exports of one image.
#   -Path          the file
#   -MaxFunctions  entries of the export address table read at most (default 65536)
# Returns [pscustomobject]@{ Read; IsPe; Ok; Why; IsPE32Plus; DllName; FunctionCount; Capped;
#   Forwarders; Unparsed }
#   Read=$false   the file could not be opened (Why says why): not a clean result
#   IsPe=$false   the file is not a PE image: nothing to read
#   Ok=$false     the image has an export directory that could not be read (Why): not a clean result
#   Capped        the table has more than -MaxFunctions entries; the rest was not read
#   Forwarders    one record per forwarded entry: { Ordinal (biased); Names (string[]); Export (the
#                 first name, '#<ordinal>' without one); Target (the text as stored); Module;
#                 Function; Ambiguous }
#   Unparsed      forwarded entries whose text could not be read or split, as '<export>: <why>'
# Never throws.
function Get-TcpkPeExportForwarders {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Path,
        [ValidateRange(1, 1048576)][int]$MaxFunctions = $script:TcpkForwarderMaxFunctions
    )
    $res = [pscustomobject]@{
        Read = $false; IsPe = $false; Ok = $false; Why = ''; IsPE32Plus = $false; DllName = ''
        FunctionCount = 0; Capped = $false; Forwarders = @(); Unparsed = @()
    }
    if (-not $Path) { $res.Why = 'no-path'; return $res }
    $fs = $null; $br = $null
    try {
        try {
            $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        } catch {
            $res.Why = "not-opened($($_.Exception.GetType().Name))"
            return $res
        }
        $br = [System.IO.BinaryReader]::new($fs)
        $res.Read = $true
        $len = [long]$fs.Length

        # DOS header, PE signature, file header.
        if ($len -lt 0x40) { $res.Why = 'not-pe'; return $res }
        $fs.Position = 0
        if ($br.ReadUInt16() -ne 0x5A4D) { $res.Why = 'not-pe'; return $res }
        $fs.Position = 0x3C
        $peOff = [long]$br.ReadInt32()
        if ($peOff -le 0 -or ($peOff + 24) -gt $len) { $res.Why = 'not-pe'; return $res }
        $fs.Position = $peOff
        if ($br.ReadUInt32() -ne 0x00004550) { $res.Why = 'not-pe'; return $res }
        $null = $br.ReadUInt16()                       # Machine
        $numSec = [int]$br.ReadUInt16()                # NumberOfSections
        $fs.Position = $peOff + 20
        $optSize = [int]$br.ReadUInt16()               # SizeOfOptionalHeader
        $opt = $peOff + 24
        if (($opt + 2) -gt $len) { $res.Why = 'optional-header-truncated'; return $res }
        $fs.Position = $opt
        $magic = $br.ReadUInt16()
        if ($magic -eq 0x20B) { $res.IsPE32Plus = $true; $countAt = 108; $dirAt = 112 }
        elseif ($magic -eq 0x10B) { $countAt = 92; $dirAt = 96 }
        else { $res.Why = 'not-pe'; return $res }
        $res.IsPe = $true

        # Data directory 0. An image whose optional header does not reach it has no export table.
        if ($optSize -lt ($dirAt + 8) -or ($opt + $dirAt + 8) -gt $len) { $res.Ok = $true; return $res }
        $fs.Position = $opt + $countAt
        if ($br.ReadUInt32() -lt 1) { $res.Ok = $true; return $res }
        $fs.Position = $opt + $dirAt
        $expRva = [uint64]$br.ReadUInt32()
        $expSize = [uint64]$br.ReadUInt32()
        if ($expRva -eq 0) { $res.Ok = $true; return $res }
        $expEnd = $expRva + $expSize

        # Section table, for RVA -> file offset.
        $secs = New-Object 'System.Collections.Generic.List[object]'
        $secOff = $opt + $optSize
        $n = [Math]::Min($numSec, $script:TcpkForwarderMaxSections)
        for ($i = 0; $i -lt $n; $i++) {
            $b = $secOff + ($i * 40)
            if (($b + 40) -gt $len) { break }
            $fs.Position = $b + 8
            $vs = [uint64]$br.ReadUInt32()
            $va = [uint64]$br.ReadUInt32()
            $rawSize = [uint64]$br.ReadUInt32()
            $rawPtr = [uint64]$br.ReadUInt32()
            $span = $vs
            if ($span -eq 0) { $span = $rawSize }
            $secs.Add([pscustomobject]@{ Va = $va; Span = $span; RawSize = $rawSize; RawPtr = $rawPtr })
        }

        # File offset of $Need bytes at $Rva, -1 when they are not all in the raw data of one section.
        $toOff = {
            param([uint64]$Rva, [uint64]$Need)
            foreach ($s in $secs) {
                if ($Rva -lt $s.Va -or $Rva -ge ($s.Va + $s.Span)) { continue }
                $rel = $Rva - $s.Va
                if (($rel + $Need) -gt $s.RawSize) { return [long]-1 }
                $off = $s.RawPtr + $rel
                if (($off + $Need) -gt [uint64]$len) { return [long]-1 }
                return [long]$off
            }
            return [long]-1
        }
        # NUL-terminated ASCII text at $Rva: $null when not mapped, unterminated within $Max bytes or
        # holding a byte outside printable ASCII.
        $readText = {
            param([uint64]$Rva, [int]$Max)
            foreach ($s in $secs) {
                if ($Rva -lt $s.Va -or $Rva -ge ($s.Va + $s.Span)) { continue }
                $rel = $Rva - $s.Va
                if ($rel -ge $s.RawSize) { return $null }
                $off = $s.RawPtr + $rel
                if ($off -ge [uint64]$len) { return $null }
                $avail = [Math]::Min([uint64]($s.RawSize - $rel), [uint64]([uint64]$len - $off))
                $take = [int][Math]::Min([uint64]($Max + 1), $avail)
                $fs.Position = [long]$off
                $buf = $br.ReadBytes($take)
                $end = [Array]::IndexOf($buf, [byte]0)
                if ($end -le 0) { return $null }
                for ($k = 0; $k -lt $end; $k++) { if ($buf[$k] -lt 0x20 -or $buf[$k] -gt 0x7E) { return $null } }
                return [System.Text.Encoding]::ASCII.GetString($buf, 0, $end)
            }
            return $null
        }

        # IMAGE_EXPORT_DIRECTORY.
        $eOff = & $toOff $expRva 40
        if ($eOff -lt 0) { $res.Why = 'export-directory-not-mapped'; return $res }
        $fs.Position = $eOff
        $hdr = $br.ReadBytes(40)
        if ($hdr.Length -lt 40) { $res.Why = 'export-directory-truncated'; return $res }
        $nameRva = [uint64][BitConverter]::ToUInt32($hdr, 12)
        $base = [uint64][BitConverter]::ToUInt32($hdr, 16)
        $nFun = [uint64][BitConverter]::ToUInt32($hdr, 20)
        $nNames = [uint64][BitConverter]::ToUInt32($hdr, 24)
        $aFun = [uint64][BitConverter]::ToUInt32($hdr, 28)
        $aNames = [uint64][BitConverter]::ToUInt32($hdr, 32)
        $aOrds = [uint64][BitConverter]::ToUInt32($hdr, 36)
        if ($nameRva) { $dn = & $readText $nameRva 260; if ($dn) { $res.DllName = $dn } }
        $res.FunctionCount = $nFun
        if ($nFun -eq 0) { $res.Ok = $true; return $res }

        $take = [int][Math]::Min($nFun, [uint64]$MaxFunctions)
        if ($nFun -gt [uint64]$MaxFunctions) { $res.Capped = $true }
        $fOff = & $toOff $aFun ([uint64]$take * 4)
        if ($fOff -lt 0) { $res.Why = 'address-table-not-mapped'; return $res }
        $fs.Position = $fOff
        $funs = $br.ReadBytes($take * 4)
        if ($funs.Length -lt ($take * 4)) { $res.Why = 'address-table-truncated'; return $res }

        # Index -> RVA of every entry that points into the export directory. A plain hashtable: an
        # ordered dictionary takes an int index as a position, not as a key.
        $fwdAt = @{}
        $fwdOrder = New-Object 'System.Collections.Generic.List[int]'
        for ($i = 0; $i -lt $take; $i++) {
            $rva = [uint64][BitConverter]::ToUInt32($funs, $i * 4)
            if ($rva -ge $expRva -and $rva -lt $expEnd) { $fwdAt[$i] = $rva; $fwdOrder.Add($i) }
        }
        if (-not $fwdOrder.Count) { $res.Ok = $true; return $res }

        # Names of the forwarded entries, from the name pointer and name ordinal tables.
        $names = @{}
        if ($nNames -gt 0) {
            $takeN = [int][Math]::Min($nNames, [uint64]$MaxFunctions)
            if ($nNames -gt [uint64]$MaxFunctions) { $res.Capped = $true }
            $pOff = & $toOff $aNames ([uint64]$takeN * 4)
            $oOff = & $toOff $aOrds ([uint64]$takeN * 2)
            if ($pOff -lt 0 -or $oOff -lt 0) { $res.Why = 'name-table-not-mapped'; return $res }
            $fs.Position = $pOff
            $ptrs = $br.ReadBytes($takeN * 4)
            $fs.Position = $oOff
            $ords = $br.ReadBytes($takeN * 2)
            if ($ptrs.Length -lt ($takeN * 4) -or $ords.Length -lt ($takeN * 2)) { $res.Why = 'name-table-truncated'; return $res }
            for ($j = 0; $j -lt $takeN; $j++) {
                $idx = [int][BitConverter]::ToUInt16($ords, $j * 2)
                if (-not $fwdAt.ContainsKey($idx)) { continue }
                $nm = & $readText ([uint64][BitConverter]::ToUInt32($ptrs, $j * 4)) 4096
                if (-not $nm) { continue }
                if (-not $names.ContainsKey($idx)) { $names[$idx] = New-Object 'System.Collections.Generic.List[string]' }
                $names[$idx].Add($nm)
            }
        }

        $fwd = New-Object 'System.Collections.Generic.List[object]'
        $bad = New-Object 'System.Collections.Generic.List[string]'
        foreach ($idx in $fwdOrder) {
            $ord = $base + [uint64]$idx
            $nl = @()
            if ($names.ContainsKey($idx)) { $nl = @($names[$idx].ToArray()) }
            $export = "#$ord"
            if ($nl.Count) { $export = $nl[0] }
            $text = & $readText $fwdAt[$idx] $script:TcpkForwarderMaxText
            if (-not $text) { $bad.Add("${export}: forwarder text not readable"); continue }
            $sp = Split-TcpkForwarderTarget -Target $text
            if (-not $sp.Ok) { $bad.Add("${export}: forwarder text '$text' does not name a module"); continue }
            $fwd.Add([pscustomobject]@{
                Ordinal = $ord; Names = [string[]]$nl; Export = $export; Target = $text
                Module = $sp.Module; Function = $sp.Function; Ambiguous = $sp.Ambiguous
            })
        }
        $res.Forwarders = $fwd.ToArray()
        $res.Unparsed = $bad.ToArray()
        $res.Ok = $true
        return $res
    } catch {
        $res.Ok = $false
        $res.Why = "read-error($($_.Exception.GetType().Name))"
        return $res
    } finally {
        if ($br) { try { $br.Dispose() } catch { } }
        if ($fs) { try { $fs.Dispose() } catch { } }
    }
}
