#requires -Version 5.1
# The PyInstaller CArchive of a frozen program, read without writing anything. Shared by
# Expand-TcpkPyInstaller (which then writes the entries out) and Test-TcpkPyInstallerExtract
# (which only needs the table of contents and the bootloader in front of it).
#
#   Read-TcpkPyInstallerArchive     cookie and table of contents
#   Get-TcpkPyInstallerOptionValue  one run-time option ('pyi-runtime-tmpdir <path>')
#   Get-TcpkPyInstallerUnpacked     the entries a onefile bootloader writes to disk before it starts
#   Get-TcpkPyiBootloaderInfo       what the bootloader in front of the archive does to the directory
#
# FORMAT (documented PyInstaller CArchive, and checked against two PyInstaller-built programs):
#   cookie at the end of the file: 'MEI' 0C 0B 0A 0B 0E, then big-endian int32 lengthofPackage,
#   toc, tocLen, pyver and, from PyInstaller 2.1 on, char[64] pylibname. lengthofPackage covers the
#   cookie, so the archive starts at (cookie offset + cookie size - lengthofPackage).
#   table record: int32 entryLen, entryPos, cmprsdSize, uncmprsdSize, byte cmprsFlag, char
#   typeCode, then the name, NUL padded.
# TYPE CODES (bootloader source, documentation knowledge): b binary, x data, d dependency,
#   z / Z PYZ and zip, m / M module and package, s script, o run-time option (the option is the
#   name, there is no data), l splash resources, n symbolic link.

$script:TcpkPyiMagic = [byte[]]@(0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E)
$script:TcpkPyiMaxEntries = 200000
# The bootloader is the program in front of the archive: 0.1 to 0.5 MB in the builds seen. Its
# strings sit in the first sections, so a larger front part (resources) is read up to this cap.
$script:TcpkPyiBootloaderReadCap = 4194304

function ConvertFrom-TcpkPyiBe32 {
    param([byte[]]$Buf, [int]$Off)
    if ($null -eq $Buf -or $Off -lt 0 -or ($Off + 4) -gt $Buf.Length) { return [int64](-1) }
    return ([int64]$Buf[$Off] -shl 24) -bor ([int64]$Buf[$Off + 1] -shl 16) -bor ([int64]$Buf[$Off + 2] -shl 8) -bor [int64]$Buf[$Off + 3]
}

# File offset of the certificate table of a signed PE (data directory 4, whose address is a file
# offset), -1 when there is none or the header does not say. Signing appends it at the end of the
# file, after anything appended before (documented PE format). Reads only; never throws.
function Get-TcpkPyiCertTableStart {
    param([Parameter(Mandatory)][System.IO.Stream]$Stream, [Parameter(Mandatory)][System.IO.BinaryReader]$Reader)
    try {
        $len = $Stream.Length
        if ($len -lt 0x40) { return -1L }
        $Stream.Position = 0
        if ($Reader.ReadUInt16() -ne 0x5A4D) { return -1L }                         # 'MZ'
        $Stream.Position = 0x3C
        $pe = [int64]$Reader.ReadInt32()
        if ($pe -le 0 -or ($pe + 24 + 2) -gt $len) { return -1L }
        $Stream.Position = $pe
        if ($Reader.ReadUInt32() -ne 0x00004550) { return -1L }                     # 'PE\0\0'
        $Stream.Position = $pe + 24
        $kind = $Reader.ReadUInt16()
        $count = $pe + 24 + 92; $dirs = $pe + 24 + 96                               # PE32
        if ($kind -eq 0x20B) { $count = $pe + 24 + 108; $dirs = $pe + 24 + 112 }   # PE32+
        elseif ($kind -ne 0x10B) { return -1L }
        if (($dirs + 40) -gt $len) { return -1L }
        $Stream.Position = $count
        if ($Reader.ReadUInt32() -lt 5) { return -1L }
        $Stream.Position = $dirs + 32
        $off = [int64]$Reader.ReadUInt32()
        $size = [int64]$Reader.ReadUInt32()
        if ($off -le 0 -or $size -le 0 -or ($off + $size) -gt $len) { return -1L }
        return $off
    } catch {
        return -1L
    }
}

# Cookie and table of contents of one file. Reads only.
# Returns [pscustomobject]@{ Path; Found; Ok; ReadFailed; Error; CookieSize; ArchiveBase; FileLength;
#   PyVersion; PyText; PyLib; Entries = @({ Name; Type; Pos; CSize; USize; Flag }); Truncated }.
#   Found=$false, ReadFailed=$false  no cookie in the tail: not a PyInstaller program
#   ReadFailed=$true                 the file could not be read: nothing is known
#   Found=$true, Ok=$false           a cookie that does not describe a usable archive (Error says why)
function Read-TcpkPyInstallerArchive {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$TailSearchBytes = 8192)
    $res = [pscustomobject]@{
        Path = $Path; Found = $false; Ok = $false; ReadFailed = $false; Error = ''; CookieSize = 0; ArchiveBase = -1L
        FileLength = 0L; PyVersion = -1; PyText = 'unknown'; PyLib = ''; Entries = @(); Truncated = $false
    }
    $magic = $script:TcpkPyiMagic
    $fs = $null; $br = $null
    try {
        try {
            $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $br = New-Object System.IO.BinaryReader($fs)
            $fileLen = $fs.Length
            $res.FileLength = $fileLen
            $cookiePos = -1L
            # The tail of the file, then the bytes in front of the certificate table of a signed
            # program: signing appends that table after the archive, often more than 8 KB of it.
            $ends = @($fileLen)
            if ($fileLen -ge ($magic.Length + 16)) {
                $cert = Get-TcpkPyiCertTableStart -Stream $fs -Reader $br
                if ($cert -gt 0) { $ends += $cert }
            }
            foreach ($end in $ends) {
                if ($cookiePos -ge 0 -or $end -lt ($magic.Length + 16)) { continue }
                $tail = [int][Math]::Min([int64][Math]::Max($TailSearchBytes, 64), $end)
                $fs.Position = $end - $tail
                $buf = $br.ReadBytes($tail)
                for ($i = $buf.Length - $magic.Length; $i -ge 0; $i--) {
                    $hit = $true
                    for ($j = 0; $j -lt $magic.Length; $j++) { if ($buf[$i + $j] -ne $magic[$j]) { $hit = $false; break } }
                    if ($hit) { $cookiePos = ($end - $tail) + $i; break }
                }
            }
        } catch {
            $res.ReadFailed = $true
            $res.Error = "$($_.Exception.Message)"
            return $res
        }
        if ($cookiePos -lt 0) { return $res }
        $res.Found = $true
        try {
            $size = 24
            if (($cookiePos + 88) -le $fileLen) {
                $fs.Position = $cookiePos + 24
                $probe = [System.Text.Encoding]::ASCII.GetString($br.ReadBytes(64))
                if ($probe.ToLowerInvariant().Contains('python')) { $size = 88 }
            }
            $fs.Position = $cookiePos
            $cookie = $br.ReadBytes($size)
            if ($cookie.Length -lt 24) { throw "cookie truncated ($($cookie.Length) bytes)" }
            $pkgLen = ConvertFrom-TcpkPyiBe32 $cookie 8
            $toc = ConvertFrom-TcpkPyiBe32 $cookie 12
            $tocLen = ConvertFrom-TcpkPyiBe32 $cookie 16
            $res.PyVersion = [int](ConvertFrom-TcpkPyiBe32 $cookie 20)
            if ($size -eq 88) {
                $lib = [System.Text.Encoding]::ASCII.GetString($cookie, 24, 64)
                $z = $lib.IndexOf([char]0)
                if ($z -ge 0) { $lib = $lib.Substring(0, $z) }
                $res.PyLib = $lib
            }
            $base = $cookiePos + $size - $pkgLen
            if ($pkgLen -le 0 -or $base -lt 0 -or $base -ge $fileLen) {
                throw "implausible lengthofPackage=$pkgLen (archive base resolved to $base, file is $fileLen bytes)"
            }
            $tocPos = $base + $toc
            if ($tocLen -le 0 -or $tocPos -lt 0 -or ($tocPos + $tocLen) -gt $fileLen -or $tocLen -gt [int]::MaxValue) {
                throw "implausible table of contents: pos=$tocPos len=$tocLen (file is $fileLen bytes)"
            }
            $res.CookieSize = $size
            $res.ArchiveBase = $base
            $v = $res.PyVersion
            if ($v -ge 100 -and $v -lt 1000) { $res.PyText = '{0}.{1}' -f [int][Math]::Floor($v / 100), [int]($v % 100) }
            elseif ($v -ge 20 -and $v -lt 100) { $res.PyText = '{0}.{1}' -f [int][Math]::Floor($v / 10), [int]($v % 10) }

            $fs.Position = $tocPos
            $t = $br.ReadBytes([int]$tocLen)
            $list = New-Object 'System.Collections.Generic.List[object]'
            $p = 0
            while (($p + 18) -le $t.Length) {
                $len = ConvertFrom-TcpkPyiBe32 $t $p
                if ($len -lt 18 -or ($p + $len) -gt $t.Length) { break }
                if ($list.Count -ge $script:TcpkPyiMaxEntries) {
                    $res.Truncated = $true
                    Write-Verbose "PyInstaller archive of '$Path': table of contents read up to $($script:TcpkPyiMaxEntries) entries"
                    break
                }
                $name = ''
                if ($len -gt 18) { $name = [System.Text.Encoding]::UTF8.GetString($t, $p + 18, [int]($len - 18)) }
                $nul = $name.IndexOf([char]0)
                if ($nul -ge 0) { $name = $name.Substring(0, $nul) }
                $list.Add([pscustomobject]@{
                    Name = $name; Type = "$([char]$t[$p + 17])"; Pos = (ConvertFrom-TcpkPyiBe32 $t ($p + 4))
                    CSize = (ConvertFrom-TcpkPyiBe32 $t ($p + 8)); USize = (ConvertFrom-TcpkPyiBe32 $t ($p + 12)); Flag = [int]$t[$p + 16]
                })
                $p += [int]$len
            }
            $res.Entries = $list.ToArray()
            $res.Ok = $true
        } catch {
            $res.Error = "$($_.Exception.Message)"
        }
        return $res
    } finally {
        if ($br) { $br.Dispose() }
        if ($fs) { $fs.Dispose() }
    }
}

# One run-time option of the archive. The bootloader looks for an 'o' entry whose name is the
# option, a space and the value (PyInstaller writes 'pyi-runtime-tmpdir <path>').
# Returns [pscustomobject]@{ Found; Value }.
function Get-TcpkPyInstallerOptionValue {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Archive, [Parameter(Mandatory)][string]$Name)
    foreach ($e in @($Archive.Entries)) {
        if (-not $e -or "$($e.Type)" -cne 'o') { continue }
        $n = "$($e.Name)"
        if ($n.Equals($Name, [System.StringComparison]::Ordinal)) { return [pscustomobject]@{ Found = $true; Value = '' } }
        if ($n.StartsWith("$Name ", [System.StringComparison]::Ordinal)) { return [pscustomobject]@{ Found = $true; Value = $n.Substring($Name.Length + 1) } }
    }
    return [pscustomobject]@{ Found = $false; Value = '' }
}

# The entries a onefile program writes to disk before the interpreter starts: binaries (b), data
# (x), zip files (Z), dependencies (d), splash resources (l) and links (n) (bootloader source,
# documentation knowledge). A onedir build keeps those beside the program, so its archive holds
# none and this returns nothing. Both onefile programs read for this check carried b entries.
function Get-TcpkPyInstallerUnpacked {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Archive)
    foreach ($e in @($Archive.Entries)) {
        if ($e -and @('b', 'x', 'Z', 'd', 'l', 'n') -ccontains "$($e.Type)") { $e }
    }
}

# What the bootloader in front of the archive does to the directory it unpacks into, read from its
# bytes (nothing is run). Observed in two PyInstaller-built programs on the build machine:
#   an older bootloader (Python 2.7 build)  no security descriptor text and no
#       ConvertStringSecurityDescriptorToSecurityDescriptorW import: the directory is created with
#       the default descriptor, so it takes the inheritable entries of the directory it is made in
#   a newer bootloader (Python 3.8 build)   the UTF-16 text 'D:(A;;FA;;;%s)' and that import: the
#       directory gets an entry for one account (the %s). That text has no P flag, and Windows adds
#       the inheritable entries of the parent to an explicit DACL that is not protected
#       (documented rule for the DACL of a new object), so the parent's grants still reach it.
# Which PyInstaller release changed this is not read here: the text decides, not a version.
# Returns [pscustomobject]@{ Read; Error; State; Templates; TempApi; SetsDllDirectory; Partial }.
#   State  'default'            no descriptor text and no import: the parent's inheritable entries
#          'own-dacl'           a descriptor without P: its entries plus the parent's inheritable ones
#          'own-dacl-protected' a descriptor with P: only its own entries
#          'unknown'            not read, or the import is there and no text was found
#   TempApi  'GetTempPath2W', 'GetTempPathW' or '' (the import names in the bootloader)
#   SetsDllDirectory  the bootloader imports SetDllDirectoryW (the newer one read does; with what
#            directory is not read)
function Get-TcpkPyiBootloaderInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][int64]$ArchiveBase)
    $res = [pscustomobject]@{ Read = $false; Error = ''; State = 'unknown'; Templates = @(); TempApi = ''; SetsDllDirectory = $false; Partial = $false }
    if ($ArchiveBase -le 0) { $res.Error = 'no bootloader in front of the archive'; return $res }
    $len = [int][Math]::Min($ArchiveBase, [int64]$script:TcpkPyiBootloaderReadCap)
    $res.Partial = ($ArchiveBase -gt $script:TcpkPyiBootloaderReadCap)
    $buf = $null
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] $len
        $got = 0
        while ($got -lt $len) {
            $n = $fs.Read($buf, $got, $len - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -lt $len) { throw "read $got of $len bytes" }
    } catch {
        $res.Error = "$($_.Exception.Message)"
        return $res
    } finally {
        if ($fs) { $fs.Dispose() }
    }
    $res.Read = $true
    $ascii = [System.Text.Encoding]::ASCII.GetString($buf)
    if ($ascii.IndexOf('GetTempPath2W', [System.StringComparison]::Ordinal) -ge 0) { $res.TempApi = 'GetTempPath2W' }
    elseif ($ascii.IndexOf('GetTempPathW', [System.StringComparison]::Ordinal) -ge 0) { $res.TempApi = 'GetTempPathW' }
    $imports = ($ascii.IndexOf('ConvertStringSecurityDescriptorToSecurityDescriptor', [System.StringComparison]::Ordinal) -ge 0)
    $res.SetsDllDirectory = ($ascii.IndexOf('SetDllDirectoryW', [System.StringComparison]::Ordinal) -ge 0)
    # UTF-16 text can start on an odd offset, so both alignments are decoded.
    $found = New-Object 'System.Collections.Generic.List[string]'
    foreach ($off in 0, 1) {
        if ($buf.Length - $off -lt 8) { continue }
        $cnt = ($buf.Length - $off) - (($buf.Length - $off) % 2)
        $wide = [System.Text.Encoding]::Unicode.GetString($buf, $off, $cnt)
        foreach ($m in [regex]::Matches($wide, 'D:(?:P|AI|AR)*(?:\([A-Z]{1,2};[A-Z]*;[A-Za-z0-9]+;[^;()]*;[^;()]*;[^;()]{1,64}\)){1,8}')) {
            if (-not $found.Contains($m.Value)) { $found.Add($m.Value) }
            if ($found.Count -ge 8) { break }
        }
    }
    $res.Templates = $found.ToArray()
    if ($found.Count) {
        $res.State = 'own-dacl-protected'
        foreach ($t in $found) {
            $flags = [regex]::Match($t, '^D:([A-Z]*)\(').Groups[1].Value -replace 'AI|AR', ''
            if ($flags -notmatch 'P') { $res.State = 'own-dacl'; break }
        }
    } elseif (-not $imports -and -not $res.Partial) {
        $res.State = 'default'
    }
    return $res
}
