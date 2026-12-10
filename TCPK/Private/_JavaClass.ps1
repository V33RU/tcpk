#requires -Version 5.1
# Java class files and archives, read as bytes. Nothing is run, extracted or written.
#
#   Get-TcpkJavaClassLoadNames   the library names one class hands to loadLibrary as a constant
#   Get-TcpkJavaArchiveNatives   the same for every class of one JAR, and the .dll entries it carries
#   Get-TcpkJavaClassFileNames   one loose .class file
#   Test-TcpkJavaLibraryName     a constant loadLibrary takes as a bare library name
#   Get-TcpkJavaNativeFamily     which library ships a .dll entry, by where it sits in the archive
#
# No findings live here. Test-TcpkJavaLoadLibraryNames decides what the names mean on this host.
#
# CLASS FILE FACTS (JVM specification chapter 4 and javac output; from documentation knowledge, not
# run here)
#   * u4 magic 0xCAFEBABE, u2 minor, u2 major, u2 constant_pool_count, entries 1 .. count-1. A Long
#     or a Double takes two slots. Tags: 1 Utf8, 3 Integer, 4 Float, 5 Long, 6 Double, 7 Class,
#     8 String, 9 Fieldref, 10 Methodref, 11 InterfaceMethodref, 12 NameAndType, 15 MethodHandle,
#     16 MethodType, 17 Dynamic, 18 InvokeDynamic, 19 Module, 20 Package.
#   * After the pool: access, this_class, super_class, the interfaces, then fields and methods, each
#     with attributes { u2 name; u4 length; bytes }. A method body is its 'Code' attribute: u2
#     max_stack, u2 max_locals, u4 code_length, then the instructions.
#   * ldc (0x12, u1 index) and ldc_w (0x13, u2 index) push a pool constant. invokestatic (0xb8) and
#     invokevirtual (0xb6) name a Methodref.
#   * javac compiles System.loadLibrary("x") to 'ldc "x"; invokestatic java/lang/System.loadLibrary'
#     and Runtime.getRuntime().loadLibrary("x") to '...; ldc "x"; invokevirtual
#     java/lang/Runtime.loadLibrary'. Only that adjacent pair is taken. A name built at run time,
#     read from a property or passed in through a variable is not a constant and is not guessed at.
#   * The JVM maps a library name to '<name>.dll' on Windows (System.mapLibraryName) and refuses a
#     name with a '\' in it.

# Length of each instruction, opcode included: 0 an opcode that is not valid in a class file, -1 one
# whose length depends on its operands (tableswitch, lookupswitch, wide).
$script:TcpkJavaOpLen = New-Object int[] 256
for ($o = 0x00; $o -le 0xc9; $o++) { $script:TcpkJavaOpLen[$o] = 1 }
foreach ($o in @(0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xa9, 0xbc)) { $script:TcpkJavaOpLen[$o] = 2 }
foreach ($o in @(0x11, 0x13, 0x14, 0x84, 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7)) { $script:TcpkJavaOpLen[$o] = 3 }
for ($o = 0x99; $o -le 0xa8; $o++) { $script:TcpkJavaOpLen[$o] = 3 }       # if* and goto, jsr
for ($o = 0xb2; $o -le 0xb8; $o++) { $script:TcpkJavaOpLen[$o] = 3 }       # field access, invoke*
$script:TcpkJavaOpLen[0xc5] = 4                                             # multianewarray
foreach ($o in @(0xb9, 0xba, 0xc8, 0xc9)) { $script:TcpkJavaOpLen[$o] = 5 } # invokeinterface, invokedynamic, goto_w, jsr_w
foreach ($o in @(0xaa, 0xab, 0xc4)) { $script:TcpkJavaOpLen[$o] = -1 }

# Signed big-endian 32-bit value at an offset.
function Read-TcpkJavaS4 {
    param([byte[]]$Bytes, [int]$At)
    $v = ([long]$Bytes[$At] -shl 24) -bor ([long]$Bytes[$At + 1] -shl 16) -bor ([long]$Bytes[$At + 2] -shl 8) -bor [long]$Bytes[$At + 3]
    if ($v -ge 2147483648) { $v -= 4294967296 }
    return [long]$v
}

# Length of the instruction at -Pos of a code array that starts at -Start, -1 when it is not valid or
# runs past -End. -Pos counts from the start of the code: the switch operands are aligned to it.
function Get-TcpkJavaInsnLength {
    param([byte[]]$Bytes, [int]$Start, [int]$Pos, [int]$End)
    $at = $Start + $Pos
    $op = [int]$Bytes[$at]
    $len = $script:TcpkJavaOpLen[$op]
    if ($len -eq 0) { return -1 }
    if ($len -gt 0) { return $len }
    if ($op -eq 0xc4) {
        if ($at + 1 -ge $End) { return -1 }
        if ([int]$Bytes[$at + 1] -eq 0x84) { return 6 }
        return 4
    }
    $pad = (4 - (($Pos + 1) % 4)) % 4
    $base = $at + 1 + $pad
    if ($op -eq 0xaa) {
        if ($base + 12 -gt $End) { return -1 }
        $low = Read-TcpkJavaS4 -Bytes $Bytes -At ($base + 4)
        $high = Read-TcpkJavaS4 -Bytes $Bytes -At ($base + 8)
        if ($high -lt $low -or ($high - $low) -gt 65535) { return -1 }
        return [int](1 + $pad + 12 + ($high - $low + 1) * 4)
    }
    if ($base + 8 -gt $End) { return -1 }
    $pairs = Read-TcpkJavaS4 -Bytes $Bytes -At ($base + 4)
    if ($pairs -lt 0 -or $pairs -gt 65535) { return -1 }
    return [int](1 + $pad + 8 + $pairs * 8)
}

# The constant pool of a class file. Returns [pscustomobject]@{ Ok; Error; Count; Tag; A; B; Text;
# End }: per index the tag, the first and second operand (class or string index, class and
# NameAndType index, name and descriptor index) and the text of a Utf8 entry. End is the offset of the
# byte after the pool. Ok=$false: not a class file, or a pool that does not add up.
function Read-TcpkJavaConstantPool {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Count = 0; Tag = $null; A = $null; B = $null; Text = $null; End = 0 }
    $n = $Bytes.Length
    if ($n -lt 10 -or $Bytes[0] -ne 0xCA -or $Bytes[1] -ne 0xFE -or $Bytes[2] -ne 0xBA -or $Bytes[3] -ne 0xBE) {
        $res.Error = 'not a class file'
        return $res
    }
    $count = ([int]$Bytes[8] -shl 8) -bor [int]$Bytes[9]
    $tag = New-Object int[] ([Math]::Max($count, 1))
    $a = New-Object int[] ([Math]::Max($count, 1))
    $b = New-Object int[] ([Math]::Max($count, 1))
    $text = New-Object string[] ([Math]::Max($count, 1))
    # Library names and the names compared here are ASCII, which modified UTF-8 stores as is.
    $utf8 = New-Object System.Text.UTF8Encoding($false, $false)
    $p = 10
    $i = 1
    while ($i -lt $count) {
        if ($p -ge $n) { $res.Error = "constant pool ends at entry $i of $count"; return $res }
        $t = [int]$Bytes[$p]
        $tag[$i] = $t
        $step = 0
        if ($t -eq 1) {
            if ($p + 3 -gt $n) { $res.Error = "Utf8 entry $i is cut off"; return $res }
            $len = ([int]$Bytes[$p + 1] -shl 8) -bor [int]$Bytes[$p + 2]
            if ($p + 3 + $len -gt $n) { $res.Error = "Utf8 entry $i is cut off"; return $res }
            $text[$i] = $utf8.GetString($Bytes, $p + 3, $len)
            $step = 3 + $len
        } elseif ($t -eq 3 -or $t -eq 4) { $step = 5 }
        elseif ($t -eq 5 -or $t -eq 6) { $step = 9 }
        elseif ($t -eq 7 -or $t -eq 8 -or $t -eq 16 -or $t -eq 19 -or $t -eq 20) {
            if ($p + 3 -gt $n) { $res.Error = "entry $i is cut off"; return $res }
            $a[$i] = ([int]$Bytes[$p + 1] -shl 8) -bor [int]$Bytes[$p + 2]
            $step = 3
        } elseif ($t -eq 9 -or $t -eq 10 -or $t -eq 11 -or $t -eq 12 -or $t -eq 17 -or $t -eq 18) {
            if ($p + 5 -gt $n) { $res.Error = "entry $i is cut off"; return $res }
            $a[$i] = ([int]$Bytes[$p + 1] -shl 8) -bor [int]$Bytes[$p + 2]
            $b[$i] = ([int]$Bytes[$p + 3] -shl 8) -bor [int]$Bytes[$p + 4]
            $step = 5
        } elseif ($t -eq 15) {
            if ($p + 4 -gt $n) { $res.Error = "entry $i is cut off"; return $res }
            $a[$i] = [int]$Bytes[$p + 1]
            $b[$i] = ([int]$Bytes[$p + 2] -shl 8) -bor [int]$Bytes[$p + 3]
            $step = 4
        } else {
            $res.Error = "unknown constant tag $t at entry $i"
            return $res
        }
        $p += $step
        if ($t -eq 5 -or $t -eq 6) { $i += 2 } else { $i++ }
    }
    $res.Ok = $true; $res.Count = $count; $res.Tag = $tag; $res.A = $a; $res.B = $b; $res.Text = $text; $res.End = $p
    return $res
}

# Text of the Utf8 entry at an index, '' when the index does not hold one.
function Get-TcpkJavaPoolText {
    param($Pool, [int]$Index)
    if ($Index -le 0 -or $Index -ge $Pool.Count -or $Pool.Tag[$Index] -ne 1) { return '' }
    return "$($Pool.Text[$Index])"
}

# The Methodref indexes in a pool that are java.lang.System.loadLibrary(String) or
# java.lang.Runtime.loadLibrary(String).
function Get-TcpkJavaLoadRefs {
    param($Pool)
    $set = New-Object 'System.Collections.Generic.HashSet[int]'
    for ($i = 1; $i -lt $Pool.Count; $i++) {
        if ($Pool.Tag[$i] -ne 10) { continue }
        $c = $Pool.A[$i]
        $nt = $Pool.B[$i]
        if ($c -le 0 -or $c -ge $Pool.Count -or $Pool.Tag[$c] -ne 7) { continue }
        if ($nt -le 0 -or $nt -ge $Pool.Count -or $Pool.Tag[$nt] -ne 12) { continue }
        $owner = Get-TcpkJavaPoolText -Pool $Pool -Index $Pool.A[$c]
        if ($owner -cne 'java/lang/System' -and $owner -cne 'java/lang/Runtime') { continue }
        if ((Get-TcpkJavaPoolText -Pool $Pool -Index $Pool.A[$nt]) -cne 'loadLibrary') { continue }
        if ((Get-TcpkJavaPoolText -Pool $Pool -Index $Pool.B[$nt]) -cne '(Ljava/lang/String;)V') { continue }
        [void]$set.Add($i)
    }
    return , $set
}

# The library names one class passes to loadLibrary as a constant. Returns [pscustomobject]@{ Ok;
# Error; Class; Names = string[]; Calls }. Calls counts the loadLibrary calls whose argument is not a
# constant right before the call: a name computed at run time, which is not reported.
# Ok=$false: the class file could not be read to the end of its methods.
function Get-TcpkJavaClassLoadNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes, [int]$MaxNames = 64)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Class = ''; Names = @(); Computed = 0 }
    $cp = Read-TcpkJavaConstantPool -Bytes $Bytes
    if (-not $cp.Ok) { $res.Error = $cp.Error; return $res }
    $n = $Bytes.Length
    $p = $cp.End
    if ($p + 8 -gt $n) { $res.Error = 'class header is cut off'; return $res }
    $thisIx = ([int]$Bytes[$p + 2] -shl 8) -bor [int]$Bytes[$p + 3]
    if ($thisIx -gt 0 -and $thisIx -lt $cp.Count -and $cp.Tag[$thisIx] -eq 7) { $res.Class = (Get-TcpkJavaPoolText -Pool $cp -Index $cp.A[$thisIx]).Replace('/', '.') }
    $refs = Get-TcpkJavaLoadRefs -Pool $cp
    if ($refs.Count -eq 0) { $res.Ok = $true; return $res }

    $ifs = ([int]$Bytes[$p + 6] -shl 8) -bor [int]$Bytes[$p + 7]
    $p += 8 + 2 * $ifs
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($part in 'fields', 'methods') {
        if ($p + 2 -gt $n) { $res.Error = "$part count is cut off"; return $res }
        $members = ([int]$Bytes[$p] -shl 8) -bor [int]$Bytes[$p + 1]
        $p += 2
        for ($m = 0; $m -lt $members; $m++) {
            if ($p + 8 -gt $n) { $res.Error = "$part entry $m is cut off"; return $res }
            $attrs = ([int]$Bytes[$p + 6] -shl 8) -bor [int]$Bytes[$p + 7]
            $p += 8
            for ($k = 0; $k -lt $attrs; $k++) {
                if ($p + 6 -gt $n) { $res.Error = "attribute of $part entry $m is cut off"; return $res }
                $an = ([int]$Bytes[$p] -shl 8) -bor [int]$Bytes[$p + 1]
                $al = Read-TcpkJavaS4 -Bytes $Bytes -At ($p + 2)
                $body = $p + 6
                if ($al -lt 0 -or $body + $al -gt $n) { $res.Error = "attribute of $part entry $m runs past the end"; return $res }
                if ($part -eq 'methods' -and (Get-TcpkJavaPoolText -Pool $cp -Index $an) -ceq 'Code') {
                    if ($al -lt 8) { $res.Error = 'Code attribute is cut off'; return $res }
                    $codeLen = Read-TcpkJavaS4 -Bytes $Bytes -At ($body + 4)
                    $start = $body + 8
                    $end = $start + $codeLen
                    if ($codeLen -lt 0 -or $end -gt $body + $al) { $res.Error = 'code runs past its attribute'; return $res }
                    $pos = 0
                    $str = -1          # Utf8 index of the String constant the previous instruction pushed
                    while ($start + $pos -lt $end) {
                        $len = Get-TcpkJavaInsnLength -Bytes $Bytes -Start $start -Pos $pos -End $end
                        if ($len -le 0 -or $start + $pos + $len -gt $end) { $res.Error = "instruction at $pos of a method of $($res.Class) does not decode"; return $res }
                        $at = $start + $pos
                        $op = [int]$Bytes[$at]
                        $next = -1
                        if ($op -eq 0x12 -or $op -eq 0x13) {
                            $ix = [int]$Bytes[$at + 1]
                            if ($op -eq 0x13) { $ix = ($ix -shl 8) -bor [int]$Bytes[$at + 2] }
                            if ($ix -gt 0 -and $ix -lt $cp.Count -and $cp.Tag[$ix] -eq 8) { $next = $cp.A[$ix] }
                        } elseif ($op -eq 0xb8 -or $op -eq 0xb6) {
                            $ix = ([int]$Bytes[$at + 1] -shl 8) -bor [int]$Bytes[$at + 2]
                            if ($refs.Contains($ix)) {
                                $txt = ''
                                if ($str -ge 0) { $txt = Get-TcpkJavaPoolText -Pool $cp -Index $str }
                                if ($txt) { if ($names.Count -lt $MaxNames -and -not $names.Contains($txt)) { $names.Add($txt) } }
                                else { $res.Computed++ }
                            }
                        }
                        $str = $next
                        $pos += $len
                    }
                }
                $p = $body + [int]$al
            }
        }
    }
    $res.Names = $names.ToArray()
    $res.Ok = $true
    return $res
}

# A loadLibrary argument that names one library file on Windows: no separator, no character a file
# name cannot hold, not '.' or '..'. A name with '/' would point into a subdirectory of each search
# directory; that is not followed.
function Test-TcpkJavaLibraryName {
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if (-not $Name -or $Name -eq '.' -or $Name -eq '..' -or $Name.Length -gt 128) { return $false }
    return (-not [regex]::IsMatch($Name, '[\\/:*?"<>|\x00-\x1f]'))
}

# Which library ships a native entry, from its path inside the archive. Only for the reader of a
# finding: nothing is decided on it.
function Get-TcpkJavaNativeFamily {
    param([AllowEmptyString()][string]$Entry)
    $e = "$Entry".ToLowerInvariant()
    if ($e.StartsWith('com/sun/jna/')) { return 'jna' }
    if ($e.StartsWith('org/sqlite/native/')) { return 'sqlite-jdbc' }
    if ($e.Contains('netty')) { return 'netty' }
    if ($e.Contains('lwjgl')) { return 'lwjgl' }
    if ($e.Contains('jserialcomm')) { return 'jserialcomm' }
    if ([regex]::IsMatch($e, '(^|/)swt-[^/]*\.dll$')) { return 'swt' }
    return 'other'
}

# The bytes of one archive entry, at most -Max of them. $null when the entry inflates to more: the
# size in the archive directory is what the archive claims, so the read itself is bounded.
function Read-TcpkZipEntryBytes {
    param([Parameter(Mandatory)]$Entry, [int]$Max = 1048576, [byte[]]$Buffer)
    if (-not $Buffer) { $Buffer = New-Object byte[] 65536 }
    $s = $Entry.Open()
    try {
        $ms = [System.IO.MemoryStream]::new()
        while ($true) {
            $got = $s.Read($Buffer, 0, $Buffer.Length)
            if ($got -le 0) { break }
            if ($ms.Length + $got -gt $Max) { return $null }
            $ms.Write($Buffer, 0, $got)
        }
        return , $ms.ToArray()
    } finally { $s.Dispose() }
}

# One archive. Returns [pscustomobject]@{ State; Error; Calls; Dlls; Classes; Matched; TooBig; Bad;
# Computed; Nested; Stopped }.
#   State    'ok' or 'unreadable' (not a ZIP, locked, denied)
#   Calls    { Name; Class; Entry } for each constant name a class passes to loadLibrary
#   Dlls     names of the .dll entries
#   Classes  .class entries seen; Matched those that name loadLibrary at all; TooBig not read
#            (over -MaxClassBytes); Bad not decoded to the end
#   Nested   archives inside the archive (a Spring Boot or one-jar layout): their classes are not read
#   Stopped  '' or why the walk ended early: 'entries' (-MaxEntries), 'bytes' (-MaxBytes inflated in
#            all), 'time' (the time budget of the check)
function Get-TcpkJavaArchiveNatives {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxEntries = 20000, [int]$MaxClassBytes = 1048576, [long]$MaxBytes = 268435456)
    $res = [pscustomobject]@{
        State = 'unreadable'; Error = ''; Calls = (New-Object 'System.Collections.Generic.List[object]')
        Dlls = (New-Object 'System.Collections.Generic.List[string]'); Classes = 0; Matched = 0; TooBig = 0; Bad = 0
        Computed = 0; Nested = 0; Stopped = ''
    }
    $latin = [System.Text.Encoding]::GetEncoding(28591)
    $buf = New-Object byte[] 65536
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $seen = 0
        [long]$inflated = 0
        foreach ($e in $zip.Entries) {
            $seen++
            if ($seen -gt $MaxEntries) { $res.Stopped = 'entries'; break }
            if (($seen % 256) -eq 0 -and (Test-TcpkCheckBudgetExpired)) { $res.Stopped = 'time'; break }
            $name = "$($e.FullName)"
            if ($name.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) { $res.Dlls.Add($name); continue }
            if ($name.EndsWith('.jar', [System.StringComparison]::OrdinalIgnoreCase)) { $res.Nested++; continue }
            if (-not $name.EndsWith('.class', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $res.Classes++
            if ($e.Length -gt $MaxClassBytes) { $res.TooBig++; continue }
            if ($inflated + $e.Length -gt $MaxBytes) { $res.Stopped = 'bytes'; break }
            $b = Read-TcpkZipEntryBytes -Entry $e -Max $MaxClassBytes -Buffer $buf
            if ($null -eq $b) { $res.TooBig++; continue }
            $inflated += $b.Length
            # A class that calls loadLibrary holds the method name in its constant pool as ASCII.
            if ($latin.GetString($b).IndexOf('loadLibrary', [System.StringComparison]::Ordinal) -lt 0) { continue }
            $res.Matched++
            $r = Get-TcpkJavaClassLoadNames -Bytes $b
            $res.Computed += $r.Computed
            if (-not $r.Ok) {
                $res.Bad++
                Write-Verbose "java class: $Path!$name not decoded: $($r.Error)"
                continue
            }
            foreach ($nm in @($r.Names)) { $res.Calls.Add([pscustomobject]@{ Name = $nm; Class = $r.Class; Entry = $name }) }
        }
        $res.State = 'ok'
    } catch {
        $res.State = 'unreadable'
        $res.Error = "$($_.Exception.Message)"
        Write-Verbose "java archive: '$Path' not read: $($res.Error)"
    } finally {
        if ($zip) { $zip.Dispose() }
    }
    return $res
}

# One loose .class file, in the record shape of Get-TcpkJavaArchiveNatives (Entry is the file).
function Get-TcpkJavaClassFileNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxClassBytes = 1048576)
    $res = [pscustomobject]@{
        State = 'unreadable'; Error = ''; Calls = (New-Object 'System.Collections.Generic.List[object]')
        Dlls = (New-Object 'System.Collections.Generic.List[string]'); Classes = 1; Matched = 0; TooBig = 0; Bad = 0
        Computed = 0; Nested = 0; Stopped = ''
    }
    try {
        $len = (New-Object System.IO.FileInfo($Path)).Length
        if ($len -gt $MaxClassBytes) { $res.TooBig = 1; $res.State = 'ok'; return $res }
        $b = [System.IO.File]::ReadAllBytes($Path)
    } catch {
        $res.Error = "$($_.Exception.Message)"
        Write-Verbose "java class: '$Path' not read: $($res.Error)"
        return $res
    }
    $res.State = 'ok'
    if ([System.Text.Encoding]::GetEncoding(28591).GetString($b).IndexOf('loadLibrary', [System.StringComparison]::Ordinal) -lt 0) { return $res }
    $res.Matched = 1
    $r = Get-TcpkJavaClassLoadNames -Bytes $b
    $res.Computed = $r.Computed
    if (-not $r.Ok) { $res.Bad = 1; Write-Verbose "java class: '$Path' not decoded: $($r.Error)"; return $res }
    foreach ($nm in @($r.Names)) { $res.Calls.Add([pscustomobject]@{ Name = $nm; Class = $r.Class; Entry = $Path }) }
    return $res
}
