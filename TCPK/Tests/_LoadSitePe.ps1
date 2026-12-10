#requires -Version 5.1
# Builds a PE with LoadLibrary calls in its code, for the tests of the call reader. Dot-source it in
# BeforeAll. The images cannot run: there is no valid entry point, only the bytes the reader looks at.

# One call. -Form:
#   direct   lea rcx / push, then call [slot]
#   stub     the call goes to jmp [slot]
#   reg      the slot is loaded into rbx / esi and that is called
#   gone     as direct, with another call between the argument and the call
#   other    the string goes to GetModuleHandle, whose slot is called
# -Flags: dwFlags of an Ex function; -1 puts in a value that is not in the code.
function Site([string]$Name, [string]$Fn = 'LoadLibraryW', [int]$Flags = 0, [string]$Form = 'direct') {
    return @{ Name = $Name; Fn = $Fn; Flags = $Flags; Form = $Form }
}

#   -Imports    @{ Dll; Names } beside KERNEL32.dll with the four LoadLibrary functions
#   -NoLoader   KERNEL32.dll without them
#   -Strings    texts that stand in .rdata and are not referenced
#   -WideStrings the same as UTF-16
#   -Machine    to claim another processor
#   -Tail       bytes after the last section
function New-LoadSitePe {
    param(
        [Parameter(Mandatory)][string]$Path, [object[]]$Calls = @(), [switch]$X86, [object[]]$Imports = @(), [switch]$NoLoader,
        [string[]]$Strings = @(), [string[]]$WideStrings = @(), [int]$Machine = 0, [string]$SectionName = '.rdata', [byte[]]$Tail = @(),
        [string[]]$Kernel = @()
    )
    $is64 = -not $X86
    $base = 0x400000
    if ($is64) { $base = 0x40000000 }
    $b = New-Object byte[] 0x4400
    $put = { param([int]$At, [byte[]]$Bytes) [Array]::Copy($Bytes, 0, $b, $At, $Bytes.Length) }
    $w16 = { param([int]$At, [int]$V) & $put $At ([BitConverter]::GetBytes([uint16]$V)) }
    $w32 = { param([int]$At, [long]$V) & $put $At ([BitConverter]::GetBytes([uint32]$V)) }

    # Headers: .text at 0x1000 (file 0x400, 0x1000 bytes), the data section at 0x2000 (file 0x1400, 0x3000 bytes).
    & $put 0 ([byte[]](0x4D, 0x5A)); & $w32 0x3C 0x80; & $put 0x80 ([byte[]](0x50, 0x45))
    $optSize = 0xE0; $mach = 0x14C; $chars = 0x102; $magic = 0x10B
    if ($is64) { $optSize = 0xF0; $mach = 0x8664; $chars = 0x22; $magic = 0x20B }
    if ($Machine) { $mach = $Machine }
    if ($Path -like '*.dll') { $chars = $chars -bor 0x2000 }
    & $w16 0x84 $mach; & $w16 0x86 2; & $w16 0x94 $optSize; & $w16 0x96 $chars
    $opt = 0x98
    & $w16 $opt $magic
    if ($is64) { & $w32 ($opt + 24) $base } else { & $w32 ($opt + 28) $base }
    & $w32 ($opt + 32) 0x1000; & $w32 ($opt + 36) 0x200; & $w16 ($opt + 48) 6
    & $w32 ($opt + 56) 0x5000; & $w32 ($opt + 60) 0x400; & $w16 ($opt + 68) 2; & $w16 ($opt + 70) 0x140
    $dd = $opt + 96
    if ($is64) { & $w32 ($opt + 108) 16; $dd = $opt + 112 } else { & $w32 ($opt + 92) 16 }
    $sh = $opt + $optSize
    & $put $sh ([Text.Encoding]::ASCII.GetBytes('.text'))
    & $w32 ($sh + 8) 0x1000; & $w32 ($sh + 12) 0x1000; & $w32 ($sh + 16) 0x1000; & $w32 ($sh + 20) 0x400; & $w32 ($sh + 36) 0x60000020
    $sh += 40
    & $put $sh ([Text.Encoding]::ASCII.GetBytes($SectionName))
    & $w32 ($sh + 8) 0x3000; & $w32 ($sh + 12) 0x2000; & $w32 ($sh + 16) 0x3000; & $w32 ($sh + 20) 0x1400; & $w32 ($sh + 36) 0x40000040

    # Imports. $o is an offset into the data section.
    $data = 0x1400
    $step = 4
    if ($is64) { $step = 8 }
    $fns = @('ExitProcess', 'GetModuleHandleW') + $Kernel
    if (-not $NoLoader) { $fns += @('LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW') }
    $tables = @(@{ Dll = 'KERNEL32.dll'; Names = $fns }) + @($Imports)
    $slot = @{}
    $o = ($tables.Count + 1) * 20
    $n = 0
    foreach ($t in $tables) {
        $dllAt = $o
        & $put ($data + $o) ([Text.Encoding]::ASCII.GetBytes($t.Dll)); $o += $t.Dll.Length + 2
        $hints = @(foreach ($f in $t.Names) { $o; & $put ($data + $o + 2) ([Text.Encoding]::ASCII.GetBytes($f)); $o += $f.Length + 4 })
        while ($o % 8) { $o++ }
        $int = $o; $iat = $o + ($hints.Count + 1) * $step
        for ($i = 0; $i -lt $hints.Count; $i++) {
            & $w32 ($data + $int + $i * $step) (0x2000 + $hints[$i]); & $w32 ($data + $iat + $i * $step) (0x2000 + $hints[$i])
            if ($t.Dll -eq 'KERNEL32.dll') { $slot[$t.Names[$i]] = 0x2000 + $iat + $i * $step }
        }
        $o = $iat + ($hints.Count + 1) * $step
        & $w32 ($data + $n * 20) (0x2000 + $int); & $w32 ($data + $n * 20 + 12) (0x2000 + $dllAt); & $w32 ($data + $n * 20 + 16) (0x2000 + $iat)
        $n++
    }
    & $w32 ($dd + 8) 0x2000; & $w32 ($dd + 12) (($tables.Count + 1) * 20)
    $o += 8
    foreach ($s in $Strings) { & $put ($data + $o) ([Text.Encoding]::ASCII.GetBytes($s)); $o += $s.Length + 1 }
    while ($o % 8) { $o++ }
    $o += 8
    foreach ($s in $WideStrings) { & $put ($data + $o) ([Text.Encoding]::Unicode.GetBytes($s)); $o += 2 * $s.Length + 2 }

    # Code. $c is an offset into .text; $c + 0x1000 its RVA.
    $c = 0
    $emit = { param([byte[]]$Bytes) & $put (0x400 + $script:LsC) $Bytes; $script:LsC += $Bytes.Length }
    $script:LsC = 0
    # An instruction that ends in the address of an RVA: relative on x64, absolute on x86.
    $ref = {
        param([byte[]]$Op, [long]$Rva, [switch]$Relative)
        $v = $Rva + $base
        if ($is64 -or $Relative) { $v = $Rva - (0x1000 + $script:LsC + $Op.Length + 4) }
        & $emit ([byte[]]($Op + [BitConverter]::GetBytes([int]$v)))
    }
    foreach ($s in $Calls) {
        while ($o % 8) { $o++ }
        $at = 0x2000 + $o
        $enc = [Text.Encoding]::ASCII
        $pad = 1
        if ($s.Fn.EndsWith('W')) { $enc = [Text.Encoding]::Unicode; $pad = 2 }
        $txt = $enc.GetBytes($s.Name)
        & $put ($data + $o) $txt; $o += $txt.Length + $pad
        $to = $slot[$s.Fn]
        if ($s.Form -eq 'other') { $to = $slot['GetModuleHandleW'] }
        $stub = 0
        if ($s.Form -eq 'stub') { $stub = 0x1000 + $script:LsC; & $ref ([byte[]](0xFF, 0x25)) $to; & $emit ([byte[]](0xCC, 0xCC)) }
        if ($s.Form -eq 'reg') { if ($is64) { & $ref ([byte[]](0x48, 0x8B, 0x1D)) $to } else { & $ref ([byte[]](0x8B, 0x35)) $to } }
        $ex = $s.Fn -like '*Ex*'
        if ($is64) {
            if ($ex) {
                & $emit ([byte[]](0x33, 0xD2))
                if ($s.Flags -lt 0) { & $emit ([byte[]](0x44, 0x8B, 0x44, 0x24, 0x20)) }
                elseif ($s.Flags -eq 0) { & $emit ([byte[]](0x45, 0x33, 0xC0)) }
                else { & $emit ([byte[]](@(0x41, 0xB8) + [BitConverter]::GetBytes([int]$s.Flags))) }
            }
            & $ref ([byte[]](0x48, 0x8D, 0x0D)) $at
        } else {
            if ($ex) {
                if ($s.Flags -lt 0) { & $emit ([byte[]](0xFF, 0x75, 0x08)) } else { & $emit ([byte[]](@(0x68) + [BitConverter]::GetBytes([int]$s.Flags))) }
                & $emit ([byte[]](0x6A, 0x00))
            }
            & $ref ([byte[]](0x68)) $at
        }
        if ($s.Form -eq 'gone') { & $ref ([byte[]](0xFF, 0x15)) $slot['ExitProcess'] }
        if ($s.Form -eq 'stub') { & $ref ([byte[]](0xE8)) $stub -Relative }
        elseif ($s.Form -eq 'reg') { if ($is64) { & $emit ([byte[]](0xFF, 0xD3)) } else { & $emit ([byte[]](0xFF, 0xD6)) } }
        else { & $ref ([byte[]](0xFF, 0x15)) $to }
        & $emit ([byte[]](0xC3, 0xCC, 0xCC, 0xCC))
    }
    if ($o -gt 0x3000 -or $script:LsC -gt 0x1000) { throw 'New-LoadSitePe: section overflow' }
    if ($Tail.Length) { $b = [byte[]]($b + $Tail) }
    [IO.File]::WriteAllBytes($Path, $b)
}
