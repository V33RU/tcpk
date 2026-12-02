#requires -Version 5.1
# pe.corflags-mixed-mode must not fire on ReadyToRun images. crossgen clears ILONLY but sets
# IL_LIBRARY (0x4), and its native code is compiled from the assembly's own IL. Real mixed mode
# (C++/CLI) clears ILONLY without IL_LIBRARY and must still fire.
#
# Cecil refuses to write an image with ILONLY cleared ("Writing mixed-mode assemblies is not
# supported"), so each fixture is a normal Cecil-written DLL whose 4-byte COR20 Flags field is
# then patched in place. Cecil reads the patched value back as ModuleDefinition.Attributes.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-r2r-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    $script:cecil = $false
    try { $script:cecil = [bool](& (Get-Module TCPK) { Test-TcpkCecilAvailable }) } catch { }

    # File offset of the COR20 Flags field: PE data directory 14 (CLI header) RVA mapped
    # through the section table, plus 16 (cb, runtime versions and the metadata directory).
    function script:Get-CorFlagsOffset([byte[]]$Bytes) {
        $pe      = [BitConverter]::ToInt32($Bytes, 0x3C)
        $nsec    = [BitConverter]::ToUInt16($Bytes, $pe + 6)
        $optSize = [BitConverter]::ToUInt16($Bytes, $pe + 20)
        $opt     = $pe + 24
        $dirs    = if ([BitConverter]::ToUInt16($Bytes, $opt) -eq 0x20B) { $opt + 112 } else { $opt + 96 }
        $rva     = [BitConverter]::ToUInt32($Bytes, $dirs + 14 * 8)
        for ($i = 0; $i -lt $nsec; $i++) {
            $s   = $opt + $optSize + 40 * $i
            $va  = [BitConverter]::ToUInt32($Bytes, $s + 12)
            $raw = [BitConverter]::ToUInt32($Bytes, $s + 16)
            if ($rva -ge $va -and $rva -lt ($va + $raw)) {
                return [int]($rva - $va + [BitConverter]::ToUInt32($Bytes, $s + 20) + 16)
            }
        }
        throw 'CLI header RVA is not inside any section'
    }

    # Vendor-style name on purpose: the check skips package and platform names by default.
    function script:New-CorFlagsFixture([string]$Name, [uint32]$Flags) {
        $dir = Join-Path $script:work $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $path = Join-Path $dir "$Name.dll"
        $an  = New-Object Mono.Cecil.AssemblyNameDefinition($Name, [version]'1.0.0.0')
        $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly($an, $Name, [Mono.Cecil.ModuleKind]::Dll)
        $asm.Write($path)
        $asm.Dispose()
        $bytes = [IO.File]::ReadAllBytes($path)
        $off = Get-CorFlagsOffset $bytes
        [Array]::Copy([BitConverter]::GetBytes($Flags), 0, $bytes, $off, 4)
        [IO.File]::WriteAllBytes($path, $bytes)
        return $path
    }

    function script:Get-MixedMode([string]$Path) {
        @(Test-TcpkUnsafeIl -Path $Path | Where-Object { $_.RuleId -eq 'pe.corflags-mixed-mode' })
    }

    # A real crossgen image, if a .NET SDK is installed. Optional extra evidence only.
    $script:sdkR2r = $null
    $roots = @()
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'dotnet\sdk') }
    if ($HOME) { $roots += (Join-Path $HOME '.dotnet/sdk') }
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        $hit = Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'Newtonsoft.Json.dll' } |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($hit) { $script:sdkR2r = $hit; break }
    }
}

AfterAll {
    # Cecil keeps the read assemblies (and their file handles) in the per-run cache.
    try { & (Get-Module TCPK) { Clear-TcpkCecilCache } } catch { }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { try { [IO.Directory]::Delete($script:work, $true) } catch { } }
}

Describe 'pe.corflags-mixed-mode and ReadyToRun images' {

    It 'fixture flags read back through Cecil as written (0x<Hex>)' -ForEach @(
        @{ Hex = '4'; Flags = 0x4 }
        @{ Hex = '0'; Flags = 0x0 }
    ) {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
        $p = New-CorFlagsFixture -Name "Vendor.Readback$Hex" -Flags $Flags
        $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($p)
        try { [int]$asm.MainModule.Attributes | Should -Be $Flags } finally { $asm.Dispose() }
    }

    It 'IL_LIBRARY set with ILONLY cleared is ReadyToRun, not mixed mode (flags 0x<Hex>)' -ForEach @(
        @{ Hex = '4'; Flags = 0x4 }
        @{ Hex = 'C'; Flags = 0xC }     # what the SDK's crossgen images carry (IL_LIBRARY | STRONGNAMESIGNED)
    ) {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
        $p = New-CorFlagsFixture -Name "Vendor.Rtr$Hex" -Flags $Flags
        @(Get-MixedMode $p).Count | Should -Be 0
    }

    It 'ILONLY cleared without IL_LIBRARY still fires (flags 0x<Hex>)' -ForEach @(
        @{ Hex = '0'; Flags = 0x0 }
        @{ Hex = '8'; Flags = 0x8 }
    ) {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
        $p = New-CorFlagsFixture -Name "Vendor.Mixed$Hex" -Flags $Flags
        $f = @(Get-MixedMode $p)
        $f.Count | Should -Be 1
        $f[0].Severity   | Should -Be 'LOW'
        $f[0].Confidence | Should -Be 'Confirmed (IL)'
        $f[0].Evidence   | Should -BeLike ('ModuleAttributes=0x{0}; ILONLY=0;*' -f $Hex)
    }

    It 'ILONLY set is not mixed mode' {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
        $p = New-CorFlagsFixture -Name 'Vendor.Pure' -Flags 0x1
        @(Get-MixedMode $p).Count | Should -Be 0
    }

    It 'a real crossgen image from the .NET SDK does not fire' {
        if (-not $script:cecil) { Set-ItResult -Skipped -Because 'Mono.Cecil not available'; return }
        if (-not $script:sdkR2r) { Set-ItResult -Skipped -Because 'no .NET SDK Newtonsoft.Json.dll found'; return }
        $dir = Join-Path $script:work 'sdk'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $p = Join-Path $dir 'Vendor.SdkJson.dll'
        Copy-Item -LiteralPath $script:sdkR2r -Destination $p
        $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($p)
        $attr = 0
        try { $attr = [int]$asm.MainModule.Attributes } finally { $asm.Dispose() }
        if (($attr -band 0x5) -ne 0x4) { Set-ItResult -Skipped -Because ('SDK copy is not ReadyToRun (flags 0x{0:X})' -f $attr); return }
        @(Get-MixedMode $p).Count | Should -Be 0
    }
}
