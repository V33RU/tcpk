#requires -Version 5.1
# Pester 5: Expand-TcpkPyInstaller must carve a PyInstaller CArchive back to disk.
#
# Every fixture here is built programmatically in the temp dir from the documented
# format: big-endian cookie and table-of-contents fields written with [BitConverter]
# plus [Array]::Reverse. No captured real-world bytes.
#
# Covered:
#   * a modern (88-byte, pylibname) cookie with a compressed 'm' entry, an 's' entry
#     and a PYZ entry -> all three recovered, bytecode-only MEDIUM fires
#   * a legacy 24-byte cookie (no pylibname) -> still parses
#   * a plaintext .py data entry -> source-recovered fires
#   * a '..\..\evil.txt' entry -> refused, nothing written outside OutDir
#   * a file with no cookie -> a Skipped finding, never silence
#   * a cx_Freeze library.zip -> extracted

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

    $script:tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tcpk-pyitest-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:tmp -Force | Out-Null

    # --- fixture builders -----------------------------------------------------
    function _Be32Bytes([int64]$v) {
        $b = [System.BitConverter]::GetBytes([uint32]$v)
        if ([System.BitConverter]::IsLittleEndian) { [Array]::Reverse($b) }
        return , $b
    }

    # zlib container: 0x78 0x9C + raw deflate + a 4-byte adler slot (the reader skips
    # the header and stops at the end of the deflate stream, so the slot may be zero).
    function _Zlib([byte[]]$Data) {
        $o  = New-Object System.IO.MemoryStream
        $ds = New-Object System.IO.Compression.DeflateStream($o, [System.IO.Compression.CompressionMode]::Compress, $true)
        $ds.Write($Data, 0, $Data.Length)
        $ds.Dispose()
        $raw = $o.ToArray(); $o.Dispose()
        $ms = New-Object System.IO.MemoryStream
        $ms.WriteByte(0x78); $ms.WriteByte(0x9C)
        $ms.Write($raw, 0, $raw.Length)
        $ms.Write([byte[]]@(0, 0, 0, 0), 0, 4)
        $r = $ms.ToArray(); $ms.Dispose()
        return , $r
    }

    # Entries: @{ Name=<string>; Type=<char>; Data=<byte[]>; Compress=<bool> }
    function _BuildPyiExe {
        param(
            [string]$OutFile,
            [object[]]$Entries,
            [int]$PyVer = 311,
            [bool]$OldCookie = $false,
            [byte[]]$Boot = $null
        )
        $stub = [System.Text.Encoding]::ASCII.GetBytes('MZ' + ('P' * 254))   # 256-byte stand-in bootloader
        if ($Boot) { $stub = $Boot }

        $dataMs = New-Object System.IO.MemoryStream
        $recs = New-Object System.Collections.Generic.List[object]
        foreach ($e in $Entries) {
            $payload = $e.Data
            $flag = 0
            if ($e.Compress) { $payload = _Zlib $e.Data; $flag = 1 }
            $pos = [int]$dataMs.Position
            $dataMs.Write($payload, 0, $payload.Length)
            # BadPos records an offset that points past the end of the file, so the
            # reader has to reject the entry instead of reading garbage.
            if ($null -ne $e.BadPos) { $pos = [int]$e.BadPos }
            $recs.Add([pscustomobject]@{
                Name = $e.Name; Type = $e.Type; Pos = $pos
                CSize = $payload.Length; USize = $e.Data.Length; Flag = $flag
            })
        }
        $dataBytes = $dataMs.ToArray(); $dataMs.Dispose()

        $tocMs = New-Object System.IO.MemoryStream
        foreach ($r in $recs) {
            $nb  = [System.Text.Encoding]::UTF8.GetBytes($r.Name)
            $len = 18 + $nb.Length
            $pad = (16 - ($len % 16)) % 16      # PyInstaller NUL-pads the name slot
            $len += $pad
            $b = _Be32Bytes $len;     $tocMs.Write($b, 0, 4)
            $b = _Be32Bytes $r.Pos;   $tocMs.Write($b, 0, 4)
            $b = _Be32Bytes $r.CSize; $tocMs.Write($b, 0, 4)
            $b = _Be32Bytes $r.USize; $tocMs.Write($b, 0, 4)
            $tocMs.WriteByte([byte]$r.Flag)
            $tocMs.WriteByte([byte][char]$r.Type)
            $tocMs.Write($nb, 0, $nb.Length)
            for ($i = 0; $i -lt $pad; $i++) { $tocMs.WriteByte(0) }
        }
        $tocBytes = $tocMs.ToArray(); $tocMs.Dispose()

        $cookieSize = 88
        if ($OldCookie) { $cookieSize = 24 }
        $lengthofPackage = $dataBytes.Length + $tocBytes.Length + $cookieSize

        $out = New-Object System.IO.MemoryStream
        $out.Write($stub, 0, $stub.Length)
        $out.Write($dataBytes, 0, $dataBytes.Length)
        $out.Write($tocBytes, 0, $tocBytes.Length)
        $magic = [byte[]]@(0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E)   # 'MEI' + 0C 0B 0A 0B 0E
        $out.Write($magic, 0, 8)
        $b = _Be32Bytes $lengthofPackage;  $out.Write($b, 0, 4)
        $b = _Be32Bytes $dataBytes.Length; $out.Write($b, 0, 4)   # toc offset from archive base
        $b = _Be32Bytes $tocBytes.Length;  $out.Write($b, 0, 4)
        $b = _Be32Bytes $PyVer;            $out.Write($b, 0, 4)
        if (-not $OldCookie) {
            $lib = New-Object byte[] 64
            $ln = [System.Text.Encoding]::ASCII.GetBytes('python311.dll')
            [Array]::Copy($ln, 0, $lib, 0, $ln.Length)
            $out.Write($lib, 0, 64)
        }
        [System.IO.File]::WriteAllBytes($OutFile, $out.ToArray())
        $out.Dispose()
    }

    function _Ascii([string]$s) { return , ([System.Text.Encoding]::ASCII.GetBytes($s)) }

    # A stand-in bootloader: 'MZ', ASCII import names, and a UTF-16 descriptor text placed on an odd
    # offset (the reader has to try both alignments).
    function _Boot([string[]]$Imports = @(), [string]$Sddl = '') {
        $ms = New-Object System.IO.MemoryStream
        $a = [System.Text.Encoding]::ASCII.GetBytes('MZ' + ('P' * 61))
        $ms.Write($a, 0, $a.Length)
        foreach ($i in $Imports) { $b = [System.Text.Encoding]::ASCII.GetBytes("$i`0"); $ms.Write($b, 0, $b.Length) }
        if ($Sddl) { $b = [System.Text.Encoding]::Unicode.GetBytes("$Sddl`0"); $ms.Write($b, 0, $b.Length) }
        $b = [System.Text.Encoding]::ASCII.GetBytes('P' * 64)
        $ms.Write($b, 0, $b.Length)
        $r = $ms.ToArray(); $ms.Dispose()
        return , $r
    }

    # === fixture A: bytecode-only archive, modern cookie =======================
    $script:scriptBody = 'MARSHALLED-ENTRY-SCRIPT-FIXTURE'
    $script:moduleBody = 'MARSHALLED-MODULE-FIXTURE'
    $script:pyzBody    = 'PYZ-CONTAINER-FIXTURE'
    $script:exeA = Join-Path $script:tmp 'appa.exe'
    _BuildPyiExe -OutFile $script:exeA -PyVer 311 -Entries @(
        @{ Name = 'myscript';      Type = 's'; Data = (_Ascii $script:scriptBody); Compress = $true  },
        @{ Name = 'app.mymodule';  Type = 'm'; Data = (_Ascii $script:moduleBody); Compress = $false },
        @{ Name = 'PYZ-00.pyz';    Type = 'z'; Data = (_Ascii $script:pyzBody);    Compress = $false }
    )
    $script:outA  = Join-Path $script:tmp 'outA'
    $script:rootA = Join-Path $script:outA 'appa'
    $script:fA = @(Expand-TcpkPyInstaller -Path $script:exeA -OutDir $script:outA -WarningAction SilentlyContinue)

    # === fixture B: legacy 24-byte cookie + a plaintext .py data entry =========
    $script:exeB = Join-Path $script:tmp 'appb.exe'
    _BuildPyiExe -OutFile $script:exeB -PyVer 27 -OldCookie $true -Entries @(
        @{ Name = 'config/settings.py'; Type = 'x'; Data = (_Ascii "value = 1`n"); Compress = $false },
        @{ Name = 'legacymod';          Type = 'm'; Data = (_Ascii 'LEGACY-MODULE-FIXTURE'); Compress = $true }
    )
    $script:outB  = Join-Path $script:tmp 'outB'
    $script:rootB = Join-Path $script:outB 'appb'
    $script:fB = @(Expand-TcpkPyInstaller -Path $script:exeB -OutDir $script:outB -WarningAction SilentlyContinue)

    # === fixture C: zip-slip ==================================================
    $script:exeC = Join-Path $script:tmp 'appc.exe'
    _BuildPyiExe -OutFile $script:exeC -PyVer 311 -Entries @(
        @{ Name = 'ok.txt';           Type = 'x'; Data = (_Ascii 'INROOT'); Compress = $false },
        @{ Name = '..\..\evil.txt';   Type = 'x'; Data = (_Ascii 'EVIL');   Compress = $false },
        @{ Name = '../../evil2.txt';  Type = 'x'; Data = (_Ascii 'EVIL2');  Compress = $false }
    )
    $script:outC  = Join-Path $script:tmp 'outC'
    $script:rootC = Join-Path $script:outC 'appc'
    $script:warnC = @()
    $script:fC = @(Expand-TcpkPyInstaller -Path $script:exeC -OutDir $script:outC -WarningVariable +script:warnC -WarningAction SilentlyContinue)

    # === fixture D: not a PyInstaller archive =================================
    $script:exeD = Join-Path $script:tmp 'plain.exe'
    $rnd = New-Object byte[] 4096
    (New-Object System.Random 1337).NextBytes($rnd)
    # make sure the random filler cannot accidentally contain the cookie magic
    for ($i = 0; $i -lt $rnd.Length; $i++) { if ($rnd[$i] -eq 0x4D) { $rnd[$i] = 0x41 } }
    [System.IO.File]::WriteAllBytes($script:exeD, $rnd)
    $script:outD = Join-Path $script:tmp 'outD'
    $script:fD = @(Expand-TcpkPyInstaller -Path $script:exeD -OutDir $script:outD -WarningAction SilentlyContinue)

    # === fixture E: cx_Freeze library.zip =====================================
    $script:dirE = Join-Path $script:tmp 'cxapp'
    New-Item -ItemType Directory -Path $script:dirE -Force | Out-Null
    $script:libZip = Join-Path $script:dirE 'library.zip'
    $zfs = [System.IO.File]::Open($script:libZip, [System.IO.FileMode]::Create)
    $za  = New-Object System.IO.Compression.ZipArchive($zfs, [System.IO.Compression.ZipArchiveMode]::Create)
    $ze  = $za.CreateEntry('pkg/mymod.pyc')
    $zw  = $ze.Open()
    $zb  = [System.Text.Encoding]::ASCII.GetBytes('CXFREEZE-MODULE-FIXTURE')
    $zw.Write($zb, 0, $zb.Length); $zw.Dispose()
    $za.Dispose(); $zfs.Dispose()
    $script:outE = Join-Path $script:tmp 'outE'
    $script:fE = @(Expand-TcpkPyInstaller -Path $script:dirE -OutDir $script:outE -WarningAction SilentlyContinue)

    # === fixture G: an entry whose recorded offset runs past the file =========
    $script:exeG = Join-Path $script:tmp 'appg.exe'
    _BuildPyiExe -OutFile $script:exeG -PyVer 311 -Entries @(
        @{ Name = 'good.txt'; Type = 'x'; Data = (_Ascii 'GOOD'); Compress = $false },
        @{ Name = 'torn.txt'; Type = 'x'; Data = (_Ascii 'TORN'); Compress = $false; BadPos = 900000000 }
    )
    $script:outG  = Join-Path $script:tmp 'outG'
    $script:rootG = Join-Path $script:outG 'appg'
    $script:fG = @(Expand-TcpkPyInstaller -Path $script:exeG -OutDir $script:outG -WarningAction SilentlyContinue)

    # === fixture H: the same archive as A, but with the entry cap set to 1 ====
    $script:outH = Join-Path $script:tmp 'outH'
    $script:fH = @(Expand-TcpkPyInstaller -Path $script:exeA -OutDir $script:outH -MaxEntries 1 -WarningAction SilentlyContinue)

    # === fixture F: directory with nothing frozen in it =======================
    $script:dirF = Join-Path $script:tmp 'emptyapp'
    New-Item -ItemType Directory -Path $script:dirF -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $script:dirF 'readme.txt'), 'nothing frozen here')
    $script:outF = Join-Path $script:tmp 'outF'
    $script:fF = @(Expand-TcpkPyInstaller -Path $script:dirF -OutDir $script:outF -WarningAction SilentlyContinue)
}

AfterAll {
    if ($script:tmp) { Remove-Item -LiteralPath $script:tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Expand-TcpkPyInstaller CArchive extraction' {
    It 'recovers every table-of-contents entry to disk' {
        (Join-Path $script:rootA 'myscript.pyc')     | Should -Exist
        (Join-Path $script:rootA 'app.mymodule.pyc') | Should -Exist
        (Join-Path $script:rootA 'PYZ-00.pyz')       | Should -Exist
    }

    It 'inflates a zlib-compressed entry back to the original bytes' {
        $t = [System.IO.File]::ReadAllText((Join-Path $script:rootA 'myscript.pyc'))
        $t | Should -Be $script:scriptBody
    }

    It 'writes an uncompressed entry verbatim' {
        $t = [System.IO.File]::ReadAllText((Join-Path $script:rootA 'app.mymodule.pyc'))
        $t | Should -Be $script:moduleBody
    }

    It 'emits an inventory finding with the entry count' {
        $inv = @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.expanded' })
        $inv.Count | Should -Be 1
        $inv[0].Severity   | Should -Be 'INFO'
        $inv[0].Confidence | Should -Be 'Confirmed'
        $inv[0].Title      | Should -Match 'Extracted 3 entries'
        $inv[0].Evidence   | Should -Match 'entries=3'
    }

    It 'reports the Python version decoded from the cookie' {
        $inv = @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.expanded' })
        $inv[0].Evidence | Should -Match 'python=3\.11'
    }

    It 'records bytecode-only recovery as a coverage limit, not a weakness' {
        $bc = @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.bytecode-only' })
        $bc.Count | Should -Be 1
        # Every PyInstaller build ships .pyc and no .py, so this is the normal shape of the
        # format and not a defect in the application. It is INFO / Skipped because it states
        # that the text-level checks could not read the logic, which is a coverage limit.
        $bc[0].Severity   | Should -Be 'INFO'
        $bc[0].Confidence | Should -Be 'Skipped'
        $bc[0].Evidence   | Should -Match 'pyc=2'
        # honesty: the fix text must point at decompilation as a manual follow-up
        $bc[0].Fix | Should -Match 'decompyle3|uncompyle6'
        # and it must NOT assert what the unread bytecode contains
        "$($bc[0].Impact)" | Should -Not -Match 'pickle\.loads|eval/exec|verify=False'
    }

    It 'states that the PYZ container was recovered but not unpacked' {
        $pz = @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.pyz-not-unpacked' })
        $pz.Count | Should -Be 1
        $pz[0].Confidence | Should -Be 'Skipped'
    }

    It 'reports no unreadable entries for a well-formed archive' {
        @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.entry-unreadable' }).Count | Should -Be 0
        @($script:fA | Where-Object { $_.RuleId -eq 'pyfrozen.parse-failed' }).Count     | Should -Be 0
    }
}

Describe 'Expand-TcpkPyInstaller legacy 24-byte cookie' {
    It 'parses an archive whose cookie has no pylibname field' {
        $inv = @($script:fB | Where-Object { $_.RuleId -eq 'pyfrozen.expanded' })
        $inv.Count | Should -Be 1
        $inv[0].Evidence | Should -Match 'entries=2'
        $inv[0].Evidence | Should -Match 'python=2\.7'
    }

    It 'preserves the relative path of a nested entry name' {
        (Join-Path (Join-Path $script:rootB 'config') 'settings.py') | Should -Exist
    }

    It 'reports the recovered plaintext source separately' {
        $src = @($script:fB | Where-Object { $_.RuleId -eq 'pyfrozen.source-recovered' })
        $src.Count | Should -Be 1
        $src[0].Cwe | Should -Contain 'CWE-540'
    }

    It 'does not claim bytecode-only when source was recovered' {
        @($script:fB | Where-Object { $_.RuleId -eq 'pyfrozen.bytecode-only' }).Count | Should -Be 0
    }
}

Describe 'Expand-TcpkPyInstaller zip-slip guard' {
    It 'writes the in-root entry' {
        (Join-Path $script:rootC 'ok.txt') | Should -Exist
        [System.IO.File]::ReadAllText((Join-Path $script:rootC 'ok.txt')) | Should -Be 'INROOT'
    }

    It 'writes nothing outside the extraction root' {
        (Join-Path $script:tmp 'evil.txt')   | Should -Not -Exist
        (Join-Path $script:tmp 'evil2.txt')  | Should -Not -Exist
        (Join-Path $script:outC 'evil.txt')  | Should -Not -Exist
        (Join-Path $script:outC 'evil2.txt') | Should -Not -Exist
    }

    It 'contains only the single in-root file under the extraction root' {
        $names = @(Get-ChildItem -LiteralPath $script:rootC -Recurse -File | ForEach-Object { $_.Name })
        $names.Count | Should -Be 1
        $names[0] | Should -Be 'ok.txt'
    }

    It 'reports the refused traversal entries' {
        $zs = @($script:fC | Where-Object { $_.RuleId -eq 'pyfrozen.zipslip-blocked' })
        $zs.Count | Should -Be 1
        $zs[0].Severity | Should -Be 'MEDIUM'
        $zs[0].Cwe | Should -Contain 'CWE-22'
        $zs[0].Title | Should -Match '2 entry names'
    }

    It 'warns on each refused entry' {
        ($script:warnC -join ' ') | Should -Match 'zip-slip|escapes'
    }
}

Describe 'Expand-TcpkPyInstaller non-PyInstaller input' {
    It 'emits a Skipped finding instead of returning silently' {
        $script:fD.Count | Should -BeGreaterThan 0
        $sk = @($script:fD | Where-Object { $_.RuleId -eq 'pyfrozen.not-pyinstaller' })
        $sk.Count | Should -Be 1
        $sk[0].Confidence | Should -Be 'Skipped'
        $sk[0].Severity   | Should -Be 'INFO'
    }

    It 'does not claim the file is clean' {
        $sk = @($script:fD | Where-Object { $_.RuleId -eq 'pyfrozen.not-pyinstaller' })
        $sk[0].Description | Should -Match 'NOT a statement that the file is clean'
    }

    It 'emits a Skipped finding for a directory with nothing frozen in it' {
        $script:fF.Count | Should -BeGreaterThan 0
        @($script:fF | Where-Object { $_.RuleId -eq 'pyfrozen.not-pyinstaller' -and $_.Confidence -eq 'Skipped' }).Count | Should -Be 1
    }
}

Describe 'Expand-TcpkPyInstaller coverage gaps are reported, not hidden' {
    It 'reports an entry it could not recover' {
        (Join-Path $script:rootG 'good.txt') | Should -Exist
        (Join-Path $script:rootG 'torn.txt') | Should -Not -Exist
        $ue = @($script:fG | Where-Object { $_.RuleId -eq 'pyfrozen.entry-unreadable' })
        $ue.Count | Should -Be 1
        $ue[0].Confidence | Should -Be 'Skipped'
        $ue[0].Title | Should -Match '^1 PyInstaller entries could not be recovered'
    }

    It 'reports that extraction stopped at the entry cap' {
        $ch = @($script:fH | Where-Object { $_.RuleId -eq 'pyfrozen.cap-hit' })
        $ch.Count | Should -Be 1
        $ch[0].Confidence | Should -Be 'Skipped'
        $ch[0].Evidence   | Should -Match 'entry cap 1 reached'
        # and the inventory finding must show the truncated count, not the full one
        $inv = @($script:fH | Where-Object { $_.RuleId -eq 'pyfrozen.expanded' })
        $inv[0].Evidence | Should -Match 'entries=1'
    }
}

Describe 'Expand-TcpkPyInstaller cx_Freeze library.zip' {
    It 'extracts the module archive' {
        $inv = @($script:fE | Where-Object { $_.RuleId -eq 'pyfrozen.libzip-expanded' })
        $inv.Count | Should -Be 1
        $inv[0].Evidence | Should -Match 'entries=1'
        $extracted = @(Get-ChildItem -LiteralPath $script:outE -Recurse -File | Where-Object { $_.Name -eq 'mymod.pyc' })
        $extracted.Count | Should -Be 1
        [System.IO.File]::ReadAllText($extracted[0].FullName) | Should -Be 'CXFREEZE-MODULE-FIXTURE'
    }

    It 'does not also report the directory as having no frozen archive' {
        @($script:fE | Where-Object { $_.RuleId -eq 'pyfrozen.not-pyinstaller' }).Count | Should -Be 0
    }
}

# ---- shared archive reader, bootloader reading, and Test-TcpkPyInstallerExtract ------------------
# Covered:
#   * an 'o' (run-time option) entry: read by name, listed by the carver, never counted as failed
#   * which entries a onefile bootloader unpacks (b, x, Z, d, l, n), case kept apart from m/M/s/z
#   * the four bootloader states, read from a stand-in bootloader
#   * the extraction check: a privileged start and a base a standard user can add to or create; the
#     same base for the user who starts it; the machine temp directory; SystemTemp; a protected
#     descriptor; not read; a relative and a share base; off Windows; a onedir build; the healthy
#     case that prints nothing.

Describe 'PyInstaller archive reader' {
    BeforeAll {
        $script:exeO = Join-Path $script:tmp 'appo.exe'
        _BuildPyiExe -OutFile $script:exeO -PyVer 312 -Boot (_Boot -Imports @('GetTempPathW')) -Entries @(
            @{ Name = 'pyi-runtime-tmpdir C:\Acme\unpack'; Type = 'o'; Data = [byte[]]@(); Compress = $false },
            @{ Name = 'pyi-runtime-tmpdirX ignored'; Type = 'o'; Data = [byte[]]@(); Compress = $false },
            @{ Name = 'python312.dll'; Type = 'b'; Data = (_Ascii 'MZ-DLL'); Compress = $true },
            @{ Name = '_ssl.pyd'; Type = 'b'; Data = (_Ascii 'MZ-PYD'); Compress = $false },
            @{ Name = 'base_library.zip'; Type = 'x'; Data = (_Ascii 'PK'); Compress = $false },
            @{ Name = 'mod'; Type = 'm'; Data = (_Ascii 'M'); Compress = $false },
            @{ Name = 'Mmod'; Type = 'M'; Data = (_Ascii 'M'); Compress = $false },
            @{ Name = 'PYZ-00.pyz'; Type = 'z'; Data = (_Ascii 'Z'); Compress = $false }
        )
        $script:outO = Join-Path $script:tmp 'outO'
        $script:fO = @(Expand-TcpkPyInstaller -Path $script:exeO -OutDir $script:outO -WarningAction SilentlyContinue)
        $script:arcO = InModuleScope TCPK -Parameters @{ tExe = $script:exeO } { param($tExe) Read-TcpkPyInstallerArchive -Path $tExe }
    }
    It 'reads the run-time option by its exact name' {
        $o = InModuleScope TCPK -Parameters @{ tArc = $script:arcO } { param($tArc) Get-TcpkPyInstallerOptionValue -Archive $tArc -Name 'pyi-runtime-tmpdir' }
        $o.Found | Should -BeTrue
        $o.Value | Should -Be 'C:\Acme\unpack'
    }
    It 'does not take a longer option name for the one asked for' {
        $a = InModuleScope TCPK -Parameters @{ tExe = $script:exeO } { param($tExe) Read-TcpkPyInstallerArchive -Path $tExe }
        $a.Entries = @($a.Entries | Where-Object { $_.Name -notlike 'pyi-runtime-tmpdir C*' })
        $o = InModuleScope TCPK -Parameters @{ tArc = $a } { param($tArc) Get-TcpkPyInstallerOptionValue -Archive $tArc -Name 'pyi-runtime-tmpdir' }
        $o.Found | Should -BeFalse
    }
    It 'lists the entries a onefile bootloader unpacks, and no module or option' {
        $u = @(InModuleScope TCPK -Parameters @{ tArc = $script:arcO } { param($tArc) Get-TcpkPyInstallerUnpacked -Archive $tArc })
        @($u | ForEach-Object { $_.Name } | Sort-Object) -join ',' | Should -Be '_ssl.pyd,base_library.zip,python312.dll'
    }
    It 'lists the options on the inventory finding and counts none of them as failed' {
        $inv = @($script:fO | Where-Object { $_.RuleId -eq 'pyfrozen.expanded' })
        $inv.Count | Should -Be 1
        $inv[0].Evidence | Should -Match 'failed=0'
        $inv[0].Evidence | Should -Match 'options\[pyi-runtime-tmpdir C:\\Acme\\unpack \| '
        @($script:fO | Where-Object { $_.RuleId -eq 'pyfrozen.entry-unreadable' }).Count | Should -Be 0
    }
    It 'finds the archive of a signed program in front of its certificate table' {
        # Signing appends the certificate table after the archive (10.5 KB on the signed PyInstaller
        # programs looked at), so the cookie is no longer in the last 8 KB. A PE32+ header whose data
        # directory 4 names that table.
        $boot = New-Object byte[] 512
        $boot[0] = 0x4D; $boot[1] = 0x5A
        [BitConverter]::GetBytes([int]0x40).CopyTo($boot, 0x3C)
        [System.Text.Encoding]::ASCII.GetBytes("PE`0`0").CopyTo($boot, 0x40)
        [BitConverter]::GetBytes([uint16]0x20B).CopyTo($boot, 0x58)
        [BitConverter]::GetBytes([uint32]16).CopyTo($boot, 0x58 + 108)
        $exe = Join-Path $script:tmp 'signed.exe'
        _BuildPyiExe -OutFile $exe -Boot $boot -Entries @(@{ Name = 'python311.dll'; Type = 'b'; Data = (_Ascii 'MZ'); Compress = $false })
        $bytes = [System.IO.File]::ReadAllBytes($exe)
        $at = $bytes.Length + ((8 - ($bytes.Length % 8)) % 8)
        $signed = New-Object byte[] ($at + 12000)
        [Array]::Copy($bytes, $signed, $bytes.Length)
        for ($i = $at; $i -lt $signed.Length; $i++) { $signed[$i] = 0x30 }
        [BitConverter]::GetBytes([uint32]$at).CopyTo($signed, 0x58 + 112 + 32)
        [BitConverter]::GetBytes([uint32]12000).CopyTo($signed, 0x58 + 112 + 36)
        [System.IO.File]::WriteAllBytes($exe, $signed)
        $a = InModuleScope TCPK -Parameters @{ tExe = $exe } { param($tExe) Read-TcpkPyInstallerArchive -Path $tExe }
        $a.Found | Should -BeTrue
        $a.Ok | Should -BeTrue
        @($a.Entries | ForEach-Object { $_.Name }) | Should -Contain 'python311.dll'
        @(InModuleScope TCPK -Parameters @{ tArc = $a } { param($tArc) Get-TcpkPyInstallerUnpacked -Archive $tArc }).Count | Should -Be 1
    }
    It 'reads the import of GetTempPathW' {
        $b = InModuleScope TCPK -Parameters @{ tArc = $script:arcO } { param($tArc) Get-TcpkPyiBootloaderInfo -Path $tArc.Path -ArchiveBase $tArc.ArchiveBase }
        $b.Read | Should -BeTrue
        $b.TempApi | Should -Be 'GetTempPathW'
        $b.State | Should -Be 'default'
    }
}

Describe 'PyInstaller bootloader descriptor' {
    It '<Case>' -ForEach @(
        @{ Case = 'no descriptor text and no import: the default descriptor'; Imports = @('GetTempPathW'); Sddl = ''; State = 'default' }
        @{ Case = 'a descriptor without P'; Imports = @('ConvertStringSecurityDescriptorToSecurityDescriptorW'); Sddl = 'D:(A;;FA;;;%s)'; State = 'own-dacl' }
        @{ Case = 'a descriptor with P'; Imports = @('ConvertStringSecurityDescriptorToSecurityDescriptorW'); Sddl = 'D:P(A;;FA;;;%s)'; State = 'own-dacl-protected' }
        @{ Case = 'a descriptor with AI and P'; Imports = @(); Sddl = 'D:PAI(A;;FA;;;%s)'; State = 'own-dacl-protected' }
        @{ Case = 'a descriptor with AI only'; Imports = @(); Sddl = 'D:AI(A;;FA;;;%s)'; State = 'own-dacl' }
        @{ Case = 'the import and no text: not known'; Imports = @('ConvertStringSecurityDescriptorToSecurityDescriptorW'); Sddl = ''; State = 'unknown' }
    ) {
        $exe = Join-Path $script:tmp ('boot-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.exe')
        _BuildPyiExe -OutFile $exe -Boot (_Boot -Imports $Imports -Sddl $Sddl) -Entries @(@{ Name = 'python311.dll'; Type = 'b'; Data = (_Ascii 'MZ'); Compress = $false })
        $b = InModuleScope TCPK -Parameters @{ tExe = $exe } { param($tExe) $a = Read-TcpkPyInstallerArchive -Path $tExe; Get-TcpkPyiBootloaderInfo -Path $tExe -ArchiveBase $a.ArchiveBase }
        $b.State | Should -Be $State
        if ($Sddl) { @($b.Templates) | Should -Contain $Sddl }
    }
    It 'does not call a bootloader it read only in part the default' {
        $b = InModuleScope TCPK -Parameters @{ tExe = $script:exeA } {
            param($tExe)
            $old = $script:TcpkPyiBootloaderReadCap
            try { $script:TcpkPyiBootloaderReadCap = 16; $a = Read-TcpkPyInstallerArchive -Path $tExe; Get-TcpkPyiBootloaderInfo -Path $tExe -ArchiveBase $a.ArchiveBase }
            finally { $script:TcpkPyiBootloaderReadCap = $old }
        }
        $b.Partial | Should -BeTrue
        $b.State | Should -Be 'unknown'
    }
}

Describe 'Test-TcpkPyInstallerExtract' {
    BeforeAll {
        $script:xRoot = Join-Path $script:tmp 'xapp'
        New-Item -ItemType Directory -Path $script:xRoot -Force | Out-Null
        $script:xExe = Join-Path $script:xRoot 'agent.exe'
        _BuildPyiExe -OutFile $script:xExe -PyVer 311 -Boot (_Boot -Imports @('GetTempPathW', 'SetDllDirectoryW')) -Entries @(
            @{ Name = 'python311.dll'; Type = 'b'; Data = (_Ascii 'MZ'); Compress = $false },
            @{ Name = '_ctypes.pyd'; Type = 'b'; Data = (_Ascii 'MZ'); Compress = $false },
            @{ Name = 'agent'; Type = 's'; Data = (_Ascii 'S'); Compress = $false }
        )
        $script:xOneDir = Join-Path $script:tmp 'xonedir'
        New-Item -ItemType Directory -Path $script:xOneDir -Force | Out-Null
        _BuildPyiExe -OutFile (Join-Path $script:xOneDir 'tool.exe') -Entries @(@{ Name = 'tool'; Type = 's'; Data = (_Ascii 'S'); Compress = $false })

        # Runs the check in the module with stand-ins for what is read from Windows.
        #   Ctx     loader contexts (Kind, Name, Class), none: nobody but the user starts it
        #   Option  pyi-runtime-tmpdir, '' for none
        #   Env     service TMP: @{ Value; Source 'service'|'machine' }
        #   Boot    the bootloader state; Risk: State add|create|closed|unread, Stock sentence
        function Invoke-Extract {
            param([object[]]$Ctx = @(), [string]$Option = '', $Env = $null, [string]$Boot = 'default', [string]$TempApi = 'GetTempPathW',
                [string]$Risk = 'add', [string]$Stock = '', [bool]$OnWin = $true, [string]$Class = 'local', [string]$Path = $script:xRoot,
                [string]$HostToken = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated')
            InModuleScope TCPK -Parameters @{ tA = @{ Ctx = $Ctx; Option = $Option; Env = $Env; Boot = $Boot; TempApi = $TempApi; Risk = $Risk; Stock = $Stock; OnWin = $OnWin; Class = $Class; Path = $Path; Host = $HostToken } } {
                param($tA)
                $script:XA = $tA
                $script:XA.Asked = New-Object 'System.Collections.Generic.List[string]'
                Mock Test-TcpkDllResolveOnWindows { $script:XA.OnWin }
                Mock Get-TcpkPeFiles { Get-ChildItem -LiteralPath $script:XA.Path -Filter '*.exe' -File }
                Mock Read-TcpkPe { [pscustomobject]@{ IsPE32Plus = $true } }
                Mock Get-TcpkImporterLoaderContext {
                    $c = @(foreach ($x in @($script:XA.Ctx)) { New-TcpkLoaderContext -Kind $x.Kind -Name $x.Name -Account $x.Account -Class $x.Class })
                    New-TcpkLoaderSummary -Contexts $c -HostToken $script:XA.Host
                }
                Mock Get-TcpkPyInstallerOptionValue { [pscustomobject]@{ Found = [bool]$script:XA.Option; Value = $script:XA.Option } }
                Mock Get-TcpkPyiBootloaderInfo {
                    $t = @(); if ($script:XA.Boot -like 'own-dacl*') { $t = @('D:(A;;FA;;;%s)') }; if ($script:XA.Boot -eq 'own-dacl-protected') { $t = @('D:P(A;;FA;;;%s)') }
                    [pscustomobject]@{ Read = $true; Error = ''; State = $script:XA.Boot; Templates = $t; TempApi = $script:XA.TempApi; SetsDllDirectory = $true; Partial = $false }
                }
                Mock Get-TcpkLoaderEnvironment {
                    $script:XA.Asked.Add("env:$ServiceName")
                    $v = @()
                    if ($script:XA.Env) {
                        $r = [pscustomobject]@{ Name = 'TMP'; Value = $script:XA.Env.Value; RawValue = $script:XA.Env.Value; Source = $script:XA.Env.Source; Origin = 'x'; Ambient = ($script:XA.Env.Source -eq 'machine'); Effective = $true; Computed = $false; ExpansionUnverified = $false }
                        $v = @($r)
                    }
                    [pscustomobject]@{ Ok = $true; Vars = $v; Sources = @(); Persistent = @() }
                }
                Mock Get-TcpkPathLocality { [pscustomobject]@{ Class = $script:XA.Class; IsNetwork = ($script:XA.Class -eq 'unc') } }
                Mock Get-TcpkPythonDirPlantRisk {
                    $script:XA.Asked.Add($Dir)
                    if ($script:XA.Risk -eq 'unread') { $Open.Add("permissions of $Dir") }
                    $g = @(); if (@('add', 'create') -contains $script:XA.Risk) { $g = @('BUILTIN\Users') }
                    [pscustomobject]@{ State = $script:XA.Risk; Anchor = $Dir; Grants = $g; Stock = $script:XA.Stock }
                }
                $f = @(Test-TcpkPyInstallerExtract -Path $script:XA.Path)
                [pscustomobject]@{ F = $f; Asked = @($script:XA.Asked | Where-Object { $_ -notlike 'env:*' }); Env = @($script:XA.Asked | Where-Object { $_ -like 'env:*' }) }
            }
        }
        $script:Svc = @{ Kind = 'service'; Name = 'AcmeAgent'; Account = 'LocalSystem'; Class = 'system' }
        $script:SvcEnv = @{ Value = (Join-Path $script:tmp 'svc-tmp'); Source = 'service' }
    }

    It 'reports a LocalSystem service whose Environment sends the unpack directory where Users can add files' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Evidence | Should -Match 'base-source=service'
        $p[0].Evidence | Should -Match 'bootloader-dacl=default'
        $p[0].Evidence | Should -Match 'set-dll-directory=imported'
        $p[0].Evidence | Should -Match 'unpacked=python311\.dll,_ctypes\.pyd'
        $p[0].Evidence | Should -Not -Match 'boundary=true'
    }
    It 'keeps a lead a lead: never Confirmed, never CRITICAL' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Risk 'create'
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p.Count | Should -Be 1
        $p[0].Confidence | Should -Be 'Inferred'
        $p[0].Severity | Should -Not -Be 'CRITICAL'
        $p[0].Evidence | Should -Match 'creatable-under='
    }
    It 'gives the temp directory of the machine environment INFO, whoever can write to it' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env @{ Value = (Join-Path $script:tmp 'win-temp'); Source = 'machine' } -Stock 'Windows sets this.'
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' }).Count | Should -Be 0
        $b = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-base' })
        $b.Count | Should -Be 1
        $b[0].Severity | Should -Be 'INFO'
        $b[0].Evidence | Should -Match 'base-source=machine'
    }
    It 'reads no permission for SystemTemp, which a GetTempPath2W bootloader gives LocalSystem' {
        $r = Invoke-Extract -Ctx @($script:Svc) -TempApi 'GetTempPath2W'
        $r.Asked.Count | Should -Be 0
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' }).Count | Should -Be 0
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-base' -and $_.Evidence -match 'base-source=system-temp' }).Count | Should -Be 1
    }
    It 'does not report a base Users can add to when the bootloader descriptor is protected' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Boot 'own-dacl-protected'
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' }).Count | Should -Be 0
        $b = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-base' -and $_.Evidence -match 'state=closed' })
        $b.Count | Should -Be 1
        # Users can add files to the base; the record must say the descriptor, not the base, shuts them out.
        $b[0].Description | Should -Match 'can add files to that directory, but the new directory does not take that grant'
        $b[0].Description | Should -Not -Match 'can neither add files'
    }
    It 'still reports a base Users can create when the descriptor is protected' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Boot 'own-dacl-protected' -Risk 'create'
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' }).Count | Should -Be 1
    }
    It 'reports a descriptor without P like no descriptor' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Boot 'own-dacl'
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p.Count | Should -Be 1
        $p[0].Evidence | Should -Match 'bootloader-dacl=own-dacl\('
    }
    It 'reads nothing for a program only the user starts and that sets no base' {
        $r = Invoke-Extract
        $r.F.Count | Should -Be 0
        $r.Asked.Count | Should -Be 0
    }
    It 'reads no machine temp directory for a program an elevated user starts' {
        $r = Invoke-Extract -Ctx @(@{ Kind = 'manifest'; Name = 'agent.exe'; Account = ''; Class = 'elevated' }) -Env @{ Value = (Join-Path $script:tmp 'win-temp'); Source = 'machine' }
        $r.Env.Count | Should -Be 0
        $r.Asked.Count | Should -Be 0
        $r.F.Count | Should -Be 0
    }
    It 'reads no machine temp directory for LocalService, which unpacks in its own profile' {
        $r = Invoke-Extract -Ctx @(@{ Kind = 'service'; Name = 'AcmeLs'; Account = 'LocalService'; Class = 'service-account' }) -Env @{ Value = (Join-Path $script:tmp 'win-temp'); Source = 'machine' }
        $r.Asked.Count | Should -Be 0
        $r.F.Count | Should -Be 0
    }
    It 'judges a base the build sets for the user who starts it by the group grant' {
        $r = Invoke-Extract -Option (Join-Path $script:tmp 'shared-unpack')
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'MEDIUM'
        $p[0].Evidence | Should -Match 'base-source=option'
    }
    It 'gives INFO for a grant Windows sets there when nothing privileged starts the program' {
        $r = Invoke-Extract -Option (Join-Path $script:tmp 'shared-unpack') -Stock 'Windows sets this.'
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'INFO'
        $p[0].Evidence | Should -Match 'acl=windows-default'
    }
    It 'keeps HIGH as a lead while the starts were not all read' {
        $r = Invoke-Extract -Option (Join-Path $script:tmp 'shared-unpack') -HostToken 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated'
        $p = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-extract-plantable' })
        $p[0].Severity | Should -Be 'HIGH'
        $p[0].Evidence | Should -Match 'loader-lookup=incomplete'
    }
    It 'prints nothing for a healthy install whose base Users cannot write' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Risk 'closed'
        @($r.F | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
    }
    It 'reports a base whose permissions were not read as not read, not clean' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Risk 'unread'
        @($r.F | Where-Object { $_.RuleId -like 'dllsearch.pyinstaller-extract-*' }).Count | Should -Be 0
        $n = @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-not-evaluated' })
        $n.Count | Should -Be 1
        $n[0].Confidence | Should -Be 'Skipped'
        $n[0].Evidence | Should -Match 'permissions of'
    }
    It 'does not open a base on a share, and says so' {
        $r = Invoke-Extract -Option '\\files\drop' -Class 'unc'
        $r.Asked.Count | Should -Be 0
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-not-evaluated' -and $_.Evidence -match 'on a share' }).Count | Should -Be 1
    }
    It 'does not judge a relative base, and says so' {
        $r = Invoke-Extract -Option 'unpack' -Class 'relative'
        $r.Asked.Count | Should -Be 0
        @($r.F | Where-Object { $_.RuleId -eq 'dllsearch.pyinstaller-not-evaluated' -and $_.Evidence -match 'relative' }).Count | Should -Be 1
    }
    It 'reports nothing off Windows' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -OnWin $false
        $r.F.Count | Should -Be 0
        $r.Asked.Count | Should -Be 0
    }
    It 'leaves a onedir build to the install directory checks' {
        $r = Invoke-Extract -Ctx @($script:Svc) -Env $script:SvcEnv -Path $script:xOneDir
        $r.F.Count | Should -Be 0
        $r.Asked.Count | Should -Be 0
    }
}
