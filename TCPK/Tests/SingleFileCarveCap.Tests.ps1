#requires -Version 5.1
# Expand-TcpkSingleFileBundle runs on every default audit before any check budget is
# armed, and the manifest it trusts comes from the target. A manifest whose entries all
# point at the same bytes, or a Deflate entry that inflates far past the file it came
# from, used to turn a small apphost into gigabytes in the work folder. These tests
# build hostile bundles in memory and measure what the carve actually writes.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-sfcap-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null

    $script:sig = [byte[]](0x8b,0x12,0x02,0xb9,0x6a,0x61,0x20,0x38,0x72,0x7b,0x93,0x02,0x14,0xd7,0xa0,0x32)
    $script:prefixLen = 128

    # Deflate a byte[] the same way the .NET bundler does for compressed entries.
    function New-SfDeflate([byte[]]$Raw) {
        $cms = New-Object System.IO.MemoryStream
        $ds  = New-Object System.IO.Compression.DeflateStream($cms, [System.IO.Compression.CompressionMode]::Compress, $true)
        $ds.Write($Raw, 0, $Raw.Length); $ds.Dispose()
        $c = $cms.ToArray(); $cms.Dispose()
        return ,$c
    }

    # Bundle major v6: 128-byte fake PE prefix, then $Body, then the manifest, then the
    # header offset and the signature. Entry offsets are absolute file offsets.
    function New-SfBundle([byte[]]$Body, [object[]]$Entries, [int]$Count = -1) {
        if ($Count -lt 0) { $Count = @($Entries).Count }
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($ms, [Text.Encoding]::UTF8)
        $bw.Write([byte[]](New-Object byte[] $script:prefixLen))
        if ($Body.Length) { $bw.Write([byte[]]$Body) }
        $hdr = $ms.Position
        $bw.Write([int]6); $bw.Write([int]0); $bw.Write([int]$Count)
        $bw.Write([string]'bundle-id')
        1..5 | ForEach-Object { $bw.Write([long]0) }
        foreach ($e in $Entries) {
            $bw.Write([long]$e.Offset); $bw.Write([long]$e.Size); $bw.Write([long]$e.CSize)
            $bw.Write([byte]1); $bw.Write([string]$e.Rel)
        }
        $bw.Write([long]$hdr); $bw.Write([byte[]]$script:sig)
        $bw.Flush()
        $b = $ms.ToArray(); $bw.Dispose(); $ms.Dispose()
        return ,$b
    }

    function Get-SfWritten([string]$Dir) {
        if (-not (Test-Path -LiteralPath $Dir)) { return [int64]0 }
        $s = (Get-ChildItem -LiteralPath $Dir -Recurse -File | Measure-Object -Property Length -Sum).Sum
        if ($null -eq $s) { return [int64]0 }
        return [int64]$s
    }

    function Invoke-SfCarve([string]$Exe, [string]$Out, [int64]$Max = 0) {
        & (Get-Module TCPK) { param($p, $o, $m) Expand-TcpkSingleFileBundle -Path $p -OutDir $o -MaxOutputBytes $m } $Exe $Out $Max
    }

    # Raw Deflate built by hand so it behaves the same on every runtime: stored blocks
    # holding $Good zero bytes, then a block header with the reserved type 11. Inflating
    # it hands back $Good bytes and then throws.
    function New-SfCorruptDeflate([int]$Good) {
        $ms = New-Object System.IO.MemoryStream
        $left = $Good
        while ($left -gt 0) {
            $n = [Math]::Min($left, 65535)
            $nn = (-bnot $n) -band 0xffff
            $ms.WriteByte(0)
            $ms.WriteByte($n -band 0xff); $ms.WriteByte(($n -shr 8) -band 0xff)
            $ms.WriteByte($nn -band 0xff); $ms.WriteByte(($nn -shr 8) -band 0xff)
            $ms.Write((New-Object byte[] $n), 0, $n)
            $left -= $n
        }
        $ms.WriteByte(7); $ms.WriteByte(0); $ms.WriteByte(0); $ms.WriteByte(0)
        $b = $ms.ToArray(); $ms.Dispose()
        return ,$b
    }

    # Bytes left on disk only show what was kept. The ceiling has to bound the work, so
    # this wraps the bounded copy and counts every byte it pushes to a file, including
    # entries the carve deletes again afterwards.
    function Invoke-SfCarveCounted([string]$Exe, [string]$Out, [int64]$Max) {
        $script:sfDisk = [int64]0
        $script:sfCopy = & (Get-Module TCPK) { ${function:Copy-TcpkStreamBounded} }
        Mock -ModuleName TCPK Copy-TcpkStreamBounded {
            try { & $script:sfCopy -Source $Source -Destination $Destination -Limit $Limit }
            finally { $script:sfDisk += $Destination.Position }
        }
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $res = @(Invoke-SfCarve $Exe $Out $Max)
        $st  = & (Get-Module TCPK) { Get-TcpkScanStats }
        return [pscustomobject]@{ Records = $res; Disk = $script:sfDisk; Stats = $st }
    }
}

AfterAll {
    if ($script:work -and (Test-Path -LiteralPath $script:work)) {
        Remove-Item -LiteralPath $script:work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Single-file carve: overlapping manifest entries cannot multiply the output' {
    BeforeAll {
        # 40 entries that all claim the whole front of the file. A real bundler writes each
        # file once, so the honest output can never be more than the input.
        $body = New-Object byte[] 200000
        $span = $script:prefixLen + $body.Length
        $entries = foreach ($i in 0..39) { @{ Offset = 0; Size = $span; CSize = 0; Rel = ('e{0:d3}.dll' -f $i) } }
        $bytes = New-SfBundle -Body $body -Entries $entries
        $script:ovExe = Join-Path $script:work 'overlap.exe'
        [IO.File]::WriteAllBytes($script:ovExe, $bytes)
        $script:ovLen = [int64]$bytes.Length
        $script:ovOut = Join-Path $script:work 'overlap-out'
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $script:ovRes = @(Invoke-SfCarve $script:ovExe $script:ovOut)
        $script:ovWritten = Get-SfWritten $script:ovOut
        $script:ovStats = & (Get-Module TCPK) { Get-TcpkScanStats }
    }

    It 'writes no more than 8x the input length' {
        $script:ovWritten | Should -BeLessOrEqual (8 * $script:ovLen)
    }

    It 'does not carve all 40 copies' {
        $script:ovRes.Count | Should -BeLessThan 40
    }

    It 'records that the carve was cut short, so the report does not read as complete' {
        [int]$script:ovStats.BundleTooLargeCount | Should -Be 1
        (@($script:ovStats.BundleTooLargeSample) -join ' ') | Should -Match 'overlap\.exe'
    }
}

Describe 'Single-file carve: a Deflate entry cannot inflate past its declared size' {
    BeforeAll {
        # Declares 1000 bytes, inflates to 100000. The padding keeps the whole-bundle
        # ceiling above 100000, so only the per-entry check can stop it.
        $bomb = New-SfDeflate (New-Object byte[] 100000)
        $good = [Text.Encoding]::ASCII.GetBytes('MZ honest stored entry')
        $pad  = New-Object byte[] 20000
        $body = New-Object byte[] ($bomb.Length + $good.Length + $pad.Length)
        [Array]::Copy($bomb, 0, $body, 0, $bomb.Length)
        [Array]::Copy($good, 0, $body, $bomb.Length, $good.Length)
        $entries = @(
            @{ Offset = $script:prefixLen; Size = 1000; CSize = $bomb.Length; Rel = 'bomb.dll' },
            @{ Offset = $script:prefixLen + $bomb.Length; Size = $good.Length; CSize = 0; Rel = 'good.dll' }
        )
        $bytes = New-SfBundle -Body $body -Entries $entries
        $script:dsLen = [int64]$bytes.Length
        $script:dsExe = Join-Path $script:work 'declared.exe'
        [IO.File]::WriteAllBytes($script:dsExe, $bytes)
        $script:dsOut = Join-Path $script:work 'declared-out'
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $script:dsRes = @(Invoke-SfCarve $script:dsExe $script:dsOut)
        $script:dsStats = & (Get-Module TCPK) { Get-TcpkScanStats }
    }

    It 'has a whole-bundle ceiling above the bomb, so this is the per-entry check' {
        (8 * $script:dsLen) | Should -BeGreaterThan 100000
    }

    It 'does not write the oversized entry' {
        $p = Join-Path $script:dsOut 'bomb.dll'
        $len = 0
        if (Test-Path -LiteralPath $p) { $len = (Get-Item -LiteralPath $p).Length }
        $len | Should -BeLessOrEqual 1000
    }

    It 'still carves the honest entry next to it' {
        $p = Join-Path $script:dsOut 'good.dll'
        (Test-Path -LiteralPath $p) | Should -BeTrue
        [IO.File]::ReadAllText($p) | Should -Be 'MZ honest stored entry'
    }

    It 'records the dropped entry and says the carve was partial, not missing' {
        [int]$script:dsStats.BundleTooLargeCount | Should -Be 1
        $t = (@($script:dsStats.BundleTooLargeSample) -join ' ')
        $t | Should -Match 'declared size'
        $t | Should -Match 'partial carve, 1 of 2 entries'
    }
}

Describe 'Single-file carve: dropped entries are charged against the ceiling' {
    BeforeAll {
        # 50 entries share one 4 MB bomb and each declares just under the ceiling. Each
        # one is dropped for inflating past its declared size. If a dropped entry costs
        # nothing, every entry gets the full allowance again and the work is 50x it.
        $script:dcMax = [int64]1MB
        $bomb = New-SfDeflate (New-Object byte[] 4MB)
        $entries = foreach ($i in 0..49) {
            @{ Offset = $script:prefixLen; Size = $script:dcMax - 1; CSize = $bomb.Length; Rel = ('d{0:d3}.dll' -f $i) }
        }
        $script:dcExe = Join-Path $script:work 'dropshare.exe'
        [IO.File]::WriteAllBytes($script:dcExe, (New-SfBundle -Body $bomb -Entries $entries))
        $script:dc = Invoke-SfCarveCounted $script:dcExe (Join-Path $script:work 'dropshare-out') $script:dcMax
    }

    It 'measured real work, so the bound below is not vacuous' {
        $script:dc.Disk | Should -BeGreaterThan 0
    }

    It 'pushes no more than the ceiling to disk across all entries, kept or deleted' {
        $script:dc.Disk | Should -BeLessOrEqual $script:dcMax
    }

    It 'keeps nothing and records both the drop and the ceiling stop' {
        $script:dc.Records.Count | Should -Be 0
        [int]$script:dc.Stats.BundleTooLargeCount | Should -Be 1
        $t = (@($script:dc.Stats.BundleTooLargeSample) -join ' ')
        $t | Should -Match 'declared size'
        $t | Should -Match 'ceiling'
    }
}

Describe 'Single-file carve: a Deflate stream that fails part-way is charged and recorded' {
    BeforeAll {
        # Every entry inflates 300000 bytes and then hits a corrupt block. Those bytes are
        # written before the failure, so they must count, and a failed entry must not
        # vanish from the report.
        $script:fcMax = [int64]1MB
        $bad = New-SfCorruptDeflate 300000
        $entries = foreach ($i in 0..49) {
            @{ Offset = $script:prefixLen; Size = 301000; CSize = $bad.Length; Rel = ('c{0:d3}.dll' -f $i) }
        }
        $script:fcExe = Join-Path $script:work 'failshare.exe'
        [IO.File]::WriteAllBytes($script:fcExe, (New-SfBundle -Body $bad -Entries $entries))
        $script:fc = Invoke-SfCarveCounted $script:fcExe (Join-Path $script:work 'failshare-out') $script:fcMax
    }

    It 'measured real work: the hand-built stream inflates before it fails' {
        $script:fc.Disk | Should -BeGreaterThan 0
    }

    It 'pushes no more than the ceiling to disk across all entries' {
        $script:fc.Disk | Should -BeLessOrEqual $script:fcMax
    }

    It 'keeps nothing and records the failed entries' {
        $script:fc.Records.Count | Should -Be 0
        [int]$script:fc.Stats.BundleTooLargeCount | Should -Be 1
        (@($script:fc.Stats.BundleTooLargeSample) -join ' ') | Should -Match 'could not be read or inflated'
    }
}

Describe 'Single-file carve: entries that fail at their first byte cannot churn the work folder' {
    BeforeAll {
        # 200 entries share a 4-byte stream whose first block header has the reserved
        # type, so each produces 0 bytes. Bytes cannot charge for that, so the number of
        # attempts is what has to be bounded.
        $bad = [byte[]](7, 0, 0, 0)
        $entries = foreach ($i in 0..199) {
            @{ Offset = $script:prefixLen; Size = 100; CSize = $bad.Length; Rel = ('z{0:d3}.dll' -f $i) }
        }
        $script:zfExe = Join-Path $script:work 'zerofail.exe'
        [IO.File]::WriteAllBytes($script:zfExe, (New-SfBundle -Body $bad -Entries $entries))
        $script:zfCap = & (Get-Module TCPK) { $script:TcpkBundleMaxBadEntries }
        $script:zf = Invoke-SfCarveCounted $script:zfExe (Join-Path $script:work 'zerofail-out') 0
    }

    It 'stops trying after the bad-entry cap instead of all 200' {
        $script:zfCap | Should -BeGreaterThan 0
        $script:zfCap | Should -BeLessThan 200
        Should -Invoke -ModuleName TCPK Copy-TcpkStreamBounded -Times $script:zfCap -Exactly -Scope Describe
    }

    It 'keeps nothing and records why it stopped' {
        $script:zf.Records.Count | Should -Be 0
        [int]$script:zf.Stats.BundleTooLargeCount | Should -Be 1
        $t = (@($script:zf.Stats.BundleTooLargeSample) -join ' ')
        $t | Should -Match 'stopped after \d+ bad entries'
        $t | Should -Match 'partial carve, 0 of 200 entries'
    }
}

Describe 'Single-file carve: an entry pointing outside the file is recorded' {
    It 'carves the good entry and says one entry was not carved' {
        $good = [Text.Encoding]::ASCII.GetBytes('MZ fine')
        $entries = @(
            @{ Offset = $script:prefixLen; Size = $good.Length; CSize = 0; Rel = 'fine.dll' },
            @{ Offset = $script:prefixLen; Size = 50MB; CSize = 0; Rel = 'outside.dll' }
        )
        $exe = Join-Path $script:work 'outside.exe'
        [IO.File]::WriteAllBytes($exe, (New-SfBundle -Body $good -Entries $entries))
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $res = @(Invoke-SfCarve $exe (Join-Path $script:work 'outside-out'))
        $st  = & (Get-Module TCPK) { Get-TcpkScanStats }
        $res.Count | Should -Be 1
        $res[0].Name | Should -Be 'fine.dll'
        [int]$st.BundleTooLargeCount | Should -Be 1
        (@($st.BundleTooLargeSample) -join ' ') | Should -Match 'partial carve, 1 of 2 entries'
    }
}

Describe 'Single-file carve: a Deflate bomb that declares its real size stops at the ceiling' {
    BeforeAll {
        # 20 MB of zeros deflates to about 20 KB. The manifest is honest about the 20 MB,
        # so only the whole-bundle ceiling (8x the input) can stop it.
        $raw  = 20MB
        $bomb = New-SfDeflate (New-Object byte[] $raw)
        $entries = @(@{ Offset = $script:prefixLen; Size = $raw; CSize = $bomb.Length; Rel = 'big.dll' })
        $bytes = New-SfBundle -Body $bomb -Entries $entries
        $script:bbLen = [int64]$bytes.Length
        $script:bbExe = Join-Path $script:work 'bomb.exe'
        [IO.File]::WriteAllBytes($script:bbExe, $bytes)
        $script:bbOut = Join-Path $script:work 'bomb-out'
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $script:bbRes = @(Invoke-SfCarve $script:bbExe $script:bbOut)
        $script:bbWritten = Get-SfWritten $script:bbOut
        $script:bbStats = & (Get-Module TCPK) { Get-TcpkScanStats }
    }

    It 'writes no more than 8x the input length' {
        $script:bbWritten | Should -BeLessOrEqual (8 * $script:bbLen)
    }

    It 'leaves no partial file behind' {
        $script:bbRes.Count | Should -Be 0
        (Test-Path -LiteralPath (Join-Path $script:bbOut 'big.dll')) | Should -BeFalse
    }

    It 'records that the carve hit the ceiling' {
        [int]$script:bbStats.BundleTooLargeCount | Should -Be 1
        (@($script:bbStats.BundleTooLargeSample) -join ' ') | Should -Match 'ceiling'
    }
}

Describe 'Copy-TcpkStreamBounded: the limit is exact' {
    It 'copies a source that is exactly the limit' {
        $r = & (Get-Module TCPK) {
            $src = New-Object System.IO.MemoryStream(, (New-Object byte[] 100000))
            $dst = New-Object System.IO.MemoryStream
            $n = Copy-TcpkStreamBounded -Source $src -Destination $dst -Limit 100000
            @($n, $dst.Length)
        }
        $r[0] | Should -Be 100000
        $r[1] | Should -Be 100000
    }

    It 'returns -1 for one byte over, and never writes past the limit' {
        $r = & (Get-Module TCPK) {
            $src = New-Object System.IO.MemoryStream(, (New-Object byte[] 100001))
            $dst = New-Object System.IO.MemoryStream
            $n = Copy-TcpkStreamBounded -Source $src -Destination $dst -Limit 100000
            @($n, $dst.Length)
        }
        $r[0] | Should -Be -1
        $r[1] | Should -BeLessOrEqual 100000
    }

    It 'on -1 has read exactly Limit + 1 bytes, which the carve charges for the entry' {
        $r = & (Get-Module TCPK) {
            $src = New-Object System.IO.MemoryStream(, (New-Object byte[] 300000))
            $dst = New-Object System.IO.MemoryStream
            $n = Copy-TcpkStreamBounded -Source $src -Destination $dst -Limit 100000
            $src2 = New-Object System.IO.MemoryStream(, (New-Object byte[] 1000))
            $n2 = Copy-TcpkStreamBounded -Source $src2 -Destination (New-Object System.IO.MemoryStream) -Limit 10
            @($n, $src.Position, $n2, $src2.Position)
        }
        $r[0] | Should -Be -1
        $r[1] | Should -Be 100001
        $r[2] | Should -Be -1
        $r[3] | Should -Be 11
    }

    It 'treats a zero limit as "nothing allowed"' {
        $r = & (Get-Module TCPK) {
            $src = New-Object System.IO.MemoryStream(, [byte[]](1))
            $dst = New-Object System.IO.MemoryStream
            Copy-TcpkStreamBounded -Source $src -Destination $dst -Limit 0
        }
        $r | Should -Be -1
    }
}

Describe 'Single-file carve: entry count is checked before the manifest is read' {
    It 'refuses a count above the probe limit with a clear message' {
        $good = [Text.Encoding]::ASCII.GetBytes('MZ x')
        $entries = @(@{ Offset = $script:prefixLen; Size = $good.Length; CSize = 0; Rel = 'a.dll' })
        $bytes = New-SfBundle -Body $good -Entries $entries -Count 200000
        $exe = Join-Path $script:work 'count.exe'
        [IO.File]::WriteAllBytes($exe, $bytes)
        { Invoke-SfCarve $exe (Join-Path $script:work 'count-out') } | Should -Throw -ExpectedMessage '*entry count*'
    }
}

Describe 'Single-file carve: honours the cooperative check budget' {
    BeforeAll {
        $a = [Text.Encoding]::ASCII.GetBytes('MZ one')
        $b = [Text.Encoding]::ASCII.GetBytes('MZ two')
        $body = New-Object byte[] ($a.Length + $b.Length)
        [Array]::Copy($a, 0, $body, 0, $a.Length)
        [Array]::Copy($b, 0, $body, $a.Length, $b.Length)
        $entries = @(
            @{ Offset = $script:prefixLen; Size = $a.Length; CSize = 0; Rel = 'one.dll' },
            @{ Offset = $script:prefixLen + $a.Length; Size = $b.Length; CSize = 0; Rel = 'two.dll' }
        )
        $script:bgExe = Join-Path $script:work 'budget.exe'
        [IO.File]::WriteAllBytes($script:bgExe, (New-SfBundle -Body $body -Entries $entries))
    }

    It 'stops carving once the budget has expired and records it' {
        Mock -ModuleName TCPK Test-TcpkCheckBudgetExpired { $true }
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        $res = @(Invoke-SfCarve $script:bgExe (Join-Path $script:work 'budget-out'))
        $st  = & (Get-Module TCPK) { Get-TcpkScanStats }
        $res.Count | Should -Be 0
        [int]$st.BudgetStoppedCount | Should -Be 1
        Should -Invoke -ModuleName TCPK Test-TcpkCheckBudgetExpired
    }

    It 'carves everything when no budget is armed' {
        $res = @(Invoke-SfCarve $script:bgExe (Join-Path $script:work 'budget-out2'))
        $res.Count | Should -Be 2
    }
}
