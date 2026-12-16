#requires -Version 5.1
# Pester 5: CVE inventory gaps, second set.
#   a) jars nested in a Spring Boot fat jar (BOOT-INF/lib), a war (WEB-INF/lib) and an ear,
#      read in memory within bounds that are recorded when hit; the manifest fallback for a jar
#      with no pom.properties
#   b) loose managed DLLs whose assembly name is not the NuGet id (Renci.SshNet.dll is SSH.NET)
#   c) the GUI npm audit when OSV answered from the saved list, or did not answer at all
#   d) the SBOM vulnerability source of OSV and NVD matches
#
# Offline. OSV, NVD and KEV are mocked; no request leaves the process. Archives and assemblies
# are built at run time. Advisory data comes from OSV records saved on 2026-12-02, trimmed to the
# fields the mapper reads: GHSA-jfh8-c2jp-5v3q (CVE-2021-44228, log4j-core), GHSA-72p8-v4hg-v45p
# (CVE-2022-29245, SSH.NET) and GHSA-pjjw-qhg8-p2p9 (aiohttp, no CVE alias). CVE-2023-46218 is
# from the NVD answer for curl 8.4.0 saved the same day (versionEndIncluding 8.4.0, no fix named). TEST-OSV-* ids are synthetic.
# Manifest values (Implementation-Vendor-Id org.bouncycastle, Bundle-Version 1.69,
# Implementation-Version 1.69.0) are those of the bcprov-jdk15on-1.69.jar shipped in Ghidra 11.2.1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # GitHub repository advisories have their own suite (CveCoverageGaps.Tests.ps1).
    Mock Get-TcpkRepoAdvisoryMatches -ModuleName TCPK { }
    # Get-TcpkCveMatches also checks NuGet packages for a deprecation (_NuGetDeprecation.ps1),
    # which would send these fixtures' package ids to api.nuget.org. This suite tests CVE output.
    Mock Invoke-TcpkNuGetJson -ModuleName TCPK { throw 'test: api.nuget.org is not used by this suite' }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

    $script:guiPath = Join-Path (Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent) 'Start-TCPKGui.ps1'
    $script:work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-cveinv2-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    & (Get-Module TCPK) { param($w) Set-TcpkWorkRoot -Path $w } (Join-Path $script:work 'workroot')

    function New-TcpkTestDir([string]$Name) {
        $d = Join-Path $script:work ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $d
    }
    # Zip bytes from an ordered map of entry name -> string or byte[]. -Store writes the entries
    # uncompressed, as Spring Boot requires for BOOT-INF/lib.
    function New-TcpkZipBytes($Entries, [switch]$Store) {
        $ms = New-Object System.IO.MemoryStream
        $za = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        $lvl = [System.IO.Compression.CompressionLevel]::Optimal
        if ($Store) { $lvl = [System.IO.Compression.CompressionLevel]::NoCompression }
        foreach ($k in @($Entries.Keys)) {
            $e = $za.CreateEntry([string]$k, $lvl)
            $s = $e.Open()
            $v = $Entries[$k]
            $b = $null
            if ($v -is [byte[]]) { $b = $v } else { $b = [Text.Encoding]::UTF8.GetBytes([string]$v) }
            $s.Write($b, 0, $b.Length)
            $s.Dispose()
        }
        $za.Dispose()
        $bytes = $ms.ToArray()
        $ms.Dispose()
        , $bytes
    }
    function Write-TcpkTestBytes([string]$Path, [byte[]]$Bytes) {
        $p = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
        [IO.File]::WriteAllBytes($Path, $Bytes)
    }
    function New-TcpkPomJar([string]$Group, [string]$Artifact, [string]$Version, [switch]$Store) {
        $m = [ordered]@{}
        $m['META-INF/MANIFEST.MF'] = "Manifest-Version: 1.0`r`n`r`n"
        $m["META-INF/maven/$Group/$Artifact/pom.properties"] = "groupId=$Group`nartifactId=$Artifact`nversion=$Version`n"
        New-TcpkZipBytes $m -Store:$Store
    }

    # Trimmed OSV records (see the header).
    $script:recLog4j = [pscustomobject]@{
        id = 'GHSA-jfh8-c2jp-5v3q'; modified = '2025-10-22T19:37:02.616807Z'; aliases = @('CVE-2021-44228')
        summary = 'Remote code injection in Log4j'; database_specific = [pscustomobject]@{ severity = 'CRITICAL' }
        affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'org.apache.logging.log4j:log4j-core'; ecosystem = 'Maven' }
            ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @([pscustomobject]@{ introduced = '2.13.0' }, [pscustomobject]@{ fixed = '2.15.0' }) }) })
    }
    $script:recSsh = [pscustomobject]@{
        id = 'GHSA-72p8-v4hg-v45p'; modified = '2023-11-08T04:09:12.044025Z'; aliases = @('CVE-2022-29245')
        summary = 'Weak private key generation in SSH.NET'; database_specific = [pscustomobject]@{ severity = 'MODERATE' }
        affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'SSH.NET'; ecosystem = 'NuGet' }
            ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '2020.0.2' }) }) })
    }
    $script:recAiohttp = [pscustomobject]@{
        id = 'GHSA-pjjw-qhg8-p2p9'; modified = '2026-09-10T03:50:04.355249499Z'
        summary = 'aiohttp has vulnerable dependency that is vulnerable to request smuggling'; database_specific = [pscustomobject]@{ severity = 'MODERATE' }
        affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'aiohttp'; ecosystem = 'PyPI' }
            ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '3.8.6' }) }) })
    }

    # A Mono.Cecil assembly as Get-TcpkManagedNugetComponents reads it: the assembly name and an
    # AssemblyInformationalVersion. Add-Type cannot set an assembly name on pwsh 7, so the
    # assembly read is mocked and the DLL files are placeholders.
    function New-TcpkFakeAsm([string]$Name, [string]$Version) {
        [pscustomobject]@{ Name = [pscustomobject]@{ Name = $Name }
            CustomAttributes = @([pscustomobject]@{ AttributeType = [pscustomobject]@{ FullName = 'System.Reflection.AssemblyInformationalVersionAttribute' }
                                                    ConstructorArguments = @([pscustomobject]@{ Value = $Version }) }) }
    }

    # Get-TcpkCveMatches over $Dir with OSV answered by $Records (advisory records, matched to
    # each component by the module's own mapper), NVD empty and KEV = $Kev. $Asm: DLL file name ->
    # fake assembly (New-TcpkFakeAsm). Returns the matches, the components sent and the scan
    # skips recorded.
    function Invoke-TcpkEngine([string]$Dir, [object[]]$Records, [string[]]$Kev = @(), [hashtable]$Asm = @{}) {
        InModuleScope TCPK -Parameters @{ dir = $Dir; recs = $Records; kev = $Kev; asm = $Asm } {
            param($dir, $recs, $kev, $asm)
            Reset-TcpkOsvSession
            $script:TcpkT2Asm = $asm
            if ($asm.Count) {
                Mock Initialize-TcpkCecil { $true }
                Mock Get-TcpkCecilAssembly { $script:TcpkT2Asm[[IO.Path]::GetFileName($DllPath)] }
            }
            $script:TcpkT2Comps = New-Object 'System.Collections.Generic.List[string]'
            $script:TcpkT2Recs = @($recs)
            $script:TcpkT2Kev = @($kev)
            $script:TcpkT2Skips = New-Object 'System.Collections.Generic.List[string]'
            Mock Get-TcpkOsvMatches {
                $res = New-Object 'System.Collections.Generic.List[object]'
                foreach ($c in @($Components)) {
                    $script:TcpkT2Comps.Add("$Ecosystem|$($c.Name)|$($c.Version)")
                    foreach ($r in $script:TcpkT2Recs) {
                        if (-not @(@($r.affected) | Where-Object { Test-TcpkOsvAffectedPackage -Affected $_ -Package "$($c.Name)" -Ecosystem $Ecosystem }).Count) { continue }
                        $mm = ConvertFrom-TcpkOsvVuln -Vuln $r -Package "$($c.Name)" -ShippedVersion "$($c.Version)" -Ecosystem $Ecosystem -File "$($c.File)"
                        if ($null -ne $mm.FixedVersion) { $res.Add($mm) }
                    }
                }
                $res.ToArray()
            }
            Mock Get-TcpkNvdMatches { @() }
            Mock Get-TcpkKevSet { $h = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($k in $script:TcpkT2Kev) { [void]$h.Add($k) }; , $h }
            Mock Add-TcpkScanSkip { $script:TcpkT2Skips.Add("$Kind|$ItemPath") }
            $m = @(Get-TcpkCveMatches -Path $dir 3>$null)
            $s = Get-TcpkCveLookupSummary -Requested $true
            [pscustomobject]@{ Matches = $m; Comps = $script:TcpkT2Comps.ToArray(); Skips = $script:TcpkT2Skips.ToArray(); State = $s.State; Reasons = @($s.Reasons) }
        }
    }
}

AfterAll {
    & (Get-Module TCPK) { Set-TcpkWorkRoot -Path ''; Reset-TcpkOsvSession }
    if ($script:work -and (Test-Path -LiteralPath $script:work)) { Remove-Item -LiteralPath $script:work -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'a) jars nested in a fat jar, war or ear' {
    It 'reads log4j-core from BOOT-INF/lib of a Spring Boot fat jar and reports Log4Shell with KEV' {
        $d = New-TcpkTestDir 'fatjar'
        $outer = [ordered]@{}
        $outer['META-INF/MANIFEST.MF'] = "Manifest-Version: 1.0`r`nMain-Class: org.springframework.boot.loader.JarLauncher`r`n`r`n"
        $outer['META-INF/maven/com.example/labboot/pom.properties'] = "groupId=com.example`nartifactId=labboot`nversion=1.0.0`n"
        $outer['BOOT-INF/lib/log4j-core-2.14.1.jar'] = (New-TcpkPomJar 'org.apache.logging.log4j' 'log4j-core' '2.14.1' -Store)
        # Not a classpath folder: a jar here is not a dependency of the app.
        $outer['BOOT-INF/classes/samples/sample-lib-9.9.9.jar'] = (New-TcpkPomJar 'org.example' 'sample-lib' '9.9.9')
        Write-TcpkTestBytes (Join-Path $d 'LabBoot/app.jar') (New-TcpkZipBytes $outer -Store)

        $r = Invoke-TcpkEngine $d @($script:recLog4j) @('CVE-2021-44228')
        $r.Comps | Should -Contain 'Maven|org.apache.logging.log4j:log4j-core|2.14.1'
        $r.Comps | Should -Contain 'Maven|com.example:labboot|1.0.0'
        @($r.Comps | Where-Object { $_ -like '*sample-lib*' }).Count | Should -Be 0
        $hit = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2021-44228' })
        $hit.Count | Should -Be 1
        $hit[0].Kev | Should -BeTrue
        $hit[0].Confidence | Should -Be 'Confirmed (OSV)'
        $hit[0].File | Should -Be 'app.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar'
        @($r.Skips | Where-Object { $_ -like '*Maven nested archive*' }).Count | Should -Be 0
    }

    It 'reads a deflated jar in WEB-INF/lib of a war' {
        $d = New-TcpkTestDir 'war'
        $outer = [ordered]@{}
        $outer['META-INF/maven/com.example/labweb/pom.properties'] = "groupId=com.example`nartifactId=labweb`nversion=1.0.0`n"
        $outer['WEB-INF/lib/log4j-core-2.14.1.jar'] = (New-TcpkPomJar 'org.apache.logging.log4j' 'log4j-core' '2.14.1')
        Write-TcpkTestBytes (Join-Path $d 'webapps/lab.war') (New-TcpkZipBytes $outer)
        $c = @(InModuleScope TCPK -Parameters @{ p = $d } { param($p) Get-TcpkJarMavenComponents -Dir $p })
        $l = @($c | Where-Object { $_.Name -eq 'org.apache.logging.log4j:log4j-core' })
        $l.Count | Should -Be 1
        $l[0].Version | Should -Be '2.14.1'
        $l[0].File | Should -Be 'lab.war!/WEB-INF/lib/log4j-core-2.14.1.jar'
        $l[0].Verified | Should -BeTrue
    }

    It 'reads ear -> war -> jar (depth 2) and records a jar nested one level deeper' {
        $d = New-TcpkTestDir 'ear'
        $deep = [ordered]@{}
        $deep['BOOT-INF/lib/log4j-api-2.14.1.jar'] = (New-TcpkPomJar 'org.apache.logging.log4j' 'log4j-api' '2.14.1')
        $deep['META-INF/maven/com.example/inner/pom.properties'] = "groupId=com.example`nartifactId=inner`nversion=1.0.0`n"
        $war = [ordered]@{}
        $war['WEB-INF/lib/log4j-core-2.14.1.jar'] = (New-TcpkPomJar 'org.apache.logging.log4j' 'log4j-core' '2.14.1')
        $war['WEB-INF/lib/inner-1.0.0.jar'] = (New-TcpkZipBytes $deep)
        $ear = [ordered]@{}
        $ear['web.war'] = (New-TcpkZipBytes $war)
        Write-TcpkTestBytes (Join-Path $d 'app.ear') (New-TcpkZipBytes $ear)
        $r = InModuleScope TCPK -Parameters @{ p = $d } {
            param($p)
            $c = @(Get-TcpkJarMavenComponents -Dir $p)
            [pscustomobject]@{ C = $c; Skips = $script:TcpkJarInventorySkips.ToArray() }
        }
        @($r.C | ForEach-Object { "$($_.Name)@$($_.Version)" }) | Should -Contain 'org.apache.logging.log4j:log4j-core@2.14.1'
        @($r.C | ForEach-Object { "$($_.Name)@$($_.Version)" }) | Should -Contain 'com.example:inner@1.0.0'
        @($r.C | Where-Object { $_.Name -like '*log4j-api' }).Count | Should -Be 0
        @($r.Skips | Where-Object { $_ -like 'app.ear!/web.war!/WEB-INF/lib/inner-1.0.0.jar!/BOOT-INF/lib/log4j-api-2.14.1.jar*levels deep*' }).Count | Should -Be 1
    }

    It 'records a nested jar over the size bound, and the lookup reads incomplete' {
        $d = New-TcpkTestDir 'bound-size'
        $big = [ordered]@{}
        $big['META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties'] = "groupId=org.apache.logging.log4j`nartifactId=log4j-core`nversion=2.14.1`n"
        $big['filler.bin'] = (New-Object byte[] 4096)
        $outer = [ordered]@{}
        $outer['BOOT-INF/lib/log4j-core-2.14.1.jar'] = (New-TcpkZipBytes $big -Store)
        Write-TcpkTestBytes (Join-Path $d 'app.jar') (New-TcpkZipBytes $outer -Store)
        $old = InModuleScope TCPK { $o = $script:TcpkJarNestedMaxBytes; $script:TcpkJarNestedMaxBytes = 1024; $o }
        try { $r = Invoke-TcpkEngine $d @($script:recLog4j) }
        finally { InModuleScope TCPK -Parameters @{ o = $old } { param($o) $script:TcpkJarNestedMaxBytes = $o } }
        @($r.Comps | Where-Object { $_ -like '*log4j-core*' }).Count | Should -Be 0
        @($r.Skips | Where-Object { $_ -like 'CveLookupFailed|Maven nested archive: app.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar:*limit*' }).Count | Should -Be 1
        $r.State | Should -Be 'incomplete'
        @($r.Reasons | Where-Object { $_ -like 'Maven: 1 archive(s) nested*not read*' }).Count | Should -Be 1
    }

    It 'records the nested archives past the count bound' {
        $d = New-TcpkTestDir 'bound-count'
        $outer = [ordered]@{}
        $outer['WEB-INF/lib/a-1.0.0.jar'] = (New-TcpkPomJar 'org.example' 'a' '1.0.0')
        $outer['WEB-INF/lib/b-1.0.0.jar'] = (New-TcpkPomJar 'org.example' 'b' '1.0.0')
        Write-TcpkTestBytes (Join-Path $d 'lab.war') (New-TcpkZipBytes $outer)
        $r = InModuleScope TCPK -Parameters @{ p = $d } {
            param($p)
            $o = $script:TcpkJarNestedMaxCount
            $script:TcpkJarNestedMaxCount = 1
            try { $c = @(Get-TcpkJarMavenComponents -Dir $p) } finally { $script:TcpkJarNestedMaxCount = $o }
            [pscustomobject]@{ C = $c; Skips = $script:TcpkJarInventorySkips.ToArray() }
        }
        @($r.C | Where-Object { $_.Name -like 'org.example:*' }).Count | Should -Be 1
        @($r.Skips | Where-Object { $_ -like 'lab.war: more than 1 nested archives*' }).Count | Should -Be 1
    }

    It 'names a jar with no pom.properties from its manifest and file name, as a lead' {
        $d = New-TcpkTestDir 'manifest'
        $bc = [ordered]@{}
        $bc['META-INF/MANIFEST.MF'] = "Manifest-Version: 1.0`r`nBundle-SymbolicName: bcprov`r`nImplementation-Vendor-Id: org.bouncycastle`r`nImplementation-Version: 1.69.0`r`nBundle-Version: 1.69`r`n`r`n"
        $bc['org/bouncycastle/LICENSE.class'] = 'x'
        Write-TcpkTestBytes (Join-Path $d 'lab/WEB-INF/lib/bcprov-jdk15on-1.69.jar') (New-TcpkZipBytes $bc)
        # No groupId in the manifest, and a version that disagrees with the file name: no coordinate.
        $n1 = [ordered]@{}; $n1['META-INF/MANIFEST.MF'] = "Manifest-Version: 1.0`r`nImplementation-Title: jna`r`nImplementation-Version: 5.12.1`r`n`r`n"
        Write-TcpkTestBytes (Join-Path $d 'lab/WEB-INF/lib/jna-5.12.1.jar') (New-TcpkZipBytes $n1)
        $n2 = [ordered]@{}; $n2['META-INF/MANIFEST.MF'] = "Manifest-Version: 1.0`r`nImplementation-Vendor-Id: com.sun`r`nImplementation-Version: 2.0_03`r`n`r`n"
        Write-TcpkTestBytes (Join-Path $d 'lab/WEB-INF/lib/javahelp-2.0.05.jar') (New-TcpkZipBytes $n2)
        # A bcprov 1.69 record trimmed from the OSV answer would do; a synthetic one keeps the CVE
        # set out of it. TEST-OSV-2001 is not a real advisory.
        $rec = [pscustomobject]@{ id = 'TEST-OSV-2001'; modified = '2026-11-01T10:00:00Z'; summary = 'Synthetic advisory TEST-OSV-2001'
            affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'org.bouncycastle:bcprov-jdk15on'; ecosystem = 'Maven' }
                ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '1.70' }) }) }) }
        $r = Invoke-TcpkEngine $d @($rec)
        $r.Comps | Should -Contain 'Maven|org.bouncycastle:bcprov-jdk15on|1.69'
        @($r.Comps | Where-Object { $_ -like '*jna*' -or $_ -like '*javahelp*' }).Count | Should -Be 0
        $m = @($r.Matches | Where-Object { $_.Cve -eq 'TEST-OSV-2001' })
        $m.Count | Should -Be 1
        $m[0].Confidence | Should -Be 'Inferred'
        $m[0].Summary | Should -Match 'Implementation-Vendor-Id'
        $m[0].Summary | Should -Match 'bcprov-jdk15on-1\.69\.jar'
    }
}

Describe 'b) loose managed DLLs under the NuGet id that ships them' {
    BeforeAll {
        # File names as shipped; the assembly identity each one carries is mocked (see
        # New-TcpkFakeAsm). Newtonsoft.Json has the same id as its assembly name.
        $script:netDir = New-TcpkTestDir 'nuget'
        $script:netAsm = @{
            'Renci.SshNet.dll'            = (New-TcpkFakeAsm 'Renci.SshNet' '2020.0.1')
            'ICSharpCode.SharpZipLib.dll' = (New-TcpkFakeAsm 'ICSharpCode.SharpZipLib' '1.3.2')
            'BouncyCastle.Crypto.dll'     = (New-TcpkFakeAsm 'BouncyCastle.Crypto' '1.8.5')
            'Newtonsoft.Json.dll'         = (New-TcpkFakeAsm 'Newtonsoft.Json' '12.0.3')
        }
        New-Item -ItemType Directory -Path (Join-Path $script:netDir 'bin') -Force | Out-Null
        foreach ($f in @($script:netAsm.Keys)) { [IO.File]::WriteAllBytes((Join-Path (Join-Path $script:netDir 'bin') $f), [byte[]](0x4D, 0x5A, 0, 0)) }
    }

    It 'queries SSH.NET, SharpZipLib and the BouncyCastle ids, and still the assembly names' {
        $c = @(InModuleScope TCPK -Parameters @{ p = $script:netDir; asm = $script:netAsm } {
            param($p, $asm)
            $script:TcpkT2Asm = $asm
            Mock Initialize-TcpkCecil { $true }
            Mock Get-TcpkCecilAssembly { $script:TcpkT2Asm[[IO.Path]::GetFileName($DllPath)] }
            Get-TcpkManagedNugetComponents -Dir $p
        })
        $names = @($c | ForEach-Object { "$($_.Name)|$($_.Version)" })
        foreach ($w in 'SSH.NET|2020.0.1', 'Renci.SshNet|2020.0.1', 'SharpZipLib|1.3.2', 'ICSharpCode.SharpZipLib|1.3.2',
                       'BouncyCastle|1.8.5', 'Portable.BouncyCastle|1.8.5', 'BouncyCastle.NetCore|1.8.5', 'BouncyCastle.Crypto|1.8.5') {
            $names | Should -Contain $w
        }
        @($c | Where-Object { $_.Name -eq 'SSH.NET' })[0].File | Should -Be 'Renci.SshNet.dll'
        @($c | Where-Object { $_.Name -like '*Newtonsoft*' } | ForEach-Object { $_.Name }) | Should -Be @('Newtonsoft.Json')
    }

    It 'maps by assembly name when the file has another name' {
        $d = New-TcpkTestDir 'nuget-renamed'
        [IO.File]::WriteAllBytes((Join-Path $d 'ssh-client.dll'), [byte[]](0x4D, 0x5A, 0, 0))
        $c = @(InModuleScope TCPK -Parameters @{ p = $d; asm = @{ 'ssh-client.dll' = (New-TcpkFakeAsm 'Renci.SshNet' '2020.0.1') } } {
            param($p, $asm)
            $script:TcpkT2Asm = $asm
            Mock Initialize-TcpkCecil { $true }
            Mock Get-TcpkCecilAssembly { $script:TcpkT2Asm[[IO.Path]::GetFileName($DllPath)] }
            Get-TcpkManagedNugetComponents -Dir $p
        })
        @($c | ForEach-Object { "$($_.Name)|$($_.Version)|$($_.File)" }) | Should -Be @('SSH.NET|2020.0.1|ssh-client.dll', 'Renci.SshNet|2020.0.1|ssh-client.dll')
    }

    It 'reports CVE-2022-29245 for Renci.SshNet.dll 2020.0.1 under SSH.NET' {
        $r = Invoke-TcpkEngine $script:netDir @($script:recSsh) -Asm $script:netAsm
        $r.Comps | Should -Contain 'NuGet|SSH.NET|2020.0.1'
        $m = @($r.Matches | Where-Object { $_.Cve -eq 'CVE-2022-29245' })
        $m.Count | Should -Be 1
        $m[0].Package | Should -Be 'SSH.NET'
        $m[0].File | Should -Be 'Renci.SshNet.dll'
        $m[0].FixedVersion | Should -Be '2020.0.2'
    }

    It 'gives one row per DLL when two package ids that ship it list the same advisory' {
        # TEST-OSV-2002 is synthetic: one record that lists both BouncyCastle and Portable.BouncyCastle.
        $ev = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '1.8.7' })
        $rec = [pscustomobject]@{ id = 'TEST-OSV-2002'; modified = '2026-11-01T10:00:00Z'; summary = 'Synthetic advisory TEST-OSV-2002'
            affected = @(
                [pscustomobject]@{ package = [pscustomobject]@{ name = 'BouncyCastle'; ecosystem = 'NuGet' }; ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = $ev }) }
                [pscustomobject]@{ package = [pscustomobject]@{ name = 'Portable.BouncyCastle'; ecosystem = 'NuGet' }; ranges = @([pscustomobject]@{ type = 'ECOSYSTEM'; events = $ev }) }) }
        $r = Invoke-TcpkEngine $script:netDir @($rec) -Asm $script:netAsm
        $r.Comps | Should -Contain 'NuGet|BouncyCastle|1.8.5'
        $r.Comps | Should -Contain 'NuGet|Portable.BouncyCastle|1.8.5'
        @($r.Matches | Where-Object { $_.Cve -eq 'TEST-OSV-2002' }).Count | Should -Be 1
    }
}

Describe 'c) GUI npm audit: saved list and failed lookup' {
    BeforeAll {
        $script:npmFx = New-TcpkTestDir 'npm'
        New-Item -ItemType Directory -Path (Join-Path $script:npmFx 'node_modules/left-pad') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:npmFx 'node_modules/left-pad/package.json'), '{"name":"left-pad","version":"1.1.0"}')
        $tokens = $null; $errs = $null
        $script:guiAst = [System.Management.Automation.Language.Parser]::ParseFile($script:guiPath, [ref]$tokens, [ref]$errs)
    }

    It 'names the saved-list date when OSV answered from it, and does not say matched live' {
        $r = InModuleScope TCPK -Parameters @{ d = $script:npmFx; w = (Join-Path $script:work ('wr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))) } {
            param($d, $w)
            Set-TcpkWorkRoot -Path $w
            Reset-TcpkOsvSession
            $script:TcpkT2Offline = $false
            # TEST-OSV-2003 is synthetic.
            Mock Invoke-RestMethod {
                if ($script:TcpkT2Offline) {
                    throw (New-Object System.Net.WebException('The remote name could not be resolved (test)', [System.Net.WebExceptionStatus]::NameResolutionFailure))
                }
                if ("$Uri" -like '*querybatch*') {
                    return [pscustomobject]@{ results = @([pscustomobject]@{ vulns = @([pscustomobject]@{ id = 'TEST-OSV-2003'; modified = '2026-11-01T10:00:00Z' }) }) }
                }
                [pscustomobject]@{ id = 'TEST-OSV-2003'; modified = '2026-11-01T10:00:00Z'; summary = 'Synthetic advisory TEST-OSV-2003'
                    affected = @([pscustomobject]@{ package = [pscustomobject]@{ name = 'left-pad'; ecosystem = 'npm' }
                        ranges = @([pscustomobject]@{ type = 'SEMVER'; events = @([pscustomobject]@{ introduced = '0' }, [pscustomobject]@{ fixed = '1.3.0' }) }) }) }
            }
            Mock Add-TcpkScanSkip { }
            $first = Get-TcpkAsarNpmAudit -Path $d -SkipDeprecated 3>$null
            $script:TcpkT2Offline = $true
            $second = Get-TcpkAsarNpmAudit -Path $d -SkipDeprecated 3>$null
            [pscustomobject]@{ First = $first; Res = $second; Text = (Format-TcpkNpmAuditReport -Result $second) }
        }
        $r.First.osvComplete | Should -BeTrue
        $r.First.osvStaleServed | Should -Be 0
        $r.Res.osvComplete | Should -BeFalse
        $r.Res.osvStaleServed | Should -Be 1
        $r.Res.osvStaleListDate | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$'
        @($r.Res.vulns).Count | Should -Be 1
        ($r.Text -replace '\s+', ' ') | Should -Match ([regex]::Escape("answered from the saved OSV list dated $($r.Res.osvStaleListDate)"))
        $r.Text | Should -Match 'VULNERABILITIES \(1, INCOMPLETE LOOKUP'
        $r.Text | Should -Not -Match 'CVEs matched live against OSV'
        $r.Text | Should -Not -Match 'not checked: UNKNOWN'
    }

    It 'does not close a failed lookup with "matched live against OSV"' {
        $res = [ordered]@{ packages = 1; uniqueNames = 1; vulns = @(); deprecated = @(); deprecatedChecked = 0; deprecatedCapped = $false
            osvComplete = $false; osvQueried = 1; osvAnswered = 0; osvReason = 'No such host is known.'; osvStaleServed = 0; osvStaleListDate = '' }
        $txt = InModuleScope TCPK -Parameters @{ r = $res } { param($r) Format-TcpkNpmAuditReport -Result $r }
        $txt | Should -Match 'CVE LOOKUP INCOMPLETE'
        $txt | Should -Not -Match 'matched live against OSV'
        $txt | Should -Match 'did not complete'
    }

    It 'the GUI click passes the saved-list count and date to the status line' {
        $sbs = @($script:guiAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $n.Extent.Text -match 'Get-TcpkAsarNpmAudit -Path \$p' }, $true) |
            Sort-Object { $_.Extent.Text.Length })
        $sbs.Count | Should -BeGreaterThan 0
        $body = $sbs[0].ScriptBlock.Extent.Text.Trim()
        $body = $body.Substring(1, $body.Length - 2)
        $out = InModuleScope TCPK -Parameters @{ b = $body } {
            param($b)
            Mock Get-TcpkAsarNpmAudit {
                [ordered]@{ packages = 2; uniqueNames = 2; vulns = @(); deprecated = @(); deprecatedChecked = 0; deprecatedCapped = $false
                    sources = @{}; unverified = 0; verifiedPackages = 2; inventoryCapped = $false; blindspot = ''
                    osvComplete = $false; osvQueried = 2; osvAnswered = 0; osvReason = 'x'; osvStaleServed = 1; osvStaleListDate = '2026-11-28 10:00 UTC' }
            }
            & ([scriptblock]::Create($b)) 'C:\lab\app.asar' 'app.asar'
        }
        $out.osvStale | Should -Be 1
        $out.osvStaleDate | Should -Be '2026-11-28 10:00 UTC'
    }

    It 'the GUI status line names the saved-list date' {
        $ifs = @($script:guiAst.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$out.blind' }, $true))
        $ifs.Count | Should -Be 1
        $stmt = [scriptblock]::Create($ifs[0].Extent.Text)
        $o = [pscustomobject]@{ pkgs = 2; vulns = 3; dep = 0; blind = ''; unver = 0; ver = 2; capped = $false
                                osvOk = $false; osvAns = 0; osvQ = 2; osvStale = 1; osvStaleDate = '2026-11-28 10:00 UTC' }
        $text = & { param($o, $s) $out = $o; $atLeast = ''; $lblAsar = [pscustomobject]@{ Text = '' }; . $s; $lblAsar.Text } $o $stmt
        $text | Should -Match 'npm audit INCOMPLETE'
        $text | Should -Match ([regex]::Escape('1 answered from the saved list dated 2026-11-28 10:00 UTC'))
    }
}

Describe 'd) SBOM vulnerability source' {
    It 'uses OSV for OSV matches (with the CVE under NVD as a reference) and NVD for NVD matches' {
        $out = Join-Path (New-TcpkTestDir 'sbom') 'sbom.cdx.json'
        $bom = InModuleScope TCPK -Parameters @{ o = $out; a = $script:recAiohttp; l = $script:recLog4j } {
            param($o, $a, $l)
            Reset-TcpkOsvSession
            $m1 = ConvertFrom-TcpkOsvVuln -Vuln $a -Package 'aiohttp' -ShippedVersion '3.8.0' -Ecosystem 'PyPI' -File 'METADATA'
            $m2 = ConvertFrom-TcpkOsvVuln -Vuln $l -Package 'org.apache.logging.log4j:log4j-core' -ShippedVersion '2.14.1' -Ecosystem 'Maven' -File 'app.jar'
            $m3 = [pscustomobject]@{ Cve = 'CVE-2023-46218'; CveAlias = 'CVE-2023-46218'; Aliases = @(); Package = 'curl'; ShippedVersion = '8.4.0'; FixedVersion = ''
                Status = 'Vulnerable'; Confidence = 'Confirmed'; Severity = 'MEDIUM'; Area = 'native-cve'; Cwe = @(); Title = 'curl 8.4.0: CVE-2023-46218'; Summary = 'NVD'
                Kev = $false; References = @(); Exploit = $null; File = 'libcurl.dll'; Source = 'NVD' }
            $inv = @([pscustomobject]@{ Name = 'aiohttp'; Version = '3.8.0'; BomRef = 'aiohttp@3.8.0'; Purl = 'pkg:pypi/aiohttp@3.8.0'; Type = 'library'; Path = 'METADATA'; Managed = $false })
            $null = Export-TcpkSbom -Components $inv -OutFile $o -CveMatches @($m1, $m2, $m3) 6>$null
            Get-Content -LiteralPath $o -Raw | ConvertFrom-Json
        }
        $v = @{}
        foreach ($x in @($bom.vulnerabilities)) { $v["$($x.id)"] = $x }
        $v['GHSA-pjjw-qhg8-p2p9'].source.name | Should -Be 'OSV'
        $v['GHSA-pjjw-qhg8-p2p9'].source.url | Should -Be 'https://osv.dev/vulnerability/GHSA-pjjw-qhg8-p2p9'
        $v['CVE-2021-44228'].source.name | Should -Be 'OSV'
        $v['CVE-2021-44228'].source.url | Should -Be 'https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q'
        $refs = @($v['CVE-2021-44228'].references | ForEach-Object { "$($_.id)|$($_.source.name)|$($_.source.url)" })
        $refs | Should -Contain 'CVE-2021-44228|NVD|https://nvd.nist.gov/vuln/detail/CVE-2021-44228'
        $refs | Should -Contain 'GHSA-jfh8-c2jp-5v3q|OSV|https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q'
        $v['CVE-2023-46218'].source.name | Should -Be 'NVD'
        $v['CVE-2023-46218'].source.url | Should -Be 'https://nvd.nist.gov/vuln/detail/CVE-2023-46218'
    }
}
