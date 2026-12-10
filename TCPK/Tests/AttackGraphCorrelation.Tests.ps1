#requires -Version 5.1
# Pester 5: the attack graph joins the two halves of a load-order hijack RELATIONALLY.
#
# A DLL hijack needs a name the loader looks for and fails to find, AND a place on that
# loader's own search path where a standard user can put a file. It is an escalation only when
# the loader runs as someone else. An earlier version joined these by co-presence: any phantom
# plus any writable directory raised code execution, and adding any unrelated SYSTEM process
# raised "privilege escalation to SYSTEM". That was a false CRITICAL.
#
# The joins are now read from the findings themselves:
#   * the import-table check records boundary=true and loader-class when one importer is both
#     plantable by a standard user and privileged;
#   * or the importer image is the Subject of a privileged-process finding and its load dir is
#     writable;
#   * or a runtime NAME NOT FOUND probe sits inside a writable directory, with SYSTEM only when
#     a privileged-process finding names the same PID.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Build a finding without depending on the private constructor signature.
    function New-Fx {
        param([string]$RuleId, [string]$Severity = 'MEDIUM', [string]$File = 'C:\app\app.exe',
              [string]$Evidence = '', [string]$Subject = '')
        InModuleScope TCPK -Parameters @{ r = $RuleId; s = $Severity; f = $File; e = $Evidence; sj = $Subject } {
            param($r, $s, $f, $e, $sj)
            $a = @{ Module = 'static'; RuleId = $r; Severity = $s; Confidence = 'Confirmed'; Title = "synthetic $r"; File = $f }
            if ($e)  { $a.Evidence = $e }
            if ($sj) { $a.Subject = $sj }
            New-TcpkFinding @a
        }
    }
    function Get-DllGoals {
        param([object[]]$Findings)
        $g = InModuleScope TCPK -Parameters @{ fs = $Findings } {
            param($fs) @($fs | Get-TcpkAttackGraph)
        }
        return @($g | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' -or $_.RuleId -eq 'attackgraph.dll-plant-writable-dir' })
    }

    function Get-Goals {
        param([object[]]$Findings)
        $g = InModuleScope TCPK -Parameters @{ fs = $Findings } {
            param($fs) @($fs | Get-TcpkAttackGraph)
        }
        return @($g | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
    }
}

Describe 'Co-presence of DLL findings raises nothing' {

    It 'raises NOTHING from a phantom and an unrelated writable directory' {
        $f = @((New-Fx 'pe-imports.phantom' 'MEDIUM'), (New-Fx 'path.writable-entry' 'MEDIUM' 'C:\Tools'))
        (Get-Goals -Findings $f).Count | Should -Be 0
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'raises NOTHING from phantom + writable dir + an unrelated SYSTEM process (the old false CRITICAL)' {
        $f = @(
            (New-Fx 'dllsearch.phantom-dll' 'MEDIUM' 'C:\Users\bob\AppData\Local\Acme\gui.exe' 'imports foo.dll'),
            (New-Fx 'acl.programdata-user-writable' 'MEDIUM' 'C:\ProgramData\UnrelatedVendor\cache'),
            (New-Fx 'process.running-as-system' 'INFO' 'AcmeUpdateSvc.exe (PID 1234)' 'image=C:\Program Files\Acme\AcmeUpdateSvc.exe' 'C:\Program Files\Acme\AcmeUpdateSvc.exe')
        )
        @((Get-Goals -Findings $f) | Where-Object { $_.Title -match 'SYSTEM' }).Count | Should -Be 0
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'raises NOTHING from the phantom name alone' {
        (Get-DllGoals -Findings @((New-Fx 'pe-imports.phantom' 'MEDIUM'))).Count | Should -Be 0
    }

    It 'raises NOTHING from a writable load dir with no privileged loader' {
        $f = @((New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\app.exe' 'imports foo.dll; load-dir writable=true; loader=none-found; loader-class=none-found'))
        (Get-DllGoals -Findings $f).Count | Should -Be 0 -Because 'a same-user plant crosses no boundary'
    }
}

Describe 'Measured boundary on the finding raises the goal' {

    It 'claims SYSTEM for loader-class=system on <_>' -ForEach @(
        'dllsearch.phantom-dll', 'dllsearch.delayload-phantom', 'pe-imports.phantom', 'dllsearch.sideload-candidate'
    ) {
        $ev = 'imports foo.dll; load-dir=C:\app; load-dir writable=true; loader=service:AcmeSvc:LocalSystem; loader-class=system; boundary=true'
        $g = @(Get-DllGoals -Findings @((New-Fx $_ 'HIGH' 'C:\app\svc.exe' $ev)))
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
        $g[0].Evidence | Should -Match 'loader=service:AcmeSvc:LocalSystem'
    }

    It 'gives <Class> a HIGH goal that does not claim SYSTEM' -ForEach @(
        @{ Class = 'service-account'; Tag = 'service:AcmeSvc:NetworkService' }
        @{ Class = 'elevated'; Tag = 'manifest:requireAdministrator' }
    ) {
        $ev = "load-dir writable=true; loader=$Tag; loader-class=$Class; boundary=true"
        $g = @(Get-DllGoals -Findings @((New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\a.exe' $ev)))
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'HIGH'
        $g[0].Description | Should -Not -Match 'LocalSystem'
    }

    It 'claims SYSTEM when the importer itself is the observed privileged process' {
        $f = @(
            (New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\svc.exe' 'imports foo.dll; load-dir writable=true; loader=none-found; loader-class=none-found'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 77)' 'image=C:\app\svc.exe' 'C:\app\svc.exe')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
    }

    It 'does not claim SYSTEM when the privileged process is a different image' {
        $f = @(
            (New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\gui.exe' 'imports foo.dll; load-dir writable=true; loader=none-found; loader-class=none-found'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 77)' 'image=C:\app\svc.exe' 'C:\app\svc.exe')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }
}

Describe 'Runtime NAME NOT FOUND probe joins by directory and PID' {

    It 'gives nothing for a probe the trace graded INFO, even in a SYSTEM process' {
        # INFO: a stock grant on an unprivileged process, or the profile of an administrator.
        foreach ($sev in 'INFO', 'HIGH') {
            $f = @(
                (New-Fx 'dll-search.name-not-found' $sev 'C:\App\foo.dll' 'PID=42; status=0xC0000034; item=dir; plant-dir=C:\App'),
                (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'),
                (New-Fx 'process.running-as-system' 'INFO' 'acme.exe (PID 42)' 'image=C:\App\acme.exe' 'C:\App\acme.exe')
            )
            $want = 0; if ($sev -eq 'HIGH') { $want = 1 }
            @(Get-DllGoals -Findings $f).Count | Should -Be $want -Because "the probe is $sev"
        }
    }

    It 'raises code execution when the probed directory is writable' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'HIGH'
        $g[0].RuleId | Should -Be 'attackgraph.dll-plant-writable-dir' -Because 'no privileged token was observed for the PID'
        $g[0].Title | Should -Not -Match 'privileged loader'
    }

    It 'joins the user profile PATH sink only for a privileged PID' {
        $sink = 'user PATH; sink=user-profile; user-writable by design (directory lives in the current user profile)'
        $probe = (New-Fx 'dll-search.name-not-found' 'HIGH' '\Device\HarddiskVolume3\Users\alice\AppData\Local\Microsoft\WindowsApps\foo.dll' 'PID=42 status=0xC0000034')
        $pw = (New-Fx 'path.writable-entry' 'MEDIUM' 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps' $sink)
        (Get-DllGoals -Findings @($probe, $pw)).Count | Should -Be 0 -Because 'a process of the same user loading that user''s own plant crosses nothing'
        $old = (New-Fx 'path.writable-entry' 'MEDIUM' 'C:\Users\alice\AppData\Local\Microsoft\WindowsApps' 'user PATH; user-writable by design (directory lives in the current user profile)')
        (Get-DllGoals -Findings @($probe, $old)).Count | Should -Be 0 -Because 'output written before the sink token is read by its text'
        $sys = (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 42)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        $g = @(Get-DllGoals -Findings @($probe, $pw, $sys))
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
        $tok = (New-Fx 'process.impactful-privileges' 'HIGH' 'app.exe (PID 42)' 'SeImpersonatePrivilege' 'C:\App\app.exe')
        (@(Get-DllGoals -Findings @($probe, $pw, $tok)))[0].Severity | Should -Be 'HIGH'
    }

    It 'joins a probe in a volume root with a writable drive-root PATH entry' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' '\Device\HarddiskVolume4\foo.dll' 'PID=500 status=0xC0000034'),
            (New-Fx 'path.writable-entry' 'HIGH' 'D:\' 'system PATH; BUILTIN\Users -> WriteData/AddFile'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 500)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
        $f2 = @($f[0], (New-Fx 'path.writable-entry' 'HIGH' 'D:\Tools' 'system PATH; BUILTIN\Users -> WriteData/AddFile'), $f[2])
        (Get-DllGoals -Findings $f2).Count | Should -Be 0 -Because 'a root probe does not join a subdirectory'
    }

    It 'does not join a probe in a subdirectory of the measured directory' {
        # C:\App was measured writable; C:\App\bin was not reported, so it was measured clean
        # (the ACL walk reports each writable subdirectory) or never measured.
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\bin\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'matches a kernel device path against a drive path' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' '\Device\HarddiskVolume3\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 1
    }

    It 'claims SYSTEM only when the same PID runs privileged' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 42)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g[0].Severity | Should -Be 'CRITICAL'
        $f2 = @($f[0], $f[1], (New-Fx 'process.running-as-system' 'INFO' 'other.exe (PID 420)' 'image=C:\X\other.exe' 'C:\X\other.exe'))
        (@(Get-DllGoals -Findings $f2))[0].Severity | Should -Be 'HIGH'
    }

    It 'raises nothing when the writable directory is elsewhere' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\Other' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'does not treat a dll-search record as a writable directory' {
        $f = @(
            (New-Fx 'dll-search.skipped-no-admin' 'INFO' 'C:\App'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 42)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        )
        $g = InModuleScope TCPK -Parameters @{ fs = $f } { param($fs) @($fs | Get-TcpkAttackGraph) }
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.privileged-writable-image' }).Count | Should -Be 0
    }
}

Describe 'Runtime probe join accepts only directory findings' {

    It 'joins <Rule> with <Ev>' -ForEach @(
        @{ Rule = 'path.writable-entry'; Ev = 'system PATH; BUILTIN\Users -> WriteData/AddFile' }
        @{ Rule = 'acl.programdata-user-writable'; Ev = 'item=dir; BUILTIN\Users -> WriteData/AddFile' }
        @{ Rule = 'acl.user-writable'; Ev = 'item=dir; BUILTIN\Users -> WriteData/AddFile' }
    ) {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx $Rule 'HIGH' 'C:\App' $Ev)
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 1
    }

    It 'does not join a COM hijack finding whose File is the audit root' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'comhijack.per-user-plantable' 'HIGH' 'C:\App')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'does not widen a writable FILE to its parent directory' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App\settings.json' 'item=file; BUILTIN\Users -> WriteData')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'does not join a directory finding that has no item= token' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'BUILTIN\Users -> Write')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'joins a dotted directory name marked item=dir' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App.v2\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App.v2' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 1
    }

    It 'gives a HIGH impactful-privilege goal when the same PID holds enabled privileges' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'),
            (New-Fx 'process.impactful-privileges' 'MEDIUM' 'svc.exe (PID 42)' 'Enabled: SeImpersonatePrivilege')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'HIGH'
        $g[0].Evidence | Should -Match 'privileged-process='
        $g[0].Description | Should -Not -Match 'running as SYSTEM'
    }

    It 'prefers SYSTEM when the same PID has both privilege findings' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\App\foo.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'),
            (New-Fx 'process.impactful-privileges' 'MEDIUM' 'svc.exe (PID 42)' 'Enabled: SeImpersonatePrivilege'),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 42)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        )
        (@(Get-DllGoals -Findings $f))[0].Severity | Should -Be 'CRITICAL'
    }
}

Describe 'One goal per import, the strongest one' {

    It 'upgrades an elevated boundary to SYSTEM when the importer is observed running as SYSTEM' {
        $ev = 'imports foo.dll; load-dir=C:\app; load-dir writable=true; loader=manifest:requireAdministrator; loader-class=elevated; plant-dir=C:\app; boundary=true'
        $f = @(
            (New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\svc.exe' $ev),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 77)' 'image=C:\app\svc.exe' 'C:\app\svc.exe')
        )
        $g = @(Get-DllGoals -Findings $f)
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'CRITICAL'
    }

    It 'does not use the observed-process join for a side-load candidate' {
        # File is the FIRST importer; dir writable= covers all importers.
        # load-dir writable=true is not a token the side-load check writes; it is here so the
        # RuleId guard, not the token name, is what stops the join.
        $ev = 'version.dll not shipped beside the importer; verdict=x; dir writable=True; load-dir writable=true; loader=none-found; loader-class=none-found'
        $f = @(
            (New-Fx 'dllsearch.sideload-candidate' 'HIGH' 'C:\app\svc.exe' $ev),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 77)' 'image=C:\app\svc.exe' 'C:\app\svc.exe')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'raises one goal when pe-imports.phantom and dllsearch.phantom-dll describe the same import' {
        $ev = 'imports foo.dll; load-dir writable=true; loader=service:S:LocalSystem; loader-class=system; boundary=true'
        $f = @(
            (New-Fx 'dllsearch.phantom-dll' 'HIGH' 'C:\app\svc.exe' $ev 'C:\app\svc.exe|foo.dll'),
            (New-Fx 'pe-imports.phantom' 'HIGH' 'C:\app\svc.exe' $ev 'C:\app\svc.exe|foo.dll')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 1
    }

    It 'names the plant directory from plant-dir' {
        $ev = 'imports foo.dll; load-dir writable=true; loader=service:S:LocalSystem; loader-class=system; plant-dir=C:\app\bin; boundary=true'
        $g = @(Get-DllGoals -Findings @((New-Fx 'pe-imports.phantom' 'HIGH' 'C:\app\bin\x.dll' $ev)))
        $g[0].Evidence | Should -Match 'plant=C:\\app\\bin'
    }

    It 'skips an aggregated row whose tokens come from several imports' {
        # boundary=true belongs to b.dll's importer, loader-class=system to a.dll's. Without the
        # skip the first loader-class (system) would be paired with b's boundary.
        $ev = 'imports b.dll; loader-class=none-found; boundary=true | imports a.dll; loader-class=system  [2 affected: a; b]'
        (Get-DllGoals -Findings @((New-Fx 'pe-imports.phantom' 'HIGH' '2 files' $ev))).Count | Should -Be 0
    }
}

Describe 'Fixes from the second review' {

    It 'does not use the observed-process join for an importer with dependent-load-flags=0x800' {
        $ev = 'imports version.dll; load-dir=C:\App; load-dir writable=true; dependent-load-flags=0x800; loader=none-found; loader-class=none-found'
        $f = @(
            (New-Fx 'pe-imports.phantom' 'LOW' 'C:\App\svc.exe' $ev),
            (New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 7)' 'image=C:\App\svc.exe' 'C:\App\svc.exe')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }

    It 'does not join an item=files ProgramData finding to a probe' {
        $f = @(
            (New-Fx 'dll-search.name-not-found' 'HIGH' 'C:\ProgramData\Acme\x.dll' 'PID=42 status=0xC0000034'),
            (New-Fx 'acl.programdata-user-writable' 'HIGH' 'C:\ProgramData\Acme' 'item=files; BUILTIN\Users -> WriteData (inherited by files)')
        )
        (Get-DllGoals -Findings $f).Count | Should -Be 0
    }
}

Describe 'Privileged-image join reads what the writable finding names' {
    BeforeAll {
        function Get-PwImage([object[]]$Findings) {
            $g = InModuleScope TCPK -Parameters @{ fs = $Findings } { param($fs) @($fs | Get-TcpkAttackGraph) }
            @($g | Where-Object { $_.RuleId -eq 'attackgraph.privileged-writable-image' })
        }
        $script:Sys = New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 4)' 'image=C:\App\svc.exe' 'C:\App\svc.exe'
    }

    It 'fires for the image directory itself' {
        (Get-PwImage @($script:Sys, (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'))).Count | Should -Be 1
    }

    It 'fires when the writable file IS the image' {
        (Get-PwImage @($script:Sys, (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App\svc.exe' 'item=file; BUILTIN\Users -> WriteData'))).Count | Should -Be 1
    }

    It 'does not fire for another writable file in the image directory' {
        (Get-PwImage @($script:Sys, (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App\settings.json' 'item=file; BUILTIN\Users -> WriteData'))).Count | Should -Be 0
    }

    It 'does not fire for a writable ancestor of the image directory' {
        $sys = New-Fx 'process.running-as-system' 'INFO' 'svc.exe (PID 4)' 'image=C:\App\bin\svc.exe' 'C:\App\bin\svc.exe'
        (Get-PwImage @($sys, (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\App' 'item=dir; BUILTIN\Users -> WriteData/AddFile'))).Count | Should -Be 0
    }

    It 'does not treat a COM registration finding as a writable directory' {
        (Get-PwImage @($script:Sys, (New-Fx 'comhijack.orphaned-clsid' 'HIGH' 'C:\App'))).Count | Should -Be 0
    }

    It 'does not widen a dotted PATH directory to the drive root' {
        (Get-PwImage @($script:Sys, (New-Fx 'path.writable-entry' 'HIGH' 'C:\php-8.3.0' 'system PATH; BUILTIN\Users -> WriteData/AddFile'))).Count | Should -Be 0
    }

    It 'reads the JNI library directory from the Evidence, not the config file' {
        $j = New-Fx 'jni.library-path-writable' 'HIGH' 'C:\App\conf\app.cfg' "entry 'lib' resolves to C:\App; grants: BUILTIN\Users -> WriteData/AddFile; inside-target-dir=yes; config line: 3"
        (Get-PwImage @($script:Sys, $j)).Count | Should -Be 1
        $j2 = New-Fx 'jni.library-path-writable' 'HIGH' 'C:\App\app.cfg' "entry 'lib' resolves to C:\Other; grants: BUILTIN\Users -> WriteData/AddFile; inside-target-dir=no; config line: 3"
        (Get-PwImage @($script:Sys, $j2)).Count | Should -Be 0 -Because 'the config file sits beside the image but the writable directory is elsewhere'
    }
}

Describe 'Graph rows read back from the audit output' {
    BeforeAll {
        function Invoke-RoundTrip {
            param([string]$Dir, [switch]$NoFull, [string]$FinalConfidence = '')
            InModuleScope TCPK -Parameters @{ d = $Dir; nofull = [bool]$NoFull; fc = $FinalConfidence } {
                param($d, $nofull, $fc)
                New-Item -ItemType Directory -Path $d -Force | Out-Null
                $f1 = New-TcpkFinding -Module 'static' -RuleId 'pe-imports.phantom' -Severity 'HIGH' -Confidence 'Confirmed' `
                    -Title 'Phantom import: a.dll' -File 'C:\app\svc.exe' -Subject 'C:\app\svc.exe|a.dll' `
                    -Evidence 'imports a.dll; load-dir writable=true; loader=service:S:LocalSystem; loader-class=system; plant-dir=C:\app; boundary=true'
                $f2 = New-TcpkFinding -Module 'static' -RuleId 'pe-imports.phantom' -Severity 'HIGH' -Confidence 'Confirmed' `
                    -Title 'Phantom import: b.dll' -File 'C:\app\gui.exe' -Subject 'C:\app\gui.exe|b.dll' `
                    -Evidence 'imports b.dll; load-dir writable=true; loader=none-found; loader-class=none-found'
                $agg = @(@($f1, $f2) | Resolve-TcpkFindings -AggregateOnly)
                if ($fc) { foreach ($a in $agg) { $a.Confidence = $fc } }
                Save-TcpkJson -Value $agg -Path (Join-Path $d 'findings.json') -Depth 8
                if (-not $nofull) { Save-TcpkJson -Value @($f1, $f2) -Path (Join-Path $d 'findings-full.json') -Depth 8 }
                $rows = @(Read-TcpkGraphFindingRows -OutDir $d)
                $fs = @(ConvertTo-TcpkFindingObject -Raw $rows)
                [pscustomobject]@{
                    AggCount = $agg.Count
                    Rows     = $rows.Count
                    Subjects = @($fs | ForEach-Object { "$($_.Subject)" })
                    Goals    = @(@($fs | Get-TcpkAttackGraph) | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' })
                }
            }
        }
    }

    It 'expands an aggregated row from findings-full.json and keeps Subject' {
        $r = Invoke-RoundTrip -Dir (Join-Path $TestDrive 'rt1')
        $r.AggCount | Should -Be 1
        $r.Rows | Should -Be 2
        $r.Subjects | Should -Contain 'C:\app\svc.exe|a.dll'
        $r.Goals.Count | Should -Be 1
        $r.Goals[0].Severity | Should -Be 'CRITICAL'
        $r.Goals[0].File | Should -Be 'C:\app\svc.exe'
    }

    It 'raises nothing from the aggregated row alone when there is no sidecar' {
        $r = Invoke-RoundTrip -Dir (Join-Path $TestDrive 'rt2') -NoFull
        $r.Rows | Should -Be 1
        $r.Goals.Count | Should -Be 0
    }

    It 'recovers a member that a near-duplicate collapse hid' {
        $r = InModuleScope TCPK -Parameters @{ d = (Join-Path $TestDrive 'rt4') } {
            param($d)
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            $t = 'Phantom DLL plantable: foo.dll (imports, in svc.exe)'
            $a = New-TcpkFinding -Module 'static' -RuleId 'dllsearch.phantom-dll' -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title $t -File 'C:\App\x64\svc.exe' -Subject 'C:\App\x64\svc.exe|foo.dll' `
                -Evidence 'imports foo.dll; load-dir writable=true; loader=none-found; loader-class=none-found'
            $b = New-TcpkFinding -Module 'static' -RuleId 'dllsearch.phantom-dll' -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title $t -File 'C:\App\x86\svc.exe' -Subject 'C:\App\x86\svc.exe|foo.dll' `
                -Evidence 'imports foo.dll; load-dir writable=true; loader=service:S:LocalSystem; loader-class=system; plant-dir=C:\App\x86; boundary=true'
            $agg = @(@($a, $b) | Resolve-TcpkFindings -AggregateOnly)
            Save-TcpkJson -Value $agg -Path (Join-Path $d 'findings.json') -Depth 8
            Save-TcpkJson -Value @($a, $b) -Path (Join-Path $d 'findings-full.json') -Depth 8
            $fs = @(ConvertTo-TcpkFindingObject -Raw @(Read-TcpkGraphFindingRows -OutDir $d))
            [pscustomobject]@{
                AggCount = $agg.Count
                Rows     = $fs.Count
                Goals    = @(@($fs | Get-TcpkAttackGraph) | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' })
            }
        }
        $r.AggCount | Should -Be 1 -Because 'the aggregator collapses identical titles into one row'
        $r.Rows | Should -Be 2
        $r.Goals.Count | Should -Be 1
        $r.Goals[0].Severity | Should -Be 'CRITICAL'
    }

    It 'recovers two PIDs probing one path, which the aggregator collapses on File' {
        # The probe Title has no ': ' detail, so the aggregator labels both rows by File and keeps
        # only the first: here the unprivileged child. The SYSTEM parent's probe must come back.
        $r = InModuleScope TCPK -Parameters @{ d = (Join-Path $TestDrive 'rt5') } {
            param($d)
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            $p200 = New-TcpkFinding -Module 'dynamic' -RuleId 'dll-search.name-not-found' -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'svc.exe (PID 200) probed C:\Acme\data\foo.dll and got NAME NOT FOUND' -File 'C:\Acme\data\foo.dll' -Evidence 'PID=200 status=0xC0000034'
            $p100 = New-TcpkFinding -Module 'dynamic' -RuleId 'dll-search.name-not-found' -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'svc.exe (PID 100) probed C:\Acme\data\foo.dll and got NAME NOT FOUND' -File 'C:\Acme\data\foo.dll' -Evidence 'PID=100 status=0xC0000034'
            $w = New-TcpkFinding -Module 'os' -RuleId 'install-dir.user-writable' -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'User-writable item in admin install context: data' -File 'C:\Acme\data' -Evidence 'item=dir; BUILTIN\Users -> WriteData/AddFile'
            $sys = New-TcpkFinding -Module 'runtime' -RuleId 'process.running-as-system' -Severity 'INFO' -Confidence 'Confirmed' `
                -Title 'svc.exe runs as SYSTEM' -File 'svc.exe (PID 100)' -Subject 'C:\Acme\svc.exe' -Evidence 'image=C:\Acme\svc.exe'
            $full = @($p200, $p100, $w, $sys)
            $agg = @($full | Resolve-TcpkFindings -AggregateOnly)
            Save-TcpkJson -Value $agg -Path (Join-Path $d 'findings.json') -Depth 8
            Save-TcpkJson -Value $full -Path (Join-Path $d 'findings-full.json') -Depth 8
            $fs = @(ConvertTo-TcpkFindingObject -Raw @(Read-TcpkGraphFindingRows -OutDir $d))
            [pscustomobject]@{
                Probes = @($agg | Where-Object { $_.RuleId -eq 'dll-search.name-not-found' }).Count
                Rows   = @($fs | Where-Object { $_.RuleId -eq 'dll-search.name-not-found' }).Count
                Goals  = @(@($fs | Get-TcpkAttackGraph) | Where-Object { "$($_.RuleId)" -like 'attackgraph.dll-plant-*' })
            }
        }
        $r.Probes | Should -Be 1 -Because 'the aggregator keeps one row for one label'
        $r.Rows | Should -Be 2
        $r.Goals.Count | Should -Be 1
        $r.Goals[0].Severity | Should -Be 'CRITICAL'
    }

    It 'carries a later demotion of the aggregated row to its members' {
        $r = Invoke-RoundTrip -Dir (Join-Path $TestDrive 'rt3') -FinalConfidence 'Likely-FP (LLM)'
        $r.Rows | Should -Be 2
        $r.Goals.Count | Should -Be 0
    }
}

Describe 'Privileged load points escalate on their own' {

    # A load point needs no second finding, but it needs its own evidence: the check has to have
    # measured that a standard user can replace the file and who loads it. The Evidence below is
    # what the checks write for that case. AttackGraphBoundary.Tests.ps1 has the cases without it.
    It 'raises <Goal> for <Rule> with no other finding' -ForEach @(
        @{ Rule = 'servicedll.writable'; Goal = 'Local privilege escalation to SYSTEM'; Sev = 'CRITICAL'; File = 'C:\Vendor\svc.dll'
           Ev = "VendorSvc -> Parameters\ServiceDll='C:\Vendor\svc.dll' -> C:\Vendor\svc.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA, DELETE; how=overwrite; account=LocalSystem; start=auto; start-needs=reboot-or-service-restart; loader=service:VendorSvc:LocalSystem; loader-class=system; boundary=true; host=%SystemRoot%\System32\svchost.exe -k Vendor -p" }
        @{ Rule = 'servicedll.key-writable'; Goal = 'Local privilege escalation to SYSTEM'; Sev = 'CRITICAL'; File = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VendorSvc'
           Ev = 'VendorSvc service key; S-1-5-32-545 (S-1-5-32-545) -> KEY_SET_VALUE; current ServiceDll=C:\Vendor\svc.dll; account=LocalSystem; start=auto; start-needs=reboot; loader=service:VendorSvc:LocalSystem; loader-class=system; boundary=true; host=%SystemRoot%\System32\svchost.exe -k Vendor -p' }
        @{ Rule = 'loadpoint.writable'; Goal = 'Local privilege escalation to SYSTEM'; Sev = 'CRITICAL'; File = 'C:\Vendor\mon.dll'
           Ev = 'key=HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Vendor; resolved=C:\Vendor\mon.dll; dll-present=True; file-grants=[BUILTIN\Users [S-1-5-32-545] -> WriteData]; dir-grants=[]; loaded-by=spoolsv.exe as SYSTEM' }
        @{ Rule = 'appinit.dll-writable'; Goal = 'Code execution in an elevated process'; Sev = 'HIGH'; File = 'C:\Acme\hook.dll'
           Ev = "AppInit_DLLs entry 'C:\Acme\hook.dll' -> C:\Acme\hook.dll; target-state=present; attribution=path; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; LoadAppInit_DLLs=1; RequireSignedAppInit_DLLs=0; SecureBoot=off; loader=process:every user32.dll process:its own account; loader-class=elevated; boundary=true" }
    ) {
        $goals = @(Get-Goals -Findings @((New-Fx $Rule 'HIGH' $File $Ev)))
        $goals.Count | Should -Be 1
        $goals[0].Title | Should -BeExactly "Attack path reaches: $Goal"
        $goals[0].Severity | Should -Be $Sev
    }

    It 'raises nothing for <_>: a registration is not a writable file' -ForEach @(
        'appinit.app-registers-dll', 'loadpoint.app-registered'
    ) {
        (Get-Goals -Findings @((New-Fx $_ 'HIGH'))).Count | Should -Be 0
    }
}

Describe 'Coverage/skip records never reach the graph' {
    It '<_> raises no goal' -ForEach @(
        'servicedll.enumerated', 'servicedll.unreadable',
        'appinit.clean', 'appinit.not-readable', 'loadpoint.census',
        'jni.native-libs', 'dll-search.skipped-no-admin'
    ) {
        (Get-Goals -Findings @((New-Fx $_ 'INFO'))).Count | Should -Be 0 `
            -Because 'a census or skip record is not an attack primitive'
    }
}

Describe 'Every graph category still matches a real rule ID' {
    # A category whose regex matches nothing can never fire, so the graph would silently
    # lose that whole class. Cheap to assert, and it catches a rule-ID rename.
    It 'has no dead category' {
        InModuleScope TCPK {
            $src = Get-Content -LiteralPath (Join-Path $script:TcpkRoot 'Public\Recon\Get-TcpkAttackGraph.ps1') -Raw
            $rxs = [regex]::Matches($src, "Id = '([\w.]+)';\s*Role = '\w+';\s*Label = '[^']+';\s*Rx = '([^']+)'")
            $ids = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($f in (Get-ChildItem -LiteralPath $script:TcpkRoot -Recurse -File -Filter '*.ps1')) {
                if ($f.FullName -match '\\Tests\\') { continue }
                foreach ($m in [regex]::Matches((Get-Content -LiteralPath $f.FullName -Raw), "-RuleId\s+'([a-z0-9._-]+)'")) {
                    [void]$ids.Add($m.Groups[1].Value)
                }
            }
            $dead = @()
            foreach ($m in $rxs) {
                $rx = $m.Groups[2].Value
                $hit = @($ids | Where-Object { $_ -match $rx })
                if (-not $hit.Count) { $dead += $m.Groups[1].Value }
            }
            $dead | Should -BeNullOrEmpty
        }
    }
}

Describe 'uiAccess image in a user-writable directory correlates' {
    # The join fires only when the uiAccess image's OWN directory (or the image file) is
    # user-writable, mirroring attackgraph.privileged-writable-image. A writable ancestor does
    # not count, and neither does a directory that is only a string prefix of the image dir
    # ('C:\foo' vs 'C:\foobar').
    BeforeAll {
        # Defined in BeforeAll (not at the Describe body) so Pester has it in scope at run time.
        function Get-UiaChain {
            param([object[]]$Findings)
            $g = InModuleScope TCPK -Parameters @{ fs = $Findings } { param($fs) @($fs | Get-TcpkAttackGraph) }
            return @($g | Where-Object { $_.RuleId -eq 'attackgraph.uiaccess-plantable' })
        }
    }

    It 'fires when the uiAccess image directory is user-writable' {
        $f = @(
            (New-Fx 'uac.ui-access' 'MEDIUM' 'C:\app\tool.exe'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\app' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-UiaChain -Findings $f).Count | Should -BeGreaterThan 0 -Because 'a plant beside the image runs with uiAccess'
    }

    It 'does NOT fire for a writable ancestor of the image directory' {
        $f = @(
            (New-Fx 'uac.ui-access' 'MEDIUM' 'C:\app\sub\tool.exe'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\app' 'item=dir; BUILTIN\Users -> WriteData/AddFile')
        )
        (Get-UiaChain -Findings $f).Count | Should -Be 0 -Because 'C:\app\sub was not measured writable'
    }

    It 'does NOT fire on a mere string-prefix directory (separator boundary)' {
        $f = @(
            (New-Fx 'uac.ui-access' 'MEDIUM' 'C:\foobar\tool.exe'),
            (New-Fx 'install-dir.user-writable' 'HIGH' 'C:\foo')
        )
        (Get-UiaChain -Findings $f).Count | Should -Be 0 -Because 'C:\foo is not C:\foobar'
    }

    It 'does NOT fire from a uiAccess image with no writable directory' {
        (Get-UiaChain -Findings @((New-Fx 'uac.ui-access' 'MEDIUM' 'C:\app\tool.exe'))).Count | Should -Be 0
    }
}
