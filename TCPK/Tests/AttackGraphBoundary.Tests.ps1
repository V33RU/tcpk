#requires -Version 5.1
# Pester 5: a writable privileged binary or load point reaches a goal of the attack graph only as
# far as its own finding says.
#
# These rules used to count by RuleId: an INFO record of another vendor's AppInit DLL, a per-user
# service, a disabled service and a DLL matched by name only each gave "CRITICAL: Local privilege
# escalation to SYSTEM". The graph now reads the finding: severity and attribution basis first,
# then boundary=true and loader-class where the check writes them, and for the older rules what
# they do record (host process, command line). Two older rules record too little for a goal (a
# service image without account and start type, a task file without its hash in the registry):
# the output names them as not judged.
#
# The Evidence strings have the format the checks write. Offline, reasons over findings only.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    $script:SysGoal = 'CRITICAL Local privilege escalation to SYSTEM'
    $script:SvcGoal = 'HIGH Local privilege escalation to a service account'
    $script:ElvGoal = 'HIGH Code execution in an elevated process'

    function New-Pb {
        param([string]$Rule, [string]$Sev = 'HIGH', [string]$File = 'C:\Acme\x.dll', [string]$Ev = '',
              [string]$Title = '', [string]$Conf = 'Confirmed', [string]$Basis = '', [string]$Subject = '')
        if (-not $Title) { $Title = "synthetic $Rule" }
        InModuleScope TCPK -Parameters @{ a = @{ Module = 'os'; RuleId = $Rule; Severity = $Sev; Confidence = $Conf; Title = $Title; File = $File; Evidence = $Ev; AttributionBasis = $Basis; Subject = $Subject } } {
            param($a) New-TcpkFinding @a
        }
    }
    # Every goal the graph reports, of any kind, as 'SEVERITY label'.
    function Get-GoalList {
        param([object[]]$Findings)
        $g = @($Findings | Get-TcpkAttackGraph)
        return @($g | Where-Object { @('attackgraph.render', 'attackgraph.no-path') -notcontains "$($_.RuleId)" } |
            ForEach-Object { "$($_.Severity) $("$($_.Title)" -replace '^Attack path reaches: ', '')" })
    }
    # The NOT JUDGED lines of the output.
    function Get-NoteList {
        param([object[]]$Graph)
        $t = "$(@($Graph | Where-Object { @('attackgraph.render', 'attackgraph.no-path') -contains "$($_.RuleId)" })[0].Description)"
        return @([regex]::Matches($t, '(?m)^NOT JUDGED: [^\r\n]+') | ForEach-Object { $_.Value })
    }
    function New-WDir([string]$Dir) { New-Pb -Rule 'install-dir.user-writable' -Title "User-writable item in admin install context: $($Dir.Split('\')[-1])" -File $Dir -Ev 'item=dir; BUILTIN\Users -> WriteData/AddFile' }
    # Test-TcpkRegistryLoadPoints, writable DLL.
    function New-LoadPoint([string]$Kind, [string]$Leaf, [string]$By) {
        New-Pb -Rule 'loadpoint.writable' -Title "App-registered $Kind load point is plantable: $Leaf" -File "C:\Acme\$Leaf" `
            -Ev "key=HKLM:\SOFTWARE\x; resolved=C:\Acme\$Leaf; dll-present=True; file-grants=[BUILTIN\Users [S-1-5-32-545] -> WriteData]; dir-grants=[]; how=replace; loaded-by=$By"
    }
    # The two findings an audit has for one service with a writable image. A disabled service has
    # only the first one: Test-TcpkServiceBinaryAcl does not list it.
    function New-SvcImage([string]$Name) {
        New-Pb -Rule 'service.writable-binary' -Title "Service '$Name' binary writable by non-admin" -File "C:\Acme\$Name\$Name.exe" -Ev 'BUILTIN\Users Modify, Synchronize' -Basis 'established-footprint'
    }
    function New-SvcBin([string]$Name, [string]$Account = 'NetworkService', [string]$Class = 'service-account') {
        New-Pb -Rule 'servicebin.user-writable' -Title "Service '$Name' runs from a directory a standard user can replace files in: $Name" -File "C:\Acme\$Name" -Basis 'established-footprint' `
            -Ev "item=dir; image=C:\Acme\$Name\$Name.exe; loader=service:${Name}:$Account; loader-class=$Class; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\Acme\$Name; boundary=true; BUILTIN\Users -> WriteData/AddFile"
    }
    # The way the GUI and the agent reach the graph: aggregate, save, read back, rebuild.
    function Invoke-PbRoundTrip {
        param([object[]]$Findings, [string]$Dir, [switch]$NoFull)
        InModuleScope TCPK -Parameters @{ fs = $Findings; dir = $Dir; nofull = [bool]$NoFull } {
            param($fs, $dir, $nofull)
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $agg = @($fs | Resolve-TcpkFindings -AggregateOnly)
            Save-TcpkJson -Value $agg -Path (Join-Path $dir 'findings.json') -Depth 8
            if (-not $nofull) { Save-TcpkJson -Value @($fs) -Path (Join-Path $dir 'findings-full.json') -Depth 8 }
            [pscustomobject]@{ Agg = $agg; Findings = @(ConvertTo-TcpkFindingObject -Raw @(Read-TcpkGraphFindingRows -OutDir $dir)) }
        }
    }
    # Test-TcpkServiceDlls evidence.
    function Get-SdEvidence {
        param([string]$Name = 'VendorSvc', [string]$Account = 'LocalSystem', [string]$Class = 'system', [string]$Start = 'auto', [switch]$NoBoundary)
        $b = ' boundary=true;'
        if ($NoBoundary) { $b = '' }
        return "$Name -> Parameters\ServiceDll='C:\Vendor\$Name.dll' -> C:\Vendor\$Name.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA, DELETE; how=overwrite; account=$Account; start=$Start; start-needs=reboot-or-service-restart; loader=service:${Name}:$Account; loader-class=$Class;$b host=%SystemRoot%\System32\svchost.exe -k Vendor -p"
    }
}

Describe 'Findings that gave a false SYSTEM path' {

    It 'gives no goal for <Name>' -ForEach @(
        @{ Name = 'an AppInit DLL of another vendor (INFO host state)'
           Rule = 'appinit.dll-writable'; Sev = 'INFO'; Conf = 'Confirmed'; Basis = 'unproven'; File = 'C:\Other\hook.dll'
           Ev = "AppInit_DLLs entry 'C:\Other\hook.dll' -> C:\Other\hook.dll; target-state=present; attribution=none; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; LoadAppInit_DLLs=1; RequireSignedAppInit_DLLs=0; SecureBoot=off; loader=process:every user32.dll process:its own account; loader-class=elevated" }
        @{ Name = 'a per-user ServiceDll (INFO, runs as the logged-on user)'
           Rule = 'servicedll.writable'; Sev = 'INFO'; Conf = 'Confirmed'; Basis = 'established-footprint'; File = 'C:\Vendor'
           Ev = "VendorSvc -> Parameters\ServiceDll='C:\Vendor\svc.dll' -> C:\Vendor\svc.dll; item=dir; directory C:\Vendor; S-1-5-32-545 (S-1-5-32-545) -> ADD_FILE; how=plant; account=logged-on user; start=auto; start-needs=reboot-or-service-restart; loader=service:VendorSvc:logged-on user; loader-class=none-found; host=%SystemRoot%\System32\svchost.exe -k Vendor -p" }
        @{ Name = 'the ServiceDll of a disabled service'
           Rule = 'servicedll.writable'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Basis = 'established-footprint'; File = 'C:\Vendor\svc.dll'
           Ev = "VendorSvc -> Parameters\ServiceDll='C:\Vendor\svc.dll' -> C:\Vendor\svc.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA, DELETE; how=overwrite; account=LocalSystem; start=disabled; start-needs=administrator-enables-service; loader=service:VendorSvc:LocalSystem; loader-class=system; host=%SystemRoot%\System32\svchost.exe -k Vendor -p" }
        @{ Name = 'an AppInit entry matched to the application by name only'
           Rule = 'appinit.app-registers-dll'; Sev = 'LOW'; Conf = 'Inferred'; Basis = ''; File = 'C:\Other\acmehook.dll'
           Ev = "AppInit_DLLs entry 'C:\Other\acmehook.dll' -> C:\Other\acmehook.dll; target-state=present; attribution=none; LoadAppInit_DLLs=0; RequireSignedAppInit_DLLs=0; SecureBoot=off" }
        @{ Name = 'a ServiceDll found without a target path (INFO, and the check still writes boundary=true)'
           Rule = 'servicedll.writable'; Sev = 'INFO'; Conf = 'Confirmed'; Basis = 'unproven'; File = 'C:\Vendor\svc.dll'
           Ev = "VendorSvc -> Parameters\ServiceDll='C:\Vendor\svc.dll' -> C:\Vendor\svc.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA, DELETE; how=overwrite; account=LocalSystem; start=auto; start-needs=reboot-or-service-restart; loader=service:VendorSvc:LocalSystem; loader-class=system; boundary=true; severity-if-in-target=HIGH; host=%SystemRoot%\System32\svchost.exe -k Vendor -p" }
        @{ Name = 'a right to add files beside an existing ServiceDll'
           Rule = 'servicedll.writable'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Basis = 'established-footprint'; File = 'C:\Vendor'
           Ev = "VendorSvc -> Parameters\ServiceDll='C:\Vendor\svc.dll' -> C:\Vendor\svc.dll; item=dir; directory C:\Vendor; S-1-5-32-545 (S-1-5-32-545) -> ADD_FILE; how=plant; account=LocalSystem; start=auto; start-needs=reboot-or-service-restart; loader=service:VendorSvc:LocalSystem; loader-class=system; host=%SystemRoot%\System32\svchost.exe -k Vendor -p" }
    ) {
        $f = New-Pb -Rule $Rule -Sev $Sev -Conf $Conf -Basis $Basis -File $File -Ev $Ev
        $g = @(@($f) | Get-TcpkAttackGraph)
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' }).Count | Should -Be 0
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' }).Count | Should -Be 1
    }

    It 'still gives none after findings.json dropped the attribution basis' {
        $rt = Invoke-PbRoundTrip -Dir (Join-Path $TestDrive 'basis') -Findings @(
            (New-Pb -Rule 'servicedll.writable' -Sev 'INFO' -Basis 'unproven' -File 'C:\Vendor\VendorSvc.dll' -Ev (Get-SdEvidence)))
        $rt.Findings.Count | Should -Be 1
        "$($rt.Findings[0].AttributionBasis)" | Should -Be ''
        @(Get-GoalList $rt.Findings).Count | Should -Be 0
    }
}

Describe 'Rules that measure the boundary' {

    BeforeDiscovery {
        $cases = @(
            @{ Rule = 'servicedll.writable'; Class = 'system'
               Ev = "S -> Parameters\ServiceDll='C:\V\s.dll' -> C:\V\s.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA; how=overwrite; account=LocalSystem; start=auto; loader=service:S:LocalSystem; loader-class=system; boundary=true; host=svchost.exe" }
            @{ Rule = 'servicedll.writable'; Class = 'service-account'
               Ev = "S -> Parameters\ServiceDll='C:\V\s.dll' -> C:\V\s.dll; item=file; S-1-5-32-545 (S-1-5-32-545) -> WRITE_DATA; how=overwrite; account=NetworkService; start=auto; loader=service:S:NetworkService; loader-class=service-account; boundary=true; host=svchost.exe" }
            @{ Rule = 'servicedll.key-writable'; Class = 'system'
               Ev = 'S service key; S-1-5-32-545 (S-1-5-32-545) -> KEY_SET_VALUE; current ServiceDll=C:\V\s.dll; account=LocalSystem; start=disabled; start-needs=reboot; loader=service:S:LocalSystem; loader-class=system; boundary=true; host=svchost.exe' }
            @{ Rule = 'servicedll.missing-plantable'; Class = 'system'
               Ev = "S -> Parameters\ServiceDll='C:\V\gone.dll' -> C:\V\gone.dll (file not found); plant-dir=C:\V; anchor=C:\V; needed=WriteData/AddFile; grants=BUILTIN\Users -> WriteData/AddFile; account=LocalSystem; start=auto; loader=service:S:LocalSystem; loader-class=system; boundary=true; host=svchost.exe" }
            @{ Rule = 'appinit.dll-writable'; Class = 'elevated'
               Ev = "AppInit_DLLs entry 'C:\Acme\hook.dll' -> C:\Acme\hook.dll; target-state=present; attribution=path; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; LoadAppInit_DLLs=1; RequireSignedAppInit_DLLs=0; SecureBoot=off; loader=process:every user32.dll process:its own account; loader-class=elevated; boundary=true" }
            @{ Rule = 'appcert.configured'; Class = 'system'
               Ev = 'Acme=C:\Acme\cert.dll; resolved=C:\Acme\cert.dll; values-in-key=1 (processing at most 32); target-state=present; attribution=path; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; loader=process:every process that calls CreateProcess:its own account; loader-class=system; boundary=true' }
            @{ Rule = 'loadpoint.value-target-writable'; Class = 'system'
               Ev = 'reached-via=loadpoint.lsa-package; key=HKLM:\SYSTEM\CurrentControlSet\Control\Lsa; resolved=C:\Acme\pkg.dll; target-state=present; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; loader=process:lsass.exe:LocalSystem; loader-class=system; attribution=path; list=Security Packages; runasppl=0; boundary=true' }
            @{ Rule = 'servicebin.user-writable'; Class = 'system'
               Ev = 'item=dir; image=C:\target\bin\agent.exe; loader=service:AcmeAgent:LocalSystem; loader-class=system; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\target\bin; boundary=true; BUILTIN\Users -> WriteData/AddFile' }
            @{ Rule = 'servicebin.user-writable'; Class = 'service-account'
               Ev = 'item=file; image=C:\target\bin\net.exe; loader=service:AcmeNet:NetworkService; loader-class=service-account; loader-host=services:evaluated,tasks:evaluated; boundary=true; BUILTIN\Users -> WriteData' }
            @{ Rule = 'taskbin.user-writable'; Class = 'system'
               Ev = 'item=file; image=C:\target\up.exe; loader=task:\Acme\Up:LocalSystem; loader-class=system; loader-host=services:evaluated,tasks:evaluated; boundary=true; BUILTIN\Users -> WriteData' }
            @{ Rule = 'taskbin.user-writable'; Class = 'elevated'
               Ev = 'item=file; image=C:\target\adm.exe; loader=task:\Acme\Adm:S-1-5-32-544 (highest); loader-class=elevated; loader-host=services:evaluated,tasks:evaluated; boundary=true; BUILTIN\Users -> WriteData' }
            @{ Rule = 'installer.uninstall-image-writable'; Class = 'elevated'
               Ev = 'values=UninstallString; file=C:\Acme\unins.exe; state=present; item=file; BUILTIN\Users -> WriteData; exec-level=requireAdministrator; loader=uninstall:Acme; target-tie=path; loader-class=elevated; boundary=true' }
        )
        $com = 'clsid={11111111-2222-3333-4444-555555555555}; view=64'
        foreach ($k in 'comhijack.server-writable', 'comhijack.server-missing-plantable', 'comhijack.managed-assembly-plantable', 'comhijack.treatas-server-plantable', 'comhijack.progid-server-plantable') {
            $cases += @{ Rule = $k; Class = 'service-account'
                Ev = "$com; resolved=C:\Acme\srv.exe; target-state=present; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; loader=com:{11111111-2222-3333-4444-555555555555}:LocalService; loader-class=service-account; boundary=true" }
        }
        $cases += @(
            @{ Rule = 'comhijack.key-writable'; Class = 'system'
               Ev = "$com; item=key; key=HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32; grants=S-1-5-32-545 -> SetValue; loader=service:AcmeAgent:LocalSystem; loader-class=system; boundary=true" }
            @{ Rule = 'com.appid.elevated-server-plantable'; Class = 'elevated'
               Ev = "$com; Elevation\Enabled=1; resolved=C:\Acme\srv.exe; target-state=present; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; loader=com:{11111111-2222-3333-4444-555555555555}:elevated; loader-class=elevated; boundary=true" }
            @{ Rule = 'com.appid.elevated-key-writable'; Class = 'elevated'
               Ev = "$com; Elevation\Enabled=1; key=HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\LocalServer32; grants=S-1-5-32-545 -> SetValue; loader=com:{11111111-2222-3333-4444-555555555555}:elevated; loader-class=elevated; boundary=true" }
            @{ Rule = 'loadpoint.key-writable'; Class = 'system'
               Ev = 'key=HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Acme; value=Driver; view=64; resolved=C:\Windows\System32\acmemon.dll; grants=S-1-5-32-545 -> SetValue; loaded-by=spoolsv.exe as SYSTEM; loader=service:Spooler:LocalSystem; loader-class=system; load-state=active; boundary=true; attribution=hash-twin' }
            @{ Rule = 'loadpoint.writable'; Class = 'system'
               Ev = 'key=HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Acme; resolved=C:\Acme\m.dll; dll-present=True; file-grants=[S-1-5-32-545 -> WriteData]; dir-grants=[]; how=replace; loaded-by=spoolsv.exe as SYSTEM; loader=service:Spooler:LocalSystem; loader-class=system; load-state=active; attribution=path; boundary=true' }
            @{ Rule = 'loadpoint.winsock-provider-writable'; Class = 'system'
               Ev = 'key=HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters; resolved=C:\Acme\nsp.dll; target-state=present; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; loader=process:services that look up host names:LocalSystem; loader-class=system; attribution=path; boundary=true' }
            @{ Rule = 'shim.sdb-writable'; Class = 'system'
               Ev = 'target-state=present; how=overwrite; item=file; grants=S-1-5-32-545 -> WriteData; applied-to=agent.exe; loader=service:AcmeAgent:LocalSystem; loader-class=system; attribution=target-exe; target-file=C:\Acme\agent.exe; boundary=true' }
            @{ Rule = 'shim.injectdll-plantable'; Class = 'system'
               Ev = 'target-state=absent; how=create; item=dir; plant-dir=C:\Acme\hooks; grants=S-1-5-32-545 -> AddFile; applied-to=agent.exe; loader=service:AcmeAgent:LocalSystem; loader-class=system; attribution=target-exe; target-file=C:\Acme\agent.exe; boundary=true' }
        )
        # .NET host and configuration, <program>.local and modules seen in a running process.
        foreach ($k in 'dotnethost.profiler-plantable', 'dotnethost.startup-hook-plantable', 'dotnethost.runtime-root-plantable', 'dotnethost.runtimeconfig-writable', 'dotnethost.deps-writable',
            'dotnethost.probing-path-writable', 'appdomain.config-plantable', 'appdomain.config-writable', 'appdomain.manager-configured', 'dllredirect.dotlocal-plantable') {
            $cases += @{ Rule = $k; Class = 'system'
                Ev = 'item=dir; how=create; plant-dir=C:\Acme; grants=S-1-5-32-545 -> AddFile; loader=service:AcmeAgent:LocalSystem; loader-class=system; boundary=true' }
        }
        $cases += @{ Rule = 'loaded.non-system-path'; Class = 'elevated'
            Ev = 'how=overwrite; writable-by=S-1-5-32-545 -> WriteData; loader=process:acme.exe:elevated; loader-class=elevated; boundary=true' }
        foreach ($j in 'jni.library-path-writable', 'jni.library-path-creatable', 'jni.agent-plantable', 'jni.manifest-classpath-writable', 'jni.manifest-classpath-plantable') {
            $cases += @{ Rule = $j; Class = 'system'
                Ev = "entry 'lib' resolves to C:\App\lib; grants: BUILTIN\Users -> WriteData/AddFile; item=dir; inside-target-dir=yes; loader=service:S:LocalSystem; loader-class=system; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\App\lib; boundary=true; named-by=1" }
        }
        # What services, scheduled tasks, WMI and COM+ load, and the DLLs the target ships.
        $all4 = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
        $cases += @(
            @{ Rule = 'comhost.wmi-provider-plantable'; Class = 'system'
               Ev = 'item=file; file=replaceable; writable-by=BUILTIN\Users -> WriteData; clsid={11111111-2222-3333-4444-555555555555}; hosting-model=LocalSystemHost; registrations=1; loader=wmi:root\acme:AcmeProv:LocalSystem in WmiPrvSE.exe; loader-class=system; loader-host=com:evaluated; plant-dir=C:\Acme; boundary=true' }
            @{ Rule = 'comhost.complus-plantable'; Class = 'service-account'
               Ev = 'item=file; file=missing; writable-by=BUILTIN\Users -> WriteData/AddFile; clsid={11111111-2222-3333-4444-555555555555}; server-application; registrations=1; loader=com+:Acme App:acme-run in dllhost.exe; loader-class=service-account; loader-host=com:evaluated; plant-dir=C:\Acme; boundary=true' }
            @{ Rule = 'scheduled-task.dll-target-plantable'; Class = 'system'
               Ev = 'item=file; file=replaceable; writable-by=BUILTIN\Users -> WriteData; loaded-by=rundll32; commands=1; loader=task:\Acme\Run:LocalSystem in rundll32.exe; loader-class=system; loader-host=tasks:evaluated; plant-dir=C:\Acme; boundary=true' }
            @{ Rule = 'scheduled-task.dll-target-plantable'; Class = 'elevated'
               Ev = 'item=file; file=replaceable; writable-by=BUILTIN\Users -> WriteData; loaded-by=regsvr32; commands=1; loader=task:\Acme\Adm:S-1-5-32-544 (highest) in regsvr32.exe; loader-class=elevated; loader-host=tasks:evaluated; plant-dir=C:\Acme; boundary=true' }
            @{ Rule = 'service.dllarg-plantable'; Class = 'system'
               Ev = 'item=file; file=replaceable; writable-by=BUILTIN\Users -> WriteData; loaded-by=rundll32; commands=1; loader=service:Acme:LocalSystem in rundll32.exe; loader-class=system; loader-host=services:evaluated; plant-dir=C:\Acme; boundary=true' }
            @{ Rule = 'service.wrapper-config-writable'; Class = 'system'
               Ev = 'item=file; file=replaceable; writable-by=BUILTIN\Users -> WriteData; wrapper=C:\Acme\AcmeSvc.exe; starts=C:\Acme\node.exe; loader=service:Acme:LocalSystem under winsw; loader-class=system; loader-host=services:evaluated; boundary=true' }
            @{ Rule = 'service.env-path-plant'; Class = 'system'
               Ev = 'names=gone.dll; imported-by=node.exe; search-dir=C:\AcmeLib; writable-by=BUILTIN\Users -> WriteData/AddFile; directory-from=winsw-environment; loader=service:Acme:LocalSystem under winsw; loader-class=system; loader-host=services:evaluated; plant-dir=C:\AcmeLib; boundary=true' }
            @{ Rule = 'service.startdir-plant'; Class = 'service-account'
               Ev = 'names=gone.dll; imported-by=node.exe; search-dir=C:\AcmeLib; writable-by=BUILTIN\Users -> WriteData/AddFile; directory-from=start-directory; loader=service:Acme:NetworkService under nssm; loader-class=service-account; loader-host=services:evaluated; plant-dir=C:\AcmeLib; boundary=true' }
            @{ Rule = 'dllsearch.bundled-replaceable'; Class = 'system'
               Ev = "item=file; dll=liba.dll; files=1; how=overwrite; writable-by=BUILTIN\Users -> WriteData; imported-by=svc.exe; load=static; loader=service:Acme:LocalSystem; loader-class=system; loader-host=$all4; plant-dir=C:\Acme; boundary=true" }
            @{ Rule = 'dllsearch.cwd-plant'; Class = 'system'
               Ev = "names=gone.dll; imported-by=app.exe; cwd=C:\Acme\work; cwd-controller=task:\Acme\Run; writable-by=BUILTIN\Users -> WriteData/AddFile; safe-dll-search=absent; cwd-illegal=absent; loader=task:\Acme\Run:LocalSystem; loader-class=system; loader-host=$all4; plant-dir=C:\Acme\work; boundary=true" }
        )
    }

    BeforeAll {
        $script:ByClass = @{ 'system' = $script:SysGoal; 'service-account' = $script:SvcGoal; 'elevated' = $script:ElvGoal }
    }

    It '<Rule> with loader-class=<Class> reaches that identity and no other' -ForEach $cases {
        $goals = @(Get-GoalList @((New-Pb -Rule $Rule -Ev $Ev)))
        $goals.Count | Should -Be 1
        $goals[0] | Should -BeExactly $script:ByClass[$Class]
    }

    It '<Rule> (<Class>) reaches nothing without boundary=true' -ForEach $cases {
        $no = $Ev.Replace('; boundary=true', '')
        $no | Should -Not -BeExactly $Ev
        @(Get-GoalList @((New-Pb -Rule $Rule -Sev 'MEDIUM' -Ev $no))).Count | Should -Be 0
    }

    It '<Rule> (<Class>) reaches nothing at INFO, by name only or unproven, even with boundary=true' -ForEach $cases {
        @(Get-GoalList @((New-Pb -Rule $Rule -Sev 'INFO' -Ev $Ev))).Count | Should -Be 0
        @(Get-GoalList @((New-Pb -Rule $Rule -Ev $Ev -Basis 'name-match-only'))).Count | Should -Be 0
        @(Get-GoalList @((New-Pb -Rule $Rule -Ev $Ev -Basis 'unproven'))).Count | Should -Be 0
    }

    It 'reaches nothing when a verifier demoted the finding' {
        @(Get-GoalList @((New-Pb -Rule 'servicedll.writable' -Ev (Get-SdEvidence) -Conf 'Likely-FP (LLM)'))).Count | Should -Be 0
    }

    It 'reaches nothing for a loader-class the graph does not know' {
        @(Get-GoalList @((New-Pb -Rule 'servicedll.writable' -Ev (Get-SdEvidence -Class 'none-found')))).Count | Should -Be 0
    }

    It 'names the finding and its loader in the goal' {
        $g = @(@((New-Pb -Rule 'servicedll.writable' -File 'C:\Vendor\VendorSvc.dll' -Ev (Get-SdEvidence))) | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g[0].Evidence | Should -BeExactly 'via Writable privileged binary / load point; from servicedll.writable C:\Vendor\VendorSvc.dll (loader=service:VendorSvc:LocalSystem)'
        $g[0].Description.Contains('servicedll.writable C:\Vendor\VendorSvc.dll') | Should -BeTrue
    }

    It 'lists at most three findings in the Evidence and all of them in the Description' {
        $fs = @(1..5 | ForEach-Object { New-Pb -Rule 'servicedll.writable' -File "C:\Vendor\S$_.dll" -Ev (Get-SdEvidence -Name "S$_") })
        $g = @($fs | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g.Count | Should -Be 1
        $g[0].Evidence | Should -BeLike '*S3.dll*(+2 more)'
        $g[0].Evidence.Contains('S4.dll') | Should -BeFalse
        $g[0].Description.Contains('S5.dll') | Should -BeTrue
    }

    It 'keeps the classes apart when several are present' {
        $goals = @(Get-GoalList @(
            (New-Pb -Rule 'servicedll.writable' -File 'C:\Vendor\A.dll' -Ev (Get-SdEvidence -Name 'A')),
            (New-Pb -Rule 'servicedll.writable' -File 'C:\Vendor\B.dll' -Ev (Get-SdEvidence -Name 'B' -Account 'NetworkService' -Class 'service-account'))))
        $goals.Count | Should -Be 2
        $goals | Should -Contain $script:SysGoal
        $goals | Should -Contain $script:SvcGoal
    }
}

Describe 'A rule whose search was not established counts only when it is Confirmed' {

    BeforeAll {
        function Get-LeadEv([string]$Class = 'system', [string]$Extra = '; boundary=true') { "names=gone.dll; loader=service:Acme:X; loader-class=$Class; unverified=current-directory-step-for-this-import; plant-dir=C:\AcmeLib$Extra" }
    }

    It '<_>: Inferred gives no goal and is named as not judged' -ForEach @('service.env-path-plant', 'service.startdir-plant', 'dllsearch.cwd-plant', 'shim.sdb-writable', 'shim.injectdll-plantable', 'dllsearch.loadlibrary-plantable', 'msi.repair-source-writable', 'jni.loadlibrary-path-plant', 'jni.jvm-plantable') {
        $lead = New-Pb -Rule $_ -Conf 'Inferred' -File 'C:\Acme\node.exe' -Ev (Get-LeadEv)
        @(Get-GoalList @($lead)).Count | Should -Be 0
        $g = @(@($lead) | Get-TcpkAttackGraph)
        $n = @(Get-NoteList $g)
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike "NOT JUDGED: $_ C:\Acme\node.exe (plant in C:\AcmeLib). ?*not established*"
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' })[0].Title | Should -BeLike '*some findings were not judged'

        $sure = New-Pb -Rule $_ -File 'C:\Acme\node.exe' -Ev (Get-LeadEv)
        @(Get-GoalList @($sure)) | Should -Be $script:SysGoal
        @(Get-NoteList @(@($sure) | Get-TcpkAttackGraph)).Count | Should -Be 0
    }

    It 'says nothing about one that crosses no boundary, or has a loader the graph does not know' {
        $f = @((New-Pb -Rule 'service.startdir-plant' -Conf 'Inferred' -Ev (Get-LeadEv -Extra '')), (New-Pb -Rule 'dllsearch.cwd-plant' -Conf 'Inferred' -Ev (Get-LeadEv -Class 'none-found')),
            (New-Pb -Rule 'shim.sdb-writable' -Conf 'Inferred' -Sev 'INFO' -Ev (Get-LeadEv)))
        @(Get-GoalList $f).Count | Should -Be 0
        @(Get-NoteList @($f | Get-TcpkAttackGraph)).Count | Should -Be 0
        @(Get-NoteList @(@((New-Pb -Rule 'dllsearch.cwd-plant' -Conf 'Inferred' -Ev (Get-LeadEv))) | Get-TcpkAttackGraph)).Count | Should -Be 1 -Because 'the same finding with a boundary is named'
    }

    It 'keeps the goal of a Confirmed finding beside a lead of the same rule' {
        $f = @((New-Pb -Rule 'service.env-path-plant' -File 'C:\Acme\a.exe' -Ev (Get-LeadEv -Class 'service-account')), (New-Pb -Rule 'service.env-path-plant' -Conf 'Inferred' -File 'C:\Acme\b.exe' -Ev (Get-LeadEv)))
        @(Get-GoalList $f) | Should -Be $script:SvcGoal
        @(Get-NoteList @($f | Get-TcpkAttackGraph))[0] | Should -BeLike 'NOT JUDGED: service.env-path-plant C:\Acme\b.exe *'
    }
}

Describe 'The part a rule has in the graph' {

    BeforeAll {
        # The categories of the graph whose pattern a RuleId matches.
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Recon/Get-TcpkAttackGraph.ps1'))
        $script:Cats = @([regex]::Matches($src, "@\{ Id = '([^']+)'; Role = [^\r\n]*? Rx = '([^\r\n]+)' \}") | ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Rx = $_.Groups[2].Value } })
        function Get-Part([string]$Rule) { @($script:Cats | Where-Object { $Rule -match $_.Rx } | ForEach-Object { $_.Id }) -join ',' }
    }

    It 'reads the patterns of the graph' {
        $script:Cats.Count | Should -BeGreaterThan 12
        Get-Part 'service.weak-dacl' | Should -Be 'prim.privbin'
        Get-Part 'dllsearch.phantom-dll' | Should -Be 'prim.hijackname'
    }

    It '<_> is a writable privileged binary' -ForEach @(
        'comhost.wmi-provider-plantable', 'comhost.complus-plantable', 'scheduled-task.dll-target-plantable', 'service.dllarg-plantable', 'service.wrapper-config-writable'
        'service.env-path-plant', 'service.startdir-plant', 'dllsearch.bundled-replaceable', 'dllsearch.cwd-plant'
        'dllsearch.loadlibrary-plantable', 'msi.repair-elevated-writable-binary', 'msi.repair-workdir-plant', 'msi.repair-source-writable', 'pinvoke.dynamic-load-path-writable', 'jni.loadlibrary-path-plant', 'jni.jvm-plantable', 'pwsh.module-path-plant', 'pwsh.module-file-replaceable'
    ) {
        Get-Part $_ | Should -Be 'prim.privbin'
    }

    # Records of what was examined or not read, settings of the host, and plants that run as the user
    # who starts the program.
    It '<_> has none' -ForEach @(
        'comhost.snapin-plantable', 'comhost.not-evaluated', 'scheduled-task.dll-not-evaluated', 'service.payload-not-evaluated'
        'dllsearch.bundled-not-evaluated', 'dllsearch.cwd-not-evaluated', 'dllsearch.cwd-policy', 'dllsearch.document-dir-plant', 'dllsearch.packaged-not-evaluated', 'dllsearch.task-cwd-writable'
        'app-paths.path-plant', 'app-paths.not-evaluated', 'logon.startin-plant', 'logon.target-plantable', 'logon.not-evaluated'
        'path.drive-missing', 'path.network-entry', 'path.not-evaluated'
        'dllsearch.loadlibrary-unresolved', 'dllsearch.loadlibrary-not-evaluated', 'installer.dynamic-load-name', 'installer.protected-location', 'installer.not-evaluated'
        'install-dir.user-replaceable-dir', 'acl.not-evaluated', 'acl.programdata-not-evaluated', 'msi.launch-conditions.capped'
        'msi.custom-action-dll-phantom', 'msi.custom-action.system-elevation', 'msi.repair-action-property', 'msi.custom-action.system-list', 'msi.custom-action.not-evaluated', 'msi.repair-not-evaluated'
        'pinvoke.sqlite-preload-plantable', 'pinvoke.native-load-surface', 'pinvoke.not-evaluated'
        'wv2.sideload-surface', 'wv2.user-data-writable', 'wv2.runtime-env-redirect', 'wv2.not-evaluated', 'dllsearch.openssl-modules-plantable', 'dllsearch.openssl-not-evaluated'
        'dllload.temp-extract', 'dllload.managed-load-unread'
        'loadpoint.sip-provider-writable', 'loadpoint.trust-provider-writable', 'loadpoint.crypto-provider-writable', 'loadpoint.scard-minidriver-writable', 'loadpoint.odbc-driver-writable'
        'loadpoint.amsi-provider', 'loadpoint.network-provider', 'loadpoint.perf-library', 'loadpoint.gp-cse', 'loadpoint.security-provider-census', 'loadpoint.system-provider-unread'
        'dllsearch.pyinstaller-extract-plantable', 'dllsearch.pyinstaller-extract-base', 'dllsearch.pyinstaller-not-evaluated', 'dllsearch.python-path-ambient', 'dllsearch.python-path-not-evaluated'
        'redirect.privileged-write-user-dir', 'redirect.not-evaluated', 'dll-search.probe-dirs-closed', 'dll-search.not-evaluated'
        'dllsearch.forwarder-phantom', 'dllsearch.forwarder-not-evaluated', 'jni.embedded-native', 'jni.loadlibrary-unevaluated', 'jni.jvm-selection-unevaluated'
        'acl.updater-staging-writable', 'acl.updater-staging-not-evaluated'
        'avexclusion.path', 'avexclusion.process', 'avexclusion.extension', 'avexclusion.writable-path', 'avexclusion.writable-process-dir', 'avexclusion.not-readable', 'avexclusion.not-evaluated'
        'pwsh.module-not-evaluated', 'dllconfig.path-plantable', 'dllconfig.assemblyfile-writable', 'dllconfig.not-evaluated', 'interp.native-path-plant', 'interp.not-evaluated'
    ) {
        Get-Part $_ | Should -BeNullOrEmpty
        # Also beside the findings that complete a path with a writable directory or a DLL name.
        $with = @((New-Pb -Rule $_ -Ev 'loader=service:S:LocalSystem; loader-class=system; plant-dir=C:\Acme; boundary=true'), (New-Pb -Rule 'update.no-signature-verification'))
        @(Get-GoalList $with).Count | Should -Be 0
        @(Get-NoteList @($with | Get-TcpkAttackGraph)).Count | Should -Be 0
    }
}

Describe 'A plant that does not load' {

    BeforeAll {
        $script:Run = New-Pb -Rule 'process.running-as-system' -Sev 'INFO' -Title 'svc.exe runs as SYSTEM' -File 'svc.exe (PID 100)' -Subject 'C:\App\svc.exe' -Ev 'image=C:\App\svc.exe'
        function New-Imp([string]$Rule, [string]$Ev) { New-Pb -Rule $Rule -Sev 'LOW' -Conf 'Inferred' -File 'C:\App\svc.exe' -Subject 'C:\App\svc.exe|gone.dll' -Title 'gone.dll is missing' -Ev "imports gone.dll; load-dir=C:\App; load-dir writable=true; $Ev" }
    }

    It '<Rule> with <Token> is not joined with a process that runs as SYSTEM' -ForEach @(
        foreach ($r in 'dllsearch.phantom-dll', 'dllsearch.delayload-phantom', 'pe-imports.phantom') {
            foreach ($k in 'dependent-load-flags=0x400; plant-blocked=dependent-load-flags', 'image-load-policy=ms-signed-only(ifeo); plant-blocked=image-load-policy') { @{ Rule = $r; Token = $k } }
        }
    ) {
        $none = 'loader=none-found; loader-class=none-found'
        @(Get-GoalList @((New-Imp $Rule "$Token; $none"), $script:Run)).Count | Should -Be 0
        $open = $Token -replace '; plant-blocked=.*$', ''
        @(Get-GoalList @((New-Imp $Rule "$open; $none"), $script:Run)).Count | Should -Be 1 -Because 'only plant-blocked= takes it out'
    }

    It '<Rule> with plant-blocked= reaches nothing, whatever boundary= says' -ForEach @(
        @{ Rule = 'dllsearch.phantom-dll' }, @{ Rule = 'dllsearch.sideload-candidate' }, @{ Rule = 'dllsearch.bundled-replaceable' }
    ) {
        $ev = 'load-dir=C:\App; loader=service:S:LocalSystem; loader-class=system; plant-dir=C:\App; boundary=true'
        @(Get-GoalList @((New-Pb -Rule $Rule -File 'C:\App\svc.exe' -Subject 'C:\App\svc.exe|gone.dll' -Ev $ev))).Count | Should -Be 1
        @(Get-GoalList @((New-Pb -Rule $Rule -File 'C:\App\svc.exe' -Subject 'C:\App\svc.exe|gone.dll' -Ev "plant-blocked=image-load-policy; $ev"))).Count | Should -Be 0
    }
}

Describe 'Registrations are not writable binaries' {

    It '<Rule> at <Sev> (<Conf>) reaches nothing' -ForEach @(
        @{ Rule = 'appinit.app-registers-dll'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Ev = "AppInit_DLLs entry 'C:\Acme\hook.dll' -> C:\Acme\hook.dll; target-state=present; attribution=path; LoadAppInit_DLLs=1; RequireSignedAppInit_DLLs=0; SecureBoot=off" }
        @{ Rule = 'loadpoint.app-registered'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Ev = 'key=HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Acme; resolved=C:\Acme\mon.dll' }
        @{ Rule = 'loadpoint.app-registered'; Sev = 'INFO'; Conf = 'Skipped'; Ev = '' }
        @{ Rule = 'appcert.configured'; Sev = 'MEDIUM'; Conf = 'Confirmed'; Ev = 'Acme=C:\Acme\cert.dll; resolved=C:\Acme\cert.dll; values-in-key=1 (processing at most 32); target-state=present; attribution=path' }
    ) {
        @(Get-GoalList @((New-Pb -Rule $Rule -Sev $Sev -Conf $Conf -Ev $Ev))).Count | Should -Be 0
    }
}

Describe 'Rules whose grade changed are not read by the graph' {
    # msi.always-install-elevated went from CRITICAL to INFO host state, loadpoint.app-registered
    # to INFO in every family. Saved audits still hold the old grades. At either grade the graph
    # draws the same nodes and goals as without them.
    It '<Rule> at <Sev> (<Basis>) changes nothing in the graph' -ForEach @(
        @{ Rule = 'msi.always-install-elevated'; Sev = 'CRITICAL'; Basis = ''; File = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated'; Ev = 'HKLM=1, HKCU=1' }
        @{ Rule = 'msi.always-install-elevated'; Sev = 'INFO'; Basis = 'unproven'; File = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated'; Ev = 'HKLM=1; HKCU=1; hkcu=scanning-account; scan-elevated=true; read-on=scan-host' }
        @{ Rule = 'loadpoint.app-registered'; Sev = 'MEDIUM'; Basis = 'established-footprint'; File = 'C:\Acme\cp.dll'; Ev = 'key=x; resolved=C:\Acme\cp.dll; dll-present=True; loaded-by=LogonUI.exe / winlogon.exe as SYSTEM on the secure desktop; loader=process:LogonUI.exe:LocalSystem; loader-class=system; load-state=active; attribution=path' }
        @{ Rule = 'loadpoint.app-registered'; Sev = 'LOW'; Basis = 'established-footprint'; File = 'C:\Acme\ext.dll'; Ev = 'key=x; resolved=C:\Acme\ext.dll; dll-present=True; loader=process:explorer.exe:each logged-on user; loader-class=none-found; load-state=active; attribution=path' }
        @{ Rule = 'loadpoint.app-registered'; Sev = 'INFO'; Basis = 'established-footprint'; File = 'C:\Acme\cp.dll'; Ev = 'key=x; resolved=C:\Acme\cp.dll; dll-present=True; loaded-by=LogonUI.exe / winlogon.exe as SYSTEM on the secure desktop; loader=process:LogonUI.exe:LocalSystem; loader-class=system; load-state=active; attribution=path' }
    ) {
        $f = New-Pb -Rule $Rule -Sev $Sev -Basis $Basis -File $File -Ev $Ev
        @(Get-GoalList @($f)).Count | Should -Be 0
        $base = @((New-LoadPoint 'print monitor' 'mon.dll' 'spoolsv.exe as SYSTEM'))
        $without = @($base | Get-TcpkAttackGraph)
        $with = @(($base + @($f)) | Get-TcpkAttackGraph)
        $show = { param($g) @($g | ForEach-Object { "$($_.RuleId) $($_.Severity) $($_.Title) | $($_.Evidence) | $($_.Description)" }) }
        ((& $show $with) -join "`n") | Should -BeExactly ((& $show $without) -join "`n")
    }
}

Describe 'Service and task rules without a boundary token' {

    # The graph's side only. What the check reports for a descriptor: ServicePermissions.Tests.ps1.
    It 'service.weak-dacl at HIGH reaches SYSTEM whatever the account is' {
        $goals = @(Get-GoalList @((New-Pb -Rule 'service.weak-dacl' -Title "Service 'AcmeSvc' grants control-class access to non-admin" -File 'AcmeSvc' -Ev 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)')))
        $goals.Count | Should -Be 1
        $goals[0] | Should -BeExactly $script:SysGoal
    }

    It '<_> reaches nothing at INFO or by name only' -ForEach @('service.weak-dacl', 'loadpoint.writable') {
        $e = 'dll-present=True; file-grants=[BUILTIN\Users [S-1-5-32-545] -> WriteData]; dir-grants=[]; how=replace; loaded-by=spoolsv.exe as SYSTEM'
        @(Get-GoalList @((New-Pb -Rule $_ -Ev $e))).Count | Should -Be 1 -Because 'the same finding at HIGH counts'
        @(Get-GoalList @((New-Pb -Rule $_ -Ev $e -Sev 'INFO'))).Count | Should -Be 0
        @(Get-GoalList @((New-Pb -Rule $_ -Ev $e -Basis 'name-match-only'))).Count | Should -Be 0
        @(Get-GoalList @((New-Pb -Rule $_ -Ev $e -Basis 'unproven'))).Count | Should -Be 0
    }

    It 'a writable image whose account and start type nobody read reaches nothing, and the output says so' {
        # What a disabled service leaves behind. It used to give SYSTEM, also for NetworkService.
        $g = @(@((New-SvcImage 'net')) | Get-TcpkAttackGraph)
        @(Get-GoalList @((New-SvcImage 'net'))).Count | Should -Be 0
        $n = @(Get-NoteList $g)
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike 'NOT JUDGED: service.writable-binary C:\Acme\net\net.exe.*start type*'
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' })[0].Title | Should -BeLike '*some findings were not judged'
    }

    It 'takes account and goal from servicebin, which read them: <Class>' -ForEach @(
        @{ Account = 'NetworkService'; Class = 'service-account'; Want = 'HIGH Local privilege escalation to a service account' }
        @{ Account = 'LocalSystem'; Class = 'system'; Want = 'CRITICAL Local privilege escalation to SYSTEM' }
    ) {
        $f = @((New-SvcImage 'net'), (New-SvcBin 'NET' $Account $Class))
        $goals = @(Get-GoalList $f)
        $goals.Count | Should -Be 1
        $goals[0] | Should -BeExactly $Want
        @(Get-NoteList @($f | Get-TcpkAttackGraph)).Count | Should -Be 0 -Because 'servicebin names the same image'
    }

    It 'judges a replaceable image by the account and start type the check read: <Case>' -ForEach @(
        @{ Case = 'LocalSystem'; Ev = 'loader=service:net:LocalSystem; loader-class=system; start=auto; boundary=true'; Goal = 'CRITICAL Local privilege escalation to SYSTEM'; Notes = 0 }
        @{ Case = 'NetworkService'; Ev = 'loader=service:net:NetworkService; loader-class=service-account; start=demand; boundary=true'; Goal = 'HIGH Local privilege escalation to a service account'; Notes = 0 }
        @{ Case = 'disabled'; Ev = 'loader=service:net:LocalSystem; loader-class=system; start=disabled'; Goal = ''; Notes = 0 }
        @{ Case = 'per-user'; Ev = 'loader=service:net:logged-on user; loader-class=none-found; start=auto'; Goal = ''; Notes = 0 }
        @{ Case = 'service key not read'; Ev = 'loader=service:net:(not read); loader-class=unknown; start=unknown'; Goal = ''; Notes = 1 }
    ) {
        $f = @((New-Pb -Rule 'service.writable-binary' -Title "Service 'net' binary writable by non-admin" -File 'C:\Acme\net\net.exe' -Ev "how=overwrite; BUILTIN\Users -> WriteData; $Ev" -Basis 'established-footprint'))
        "$(Get-GoalList $f)" | Should -BeExactly $Goal
        $n = @(Get-NoteList @($f | Get-TcpkAttackGraph))
        $n.Count | Should -Be $Notes
        "$n" | Should -Not -Match 'that check reads neither'
    }

    It 'says which image is open when servicebin measured another one' {
        $n = @(Get-NoteList @(@((New-SvcImage 'net'), (New-SvcImage 'net2'), (New-SvcBin 'net2')) | Get-TcpkAttackGraph))
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike 'NOT JUDGED: service.writable-binary C:\Acme\net\net.exe. *'
    }

    # Task Scheduler refuses a task file that no longer matches the hash in its registry cache, so
    # the file DACL alone is no path for any identity. The identity used to be taken from words in
    # the Title: SYSTEM-PC\bob became SYSTEM, NetworkService an administrator.
    It 'a writable task file reaches nothing, whoever the task runs as: <_>' -ForEach @(
        'S-1-5-18', 'NT AUTHORITY\SYSTEM', 'SYSTEM-PC\bob (HighestAvailable)', 'ACME\svc-system (LeastPrivilege)', 'S-1-5-20 (HighestAvailable)', 'S-1-5-32-544'
    ) {
        $f = New-Pb -Rule 'scheduled-task.user-writable' -Title "User-writable privileged task: Up runs as $_" -File 'C:\Windows\System32\Tasks\Up' -Ev 'action=C:\Acme\up.exe | BUILTIN\Users=Modify'
        $g = @(@($f) | Get-TcpkAttackGraph)
        @(Get-GoalList @($f)).Count | Should -Be 0
        $n = @(Get-NoteList $g)
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike 'NOT JUDGED: scheduled-task.user-writable C:\Windows\System32\Tasks\Up.*TaskCache*'
    }

    It 'says nothing about <_> when it is host state' -ForEach @('service.writable-binary', 'scheduled-task.user-writable', 'service.unquoted-path') {
        @(Get-NoteList @(@((New-Pb -Rule $_ -Sev 'INFO' -Basis 'name-match-only' -Ev 'C:\Acme Tools\My Agent\agent.exe')) | Get-TcpkAttackGraph)).Count | Should -Be 0
    }
}

Describe 'An unquoted service path needs a place to plant' {

    BeforeAll {
        $script:Uq = New-Pb -Rule 'service.unquoted-path' -Title 'Unquoted service path: AcmeSvc' -File 'AcmeSvc' -Ev 'C:\Acme Tools\My Agent\agent.exe -k run'
    }

    It 'reaches nothing on its own, and the output names the directories to check' {
        @(Get-GoalList @($script:Uq)).Count | Should -Be 0
        $n = @(Get-NoteList @(@($script:Uq) | Get-TcpkAttackGraph))
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike 'NOT JUDGED: service.unquoted-path AcmeSvc (C:\ for C:\Acme.exe, C:\Acme Tools for C:\Acme Tools\My.exe). *'
    }

    It 'says nothing when the only space is in front of the arguments' {
        $f = New-Pb -Rule 'service.unquoted-path' -Title 'Unquoted service path: AcmeSvc' -File 'AcmeSvc' -Ev 'C:\Acme\agent.exe -k run'
        @(Get-GoalList @($f)).Count | Should -Be 0
        @(Get-NoteList @(@($f) | Get-TcpkAttackGraph)).Count | Should -Be 0
    }

    It 'says so when the command line names no .exe' {
        $f = New-Pb -Rule 'service.unquoted-path' -Title 'Unquoted service path: AcmeSvc' -File 'AcmeSvc' -Ev 'C:\Acme Tools\My Agent\agent -k run'
        @(Get-NoteList @(@($f) | Get-TcpkAttackGraph))[0] | Should -BeLike 'NOT JUDGED: service.unquoted-path AcmeSvc (image not read from *agent -k run*'
    }

    It 'reaches nothing when the writable directory holds no prefix' {
        @(Get-GoalList @($script:Uq, (New-WDir 'C:\Acme Tools\My Agent\logs'))).Count | Should -Be 0
        @(Get-GoalList @($script:Uq, (New-WDir 'C:\Acme Tools\My Agent'))).Count | Should -Be 0 -Because 'no prefix ends inside the image directory'
    }

    It 'reaches a service account when a prefix lies in a writable directory' {
        $all = @(@($script:Uq, (New-WDir 'C:\Acme Tools')) | Get-TcpkAttackGraph)
        $g = @($all | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g.Count | Should -Be 1
        $g[0].Severity | Should -Be 'HIGH'
        $g[0].Title | Should -BeLike '*to a service account'
        $g[0].Evidence.Contains("prefix 'C:\Acme Tools\My' is in user-writable C:\Acme Tools [install-dir.user-writable]") | Should -BeTrue
        @(Get-NoteList $all).Count | Should -Be 0
    }

    It 'reaches SYSTEM when that image was seen running as SYSTEM' {
        $run = New-Pb -Rule 'process.running-as-system' -Sev 'INFO' -Title 'agent.exe runs as SYSTEM' -File 'agent.exe (PID 100)' -Subject 'C:\Acme Tools\My Agent\agent.exe' -Ev 'image=C:\Acme Tools\My Agent\agent.exe'
        @(Get-GoalList @($script:Uq, (New-WDir 'C:\Acme Tools'), $run)) | Should -Contain $script:SysGoal
    }
}

Describe 'A writable load point counts by its host process and by what can be replaced' {

    It '<Name>' -ForEach @(
        @{ Name = 'print monitor, DLL writable: SYSTEM'; By = 'spoolsv.exe as SYSTEM'; Present = 'True'; FileG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; DirG = ''; Count = 1 }
        @{ Name = 'credential provider, DLL writable: SYSTEM'; By = 'LogonUI.exe / winlogon.exe as SYSTEM on the secure desktop'; Present = 'True'; FileG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; DirG = ''; Count = 1 }
        @{ Name = 'print monitor, DLL missing, directory takes new files: SYSTEM'; By = 'spoolsv.exe as SYSTEM'; Present = 'False'; FileG = ''; DirG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; Count = 1 }
        @{ Name = 'print monitor, DLL present, directory only takes new files: nothing'; By = 'spoolsv.exe as SYSTEM'; Present = 'True'; FileG = ''; DirG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; Count = 0 }
        @{ Name = 'print monitor, DLL present, directory takes new files and deletes: SYSTEM'; By = 'spoolsv.exe as SYSTEM'; Present = 'True'; FileG = ''; DirG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData, DeleteSubdirectoriesAndFiles'; Count = 1 }
        @{ Name = 'Explorer extension: nothing'; By = 'explorer.exe, as the logged-on user'; Present = 'True'; FileG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; DirG = ''; Count = 0 }
        @{ Name = 'netsh helper: nothing'; By = 'netsh.exe, under whatever identity runs it (often an administrator)'; Present = 'True'; FileG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; DirG = ''; Count = 0 }
        @{ Name = 'WER module: nothing'; By = 'any faulting process, including elevated ones, via WER'; Present = 'True'; FileG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; DirG = ''; Count = 0 }
    ) {
        $ev = "key=HKLM:\SOFTWARE\x; resolved=C:\Acme\m.dll; dll-present=$Present; file-grants=[$FileG]; dir-grants=[$DirG]; loaded-by=$By"
        # Without how=: the evidence of an audit saved before the check wrote it.
        $goals = @(Get-GoalList @((New-Pb -Rule 'loadpoint.writable' -File 'C:\Acme\m.dll' -Ev $ev)))
        $goals.Count | Should -Be $Count
        if ($Count) { $goals[0] | Should -BeExactly $script:SysGoal }
    }

    It 'takes how=<How> from the check, dll-present=<Present>: <Count> goal(s)' -ForEach @(
        @{ How = 'replace'; Present = 'True'; FileG = ''; DirG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData, DeleteSubdirectoriesAndFiles'; Count = 1 }
        @{ How = 'create'; Present = 'False'; FileG = ''; DirG = 'BUILTIN\Users -> AddFile'; Count = 1 }
        @{ How = 'plant'; Present = 'True'; FileG = ''; DirG = 'BUILTIN\Users [S-1-5-32-545] -> WriteData'; Count = 0 }
    ) {
        $ev = "key=HKLM:\SOFTWARE\x; resolved=C:\Acme\m.dll; dll-present=$Present; file-grants=[$FileG]; dir-grants=[$DirG]; how=$How; loaded-by=spoolsv.exe as SYSTEM"
        $goals = @(Get-GoalList @((New-Pb -Rule 'loadpoint.writable' -File 'C:\Acme\m.dll' -Ev $ev)))
        $goals.Count | Should -Be $Count
        if ($Count) { $goals[0] | Should -BeExactly $script:SysGoal }
    }

    It 'reads the evidence the check writes today' {
        # The graph and Test-TcpkRegistryLoadPoints have to agree on these fields and their order.
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/OsIntegration/Test-TcpkRegistryLoadPoints.ps1'))
        $src.Contains('dir-grants=[$($acc.Dir)]; how=$($acc.How); loaded-by=$hostText') | Should -BeTrue
    }
}

Describe 'A COM registration is a writable load directory only when a standard user controls its file' {

    It '<Rule> does not complete a path with an unsigned update' -ForEach @(
        foreach ($r in 'server-missing', 'server-missing-census', 'orphaned-clsid', 'per-user-plantable', 'network-path', 'unread', 'treatas-orphaned', 'progid-orphaned', 'treatas-per-user',
            'redirect-census', 'redirect-unread', 'typelib-file-plantable', 'typelib-moniker', 'typelib-per-user', 'typelib-census', 'typelib-unread') { @{ Rule = "comhijack.$r" } }
    ) {
        @(Get-GoalList @((New-Pb -Rule $Rule -Sev 'LOW'), (New-Pb -Rule 'update.no-signature-verification'))).Count | Should -Be 0
    }

    It 'comhijack.server-writable does' {
        @(Get-GoalList @((New-Pb -Rule 'comhijack.server-writable' -Ev 'loader-class=none-found'), (New-Pb -Rule 'update.no-signature-verification'))) | Should -Be 'CRITICAL Code execution in the app'
    }
}

Describe 'Records of the .NET, .local and loaded module checks that measure no plant' {

    It '<Rule> reaches nothing, whatever else is found' -ForEach @(
        foreach ($r in 'dotnethost.profiler-configured', 'dotnethost.startup-hook-configured', 'dotnethost.bundle-extract-plantable', 'dotnethost.not-evaluated', 'appdomain.env-manager',
            'appdomain.unread', 'dllredirect.dotlocal', 'dllredirect.dotlocal-unread', 'loaded.non-system-path-checked', 'loaded.network-path', 'loaded.acl-unreadable') { @{ Rule = $r } }
    ) {
        $ev = 'plant-dir=C:\Acme; loader=service:AcmeAgent:LocalSystem; loader-class=system; boundary=true'
        @(Get-GoalList @((New-Pb -Rule $Rule -Ev $ev), (New-Pb -Rule 'update.no-signature-verification'))).Count | Should -Be 0
    }
}

Describe 'A load point that is not loaded at present' {

    It 'reaches nothing although its host process is a SYSTEM process, load-state=<State>' -ForEach @(@{ State = 'off' }, @{ State = 'unsure' }) {
        $ev = "key=HKLM\x; resolved=C:\Acme\m.dll; dll-present=True; file-grants=[S-1-5-32-545 -> WriteData]; dir-grants=[]; how=replace; loaded-by=spoolsv.exe as SYSTEM; loader=service:Spooler:LocalSystem; loader-class=system; load-state=$State; attribution=path"
        @(Get-GoalList @((New-Pb -Rule 'loadpoint.writable' -Sev 'LOW' -File 'C:\Acme\m.dll' -Ev $ev))).Count | Should -Be 0
    }
}

Describe 'Aggregated rows' {

    BeforeAll {
        # Same rule, severity and confidence: one row after aggregation. Only the second one
        # crosses a boundary, and only to NetworkService.
        $script:Mix = @(
            (New-Pb -Rule 'servicedll.writable' -Sev 'MEDIUM' -Title 'Service DLL is writable by S-1-5-32-545: OffSvc' -File 'C:\Vendor\OffSvc.dll' -Ev (Get-SdEvidence -Name 'OffSvc' -Start 'disabled' -NoBoundary)),
            (New-Pb -Rule 'servicedll.writable' -Sev 'MEDIUM' -Title 'Service DLL is writable by S-1-5-32-545: NetSvc' -File 'C:\Vendor\NetSvc.dll' -Ev (Get-SdEvidence -Name 'NetSvc' -Account 'NetworkService' -Class 'service-account')))
    }

    It 'are not judged when piped in directly, and the output says so' {
        $agg = @($script:Mix | Resolve-TcpkFindings -AggregateOnly)
        $agg.Count | Should -Be 1
        $g = @($agg | Get-TcpkAttackGraph)
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' }).Count | Should -Be 0
        $np = @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' })
        $np.Count | Should -Be 1
        $np[0].Description.Contains('NOT JUDGED: aggregated row(s) (servicedll.writable)') | Should -BeTrue
    }

    It 'are named in the diagram text when another finding gave a goal' {
        $one = New-Pb -Rule 'servicebin.user-writable' -File 'C:\target\a.exe' -Ev 'item=file; image=C:\target\a.exe; loader=service:A:LocalSystem; loader-class=system; boundary=true; BUILTIN\Users -> WriteData'
        $g = @(@($script:Mix | Resolve-TcpkFindings -AggregateOnly) + @($one) | Get-TcpkAttackGraph)
        $r = @($g | Where-Object { $_.RuleId -eq 'attackgraph.render' })
        $r.Count | Should -Be 1
        $r[0].Description.Contains('NOT JUDGED: aggregated row(s) (servicedll.writable)') | Should -BeTrue
        # The GUI cuts the diagram out with this pattern; the note has to stay outside it.
        $m = [regex]::Match($r[0].Description, '(?s)```mermaid\r?\n(.+?)\r?\n```')
        $m.Success | Should -BeTrue
        $m.Groups[1].Value.Contains('NOT JUDGED') | Should -BeFalse
    }

    It 'are expanded from the audit folder, each member with its own tokens' {
        $rt = Invoke-PbRoundTrip -Findings $script:Mix -Dir (Join-Path $TestDrive 'mix')
        $rt.Agg.Count | Should -Be 1
        $rt.Findings.Count | Should -Be 2
        $g = @($rt.Findings | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g.Count | Should -Be 1 -Because 'the LocalSystem account of the disabled service must not meet the boundary of the other one'
        $g[0].Title | Should -BeLike '*to a service account'
        $g[0].Evidence.Contains('NetSvc.dll') | Should -BeTrue
        $g[0].Evidence.Contains('OffSvc') | Should -BeFalse
    }

    It 'keep the real boundary when the row holds only HIGH findings' {
        $fs = @('A', 'B' | ForEach-Object { New-Pb -Rule 'servicedll.writable' -Title "Service DLL is writable by S-1-5-32-545: $_" -File "C:\Vendor\$_.dll" -Ev (Get-SdEvidence -Name $_) })
        $rt = Invoke-PbRoundTrip -Findings $fs -Dir (Join-Path $TestDrive 'high')
        $rt.Agg.Count | Should -Be 1
        @(Get-GoalList $rt.Findings) | Should -Contain $script:SysGoal
    }

    It 'give no goal from an audit folder without findings-full.json' {
        $rt = Invoke-PbRoundTrip -Findings $script:Mix -Dir (Join-Path $TestDrive 'nofull') -NoFull
        $rt.Findings.Count | Should -Be 1
        $g = @($rt.Findings | Get-TcpkAttackGraph)
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' }).Count | Should -Be 0
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' })[0].Description.Contains('NOT JUDGED') | Should -BeTrue
    }

    It 'recover a SYSTEM service hidden behind one with the same folder name' {
        # The Title detail is the folder name, so both findings get the label 'bin' and the
        # aggregator keeps only the first one.
        $mk = { param($dir, $svc, $acct, $cls)
            New-Pb -Rule 'servicebin.user-writable' -Title "Service '$svc' runs from a directory a standard user can add files to: bin" -File "C:\target\$dir\bin" `
                -Ev "item=dir; image=C:\target\$dir\bin\a.exe; loader=service:${svc}:$acct; loader-class=$cls; loader-host=services:evaluated,tasks:evaluated; plant-dir=C:\target\$dir\bin; boundary=true; BUILTIN\Users -> WriteData/AddFile" }
        $rt = Invoke-PbRoundTrip -Dir (Join-Path $TestDrive 'label') -Findings @((& $mk 'x86' 'AcmeNet' 'NetworkService' 'service-account'), (& $mk 'x64' 'AcmeSys' 'LocalSystem' 'system'))
        $rt.Agg.Count | Should -Be 1
        $goals = @(Get-GoalList $rt.Findings)
        $goals | Should -Contain $script:SysGoal
        $goals | Should -Contain $script:SvcGoal
    }

    It 'of service.weak-dacl still count: every member says the same' {
        $agg = @(@('A', 'B' | ForEach-Object { New-Pb -Rule 'service.weak-dacl' -Title "Service '$_' grants control-class access to non-admin" -File $_ -Ev 'x' }) | Resolve-TcpkFindings -AggregateOnly)
        $agg.Count | Should -Be 1
        $goals = @(Get-GoalList $agg)
        $goals.Count | Should -Be 1
        $goals[0] | Should -BeExactly $script:SysGoal
    }
}

# Invoke-TcpkAudit returns aggregated rows, so this is what a pipe from it gives.
Describe 'Audit output on the pipeline and from the audit folder' {

    BeforeAll {
        $script:Cases = @{
            'two LocalSystem ServiceDlls' = @('A', 'B' | ForEach-Object { New-Pb -Rule 'servicedll.writable' -Title "Service DLL is writable by S-1-5-32-545: $_" -File "C:\Vendor\$_.dll" -Ev (Get-SdEvidence -Name $_) })
            'two LocalSystem service images' = @((New-SvcBin 'one' 'LocalSystem' 'system'), (New-SvcBin 'two' 'LocalSystem' 'system'))
            'two NetworkService services' = @((New-SvcImage 'one'), (New-SvcBin 'one'), (New-SvcImage 'two'), (New-SvcBin 'two'))
            'a print monitor and a print processor' = @((New-LoadPoint 'print-monitor' 'mon.dll' 'spoolsv.exe as SYSTEM'), (New-LoadPoint 'print-processor' 'proc.dll' 'spoolsv.exe as SYSTEM'))
            'one DLL as shell extension and print monitor' = @((New-LoadPoint 'shell-context-menu' 'acme.dll' 'explorer.exe, as the logged-on user'), (New-LoadPoint 'print-monitor' 'acme.dll' 'spoolsv.exe as SYSTEM'))
            'an unquoted path, its prefix directory and one more writable item' = @((New-Pb -Rule 'service.unquoted-path' -Title 'Unquoted service path: S' -File 'S' -Ev 'C:\Acme\My Agent\svc.exe'), (New-WDir 'C:\Acme'), (New-WDir 'C:\Acme\data'))
        }
    }

    It '<Name>: the pipe gives <Pipe>, the folder <Folder>' -ForEach @(
        @{ Name = 'two LocalSystem ServiceDlls'; Pipe = 'HIGH Local privilege escalation to a service account'; Note = 'servicedll.writable'; Folder = 'CRITICAL Local privilege escalation to SYSTEM' }
        @{ Name = 'two LocalSystem service images'; Pipe = 'HIGH Local privilege escalation to a service account'; Note = 'servicebin.user-writable'; Folder = 'CRITICAL Local privilege escalation to SYSTEM' }
        @{ Name = 'two NetworkService services'; Pipe = 'HIGH Local privilege escalation to a service account'; Note = 'servicebin.user-writable'; Folder = 'HIGH Local privilege escalation to a service account' }
        @{ Name = 'a print monitor and a print processor'; Pipe = ''; Note = 'loadpoint.writable'; Folder = 'CRITICAL Local privilege escalation to SYSTEM' }
        @{ Name = 'one DLL as shell extension and print monitor'; Pipe = ''; Note = ''; Folder = 'CRITICAL Local privilege escalation to SYSTEM' }
        @{ Name = 'an unquoted path, its prefix directory and one more writable item'; Pipe = ''; Note = 'install-dir.user-writable'; Folder = 'HIGH Local privilege escalation to a service account' }
    ) {
        $dir = Join-Path $TestDrive ($Name -replace '\W', '_')
        $rt = Invoke-PbRoundTrip -Findings $script:Cases[$Name] -Dir $dir
        $g = @($rt.Agg | Get-TcpkAttackGraph)
        (@(Get-GoalList $rt.Agg) -join ' + ') | Should -BeExactly $Pipe
        # No result from the pipe without the way to the full one, also where the aggregator
        # kept one of two findings and left no trace of the other.
        $last = @($g | Where-Object { @('attackgraph.render', 'attackgraph.no-path') -contains "$($_.RuleId)" })
        $last.Count | Should -Be 1
        $last[0].Description.Contains('Get-TcpkAttackGraph -OutDir') | Should -BeTrue
        if ($Note) { @(Get-NoteList $g | Where-Object { $_ -match 'aggregated row' -and $_.Contains($Note) }).Count | Should -Be 1 }

        $f = @(Get-TcpkAttackGraph -OutDir $dir)
        (@($f | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' } | ForEach-Object { "$($_.Severity) $("$($_.Title)" -replace '^Attack path reaches: ', '')" }) -join ' + ') | Should -BeExactly $Folder
        @(Get-NoteList $f).Count | Should -Be 0
        @($f | Where-Object { "$($_.Description)".Contains('-OutDir') }).Count | Should -Be 0 -Because 'the folder was read'
    }

    It 'claims no more than a service account for a row of service findings, and nothing for a lead' {
        $row = @($script:Cases['two LocalSystem ServiceDlls'] | Resolve-TcpkFindings -AggregateOnly)
        $g = @($row | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.reachable-goal' })
        $g[0].Evidence.Contains('aggregated row: each is a service account or LocalSystem') | Should -BeTrue
        foreach ($c in @(@('HIGH', 'Inferred'), @('MEDIUM', 'Confirmed'))) {
            $lead = @('A', 'B' | ForEach-Object { New-Pb -Rule 'servicedll.writable' -Sev $c[0] -Conf $c[1] -Title "Service DLL is writable by S-1-5-32-545: $_" -File "C:\Vendor\$_.dll" -Ev (Get-SdEvidence -Name $_ -NoBoundary) })
            @(Get-GoalList @($lead | Resolve-TcpkFindings -AggregateOnly)).Count | Should -Be 0
        }
    }

    It 'does not mention aggregated directories when nothing is joined with them' {
        $agg = @(@((New-WDir 'C:\Acme'), (New-WDir 'C:\Acme\data')) | Resolve-TcpkFindings -AggregateOnly)
        $agg.Count | Should -Be 1
        @(Get-NoteList @($agg | Get-TcpkAttackGraph)).Count | Should -Be 0
    }

    It 'mentions them when a SYSTEM process could run from one' {
        $agg = @(@((New-WDir 'C:\Acme'), (New-WDir 'C:\Acme\data')) | Resolve-TcpkFindings -AggregateOnly)
        $run = New-Pb -Rule 'process.running-as-system' -Sev 'INFO' -Title 'a.exe runs as SYSTEM' -File 'a.exe (PID 100)' -Subject 'C:\Acme\a.exe'
        @(Get-NoteList @(@($agg) + @($run) | Get-TcpkAttackGraph) | Where-Object { $_.Contains('install-dir.user-writable') }).Count | Should -Be 1
    }

    It 'fails when the folder holds no findings.json' {
        { Get-TcpkAttackGraph -OutDir (Join-Path $TestDrive 'nowhere') } | Should -Throw '*findings.json*'
    }

    It 'keeps the note for a folder without findings-full.json' {
        $dir = Join-Path $TestDrive 'old-audit'
        $null = Invoke-PbRoundTrip -Findings $script:Cases['a print monitor and a print processor'] -Dir $dir -NoFull
        $n = @(Get-NoteList @(Get-TcpkAttackGraph -OutDir $dir))
        $n.Count | Should -Be 1
        $n[0] | Should -BeLike '*(loadpoint.writable)*run the audit again*'
    }

    It 'warns about rows of findings.json it cannot read' {
        $dir = Join-Path $TestDrive 'bad-row'
        $null = New-Item -ItemType Directory -Path $dir
        Set-Content -LiteralPath (Join-Path $dir 'findings.json') -Encoding UTF8 -Value '[{"Module":"os","RuleId":"a.b","Severity":"HUGE","Confidence":"Confirmed","Title":"t"},{"Module":"os","RuleId":"a.c","Severity":"LOW","Confidence":"Confirmed","Title":"t"}]'
        $w = $null
        $g = @(Get-TcpkAttackGraph -OutDir $dir -WarningVariable w -WarningAction SilentlyContinue)
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.no-path' }).Count | Should -Be 1
        "$w" | Should -BeLike '*1 of 2 row(s)*'
    }

    It 'warns when findings.json cannot be parsed' {
        $dir = Join-Path $TestDrive 'broken'
        $null = New-Item -ItemType Directory -Path $dir
        Set-Content -LiteralPath (Join-Path $dir 'findings.json') -Encoding UTF8 -Value '[{"RuleId":'
        $w = $null
        $null = @(Get-TcpkAttackGraph -OutDir $dir -WarningVariable w -WarningAction SilentlyContinue)
        "$w" | Should -BeLike '*no finding could be read*'
    }

    It 'the agent passes the notes on, with and without a goal' {
        $one = New-SvcBin 'sys' 'LocalSystem' 'system'
        foreach ($c in @(@{ D = 'agent-none'; F = @((New-SvcImage 'net')); NoPath = $true }, @{ D = 'agent-goal'; F = @((New-SvcImage 'net'), $one); NoPath = $false })) {
            $dir = Join-Path $TestDrive $c.D
            $null = Invoke-PbRoundTrip -Findings $c.F -Dir $dir
            $r = InModuleScope TCPK -Parameters @{ d = $dir } { param($d) Get-TcpkAgentAttackGraph -State @{ Jobs = @{ j = @{ OutDir = $d; Result = 1 } } } -JobId 'j' }
            $r.noPath | Should -Be $c.NoPath
            @($r.notes).Count | Should -Be 1
            $r.notes[0] | Should -BeLike 'NOT JUDGED: service.writable-binary C:\Acme\net\net.exe.*'
        }
    }
}

Describe 'A goal with one recipe needs every category of it' {

    # @(@('a', 'b')) is the flat list 'a', 'b' in PowerShell, so each category was a recipe of its
    # own and a single confirmed endpoint gave "Access another user's data".
    It 'gives no data goal for <_> alone' -ForEach @('intercept.endpoint-confirmed', 'jwt.none-accepted') {
        @(Get-GoalList @((New-Pb -Rule $_ -File 'https://api.acme.test/v1')) | Where-Object { $_ -match 'data' }).Count | Should -Be 0
    }

    It 'gives the data goal for both together' {
        @(Get-GoalList @((New-Pb -Rule 'intercept.endpoint-confirmed' -Sev 'INFO'), (New-Pb -Rule 'jwt.none-accepted'))) | Should -Contain "HIGH Access another user's data"
    }

    It 'gives the data goal for a proven IDOR alone: it is that access, over the network' {
        $f = New-Pb -Rule 'idor.horizontal' -Conf 'Confirmed (exploit)' -File '' -Title "Horizontal IDOR: A reads B's object (path:id 1 -> 2)"
        $goals = @(Get-GoalList @($f))
        $goals.Count | Should -Be 1
        $goals[0] | Should -BeExactly "HIGH Access another user's data"
        $d = "$(@(@($f) | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.render' })[0].Description)"
        $d.Contains('-->|network|') | Should -BeTrue
        $d.Contains('-->|local|') | Should -BeFalse
    }
}

Describe 'A record that nothing was bypassed is not an auth bypass' {

    It '<Rule> (INFO) and an endpoint give no goal' -ForEach @(
        @{ Rule = 'jwt.no-forgery-accepted'; Conf = 'Inferred' }
        @{ Rule = 'flagflip.no-match'; Conf = 'Confirmed' }
        @{ Rule = 'flagflip.open-denied'; Conf = 'Skipped' }
        @{ Rule = 'guiunlock.summary'; Conf = 'Confirmed' }
    ) {
        @(Get-GoalList @((New-Pb -Rule $Rule -Sev 'INFO' -Conf $Conf), (New-Pb -Rule 'backend.endpoint' -Sev 'INFO'))).Count | Should -Be 0
    }

    It '<Rule> at <Sev> and an endpoint still give both goals' -ForEach @(
        @{ Rule = 'jwt.alg-none-accepted'; Sev = 'CRITICAL' }
        @{ Rule = 'flagflip.applied'; Sev = 'HIGH' }
        @{ Rule = 'guiunlock.readonly-field'; Sev = 'LOW' }
    ) {
        $goals = @(Get-GoalList @((New-Pb -Rule $Rule -Sev $Sev), (New-Pb -Rule 'backend.endpoint' -Sev 'INFO')))
        $goals | Should -Contain 'HIGH Credential / session theft'
        $goals | Should -Contain "HIGH Access another user's data"
    }
}

Describe 'Rules of the native load, MSI repair and P/Invoke checks' {

    BeforeAll {
        $script:Bev = 'loader=service:AcmeAgent:LocalSystem; loader-class=system; plant-dir=C:\Acme; boundary=true'
    }

    It '<_> with a measured boundary reaches SYSTEM' -ForEach @('msi.repair-elevated-writable-binary', 'msi.repair-workdir-plant', 'pinvoke.dynamic-load-path-writable') {
        @(Get-GoalList @(New-Pb -Rule $_ -Ev $script:Bev)) | Should -Be $script:SysGoal
        @(Get-GoalList @(New-Pb -Rule $_ -Ev 'loader=none-found; loader-class=none-found; plant-dir=C:\Acme')).Count | Should -Be 0
    }

    It '<_> with a measured boundary is a DLL plant that reaches a privileged loader' -ForEach @('pinvoke.bare-name', 'pinvoke.dynamic-load-bare-name') {
        $g = @(@(New-Pb -Rule $_ -File 'C:\Acme\App.dll' -Subject 'C:\Acme\App.dll|acme.dll' -Ev $script:Bev) | Get-TcpkAttackGraph)
        @($g | Where-Object { $_.RuleId -eq 'attackgraph.dll-plant-privileged-loader' }).Count | Should -Be 1
        $g = @(@(New-Pb -Rule $_ -File 'C:\Acme\App.dll' -Subject 'C:\Acme\App.dll|acme.dll' -Ev 'loader=none-found; loader-class=none-found') | Get-TcpkAttackGraph)
        @($g | Where-Object { $_.RuleId -like 'attackgraph.dll-plant-*' }).Count | Should -Be 0
    }
}

Describe 'Writable folder rows that the folder checks graded LOW or INFO' {

    It '<Rule> at <Sev> does not complete a path with an unsigned update' -ForEach @(
        foreach ($r in 'install-dir.user-writable', 'acl.user-writable', 'acl.programdata-user-writable') { foreach ($v in 'LOW', 'INFO') { @{ Rule = $r; Sev = $v } } }
    ) {
        $row = New-Pb -Rule $Rule -Sev $Sev -File 'C:\ProgramData\Acme\logs' -Ev 'item=dir; role=data'
        @(Get-GoalList @($row, (New-Pb -Rule 'update.no-signature-verification'))).Count | Should -Be 0
        $chains = @(@($row, (New-Pb -Rule 'update.no-signature-verification')) | Get-TcpkExploitChains)
        @($chains | Where-Object { $_.RuleId -eq 'chain.unsigned-update-writable' }).Count | Should -Be 0
    }

    It '<Rule> at <Sev> still does' -ForEach @(@{ Rule = 'install-dir.user-writable'; Sev = 'HIGH' }, @{ Rule = 'acl.user-writable'; Sev = 'MEDIUM' }) {
        $row = New-Pb -Rule $Rule -Sev $Sev -File 'C:\Acme' -Ev 'item=dir; role=library'
        @(Get-GoalList @($row, (New-Pb -Rule 'update.no-signature-verification'))) | Should -Be 'CRITICAL Code execution in the app'
        $chains = @(@($row, (New-Pb -Rule 'update.no-signature-verification')) | Get-TcpkExploitChains)
        @($chains | Where-Object { $_.RuleId -eq 'chain.unsigned-update-writable' }).Count | Should -Be 1
    }

    It 'a LOW row is not joined with a process seen running as SYSTEM from that folder' {
        $proc = New-Pb -Rule 'process.running-as-system' -Title 'acme.exe runs as SYSTEM' -File 'C:\Acme\acme.exe' -Subject 'C:\Acme\acme.exe'
        $low = New-Pb -Rule 'acl.user-writable' -Sev 'LOW' -File 'C:\Acme' -Ev 'item=dir'
        @(@($proc, $low) | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.privileged-writable-image' }).Count | Should -Be 0
        $high = New-Pb -Rule 'acl.user-writable' -Sev 'HIGH' -File 'C:\Acme' -Ev 'item=dir'
        @(@($proc, $high) | Get-TcpkAttackGraph | Where-Object { $_.RuleId -eq 'attackgraph.privileged-writable-image' }).Count | Should -Be 1
    }
}

Describe 'Rules of the WebView2, OpenSSL and managed load checks' {

    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Recon/Get-TcpkAttackGraph.ps1'))
        $script:Cats = @([regex]::Matches($src, "@\{ Id = '([^']+)'; Role = [^\r\n]*? Rx = '([^\r\n]+)' \}") | ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Rx = $_.Groups[2].Value } })
        function Get-Part([string]$Rule) { @($script:Cats | Where-Object { $Rule -match $_.Rx } | ForEach-Object { $_.Id }) -join ',' }
    }

    It '<_> is a writable load folder and, with a measured boundary, a privileged binary' -ForEach @('wv2.fixed-version-writable', 'wv2.runtime-redirect-plantable', 'dllsearch.openssl-conf-plantable', 'dllload.managed-path-plantable', 'dllload.plugin-dir-plantable') {
        Get-Part $_ | Should -Be 'prim.privbin,prim.loaddir'
        @(Get-GoalList @(New-Pb -Rule $_ -Ev 'loader=service:AcmeAgent:LocalSystem; loader-class=system; plant-dir=C:\Acme; boundary=true')) | Should -Contain $script:SysGoal
        @(Get-GoalList @((New-Pb -Rule $_ -Sev 'MEDIUM' -Ev 'loader=none-found; loader-class=none-found'), (New-Pb -Rule 'update.no-signature-verification'))) | Should -Be 'CRITICAL Code execution in the app'
    }

    It '<_> at LOW does not complete a path with an unsigned update' -ForEach @('wv2.fixed-version-writable', 'dllsearch.openssl-conf-plantable', 'dllload.plugin-dir-plantable') {
        @(Get-GoalList @((New-Pb -Rule $_ -Sev 'LOW' -Ev 'loader=none-found; loader-class=none-found'), (New-Pb -Rule 'update.no-signature-verification'))).Count | Should -Be 0
    }

    It 'an INFO inventory of reflection loads is not a code execution sink' {
        @(Get-GoalList @((New-Pb -Rule 'reflection.dynamic-load' -Sev 'INFO' -Conf 'Inferred'), (New-Pb -Rule 'webview2.add-host-object'))).Count | Should -Be 0
    }
}

Describe 'Rules of the security and system provider and Python load path checks' {

    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public/Recon/Get-TcpkAttackGraph.ps1'))
        $script:Cats = @([regex]::Matches($src, "@\{ Id = '([^']+)'; Role = [^\r\n]*? Rx = '([^\r\n]+)' \}") | ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Rx = $_.Groups[2].Value } })
        function Get-Part([string]$Rule) { @($script:Cats | Where-Object { $Rule -match $_.Rx } | ForEach-Object { $_.Id }) -join ',' }
        $script:Bev = 'loader=process:lsass.exe:LocalSystem; loader-class=system; boundary=true'
    }

    It '<_> is a writable privileged binary, and reaches SYSTEM only with a measured boundary' -ForEach @('loadpoint.amsi-provider-writable', 'loadpoint.network-provider-writable', 'loadpoint.perf-library-writable', 'loadpoint.gp-cse-writable') {
        Get-Part $_ | Should -Be 'prim.privbin'
        @(Get-GoalList @(New-Pb -Rule $_ -Ev $script:Bev)) | Should -Be $script:SysGoal
        # What the provider checks write for a lead: Inferred, no boundary.
        @(Get-GoalList @(New-Pb -Rule $_ -Conf 'Inferred' -Ev 'loader=process:lsass.exe:LocalSystem; loader-class=system')).Count | Should -Be 0
        @(Get-GoalList @(New-Pb -Rule $_ -Ev 'loader=none-found; loader-class=none-found')).Count | Should -Be 0
    }

    It 'dllsearch.python-path-plantable is a writable load folder and, with a measured boundary, a privileged binary' {
        $r = 'dllsearch.python-path-plantable'
        Get-Part $r | Should -Be 'prim.privbin,prim.loaddir'
        @(Get-GoalList @(New-Pb -Rule $r -Ev 'loader=service:AcmeAgent:LocalSystem; loader-class=system; boundary=true')) | Should -Contain $script:SysGoal
        @(Get-GoalList @(New-Pb -Rule $r -Conf 'Inferred' -Ev 'loader=service:AcmeAgent:LocalSystem; loader-class=system')) | Should -Not -Contain $script:SysGoal
        @(Get-GoalList @((New-Pb -Rule $r -Sev 'MEDIUM' -Ev 'loader=none-found; loader-class=none-found'), (New-Pb -Rule 'update.no-signature-verification'))) | Should -Be 'CRITICAL Code execution in the app'
        @(Get-GoalList @((New-Pb -Rule $r -Sev 'INFO' -Ev 'loader=none-found; loader-class=none-found'), (New-Pb -Rule 'update.no-signature-verification'))).Count | Should -Be 0
    }
}

Describe 'Rules of the PowerShell module path check' {

    It '<_> reaches SYSTEM only when Confirmed with a measured boundary' -ForEach @('pwsh.module-path-plant', 'pwsh.module-file-replaceable') {
        @(Get-GoalList @(New-Pb -Rule $_ -Ev 'loader=task:\Acme\Sync:LocalSystem; loader-class=system; plant-dir=C:\AcmeModules; boundary=true')) | Should -Be $script:SysGoal
        # What the check writes for a lead: Inferred and no boundary.
        @(Get-GoalList @(New-Pb -Rule $_ -Conf 'Inferred' -Ev 'loader=task:\Acme\Sync:LocalSystem; loader-class=system; plant-dir=C:\AcmeModules')).Count | Should -Be 0
        @(Get-NoteList @(@(New-Pb -Rule $_ -Conf 'Inferred' -Ev 'loader=task:\Acme\Sync:LocalSystem; loader-class=system; plant-dir=C:\AcmeModules') | Get-TcpkAttackGraph)).Count | Should -Be 0
    }
}
