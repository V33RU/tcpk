# MITRE ATT&CK technique mapping for TCPK rule IDs.
# Pure lookup -- computed at report time from a finding's RuleId (like CVSS band),
# so the [TcpkFinding] class is unchanged. First matching prefix wins extra
# techniques; multiple entries can match and are unioned.

# Ordered list: each entry maps a RuleId regex to one or more "Tid Name" strings.
$script:TcpkAttackMap = @(
    @{ rx = '^(dllsearch|pe-imports|proxydll|sxs|apppaths|ifeo|shimcache)';            tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^(unquoted|servicepermissions|servicebin|taskbin)';                        tech = @('T1543.003 Windows Service','T1574.009 Unquoted Path') }
    # 'servicepermissions' above is the name of the check; its rules are service.*.
    @{ rx = '^service\.(weak-dacl|writable-binary|acl-unreadable)$';                     tech = @('T1543.003 Windows Service') }
    @{ rx = '^service\.writable-binary$';                                               tech = @('T1574.010 Services File Permissions Weakness') }
    # The writable-directory family had NO entry in this table at all, so install-dir.user-writable
    # (HIGH) and acl.user-writable rendered with no technique. A non-admin-writable install or
    # ProgramData directory is a plant location: it is the enabling condition for hijacking the
    # next load, which is why this maps to T1574 rather than to a permissions-modification
    # technique -- the weak ACL is what the vendor shipped, not something the attacker changed.
    @{ rx = '^(install-dir|acl|folderacl|programdata)\.';                               tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^scheduled-?task\.user-writable';                                          tech = @('T1053.005 Scheduled Task') }
    @{ rx = '^(autostart|run-key)';                                                     tech = @('T1547.001 Registry Run Keys') }
    @{ rx = '^scheduledtask|autostart.scheduled';                                       tech = @('T1053.005 Scheduled Task') }
    @{ rx = '^wmipersistence';                                                          tech = @('T1546.003 WMI Event Subscription') }
    @{ rx = '^(secrets|entropy|appconfigsecrets|plaintext|keymaterial)';                tech = @('T1552.001 Credentials In Files') }
    @{ rx = '^crypto\.';                                                                tech = @('T1552.001 Credentials In Files','T1600 Weaken Encryption') }
    @{ rx = '^jwt\.';                                                                   tech = @('T1552.001 Credentials In Files','T1528 Steal Application Access Token') }
    @{ rx = '^(dpapiblobs|tokencaches|webviewcreds|localdb)';                           tech = @('T1555 Credentials from Password Stores') }
    @{ rx = '^credentialmanager';                                                       tech = @('T1555.004 Windows Credential Manager') }
    @{ rx = '^(registryvalues|registry).*(secret|value)';                              tech = @('T1552.002 Credentials in Registry') }
    @{ rx = '^truststore';                                                              tech = @('T1553.004 Install Root Certificate') }
    @{ rx = '^avexclusion';                                                             tech = @('T1562.001 Disable or Modify Tools') }
    @{ rx = '^debugflags';                                                              tech = @('T1562 Impair Defenses','T1211 Exploitation for Defense Evasion') }
    @{ rx = '^firewall';                                                                tech = @('T1562.004 Disable or Modify System Firewall') }
    @{ rx = '^process\.dacl|antiinjection';                                             tech = @('T1055 Process Injection') }
    @{ rx = '^(packer|obfusc)';                                                         tech = @('T1027.002 Software Packing') }
    @{ rx = '^(antidebug|timing|selfintegrity)';                                        tech = @('T1622 Debugger Evasion','T1497 Virtualization/Sandbox Evasion') }
    # tls-?bypass, not tlsbypass: Test-TcpkTlsBypass emits 'tls-bypass.*' with a hyphen, so the
    # unhyphenated spelling never matched and the CRITICAL cert-callback-accepts-all finding
    # rendered with no ATT&CK technique at all. Both spellings accepted.
    @{ rx = '^(tls-?bypass|tlspinning|tlsprotocols|insecureschemes|crlocsp|selfhost)|^electron\.cert';    tech = @('T1557 Adversary-in-the-Middle','T1040 Network Sniffing') }
    @{ rx = '^uac';                                                                     tech = @('T1548.002 Bypass User Account Control') }
    @{ rx = '^callsites';                                                               tech = @('T1059 Command and Scripting Interpreter') }
    @{ rx = '^(updateflow|poisonedupdate|cve\.)';                                       tech = @('T1195.002 Compromise Software Supply Chain') }
    @{ rx = '^appdomain\.';                                                              tech = @('T1574.014 AppDomainManager') }
    @{ rx = '^dotnet\.(codebase-remote|probing-path-escape|devpath-probing|config-unread)$'; tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^pe\.(native-aot|il-stripped)';                                             tech = @('T1027 Obfuscated Files or Information') }
    @{ rx = '^electron\.(wdac-bypass)';                                                  tech = @('T1218 System Binary Proxy Execution','T1574 Hijack Execution Flow') }
    @{ rx = '^electron\.(squirrel-updater|updater-sig-bypass|update-http)';              tech = @('T1195.002 Compromise Software Supply Chain') }
    @{ rx = '^clickonce\.';                                                              tech = @('T1195.002 Compromise Software Supply Chain','T1204.001 Malicious Link') }
    @{ rx = '^msix\.psf';                                                                tech = @('T1059.001 PowerShell','T1546 Event Triggered Execution') }
    @{ rx = '^dllsearch\.(phantom-dll|delayload-phantom|sideload)';                      tech = @('T1574.001 DLL','T1574.002 DLL Side-Loading') }
    @{ rx = '^dllredirect\.';                                                           tech = @('T1574.001 DLL') }
    @{ rx = '^dllsearch\.(cwd-plant|task-cwd-writable|document-dir-plant)$';             tech = @('T1574.001 DLL') }
    @{ rx = '^dllsearch\.openssl-(conf|modules)-plantable$';                            tech = @('T1574.001 DLL') }
    @{ rx = '^dllsearch\.(python-path|pyinstaller-extract)-plantable$';                 tech = @('T1574.001 DLL') }
    @{ rx = '^(pwsh\.module-(path-plant|file-replaceable)|dllconfig\.(path-plantable|assemblyfile-writable)|interp\.native-path-plant)$'; tech = @('T1574 Hijack Execution Flow','T1574.001 DLL') }
    @{ rx = '^dllload\.';                                                              tech = @('T1574 Hijack Execution Flow','T1574.001 DLL') }
    @{ rx = '^com\.appid\.';                                                            tech = @('T1559.001 Inter-Process Communication: Component Object Model') }
    @{ rx = '^comhijack\.';                                                              tech = @('T1546.015 Component Object Model Hijacking') }
    @{ rx = '^comhost\.(wmi-provider|complus|snapin)-plantable$';                        tech = @('T1574.001 DLL') }
    @{ rx = '^comhost\.';                                                                tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^(service\.(dllarg-plantable|env-path-plant|startdir-plant)|scheduled-task\.dll-target-plantable|app-paths\.path-plant|logon\.startin-plant)$'; tech = @('T1574.001 DLL') }
    @{ rx = '^logon\.target-plantable$';                                                 tech = @('T1547.001 Registry Run Keys / Startup Folder','T1574 Hijack Execution Flow') }
    @{ rx = '^(service\.(wrapper-config-writable|payload-not-evaluated)|scheduled-task\.dll-not-evaluated|app-paths\.(entry|not-evaluated)|logon\.not-evaluated)$'; tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^msi\.(custom-action-dll-phantom|repair-workdir-plant)$';                   tech = @('T1574.001 DLL') }
    @{ rx = '^msi\.repair-(elevated-writable-binary|source-writable)$';                  tech = @('T1574.005 Executable Installer File Permissions Weakness') }
    @{ rx = '^msi\.(custom-action\.system-elevation|repair-action-property)$';           tech = @('T1068 Exploitation for Privilege Escalation') }
    @{ rx = '^msi\.(custom-action\.(system-list|not-evaluated)|repair-not-evaluated)$';  tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^wer\.';                                                                    tech = @('T1005 Data from Local System') }
    @{ rx = '^crashreporter\.';                                                          tech = @('T1005 Data from Local System') }
    @{ rx = '^dotnethost\.profiler-configured';                                          tech = @('T1574.012 Hijack Execution Flow: COR_PROFILER') }
    @{ rx = '^dotnethost\.(runtimeconfig-writable|probing-path-writable|deps-writable|bundle-extract-writable)'; tech = @('T1574.001 DLL') }
    @{ rx = '^dotnethost\.profiler-plantable';                                           tech = @('T1574.012 Hijack Execution Flow: COR_PROFILER') }
    @{ rx = '^dotnethost\.(startup-hook-plantable|runtime-root-plantable|bundle-extract-plantable|probing-path-configured)'; tech = @('T1574.001 DLL') }
    @{ rx = '^dotnethost\.';                                                             tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^scan\.incomplete-coverage';                                                tech = @('T1083 File and Directory Discovery') }
    @{ rx = '^electron\.v8-bytecode';                                                    tech = @('T1027 Obfuscated Files or Information') }
    @{ rx = '^memregion\.(rwx|private-exec)';                                            tech = @('T1055 Process Injection','T1620 Reflective Code Loading') }
    @{ rx = '^memregion\.';                                                              tech = @('T1055 Process Injection') }
    @{ rx = '^thread\.dacl-hijackable';                                                  tech = @('T1055.003 Thread Execution Hijacking') }
    @{ rx = '^token\.dacl-weak';                                                         tech = @('T1134.001 Token Impersonation/Theft') }
    @{ rx = '^(thread|token)\.';                                                         tech = @('T1068 Exploitation for Privilege Escalation') }
    @{ rx = '^virtualization\.';                                                         tech = @('T1548.002 Bypass User Account Control') }
    @{ rx = '^handle\.dacl-weak';                                                        tech = @('T1499 Endpoint Denial of Service','T1068 Exploitation for Privilege Escalation') }
    @{ rx = '^handle\.';                                                                 tech = @('T1057 Process Discovery') }
    # thread.unbacked-start is injection EVIDENCE, so it maps to the injection techniques
    # rather than inheriting the generic T1068 from the '^(thread|token)\.' line above.
    # Both lines match and the results are unioned, which is the intended behaviour here.
    @{ rx = '^thread\.unbacked-start';                                                   tech = @('T1055 Process Injection','T1055.001 Dynamic-link Library Injection','T1620 Reflective Code Loading') }
    @{ rx = '^servicedll\.key-writable';                                                 tech = @('T1574.011 Services Registry Permissions Weakness') }
    @{ rx = '^servicedll\.writable';                                                     tech = @('T1574.001 DLL','T1543.003 Windows Service') }
    @{ rx = '^servicedll\.missing-plantable';                                            tech = @('T1574.001 DLL','T1543.003 Windows Service') }
    @{ rx = '^servicedll\.';                                                             tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^appinit\.';                                                                tech = @('T1546.010 AppInit DLLs') }
    @{ rx = '^appcert\.';                                                                tech = @('T1546.009 AppCert DLLs') }
    @{ rx = '^installer\.(plantable-import|searchorder-import)';                        tech = @('T1574.001 DLL','T1574.002 DLL Side-Loading') }
    @{ rx = '^installer\.dynamic-load-name$';                                           tech = @('T1574.001 DLL') }
    @{ rx = '^installer\.uninstall-string-(hijack|unquoted)$';                          tech = @('T1574.009 Unquoted Path') }
    @{ rx = '^installer\.uninstall-(image|dll)-writable$';                             tech = @('T1574.005 Executable Installer File Permissions Weakness') }
    @{ rx = '^installer\.';                                                             tech = @('T1574 Hijack Execution Flow') }
    # loaded.* and gui.* were never registered at all, so every finding in both families
    # rendered with no technique and a default CVSS. The $ anchor on non-system-path keeps
    # the coverage record (-checked) from inheriting the hijack technique.
    @{ rx = '^loaded\.non-system-path$';                                                 tech = @('T1574.001 DLL') }
    # ETW window rules (Invoke-TcpkActivityTrace). A probe answered NAME NOT FOUND in a plantable
    # directory is a search-order plant; a privileged write in a directory others control is the
    # precondition of a link redirection. Coverage records get no technique.
    @{ rx = '^dll-search\.name-not-found$';                                             tech = @('T1574.001 DLL') }
    @{ rx = '^redirect\.privileged-write-user-dir$';                                    tech = @('T1068 Exploitation for Privilege Escalation') }
    # budget-exhausted is a COVERAGE record ("we did not finish verifying"), not an attack.
    # These rx entries union rather than first-match-win, so the exclusion has to live in the
    # broad pattern itself -- otherwise "we ran out of time" renders as a hijack technique.
    @{ rx = '^loaded\.(?!budget-exhausted)';                                             tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^driver\.(?!budget-exhausted)';                                             tech = @('T1068 Exploitation for Privilege Escalation') }
    @{ rx = '^gui\.';                                                                   tech = @('T1548 Abuse Elevation Control Mechanism') }
    @{ rx = '^strings\.';                                                               tech = @('T1083 File and Directory Discovery') }
    @{ rx = '^jni\.';                                                                    tech = @('T1574.001 DLL','T1129 Shared Modules') }
    @{ rx = '^loadpoint\.';                                                              tech = @('T1546 Event Triggered Execution','T1574 Hijack Execution Flow') }
    @{ rx = '^loadpoint\.(sip|trust)-provider';                                       tech = @('T1553.003 SIP and Trust Provider Hijacking') }
    @{ rx = '^loadpoint\.network-provider';                                            tech = @('T1556.008 Network Provider DLL') }
    @{ rx = '^shim\.';                                                                   tech = @('T1546.011 Application Shimming') }
    @{ rx = '^path\.writable';                                                           tech = @('T1574.007 Path Interception by PATH Environment Variable') }
    @{ rx = '^path\.(network-entry|drive-missing|not-evaluated)$';                       tech = @('T1574.007 Path Interception by PATH Environment Variable') }
    @{ rx = '^dllsearch\.bundled-replaceable$';                                          tech = @('T1574.001 DLL') }
    @{ rx = '^dllsearch\.loadlibrary-(plantable|unresolved)$';                           tech = @('T1574.001 DLL') }
    @{ rx = '^dllsearch\.forwarder-phantom$';                                           tech = @('T1574.001 DLL') }
    @{ rx = '^pinvoke\.';                                                                tech = @('T1574.001 DLL') }
    @{ rx = '^diag\.';                                                                   tech = @('T1005 Data from Local System','T1530 Data from Cloud Storage') }
    @{ rx = 'outdated-runtime';                                                         tech = @('T1203 Exploitation for Client Execution') }
    @{ rx = '^kerneldrivers';                                                           tech = @('T1068 Exploitation for Privilege Escalation') }
    @{ rx = '^(comobjects|comhijack|msixcom)';                                          tech = @('T1559.001 Component Object Model','T1546.015 COM Hijacking') }
    @{ rx = '^(namedpipe|rpcsurface|mailslot|namedobjects|window|sharedmem)';            tech = @('T1559 Inter-Process Communication') }
    @{ rx = '^(authenticode|strongname|codeintegrity)';                                tech = @('T1553.002 Code Signing') }
    @{ rx = '^authflags';                                                               tech = @('T1078 Valid Accounts','T1211 Exploitation for Defense Evasion') }
    @{ rx = '^(wv2|webview)';                                                           tech = @('T1185 Browser Session Hijacking') }
    @{ rx = '^(piiinlogs|logfiles|telemetry|etw)';                                      tech = @('T1005 Data from Local System') }
    @{ rx = '^(deserial|xxe)';                                                          tech = @('T1059 Command and Scripting Interpreter') }
    @{ rx = '^csv\.';                                                                   tech = @('T1059 Command and Scripting Interpreter','T1048 Exfiltration Over Alternative Protocol') }
    @{ rx = '^electronjs\.(exec-sink|open-external|proto-pollution|resource-path|nav-injection|webview-tag|execute-js)'; tech = @('T1059 Command and Scripting Interpreter','T1203 Exploitation for Client Execution') }
    @{ rx = '^electronjs\.(dom-xss|markdown|css-injection)';                                            tech = @('T1059.007 JavaScript') }
    @{ rx = '^fuses\.cookie';                                                                            tech = @('T1539 Steal Web Session Cookie') }
    @{ rx = '^fuses\.(run-as-node|node-inspect|node-options)';                                           tech = @('T1218 System Binary Proxy Execution') }
    @{ rx = '^fuses\.(asar-integrity|load-outside)';                                                     tech = @('T1554 Compromise Host Software Binary') }
    @{ rx = '^process\.(impactful-privileges|integrity-level|running-as-system|identity)';               tech = @('T1134 Access Token Manipulation','T1548 Abuse Elevation Control Mechanism') }
    @{ rx = '^electron\.ipc-handler-sink';                                                               tech = @('T1059 Command and Scripting Interpreter','T1203 Exploitation for Client Execution') }
    @{ rx = '^intercept\.(secret|token|session|cleartext)';                                              tech = @('T1557 Adversary-in-the-Middle','T1040 Network Sniffing','T1539 Steal Web Session Cookie') }
    @{ rx = '^intercept\.tamper';                                                                        tech = @('T1565.002 Transmitted Data Manipulation') }
    @{ rx = '^intercept\.pii';                                                                           tech = @('T1005 Data from Local System') }
    @{ rx = '^protocol-handler';                                                                         tech = @('T1204.001 Malicious Link','T1559 Inter-Process Communication') }
    @{ rx = '^browser\.(master-key|cookie-key|token)';                                                   tech = @('T1555.003 Credentials from Web Browsers','T1539 Steal Web Session Cookie') }
    @{ rx = '^clipboard\.';                                                                            tech = @('T1115 Clipboard Data') }
    @{ rx = '^exploit\.il-patch';                                                                      tech = @('T1554 Compromise Host Software Binary') }
    @{ rx = '^exploit\.(ifeo-hijack|runkey-persist|appinit-inject)';                                     tech = @('T1546 Event Triggered Execution','T1547 Boot or Logon Autostart Execution') }
    @{ rx = '^grpc\.(proto-shipped|service-exposed)';                                                    tech = @('T1046 Network Service Discovery') }
    @{ rx = '^grpc\.reflection';                                                                         tech = @('T1046 Network Service Discovery','T1592 Gather Victim Host Information') }
    @{ rx = '^wv2\.(sideload|fixed-version-writable)';                                                   tech = @('T1574.002 DLL Side-Loading') }
    @{ rx = '^wv2\.(runtime-redirect-plantable|runtime-env-redirect)$';                                  tech = @('T1574 Hijack Execution Flow','T1574.001 DLL') }
    @{ rx = '^amsi\.';                                                                                   tech = @('T1562.001 Disable or Modify Tools') }
    @{ rx = '^injection\.hollowing';                                                                     tech = @('T1055.012 Process Hollowing') }
    @{ rx = '^injection\.(dll-inject|apc-inject|suspicious-pinvoke)';                                    tech = @('T1055 Process Injection') }
    # Local LLM inference server: only the network-reachable cases map to a technique. A
    # loopback-class lead and the INFO records stay unmapped on purpose.
    @{ rx = '^aiserver\.(bind-all-interfaces|ollama-probllama-version)$';                                tech = @('T1190 Exploit Public-Facing Application') }
    # MCP host config.
    @{ rx = '^mcp\.(inline-download-exec|shell-inline-command)$';                                        tech = @('T1059 Command and Scripting Interpreter') }
    @{ rx = '^mcp\.secret-in-config$';                                                                   tech = @('T1552.001 Credentials In Files') }
    @{ rx = '^mcp\.unpinned-package$';                                                                   tech = @('T1195.001 Compromise Software Dependencies and Development Tools') }
    @{ rx = '^mcp\.user-writable-launch$';                                                               tech = @('T1574 Hijack Execution Flow') }
    @{ rx = '^mcp\.cleartext-endpoint$';                                                                 tech = @('T1557 Adversary-in-the-Middle','T1040 Network Sniffing') }
)

function Get-TcpkAttackTechnique {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RuleId)
    if ([string]::IsNullOrEmpty($RuleId)) { return @() }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in $script:TcpkAttackMap) {
        if ($RuleId -match $m.rx) {
            foreach ($t in $m.tech) { if (-not $out.Contains($t)) { $out.Add($t) } }
        }
    }
    return $out.ToArray()
}

# Convenience: techniques as a single display string.
function Get-TcpkAttackText {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RuleId)
    (Get-TcpkAttackTechnique -RuleId $RuleId) -join '; '
}

# --- OWASP Desktop Application Top 10 (2021) mapping -----------------------------
# Pure lookup, computed at report time from a finding's RuleId (same convention as
# ATT&CK / category / CVSS), so the [TcpkFinding] class is unchanged. Returns the single
# best-fit (primary) DA category; FIRST matching entry wins, so order = most-specific
# first. Returns '' when no family matches.
$script:TcpkOwaspDaMap = @(
    @{ rx = 'session-override|argv-session';                                                                          da = 'DA2 Broken Authentication and Session Management' }
    # A NuGet deprecation (and the record of packages that check did not reach) is not a known
    # vulnerability: no label, so the DA9 line below does not claim one.
    @{ rx = '^deps\.nuget-deprecat(?:ed|ion-incomplete)$';                                                          da = '' }
    # Nor is a package behind its latest stable version (NuGet version check).
    @{ rx = '^deps\.nuget-outdated$';                                                                               da = '' }
    @{ rx = '^(cve|deps|dependencycves|sbom|pkgmanifest|osv)\.|outdated-runtime';                                     da = 'DA9 Using Components with Known Vulnerabilities' }
    @{ rx = '^(tls|tlsbypass|tlspinning|tlsprotocols|scheme|insecureschemes|backend|crlocsp|dns|truststore)|cleartext|update\.url|^electron\.cert'; da = 'DA7 Insecure Communication' }
    @{ rx = '^crypto\.|weak-symmetric-crypto|^pem|weak-crypto';                                                       da = 'DA4 Improper Cryptography Usage' }
    @{ rx = '^electron\.ipc-handler-sink';                                                                            da = 'DA1 Injections' }
    @{ rx = '^process\.(impactful-privileges|integrity-level)';                                                       da = 'DA5 Improper Authorization' }
    @{ rx = '^intercept\.tamper';                                                                                     da = 'DA5 Improper Authorization' }
    @{ rx = '^intercept\.';                                                                                           da = 'DA7 Insecure Communication' }
    @{ rx = '^protocol-handler';                                                                                      da = 'DA6 Security Misconfiguration' }
    @{ rx = '^(authflags|jwt|session|login)|auth-bypass';                                                             da = 'DA2 Broken Authentication and Session Management' }
    @{ rx = '^(deser|xxe|csv)\.|callsites\.(command-execution|ldap-query|ssrf|format-string|sql|xpath)|injection';    da = 'DA1 Injections' }
    @{ rx = '^electronjs\.(missing-nav|csp|cmdline|permission)';                                                      da = 'DA6 Security Misconfiguration' }
    @{ rx = '^electronjs\.';                                                                                          da = 'DA1 Injections' }
    @{ rx = '^(secrets|entropy|appconfigsecrets|dpapiblobs|tokencaches|webviewcreds|processenvsecrets|piiinlogs|memsecret|pii|clipboard)|^browser\.|^strings\.|devartifact|internal-docs|mem\.hygiene|^pagefile|^memory|wer\.'; da = 'DA3 Sensitive Data Exposure' }
    @{ rx = '^(authenticode|strongname|codeintegrity|pe-|pe\.|peimports|peexports|native|antidebug|antiinjection|timing|selfintegrity|packer|obfusc|debugflags|procmit|integrity)|loaded\.(unsigned|non-system)|signing'; da = 'DA8 Poor Code Quality' }
    # install-?dir: Test-TcpkInstallDirAcl emits 'install-dir.user-writable' (HIGH) with a
    # hyphen. Only _Finding.ps1 spelled it correctly, so the flagship writable-install-dir
    # finding carried no OWASP DA category and no security category.
    @{ rx = '^(install-?dir|folderacl|registry|servicepermissions|servicebin|unquoted|processtoken|process\.dacl|uac|programdata|scheduledtaskacl|kerneldrivers|sharedmem)';    da = 'DA5 Improper Authorization' }
    @{ rx = '^service\.(weak-dacl|writable-binary|acl-unreadable)$';                                                 da = 'DA5 Improper Authorization' }
    @{ rx = '^acl\.';                                                                                               da = 'DA5 Improper Authorization' }
    @{ rx = '^appdomain\.';                                                                                         da = 'DA5 Improper Authorization' }
    @{ rx = '^dotnet\.(codebase-remote|probing-path-escape|devpath-probing|config-unread)$';                          da = 'DA6 Security Misconfiguration' }
    @{ rx = '^clickonce\.';                                                                                          da = 'DA7 Insecure Communication' }
    @{ rx = '^msix\.psf';                                                                                            da = 'DA6 Security Misconfiguration' }
    @{ rx = '^dllsearch\.';                                                                                           da = 'DA5 Improper Authorization' }
    @{ rx = '^(dll-search|redirect)\.';                                                                               da = 'DA5 Improper Authorization' }
    @{ rx = '^(pwsh\.module-|dllconfig\.|interp\.)';                                              da = 'DA5 Improper Authorization' }
    @{ rx = '^dllredirect\.';                                                                                         da = 'DA5 Improper Authorization' }
    @{ rx = '^dllload\.';                                                                                           da = 'DA5 Improper Authorization' }
    @{ rx = '^comhijack\.';                                                                                           da = 'DA5 Improper Authorization' }
    @{ rx = '^comhost\.';                                                                                             da = 'DA5 Improper Authorization' }
    @{ rx = '^(service\.(dllarg|wrapper-config|env-path|startdir|payload)-|scheduled-task\.dll-|app-paths\.|logon\.)'; da = 'DA5 Improper Authorization' }
    @{ rx = '^msi\.(custom-action|repair-)';                                                                         da = 'DA5 Improper Authorization' }
    @{ rx = '^wer\.';                                                                                                 da = 'DA3 Sensitive Data Exposure' }
    @{ rx = '^crashreporter\.';                                                                                       da = 'DA3 Sensitive Data Exposure' }
    @{ rx = '^dotnethost\.';                                                                                          da = 'DA5 Improper Authorization' }
    @{ rx = '^path\.writable';                                                                                        da = 'DA5 Improper Authorization' }
    @{ rx = '^pinvoke\.';                                                                                             da = 'DA5 Improper Authorization' }
    @{ rx = '^path\.(network-entry|drive-missing|not-evaluated)$';                                                    da = 'DA5 Improper Authorization' }
    @{ rx = '^(servicedll|appinit|appcert|loadpoint|jni)\.';                                                          da = 'DA5 Improper Authorization' }
    @{ rx = '^shim\.';                                                                                               da = 'DA5 Improper Authorization' }
    @{ rx = '^installer\.';                                                                                          da = 'DA5 Improper Authorization' }
    @{ rx = '^(loaded|gui)\.';                                                                                       da = 'DA5 Improper Authorization' }
    @{ rx = '^strings\.';                                                                                             da = 'DA6 Security Misconfiguration' }
    @{ rx = '^handle\.';                                                                                             da = 'DA6 Security Misconfiguration' }
    @{ rx = '^thread\.(unbacked-start|start-unreadable)';                                                                                da = 'DA8 Poor Code Quality' }
    @{ rx = '^diag\.';                                                                                                da = 'DA3 Sensitive Data Exposure' }
    @{ rx = '^grpc\.';                                                                                                 da = 'DA6 Security Misconfiguration' }
    @{ rx = '^amsi\.';                                                                                                 da = 'DA8 Poor Code Quality' }
    @{ rx = '^injection\.';                                                                                            da = 'DA8 Poor Code Quality' }
    @{ rx = '^(firewall|namedpipe|named-object|com|comobjects|electron|avexclusion|autostart|scheduledtask|wmi|protocolhandlers|shimcache|apppaths|ifeo|selfhost|ports|sxs|rpcsurface|mailslot|wv2|webview|window)'; da = 'DA6 Security Misconfiguration' }
    @{ rx = '^(log|logfiles|etw)|telemetry';                                                                          da = 'DA10 Insufficient Logging and Monitoring' }
    @{ rx = '^fuses\.cookie';                                                                                          da = 'DA3 Sensitive Data Exposure' }
    @{ rx = '^fuses\.';                                                                                                da = 'DA6 Security Misconfiguration' }
)

# Single primary OWASP Desktop Top 10 category for a RuleId (e.g. 'DA7 Insecure Communication').
function Get-TcpkOwaspDa {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RuleId)
    if ([string]::IsNullOrEmpty($RuleId)) { return '' }
    foreach ($m in $script:TcpkOwaspDaMap) {
        if ($RuleId -match $m.rx) { return $m.da }
    }
    return ''
}
