#requires -Version 5.1
# Pester 5: mapping-table guard for the C24/C25/C26/E23/A46 load-point detectors.
#
# WHY THIS EXISTS. A rule ID reaches four independent lookup tables -- ATT&CK
# (_Attack.ps1 TcpkAttackMap), OWASP Desktop Top 10 (_Attack.ps1 TcpkOwaspDaMap),
# category map (_Category.ps1) and the CVSS archetype (_Finding.ps1). Every one of them is a
# list of narrow alternation regexes, and a miss is SILENT: the finding still renders,
# just with no technique, no control and a default vector. That is worse than a crash,
# because the report looks complete. These tests turn each silent miss into a failure.
#
# They are pure table lookups -- no process, no registry, no filesystem -- so they run
# anywhere, including on a non-Windows host where the detectors themselves cannot.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # The lookup functions and tables are private, so every lookup runs in module scope.
    function Get-ArchetypeOf {
        param([string]$Id)
        InModuleScope TCPK -Parameters @{ id = $Id } {
            param($id)
            foreach ($m in $script:TcpkCvssRuleArchetype) { if ($id -match $m.Rx) { return $m.A } }
            return ''
        }
    }
}

# The lists feed -ForEach, which Pester reads during discovery. Set in BeforeAll they were
# still empty at that point and no mapping test was ever generated.
BeforeDiscovery {
    # Every rule ID emitted by the five detectors. Kept as a literal list rather than
    # scraped from the sources: if a detector adds a rule ID, this list must be updated
    # deliberately, which is the point.
    $script:RuleIds = @(
        'servicedll.writable', 'servicedll.key-writable', 'servicedll.enumerated', 'servicedll.unreadable'
        'servicedll.missing-plantable', 'servicedll.network-path'
        'dllsearch.cwd-plant', 'dllsearch.task-cwd-writable', 'dllsearch.document-dir-plant', 'dllsearch.cwd-policy', 'dllsearch.cwd-not-evaluated'
        'dllsearch.bundled-replaceable', 'dllsearch.bundled-not-evaluated', 'dllsearch.packaged-not-evaluated'
        'dllsearch.loadlibrary-plantable', 'dllsearch.loadlibrary-unresolved', 'dllsearch.loadlibrary-not-evaluated'
        'dllsearch.forwarder-phantom', 'dllsearch.forwarder-not-evaluated'
        'installer.dynamic-load-name', 'installer.protected-location', 'installer.not-evaluated'
        'pinvoke.bare-name', 'pinvoke.dynamic-load-bare-name', 'pinvoke.dynamic-load-path-writable', 'pinvoke.sqlite-preload-plantable'
        'pinvoke.native-load-surface', 'pinvoke.not-evaluated'
        'path.writable-entry', 'path.network-entry', 'path.drive-missing', 'path.not-evaluated'
        'comhost.wmi-provider-plantable', 'comhost.complus-plantable', 'comhost.snapin-plantable', 'comhost.not-evaluated'
        'scheduled-task.dll-target-plantable', 'scheduled-task.dll-not-evaluated'
        'service.dllarg-plantable', 'service.wrapper-config-writable', 'service.env-path-plant', 'service.startdir-plant', 'service.payload-not-evaluated'
        'app-paths.entry', 'app-paths.path-plant', 'app-paths.not-evaluated'
        'logon.target-plantable', 'logon.startin-plant', 'logon.not-evaluated'
        'msi.custom-action.system-elevation', 'msi.custom-action.system-list', 'msi.custom-action.not-evaluated', 'msi.custom-action-dll-phantom'
        'msi.repair-elevated-writable-binary', 'msi.repair-workdir-plant', 'msi.repair-action-property', 'msi.repair-source-writable', 'msi.repair-not-evaluated'
        'appinit.configured', 'appinit.dll-writable', 'appinit.app-registers-dll', 'appinit.clean', 'appinit.not-readable'
        'appcert.configured'
        'loadpoint.writable', 'loadpoint.app-registered', 'loadpoint.census'
        'loadpoint.key-writable', 'loadpoint.acl-unreadable', 'loadpoint.key-acl-unreadable'
        'loadpoint.winsock-provider', 'loadpoint.winsock-provider-writable', 'loadpoint.winsock-census', 'loadpoint.winsock-unread'
        'loadpoint.office-addin', 'loadpoint.office-addin-writable', 'loadpoint.office-census', 'loadpoint.office-unread'
        'loadpoint.amsi-provider', 'loadpoint.amsi-provider-writable', 'loadpoint.sip-provider', 'loadpoint.sip-provider-writable', 'loadpoint.trust-provider', 'loadpoint.trust-provider-writable'
        'loadpoint.crypto-provider', 'loadpoint.crypto-provider-writable', 'loadpoint.scard-minidriver', 'loadpoint.scard-minidriver-writable', 'loadpoint.network-provider', 'loadpoint.network-provider-writable'
        'loadpoint.perf-library', 'loadpoint.perf-library-writable', 'loadpoint.gp-cse', 'loadpoint.gp-cse-writable', 'loadpoint.odbc-driver', 'loadpoint.odbc-driver-writable'
        'loadpoint.security-provider-census', 'loadpoint.security-provider-unread', 'loadpoint.system-provider-census', 'loadpoint.system-provider-unread'
        'shim.applied', 'shim.sdb-writable', 'shim.injectdll-plantable', 'shim.unread'
        'jni.library-path-writable', 'jni.manifest-classpath-writable', 'jni.native-libs', 'jni.load-path-unevaluated'
        'jni.library-path-creatable', 'jni.agent-plantable', 'jni.manifest-classpath-plantable', 'jni.machine-env-options'
        'jni.loadlibrary-path-plant', 'jni.embedded-native', 'jni.loadlibrary-unevaluated', 'jni.jvm-plantable', 'jni.jvm-selection-unevaluated'
        'thread.unbacked-start', 'thread.start-unreadable'
        'comhijack.key-writable', 'comhijack.search-path-plantable', 'comhijack.network-path', 'comhijack.unread'
        'com.appid.elevated-server-plantable', 'com.appid.elevated-key-writable', 'com.appid.auto-elevation', 'com.appid.not-evaluated'
        'comhijack.treatas-server-plantable', 'comhijack.progid-server-plantable', 'comhijack.treatas-orphaned', 'comhijack.progid-orphaned'
        'comhijack.treatas-per-user', 'comhijack.redirect-census', 'comhijack.redirect-unread'
        'comhijack.typelib-key-writable', 'comhijack.typelib-file-plantable', 'comhijack.typelib-moniker', 'comhijack.typelib-per-user'
        'comhijack.typelib-census', 'comhijack.typelib-unread'
        'dotnethost.runtimeconfig-writable', 'dotnethost.deps-writable', 'dotnethost.probing-path-writable', 'dotnethost.launcher-sets-host-var'
        'dotnethost.profiler-plantable', 'dotnethost.startup-hook-plantable', 'dotnethost.runtime-root-plantable', 'dotnethost.bundle-extract-plantable'
        'dotnethost.profiler-configured', 'dotnethost.startup-hook-configured', 'dotnethost.runtime-root-configured', 'dotnethost.probing-path-configured'
        'dotnethost.runtimeconfig-dev-shipped', 'dotnethost.bundle-extract-base', 'dotnethost.not-evaluated'
        'appdomain.config-plantable', 'appdomain.config-writable', 'appdomain.manager-configured', 'appdomain.env-manager', 'appdomain.unread'
        'dotnet.codebase-remote', 'dotnet.probing-path-escape', 'dotnet.devpath-probing', 'dotnet.config-unread'
        'clickonce.unc-deployment', 'clickonce.unhashed-file', 'clickonce.manifest-unread'
        'dllredirect.dotlocal', 'dllredirect.dotlocal-plantable', 'dllredirect.dotlocal-unread'
        'loaded.non-system-path', 'loaded.network-path', 'loaded.cwd-network'
        'loaded.module-list-incomplete', 'loaded.signature-unread', 'loaded.acl-unreadable'
        'install-dir.user-writable', 'install-dir.user-replaceable-dir', 'acl.user-writable', 'acl.programdata-user-writable'
        'acl.not-evaluated', 'acl.programdata-not-evaluated'
        'wv2.fixed-version-writable', 'wv2.runtime-redirect-plantable', 'wv2.sideload-surface', 'wv2.user-data-writable'
        'wv2.runtime-env-redirect', 'wv2.not-evaluated'
        'dllsearch.openssl-conf-plantable', 'dllsearch.openssl-modules-plantable', 'dllsearch.openssl-not-evaluated'
        'dllload.managed-path-plantable', 'dllload.plugin-dir-plantable', 'dllload.temp-extract', 'dllload.managed-load-unread'
        'dllsearch.python-path-plantable', 'dllsearch.python-path-ambient', 'dllsearch.python-path-not-evaluated'
        'dllsearch.pyinstaller-extract-plantable', 'dllsearch.pyinstaller-extract-base', 'dllsearch.pyinstaller-not-evaluated'
        'dll-search.name-not-found', 'redirect.privileged-write-user-dir'
        'acl.updater-staging-writable', 'acl.updater-staging-not-evaluated'
        'avexclusion.path', 'avexclusion.process', 'avexclusion.extension', 'avexclusion.writable-path', 'avexclusion.writable-process-dir'
        'avexclusion.not-readable', 'avexclusion.not-evaluated'
        'pwsh.module-path-plant', 'pwsh.module-file-replaceable', 'dllconfig.path-plantable', 'dllconfig.assemblyfile-writable', 'interp.native-path-plant'
    )

    # Sub-rules that describe a real weakness, as opposed to coverage/census/skip records.
    # Only these are required to carry a privesc-flavoured CVSS archetype.
    $script:WeaknessIds = @(
        'servicedll.writable', 'servicedll.key-writable'
        'servicedll.missing-plantable'
        'dllsearch.cwd-plant', 'dllsearch.task-cwd-writable', 'dllsearch.document-dir-plant'
        'dllsearch.bundled-replaceable', 'path.writable-entry', 'path.network-entry', 'path.drive-missing'
        'dllsearch.loadlibrary-plantable', 'installer.dynamic-load-name'
        'dllsearch.forwarder-phantom'
        'pinvoke.bare-name', 'pinvoke.dynamic-load-bare-name', 'pinvoke.dynamic-load-path-writable', 'pinvoke.sqlite-preload-plantable'
        'comhost.wmi-provider-plantable', 'comhost.complus-plantable', 'comhost.snapin-plantable'
        'scheduled-task.dll-target-plantable'
        'service.dllarg-plantable', 'service.wrapper-config-writable', 'service.env-path-plant', 'service.startdir-plant'
        'app-paths.path-plant'
        'logon.target-plantable', 'logon.startin-plant'
        'msi.custom-action.system-elevation', 'msi.custom-action-dll-phantom'
        'msi.repair-elevated-writable-binary', 'msi.repair-workdir-plant', 'msi.repair-action-property', 'msi.repair-source-writable'
        'appinit.dll-writable', 'appinit.app-registers-dll'
        'loadpoint.writable', 'loadpoint.app-registered'
        'loadpoint.key-writable'
        'loadpoint.winsock-provider-writable', 'loadpoint.office-addin-writable', 'shim.sdb-writable', 'shim.injectdll-plantable'
        'loadpoint.amsi-provider-writable', 'loadpoint.sip-provider-writable', 'loadpoint.trust-provider-writable', 'loadpoint.crypto-provider-writable', 'loadpoint.scard-minidriver-writable'
        'loadpoint.network-provider-writable', 'loadpoint.perf-library-writable', 'loadpoint.gp-cse-writable', 'loadpoint.odbc-driver-writable'
        'jni.library-path-writable', 'jni.manifest-classpath-writable'
        'jni.library-path-creatable', 'jni.agent-plantable', 'jni.manifest-classpath-plantable'
        'jni.loadlibrary-path-plant', 'jni.jvm-plantable'
        'comhijack.key-writable', 'comhijack.search-path-plantable'
        'com.appid.elevated-server-plantable', 'com.appid.elevated-key-writable'
        'comhijack.treatas-server-plantable', 'comhijack.progid-server-plantable'
        'comhijack.typelib-key-writable', 'comhijack.typelib-file-plantable', 'comhijack.typelib-moniker'
        'dotnethost.runtimeconfig-writable', 'dotnethost.deps-writable', 'dotnethost.probing-path-writable'
        'dotnethost.profiler-plantable', 'dotnethost.startup-hook-plantable', 'dotnethost.runtime-root-plantable', 'dotnethost.bundle-extract-plantable'
        'appdomain.config-plantable', 'appdomain.config-writable', 'appdomain.manager-configured', 'dotnet.devpath-probing'
        'dllredirect.dotlocal-plantable'
        'loaded.non-system-path'
        'install-dir.user-writable', 'install-dir.user-replaceable-dir', 'acl.user-writable', 'acl.programdata-user-writable'
        'wv2.fixed-version-writable', 'wv2.runtime-redirect-plantable', 'wv2.sideload-surface'
        'dllsearch.openssl-conf-plantable', 'dllsearch.openssl-modules-plantable'
        'dllload.managed-path-plantable', 'dllload.plugin-dir-plantable', 'dllload.temp-extract'
        'dllsearch.python-path-plantable', 'dllsearch.pyinstaller-extract-plantable'
        'dll-search.name-not-found', 'redirect.privileged-write-user-dir'
        'acl.updater-staging-writable', 'avexclusion.writable-path', 'avexclusion.writable-process-dir'
        'pwsh.module-path-plant', 'pwsh.module-file-replaceable', 'dllconfig.path-plantable', 'dllconfig.assemblyfile-writable', 'interp.native-path-plant'
    )
}

Describe 'Load-point rule IDs are registered in every mapping table' {

    It 'maps <_> to at least one ATT&CK technique' -ForEach $script:RuleIds {
        $t = @(InModuleScope TCPK -Parameters @{ id = $_ } { param($id) Get-TcpkAttackTechnique -RuleId $id })
        $t.Count | Should -BeGreaterThan 0 -Because "$_ has no entry in TcpkAttackMap (_Attack.ps1)"
    }

    It 'maps <_> to an OWASP Desktop Top 10 category' -ForEach $script:RuleIds {
        (InModuleScope TCPK -Parameters @{ id = $_ } { param($id) Get-TcpkOwaspDa -RuleId $id }) | Should -Not -BeNullOrEmpty -Because "$_ has no entry in TcpkOwaspDaMap (_Attack.ps1)"
    }

    It 'maps <_> to at least one security category' -ForEach $script:RuleIds {
        $c = @(InModuleScope TCPK -Parameters @{ id = $_ } { param($id) Get-TcpkCategoryList -RuleId $id })
        $c.Count | Should -BeGreaterThan 0 -Because "$_ has no entry in TcpkCategoryMap (_Category.ps1)"
    }

    It 'resolves <_> to a CVSS archetype rather than the per-finding fallback' -ForEach $script:RuleIds {
        Get-ArchetypeOf $_ | Should -Not -BeNullOrEmpty -Because "$_ has no entry in TcpkCvssRuleArchetype (_Finding.ps1)"
    }
}

Describe 'Technique choices are specific, not just present' {

    # Get-TcpkAttackTechnique is a private helper, so reach it in module scope.
    It 'maps servicedll.key-writable to the service-registry technique' {
        InModuleScope TCPK { (Get-TcpkAttackTechnique -RuleId 'servicedll.key-writable') -join ' ' } |
            Should -Match 'T1574\.011'
    }

    It 'maps appinit.* to AppInit DLLs and appcert.* to AppCert DLLs' {
        InModuleScope TCPK { (Get-TcpkAttackTechnique -RuleId 'appinit.dll-writable') -join ' ' } |
            Should -Match 'T1546\.010'
        InModuleScope TCPK { (Get-TcpkAttackTechnique -RuleId 'appcert.configured') -join ' ' } |
            Should -Match 'T1546\.009'
    }

    It 'maps thread.unbacked-start to the injection techniques, not only the generic T1068' {
        # '^(thread|token)\.' also matches and contributes T1068; the two are unioned.
        # What matters is that the specific entry is present as well.
        $t = InModuleScope TCPK { (Get-TcpkAttackTechnique -RuleId 'thread.unbacked-start') -join ' ' }
        $t | Should -Match 'T1055'
        $t | Should -Match 'T1620'
    }
}

Describe 'Severity-bearing rules score as escalation, coverage records do not' {

    It 'scores <_> as local-privesc' -ForEach $script:WeaknessIds {
        Get-ArchetypeOf $_ | Should -Be 'local-privesc'
    }

    It 'does not score census or skip records as escalation' {
        foreach ($id in 'servicedll.enumerated', 'servicedll.unreadable', 'loadpoint.census', 'appinit.clean', 'appinit.not-readable',
            'dotnethost.profiler-configured', 'dotnethost.startup-hook-configured', 'dotnethost.runtime-root-configured', 'dotnethost.probing-path-configured',
            'dotnethost.runtimeconfig-dev-shipped', 'dotnethost.bundle-extract-base', 'dotnethost.not-evaluated',
            'acl.not-evaluated', 'acl.programdata-not-evaluated',
            'loadpoint.winsock-census', 'loadpoint.office-census', 'shim.unread',
            'loadpoint.security-provider-census', 'loadpoint.security-provider-unread', 'loadpoint.system-provider-census', 'loadpoint.system-provider-unread',
            'loadpoint.amsi-provider', 'loadpoint.network-provider', 'loadpoint.perf-library', 'loadpoint.gp-cse', 'loadpoint.odbc-driver') {
            Get-ArchetypeOf $id | Should -Not -Be 'local-privesc' -Because "$id is a coverage record, not a weakness"
        }
    }

    It 'does not score the ETW trace coverage records as escalation' {
        foreach ($id in 'dll-search.probe-dirs-closed', 'dll-search.not-evaluated', 'redirect.write-dirs-closed', 'redirect.not-evaluated') {
            Get-ArchetypeOf $id | Should -Be 'hardening' -Because "$id is a coverage record, not a weakness"
        }
    }

    It 'does not score the PowerShell module, configuration DLL and Lua coverage records as escalation' {
        foreach ($id in 'pwsh.module-not-evaluated', 'dllconfig.not-evaluated', 'interp.not-evaluated') {
            Get-ArchetypeOf $id | Should -Not -Be 'local-privesc' -Because "$id is a coverage record, not a weakness"
        }
    }

    It 'does not score the WebView2 and OpenSSL coverage and host-state records as escalation' {
        foreach ($id in 'wv2.not-evaluated', 'wv2.runtime-env-redirect', 'wv2.user-data-writable', 'dllsearch.openssl-not-evaluated',
            'dllsearch.python-path-ambient', 'dllsearch.python-path-not-evaluated', 'dllsearch.pyinstaller-extract-base', 'dllsearch.pyinstaller-not-evaluated') {
            Get-ArchetypeOf $id | Should -Not -Be 'local-privesc' -Because "$id is not an escalation"
        }
    }
}

Describe 'Detectors are exported and wired into the audit runner' {

    $cmdlets = @(
        'Test-TcpkServiceDll', 'Test-TcpkAppInitDlls', 'Test-TcpkRegistryLoadPoints',
        'Test-TcpkJavaNativeLoad', 'Test-TcpkThreadStart'
    )

    It 'exports <_>' -ForEach $cmdlets {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'calls <_> from Invoke-TcpkAudit' -ForEach $cmdlets {
        $runner = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'Public\Invoke-TcpkAudit.ps1'
        (Get-Content -LiteralPath $runner -Raw) | Should -Match ([regex]::Escape("_RunCheck '$_'"))
    }

    It 'documents <_> in CHECKS.md' -ForEach $cmdlets {
        $docs = Join-Path (Split-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) -Parent) 'docs\CHECKS.md'
        (Get-Content -LiteralPath $docs -Raw) | Should -Match ([regex]::Escape("**$_**"))
    }
}
