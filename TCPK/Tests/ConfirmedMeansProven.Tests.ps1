#requires -Version 5.1
# Pester 5: a detector that only matched a pattern must not label its finding Confirmed.
#
# Get-TcpkAssuranceSplit counts any Confidence like 'Confirmed*' as a proven bug, and
# Get-TcpkCvssVector scores only those. The emitters below match text, names, ports, versions
# or nearby strings, and they used to pass a Confirmed* value, so a regex hit printed as a
# proven HIGH or CRITICAL with a CVSS score. This file reads each emitter with the PowerShell
# parser and fails if any New-TcpkFinding call for these rules goes back to a Confirmed*
# confidence. A few rules keep a measured branch (plain-http capture, a plain INFO diff fact);
# their exact expression is pinned.
#
# NB: -ForEach data lives at top-level (discovery) scope, not in BeforeAll.

$script:PinnedSites = @(
    @{ File = 'Private/_EtwRules.ps1'; RuleId = 'dll-search.name-not-found'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_EtwRules.ps1'; RuleId = 'file.write-credential-name'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_EtwRules.ps1'; RuleId = 'reg.write.credential'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.api-hook-plaintext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.cleartext-credential'; Allowed = @('$(if ($isHttp) { ''Confirmed (dynamic)'' } else { ''Inferred'' })', '''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.pii-in-response'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.secret-in-response'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.session-token'; Allowed = @('$(if ($isHttp) { ''Confirmed (dynamic)'' } else { ''Inferred'' })', '''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.tamper-accepted'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.tamper-applied'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Intercept.ps1'; RuleId = 'intercept.token-in-response'; Allowed = @('$(if ($isHttp) { ''Confirmed (dynamic)'' } else { ''Inferred'' })') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.arp-spoof'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.bt-gatt-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.bt-gatt-read-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.dns-exfil'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.form-cred-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.ldap-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.mqtt-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.secret-in-url'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.sensitive-path'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.telnet-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.vnc-cleartext'; Allowed = @('''Inferred''') }
    @{ File = 'Private/_Pcap.ps1'; RuleId = 'pcap.zigbee-transport-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Auth/Test-TcpkOAuthState.ps1'; RuleId = 'oauth.callback-no-state-check'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Auth/Test-TcpkOAuthState.ps1'; RuleId = 'oauth.implicit-flow'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Auth/Test-TcpkOAuthState.ps1'; RuleId = 'oauth.missing-state'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Auth/Test-TcpkOAuthState.ps1'; RuleId = 'oauth.oidc-state-disabled'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkAppConfigSecrets.ps1'; RuleId = 'app-config.connstring-password'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkAppConfigSecrets.ps1'; RuleId = 'app-config.machine-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkChromiumCleartextStores.ps1'; RuleId = 'chromium.cleartext-cred'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkCredentialLiterals.ps1'; RuleId = 'secrets.code-literal-credential'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkKeyMaterial.ps1'; RuleId = 'keymaterial.embedded-private-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkKeyMaterial.ps1'; RuleId = 'keymaterial.pem-cleartext-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkPlaintextConfigs.ps1'; RuleId = 'config.$($r.N)'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Credentials/Test-TcpkSqliteWalResidue.ps1'; RuleId = 'localdb.sqlite-wal-residue'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkCertBundle.ps1'; RuleId = 'cert.embedded-private-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkComInterop.ps1'; RuleId = 'com.bind-to-moniker'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkComInterop.ps1'; RuleId = 'com.get-active-object'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkComInterop.ps1'; RuleId = 'com.late-bound-activation'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkCryptoMisuse.ps1'; RuleId = 'crypto.iv-equals-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkDotenvSecrets.ps1'; RuleId = 'cfg.dotenv-secret-name'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkDotenvSecrets.ps1'; RuleId = 'cfg.dotenv-secret-url-embedded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.argv-session-override'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.bridge-exposes-ipcRenderer'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.bridge-exposes-node'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.cert-validation-bypass'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.local-server-exposed'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.squirrel-updater'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.update-http'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectron.ps1'; RuleId = 'electron.updater-sig-bypass'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectronUpdaterFeed.ps1'; RuleId = 'update.electron-dev-update-shipped'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectronUpdaterFeed.ps1'; RuleId = 'update.electron-feed-generic-nopin'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectronUpdaterFeed.ps1'; RuleId = 'update.electron-feed-plaintext'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkElectronUpdaterFeed.ps1'; RuleId = 'update.electron-no-publisher'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkIotCloudCreds.ps1'; RuleId = 'creds.aws-iot-thing-cert'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkIotCloudCreds.ps1'; RuleId = 'creds.azure-iothub-connection-string'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkIotCloudCreds.ps1'; RuleId = 'creds.azure-iothub-sas-token'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkJwt.ps1'; RuleId = 'jwt.embedded-token'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.cleartext-uri'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.esp-transport-tcp'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.hardcoded-credentials'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.no-keepalive'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.root-wildcard-subscribe'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.tls-explicit-disable'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkMqttSurface.ps1'; RuleId = 'mqtt.tls-verify-off'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.aws.claim-cert-shipped'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.aws.fleet-topic'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.azure.dps-symkey-hardcoded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.ble.just-works-fallback'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.esp.default-pop-sentinel'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.esp.pop-hardcoded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.esp.security0'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.esp.security2-creds-hardcoded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.matter.passcode-hardcoded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.matter.qr-shipped'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.matter.sample-pin'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.zigbee.default-tclk'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkProvisioningPoP.ps1'; RuleId = 'prov.zigbee.install-code-hardcoded'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkQtSurface.ps1'; RuleId = 'qt.qml-dynamic-eval'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkQtSurface.ps1'; RuleId = 'qt.qml-remote-source'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkQtSurface.ps1'; RuleId = 'qt.qprocess-string-command'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkQtSurface.ps1'; RuleId = 'qt.qsettings-credential'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Discovery/Test-TcpkQtSurface.ps1'; RuleId = 'qt.qsettings-credential-key'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Memory/Test-TcpkSecureStringUsage.ps1'; RuleId = 'creds.securestring-reversible'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Network/Test-TcpkCrlOcsp.ps1'; RuleId = 'tls.revocation-disabled'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Network/Test-TcpkNativeCertFlags.ps1'; RuleId = 'tls.script-verify-disabled'; Allowed = @('''Inferred''') }
    @{ File = 'Public/OsIntegration/Compare-TcpkRegistrySnapshot.ps1'; RuleId = 'registry.diff.added-value'; Allowed = @('$(if ($sev -eq ''INFO'') { ''Confirmed'' } else { ''Inferred'' })') }
    @{ File = 'Public/OsIntegration/Compare-TcpkRegistrySnapshot.ps1'; RuleId = 'registry.diff.changed-value'; Allowed = @('$(if ($sev -eq ''INFO'') { ''Confirmed'' } else { ''Inferred'' })') }
    @{ File = 'Public/OsIntegration/Test-TcpkProtocolHandlers.ps1'; RuleId = 'protocol-handler'; Allowed = @('''Inferred''') }
    @{ File = 'Public/OsIntegration/Test-TcpkRegistryValues.ps1'; RuleId = 'registry.secret-value'; Allowed = @('''Inferred''') }
    @{ File = 'Public/OsIntegration/Test-TcpkRegistryValues.ps1'; RuleId = 'registry.secret-world-readable'; Allowed = @('''Inferred''') }
    @{ File = 'Public/OsIntegration/Test-TcpkVendorDriverAcl.ps1'; RuleId = 'driver.jungo-windriver-shipped'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Runtime/Test-TcpkProcessEnvSecrets.ps1'; RuleId = 'env.secret'; Allowed = @('''Inferred''') }
    @{ File = 'Public/Runtime/Test-TcpkUiDataExposure.ps1'; RuleId = 'ui.secret-in-window-title'; Allowed = @('''Inferred''') }
)

BeforeAll {
    $script:TcpkRoot = Split-Path -Parent $PSScriptRoot

    function Get-TcpkTestAst {
        param([string]$Rel)
        $path = Join-Path $script:TcpkRoot $Rel
        $tok = $null; $err = $null
        [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tok, [ref]$err)
    }

    # Confidence argument text of every New-TcpkFinding call in $Rel whose -RuleId is $RuleId.
    function Get-TcpkTestConfidence {
        param([string]$Rel, [string]$RuleId)
        $ast = Get-TcpkTestAst -Rel $Rel
        $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-TcpkFinding' }, $true)
        foreach ($c in $calls) {
            $els = $c.CommandElements; $rid = $null; $conf = $null
            for ($i = 1; $i -lt $els.Count; $i++) {
                if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst]) {
                    $a = $els[$i].Argument
                    if (-not $a -and ($i + 1) -lt $els.Count) { $a = $els[$i + 1] }
                    if ($els[$i].ParameterName -eq 'RuleId' -and $a) { $rid = $a.Extent.Text.Trim([char[]]@([char]39, [char]34)) }
                    elseif ($els[$i].ParameterName -eq 'Confidence' -and $a) { $conf = $a.Extent.Text }
                }
            }
            if ($rid -eq $RuleId) { $conf }
        }
    }

    # Right-hand side text of every assignment to $VarName in $Rel.
    function Get-TcpkTestAssignment {
        param([string]$Rel, [string]$VarName)
        $ast = Get-TcpkTestAst -Rel $Rel
        $as = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $VarName) }, $true)
        foreach ($a in $as) { $a.Right.Extent.Text }
    }
}

Describe 'Pattern-only detectors emit leads, not proven findings' {

    It '<RuleId> in <File> keeps a lead confidence' -ForEach $script:PinnedSites {
        $got = @(Get-TcpkTestConfidence -Rel $File -RuleId $RuleId)
        $got.Count | Should -BeGreaterThan 0 -Because "the $RuleId emitter should still exist in $File"
        foreach ($t in $got) {
            $Allowed | Should -Contain $t -Because "$RuleId rests on a pattern match, so a Confirmed* value would print it as a proven bug"
        }
    }

    It 'Test-TcpkPythonCallsites rule table has no Confirmed entry' {
        $txt = Get-Content -LiteralPath (Join-Path $script:TcpkRoot 'Public/Discovery/Test-TcpkPythonCallsites.ps1') -Raw
        [regex]::IsMatch($txt, "Conf\s*=\s*'Confirmed") | Should -BeFalse
        [regex]::Matches($txt, "Conf\s*=\s*'Inferred'").Count | Should -BeGreaterThan 5
    }

    It 'Test-TcpkMsiCustomActions never assigns Confirmed to the system-elevation confidence' {
        $rhs = @(Get-TcpkTestAssignment -Rel 'Public/OsIntegration/Test-TcpkMsiCustomActions.ps1' -VarName 'conf')
        $rhs.Count | Should -BeGreaterThan 0
        foreach ($r in $rhs) { $r | Should -Not -Match 'Confirmed' }
    }

    It 'Test-TcpkElectron never assigns Confirmed to the webPreferences or IPC-sink confidence' {
        $rhs = @(Get-TcpkTestAssignment -Rel 'Public/Discovery/Test-TcpkElectron.ps1' -VarName 'conf')
        $rhs.Count | Should -BeGreaterThan 1
        foreach ($r in $rhs) { $r | Should -Not -Match 'Confirmed' }
    }

    It 'Test-TcpkEmbeddedBlobs reports embedded key headers as leads' {
        $txt = Get-Content -LiteralPath (Join-Path $script:TcpkRoot 'Public/Discovery/Test-TcpkEmbeddedBlobs.ps1') -Raw
        [regex]::IsMatch($txt, "(?s)if \(\`$h\.Class -eq 'key'\) \{\s*\`$conf = 'Inferred'") | Should -BeTrue
    }
}
