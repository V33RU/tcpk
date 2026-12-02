#requires -Version 5.1
# Pester 5: the IoT credential and provisioning detectors report leads, not proven bugs.
#
# Test-TcpkIotCloudCreds, Test-TcpkMqttSurface and Test-TcpkProvisioningPoP match text, file
# names and nearby strings. None of them logs in to a hub or broker, pairs a key with its
# cert, or talks to a device, so these rules emit Confidence 'Inferred': they land in the
# lead half of Get-TcpkAssuranceSplit and Get-TcpkCvssVector leaves them unscored.
#
# Key-shaped and token-shaped fixture strings are joined from pieces at run time so no
# single literal in this file looks like a credential (push protection).
#
# NB: -ForEach data lives at top-level (discovery) scope, not in BeforeAll.

$script:IotRules = @(
    @{ Rule = 'creds.azure-iothub-connection-string'; Set = 'iot' }
    @{ Rule = 'creds.azure-iothub-sas-token';         Set = 'iot' }
    @{ Rule = 'creds.aws-iot-thing-cert';             Set = 'iot' }
    @{ Rule = 'mqtt.tls-verify-off';                  Set = 'mqtt' }
    @{ Rule = 'mqtt.hardcoded-credentials';           Set = 'mqtt' }
    @{ Rule = 'mqtt.cleartext-uri';                   Set = 'mqtt' }
    @{ Rule = 'mqtt.tls-explicit-disable';            Set = 'mqtt' }
    @{ Rule = 'mqtt.root-wildcard-subscribe';         Set = 'mqtt' }
    @{ Rule = 'mqtt.esp-transport-tcp';               Set = 'mqtt' }
    @{ Rule = 'mqtt.no-keepalive';                    Set = 'mqtt' }
    @{ Rule = 'prov.aws.claim-cert-shipped';          Set = 'prov' }
    @{ Rule = 'prov.esp.security0';                   Set = 'prov' }
    @{ Rule = 'prov.esp.pop-hardcoded';               Set = 'prov' }
    @{ Rule = 'prov.esp.default-pop-sentinel';        Set = 'prov' }
    @{ Rule = 'prov.esp.security2-creds-hardcoded';   Set = 'prov' }
    @{ Rule = 'prov.azure.dps-symkey-hardcoded';      Set = 'prov' }
    @{ Rule = 'prov.matter.passcode-hardcoded';       Set = 'prov' }
    @{ Rule = 'prov.matter.sample-pin';               Set = 'prov' }
    @{ Rule = 'prov.aws.fleet-topic';                 Set = 'prov' }
    @{ Rule = 'prov.matter.qr-shipped';               Set = 'prov' }
    @{ Rule = 'prov.zigbee.default-tclk';             Set = 'prov' }
    @{ Rule = 'prov.zigbee.install-code-hardcoded';   Set = 'prov' }
    @{ Rule = 'prov.ble.just-works-fallback';         Set = 'prov' }
)

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    function Write-Fixture([string]$Dir, [string]$Name, [string]$Text) {
        if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir | Out-Null }
        [IO.File]::WriteAllText((Join-Path $Dir $Name), $Text)
    }

    # 44-char base64 shape (32 bytes), built from pieces.
    $b64Key = ('Qm9n' + 'dXNL' + 'ZXlG' + 'b3JU' + 'Y3Br' + 'SW90' + 'Q29u' + 'Zmlk' + 'ZW5j' + 'ZVRl' + 'c3Q=')
    $sasSig = ('aGVs' + 'bG9U' + 'Y3Br' + 'U2Fz' + 'U2ln' + '%3D')
    $pemTag = '-----'
    $certPem = $pemTag + 'BEGIN ' + 'CERTIFICATE' + $pemTag + "`n" + 'MIIBfixture' + "`n" + $pemTag + 'END ' + 'CERTIFICATE' + $pemTag + "`n"
    $keyPem  = $pemTag + 'BEGIN ' + 'RSA PRIVATE' + ' KEY' + $pemTag + "`n" + 'MIIEfixture' + "`n" + $pemTag + 'END ' + 'RSA PRIVATE' + ' KEY' + $pemTag + "`n"

    # ---- Test-TcpkIotCloudCreds fixture ----------------------------------------------
    $iotDir = Join-Path $TestDrive 'iotcreds'
    Write-Fixture $iotDir 'hub.json' ('{ "conn": "HostName=demohub.azure-devices.net;DeviceId=dev01;SharedAccessKey=' + $b64Key + '" }')
    Write-Fixture $iotDir 'sas.json' ('{ "sas": "SharedAccessSignature sr=demohub.azure-devices.net%2Fdevices%2Fdev01&sig=' + $sasSig + '&se=1893456000" }')
    Write-Fixture $iotDir 'aws.json' '{ "endpoint": "a1b2c3d4e5-ats.iot.us-east-1.amazonaws.com" }'
    Write-Fixture $iotDir 'device.cert.pem' $certPem
    Write-Fixture $iotDir 'device.private.key' $keyPem

    # ---- Test-TcpkMqttSurface fixture -------------------------------------------------
    $mqDir = Join-Path $TestDrive 'mqttapp'
    $mqPass = ('Fl3' + 'et-' + 'pw-' + '2026')
    Write-Fixture $mqDir 'fleet_link.py' (
        "import paho.mqtt.client as mqtt`n" +
        "c = mqtt.Client()`n" +
        "c.tls_set(ca_certs='ca.pem')`n" +
        "c.tls_insecure_set(True)`n" +
        "opts = WithCredentials(""fleetuser"", """ + $mqPass + """)`n" +
        "c.connect('broker.example', 8883)`n")
    # Transport and topology literals only; no broker is contacted.
    Write-Fixture $mqDir 'gateway.py' (
        "import paho.mqtt.client as mqtt`n" +
        "BROKER = ""mqtt://broker.example:1883""`n" +
        "opts.UseTls = false`n" +
        "c.subscribe(""#"")`n" +
        "transport = ""MQTT_TRANSPORT_OVER_TCP""`n" +
        "opts.WithNoKeepAlive()`n")

    # ---- Test-TcpkProvisioningPoP fixture ---------------------------------------------
    $provDir = Join-Path $TestDrive 'provapp'
    Write-Fixture $provDir 'claim.crt' $certPem
    Write-Fixture $provDir 'claim.key' $keyPem
    Write-Fixture $provDir 'fleet.json' '{ "topic": "$aws/certificates/create/json" }'
    $popLit = ('Kx7' + 'q2Lm9')
    Write-Fixture $provDir 'onboard.c' (
        "#include ""wifi_provisioning/manager.h""`n" +
        "void start(void) {`n" +
        "    wifi_prov_mgr_init(cfg);`n" +
        "    wifi_prov_security_t security = WIFI_PROV_SECURITY_0;`n" +
        "    const char *pop = """ + $popLit + """;`n" +
        "    /* example default was abcd1234 */`n" +
        "}`n")
    $sec2Pwd = ('s2' + 'Pw' + '771')
    Write-Fixture $provDir 'onboard2.c' (
        "/* WIFI_PROV_SECURITY_2 with wifi_prov_mgr_init */`n" +
        "/* esp_prov.py --sec_ver 2 --sec2_username wifiprov --sec2_pwd " + $sec2Pwd + " */`n")
    Write-Fixture $provDir 'dps.cs' (
        "// global.azure-devices-provisioning.net`n" +
        "var security = new SecurityProviderSymmetricKey(regId, """ + $b64Key + """, null);`n")
    Write-Fixture $provDir 'matter.json' '{ "ManualPairingCode": "34970112332", "setup_pin_code": 20202021 }'
    Write-Fixture $provDir 'matter_qr.json' ('{ "SetupPayload": "MT:' + 'ABCD1234' + 'EFGH5678' + 'IJKL' + '" }')
    $tclk  = ('ZigBee' + 'Alliance09')
    $icHex = ('1F2E3D4C' + '5B6A7988' + '0A1B2C3D' + '4E5F6071' + '8293')
    Write-Fixture $provDir 'zigbee.c' (
        "static const char tclk[] = """ + $tclk + """;`n" +
        "static const char *install_code = """ + $icHex + """;`n")
    Write-Fixture $provDir 'ble.c' (
        "void ble_init(void) {`n" +
        "    ble_hs_cfg.sm_io_cap = BLE_SM_IOCAP_NO_INPUT_OUTPUT;`n" +
        "}`n")

    $script:Found = @{
        iot  = @(Test-TcpkIotCloudCreds -Path $iotDir)
        mqtt = @(Test-TcpkMqttSurface -Path $mqDir)
        prov = @(Test-TcpkProvisioningPoP -Path $provDir)
    }
}

Describe 'IoT detectors: pattern matches are leads, not proven findings' {
    It '<Rule> fires on the fixture with Confidence Inferred' -ForEach $script:IotRules {
        $hits = @($script:Found[$Set] | Where-Object { "$($_.RuleId)" -eq $Rule })
        $hits.Count | Should -BeGreaterThan 0
        foreach ($h in $hits) { "$($h.Confidence)" | Should -Be 'Inferred' }
    }

    It '<Rule> is a lead in the assurance split and carries no CVSS score' -ForEach $script:IotRules {
        $hit = @($script:Found[$Set] | Where-Object { "$($_.RuleId)" -eq $Rule }) | Select-Object -First 1
        $hit | Should -Not -BeNullOrEmpty
        $r = InModuleScope TCPK -Parameters @{ f = $hit } {
            param($f)
            [pscustomobject]@{
                Split = Get-TcpkAssuranceSplit -Findings @($f)
                Cvss  = Get-TcpkCvssVector $f
            }
        }
        $r.Split.ProvenCount | Should -Be 0
        $r.Split.LeadCount   | Should -Be 1
        $r.Cvss.Score        | Should -BeNullOrEmpty
        $r.Cvss.Assurance    | Should -Be 'lead'
        $r.Cvss.Display      | Should -Match '^Not scored'
    }
}
