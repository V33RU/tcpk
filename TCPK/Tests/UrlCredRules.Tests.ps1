#requires -Version 5.1
# basic-auth-in-url and mqtt-url-with-creds read 'user:password@' past the end of the URL
# authority, so a port followed by an '@' in the path, or an '@' after '?' or '#', came out as
# a HIGH embedded credential. Userinfo ends at the first / ? or #. The real cases must still fire.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    function script:RulesFor([string]$line) {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-urlcred-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            Set-Content -LiteralPath (Join-Path $dir 'settings.txt') -Value $line -Encoding UTF8
            @(Test-TcpkSecrets -Path $dir | ForEach-Object { "$($_.RuleId)" })
        } finally { [IO.Directory]::Delete($dir, $true) }
    }
}

Describe 'URL credential rules stop at the authority' {
    It 'basic-auth-in-url still fires on <line>' -ForEach @(
        @{ line = 'cfg: ftp://svcacct:Wint3rPass2024@10.44.12.9/data' }
        @{ line = 'feed=https://builder:Qx7pLm22@portal.acme-corp.net/drop' }
    ) {
        RulesFor $line | Should -Contain 'secrets.basic-auth-in-url'
    }

    It 'basic-auth-in-url does not fire on <line>' -ForEach @(
        @{ line = 'redirect=http://portal.acme-corp.net?u=ops:Rk9pass@xy.acme-corp.net' }
        @{ line = 'redirect=http://portal.acme-corp.net#u=ops:Rk9pass@xy.acme-corp.net' }
    ) {
        RulesFor $line | Should -Not -Contain 'secrets.basic-auth-in-url'
    }

    It 'mqtt-url-with-creds still fires on <line>' -ForEach @(
        @{ line = 'broker=mqtt://plantops:Brok3rPass99@10.20.30.40' }
        @{ line = 'broker=mqtts://ops@plant:Brok3rPass99@10.20.30.40' }
    ) {
        RulesFor $line | Should -Contain 'secrets.mqtt-url-with-creds'
    }

    It 'mqtt-url-with-creds does not fire on <line>' -ForEach @(
        @{ line = 'topic=mqtt://broker.acme-corp.net:1883/site/a@b' }
        @{ line = 'topic=mqtt://broker.acme-corp.net:1883?client=a@b' }
    ) {
        RulesFor $line | Should -Not -Contain 'secrets.mqtt-url-with-creds'
    }
}
