#requires -Version 5.1
# cfg.dotenv-secret-url-embedded must only fire when the URL authority holds user:password@.
# The old regex let the password part run past '/', '?' and '#', so host:port followed by any
# later '@' in the path or query was read as a credential and reported CRITICAL, with the port
# and path masked as if they were the password. Fixture values are synthetic.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Write one .env with the given lines into a fresh temp dir and return the findings.
    function Invoke-DotenvFixture {
        param([string[]]$Lines)
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-dotenv-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            [IO.File]::WriteAllLines((Join-Path $dir '.env'), $Lines)
            @(Test-TcpkDotenvSecrets -Path $dir)
        } finally { [IO.Directory]::Delete($dir, $true) }
    }
}

Describe 'S13#11 dotenv URL userinfo is confined to the authority' {

    It 'does not flag host:port followed by an @ in the query' {
        $f = Invoke-DotenvFixture -Lines @('INVITE_URL=http://localhost:3000/invite?email=a@b.com')
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' }).Count | Should -Be 0
    }

    It 'does not flag host:port followed by an @ in the path' {
        $f = Invoke-DotenvFixture -Lines @('NPM_REGISTRY=https://registry.local:8443/@scope/pkg')
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' }).Count | Should -Be 0
    }

    It 'does not flag a colon and @ that only appear in the query' {
        $f = Invoke-DotenvFixture -Lines @('CALLBACK_URL=http://host?x=a:b@c')
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' }).Count | Should -Be 0
    }

    It 'does not flag a username-only authority with a port' {
        $f = Invoke-DotenvFixture -Lines @('PROXY_URL=http://alice@proxy.local:8080/p@x')
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' }).Count | Should -Be 0
    }

    It 'still flags user:password@ in the authority and keeps host, port and path visible' {
        $pw = 'Pw' + 'Fixture' + '42'
        $f = Invoke-DotenvFixture -Lines @("DATABASE_URL=postgres://svc:$pw@db01:5432/app?sslmode=disable")
        $hit = @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' })
        $hit.Count | Should -Be 1
        $hit[0].Evidence | Should -Be 'DATABASE_URL=postgres://svc:***@db01:5432/app?sslmode=disable'
        $hit[0].Evidence | Should -Not -Match $pw
    }

    It 'masks the whole password when it carries a raw @' {
        # URL parsers split userinfo at the last @ in the authority, so all of it is password.
        $pw = 'p' + '@' + 'ssFixture'
        $f = Invoke-DotenvFixture -Lines @("DATABASE_URL=postgres://svc:$pw@db01/app")
        $hit = @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' })
        $hit.Count | Should -Be 1
        $hit[0].Evidence | Should -Be 'DATABASE_URL=postgres://svc:***@db01/app'
    }

    It 'still flags a user that carries a raw @ and masks only the password' {
        # Azure single-server logins are 'admin@server' and SMTP logins are often an email.
        # Parsers take the user up to the first ':' of the userinfo, so the @ belongs to it.
        $pw = 'Pw' + 'Fixture' + '42'
        $f = Invoke-DotenvFixture -Lines @(
            "DATABASE_URL=postgres://pgadmin@pgsrv01:$pw@pgsrv01.db.local:5432/postgres",
            "MAIL_URL=smtp://alerts@corp.local:$pw@smtp.corp.local:587"
        )
        $hit = @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' })
        $hit.Count | Should -Be 2
        $hit[0].Severity | Should -Be 'CRITICAL'
        $hit[0].Evidence | Should -Be 'DATABASE_URL=postgres://pgadmin@pgsrv01:***@pgsrv01.db.local:5432/postgres'
        $hit[1].Evidence | Should -Be 'MAIL_URL=smtp://alerts@corp.local:***@smtp.corp.local:587'
        foreach ($h in $hit) { $h.Evidence | Should -Not -Match $pw }
    }

    It 'falls through to the key-name rule for a sensitive key whose URL has no password' {
        $f = Invoke-DotenvFixture -Lines @('API_KEY=https://keys.local:8443/@team/k1')
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-url-embedded' }).Count | Should -Be 0
        @($f | Where-Object { $_.RuleId -eq 'cfg.dotenv-secret-name' }).Count | Should -Be 1
    }
}
