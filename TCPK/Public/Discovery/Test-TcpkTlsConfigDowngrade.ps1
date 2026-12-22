function Test-TcpkTlsConfigDowngrade {
<#
.SYNOPSIS
    Process-wide TLS / crypto downgrade via a config AppContext switch.

.DESCRIPTION
    Some .NET AppContext compatibility switches turn OFF modern transport security for the WHOLE
    process, regardless of the SslProtocols the code requests. Because they live in config
    (app.config / *.exe.config <runtime><AppContextSwitchOverrides>, or runtimeconfig.json
    configProperties) and not in IL, an IL-only TLS check (Test-TcpkTlsProtocols / Test-TcpkTlsBypass)
    cannot see them. This reads the config value directly and flags the switch set true:

      * Switch.System.Net.DontEnableSchUseStrongCrypto = true
          Disables the strong-crypto default, so SSL3 / TLS 1.0 ciphers come back into negotiation.
      * Switch.System.Net.DontEnableSystemDefaultTlsVersions = true
          Opts out of the OS-chosen TLS versions and pins the process to the legacy hardcoded set.
      * Switch.System.ServiceModel.DisableUsingServicePointManagerSecurityProtocols = true
          Makes WCF ignore the ServicePointManager protocol list, falling back to legacy defaults.

    Reading the literal config value makes this Confirmed with near-zero false positives: the
    switch is present and set true, or it is not.

.PARAMETER Path
    Folder (recursive).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }

    # The CSV form (app.config) is   value="Switch.X=true;Switch.Y=true"
    # The JSON form (runtimeconfig)  is "Switch.X": true
    # so match the switch name followed, within a short window, by a true/1 after : or =.
    $switches = @(
        @{ Name = 'DontEnableSchUseStrongCrypto'
           Rule = 'tls.config.disable-strong-crypto'
           Title = 'DontEnableSchUseStrongCrypto=true re-enables SSL3/TLS1.0 ciphers process-wide'
           Why  = 'Switch.System.Net.DontEnableSchUseStrongCrypto is set true, which turns off the strong-crypto default for the whole process. SSL 3.0 / TLS 1.0 cipher suites are negotiable again on every outbound connection, regardless of any SecurityProtocol the code sets.' }
        @{ Name = 'DontEnableSystemDefaultTlsVersions'
           Rule = 'tls.config.disable-system-default-tls'
           Title = 'DontEnableSystemDefaultTlsVersions=true pins the process to legacy TLS'
           Why  = 'Switch.System.Net.DontEnableSystemDefaultTlsVersions is set true, so the process opts out of the OS-chosen TLS versions and uses the legacy hardcoded set instead. New TLS versions enabled at the OS level never take effect, and old ones stay available.' }
        @{ Name = 'DisableUsingServicePointManagerSecurityProtocols'
           Rule = 'tls.config.wcf-ignore-protocols'
           Title = 'DisableUsingServicePointManagerSecurityProtocols=true downgrades WCF transport'
           Why  = 'Switch.System.ServiceModel.DisableUsingServicePointManagerSecurityProtocols is set true, so WCF ignores the ServicePointManager.SecurityProtocol list and falls back to its legacy transport defaults, which allow obsolete TLS versions.' }
    )

    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -eq '.config' -or $_.Name -match '(?i)runtimeconfig.*\.json$' }

    foreach ($f in $files) {
        try { $t = [IO.File]::ReadAllText($f.FullName) } catch { continue }
        if (-not $t) { continue }
        foreach ($sw in $switches) {
            $rx = '(?i)' + [regex]::Escape($sw.Name) + '\s*["'']?\s*[:=]\s*["'']?\s*(true|1)\b'
            $m = [regex]::Match($t, $rx)
            if (-not $m.Success) { continue }
            New-TcpkFinding -Module 'static' -RuleId $sw.Rule `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "$($sw.Title) in $($f.Name)" `
                -File $f.FullName -Evidence $m.Value `
                -Cwe @('CWE-757','CWE-327') `
                -Description ($sw.Why + ' This is a config-layer downgrade: it overrides whatever TLS the IL requests, so a code-level TLS review does not catch it.') `
                -Fix "Remove the switch (or set it false). Keep the secure defaults: let the OS choose TLS versions (SystemDefault) and leave strong crypto on. If a specific modern version is required, set ServicePointManager.SecurityProtocol to Tls12/Tls13 in code rather than disabling the platform default."
        }
    }
}
