function Test-TcpkCredentialLiterals {
<#
.SYNOPSIS
    Credentials hardcoded as positional string literals in compiled code.

.DESCRIPTION
    THE GAP THIS FILLS. Secret detection normally keys on a NAME sitting next to a value:
    a config key called DBPASSWORD, a JSON field called apiKey, an assignment to a variable
    called token. That covers configuration well and covers code badly, because a credential
    passed positionally has no name anywhere near it. Entropy scoring does not cover it
    either: a short human-chosen password is low entropy by construction, which is precisely
    what makes it a weak password and what puts it under any sensible entropy threshold.

    So a call that hands a username and password straight to a network client as two bare
    string literals is invisible to both approaches, while being one of the worst forms of
    the bug: the secret is compiled into the binary, it ships to every customer, and it
    cannot be rotated without a release.

    THE SIGNAL. The name that is missing from the argument is present on the PARAMETER.
    Get-TcpkCredentialLiteralVerdicts reads the IL, finds calls to APIs whose entire purpose
    is to accept a credential, and reports the ones with string constants loaded just before
    the call.
    That does not depend on what the secret looks like, so a weak password is as detectable
    as a strong one.

    SEVERITY. HIGH, not CRITICAL. The IL shows a literal loaded just before a credential API
    call, not that it reaches the secret parameter, so the finding is a lead (Inferred).
    Whether the credential is live is a separate question this check does not answer.
    Invoke-TcpkSecretRecovery and Test-TcpkCredentialLiveness are the cmdlets that establish
    that, and a confirmed live credential is what earns CRITICAL.

    SCOPE / KNOWN LIMITATION. This matches the INLINE shape only: a string constant loaded
    (ldstr) within the short instruction window immediately before the credential call, which
    is how a C# inline literal or a nearby local compiles. It does NOT do dataflow, so two
    real shapes are missed and are a false-negative, not a clean result: a literal held in a
    field and loaded with ldsfld (a const assigned in the type constructor), and a literal
    assigned to a local many instructions before the call. Closing those needs a backward
    def-use chain (resolve ldsfld to the cctor literal, track the local across the method),
    which is the planned extension. When this check is silent, that silence is bounded by the
    inline window, not proof that no hardcoded credential exists.

    THE VALUE IS NOT PRINTED. Evidence names the API, the declaring type, the method and the
    metadata token, and reports how many literals were involved. It does not reproduce the
    secret, because a findings file and an HTML report travel further than the binary did.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        # First-party only. A bundled library calling its own credential API with a constant
        # is that library's business, and attributing it to the vendor is the misattribution
        # this filter exists to prevent.
        if (-not (Test-TcpkIsFirstParty -Name $pe.Name -SizeBytes $pe.Length -Path $pe.FullName)) { continue }
        $text = Read-TcpkAllText -Path $pe.FullName
        if (-not $text) { continue }
        if (-not $text.Contains('BSJB')) { continue }   # managed only

        $verdicts = @()
        try { $verdicts = @(Get-TcpkCredentialLiteralVerdicts -DllPath $pe.FullName) } catch { $verdicts = @() }
        if ($verdicts.Count -eq 0) { continue }

        # Group by call site so one finding covers one place in the code, rather than one
        # per literal, which would report the username and the password separately.
        foreach ($g in ($verdicts | Group-Object { "$($_.Type)::$($_.Method)" })) {
            $sites = @($g.Group)
            $first = $sites[0]
            $apis = @($sites | ForEach-Object { $_.Api } | Select-Object -Unique)
            $litTotal = 0
            foreach ($s in $sites) { $litTotal = $litTotal + [int]$s.LiteralCount }

            $ev = "$litTotal string literal(s) loaded just before a call to " + ($apis -join ', ') +
                  " at $($first.Type)::$($first.Method) ($($first.Token))"
            New-TcpkFinding -Module 'creds' -RuleId 'secrets.code-literal-credential' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Hardcoded literal loaded before a credential API call in $($pe.Name): $($first.Type)::$($first.Method)" `
                -File $pe.FullName `
                -Evidence $ev `
                -Cwe @('CWE-798', 'CWE-259') `
                -Description ("String constants are loaded just before a call to an API that takes a credential. " +
                    "If they are its arguments, the secret is compiled into this assembly. Every copy of the application carries it, anyone who " +
                    "has the binary can read it with a decompiler, and it cannot be changed without shipping a new " +
                    "build. A credential in code is also missed by name-based and entropy-based secret scanning, " +
                    "because the argument carries no key name and a short password scores low on entropy, so this " +
                    "frequently survives review that caught the same secret in configuration. " +
                    "IL before the call at $($first.Type)::$($first.Method) ($($first.Token)):`n$($first.Il)") `
                -Fix ('Remove the constant and resolve the credential at runtime from an OS credential store ' +
                    '(DPAPI / Windows Credential Manager) or a secrets service. Treat the embedded value as ' +
                    'disclosed and rotate it, since it has shipped to everyone holding this binary.')
        }
    }
}
