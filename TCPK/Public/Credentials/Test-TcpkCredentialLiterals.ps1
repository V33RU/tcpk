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
    is to accept a credential, and reports the ones a string constant reaches.
    That does not depend on what the secret looks like, so a weak password is as detectable
    as a strong one.

    SEVERITY. HIGH, not CRITICAL, for every shape below. The IL shows a literal reaching a
    credential API call, not that it is the secret parameter, so the finding is a lead
    (Inferred).
    Whether the credential is live is a separate question this check does not answer.
    Invoke-TcpkSecretRecovery and Test-TcpkCredentialLiveness are the cmdlets that establish
    that, and a confirmed live credential is what earns CRITICAL.

    SCOPE / KNOWN LIMITATION. Three shapes are followed, and the evidence names the one
    that matched:
      inline                  a string constant loaded (ldstr) within the short instruction
                              window right before the call. This is how a C# inline literal,
                              a nearby local and a C# const compile (the compiler copies a
                              const to the use site as ldstr).
      local N                 an argument loaded with ldloc from local N, where every store
                              to N in the method is an ldstr of the same value and the
                              local's address is never taken.
      static readonly field   an argument loaded with ldsfld from a static readonly
                              (initonly) field of a type in the same module, whose only store
                              in the module is an ldstr in that type's .cctor (a C# 'static
                              readonly string' with an initializer).
    The def-use step is straight-line, not dataflow. The instruction that pushed an argument,
    or the value a store wrote, is found by walking back and counting stack effects, and the
    walk gives up at a branch target or a handler start, so a store at a join is not taken.
    Every store to the local anywhere in the method must be that one literal, even a store
    that cannot reach the call, so some real cases are still refused. Still missed, and so a
    false negative rather than a clean result: flow across methods (a literal passed in as a
    parameter or returned by a helper), fields set outside the type's .cctor, instance fields,
    static fields of generic types, and strings built at run time (concatenation, formatting,
    decoding). When this check is silent, that silence is bounded by these shapes, not proof
    that no hardcoded credential exists.

    THE VALUE IS NOT PRINTED. Evidence names the API, the declaring type, the method, the
    metadata token, the shape followed with the local index or field name, and reports how
    many literals were involved. It does not reproduce the secret, because a findings file and
    an HTML report travel further than the binary did.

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
            $shapes = New-Object 'System.Collections.Generic.List[string]'
            foreach ($s in $sites) {
                $litTotal = $litTotal + [int]$s.LiteralCount
                foreach ($sh in @($s.Shapes)) { if ($sh -and -not $shapes.Contains("$sh")) { $shapes.Add("$sh") } }
            }

            $ev = "$litTotal string literal(s) reach a call to " + ($apis -join ', ') +
                  " at $($first.Type)::$($first.Method) ($($first.Token)); shape: " + ($shapes -join '; ')
            New-TcpkFinding -Module 'creds' -RuleId 'secrets.code-literal-credential' `
                -Severity 'HIGH' -Confidence 'Inferred' `
                -Title "Hardcoded literal loaded before a credential API call in $($pe.Name): $($first.Type)::$($first.Method)" `
                -File $pe.FullName `
                -Evidence $ev `
                -Cwe @('CWE-798', 'CWE-259') `
                -Description ("String constants reach a call to an API that takes a credential, by the shape named in the evidence " +
                    "(inline: loaded just before the call; local: every store to the local is that literal; static readonly field: " +
                    "set once from that literal in its type initializer). " +
                    "If one is the credential argument, the secret is compiled into this assembly. Every copy of the application carries it, anyone who " +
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
