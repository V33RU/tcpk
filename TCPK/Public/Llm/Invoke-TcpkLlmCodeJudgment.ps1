function Invoke-TcpkLlmCodeJudgment {
<#
.SYNOPSIS
    L1 -- LLM skeptic-refute triage of code-construct LEAD findings.

.DESCRIPTION
    This is the agentic precision engine for the audit's LEADS. For each Inferred /
    Unverified code-construct finding (RuleId callsites.*, tls-bypass.*, deser.*, xxe.*,
    webview2.*) it:
      1. Extracts the flagged method's IL from the DLL (Mono.Cecil).
      2. Runs an ADVERSARIAL N-vote skeptic (Invoke-TcpkLlmSkepticVote): the model is
         asked to REFUTE the finding and defaults to 'not-real'. A MAJORITY of 'real'
         verdicts is required to promote; a model error, unparseable reply, or 'uncertain'
         is an abstain that can never create a 'real' majority (default-refuted-if-uncertain).
      3. Rewrites Confidence from the vote: a real majority -> 'Confirmed (LLM)' (moves the
         lead into PROVEN); a not-real majority -> 'Likely-FP (LLM)' (drops it out of the
         lead pile); anything unresolved -> left AS the lead it was.

    It triages LEADS ONLY. A finding that already carries a deterministic tier
    (Confirmed (IL) / Confirmed (dynamic) / Confirmed / Likely-FP (IL) / ...) passes
    through UNCHANGED -- a local model never overrides deterministic proof. The
    deterministic evidence stays intact in every case; the LLM accelerates triage, it is
    not the source of truth, and Severity is never changed.

    Requires a reachable LLM backend (Test-TcpkLlmAvailable) and the Mono.Cecil bridge
    (ships with ILSpy). Findings it can't process are returned unchanged.

.PARAMETER Findings
    Pipeline of [TcpkFinding] objects (e.g. from Invoke-TcpkAudit output or a
    findings.json re-loaded into objects).

.PARAMETER Votes
    Number of independent adversarial votes per lead (default 3). A majority
    (floor(Votes/2)+1) of 'real' verdicts is required to promote. The loop early-stops
    once either side locks a majority, so the typical cost is 2 calls per lead. Set 1 for
    a fast single-shot pass.

.OUTPUTS
    [TcpkFinding] -- same objects, with Confidence/Description updated where a lead was judged.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object[]]$Findings,
        [int]$Votes = 3
    )

    begin {
        $all = New-Object 'System.Collections.Generic.List[object]'
        $codeRules = '^(callsites\.|tls-bypass\.|deser\.|xxe\.|webview2\.)'
        $leadConf  = @('Inferred', 'Unverified')   # skeptic triages LEADS only
        $llmOk = $false
        try { $llmOk = Test-TcpkLlmAvailable } catch { $llmOk = $false }
        if (-not $llmOk) {
            Write-Warning "LLM backend not reachable -- code judgment skipped. Findings returned unchanged."
        }
        $cecilOk = Test-TcpkCecilAvailable
        if ($llmOk -and -not $cecilOk) {
            Write-Warning "Mono.Cecil (ILSpy) not found -- cannot extract IL. Code-construct leads returned unchanged; evidence-reasoning leads are still judged."
        }
        $systemPrompt = @'
You are a skeptical senior application-security reviewer performing an ADVERSARIAL second
pass over a static finding. A static scanner flagged the method below; scanners over-report.
Your job is to try to REFUTE the finding by reading the decompiled .NET CIL (IL) literally.
DEFAULT to 'not-real'. Answer 'real' ONLY if the IL clearly shows the weakness is genuinely
present. If the IL is short, ambiguous, or does not contain the dangerous construct, answer
'not-real' or 'uncertain' -- never 'real' on a guess.

Reason about the IL opcodes literally. Key opcodes:
- ldc.i4.1            push the integer constant 1 (true)
- ldc.i4.0            push the integer constant 0 (false)
- ldc.i4.s N / ldc.i4 N   push constant N
- ret                 return the value currently on the stack
- ceq                 pop two values, push 1 if equal else 0 (this is a COMPARISON, NOT a constant)
- ldarg.N             load argument N onto the stack
- call / callvirt     call a method (real validation usually CALLS something)
- brtrue/brfalse/bne  a branch = conditional logic = NOT an unconditional bypass

CRITICAL distinction for TLS / certificate callbacks (return type Boolean):
- REAL bypass:    body is exactly  "ldc.i4.1; ret"  (returns constant true, no checks)
- NOT a bypass:   body uses ceq / call / branches (e.g. "ldarg.3; ldc.i4.0; ceq; ret"
                  means "return errors == 0" i.e. SslPolicyErrors.None -- this is SAFE,
                  it returns the comparison result, it does NOT always return true)
- NOT a bypass:   compares a thumbprint, calls chain.Build, etc.

Worked examples:
1) IL "ldc.i4.1 / ret"                       -> {"verdict":"real","confidence":"high","reason":"returns constant true with no checks"}
2) IL "ldarg.3 / ldc.i4.0 / ceq / ret"       -> {"verdict":"not-real","confidence":"high","reason":"returns errors==None comparison, not a constant"}
3) IL with callvirt to X509Chain::Build      -> {"verdict":"not-real","confidence":"medium","reason":"performs real chain validation"}
4) deserialization: real only if untrusted input reaches a Deserialize with an unsafe
   resolver; a mere type reference is not-real.
5) XXE: real only if a DtdProcessing setter is fed the constant 2 (Parse) or a non-null
   XmlResolver is assigned; Prohibit(0)/Ignore(1)/null is not-real.

Reply with ONLY this JSON (no prose, no code fences):
{"verdict":"real|not-real|uncertain","confidence":"high|medium|low","reason":"one concise sentence grounded in the specific opcodes you saw"}
'@
        # Evidence-reasoning skeptic: families whose weakness lives in the reported evidence
        # (writable path, config value, Electron flag, import resolution), not in method IL.
        $evidenceRules = '^(dllsearch\.|dll-search\.|pe-imports\.|electron\.|app-config\.)'
        $evidenceCommon = @'

Use ONLY the evidence text given; never assume a fact it does not state. DEFAULT to 'not-real'
and answer 'real' only when the evidence itself establishes the weakness.
Reply with ONLY this JSON (no prose, no code fences):
{"verdict":"real|not-real|uncertain","confidence":"high|medium|low","reason":"one concise sentence citing the evidence"}
'@
        $evidencePrompts = @{
            dllsearch = @'
You are a skeptical reviewer doing an ADVERSARIAL second pass over a DLL search-order / planting
LEAD. The evidence states the resolver verdict, the searched path, and often whether that path is
user-writable and whether the host runs elevated. Answer 'real' only if the evidence shows a
user-writable or current-directory / document-directory search path, an unresolved phantom name,
or a plantable side-load candidate the loader reaches before a trusted copy. Answer 'not-real' if
the name resolves to a protected system path, the directory is not user-writable, or safe search
flags (LOAD_LIBRARY_SEARCH_SYSTEM32) are shown. Elevation raises impact but is not required.
'@
            peimports = @'
You are a skeptical reviewer doing an ADVERSARIAL second pass over a native import LEAD. The
evidence names the imported DLL and the resolver verdict. Answer 'real' only if the evidence shows
a phantom / unresolved import or a name the loader resolves from a plantable location. Answer
'not-real' if the evidence shows the import resolves to a known protected system DLL. The mere
presence of an import name such as LoadLibrary or ShellExecute is not by itself a weakness.
'@
            electron = @'
You are a skeptical reviewer doing an ADVERSARIAL second pass over an Electron hardening LEAD.
Answer 'real' only if the evidence shows an insecure setting: nodeIntegration enabled (true),
contextIsolation disabled (false), sandbox disabled, or webSecurity false. Answer 'not-real' if
the evidence shows the secure value (nodeIntegration false, contextIsolation true) or does not
state the setting.
'@
            config = @'
You are a skeptical reviewer doing an ADVERSARIAL second pass over a config LEAD. Answer 'real'
only if the evidence shows a sensitive value stored in plaintext (a password, connection-string
password, or key) or a debug / development flag enabled in a shipped config. Answer 'not-real' if
the value is a placeholder, empty, encrypted or DPAPI-protected, or not sensitive.
'@
        }
        $evidenceKey = {
            param($rid)
            switch -Regex ($rid) {
                '^pe-imports\.'               { 'peimports' }
                '^(dllsearch\.|dll-search\.)' { 'dllsearch' }
                '^electron\.'                 { 'electron' }
                '^app-config\.'               { 'config' }
                default                       { $null }
            }
        }
    }

    process { foreach ($f in $Findings) { $all.Add($f) } }

    end {
        foreach ($f in $all) {
            # Pass through: LLM unavailable, a rule in no judged family, a non-lead (a
            # deterministic tier is never second-guessed by the model), or no readable DLL.
            if (-not $llmOk) { $f; continue }
            # deser.idunno-anticsrf-* leads are leads because of web.config registration or an
            # unreadable image, which the method IL the model sees cannot settle.
            $isCode = ($f.RuleId -match $codeRules) -and ($f.RuleId -notlike 'deser.idunno-anticsrf-*')
            $isEvidence = (-not $isCode) -and ($f.RuleId -match $evidenceRules)
            if (-not $isCode -and -not $isEvidence) { $f; continue }
            # A third-party lead is unproven at the application's path to the package code, which
            # neither the method IL nor the reported evidence the model sees can settle.
            if (Test-TcpkThirdPartyLead $f) { $f; continue }
            if ("$($f.Confidence)" -notin $leadConf) { $f; continue }

            # Evidence-reasoning path: judge from the finding's reported evidence (writable path,
            # config value, Electron flag, import resolution). No IL and no DLL read required.
            if ($isEvidence) {
                $sys = $evidencePrompts[(& $evidenceKey $f.RuleId)] + $evidenceCommon
                $verd = $null
                try { $verd = Invoke-TcpkLlmSkepticVote -System $sys -User (Get-TcpkLlmFindingText $f) -Votes $Votes } catch {
                    $f.Description = "$($f.Description) [LLM evidence skeptic errored: $($_.Exception.Message)]"
                    $f; continue
                }
                switch ($verd.Tier) {
                    'Confirmed (LLM)' { $f.Confidence = 'Confirmed (LLM)' }
                    'Likely-FP (LLM)' { $f.Confidence = 'Likely-FP (LLM)' }
                    default           { }
                }
                $reasonTxt = if ($verd.Reasons.Count) { (($verd.Reasons | Select-Object -First 2) -join ' | ') } else { 'no parseable model reason' }
                $f.Description = "$($f.Description) [LLM evidence skeptic: $($verd.Real) real / $($verd.NotReal) not-real / $($verd.Abstain) abstain of $($verd.Cast) votes (majority $($verd.Majority)) -> $($verd.Tier). $reasonTxt. Advisory only; deterministic evidence intact; severity unchanged.]"
                $f; continue
            }

            # IL (code-construct) path: needs Mono.Cecil and a readable managed image.
            if (-not $cecilOk) { $f; continue }
            if (-not $f.File -or -not (Test-Path -LiteralPath $f.File)) { $f; continue }
            if ($f.File -notmatch '\.(dll|exe)$') { $f; continue }

            # Symbol hint (regex alternation) + optional signature match for the
            # robust TLS path. The cert-validation callback can have any name, so
            # we identify it by its delegate signature (X509Chain + SslPolicyErrors).
            $hint = $null; $sigMatch = $null; $callsApi = $null
            switch -Regex ($f.RuleId) {
                'tls-bypass|disabled-cert' {
                    $hint = 'CertificateValidation|CertValidation|ValidateCert|RemoteCertificate|ServerCertificate'
                    $sigMatch = @('X509Chain', 'SslPolicyErrors')
                }
                'deser'    { $hint = 'Deserialize|ReadObject|FromJson|FromXml' }
                'xxe'      { $hint = 'XmlReader|LoadXml|XmlDocument|XmlResolver|DtdProcessing' }
                'webview2' { $hint = 'WebMessageReceived|CoreWebView2|WebResource' }
                'callsites' {
                    # Generic callsite rules name the WEAKNESS, not a method, so a name
                    # match never lands -- locate the enclosing method by the sink API it
                    # INVOKES (the same shared sink map the deterministic verifier uses).
                    $suffix = ($f.RuleId -split '\.', 2)[-1]
                    $hint = $suffix
                    try { $callsApi = Get-TcpkCallsiteSinkApiRegex $suffix } catch {}
                }
                default    { $hint = ($f.RuleId -split '\.')[-1] }
            }

            $methods = $null
            try {
                if ($sigMatch) {
                    $methods = Get-TcpkMethodIl -DllPath $f.File -SymbolHint $hint -SignatureContains $sigMatch -MaxMethods 2 -ArgNames
                } elseif ($callsApi) {
                    $methods = Get-TcpkMethodIl -DllPath $f.File -SymbolHint $hint -CallsApi $callsApi -MaxMethods 2 -ArgNames
                } else {
                    $methods = Get-TcpkMethodIl -DllPath $f.File -SymbolHint $hint -MaxMethods 2 -ArgNames
                }
            } catch {}
            if (-not $methods) {
                $f.Description = "$($f.Description) [LLM: could not locate method IL for '$hint'; left as-is.]"
                $f; continue
            }

            $ilText = ($methods | ForEach-Object { $_.Il }) -join "`n---`n"
            $userPrompt = @"
Finding category: $($f.RuleId)
Finding title: $($f.Title)

Decompiled IL of the flagged method(s):
$ilText
"@
            $verd = $null
            try { $verd = Invoke-TcpkLlmSkepticVote -System $systemPrompt -User $userPrompt -Votes $Votes } catch {
                $f.Description = "$($f.Description) [LLM skeptic pass errored: $($_.Exception.Message)]"
                $f; continue
            }

            # Default-refuted-if-uncertain, and never override deterministic proof:
            #   real majority     -> promote to Confirmed (LLM)  (lead becomes PROVEN)
            #   not-real majority -> demote to Likely-FP (LLM)   (drops out of the lead pile)
            #   unresolved        -> leave the finding AS the lead it was (still needs triage)
            switch ($verd.Tier) {
                'Confirmed (LLM)' { $f.Confidence = 'Confirmed (LLM)' }
                'Likely-FP (LLM)' { $f.Confidence = 'Likely-FP (LLM)' }
                default           { }   # Uncertain: keep the original lead Confidence
            }
            $reasonTxt = if ($verd.Reasons.Count) { (($verd.Reasons | Select-Object -First 2) -join ' | ') } else { 'no parseable model reason' }
            $f.Description = "$($f.Description) [LLM skeptic: $($verd.Real) real / $($verd.NotReal) not-real / $($verd.Abstain) abstain of $($verd.Cast) votes (majority $($verd.Majority)) -> $($verd.Tier). $reasonTxt. Advisory only; deterministic evidence intact; severity unchanged.]"
            $f
        }
    }
}
