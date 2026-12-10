function Confirm-TcpkCallsiteUsage {
<#
.SYNOPSIS
    Deterministic IL verification of callsites.* and deser.* findings: is the flagged
    API actually invoked, reachable, and fed by external input -- or a false positive?

.DESCRIPTION
    A substring scan (Test-TcpkCallsites / Test-TcpkDeserialization) proves a dangerous
    API NAME is present in a binary, not that it is a real bug. This pass reads the IL
    with Mono.Cecil and refines each finding's Confidence (never inventing findings):

      * API never actually called (call/newobj absent) -> 'Likely-FP (IL)', INFO
        -- the rule matched a string/type reference, not an invocation.
      * Injection-class sink called only with CONSTANT arguments -> 'Likely-FP (IL)',
        severity dropped one notch -- no external input reaches the sink here.
      * Injection-class sink REACHABLE and TAINTED (the enclosing method reads an
        external-input source -- file/registry/network/IPC/HTTP request -- or a caller
        parameter flows into the argument) -> 'Confirmed (IL)': external input reaches
        the sink. This is a bounded source->sink taint signal, not a full data-flow.
        Severity is then raised to at least HIGH, except for reflection.dynamic-load: that
        rule lists load calls at INFO, and the dllload.* rules grade where they read from.
      * Injection-class sink reachable + non-constant but with NO proven external
        source -> left as-is with a "review the data flow" note (not over-claimed).
      * deser.* (unsafe formatter): Deserialize()/ReadObject() actually invoked ->
        'Confirmed (IL)' (stronger note if tainted); referenced-but-never-called ->
        'Likely-FP (IL)' / INFO.
      * Otherwise (usage/capability rule) -> left as-is with an "actually invoked"
        note; capability P/Invoke (keylogging, screen-capture, impersonation) that is
        merely DECLARED but never called is demoted to 'Likely-FP (IL)' / INFO.

    Conservative by design: the argument check only says 'constant' when NO dynamic
    source is found in the window, so a real bug is not demoted on a miss; and a
    'Confirmed (IL)' upgrade requires a proven taint source, not just a dynamic load.
    Both managed-BCL sinks and P/Invoke (native) sinks are matched. Requires the
    Mono.Cecil bridge (ships with ILSpy); without it, findings pass through.

.PARAMETER Findings
    Pipeline of [TcpkFinding] objects.

.OUTPUTS
    [TcpkFinding] -- same objects, Confidence/Severity/Description refined where proven.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object[]]$Findings)

    begin {
        $all = New-Object 'System.Collections.Generic.List[object]'

        # callsites.<suffix> -> sink type(s)/method(s) + whether the dangerous ARGUMENT
        # carries external input (injection-class). Defined once in the shared private
        # Get-TcpkCallsiteSinkMap so the LLM judge (Invoke-TcpkLlmCodeJudgment) locates
        # the same sinks and the two never drift. See that helper for the T/M/Mo schema.
        $map = Get-TcpkCallsiteSinkMap
        # deser.<token> tokens that ARE a formatter type exposing Deserialize()/
        # ReadObject(). Tokens NOT here (e.g. 'typenamehandling', a Json.NET enum flag
        # whose real sink is JsonConvert.DeserializeObject) are left untouched -- the
        # type-fragment confirm cannot see them and must not demote them to FP.
        $deserTyped = @('binaryformatter','netdatacontractserializer','soapformatter',
                        'losformatter','objectstateformatter','javascriptserializer',
                        'xmlserializer','datacontractserializer')
        $rank = @{ 'CRITICAL'=4; 'HIGH'=3; 'MEDIUM'=2; 'LOW'=1; 'INFO'=0 }
        $byRank = @{ 4='CRITICAL'; 3='HIGH'; 2='MEDIUM'; 1='LOW'; 0='INFO' }

        $cecilOk = $false
        try { $cecilOk = Test-TcpkCecilAvailable } catch { $cecilOk = $false }
    }

    process { foreach ($f in $Findings) { $all.Add($f) } }

    end {
        foreach ($f in $all) {
            # A third-party lead (ConvertTo-TcpkThirdPartyLead) already had this IL read and
            # discounted: re-reading it would only promote it back.
            if (Test-TcpkThirdPartyLead $f) { $f; continue }
            # Package code in an -IncludeThirdParty run. A caller parameter there is the package's
            # public API, so a taint proof says nothing about the application's input: the
            # Confidence is set as usual (the audit then demotes it to a lead) but Severity is not
            # raised on that proof, and the note does not call the path injectable.
            $pkg = [bool]($script:TcpkIncludeThirdParty -and "$($f.Origin)")
            $rid = "$($f.RuleId)"
            $isCall  = $rid -like 'callsites.*'
            $isDeser = $rid -like 'deser.*'
            $isRefl  = $rid -eq 'reflection.dynamic-load'   # dynamic assembly/type load -> injection sink
            if (-not $cecilOk -or -not ($isCall -or $isDeser -or $isRefl)) { $f; continue }
            if (-not $f.File -or ("$($f.File)" -notmatch '\.(dll|exe)$') -or -not (Test-Path -LiteralPath $f.File)) { $f; continue }
            $leaf = Split-Path $f.File -Leaf

            # ---- deser.* : confirm an unsafe-formatter Deserialize()/ReadObject() call ----
            if ($isDeser) {
                $token = ($rid -replace '^deser\.', '')
                # TypeNameHandling is an enum flag, not a formatter type -- read the constant
                # fed to set_TypeNameHandling. A proven non-None value is a polymorphic-
                # deserialization RCE gadget (Confirmed IL); otherwise leave the lead as-is.
                if ($token -eq 'typenamehandling') {
                    $tnh = @()
                    try { $tnh = @(Get-TcpkTypeNameHandlingVerdicts -DllPath $f.File) } catch { }
                    if ($tnh.Count) {
                        $worst = $tnh | Sort-Object { $rank["$($_.Severity)"] } -Descending | Select-Object -First 1
                        $f.Confidence = 'Confirmed (IL)'
                        if (-not $pkg -and $rank["$($f.Severity)"] -lt $rank["$($worst.Severity)"]) { $f.Severity = $worst.Severity }
                        $f.Description = "$($f.Description) [TCPK IL: $($worst.Reason) In $leaf at $($worst.Type)::$($worst.Method) ($($worst.Token)). If attacker-controlled JSON reaches a JsonConvert.DeserializeObject / JsonSerializer.Deserialize call using these settings, the ""`$type"" property instantiates arbitrary types -- remote code execution. IL proof: $($worst.Il)]"
                    }
                    $f; continue
                }
                if ($deserTyped -notcontains $token) { $f; continue }   # unknown deser token: leave untouched
                $dTotal = 0; $dReach = $false; $dTaint = $false
                foreach ($mn in @('Deserialize','ReadObject')) {
                    $u = $null
                    try { $u = Get-TcpkCallsiteUsage -DllPath $f.File -TypeFragment $token -MethodName $mn -Injection } catch { }
                    if (-not $u) { continue }
                    $dTotal += $u.CallSiteCount
                    if ($u.AnyReachable) { $dReach = $true }
                    if ($u.AnyTainted)   { $dTaint = $true }
                }
                if ($dTotal -eq 0) {
                    $f.Confidence = 'Likely-FP (IL)'
                    $f.Severity   = 'INFO'
                    $f.Description = "$($f.Description) [TCPK IL: the deserializer type is referenced but its Deserialize()/ReadObject() is never invoked in $leaf -- the rule matched a type/string reference, not a call.]"
                }
                elseif ($dTaint) {
                    $f.Confidence = 'Confirmed (IL)'
                    $f.Description = "$($f.Description) [TCPK IL: the deserializer's Deserialize()/ReadObject() is invoked ($dTotal call site(s)) and external input reaches it (the method reads a file/stream/network/IPC source or a caller parameter flows in) -- review this data-flow path.]"
                }
                else {
                    $f.Confidence = 'Confirmed (IL)'
                    $f.Description = "$($f.Description) [TCPK IL: the deserializer's Deserialize()/ReadObject() is actually invoked ($dTotal call site(s), reachable=$dReach) -- confirm whether the input can be attacker-controlled.]"
                }
                $f; continue
            }

            # ---- callsites.* (and reflection.dynamic-load) : map the suffix to its sink(s) ----
            $suffix = if ($isRefl) { 'reflection-load' } else { ($rid -split '\.', 2)[-1] }
            $spec = $map[$suffix]
            if (-not $spec) { $f; continue }

            $total = 0; $anyReach = $false; $anyDyn = $false; $anyConst = $false; $anyTaint = $false
            # Neutralizer accounting. Demotion requires EVERY usage that carried taint to
            # report all of its tainted sites guarded; one unguarded usage keeps the
            # finding at full strength.
            $taintUsages = 0; $neutUsages = 0; $neutLabel = ''
            foreach ($sink in $spec.Sinks) {
                $u = $null
                $gp = @{ DllPath = $f.File; TypeFragment = $sink.T; Injection = [bool]$spec.Inj }
                if ($sink.M)  { $gp.MethodName = $sink.M }
                if ($sink.Mo) { $gp.MethodOnly = $true }
                try { $u = Get-TcpkCallsiteUsage @gp } catch { }
                if (-not $u) { continue }
                $total += $u.CallSiteCount
                if ($u.AnyReachable) { $anyReach = $true }
                if ($u.AnyDynamic)   { $anyDyn   = $true }
                if ($u.AnyTainted)   { $anyTaint = $true }
                if ($u.AllConstant)  { $anyConst = $true }
                if ($u.AnyTainted) {
                    $taintUsages++
                    if ($u.AllTaintedNeutralized) {
                        $neutUsages++
                        if (-not $neutLabel) {
                            foreach ($st in @($u.Sites)) {
                                if ("$($st.ArgKind)" -eq 'tainted' -and "$($st.Neutralizer)") { $neutLabel = "$($st.Neutralizer)"; break }
                            }
                        }
                    }
                }
            }

            # The reflection.dynamic-load list read from the IL (source=il) also holds P/Invoke and
            # Costura loads, which have no sink here: no call found here does not make it false.
            if ($total -eq 0 -and $isRefl -and "$($f.Evidence)" -like 'source=il*') { $f; continue }
            if ($total -eq 0) {
                $f.Confidence = 'Likely-FP (IL)'
                $f.Severity   = 'INFO'
                $f.Description = "$($f.Description) [TCPK IL: the flagged API is not actually invoked in $leaf (call/newobj absent) -- the rule matched a string/type reference, not a call site.]"
            }
            elseif ($spec.Inj -and $anyTaint -and $taintUsages -gt 0 -and $neutUsages -eq $taintUsages) {
                # Proven taint, but a proven neutralizer stands between the source and EVERY
                # tainted sink. Only two shapes reach here (see Get-TcpkIlNeutralizer): an
                # anchored allow-list regex that branches around the sink, and
                # ProcessStartInfo.ArgumentList with no shell target and no single-string
                # Arguments assignment. Everything ambiguous is reported as unguarded, so
                # this demotion is taken only on positive evidence that the value is
                # constrained, never on absence of evidence.
                $f.Confidence = 'Likely-FP (IL)'
                $f.Severity   = 'INFO'
                $f.Description = "$($f.Description) [TCPK IL: external input reaches the sink across $total call site(s), but a neutralizer constrains the value at every tainted site ($neutLabel). The taint is real; the injection is not, because the guard admits only values that cannot alter command structure. Verify the guard still holds if the code changes.]"
            }
            elseif ($spec.Inj -and $anyTaint) {
                # proven taint: an external-input source in the method, or a caller
                # parameter, flows into a reachable sink -> a real data-flow bug.
                $f.Confidence = 'Confirmed (IL)'
                # Promote severity to at least HIGH. Injection rules are emitted at a cautious base
                # (e.g. callsites.sql-command-construction is MEDIUM) because a bare string match
                # might be a constant or a safe call. Once the IL proves external input reaches the
                # sink with no neutralizer, that caution no longer applies: a proven SQL/command/
                # path injection is a HIGH-class bug, not a MEDIUM lead. This closes the asymmetry
                # where the pass upgraded Confidence to 'Confirmed (IL)' but left Severity untouched.
                # CRITICAL is deliberately NOT claimed here -- it stays reserved for a measured
                # impact fact (Resolve-TcpkImpact's policy), which an IL taint signal is not.
                # reflection.dynamic-load is an INFO list of load calls. Where a load reads from and
                # who can write there is measured by the dllload.* rules (Test-TcpkReflectionLoading),
                # so input reaching the call raises nothing here.
                $promoNote = ''
                if (-not $pkg -and -not $isRefl -and $rank["$($f.Severity)"] -lt $rank['HIGH']) {
                    $promoNote = " Severity raised $($f.Severity)->HIGH on this proof."
                    $f.Severity = 'HIGH'
                }
                $verdictNote = if ($pkg) { "This is third-party package code: whether the application passes external input to it was not checked." } else { "Treat as a real injectable path and review." }
                $f.Description = "$($f.Description) [TCPK IL: reachable call where external input reaches the sink ($total call site(s)) -- the method reads an external source (file/registry/network/IPC/HTTP request) or a caller parameter flows into the argument. No neutralizer was proven between source and sink. $verdictNote$promoNote]"
            }
            elseif ($spec.Inj -and -not $anyDyn -and $anyConst) {
                $r = if ($rank.ContainsKey("$($f.Severity)")) { [Math]::Max(0, $rank["$($f.Severity)"] - 1) } else { 1 }
                $f.Severity   = $byRank[$r]
                $f.Confidence = 'Likely-FP (IL)'
                $f.Description = "$($f.Description) [TCPK IL: called only with constant argument(s) across $total call site(s) -- no external input reaches the sink here; likely not injectable.]"
            }
            elseif ($spec.Inj -and $anyReach -and $anyDyn) {
                # reachable + non-constant, but no external-input SOURCE proven: do not
                # over-claim 'Confirmed'; leave Confidence as-is and flag for review.
                $f.Description = "$($f.Description) [TCPK IL: reachable call with a non-constant argument ($total call site(s)), but no external-input source was proven in the method -- possible injectable path; review the data flow.]"
            }
            else {
                $f.Description = "$($f.Description) [TCPK IL: API is actually invoked ($total call site(s), reachable=$anyReach).]"
            }
            $f
        }
    }
}
