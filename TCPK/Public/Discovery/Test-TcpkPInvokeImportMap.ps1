function Test-TcpkPInvokeImportMap {
<#
.SYNOPSIS
    A69. The assembly's real P/Invoke surface, read from the ImplMap metadata table.

.DESCRIPTION
    WHY THIS EXISTS. A managed assembly's native imports do NOT appear in the PE
    import table: the CLR resolves a DllImport lazily at first call, so the IAT is
    empty of them. Test-TcpkUnsafeNativeApis reads the PE import table and
    deliberately skips managed files for exactly this reason, which leaves the
    managed route to the same native functions uncovered. The authoritative record
    is the ImplMap table (what [DllImport] compiles into), and Cecil exposes it as
    MethodDefinition.PInvokeInfo.

    This reads every P/Invoke declaration in the assembly (Get-TcpkPInvokeImportVerdicts, the
    shared IL reader) and reports two things.

      interop.pinvoke-surface            INFO    Inventory: which native modules the
                                                 assembly imports and how many entry
                                                 points from each, plus the search-order
                                                 verdict of the shared DLL plantability
                                                 resolver for each module. Scope
                                                 information for the reader, and the input
                                                 for marshalling review.

      interop.pinvoke-unsafe-native      LOW     Declarations that bind memory-unsafe
                                         MEDIUM  CRT string functions, or the Win32
                                                 APIs that perform cross-process
                                                 memory write and remote execution.
                                                 Escalates to MEDIUM when the full
                                                 remote-injection triad is declared
                                                 (allocate + write + execute), because
                                                 that combination has no purpose other
                                                 than running code in another process.

    Module identity is the normalised stem (lower case, '.dll' appended when the name has no
    extension), so [DllImport("kernel32")] and [DllImport("kernel32.dll")] count as one module.

    interop.pinvoke-unqualified-module is no longer emitted. It reported the same bare-name
    import as pinvoke.bare-name (Test-TcpkPInvokeSurface) from its own allowlist, so one
    declaration could appear twice with different severities and confidences. The search-order
    lead now comes only from pinvoke.bare-name, which asks the shared resolver
    (Resolve-TcpkDllPlantability -Managed, with each declaration's DefaultDllImportSearchPaths).
    The id is retired, not renamed: stored findings that carry it still match the P/Invoke
    checklist pattern (^(pinvoke|interop|native)\.), and any table that lists it keeps it. The
    checklist counts non-INFO findings only, so that checklist item is now carried by
    pinvoke.bare-name and interop.pinvoke-unsafe-native, not by the INFO inventory.

    The resolver's verdicts in the inventory use the scan host's KnownDLL set, and KnownDLL and
    SxS names stay not-plantable / host-resolved even when the assembly directory is writable,
    because a writable install directory is its own finding (install-dir / ACL checks).

    Declaring an API is not the same as reaching it with attacker input. These are
    surface observations at Confirmed (IL): the declaration is in the shipping
    metadata and re-reads identically. Escalation requires tracing the arguments.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }

    # Directory listings, ACL results and manifest dependencies describe the target, so they
    # are not carried over from a previous cmdlet or scan.
    Clear-TcpkDllResolveCache

    # Native functions worth calling out when bound through managed P/Invoke.
    # Keyed lower-case, without an A/W suffix (stripped before lookup).
    $unsafeCrt = @('strcpy','strcat','sprintf','vsprintf','gets','wcscpy','wcscat','swprintf',
                   'lstrcpy','lstrcat','strncpy','strcpyn','memmove','alloca','_alloca')
    $remoteAlloc = @('virtualallocex','ntallocatevirtualmemory','zwallocatevirtualmemory')
    $remoteWrite = @('writeprocessmemory','ntwritevirtualmemory','zwwritevirtualmemory')
    $remoteExec  = @('createremotethread','createremotethreadex','ntcreatethreadex',
                     'rtlcreateuserthread','queueuserapc','ntqueueapcthread','setthreadcontext',
                     'setwindowshookex')

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }

        $piv = @(Get-TcpkPInvokeImportVerdicts -DllPath $pe.FullName)
        $importRows = @($piv | Where-Object { $_ -and $_.Kind -eq 'import' })
        if ($importRows.Count -eq 0) { continue }

        $byModule    = @{}                                              # module stem -> entry count
        $entries     = New-Object 'System.Collections.Generic.List[string]'
        $unsafeHits  = New-Object 'System.Collections.Generic.List[string]'
        $sawAlloc = $false; $sawWrite = $false; $sawExec = $false
        $total = 0

        foreach ($row in $importRows) {
            $rawMod = "$($row.Module)".Trim()
            if (-not $rawMod) { continue }
            $isPath = ($rawMod.IndexOf('\') -ge 0 -or $rawMod.IndexOf('/') -ge 0 -or ($rawMod.Length -ge 2 -and $rawMod[1] -eq ':'))
            $modName = $rawMod.ToLowerInvariant()
            if (-not $isPath) {
                $st = ConvertTo-TcpkDllStem -Name $rawMod
                if ($st) { $modName = $st }
            }
            $entry = "$($row.EntryPoint)"
            if (-not $entry) { $entry = "$($row.Method)" }
            $total++

            if ($byModule.Contains($modName)) { $byModule[$modName]++ } else { $byModule[$modName] = 1 }
            if ($entries.Count -lt 10) { $entries.Add("$modName!$entry") }

            # --- dangerous native binding --------------------------------
            $fn = $entry.ToLowerInvariant()
            if ($fn.Length -gt 1) {
                $last = $fn.Substring($fn.Length - 1, 1)
                if ($last -eq 'a' -or $last -eq 'w') {
                    $trimmed = $fn.Substring(0, $fn.Length - 1)
                    # Only strip the suffix when the trimmed form is a known API;
                    # blindly trimming would turn 'gdipcreatebitmapfromscan0w' style
                    # names into noise and could mis-key a legitimate function.
                    if ($unsafeCrt -contains $trimmed -or $remoteAlloc -contains $trimmed -or
                        $remoteWrite -contains $trimmed -or $remoteExec -contains $trimmed) {
                        $fn = $trimmed
                    }
                }
            }
            if ($unsafeCrt -contains $fn) {
                if ($unsafeHits.Count -lt 12) { $unsafeHits.Add("$modName!$entry (memory-unsafe CRT)") }
            }
            if ($remoteAlloc -contains $fn) {
                $sawAlloc = $true
                if ($unsafeHits.Count -lt 12) { $unsafeHits.Add("$modName!$entry (remote allocate)") }
            }
            if ($remoteWrite -contains $fn) {
                $sawWrite = $true
                if ($unsafeHits.Count -lt 12) { $unsafeHits.Add("$modName!$entry (remote write)") }
            }
            if ($remoteExec -contains $fn) {
                $sawExec = $true
                if ($unsafeHits.Count -lt 12) { $unsafeHits.Add("$modName!$entry (remote execute)") }
            }
        }

        if ($total -eq 0) { continue }

        # ---- inventory -------------------------------------------------------
        $modTxt = (($byModule.Keys | Sort-Object) | ForEach-Object { "$_ x$($byModule[$_])" }) -join ', '
        # Search-order verdict per module from the shared resolver, with each declaration's
        # DefaultDllImportSearchPaths. Context only: the leads themselves are pinvoke.bare-name.
        $verdictTxt = ''
        $mv = @(Get-TcpkPInvokeModuleVerdicts -Rows $importRows -ImporterPath $pe.FullName |
            Where-Object { $_ -and $null -ne $_.Result } | Sort-Object Key)
        if ($mv.Count) {
            $verdictTxt = ' | search order (shared resolver; plantable leads are reported as pinvoke.bare-name): ' +
                (($mv | ForEach-Object { "$($_.Key)=$($_.Result.Verdict) ($($_.Result.Reason))" }) -join ', ')
        }
        New-TcpkFinding -Module 'static' -RuleId 'interop.pinvoke-surface' `
            -Severity 'INFO' -Confidence 'Confirmed (IL)' `
            -Title "$($pe.Name) declares $total P/Invoke entry point(s) across $($byModule.Count) native module(s)" `
            -File $pe.FullName `
            -Evidence ("$modTxt | e.g. " + ($entries -join ', ') + $verdictTxt) `
            -Description ('The assembly''s native import surface, read from the ImplMap metadata table ' +
                '(what [DllImport] compiles into). These imports do not appear in the PE import table ' +
                'because the CLR resolves them lazily at first call, so a PE-import scan does not see ' +
                'them. This is scope information: it defines which native code the managed target can ' +
                'reach, and it is the input list for marshalling and buffer-size review.') `
            -Fix 'No action required for the inventory itself. Use it to scope interop review: check the size and length arguments on any entry that takes a buffer, and confirm SetLastError/CharSet match the native contract.'

        # ---- dangerous native bindings ---------------------------------------
        if ($unsafeHits.Count -gt 0) {
            $triad = ($sawAlloc -and $sawWrite -and $sawExec)
            $sev = 'LOW'
            if ($triad) { $sev = 'MEDIUM' }
            $triadNote = ''
            if ($triad) {
                $triadNote = ' The full remote-injection triad is declared in this one assembly: ' +
                    'allocate memory in another process, write to it, and start execution there. That ' +
                    'combination has no purpose other than running code inside a process the assembly ' +
                    'does not own, and it is worth confirming against the product''s stated behaviour.'
            }
            New-TcpkFinding -Module 'static' -RuleId 'interop.pinvoke-unsafe-native' `
                -Severity $sev -Confidence 'Confirmed (IL)' `
                -Title "$($pe.Name) P/Invokes memory-unsafe or cross-process native APIs" `
                -File $pe.FullName -Evidence ($unsafeHits -join '; ') `
                -Cwe @('CWE-119', 'CWE-787') `
                -Description ('The assembly binds native functions that are either memory-unsafe by ' +
                    'construction (CRT string copies with no destination bound) or operate on another ' +
                    'process''s address space. A PE import-table scan cannot see these because the CLR ' +
                    'resolves a DllImport lazily, so this route is invisible to native-import tooling.' +
                    $triadNote + ' Declaring an API is not the same as reaching it with attacker input: ' +
                    'the next step is tracing whether the buffer, length or target-process arguments are ' +
                    'caller-influenced.') `
                -Fix 'Replace memory-unsafe CRT bindings with bounded managed equivalents (the BCL string and Span<T> APIs) rather than marshalling to strcpy/strcat/sprintf. For cross-process APIs, confirm each is required by a documented product feature, and restrict the target-process selection so it cannot be redirected by configuration or user input.'
        }
    }
}
